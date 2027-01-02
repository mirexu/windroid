#!/usr/bin/env python3
"""Scan WinDroid for registered NT service handlers and render the ledger.

Dependency-free (Python standard library only) and read-only on the repository.
The scanner reads the registration sites in src/nt_kernel.cpp,
src/object_manager.cpp, src/section_manager.cpp, src/file_system.cpp and
host/src/wnrealinit.cpp, resolves each handler to its definition line, counts
mentions in tests/*.cpp, and (when available) compares the registered names
against a wrealinspect ntdll stub/SSN dump.

The curated SERVICE_STATUS table is the only hand-maintained part. A registered
handler without an entry fails the run so a new service cannot silently enter
the ledger without a status, scope note and review.

Usage:
    python tools/nt_interface_ledger.py
    python tools/nt_interface_ledger.py --update-doc docs/research/nt-interface-ledger.md
    python tools/nt_interface_ledger.py --list-missing
    python tools/nt_interface_ledger.py --inventory path/to/ntdll-list.txt

The default inventory path can be overridden with --inventory or the
WINDROID_NTDLL_INVENTORY environment variable. If the file is absent the run
still succeeds and explicitly reports SSN coverage as unknown.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections import Counter, OrderedDict
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

TESTED = "implemented-for-tested-paths"
PARTIAL = "partial"
SYNTHETIC = "synthetic/research-only"
HOST_OVERLAY = "host-overlay"

DEFAULT_INVENTORY = Path(
    os.environ.get("WINDROID_NTDLL_INVENTORY", r"D:\windroid-iso-work\ntdll-list.txt")
)

DOC_BEGIN = "<!-- BEGIN GENERATED LEDGER -->"
DOC_END = "<!-- END GENERATED LEDGER -->"

# Core files in registration order. NtKernel registers its ten kernel-wide
# names first and then calls the three family register_handlers() functions;
# within the sync and file tables the duplicate NtClose entry is skipped by
# SyscallTable::register_handler because NtClose is already installed.
CORE_FILES = [
    ("kernel", "src/nt_kernel.cpp"),
    ("sync", "src/object_manager.cpp"),
    ("section", "src/section_manager.cpp"),
    ("file", "src/file_system.cpp"),
]
HOST_FILE = "host/src/wnrealinit.cpp"

FAMILY_TITLES = OrderedDict(
    [
        ("kernel", "Kernel-wide: memory, process, system information, ALPC"),
        ("sync", "Synchronization objects and waits"),
        ("section", "Sections and views"),
        ("file", "Files and directories"),
        ("host", "Host-layer extensions and overrides"),
    ]
)


@dataclass(frozen=True)
class Registration:
    name: str
    file: str
    line: int
    handler: str
    kind: str  # core-register | core-table | host-register | host-replace


@dataclass(frozen=True)
class Service:
    name: str
    family: str
    registrations: tuple[Registration, ...]
    host_overridden: bool


# ---------------------------------------------------------------------------
# Curated status and scope. Do not infer completeness from a service name:
# every claim below comes from the handler code and/or tests named in the
# ledger. Unit-test mention counts are reported separately by the scanner.
# ---------------------------------------------------------------------------
SERVICE_STATUS = {
    # ---- kernel-wide (src/nt_kernel.cpp) ---------------------------------
    "NtClose": (
        TESTED,
        "Core routes one handle kind per manager: sync objects, sections and files; "
        "host override first decrements/erases synthetic and pipe handles, then delegates. "
        "Invalid handles return STATUS_INVALID_HANDLE.",
    ),
    "NtTerminateProcess": (
        TESTED,
        "Current-process pseudo handles -1 and 0 only; records termination request and "
        "32-bit exit status. The Android/host side performs the actual exit.",
    ),
    "NtAllocateVirtualMemory": (
        TESTED,
        "AddressSpace bookkeeping (MEM_RESERVE/MEM_COMMIT, page/granularity rounding, "
        "lowest-gap placement); ZeroBits ignored; host backend mirrors ranges on dispatch. "
        "MEM_IMAGE/MEM_MAPPED section types are not produced here.",
    ),
    "NtAllocateVirtualMemoryEx": (
        PARTIAL,
        "Core handler is unit-tested for private reservations/commit, explicit bases and "
        "MEM_TOP_DOWN placement in the highest aligned gap below the address-space limit. "
        "Extended parameters are only count/pointer validated and never interpreted; "
        "otherwise delegates AddressSpace allocation.",
    ),
    "NtFreeVirtualMemory": (
        TESTED,
        "MEM_RELEASE (must be allocation base, size 0) and MEM_DECOMMIT bookkeeping; "
        "other free types rejected; host backend syncs.",
    ),
    "NtProtectVirtualMemory": (
        TESTED,
        "Private ranges go through AddressSpace::protect; ranges inside a section view are "
        "routed to SectionManager::protect_view (writecopy/image/NO_CHANGE rules tested: a "
        "SEC_NO_CHANGE view rejects a different protection with INVALID_PAGE_PROTECTION and "
        "accepts the current protection as a no-op).",
    ),
    "NtQueryVirtualMemory": (
        TESTED,
        "Classes 0 MemoryBasicInformation and 3 MemoryRegionInformation unit-tested; "
        "6 MemoryImageInformation and 0xE MemoryImageExtensionInformation (zero extension) "
        "implemented and exercised on device; any other class is INVALID_INFO_CLASS.",
    ),
    "NtQuerySystemInformation": (
        TESTED,
        "Classes 0/0x3E SYSTEM_BASIC_INFORMATION (physical-page fields are 0 placeholders, "
        "TimerResolution 156250, 1 CPU/affinity 1), 1 ProcessorInfo (ARM64, 1 max CPU), "
        "0x9D Manufacturing (zeros), 0x37 NumaProcessorMap (one node) are unit-tested; "
        "other classes return STATUS_NOT_IMPLEMENTED.",
    ),
    "NtQuerySystemInformationEx": (
        PARTIAL,
        "Class 0xE6 SystemSupportedPowerActions is unit-tested (4-byte zero terminator / "
        "BUFFER_TOO_SMALL). Class 0x6B SystemLogicalProcessorInformationEx synthesizes a "
        "single-processor layout for relationships 0..7 but has no unit test (topology was "
        "exercised only through local WN_TRACE_TOPOLOGY traces); other classes NOT_IMPLEMENTED.",
    ),
    "NtAlpcSetInformation": (
        SYNTHETIC,
        "Core handler, but accepts only class 2 (AlpcAssociateCompletionPortInformation) "
        "with a 16-byte buffer and returns SUCCESS without recording the port or dispatching "
        "completions. Only the acceptance path is unit-tested; rejections are NOT_IMPLEMENTED.",
    ),
    # ---- synchronization (src/object_manager.cpp) ------------------------
    "NtCreateEvent": (
        TESTED,
        "Manual/auto-reset events with initial state; unnamed objects (ObjectAttributes "
        "ignored), DesiredAccess not enforced; single guest thread.",
    ),
    "NtSetEvent": (
        TESTED,
        "Signals an event and writes the previous state; auto-reset consumption happens at wait.",
    ),
    "NtResetEvent": (
        TESTED,
        "Clears the signal and writes the previous state.",
    ),
    "NtPulseEvent": (
        TESTED,
        "Signals then resets and writes the previous state; waits are non-blocking polling.",
    ),
    "NtCreateMutant": (
        TESTED,
        "Single-thread owner (kSoleThreadId), initial-owner and recursive acquisition paths; "
        "unnamed, access not enforced.",
    ),
    "NtReleaseMutant": (
        TESTED,
        "Recursive release, ownership and handle errors covered by object-manager tests.",
    ),
    "NtCreateSemaphore": (
        TESTED,
        "Initial/maximum count validation and count limit covered; unnamed, access not enforced.",
    ),
    "NtReleaseSemaphore": (
        TESTED,
        "Previous-count output and maximum-limit violations covered.",
    ),
    "NtWaitForSingleObject": (
        TESTED,
        "Non-blocking only: signaled or recursively acquirable objects succeed immediately; "
        "zero timeout polls; a would-block wait with NULL/non-zero timeout returns "
        "STATUS_NOT_IMPLEMENTED. Alertable ignored (no APC model), no abandonment.",
    ),
    # ---- sections (src/section_manager.cpp) ------------------------------
    "NtCreateSection": (
        TESTED,
        "Pagefile, file-backed and image sections with host-memory backing (pages owned by "
        "SectionManager); SEC_RESERVE/SEC_LARGE_PAGES/SEC_WRITE_COMBINE and unknown bits "
        "NOT_SUPPORTED; SEC_NO_CHANGE is enforced on every view of the section (and SEC_IMAGE "
        "with SEC_NO_CHANGE is INVALID_PARAMETER); access masks not enforced.",
    ),
    "NtOpenSection": (
        TESTED,
        "Named sections only, case-insensitive; name lifetime tied to handle/view refcounts; "
        "missing names OBJECT_NAME_NOT_FOUND.",
    ),
    "NtMapViewOfSection": (
        TESTED,
        "MEM_COMMIT views only (MEM_RESERVE NOT_SUPPORTED); pagefile/file/image kinds; "
        "WRITECOPY private pages; SEC_NO_CHANGE as an AllocationType flag locks that view's "
        "protection; ZeroBits capped; 9th/10th arguments read from guest SP; host pages plus "
        "AddressSpace bookkeeping.",
    ),
    "NtUnmapViewOfSection": (
        TESTED,
        "Process handle ownership, lifecycle/refcount and error writeback paths covered; "
        "SEC_NO_CHANGE views still unmap (ordinary sections are not MiSecureVirtualMemory-"
        "secured), while NtFreeVirtualMemory keeps refusing view ranges.",
    ),
    # ---- files (src/file_system.cpp) -------------------------------------
    "NtCreateFile": (
        TESTED,
        "Core memory/host backends: UTF-16 object attributes, dispositions, sharing, access, "
        "IOSB written on all paths. EAs and FILE_DELETE_ON_CLOSE NOT_SUPPORTED; async not "
        "emulated. Host override intercepts \\device\\namedpipe\\ and \\device\\mailslot\\ "
        "names and returns synthetic handles; other names delegate to core.",
    ),
    "NtOpenFile": (
        TESTED,
        "Core open/disposition/sharing/root-relative paths unit-tested. Host override "
        "returns synthetic kind-24 handles for \\device\\namedpipe and \\device\\mailslot "
        "names; other names delegate to core.",
    ),
    "NtReadFile": (
        TESTED,
        "Synchronous inline completion only; ByteOffset/current-position/append rules, "
        "IOSB, snapshots and host backend covered. Event/APC arguments ignored; Key [9] "
        "not read.",
    ),
    "NtWriteFile": (
        TESTED,
        "Synchronous inline completion only; position/append/truncate, IOSB and host "
        "backend covered. Event/APC arguments ignored; Key [9] not read.",
    ),
    "NtQueryInformationFile": (
        TESTED,
        "Implements exactly FileBasicInformation, FileStandardInformation, FileInternalInformation, "
        "FileEaInformation, FileAccessInformation, FileNameInformation, FilePositionInformation, "
        "FileModeInformation, FileAlignmentInformation, FileAllInformation, FileEndOfFileInformation, "
        "FileNetworkOpenInformation and FileAttributeTagInformation; every other class returns "
        "STATUS_INVALID_INFO_CLASS (see include/windroid/file_system.hpp).",
    ),
    "NtQueryDirectoryFile": (
        TESTED,
        "Paging, patterns, restart scan, single-entry and stack arguments [8..10] covered; "
        "memory and host backends.",
    ),
    "NtQueryDirectoryFileEx": (
        TESTED,
        "QueryFlags (SL_RESTART_SCAN/SL_RETURN_SINGLE_ENTRY) and FileName [9] covered; "
        "paging/restart/error paths unit-tested.",
    ),
    # ---- host-only extensions (host/src/wnrealinit.cpp) ------------------
    "NtAdjustPrivilegesToken": (
        SYNTHETIC,
        "Requires a synthetic token handle (kind 25) and returns SUCCESS; no privilege "
        "state is stored or checked. Host-only, zero unit-test mentions.",
    ),
    "NtAlpcCreatePort": (
        SYNTHETIC,
        "Writes a synthetic handle kind 5 and returns SUCCESS; synchronous port with no "
        "message queue or ALPC dispatch. Paired with core NtAlpcSetInformation which only "
        "accepts the association request. Host-only, zero unit-test mentions.",
    ),
    "NtAreMappedFilesTheSame": (
        PARTIAL,
        "Host workaround: invalid views INVALID_ADDRESS; same address or same section "
        "handle+offset SUCCESS; distinct mapped views always return NOT_SAME_DEVICE "
        "(0xC00000D4) despite comparing the first 0x400 header bytes, because merging a "
        "file view into the KnownDll entry loops the loader work queue. Host-only, zero "
        "unit-test mentions.",
    ),
    "NtAssociateWaitCompletionPacket": (
        SYNTHETIC,
        "Checks synthetic packet kind 3 and port kind 1, then returns SUCCESS; no packet "
        "association is stored. Host-only, zero unit-test mentions.",
    ),
    "NtCancelWaitCompletionPacket": (
        SYNTHETIC,
        "Checks synthetic packet kind 3 and rejects flags other than bit 0, then returns "
        "SUCCESS; no wait is pending and nothing is cancelled. Host-only, zero unit-test mentions.",
    ),
    "NtContinue": (
        HOST_OVERLAY,
        "Runtime bridge: reads guest CONTEXT (x0..x30, SP, PC, CPSR), forces x18=TEB and "
        "installs it as the pending SIGSYS continuation; NULL/misaligned context rejected. "
        "No unit tests in the host-agnostic suite; exercised through real-run continuations "
        "(local trace logs show continuations=1).",
    ),
    "NtCreateDirectoryObject": (
        SYNTHETIC,
        "Writes a synthetic handle kind 20 and returns SUCCESS; no directory namespace or "
        "parent validation. Host-only, zero unit-test mentions.",
    ),
    "NtCreateIoCompletion": (
        SYNTHETIC,
        "Writes a synthetic handle kind 1 and returns SUCCESS; no completion queue. "
        "Host-only, zero unit-test mentions.",
    ),
    "NtCreateKey": (
        SYNTHETIC,
        "Validates output pointer and object attributes, writes a synthetic registry key "
        "kind 26 and Disposition=REG_CREATED_NEW_KEY; nothing is persisted and the name is "
        "not recorded in a hive. Host-only, zero unit-test mentions.",
    ),
    "NtCreateSymbolicLinkObject": (
        SYNTHETIC,
        "Writes a synthetic handle kind 21 and returns SUCCESS; link target is not stored. "
        "Host-only, zero unit-test mentions.",
    ),
    "NtCreateTimer2": (
        SYNTHETIC,
        "Writes a synthetic handle kind 4 and returns SUCCESS; no timer or signal state. "
        "Host-only, zero unit-test mentions.",
    ),
    "NtCreateUserProcess": (
        PARTIAL,
        "Fail-closed decode gate for the live 11-argument call: validates PS_CREATE_INFO, "
        "PS_ATTRIBUTE_LIST, ProcessParameters, UNICODE_STRING image path/command line, "
        "OBJECT_ATTRIBUTES and output writability. A valid call always returns "
        "STATUS_NOT_IMPLEMENTED and writes no guest memory; malformed input returns the "
        "documented invalid-address or invalid-parameter status. The portable decoder has "
        "dedicated unit tests; the host adapter is compiled for arm64 but not yet exercised "
        "on a device. No process or thread is created. Trace with WN_TRACE_CREATE_DECODE=1.",
    ),
    "NtCreateWaitCompletionPacket": (
        SYNTHETIC,
        "Writes a synthetic handle kind 3 and returns SUCCESS; no wait/callback object. "
        "Host-only, zero unit-test mentions.",
    ),
    "NtCreateWorkerFactory": (
        SYNTHETIC,
        "Writes a synthetic handle kind 2 and returns SUCCESS; no worker threads are "
        "created. Host-only, zero unit-test mentions.",
    ),
    "NtDeleteValueKey": (
        SYNTHETIC,
        "Accepts only synthetic registry handles and always returns OBJECT_NAME_NOT_FOUND "
        "(SAFEBOOT_OPTION was never stored). Host-only, zero unit-test mentions.",
    ),
    "NtDuplicateObject": (
        HOST_OVERLAY,
        "Same-process (-1/-1) only: sections delegate to SectionManager::duplicate_handle; "
        "synthetic handles and file handles are aliased with refcounts, honoring "
        "DUPLICATE_CLOSE_SOURCE; other handles INVALID_HANDLE. Cross-process unsupported. "
        "Host-only, zero unit-test mentions.",
    ),
    "NtEnumerateValueKey": (
        SYNTHETIC,
        "Accepts only synthetic registry handles and always returns STATUS_NO_MORE_ENTRIES "
        "(empty namespace). Host-only, zero unit-test mentions.",
    ),
    "NtInitializeNlsFiles": (
        SYNTHETIC,
        "Returns the host-preloaded NLS mapping base and size; NOT_IMPLEMENTED when the "
        "host has not mapped NLS data. Host-only, zero unit-test mentions.",
    ),
    "NtInitializeRegistry": (
        SYNTHETIC,
        "Ignores all arguments and returns SUCCESS; no registry hive is initialized or "
        "loaded. Host-only, zero unit-test mentions.",
    ),
    "NtOpenDirectoryObject": (
        SYNTHETIC,
        "Returns fixed handle 0x7F00D100 for \\knowndlls and a synthetic kind-20 handle for "
        "any other name; no directory object model. Host-only, zero unit-test mentions.",
    ),
    "NtOpenKey": (
        SYNTHETIC,
        "Fixed synthetic registry namespace only: Session Manager (kind 7), Environment "
        "(6), MemoryManagement (8), DosDevices (9), KnownDlls (10), Processor0 (27, under "
        "\\hardware\\description\\system\\centralprocessor\\0), and relative 'subsystems' (28); "
        "everything else OBJECT_NAME_NOT_FOUND; no hive. Host-only, zero unit-test mentions.",
    ),
    "NtOpenProcessToken": (
        SYNTHETIC,
        "Requires an output pointer and writes a fixed synthetic token handle kind 25; no "
        "token object or security context. Host-only, zero unit-test mentions.",
    ),
    "NtOpenSymbolicLinkObject": (
        SYNTHETIC,
        "Requires an output pointer and writes fixed handle 0x7F00D200; no symbolic-link "
        "object. Host-only, zero unit-test mentions.",
    ),
    "NtQueryAttributesFile": (
        HOST_OVERLAY,
        "Resolves the object name through the host backend (UTF-16 to UTF-8, NT path "
        "normalization) and returns FILE_BASIC_INFORMATION from real host metadata; absent "
        "paths OBJECT_NAME_NOT_FOUND. Host-only, zero unit-test mentions.",
    ),
    "NtQueryInformationProcess": (
        SYNTHETIC,
        "Fixed answers for classes 0x24 ProcessCookie (0x5A3C96E1), 0 ProcessBasicInformation "
        "(fixed PEB pointer, pid 0x1000, parent 4, affinity 1) and 0xC DefaultHardErrorMode "
        "(0); other classes NOT_IMPLEMENTED. WN_BYPASS_SMSS_INIT additionally accepts "
        "process handle 0 as a diagnostic bypass. Host-only, zero unit-test mentions.",
    ),
    "NtQuerySymbolicLinkObject": (
        SYNTHETIC,
        "Only fixed handle 0x7F00D200: implements the UNICODE_STRING length protocol for the "
        "fixed target \\SystemRoot\\System32 (BUFFER_TOO_SMALL when short); no general link. "
        "Host-only, zero unit-test mentions.",
    ),
    "NtQueryValueKey": (
        SYNTHETIC,
        "Only Processor0 synthesizes REG_SZ values (Identifier 'ARMv8 (64-bit) Family 8 Model "
        "0 Stepping 0', VendorIdentifier 'ARM', ProcessorNameString 'WinDroid Virtual ARM64 "
        "Processor'); class 2 only, other classes INVALID_INFO_CLASS, all other keys/values "
        "OBJECT_NAME_NOT_FOUND. Host-only, zero unit-test mentions.",
    ),
    "NtQueryVolumeInformationFile": (
        SYNTHETIC,
        "Fixed volume information: class 1 (label WinDroid), 4 (disk device type 7, "
        "characteristics 0x00020020), 5 (NTFS, mask 0x03E72EFF, max component 255); writes "
        "the 16-byte IOSB on success and error; other classes NOT_IMPLEMENTED. Host-only, "
        "zero unit-test mentions.",
    ),
    "NtReleaseWorkerFactoryWorker": (
        SYNTHETIC,
        "Validates a synthetic worker-factory handle (kind 2) and returns SUCCESS; no "
        "worker threads exist. Host-only, zero unit-test mentions.",
    ),
    "NtSetInformationProcess": (
        SYNTHETIC,
        "Accepts class 0x23 ProcessTlsInformation (buffer non-NULL, length >= 0x10) and "
        "class 0xC as no-op SUCCESS; no TLS or hard-error state is modeled. Other classes "
        "NOT_IMPLEMENTED. Host-only, zero unit-test mentions.",
    ),
    "NtSetInformationWorkerFactory": (
        SYNTHETIC,
        "Validates synthetic worker-factory handle kind 2 and returns SUCCESS; thread-pool "
        "configuration is not applied. Host-only, zero unit-test mentions.",
    ),
    "NtSetSecurityObject": (
        SYNTHETIC,
        "Accepts any synthetic handle and returns SUCCESS without reading or storing a "
        "security descriptor; no ACL enforcement anywhere. Host-only, zero unit-test mentions.",
    ),
    "NtSetValueKey": (
        SYNTHETIC,
        "Validates synthetic registry key, name, type and data pointers and returns SUCCESS "
        "without storing the value ('no hive persistence'); WN_TRACE_REGISTRY logs it. "
        "Host-only, zero unit-test mentions.",
    ),
    "NtShutdownWorkerFactory": (
        SYNTHETIC,
        "Validates synthetic worker-factory handle kind 2 and returns SUCCESS; nothing is "
        "shut down. Host-only, zero unit-test mentions.",
    ),
    "NtWaitForMultipleObjects": (
        HOST_OVERLAY,
        "Only count==1 delegates to the registered NtWaitForSingleObject (timeout in x3, "
        "alertable in x4); count>1 returns NOT_IMPLEMENTED. A handle of 0 under "
        "WN_BYPASS_SMSS_INIT takes a diagnostic SUCCESS shortcut. Host-only, zero unit-test "
        "mentions.",
    ),
}


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------
def repo_path(rel: str | Path) -> Path:
    return ROOT / rel


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


REGISTER_RE = re.compile(
    r'register_handler\(\s*"([^"]+)"\s*,\s*&?([A-Za-z_][\w:]*)\s*\)'
)
REPLACE_RE = re.compile(
    r'replace_handler\(\s*"([^"]+)"\s*,\s*&?([A-Za-z_][\w:]*)\s*\)'
)
TABLE_RE = re.compile(r'\{\s*"(Nt[A-Za-z0-9_]+)"\s*,\s*&([A-Za-z_][\w:]*)\s*\}')


def scan_registrations() -> tuple[list[Service], list[Registration], list[Registration]]:
    """Return (effective services, skipped duplicate registrations, all raw registrations)."""
    raw: list[Registration] = []
    for _family, rel in CORE_FILES:
        text = read_text(repo_path(rel))
        for m in REGISTER_RE.finditer(text):
            raw.append(Registration(m.group(1), rel, line_of(text, m.start()), m.group(2), "core-register"))
        for m in TABLE_RE.finditer(text):
            raw.append(Registration(m.group(1), rel, line_of(text, m.start()), m.group(2), "core-table"))

    host_text = read_text(repo_path(HOST_FILE))
    for m in REGISTER_RE.finditer(host_text):
        raw.append(Registration(m.group(1), HOST_FILE, line_of(host_text, m.start()), m.group(2), "host-register"))
    for m in REPLACE_RE.finditer(host_text):
        raw.append(Registration(m.group(1), HOST_FILE, line_of(host_text, m.start()), m.group(2), "host-replace"))

    effective: dict[str, list[Registration]] = OrderedDict()
    skipped: list[Registration] = []
    # Raw order is core files in registration order then host. A duplicate plain
    # registration (the two NtClose table entries, and the host's call to
    # kernel.file_services().register_handlers()) is skipped by SyscallTable.
    host_family_marker = "kernel.file_services().register_handlers"
    for reg in raw:
        prior = effective.get(reg.name, [])
        if reg.kind in ("core-register", "core-table", "host-register"):
            if any(p.kind in ("core-register", "core-table", "host-register") for p in prior):
                skipped.append(reg)
                continue
        effective.setdefault(reg.name, []).append(reg)
    if host_family_marker not in host_text:
        print(
            "warning: expected kernel.file_services().register_handlers call not found in " + HOST_FILE,
            file=sys.stderr,
        )

    core_file_to_family = {rel: family for family, rel in CORE_FILES}
    services: list[Service] = []
    for name, regs in effective.items():
        core_regs = [r for r in regs if r.kind in ("core-register", "core-table")]
        host_replace = any(r.kind == "host-replace" for r in regs)
        family = core_file_to_family[core_regs[0].file] if core_regs else "host"
        services.append(Service(name, family, tuple(regs), host_replace))
    services.sort(key=lambda s: (list(FAMILY_TITLES).index(s.family), s.name))
    return services, skipped, raw


def find_definition(symbol: str, hint_rel: str) -> tuple[str, int] | None:
    """Find the column-0 definition line of a handler symbol."""
    candidates: list[Path] = []
    hint = repo_path(hint_rel)
    candidates.append(hint)
    if "::" in symbol:
        for p in sorted((ROOT / "src").glob("*.cpp")):
            if p != hint:
                candidates.append(p)
        for p in sorted((ROOT / "include" / "windroid").glob("*.hpp")):
            candidates.append(p)
    needle = symbol + "("
    for path in candidates:
        if not path.is_file():
            continue
        for lineno, line in enumerate(read_text(path).splitlines(), 1):
            if not line or line[0].isspace():
                continue
            if needle not in line:
                continue
            stripped = line.rstrip()
            if stripped.endswith(";"):
                continue
            idx = line.find(needle)
            prefix = line[:idx].rstrip()
            if prefix.endswith(("=", "&", ",", "(", "return", "->", ":")):
                continue
            if not prefix:
                # e.g. a macro invocation or a call at column 0; handlers here
                # always have a return type before the name.
                continue
            return str(path.relative_to(ROOT)).replace("\\", "/"), lineno
    return None


def count_tests(services: list[Service]) -> tuple[dict[str, int], int]:
    test_files = sorted((ROOT / "tests").glob("test_*.cpp"))
    texts = {p.name: read_text(p) for p in test_files}
    counts: dict[str, int] = {}
    for svc in services:
        total = 0
        for text in texts.values():
            total += len(re.findall(r"(?<![A-Za-z0-9_])" + re.escape(svc.name) + r"(?![A-Za-z0-9_])", text))
        counts[svc.name] = total
    return counts, len(test_files)


def count_wd_tests() -> tuple[int, int]:
    """Return (WD_TEST definitions, number of test_*.cpp files containing any)."""
    total = 0
    files_with_tests = 0
    for p in sorted((ROOT / "tests").glob("test_*.cpp")):
        n = len(re.findall(r"\bWD_TEST\s*\(", read_text(p)))
        total += n
        files_with_tests += 1 if n else 0
    return total, files_with_tests


# ---------------------------------------------------------------------------
# Real ntdll inventory (wrealinspect dump; UTF-16 LE with BOM, or UTF-8)
# ---------------------------------------------------------------------------
STUB_RE = re.compile(
    r"^stub\s+(\S+)\s+ordinal=(\d+)\s+rva=(0x[0-9a-fA-F]+)\s+ssn=(0x[0-9a-fA-F]+)"
)


def load_inventory(path: Path | None) -> dict | None:
    if path is None or not path.is_file():
        return None
    raw = path.read_bytes()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = raw.decode("utf-16", errors="replace")
    else:
        text = raw.decode("utf-8-sig", errors="replace")
    stubs: dict[str, tuple[int, int, int]] = {}
    for m in re.finditer(STUB_RE.pattern, text, re.M):
        stubs[m.group(1)] = (
            int(m.group(2)),
            int(m.group(3), 16),
            int(m.group(4), 16),
        )
    header = {}
    for key in ("named_exports", "service_stubs", "unique_ssn", "ssn_range", "forwarders", "non_stubs"):
        m = re.search(rf"\b{key}=(\S+)", text)
        if m:
            header[key] = m.group(1)
    nt_names = sorted(n for n in stubs if n.startswith("Nt"))
    return {
        "path": str(path),
        "stubs": stubs,
        "nt_names": nt_names,
        "header": header,
    }


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------
def md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def rel_reg(reg: Registration) -> str:
    return f"{reg.file}:{reg.line}"


def status_counts(services: list[Service]) -> Counter:
    return Counter(SERVICE_STATUS[s.name][0] for s in services)


def render_block(
    services: list[Service],
    skipped: list[Registration],
    test_counts: dict[str, int],
    test_files: int,
    inventory: dict | None,
    list_missing: bool = False,
) -> str:
    total = len(services)
    builtin = sum(1 for s in services if any(r.kind in ("core-register", "core-table") for r in s.registrations))
    host_added = sum(1 for s in services if any(r.kind == "host-register" for r in s.registrations))
    overridden = sum(1 for s in services if s.host_overridden)
    core_only = builtin - overridden
    host_only = total - builtin
    counts = status_counts(services)
    wd_total, wd_files = count_wd_tests()

    lines: list[str] = []
    lines.append("_Generated by `python tools/nt_interface_ledger.py`; do not edit this block by hand._")
    lines.append("")
    lines.append(
        f"**Static totals:** {total} distinct registered service names = {builtin} builtin core names "
        f"({core_only} core-only + {overridden} overridden by the host) + {host_added} host-only names. "
        f"Status: "
        + ", ".join(f"{counts.get(k, 0)} {k}" for k in (TESTED, PARTIAL, SYNTHETIC, HOST_OVERLAY))
        + "."
    )
    lines.append("")
    lines.append(
        f"**Static tests:** {wd_total} `WD_TEST` definitions across {wd_files} `tests/test_*.cpp` files "
        f"({test_files} `test_*.cpp` files scanned). "
        "Last executed run is recorded in the narrative above, not by this generator."
    )
    lines.append("")
    if inventory is not None:
        stubs = inventory["stubs"]
        nt_names = inventory["nt_names"]
        covered = [s.name for s in services if s.name in stubs]
        absent = [s.name for s in services if s.name not in stubs]
        missing = [n for n in nt_names if n not in {s.name for s in services}]
        pct = (100.0 * len(covered) / len(nt_names)) if nt_names else 0.0
        hdr = inventory["header"]
        lines.append(
            f"**SSN inventory ({Path(inventory['path']).name}):** sample `ntdll.dll` has "
            f"{hdr.get('service_stubs', '?')} service stubs ({hdr.get('unique_ssn', '?')} unique SSN, "
            f"range {hdr.get('ssn_range', '?')}), of which {len(nt_names)} are `Nt*` names. "
            f"Registered names found in the inventory: **{len(covered)}/{len(nt_names)} = {pct:.1f}%**; "
            f"{len(missing)} `Nt*` stubs are not registered; {len(absent)} registered names are absent "
            "from the inventory. Inventory is build-specific and sampled; it is not a compatibility guarantee."
        )
        if list_missing:
            lines.append("")
            lines.append("Unregistered `Nt*` stubs in the sample inventory: " + ", ".join(f"`{n}`" for n in missing))
    else:
        lines.append(
            "**SSN inventory: UNKNOWN.** No inventory file was found at the configured path "
            "(`--inventory` / `WINDROID_NTDLL_INVENTORY`); SSN coverage is not stated. "
            "The SSN column shows `?`."
        )
    lines.append("")
    lines.append(
        "`Tests*` is the number of textual mentions of the exact service name across `tests/test_*.cpp`; "
        "it is a locator, not a coverage percentage. `SSN**` values are from the single user-supplied "
        "Windows 11 ARM64 build 26300.9457 sample; handlers must never hardcode them."
    )
    lines.append("")
    lines.append("Status legend: `implemented-for-tested-paths` = core handler whose stated paths are "
                 "exercised by in-repo unit tests; `partial` = implemented subset or host workaround with "
                 "significant untested/unsupported paths; `host-overlay` = host-layer routing/runtime/backend "
                 "handler with no in-repo unit tests; `synthetic/research-only` = fixed handles, fixed data, "
                 "no-op success or satisfied-without-state, for research bring-up only.")

    for family, title in FAMILY_TITLES.items():
        members = [s for s in services if s.family == family]
        if not members:
            continue
        lines.append("")
        lines.append(f"### {title} ({len(members)})")
        lines.append("")
        lines.append(
            "| Service | Layer | Registered at | Handler | Implementation | Tests* | SSN** | Status | Scope / evidence |"
        )
        lines.append("|---|---|---|---|---|---:|---|---|---|")
        for svc in members:
            regs = list(svc.registrations)
            if any(r.kind in ("core-register", "core-table") for r in regs):
                layer = "core + host override" if svc.host_overridden else "core"
            else:
                layer = "host extension"
            reg_cell = "<br>".join(f"`{rel_reg(r)}`" for r in regs)
            handlers = []
            impls = []
            for r in regs:
                handlers.append(f"`{r.handler}`")
                found = find_definition(r.handler, r.file)
                impls.append(f"`{found[0]}:{found[1]}`" if found else "`?`")
            status, note = SERVICE_STATUS[svc.name]
            ssn = "?"
            if inventory is not None and svc.name in inventory["stubs"]:
                ssn = f"0x{inventory['stubs'][svc.name][2]:x}"
            tests = str(test_counts.get(svc.name, 0))
            lines.append(
                "| "
                + " | ".join(
                    [
                        f"`{svc.name}`",
                        layer,
                        reg_cell,
                        "<br>".join(handlers),
                        "<br>".join(impls),
                        tests,
                        ssn,
                        status,
                        md(note),
                    ]
                )
                + " |"
            )

    if skipped:
        lines.append("")
        lines.append("Duplicate `NtClose` table entries skipped because the name is already registered: "
                     + ", ".join(f"`{rel_reg(r)}` (`{r.handler}`)" for r in skipped)
                     + ". The host also calls `kernel.file_services().register_handlers`, whose names are all "
                     "already present and therefore skipped.")

    return "\n".join(lines)


def build_document_block(*args, **kwargs) -> str:
    return DOC_BEGIN + "\n" + render_block(*args, **kwargs) + "\n" + DOC_END


def main() -> int:
    parser = argparse.ArgumentParser(description="WinDroid NT interface ledger generator")
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY,
                        help=f"wrealinspect ntdll dump (default: {DEFAULT_INVENTORY})")
    parser.add_argument("--no-inventory", action="store_true", help="ignore any ntdll inventory")
    parser.add_argument("--update-doc", type=Path, default=None,
                        help="rewrite the generated block inside this Markdown file")
    parser.add_argument("--list-missing", action="store_true",
                        help="also print the Nt* stubs from the inventory that are not registered")
    args = parser.parse_args()

    services, skipped, raw = scan_registrations()
    if not services:
        print("error: no NT service registrations found; run from a WinDroid checkout", file=sys.stderr)
        return 2

    missing_status = [s.name for s in services if s.name not in SERVICE_STATUS]
    if missing_status:
        print(
            "error: registered services have no curated status/scope entry in SERVICE_STATUS: "
            + ", ".join(missing_status),
            file=sys.stderr,
        )
        return 2
    stale_status = sorted(set(SERVICE_STATUS) - {s.name for s in services})
    if stale_status:
        print("warning: SERVICE_STATUS has entries that are not registered: " + ", ".join(stale_status),
              file=sys.stderr)

    test_counts, test_files = count_tests(services)
    inventory = None if args.no_inventory else load_inventory(args.inventory)
    if inventory is None and not args.no_inventory:
        print(f"note: ntdll inventory not found at {args.inventory}; SSN coverage is unknown",
              file=sys.stderr)

    # Every registered handler must resolve to a definition; otherwise the
    # location columns would silently degrade to '?'.
    unresolved = []
    for svc in services:
        for r in svc.registrations:
            if find_definition(r.handler, r.file) is None:
                unresolved.append(f"{svc.name}:{r.handler}")
    if unresolved:
        print("error: could not resolve handler definitions: " + ", ".join(unresolved), file=sys.stderr)
        return 2

    block = build_document_block(services, skipped, test_counts, test_files, inventory, args.list_missing)

    if args.update_doc is not None:
        doc_path = args.update_doc
        if not doc_path.is_absolute():
            doc_path = ROOT / doc_path
        if not doc_path.is_file():
            print(f"error: document not found: {doc_path}", file=sys.stderr)
            return 2
        doc = doc_path.read_text(encoding="utf-8")
        pattern = re.compile(re.escape(DOC_BEGIN) + r".*?" + re.escape(DOC_END), re.S)
        if not pattern.search(doc):
            print(f"error: markers {DOC_BEGIN} / {DOC_END} not found in {doc_path}", file=sys.stderr)
            return 2
        updated = pattern.sub(lambda _m: block, doc, count=1)
        doc_path.write_text(updated, encoding="utf-8", newline="\n")
        print(f"updated {doc_path.relative_to(ROOT) if doc_path.is_relative_to(ROOT) else doc_path}: "
              f"{len(services)} services, {sum(1 for _ in services)} rows")
        return 0

    # Default: print the generated Markdown (without the HTML doc markers).
    body = block[len(DOC_BEGIN): -len(DOC_END)].strip("\n")
    print(body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
