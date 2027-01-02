# NT interface ledger (WinDroid)

**Snapshot:** branch `bringup/smss-real-image` at `4c79bcd`; generated 2027-01-02 from the
working tree (existing sources read-only). **Owner:** integration / API surface.
**Companion generator:** [`tools/nt_interface_ledger.py`](../../tools/nt_interface_ledger.py).

This ledger answers three questions for parallel work on the smss bring-up:

1. **Which NT services are registered today, and where is each handler implemented?**
2. **What evidence supports each one?** Status labels are attached only where handler code
   and/or in-repo tests support them; they are never inferred from the service name.
3. **What is still unimplemented?** The sample ntdll inventory and its gaps are listed
   explicitly, so "works for smss" is not mistaken for "NT compatible".

It replaces stale counts in older notes: `docs/architecture.md` (29 built-ins),
`docs/evidence/README.md` (v0.6.0: 29 core / 40 bound) and `docs/roadmap.md`
(154 tests). Those describe earlier snapshots; the current tree registers **30 built-in
core names and 64 distinct names in total**, and the existing test binary reports **166
tests**.

> **Read this before trusting a status cell.** `Tests*` is a count of textual mentions of
> the exact service name under `tests/test_*.cpp`; it is a locator, not a coverage metric.
> A non-zero count does not prove each branch is tested, and zero does not prove the
> handler never runs (host handlers are exercised only by real smss runs). The generated
> block is deterministic for this commit; re-running the generator after handler changes
> is part of the change, and a new registration without a `SERVICE_STATUS` entry makes
> the generator fail.

## 1. Method and evidence

- **Registrations.** Static scan of the five files that register handlers:
  - `src/nt_kernel.cpp` — `register_builtin_handlers()` (ten kernel-wide names) then calls
    the sync, section and file family `register_handlers()`.
  - `src/object_manager.cpp` — `SyncServices::register_handlers()` (nine new names; the
    table's `NtClose` entry is skipped because core already registered it; the table
    asserts the duplicate/skip behaviour in tests).
  - `src/section_manager.cpp` — `SectionServices::register_handlers()` (four names).
  - `src/file_system.cpp` — `NtFileServices::register_handlers()` (seven new names; its
    `NtClose` trampoline is likewise skipped as already registered).
  - `host/src/wnrealinit.cpp` — host overrides via `replace_handler` (`NtClose`,
    `NtCreateFile`, `NtOpenFile`) and host-only additions via `register_handler` (34
    names). The host's call to `kernel.file_services().register_handlers()` adds nothing,
    because all seven file names are already installed.
- **Handler locations.** Each handler symbol is resolved to its column-0 definition line;
  the generator fails if any registration cannot be resolved (rather than printing `?`).
  Three services have both a core and a host implementation: `NtClose`, `NtCreateFile`,
  `NtOpenFile`.
- **Status curation.** The 64-row `SERVICE_STATUS` table in the generator holds the status
  and scope note for each service. Notes were written from the handler code and the test
  names; update them only with code/test evidence in the same change.
- **Tests.** `build/Release/windroid_core_tests.exe` was run on the snapshot machine:
  **166 tests, 166 passed, 0 failed, 0 check failures (exit 0)**. Per-file `WD_TEST` counts:
  address_space 11, api_set 6, arm64 3, files 29, gate_stub 7, nt_kernel 18,
  object_manager 18, pe 5, pe_loader 7, real_loader 10, sections 33, service_stub_scan 3,
  svc_trap 6, syscall_table 5, trap_frame 5 — total 166 across 15 test files
  (`tests/test_main.cpp` is the runner and has no `WD_TEST`).
- **Host coverage gap.** The test binary links only the host-agnostic core library; there
  are **no unit tests for handlers defined in `host/src/wnrealinit.cpp`** (every host-only
  row shows 0 mentions). Host handler evidence is therefore local bring-up traces under
  `D:\windroid-iso-work\smss-*.txt`, which are **not committed** to the repository and
  were not independently re-run for this ledger. Treat those claims as bring-up
  observations, not regression coverage. `docs/evidence/` currently contains only the
  v0.6.0 cmd/app bring-up evidence.
- **Research-only switches.** `WN_BYPASS_SMSS_INIT` (diagnostic shortcuts in
  `NtQueryInformationProcess` for process handle 0 and in `NtWaitForMultipleObjects` for a
  zero handle; also the smss wait bypass in `wnrealinit.cpp`), and `WN_SYNC_TP`
  (thread-pool `TpPostWork`/`TpWaitForWork` redirection) are bring-up diagnostics, not NT
  services. They are noted in the affected rows; `WN_TRACE_*` variables only log.

### How dispatch behaves for anything not in the table

`src/svc_trap.cpp` resolves the SVC number by name; when no handler is bound, x0 is set
to `STATUS_NOT_IMPLEMENTED` (`0xC0000002`) and a trace record is emitted with
`bound=false`. A bound handler that returns `STATUS_NOT_IMPLEMENTED` is traced with
`implemented=false` (`src/svc_trap.cpp:22-30,36-51`). So an unlisted service is not
silently ignored: it fails explicitly and is observable in the trace. `NtKernel::dispatch`
(`src/nt_kernel.cpp:135-164`) then syncs the host memory backend only when the handler
returned success; a backend sync failure turns success into `STATUS_NO_MEMORY`.

## 2. Generated service ledger

Everything between the markers below is produced by `python tools/nt_interface_ledger.py
--update-doc docs/research/nt-interface-ledger.md`. Do not hand-edit that block.

<!-- BEGIN GENERATED LEDGER -->
_Generated by `python tools/nt_interface_ledger.py`; do not edit this block by hand._

**Static totals:** 65 distinct registered service names = 30 builtin core names (27 core-only + 3 overridden by the host) + 35 host-only names. Status: 27 implemented-for-tested-paths, 4 partial, 30 synthetic/research-only, 4 host-overlay.

**Static tests:** 219 `WD_TEST` definitions across 20 `tests/test_*.cpp` files (21 `test_*.cpp` files scanned). Last executed run is recorded in the narrative above, not by this generator.

**SSN inventory (ntdll-list.txt):** sample `ntdll.dll` has 979 service stubs (489 unique SSN, range 0x0..0x1e8), of which 489 are `Nt*` names. Registered names found in the inventory: **65/489 = 13.3%**; 424 `Nt*` stubs are not registered; 0 registered names are absent from the inventory. Inventory is build-specific and sampled; it is not a compatibility guarantee.

`Tests*` is the number of textual mentions of the exact service name across `tests/test_*.cpp`; it is a locator, not a coverage percentage. `SSN**` values are from the single user-supplied Windows 11 ARM64 build 26300.9457 sample; handlers must never hardcode them.

Status legend: `implemented-for-tested-paths` = core handler whose stated paths are exercised by in-repo unit tests; `partial` = implemented subset or host workaround with significant untested/unsupported paths; `host-overlay` = host-layer routing/runtime/backend handler with no in-repo unit tests; `synthetic/research-only` = fixed handles, fixed data, no-op success or satisfied-without-state, for research bring-up only.

### Kernel-wide: memory, process, system information, ALPC (10)

| Service | Layer | Registered at | Handler | Implementation | Tests* | SSN** | Status | Scope / evidence |
|---|---|---|---|---|---:|---|---|---|
| `NtAllocateVirtualMemory` | core | `src/nt_kernel.cpp:115` | `NtKernel::handle_allocate_virtual_memory` | `src/nt_kernel.cpp:220` | 8 | 0x18 | implemented-for-tested-paths | AddressSpace bookkeeping (MEM_RESERVE/MEM_COMMIT, page/granularity rounding, lowest-gap placement); ZeroBits ignored; host backend mirrors ranges on dispatch. MEM_IMAGE/MEM_MAPPED section types are not produced here. |
| `NtAllocateVirtualMemoryEx` | core | `src/nt_kernel.cpp:117` | `NtKernel::handle_allocate_virtual_memory_ex` | `src/nt_kernel.cpp:261` | 1 | 0x78 | partial | Core handler is unit-tested for private reservations/commit, explicit bases and MEM_TOP_DOWN placement in the highest aligned gap below the address-space limit. Extended parameters are only count/pointer validated and never interpreted; otherwise delegates AddressSpace allocation. |
| `NtAlpcSetInformation` | core | `src/nt_kernel.cpp:128` | `NtKernel::handle_alpc_set_information` | `src/nt_kernel.cpp:782` | 1 | 0x8f | synthetic/research-only | Core handler, but accepts only class 2 (AlpcAssociateCompletionPortInformation) with a 16-byte buffer and returns SUCCESS without recording the port or dispatching completions. Only the acceptance path is unit-tested; rejections are NOT_IMPLEMENTED. |
| `NtClose` | core + host override | `src/nt_kernel.cpp:113`<br>`host/src/wnrealinit.cpp:2532` | `NtKernel::handle_close`<br>`handle_close_file` | `src/nt_kernel.cpp:176`<br>`host/src/wnrealinit.cpp:812` | 31 | 0xf | implemented-for-tested-paths | Core routes one handle kind per manager: sync objects, sections and files; host override first decrements/erases synthetic and pipe handles, then delegates. Invalid handles return STATUS_INVALID_HANDLE. |
| `NtFreeVirtualMemory` | core | `src/nt_kernel.cpp:119` | `NtKernel::handle_free_virtual_memory` | `src/nt_kernel.cpp:309` | 6 | 0x1e | implemented-for-tested-paths | MEM_RELEASE (must be allocation base, size 0) and MEM_DECOMMIT bookkeeping; other free types rejected; host backend syncs. |
| `NtProtectVirtualMemory` | core | `src/nt_kernel.cpp:120` | `NtKernel::handle_protect_virtual_memory` | `src/nt_kernel.cpp:339` | 10 | 0x50 | implemented-for-tested-paths | Private ranges go through AddressSpace::protect; ranges inside a section view are routed to SectionManager::protect_view (writecopy/image/NO_CHANGE rules tested: a SEC_NO_CHANGE view rejects a different protection with INVALID_PAGE_PROTECTION and accepts the current protection as a no-op). |
| `NtQuerySystemInformation` | core | `src/nt_kernel.cpp:124` | `NtKernel::handle_query_system_information` | `src/nt_kernel.cpp:543` | 9 | 0x36 | implemented-for-tested-paths | Classes 0/0x3E SYSTEM_BASIC_INFORMATION (physical-page fields are 0 placeholders, TimerResolution 156250, 1 CPU/affinity 1), 1 ProcessorInfo (ARM64, 1 max CPU), 0x9D Manufacturing (zeros), 0x37 NumaProcessorMap (one node) are unit-tested; other classes return STATUS_NOT_IMPLEMENTED. |
| `NtQuerySystemInformationEx` | core | `src/nt_kernel.cpp:126` | `NtKernel::handle_query_system_information_ex` | `src/nt_kernel.cpp:676` | 2 | 0x16e | partial | Class 0xE6 SystemSupportedPowerActions is unit-tested (4-byte zero terminator / BUFFER_TOO_SMALL). Class 0x6B SystemLogicalProcessorInformationEx synthesizes a single-processor layout for relationships 0..7 but has no unit test (topology was exercised only through local WN_TRACE_TOPOLOGY traces); other classes NOT_IMPLEMENTED. |
| `NtQueryVirtualMemory` | core | `src/nt_kernel.cpp:122` | `NtKernel::handle_query_virtual_memory` | `src/nt_kernel.cpp:377` | 5 | 0x23 | implemented-for-tested-paths | Classes 0 MemoryBasicInformation and 3 MemoryRegionInformation unit-tested; 6 MemoryImageInformation and 0xE MemoryImageExtensionInformation (zero extension) implemented and exercised on device; any other class is INVALID_INFO_CLASS. |
| `NtTerminateProcess` | core | `src/nt_kernel.cpp:114` | `NtKernel::handle_terminate_process` | `src/nt_kernel.cpp:204` | 10 | 0x2c | implemented-for-tested-paths | Current-process pseudo handles -1 and 0 only; records termination request and 32-bit exit status. The Android/host side performs the actual exit. |

### Synchronization objects and waits (9)

| Service | Layer | Registered at | Handler | Implementation | Tests* | SSN** | Status | Scope / evidence |
|---|---|---|---|---|---:|---|---|---|
| `NtCreateEvent` | core | `src/object_manager.cpp:420` | `SyncServices::nt_create_event` | `src/object_manager.cpp:452` | 18 | 0x48 | implemented-for-tested-paths | Manual/auto-reset events with initial state; unnamed objects (ObjectAttributes ignored), DesiredAccess not enforced; single guest thread. |
| `NtCreateMutant` | core | `src/object_manager.cpp:424` | `SyncServices::nt_create_mutant` | `src/object_manager.cpp:528` | 7 | 0xba | implemented-for-tested-paths | Single-thread owner (kSoleThreadId), initial-owner and recursive acquisition paths; unnamed, access not enforced. |
| `NtCreateSemaphore` | core | `src/object_manager.cpp:426` | `SyncServices::nt_create_semaphore` | `src/object_manager.cpp:568` | 8 | 0xc7 | implemented-for-tested-paths | Initial/maximum count validation and count limit covered; unnamed, access not enforced. |
| `NtPulseEvent` | core | `src/object_manager.cpp:423` | `SyncServices::nt_pulse_event` | `src/object_manager.cpp:511` | 11 | 0x148 | implemented-for-tested-paths | Signals then resets and writes the previous state; waits are non-blocking polling. |
| `NtReleaseMutant` | core | `src/object_manager.cpp:425` | `SyncServices::nt_release_mutant` | `src/object_manager.cpp:547` | 13 | 0x20 | implemented-for-tested-paths | Recursive release, ownership and handle errors covered by object-manager tests. |
| `NtReleaseSemaphore` | core | `src/object_manager.cpp:427` | `SyncServices::nt_release_semaphore` | `src/object_manager.cpp:591` | 11 | 0xa | implemented-for-tested-paths | Previous-count output and maximum-limit violations covered. |
| `NtResetEvent` | core | `src/object_manager.cpp:422` | `SyncServices::nt_reset_event` | `src/object_manager.cpp:494` | 11 | 0x187 | implemented-for-tested-paths | Clears the signal and writes the previous state. |
| `NtSetEvent` | core | `src/object_manager.cpp:421` | `SyncServices::nt_set_event` | `src/object_manager.cpp:477` | 23 | 0xe | implemented-for-tested-paths | Signals an event and writes the previous state; auto-reset consumption happens at wait. |
| `NtWaitForSingleObject` | core | `src/object_manager.cpp:428` | `SyncServices::nt_wait_for_single_object` | `src/object_manager.cpp:616` | 35 | 0x4 | implemented-for-tested-paths | Non-blocking only: signaled or recursively acquirable objects succeed immediately; zero timeout polls; a would-block wait with NULL/non-zero timeout returns STATUS_NOT_IMPLEMENTED. Alertable ignored (no APC model), no abandonment. |

### Sections and views (4)

| Service | Layer | Registered at | Handler | Implementation | Tests* | SSN** | Status | Scope / evidence |
|---|---|---|---|---|---:|---|---|---|
| `NtCreateSection` | core | `src/section_manager.cpp:1240` | `SectionServices::handle_create_section` | `src/section_manager.cpp:1260` | 9 | 0x4a | implemented-for-tested-paths | Pagefile, file-backed and image sections with host-memory backing (pages owned by SectionManager); SEC_RESERVE/SEC_LARGE_PAGES/SEC_WRITE_COMBINE and unknown bits NOT_SUPPORTED; SEC_NO_CHANGE is enforced on every view of the section (and SEC_IMAGE with SEC_NO_CHANGE is INVALID_PARAMETER); access masks not enforced. |
| `NtMapViewOfSection` | core | `src/section_manager.cpp:1242` | `SectionServices::handle_map_view_of_section` | `src/section_manager.cpp:1457` | 8 | 0x28 | implemented-for-tested-paths | MEM_COMMIT views only (MEM_RESERVE NOT_SUPPORTED); pagefile/file/image kinds; WRITECOPY private pages; SEC_NO_CHANGE as an AllocationType flag locks that view's protection; ZeroBits capped; 9th/10th arguments read from guest SP; host pages plus AddressSpace bookkeeping. |
| `NtOpenSection` | core | `src/section_manager.cpp:1241` | `SectionServices::handle_open_section` | `src/section_manager.cpp:1397` | 5 | 0x37 | implemented-for-tested-paths | Named sections only, case-insensitive; name lifetime tied to handle/view refcounts; missing names OBJECT_NAME_NOT_FOUND. |
| `NtUnmapViewOfSection` | core | `src/section_manager.cpp:1244` | `SectionServices::handle_unmap_view_of_section` | `src/section_manager.cpp:1559` | 7 | 0x2a | implemented-for-tested-paths | Process handle ownership, lifecycle/refcount and error writeback paths covered; SEC_NO_CHANGE views still unmap (ordinary sections are not MiSecureVirtualMemory-secured), while NtFreeVirtualMemory keeps refusing view ranges. |

### Files and directories (7)

| Service | Layer | Registered at | Handler | Implementation | Tests* | SSN** | Status | Scope / evidence |
|---|---|---|---|---|---:|---|---|---|
| `NtCreateFile` | core + host override | `src/file_system.cpp:2010`<br>`host/src/wnrealinit.cpp:2537` | `trampoline_create_file`<br>`handle_create_file_with_pipe` | `src/file_system.cpp:1893`<br>`host/src/wnrealinit.cpp:1315` | 11 | 0x55 | implemented-for-tested-paths | Core memory/host backends: UTF-16 object attributes, dispositions, sharing, access, IOSB written on all paths. EAs and FILE_DELETE_ON_CLOSE NOT_SUPPORTED; async not emulated. Host override intercepts \device\namedpipe\ and \device\mailslot\ names and returns synthetic handles; other names delegate to core. |
| `NtOpenFile` | core + host override | `src/file_system.cpp:2011`<br>`host/src/wnrealinit.cpp:2541` | `trampoline_open_file`<br>`handle_open_file_with_pipe` | `src/file_system.cpp:1899`<br>`host/src/wnrealinit.cpp:1344` | 6 | 0x33 | implemented-for-tested-paths | Core open/disposition/sharing/root-relative paths unit-tested. Host override returns synthetic kind-24 handles for \device\namedpipe and \device\mailslot names; other names delegate to core. |
| `NtQueryDirectoryFile` | core | `src/file_system.cpp:2015` | `trampoline_query_directory_file` | `src/file_system.cpp:1923` | 4 | 0x35 | implemented-for-tested-paths | Paging, patterns, restart scan, single-entry and stack arguments [8..10] covered; memory and host backends. |
| `NtQueryDirectoryFileEx` | core | `src/file_system.cpp:2016` | `trampoline_query_directory_file_ex` | `src/file_system.cpp:1929` | 5 | 0x14d | implemented-for-tested-paths | QueryFlags (SL_RESTART_SCAN/SL_RETURN_SINGLE_ENTRY) and FileName [9] covered; paging/restart/error paths unit-tested. |
| `NtQueryInformationFile` | core | `src/file_system.cpp:2014` | `trampoline_query_information_file` | `src/file_system.cpp:1917` | 3 | 0x11 | implemented-for-tested-paths | Implements exactly FileBasicInformation, FileStandardInformation, FileInternalInformation, FileEaInformation, FileAccessInformation, FileNameInformation, FilePositionInformation, FileModeInformation, FileAlignmentInformation, FileAllInformation, FileEndOfFileInformation, FileNetworkOpenInformation and FileAttributeTagInformation; every other class returns STATUS_INVALID_INFO_CLASS (see include/windroid/file_system.hpp). |
| `NtReadFile` | core | `src/file_system.cpp:2012` | `trampoline_read_file` | `src/file_system.cpp:1905` | 4 | 0x6 | implemented-for-tested-paths | Synchronous inline completion only; ByteOffset/current-position/append rules, IOSB, snapshots and host backend covered. Event/APC arguments ignored; Key [9] not read. |
| `NtWriteFile` | core | `src/file_system.cpp:2013` | `trampoline_write_file` | `src/file_system.cpp:1911` | 10 | 0x8 | implemented-for-tested-paths | Synchronous inline completion only; position/append/truncate, IOSB and host backend covered. Event/APC arguments ignored; Key [9] not read. |

### Host-layer extensions and overrides (35)

| Service | Layer | Registered at | Handler | Implementation | Tests* | SSN** | Status | Scope / evidence |
|---|---|---|---|---|---:|---|---|---|
| `NtAdjustPrivilegesToken` | host extension | `host/src/wnrealinit.cpp:2547` | `handle_adjust_privileges_token` | `host/src/wnrealinit.cpp:1389` | 0 | 0x41 | synthetic/research-only | Requires a synthetic token handle (kind 25) and returns SUCCESS; no privilege state is stored or checked. Host-only, zero unit-test mentions. |
| `NtAlpcCreatePort` | host extension | `host/src/wnrealinit.cpp:2560` | `handle_alpc_create_port` | `host/src/wnrealinit.cpp:745` | 0 | 0x7d | synthetic/research-only | Writes a synthetic handle kind 5 and returns SUCCESS; synchronous port with no message queue or ALPC dispatch. Paired with core NtAlpcSetInformation which only accepts the association request. Host-only, zero unit-test mentions. |
| `NtAreMappedFilesTheSame` | host extension | `host/src/wnrealinit.cpp:2586` | `handle_are_mapped_files_the_same` | `host/src/wnrealinit.cpp:1216` | 0 | 0x90 | partial | Host workaround: invalid views INVALID_ADDRESS; same address or same section handle+offset SUCCESS; distinct mapped views always return NOT_SAME_DEVICE (0xC00000D4) despite comparing the first 0x400 header bytes, because merging a file view into the KnownDll entry loops the loader work queue. Host-only, zero unit-test mentions. |
| `NtAssociateWaitCompletionPacket` | host extension | `host/src/wnrealinit.cpp:2565` | `handle_associate_wait_completion_packet` | `host/src/wnrealinit.cpp:780` | 0 | 0x92 | synthetic/research-only | Checks synthetic packet kind 3 and port kind 1, then returns SUCCESS; no packet association is stored. Host-only, zero unit-test mentions. |
| `NtCancelWaitCompletionPacket` | host extension | `host/src/wnrealinit.cpp:2567` | `handle_cancel_wait_completion_packet` | `host/src/wnrealinit.cpp:797` | 0 | 0x97 | synthetic/research-only | Checks synthetic packet kind 3 and rejects flags other than bit 0, then returns SUCCESS; no wait is pending and nothing is cancelled. Host-only, zero unit-test mentions. |
| `NtContinue` | host extension | `host/src/wnrealinit.cpp:2554` | `handle_nt_continue` | `host/src/wnrealinit.cpp:377` | 0 | 0x43 | host-overlay | Runtime bridge: reads guest CONTEXT (x0..x30, SP, PC, CPSR), forces x18=TEB and installs it as the pending SIGSYS continuation; NULL/misaligned context rejected. No unit tests in the host-agnostic suite; exercised through real-run continuations (local trace logs show continuations=1). |
| `NtCreateDirectoryObject` | host extension | `host/src/wnrealinit.cpp:2575` | `handle_create_directory_object` | `host/src/wnrealinit.cpp:1288` | 0 | 0xac | synthetic/research-only | Writes a synthetic handle kind 20 and returns SUCCESS; no directory namespace or parent validation. Host-only, zero unit-test mentions. |
| `NtCreateIoCompletion` | host extension | `host/src/wnrealinit.cpp:2555` | `handle_create_io_completion` | `host/src/wnrealinit.cpp:695` | 0 | 0xb2 | synthetic/research-only | Writes a synthetic handle kind 1 and returns SUCCESS; no completion queue. Host-only, zero unit-test mentions. |
| `NtCreateKey` | host extension | `host/src/wnrealinit.cpp:2581` | `handle_create_key` | `host/src/wnrealinit.cpp:965` | 2 | 0x1d | synthetic/research-only | Validates output pointer and object attributes, writes a synthetic registry key kind 26 and Disposition=REG_CREATED_NEW_KEY; nothing is persisted and the name is not recorded in a hive. Host-only, zero unit-test mentions. |
| `NtCreateSymbolicLinkObject` | host extension | `host/src/wnrealinit.cpp:2576` | `handle_create_symbolic_link_object` | `host/src/wnrealinit.cpp:1299` | 0 | 0xc8 | synthetic/research-only | Writes a synthetic handle kind 21 and returns SUCCESS; link target is not stored. Host-only, zero unit-test mentions. |
| `NtCreateTimer2` | host extension | `host/src/wnrealinit.cpp:2559` | `handle_create_timer2` | `host/src/wnrealinit.cpp:731` | 0 | 0xcc | synthetic/research-only | Writes a synthetic handle kind 4 and returns SUCCESS; no timer or signal state. Host-only, zero unit-test mentions. |
| `NtCreateUserProcess` | host extension | `host/src/wnrealinit.cpp:2587` | `handle_create_user_process` | `host/src/wnrealinit.cpp:1636` | 2 | 0xd1 | partial | Fail-closed decode gate for the live 11-argument call: validates PS_CREATE_INFO, PS_ATTRIBUTE_LIST, ProcessParameters, UNICODE_STRING image path/command line, OBJECT_ATTRIBUTES and output writability. A valid call always returns STATUS_NOT_IMPLEMENTED and writes no guest memory; malformed input returns the documented invalid-address or invalid-parameter status. The portable decoder has dedicated unit tests; the host adapter is compiled for arm64 but not yet exercised on a device. No process or thread is created. Trace with WN_TRACE_CREATE_DECODE=1. |
| `NtCreateWaitCompletionPacket` | host extension | `host/src/wnrealinit.cpp:2557` | `handle_create_wait_completion_packet` | `host/src/wnrealinit.cpp:720` | 0 | 0xd2 | synthetic/research-only | Writes a synthetic handle kind 3 and returns SUCCESS; no wait/callback object. Host-only, zero unit-test mentions. |
| `NtCreateWorkerFactory` | host extension | `host/src/wnrealinit.cpp:2556` | `handle_create_worker_factory` | `host/src/wnrealinit.cpp:708` | 0 | 0xd5 | synthetic/research-only | Writes a synthetic handle kind 2 and returns SUCCESS; no worker threads are created. Host-only, zero unit-test mentions. |
| `NtDeleteValueKey` | host extension | `host/src/wnrealinit.cpp:2583` | `handle_delete_value_key` | `host/src/wnrealinit.cpp:1003` | 1 | 0xdf | synthetic/research-only | Accepts only synthetic registry handles and always returns OBJECT_NAME_NOT_FOUND (SAFEBOOT_OPTION was never stored). Host-only, zero unit-test mentions. |
| `NtDuplicateObject` | host extension | `host/src/wnrealinit.cpp:2545` | `handle_duplicate_object` | `host/src/wnrealinit.cpp:639` | 0 | 0x3c | host-overlay | Same-process (-1/-1) only: sections delegate to SectionManager::duplicate_handle; synthetic handles and file handles are aliased with refcounts, honoring DUPLICATE_CLOSE_SOURCE; other handles INVALID_HANDLE. Cross-process unsupported. Host-only, zero unit-test mentions. |
| `NtEnumerateValueKey` | host extension | `host/src/wnrealinit.cpp:2585` | `handle_enumerate_value_key` | `host/src/wnrealinit.cpp:1094` | 1 | 0x13 | synthetic/research-only | Accepts only synthetic registry handles and always returns STATUS_NO_MORE_ENTRIES (empty namespace). Host-only, zero unit-test mentions. |
| `NtInitializeNlsFiles` | host extension | `host/src/wnrealinit.cpp:2571` | `handle_initialize_nls_files` | `host/src/wnrealinit.cpp:508` | 0 | 0x108 | synthetic/research-only | Returns the host-preloaded NLS mapping base and size; NOT_IMPLEMENTED when the host has not mapped NLS data. Host-only, zero unit-test mentions. |
| `NtInitializeRegistry` | host extension | `host/src/wnrealinit.cpp:2549` | `handle_initialize_registry` | `host/src/wnrealinit.cpp:1397` | 6 | 0x109 | synthetic/research-only | Ignores all arguments and returns SUCCESS; no registry hive is initialized or loaded. Host-only, zero unit-test mentions. |
| `NtOpenDirectoryObject` | host extension | `host/src/wnrealinit.cpp:2573` | `handle_open_directory_object` | `host/src/wnrealinit.cpp:1270` | 0 | 0x58 | synthetic/research-only | Returns fixed handle 0x7F00D100 for \knowndlls and a synthetic kind-20 handle for any other name; no directory object model. Host-only, zero unit-test mentions. |
| `NtOpenKey` | host extension | `host/src/wnrealinit.cpp:2580` | `handle_open_key` | `host/src/wnrealinit.cpp:854` | 2 | 0x12 | synthetic/research-only | Fixed synthetic registry namespace only: Session Manager (kind 7), Environment (6), MemoryManagement (8), DosDevices (9), KnownDlls (10), Processor0 (27, under \hardware\description\system\centralprocessor\0), and relative 'subsystems' (28); everything else OBJECT_NAME_NOT_FOUND; no hive. Host-only, zero unit-test mentions. |
| `NtOpenProcessToken` | host extension | `host/src/wnrealinit.cpp:2546` | `handle_open_process_token` | `host/src/wnrealinit.cpp:1369` | 0 | 0x133 | synthetic/research-only | Requires an output pointer and writes a fixed synthetic token handle kind 25; no token object or security context. Host-only, zero unit-test mentions. |
| `NtOpenSymbolicLinkObject` | host extension | `host/src/wnrealinit.cpp:2574` | `handle_open_symbolic_link_object` | `host/src/wnrealinit.cpp:1443` | 0 | 0x138 | synthetic/research-only | Requires an output pointer and writes fixed handle 0x7F00D200; no symbolic-link object. Host-only, zero unit-test mentions. |
| `NtQueryAttributesFile` | host extension | `host/src/wnrealinit.cpp:2579` | `handle_query_attributes_file` | `host/src/wnrealinit.cpp:1110` | 0 | 0x3d | host-overlay | Resolves the object name through the host backend (UTF-16 to UTF-8, NT path normalization) and returns FILE_BASIC_INFORMATION from real host metadata; absent paths OBJECT_NAME_NOT_FOUND. Host-only, zero unit-test mentions. |
| `NtQueryInformationProcess` | host extension | `host/src/wnrealinit.cpp:2569` | `handle_query_information_process` | `host/src/wnrealinit.cpp:416` | 0 | 0x19 | synthetic/research-only | Fixed answers for classes 0x24 ProcessCookie (0x5A3C96E1), 0 ProcessBasicInformation (fixed PEB pointer, pid 0x1000, parent 4, affinity 1) and 0xC DefaultHardErrorMode (0); other classes NOT_IMPLEMENTED. WN_BYPASS_SMSS_INIT additionally accepts process handle 0 as a diagnostic bypass. Host-only, zero unit-test mentions. |
| `NtQuerySymbolicLinkObject` | host extension | `host/src/wnrealinit.cpp:2578` | `handle_query_symbolic_link_object` | `host/src/wnrealinit.cpp:1454` | 0 | 0x16b | synthetic/research-only | Only fixed handle 0x7F00D200: implements the UNICODE_STRING length protocol for the fixed target \SystemRoot\System32 (BUFFER_TOO_SMALL when short); no general link. Host-only, zero unit-test mentions. |
| `NtQueryValueKey` | host extension | `host/src/wnrealinit.cpp:2584` | `handle_query_value_key` | `host/src/wnrealinit.cpp:1017` | 1 | 0x17 | synthetic/research-only | Only Processor0 synthesizes REG_SZ values (Identifier 'ARMv8 (64-bit) Family 8 Model 0 Stepping 0', VendorIdentifier 'ARM', ProcessorNameString 'WinDroid Virtual ARM64 Processor'); class 2 only, other classes INVALID_INFO_CLASS, all other keys/values OBJECT_NAME_NOT_FOUND. Host-only, zero unit-test mentions. |
| `NtQueryVolumeInformationFile` | host extension | `host/src/wnrealinit.cpp:2572` | `handle_query_volume_information_file` | `host/src/wnrealinit.cpp:527` | 0 | 0x49 | synthetic/research-only | Fixed volume information: class 1 (label WinDroid), 4 (disk device type 7, characteristics 0x00020020), 5 (NTFS, mask 0x03E72EFF, max component 255); writes the 16-byte IOSB on success and error; other classes NOT_IMPLEMENTED. Host-only, zero unit-test mentions. |
| `NtReleaseWorkerFactoryWorker` | host extension | `host/src/wnrealinit.cpp:2550` | `handle_release_worker_factory_worker` | `host/src/wnrealinit.cpp:1401` | 0 | 0x17e | synthetic/research-only | Validates a synthetic worker-factory handle (kind 2) and returns SUCCESS; no worker threads exist. Host-only, zero unit-test mentions. |
| `NtSetInformationProcess` | host extension | `host/src/wnrealinit.cpp:2570` | `handle_set_information_process` | `host/src/wnrealinit.cpp:485` | 0 | 0x1c | synthetic/research-only | Accepts class 0x23 ProcessTlsInformation (buffer non-NULL, length >= 0x10) and class 0xC as no-op SUCCESS; no TLS or hard-error state is modeled. Other classes NOT_IMPLEMENTED. Host-only, zero unit-test mentions. |
| `NtSetInformationWorkerFactory` | host extension | `host/src/wnrealinit.cpp:2561` | `handle_set_information_worker_factory` | `host/src/wnrealinit.cpp:759` | 0 | 0x1b1 | synthetic/research-only | Validates synthetic worker-factory handle kind 2 and returns SUCCESS; thread-pool configuration is not applied. Host-only, zero unit-test mentions. |
| `NtSetSecurityObject` | host extension | `host/src/wnrealinit.cpp:2548` | `handle_set_security_object` | `host/src/wnrealinit.cpp:1382` | 0 | 0x1b9 | synthetic/research-only | Accepts any synthetic handle and returns SUCCESS without reading or storing a security descriptor; no ACL enforcement anywhere. Host-only, zero unit-test mentions. |
| `NtSetValueKey` | host extension | `host/src/wnrealinit.cpp:2582` | `handle_set_value_key` | `host/src/wnrealinit.cpp:991` | 1 | 0x60 | synthetic/research-only | Validates synthetic registry key, name, type and data pointers and returns SUCCESS without storing the value ('no hive persistence'); WN_TRACE_REGISTRY logs it. Host-only, zero unit-test mentions. |
| `NtShutdownWorkerFactory` | host extension | `host/src/wnrealinit.cpp:2563` | `handle_shutdown_worker_factory` | `host/src/wnrealinit.cpp:769` | 0 | 0x1c7 | synthetic/research-only | Validates synthetic worker-factory handle kind 2 and returns SUCCESS; nothing is shut down. Host-only, zero unit-test mentions. |
| `NtWaitForMultipleObjects` | host extension | `host/src/wnrealinit.cpp:2552` | `handle_wait_for_multiple_objects` | `host/src/wnrealinit.cpp:1413` | 0 | 0x5b | host-overlay | Only count==1 delegates to the registered NtWaitForSingleObject (timeout in x3, alertable in x4); count>1 returns NOT_IMPLEMENTED. A handle of 0 under WN_BYPASS_SMSS_INIT takes a diagnostic SUCCESS shortcut. Host-only, zero unit-test mentions. |

Duplicate `NtClose` table entries skipped because the name is already registered: `src/object_manager.cpp:429` (`SyncServices::nt_close`), `src/file_system.cpp:2017` (`trampoline_close`). The host also calls `kernel.file_services().register_handlers`, whose names are all already present and therefore skipped.
<!-- END GENERATED LEDGER -->

### Reading the labels

| Label | Meaning used here |
|---|---|
| `implemented-for-tested-paths` | Core handler whose stated paths have direct in-repo unit tests. Does **not** claim all NT semantics, all classes, or all architectures are complete. Host overlay parts (if any) are described in the scope note. |
| `partial` | A real implementation exists, but significant paths are untested or explicitly unsupported (e.g. `NtAllocateVirtualMemoryEx` extended parameters, or the `NtAreMappedFilesTheSame` workaround). |
| `host-overlay` | Host-layer routing/runtime/backend handler with no unit tests; correctness rests on bring-up traces. Includes `NtContinue`, `NtDuplicateObject`, `NtQueryAttributesFile`, `NtWaitForMultipleObjects`. |
| `synthetic/research-only` | Fixed/synthetic handles, fixed data, no-op success, or "accepted without state" for research bring-up. Not a compatible implementation. |

There is no separate `diagnostic` status: diagnostic shortcuts are branches inside
host-overlay or synthetic handlers and are called out in their scope notes. A handler may
move to a stronger label only with new tests and evidence, not because a name is
recognised.

### What the ledger already shows

- **Core (30 names)** spans private address-space bookkeeping, a non-blocking subset of
  sync objects, pagefile/file/image sections and memory/host-backed files — enough for
  the unit-tested paths, not a complete NT kernel.
- **Host-only (34 names)** is dominated by synthetic handles and fixed answers for smss
  (`NtOpenKey`/`NtQueryValueKey` Processor0 strings, `NtQueryVolumeInformationFile`
  label, tokens, IO/worker/wait-completion objects, directory/symbolic-link objects) plus
  three narrow routing/runtime services. Most rows say SUCCESS without maintaining the
  state a caller might expect.
- **Known stylistic traps:** `NtSetValueKey` validates and returns SUCCESS without
  storing anything; `NtSetSecurityObject` accepts any synthetic handle and never reads an
  ACL; `NtAreMappedFilesTheSame` always reports distinct views as different; multi-object
  waits are `NOT_IMPLEMENTED`; waits never block.

## 3. Real ntdll SSN comparison (sample, not a guarantee)

Source: local `D:\windroid-iso-work\ntdll-list.txt` (UTF-16 LE with BOM) from
`wrealinspect`, sample `ntdll.dll` for Windows 11 ARM64 build `26300.9457`
(`docs/evidence/real-image-scan-windows11-26300.9457.txt`; the same data is in
`ntdll-stubs.txt`). Parsed header: `named_exports=2509`, `service_stubs=979`,
`unique_ssn=489`, `ssn_range=0x0..0x1e8`, `forwarders=0`, `non_stubs=1530`. The dump has
489 `Nt*` and 489 `Zw*` names (aliases of the same SSN).

- **Name coverage: 64 of 489 `Nt*` stubs = 13.1%** (generated block re-computes this if
  the inventory file is present).
- **425 `Nt*` names have no handler**; every one of them takes the unbound path above.
- **0 registered names are absent from the sample inventory.**
- **win32u is not represented at all here.** The ledger covers ntdll NT services only;
  the separate win32u inventory (about 1499 `NtUser*`/`NtGdi*` stubs) has **zero**
  registered handlers in this tree. Coverage against that table is **unknown/0 by
  inspection of the registration sites** and is not claimed.
- SSNs are build-specific and informational only. Handlers are bound **by name**
  (`bind_image(*ntdll_image, "ntdll.dll")` in `host/src/wnrealinit.cpp`); no handler may
  hardcode an SSN. `SSN**` values in the table are from this single sample.
- The inventory file is optional for the generator: without it the run succeeds and
  reports SSN coverage as **UNKNOWN** (`--no-inventory` forces that mode). Machinery
  existence is not compatibility; the 13.1% figure is a name comparison.

## 4. Interface contract template for new handlers

Copy this block into the change/PR description (or a new research note) for every new or
materially changed handler. A handler is not "implemented" until every required field is
filled or explicitly marked unknown.

```markdown
### <NtServiceName>

- **Owner / module:** <name> · <file path> (exclusive write scope)
- **Registration:** <register_builtin_handlers | family register_handlers | host register_handler | host replace_handler> at <file:line>; handler symbol <...>
- **Layer / rationale:** <core | host override | host overlay | research-only>; why it cannot live in core (host state, PEB/TEB, NLS, backend...)
- **Inventory reference:** sample SSN <0x..> (informational, never hardcoded); name present in ntdll build <...>
- **ABI (AArch64):**
  - x0..x7 args, stack args [8..] if any: exact types, widths, signedness, pseudo-handles (-1/-2), pointer/buffer pairs
  - Outputs: buffers, writeback pointers, IO_STATUS_BLOCK, ReturnLength/ResultLength, UNICODE_STRING growth rules
  - Return: NTSTATUS in x0; any other observable guest state
- **Validation matrix (in order):** pointer range/alignment/readability/writability, handle kind/type, length minimum/maximum, enum/class whitelist, reserved flag bits, process-handle rules. State the exact NTSTATUS for each failure and whether outputs are written before the failure. Reject unknown values; do not accept-and-ignore unless the scope note says so.
- **Success semantics:** state changes, object/handle lifetime and refcounts, interaction with ObjectManager / AddressSpace / SectionManager / host backend sync, blocking/timeout/alertable behavior (state "non-blocking" explicitly if so), concurrency assumptions (currently one guest thread).
- **Error semantics:** exact NTSTATUS names and numeric values; side effects that survive failure; rollback rules; trace/log keys (WN_TRACE_*).
- **Tests (required for `implemented-for-tested-paths`):**
  - `tests/test_<area>.cpp::<WD_TEST name>` for each positive path and each validation rejection / boundary (zero length, too small, too large, bad handle, bad class, bad pointer).
  - SVC end-to-end coverage where registration/routing matters (`*_svc_end_to_end`, `*_via_svc_trap`).
  - Host-side: note why a unit test is impossible today; if none exists, keep the label `host-overlay`/`synthetic/research-only`.
- **Evidence:** local trace/log file(s) with date, image build and observed call/result counts (e.g. `D:\windroid-iso-work\smss-*.txt`); committed evidence path if any; explicit list of what remains unverified.
- **Status:** <implemented-for-tested-paths | partial | host-overlay | synthetic/research-only> — one sentence tying the label to the evidence above.
- **Known gaps / follow-ups:** classes not handled, deferred blocking/APC/multi-thread behavior, cross-process support, temporary workarounds and the condition to remove them.
```

Rules that make the contract useful:

1. **No name-based promotion.** Adding `NtFoo` does not make it "implemented"; the label
   follows the table in §2 and requires tests for core paths.
2. **Unsupported input is rejected with a specific status**, not accepted silently. If a
   handler intentionally accepts without modelling ("no-op success"), it stays
   `synthetic/research-only` until the state is real.
3. **Writeback and failure order are part of the contract** (callers read `IOSB` and
   output lengths even on some errors); tests should pin them.
4. **SSNs are never hardcoded**; dispatch is by name. A build-specific SSN belongs only in
   research notes marked with the build number.
5. **Every new registration needs a `SERVICE_STATUS` entry**, otherwise
   `python tools/nt_interface_ledger.py` fails by design.
6. **A passing local trace is not regression coverage.** It may support a `partial` or
   `host-overlay` label; only committed tests support `implemented-for-tested-paths`.

## 5. Splitting work into disjoint modules

`host/src/wnrealinit.cpp` is a 3266-line bring-up file that currently both defines and
registers all host handlers. Two agents must never edit it at the same time. Proposed
structure:

### Ownership map (one writer per file at a time)

| Module / write scope | Contents | Suggested owner |
|---|---|---|
| `src/nt_kernel.cpp`, `include/windroid/nt_kernel.hpp` | Kernel-wide memory/process/system-info/ALPC handlers and dispatch. | core-kernel agent |
| `src/object_manager.cpp`, `include/windroid/object_manager.hpp` | Sync objects and waits (currently non-blocking; real blocking/APC/multi-thread work lands here). | sync agent |
| `src/section_manager.cpp`, `include/windroid/section_manager.hpp` | Sections, views, protection routing. | section agent |
| `src/file_system.cpp`, `include/windroid/file_system.hpp` | File/dir handlers and backends (incl. EOF/delete/async semantics). | file agent |
| `tests/test_<area>.cpp` + `tests/framework.hpp` | Each agent adds tests only to its own `test_<area>.cpp`; `framework.hpp` changes are frozen or owned by the integrator. | per area |
| `host/src/wnrealinit.cpp` | Orchestration, handler registration order, runtime hooks, diagnostic switches. **Single integrator only**; everyone else requests changes. | integrator (single agent) |
| `host/src/nt_host_registry.cpp` (**new**) | Synthetic registry and object namespace: `NtOpenKey`, `NtCreateKey`, `NtSetValueKey`, `NtDeleteValueKey`, `NtQueryValueKey`, `NtEnumerateValueKey`, `NtInitializeRegistry`, `NtOpenDirectoryObject`, `NtCreateDirectoryObject`, `NtCreateSymbolicLinkObject`, `NtOpenSymbolicLinkObject`, `NtQuerySymbolicLinkObject`. | host-registry agent |
| `host/src/nt_host_process.cpp` (**new**) | `NtContinue`, `NtQueryInformationProcess`, `NtSetInformationProcess`, `NtInitializeNlsFiles`, `NtQueryVolumeInformationFile`, `NtDuplicateObject`, `NtClose` override. | host-process agent |
| `host/src/nt_host_ipc.cpp` (**new**) | ALPC port, IO completion, worker factory, wait completion packet, timer2: `NtAlpcCreatePort`, `NtCreateIoCompletion`, `NtCreateWorkerFactory`, `NtCreateWaitCompletionPacket`, `NtCreateTimer2`, `NtSetInformationWorkerFactory`, `NtShutdownWorkerFactory`, `NtAssociateWaitCompletionPacket`, `NtCancelWaitCompletionPacket`, `NtReleaseWorkerFactoryWorker`, `NtWaitForMultipleObjects`. | host-ipc agent |
| `host/src/nt_host_file_routing.cpp` (**new**) | Pipe/mailslot routing overrides: `NtCreateFile` / `NtOpenFile` host wrappers (and `NtAreMappedFilesTheSame` workaround if kept with file views). | host-file agent |
| `host/src/host_handles.hpp` (**new**, header-only) | Shared synthetic-handle table, kind enum and refcount helpers currently inline in `wnrealinit.cpp`; extracted first so the modules above do not each copy state. | integrator first, then frozen |

### How to extract without a merge pile-up

1. **Step 0 (integrator only, one change):** land `host/src/host_handles.hpp` and an
   unchanged-behaviour split of one family, e.g. `nt_host_registry.cpp/.hpp`, exporting
   `register_host_registry_handlers(NtKernel&, HostRuntime&)`; `wnrealinit.cpp` loses those
  handlers and calls the new function in the same order. Build, run the 166 tests, and
   record that the registration count is still 64.
2. **Steps 1..n (parallel, disjoint files):** each host agent owns exactly one new
   `nt_host_*.cpp/.hpp` pair and its tests/evidence; the integrator owns `wnrealinit.cpp`
   and merges one registration call per module. Agents working on core families stay in
   their existing `src/*.cpp` and never touch `wnrealinit.cpp`.
3. **Registration order contract:** core names first, then host overrides (`NtClose`,
   `NtCreateFile`, `NtOpenFile`), then host-only modules. `wnrealinit.cpp` remains the only
   place that orders `bind_image` and the "bound >= 20" check; modules only register.
4. **Shared-surface requests:** new helpers needed by two modules go to the integrator as
   a request; do not copy-paste statics. `SERVICE_STATUS` updates in
   `tools/nt_interface_ledger.py` and `docs/research/nt-interface-ledger.md` are made by
   the owner of the handler in the same change (the generator fails on missing entries).
5. **Agent work packages that are naturally disjoint now:**
   - **Core semantics hardening:** e.g. real blocking/APC waits in `object_manager.cpp`
     vs. `NtAllocateVirtualMemoryEx` extended parameters in `nt_kernel.cpp` vs. EOF/async
     in `file_system.cpp` vs. `NtAreMappedFilesTheSame` workaround; each is one file.
   - **Host module extraction:** one family per agent as tabled above.
   - **Evidence/tests:** a test-only agent owns new `tests/test_*.cpp` files; core owners
     avoid editing those at the same time.
   - **Inventory refresh:** a read-only agent reruns `wrealinspect` and regenerates the
     ledger; no source edits.

## 6. Open gaps and follow-ups

- 425 sample `Nt*` services have no handler; prioritise by observed miss traces from smss
  runs (the unbound path logs `bound=false`, so traces are the demand signal).
- win32u (`NtUser*`/`NtGdi*`) has no handlers and no ledger coverage; if the next
  bring-up stage needs it, generate the same inventory from win32u and add a separate
  module family rather than growing `wnrealinit.cpp`.
- Host-only handlers have no automated tests. Moving `host/src/wnrealinit.cpp` logic into
  testable host modules (or a host test binary) is the prerequisite for promoting any
  `host-overlay` / `synthetic/research-only` row.
- Stale docs (`architecture.md`, `roadmap.md`, `docs/research/memory-model.md`) should
  point here or be updated once the split stabilises; this ledger is authoritative for
  the current registration inventory only.
