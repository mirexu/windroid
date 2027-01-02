# Process creation at event 477: what `NtCreateUserProcess` is really being asked to create

Status: **analysis only, read-only work; no code was changed for this report, no probe was re-run, and no boot is claimed.**
Written 2027-01-02 against `D:\code\WinDroid`, branch `bringup/smss-real-image`. The task baseline was
`4c79bcd`; while this analysis ran, other agents advanced the shared branch (`53d8322`, `11eea1f`,
`60e4ffe`, `63ae545` and later). All handler/line statements below describe the tree **as inspected**
(host overlay in `host/src/wnrealinit.cpp`, whose line numbers may shift once the M1 scaffold and
thread-runtime work land). Re-check line numbers in the current tree before citing them in code review.

Evidence is the user-supplied real ARM64 Windows binaries and scratch logs under
`D:\windroid-iso-work` (outside the repo); **no Microsoft binary is copied into the repository**.

Companion documents:

- [`smss-boot-map.md`](smss-boot-map.md) — boot dependency chain from event 477 onward, phases M0–M6,
  work packages WP1–WP8. This report is the process-creation deep dive behind its §3/WP1 and does not
  replace it.
- [`threadpool-path.md`](threadpool-path.md) — why `WN_SYNC_TP=1` is a single-host-thread diagnostic, not
  a thread runtime; its W1–W5 feed the thread side of the blockers below.
- [`nt-interface-ledger.md`](nt-interface-ledger.md) — interface coverage status.

---

## 1. Bottom line

1. **Event 477 is `NtCreateUserProcess` (SSN `0xd1`) with real arguments, not a probe.** At the syscall
   boundary: `x0=0x7ffbf578`, `x1=0x7ffbf580`, `x2=0x2000000`, `x3=0x2000000`, `x4=0x7ffbf008`,
   `x5=0x7ffbefd8`, `x6=0x1c4`, `x7=0x1`, stack args `ProcessParameters=0x2106f90`,
   `CreateInfo=0x7ffbf038`, `AttributeList=0x7ffbf090`. Exactly five attributes are present
   (`TotalLength=0xa8`): two **output** attributes (`ClientId` 0x10003 → 16 bytes at `out+0x18`;
   `ImageInfo` 0x6 → 0x40 bytes at `out+0x28`), three **input** attributes (`ImageName` 0x20005 → path
   buffer length 0x38; `StdHandleInfo` 0x2000a → value 2; `ProtectionLevel` 0x60011 → byte 0x61).
   `PS_CREATE_INFO` is `{Size=0x58, State=0 (PsCreateInitialState), InitFlags=4, AdditionalFileAccess=0}`.
2. **The child is a second `smss.exe` instance, not `csrss.exe`.** The image path is the same 28-character
   `C:\Windows\System32\smss.exe` that the parent itself was started with (`argv[0]`, global
   `0x14002f380`), and the command line is `C:\Windows\System32\smss.exe 10000008 10000004 ` (47 chars,
   0x5e bytes, trailing space). The two hex arguments are **section handles**, not session IDs:
   `0x10000008` is the pagefile section created at event 472 (mapped at `0x3030000`, inheritable
   `OBJ_INHERIT`), and `0x10000004` is the inherited handle of the shared session-data section
   (`NtDuplicateObject` at event 463 with `HandleAttributes=2`). The function name `SmpStartCsr` is
   misleading for this call: it starts the child session-manager instance that will later drive
   `csrss`/`wininit` (that later path is inference; it was not reached or traced here).
3. **The smallest honest implementation is not a single syscall and not a synthetic return.** The
   handler must first land as a fail-closed decoder/validator (M1), then a real `NtCreateUserProcess`
   may return success only when it has created a real process object with its own address space,
   mapped the image, copied `ProcessParameters`/environment into the child, created a suspended initial
   thread, returned two valid handles in the parent, written `ClientId`/`ImageInfo`/`CreateInfo`,
   inherited the two section handles at the **same numeric values**, and the parent can then complete
   `NtQueryInformationProcess(0x18)`, `NtResumeThread` and a blocking `NtWaitForMultipleObjects(2)`
   while the child's loader actually runs. Returning `0` earlier is a false boot claim and is not
   needed to make progress; a diagnostic "acknowledgement" at most proves the parent's next call
   sequence, never process creation.
4. **The next five blockers, in order of firing after a successful return:** (1)
   `NtQueryInformationProcess(child, 0x18 ProcessSessionInformation)` at `smss+0x140002f68`;
   (2) `NtResumeThread(thread, 0)` at `smss+0x1400030f0` plus a real suspended initial thread;
   (3) blocking `NtWaitForMultipleObjects(2, {process, event 0x3c}, WaitAny)` at
   `smss+0x140003168`; (4) the child execution substrate (second address space, image map, PEB/TEB,
   child ntdll loader init, child `smss` argc>1 branch); (5) the real per-process handle/object model
   including handle inheritance at stable values and cross-process section mapping. §7 details each;
   §8 gives delegable module-level work packages aligned to `smss-boot-map.md` WP1/WP2/WP3/WP5/WP8.

---

## 2. Evidence and method

| Evidence (all under `D:\windroid-iso-work` unless noted) | What was taken from it |
|---|---|
| `smss-sync-tp.txt` | 486 `WNTRACE` events 0–485 with ssn/result/lr/x0–x4 under `WN_SYNC_TP=1`; last success is event 476, event 477 fails `0xc0000002`. |
| `smss-create-detail.txt` (136 KB) | `[SVCTAIL]` names, `[ARGS n]` x3..x7, `[MEM n]` pre/post, `[STACK n]` (16 words in this run), end-of-run `[CREATE]` dump at event 477, events 461–485. |
| `smss-sync-tp-detail.txt` | Same detail format, and the **full 48-word `[STACK 477]`** at line 1475 — the authoritative at-event view of the stack arguments and structures. |
| `win\Windows\System32\ntdll.dll` | User-supplied real ntdll (base `0x180000000`): exports `NtCreateUserProcess` RVA `0x1d50`, `RtlCreateUserProcess` `0x10f250`, `RtlCreateUserProcessEx` `0x10f2b0`, internal builder `0x1110d0`; `TpPostWork` `0xac930`, `TpWaitForWork` `0xacae0`. |
| `expand\Windows\System32\smss.exe` (the `win\` tree has no `smss.exe`) | Real smss (203,616 B, build 26300.9457 per `smss-boot-map.md`), base `0x140000000`: `SmpExecuteImage` `0x1200`, `SmpStartCsr` `0x2920`, `SmpExecuteCommand` `0xe240`, control-block init `0x2260`, allocator `0x14940`, `SmpCreateInitialSession` `0x156b0`, `main` `0x15a40`. |
| `docs/research/nt-interface-ledger.md`, `host/src/wnrealinit.cpp`, `include/windroid/object_manager.hpp`, `src/*` at `4c79bcd`/`53d8322`/`63ae545` | Current handler coverage (no `NtCreateUserProcess`/`NtCreateThread*`/`NtResumeThread` handler; single guest thread; single global address space). |
| `smss-boot-map.md` (boot-dependency) | Cross-check for child identity, post-477 call sites, and phase/WP naming. The raw live-memory decode of the command line quoted there (`C:\Windows\System32\smss.exe 10000008 10000004`) is consistent with the byte-length math here; it was not re-run by this analysis. |

Tools: Python 3.14, `pefile`, `capstone` (ARM64). Scratch scripts are under `D:\windroid-iso-work\smss-x*.py` and
`nt-verify*.py`. ARM64 addresses are given as image base + RVA (`smss` base `0x140000000` = RVA `0x...`;
`ntdll` base `0x180000000`). There are no PDBs; all function names are descriptive, derived from trace
strings, call sites, and the operations performed, not from symbols.

### 2.1 Dump timing caveat (important for anyone writing tests from the logs)

The `[CREATE]` dump is printed by the host **after the probe ends**, by reading current guest memory
(`wnrealinit.cpp`, `WN_TRACE_CREATE` path). It is not captured at event 477. Consequences observed:

- `[STACK 477]` in `smss-create-detail.txt` is eight 32-bit words per line and is truncated to 16 words;
  only `smss-sync-tp-detail.txt` line 1475 contains all 48 words. The full list is reproduced in Appendix B.
- `CreateInfo @0x7ffbf038` and `AttributeList @0x7ffbf090` in `[CREATE]` are **stale**. Their frames
  (`ntdll!RtlCreateUserProcessEx` internal, stack `0x250` bytes) were popped long before the dump; the
  end-of-run bytes show `0x02106f80`-style heap garbage and `TotalLength=0xa`, which contradicts the
  live at-event values (`Size=0x58`, `State=0`, `InitFlags=4`; `TotalLength=0xa8`, 5 attributes).
  **Use the at-event `[STACK 477]` words for these two structures.**
- `ProcessParameters @0x2106f90` was **freed** before the dump: `SmpExecuteImage` calls
  `RtlDestroyProcessParameters` at `smss+0x1400014cc` immediately after `RtlCreateUserProcessEx`
  returns, before the failure path. The end-of-run dump therefore has allocator metadata at `+0x00..`
  (`MaximumLength=0/Length=0/Flags=0x021064c9` are not real values). The embedded strings/pointers at
  `+0x60/+0x70/+0x80` happen to remain and are consistent with the static builder and the attribute
  sizes, so they are usable as corroboration, not as the primary source.
- The two `OBJECT_ATTRIBUTES` copies at `0x7ffbf008` / `0x7ffbefd8` in `[CREATE]` match the at-event
  `[STACK 477]` words 7–18 (see Appendix B): both are `{Length=0x30, RootDirectory=0, ObjectName=0,
  Attributes=0x200, SecurityDescriptor=0, SecurityQualityOfService=0}`. They are cited only because the
  live stack independently confirms every qword.

`[MEM 477] pre=[0x0,0x0] post=[0x0,0x0]` is at-event and shows the two handle output slots
(`0x7ffbf578`/`0x7ffbf580`) are zero before and after the failed call: **on failure nothing is written**.

---

## 3. Event 477: exact argument decode

Signature (11 arguments):

```c
NTSTATUS NtCreateUserProcess(
    PHANDLE ProcessHandle, PHANDLE ThreadHandle,              // x0, x1
    ACCESS_MASK ProcessDesiredAccess, ACCESS_MASK ThreadDesiredAccess, // x2, x3
    POBJECT_ATTRIBUTES ProcessObjectAttributes,               // x4
    POBJECT_ATTRIBUTES ThreadObjectAttributes,                // x5
    ULONG ProcessFlags, ULONG ThreadFlags,                    // x6, x7
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters,           // stack[0]
    PPS_CREATE_INFO CreateInfo,                               // stack[1]
    PPS_ATTRIBUTE_LIST AttributeList);                        // stack[2]
```

The stack arguments were read at the caller's SP (`0x7ffbefa0`): `[STACK 477]` words 0–2 are
`0x2106f90`, `0x7ffbf038`, `0x7ffbf090`. `sp=0x7ffbefa0` is printed on the `[SVCTAIL 477]` line.

| Arg | Value | Evidence | Meaning |
|---|---|---|---|
| `x0` | `0x7ffbf578` | SVCTAIL 477 | `PHANDLE ProcessHandle` out; equals `out+0x08` (`out=0x7ffbf570`). Not written on failure (`[MEM 477]`). |
| `x1` | `0x7ffbf580` | SVCTAIL 477 | `PHANDLE ThreadHandle` out; equals `out+0x10`. Not written on failure. |
| `x2` | `0x02000000` | SVCTAIL 477 | `ProcessDesiredAccess` = `MAXIMUM_ALLOWED` (hardcoded by ntdll internal). |
| `x3` | `0x02000000` | `[ARGS 477]` | `ThreadDesiredAccess` = `MAXIMUM_ALLOWED` (hardcoded by ntdll internal). |
| `x4` | `0x7ffbf008` | `[ARGS 477]` | `ProcessObjectAttributes`: 0x30 bytes at `0x7ffbf008`: `00000030 0 0 0 0 0 00000200 0` → `Length=0x30`, `RootDirectory=NULL`, `ObjectName=NULL`, `Attributes=0x200`, `SecurityDescriptor=NULL`, `SQOS=NULL`. At-event words 13–18 confirm `Length=0x30` at `0x7ffbf008` and `0x200` at `0x7ffbf020`. |
| `x5` | `0x7ffbefd8` | `[ARGS 477]` | `ThreadObjectAttributes`: same shape, `Length=0x30`, `Attributes=0x200`, all else NULL (at-event words 7–12: `0x30` at `0x7ffbefd8`, `0x200` at `0x7ffbeff0`). |
| `x6` | `0x1c4` | `[ARGS 477]` | `ProcessFlags`. See §3.5. |
| `x7` | `0x1` | `[ARGS 477]` | `ThreadFlags` = `THREAD_CREATE_FLAGS_CREATE_SUSPENDED` (0x1). The ntdll internal sets `w7=1` unconditionally. |
| stack[0] | `0x2106f90` | `[STACK 477]` word 0 | `ProcessParameters` pointer (heap, `RTL_USER_PROCESS_PARAMETERS`). |
| stack[1] | `0x7ffbf038` | word 1 | `CreateInfo` pointer. |
| stack[2] | `0x7ffbf090` | word 2 | `AttributeList` pointer. |

The `out` buffer around the two handle pointers is `0x7ffbf570` (`x0 - 8`): the ntdll internal zeroes
`0x68` bytes there and stores `0x68` at `out+0x00` (`0x1111a0..0x1111e0`). Additional stack words 3–6
(`0, 0, 2, 0` at `0x7ffbefb8..0x7ffbefd0`) are the local StdHandleInfo value (`2` at `0x7ffbefc8`) and
padding referenced by attribute 3; they are not syscall arguments.

### 3.1 `out` buffer (`0x68` bytes at `0x7ffbf570`) — what ntdll exposes to its caller

| Offset | Value seen | Meaning |
|---|---|---|
| `+0x00` | `0x68` | Structure size; set by ntdll internal. |
| `+0x08` | *(unwritten on failure)* | Process handle; kernel writes through `x0`. |
| `+0x10` | *(unwritten on failure)* | Thread handle; kernel writes through `x1`. |
| `+0x18` | *(unwritten on failure)* | `CLIENT_ID` (UniqueProcess + UniqueThread, 16 bytes); kernel writes through **attribute 0** (0x10003, `Value=0x7ffbf588`). `NtCreateUserProcess` itself returns handles; the attribute list carries the ClientId output. |
| `+0x28` | *(unwritten on failure)* | `IMAGE_INFO`, 0x40 bytes; kernel writes through **attribute 1** (0x6, `Value=0x7ffbf598`). |
| `+0x48` | *(unwritten on failure)* | Falls **inside** the 0x40-byte ImageInfo output (0x28+0x20). Tested only by `SmpExecuteImage`'s other callers on the non-`0x20` path (`ldr x8,[x20,#0x48]; cmp x8,#1`), **not** read on the smss path. |

`SmpStartCsr` on the success path reads its own stack copies at `[sp+0x58]` (ProcessHandle),
`[sp+0x60]` (ThreadHandle) and `[sp+0x68]` (ClientId.UniqueProcess, i.e. `out+0x18`). So the ProcessHandle
and ClientId are genuinely consumed by the parent's next statements; they cannot be left zero.

### 3.2 `PS_CREATE_INFO` at `0x7ffbf038` (at-event)

Captured in `[STACK 477]` words 19–29: `58 0 4 0 0 0 0 0 0 0 0`.

| Offset | Value | Notes |
|---|---|---|
| `+0x00` | `0x58` | `Size` (64-bit). ntdll internal writes `mov x8,#0x58; str x8,[sp,#0x98]` (`0x1111e4`). |
| `+0x08` | `0` | `State` = `PsCreateInitialState`. |
| `+0x10` | `4` (byte at `+0x10` OR'd with 4) | `InitFlags`/first union dword. ntdll internal: `ldrb w8,[sp,#0xa8]; orr w8,w8,#4; strb w8,[sp,#0xa8]` → the low byte at `+0x10` is set to 4 unconditionally. |
| `+0x14` | `0` | `AdditionalFileAccess`. |
| `+0x18..0x57` | `0` | Zeroed by ntdll; on success the kernel is expected to advance `State` (e.g. `PsCreateSuccess`) and fill the success union per the PS_CREATE_INFO contract. Parent ntdll returns immediately after the SVC and does not inspect it; smss does not read it on this path. Still part of the ABI — verify exact enum value/union layout in public headers (phnt) before coding. |

The end-of-run `[CREATE] CreateInfo` dump (`0x58` followed by `0x2106f80`, `0x2102000`, ...) is stale stack
memory and must be ignored.

### 3.3 `PS_ATTRIBUTE_LIST` at `0x7ffbf090` (at-event)

`TotalLength` is a 32-bit field at `+0` (qword `0x00000000000000a8` = 0xa8); entries start at `+0x08`, each
32 bytes: `{ULONG_PTR Attribute; SIZE_T Size; PVOID Value; PSIZE_T ReturnLength}`. `0xa8 = 8 + 5*32` → exactly
five entries. `[STACK 477]` word 30 = `0xa8`; words 31–47 capture entries 0–3 completely and the first
qword (Attribute) of entry 4. Entry 4's Size/Value/ReturnLength come from the ntdll builder at
`0x111374..0x1113a8`.

| # | Attribute | Size | Value | ReturnLength | Class (public phnt numbering; names inferred) | Evidence |
|---|---|---|---|---|---|---|
| 0 | `0x00010003` | `0x10` | `0x7ffbf588` = `out+0x18` | 0 | `PS_ATTRIBUTE_THREAD (0x10000)` \| `PsAttributeClientId (3)`; **output** 16-byte `CLIENT_ID` | words 31–34 (`10003 10 7ffbf588 0`) |
| 1 | `0x00000006` | `0x40` | `0x7ffbf598` = `out+0x28` | 0 | `PsAttributeImageInfo (6)`; **output** 0x40-byte `IMAGE_INFO` | words 35–38 (`6 40 7ffbf598 0`) |
| 2 | `0x00020005` | `0x38` | `0x21064d0` | 0 | `PS_ATTRIBUTE_INPUT (0x20000)` \| `PsAttributeImageName (5)`; **input**, Size = image-path **byte** length (0x38 = 56 = 28 UTF-16 chars), Value = path buffer | words 39–42 (`20005 38 21064d0 0`) |
| 3 | `0x0002000a` | `8` | `0x7ffbefc8` | 0 | `PS_ATTRIBUTE_INPUT` \| `PsAttributeStdHandleInfo (0xa)`; **input** pointer to dword value `2` (at `0x7ffbefc8`) | words 43–46 (`2000a 8 7ffbefc8 0`); value 2 from local stack words 5, vs internal `str w11=2` at `[sp+0x28]` |
| 4 | `0x00060011` | `1` | `0x61` (inline byte) | 0 | `PS_ATTRIBUTE_INPUT(0x20000)` \| `PS_ATTRIBUTE_ADDITIVE(0x40000)` \| `0x11` (ProtectionLevel); **input** byte `0x61` | Attribute qword = word 47 (`60011`); ntdll code: `ldr x8,#0x111490` (=0x60011); `mov x8,#1; str` Size; `mov x8,#0x61; str` Value; `str xzr` ReturnLength, then `w10++` (only when `w21 & 0x40`) |

Notes:

- Entries 0 and 1 are **outputs the kernel must fill** at `out+0x18` and `out+0x28`. Entries 2–4 are inputs
  the kernel must read/validate. A decoder must never mistake `Value` for a pointer when `Size<=8`; entry 4
  is the canonical inline case (ntdll stores `0x61` directly).
- Attribute numbering is read from public `PS_ATTRIBUTE_NUM`/`PS_ATTRIBUTE_*` constants; no PDB/symbol is
  present. The raw values and the observed behavior (e.g. `0x40` bit in `ProcessFlags` adding `0x60011`
  with byte `0x61`) are direct evidence.
- The other optional attributes the internal knows how to emit from the `RtlCreateUserProcessEx` options
  struct are **absent** here: `0x60000`/`0x60001`/`0x60002`/`0x20013`/`0x2000d`/`0x20012` only appear when
  the caller supplies the corresponding non-zero option fields or `params.Flags` bit 31. That is why the
  list has 5 entries, not more.

### 3.4 `RTL_USER_PROCESS_PARAMETERS` at `0x2106f90`

At call time (static builder `SmpExecuteImage` + surviving fields; the end-of-run copy is freed memory):

| Field | Observed | Notes |
|---|---|---|
| `ImagePathName` (`+0x60`) | `{Length=0x38, MaximumLength=0x3a, Buffer=0x21075e8}` | 28 UTF-16 chars = `C:\Windows\System32\smss.exe`. |
| `CommandLine` (`+0x70`) | `{Length=0x5e, MaximumLength=0x60, Buffer=0x2107628}` | 47 UTF-16 chars = 94 bytes = `C:\Windows\System32\smss.exe 10000008 10000004 ` (trailing space). |
| `Environment` (`+0x80`) | `0x21076a0` | Built by `RtlCreateProcessParametersEx` from the host environment (`WN_CMD`/SystemRoot etc. in `wnrealinit.cpp`). |
| `+0xb0`, `+0xc0`, `+0xd0` | three `{Count=0x20000, Buffer=0x2107688/0x2107690/0x2107698}`-shaped fields | Surviving heap strings; likely additional process-parameter path fields. Not central to the call. |
| `+0x00..+0x08` | **not trustworthy in the dump** | Freed-heap metadata. `RtlCreateProcessParametersEx` was called with `Flags=1` (`RTL_USER_PROC_PARAMS_NORMALIZED`) in `SmpExecuteImage`; `SmpExecuteImage` then ORs `params.Flags` with `0x40000`, `0x400000`, `0x20000` before the call. So at call time `params.Flags` is at least `0x460001`; do not validate against the stale dump. |

The kernel must **copy/consume** `ProcessParameters` during the call: the caller destroys it immediately
after return (`smss+0x1400014cc`). `ntdll` only reads `params.Flags` itself; it never validates the image
path or command line — the pointers/lengths are simply handed to the kernel.

### 3.5 `ProcessFlags=0x1c4` and `ThreadFlags=1`: how ntdll derived them

`SmpExecuteImage` (`smss+0x1200`) calls `RtlCreateUserProcessEx` with `w2 = 1` (`inherit`), options struct
at `sp+0x30`, out buffer `x20`. `RtlCreateUserProcessEx` (`ntdll+0x10f2b0`) computes the kernel
`ProcessFlags` as:

1. `w9 = 4` if `inherit != 0` else `0` → `PROCESS_CREATE_FLAGS_INHERIT_HANDLES (0x4)`;
2. if `ProcessParameters.Flags & 0x40000` → `w9 |= 0x80` (0x80 = `CREATE_SESSION` in public flags);
3. if `ProcessParameters.Flags & 0x400000` → `w9 |= 0x40` (0x40 = `PROTECTED_PROCESS` in public flags);
4. if `ProcessParameters.Flags & 0x800000` → `w9 |= 0x40000`;
5. internal `0x1110d0` then ORs `0x100` (`INHERIT_FROM_PARENT`) when `options.u16[+2] == 0`, and adds the
   `ProtectionLevel` attribute when `w6 & 0x40`.

Observed `0x1c4 = 0x100 | 0x80 | 0x40 | 0x4` matches exactly: inherit handles, create session,
protected process (hence the `0x60011 = 0x61` attribute), inherit from parent. `w22 = 0x1420` in
`SmpExecuteImage` (`0x1000 | 0x400 | 0x20`) is what set `params.Flags |= 0x400000` and `|= 0x40000`; it did
**not** contain `0x4000`/`0x8000`, so the other branches are not taken. `ThreadFlags=1` is fixed by the
ntdll internal (`w7=1`, suspended initial thread).

The public-flag *names* above are the standard `PROCESS_CREATE_FLAGS_*` values; the exact mapping inside
build 26300 is established by the static wrapper logic and the observed attributes, not by symbols.

### 3.6 What the parent does not do

The ntdll internal returns immediately after the SVC (`0x111430`: stack unwind + return; no post-call
struct inspection). It does not validate strings, does not retry, and does not modify `out` except through
the kernel's writes. Therefore the only actor that can fill the two handles, ClientId, ImageInfo, and
`CreateInfo.State` is the kernel's `NtCreateUserProcess`. On failure it writes nothing; the parent's
failure path then runs `RtlDestroyProcessParameters`, `RtlFreeUnicodeString(cmdline)`, cleanup
(`0x140014e70`: `NtClose(0x3c)`, `NtClose(0x40)`, `NtUnmapViewOfSection(0x3030000)`,
`NtClose(0x10000008)` — events 478–481), and the bugcheck helper (events 482–485, final
`exit_status=0xc0000002`).

---

## 4. smss side: who calls, and what child is created

### 4.1 Call chain (static, corroborated by event LRs)

```
main 0x140015a40 (argc>1? -> 0x1400173b0 child branch; argc<=1 -> initial instance)
  └─ SmpCreateInitialSession 0x1400156b0
       └─ SmpStartCsr 0x140002920            [event 471 wait at 0x140002bd4]
            ├─ 0x140014940: NtCreateSection (event 472), NtMapViewOfSection/NtCreateEvent×2 via 0x140002260
            │                                      (events 473–475; handle 0x10000008 mapped at 0x3030000; events 0x3c, 0x40)
            ├─ builds cmdline: g_2f380 + " %08x %08x " + original (empty)
            └─ SmpExecuteCommand 0x14000e240
                 └─ SmpExecuteImage 0x140001200   (at 0x14000e37c)
                      ├─ RtlCreateProcessParametersEx (IAT 0x1f408)
                      └─ RtlCreateUserProcessEx (IAT 0x1f410) at 0x1400014bc   [event 477]
                           └─ RtlCreateUserProcess? no: internal 0x1801110d0 -> NtCreateUserProcess (LR 0x180111430)
```

- `SmpCreateInitialSession` (`0x1400156b0`) zeroes a 0x150-byte request block, sets `struct+0x30 = -1`,
  `struct+0x28 = 5`, `struct+0x08 = [0x14002f468]` (0 on disk), and calls `SmpStartCsr(x0=&struct, 0, 0)`.
  On failure it calls the bugcheck helper `0x1400157d8` — that is events 482–485.
- `SmpStartCsr` takes its `x0>=1` branch (`0x140002bb8`) because `-1 >= g_2ec70 (=1)`; the
  `WN_BYPASS_SMSS_INIT` patch at `0x140014c70` was **not** exercised in this run. The failure cleanup
  (`0x140014e70`, events 478–481) is reached from its error path `0x140002eb8`.
- How `main` reaches `SmpCreateInitialSession` was **not resolved**: `0x1400156b0` has no direct BL/B
  caller and no qword pointer in the image, and `main`'s visible body calls other functions. This is an
  open static-analysis item (§9); it does not affect the event-477 decode, which is fixed by the LR chain
  and strings.
- The trace's `[SVCTAIL 472]` stack words at `sp=0x7ffbf3d0` show the `NtCreateSection` OA at
  `0x7ffbf3e0`: `{Length=0x30, RootDirectory=0, ObjectName=0, Attributes=2}` → the section handle
  `0x10000008` is created **inheritable** (`OBJ_INHERIT`). Event 463 shows `NtDuplicateObject(...,
  HandleAttributes=2, Options=9)` creating `0x10000004` also inheritable. Both handles the child receives
  in its command line are therefore inheritable in the parent — and must land in the child's handle table
  at the **same numeric values** because the command line hardcodes them as text.

### 4.2 The command line, byte for byte

- `main` initializes `g_2f380` (`0x14002f380`, a `UNICODE_STRING`) from its own `argv[0]` at
  `0x140015ccc–0x140015ce0` via `RtlInitUnicodeStringEx` (IAT `0x1f0a8`). In the host, `argv[0]` is
  built in `wnrealinit.cpp` (`root_full = u"C:" + u"\\Windows\\System32\\" + root.name`), i.e.
  `C:\Windows\System32\smss.exe` — **28 UTF-16 chars = 56 bytes = 0x38**, matching
  `ImagePathName.Length=0x38` and attribute 2 Size=0x38 exactly.
- `SmpStartCsr` allocates `w23 = g_2f380.Length + orig.Length + 0x28 = 56 + 0 + 40 = 96` bytes
  (`RtlAllocateHeap`), appends `g_2f380`, formats at `smss+0x140022a78` the UTF-16 format
  `" %08x %08x "` (leading and trailing space, 19 chars) with arguments
  `[control_block+0x18] = 0x10000008` and `[0x14002f458] = 0x10000004`, then appends the request block's
  original command (empty in this run). Result:
  `C:\Windows\System32\smss.exe 10000008 10000004 ` = 28 + 1 + 8 + 1 + 8 + 1 = **47 chars = 94 bytes =
  0x5e**, `MaximumLength=0x60` (96 bytes allocated). Both `CommandLine.Length=0x5e` and
  `ImagePathName.Length=0x38` in the dump match. The second hex value `0x10000004` is read from
  `g_2f458`, which after events 462–464 holds the duplicated inheritable handle to the shared
  session-data section mapped at `0x3020000`.
- boot-dependency's `smss-boot-map.md` independently reports a raw live-memory decode of the command line
  as `C:\Windows\System32\smss.exe 10000008 10000004`; this analysis did not re-run the probe but the
  lengths, host builder, format string, and handle values are all consistent.

### 4.3 Why the child is `smss.exe`, not `csrss.exe`

Evidence:

1. **Image is the parent's own `argv[0]`.** `g_2f380` is filled from `argv[0]` in `main`; the parent was
   started by the host as `C:\Windows\System32\smss.exe`. The kernel `ImagePathName` argument
   (`x0` of `RtlCreateUserProcessEx`, the 0x38/56-byte buffer at `0x21064d0`) is that same string; the
   `ProcessParameters.ImagePathName` heap copy is 0x38 bytes at `0x21075e8`. `csrss.exe` has no role in
   `SmpExecuteImage`'s arguments on this path.
2. **Length arithmetic excludes `csrss.exe`.** `C:\Windows\System32\csrss.exe` is 29 chars (58 bytes);
   the observed path length is 0x38 (28 chars), and the command line length 0x5e (47 chars) fits only
   `28 + " 10000008 10000004 "`. A `\SystemRoot\System32\smss.exe` spelling would be 29 chars and does
   not fit the host's `C:` builder or the observed 0x38.
3. **The two hex arguments are section handles, not session IDs/PIDs.** `0x10000008` is the handle
   returned by event 472 (`NtCreateSection`, OA inheritable) and mapped at `0x3030000` by event 473;
   `0x10000004` is `g_2f458`, the result of event 463's `NtDuplicateObject(..., HandleAttributes=2)`
   mapping the shared session-data section. Neither is a PID/session id; the session id `-1` sits in the
   request struct's `+0x30`, not in the command line.
4. **Consistent with the boot sequence described in `smss-boot-map.md`:** the first process launched by
   the initial smss is a second smss instance; child smss takes the `argc>1` branch at `0x1400173b0`
   (which then reads the initial command buffer and continues the session bootstrap). The `csrss.exe` /
   `wininit.exe` launches are later steps in the child (the strings `setupcl.exe`, `wininit.exe`,
   "SmpStartCsr", "SmpExecuteCommand", "SmpTerminateCSR" exist in smss, but the `csrss` launch was not
   reached, traced, or analysed here). **Distinguish evidence from inference:** the identity of *this*
   call's image is direct evidence; what the child does next is static inference plus
   `smss-boot-map.md`, not an observed run.

**Answer to "smss launching csrss, a session smss, or something else?": it is launching a child
`smss.exe` for the initial session (the session-manager instance), with the two section handles as
arguments. `csrss.exe` is not the image of this call.**

### 4.4 Why the current run stops exactly here

`NtCreateUserProcess` is unregistered in the baseline: `SyscallTable` has no handler for it, so the SVC
dispatcher returns `0xC0000002` (`STATUS_NOT_IMPLEMENTED`) and the trace logs that status. ntdll returns
it unchanged; `SmpExecuteImage` frees `ProcessParameters` and returns failure; `SmpStartCsr` runs the
cleanup (478–481) and returns failure; `SmpCreateInitialSession` calls the bugcheck helper (482–485);
the host fails the run with `exit_status=0xc0000002`. No fake success is involved today. (Coverage status
of `NtCreateUserProcess`, `NtResumeThread`, `NtCreateThread*` etc. is also recorded in
`nt-interface-ledger.md` and `threadpool-path.md`.)

---

## 5. What `NtCreateUserProcess` must actually produce for smss to continue

This section separates the **ABI contract** (what the syscall must read/write) from the **implementation
substrate** (what must exist for those writes to be true rather than fabricated).

### 5.1 Inputs to validate (read from guest memory before any side effect)

| Input | Observed value | Validation |
|---|---|---|
| `ProcessHandle`/`ThreadHandle` out pointers | `0x7ffbf578`/`0x7ffbf580` | non-NULL, writable 8-byte guest slots; write **only** on success; on failure leave untouched (observed `[MEM 477]` zero→zero). |
| desired access | `0x2000000` each | accept `MAXIMUM_ALLOWED`/supported bits for a process/thread handle; reject invalid combinations. |
| Process/Thread `OBJECT_ATTRIBUTES` | 0x30 bytes, `Attributes=0x200`, no name/SD/SQOS | validate `Length==0x30`; names are NULL (process/thread objects are not named here); do not dereference NULL `ObjectName`. |
| `ProcessFlags` | `0x1c4` | support observed bits `0x4` (inherit handles), `0x40` (protected), `0x80` (create session), `0x100` (inherit from parent); reject unsupported bits honestly (`STATUS_INVALID_PARAMETER`/`NOT_SUPPORTED`) rather than silently ignoring e.g. breakaway/suspended/large-pages flags. |
| `ThreadFlags` | `0x1` | `CREATE_SUSPENDED`: child initial thread must be created suspended; must not run before `NtResumeThread`. |
| `ProcessParameters` | `0x2106f90`; ImagePathName len 0x38 buf 0x21075e8; CommandLine len 0x5e buf 0x2107628; Environment 0x21076a0 | non-NULL; copy/consume during the call (caller frees right after return); read `ImagePathName`/`CommandLine`/`Environment` and retain for the child's PEB; handle the normalized layout (`Flags & 1`) as observed. |
| `CreateInfo` | `0x7ffbf038`, `Size=0x58`, `State=0`, `InitFlags=4` | validate `Size==0x58`/`>=0x58` and `State==PsCreateInitialState`; on success advance `State` (e.g. `PsCreateSuccess`) and fill the success union per contract (verify exact enum/union in headers); do not clobber `Size`. |
| `AttributeList` | `0x7ffbf090`, `TotalLength=0xa8`, 5 attrs | validate `TotalLength>=8`, each entry fully inside `TotalLength` (32 bytes each), no overflow; handle outputs and inputs by number; reject/ignore unknown entries per NT behavior, prefer explicit rejection for unsupported required inputs. |
| attribute 2 `ImageName` | `Size=0x38`, `Value=0x21064d0` | input; must be treated as path (length in bytes) and used to resolve the image; must match the `ProcessParameters.ImagePathName` semantics (28 chars). |
| attribute 3 `StdHandleInfo` | `Size=8`, `Value=0x7ffbefc8` → dword `2` | input; encode standard handles policy in child PEB/params. |
| attribute 4 `ProtectionLevel` | `Size=1`, `Value=0x61` (inline) | input; reflects protected-process (WinTcb-Light-looking) request; if WinDroid cannot model a protection level, decide honestly: reject creation as unsupported for protected processes rather than ignore a security-relevant flag, **or** record it as a documented research-only attribute. Do not claim PPL semantics. |
| `AttributeList` outputs | attr0 → `0x7ffbf588` (16 B), attr1 → `0x7ffbf598` (0x40 B) | kernel must write `CLIENT_ID` (UniqueProcess/UniqueThread) and `IMAGE_INFO`; honor `ReturnLength` if non-NULL (both are 0/NULL here); on failure do not write. |

### 5.2 Outputs and state the kernel must fill on success

1. **`*ProcessHandle` (`out+0x08`)** — a real handle in the caller's handle table referencing a new
   process object: unique PID, parent, session id (read by the next call), address space, image base,
   flags, exit status, handle table. It will be used by: `NtQueryInformationProcess(handle, 0x18)`,
   `NtSetInformationProcess(handle, 0x1d)` (on other caller paths), `NtWaitForMultipleObjects`,
   `NtTerminateProcess`, `NtClose`, `NtDuplicateObject` (csrsrv/wininit later).
2. **`*ThreadHandle` (`out+0x10`)** — a real handle to the initial thread object (TID, owning process,
   start context, suspend count = 1, TEB/stack). Used immediately by `NtResumeThread`, `NtClose`.
3. **`CLIENT_ID` at `out+0x18` (via attribute 0)** — `{UniqueProcess, UniqueThread}` (16 bytes). The
   parent stores `UniqueProcess` into its control block (`[ctx+0x38]`); it is not merely informational.
4. **`IMAGE_INFO` at `out+0x28` (via attribute 1)** — 0x40 bytes. Not read by `SmpExecuteImage` on the
   `0x20` path, but required by the ABI and by other `SmpExecuteImage` callers (`out+0x48` check). Fill
   from the actual mapped image (base/size/checksum/entry etc.) once accurately known; do not invent.
5. **`CreateInfo`** — `State` advanced from `PsCreateInitialState` to success and success-state fields
   filled per contract. The parent ntdll does not read it after the call; smss does not read it. Still
   ABI; verify exact layout (phnt `PS_CREATE_INFO`) before implementing.
6. **Handle inheritance** — with `ProcessFlags & 0x4`, the child's handle table must inherit the parent's
   inheritable handles. In this run that includes `0x10000008` (launch-control section, `OBJ_INHERIT`)
   and `0x10000004` (shared session-data section, duplicated with `OBJ_INHERIT`). Because the child
   command line literally tells it to use those hex values, the inherited handles must have the **same
   numeric values** in the child as in the parent. (Windows preserves inherited handle values; WinDroid's
   synthetic handle allocator and any per-process tables must reproduce that, or the child's
   `NtMapViewOfSection(0x10000008, ...)` will fail or, worse, hit a different object.)
7. **Cleanup on failure** — if any step after creating objects fails, undo them, close any handles
   (never leave them in the parent), do not write outputs, and return the real NTSTATUS. This is what
   the 478–481 cleanup path is designed to clean up on the parent side; the kernel must not leak half of
   a child.

### 5.3 Substrate that must exist before "success" is true

A return of `0` is only honest when all of the following exist; otherwise it is a synthetic result and
must be labelled as such:

- a **second address space/process context** (not the host's single in-process loader context), with its
  own PEB/TEB/stack/KUSER_SHARED_DATA view and its own copy of `ProcessParameters`/environment;
- the **real image mapped** into that address space (the same smss image, with relocations/imports as
  the existing loader requires) and an entry context that will execute the child's
  `LdrInitializeThunk` → loader init → `smss` entry (`argc>1` branch `0x1400173b0`);
- a **runnable/suspendable initial thread** and scheduler able to execute it when resumed (and to keep
  running the parent's wait), with distinct PID/TID visible in the trace;
- **handles** as above, plus a **wait mechanism** that actually blocks the parent and wakes it on child
  exit or the launch event (`0x3c`);
- child syscalls routed to the same kernel dispatcher with correct current-process/thread identity and
  address translation (each process's syscalls must read/write the right address space).

The existing host model is one guest thread in one address space (see §7); consequently the honest
milestone order is essentially `smss-boot-map.md` M0→M1→M2→M3, with this report adding the exact
process-creation contract to M1/M3.

---

## 6. Synthetic acknowledgement vs. real multi-process bring-up

"Smallest honest implementation path" has two very different readings; keep them apart.

### 6.1 What a synthetic acknowledgement is

A research-only change that makes `NtCreateUserProcess` return `STATUS_SUCCESS` and/or writes fake
handle values without creating a process/thread (possibly also faking the subsequent
`NtQueryInformationProcess(0x18)`, `NtResumeThread`, `NtWaitForMultipleObjects` so the parent goes
further). It may be gated behind a diagnostic environment variable and clearly logged.

### 6.2 What it would prove

- Only the parent's **control-flow after the call**: the order and arguments of the calls smss makes
  when it believes creation succeeded (the next call is `NtQueryInformationProcess(handle, 0x18)` at
  `smss+0x140002f68`; then `NtResumeThread` at `0x1400030f0`; then a 2-handle `WaitAny` at
  `0x140003168`). That can be useful as a **diagnostic trace experiment** to confirm static inference
  about the next group, and to observe what values smss expects (e.g. session id width/plausibility).
- It does **not** prove that a process was created, that an image was mapped, that any child code runs,
  that handles denote anything, that waits block/wake, or that `smss` boot progressed. No child exists;
  any handle written is fake; any "wait" that returns is fabricated; the trace would be
  indistinguishable from a real `0` at the syscall boundary unless explicitly labelled.

### 6.3 What it would actively harm

- **False boot claims.** A run ending `exit_status=0` or reaching further events would look like
  progress while nothing ran. The project's honesty boundary (see `smss-boot-map.md` §7, `threadpool-path.md`)
  forbids reporting synthetic success as implementation.
- **Poisoned later bring-up.** A fake handle value may later be accepted by lenient validators, or
  collide with a real handle; an "ack" that skips `CreateInfo`/attributes leaves the caller with wrong
  state that shows up as mysterious failures later. Kernel-mode-style "fail closed" means outputs
  remain untouched on failure; once you start writing outputs without backing objects you lose the
  invariant tests rely on.
- **Compounding fakes.** Because smss immediately calls three more interfaces, an ack must also fake
  those to reach further; each fake adds another behavior the real implementation must later undo.
  In particular the `WaitForMultipleObjects(2)` must eventually block; a fake non-blocking success
  hides the deadlock/ordering work and would be contradicted the moment real blocking waits land.
- **Security-relevant inputs get dropped.** `ProtectionLevel=0x61` (protected-process request) is a
  real input; ignoring it while claiming success is misleading even as research.

### 6.4 The honest minimum, in order

1. **M1 (now):** register `NtCreateUserProcess` with a decoder/validator that reads and logs the 11
   arguments and the five attributes, returns `STATUS_NOT_IMPLEMENTED` (or `STATUS_NOT_SUPPORTED` for
   unsupported flags), writes nothing, and has unit tests for malformed pointers/sizes/attributes and
   "outputs untouched on failure". This is the state the tree is moving to; it makes progress
   observable without pretending. (At the time of writing, this is assigned to boot-dependency; the
   files were not yet present in the tree I inspected.)
2. **M2:** real thread runtime, blocking waits, worker factory (threadpool-path W1–W5; smss-boot-map M2).
3. **M3:** real create — objects, address space, image map, params, initial suspended thread, handles,
   inheritance, outputs, then `NtQueryInformationProcess(0x18)`, `NtResumeThread`, blocking
   `NtWaitForMultipleObjects(2)`, and the child `smss` executing its loader init and `argc>1` branch.
   Measured by a fresh trace with two PIDs/TIDs and the child's own syscalls, not by one status value.
4. After M3, `csrss`/`wininit` (M4/M5 in `smss-boot-map.md`) — out of scope for this report.

A "synthetic acknowledgement" could be a labelled M0/M1 diagnostic to observe the next call sequence;
it must not be counted as process-creation progress, and it is not the smallest honest *implementation*.
The smallest honest implementation that actually lets smss continue without lying is M1 + the real
substrate required for M3 (or an honest failure until then).

---

## 7. Next five likely blockers after the call

Ordered by when they would fire if event 477 genuinely returned success. Host behavior below is from
inspection of `host/src/wnrealinit.cpp` and the core at the stated commits; line numbers are approximate
and may shift as the M1/thread-runtime work lands.

| # | Where it fires (smss address / LR) | What smss does | Current WinDroid behavior | Why it blocks / what is needed |
|---|---|---|---|---|
| 1 | `smss+0x140002f68` (`NtQueryInformationProcess(ProcessHandle, 0x18, &sid, 4, NULL)`) | `SmpStartCsr` reads the child's session id right after create; on failure it calls `NtTerminateProcess(child, status)`, `NtClose(child)`, `NtClose(thread)` | Host `handle_query_information_process` accepts only pseudo handle `-1` (and `0` under `WN_BYPASS_SMSS_INIT`) and classes `0x24`, `0x0`, `0xC`; a real child handle or class `0x18` → `0xC0000002` (real handle also invalid: `0xC0000008`) | needs a real process object behind the handle and a class-keyed dispatch; class `0x18` (`ProcessSessionInformation`) returns a 4-byte session id; size mismatch → `0xC0000004`, wrong-type/invalid → `0xC0000008`. This is the very next syscall after 477. |
| 2 | `smss+0x1400030f0` (`NtResumeThread(ThreadHandle, 0)`), then `NtClose(ThreadHandle)` at `0x140003108` | resumes the initial suspended thread (created with `ThreadFlags=1`), closes the thread handle | no `NtResumeThread`/`NtCreateThread`/`NtCreateThreadEx` handler anywhere; no thread objects; host has one guest thread; `WN_SYNC_TP` only inlines threadpool callbacks | needs a real suspended thread object with its own context/TEB/stack and a scheduler that can start it; `NtResumeThread` must only succeed for a real runnable thread. Faking this is exactly the "resume without a thread" lie the boot map warns against. |
| 3 | `smss+0x140003168` (`NtWaitForMultipleObjects(2, {child process handle, event 0x3c}, WaitAny=1, alertable=0, timeout=NULL)`) | waits until the child exits or the launch event `[ctx+0x20]=0x3c` is signalled; on failure returns `0x103` | host `handle_wait_for_multiple_objects` supports only `count==1` (delegates to single-object handler); `count==2` → `NOT_IMPLEMENTED`; waits never block in the current model | needs real blocking multi-object waits tied to object state: process handle signals on exit; event `0x3c` (SynchronizationEvent created at event 474) signals via `NtSetEvent`; need wake-up on signal/termination, WaitAny/WaitAll semantics, timeout/alertable handling, and a scheduler that can suspend the parent while the child runs. |
| 4 | child execution (no single address; the child's first syscalls; child `smss` `argc>1` branch `0x1400173b0`; ntdll loader init pattern of events 0–229) | the second `smss.exe` must run its own loader initialization in its own address space with its own PEB/TEB/KUSER_SHARED_DATA/ProcessParameters, then read the two sections and continue session bootstrap | host runs the image in-process on a single guest thread with one PEB/TEB/address space, invoked synchronously (`wn_call_windows` in `wnrealinit.cpp`); the loader has no per-process address space, no second guest thread, no per-process loader context; child path was not reached | the largest item: per-process address space, image mapping/relocation into it, params/environment copy, initial context (`PC=RtlInitializeThunk`/entry, `x0=PEB`, `x18=TEB`, stack), loader init in the child, dispatch of child syscalls with correct current process/thread and address-space translation. Depends on thread runtime + scheduler (blocker 2) and on loader work (WP8). |
| 5 | handle/object lifecycle everywhere (the failure branches plus every later `NtClose`/`NtWait`/`NtTerminateProcess`/`NtDuplicateObject`) | parent closes thread/process handles, terminates child on error, waits on process handle; child uses inherited section handles; later csrsrv/wininit duplicate handles and wait on processes | core `ObjectManager` holds only `Event`/`Mutant`/`Semaphore`, handles start at 4 in one global table; host probe overlays synthetic handles (`0x50000000+`) for IoCompletion/worker/timer/ALPC/env/token/dir/pipe kinds; `NtDuplicateObject` duplicates only the same guest handle value for file/synthetic/section; `NtTerminateProcess` only pseudo `-1`/`0`; `NtClose` handles synthetic refs then kernel table | needs Process/Thread/Section objects in a per-process handle table (or an explicitly per-process ownership model), handle inheritance at stable values (`0x10000004`, `0x10000008`), cross-process `NtDuplicateObject`/section mapping, `NtTerminateProcess` on real handles with access checks, `NtClose`/wait validation by object type, and object lifetime/signaling (process exit wakes waiters). Must not let synthetic 0x50000000 handles masquerade as real process/thread handles. |

Notes on ordering: blocker 1 fires immediately (within `SmpStartCsr`, before `NtResumeThread`), and its
failure branch itself calls `NtTerminateProcess(child, ...)` + `NtClose(child/thread)` — handled
pseudo-only today — so even the *error* path after a fake success needs real handle semantics. Blocker 3
is where real blocking waits meet the single-threaded host; per `smss-boot-map.md`, event 403's event
`0x38` was created Notification/initial-state 1, so event 471 returns immediately and is harmless, but the
2-handle wait at `0x140003168` genuinely must block until child exit or event `0x3c`. Blockers 4–5 are
not independent: the child cannot run without both an address space and valid inherited handles, and
the parent cannot wait correctly without process-exit signaling. `NtOpenThreadToken`/`NtRaiseHardError`/
`NtPowerInformation(0x5e)` at the bugcheck path are failure diagnostics, not blockers on the success path.

---

## 8. Module-level work packages for parallel developers

Aligned with `smss-boot-map.md` WP1–WP8 and `threadpool-path.md` W1–W6. Each package can be owned by one
developer; dependencies are the only ordering. "Must not" lines are the honesty boundary.

| ID | Package | Primary scope / candidate files | Depends on | Can start now | Acceptance (observable) | Must not |
|---|---|---|---|---|---|---|
| P0 | **Fail-closed `NtCreateUserProcess` decoder + handler (M1)** — assigned to boot-dependency | `include/windroid/process_creation.hpp`, `src/process_creation.cpp`, `tests/test_process_creation.cpp`, minimal registration/adapter in `host/src/wnrealinit.cpp`; at-event log of image/cmdline/flags/attrs | — | yes (in progress) | event 477 bound & decoded; returns `STATUS_NOT_IMPLEMENTED`/`NOT_SUPPORTED`; outputs untouched; malformed inputs rejected with exact status; unit tests; "would launch" log shows image + both section-handle args | must not return success or write handles; must not treat stale end-of-run dumps as input (decode live pointers at call time; handle the 3 stack args from guest SP). |
| P1 | **Process/thread objects + per-process handles** (WP1 core + WP5 handle plumbing) | `include/windroid/process.hpp`/`process_manager.*` or extension of `object_manager.*`; ObjectType Process/Thread; per-process handle table or explicit ownership; handle-access/type checks; `NtClose`/`NtDuplicateObject`/`NtTerminateProcess` on real handles; handle inheritance at stable values | design agreed with P0; partially independent | yes (object records/validation can start; inheritance/sections need P4) | unit tests: create process/thread records, handle validation by type, close/dup semantics, outputs untouched on failure; no 0x50000000 fake kinds for process/thread | must not write handles without backing objects; must not let pseudo/synthetic handles validate as Process/Thread; no cross-process duplicate before address spaces exist. |
| P2 | **`NtQueryInformationProcess`/`NtSetInformationProcess` class dispatch** (WP1) | split the monolithic host handlers into per-class dispatch keyed by real handle type; implement `0x18` (`ProcessSessionInformation`, 4 B) and `0x1d` (`ProcessBreakOnTermination`, 4 B) against process records; keep `0x24/0/0xC`; buffer-length and access validation | P1 records (dispatch scaffolding can start earlier) | yes (dispatch table/tests against stubs, then wire to P1) | trace after real create: `QIP(child,0x18)` → 0 with parent's session id; negative: bad size → `0xC0000004`, wrong handle → `0xC0000008`, unknown class → `0xC0000002`; no change to pre-477 trace | must not answer 0x18 from a constant for every handle; must not accept a fake handle. |
| P3 | **Thread runtime + scheduler + blocking waits + resume** (WP2/WP3; threadpool-path W1–W5) | per-thread trap context/TEB/stack; thread objects; `NtResumeThread`/`NtSuspendThread`/`NtCreateThreadEx`/`NtTerminateThread`; blocking `NtWaitForSingleObject`/`NtWaitForMultipleObjects` (WaitAny/WaitAll, 2+ handles), wake on event/termination; integrate with `NtSetEvent`/`NtTerminateProcess` | thread-runtime work already in flight (`host/src/thread_runtime.hpp`, `thread_runtime` commits); P1 thread records; P3/P4 in touch | partially now (thread runtime already started by others) | `TpPostWork` callback runs on a distinct guest thread with `WN_SYNC_TP` unset; `ResumeThread` starts a suspended thread; 2-handle WaitAny blocks and wakes when child exits or event 0x3c signals; unit tests for wait/wake, WaitAny/WaitAll, timeout; `WN_SYNC_TP` documented diagnostic-only | must not return success for waits whose condition is not met; must not "resume" without a runnable thread; must not claim threads from `WN_SYNC_TP`. |
| P4 | **Per-process address space + image mapping + second loader instance** (WP5/WP8) | multi-instance `AddressSpace`; map real image (`SEC_IMAGE`) at preferred base with relocations into child; per-process PEB/TEB/KUSER_SHARED_DATA/ProcessParameters+environment; initial CONTEXT and `LdrInitializeThunk` entry; route child syscalls with current process/thread + address-space translation; loader init for the second smss | P1 process records; P3 threads/scheduler (can prototype address-space API in parallel) | partially now: design/API + unit tests for multi-address-space mapping with a synthetic second space can start; real child execution needs P1/P3 | child smss reaches its entry and issues syscalls under a distinct PID/TID; child `argc>1` branch `0x1400173b0` runs; memory in child contains copied `ImagePathName`/`CommandLine`/Environment; parent sees child through handles; no host-global mutable state leaking between processes | must not map an image without real bytes; must not claim a "process" sharing the host address space; must not treat WN_SYNC_TP inline callback as child execution. |
| P5 | **Cross-process sections & handle inheritance** (WP5/WP1) | section objects shared between address spaces; inheritable handles copied into child at same numeric values (0x10000004, 0x10000008); `NtMapViewOfSection`/`NtUnmapViewOfSection`/`NtCreateSection` per-process views of the same backing pages; `NtDuplicateObject` cross-process; `NtTerminateProcess(child)` signals waiters; `NtClose` on inherited copies | P1 handle model; section/address-space abstraction from P4 (can design/test the section-sharing part in parallel with P4) | partially now (section object/backing sharing abstraction independent of full loader) | child can `NtMapViewOfSection(0x10000008)` and `0x10000004` and see parent-written data (launch-control bytes, shared-session-data strings); duplicate/close/exit wake semantics tested; inherited handle values identical to parent's | must not copy handle tables by value without object/sharing semantics; must not fake cross-process mapping as a second view into the single host address space. |
| P6 | **Integration, trace instrumentation, assertions** (M0/M3 glue; can be a light parallel track) | event-477 handler logs the decoded image/cmdline/flags/attr summary on every run (so strings no longer only in `[CREATE]` dumps); a log parser/assertion script (`tools/smss_boot_assertions.py` per boot-map) checking: event 477 status, absence of 478–481/482–485 on success, QIP 0x18, ResumeThread, WaitForMultipleObjects(2), distinct PIDs/TIDs, child loader events; docs/ledger updates | P0 for logs; P1–P5 for assertions; can be drafted now against existing logs | yes now | assertion script reproduces current M0 state (477 → `0xc0000002`, cleanup 478–481, bugcheck 482–485) and later gates each milestone; fresh raw trace attached as evidence per milestone | must not encode "success" as merely `477 -> 0x0`; must not mark synthetic-success runs as passed. |

Suggested parallelism: **P0 + P2-scaffolding + P6** immediately; **P1** next; **P3 and P4/P5** are the
critical path to real M3 and must coordinate with the existing thread-runtime work and registry work
(WP4). Ownership of `host/src/wnrealinit.cpp` should remain with whoever lands P0 (boot-dependency) to
avoid concurrent edits; P1–P5 primarily touch portable core modules and tests, not the probe overlay,
except the final wiring adapter (keep that wiring minimal and reviewed by the P0 owner). `smss-boot-map.md`
§8 gives the phase gates (M0–M5) and the full WP1–WP8 dependency map; this table is the process-creation
slice of it.

---

## 9. Open questions and limits of this report

- **No probe was re-run.** All runtime statements are derived from the two existing `WN_SYNC_TP=1`
  traces (`smss-sync-tp.txt`, `smss-create-detail.txt`, `smss-sync-tp-detail.txt`) and static
  disassembly. The child identity is static + byte-length evidence (plus boot-dependency's reported
  live-memory decode); the child's *subsequent* behavior is inference from `smss-boot-map.md` and was not
  observed.
- **Caller of `SmpCreateInitialSession` (`0x1400156b0`) is unresolved.** It has no direct BL/B caller
  and no pointer qword in the image; how `main` reaches it (via an indirect registration/callback path)
  remains open. This does not change the event-477 argument decode or the call chain below it.
- **`0x1400137c0` identity is unresolved**: it is a helper (queries processor info) called by
  `SmpExecuteImage` before building the options struct; only its effect matters here: `u16[options+2]`
  must have been 0 (so `ProcessFlags` bit 0x100 is set and no extra attribute is added), implying its
  return + 1 truncated to 0. Its exact return value/semantics were not proven; no attribute from it is
  present in the observed list.
- **Enum names / CreateInfo success layout** (`PsCreateSuccess`, `PS_CREATE_INFO` union) are cited from
  public NT header knowledge, not from PDB symbols or a local Windows SDK header in this repo. Verify
  against phnt or the Windows SDK before implementing M3; the *initial* state values (`Size=0x58`,
  `State=0`, `InitFlags=4`) and the five attributes are direct at-event evidence.
- **Public flag names** (`PROCESS_CREATE_FLAGS_*`, `THREAD_CREATE_FLAGS_CREATE_SUSPENDED`) are inferred
  from the standard values; the bit→behavior mapping (`0x1c4` → inherit/session/protected/inherit-from-
  parent, with `0x60011`/0x61) is direct from ntdll's wrapper static code and the observed attributes.
- **The M1 scaffold** is assigned to boot-dependency and was not yet present in the tree at the time of
  writing; this report does not claim it exists. My only writes are this new report file and a
  one-row index entry in `docs/research/README.md`; no source/test/probe files were touched by me.
- **Addresses/lengths are stable for the supplied binary build** (smss 203,616 B; ntdll build
  26300.9457 per `smss-boot-map.md`). A different build will change RVAs and possibly internal
  layouts; the *observable* event-477 values (lengths, attributes, flags) should be re-validated against
  the trace if the binary changes.
- `csrss.exe`/`wininit.exe` launches, ALPC, registry-driven startup, and the child's `0x1400173b0` path
  are beyond this call and are mapped in `smss-boot-map.md` (M4/M5, WP3/WP4/WP6) — not claimed here.

---

## Appendix A — Reference addresses used

**ntdll.dll** (base `0x180000000`, build 26300.9457):
`NtCreateUserProcess` RVA `0x1d50`; `RtlCreateUserProcess` `0x10f250`; `RtlCreateUserProcessEx`
`0x10f2b0`; internal builder `0x1110d0`; SVC return address in trace `0x180111430`; constants at
`0x111458..0x111498`: `0x10003`, `0x20005`, `0x2000a`, `0x60001`, `0x20013`, `0x2000d`, `0x60002`,
`0x60011`, `0x20012`. The internal's call site (`0x111424..0x11142c`): `x0=&out+8`, `x1=&out+0x10`,
`w2=w3=0x2000000`, `x4=&ProcessOA (sp+0x68)`, `x5=&ThreadOA (sp+0x38)`, `w6=ProcessFlags`, `w7=1`,
`stack[0]=x22` (params), `stack[1]=&CreateInfo (sp+0x98)`, `stack[2]=&AttributeList (sp+0xf0)`.

**smss.exe** (base `0x140000000`, 203,616 B):
`main 0x15a40`; `SmpCreateInitialSession 0x156b0`; `SmpStartCsr 0x2920`; `SmpExecuteCommand 0xe240`;
`SmpExecuteImage 0x1200`; `SmpExecuteImage` call to `RtlCreateProcessParametersEx` `0x1288..0x12a8`;
call to `RtlCreateUserProcessEx` `0x14bc`; `RtlDestroyProcessParameters` `0x14cc`; control-block init
`0x2260`; allocator `0x14940`; cleanup `0x14e70`; bugcheck helper `0x157d8`; format string
`0x140022a78` (`" %08x %08x "`); global `g_2f380` `0x14002f380`; `g_2f458` `0x14002f458`;
`g_2ec70`/`0x2ec78`; strings `SmpStartCsr` `0x140022a90`, `SmpCreateInitialSession` `0x140022960`.

IAT offsets used: `0x14001f408` `RtlCreateProcessParametersEx`; `0x14001f410`
`RtlCreateUserProcessEx`; `0x14001f418` `RtlDestroyProcessParameters`; `0x14001f3b8`
`NtCreateSection`; `0x14001f3c0` `NtMapViewOfSection`; `0x14001f3c8` `NtUnmapViewOfSection`;
`0x14001f3d0` `NtDuplicateObject`; `0x14001f0a8` `RtlInitUnicodeStringEx`; `0x14001f108`
`RtlAppendUnicodeStringToString`; `0x14001f0d0` `RtlAppendUnicodeToString`; `0x14001f070`
`RtlAllocateHeap`; `0x14001f030` `NtClose`; `0x14001f230` `NtSetInformationProcess`.

## Appendix B — At-event `[STACK 477]` (48 words, `sp=0x7ffbefa0`)

From `D:\windroid-iso-work\smss-sync-tp-detail.txt` line 1475:

```
2106f90 7ffbf038 7ffbf090 0 0 2 0 30 0 0 200 0 0 30 0 0 200 0 0
58 0 4 0 0 0 0 0 0 0 0
a8 10003 10 7ffbf588 0 6 40 7ffbf598 0 20005 38 21064d0 0 2000a 8 7ffbefc8 0 60011
```

| Word index | Address | Value | Interpretation |
|---|---|---|---|
| 0–2 | `0x7ffbefa0`–`0x7ffbefb0` | `0x2106f90`, `0x7ffbf038`, `0x7ffbf090` | stack args: ProcessParameters, CreateInfo, AttributeList |
| 3–6 | `0x7ffbefb8`–`0x7ffbefd0` | `0`, `0`, `2`, `0` | local value 2 for StdHandleInfo at `0x7ffbefc8` (attr 3 Value) |
| 7–12 | `0x7ffbefd8`–`0x7ffbf000` | `0x30`, `0`, `0`, `0x200`, `0`, `0` | ThreadObjectAttributes: Length=0x30, RootDirectory=0, ObjectName=0, Attributes=0x200, SD=0, SQOS=0 |
| 13–18 | `0x7ffbf008`–`0x7ffbf030` | `0x30`, `0`, `0`, `0x200`, `0`, `0` | ProcessObjectAttributes: same shape |
| 19–29 | `0x7ffbf038`–`0x7ffbf088` | `0x58`, `0`, `4`, `0`, `0`, `0`, `0`, `0`, `0`, `0`, `0` | CreateInfo: Size=0x58, State=0, InitFlags=4 (+0x10), AdditionalFileAccess=0 (+0x14), zeros |
| 30 | `0x7ffbf090` | `0xa8` | AttributeList.TotalLength (= 8 + 5×32) |
| 31–34 | `0x7ffbf098`–`0x7ffbf0b0` | `0x10003`, `0x10`, `0x7ffbf588`, `0` | attr 0: ClientId output, 16 B at out+0x18 |
| 35–38 | `0x7ffbf0b8`–`0x7ffbf0d0` | `0x6`, `0x40`, `0x7ffbf598`, `0` | attr 1: ImageInfo output, 0x40 B at out+0x28 |
| 39–42 | `0x7ffbf0d8`–`0x7ffbf0f0` | `0x20005`, `0x38`, `0x21064d0`, `0` | attr 2: ImageName input, 0x38 B at `0x21064d0` |
| 43–46 | `0x7ffbf0f8`–`0x7ffbf110` | `0x2000a`, `8`, `0x7ffbefc8`, `0` | attr 3: StdHandleInfo input, pointer to dword 2 |
| 47 | `0x7ffbf118` | `0x60011` | attr 4: ProtectionLevel input (Size=1, Value=0x61, ReturnLength=0 from ntdll code at `0x111374..0x1113a8`) |

Cross-check: the end-of-run `[CREATE]` dump in `smss-create-detail.txt` lists matching
OBJECT_ATTRIBUTES and attribute-list `TotalLength=0x0a` is **wrong/stale**; trust word 30 = `0xa8` and
the per-attribute words above.

## Appendix C — Reproducing the key static checks

- `smss.exe` at `D:\windroid-iso-work\expand\Windows\System32\smss.exe`, `ntdll.dll` at
  `D:\windroid-iso-work\win\Windows\System32\ntdll.dll` (user-supplied, outside repo).
- ntdll: disassemble RVA `0x10f250..0x10f350` (wrapper), `0x10f2b0..0x10f3b0` (`RtlCreateUserProcessEx`),
  `0x1110d0..0x111454` (internal builder); check constants at `0x111458..0x1114a0`.
- smss: disassemble `0x140001200..0x140001690` (`SmpExecuteImage`), `0x140002920..0x140003300`
  (`SmpStartCsr`), `0x14000e240..0x14000e400` (`SmpExecuteCommand`), `0x140014940..0x140014b40`,
  `0x140014e70..0x140015000`, `0x1400156b0..0x140015800`, `0x140015a40..0x140015d00` (`main`), and the
  format string at `0x140022a78`. Scratch scripts: `D:\windroid-iso-work\smss-x*.py`, `nt-verify*.py`.
- Raw evidence lines: `smss-create-detail.txt` lines ~1360–1486 (events 471–485, `[CREATE]`),
  `smss-sync-tp-detail.txt` line 1475 (`[STACK 477]`), `smss-sync-tp.txt` (all 486 events).

---

*Prepared by the `proc-create` analysis track; report-only, no code changes. This file is new; the only
other edit is a one-row index entry in `docs/research/README.md`. Do not cite the end-of-run
`[CREATE]` CreateInfo/AttributeList or freed ProcessParameters header values as evidence of call-time
state.*
