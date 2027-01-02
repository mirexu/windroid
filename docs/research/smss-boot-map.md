# SMSS boot map: from the real `smss.exe` onward

Status: **analysis only, read-only work; no code was changed for this report and no boot is claimed.**
Report written 2027-01-02 against `D:\code\WinDroid` on branch `bringup/smss-real-image`.
Baseline requested: `4c79bcd` ("wip: checkpoint real-image smss bring-up experiments").
While this analysis ran, other agents advanced the shared branch to `11eea1f`
(`docs: separate thread runtime from threadpool diagnostics`), with `53d8322`
("core: honour MEM_TOP_DOWN in extended allocation") and untracked registry files
(`src/registry_tree.cpp`, `src/registry_services.cpp`, `src/registry_syscalls.cpp`,
`include/windroid/registry.hpp`, `tests/test_registry_tree.cpp`). The facts below are
labelled with the commit/artifact they come from; register/handler inventories are those of
the baseline `4c79bcd` plus the NT interface ledger committed at `60e4ffe`
(`docs/research/nt-interface-ledger.md`).

Evidence used (all under `D:\windroid-iso-work` unless noted):

| Evidence | Use |
|---|---|
| `smss-sync-tp.txt` (49,442 B; 486 `WNTRACE` events 0..485) | primary event timeline, all ssn/result/lr/x0-x4 |
| `smss-create-detail.txt` (136,378 B) | `[SVCTAIL]` names, `[ARGS n]` x3..x7, `[CREATE]` memory decode at event 477 |
| `smss-sync-tp-detail.txt` | same detail decode for the second run |
| `smss-frames.txt` | stack frames near events |
| `win\Windows\System32` (user-supplied build 26300.9457), `expand\Windows\System32` | real binaries analysed with pefile/capstone |
| `docs/research/nt-interface-ledger.md`, `threadpool-path.md`, `registry-subsystem.md`, `real-windows-images.md`, `docs/roadmap.md` | existing coverage and sibling work (other agents) |
| `smss_full.txt` in `%TEMP%` (from this analysis) | linear disassembly of `smss.exe .text` for follow-up |

No probe was re-run in this task (read-only; no build). All "trace" statements are from
the two existing `WN_SYNC_TP=1` logs and the static disassembly.

Companion notes: thread-runtime and worker-factory work is mapped in
[`threadpool-path.md`](threadpool-path.md); registry extraction is mapped in
[`registry-subsystem.md`](registry-subsystem.md); interface status and ownership proposal
are in [`nt-interface-ledger.md`](nt-interface-ledger.md). This document does not replace
them; it maps the *boot dependency chain* starting at the one real failing call.

---

## 1. Bottom line

1. Under `WN_SYNC_TP=1`, real `smss.exe` (build 26300.9457, SHA-256 `DF35F0056FFE04EA…`,
   203,616 bytes, ARM64 native subsystem) executes 486 NT syscalls, all through the
   single host guest thread. The last successful one is event 476
   (`NtAllocateVirtualMemoryEx`); event **477 `NtCreateUserProcess` → `0xC0000002`
   (`STATUS_NOT_IMPLEMENTED`)** is the only call that stops it.
2. `NtCreateUserProcess` is **not registered at all** in baseline `src/`, `include/`,
   `host/src/` (grep for `CreateUserProcess|CreateProcess` is empty; still empty at
   `11eea1f`). Unbound services return `STATUS_NOT_IMPLEMENTED` from the trap dispatcher,
   which is exactly the `0xC0000002` recorded in the trace. This is a process-creation
   gap, not a threadpool gap — see `threadpool-path.md` §2.4.
3. The failing call is not an early probe. It is `SmpStartCsr` (embedded string at
   `0x140022a90`, function at RVA `0x2920`) launching a **second `smss.exe` instance**:
   - image path = the same 28-char path global `0x14002f380` that the parent initialised
     from its own argv (`0x140015ccc`, `RtlInitUnicodeStringEx(&0x14002f380, argv-ish)`);
   - command line built as `"<path> %08x %08x "` (format string at `0x140022a78`) + empty
     tail (`[session+0x34]=0` in this run), giving the byte lengths seen by the child:
     `ImagePathName.Length=0x38` (28 chars), `CommandLine.Length=0x5e` (47 chars =
     28 + `" 10000008 10000004 "`). Raw live-memory decode showed
     `C:\Windows\System32\smss.exe 10000008 10000004`; section handles `0x10000008`
     (launch-control pagefile section) and `0x10000004` (initial command-buffer section)
     are passed as hex text.
   So after `NtCreateUserProcess` succeeds, the **next process to run is `smss.exe` again**
   (child instance, argc>1 branch at `0x1400173b0`), not `csrss.exe` directly. `csrss.exe`,
   `wininit.exe`, `winlogon.exe` are launched by the child instance after it reads the
   initial command buffer — those paths were not reached and are not analysed beyond their
   import needs.
4. Immediately after a successful create, the parent needs more than the single syscall:
   `NtQueryInformationProcess(ProcessSessionInformation=0x18)` (`0x140002f68`),
   `NtResumeThread(thread, 0)` (`0x1400030f0`), and a **blocking
   `NtWaitForMultipleObjects(2, {process, event}, WaitAny=1)`** (`0x140003168`).
   Unless those exist with real semantics, a `0` return from `NtCreateUserProcess` would
   only move the failure one call later (or produce a fake child).
5. The trace already shows two layers of "synthetic success" that must not be mistaken for
   boot progress: threadpool/ALPC/registry/token handlers return `0` from the host with no
   real scheduler, port queue, value store or token state (details in §6). With real
   blocking waits, one latent dependency becomes visible: event `0x38` created at event 403
   is a NotificationEvent with `InitialState=1`, so event 471 returns immediately; the
   wait at `0x140003168` will **not** return immediately once real waits exist.
6. Phased plan in §8: first make the failure explicit and fail-closed (M0–M1), then build
   process/thread objects + real scheduler/waits (M2), then real create + child `smss.exe`
   load (M3), then child→`csrss`/`wininit` + ALPC (M4), then `wininit`/registry/services
   (M5). Nothing before M3 is allowed to report `NtCreateUserProcess` success.

---

## 2. What runs today (observed timeline)

Two phases, one guest thread, `WN_SYNC_TP=1` patches `ntdll!TpPostWork` to call the
work-item callback inline and `TpWaitForWork` to `ret` (see `threadpool-path.md` §2.1).
The trace has 486 calls; `WNTRACE n ssn=… -> status lr=… x0..x4`. `[SVCTAIL]` names come
from `smss-create-detail.txt`.

### 2.1 Loader/runtime phase — events 0–229 (inside `ntdll`)

All LR addresses are `0x1800xxxxx` (ntdll) except event 230. This is ntdll loader
initialisation for the smss process: object/event/section setup, registry probes,
locale/known-DLL probing, one `NtProtectVirtualMemory` cluster, and — repeated four
times — ntdll's loader-time `TpAllocPool`/worker-factory setup that only completes
because `WN_SYNC_TP` runs callbacks synchronously:

- events 43–229 include 10 `NtCreateWorkerFactory` / 8 `NtCreateIoCompletion` /
  many `NtCreateTimer2`, `NtCreateWaitCompletionPacket`, `NtAssociateWaitCompletionPacket`,
  `NtSetInformationWorkerFactory`, `NtShutdownWorkerFactory`, `NtClose`
  (census in `threadpool-path.md` §2.3; host handlers return success synthetically).
- early failures already present and tolerated by loader/threadpool: `NtQueryPerformanceCounter`
  probes, `NtQuerySystemInformation`/`Ex` buffer-size probes (`0xC0000004`), `NtTraceControl`
  (`0xC0000002`), `NtQueryValueKey` (`0xC0000034`). They are not fatal.
- The `smss.exe` image is mapped and initialised in-process by the existing real loader;
  `ntdll` reaches its entry and calls `NtContinue` (event 230, ssn `0x43`,
  `lr=0x1800e00f4`, `x0=0x7ff00800`) to enter `smss.exe` at its entry.

### 2.2 `smss.exe` body — events 230–477

`smss.exe` imports only `ntdll.dll` (218 imports; IAT at `0x14001f000`).

| Events | What it is (lr → function) | Syscalls / result |
|---|---|---|
| 230 | `NtContinue` into smss entry (LR `0x1800e00f4`) | ok |
| 231–232 | `SmpInitialize` prologue (`0x140015a44`): `NtSetInformationProcess(-1, 0x34 / 0x36)` at `0x140015acc/0x140015af0` | both `0xC0000002` (tolerated) |
| 233–317 | ntdll threadpool init loop ×4: `NtCreateEvent`, `NtCreateIoCompletion`, `NtCreateWorkerFactory` (0x50000094/0x50000104 persistent; others transient), `NtCreateTimer2`, `NtCreateWaitCompletionPacket`, `NtAssociateWaitCompletionPacket`, `NtSetInformationWorkerFactory`, `NtShutdownWorkerFactory`, closes | all `0` (synthetic host handlers, no real workers) |
| 318 | `NtQuerySystemInformation(0x5a, buf, 0x20)` at `0x140015bec` | `0xC0000002`; tolerated (flags default 0) |
| 319 | `NtOpenFile` at `0x140007830` | `0xC000003a`; tolerated |
| 320 | `NtSetInformationThread(ThreadHideFromDebugger=0x12)` (ntdll `RtlAdjustPrivilege`-style helper) | `0xC0000002`; tolerated |
| 321 | `NtSetInformationProcess(-1, 0x5, …)` at `0x140015d20` | `0xC0000002`; tolerated |
| 322–332 | fourth threadpool/pool setup; 332 `NtSetInformationWorkerFactory(0x50000104, class 4)` | `0` |
| 333–339 | `SmpInitialize`/smss startup code (`0x14000eea4`…): `NtQuerySystemInformation(0, 0x40)` ok; `(0xc3, 8)` `0xC0000002`; `NtSetInformationProcess(-1, 0xc)` ok (host no-op); `QSI(0x9d)` buffer probe `0xC0000004` then ok `0x18`; **`NtAlpcCreatePort`** at `0x14000f104` → ok (port handle `0x50000118`, out at `0x14002f460`); `QSI(0x37, 0x408)` ok | mix |
| 340–342 | `NtOpenEvent` at `0x14000f230` → `0xC0000002` (tolerated); `NtCreateMutant` ok at `0x1400102a0`; `NtClose` | |
| 343–349 | registry session-manager setup: `NtOpenKey` fail,c0000034; fail; ok (`0x1400106e4`); `NtDeleteValueKey` `0xC0000034`; `QSIEx(0x6b)` probe/ok; **`NtSetValueKey` ok** at `0x1400108a4` | mix |
| 350–359 | KnownDll/session directory probing: `NtOpenKey` ok; `NtAllocateVirtualMemory` ok; `NtQueryValueKey` ×2 `0xC0000034`; **`NtCreateDirectoryObject` ×3** (`0x14000b374`, namespaces not decoded); closes | ok (synthetic objects, no namespace) |
| 360–394 | value enumeration probes (`NtOpenKey` ok, `NtQueryValueKey` ×many `0xC0000034`, `NtEnumerateValueKey` ×4 `0x8000001a NO_MORE_ENTRIES`), `NtFreeVirtualMemory` | host outputs fixed/empty |
| 395–398 | filesystem/object creation: `NtOpenFile` ok; `NtCreateDirectoryObject` ok; **`NtCreateSymbolicLinkObject`** ok at `0x140011d04`; `NtClose` | ok but target not stored by current host |
| 399–405 | `QSIEx(0xe6)` probe/ok; closes; **`NtCreateEvent`** at `0x140014e54` → **event handle `0x38`** (NotificationEvent, `InitialState=1`, at global `0x14002f450`); `NtOpenDirectoryObject` at `0x14000f3e0` ok; `NtCreateDirectoryObject` ok | |
| 406–413 | 8× `NtCreateFile` ok at `0x14000c610`…`0x14000ca2c` (object names not decoded; likely `\Device\…`/session objects) | synthetic host files |
| 414–416 | `NtOpenProcessToken` (ntdll, `0x18001700c`) + `NtAdjustPrivilegesToken` ok; close (guest `RtlAdjustPrivilege`) | synthetic, no token state |
| 417–423 | `NtOpenFile`, `NtSetSecurityObject` ok; `NtOpenFile`, `NtSetSecurityObject` ok; `NtCreateFile` ok; closes | any-handle success, no ACL |
| 424–426 | second token/privilege round | synthetic |
| 427–430 | `QSI(0x85)` `0xC0000002`; `NtOpenFile` `0xC000003a`; `NtCreateFile` `0xC000003a`; **`NtInitializeRegistry`** ok at `0x140010ec0` | failures tolerated; init is no-op success |
| 431–449 | registry state: `NtCreateKey` ×2 ok; `NtDeleteValueKey` ×2 `0xC0000034`; closes; `QSI(0xb8)` `0xC0000002`; `NtOpenKey` ok/fail; `QSI(1)` ok; `NtSetValueKey` ×5 ok; `NtQueryValueKey` ×2 ok; `NtOpenKey` ok | host accepts sets without storing |
| 450–459 | extra value probes/enumeration (`NtOpenKey`, `NtAllocateVirtualMemory`, `NtEnumerateValueKey` `0x8000001a`, `NtQueryValueKey` `0xC0000034`, `NtFreeVirtualMemory`) | fixed answers |
| 460–464 | **initial command-buffer section**: `NtCreateSection` → handle `0x10000000` at `0x14000b858`; `NtMapViewOfSection` (parent view `0x3020000`); unmap; `NtDuplicateObject` → **`0x10000004`**; `NtMapViewOfSection(0x10000004)` parent view `0x3020000` | real section semantics needed for child handoff |
| 465–470 | `NtOpenKey` `0xC0000034`; `NtClose`; `QSIEx(0xe6)` probe/ok; **`NtAlpcSetInformation(port 0x50000118, class 2, 16 bytes)`** ok; `NtSetInformationWorkerFactory(0x50000104, class 3)` ok | ALPC port is synthetic `kind 5` with no queue; class 2 is all host accepts |
| 471 | **`NtWaitForSingleObject(0x38, FALSE, NULL)`** at `0x140002bd0`, `lr=0x140002bd4` | returns `0` **immediately** because event is signalled (host would otherwise never block) |
| 472–475 | `SmpStartCsr` launch-context build (`0x140014940`/`0x140002260`): `NtCreateSection` (pagefile-backed, 24 bytes, handle **`0x10000008`**, mapped at `0x3030000`), `NtMapViewOfSection`, `NtCreateEvent` ×2 (handles `0x3c`, `0x40`, SynchronizationEvent, `InitialState=0`) | ok |
| 476 | `NtAllocateVirtualMemoryEx` inside `RtlCreateProcessParametersEx`/`RtlCreateUserProcessEx` (`lr=0x18008ec8c`) | ok |
| **477** | **`NtCreateUserProcess`** `lr=0x180111430` (inside `RtlCreateUserProcessEx`, which returns to wrapper `0x1400014c0`) | **`0xC0000002`** |
| 478–481 | failure cleanup in `0x140014e70`: close events `0x3c`, `0x40`; unmap `0x3030000`; close `0x10000008` | ok |
| 482–485 | smss bugcheck path (`0x140015838`): `NtPowerInformation(0x5e)` `0xC0000002`; `NtOpenThreadToken` `0xC0000002`; `NtRaiseHardError(0xC000021A)` `0xC0000002`; `NtTerminateProcess(-1, 0xC0000002)` ok → host ends run with `exit_status=0xc0000002` | run fails |

Static addresses for the key path (from `smss_full.txt`/disassembly):

- `SmpStartCsr` = RVA `0x2920` (`0x140002920`): event-471 wait at `0x140002bd0`; right
  after the wait it builds the launch context and calls the dispatcher at `0x140002f3c`;
  post-create success handling at `0x140002f54`–`0x140003170` (see §4).
- dispatcher `0x14000e240` (called with `x0=&UNICODE_STRING` at sp+0x10, `w1=0`,
  `w3=0x1420`, `x4=&out` at sp+0x50): bit 0 → return 0; bit 2 (0x4) → `0x140010328`;
  bit 3 (0x8) → `0x1400113d0` or `0x140017610`; bit 4 (0x10) → log branch; otherwise
  → wrapper `0x140001200`. `0x1420 = 0x1000|0x400|0x20` takes the wrapper path.
- wrapper `0x140001200` (8 callers: `0x140003560`, `0x14000411c`, `0x1400041c0`,
  `0x14000e37c`, `0x14001041c`, `0x1400114c8`, `0x1400155d8`, `0x1400176b0`):
  `RtlCreateProcessParametersEx` (`0x140001288`) → `RtlCreateUserProcessEx`
  (`0x1400014b4`/`0x1400014b8`) → `RtlDestroyProcessParameters` (`0x1400014c8`);
  failure logs via `0x140004e50(0x270f, …)` and returns the NTSTATUS;
  success may call `NtSetInformationProcess(proc, ProcessBreakOnTermination=0x1d, &1, 4)`
  if flags bit `0x2000`; then if flags bit `0x20` (set for `0x1420`) it returns to the
  caller *without* resuming/closing; otherwise it calls `NtResumeThread(thread, 0)`,
  optionally `NtWaitForSingleObject(proc|thread handle, FALSE, NULL)`, then closes both
  handles (that variant matters for the other 7 callers, e.g. `winlogon`/session start).
- `SmpInitialize`/startup main `0x140015a44`: sets `NtSetInformationProcess(-1,0x34/0x36)`,
  `TpAllocWork` for the subsystem list (`0x14002f3c0`), `NtQuerySystemInformation(0x5a)`
  from `0x140015be8`, `NtSetInformationProcess(-1,0x5)` from `0x140015d20`, and
  initialises global `0x14002f380` from the image-path argument at `0x140015ccc–0x15ce0`.
- The static "bugcheck then restart" path `0x140015838` calls `NtPowerInformation(0x5e)`,
  `NtOpenThreadToken`/`NtAdjustPrivilegesToken`, `NtRaiseHardError(0xC000021A, 2, 1, …)`,
  then `NtTerminateProcess(-1, status)`.

---

## 3. The failing interface: what `NtCreateUserProcess` must actually do

SSN `0xD1`. Signature (11 args):

```
NTSTATUS NtCreateUserProcess(
  PHANDLE ProcessHandle, PHANDLE ThreadHandle,
  ACCESS_MASK ProcessDesiredAccess, ACCESS_MASK ThreadDesiredAccess,
  POBJECT_ATTRIBUTES ProcessObjectAttributes,
  POBJECT_ATTRIBUTES ThreadObjectAttributes,
  ULONG ProcessFlags, ULONG ThreadFlags,
  PRTL_USER_PROCESS_PARAMETERS ProcessParameters,
  PPS_CREATE_INFO CreateInfo,
  PPS_ATTRIBUTE_LIST AttributeList);
```

Observed arguments at event 477 (from `[ARGS 477]` + `[CREATE]` in `smss-create-detail.txt`):

| Arg | Value | Meaning |
|---|---|---|
| x0 | `0x7ffbf578` | `ProcessHandle` out (not written on failure) |
| x1 | `0x7ffbf580` | `ThreadHandle` out (not written on failure) |
| x2 | `0x2000000` | ProcessDesiredAccess |
| x3 | `0x2000000` | ThreadDesiredAccess |
| x4 | `0x7ffbf008` | ProcessObjectAttributes (`Length=0x30`, root/name `0x200`?) |
| x5 | `0x7ffbefd8` | ThreadObjectAttributes (`Length=0x30`) |
| x6 | `0x1c4` | ProcessFlags |
| x7 | `0x1` | ThreadFlags (`CREATE_SUSPENDED`: initial thread must be created suspended) |
| x8 | `0x2106f90` | `RTL_USER_PROCESS_PARAMETERS` (decoded at `[CREATE]`): `ImagePathName` at +0x60 `{Length=0x38, Max=0x3a, Buffer=0x21075e8}`, `CommandLine` at +0x70 `{Length=0x5e, Max=0x60, Buffer=0x2107628}`, Environment at +0x80 `0x21076a0`; flags at +0x18 `0x02080006`? etc. |
| x9 | `0x7ffbf038` | `PS_CREATE_INFO` (`Size=0x58`; state/sub-fields follow) |
| x10 | `0x7ffbf090` | `PS_ATTRIBUTE_LIST` (ImageName attribute etc.; `TotalLength=0xa0`-style header, entries) |

What a **real** implementation has to produce, in terms the parent immediately consumes:

1. Validate and read the structures from guest memory (params, OA, CreateInfo,
   AttributeList; create a new address space for the child; copy/allocate the parameters
   block and environment in the child's address space; no writes to out-handles on failure).
2. Resolve the image: `ImagePathName` and the `ProcessAttributeImageName`
   (`0x20002c0`) attribute; open the image file through the filesystem layer; create/obtain
   an **image section** (`SEC_IMAGE`/`SEC_IMAGE_NO_EXECUTE`) for the child, map it at the
   image's preferred base (or handle relocation via loader) in the child's address space.
   `ProcessParameters` must be a valid `RTL_USER_PROCESS_PARAMETERS` in the child.
3. Create the process object (PID, parent, session id, handle table, PEB, address space,
   image base, subsystem, flags from `ProcessFlags` e.g. `0x1c4` = inherit handles + …);
   create the initial thread object (TID, start at image entry / `RtlUserThreadStart`,
   TEB/stack, `CREATE_SUSPENDED`), return both handles with the requested access; apply
   `ThreadFlags`/`ProcessFlags`; fill `PS_CREATE_INFO` state; honour attribute list
   (ImageName; others if present).
4. On any failure after partial allocation: undo everything and return an NTSTATUS with no
   leaked handles in the parent; never write a fake handle.
5. The child's ntdll loader must then be able to run its normal initialisation in the new
   address space when the thread is resumed (second instance of the events 0–229 pattern).

**Honesty rule:** until step 1–5 exist, `NtCreateUserProcess` must not return success and
must not write out-parameters. Registering the handler with argument validation and a
structured "would launch: image=… cmdline=…" log, then returning
`STATUS_NOT_IMPLEMENTED` (or `STATUS_NOT_SUPPORTED` for unsupported flags), is safe and
makes progress observable. Returning `0` with synthetic handles is a false boot claim and
would poison every later phase.

---

## 4. What happens after a successful return (static, so the next group is not a guess)

Inside `SmpStartCsr` (`0x140002920`), after the dispatcher returns `w23 = w0`:

1. `RtlFreeUnicodeString(&sp+0x10)` (`0x140002f40`) — the allocated command line
   (`RtlAllocateHeap` at `0x140002d28` from the process heap; heap grows by `0x80000`).
2. If `w23 < 0`: cleanup path (`0x140002f54`+) → free launch ctx, log via `0x140015118` /
   `0x140017200`, return failure. (This is what happened at 477: status `0xC0000002`.)
3. If success: **`NtQueryInformationProcess([sp+0x58]=ProcessHandle, 0x18
   ProcessSessionInformation, &sid, 4, NULL)`** at `0x140002f68–0x140002f84`.
   On failure: `NtTerminateProcess(child, status)`, `NtClose(child)`, `NtClose(thread)`,
   free ctx, return status. (`ProcessSessionInformation=0x18` is **not** in the core
   handler — core only answers `0x24`, `0x0`, `0xC`; the host-only extensions answer the
   same three classes. So this class is a hard requirement right after create.)
4. On query success: stores `[ctx+0x30]=process handle`, `[ctx+0x38]=thread handle`,
   `[ctx+8]=session id`; links ctx into the session table under lock `0x14002f1e0`;
   marks ctx state (`view+0x10` flag); sets `[x19+0x10]` etc.
5. **`NtResumeThread([sp+0x60], 0)`** at `0x1400030f0–0x140003100` (IAT slot `+0x2b0`),
   then `NtClose([sp+0x60])` (the thread handle) at `0x140003108`.
   A failure here releases the ctx and returns an error.
6. **`NtWaitForMultipleObjects(2, &sp+0x40 = { child process handle, event [ctx+0x20] },
   WaitAny=1, alertable=0, timeout=NULL)`** at `0x140003168–0x140003170` (IAT `+0x580`).
   - On failure (e.g. current host-overlay returns NOT_IMPLEMENTED for `count>1`):
     logs `0x140004d70(0x140022a90?, 0x27d, status)` and returns `0x103` (error).
   - On success: execution continues at `0x1400031d8` — **not yet disassembled** in this
     analysis; this is where child-exit-or-ready handling lives. Next static-analysis
     target.
7. The wrapper's own post-create code (for other callers / when flags lack `0x20`):
   `NtSetInformationProcess(proc, 0x1d)` if `flags&0x2000`; `NtResumeThread(thread,0)`;
   `NtWaitForSingleObject(proc|thread, 0, NULL)`; `NtClose(thread)`; `NtClose(proc)`;
   then returns. So the process/thread handle lifecycle, resume, wait and close must all
   work for any process-creation caller, not just `SmpStartCsr`.
8. Meanwhile the child `smss.exe` (same image, argc > 1) takes `0x140015a44`:
   `if (argc > 1) return 0x1400173b0(argc, x20, w22)` — the child-instance branch.
   `0x1400173b0` was not analysed; it is expected to map the initial command buffer
   (section `0x10000004`) and the launch-control block (section `0x10000008`) and continue
   the session/SMP bootstrap. **Next static-analysis target after `0x1400031d8`.**
   The child then runs the same ntdll loader init (events 0–229 pattern) in its own
   address space; its first syscalls must be served by the now-multi-process kernel.

---

## 5. Executed / successful / missing syscalls

### 5.1 Executed in the smss body (230–477): classification of "success"

"Real" = covered by core with behaviour matching the name for tested paths; "synthetic" =
returns success without the semantics implied by the name (host probe); "fixed" = fixed
fixture/limited answer from core. Coverage statuses from `nt-interface-ledger.md` at
`60e4ffe`.

| Syscall (SSN) | Events | Observed result | Current coverage / caveat |
|---|---|---|---|
| `NtContinue` (0x43) | 230 | ok | host-overlay; enters guest |
| `NtSetInformationProcess` (0x1c) | 231 (0x34), 232 (0x36), 321 (0x5), 335 (0xc) | 0x34/0x36/0x5 `0xC0000002`; 0xc `0` | core/host accepts only `0x23` and `0xC` (no-op success) |
| `NtQuerySystemInformation` (0x36) | 318 (0x5a), 333 (0), 334 (0xc3), 336/337 (0x9d), 339 (0x37), 427 (0x85), 437 (0xb8), 440 (1) | 0, 0x9d, 0x37, 1 ok; 0x5a, 0xc3, 0x85, 0xb8 `0xC0000002`; 0x9d probe `0xC0000004` then ok | core: classes 0/0x3E, 1, 0x9D, 0x37 tested; other classes NOT_IMPLEMENTED. 0x37 returned 0x408 bytes |
| `NtQuerySystemInformationEx` (0x16e) | 236/237, 264/265, 292/293, 322/323 (0x6b), 347/348 (0x6b), 399/400, 467/468 (0xe6) | first call `0xC0000004` or `0xC0000023`, second ok (0x30 / 8 bytes) | core: 0xE6 and 0x6B synthetic single-process fixtures |
| `NtCreateEvent` (0x48) | 233, 262, 290, 322, 403, 474, 475 | ok | core: manual/auto, unnamed only, single guest thread. 403 is Notification+InitialState=1; 474/475 Synchronization+InitialState=0 |
| `NtOpenEvent` (0x40) | 340 | `0xC0000002` | host/core: not implemented (named event creation/open missing) |
| `NtCreateMutant` (0xba) | 341 | ok | core implements; `NtClose` 342 |
| `NtAlpcCreatePort` (0x7d) | 338 | ok | host synthetic `kind 5`, **no queue**; ledger: core synthetic only |
| `NtAlpcSetInformation` (0x8f) | 469 | ok | host synthetic: only class 2 (16-byte buffer) accepted, no dispatch; trace calls class 2 |
| `NtOpenKey` (0x12) | 343/344 fail, 345 ok, 350 ok, 375/381/384/387/390 ok, 438 ok, 439 fail, 444 ok, 450 ok, 452 ok, 465 fail | mixed | core + host probe; fixed synthetic namespace (Session Manager, Environment, MemoryManagement, DosDevices, KnownDlls, Processor0, relative `subsystems`); anything else `OBJECT_NAME_NOT_FOUND` |
| `NtCreateKey` (0x1d) | 431, 434 | ok | host synthetic `kind 26`, no persistence |
| `NtQueryValueKey` (0x17) | 352/353, 360–374, 376–379, 445/446, 454/455, 457 | mostly `0xC0000034`; 445/446 ok | core: only Processor0 REG_SZ strings |
| `NtSetValueKey` (0x60) | 349, 441, 442, 443, 448, 449 | ok | **success without storing** (ledger) |
| `NtDeleteValueKey` (0xdf) | 346, 432, 435 | `0xC0000034` | always OBJECT_NAME_NOT_FOUND |
| `NtEnumerateValueKey` (0x13) | 382, 385, 388, 391, 453 | `0x8000001a` | always NO_MORE_ENTRIES |
| `NtInitializeRegistry` (0x109) | 430 | ok | **no-op success** |
| `NtCreateDirectoryObject` (0xac) | 354, 356, 358, 396, 405 | ok | host synthetic `kind 20`, no namespace |
| `NtCreateSymbolicLinkObject` (0xc8) | 397 | ok | host synthetic `kind 21`, **target not stored** |
| `NtOpenDirectoryObject` (0x58) | 404 | ok | host: fixed handle `0x7F00D100` for `\KnownDlls`, else synthetic |
| `NtCreateFile` (0x55) | 406–413, 421 ok; 429 `0xC000003a` | mixed | core + host override; `\device\namedpipe`/`\device\mailslot` synthetic `kind 24`; EAs and DELETE_ON_CLOSE unsupported; async not emulated |
| `NtOpenFile` (0x33) | 395, 417, 419 ok; 319, 428 `0xC000003a` | mixed | same |
| `NtSetSecurityObject` (0x1b9) | 418, 420 | ok | accepts any synthetic handle; **no ACL** |
| `NtOpenProcessToken` (0x133) | 414, 424 | ok | host synthetic `kind 25` |
| `NtAdjustPrivilegesToken` (0x41) | 415, 425 | ok | host synthetic success, **no privilege state** |
| `NtCreateSection` (0x4a) | 460, 472 | ok | core pagefile/file/image host-backed; no `SEC_RESERVE` etc. |
| `NtMapViewOfSection` (0x28) | 461, 464, 473 | ok | core |
| `NtUnmapViewOfSection` (0x2a) | 462, 480 | ok | core |
| `NtDuplicateObject` (0x3c) | 463 | ok | host-overlay, **same-process only** (here src=dst=-1, so fine) |
| `NtAllocateVirtualMemory` (0x18) | 351, 451 | ok | core |
| `NtAllocateVirtualMemoryEx` (0x78) | 476 | ok | core; `MEM_TOP_DOWN` honoured since `53d8322` |
| `NtFreeVirtualMemory` (0x1e) | 394, 459 | ok | core |
| `NtClose` (0xf) | 93 times total | ok | core |
| `NtSetInformationWorkerFactory` (0x1b1), `NtCreateWorkerFactory` (0xd5), `NtShutdownWorkerFactory` (0x1c7), `NtCreateIoCompletion` (0xb2), `NtCreateTimer2` (0xcc), `NtCreateWaitCompletionPacket` (0xd2), `NtAssociateWaitCompletionPacket` (0x92), `NtCancelWaitCompletionPacket` (0x97) | 233–332, 470 | all ok | host synthetic / `WN_SYNC_TP`; **no real worker threads** |
| `NtQueryInformationProcess` | none in 230–477 body (next: `0x18` at `0x140002f68`) | — | core fixed classes 0x24, 0, 0xC; **0x18 missing** |
| `NtResumeThread` | none yet (next: `0x1400030f0`) | — | not implemented for real; host not exercised |

Histogram over all 486 events (`threadpool-path.md` §2.3): `NtClose` 93,
`NtSetInformationWorkerFactory` 38, `NtQueryValueKey` 32, `NtQuerySystemInformationEx` 29,
`NtCreateWaitCompletionPacket` 28, `NtAssociateWaitCompletionPacket` 27, `NtOpenKey` 21,
`NtCreateTimer2` 20, `NtAllocateVirtualMemoryEx` 16, `NtCreateEvent` 15,
`NtQuerySystemInformation` 15, `NtProtectVirtualMemory` 11, `NtCreateIoCompletion` 10,
`NtCreateWorkerFactory` 10, `NtCreateFile` 10, `NtShutdownWorkerFactory` 8,
`NtCancelWaitCompletionPacket` 7, `NtOpenFile` 6, `NtSetInformationProcess` 5,
`NtMapViewOfSection` 3, `NtWaitForSingleObject` 1, `NtCreateUserProcess` 1,
`NtPowerInformation` 1, `NtRaiseHardError` 1, `NtTerminateProcess` 1 (plus the table above).
Never observed in these logs: `NtCreateThreadEx`, `NtWorkerFactoryWorkerReady`,
`NtWaitForWorkViaWorkerFactory`, `NtReleaseWorkerFactoryWorker`, `NtSetIoCompletion`,
`NtRemoveIoCompletionEx`, `NtAlertThreadByThreadId`, `NtWaitForAlertByThreadId`,
`NtDelayExecution`, `NtQueueApcThread`; `NtTestAlert` once (loader).

### 5.2 Observed-but-failed calls to keep in mind

- `NtSetInformationProcess` classes `0x34` (8-byte buffer at `0x140016238`) and `0x36`
  (4-byte): both `0xC0000002`; smss proceeds. Also class `0x5` (4 bytes) at `0x140015d20`.
  Do not guess semantics; resolve before emulating.
- `NtSetInformationThread(0x12)` (ThreadHideFromDebugger, 4 bytes): `0xC0000002`;
  tolerated. Safe honest no-op success is possible once thread objects exist.
- `NtOpenEvent` at 340: presumably a named session event that does not exist in the
  host's synthetic namespace; `0xC0000002` for unimplemented class/path.
- `NtOpenFile/NtCreateFile` `0xC000003a` (319, 428, 429): paths not decoded from
  WNTRACE; could be real missing files or unimplemented DOS-device mapping. Both were
  tolerated by smss and are not on the fatal path; resolve before claiming filesystem
  completeness.
- `NtPowerInformation(0x5e)`, `NtOpenThreadToken`, `NtRaiseHardError`: all
  `0xC0000002` in the bugcheck path. `NtRaiseHardError` returning success would be
  misleading; it should at least record a structured bugcheck stop.
- Early loader failures (tolerated): `NtTraceControl`, `NtQuerySystemInformation*`
  buffer-size probes, `NtQueryValueKey` misses.

### 5.3 Strongly implied for the next group (after 477)

Ordered by *when* the current code will need them:

1. **`NtQueryInformationProcess(0x18)`** — first call after create success (`0x140002f68`).
2. **`NtResumeThread`** — `0x1400030f0` (and wrapper variant for other callers).
3. **`NtWaitForMultipleObjects` with 2 handles (WaitAny, alertable=0, timeout=NULL)** —
   `0x140003168`. Current host-overlay only handles `count==1` and never blocks;
   count>1 → `NOT_IMPLEMENTED` → `SmpStartCsr` returns `0x103`.
4. **`NtTerminateProcess` on the child handle** (error path at `0x140002f5c` area and
   `0x140002f90`+) — must terminate a *specific* child, not only `-1`.
5. **`NtSetInformationProcess` classes `0x1d` `ProcessBreakOnTermination`** (wrapper when
   flags bit `0x2000`), and the observed `0x34`/`0x36`/`0x5` if real boot needs them.
6. **`NtSetInformationThread` class `0x12`** and later thread scheduling primitives.
7. **Child process loader/runtime**: a second ntdll loader initialisation in a new address
   space (events 0–229 equivalent): `NtCreateEvent`, sections/views, `NtProtectVirtualMemory`,
   `NtOpenKey`/`NtQueryValueKey` (KnownDlls/registry), `NtQuerySystemInformation*`,
   `NtClose`; plus `NtCreateThreadEx`/worker-factory when real threadpool replaces
   `WN_SYNC_TP`.
8. **ALPC/CSR**: once the child session `smss.exe` starts `csrss.exe`,
   `csrsrv.dll` (129,536 B, full ALPC/LPC family, `NtAlpc*`, `NtConnectPort`-class LPC via
   `RtlConnectToSm`, `NtRegisterThreadTerminatePort`, `NtSetDefaultHardErrorPort`,
   token/impersonation, `NtQueryInformationThread`, `NtReadVirtualMemory`,
   `NtQueryInformationToken`) and `wininit.exe` (`rpcrt4`, `bcrypt`, APISets,
   `kernelbase`, `profapi`, `imagehlp`) become the load.
9. **Registry with real values** for the child/session (`\Registry\Machine\System\CurrentControlSet\Control\Session Manager\…`,
   `\Registry\Machine\SOFTWARE` for winit; hives exist in the image set — see WP4).
10. **Security tokens** once csrss/wininit query tokens/privileges (`NtOpenProcessToken`,
    `NtAdjustPrivilegesToken`, `NtQueryInformationToken`, `NtImpersonateThread`,
    `NtOpenThreadToken`, `NtAccessCheck`).

---

## 6. Work packages (parallelizable, disjoint ownership)

Ownership proposal below is *additive* to the ledger §5 proposal
(`src/nt_kernel.cpp`/`include/windroid/nt_kernel.hpp` → core kernel; `src/object_manager.*`
→ synchronisation/objects; `src/section_manager.*` → sections; `src/file_system.*` →
filesystem; `host/src/wnrealinit.cpp` → integrator only; new host files
`host/src/nt_host_registry.cpp`, `nt_host_process.cpp`, `nt_host_ipc.cpp`,
`nt_host_file_routing.cpp`, `host/src/host_handles.hpp`). **Do not edit `wnrealinit.cpp`
from package agents**; the integrator alone registers handlers / moves host code. Every
package adds its own `tests/test_<area>.cpp` and leaves `src/svc_trap.cpp` /
`src/syscall_table.cpp` wiring to the integrator.

| WP | Package | Main new files (disjoint) | Risk | Phase |
|---|---|---|---|---|
| WP1 | Process creation & handles | `src/process_manager.cpp`, `include/windroid/process.hpp`, `host/src/nt_host_process.cpp`, `tests/test_process_manager.cpp` | high | M1–M3 |
| WP2 | Threads & scheduler (+ real worker factory) | `src/thread_manager.cpp`, `include/windroid/thread.hpp`, `host/src/nt_host_thread.cpp`, `tests/test_thread_manager.cpp` | very high | M2–M3 |
| WP3 | Synchronisation & IPC (ALPC/LPC) | `src/sync_manager.cpp`, `include/windroid/sync.hpp`, `src/alpc.cpp`, `include/windroid/alpc.hpp`, `host/src/nt_host_ipc.cpp`, `tests/test_sync.cpp`, `tests/test_alpc.cpp` | high | M2/M4 |
| WP4 | Registry | `src/registry_tree.cpp`, `src/registry_services.cpp`, `src/registry_syscalls.cpp`, `include/windroid/registry.hpp`, `tests/test_registry_*.cpp` | medium | parallel from M0/M1; needed by M3/M5 |
| WP5 | Filesystem / sections / memory | `src/file_system.cpp`, `src/section_manager.cpp`, `src/address_space.cpp` (+ existing), `host/src/nt_host_file_routing.cpp`, `tests/test_file_system.cpp`, `tests/test_section_manager.cpp` | medium-high | M1–M3 |
| WP6 | Security / tokens | `src/security.cpp`, `include/windroid/security.hpp`, `host/src/nt_host_security.cpp`, `tests/test_security.cpp` | medium | M4+ |
| WP7 | System info / power / time | `src/system_info.cpp`, `include/windroid/system_info.hpp`, `tests/test_system_info.cpp` | low-medium | parallel from M0 |
| WP8 | Loader / runtime (APISets, multi-process ntdll init, wininit deps) | `src/real_loader.cpp`, `src/pe_loader.cpp`, `src/api_set.cpp`, `src/pe_image.cpp`, loader tests + `tests/test_real_loader.cpp` | very high | M3–M5 |

### WP1 — Process creation
- **Observed/implied APIs:** `NtCreateUserProcess` (0xD1, §3), `NtQueryInformationProcess`
  class `0x18` (plus existing 0x24/0/0xC must remain, now per-handle validated),
  `NtSetInformationProcess` classes `0x1d` (`ProcessBreakOnTermination`; wrapper if
  `flags&0x2000`), `0x34`, `0x36`, `0x5`, `0x23`, `0xC`; `NtResumeThread` (start/resume
  thread; next call), `NtTerminateProcess` (specific handle; also `-1`), `NtOpenProcess`/
  `NtOpenThread` (implied by csrsrv/wininit/`smss` service APIs), process/thread handle
  access checks; attribute-list handling (`ProcessAttributeImageName`, others);
  `ProcessFlags=0x1c4`, `ThreadFlags=0x1` (`CREATE_SUSPENDED`).
- **Core existing coverage:** none for process creation. `NtTerminateProcess` exists as a
  host termination hook; `NtQueryInformationProcess` covers 0x24/0/0xC only (host-only;
  fixed values, process handle 0 accepted only under `WN_BYPASS_SMSS_INIT`).
- **Risk:** high and central. The semantics touch address spaces (WP5), threads (WP2),
  handles (object manager), loader (WP8), tokens (WP6). Must be the *only* owner of
  "create a child" and must not delegate fake success.
- **Scaffold now:** register handler that parses and validates all 11 args from guest
  memory, decodes and logs image path, command line, flags, attribute list, desired
  access, and writes nothing; returns `STATUS_NOT_IMPLEMENTED`; unit tests for bad
  pointers/sizes/flags and for "no output handle written on failure". Also implement
  `ProcessSessionInformation` read path against a real process-object field once process
  objects exist. Also: `NtQueryInformationProcess`/`NtSetInformationProcess` class
  dispatch table keyed by class with per-class size validation.
- **Must not fake:** returning success from `NtCreateUserProcess` without a real child
  process + initial suspended thread + mapped image + parameters; writing handles on
  error; `NtResumeThread` success without a runnable thread; `NtTerminateProcess` on a
  child when the child cannot exist (only `-1` self-terminate is currently honest).

### WP2 — Threads & scheduler (and real worker factory)
- **Observed/implied APIs:** `NtContinue` (already), `NtResumeThread`/`NtSuspendThread`,
  `NtTerminateThread`, `NtCreateThreadEx`, `NtOpenThread`, `NtQueryInformationThread`,
  `NtSetInformationThread` (0x12 observed; others from csrsrv), `NtDelayExecution`,
  `NtAlertThreadByThreadId`/`NtWaitForAlertByThreadId`, `NtAlertResumeThread`,
  `NtQueueApcThread`/`NtTestAlert` (1 seen), `NtSetContextThread`/`NtGetContextThread`,
  `NtGetNextThread` (worker/wait), `NtCreateWorkerFactory` (0xd5),
  `NtSetInformationWorkerFactory` (0x1b1, classes 3/4/5/0xe), `NtShutdownWorkerFactory`,
  `NtWorkerFactoryWorkerReady`, `NtWaitForWorkViaWorkerFactory`,
  `NtReleaseWorkerFactoryWorker`, `NtCreateIoCompletion`/`NtSetIoCompletion`/
  `NtRemoveIoCompletionEx`, `NtCreateTimer2`/`NtSetTimer2`/`NtCancelTimer2`,
  `NtCreateWaitCompletionPacket`/`NtAssociateWaitCompletionPacket`/
  `NtCancelWaitCompletionPacket`.
- **Existing coverage:** single guest thread and one trap continuation; threadpool calls
  succeed only through host synthetic handlers + `WN_SYNC_TP` inline-callback patch
  (`threadpool-path.md` §2, W1–W6). No real worker threads, no per-thread TEB/x18/stack,
  no scheduling.
- **Risk:** very high; blocks real blocking waits and any second running thread. Must
  coordinate with `threadpool-path.md` stages (W1 per-thread trap runtime, W2 TEB/threads,
  W3 blocking waits, W4 worker factory, W5 explicit threads, W6 create process) — this
  package *is* the thread side of W1–W5.
- **Scaffold now:** none that claims success except argument validation of
  `NtCreateThreadEx`/worker-factory entries returning `NOT_IMPLEMENTED`; keep synthetic
  probe handlers clearly labelled as diagnostic until W4 stage-2 passes.
- **Must not fake:** worker-factory/IOCP/timer calls returning success without real
  workers; `NtResumeThread`/`NtCreateThreadEx` success without a runnable guest thread;
  "threads exist" claims from `WN_SYNC_TP=1` runs.

### WP3 — Synchronisation & IPC (events, waits, ALPC/LPC)
- **Observed/implied APIs:** `NtCreateEvent` (0x48), `NtOpenEvent` (0x40, failed 340),
  `NtSetEvent`/`NtResetEvent`/`NtPulseEvent`, `NtCreateMutant`/`NtOpenMutant`/
  `NtReleaseMutant`, `NtCreateSemaphore`, `NtWaitForSingleObject` (471 never blocks),
  `NtWaitForMultipleObjects` (needed at `0x140003168`, WaitAny, 2 handles),
  `NtSignalAndWaitForSingleObject`, `NtDelayExecution`, `NtSetDefaultHardErrorPort`,
  `NtRegisterThreadTerminatePort`, `NtSetInformationObject`; ALPC: `NtAlpcCreatePort`
  (338), `NtAlpcSetInformation` (469), `NtAlpcListenPort`, `NtAlpcConnectPort`,
  `NtAlpcAcceptConnectPort`, `NtAlpcSendWaitReceivePort`, `NtAlpcCancelMessage`,
  `NtAlpcDisconnectPort`, `NtAlpcOpenSenderProcess`/`Thread`, `NtAlpcQueryInformation`,
  `NtAlpcCreatePortSection`/`NtAlpcDeleteSectionView`, plus legacy LPC needed by
  `csrsrv` (`RtlConnectToSm` → `NtConnectPort`/`NtRequestWaitReplyPort`-family).
- **Existing coverage:** core `NtCreateEvent`/`NtCreateMutant` (unnamed, single thread),
  waits **never block**; host-overlay `NtWaitForMultipleObjects` count==1 only;
  `NtAlpcCreatePort` synthetic `kind 5` no queue; `NtAlpcSetInformation` synthetic class 2
  only; `NtOpenEvent` unimplemented; `NtSetEvent` likely host/synthetic. Named events/
  mutants/sections need object namespace (`\BaseNamedObjects`, `\Sessions\…`).
- **Risk:** high. Real blocking waits create deadlock/ordering hazards once >1 guest
  thread exists (see WP2). ALPC is the second-biggest wall after process creation
  (roadmap M4): port↔thread handoff, message attribute lists, view sections, port
  contexts, KALPC handles, CSRSS message loops.
- **Scaffold now:** object manager names for events/sections/mutants with real state
  (manual/auto reset, signal/wait lists) can be built with WP2's scheduler;
  `NtOpenEvent` can be implemented against that namespace; argument validation +
  "port created, no queue" must **not** be reported as a working ALPC port — keep
  synthetic handlers as diagnostic. `NtWaitForMultipleObjects` must remain failing for
  unsupported combinations, not return success without a real wait.
- **Must not fake:** blocking waits returning success when no condition is met; ALPC
  connect/send/accept success without real queue/lookup; named `NtOpenEvent` success for
  an event that was never created.

### WP4 — Registry
- **Observed APIs (trace):** `NtOpenKey` (many; some `0xC0000034` expected),
  `NtQueryValueKey` (many `0xC0000034`), `NtEnumerateValueKey` (`0x8000001a`),
  `NtCreateKey`, `NtDeleteValueKey` (`0xC0000034`), `NtSetValueKey` (5 ok),
  `NtInitializeRegistry` (no-op ok). **Implied:** `NtEnumerateKey`, `NtQueryKey`,
  `NtDeleteKey`, `NtFlushKey`, `NtLoadKey`/`NtUnloadKey`, `NtOpenKeyEx`, relative opens
  (`\Registry\Machine\System\CurrentControlSet\Control\Session Manager\…`,
  `\Registry\Machine\SOFTWARE`), `NtNotifyChangeKey` (maybe later).
- **Existing coverage:** synthetic fixed namespace (Session Manager `kind 7`,
  Environment 6, MemoryManagement 8, DosDevices 9, KnownDlls 10, Processor0 27, relative
  `subsystems` 28; else `OBJECT_NAME_NOT_FOUND`); value queries only for Processor0
  REG_SZ; sets not stored; delete always not found; enum always no-more; init no-op.
  Hives are present in `D:\windroid-iso-work\expand\Windows\System32\config`
  (`SYSTEM` 7,602,176 B; `SOFTWARE` 72,884,224 B; `SAM`, `SECURITY`, `DEFAULT`,
  `COMPONENTS`, `DRIVERS`, `BCD-Template`), and the `win\` subset lacks them.
- **Risk:** medium — an offline tree/in-memory key store with correct NT semantics is
  well understood; the risk is silently wrong value data (boot keys drive behaviour),
  handle lifecycle, and returning success for unopened keys.
- **Ownership:** see `registry-subsystem.md` (tree / services / syscalls split; host probe
  stays green; no `wnrealinit.cpp` edits). Worktree already contains
  `src/registry_tree.cpp`, `src/registry_services.cpp`, `src/registry_syscalls.cpp`,
  `include/windroid/registry.hpp`, `tests/test_registry_tree.cpp` (untracked at
  `11eea1f`) — coordinate, do not duplicate.
- **Scaffold now:** parse real hive files read-only into the seeded tree; implement
  `NtOpenKey`/`NtQueryValueKey`/`NtEnumerateValueKey`/`NtEnumerateKey` against it.
  **Must not fake:** `NtSetValueKey` success without storing; `NtDeleteValueKey`/
  `NtEnumerateValueKey`/`NtInitializeRegistry` must reflect the real in-memory tree
  before the child relies on them (gate `NtInitializeRegistry` success on registry-manager
  initialisation; currently no-op success is a latent lie).

### WP5 — Filesystem, sections, memory
- **Observed APIs:** `NtOpenFile`, `NtCreateFile`, `NtCreateSection` (`460`, `472`),
  `NtMapViewOfSection` (`461`, `464`, `473`), `NtUnmapViewOfSection` (`462`, `480`),
  `NtDuplicateObject` (`463`), `NtAllocateVirtualMemory` (`351`, `451`),
  `NtAllocateVirtualMemoryEx` (`476`), `NtFreeVirtualMemory` (`394`, `459`),
  `NtProtectVirtualMemory` (11, loader phase), `NtReadVirtualMemory`/`NtWriteVirtualMemory`
  (csrsrv), `NtQueryVirtualMemory`, `NtFlushInstructionCache`, `NtLockVirtualMemory`?
  **Implied:** `NtQueryInformationFile`/`NtSetInformationFile`/`NtQueryDirectoryFile`/
  `NtReadFile`/`NtWriteFile`/`NtDeviceIoControlFile`/`NtFsControlFile`/
  `NtQueryVolumeInformationFile`/`NtQueryAttributesFile`, `NtQuerySection`,
  `NtCreateSectionEx`/`NtMapViewOfSectionEx`, `NtOpenSymbolicLinkObject`/
  `NtQuerySymbolicLinkObject`, `NtCreateNamedPipeFile`/`NtCreateMailslotFile` (named
  pipes already host-overridden), DOS-device / `\SystemRoot` mapping.
- **Existing coverage:** sections pagefile/file/image host-backed; `NtCreateFile`/
  `NtOpenFile` core + host override; `NtCreateDirectoryObject`/`NtCreateSymbolicLinkObject`
  synthetic without namespace/target; `NtAreMappedFilesTheSame` always distinct; async not
  emulated; EAs/DELETE_ON_CLOSE unsupported; `NtProtectVirtualMemory` core;
  `NtAllocateVirtualMemoryEx` `MEM_TOP_DOWN` fixed at `53d8322`; host probe runs the
  image in-process (original loader design), no per-process address space yet.
- **Risk:** medium-high. A child process requires its **own address space** and image
  mapping (`SEC_IMAGE`), plus section handoff (`0x10000004`, `0x10000008`) being real
  cross-process handles (`NtDuplicateObject` same-process-only today). Path failures
  `0xC000003a` at 319/428/429 must be diagnosed (not assumed "host bug").
- **Scaffold now:** section/file handle plumbing + cross-process duplicate (needs WP1
  objects); address-space abstraction per process. **Must not fake:** `NtMapViewOfSection`/
  `NtCreateSection` success without real backing; `NtCreateFile` success for missing
  paths; image section success without real bytes.

### WP6 — Security / tokens
- **Observed APIs:** `NtOpenProcessToken` (414, 424 → ok synthetic `kind 25`),
  `NtAdjustPrivilegesToken` (415, 425 → ok synthetic, no state), `NtOpenThreadToken`
  (483 → `0xC0000002`), `NtSetSecurityObject` (418, 420 → accepts any handle, no ACL).
  **Implied (csrsrv/wininit):** `NtQueryInformationToken`, `NtSetInformationToken`,
  `NtDuplicateToken`, `NtCreateToken`, `NtOpenProcessTokenEx`/`NtOpenThreadTokenEx`,
  `NtImpersonateThread`/`NtImpersonateAnonymousToken`/`NtImpersonateClientOfPort`,
  `NtAccessCheck`/`NtPrivilegeCheck`, `NtAllocateLocallyUniqueId`, `NtSetInformationProcess`
  class `0x1d` (privilege-gated flag).
- **Existing coverage:** synthetic token handles; no privileges/groups/SIDs/ACLs; host
  overlay only. `NtOpenThreadToken`/`NtRaiseHardError` unimplemented (bugcheck path).
- **Risk:** medium for boot; high if a real security model is implied. For the boot map,
  tokens can be a small documented model (capability flags, process/user SID summary)
  but must never be presented as security isolation.
- **Scaffold now:** token handle kind + `OpenProcessToken`/`OpenThreadToken` for real
  thread/process objects only; `NtSetSecurityObject` argument validation and stored
  descriptor/ACL (or fail). **Must not fake:** `AdjustPrivilegesToken` success without
  state; `NtSetSecurityObject` success without storing ACL.

### WP7 — System information, power, time
- **Observed APIs:** `NtQuerySystemInformation` classes `0` (0x40 B), `1` (0xc B),
  `0x9d` (0x18 B), `0x37` (0x408 B) ok; `0x5a`, `0xc3`, `0x85`, `0xb8` failed
  `0xC0000002`; `NtQuerySystemInformationEx` `0x6b` (0x30 B) and `0xe6` (8 B) with
  two-step size-probe pattern (`0xC0000004`/`0xC0000023` then ok); `NtPowerInformation`
  class `0x5e` failed; `NtQueryPerformanceCounter` (loader); `NtQuerySystemTime` (implied
  for KUSER_SHARED_DATA/time); `NtSetTimerResolution`/`NtQueryTimerResolution` (implied);
  `RtlGetCurrentServiceSessionId` (guest ntdll/PEB).
- **Existing coverage:** QSI 0/0x3E, 1, 0x9D, 0x37 tested; others NOT_IMPLEMENTED;
  QSIEx 0xE6 and 0x6B synthetic single-process fixtures; no power info; host probe
  single-process, no KUSER_SHARED_DATA semantics claimed.
- **Risk:** low-medium; high risk only if fabricated data misleads loader/ntdll.
- **Scaffold now:** implement the *observed-failing* classes as documented static
  fixtures **only** where the data is genuinely host-derived or explicitly a research
  fixture (e.g. `0x5a` boot flags reflecting single-process, no UEFI/hypervisor;
  `0xc3`/`0x85`/`0xb8` truthful "not supported" bodies or accurate small structs);
  honour buffer-length protocol. `NtPowerInformation(0x5e)` and `NtRaiseHardError`: keep
  failing and record, do not fake success. **Must not fake:** processor topology / memory
  sizes / power state that disagree with the actual host model; `NtQuerySystemInformation`
  success with truncated or wrong-sized structs (trace shows callers check sizes).

### WP8 — Loader / runtime (the multiplier)
- **Observed APIs:** loader phase events 0–229 in-process: `NtCreateEvent`, sections/
  mappings, `NtProtectVirtualMemory`, `NtOpenKey`/`NtQueryValueKey` (KnownDlls, config),
  `NtQuerySystemInformation*`, `NtClose`, plus ntdll's own Tp/loader init. `smss.exe`
  child = same image; child instance branch at `0x1400173b0` (not yet analysed) must
  parse the two handle arguments, map the initial command buffer and continue bootstrap.
- **Next binaries' import demands (pefile, ARM64):** `csrss.exe` 18,224 B, native
  subsystem 1, imports only ntdll (10 names: `NtTerminateProcess`, `RtlSetHeapInformation`,
  `isspace`, `NtSetInformationProcess`, `RtlSetUnhandledExceptionFilter`,
  `NtTerminateThread`, `RtlFreeAnsiString`, `RtlAllocateHeap`,
  `RtlNormalizeProcessParams`, `RtlUnicodeStringToAnsiString`) + `CSRSRV.dll`
  (`CsrFlushToBlackBoxRecorder`, `CsrUnhandledExceptionFilter`,
  `CsrServerInitialization`). `csrsrv.dll` 129,536 B imports the full ALPC/LPC, token,
  `NtQueryInformationThread/Process/Token`, `NtReadVirtualMemory`,
  `NtRegisterThreadTerminatePort`, `NtSetDefaultHardErrorPort`, `NtPowerInformation`,
  `NtRaiseHardError`, `RtlCreateUserThread`, `RtlConnectToSm`, `RtlAdjustPrivilege`.
  `basesrv.dll` 70,656 B, `winsrv.dll` 66,048 B present. `wininit.exe` 776,488 B
  subsystem 2 (GUI): ntdll 155 imports + ~50 `api-ms-win-core-*` APISets + `rpcrt4` 44 +
  `bcrypt` 14 + `profapi` + `kernelbase` + `imagehlp`; `winlogon.exe` 895,488 B (ntdll 122,
  rpcrt4 43, api-ms-*); `services.exe` 894,256 B (ntdll 168, rpcrt4 43); `lsass.exe`
  111,864 B (ntdll 46, rpcrt4 6); `svchost.exe` 65,800 B;
  `wininitext.dll`/`winlogonext.dll` present.
- **Existing coverage:** in-process static loader for cmd.exe (v0.6.0: `cmd.exe /c ver` +
  `dir` in-process; ADR-0006 gate stubs, ADR-0007 static loader); APISet resolution
  (`src/api_set.cpp`) and PE loading exist for the single-process model. **Gap:** loader
  must run once per process in a fresh address space, with per-process PEB/LDR, KnownDlls,
  relocations, TLS callbacks, apiset schema mapping to host kernelbase/kernel32, and
  ntdll re-initialisation under a real multi-thread/multi-process kernel. Also CPython
  guest runtime not relevant to boot.
- **Risk:** very high; but it is largely **straight-line after WP1+WP2+WP5** for the
  second smss. wininit's rpcrt4/bcrypt dependency raises the bar for M5.
- **Scaffold now:** enumerate/verify its import closure statically (list of DLLs per boot
  binary), extend API-set mapping tests for `api-ms-win-core-*` used by wininit/winlogon;
  no fake "DLL loaded" success. **Must not fake:** loading a DLL that is not mapped/
  relocated in the target address space; claiming an APISet resolved without a target
  export.

---

## 7. Scaffold-now vs must-not-fake (quick reference)

**Safe to do now (fail-closed, observable, no false success):**

- Register `NtCreateUserProcess` handler: full argument decode/validation from guest
  memory (`[CREATE]`-style structured log: image, cmdline, flags, handles-out pointers),
  return `STATUS_NOT_IMPLEMENTED`/`STATUS_NOT_SUPPORTED`, write no out-handles. Add unit
  tests for malformed pointers/sizes/flags and "outputs untouched on failure".
- Instrument the trace/decoder so event 477 logs image path + command line strings
  (currently the WNTRACE log only has register args; the strings are in the two
  `smss-create-detail.txt` runs only). This makes the child identity visible in every
  future run and removes reliance on live-memory decoding.
- Add structured classification for "unbound" vs "stubbed" vs "synthetic success" and a
  machine-checkable post-run assertion script (expected events/results per milestone,
  §8).
- Process/thread/event/mutant/section object records + handle validation classes; parse
  and validate the `NtSetInformationProcess` classes currently seen (`0x34`, `0x36`,
  `0x5`, `0x1d`, `0xc`, `0x23`) with explicit per-class behaviour; `NtSetInformationThread`
  0x12 can be an honest no-op once thread objects exist (documented).
- Registry: real read-only hive tree + real in-memory set/delete/enumerate semantics
  (work already in progress in worktree; align with `registry-subsystem.md`).
- QSI/QSIEx classes as truthfully-labelled static fixtures with correct buffer protocol;
  `NtQueryVirtualMemory`/`NtQueryInformationFile` argument validation.
- `NtPowerInformation(0x5e)`, `NtRaiseHardError`, `NtOpenThreadToken`: keep failing; log
  clearly (bugcheck stop, not silent).

**Must not return success before real semantics exist:**

- `NtCreateUserProcess`; `NtResumeThread` on a non-runnable thread;
  `NtCreateThreadEx`/`NtTerminateThread` without real threads.
- `NtWaitForSingleObject`/`NtWaitForMultipleObjects` when the wait condition is not
  actually satisfied or when blocking isn't implemented (note: current host "waits never
  block"; event 471 happens to be signalled so it is harmless there, but
  `0x140003168` is a real blocking WaitAny over 2 handles).
- Named `NtCreateEvent`/`NtOpenEvent`/`NtCreateMutant` success without a shared object
  namespace; `NtOpenEvent` currently fails and should stay failing until the object exists.
- `NtAlpcCreatePort`/`NtAlpcSetInformation`/`NtAlpcConnectPort`/`NtAlpcSendWaitReceivePort`
  — currently synthetic `kind 5` with no queue / class 2 only; must not be reported as
  working IPC.
- Worker factory / IOCP / timer / wait-completion calls (currently synthetic success and
  `WN_SYNC_TP` inline callback): must not be claimed as threads or scheduling.
- `NtSetValueKey`/`NtDeleteValueKey`/`NtInitializeRegistry`/`NtEnumerateValueKey` until
  real in-memory registry state backs them; `NtCreateKey`/`NtDeleteKey`.
- `NtOpenProcessToken`/`NtOpenThreadToken`/`NtAdjustPrivilegesToken`/
  `NtQueryInformationToken`/`NtSetSecurityObject` without token/ACL state.
- `NtCreateDirectoryObject`/`NtCreateSymbolicLinkObject`/`NtOpenDirectoryObject` as
  namespace resolution (targets/names not stored today).
- `NtDuplicateObject` cross-process before child address spaces/handle tables exist
  (currently same-process only; `463` is same-process and fine).
- `NtQuerySystemInformation` classes with made-up topology/memory; `NtPowerInformation`;
  `NtRaiseHardError` success.
- `NtCreateSection`/`NtMapViewOfSection` for image mapping without real backing image.

---

## 8. Phased milestone plan (each with observable exit criterion + verification)

Assumption: the probe is re-run after each milestone with the same harness that produced
`smss-sync-tp.txt` (initially `WN_SYNC_TP=1` until M2's acceptance, then unset), and logs
are parsed by a new `tools/smss_boot_assertions.py` (to be written) that checks the
event assertions below. All "exit" statements describe **observable log/test facts**,
not interpretations.

### M0 — Honest baseline & instrumentation (now; WP4/WP7/WP8-static may proceed in parallel)
- **Exit criterion:** (a) existing core test suite green; (b) a fresh smss run still ends
  with event 477 `NtCreateUserProcess -> 0xc0000002` and 482–485 bugcheck events, i.e. no
  behaviour was faked; (c) trace shows 477 classified as "unbound/not implemented", and
  the run log records the child image path + command line (new decoded string logging);
  (d) `WN_SYNC_TP` is documented as diagnostic-only in the probe README/comment, not a
  feature claim (per `threadpool-path.md` §Stage 0).
- **Verification:** existing tests; diff of a fresh trace against `smss-sync-tp.txt`
  (same 486 events and results expected); `tools/smss_boot_assertions.py --phase m0`.

### M1 — Fail-closed process-creation handler + object model foundations (WP1 + WP5 handle plumbing)
- **Exit criterion:** event 477 is now **bound** (registered handler) and logged as
  implemented=false / validation-only: it decodes and logs image, command line, flags,
  OA/CreateInfo/AttributeList pointers and desired access, then returns
  `0xC0000002`/`STATUS_NOT_SUPPORTED` with **out-handles untouched**; smss still fails at
  the same place; handler unit tests pass (malformed args → `STATUS_ACCESS_VIOLATION`/
  `INVALID_PARAMETER`, never success; no writes on error); process/thread/event object
  records and handle-table kinds exist in core with unit tests for handle validation.
- **Verification:** `tests/test_process_manager.cpp`, `tests/test_object_manager.cpp`;
  trace assertion: 477 result still non-zero, no 478–481 cleanup from partial objects,
  no handle leak counters; a "would-launch" log line contains
  `image=C:\Windows\System32\smss.exe` and the two section-handle hex args.

### M2 — Real runtime threads + blocking waits + real worker factory (WP2 + WP3 core)
- **Exit criteria:** (a) `WN_SYNC_TP` unset: ntdll `TpPostWork` executes its callback on
  a **separate guest thread**; trace shows `NtCreateThreadEx`/`NtWorkerFactoryWorkerReady`/
  `NtWaitForWorkViaWorkerFactory`/`NtReleaseWorkerFactoryWorker` (or equivalent) and
  distinct thread ids; (b) blocking `NtWaitForSingleObject`/`NtWaitForMultipleObjects`
  (WaitAny, 2 handles) actually suspend and are woken by `NtSetEvent`, thread termination,
  or process exit; unit tests for WaitAny/WaitAll/alertable/timeout; (c) `WN_SYNC_TP` code
  removed from the default/probe path only after these pass (per `threadpool-path.md`
  W4/W5).
- **Verification:** `tests/test_thread_manager.cpp`, `tests/test_sync.cpp`; stage-2
  threadpool test (`TpAllocWork`/`TpPostWork` callback tid ≠ poster tid; `TpWaitForWork`
  only after callback; shutdown joins); probe trace shows the callback chain to
  `SmpStartCsr` on a worker thread and event 471 preceded by a real wait on a signalled
  event (no timeout).

### M3 — **First real `NtCreateUserProcess` success: child `smss.exe` runs** (WP1 + WP2 + WP5 + WP8-min + WP4 read path)
- **Exit criterion:** fresh run (WN_SYNC_TP unset), trace shows:
  - 477 `NtCreateUserProcess -> 0x0`; 478–481 (cleanup) and 482–485 (bugcheck) **absent**;
  - `0x140002f68`: `NtQueryInformationProcess(child, 0x18)` → 0 with a plausible session id
    equal to the parent's;
  - `0x1400030f0`: `NtResumeThread(child thread, 0)` → 0; `NtClose` of the thread handle ok;
  - `0x140003168`: `NtWaitForMultipleObjects(2, {child, event}, WaitAny)` **blocks** and
    returns only when the event/child signals;
  - a **new process** with its own address space executes ntdll loader init and reaches
    `NtContinue` into child `smss.exe`; child's argc>1 branch (`0x1400173b0`) runs and
    issues its own syscalls under a distinct process id; parent `SmpStartCsr` proceeds to
    `0x1400031d8` or into its wait/session loop without error; the run does not end with
    `exit_status=0xc0000002` (it may end later for the next unimplemented call — that call
    becomes the new documented frontier).
- **Verification:** `tests/test_process_manager.cpp` (create suspended child → image
  mapped in child, params readable via NtReadVirtualMemory, resume runs thread, terminate
  child, handles closed); end-to-end probe with two PIDs/TIDs in trace; assertions script
  `--phase m3`; negative test: create with bogus path/section → proper NTSTATUS, no leak.
- **Not claimed:** csrss/wininit yet; "smss booted" is not said here — only that the
  first child launch works.

### M4 — Session bootstrap: child `smss` loads `csrss.exe` (and the first ALPC handshake)
- **Exit criterion:** child `smss.exe` (its `0x1400173b0` path, which must first be
  analysed) reads the initial command buffer from `0x10000004` and creates its first
  child; the new process maps `csrss.exe` + `csrsrv.dll` (`CSRSRV.dll` imports visible in
  loader trace); `CsrServerInitialization` runs: `NtAlpcCreatePort`/`NtAlpcConnectPort`/
  `NtAlpcSendWaitReceivePort` (or legacy LPC) observed **with real queue and message
  delivery**; parent/child handshake event (`[ctx+0x20]` = handle `0x3c`) is set; no
  bugcheck.
- **Verification:** unit tests for ALPC port/connection/message round-trip and event
  handoff (`tests/test_alpc.cpp`); trace assertions `--phase m4`: csrss image loaded,
  csrsrv import calls, port handles created and connected, message counts > 0;
  `csrss.exe` does not terminate itself via `NtTerminateProcess`.

### M5 — `wininit.exe` / registry-driven service startup (`services.exe`, `lsass.exe`)
- **Exit criterion:** a boot run loads `wininit.exe` in its own address space with
  `rpcrt4`/`bcrypt`/APISet closure resolved, opens/reads the real seeded registry values
  (`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager`, `...\Services`, `HKLM\SOFTWARE`),
  `NtInitializeRegistry` gated on real hive load, `NtEnumerateKey`/`NtQueryValueKey`
  return populated data; `wininit` creates `services.exe`/`lsass.exe`; trace shows
  registry values actually consumed (not fixed stubs). Exit is at the level of
  "wininit running and service manager created", not a desktop session.
- **Verification:** registry unit/integration tests against real hives; trace assertions
  `--phase m5` for wininit PID and RPC/ALPC traffic; checklist that no handler returns
  success for store/ACL/token/ALPC without state (audit against §7 list).

### M6 — (Stretch, not scoped here) `winlogon`, `services`, session 1, RPC/COM, WNF,
eventlog, console/ConDrv. Explicitly **not claimed** and not needed to validate M3/M4.

**Parallel tracks:** WP4 (registry) and WP7 (sysinfo) start immediately; WP1+WP2+WP5+WP8
are the critical path to M3; WP3 ALPC is the critical path to M4; WP6 can wait until M4.
`threadpool-path.md` W1–W5 feed M2; its W6 (`NtCreateUserProcess`) is this WP1, and its
acceptance rules ("never fake `NtCreateUserProcess` success; minimum acceptance reports
the result separately") apply unchanged.

**Verification method summary**

1. Unit tests per package (deterministic, no probe needed) — argument validation, object
   lifecycle, wait/wake, registry tree, sections/address spaces.
2. End-to-end probe run after each milestone with the same input image/setup; compare
   `WNTRACE` name/result/lr sequences against expected assertion sets (a small Python
   parser on the log; `smss-create-detail.txt` format includes names).
3. Negative tests: unimplemented/unsupported paths still return `0xC0000002`/
   `0xC0000003` etc. and never write outputs; the M0 assertion (477 still fails before M3)
   guards against accidentally "fixing" the log by faking success.
4. Reviews: every handler newly marked implemented gets a one-line "real semantics /
   test" entry in the ledger; audit §7 list before any claim.
5. Evidence to attach for each milestone: the raw trace file, the assertion-script
   output, `git diff` of tests, and the line of trace proving the exit criterion.

---

## 9. Open questions / limits / what would falsify this

- **Paths for `0xC000003a` (319, 428, 429)** and names of the directory/file objects at
  354–413 were not decoded from the logs (WNTRACE logs only x0–x4; only the two detail
  logs have `[ARGS]`/`[CREATE]`, and not memory strings). They are tolerated today; before
  calling filesystem/namespace "complete", decode them (extend the probe dump).
- **Child command line** was decoded from live smss memory in the `smss-create-detail`
  run (`ImagePathName.Length=0x38`, `CommandLine.Length=0x5e`, buffers
  `0x21075e8`/`0x2107628`), reconstructing `C:\Windows\System32\smss.exe 10000008
  10000004`. The `[CREATE]` dump in the log records only lengths/pointers; if the run
  environment's path differs (shorter/longer root), the child image identity should be
  re-checked from the new M0 string logging. Either way the evidence (global `0x14002f380`
  initialised from argv at `0x140015ccc`; `argv[0]`-relative path; format string
  `" %08x %08x "`; two section handles on the command line) supports "second smss
  instance".
- **`0x1400031d8`** (continuation after `NtWaitForMultipleObjects`) and **`0x1400173b0`**
  (child argc>1 branch) were not disassembled; M3/M4 requires them. `smss_full.txt`
  (temp) can be used for that.
- **Semantics of `NtSetInformationProcess` classes 0x34, 0x36, 0x5** and QSI classes
  0x5a, 0xc3, 0x85, 0xb8, 0x37, 0x2f etc. not resolved; they were tolerated. Do not
  implement by guess.
- **Event `0x38` signalling**: created NotificationEvent, InitialState=1 at 403
  (`0x140014e54`), so wait 471 legitimately returns immediately; if real waits are
  introduced and this event is ever created unsignalled, `SmpStartCsr` would block before
  reaching 477 — keep this invariant under test.
- **Session table/`[ctx+0x30]`**: parent keeps child handles in its session table; if a
  child exits, `NtWaitForMultipleObjects` WaitAny on `{process, event}` requires process
  objects to signal on termination.
- **Scope honesty:** the probe uses `WN_SYNC_TP=1` (diagnostic) and `WN_BYPASS_SMSS_INIT`
  is present in code but **not** set in these logs. `cmd.exe /c ver` and `cmd.exe /c dir`
  in-process (v0.6.0) are not evidence of a Windows session or boot; none of this report
  claims smss has booted, nor that csrss/wininit will load without the M2/M4 work.
- **Repo drift:** other agents are actively committing; re-check `git log` and the
  registry worktree files before assigning WP4/WP8 so two owners do not edit the same
  files. This report touched only this file.

---

## 10. Source index (for follow-up)

- `D:\windroid-iso-work\smss-sync-tp.txt` — `WNTRACE` timeline used for all event ids.
- `D:\windroid-iso-work\smss-create-detail.txt` — names + `[ARGS]`/`[CREATE]`/`[MEM]` at
  477 and the cleanup/bugcheck events, and the `[SVCTAIL]` 230–485 map.
- `D:\windroid-iso-work\smss-sync-tp-detail.txt` — duplicate detail run.
- `D:\windroid-iso-work\win\Windows\System32\smss.exe` — build 26300.9457, SHA-256
  `DF35F0056FFE04EA…`; `.text` RVA 0x1000, `.rdata` 0x1f000, `.data` 0x2d000.
- `D:\windroid-iso-work\expand\Windows\System32\` — full boot binary set + hives under
  `config\` (`SYSTEM`, `SOFTWARE`, `SAM`, `SECURITY`, `DEFAULT`, `COMPONENTS`, `DRIVERS`).
- Temp artifact from this analysis: `C:\Users\Administrator\AppData\Local\Temp\smss_full.txt`
  (linear capstone disassembly of `.text`, lines `RVAhex: mnemonic ops`) — regenerate with
  `pefile` + `capstone` (`md.skipdata=True`; `.pdata` of this smss yields one CFG-unusable
  range `0x1000–0x29cfc`).
- Repo: `host/src/wnrealinit.cpp` (probe; `WN_SYNC_TP` at ~2508–2519, `WN_BYPASS_SMSS_INIT`
  at ~2499–2507, `[SVCTAIL]` at ~3151); `src/svc_trap.cpp` (unbound → `NOT_IMPLEMENTED`);
  `docs/research/nt-interface-ledger.md`; `docs/research/threadpool-path.md`;
  `docs/research/registry-subsystem.md`; `docs/research/real-windows-images.md`;
  `docs/roadmap.md`.
