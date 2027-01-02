# Threadpool path: what a real ARM64 Windows threadpool needs inside the Android app

Status: research note, 2027-01-02. Base: branch `bringup/smss-real-image` at `4c79bcd`
(source files cited here are unchanged since that commit). Read-only analysis; no code
changes proposed in this note are applied.

Question: the `WN_SYNC_TP=1` experiment patches two ntdll RVAs and makes unmodified
`smss.exe` reach `NtCreateUserProcess`. What would a legitimate ARM64 Windows threadpool
implementation require, what can be built independently, and what is the quickest
honest way to remove the inline diagnostic patch without claiming threads that do not
exist?

## 1. Summary

- The `WN_SYNC_TP` run is a single-host-thread, synchronous-callback diagnostic. It is
  not evidence that a Windows threadpool works. The patch replaces ntdll's
  `TpPostWork` (RVA `0xac930`) with `ldr x9,[x0,#0x50]; br x9` and `TpWaitForWork`
  (RVA `0xacae0`) with `ret`; `[x0+0x50]` is the callback that `TpAllocWork` stored
  (`ntdll+0xac848: str x25,[x20,#0x50]`). `TpPostWork` therefore invokes the callback
  inline and never enters ntdll's queue/worker wake path.
- The observed `NtCreateUserProcess` is reached through smss's posted callback:
  `TpPostWork(work item with callback smss+0x156b0)` -> `smss+0x156b0` ->
  `smss+0x2920` -> `smss+0xe240` -> `smss+0x1200` -> `RtlCreateUserProcessEx` ->
  `NtCreateUserProcess`. It fails with `0xC0000002` (`STATUS_NOT_IMPLEMENTED`, SSN
  `0xd1`) because **no `NtCreateUserProcess` handler is registered anywhere in the
  repo**. This failure is a process-creation gap, not a threadpool gap.
- The same trace shows the current kernel is nowhere near a worker factory: it
  creates **10** worker-factory objects and **8** IOCP objects, 28 wait-completion
  packets, 38 `NtSetInformationWorkerFactory` calls, and **zero**
  `NtWorkerFactoryWorkerReady`, `NtWaitForWorkViaWorkerFactory`,
  `NtReleaseWorkerFactoryWorker`, `NtCreateThreadEx`, `NtWaitForAlertByThreadId` or
  `NtDelayExecution` calls. The host handlers only allocate fake handles and return
  success (`host/src/wnrealinit.cpp:688-802`, `:1395-1401`); nothing can run a worker.
- A real implementation needs four substrates that do not exist today: (1) a
  per-thread trap runtime (per-thread x18/TEB, altstack, seccomp coverage, `ucontext`
  including FPSIMD, no global pending state); (2) real guest threads with per-thread
  TEBs/stacks and a shared PEB; (3) thread-safe kernel services plus genuine blocking
  waits/wakeups; (4) a worker-factory object that starts real worker threads which run
  ntdll's worker start routine (`StartRoutine` passed to `NtCreateWorkerFactory`,
  observed `ntdll+0x1800b1bc0`) and serves
  `NtWorkerFactoryWorkerReady`/`NtWaitForWorkViaWorkerFactory`. `NtCreateUserProcess`
  and `NtCreateThreadEx` are separate workstreams.
- Quickest honest step: do **not** add another inline/cooperative shim in place of the
  RVA patch. Make the unpatched failure the honest default now (one-line gate), label
  `WN_SYNC_TP` runs "diagnostic, single-threaded" only, and land the first genuine
  slice: per-thread trap runtime + TEB allocation/`x18` + minimal blocking wait +
  a one-worker worker factory that runs ntdll's real `Tp` worker loop. Only when that
  worker path passes should `WN_SYNC_TP` be deleted from the smss probe path. Until
  then, removing the patch means smss blocks/fails at the worker step (honest), not
  that the probe keeps reaching `NtCreateUserProcess`.

## 2. What the synchronous diagnostic actually does

`host/src/wnrealinit.cpp:2508-2519` (only when `WN_SYNC_TP` is set, ntdll only):

```cpp
constexpr std::uint32_t kDirectCallback[2] = {0xF9402809u, 0xD61F0120u}; // ldr x9,[x0,#0x50]; br x9
constexpr std::uint32_t kReturn[1] = {0xD65F03C0u};                      // ret
memcpy(ntdll+0xAC930, kDirectCallback, 8);   // TpPostWork
memcpy(ntdll+0xACAE0, kReturn, 4);           // TpWaitForWork
```

This is version-specific for the local ntdll build (`D:\windroid-iso-work\win\Windows\System32\ntdll.dll`,
4,359,168 bytes; build 26300, version strings in section 7). `WN_BYPASS_SMSS_INIT`
separately patches `smss+0x14C70` to `mov w0,#0; ret`; it was **not** set in the two
logs analyzed (the logs contain only `[INFO] diagnostic synchronous TpPostWork hook
installed`).

### 2.1 Static mechanics of the two patched routines

- `TpPostWork` (`ntdll+0xac930`, exported): checks `x0 != 0`, work-item flags at
  `[x0+0xa8]` (bits 0x10/0x11), compares `[x0+8]` with `&TpDefaultPool` at
  `0x314540`; the fast path reads `[x18+0x60]` -> PEB, `[PEB+0x18]` -> Ldr,
  `byte[Ldr+0x48]`, then branches to `0xad2f8` (or `0xaf580` on the slow path).
  It needs `x18` = the calling thread's TEB even before doing any work.
- The fast path `0xad2f8` uses lock-free atomics on the pool's queue
  (`casal x22,x25,[x20]` around `0xad360`) and eventually calls the binding-count
  helper at `0xad5b4`. None of that runs under the patch.
- `TpWaitForWork` (`ntdll+0xacae0`): validates the work item, calls the wait routine
  (`bl 0xad800` area) and returns; the patch removes the wait entirely.
- `TpAllocWork` (`ntdll+0xac780`) stores its callback argument in the work item at
  `+0x50` (`0xac848`), which is exactly what the patch's `ldr x9,[x0,#0x50]` loads.
  The callback gets the original `x0` (work item pointer) and untouched `x1..x7`; it
  works only because smss's callback at `+0x156b0` ignores its arguments.

### 2.2 How the callback body reaches `NtCreateUserProcess`

smss uses ntdll's threadpool API. Static call graph established from the local
`smss.exe` (base `0x140000000`, entry RVA `0x19270`):

- `main` (`smss+0x46f0..0x49d0`) calls `smss+0x15a40` at `0x498c`.
- `smss+0x15a40` allocates a pool/work item and posts callback `smss+0x156b0`
  (`TpAllocPool` around `0x15dcc`/`0x15e28`, `TpAllocWork` around `0x15fd4`,
  `TpPostWork` around `0x16058`, conditional `TpWaitForWork`, then calls
  `smss+0x14c70` at `0x16150`). The `TpWaitForWork` gate is a byte at `smss+0x2f668`.
- The callback `smss+0x156b0` builds a stack frame and calls `smss+0x2920`
  (`0x15710`). `smss+0x2920`:
  - calls `smss+0x14c70` at `0x2a88` (the function `WN_BYPASS_SMSS_INIT` stubs; not
    patched in this run),
  - waits on the global event at `smss+0x2f450` via
    `mov x0,[smss+0x2f450]; bl NtWaitForSingleObject` at `0x2bd0` (trace event
    `#471`, handle `0x38`),
  - calls `smss+0x14940` at `0x2be8`, and dispatches a request to `smss+0xe240`
    at `0x2f3c`.
- `smss+0xe240` defaults (for the boot request) to calling `smss+0x1200` at `0xe37c`.
- `smss+0x1200` is the process-launch helper: it calls `RtlCreateUserProcessEx`
  through the IAT slot at `smss+0x14001f410` (call around `smss+0x14b4`), with
  `RtlCreateProcessParametersEx` before and cleanup/resume/wait calls after.
- ntdll's `RtlCreateUserProcessEx` (export RVA `0x10f2b0`, calls
  `NtCreateUserProcess` with LR `0x180111430` in the trace) executes SVC `0xd1`.

The rest of the threadpool machinery is not used here: ntdll's other work item
(`TpAllocWork` with callback `smss+0x5200`, around `smss+0x11074`/`0x110bc`) is a
separate path and is not the one that reaches process creation.

### 2.3 Trace evidence (both logs have 486 `WNTRACE` events)

Files:
`D:\windroid-iso-work\smss-sync-tp.txt` (49,442 bytes) and
`D:\windroid-iso-work\smss-create-detail.txt` (136,378 bytes; same run with detail
dumps). Both end:

```
[INFO] diagnostic synchronous TpPostWork hook installed
[INFO] LdrInitializeThunk=0x1800e00d0 entry=0x140019270 teb=0x7ff00000 peb=0x7ff10000 sp=0x7ffbfe00
[INFO] kernel termination=1 exit_status=0xc0000002 memory_backend_failed=0 error=
[FAIL] real Windows ARM64 smss.exe did not complete cleanly (crash_signal=0 bad_traps=0 bad_outcomes=0 exit_status=0xc0000002)
```

Syscall census (SSN->name decoded from the local ntdll stubs; `svc #<imm>` carries the
number): `NtClose=93`, `NtSetInformationWorkerFactory=38`, `NtQueryValueKey=32`,
`NtQuerySystemInformationEx=29`, `NtCreateWaitCompletionPacket=28`,
`NtAssociateWaitCompletionPacket=27`, `NtOpenKey=21`, `NtCreateTimer2=20`,
`NtAllocateVirtualMemoryEx=16`, `NtCreateEvent=15`, `NtQuerySystemInformation=15`,
`NtProtectVirtualMemory=11`, `NtCreateIoCompletion=10`, `NtCreateWorkerFactory=10`,
`NtCreateFile=10`, `NtShutdownWorkerFactory=8`, `NtCancelWaitCompletionPacket=7`,
`NtOpenFile=6`, `NtSetInformationProcess=5`, `NtMapViewOfSection=3`,
`NtWaitForSingleObject=1`, `NtCreateUserProcess=1`, `NtPowerInformation=1`,
`NtRaiseHardError=1`, `NtTerminateProcess=1` (plus registry/file/token calls).
Absent: `NtCreateThreadEx`, `NtWorkerFactoryWorkerReady`, `NtWaitForWorkViaWorkerFactory`,
`NtReleaseWorkerFactoryWorker`, `NtSetIoCompletion`, `NtRemoveIoCompletionEx`,
`NtAlertThreadByThreadId`, `NtWaitForAlertByThreadId`, `NtDelayExecution`,
`NtQueueApcThread`, `NtTestAlert` is present once (`#?`, count 1).

Worker-factory chronology (event numbers are `WNTRACE` indices; handles are written by
the host's synthetic allocator, which is why the handle is not the value in the
in-pointer):

| events | what |
| --- | --- |
| `#43/#44`, `#51-#53`, `#60` | IOCP `0x50000004`; factory created via `ntdll+0xa9b18` (`TpAllocPool`); class 5 (max), 0xe (soft max), 3 (binding count); shut down (`ntdll+0xaa48c`, `TpReleasePool`). |
| `#71-#86` | factory `0x50000028`; classes 5, 0xe, 3; shut down. |
| `#99-#114` | factory `0x50000044`; classes 5, 0xe, 3; shut down. |
| `#127-#142` | factory `0x50000060`; classes 5, 0xe, 3; shut down. |
| `#155-#170` | factory `0x5000007c`; classes 5, 0xe, 3; shut down. |
| `#203-#213`, `#227` | factory `0x50000094`; `#205` class 0xd (Flags) via `ntdll+0xa9c84`; `#212` class 2 (IdleTimeout) via `0x1800aad0c`; `#213` class 5 (ThreadMaximum); `#227` class 3 (BindingCount). Stays live. |
| `#238-#253` | factory `0x500000b4`; classes 5, 0xe, 3; shut down. |
| `#266-#281` | factory `0x500000d0`; classes 5, 0xe, 3; shut down. |
| `#294-#309` | factory `0x500000ec`; classes 5, 0xe, 3; shut down. |
| `#324-#332` | factory `0x50000104`; `#332` class 4 (ThreadMinimum) via `0x1800aab74`; stays live. |
| `#403` | smss creates its global event `0x38` at `ntdll`? no: LR `0x140014e54` (in smss); `InitialState=1`, so it is signalled from creation. |
| `#470` | `NtSetInformationWorkerFactory(0x50000104, class 3, delta, 4)` at LR `0x1800a9834` (inside ntdll's binding-count helper `0xa97d0`). |
| `#471` | `NtWaitForSingleObject(0x38, 0, 0)` returns `0` at LR `0x140002bd4` (the `smss+0x2bd0` wait). |
| `#472-#476` | smss/ntdll prepare image/section/events and `NtAllocateVirtualMemoryEx` for process creation. |
| `#477` | `NtCreateUserProcess` -> `0xC0000002`, LR `0x180111430` (ntdll `RtlCreateUserProcessEx`). |
| `#478-#481` | cleanup: close `0x3c`, `0x40`, unmap, close section. |
| `#482-#485` | `NtPowerInformation(0x5e)` -> `0xC0000002`; `NtOpenThreadToken(-2,0x28)` -> `0xC0000002`; `NtRaiseHardError(0xC000021A, 2, 1, ...)` -> `0xC0000002`; `NtTerminateProcess(-1, 0xC0000002)` -> `0`. |

Both the transient pools (`0x08`..`0xec`) and the persistent ones (`0x94`, `0x104`) are
created **inside ntdll** (`LR 0x1800a9b18`); smss calls no `NtCreateWorkerFactory`
directly. `#470` is the only worker-factory notification between the callback period
and the process-creation attempt; no worker ever registers readiness or waits for
work. The exact guest caller of `0xa97d0` for `#470` cannot be recovered from the
trace's LR alone (the helper is called from many ntdll sites; e.g. `TpPostWork`'s fast
path also calls it at `0xad5b4`, and `TpReleaseWork`-adjacent sites do too). What is
certain: `#470` produced no worker thread and no work completion.

### 2.4 What this proves and what it does not

Proved:
- The callback body at `smss+0x156b0` and everything below `smss+0x2920` /
  `smss+0xe240` / `smss+0x1200` up to `RtlCreateUserProcessEx` work in the current
  single-threaded guest environment, given a signalled event and the synthetic
  worker-factory/IOCP handles.
- `NtCreateUserProcess` is the immediate wall for the first smss child: SSN `0xd1`
  has no handler, so the kernel returns `0xC0000002`; smss then raises
  `STATUS_SYSTEM_PROCESS_TERMINATED` (`0xC000021A`) and exits with `0xC0000002`.

Not proved:
- That a worker existed, that the callback ran on a worker, or that the work-item
  queue / binding count / readiness protocol behaves correctly. All of that is
  bypassed by the patch.
- That an unmodified smss would make the same progress. Without the patch, the work
  item is enqueued and the callback waits for a worker that never exists; the current
  kernel would return `STATUS_NOT_IMPLEMENTED` or success-without-waiting for the
  wait calls, not real blocking.
- That smss can create a process. `NtCreateUserProcess` is not implemented.

## 3. What real Windows does (from the local ntdll image)

The following is read out of `ntdll.dll` (build 26300) and the two traces; names are
ntdll export names, kernel behavior is inferred where marked.

### 3.1 Pool setup (`TpAllocPool` -> worker factory)

`TpAllocPool` (export RVA `0xa9850`) around `0xa9ac0..0xa9b18`:

```
bl NtCreateIoCompletion                     ; creates the completion port the pool uses
...
x0 = &pool->field_0x38 (out handle)
x1 = 0xF00FF                                ; desired access
x2 = 0                                      ; ObjectAttributes
x3 = pool->IoCompletionHandle               ; from pool+0x40
x4 = -1                                     ; WorkerProcessHandle = NtCurrentProcess
x5 = 0x1800b1bc0                            ; StartRoutine (ntdll worker loop)
x6 = pool                                   ; StartParameter
w7 = pool max-thread argument (ntdll default)
stack args = stack reserve/commit
bl NtCreateWorkerFactory                    ; stub RVA 0x1d90, SSN 0xd5
```

After success, additional stack arguments are passed (reserve/commit); the trace's LR
`0x1800a9b18` matches this call. When pool setup requests flags, ntdll calls
`NtSetInformationWorkerFactory(handle, 0xd, &flags, 4)` at `0xa9c84`. `TpReleasePool`
(export RVA `0xaa400`) calls `NtShutdownWorkerFactory` at `0xaa488` (LR `0xaa48c`).

So the kernel's `NtCreateWorkerFactory` must accept, at minimum: an out handle, a
desired-access mask, an IOCP handle, a process handle (`-1` = current), a user-mode
start routine address, a start parameter, a max-thread count, and stack size
arguments. It must store the start routine/parameter in the worker factory object
because the kernel (or the kernel-emulated scheduler) is what creates the worker
threads later.

### 3.2 Worker thread entry and loop

The StartRoutine at `ntdll+0x1800b1bc0`:

- Prologue `pacibsp; stp x29,x30,...`; reads `[x18+0x60]` (TEB -> PEB) at
  `0xb1c5c`, so **every worker must enter with `x18` = its own TEB**.
- After setup, `ldr x0,[x19,#0x38]; bl NtWorkerFactoryWorkerReady` at `0xb1d08`
  (stub RVA `0x1010`, SSN `1`).
- Main loop: builds a buffer in x27; `ldr x0,[x19,#0x38]; mov x1,x27; mov w2,w22;
  add x3,x26,#0xc; add x4,x26,#0x1f8; bl NtWaitForWorkViaWorkerFactory` at `0xb1fec`
  (stub RVA `0x2ea0`, SSN `0x1e6`), then processes returned worker-factory entries.
- `NtReleaseWorkerFactoryWorker` is stub RVA `0x2820`, SSN `0x17e`; it is the
  worker-exit notification. `NtCreateIoCompletion` is RVA `0x1b60`, SSN `0xb2`.

Note: the ntdll worker start routine is *not* reached through `NtCreateThreadEx` in
this design. The kernel worker-factory object itself creates the underlying threads
and starts them at the supplied StartRoutine. `NtCreateThreadEx` (RVA `0x1cd0`, SSN
`0xc9`) is still needed for explicit threads (`RtlCreateUserThread` at RVA `0x32f50`
calls it at `0x33780`, and other ntdll paths), and for a process's initial thread via
`NtCreateUserProcess`, but it is not the mechanism behind the smss Tp pool observed
here.

### 3.3 Worker-factory information classes

The trace uses classes 2, 3, 4, 5, 0xd, 0xe. Static locations:

- class 5 (ThreadMaximum) at `0xaaa30`; class 0xe (ThreadSoftMaximum) at `0xaaafc`;
  class 4 (ThreadMinimum) at `0xaab70`; class 0xd (Flags) at `0xa9c80`.
- class 3 (BindingCount) at `0xa9830` inside helper `0xa97d0`:

```
0xa97e0: add x8, x0, #0x1b0
0xa97e4: ldaddal w1, w9, [x8]        ; atomic add of delta to pool binding count
... compute +1 / 0 / -1 delta ...
0xa981c: ldr x0, [x0, #0x38]         ; worker factory handle
0xa9820: mov w3, #4
0xa9824: str w8, [sp, #0x10]
0xa9828: add x2, sp, #0x10
0xa982c: mov w1, #3
0xa9830: bl NtSetInformationWorkerFactory
```

External cross-check for the class enum (phnt, docs.rs; not local ground truth):
0 Timeout, 1 RetryTimeout, 2 IdleTimeout, 3 BindingCount, 4 ThreadMinimum,
5 ThreadMaximum, 6 Paused, 7 BasicInformation, 8 AdjustThreadGoal, 9 CallbackType,
10 StackInformation, 11 ThreadBasePriority, 12 TimeoutWaiters, 13 Flags,
14 ThreadSoftMaximum, 15 ThreadCpuSets, 16 Max.
Source: https://docs.rs/phnt/latest/phnt/ffi/enum._WORKERFACTORYINFOCLASS.html .
This matches the trace usage (`#51/#79/...` class 5, `#52/...` 0xe, `#332` class 4,
`#470` class 3, `#205` class 0xd). Treat these class names as external reference
until validated against the Windows kernel headers used by the project.

### 3.4 Wait-completion packets and IOCP

The trace shows ntdll creating wait-completion packets and associating them with
events and the pool's IOCP: 28 `NtCreateWaitCompletionPacket`, 27
`NtAssociateWaitCompletionPacket`, 7 `NtCancelWaitCompletionPacket`, 10
`NtCreateIoCompletion`. In real Windows, `NtAssociateWaitCompletionPacket` arms a
kernel wait on a target object and posts a completion packet to the IOCP when it is
signalled (or when cancelled), which is how ntdll's threadpool wait and timer
machinery gets completions without a worker spinning. The current host treats all of
these as bookkeeping handles: `NtCreateIoCompletion` -> kind 1,
`NtCreateWorkerFactory` -> kind 2, `NtCreateWaitCompletionPacket` -> kind 3,
`NtAssociate...`/`NtCancel...` validate kinds and return success
(`host/src/wnrealinit.cpp:688-802`), so an association never arms anything and a
worker factory never gets a completion. A real threadpool needs these objects to be
real waitable/queueable kernel objects, or ntdll's wait/timer paths will not complete.

## 4. What a legitimate implementation inside the Android app requires

Everything below is about running multiple Windows guest threads inside the existing
Android app process. The Windows guest code is AArch64; the host is Android arm64;
the current design runs one guest context on the app's research probe thread.

### 4.1 Per-thread trap runtime

Current state (`host/src/wnrealinit.cpp`, `host/src/win_trampoline.S`,
`host/src/seccomp_filter.cpp`, `host/src/ucontext_bridge.cpp`,
`src/trap_frame_android.cpp`, `src/nt_kernel.cpp`):

- `wnrealinit.cpp` still owns one global alternate signal stack (`g_altstack`,
  `:66`), installed for the calling thread only (`:2935-2943`). A new worker thread
  has no `SIGSYS` altstack. (W1 adds a standalone per-thread manager — see the
  status note at the end of this subsection — but nothing calls it yet.)
- One global handler state (`g_state`, `:194`), one global `g_pending` continue
  buffer (`:198`), one `g_exit_env` `sigjmp_buf` (`:199`), one `g_process_peb`/`g_process_teb`
  (`:200-201`), one `g_view_watch` (`:219`). The `SIGSYS` handler reads/writes these
  globals (`:1555-1907`), so concurrent traps from two threads would race. W1's
  `pending_trap_context()` helper is not wired in yet.
- Trampoline save slot: W1 replaced the single 16-byte global `wn_trampoline_saved`
  with a per-thread `TrampolineSlot` (`thread_runtime.hpp:25-32`; the `thread_local`
  instance and `wn_trampoline_slot()` accessor are in `ucontext_bridge.cpp:291-297`).
  `wn_call_windows` saves host `x18`/`sp` in the calling thread's slot and
  `wn_restore_host_x18` reloads from that thread's slot; the guest entry ABI is
  unchanged. This is the only W1 change reachable from the live probe; no real
  second guest thread runs yet.
- `TrapFrame` still carries only `x0..x30`, `sp`, `pc`, `pstate`; Android's
  `src/trap_frame_android.cpp:9-27` remains GP-only. **Correction to the original
  analysis:** on AArch64 Linux/Android the kernel's `rt_sigreturn` restores the
  `fpsimd_context` in the signal frame, so a normal syscall trap does not lose guest
  SIMD merely because the C++ handler used FP/SIMD; the earlier claim that it does
  was too strong. What was missing is an explicit per-thread guest FPSIMD record for
  a future cross-thread context switch. W1 adds one: `capture_ucontext` snapshots the
  `fpsimd_context` (`__reserved`, offset `0x120`) and `restore_ucontext` writes it
  back (`ucontext_bridge.cpp:84-115,155-163`; `fpsimd_state.hpp`). Scope is FPSIMD
  only, not SVE; it has not been exercised on a device or across a real thread
  switch.
- Host Bionic TLS uses `TPIDR_EL0`; Windows ARM64 uses `x18` as TEB. The current
  design does not touch `TPIDR_EL0`; keep it that way. `x18` is per-thread guest
  state, not host TLS.
- `NtContinue` sets `pending.x[18] = g_process_teb` (`wnrealinit.cpp:386`) and the
  handler copies `g_pending` into the trap frame on return (`:1895-1905`). With
  multiple threads this must be per-thread (or per-resume-target) and must wake the
  target thread when it is blocked.
- `nt_kernel.cpp:20`: `thread_local NtKernel* g_current_kernel`; `dispatch`
  (`:135-164`) sets it, activates `SyncServices`/`NtFileServices` activations, swaps
  the shared `file_services_` extended-argument reader, dispatches, syncs the memory
  backend, and restores. `file_services_` is a kernel member; the save/restore of its
  reader is not safe if two threads dispatch concurrently.

Required:
1. Per-thread host state: saved host `x18`, altstack, `sigjmp_buf`, pending
   continue, trap counters, current kernel, current guest thread/TEB, extended-arg
   reader, seccomp state. Nothing shared on the trap path except read-only
   configuration and locked kernel state.
2. Per-thread signal setup: each guest thread gets an altstack; `SIGSYS`/crash
   handlers must be safe to run concurrently and dispatch on the trapping thread.
   Signal dispositions are process-wide, but altstacks and masks are per-thread.
3. Seccomp: `install_probe_filter` installs without `SECCOMP_FILTER_FLAG_TSYNC`
   (`seccomp_filter.cpp:51-79`; comment at `:65-68` says "calling thread only"). The
   filter therefore covers the installing thread and threads it subsequently creates
   (filters are inherited by clone children); it does **not** cover pre-existing host
   threads. Every thread that will execute guest `svc` instructions must have the
   filter installed before entering guest code, or the app must install with TSYNC
   where pre-existing threads matter. A guest thread running without the filter would
   execute `svc #18` as a raw Linux syscall (x8 is whatever the guest stub puts
   there) — a security and correctness hole. W1 adds a standalone TSYNC helper,
   `install_probe_filter_tsync` (`seccomp_filter.cpp:81-115`), but `wnrealinit.cpp`
   still calls the non-TSYNC function; nothing uses the helper yet and its on-device
   behavior is unverified.
4. FPSIMD: keep the guest FP/SIMD state attached to the guest thread context and
   verify it across a real thread switch (W1's snapshot/restore covers only the
   `fpsimd_context` record). Also verify `pstate`/CCR and NZCV handling; the current
   `TrapFrame` only carries `pstate`.
5. `NtContinue`/`NtRaiseException`/thread start: building a fresh `ucontext`/trap
   frame for a new thread (with `x18` = its TEB, `sp` = its stack, `pc` = start
   routine) and resuming it; returning from a trap must restore the FPSIMD context
   and `x18` for the right thread.
6. `NtTerminateThread`/thread exit: unwind one guest thread without `siglongjmp`ing
   other threads; `NtTerminateProcess` must stop all threads of the process.

#### W1 status (foundation only — not threadpool support)

W1 landed in the host tree; `wnrealinit.cpp` integration is deliberately on hold
because another workstream owns that file for the `NtCreateUserProcess` milestone.

- **Landed:** per-thread trampoline save slot (`win_trampoline.S`,
  `thread_runtime.hpp:25-32`, `ucontext_bridge.cpp:291-297`); a standalone per-thread
  altstack manager (64 KiB usable + guard page, `SS_ONSTACK` refusal, safe
  replace/uninstall; `ucontext_bridge.cpp:127-151,167-285`); per-thread FPSIMD
  `fpsimd_context` snapshot/restore (`fpsimd_state.hpp`,
  `ucontext_bridge.cpp:84-115,155-163`); a `PendingTrapContext` helper; a standalone
  TSYNC seccomp install helper; and 5 portable tests in `tests/test_host_runtime.cpp`.
- **Not implemented and not claimed:** real guest threads, TEB/stack allocation, a
  scheduler, worker-factory objects or worker creation, blocking waits/wakeups,
  APC/alertable waits, thread-safe kernel services, or any change to `WN_SYNC_TP`
  behavior. `wnrealinit.cpp` still uses its own global altstack, handler state, exit
  buffer and non-TSYNC seccomp install, so the standalone helpers above are dormant
  until integrated.
- **Verification:** NDK arm64 compile with `-Werror` for the touched translation
  units; full `build-host-ndk` succeeds after lead fix `9dd2527`; the 5 host-runtime
  tests pass in the MSVC run (lead's full run: 196 tests, 1 failure, only the
  sections test). The assembly trampoline was checked in Unicorn emulation (26/26
  checks, with a stubbed slot accessor) and a combined arm64 smoke executable links,
  but nothing ran on an Android device.

### 4.2 Real guest threads, per-thread TEB, shared PEB, x18, stack

Current state (`wnrealinit.cpp:2668-2690`, `:2882-2891`, `:2919-2929`, `:2997-2999`):

- One fixed guest layout: TEB `0x7FF00000` (0x2000 bytes), PEB `0x7FF10000`,
  process params `0x7FF20000` (0x8000), PEB LDR `0x7FF30000` (0x10000), stack
  `0x7FF40000..0x7FFC0000` (512 KiB), env `0x7FFD0000` (0x10000), KUSER
  `0x7FFE0000` (0x1000), initial CONTEXT at `TEB+0x800`.
- TEB fields (`:2882-2891`): `+0x08` StackBase (stack_top), `+0x10` StackLimit
  (stack_base), `+0x30` Self = TEB, `+0x40` ClientId (`0x1000` process id,
  `0x1004` thread id as one 64-bit pair), `+0x58` ThreadLocalStoragePointer = 0,
  `+0x60` PEB, `+0x1478` DeallocationStack, `+0x17EE` u16 0.
- Initial context (`:2919-2929`): `x0 = PEB`, `x18 = TEB`, `sp = stack_top-0x200`,
  `pc = smss` entry; process parameters are on the initial stack; the entry is
  reached via ntdll `LdrInitializeThunk` -> `NtContinue`.
- `x18` is set on entry by the trampoline (`win_trampoline.S:29`) and on `NtContinue`
  by the handler (`wnrealinit.cpp:386`); there is only one TEB value globally.

Required:
1. A TEB allocator: each thread gets its own TEB (and its own guest stack) from the
   guest address space, with unique thread id, its own StackBase/StackLimit/Self,
   TLS pointer array, and DeallocationStack. PEB is shared by all threads of the
   process (same PEB pointer at `[TEB+0x60]`; the PEB's Loader lists are shared and
   must be thread-safe once threads start loading DLLs).
2. Every kernel->user transition must load the target thread's `x18` (TEB) and the
   target's SIMD state; never use a global TEB. ntdll's `TpPostWork`, `TpAllocWork`,
   and worker start all read `[x18+0x60]` directly, so a stale `x18` breaks threadpool
   calls in subtle ways.
3. Thread startup: allocate TEB/stack, build initial CONTEXT (x0 = start parameter or
   PEB as appropriate for the API), set `x18`, enter via a per-thread trampoline.
   Windows thread entry conventions (start routine / `RtlUserThreadStart`, registering
   the thread with the loader/PEB) must be matched for ntdll `NtCreateThreadEx` and
   `NtCreateUserProcess` initial threads; the current `LdrInitializeThunk` path only
   covers the process initial thread.
4. Per-thread host thread identity: map guest thread id -> host pthread/TEB; thread
   handles must be waitable (`NtWaitForSingleObject` on a thread handle) and
   terminating/exiting must signal waiters. Mutant ownership currently uses
   `kSoleThreadId = 1` for every handler call (`include/windroid/object_manager.hpp:65-67`,
   `src/object_manager.cpp:539,559,652`); it needs the real guest thread id.
5. Stack sizes: 512 KiB per guest thread currently; worker pools may request reserve/
   commit via `NtCreateWorkerFactory`; host pthread stack + guest stack + altstack
   sizes must be accounted for. Guard pages are desirable.

### 4.3 Thread-safe syscall dispatch and kernel services

Current state:

- `ObjectManager` is explicitly "Not thread-safe: the host model is single-threaded"
  (`include/windroid/object_manager.hpp:172`). `SyncServices` activation is
  `thread_local` (`src/object_manager.cpp:54`).
- `NtKernel::dispatch` (`src/nt_kernel.cpp:135-164`) mutates shared services and
  swaps `file_services_` reader state; it is designed for one dispatch at a time.
- `NtWaitForSingleObject` never blocks: it tries `try_acquire` on
  Event/Mutant/Semaphore; if satisfied returns success; if timeout==0 returns
  `STATUS_TIMEOUT`; otherwise returns `STATUS_NOT_IMPLEMENTED`
  (`src/object_manager.cpp:616-672`). Alertable is ignored; no APC model.
  `NtWaitForMultipleObjects` in the host delegates only `handle_count == 1` to the
  single-object handler; otherwise `STATUS_NOT_IMPLEMENTED`
  (`wnrealinit.cpp:1403-1433`). `NtDelayExecution` is unregistered.
- Handle kinds and objects are in-memory vectors/maps (`src/object_manager.cpp`,
  `src/object_manager.hpp`); no locks, no wait queues, no reference counting for
  waiters, no per-object ownership for Mutant beyond `kSoleThreadId`.
- Synthetic handle tables in the host (`g_synthetic_handles`, `g_file_handle_refs`,
  etc.) are unsynchronized globals (`wnrealinit.cpp`, e.g. `:753-841`).

Required:
1. Locking/discipline for every shared kernel structure: handle table/object manager,
   SyncServices, SectionManager, NtFileServices, memory backend/page mirror, loaded
   modules/loader state, registry. A single global kernel lock is an acceptable first
   step **only** for short non-blocking operations; never hold it across a blocking
   wait (or callbacks may deadlock).
2. Real wait semantics: per-object wait queues or a wait-condition variable; a waiter
   registers, atomically re-checks state, blocks with condition variable +
   timeout/deadline; set/release/pulse/close wakes appropriate waiters; auto-reset
   object wakes exactly one; manual-reset wakes all; mutant ownership records the
   real thread and handles abandonment; semaphore counts hand off correctly; wait on
   multiple objects (any/all) and `NtSignalAndWaitForSingleObject`; alertable waits
   (or honest `STATUS_NOT_IMPLEMENTED` until APCs exist).
3. A single, consistent handle/object model where host synthetic handles and core
   ObjectManager handles share lifetime/close semantics. Today worker factories,
   IOCPs, wait-completion packets, timers, ALPC ports are just kind tags in a host
   map; a real worker factory or wait object must live in the kernel object model to
   be waitable, closeable, and tied to wait completion packets.
4. Per-dispatch state must be per-thread, and handler activation must be re-entrant
   (or serialized at a well-defined boundary). Memory-backend sync and the mapped-view
   watch logic must be safe when two threads map/unmap or allocate concurrently; a
   global `g_view_watch` (`:207-219`) with a single pending entry is insufficient.
5. `thread_local g_current_kernel` is fine for identifying the kernel, but handlers
   must not depend on other globals being unchanged across a blocking point. If a
   handler blocks mid-syscall (e.g., `NtWaitForSingleObject`, `NtWaitForWorkViaWorkerFactory`,
   `NtCreateUserProcess` waiting on initial-thread setup), the kernel's state must
   remain valid while other threads dispatch.

### 4.4 Worker factory and scheduler (the heart of the threadpool)

The kernel must implement enough of the worker-factory object for ntdll's observed
protocol:

- `NtCreateWorkerFactory(WorkerFactoryHandle, DesiredAccess, ObjectAttributes,
  IoCompletionHandle, WorkerProcessHandle, StartRoutine, StartParameter,
  MaxThreadCount, StackReserve, StackCommit)`:
  create a factory object (handle, kind), record the process (`-1` = current), IOCP
  handle, start routine address + parameter, limits and stack request. Return a real
  handle. Initial state: no workers; binding count 0.
- `NtSetInformationWorkerFactory(handle, class, pointer, length)`:
  - class 2 `IdleTimeout`, 0 `Timeout`, 1 `RetryTimeout`, 12 `TimeoutWaiters`: store
    values; may drive later idle retirement.
  - class 3 `BindingCount`: ntdll sends a delta (+1/0/-1) when the pool gains/loses
    a binding; the kernel updates the count. In real Windows this is the trigger that
    makes the factory provision a worker when bindings exist (the trace shows class 3
    at `#470` right before the smss wait). At minimum: 0 -> positive spawns a worker
    up to max; no bindings and workers idle beyond timeout -> retire.
  - class 4 `ThreadMinimum`: raise/lower minimum; ensure at least that many live
    workers; class 5 `ThreadMaximum` and 0xe `ThreadSoftMaximum`: clamp and apply;
    class 0xd `Flags`: store flags; class 6 `Paused`: pause/resume worker creation.
  - Return `STATUS_INVALID_INFO_CLASS`/`STATUS_INVALID_PARAMETER` for unsupported
    classes instead of blindly succeeding; ntdll's behavior depends on status.
- `NtCreateIoCompletion`/`NtSetIoCompletion`/`NtRemoveIoCompletionEx` for the IOCP
  the factory is bound to; wait-completion packets (`NtCreateWaitCompletionPacket`,
  `NtAssociateWaitCompletionPacket`, `NtCancelWaitCompletionPacket`) must actually
  deliver a completion into the IOCP when the target is signalled/cancelled.
- `NtWorkerFactoryWorkerReady(factory)`: mark one worker ready; may unblock
  `NtShutdownWorkerFactory`.
- `NtWaitForWorkViaWorkerFactory(factory, entries, count, &numEntries, ...)`: block
  the calling worker until the factory needs something from user mode (worker
  release/creation/shutdown/pause) or returns entries per the observed ABI. The exact
  entry layout and semantics must be derived from a real Windows ARM64 run or from
  disassembly of the ntdll worker loop around `0xb1fec`; do not guess. The ntdll
  worker starts at StartRoutine, calls Ready, then loops on this call.
- `NtShutdownWorkerFactory(factory, stack)`: mark shutting down; release workers and
  wait for them to exit; free object; `TpReleasePool` calls this (`#60` etc.).
- `NtReleaseWorkerFactoryWorker(factory)`: worker-side "I am exiting" notification;
  lets shutdown complete.
- Worker thread creation: create real host threads (one per guest worker) with their
  own TEB/stack/altstack/seccomp; start them at the recorded `StartRoutine` with the
  recorded `StartParameter` and their `x18`; register the guest thread in the kernel
  (thread id, handle). Workers are *not* spawned through guest `NtCreateThreadEx` in
  this protocol; they are spawned by the kernel/factory. They must be able to block in
  `NtWaitForWorkViaWorkerFactory` and in ntdll user-mode waits without burning a host
  CPU.
- `NtCreateWorkerFactory` may be called during ntdll loader init, before `smss`'s
  threadpool code runs (trace shows 10 factories, 8 short-lived, including ones whose
  handles are closed before the process starts). The implementation must handle
  create/shutdown churn from the initial thread, including factories that never get
  a worker.

This is the only part that makes smss's `TpPostWork`/`TpWaitForWork` path real.
Everything else in the list is a prerequisite.

### 4.5 Explicit thread creation and process initial thread

Not exercised by the threadpool trace, but required for a general "real threads"
claim and for the next step after the threadpool:

- `NtCreateThreadEx` (RVA `0x1cd0`, SSN `0xc9`): create a guest thread with start
  routine/parameter, create flags (suspended, stack size, etc.), TEB/stack, initial
  CONTEXT; return thread handle. `RtlCreateUserThread` (RVA `0x32f50`) calls it at
  `0x33780`; `RtlCreateUserProcessEx` uses its own initial-thread path.
- `NtResumeThread`/`NtSuspendThread`, `NtGetContextThread`/`NtSetContextThread`,
  `NtTerminateThread`, `NtQueryInformationThread`/`NtSetInformationThread` (the trace
  already calls `NtSetInformationThread(-2, 0x12, ...)` at `#320`; class 0x12 is
  `ThreadEnableAlignmentFaultFixup`, currently returns `0xC0000002`).
- `NtCreateUserProcess`: create process object + address space + image + initial
  thread; this is what trace `#477` needs. It is separate from the threadpool; see
  section 6.
- Thread handles need wait semantics (`NtWaitForSingleObject` on a thread handle) and
  exit-status/termination notifications; thread IDs feed `ClientId`, mutant ownership,
  alerts, APCs.

### 4.6 APC and alertable waits (scope decision)

- Current core: `NtWaitForSingleObject` ignores alertable; `NtTestAlert` appears once
  in the trace and currently has no real APC queue behind it; `NtQueueApcThread`/
  `NtQueueApcThreadEx`, `NtAlertThreadByThreadId`/`NtWaitForAlertByThreadId` are not
  implemented. There is no APC delivery.
- For the **first real-thread + worker-factory milestone**, APC delivery can be out
  of scope if alertable waits remain honestly `STATUS_NOT_IMPLEMENTED` and
  `NtTestAlert` does not pretend to deliver anything. The smss boot callback path
  observed does not use APCs. `NtWaitForWorkViaWorkerFactory`/worker readiness are
  not APC-based.
- Before claiming general threading, APC delivery is needed for real Windows apps
  (APCs queue per thread, deliver at alertable waits / `NtTestAlert` / user-mode
  return; kernel-mode APCs are separate). Include: per-thread APC queue, alertable
  state, `NtQueueApcThread(Ex)` targeting a thread, `NtTestAlert`, delivery on
  alertable wait completion and before returning to user mode. Add to the roadmap
  after the worker path, not as a prerequisite for removing the threadpool patch.
- `NtAlertThreadByThreadId` / `NtWaitForAlertByThreadId` (ntdll threadpool may use
  them for wake-by-thread-id in other pools) are separate from APCs and should be
  implemented with the wait engine when a test needs them.

## 5. Independent workstreams and minimum tests

Each stream can be developed and merged independently, in this dependency order:

| # | Workstream | Scope | Depends on | Minimum tests |
| --- | --- | --- | --- | --- |
| W1 | Per-thread trap runtime | per-thread x18 save/restore (thread-local trampoline slot), altstack, sigjmp_buf, pending continue, handler state, seccomp coverage, FPSIMD save/restore, per-thread `g_current_kernel` | none | two host threads enter guest stubs with distinct x18; SVC 18 traps on both; results independent; guest FP/SIMD register survives an FP-using handler; terminate one guest thread without affecting the other; each guest thread has the seccomp filter (attempt a raw SVC without it must not happen); `NtContinue` on thread A does not touch B. |
| W2 | TEB/PEB + thread identity | TEB allocator and guest stacks for N threads; shared PEB; ClientId; TEB fields; x18 on entry; `kSoleThreadId` replaced by real guest tid; TEB/PEB tests | W1 | guest code reads `x18`, `[x18+0x30]`, `[x18+0x08]`, `[x18+0x60]`; two threads: distinct TEB/stack/tid, same PEB; PEB shared fields consistent; x18 is correct at every trap return including after `NtContinue`; `TpAllocWork`/`TpPostWork` in a worker reads its own TEB. |
| W3 | Waitable objects + blocking waits | mutex/condvar-protected ObjectManager/SyncServices; wait queues; auto/manual events; mutant ownership/abandon; semaphore; timeouts; wait-multiple any/all; close-while-waiting; per-thread activation; locks for sections/files/memory backend | W1 (guest thread identity), can start in core independently | pure C++/core tests with `std::thread`: waiter blocks until setter; auto-reset wakes exactly one of two waiters; manual-reset wakes both; timeout returns `STATUS_TIMEOUT`; infinite wait returns only when signalled; mutant owned by thread A cannot be acquired by B; release wakes B; close wakes waiter with reasonable status; concurrent set/wait/close stress; no data race. |
| W4 | Worker factory + real worker threads | factory/IOCP/wait-packet objects; class 2/3/4/5/0xd/0xe handling; worker spawn/retire; `NtWorkerFactoryWorkerReady`; `NtWaitForWorkViaWorkerFactory`; `NtShutdownWorkerFactory`; `NtReleaseWorkerFactoryWorker`; entry with TEB/x18 | W1, W2, W3 | stage 1: a synthetic guest driver creates a worker factory + IoCompletion + StartRoutine stub, sets BindingCount, observes a new guest thread call Ready and enter the loop; worker handles work entries; shutdown joins. stage 2 (real ntdll): run ntdll `TpAllocPool`/`TpAllocWork`/`TpPostWork`/`TpWaitForWork` from a guest thread; callback observes its thread id != poster's; two posted items can execute concurrently on two workers; max thread count respected; `TpWaitForWork` returns only after callback; pool release/shutdown has no hang; `WN_SYNC_TP` unset. |
| W5 | Explicit threads | `NtCreateThreadEx` + resume/suspend/context/terminate; TEB/stack/initial CONTEXT; `RtlCreateUserThread` path; thread-handle waits | W1, W2, W3 | guest stub thread runs, returns code; `NtWaitForSingleObject` on thread handle returns when it exits; `NtTerminateThread`; `NtGet/SetContextThread` round-trip; `RtlCreateUserThread` call works; 100 create/join cycles leak-free. |
| W6 | Process creation | `NtCreateUserProcess` + `RtlCreateUserProcessEx` path in smss; process object/address space/image map; initial thread; handles; `NtCreateProcessEx` later | W1-W3, W5 (initial thread), process model | `NtCreateUserProcess` returns real status/handles for smss's first child (or an honest failure with a supported path); process parameters/image mapping verified; initial thread starts; parent can wait; then `smss` proceeds past `#477`; separate multi-process tests. |
| W7 | Host app integration / policy | multiple kernel instances per host process for multi-process; seccomp/TSYNC or install-before-spawn; altstack for every guest thread; lifecycle (terminate process = all threads); signal/crash reporting; audit of global state | W1-W6 | process termination tears down all worker threads; no leaked host threads; `getpid`/TID mapping; running under Android app process with Bionic existing threads does not break; TSAN/ASAN where available. |

W1-W3 can proceed in parallel with W6 (process model); W4 is the first stream that
makes the smss threadpool path real. W6 is the stream that makes `#477` succeed.
Neither substitutes for the other.

**W1 status:** the landed W1 slice covers only the per-thread trampoline slot plus
standalone altstack/FPSIMD/pending/TSYNC helpers and portable tests (§4.1). Migration
of handler state, `sigjmp_buf` and per-thread `g_current_kernel`, TEB/stack
allocation, and integration into `wnrealinit.cpp` remain open; W2+ have not started.

## 6. Threadpool boot work vs. multi-process creation

These are different gaps and should not be conflated in reporting:

- **Threadpool boot work (this note):** executing the callback that smss posted via
  `TpPostWork` on a real ntdll threadpool worker, then letting `TpWaitForWork`
  complete normally. Missing: W1-W3 + worker factory/W4. The inline patch is a
  stand-in for exactly this. When W4 works, `WN_SYNC_TP` can be removed and the
  callback runs on a worker; the trace should then show worker start calls and
  worker-side execution of `smss+0x156b0`.
- **Multi-process creation:** `NtCreateUserProcess` itself. Trace `#477` fails because
  no handler exists (`0xC0000002`), not because a worker is missing. Implementing
  `NtCreateUserProcess` is W6: process object/address space, image mapping, initial
  thread, process parameters, handle tables, job/process attributes, exit/wait
  semantics, and the fork-server-like model for child processes. It will need real
  threads for the initial thread (W5/W1/W2), but it is independent of the worker
  factory. A perfect threadpool with no `NtCreateUserProcess` still fails at `#477`,
  and a naive `NtCreateUserProcess` shim that fakes success would not make smss
  correctly create a child.

Ordering implication: after real threads/worker factory, the next observed wall is
`NtCreateUserProcess`. Both need to be planned; do not attribute `#477`'s failure to
threading.

## 7. Recommended staged path (quickest honest removal of the inline patch)

### Stage 0 — make the current state honest (small, now)

1. Mark `WN_SYNC_TP` as a diagnostic only, not a threadpool feature. The run logs and
   docs must say "single-threaded synchronous callback diagnostic (patched ntdll)".
   The observed `NtCreateUserProcess` under this flag is not evidence of threading.
2. Remove `WN_SYNC_TP` from any default/probe path and from acceptance claims; keep it
   only as an explicit opt-in for investigating callback bodies on the bring-up
   thread. Add a regression note/test that `WN_SYNC_TP` is never set by the normal
   smss probe.
3. Accept and record the honest unpatched result: smss reaches the threadpool work
   post and then has no worker to run it; depending on the wait handler it either
   blocks or gets a non-real wait result. Do not paper over this with synthetic
   success.

### Stage 1 — per-thread runtime and TEB (W1 + W2)

Land these first because they are prerequisites for every real thread and can be
tested without smss: per-thread trampoline save slot, altstack, `sigjmp_buf`,
pending-continue, handler state, FPSIMD save/restore, seccomp coverage; TEB allocator
and per-thread guest stacks, shared PEB, real guest thread IDs, x18 on every return.
Gate: the W1/W2 tests above pass with 2+ concurrent native threads and with an
FP/SIMD-heavy handler. No guest-visible Windows behavior changes yet; the existing
single-thread path must stay green. W1 has landed only the foundation in §4.1's
status note; integration into the probe, TEB allocation and the rest of Stage 1
remain open.

### Stage 2 — real blocking wait primitives (W3)

Make ObjectManager/SyncServices thread-safe and able to block/wake:
mutex/condvar around handle/object state, wait queues, timeouts, events/mutants/
semaphores, real thread ownership, wait-multiple (at least single-object and the
shapes ntdll uses). Gate: W3 tests pass; `NtWaitForSingleObject` on a non-signalled
event actually blocks and wakes on `NtSetEvent`; no global lock is held across a
blocking wait. Keep explicit `STATUS_NOT_IMPLEMENTED` for wait types not yet
supported (e.g. alertable/APC) rather than returning fake success.

### Stage 3 — worker factory with one real worker (W4-min)

Implement the kernel objects and the observed ntdll protocol enough for one pool and
one worker: `NtCreateIoCompletion` + `NtCreateWorkerFactory` store StartRoutine/
StartParameter; class 3/4/5/0xd/0xe bookkeeping; on first binding (or minimum) spawn
one native thread with its own TEB/stack that enters StartRoutine with `x18` set;
`NtWorkerFactoryWorkerReady` marks ready; `NtWaitForWorkViaWorkerFactory` blocks and
returns according to the ntdll worker loop's ABI; `NtReleaseWorkerFactoryWorker` and
`NtShutdownWorkerFactory` complete shutdown; `TpReleasePool`/`TpAllocPool` churn works.
Gate: the W4 stage-2 test with real ntdll passes; then run smss with `WN_SYNC_TP`
**unset** and confirm the callback runs on a separate guest thread and the trace
shows worker start/wait calls. Only now remove the `WN_SYNC_TP` patch code from the
smss path (and its docs/tests). If the worker ABI proves too large for one step,
split W4 into W4a (objects + create/shutdown/readiness; test with a synthetic ntdll
worker stub) and W4b (real ntdll `Tp` driver). Do not substitute a "synchronous worker
factory" in the host: that is the same single-threaded pretense, only relocated from
two ntdll RVAs into the kernel handler.

### Stage 4 — explicit threads and the next wall (W5, then W6)

- W5: `NtCreateThreadEx` and friends; thread handles are waitable; TEB/stack per
  thread; initial context. Gate: W5 tests.
- W6: `NtCreateUserProcess`; gate: trace `#477` returns a real status/handles, and
  smss's first child actually starts (initial thread runs). Treat the process model
  as its own project (address spaces, images, handles, wait/exit, child lifecycle).
  Do not claim "smss works" until a child process really runs.
- After W4, re-run the unpatched smss trace: expect worker-factory worker activity
  (worker-ready/wait-for-work) and callback execution on a worker; `NtCreateUserProcess`
  will still fail until W6. Record both milestones separately.

### What NOT to do

- Do not replace the RVA patch with another inline or host-side "run the callback
  synchronously" shim and call it threadpool support; it would be the same pretense
  and still leave `TpWaitForWork`, binding counts, and worker lifecycle untested.
- Do not implement `NtCreateUserProcess` as "return success" to get past `#477`;
  that would be the same class of diagnostic lie and would corrupt process
  semantics. Implement it or report it as unsupported.
- Do not claim "real threads" from a run with `WN_SYNC_TP=1` or from a kernel that
  only creates host threads for the probe while the guest callback still executes
  inline.

### Minimum acceptance for "the inline patch is gone honestly"

1. `WN_SYNC_TP` is not set in the smss probe and not required for the threadpool
   callback to execute.
2. A worker thread provably runs the callback: guest thread id differs from the
   poster's; `TpWaitForWork` blocks until callback completion; ntdll worker start
   routine's `NtWorkerFactoryWorkerReady`/`NtWaitForWorkViaWorkerFactory` calls appear
   in the trace from the worker; shutdown releases the worker.
3. The same run's `NtCreateUserProcess` result is reported separately from threading:
   it will be `0xC0000002` until W6; reaching `#477` is not claimed as success.
4. No new "pretend" handler returns success for worker-factory/wait operations that
   did not actually schedule/wake a thread.

## 8. Open questions / risks

- Worker-factory ABI details (entry layout returned by
  `NtWaitForWorkViaWorkerFactory`, worker release conditions, idle retirement) are not
  fully decoded from ntdll 26300. `0xb1fec` and its callers need a proper
  data-flow read (or a real Windows ARM64 trace) before W4-min; do not guess the
  entry structure.
- `NtWaitForWorkViaWorkerFactory` semantics in the real kernel: what makes it return
  (new worker needed, pause, shutdown, ...) is inferred, not proven. The ntdll worker
  loop's post-return processing is the source of truth.
- The exact caller of binding helper `0xa97d0` at trace `#470` is not resolved. It is
  not needed for the design, but when implementing class 3, validate the real
  transition sequence (create -> class 5/0xe -> class 3 -> worker starts -> class 4 ->
  ...) against a Windows run.
- FPSIMD handling: signal-frame layout on Android arm64 (Bionic) must be verified;
  saving `fpsimd_context` from `uc_mcontext.__reserved` or equivalent is required.
- Seccomp: confirm on the target Android kernel that filters installed without TSYNC
  are inherited by `pthread_create`/clone threads and that a filtered worker traps
  `svc #18` correctly; if not, install per-thread or use TSYNC. Existing Bionic/JVM
  threads remain unfiltered either way and must never execute guest code.
- Signal handler uses `siglongjmp(g_exit_env)` for termination; with multiple threads a
  per-thread exit path is needed; `sigaltstack`/`sigsetjmp` per thread.
- Host stack usage: each guest thread adds at least pthread stack + guest stack +
  altstack (currently 64 KiB altstack). Android app memory limits and many worker
  factories/threads must be accounted for; idle worker retirement matters.
- `NtCreateWorkerFactory` is called during ntdll loader init for short-lived pools
  that are shut down before the process starts (`#44..#60` etc.). Worker threads must
  not be required to make those pool create/shutdown paths succeed; only binding /
  minimum above zero should spawn.
- ntdll reads `x18` throughout; any host path that runs ntdll code on a non-guest
  thread without setting `x18` to a valid TEB will read garbage at `[x18+0x60]`.
  The current trampoline is the only place that sets it.
- Threadpool "work" callbacks and `TpWaitForWork` rely on ntdll user-mode events and
  queues; the kernel's wait engine must wake the smss main thread when the callback
  runs and must not rely on the host's current "event starts signalled" shortcut.
- Multi-process: each process needs its own address space/kernel/handle table and
  thread group; the current `NtKernel` is per probe and its `AddressSpace` is shared
  with the host mirror. W6 is larger than W4; plan it explicitly.
- APC/alertable waits are out of scope for the first worker milestone; keep them
  honestly unsupported, then implement per-thread APC queues before claiming general
  threading.

## 9. Evidence index

Source and runtime (all under `D:\code\WinDroid` unless noted):

- `host/src/wnrealinit.cpp:63-66` altstack; `:194-219` globals; `:688-802` synthetic
  IOCP/worker-factory/wait-packet/timer/ALPC handlers; `:1395-1433`
  `NtReleaseWorkerFactoryWorker` and single-object `NtWaitForMultipleObjects`
  delegation; `:1555-1907` `wnrealinit_sigsys_handler`; `:2499-2519` diagnostic
  patches (`WN_BYPASS_SMSS_INIT`, `WN_SYNC_TP`); `:2668-2690` fixed guest layout;
  `:2882-2891` TEB fields; `:2919-2929` initial CONTEXT; `:2935-3003` signal/seccomp
  setup and entry; `:2434` `NtCreateWorkerFactory` registration; `:2428`
  `NtReleaseWorkerFactoryWorker` registration.
- `host/src/seccomp_filter.cpp:23-46,51-79` filter traps only SSN 18, no TSYNC;
  `:81-115` W1 standalone TSYNC install helper, currently callerless.
- W1 host runtime: `host/src/win_trampoline.S` per-thread slot;
  `host/src/thread_runtime.hpp` (`TrampolineSlot`, `PendingTrapContext`, altstack and
  TSYNC declarations); `host/src/ucontext_bridge.cpp:84-115,155-163` FPSIMD
  snapshot/restore, `:127-151,167-285` altstack manager, `:291-297` slot accessor;
  `host/src/fpsimd_state.hpp` record codec; `tests/test_host_runtime.cpp` 5 tests.
- `src/trap_frame_android.cpp:9-27` remains GP regs/sp/pc/pstate only; `TrapFrame`
  has no FPSIMD fields. W1 snapshots the signal-frame `fpsimd_context` separately in
  the host bridge (see §4.1 status note).
- `src/nt_kernel.cpp:20,135-164`: `thread_local g_current_kernel`; dispatch mutates
  shared service activations and `file_services_`.
- `src/object_manager.cpp:54` thread-local activation; `:616-672`
  `SyncServices::nt_wait_for_single_object` (non-blocking, alertable ignored);
  `:539,559,652` `kSoleThreadId`; `include/windroid/object_manager.hpp:18-20,65-67,172`
  single-threaded contract and "Not thread-safe".
- `docs/roadmap.md:47`: "通用线程/多进程：`NtCreateThreadEx`/完整
  `NtCreateProcessEx`/APC/异常分发/TLS、fork 服务器最小版；当前真实 `cmd.exe` 路径在
  单研究探针线程中运行。"
- `docs/research/nt-interface-ledger.md:164,179,306`: worker factory and worker
  release are host extensions, "no worker threads are created"/"no worker threads
  exist"; `host/src/nt_host_ipc.cpp` is listed as planned owner of the IPC/wait
  object family.
- `include/windroid/nt_kernel.hpp` (per-kernel ownership) and `src/nt_kernel.cpp`
  show no `NtCreateUserProcess`/`NtCreateThreadEx` handlers; a repo-wide grep finds
  those names only in docs (`docs/roadmap.md:47`, `docs/research/real-windows-images.md:58`).

Binary static analysis (local images):

- ntdll: `D:\windroid-iso-work\win\Windows\System32\ntdll.dll` (SHA-256 prefix
  `a38c4f537e9e88765f44992899c60d4e795c2e879b18234b0c143bc4e6d01f69`), base
  `0x180000000`):
  - `TpPostWork` RVA `0xac930`; fast path `0xad2f8` (lock-free queue, helper call at
    `0xad5b4`); slow path `0xaf580`.
  - `TpWaitForWork` RVA `0xacae0`.
  - `TpAllocWork` RVA `0xac780`; callback stored at `[work_item+0x50]` at
    `0xac848`; `TpReleaseWork` RVA `0xac990`.
  - `TpAllocPool` RVA `0xa9850`; `NtCreateIoCompletion` call at `0xa9ac0`;
    `NtCreateWorkerFactory` call at `0xa9b14` (LR `0xa9b18`) with StartRoutine
    `0x1800b1bc0` (x5 at `0xa9af8`), parameter = pool; `NtSetInformationWorkerFactory`
    class 0xd at `0xa9c84`; `TpReleasePool` `0xaa400` -> `NtShutdownWorkerFactory` at
    `0xaa488`.
  - Worker start `0x1800b1bc0`; `ldr x20,[x18,#0x60]` at `0xb1c5c`;
    `NtWorkerFactoryWorkerReady` (`bl 0x1010`) at `0xb1d08`;
    `NtWaitForWorkViaWorkerFactory` (`bl 0x2ea0`) at `0xb1fec`.
  - Binding helper `0xa97d0`: `ldaddal w1,w9,[x8]` at `0xa97e4`; class 3 call at
    `0xa9830` (LR `0xa9834`); callers include `TpPostWork` fast path `0xad5b4` and
    `0xaca98`/`0xacf78`/`0x155cc0`/`0x1566b4`/`0x157854` etc.
  - Class setters: `0xaaa30` (class 5), `0xaaafc` (class 0xe), `0xaab70` (class 4),
    `0xa9c80` (class 0xd).
  - SSNs from stubs: `NtCreateIoCompletion` `0xb2` (RVA `0x1b60`);
    `NtCreateThreadEx` `0xc9` (RVA `0x1cd0`); `NtCreateUserProcess` `0xd1` (RVA
    `0x1d50`); `NtCreateWaitCompletionPacket` `0xd2` (RVA `0x1d60`);
    `NtCreateWorkerFactory` `0xd5` (RVA `0x1d90`); `NtSetInformationWorkerFactory`
    `0x1b1` (RVA `0x2b50`); `NtShutdownWorkerFactory` `0x1c7` (RVA `0x2cb0`);
    `NtWaitForSingleObject` `0x4` (RVA `0x1040`); `NtWorkerFactoryWorkerReady` `0x1`
    (RVA `0x1010`); `NtWaitForWorkViaWorkerFactory` `0x1e6` (RVA `0x2ea0`);
    `NtReleaseWorkerFactoryWorker` `0x17e` (RVA `0x2820`); `NtAssociateWaitCompletionPacket`
    `0x92` (RVA `0x1960`); `NtCancelWaitCompletionPacket` `0x97` (RVA `0x19b0`);
    `NtOpenThreadToken` `0x24`; `NtRaiseHardError` `0x175`; `NtTerminateProcess`
    `0x2c`; `NtPowerInformation` `0x5f`; `NtSetInformationThread` `0xd`;
    `NtCreateEvent` `0x48`; `NtClose` `0xf`.
- smss: `D:\windroid-iso-work\expand\Windows\System32\smss.exe`, base
  `0x140000000`, entry RVA `0x19270`:
  - `main` `0x46f0..0x49d0`; calls `0x15a40` at `0x498c`.
  - `0x15a40`: pool/work setup; callback `0x156b0`; `TpPostWork` near `0x16058`;
    `smss+0x14c70` call at `0x16150`.
  - `0x156b0` -> `0x2920` at `0x15710`.
  - `0x2920`: `0x14c70` call at `0x2a88`; `NtWaitForSingleObject(global handle)` at
    `0x2bd0` (LR `0x140002bd4`); `0x14940` at `0x2be8`; `0xe240` at `0x2f3c`.
  - `0xe240` -> `0x1200` at `0xe37c`; `0x1200` -> IAT `RtlCreateUserProcessEx`
    (`0x14001f410`) around `0x14b4`; cleanup/close at `0x14f88..0x14fbc`;
    `NtPowerInformation`/`NtRaiseHardError`/`NtTerminateProcess` at
    `0x15838`/`0x158a0`/`0x158b4`.
  - `smss+0x14c70`: WN_BYPASS_SMSS_INIT target (not patched in these logs).
- Logs: `D:\windroid-iso-work\smss-sync-tp.txt` and
  `D:\windroid-iso-work\smss-create-detail.txt`; both 486 `WNTRACE` events, final
  `exit_status=0xc0000002`, only the TpPostWork diagnostic patch reported.
- External reference: phnt `_WORKERFACTORYINFOCLASS` values
  (https://docs.rs/phnt/latest/phnt/ffi/enum._WORKERFACTORYINFOCLASS.html).
