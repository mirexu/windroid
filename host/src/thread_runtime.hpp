// Per-thread state for the native Windows-on-Android runtime.
//
// W1 scope (see docs/research/threadpool-path.md, stage W1): this header holds
// the pieces of the trap runtime that must become per-thread before guest
// worker threads can exist.  The guest-trampoline slot is consumed by
// win_trampoline.S today.  The signal-stack manager and TSYNC seccomp helper
// are implemented in ucontext_bridge.cpp and seccomp_filter.cpp; the pending
// context slot is the per-thread replacement for wnrealinit.cpp's g_pending
// and is ready for the kernel/trap hand-off step (W2/W4) which has to edit
// wnrealinit.cpp, currently outside W1's file scope.
#pragma once

#include <cstddef>
#include <cstdint>

#include "windroid/trap_frame.hpp"

namespace windroid::host {

// The two host registers the trampoline swaps while guest code runs.  One slot
// per host thread; win_trampoline.S reaches it through wn_trampoline_slot(),
// which ucontext_bridge.cpp defines as &trampoline_slot().  First access happens
// inside wn_call_windows() (host code) before any SYS trap, so the thread_local
// initialisation never runs inside the raw SYS/SIGSYS window.
struct alignas(16) TrampolineSlot {
    std::uint64_t host_x18 = 0;
    std::uint64_t host_sp = 0;
};
inline TrampolineSlot& trampoline_slot() noexcept {
    thread_local TrampolineSlot slot;
    return slot;
}

// Per-thread "the SIGSYS handler asked for a changed context" record.  It
// currently lives only in this header because wnrealinit.cpp (which owns
// g_pending) is outside the W1 edit scope; W2/W4 switch NtContinue/trap
// handling to pending_trap_context().
struct PendingTrapContext {
    bool set = false;
    windroid::TrapFrame frame{};
};
inline PendingTrapContext& pending_trap_context() noexcept {
    thread_local PendingTrapContext pending;
    return pending;
}

// Every guest thread gets its own alternate signal stack.  A signal handler
// runs on the stack of the thread that took the signal, and a newly created
// thread does not inherit its creator's sigaltstack, so each thread must call
// install_thread_altstack() before guest code is armed.
inline constexpr std::size_t kThreadAltStackSize = 64 * 1024;

#if defined(__linux__)

// Installs a private alternate signal stack (kThreadAltStackSize usable bytes
// with an inaccessible guard page below) on the calling thread.  Replaces a
// previously installed stack owned by this helper.  Fails with EPERM while the
// thread is already executing on an alternate stack; returns false and stores
// the errno value in *error_out (when non-null) on failure.
bool install_thread_altstack(int* error_out = nullptr) noexcept;
// Disables and unmaps the stack installed by install_thread_altstack() on the
// calling thread.  No-op when nothing is installed.  Fails with EPERM when the
// thread is currently running on the stack.
bool uninstall_thread_altstack(int* error_out = nullptr) noexcept;
bool thread_altstack_installed() noexcept;
// Returns the installed stack's usable base and size.  False when none.
bool thread_altstack_range(void** base, std::size_t* size) noexcept;

// Installs `build_probe_filter(probe_syscall)` on every thread of the process
// using seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, ...).  This
// is the multi-thread counterpart of install_probe_filter(): pre-existing
// threads must also trap, while threads created later inherit the filter.  On
// success returns true.  On failure returns false and stores either errno or,
// when another thread made the call fail, the positive TID reported by
// seccomp(2), in *error_out (when non-null).
bool install_probe_filter_tsync(std::uint32_t probe_syscall,
                                int* error_out = nullptr) noexcept;

#endif  // defined(__linux__)

}  // namespace windroid::host
