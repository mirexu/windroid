// SIGSYS / seccomp-trap plumbing for wnprobe.
//
// The handler is the asynchronous-signal half of the guest syscall path:
//   seccomp RET_TRAP -> kernel queues SIGSYS -> handler runs on the alternate
//   stack -> raw kernel ucontext/siginfo are copied into a plain report and a
//   TrapFrame -> SvcTrap::dispatch runs the bound handler ->
//   frame.pc is (svc_pc + 4) -> restore_ucontext -> the kernel returns to user
//   space at the instruction after the SVC.
#pragma once

#include <cstddef>
#include <csignal>

#include "probe_protocol.hpp"
#include "windroid/svc_trap.hpp"

namespace windroid::host {

// Alternate signal stack: the handler must not run on the guest stack, which
// may be tiny or deliberately corrupted in a real guest. 64 KiB of static
// storage, no allocation on the signal path.
inline constexpr std::size_t kAltStackSize = 64 * 1024;
alignas(16) extern std::byte g_altstack[kAltStackSize];

// State shared between the normal path and the SIGSYS handler. The handler
// only reads these two pointers; they are set up before seccomp is enabled.
struct SigSysState {
    const windroid::SvcTrap* trap = nullptr;
    ProbeReport* report = nullptr;
};

// The handler currently installed. For a single-threaded probe this is enough;
// installing twice replaces it.
extern const SigSysState* volatile g_sigsys_state;

// Non-zero while the SIGSYS handler is executing. Used by the handler only for
// its own assertions; never waited on.
extern volatile sig_atomic_t g_in_sigsys_handler;

// Installs wnprobe_sigsys_handler for SIGSYS with SA_SIGINFO | SA_ONSTACK
// (deliberately no SA_RESTART), on g_altstack. On failure returns false and
// stores errno in *error_out when non-null. On success g_sigsys_state points
// at `state`, which must outlive the handler installation.
bool install_sigsys_handler(const SigSysState& state, int* error_out = nullptr) noexcept;

// The SIGSYS handler. Async-signal-safe: it performs no allocation, no locks,
// no stdio and no libc calls other than the raw memory/register operations
// required to read the ucontext and write the report.
extern "C" void wnprobe_sigsys_handler(int signal_number, siginfo_t* info, void* raw_context) noexcept;

}  // namespace windroid::host
