// SIGSYS handler implementation. Everything reachable from
// wnprobe_sigsys_handler() is async-signal-safe: plain loads/stores, the
// SvcTrap pure-C++ dispatcher, and the bound handler, which only writes to the
// preallocated shared report. No heap, no mutex, no stdio, no errno access.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1  // siginfo_t::si_call_addr / si_syscall on glibc
#endif

#include "sigsys_dispatch.hpp"

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <optional>

#include <ucontext.h>

#include "ucontext_bridge.hpp"
#include "windroid/arm64.hpp"

namespace windroid::host {

namespace {

// siginfo_t::si_code value for a seccomp-generated SIGSYS (kernel
// include/uapi/asm-generic/siginfo.h: SYS_SECCOMP == 1). Defined locally so
// the file compiles even where the libc does not export SYS_SECCOMP.
constexpr std::uint32_t kSysSeccomp = 1;
#ifdef SYS_SECCOMP
static_assert(SYS_SECCOMP == 1, "unexpected SYS_SECCOMP value");
#endif

// Reads a 32-bit instruction word at a guest PC. The PC comes from the kernel
// signal context, so it is a user address that was just executed.
inline std::uint32_t read_instruction(std::uint64_t address) noexcept {
    return *reinterpret_cast<const std::uint32_t*>(static_cast<std::uintptr_t>(address));
}

// Stores one handler record into the report's fixed-size ring. `slot` is the
// zero-based invocation index; invocations beyond kMaxHandlerRecords are
// counted in record_overflow and not stored.
inline void store_record(ProbeReport* report, std::size_t slot, const HandlerRecord& record) noexcept {
    if (slot < kMaxHandlerRecords) {
        report->records[slot] = record;
    } else {
        report->record_overflow += 1;
    }
}

}  // namespace

alignas(16) std::byte g_altstack[kAltStackSize];
const SigSysState* volatile g_sigsys_state = nullptr;
volatile sig_atomic_t g_in_sigsys_handler = 0;

bool install_sigsys_handler(const SigSysState& state, int* error_out) noexcept {
    g_sigsys_state = &state;

    stack_t stack{};
    stack.ss_sp = g_altstack;
    stack.ss_size = kAltStackSize;
    stack.ss_flags = 0;
    if (::sigaltstack(&stack, nullptr) != 0) {
        if (error_out != nullptr) {
            *error_out = errno;
        }
        return false;
    }

    struct sigaction action {};
    action.sa_sigaction = &wnprobe_sigsys_handler;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK;  // intentionally no SA_RESTART
    ::sigemptyset(&action.sa_mask);
    if (::sigaction(SIGSYS, &action, nullptr) != 0) {
        if (error_out != nullptr) {
            *error_out = errno;
        }
        return false;
    }
    if (error_out != nullptr) {
        *error_out = 0;
    }
    return true;
}

extern "C" void wnprobe_sigsys_handler(int signal_number, siginfo_t* info, void* raw_context) noexcept {
    (void)signal_number;

    const SigSysState* const state = g_sigsys_state;
    ProbeReport* const report = state != nullptr ? state->report : nullptr;
    // Without a report (or a context) there is nothing safe to do; the default
    // action would have been termination, but this only happens if the handler
    // is installed wrongly, which install_sigsys_handler() prevents.
    if (report == nullptr || info == nullptr || raw_context == nullptr) {
        return;
    }

    g_in_sigsys_handler = 1;
    ucontext_t* const context = static_cast<ucontext_t*>(raw_context);

    // ---- 1. Account for this invocation and its stack ----------------------
    // Taking the address of a local tells us which stack the kernel chose.
    const std::byte* const stack_probe = reinterpret_cast<const std::byte*>(&stack_probe);
    const bool on_altstack = stack_probe >= g_altstack && stack_probe < g_altstack + kAltStackSize;
    if (on_altstack) {
        report->altstack_hits += 1;
    }

    const std::uint64_t invocation = report->handler_invocations;
    report->handler_invocations = invocation + 1;
    report->record_count = invocation + 1;  // invocations seen, stored or not
    const std::size_t slot = static_cast<std::size_t>(invocation);

    // ---- 2. Snapshot the raw kernel-provided register/signal state ---------
    windroid::TrapFrame frame{};
    capture_ucontext(*context, frame);
    const std::uint64_t raw_pc = frame.pc;
    const std::uint64_t call_addr = reinterpret_cast<std::uint64_t>(info->si_call_addr);
    const std::uint32_t code = static_cast<std::uint32_t>(info->si_code);
    const std::int64_t syscall_nr = static_cast<std::int64_t>(info->si_syscall);

    HandlerRecord record{};
    record.pc = raw_pc;
    record.sig_call_addr = call_addr;
    record.si_errno = static_cast<std::uint64_t>(static_cast<std::int64_t>(info->si_errno));
    record.si_code = code;
    record.sig_syscall = static_cast<std::uint64_t>(syscall_nr);
    record.on_altstack = on_altstack ? 1u : 0u;

    // Helper lambda: finish with a synthetic result, advancing past whatever
    // instruction the kernel left the PC on, so a malformed trap cannot loop.
    auto finish_without_dispatch = [&](std::uint64_t value) noexcept {
        frame.x[0] = value;
        frame.pc = raw_pc + 4;
        restore_ucontext(frame, *context);
        record.result = value;
        record.dispatched = 0;
        record.bound = 0;
        record.pc_after_svc = 0;
        record.pc_at_svc = 0;
        store_record(report, slot, record);
        g_in_sigsys_handler = 0;
    };

    // ---- 3. Only a seccomp SIGSYS for the probe syscall is expected --------
    // The filter traps only __NR_lookup_dcookie with SYS_SECCOMP, so anything
    // else means the environment is not what wnprobe assumes. Record it and
    // skip the instruction instead of re-executing it forever.
    if (code != kSysSeccomp || syscall_nr != static_cast<std::int64_t>(kProbeLinuxSyscall) ||
        state == nullptr || state->trap == nullptr) {
        report->bad_siginfo += 1;
        record.svc_pc = 0;
        record.instruction = 0;
        record.ssn = 0;
        record.via = kViaNone;
        finish_without_dispatch(kResultNotDispatched);
        return;
    }

    // ---- 4. Locate the SVC instruction word --------------------------------
    // Kernel reference (arch/arm64/kernel/syscall.c): el0_svc_common() executes
    // from ELR = svc_pc + 4 and sets regs->pc = svc_pc + 4; seccomp RET_TRAP
    // then reaches force_sig_seccomp() -> force_sig_info_to_task() ->
    // send_signal_locked() with .si_call_addr = KSTK_EIP() = task_pt_regs()->pc.
    // On a normal arm64 kernel that is svc_pc + 4. The ERESTARTNOINTR path in
    // arch_do_signal_or_restart() (and gVisor, see README) can leave regs->pc
    // at svc_pc when the handler runs. Both are handled here; the raw values
    // are written to the report so real hardware can prove which one occurred.
    std::uint64_t svc_pc = 0;
    std::uint32_t instruction = 0;
    std::uint32_t via = kViaNone;
    auto try_locate = [&](std::uint64_t candidate_pc, std::uint32_t candidate_via) noexcept -> bool {
        if (candidate_pc < 4) {
            return false;
        }
        const std::uint32_t word = read_instruction(candidate_pc);
        if (!windroid::arm64::is_svc(word)) {
            return false;
        }
        svc_pc = candidate_pc;
        instruction = word;
        via = candidate_via;
        return true;
    };

    // Preferred: si_call_addr - 4, but only when si_call_addr is consistent
    // with the ucontext PC (raw_pc or raw_pc + 4). A kernel that reports the
    // SVC address itself (as some documentation suggests) therefore does not
    // make us read the wrong word.
    if (call_addr >= 8 && (call_addr == raw_pc || call_addr == raw_pc + 4)) {
        try_locate(call_addr - 4, kViaSiCallAddrMinus4);
    }
    if (via == kViaNone) {
        try_locate(raw_pc - 4, kViaPcMinus4);
    }
    if (via == kViaNone) {
        try_locate(raw_pc, kViaPc);
    }

    if (via == kViaNone) {
        // Neither the kernel hint nor the PC neighbourhood holds an SVC word.
        // Do not call dispatch with garbage; report a synthetic x0 and skip
        // past the reported PC so the guest continues without killing it.
        report->locate_failures += 1;
        record.svc_pc = 0;
        record.instruction = 0;
        record.ssn = 0;
        record.via = kViaNone;
        finish_without_dispatch(kResultNotDispatched);
        return;
    }

    const std::optional<std::uint16_t> imm_optional = windroid::arm64::svc_immediate(instruction);
    if (!imm_optional.has_value()) {
        // Unreachable: try_locate() only accepts words for which is_svc() holds.
        report->locate_failures += 1;
        record.svc_pc = svc_pc;
        record.instruction = instruction;
        record.ssn = 0;
        record.via = via;
        finish_without_dispatch(kResultNotDispatched);
        return;
    }
    const std::uint32_t imm = static_cast<std::uint32_t>(*imm_optional);
    record.svc_pc = svc_pc;
    record.instruction = instruction;
    record.ssn = imm;
    record.via = via;
    record.pc_after_svc = (raw_pc == svc_pc + 4) ? 1u : 0u;
    record.pc_at_svc = (raw_pc == svc_pc) ? 1u : 0u;

    // ---- 5. Let SvcTrap do the guest dispatch ------------------------------
    // SvcTrap::dispatch expects frame.pc to point at the SVC instruction: it
    // decodes the word, runs the handler with x0..x7, writes the result to
    // frame.x[0] and advances frame.pc by 4. It is pure C++ over fixed-size
    // arrays plus, at most, the bound handler and trace sink (both of which
    // only touch the preallocated report), so it is safe in this context.
    frame.pc = svc_pc;
    const windroid::TrapOutcome outcome = state->trap->dispatch(frame, instruction);

    // ---- 6. Put the guest registers back and return to user space ----------
    // After dispatch: x0 = handler result, pc = svc_pc + 4. Restoring the
    // ucontext makes the kernel resume at the instruction after the SVC with
    // all other registers (including the guest stack pointer) as they were.
    restore_ucontext(frame, *context);

    if (!outcome.is_svc || outcome.service != imm) {
        report->unexpected_syscall += 1;
    }
    record.result = frame.x[0];
    record.dispatched = outcome.dispatched ? 1u : 0u;
    record.bound = outcome.entry != nullptr ? 1u : 0u;
    record.pc_after_svc = (frame.pc == svc_pc + 4) ? 1u : 0u;
    record.pc_at_svc = (frame.pc == svc_pc) ? 1u : 0u;
    store_record(report, slot, record);

    g_in_sigsys_handler = 0;
}

}  // namespace windroid::host
