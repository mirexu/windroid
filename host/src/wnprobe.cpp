// wnprobe: end-to-end probe of the WinDroid arm64 guest syscall path on a real
// Linux/Android arm64 user-space:
//
//   raw `svc #0x1A2B` (x8 = Linux probe syscall 18)
//     -> seccomp-BPF RET_TRAP -> SIGSYS
//     -> signal handler on sigaltstack
//     -> TrapFrame from ucontext, SVC word from si_call_addr / pc
//     -> SvcTrap::dispatch -> SyscallTable (bound from a PE service image)
//     -> NtProbeSvc handler -> x0 = 0x57494E44
//     -> ucontext.pc = svc_pc + 4 -> kernel resumes after the SVC (marker 0x5A)
//
// The parent process never installs a filter or a handler, so the child is a
// contained experiment; the shared report is written only from the child
// (normal path and async-signal path) and read by the parent after waitpid().
//
// Exit status: 0 = ALL PASS, 1 = at least one check failed, 2 = harness error.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif

#include <cerrno>
#include <cinttypes>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <string_view>

#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "guest_svc.hpp"
#include "probe_protocol.hpp"
#include "probe_services.hpp"
#include "seccomp_filter.hpp"
#include "sigsys_dispatch.hpp"
#include "windroid/svc_trap.hpp"
#include "windroid/syscall_table.hpp"

namespace {

using namespace windroid::host;

// SYS_SECCOMP (kernel include/uapi/asm-generic/siginfo.h). Defined locally so
// the diagnostic code does not depend on the libc exporting the macro.
constexpr std::uint32_t kSysSeccompCode = 1;

// Upper bound for the whole child experiment. The parent kills the child with
// SIGKILL if it has not exited by then (a bug in the handler would otherwise
// leave the child spinning in a trap loop).
constexpr int kTimeoutSeconds = 20;

volatile sig_atomic_t g_alarm_fired = 0;

extern "C" void wnprobe_alarm_handler(int) {
    g_alarm_fired = 1;
}

// AArch64 SVC #imm16 encoding: 0xD4000001 | (imm16 << 5).
constexpr std::uint32_t svc_instruction(std::uint16_t immediate) noexcept {
    return 0xD4000001u | (static_cast<std::uint32_t>(immediate) << 5);
}

const char* via_name(std::uint32_t via) noexcept {
    switch (via) {
        case kViaSiCallAddrMinus4:
            return "si_call_addr-4";
        case kViaPcMinus4:
            return "pc-4";
        case kViaPc:
            return "pc";
        default:
            return "none";
    }
}

const char* relation_name(std::uint64_t value, std::uint64_t svc_pc) noexcept {
    if (value == svc_pc + 4) {
        return "svc_pc+4";
    }
    if (value == svc_pc) {
        return "svc_pc";
    }
    return "other";
}

// ------------------------------- child -------------------------------------

// Runs inside the forked child after fork() and never returns to main(): it
// ends with _exit() (no atexit handlers, no stdio flush, no C++ destructors).
// Everything after the filter is installed must avoid libc calls other than
// getpid()/exit_group on this minimal path.
int run_child(ProbeReport* report, const windroid::SvcTrap* trap) {
    report->child_stage = kStageStart;
    const SigSysState state{trap, report};

    // 1) sigaltstack + SIGSYS handler (SA_SIGINFO | SA_ONSTACK, no SA_RESTART).
    if (!install_sigsys_handler(state, nullptr)) {
        return kExitSignalSetupFailed;
    }
    report->child_stage = kStageSignalHandlerReady;

    // 2) PR_SET_NO_NEW_PRIVS: required before an unprivileged process may
    //    install a seccomp filter, and it also prevents the guest from gaining
    //    privileges through execve. No PR_SET_DUMPABLE/TSYNC changes.
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return kExitNoNewPrivsFailed;
    }
    report->child_stage = kStageNoNewPrivs;

    // 3) Install the filter on this thread only (no TSYNC): it traps exactly
    //    Linux syscall 18 for AUDIT_ARCH_AARCH64 and allows everything else.
    if (!install_probe_filter(kProbeLinuxSyscall, nullptr)) {
        return kExitFilterInstallFailed;
    }
    report->child_stage = kStageFilterInstalled;

    std::uint64_t zero_args[8] = {};

    // (a) Raw `svc #0` getpid(): an ordinary Linux syscall, allowed by number.
    const GuestSvcResult pid_raw = raw_svc_zero(static_cast<std::uint64_t>(__NR_getpid), zero_args);
    if (pid_raw.after_marker != kAfterSvcMarker || static_cast<std::int64_t>(pid_raw.x0) <= 0) {
        return kExitRawGetpidFailed;
    }
    report->child_pid_raw = pid_raw.x0;
    report->child_stage = kStageRawGetpid;

    // (b) libc getpid() under the active filter: ordinary libc use of allowed
    //     syscalls keeps working.
    const long pid_libc = static_cast<long>(::getpid());
    if (pid_libc <= 0 || static_cast<std::uint64_t>(pid_libc) != pid_raw.x0) {
        return kExitLibcGetpidFailed;
    }
    report->child_pid_libc = static_cast<std::uint64_t>(pid_libc);
    report->child_stage = kStageLibcGetpid;

    // (c) Control: the probe encoding `svc #0x1A2B` with x8 = __NR_getpid.
    //     Linux ignores the imm16 and seccomp matches the number in x8 only,
    //     so this must behave as a plain getpid(): return the pid and never
    //     enter the SIGSYS handler. If the filter trapped on the instruction
    //     encoding instead of the syscall number, this call would be caught
    //     (and handler_invocations would exceed 2).
    const GuestSvcResult control = raw_svc_probe_ssn(static_cast<std::uint64_t>(__NR_getpid), zero_args);
    if (control.after_marker != kAfterSvcMarker || control.x0 != pid_raw.x0) {
        return kExitControlProbeImmFailed;
    }
    report->child_getpid_probe_imm = control.x0;
    report->child_stage = kStageControlProbeImm;

    // (d) Raw `svc #0` write(1, ...): another allowed Linux syscall, issued
    //     without libc.
    static constexpr char kRawMessage[] = "wnprobe: child raw svc #0 write(1, ...) under filter\n";
    constexpr std::uint64_t kRawMessageLength = sizeof(kRawMessage) - 1;
    std::uint64_t write_args[8] = {1, reinterpret_cast<std::uint64_t>(kRawMessage), kRawMessageLength, 0, 0, 0, 0, 0};
    const GuestSvcResult wrote = raw_svc_zero(static_cast<std::uint64_t>(__NR_write), write_args);
    if (wrote.after_marker != kAfterSvcMarker || wrote.x0 != kRawMessageLength) {
        return kExitRawWriteFailed;
    }
    report->child_write_raw_ret = wrote.x0;
    report->child_write_raw_len = kRawMessageLength;
    report->child_stage = kStageRawWrite;

    std::uint64_t guest_args[8] = {};
    for (std::size_t i = 0; i < kArgumentCount; ++i) {
        guest_args[i] = expected_argument(i);
    }

    // (e) The probe: x8 = 18, instruction `svc #0x1A2B`, x0..x7 = sentinels.
    //     Seccomp traps it; the SIGSYS handler dispatches NtProbeSvc, which
    //     validates the eight arguments and returns 0x57494E44 into x0; the
    //     kernel resumes at the instruction after the SVC (marker 0x5A).
    const GuestSvcResult probe = raw_svc_probe_ssn(kProbeLinuxSyscall, guest_args);
    report->guest_probe_x0 = probe.x0;
    report->guest_probe_after = probe.after_marker;
    report->guest_probe_svc_pc = probe.svc_pc;
    report->child_stage = kStageGuestProbe;
    if (probe.x0 != kProbeResult || probe.after_marker != kAfterSvcMarker) {
        return kExitGuestProbeMismatch;
    }

    // (f) The unbound service: same x8 = 18, instruction `svc #0x1A2C`, no
    //     matching export in the image. SvcTrap writes
    //     STATUS_NOT_IMPLEMENTED (0xC0000002) to x0, emits a trace and still
    //     advances pc past the SVC (marker 0x5A).
    const GuestSvcResult unbound = raw_svc_unbound_ssn(kProbeLinuxSyscall, guest_args);
    report->guest_unbound_x0 = unbound.x0;
    report->guest_unbound_after = unbound.after_marker;
    report->guest_unbound_svc_pc = unbound.svc_pc;
    report->child_stage = kStageGuestUnbound;
    if (unbound.x0 != kExpectedUnboundResult || unbound.after_marker != kAfterSvcMarker) {
        return kExitGuestUnboundMismatch;
    }

    report->child_stage = kStageDone;
    return kExitOk;
}

void print_report(const ProbeReport& r, const BindingSummary& binding, std::uint64_t child_pid,
                  bool reaped, bool timed_out, int status, std::uint64_t parent_pid,
                  const GuestSvcResult& parent_raw_pid, const GuestSvcResult& parent_lookup,
                  bool app_domain) {
    std::printf("[INFO] binding: parse_ok=%d handlers=%zu bound=%zu bind_report{bound=%zu already_bound=%zu ignored=%zu} "
                "issues=%zu probe_entry=0x%04x probe_resolves=%d unbound_ssn_free=%d\n",
                binding.parse_ok ? 1 : 0, binding.handler_count, binding.bound_count, binding.bound,
                binding.already_bound, binding.ignored, binding.issues.size(),
                static_cast<unsigned>(binding.probe_entry_number), binding.probe_resolves_to_handler ? 1 : 0,
                binding.unbound_ssn_is_free ? 1 : 0);
    for (const std::string& issue : binding.issues) {
        std::printf("[INFO] binding issue: %s\n", issue.c_str());
    }

    const int signal_number = (reaped && WIFSIGNALED(status)) ? WTERMSIG(status) : 0;
    const int exit_code = (reaped && WIFEXITED(status)) ? WEXITSTATUS(status) : -1;
    std::printf("[INFO] child: pid=%" PRIu64 " reaped=%d timed_out=%d exit_code=%d term_signal=%d stage=%" PRIu64
                " (10=done)\n",
                child_pid, reaped ? 1 : 0, timed_out ? 1 : 0, exit_code, signal_number, r.child_stage);
    std::printf("[INFO] child: raw_getpid=%" PRIu64 " libc_getpid=%" PRIu64 " control_svc_probe_imm_x8_getpid=%" PRIu64
                " raw_write_ret=%" PRIu64 "/%" PRIu64 "\n",
                r.child_pid_raw, r.child_pid_libc, r.child_getpid_probe_imm, r.child_write_raw_ret,
                r.child_write_raw_len);
    std::printf("[INFO] child guest result: probe x0=0x%016" PRIx64 " after=0x%" PRIx64 " svc_pc=0x%" PRIx64
                " | unbound x0=0x%016" PRIx64 " after=0x%" PRIx64 " svc_pc=0x%" PRIx64 "\n",
                r.guest_probe_x0, r.guest_probe_after, r.guest_probe_svc_pc, r.guest_unbound_x0,
                r.guest_unbound_after, r.guest_unbound_svc_pc);

    std::printf("[INFO] handler: invocations=%" PRIu64 " records=%" PRIu64 " record_overflow=%" PRIu64
                " altstack_hits=%" PRIu64 " bad_siginfo=%" PRIu64 " unexpected_syscall=%" PRIu64
                " locate_failures=%" PRIu64 "\n",
                r.handler_invocations, r.record_count, r.record_overflow, r.altstack_hits, r.bad_siginfo,
                r.unexpected_syscall, r.locate_failures);

    const std::uint64_t record_limit = r.record_count < kMaxHandlerRecords ? r.record_count : kMaxHandlerRecords;
    for (std::uint64_t i = 0; i < record_limit; ++i) {
        const HandlerRecord& rec = r.records[i];
        std::printf("[INFO] record[%" PRIu64 "]: raw_pc=0x%" PRIx64 " (%s) si_call_addr=0x%" PRIx64 " (%s) si_syscall=%" PRIu64
                    " si_code=%" PRIu64 " si_errno=%" PRIu64 " | svc_pc=0x%" PRIx64 " insn=0x%08" PRIx32
                    " ssn=0x%04x via=%s | restored_pc=svc_pc+4=%d result=0x%" PRIx64 " dispatched=%" PRIu32
                    " bound=%" PRIu32 " altstack=%" PRIu32 "\n",
                    i, rec.pc, relation_name(rec.pc, rec.svc_pc), rec.sig_call_addr,
                    relation_name(rec.sig_call_addr, rec.svc_pc), rec.sig_syscall, rec.si_code, rec.si_errno,
                    rec.svc_pc, static_cast<std::uint32_t>(rec.instruction), static_cast<unsigned>(rec.ssn), via_name(rec.via),
                    rec.pc_after_svc ? 1 : 0, rec.result, rec.dispatched, rec.bound, rec.on_altstack);
    }

    std::printf("[INFO] trace: count=%" PRIu64 " overflow=%" PRIu64 " probe_handler{calls=%" PRIu64 " bad_args=%" PRIu64
                " result=0x%" PRIx64 "}\n",
                r.trace_count, r.trace_overflow, r.probe_handler_calls, r.probe_handler_bad_args,
                r.probe_handler_result);
    const std::uint64_t trace_limit = r.trace_count < kMaxTraceRecords ? r.trace_count : kMaxTraceRecords;
    for (std::uint64_t i = 0; i < trace_limit; ++i) {
        const TraceRecord& t = r.trace[i];
        std::printf("[INFO] trace[%" PRIu64 "]: pc=0x%" PRIx64 " service=0x%04x bound=%" PRIu32 " implemented=%" PRIu32
                    " result=0x%" PRIx64 " module='%s' name='%s' args[0..7]={0x%" PRIx64 ",0x%" PRIx64 ",0x%" PRIx64
                    ",0x%" PRIx64 ",0x%" PRIx64 ",0x%" PRIx64 ",0x%" PRIx64 ",0x%" PRIx64 "}\n",
                    i, t.pc, static_cast<unsigned>(t.service), t.bound, t.implemented, t.result, t.module, t.name,
                    t.arguments[0], t.arguments[1], t.arguments[2], t.arguments[3], t.arguments[4], t.arguments[5],
                    t.arguments[6], t.arguments[7]);
    }

    if (app_domain) {
        std::printf("[INFO] parent: pid=%" PRIu64 " raw_getpid=%" PRIu64 " after=0x%" PRIx64
                    " raw_svc#0_x8=18 probe skipped (app-domain mode: inherited seccomp may trap it)\n",
                    parent_pid, parent_raw_pid.x0, parent_raw_pid.after_marker);
    } else {
        std::printf("[INFO] parent: pid=%" PRIu64 " raw_getpid=%" PRIu64 " after=0x%" PRIx64
                    " raw_svc#0_x8=18 -> x0=0x%016" PRIx64 " (signed %" PRId64 ") after=0x%" PRIx64 "\n",
                    parent_pid, parent_raw_pid.x0, parent_raw_pid.after_marker, parent_lookup.x0,
                    static_cast<std::int64_t>(parent_lookup.x0), parent_lookup.after_marker);
    }
}

// ------------------------------- parent ------------------------------------

}  // namespace

int main(int argc, char** argv) {
    // Line-buffer stdout so diagnostics survive an abnormal exit of the
    // parent (for example a SIGSYS raised by an inherited app-domain filter).
    std::setvbuf(stdout, nullptr, _IOLBF, BUFSIZ);
    bool app_domain = false;
    for (int i = 1; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--app-domain") {
            app_domain = true;
        }
    }
    std::printf("wnprobe: arm64 seccomp/SIGSYS guest-syscall probe (WinDroid host prototype)\n");
    if (app_domain) {
        std::printf("[INFO] mode: app-domain (parent raw svc #0 x8=18 isolation probe skipped; "
                    "inherited seccomp may trap it before a handler is installed)\n");
    }
    std::printf("[INFO] config: Linux syscall nr=%u (__NR_lookup_dcookie); guest SSN 0x%04x bound to NtProbeSvc, "
                "0x%04x unbound; x0..x7 = 0x%016" PRIx64 " 0x%016" PRIx64 " ... 0x%016" PRIx64 "; expected x0=0x%" PRIx64
                " / 0x%" PRIx64 "\n",
                static_cast<unsigned>(kProbeLinuxSyscall), static_cast<unsigned>(kProbeSsn),
                static_cast<unsigned>(kUnboundSsn), expected_argument(0), expected_argument(1),
                expected_argument(kArgumentCount - 1), kProbeResult, kExpectedUnboundResult);

    // The synthetic ntdll.dll image exports NtProbeSvc -> SSN 0x1A2B. Binding
    // happens in the parent before fork; the table is immutable afterwards.
    windroid::SyscallTable table;
    const BindingSummary binding = build_probe_service(table);

    void* const memory = ::mmap(nullptr, sizeof(ProbeReport), PROT_READ | PROT_WRITE,
                                MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (memory == MAP_FAILED) {
        std::perror("mmap");
        return 2;
    }
    ProbeReport* const report = new (memory) ProbeReport{};
    publish_probe_report(report);

    // The dispatcher the SIGSYS handler will use. It only holds references to
    // `table` (immutable now), the trace sink and `report`.
    const windroid::SvcTrap trap(table, &record_trace, report);

    std::fflush(stdout);
    const pid_t child = ::fork();
    if (child < 0) {
        std::perror("fork");
        return 2;
    }
    if (child == 0) {
        const int code = run_child(report, &trap);
        ::_exit(code);
    }
    const std::uint64_t child_pid = static_cast<std::uint64_t>(child);

    // Parent-side timeout so a trap loop cannot hang the probe.
    struct sigaction alarm_action {};
    alarm_action.sa_handler = &wnprobe_alarm_handler;
    ::sigemptyset(&alarm_action.sa_mask);
    alarm_action.sa_flags = 0;
    if (::sigaction(SIGALRM, &alarm_action, nullptr) != 0) {
        std::perror("sigaction(SIGALRM)");
        return 2;
    }
    g_alarm_fired = 0;
    ::alarm(static_cast<unsigned int>(kTimeoutSeconds));

    int status = 0;
    bool reaped = false;
    bool timed_out = false;
    for (;;) {
        const pid_t waited = ::waitpid(child, &status, 0);
        if (waited == child) {
            reaped = true;
            break;
        }
        if (waited < 0 && errno == EINTR) {
            if (g_alarm_fired && !timed_out) {
                timed_out = true;
                ::kill(child, SIGKILL);
            }
            continue;
        }
        std::perror("waitpid");
        break;
    }
    ::alarm(0);

    // Parent isolation: the parent never installed seccomp or a SIGSYS
    // handler. Raw `svc #0` getpid() must return the parent pid, and raw
    // `svc #0` with x8 = 18 (the probe number) must reach the kernel and come
    // back as a negative errno (-ENOSYS on kernels >= 6.8, where nr 18 is wired
    // to sys_ni_syscall), not as a trapped/dispatched result.
    std::uint64_t zero_args[8] = {};
    const std::uint64_t parent_pid = static_cast<std::uint64_t>(::getpid());
    const GuestSvcResult parent_raw_pid = raw_svc_zero(static_cast<std::uint64_t>(__NR_getpid), zero_args);
    GuestSvcResult parent_lookup{};
    if (!app_domain) {
        std::uint64_t lookup_args[8] = {};
        parent_lookup = raw_svc_zero(static_cast<std::uint64_t>(kProbeLinuxSyscall), lookup_args);
    }
    const std::uint64_t parent_pid_after = static_cast<std::uint64_t>(::getpid());

    const ProbeReport& r = *report;

    int checks = 0;
    int failures = 0;
    auto check = [&checks, &failures](bool ok, const char* label) {
        ++checks;
        if (!ok) {
            ++failures;
        }
        std::printf("[%s] %s\n", ok ? "PASS" : "FAIL", label);
    };

    // --- binding -----------------------------------------------------------
    check(binding.parse_ok && binding.issues.empty() && binding.handler_count == 1 &&
              binding.bound_count == 1 && binding.bound == 1 && binding.already_bound == 0 &&
              binding.ignored == 0 && binding.probe_resolves_to_handler && binding.unbound_ssn_is_free &&
              binding.probe_entry_number == kProbeSsn,
          "NtProbeSvc bound to SSN 0x1A2B from the synthetic ntdll.dll service stub; 0x1A2C left unbound");

    // --- child lifecycle ---------------------------------------------------
    const bool child_ok = reaped && !timed_out && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    check(child_ok, "child exited normally with status 0 (child self-checks and seccomp setup succeeded)");

    // --- allowed Linux syscalls under the filter ---------------------------
    check(r.child_pid_raw == child_pid && r.child_pid_libc == child_pid,
          "child: raw svc #0 getpid() and libc getpid() return the forked pid (filter allows by syscall number)");
    check(r.child_getpid_probe_imm == child_pid,
          "child: control svc #0x1A2B with x8=__NR_getpid is allowed and returns the pid (seccomp matches x8 only)");
    check(r.child_write_raw_len > 0 && r.child_write_raw_ret == r.child_write_raw_len,
          "child: raw svc #0 write(1, ...) under the filter returns the written byte count");

    // --- the two guest traps ------------------------------------------------
    check(r.guest_probe_x0 == kProbeResult && r.guest_probe_after == kAfterSvcMarker,
          "child: guest svc #0x1A2B returns NtProbeSvc's 0x57494E44 in x0 and resumes at the instruction after the SVC");
    check(r.guest_unbound_x0 == kExpectedUnboundResult && r.guest_unbound_after == kAfterSvcMarker,
          "child: unbound svc #0x1A2C returns STATUS_NOT_IMPLEMENTED in x0 and resumes at the instruction after the SVC");

    // --- SIGSYS handler -----------------------------------------------------
    check(r.handler_invocations == 2 && r.record_count == 2 && r.record_overflow == 0 && r.bad_siginfo == 0 &&
              r.unexpected_syscall == 0 && r.locate_failures == 0,
          "SIGSYS handler entered exactly twice (probe + unbound); SYS_SECCOMP siginfo for syscall 18; no locate failures/overflow");
    check(r.handler_invocations > 0 && r.altstack_hits == r.handler_invocations,
          "SIGSYS handler ran on the dedicated alternate signal stack (sa_flags = SA_SIGINFO|SA_ONSTACK; sigaltstack)");

    const HandlerRecord& rec_probe = r.records[0];
    const HandlerRecord& rec_unbound = r.records[1];
    auto pc_relation_ok = [](const HandlerRecord& rec) {
        return (rec.pc == rec.svc_pc + 4 || rec.pc == rec.svc_pc) && rec.pc_after_svc + rec.pc_at_svc == 1;
    };
    auto call_addr_ok = [](const HandlerRecord& rec) {
        return rec.sig_call_addr == rec.svc_pc + 4 || rec.sig_call_addr == rec.svc_pc;
    };

    check(rec_probe.si_code == kSysSeccompCode && rec_probe.sig_syscall == kProbeLinuxSyscall &&
              rec_probe.si_errno == 0 && rec_probe.ssn == kProbeSsn && rec_probe.via != kViaNone &&
              rec_probe.instruction == svc_instruction(kProbeSsn) && rec_probe.svc_pc == r.guest_probe_svc_pc &&
              pc_relation_ok(rec_probe) && call_addr_ok(rec_probe) && rec_probe.on_altstack == 1 &&
              rec_probe.bound == 1 && rec_probe.dispatched == 1 && rec_probe.result == kProbeResult,
          "probe trap: seccomp siginfo for syscall 18; SVC word found at the guest's own svc_pc; restored pc = svc_pc+4; x0 = 0x57494E44");
    check(rec_unbound.si_code == kSysSeccompCode && rec_unbound.sig_syscall == kProbeLinuxSyscall &&
              rec_unbound.si_errno == 0 && rec_unbound.ssn == kUnboundSsn && rec_unbound.via != kViaNone &&
              rec_unbound.instruction == svc_instruction(kUnboundSsn) &&
              rec_unbound.svc_pc == r.guest_unbound_svc_pc && pc_relation_ok(rec_unbound) &&
              call_addr_ok(rec_unbound) && rec_unbound.on_altstack == 1 && rec_unbound.bound == 0 &&
              rec_unbound.dispatched == 0 && rec_unbound.result == kExpectedUnboundResult,
          "unbound trap: no bound entry, STATUS_NOT_IMPLEMENTED written to x0, restored pc = svc_pc+4");

    // --- trace sink ---------------------------------------------------------
    bool trace_ok = r.trace_count == 1 && r.trace_overflow == 0;
    if (trace_ok) {
        const TraceRecord& t = r.trace[0];
        trace_ok = t.pc == r.guest_unbound_svc_pc && t.service == kUnboundSsn && t.bound == 0 &&
                   t.implemented == 0 && t.result == kExpectedUnboundResult && t.module[0] == '\0' &&
                   t.name[0] == '\0';
        for (std::size_t i = 0; i < kArgumentCount && trace_ok; ++i) {
            trace_ok = t.arguments[i] == expected_argument(i);
        }
    }
    check(trace_ok,
          "trace sink got exactly one record: unbound SSN 0x1A2C at trace.pc = svc_pc, x0..x7 forwarded, no trace for the handled result");

    check(r.probe_handler_calls == 1 && r.probe_handler_bad_args == 0 && r.probe_handler_result == kProbeResult,
          "NtProbeSvc ran once, validated all eight guest arguments and returned 0x57494E44");

    // --- parent isolation ---------------------------------------------------
    const bool parent_pid_ok = parent_raw_pid.x0 == parent_pid && parent_raw_pid.after_marker == kAfterSvcMarker &&
                               parent_pid_after == parent_pid;
    if (app_domain) {
        // Android app processes inherit a zygote seccomp filter whose default
        // action traps unlisted syscalls; the parent has no SIGSYS handler, so
        // issuing raw svc x8=18 here would terminate the process. Only the
        // allowed raw getpid() is checked; the child's trapped guest calls are
        // verified by the checks above.
        check(parent_pid_ok,
              "app-domain parent: raw svc #0 getpid() works and pid is unchanged (raw x8=18 isolation probe skipped)");
    } else {
        const std::int64_t lookup_encoded = static_cast<std::int64_t>(parent_lookup.x0);
        const bool parent_lookup_ok = parent_lookup.after_marker == kAfterSvcMarker &&
                                      parent_lookup.x0 != kProbeResult && static_cast<std::uint64_t>(lookup_encoded) != kProbeResult &&
                                      lookup_encoded <= -1 && lookup_encoded >= -4095;
        check(parent_raw_pid.x0 == parent_pid && parent_raw_pid.after_marker == kAfterSvcMarker &&
                  parent_pid_after == parent_pid && parent_lookup_ok,
              "parent untouched: raw svc #0 getpid() works; raw svc #0 with x8=18 reaches the kernel and returns a negative errno (no filter/handler)");
    }

    print_report(r, binding, child_pid, reaped, timed_out, status, parent_pid, parent_raw_pid, parent_lookup, app_domain);

    if (failures == 0) {
        std::printf("ALL PASS (%d checks)\n", checks);
        return 0;
    }
    std::printf("FAILED: %d of %d checks\n", failures, checks);
    return 1;
}
