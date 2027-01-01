// Constants and shared-memory report layout for wnprobe.
//
// wnprobe has two data channels:
//   1. the normal process path (exit status, stdout), and
//   2. a POD ProbeReport in MAP_SHARED memory that the child writes from
//      normal code and from the asynchronous SIGSYS handler, and that the
//      parent inspects after waitpid().
// The report is plain data: no pointers, no std::string, nothing that could
// allocate or take a lock while the signal handler is running. Every field is
// written with a simple store; the parent only reads after the child has
// exited, which provides the necessary ordering.
#pragma once

#include <cstddef>
#include <cstdint>

#include "windroid/nt_status.hpp"

namespace windroid::host {

// ---- Guest-facing probe constants -----------------------------------------

// Synthetic service numbers carried in the SVC immediate field. Linux arm64
// ignores the imm16 of SVC (the syscall number is x8), so these are free for
// the guest ABI. 0x1A2B is bound to NtProbeSvc through the PE export table;
// 0x1A2C is deliberately not exported by the image and takes the unbound path.
#define WNPROBE_PROBE_SSN 0x1A2B
#define WNPROBE_UNBOUND_SSN 0x1A2C
inline constexpr std::uint16_t kProbeSsn = static_cast<std::uint16_t>(WNPROBE_PROBE_SSN);
inline constexpr std::uint16_t kUnboundSsn = static_cast<std::uint16_t>(WNPROBE_UNBOUND_SSN);

// Linux arm64 probe syscall number: __NR_lookup_dcookie.
//   * v6.8+ (including Ubuntu 24.04's 6.8 kernel): wired to sys_ni_syscall in
//     include/uapi/asm-generic/unistd.h, so an untrapped call just returns
//     -ENOSYS. This is the expected case in CI.
//   * v6.6 and earlier: a read-only dentry-cookie query with no libc wrapper;
//     wnprobe only ever lets it reach the kernel from the parent with
//     (cookie=0, buf=NULL, len=0), which fails with a negative errno.
// It is never called by libc during the probe, so a trap can only come from
// the raw `svc` instructions in wnprobe itself.
inline constexpr std::uint32_t kProbeLinuxSyscall = 18;

// Result in guest x0 when NtProbeSvc handles the call: 0x57494E44 ("WIND").
inline constexpr std::uint64_t kProbeResult = 0x57494E44ull;

// Result the dispatcher writes when it cannot locate the SVC instruction.
inline constexpr std::uint64_t kResultNotDispatched = 0xBAD0D15Aull;

// NtProbeSvc returns kBadArgumentBase | index when argument `index` differs
// from expected_argument(index).
inline constexpr std::uint64_t kBadArgumentBase = 0xBAD0A000ull;

// Value loaded into x9 immediately after each SVC. If execution resumes after
// the SVC, the wrapper returns this as `after_marker`; if the kernel restarted
// at the SVC without our handler advancing pc, the SVC would trap again.
inline constexpr std::uint64_t kAfterSvcMarker = 0x5Aull;

inline constexpr std::size_t kArgumentCount = 8;
inline constexpr std::size_t kMaxHandlerRecords = 4;
inline constexpr std::size_t kMaxTraceRecords = 8;
inline constexpr std::size_t kModuleCapacity = 24;
inline constexpr std::size_t kNameCapacity = 32;

// Expected guest x0..x7 for the probe call. x0's low 32 bits (0x89ABCDEF) are
// far outside the -512..-516 ERESTART range, so arm64 signal delivery keeps
// x0 intact; the upper bits also make a 32-bit comparison fail.
constexpr std::uint64_t expected_argument(std::size_t index) noexcept {
    return index == 0 ? 0x0123456789ABCDEFull : 0x1111111111111111ull * index;
}

inline constexpr std::uint64_t kExpectedUnboundResult =
    static_cast<std::uint64_t>(windroid::kStatusNotImplemented);

// ---- Report enums ----------------------------------------------------------

// Child progress markers, stored in ProbeReport::child_stage. If the child is
// killed (for example by an unexpected SIGSYS), the last stage still shows how
// far it got.
enum ChildStage : std::uint64_t {
    kStageStart = 0,
    kStageSignalHandlerReady = 1,
    kStageNoNewPrivs = 2,
    kStageFilterInstalled = 3,
    kStageRawGetpid = 4,
    kStageLibcGetpid = 5,
    kStageControlProbeImm = 6,
    kStageRawWrite = 7,
    kStageGuestProbe = 8,
    kStageGuestUnbound = 9,
    kStageDone = 10,
};

// Child exit codes (written to stdout by the parent as diagnostics).
enum ChildExit : int {
    kExitOk = 0,
    kExitSignalSetupFailed = 10,
    kExitNoNewPrivsFailed = 11,
    kExitFilterInstallFailed = 12,
    kExitRawGetpidFailed = 13,
    kExitLibcGetpidFailed = 14,
    kExitControlProbeImmFailed = 15,
    kExitRawWriteFailed = 16,
    kExitGuestProbeMismatch = 17,
    kExitGuestUnboundMismatch = 18,
    kExitDispatchRecordMismatch = 19,
};

// How the handler located the SVC instruction word.
enum SvcVia : std::uint32_t {
    kViaNone = 0,
    kViaSiCallAddrMinus4 = 1,  // read at si_call_addr - 4
    kViaPcMinus4 = 2,          // read at ucontext.pc - 4
    kViaPc = 3,                // read at ucontext.pc
};

// ---- Report records --------------------------------------------------------

// One row per SIGSYS handler invocation. Captures the raw kernel-provided
// values *and* what the handler concluded from them, so a real run on arm64
// hardware produces the evidence for the PC/si_call_addr behaviour.
struct HandlerRecord {
    std::uint64_t pc;            // uc_mcontext.pc on handler entry
    std::uint64_t sig_call_addr; // siginfo_t::si_call_addr (renamed: libc defines si_call_addr as a macro)
    std::uint64_t sig_syscall;   // siginfo_t::si_syscall (renamed: libc macro)
    std::uint64_t si_errno;      // siginfo_t::si_errno
    std::uint64_t si_code;       // siginfo_t::si_code (SYS_SECCOMP == 1)
    std::uint64_t svc_pc;       // address of the SVC instruction word
    std::uint64_t instruction;  // the SVC instruction word
    std::uint64_t ssn;          // imm16 decoded from that instruction
    std::uint64_t result;       // x0 written back to the guest
    std::uint32_t via;          // SvcVia
    std::uint32_t dispatched;   // SvcTrap found a bound handler
    std::uint32_t bound;        // SvcTrap resolved an entry
    std::uint32_t on_altstack;  // handler stack probes inside g_altstack
    std::uint32_t pc_after_svc; // pc == svc_pc + 4 (normal arm64 ELR)
    std::uint32_t pc_at_svc;    // pc == svc_pc (ERESTARTNOINTR restart quirk)
};

// One row per trace emitted by SvcTrap's trace sink (unbound services and
// handlers that return STATUS_NOT_IMPLEMENTED).
struct TraceRecord {
    std::uint64_t pc;
    std::uint64_t service;
    std::uint64_t result;
    std::uint64_t arguments[kArgumentCount];
    std::uint32_t bound;
    std::uint32_t implemented;
    char module[kModuleCapacity];
    char name[kNameCapacity];
};

struct ProbeReport {
    // Child progress and results (normal child code).
    std::uint64_t child_stage;
    std::uint64_t child_pid_raw;           // raw svc #0 getpid() under the filter
    std::uint64_t child_pid_libc;          // libc getpid() under the filter
    std::uint64_t child_getpid_probe_imm;  // svc #kProbeSsn with x8 = __NR_getpid
    std::uint64_t child_write_raw_ret;     // raw svc #0 write(1, msg, len)
    std::uint64_t child_write_raw_len;
    std::uint64_t guest_probe_x0;          // svc #kProbeSsn, x8 = kProbeLinuxSyscall
    std::uint64_t guest_probe_after;       // after_marker returned by the wrapper
    std::uint64_t guest_probe_svc_pc;      // address of the probe SVC word (from ADR)
    std::uint64_t guest_unbound_x0;        // svc #kUnboundSsn, x8 = kProbeLinuxSyscall
    std::uint64_t guest_unbound_after;
    std::uint64_t guest_unbound_svc_pc;    // address of the unbound SVC word

    // SIGSYS dispatcher observations (async-signal context).
    std::uint64_t handler_invocations;
    std::uint64_t bad_siginfo;
    std::uint64_t unexpected_syscall;
    std::uint64_t locate_failures;
    std::uint64_t altstack_hits;
    std::uint64_t record_count;
    std::uint64_t record_overflow;
    HandlerRecord records[kMaxHandlerRecords];

    // SvcTrap trace sink (async-signal context).
    std::uint64_t trace_count;
    std::uint64_t trace_overflow;
    TraceRecord trace[kMaxTraceRecords];

    // NtProbeSvc handler bookkeeping.
    std::uint64_t probe_handler_calls;
    std::uint64_t probe_handler_bad_args;
    std::uint64_t probe_handler_result;
};

}  // namespace windroid::host
