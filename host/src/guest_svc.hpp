// Raw AArch64 `svc` wrappers used by wnprobe.
//
// Why inline assembly instead of syscall()/libc:
//   * The guest ABI carries the Windows service number in the SVC imm16. Linux
//     arm64 ignores imm16 and takes the Linux syscall number from x8, so a
//     guest call is `x8 = probe Linux nr; svc #<Windows SSN>`. No libc wrapper
//     can emit that.
//   * wnprobe needs to prove that execution resumes *after* the SVC and that
//     x0 carries the handler result byte-for-byte. Each wrapper records the
//     address of its SVC word and loads a marker (0x5A) immediately after the
//     SVC, so the caller learns where the trap came from and whether the
//     following instruction actually executed.
//
// Register contract:
//   in:  x0..x7 = args, x8 = Linux syscall number (runtime value)
//   out: x0 = return value, after_marker = 0x5A if the instruction after the
//        SVC executed, svc_pc = address of the `svc` instruction word.
//   All four outputs are bound to explicit output operands. `after` and
//   `svc_pc` are early-clobber ("=&r"), so the compiler never places them in a
//   register that still holds an input; x0 is a read-write operand tied to the
//   syscall return register. Inputs are x1..x8 only. No other register is
//   modified by the asm, and "memory" tells the compiler that memory may have
//   been read or written by the call.
//
// Instruction sequence (4 instructions, all 32-bit):
//   adr  xA, .            ; xA = address of this ADR (PC-relative)
//   add  xA, xA, #8       ; xA = address of the SVC (ADR + 4 + 4)
//   svc  #<imm16>         ; trap; x8 selects the Linux syscall number
//   movz xB, #0x5a        ; executed only if the kernel resumed at SVC + 4
// The assembler emits the ADR as a single 4-byte instruction (the label is
// local and in range), so the SVC is always at ADR + 8. `svc_pc` is computed
// before the SVC, so even a kernel that restarted at the SVC would recompute
// the same address.
#pragma once

#include <cstdint>

#include "probe_protocol.hpp"

namespace windroid::host {

struct GuestSvcResult {
    std::uint64_t x0 = 0;
    std::uint64_t after_marker = 0;
    std::uint64_t svc_pc = 0;
};

#define WNPROBE_STRINGIFY_INNER(value) #value
#define WNPROBE_STRINGIFY(value) WNPROBE_STRINGIFY_INNER(value)

#define WNPROBE_DEFINE_RAW_SVC(function_name, immediate_literal)                       \
    inline GuestSvcResult function_name(std::uint64_t linux_nr,                        \
                                        const std::uint64_t (&args)[8]) noexcept {     \
        register std::uint64_t x0 __asm__("x0") = args[0];                             \
        register std::uint64_t x1 __asm__("x1") = args[1];                             \
        register std::uint64_t x2 __asm__("x2") = args[2];                             \
        register std::uint64_t x3 __asm__("x3") = args[3];                             \
        register std::uint64_t x4 __asm__("x4") = args[4];                             \
        register std::uint64_t x5 __asm__("x5") = args[5];                             \
        register std::uint64_t x6 __asm__("x6") = args[6];                             \
        register std::uint64_t x7 __asm__("x7") = args[7];                             \
        register std::uint64_t x8 __asm__("x8") = linux_nr;                            \
        std::uint64_t after = 0;                                                       \
        std::uint64_t svc_pc = 0;                                                      \
        __asm__ volatile(                                                              \
            "adr %[svcpc], .\n\t"                                                      \
            "add %[svcpc], %[svcpc], #8\n\t"                                           \
            "svc #" WNPROBE_STRINGIFY(immediate_literal) "\n\t"                        \
            "movz %[after], #0x5a\n\t"                                                 \
            : [ret] "+r"(x0), [after] "=&r"(after), [svcpc] "=&r"(svc_pc)              \
            : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x6), "r"(x7), "r"(x8)  \
            : "memory");                                                               \
        return GuestSvcResult{static_cast<std::uint64_t>(x0), after, svc_pc};          \
    }

// `svc #0x1A2B`: the guest probe call when x8 is kProbeLinuxSyscall (18).
// With x8 = __NR_getpid (172) the very same instruction is an ordinary
// getpid(): Linux never looks at imm16, and the seccomp filter matches on the
// syscall number in x8 only. That is the control call proving the filter does
// not over-trap on the instruction encoding.
WNPROBE_DEFINE_RAW_SVC(raw_svc_probe_ssn, WNPROBE_PROBE_SSN)
// `svc #0x1A2C`: same x8 = kProbeLinuxSyscall, but this SSN is not exported by
// the bound PE image, so SvcTrap takes the unbound path (x0 =
// STATUS_NOT_IMPLEMENTED, trace emitted).
WNPROBE_DEFINE_RAW_SVC(raw_svc_unbound_ssn, WNPROBE_UNBOUND_SSN)
// `svc #0`: ordinary Linux syscalls issued as raw instructions (getpid, write)
// without going through libc, under the active filter.
WNPROBE_DEFINE_RAW_SVC(raw_svc_zero, 0)

#undef WNPROBE_DEFINE_RAW_SVC
#undef WNPROBE_STRINGIFY
#undef WNPROBE_STRINGIFY_INNER

}  // namespace windroid::host
