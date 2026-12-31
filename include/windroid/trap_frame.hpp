// Guest register state at the point of a trapped system service call.
//
// TrapFrame is deliberately a plain, portable structure: the generic core
// never includes Android headers. Android-specific capture/restore from a
// bionic ucontext_t lives in trap_frame_android.hpp/.cpp.
//
// AArch64 Windows register conventions used here:
//   x0..x7   integer arguments; x0 is the return value slot
//   x18      platform register (TEB pointer while Windows code runs)
//   x29/fp, x30/lr, sp, pc, pstate (NZCV and other processor state)
#pragma once

#include <cstdint>

#include "windroid/syscall_table.hpp"

namespace windroid {

struct TrapFrame {
    std::uint64_t x[31] = {};      // x0..x30
    std::uint64_t sp = 0;
    std::uint64_t pc = 0;
    std::uint64_t pstate = 0;
};

// Copies x0..x7 from the trap frame into a SyscallCall. The result field is
// left untouched (zero-initialised by SyscallCall's default member init).
SyscallCall syscall_call_from_frame(const TrapFrame& frame) noexcept;

// Writes the handler's return value into x0 and advances pc past the 4-byte
// SVC instruction. sp, pstate and all other registers are left untouched.
void apply_syscall_result(TrapFrame& frame, const SyscallCall& call) noexcept;

}  // namespace windroid
