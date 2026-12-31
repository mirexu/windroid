// Android/arm64 adapter between bionic's ucontext_t and windroid::TrapFrame.
//
// Only available when compiling for Android on AArch64 (the platform this
// project targets). The generic TrapFrame logic stays portable and host
// testable; this file is the thin platform layer.
//
// Verified against NDK r27 (27.2.12479018) sys/ucontext.h and
// aarch64-linux-android/asm/sigcontext.h:
//   mcontext_t is struct sigcontext { __u64 fault_address; __u64 regs[31];
//   __u64 sp; __u64 pc; __u64 pstate; __u8 __reserved[4096]; }
//   ucontext_t::uc_mcontext is that struct.
#pragma once

#if defined(__ANDROID__) && defined(__aarch64__)

#include <ucontext.h>

#include "windroid/trap_frame.hpp"

namespace windroid {

// Copies regs[0..30], sp, pc and pstate out of the signal context.
void capture_trap_frame(const ucontext_t& context, TrapFrame& frame) noexcept;

// Copies a TrapFrame back into the signal context. Registers outside the
// TrapFrame (FPSIMD/SVE state, fault_address, sigmask) are left untouched.
void restore_trap_frame(const TrapFrame& frame, ucontext_t& context) noexcept;

}  // namespace windroid

#endif  // __ANDROID__ && __aarch64__
