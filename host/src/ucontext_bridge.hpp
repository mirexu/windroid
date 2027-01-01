// Maps the platform signal ucontext to/from windroid::TrapFrame for wnprobe.
//
// Android arm64-v8a reuses windroid::capture_trap_frame()/restore_trap_frame()
// from windroid_core (src/trap_frame_android.cpp). AArch64 Linux with glibc
// lays out ucontext_t::uc_mcontext as the kernel struct sigcontext, so the
// small direct copy below is the host equivalent.
#pragma once

#include <ucontext.h>

#include "windroid/trap_frame.hpp"

namespace windroid::host {

// Copies x0..x30, sp, pc and pstate out of the signal context.
void capture_ucontext(const ucontext_t& context, windroid::TrapFrame& frame) noexcept;

// Copies the frame back. Registers outside TrapFrame (FPSIMD/SVE state,
// fault_address, signal mask, reserved area) are left untouched.
void restore_ucontext(const windroid::TrapFrame& frame, ucontext_t& context) noexcept;

}  // namespace windroid::host
