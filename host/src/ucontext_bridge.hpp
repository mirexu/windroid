// Maps the platform signal ucontext to/from windroid::TrapFrame for wnprobe.
//
// Android arm64-v8a reuses windroid::capture_trap_frame()/restore_trap_frame()
// from windroid_core (src/trap_frame_android.cpp). AArch64 Linux with glibc
// uses an mcontext_t with the same layout as the kernel struct sigcontext, so
// the small direct copy below is the host equivalent.
#pragma once

#include <ucontext.h>

#include "windroid/trap_frame.hpp"

namespace windroid::host {

// Copies x0..x30, sp, pc and pstate out of the signal context and snapshots
// the thread's FPSIMD record (fpsimd_context in uc_mcontext.__reserved).
void capture_ucontext(const ucontext_t& context, windroid::TrapFrame& frame) noexcept;

// Copies the frame back and writes the thread's snapshotted FPSIMD record into
// the signal context. State outside TrapFrame and that record (fault_address,
// signal mask, other reserved records) is left untouched.
void restore_ucontext(const windroid::TrapFrame& frame, ucontext_t& context) noexcept;

}  // namespace windroid::host
