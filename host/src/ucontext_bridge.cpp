#include "ucontext_bridge.hpp"

#if defined(__ANDROID__)

#include "windroid/trap_frame_android.hpp"

namespace windroid::host {

void capture_ucontext(const ucontext_t& context, windroid::TrapFrame& frame) noexcept {
    windroid::capture_trap_frame(context, frame);
}

void restore_ucontext(const windroid::TrapFrame& frame, ucontext_t& context) noexcept {
    windroid::restore_trap_frame(frame, context);
}

}  // namespace windroid::host

#elif defined(__aarch64__) && defined(__linux__)

// glibc aarch64: ucontext_t::uc_mcontext is struct sigcontext from
// <asm/sigcontext.h>:
//   __u64 fault_address; __u64 regs[31]; __u64 sp; __u64 pc; __u64 pstate;
//   __u8 __reserved[4096] __attribute__((aligned(16)));
namespace windroid::host {

void capture_ucontext(const ucontext_t& context, windroid::TrapFrame& frame) noexcept {
    const mcontext_t& machine = context.uc_mcontext;
    for (std::size_t i = 0; i < 31; ++i) {
        frame.x[i] = machine.regs[i];
    }
    frame.sp = machine.sp;
    frame.pc = machine.pc;
    frame.pstate = machine.pstate;
}

void restore_ucontext(const windroid::TrapFrame& frame, ucontext_t& context) noexcept {
    mcontext_t& machine = context.uc_mcontext;
    for (std::size_t i = 0; i < 31; ++i) {
        machine.regs[i] = frame.x[i];
    }
    machine.sp = frame.sp;
    machine.pc = frame.pc;
    machine.pstate = frame.pstate;
}

}  // namespace windroid::host

#else
#error "wnprobe's ucontext bridge supports only AArch64 Linux (glibc) and Android arm64-v8a"
#endif
