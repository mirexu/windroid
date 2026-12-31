#include "windroid/trap_frame_android.hpp"

#if defined(__ANDROID__) && defined(__aarch64__)

#include <cstddef>

namespace windroid {

void capture_trap_frame(const ucontext_t& context, TrapFrame& frame) noexcept {
    const mcontext_t& mc = context.uc_mcontext;
    for (std::size_t i = 0; i < 31; ++i) {
        frame.x[i] = mc.regs[i];
    }
    frame.sp = mc.sp;
    frame.pc = mc.pc;
    frame.pstate = mc.pstate;
}

void restore_trap_frame(const TrapFrame& frame, ucontext_t& context) noexcept {
    mcontext_t& mc = context.uc_mcontext;
    for (std::size_t i = 0; i < 31; ++i) {
        mc.regs[i] = frame.x[i];
    }
    mc.sp = frame.sp;
    mc.pc = frame.pc;
    mc.pstate = frame.pstate;
}

}  // namespace windroid

#endif  // __ANDROID__ && __aarch64__
