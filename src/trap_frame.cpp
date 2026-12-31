#include "windroid/trap_frame.hpp"

namespace windroid {

SyscallCall syscall_call_from_frame(const TrapFrame& frame) noexcept {
    SyscallCall call;
    for (int i = 0; i < 8; ++i) {
        call.arguments[i] = frame.x[i];
    }
    return call;
}

void apply_syscall_result(TrapFrame& frame, const SyscallCall& call) noexcept {
    frame.x[0] = call.result;
    frame.pc += 4;
}

}  // namespace windroid
