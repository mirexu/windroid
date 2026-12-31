#include <cstdint>

#include "framework.hpp"
#include "windroid/trap_frame.hpp"

using namespace windroid;

namespace {

TrapFrame make_filled_frame() {
    TrapFrame frame;
    for (std::uint64_t i = 0; i < 31; ++i) {
        frame.x[i] = 0xAA000000ull + i;
    }
    frame.sp = 0x7000000000ull;
    frame.pc = 0x180001000ull;
    frame.pstate = 0x60000000ull;
    return frame;
}

}  // namespace

WD_TEST(trap_frame_maps_x0_to_x7_into_syscall_call) {
    TrapFrame frame = make_filled_frame();
    const SyscallCall call = syscall_call_from_frame(frame);
    for (int i = 0; i < 8; ++i) {
        WD_CHECK_EQ(call.arguments[i], std::uint64_t(0xAA000000ull) + std::uint64_t(i));
    }
    // A fresh call has no result yet; x8..x30 are not part of the call.
    WD_CHECK_EQ(call.result, std::uint64_t(0));
}

WD_TEST(trap_frame_writes_result_to_x0_and_leaves_other_registers) {
    TrapFrame frame = make_filled_frame();
    const TrapFrame original = frame;
    SyscallCall call;
    call.result = 0x1122334455667788ull;
    apply_syscall_result(frame, call);

    WD_CHECK_EQ(frame.x[0], std::uint64_t(0x1122334455667788ull));
    for (int i = 1; i < 31; ++i) {
        WD_CHECK_EQ(frame.x[i], original.x[i]);
    }
    WD_CHECK_EQ(frame.sp, original.sp);
    WD_CHECK_EQ(frame.pc, original.pc + 4);
    WD_CHECK_EQ(frame.pstate, original.pstate);
}

WD_TEST(trap_frame_advances_pc_by_four_bytes_from_any_value) {
    TrapFrame frame = make_filled_frame();
    frame.pc = 0x0000000100000000ull;
    SyscallCall call;
    call.result = 0;
    apply_syscall_result(frame, call);
    WD_CHECK_EQ(frame.pc, std::uint64_t(0x0000000100000004ull));

    // The result is written unconditionally, including zero.
    frame.x[0] = 0xDEADBEEFull;
    call.result = 0;
    apply_syscall_result(frame, call);
    WD_CHECK_EQ(frame.x[0], std::uint64_t(0));
    WD_CHECK_EQ(frame.pc, std::uint64_t(0x0000000100000008ull));
}

WD_TEST(trap_frame_keeps_sp_and_pstate_and_platform_register) {
    TrapFrame frame = make_filled_frame();
    frame.x[18] = 0x7FF000001234ull;  // TEB pointer on Windows ARM64 (platform register)
    const TrapFrame original = frame;
    SyscallCall call;
    call.result = 0xC0000002u;
    apply_syscall_result(frame, call);

    WD_CHECK_EQ(frame.sp, original.sp);
    WD_CHECK_EQ(frame.pstate, original.pstate);
    WD_CHECK_EQ(frame.x[18], original.x[18]);
    WD_CHECK_EQ(frame.x[30], original.x[30]);  // link register survives the trap
}

WD_TEST(trap_frame_syscall_call_ignores_later_register_changes) {
    TrapFrame frame = make_filled_frame();
    SyscallCall call = syscall_call_from_frame(frame);
    const std::uint64_t saved_x0 = call.arguments[0];
    frame.x[0] = 0xFFFFFFFFFFFFFFFFull;  // Guest memory mutates in another thread; call copy is a snapshot.
    WD_CHECK_EQ(call.arguments[0], saved_x0);
}
