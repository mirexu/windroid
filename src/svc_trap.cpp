#include "windroid/svc_trap.hpp"

#include "windroid/arm64.hpp"
#include "windroid/nt_status.hpp"

namespace windroid {

SvcTrap::SvcTrap(const SyscallTable& table, SyscallTraceSink sink, void* user_data) noexcept
    : table_(table), sink_(sink), user_data_(user_data) {}

TrapOutcome SvcTrap::dispatch(TrapFrame& frame, std::uint32_t instruction) const noexcept {
    TrapOutcome outcome;
    const std::optional<std::uint16_t> service = arm64::svc_immediate(instruction);
    if (!service) {
        return outcome;  // Not an SVC: leave the guest state alone.
    }
    outcome.is_svc = true;
    outcome.service = *service;

    const std::uint64_t trap_pc = frame.pc;
    SyscallCall call = syscall_call_from_frame(frame);
    const SyscallEntry* entry = table_.resolve(*service);
    if (entry != nullptr && entry->handler != nullptr) {
        call.result = entry->handler(call);
        outcome.dispatched = true;
    } else {
        entry = nullptr;
        call.result = kStatusNotImplemented;
    }
    apply_syscall_result(frame, call);

    outcome.result = call.result;
    outcome.entry = entry;

    // Log every unbound service and every handler that is still a stub.
    if ((entry == nullptr || call.result == kStatusNotImplemented) && sink_ != nullptr) {
        SyscallTrace trace;
        trace.pc = trap_pc;
        trace.service = *service;
        trace.bound = entry != nullptr;
        trace.implemented = entry != nullptr && call.result != kStatusNotImplemented;
        if (entry != nullptr) {
            trace.module = entry->module;
            trace.name = entry->name;
        }
        for (int i = 0; i < 8; ++i) {
            trace.arguments[i] = call.arguments[i];
        }
        trace.result = call.result;
        sink_(trace, user_data_);
    }
    return outcome;
}

}  // namespace windroid
