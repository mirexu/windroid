// SVC trap dispatcher: decodes an ARM64 SVC instruction word, resolves the
// bound service in the SyscallTable, runs its handler and returns to the next
// instruction.
//
// This class is pure C++ and host-testable. The Android signal layer (later)
// only needs to capture a TrapFrame, read the instruction at frame.pc and call
// SvcTrap::dispatch.
#pragma once

#include <cstdint>
#include <string_view>

#include "windroid/syscall_table.hpp"
#include "windroid/trap_frame.hpp"

namespace windroid {

// Diagnostic record for an unbound service or a handler that returned
// STATUS_NOT_IMPLEMENTED. `module` and `name` are views into the bound
// SyscallEntry (empty when the service is unbound) and are only guaranteed
// to stay valid for the duration of the sink call (they live in the table).
struct SyscallTrace {
    std::uint64_t pc = 0;             // guest PC of the SVC instruction
    std::uint16_t service = 0;        // SVC immediate
    bool bound = false;               // true when a handler was invoked
    bool implemented = false;         // false for unbound or NOT_IMPLEMENTED results
    std::string_view module;          // e.g. "ntdll.dll"; empty when unbound
    std::string_view name;            // e.g. "NtCreateFile"; empty when unbound
    std::uint64_t arguments[8] = {};  // guest x0..x7 at the trap
    std::uint64_t result = 0;         // value written to x0
};

// Sink contract: invoked from the trap path, which may run in a signal
// handler. Implementations must be async-signal-safe: no allocation, no
// locks, no stdio; append to a preallocated ring buffer or write(2) only.
using SyscallTraceSink = void (*)(const SyscallTrace& trace, void* user_data) noexcept;

struct TrapOutcome {
    bool is_svc = false;             // false: instruction was not SVC, frame untouched
    bool dispatched = false;         // true: a bound handler ran
    std::uint16_t service = 0;       // SVC immediate when is_svc
    std::uint64_t result = 0;        // value written to x0
    const SyscallEntry* entry = nullptr;  // bound entry, or nullptr when unbound
};

class SvcTrap {
public:
    // `table` must outlive the SvcTrap. `sink` is optional.
    explicit SvcTrap(const SyscallTable& table, SyscallTraceSink sink = nullptr,
                     void* user_data = nullptr) noexcept;

    // Dispatches `instruction`, the 32-bit little-endian instruction word at
    // frame.pc.
    //   - Not an SVC: returns is_svc=false and leaves the frame untouched.
    //   - SVC with no bound handler: writes STATUS_NOT_IMPLEMENTED to x0,
    //     advances pc by 4, emits a trace, returns dispatched=false.
    //   - SVC with a bound handler: runs it, writes its return value to x0,
    //     advances pc by 4. If the result is STATUS_NOT_IMPLEMENTED a trace is
    //     emitted as well; other results are not traced in M1.
    TrapOutcome dispatch(TrapFrame& frame, std::uint32_t instruction) const noexcept;

private:
    const SyscallTable& table_;
    SyscallTraceSink sink_ = nullptr;
    void* user_data_ = nullptr;
};

}  // namespace windroid
