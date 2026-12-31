#pragma once

#include <cstdint>
#include <string>

#include "windroid/svc_trap.hpp"

// Test-only SyscallTraceSink that records the fields of the latest trace.
// It is invoked from synchronous host tests, not from a real signal handler,
// so using std::string here is fine (the production sink contract forbids
// allocation; see svc_trap.hpp).
namespace windroid::test_support {

struct TraceCapture {
    int count = 0;
    std::uint64_t pc = 0;
    std::uint16_t service = 0;
    bool bound = false;
    bool implemented = false;
    std::string module;
    std::string name;
    std::uint64_t arguments[8] = {};
    std::uint64_t result = 0;

    void reset() { *this = TraceCapture{}; }
};

inline void capture_sink(const SyscallTrace& trace, void* user_data) noexcept {
    auto* capture = static_cast<TraceCapture*>(user_data);
    if (capture == nullptr) {
        return;
    }
    ++capture->count;
    capture->pc = trace.pc;
    capture->service = trace.service;
    capture->bound = trace.bound;
    capture->implemented = trace.implemented;
    capture->module.assign(trace.module);
    capture->name.assign(trace.name);
    for (int i = 0; i < 8; ++i) {
        capture->arguments[i] = trace.arguments[i];
    }
    capture->result = trace.result;
}

}  // namespace windroid::test_support
