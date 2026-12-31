#include <cstdint>
#include <string>

#include "framework.hpp"
#include "pe_fixture.hpp"
#include "trace_capture.hpp"
#include "windroid/nt_status.hpp"
#include "windroid/svc_trap.hpp"

using namespace windroid;
using namespace windroid::test_fixture;
using namespace windroid::test_support;

namespace {

constexpr std::uint32_t encode_svc(std::uint16_t service) {
    return 0xD4000001u | (static_cast<std::uint32_t>(service) << 5);
}

std::uint64_t add_first_two_arguments(SyscallCall& call) {
    return call.arguments[0] + call.arguments[1];
}

}  // namespace

WD_TEST(svc_trap_leaves_non_svc_instructions_untouched) {
    SyscallTable table;
    TraceCapture capture;
    const SvcTrap trap(table, capture_sink, &capture);

    TrapFrame frame;
    for (int i = 0; i < 31; ++i) {
        frame.x[i] = 0x1000u + static_cast<std::uint64_t>(i);
    }
    frame.sp = 0x7FF000;
    frame.pc = 0x400200;
    frame.pstate = 0x3C0;
    const TrapFrame before = frame;

    // BRK (#0) and NOP are not SVC.
    for (const std::uint32_t word : {0xD4200000u, 0xD503201Fu, 0xD4000000u}) {
        const TrapOutcome outcome = trap.dispatch(frame, word);
        WD_CHECK(!outcome.is_svc);
        WD_CHECK(!outcome.dispatched);
        WD_CHECK(outcome.entry == nullptr);
        WD_CHECK_EQ(frame.pc, before.pc);
        for (int i = 0; i < 31; ++i) {
            WD_CHECK_EQ(frame.x[i], before.x[i]);
        }
        WD_CHECK_EQ(frame.pstate, before.pstate);
    }
    WD_CHECK_EQ(capture.count, std::size_t(0));
}

WD_TEST(svc_trap_runs_bound_handler_and_advances_pc) {
    SyscallTable table;
    WD_CHECK(table.register_handler("NtSum", &add_first_two_arguments));
    const auto image = make_service_image({{"NtSum", 21}, {"NtOther", 22}});
    const BindReport report = table.bind_image(*image, "ntdll.dll");
    WD_CHECK_EQ(report.bound, std::size_t(1));
    WD_CHECK_EQ(report.ignored, std::size_t(1));

    TraceCapture capture;
    const SvcTrap trap(table, capture_sink, &capture);
    TrapFrame frame;
    frame.x[0] = 17;
    frame.x[1] = 25;
    frame.x[2] = 0xAA;
    frame.x[30] = 0xDEAD0000;
    frame.pc = 0x10000000;

    const TrapOutcome outcome = trap.dispatch(frame, encode_svc(21));
    WD_CHECK(outcome.is_svc);
    WD_CHECK(outcome.dispatched);
    WD_CHECK_EQ(outcome.service, std::uint16_t(21));
    WD_CHECK_EQ(outcome.result, std::uint64_t(42));
    WD_CHECK(outcome.entry != nullptr);
    WD_CHECK_EQ(outcome.entry->name, std::string("NtSum"));
    WD_CHECK_EQ(outcome.entry->module, std::string("ntdll.dll"));
    WD_CHECK_EQ(frame.x[0], std::uint64_t(42));
    WD_CHECK_EQ(frame.x[1], std::uint64_t(25));
    WD_CHECK_EQ(frame.x[2], std::uint64_t(0xAA));
    WD_CHECK_EQ(frame.x[30], std::uint64_t(0xDEAD0000));
    WD_CHECK_EQ(frame.pc, std::uint64_t(0x10000004));
    // Successful calls are not traced.
    WD_CHECK_EQ(capture.count, std::size_t(0));
}

WD_TEST(svc_trap_decodes_sixteen_bit_service_and_traces_unbound_call) {
    SyscallTable table;
    TraceCapture capture;
    const SvcTrap trap(table, capture_sink, &capture);

    TrapFrame frame;
    for (int i = 0; i < 8; ++i) {
        frame.x[i] = 0x11110000u + static_cast<std::uint64_t>(i);
    }
    frame.pc = 0x20001000;

    const TrapOutcome outcome = trap.dispatch(frame, encode_svc(0xABCD));
    WD_CHECK(outcome.is_svc);
    WD_CHECK(!outcome.dispatched);
    WD_CHECK(outcome.entry == nullptr);
    WD_CHECK_EQ(outcome.service, std::uint16_t(0xABCD));
    WD_CHECK_EQ(outcome.result, std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(frame.x[0], std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(frame.x[1], std::uint64_t(0x11110001));
    WD_CHECK_EQ(frame.pc, std::uint64_t(0x20001004));

    WD_CHECK_EQ(capture.count, std::size_t(1));
    WD_CHECK_EQ(capture.pc, std::uint64_t(0x20001000));  // pre-advance PC
    WD_CHECK_EQ(capture.service, std::uint16_t(0xABCD));
    WD_CHECK(!capture.bound);
    WD_CHECK(!capture.implemented);
    WD_CHECK_EQ(capture.module, std::string());
    WD_CHECK_EQ(capture.name, std::string());
    WD_CHECK_EQ(capture.result, std::uint64_t(kStatusNotImplemented));
    for (int i = 0; i < 8; ++i) {
        WD_CHECK_EQ(capture.arguments[i], 0x11110000u + static_cast<std::uint64_t>(i));
    }
}

WD_TEST(svc_trap_traces_handler_returning_not_implemented) {
    SyscallTable table;
    table.register_handler("NtSoon", [](SyscallCall&) -> std::uint64_t {
        return kStatusNotImplemented;
    });
    const auto image = make_service_image({{"NtSoon", 9}});
    WD_CHECK_EQ(table.bind_image(*image, "win32u.dll").bound, std::size_t(1));

    TraceCapture capture;
    const SvcTrap trap(table, capture_sink, &capture);
    TrapFrame frame;
    frame.x[0] = 0x1234;
    frame.x[3] = 0x5678;
    frame.pc = 0x30000000;

    const TrapOutcome outcome = trap.dispatch(frame, encode_svc(9));
    WD_CHECK(outcome.is_svc);
    WD_CHECK(outcome.dispatched);
    WD_CHECK_EQ(outcome.service, std::uint16_t(9));
    WD_CHECK_EQ(outcome.result, std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(frame.x[0], std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(frame.x[3], std::uint64_t(0x5678));
    WD_CHECK_EQ(frame.pc, std::uint64_t(0x30000004));

    WD_CHECK_EQ(capture.count, std::size_t(1));
    WD_CHECK_EQ(capture.pc, std::uint64_t(0x30000000));
    WD_CHECK_EQ(capture.service, std::uint16_t(9));
    WD_CHECK(capture.bound);
    WD_CHECK(!capture.implemented);
    WD_CHECK_EQ(capture.module, std::string("win32u.dll"));
    WD_CHECK_EQ(capture.name, std::string("NtSoon"));
    WD_CHECK_EQ(capture.arguments[0], std::uint64_t(0x1234));
    WD_CHECK_EQ(capture.arguments[3], std::uint64_t(0x5678));
    WD_CHECK_EQ(capture.result, std::uint64_t(kStatusNotImplemented));
}

WD_TEST(svc_trap_preserves_full_64_bit_result_and_ignores_unbound_stubs) {
    SyscallTable table;
    table.register_handler("NtWide", [](SyscallCall&) -> std::uint64_t {
        return 0xFFFF'FFFF'80000005ull;
    });
    const auto image = make_service_image({{"NtWide", 300}, {"NtUnbound", 301}});
    const BindReport report = table.bind_image(*image, "ntdll.dll");
    WD_CHECK_EQ(report.bound, std::size_t(1));
    WD_CHECK_EQ(report.ignored, std::size_t(1));

    TraceCapture capture;
    const SvcTrap trap(table, capture_sink, &capture);

    TrapFrame frame;
    frame.pc = 0x5000;
    const TrapOutcome ok = trap.dispatch(frame, encode_svc(300));
    WD_CHECK(ok.dispatched);
    WD_CHECK_EQ(ok.result, std::uint64_t(0xFFFF'FFFF'80000005ull));
    WD_CHECK_EQ(frame.x[0], std::uint64_t(0xFFFF'FFFF'80000005ull));
    WD_CHECK_EQ(frame.pc, std::uint64_t(0x5004));

    // The exported stub exists in the image but has no registered handler.
    const TrapOutcome missing = trap.dispatch(frame, encode_svc(301));
    WD_CHECK(missing.is_svc);
    WD_CHECK(!missing.dispatched);
    WD_CHECK_EQ(missing.result, std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(frame.x[0], std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(frame.pc, std::uint64_t(0x5008));
    WD_CHECK_EQ(capture.count, std::size_t(1));  // only the unbound call is traced
    WD_CHECK_EQ(capture.service, std::uint16_t(301));
    WD_CHECK(!capture.bound);
    WD_CHECK_EQ(capture.pc, std::uint64_t(0x5004));
    WD_CHECK_EQ(capture.result, std::uint64_t(kStatusNotImplemented));
}

WD_TEST(svc_trap_works_without_trace_sink_and_across_modules) {
    SyscallTable table;
    table.register_handler("NtAlpha", [](SyscallCall& call) -> std::uint64_t {
        return call.arguments[0] * 2;
    });
    table.register_handler("NtBeta", &add_first_two_arguments);
    const auto ntdll = make_service_image({{"NtAlpha", 5}, {"NtGamma", 6}}, "ntdll.dll");
    const auto win32u = make_service_image({{"NtBeta", 5}}, "win32u.dll");
    WD_CHECK_EQ(table.bind_image(*ntdll, "ntdll.dll").bound, std::size_t(1));
    // A second module reusing SSN 5 is a number conflict and must not overwrite.
    const BindReport conflict = table.bind_image(*win32u, "win32u.dll");
    WD_CHECK_EQ(conflict.bound, std::size_t(0));
    WD_CHECK_EQ(conflict.issues.size(), std::size_t(1));

    TraceCapture capture;
    const SvcTrap traced(table, capture_sink, &capture);
    TrapFrame frame;
    frame.x[0] = 11;
    frame.pc = 0x1000;
    const TrapOutcome alpha = traced.dispatch(frame, encode_svc(5));
    WD_CHECK(alpha.dispatched);
    WD_CHECK_EQ(alpha.result, std::uint64_t(22));
    WD_CHECK_EQ(alpha.entry->module, std::string("ntdll.dll"));
    WD_CHECK_EQ(alpha.entry->name, std::string("NtAlpha"));
    WD_CHECK_EQ(capture.count, std::size_t(0));

    // Without a sink, unbound services still complete with NOT_IMPLEMENTED.
    const SvcTrap silent(table);
    frame.pc = 0x2000;
    const TrapOutcome missing = silent.dispatch(frame, encode_svc(6));
    WD_CHECK(!missing.dispatched);
    WD_CHECK_EQ(missing.result, std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(frame.x[0], std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(frame.pc, std::uint64_t(0x2004));

    // Two separate tables can bind the same SSN to different handlers/modules.
    SyscallTable other;
    other.register_handler("NtBeta", &add_first_two_arguments);
    const auto beta_image = make_service_image({{"NtBeta", 5}}, "win32u.dll");
    WD_CHECK_EQ(other.bind_image(*beta_image, "win32u.dll").bound, std::size_t(1));
    TraceCapture other_capture;
    const SvcTrap other_trap(other, capture_sink, &other_capture);
    frame.x[0] = 30;
    frame.x[1] = 12;
    frame.pc = 0x3000;
    const TrapOutcome beta = other_trap.dispatch(frame, encode_svc(5));
    WD_CHECK(beta.dispatched);
    WD_CHECK_EQ(beta.result, std::uint64_t(42));
    WD_CHECK_EQ(beta.entry->module, std::string("win32u.dll"));
    WD_CHECK_EQ(beta.entry->name, std::string("NtBeta"));
}
