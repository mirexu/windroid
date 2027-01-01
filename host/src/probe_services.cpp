#include "probe_services.hpp"

#include <cstring>
#include <optional>

#include "pe_fixture.hpp"  // tests/pe_fixture.hpp: header-only synthetic PE builder
#include "windroid/pe_image.hpp"

namespace windroid::host {

namespace {

ProbeReport* g_published_report = nullptr;

// Bounded, non-allocating string copy used from the signal context. Always
// NUL-terminates when capacity > 0.
inline void copy_name(char* destination, std::size_t capacity, std::string_view source) noexcept {
    if (capacity == 0) {
        return;
    }
    std::size_t count = 0;
    while (count + 1 < capacity && count < source.size()) {
        destination[count] = source[count];
        ++count;
    }
    destination[count] = '\0';
}

ProbeReport* resolved_report(void* user_data) noexcept {
    return user_data != nullptr ? static_cast<ProbeReport*>(user_data) : g_published_report;
}

}  // namespace

void publish_probe_report(ProbeReport* report) noexcept {
    g_published_report = report;
}

BindingSummary build_probe_service(windroid::SyscallTable& table) {
    BindingSummary summary;

    if (!table.register_handler("NtProbeSvc", &handle_nt_probe_svc)) {
        summary.issues.emplace_back("register_handler(\"NtProbeSvc\") was rejected");
    }

    const std::optional<windroid::PeImage> image = windroid::test_fixture::make_service_image(
        {{"NtProbeSvc", kProbeSsn}}, "ntdll.dll");
    if (!image.has_value()) {
        summary.issues.emplace_back("synthetic service image could not be built");
        return summary;
    }
    summary.parse_ok = true;

    const windroid::BindReport report = table.bind_image(*image, "ntdll.dll");
    summary.bound = report.bound;
    summary.already_bound = report.already_bound;
    summary.ignored = report.ignored;
    for (const windroid::BindIssue& issue : report.issues) {
        summary.issues.push_back(std::string(windroid::to_string(issue.kind)) + ": " + issue.name + " (" +
                                 issue.module + ")");
    }

    summary.handler_count = table.handler_count();
    summary.bound_count = table.bound_count();
    const windroid::SyscallEntry* const probe = table.resolve(kProbeSsn);
    summary.probe_resolves_to_handler =
        probe != nullptr && probe->number == kProbeSsn && probe->name == "NtProbeSvc" &&
        probe->module == "ntdll.dll" && probe->handler == &handle_nt_probe_svc;
    if (probe != nullptr) {
        summary.probe_entry_number = probe->number;
    }
    summary.unbound_ssn_is_free = table.resolve(kUnboundSsn) == nullptr;
    return summary;
}

std::uint64_t handle_nt_probe_svc(windroid::SyscallCall& call) noexcept {
    ProbeReport* const report = g_published_report;
    if (report != nullptr) {
        report->probe_handler_calls += 1;
    }
    for (std::size_t i = 0; i < kArgumentCount; ++i) {
        if (call.arguments[i] != expected_argument(i)) {
            if (report != nullptr) {
                report->probe_handler_bad_args += 1;
            }
            return kBadArgumentBase | static_cast<std::uint64_t>(i);
        }
    }
    call.result = kProbeResult;
    if (report != nullptr) {
        report->probe_handler_result = kProbeResult;
    }
    return kProbeResult;
}

void record_trace(const windroid::SyscallTrace& trace, void* user_data) noexcept {
    ProbeReport* const report = resolved_report(user_data);
    if (report == nullptr) {
        return;
    }
    const std::uint64_t total = report->trace_count;
    report->trace_count = total + 1;
    const std::size_t slot = static_cast<std::size_t>(total);
    if (slot >= kMaxTraceRecords) {
        report->trace_overflow += 1;
        return;
    }
    TraceRecord& destination = report->trace[slot];
    destination = TraceRecord{};
    destination.pc = trace.pc;
    destination.service = trace.service;
    destination.result = trace.result;
    for (std::size_t i = 0; i < kArgumentCount; ++i) {
        destination.arguments[i] = trace.arguments[i];
    }
    destination.bound = trace.bound ? 1u : 0u;
    destination.implemented = trace.implemented ? 1u : 0u;
    copy_name(destination.module, kModuleCapacity, trace.module);
    copy_name(destination.name, kNameCapacity, trace.name);
}

}  // namespace windroid::host
