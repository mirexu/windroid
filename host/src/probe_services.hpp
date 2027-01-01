// Probe service table: the bound PE image, the NtProbeSvc handler and the
// async-signal-safe trace sink used by wnprobe.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "probe_protocol.hpp"
#include "windroid/svc_trap.hpp"
#include "windroid/syscall_table.hpp"

namespace windroid::host {

struct BindingSummary {
    bool parse_ok = false;                   // synthetic ntdll.dll image parsed
    std::size_t handler_count = 0;           // registered handlers (1)
    std::size_t bound_count = 0;             // SSNs bound (1)
    std::size_t bound = 0;                   // BindReport::bound
    std::size_t already_bound = 0;           // BindReport::already_bound
    std::size_t ignored = 0;                 // BindReport::ignored
    std::vector<std::string> issues;         // textual BindIssue descriptions
    bool probe_resolves_to_handler = false;  // resolve(kProbeSsn) -> NtProbeSvc
    bool unbound_ssn_is_free = false;        // resolve(kUnboundSsn) == nullptr
    std::uint16_t probe_entry_number = 0;    // entry->number for kProbeSsn
};

// Registers NtProbeSvc, builds the synthetic service image
// make_service_image({{"NtProbeSvc", kProbeSsn}}, "ntdll.dll"), binds it with
// SyscallTable::bind_image() and records what happened in a BindingSummary.
// After this returns the table must not be modified: the SIGSYS handler reads
// its entries concurrently (the table is never mutated once the child runs).
BindingSummary build_probe_service(windroid::SyscallTable& table);

// NtProbeSvc: checks all eight guest arguments against expected_argument(i)
// and returns kProbeResult on success, or kBadArgumentBase | first_bad_index on
// mismatch. Async-signal-safe: fixed array access + preallocated report only.
std::uint64_t handle_nt_probe_svc(windroid::SyscallCall& call) noexcept;

// SvcTrap trace sink. Copies the trace into report->trace[] (fixed ring,
// kMaxTraceRecords slots) without allocating. user_data is the ProbeReport*.
void record_trace(const windroid::SyscallTrace& trace, void* user_data) noexcept;

// The report the trace sink and the probe handler fall back to. Set once in
// the parent before fork; inherited by the child.
void publish_probe_report(ProbeReport* report) noexcept;

}  // namespace windroid::host
