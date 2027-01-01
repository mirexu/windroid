// Binding of Windows system service numbers (SSNs) to handlers registered by
// export name.
//
// Handlers never hardcode a service number. At boot the kernel scans the
// ntdll.dll / win32u.dll images it is about to run, decodes the SVC immediate
// of every exported stub whose name has a registered handler, and records
// SSN -> handler. If the image and the registration table disagree (a name
// maps to two numbers, or a number to two names) binding reports an issue
// instead of overwriting anything.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "windroid/pe_image.hpp"

namespace windroid {

// Per-trap register arguments as seen by a handler. The trap layer fills
// `arguments` from the guest x0..x7 registers at the SVC and writes `result`
// back to guest x0 when the handler returns.
struct SyscallCall {
    std::uint64_t arguments[8] = {};
    std::uint64_t result = 0;
};

using SyscallHandler = std::uint64_t (*)(SyscallCall&);

struct SyscallEntry {
    std::uint16_t number = 0;
    std::string name;
    std::string module;
    SyscallHandler handler = nullptr;
};

enum class BindIssueKind {
    NotAServiceStub,  // registered export is a forwarder or does not start with SVC
    NameConflict,     // name already bound to a different number/handler
    NumberConflict,   // number already bound to a different name
};

struct BindIssue {
    BindIssueKind kind = BindIssueKind::NotAServiceStub;
    std::string name;
    std::string module;
    std::uint32_t rva = 0;
    std::uint16_t number = 0;
    std::string other_name;  // conflicting entry for NumberConflict/NameConflict
};

struct BindReport {
    std::size_t bound = 0;            // newly bound in this call
    std::size_t already_bound = 0;    // identical binding already present
    std::size_t ignored = 0;          // exports without a registered handler
    std::vector<BindIssue> issues;    // problems; never silently overwritten
};

std::string_view to_string(BindIssueKind kind) noexcept;

class SyscallTable {
public:
    // Registers a handler by export name. Names must start with "Nt" and
    // handlers must be non-null. Returns true only when a new registration
    // was added; a duplicate (even with a different handler) returns false.
    bool register_handler(std::string_view name, SyscallHandler handler);

    // Replaces the handler of an already registered service. Intended for
    // hosts that wrap a built-in handler (for example reference-counted
    // NtClose). Must be called before bind_image; otherwise already bound
    // SSNs keep the previous handler. Returns false when `name` is unknown.
    bool replace_handler(std::string_view name, SyscallHandler handler);

    // Binds handlers to the SVC immediates of matching exports in `image`.
    // `module_name` is recorded on entries for diagnostics ("ntdll.dll",
    // "win32u.dll"). Safe to call repeatedly with the same image.
    BindReport bind_image(const PeImage& image, std::string_view module_name);

    // Returns the bound entry for a service number, or nullptr.
    const SyscallEntry* resolve(std::uint16_t number) const noexcept;

    // Returns the bound entry for an export name, or nullptr.
    const SyscallEntry* find(std::string_view name) const noexcept;

    std::size_t handler_count() const noexcept { return handlers_.size(); }
    std::size_t bound_count() const noexcept { return by_number_.size(); }

private:
    std::unordered_map<std::string, SyscallHandler> handlers_;
    std::unordered_map<std::uint16_t, SyscallEntry> by_number_;
    std::unordered_map<std::string, std::uint16_t> by_name_;
};

}  // namespace windroid
