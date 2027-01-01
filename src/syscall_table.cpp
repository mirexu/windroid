#include "windroid/syscall_table.hpp"

#include <string>
#include <utility>

#include "windroid/arm64.hpp"

namespace windroid {
namespace {

bool has_nt_prefix(std::string_view name) noexcept {
    return name.size() > 2 && name[0] == 'N' && name[1] == 't';
}

}  // namespace

std::string_view to_string(BindIssueKind kind) noexcept {
    switch (kind) {
        case BindIssueKind::NotAServiceStub:
            return "registered export is not an ARM64 SVC service stub";
        case BindIssueKind::NameConflict:
            return "export name already bound with a different number or handler";
        case BindIssueKind::NumberConflict:
            return "service number already bound to a different export name";
    }
    return "unknown";
}

bool SyscallTable::register_handler(std::string_view name, SyscallHandler handler) {
    if (handler == nullptr || !has_nt_prefix(name)) {
        return false;
    }
    std::string key(name);
    if (handlers_.find(key) != handlers_.end()) {
        return false;
    }
    handlers_.emplace(std::move(key), handler);
    return true;
}

bool SyscallTable::replace_handler(std::string_view name, SyscallHandler handler) {
    if (handler == nullptr || !has_nt_prefix(name)) {
        return false;
    }
    const auto existing = handlers_.find(std::string(name));
    if (existing == handlers_.end()) {
        return false;
    }
    existing->second = handler;
    return true;
}

BindReport SyscallTable::bind_image(const PeImage& image, std::string_view module_name) {
    BindReport report;
    for (const PeExport& export_entry : image.exports()) {
        const auto registration = handlers_.find(export_entry.name);
        if (registration == handlers_.end()) {
            ++report.ignored;
            continue;
        }
        const SyscallHandler handler = registration->second;

        if (export_entry.forwarder) {
            BindIssue issue;
            issue.kind = BindIssueKind::NotAServiceStub;
            issue.name = export_entry.name;
            issue.module = std::string(module_name);
            issue.rva = export_entry.rva;
            report.issues.push_back(std::move(issue));
            continue;
        }

        std::optional<std::uint16_t> number;
        const auto code = image.view_rva(export_entry.rva, 4);
        if (code) {
            number = arm64::decode_service_stub(*code);
        }
        if (!number) {
            BindIssue issue;
            issue.kind = BindIssueKind::NotAServiceStub;
            issue.name = export_entry.name;
            issue.module = std::string(module_name);
            issue.rva = export_entry.rva;
            report.issues.push_back(std::move(issue));
            continue;
        }

        const auto existing_name = by_name_.find(export_entry.name);
        if (existing_name != by_name_.end()) {
            const SyscallEntry& bound = by_number_.at(existing_name->second);
            if (existing_name->second == *number && bound.handler == handler) {
                ++report.already_bound;
            } else {
                BindIssue issue;
                issue.kind = BindIssueKind::NameConflict;
                issue.name = export_entry.name;
                issue.module = std::string(module_name);
                issue.rva = export_entry.rva;
                issue.number = *number;
                issue.other_name = bound.name;
                report.issues.push_back(std::move(issue));
            }
            continue;
        }

        const auto existing_number = by_number_.find(*number);
        if (existing_number != by_number_.end()) {
            BindIssue issue;
            issue.kind = BindIssueKind::NumberConflict;
            issue.name = export_entry.name;
            issue.module = std::string(module_name);
            issue.rva = export_entry.rva;
            issue.number = *number;
            issue.other_name = existing_number->second.name;
            report.issues.push_back(std::move(issue));
            continue;
        }

        SyscallEntry entry;
        entry.number = *number;
        entry.name = export_entry.name;
        entry.module = std::string(module_name);
        entry.handler = handler;
        by_number_.emplace(entry.number, entry);
        by_name_.emplace(entry.name, entry.number);
        ++report.bound;
    }
    return report;
}

const SyscallEntry* SyscallTable::resolve(std::uint16_t number) const noexcept {
    const auto it = by_number_.find(number);
    return it == by_number_.end() ? nullptr : &it->second;
}

const SyscallEntry* SyscallTable::find(std::string_view name) const noexcept {
    const auto it = by_name_.find(std::string(name));
    if (it == by_name_.end()) {
        return nullptr;
    }
    return resolve(it->second);
}

}  // namespace windroid
