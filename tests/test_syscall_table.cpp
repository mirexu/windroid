#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "framework.hpp"
#include "pe_fixture.hpp"
#include "windroid/pe_image.hpp"
#include "windroid/syscall_table.hpp"

using namespace windroid;
using namespace windroid::test_fixture;

namespace {

std::uint64_t alpha_handler(SyscallCall& call) {
    call.result = 0xA1A1;
    return call.result;
}

std::uint64_t beta_handler(SyscallCall& call) {
    call.result = 0xB2B2;
    return call.result;
}

}  // namespace

WD_TEST(syscall_register_handler_rules) {
    SyscallTable table;
    WD_CHECK(table.register_handler("NtAlpha", alpha_handler));
    WD_CHECK(!table.register_handler("NtAlpha", alpha_handler));  // duplicate
    WD_CHECK(!table.register_handler("NtAlpha", beta_handler));   // same name, different handler
    WD_CHECK(!table.register_handler("RtlFoo", alpha_handler));   // not an Nt* export
    WD_CHECK(!table.register_handler("Nt", alpha_handler));       // prefix only
    WD_CHECK(!table.register_handler("", alpha_handler));
    WD_CHECK(!table.register_handler("NtNull", nullptr));
    WD_CHECK_EQ(table.handler_count(), std::size_t(1));
    WD_CHECK_EQ(table.bound_count(), std::size_t(0));
    WD_CHECK(table.resolve(42) == nullptr);
    WD_CHECK(table.find("NtAlpha") == nullptr);
}

WD_TEST(syscall_binds_by_export_name_and_decodes_ssn) {
    const auto bytes = make_test_pe();
    const auto image = PeImage::parse(bytes);
    WD_CHECK(image.has_value());
    if (!image) {
        return;
    }

    SyscallTable table;
    WD_CHECK(table.register_handler("NtAlpha", alpha_handler));
    WD_CHECK(table.register_handler("NtBeta", beta_handler));
    WD_CHECK(table.register_handler("NtForwarded", alpha_handler));
    WD_CHECK(table.register_handler("NtNoStub", alpha_handler));

    const BindReport report = table.bind_image(*image, "ntdll.dll");
    WD_CHECK_EQ(report.bound, std::size_t(2));
    WD_CHECK_EQ(report.already_bound, std::size_t(0));
    WD_CHECK_EQ(report.ignored, std::size_t(0));
    WD_CHECK_EQ(report.issues.size(), std::size_t(2));
    WD_CHECK_EQ(table.bound_count(), std::size_t(2));
    WD_CHECK_EQ(table.handler_count(), std::size_t(4));

    for (const BindIssue& issue : report.issues) {
        WD_CHECK(issue.kind == BindIssueKind::NotAServiceStub);
        WD_CHECK_EQ(issue.module, std::string("ntdll.dll"));
        WD_CHECK(issue.name == "NtForwarded" || issue.name == "NtNoStub");
    }

    const SyscallEntry* alpha = table.resolve(42);
    const SyscallEntry* beta = table.resolve(43);
    WD_CHECK(alpha != nullptr);
    WD_CHECK(beta != nullptr);
    if (alpha != nullptr) {
        WD_CHECK_EQ(alpha->number, std::uint16_t(42));
        WD_CHECK_EQ(alpha->name, std::string("NtAlpha"));
        WD_CHECK_EQ(alpha->module, std::string("ntdll.dll"));
        WD_CHECK(alpha->handler == alpha_handler);
    }
    if (beta != nullptr) {
        WD_CHECK_EQ(beta->number, std::uint16_t(43));
        WD_CHECK_EQ(beta->name, std::string("NtBeta"));
        WD_CHECK(beta->handler == beta_handler);
    }

    WD_CHECK(table.find("NtAlpha") == alpha);
    WD_CHECK(table.find("NtBeta") == beta);
    WD_CHECK(table.find("NtForwarded") == nullptr);
    WD_CHECK(table.find("NtNoStub") == nullptr);
    WD_CHECK(table.find("RtlFoo") == nullptr);
    WD_CHECK(table.resolve(0) == nullptr);
    WD_CHECK(table.resolve(41) == nullptr);
    WD_CHECK(table.resolve(44) == nullptr);
}

WD_TEST(syscall_rebinding_same_image_is_idempotent) {
    const auto bytes = make_test_pe();
    const auto image = PeImage::parse(bytes);
    WD_CHECK(image.has_value());
    if (!image) {
        return;
    }

    SyscallTable table;
    WD_CHECK(table.register_handler("NtAlpha", alpha_handler));
    WD_CHECK(table.register_handler("NtBeta", beta_handler));

    const BindReport first = table.bind_image(*image, "ntdll.dll");
    WD_CHECK_EQ(first.bound, std::size_t(2));
    WD_CHECK_EQ(first.ignored, std::size_t(2));  // NtForwarded, NtNoStub: no handler registered
    WD_CHECK(first.issues.empty());

    const BindReport second = table.bind_image(*image, "ntdll.dll");
    WD_CHECK_EQ(second.bound, std::size_t(0));
    WD_CHECK_EQ(second.already_bound, std::size_t(2));
    WD_CHECK_EQ(second.ignored, std::size_t(2));
    WD_CHECK(second.issues.empty());
    WD_CHECK_EQ(table.bound_count(), std::size_t(2));
    WD_CHECK_EQ(table.handler_count(), std::size_t(2));
}

WD_TEST(syscall_name_conflict_is_reported_not_overwritten) {
    auto bytes = make_test_pe();
    // NtAlpha's stub now claims SSN 43 while a previous bind saw 42.
    put32(bytes, kCodeRaw + 0, 0xD4000561u);
    const auto image = PeImage::parse(bytes);
    WD_CHECK(image.has_value());
    if (!image) {
        return;
    }

    SyscallTable table;
    WD_CHECK(table.register_handler("NtAlpha", alpha_handler));
    WD_CHECK(table.register_handler("NtBeta", beta_handler));
    const BindReport report = table.bind_image(*image, "ntdll.dll");
    // NtAlpha(43) binds; NtBeta(43) then collides on the number.
    WD_CHECK_EQ(report.bound, std::size_t(1));
    WD_CHECK_EQ(report.issues.size(), std::size_t(1));
    if (report.issues.size() == 1) {
        WD_CHECK(report.issues[0].kind == BindIssueKind::NumberConflict);
        WD_CHECK_EQ(report.issues[0].name, std::string("NtBeta"));
        WD_CHECK_EQ(report.issues[0].number, std::uint16_t(43));
        WD_CHECK_EQ(report.issues[0].other_name, std::string("NtAlpha"));
    }
    // The original binding for NtAlpha is untouched.
    const SyscallEntry* alpha = table.resolve(43);
    WD_CHECK(alpha != nullptr && alpha->name == "NtAlpha");
    WD_CHECK(table.resolve(42) == nullptr);
}

WD_TEST(syscall_name_conflict_same_name_different_number) {
    const auto bytes = make_test_pe();
    const auto image = PeImage::parse(bytes);
    WD_CHECK(image.has_value());
    if (!image) {
        return;
    }

    SyscallTable table;
    WD_CHECK(table.register_handler("NtAlpha", alpha_handler));
    const BindReport first = table.bind_image(*image, "ntdll.dll");
    WD_CHECK_EQ(first.bound, std::size_t(1));

    // A second image binds NtAlpha to another number: must be rejected.
    std::vector<std::byte> other = make_test_pe();
    put32(other, kCodeRaw + 0, 0xD4000761u);  // svc #59
    const auto image2 = PeImage::parse(other);
    WD_CHECK(image2.has_value());
    if (!image2) {
        return;
    }
    const BindReport second = table.bind_image(*image2, "ntdll.dll");
    WD_CHECK_EQ(second.bound, std::size_t(0));
    WD_CHECK_EQ(second.issues.size(), std::size_t(1));
    if (second.issues.size() == 1) {
        WD_CHECK(second.issues[0].kind == BindIssueKind::NameConflict);
        WD_CHECK_EQ(second.issues[0].name, std::string("NtAlpha"));
        WD_CHECK_EQ(second.issues[0].number, std::uint16_t(59));
        WD_CHECK_EQ(second.issues[0].other_name, std::string("NtAlpha"));
    }
    WD_CHECK(table.resolve(42) != nullptr);
    WD_CHECK(table.resolve(59) == nullptr);
}
