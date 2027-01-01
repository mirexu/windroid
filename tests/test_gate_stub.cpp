#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "framework.hpp"
#include "pe_fixture.hpp"
#include "windroid/arm64.hpp"
#include "windroid/gate_stub.hpp"
#include "windroid/pe_image.hpp"
#include "windroid/pe_loader.hpp"
#include "windroid/service_stub_scan.hpp"

namespace {

using windroid::GateRewriteReport;
using windroid::PeExecutable;
using windroid::PeImage;
using windroid::ServiceStubScan;

std::uint32_t word_at(std::span<const std::byte> bytes, std::size_t at) {
    return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[at])) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[at + 1])) << 8) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[at + 2])) << 16) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[at + 3])) << 24);
}

struct LayoutFixture {
    std::vector<std::byte> file;
    std::optional<PeImage> image;
    std::optional<PeExecutable> executable;
    std::vector<std::byte> mapped;
    ServiceStubScan scan;
};

LayoutFixture make_layout(const std::vector<windroid::test_fixture::ServiceExport>& services,
                          bool real_slots) {
    LayoutFixture fixture;
    fixture.file =
        windroid::test_fixture::make_service_pe(services, "ntdll.dll", real_slots);
    fixture.image = PeImage::parse(fixture.file);
    fixture.executable = PeExecutable::parse(fixture.file);
    if (fixture.image) {
        fixture.scan = windroid::scan_service_stubs(*fixture.image);
    }
    if (fixture.executable) {
        (void)fixture.executable->layout(fixture.mapped);
    }
    return fixture;
}

}  // namespace

WD_TEST(gate_slot_is_movz_x8_18_then_original_svc_then_ret) {
    const auto slot = windroid::encode_gate_stub_slot(0x0055);
    WD_CHECK_EQ(word_at(slot, 0), windroid::kArm64MovzX8Trap);
    WD_CHECK_EQ(word_at(slot, 0), 0xD2800248u);
    WD_CHECK_EQ(word_at(slot, 4), 0xD4000001u | (0x0055u << 5));
    WD_CHECK_EQ(windroid::arm64::svc_immediate(word_at(slot, 4)).value_or(0), std::uint16_t{0x0055});
    WD_CHECK_EQ(word_at(slot, 8), windroid::kArm64RetEncoding);
    WD_CHECK_EQ(word_at(slot, 12), 0u);
    WD_CHECK(windroid::arm64::decode_service_stub(slot).has_value() == false);
}

WD_TEST(gate_rewrite_patches_every_real_style_stub_in_place) {
    const std::vector<windroid::test_fixture::ServiceExport> services = {
        {"NtCreateFile", 0x0055}, {"NtWriteFile", 0x0008}, {"ZwClose", 0x000F},
        {"NtAlpha", 0x1A2B},
    };
    LayoutFixture fixture = make_layout(services, true);
    WD_CHECK(fixture.image.has_value());
    WD_CHECK(fixture.executable.has_value());
    WD_CHECK_EQ(fixture.scan.svc_stubs, std::size_t{4});
    WD_CHECK_EQ(fixture.scan.aligned_slots, std::size_t{4});
    WD_CHECK_EQ(fixture.scan.returning_stubs, std::size_t{4});
    WD_CHECK_EQ(fixture.scan.zero_padded_stubs, std::size_t{4});
    WD_CHECK_EQ(fixture.scan.unique_ssn, std::size_t{4});

    const std::vector<std::byte> before = fixture.mapped;
    const GateRewriteReport report = windroid::rewrite_service_stubs(fixture.mapped, *fixture.image);
    WD_CHECK_EQ(report.requested, std::size_t{4});
    WD_CHECK_EQ(report.patched, std::size_t{4});
    WD_CHECK_EQ(report.skipped, std::size_t{0});
    WD_CHECK(report.skipped_names.empty());
    WD_CHECK_EQ(report.patched_stubs.size(), std::size_t{4});

    std::vector<bool> inside_slot(fixture.mapped.size(), false);
    for (std::size_t i = 0; i < fixture.scan.stubs.size(); ++i) {
        const windroid::ServiceStub& stub = fixture.scan.stubs[i];
        const std::span<const std::byte> slot = fixture.mapped;
        WD_CHECK_EQ(report.patched_stubs[i].name, stub.name);
        WD_CHECK_EQ(report.patched_stubs[i].rva, stub.rva);
        WD_CHECK_EQ(report.patched_stubs[i].ssn, stub.ssn);
        WD_CHECK_EQ(word_at(slot, stub.rva), windroid::kArm64MovzX8Trap);
        WD_CHECK_EQ(word_at(slot, stub.rva + 4), 0xD4000001u | (std::uint32_t{stub.ssn} << 5));
        WD_CHECK_EQ(word_at(slot, stub.rva + 8), windroid::kArm64RetEncoding);
        WD_CHECK_EQ(word_at(slot, stub.rva + 12), 0u);
        for (std::size_t b = 0; b < windroid::kServiceStubSlotSize; ++b) {
            inside_slot[stub.rva + b] = true;
        }
    }
    bool outside_unchanged = true;
    for (std::size_t i = 0; i < before.size(); ++i) {
        if (!inside_slot[i] && fixture.mapped[i] != before[i]) {
            outside_unchanged = false;
        }
    }
    WD_CHECK(outside_unchanged);

    // Re-applying to an already rewritten image must not treat the modified
    // first word as an SVC or overwrite anything.
    const std::vector<std::byte> rewritten = fixture.mapped;
    const GateRewriteReport second = windroid::rewrite_service_stubs(fixture.mapped, *fixture.image);
    WD_CHECK_EQ(second.requested, std::size_t{4});
    WD_CHECK_EQ(second.patched, std::size_t{0});
    WD_CHECK_EQ(second.skipped, std::size_t{4});
    WD_CHECK(fixture.mapped == rewritten);
}

WD_TEST(gate_rewrite_preserves_shared_ssn_aliases) {
    const std::vector<windroid::test_fixture::ServiceExport> services = {
        {"NtClose", 0x000F}, {"ZwClose", 0x000F},
        {"RtlGetNativeSystemInformation", 0x0036}, {"NtQuerySystemInformation", 0x0036},
    };
    LayoutFixture fixture = make_layout(services, true);
    WD_CHECK(fixture.image.has_value());
    WD_CHECK_EQ(fixture.scan.svc_stubs, std::size_t{4});
    WD_CHECK_EQ(fixture.scan.unique_ssn, std::size_t{2});
    const GateRewriteReport report = windroid::rewrite_service_stubs(fixture.mapped, *fixture.image);
    WD_CHECK_EQ(report.patched, std::size_t{4});
    WD_CHECK_EQ(report.skipped, std::size_t{0});
    for (const windroid::ServiceStub& stub : fixture.scan.stubs) {
        WD_CHECK_EQ(word_at(fixture.mapped, stub.rva + 4),
                    0xD4000001u | (std::uint32_t{stub.ssn} << 5));
    }
}

WD_TEST(gate_rewrite_skips_legacy_eight_byte_stub_layout) {
    const std::vector<windroid::test_fixture::ServiceExport> services = {
        {"NtAlpha", 0x0011}, {"NtBeta", 0x0022}, {"NtGamma", 0x0033},
    };
    LayoutFixture fixture = make_layout(services, false);
    WD_CHECK(fixture.image.has_value());
    const std::vector<std::byte> before = fixture.mapped;
    const GateRewriteReport report = windroid::rewrite_service_stubs(fixture.mapped, *fixture.image);
    WD_CHECK_EQ(report.requested, std::size_t{3});
    // The legacy fixture packs stubs every 8 bytes, so at most the final
    // zero-padded slot could qualify; the earlier slots must not be touched.
    WD_CHECK(report.patched < std::size_t{3});
    WD_CHECK(report.skipped >= std::size_t{2});
    WD_CHECK(std::find(report.skipped_names.begin(), report.skipped_names.end(), "NtAlpha") !=
             report.skipped_names.end());
    const windroid::ServiceStub& first = fixture.scan.stubs[0];
    WD_CHECK_EQ(word_at(fixture.mapped, first.rva),
                0xD4000001u | (std::uint32_t{first.ssn} << 5));
    WD_CHECK_EQ(word_at(fixture.mapped, first.rva + 4), windroid::kArm64RetEncoding);
    // No byte that belongs to an earlier legacy stub may change.
    for (std::size_t i = 0; i < 16; ++i) {
        WD_CHECK_EQ(fixture.mapped[i], before[i]);
        WD_CHECK_EQ(fixture.mapped[first.rva + i], before[first.rva + i]);
    }
}

WD_TEST(gate_rewrite_reverifies_mapped_bytes_before_patching) {
    const std::vector<windroid::test_fixture::ServiceExport> services = {
        {"NtAlpha", 0x0011}, {"NtBeta", 0x0022},
    };
    LayoutFixture fixture = make_layout(services, true);
    WD_CHECK(fixture.image.has_value());
    WD_CHECK_EQ(fixture.scan.stubs.size(), std::size_t{2});
    const std::uint32_t second_rva = fixture.scan.stubs[1].rva;
    fixture.mapped[second_rva + 8] = std::byte{0x7F};  // corrupt zero padding
    const std::uint32_t first_before = word_at(fixture.mapped, fixture.scan.stubs[0].rva);
    const GateRewriteReport report = windroid::rewrite_service_stubs(fixture.mapped, *fixture.image);
    WD_CHECK_EQ(report.patched, std::size_t{1});
    WD_CHECK_EQ(report.skipped, std::size_t{1});
    WD_CHECK_EQ(report.skipped_names.size(), std::size_t{1});
    WD_CHECK_EQ(report.skipped_names[0], std::string("NtBeta"));
    WD_CHECK_EQ(word_at(fixture.mapped, fixture.scan.stubs[0].rva), windroid::kArm64MovzX8Trap);
    WD_CHECK(first_before != windroid::kArm64MovzX8Trap);
    WD_CHECK_EQ(word_at(fixture.mapped, second_rva),
                0xD4000001u | (std::uint32_t{fixture.scan.stubs[1].ssn} << 5));
    WD_CHECK_EQ(word_at(fixture.mapped, second_rva + 8), 0x7Fu);  // untouched corrupted padding

    // A corrupted first instruction is refused as well.
    LayoutFixture other = make_layout(services, true);
    other.mapped[other.scan.stubs[0].rva] = std::byte{0x00};
    const GateRewriteReport other_report =
        windroid::rewrite_service_stubs(other.mapped, *other.image);
    WD_CHECK_EQ(other_report.patched, std::size_t{1});
    WD_CHECK_EQ(other_report.skipped, std::size_t{1});
    WD_CHECK_EQ(other_report.skipped_names[0], std::string("NtAlpha"));
}

WD_TEST(gate_rewrite_skips_stub_outside_mapped_buffer) {
    const std::vector<windroid::test_fixture::ServiceExport> services = {{"NtAlpha", 0x0011}};
    LayoutFixture fixture = make_layout(services, true);
    WD_CHECK(fixture.image.has_value());
    const std::uint32_t rva = fixture.scan.stubs[0].rva;
    std::vector<std::byte> tiny(rva + 8, std::byte{0});
    const GateRewriteReport report =
        windroid::apply_gate_rewrites(tiny, fixture.scan);
    WD_CHECK_EQ(report.patched, std::size_t{0});
    WD_CHECK_EQ(report.skipped, std::size_t{1});
    WD_CHECK(tiny == std::vector<std::byte>(rva + 8, std::byte{0}));
}

WD_TEST(gate_rewrite_accepts_aliases_sharing_one_real_slot) {
    const std::vector<windroid::test_fixture::ServiceExport> services = {
        {"NtClose", 0x000F}, {"ZwClose", 0x000F},
    };
    LayoutFixture fixture = make_layout(services, true);
    WD_CHECK(fixture.image.has_value());
    WD_CHECK_EQ(fixture.scan.stubs.size(), std::size_t{2});
    windroid::ServiceStubScan shared = fixture.scan;
    shared.stubs[1].rva = shared.stubs[0].rva;  // NtClose/ZwClose alias like real ntdll
    const std::uint32_t second_slot_rva = fixture.scan.stubs[1].rva;
    const std::uint32_t second_before = word_at(fixture.mapped, second_slot_rva);
    const GateRewriteReport report = windroid::apply_gate_rewrites(fixture.mapped, shared);
    WD_CHECK_EQ(report.requested, std::size_t{2});
    WD_CHECK_EQ(report.patched, std::size_t{2});
    WD_CHECK_EQ(report.skipped, std::size_t{0});
    WD_CHECK_EQ(report.patched_stubs[0].name, std::string("NtClose"));
    WD_CHECK_EQ(report.patched_stubs[1].name, std::string("ZwClose"));
    WD_CHECK_EQ(report.patched_stubs[1].rva, report.patched_stubs[0].rva);
    WD_CHECK_EQ(word_at(fixture.mapped, shared.stubs[0].rva), windroid::kArm64MovzX8Trap);
    WD_CHECK_EQ(word_at(fixture.mapped, second_slot_rva), second_before);  // untouched other slot

    // Same RVA with a conflicting SSN must never be counted as a shared patch.
    LayoutFixture conflict = make_layout(services, true);
    windroid::ServiceStubScan conflicting_scan = conflict.scan;
    conflicting_scan.stubs[1].rva = conflicting_scan.stubs[0].rva;
    conflicting_scan.stubs[1].ssn = 0x0010;
    const GateRewriteReport conflict_report =
        windroid::apply_gate_rewrites(conflict.mapped, conflicting_scan);
    WD_CHECK_EQ(conflict_report.patched, std::size_t{1});
    WD_CHECK_EQ(conflict_report.skipped, std::size_t{1});
    WD_CHECK_EQ(conflict_report.skipped_names[0], std::string("ZwClose"));
}
