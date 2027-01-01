#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "framework.hpp"
#include "pe_fixture.hpp"
#include "windroid/pe_image.hpp"
#include "windroid/service_stub_scan.hpp"

using namespace windroid;
using namespace windroid::test_fixture;

namespace {

constexpr std::uint32_t encode_svc(std::uint16_t imm16) noexcept {
    return 0xD4000001u | (static_cast<std::uint32_t>(imm16) << 5);
}

std::optional<PeImage> parse_image(std::vector<std::byte>& bytes) {
    PeError error = PeError::None;
    auto image = PeImage::parse(bytes, &error);
    WD_CHECK(image.has_value());
    return image;
}

}  // namespace

WD_TEST(service_stub_scan_classifies_synthetic_exports) {
    auto bytes = make_test_pe();
    const auto image = parse_image(bytes);
    if (!image) {
        return;
    }
    const auto scan = scan_service_stubs(*image);

    WD_CHECK_EQ(scan.named_exports, std::size_t{4});
    WD_CHECK_EQ(scan.svc_stubs, std::size_t{2});
    WD_CHECK_EQ(scan.forwarders, std::size_t{1});
    WD_CHECK_EQ(scan.non_stubs, std::size_t{1});
    WD_CHECK_EQ(scan.unique_ssn, std::size_t{2});
    WD_CHECK(scan.min_ssn.has_value());
    WD_CHECK(scan.max_ssn.has_value());
    WD_CHECK_EQ(*scan.min_ssn, std::uint16_t{42});
    WD_CHECK_EQ(*scan.max_ssn, std::uint16_t{43});
    WD_CHECK_EQ(scan.aligned_slots, std::size_t{2});
    WD_CHECK_EQ(scan.returning_stubs, std::size_t{2});
    WD_CHECK_EQ(scan.zero_padded_stubs, std::size_t{2});
    WD_CHECK_EQ(scan.stubs.size(), std::size_t{2});

    const auto& alpha = scan.stubs[0];
    WD_CHECK_EQ(alpha.name, std::string{"NtAlpha"});
    WD_CHECK_EQ(alpha.ordinal, std::uint32_t{5});
    WD_CHECK_EQ(alpha.rva, kRvaAlpha);
    WD_CHECK_EQ(alpha.ssn, std::uint16_t{42});
    WD_CHECK(alpha.aligned_16);
    WD_CHECK(alpha.returns);
    WD_CHECK(alpha.zero_padding);

    const auto& beta = scan.stubs[1];
    WD_CHECK_EQ(beta.name, std::string{"NtBeta"});
    WD_CHECK_EQ(beta.ordinal, std::uint32_t{8});
    WD_CHECK_EQ(beta.rva, kRvaBeta);
    WD_CHECK_EQ(beta.ssn, std::uint16_t{43});
}

WD_TEST(service_stub_scan_flags_malformed_slot_and_unaligned_stub) {
    auto bytes = make_test_pe();
    // NtAlpha: replace RET with NOP and dirty the padding.
    put32(bytes, kCodeRaw + 4, 0xD503201Fu);
    put32(bytes, kCodeRaw + 8, 0x00000001u);
    // NtBeta: move the svc to RVA 0x1358 (4-byte but not 16-byte aligned).
    put32(bytes, kFunctionsRaw + 12, kRvaBeta + 8);
    put32(bytes, kRvaBeta + 8 - kRawToRva, encode_svc(43));
    put32(bytes, kRvaBeta + 12 - kRawToRva, kArm64RetEncoding);

    const auto image = parse_image(bytes);
    if (!image) {
        return;
    }
    const auto scan = scan_service_stubs(*image);

    WD_CHECK_EQ(scan.svc_stubs, std::size_t{2});
    WD_CHECK_EQ(scan.aligned_slots, std::size_t{1});
    WD_CHECK_EQ(scan.returning_stubs, std::size_t{1});
    WD_CHECK_EQ(scan.zero_padded_stubs, std::size_t{1});
    WD_CHECK(scan.stubs[0].aligned_16);
    WD_CHECK(!scan.stubs[0].returns);
    WD_CHECK(!scan.stubs[0].zero_padding);
    WD_CHECK(!scan.stubs[1].aligned_16);
    WD_CHECK(scan.stubs[1].returns);
    WD_CHECK(scan.stubs[1].zero_padding);
    WD_CHECK_EQ(scan.stubs[1].rva, kRvaBeta + 8);
}

WD_TEST(service_stub_scan_counts_aliases_as_one_unique_ssn) {
    auto bytes = make_test_pe();
    // Point NtBeta's first instruction at SSN 42 as well (Nt/Zw-style alias).
    put32(bytes, kRvaBeta - kRawToRva, encode_svc(42));

    const auto image = parse_image(bytes);
    if (!image) {
        return;
    }
    const auto scan = scan_service_stubs(*image);

    WD_CHECK_EQ(scan.svc_stubs, std::size_t{2});
    WD_CHECK_EQ(scan.unique_ssn, std::size_t{1});
    WD_CHECK_EQ(*scan.min_ssn, std::uint16_t{42});
    WD_CHECK_EQ(*scan.max_ssn, std::uint16_t{42});
}
