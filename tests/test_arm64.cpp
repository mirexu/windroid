#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "framework.hpp"
#include "windroid/arm64.hpp"

using namespace windroid;

namespace {

constexpr std::uint32_t kSvc0 = 0xD4000001u;  // svc #0

constexpr std::uint32_t encode_svc(std::uint16_t imm16) noexcept {
    return kSvc0 | (static_cast<std::uint32_t>(imm16) << 5);
}

std::array<std::byte, 4> le_bytes(std::uint32_t word) {
    return {std::byte{static_cast<unsigned char>(word & 0xFFu)},
            std::byte{static_cast<unsigned char>((word >> 8) & 0xFFu)},
            std::byte{static_cast<unsigned char>((word >> 16) & 0xFFu)},
            std::byte{static_cast<unsigned char>((word >> 24) & 0xFFu)}};
}

}  // namespace

WD_TEST(arm64_svc_immediate_decoding) {
    WD_CHECK(arm64::is_svc(kSvc0));
    WD_CHECK_EQ(arm64::svc_immediate(kSvc0), std::optional<std::uint16_t>{std::uint16_t{0}});
    WD_CHECK_EQ(arm64::svc_immediate(encode_svc(0x1234)), std::optional<std::uint16_t>{std::uint16_t{0x1234}});
    WD_CHECK_EQ(arm64::svc_immediate(encode_svc(0xFFFF)), std::optional<std::uint16_t>{std::uint16_t{0xFFFF}});
}

WD_TEST(arm64_non_service_instructions_are_rejected) {
    // RET and NOP must never be mistaken for a service stub.
    WD_CHECK(!arm64::is_svc(0xD65F03C0u));
    WD_CHECK(!arm64::svc_immediate(0xD65F03C0u).has_value());
    WD_CHECK(!arm64::is_svc(0xD503201Fu));
    // A different low opcode field (HVC has 0b00010) is not the Windows SVC.
    WD_CHECK(!arm64::is_svc(0xD4000002u));
    // The fixed low five bits of SVC are 00001; any other value is rejected.
    WD_CHECK(!arm64::is_svc(0xD4000003u));
    WD_CHECK(!arm64::is_svc(0xD4000001u | 0x02u));
    // BRK (0xD4200000) must not pass. The imm16 field itself is free, so
    // setting bits in [20:5] stays a valid SVC.
    WD_CHECK(!arm64::is_svc(0xD4200001u));
    WD_CHECK(arm64::is_svc(0xD4000001u | (1u << 5) | (0xFu << 17)));
}

WD_TEST(arm64_decode_service_stub_reads_little_endian_first_instruction) {
    const auto bytes = le_bytes(encode_svc(42));
    WD_CHECK_EQ(arm64::decode_service_stub(bytes), std::optional<std::uint16_t>{std::uint16_t{42}});

    const auto max_bytes = le_bytes(encode_svc(0xFFFF));
    WD_CHECK_EQ(arm64::decode_service_stub(max_bytes), std::optional<std::uint16_t>{std::uint16_t{0xFFFF}});

    const auto ret = le_bytes(0xD65F03C0u);
    WD_CHECK(!arm64::decode_service_stub(ret).has_value());

    WD_CHECK(!arm64::decode_service_stub(std::span<const std::byte>{}).has_value());
    WD_CHECK(!arm64::decode_service_stub(std::span<const std::byte>(bytes.data(), 3)).has_value());
}
