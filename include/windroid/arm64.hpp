// ARM64 instruction helpers used by the service-number binder.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace windroid::arm64 {

// SVC <imm16>: 0xD4000001 | (imm16 << 5). Immediate lives in bits [20:5].
inline constexpr std::uint32_t kSvcEncoding = 0xD4000001u;
inline constexpr std::uint32_t kSvcMask = 0xFFE0001Fu;

constexpr bool is_svc(std::uint32_t instruction) noexcept {
    return (instruction & kSvcMask) == kSvcEncoding;
}

constexpr std::optional<std::uint16_t> svc_immediate(std::uint32_t instruction) noexcept {
    if (!is_svc(instruction)) {
        return std::nullopt;
    }
    return static_cast<std::uint16_t>((instruction >> 5) & 0xFFFFu);
}

// Windows ARM64 user-mode service stubs start with `svc #imm16` followed by a
// return; the immediate is the system service number for the running Windows
// build. Returns the service number when `code` begins with such an SVC.
//
// If a real image is ever observed with a different prologue (e.g. BTI), do
// not guess here: capture the sample, update ADR-0005 and the tests first.
std::optional<std::uint16_t> decode_service_stub(std::span<const std::byte> code) noexcept;

}  // namespace windroid::arm64
