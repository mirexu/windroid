#include "windroid/arm64.hpp"

namespace windroid::arm64 {

std::optional<std::uint16_t> decode_service_stub(std::span<const std::byte> code) noexcept {
    if (code.size() < 4) {
        return std::nullopt;
    }
    const std::uint32_t instruction =
        static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(code[0])) |
        (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(code[1])) << 8) |
        (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(code[2])) << 16) |
        (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(code[3])) << 24);
    return svc_immediate(instruction);
}

}  // namespace windroid::arm64
