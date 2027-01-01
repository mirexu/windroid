#include "windroid/gate_stub.hpp"

#include <algorithm>
#include <cstdint>

#include "windroid/arm64.hpp"

namespace windroid {
namespace {

std::uint32_t read_le32(std::span<const std::byte> bytes, std::size_t at) noexcept {
    return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[at])) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[at + 1])) << 8) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[at + 2])) << 16) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[at + 3])) << 24);
}

}  // namespace

std::array<std::byte, kServiceStubSlotSize> encode_gate_stub_slot(std::uint16_t ssn) noexcept {
    std::array<std::byte, kServiceStubSlotSize> slot{};
    const std::uint32_t words[3] = {
        kArm64MovzX8Trap,
        arm64::kSvcEncoding | (static_cast<std::uint32_t>(ssn) << 5),
        kArm64RetEncoding,
    };
    for (std::size_t i = 0; i < 3; ++i) {
        for (std::size_t b = 0; b < 4; ++b) {
            slot[i * 4 + b] = static_cast<std::byte>((words[i] >> (8u * b)) & 0xFFu);
        }
    }
    return slot;
}

GateRewriteReport apply_gate_rewrites(std::span<std::byte> mapped_image,
                                      const ServiceStubScan& scan) {
    GateRewriteReport report;
    report.requested = scan.stubs.size();
    report.patched_stubs.reserve(scan.stubs.size());
    for (const ServiceStub& stub : scan.stubs) {
        auto skip = [&report, &stub]() { report.skipped_names.push_back(stub.name); };
        if (!stub.aligned_16 || !stub.returns || !stub.zero_padding) {
            skip();
            continue;
        }
        if (stub.rva > mapped_image.size() ||
            mapped_image.size() - stub.rva < kServiceStubSlotSize) {
            skip();
            continue;
        }
        const auto slot = mapped_image.subspan(stub.rva, kServiceStubSlotSize);
        // Real ntdll.dll exports Nt* and Zw* aliases that point at the same
        // 16-byte stub. Within one rewrite pass, a later alias of a slot we
        // already rewrote is accepted when the mapped bytes are still exactly
        // the gate slot for the same SSN (it shares the rewritten stub).
        bool shared_with_patched_slot = false;
        for (const GateStubPatch& patch : report.patched_stubs) {
            if (patch.rva != stub.rva) {
                continue;
            }
            const auto encoded = encode_gate_stub_slot(patch.ssn);
            const bool bytes_match = patch.ssn == stub.ssn &&
                                     std::equal(encoded.begin(), encoded.end(), slot.begin());
            if (bytes_match) {
                ++report.patched;
                report.patched_stubs.push_back(GateStubPatch{stub.name, stub.rva, stub.ssn});
                shared_with_patched_slot = true;
            }
            break;
        }
        if (shared_with_patched_slot) {
            continue;
        }
        for (const GateStubPatch& patch : report.patched_stubs) {
            if (patch.rva == stub.rva) {
                skip();
                shared_with_patched_slot = true;
                break;
            }
        }
        if (shared_with_patched_slot) {
            continue;
        }
        const std::optional<std::uint16_t> decoded = arm64::svc_immediate(read_le32(slot, 0));
        if (!decoded || *decoded != stub.ssn || read_le32(slot, 4) != kArm64RetEncoding) {
            skip();
            continue;
        }
        bool zero_padding = true;
        for (std::size_t i = 8; i < kServiceStubSlotSize; ++i) {
            if (slot[i] != std::byte{0}) {
                zero_padding = false;
                break;
            }
        }
        if (!zero_padding) {
            skip();
            continue;
        }
        const auto encoded = encode_gate_stub_slot(stub.ssn);
        std::copy(encoded.begin(), encoded.end(), slot.begin());
        ++report.patched;
        report.patched_stubs.push_back(GateStubPatch{stub.name, stub.rva, stub.ssn});
    }
    report.skipped = report.skipped_names.size();
    return report;
}

GateRewriteReport rewrite_service_stubs(std::span<std::byte> mapped_image, const PeImage& image) {
    const ServiceStubScan scan = scan_service_stubs(image);
    return apply_gate_rewrites(mapped_image, scan);
}

}  // namespace windroid
