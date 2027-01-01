#include "windroid/service_stub_scan.hpp"

#include <algorithm>
#include <cstdint>

#include "windroid/arm64.hpp"

namespace windroid {

namespace {

std::uint32_t read_le32(std::span<const std::byte> bytes) noexcept {
    return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[0])) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[1])) << 8) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[2])) << 16) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[3])) << 24);
}

}  // namespace

ServiceStubScan scan_service_stubs(const PeImage& image) {
    ServiceStubScan scan;
    scan.named_exports = image.exports().size();
    std::vector<std::uint16_t> ssns;
    ssns.reserve(image.exports().size());

    for (const PeExport& entry : image.exports()) {
        if (entry.forwarder) {
            ++scan.forwarders;
            continue;
        }
        const auto head = image.view_rva(entry.rva, 4);
        if (!head) {
            ++scan.non_stubs;
            continue;
        }
        const auto ssn = arm64::decode_service_stub(*head);
        if (!ssn) {
            ++scan.non_stubs;
            continue;
        }

        ServiceStub stub;
        stub.name = entry.name;
        stub.ordinal = entry.ordinal;
        stub.rva = entry.rva;
        stub.ssn = *ssn;
        stub.aligned_16 = (entry.rva % kServiceStubSlotSize) == 0;
        const auto slot = image.view_rva(entry.rva, kServiceStubSlotSize);
        if (slot) {
            stub.returns = read_le32(slot->subspan(4, 4)) == kArm64RetEncoding;
            bool zero = true;
            for (std::size_t i = 8; i < kServiceStubSlotSize; ++i) {
                if ((*slot)[i] != std::byte{0}) {
                    zero = false;
                    break;
                }
            }
            stub.zero_padding = zero;
        }

        ++scan.svc_stubs;
        if (stub.aligned_16) {
            ++scan.aligned_slots;
        }
        if (stub.returns) {
            ++scan.returning_stubs;
        }
        if (stub.zero_padding) {
            ++scan.zero_padded_stubs;
        }
        if (!scan.min_ssn || stub.ssn < *scan.min_ssn) {
            scan.min_ssn = stub.ssn;
        }
        if (!scan.max_ssn || stub.ssn > *scan.max_ssn) {
            scan.max_ssn = stub.ssn;
        }
        ssns.push_back(stub.ssn);
        scan.stubs.push_back(std::move(stub));
    }

    std::sort(ssns.begin(), ssns.end());
    ssns.erase(std::unique(ssns.begin(), ssns.end()), ssns.end());
    scan.unique_ssn = ssns.size();
    return scan;
}

}  // namespace windroid
