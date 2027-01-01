// Service-stub scan over a parsed PE32+ image.
//
// Windows ARM64 user-mode service stubs observed in real ntdll.dll / win32u.dll
// images occupy a 16-byte aligned slot:
//     svc  #imm16      ; imm16 is the system service number
//     ret
//     <8 zero bytes>
// The scan is purely descriptive: it reports which named exports have that
// shape and whether each slot is well-formed. It never patches or executes
// guest code and it does not need a Windows image to be present at build time.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "windroid/pe_image.hpp"

namespace windroid {

inline constexpr std::size_t kServiceStubSlotSize = 16;
inline constexpr std::uint32_t kArm64RetEncoding = 0xD65F03C0u;

struct ServiceStub {
    std::string name;
    std::uint32_t ordinal = 0;
    std::uint32_t rva = 0;
    std::uint16_t ssn = 0;
    bool aligned_16 = false;   // RVA is 16-byte aligned
    bool returns = false;      // second instruction word is RET
    bool zero_padding = false; // bytes 8..15 of the slot are all zero
};

struct ServiceStubScan {
    std::size_t named_exports = 0;
    std::size_t svc_stubs = 0;
    std::size_t forwarders = 0;
    std::size_t non_stubs = 0;  // named, non-forwarder exports that are not SVC stubs
    std::size_t unique_ssn = 0;
    std::optional<std::uint16_t> min_ssn;
    std::optional<std::uint16_t> max_ssn;
    std::size_t aligned_slots = 0;
    std::size_t returning_stubs = 0;
    std::size_t zero_padded_stubs = 0;
    std::vector<ServiceStub> stubs;
};

// Classifies every named export of `image` in export-table order. Forwarders
// count as forwarders, not stubs. Aliases (several names sharing one SSN, such
// as NtClose/ZwClose) stay separate stubs but contribute one unique SSN.
ServiceStubScan scan_service_stubs(const PeImage& image);

}  // namespace windroid
