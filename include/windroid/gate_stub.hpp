// Load-time gate rewriting for real Windows ARM64 service stubs.
//
// Real ntdll.dll / win32u.dll service stubs (validated against Windows 11
// build 26300 on this project's research images) are 16-byte aligned slots:
//     svc #imm16      ; imm16 = system service number (SSN)
//     ret
//     <8 zero bytes>
// They do not touch x8, while WinDroid's inherited seccomp filter can only
// trap Linux syscall nr 18 (x8 == 18). The rewrite keeps the real SSN in the
// SVC immediate and uses the slot's spare bytes:
//     movz x8, #18    ; x8 = 18 (Linux seccomp trap selector)
//     svc  #imm16     ; original SSN, unchanged
//     ret
//     <4 zero bytes>
// This fits inside the existing 16-byte slot without moving any export or
// changing its RVA. The SSN is therefore still read from the instruction at
// the trap PC, and SyscallTable::bind_image can keep binding by export name.
//
// The rewrite is descriptive data plus a pure mapped-image transformer: it
// never executes guest code and is host-testable on every platform.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "windroid/pe_image.hpp"
#include "windroid/service_stub_scan.hpp"

namespace windroid {

// MOVZ X8, #18 (LSL #0): 0xD2800000 | (18 << 5) | 8.
inline constexpr std::uint32_t kArm64MovzX8Trap = 0xD2800248u;

struct GateStubPatch {
    std::string name;
    std::uint32_t rva = 0;
    std::uint16_t ssn = 0;
};

struct GateRewriteReport {
    std::size_t requested = 0;
    std::size_t patched = 0;
    std::size_t skipped = 0;
    std::vector<GateStubPatch> patched_stubs;
    std::vector<std::string> skipped_names;
};

// Encodes one 16-byte gated slot: movz x8,#18; svc #ssn; ret; zero word.
std::array<std::byte, kServiceStubSlotSize> encode_gate_stub_slot(std::uint16_t ssn) noexcept;

// Applies the gate rewrite to every well-formed stub reported by `scan` inside
// a mapped (RVA-layout) image. A stub is rewritten only if it is 16-byte
// aligned, is followed by RET and zero padding, lies fully inside
// `mapped_image`, and its first word still decodes to the same SSN. Anything
// else is skipped and named in the report; nothing is overwritten partially.
GateRewriteReport apply_gate_rewrites(std::span<std::byte> mapped_image,
                                      const ServiceStubScan& scan);

// Convenience overload that scans `image` first.
GateRewriteReport rewrite_service_stubs(std::span<std::byte> mapped_image, const PeImage& image);

}  // namespace windroid
