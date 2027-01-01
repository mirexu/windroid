#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "windroid/pe_image.hpp"

// Synthetic PE32+ ARM64 image used by the host tests. Layout (file offsets):
//
//   0x000  DOS header (e_lfanew = 0x40)
//   0x040  PE signature "PE\0\0"
//   0x044  COFF header (machine 0xAA64, 1 section, optional header size 240)
//   0x058  PE32+ optional header (export directory -> RVA 0x1000, size 0x40)
//   0x148  one section ".rdata": VA 0x1000, vsize 0x3000, raw 0x200..0x11FF
//   0x200  export directory (RVA 0x1000)
//   0x228  forwarder string "NTDLL.RtlForward\0" (RVA 0x1028)
//   0x300  export address table, 4 entries (RVA 0x1100)
//   0x320  export name pointer table, 4 entries (RVA 0x1120)
//   0x340  export ordinal table, 4 entries (RVA 0x1140)
//   0x360  "NtAlpha\0"      (RVA 0x1160)
//   0x370  "NtForwarded\0"  (RVA 0x1170)
//   0x380  "test.dll\0"     (RVA 0x1180)
//   0x390  "NtNoStub\0"     (RVA 0x1190)
//   0x3A0  "NtBeta\0"       (RVA 0x11A0)
//   0x500  code (RVA 0x1300): NtAlpha = svc #42; ret
//   0x540  code (RVA 0x1340): NtNoStub = ret (not a service stub)
//   0x550  code (RVA 0x1350): NtBeta = svc #43; ret
//
// Exports: NtAlpha(ord 5), NtForwarded(ord 7, forwarder), NtNoStub(ord 6),
// NtBeta(ord 8).

namespace windroid::test_fixture {

constexpr std::uint32_t kFileSize = 0x1200;
constexpr std::uint32_t kE_lfanew = 0x40;
constexpr std::uint32_t kCoffOffset = 0x44;
constexpr std::uint32_t kOptionalOffset = 0x58;
constexpr std::uint32_t kSectionTableOffset = 0x148;
constexpr std::uint32_t kExportDirectoryRaw = 0x200;
constexpr std::uint32_t kExportRva = 0x1000;
constexpr std::uint32_t kExportSize = 0x40;
constexpr std::uint32_t kForwarderRva = 0x1028;
constexpr std::uint32_t kFunctionsRaw = 0x300;
constexpr std::uint32_t kNamesRaw = 0x320;
constexpr std::uint32_t kOrdinalsRaw = 0x340;
constexpr std::uint32_t kCodeRaw = 0x500;
constexpr std::uint32_t kRawToRva = 0xE00;  // rva = raw + 0xE00 for the section
constexpr std::uint32_t kRvaAlpha = 0x1300;
constexpr std::uint32_t kRvaNoStub = 0x1340;
constexpr std::uint32_t kRvaBeta = 0x1350;
constexpr std::uint64_t kImageBase = 0x140000000ull;

inline void put16(std::vector<std::byte>& bytes, std::size_t offset, std::uint16_t value) {
    bytes[offset] = std::byte{static_cast<unsigned char>(value & 0xFFu)};
    bytes[offset + 1] = std::byte{static_cast<unsigned char>((value >> 8) & 0xFFu)};
}

inline void put32(std::vector<std::byte>& bytes, std::size_t offset, std::uint32_t value) {
    for (int i = 0; i < 4; ++i) {
        bytes[offset + static_cast<std::size_t>(i)] =
            std::byte{static_cast<unsigned char>((value >> (8 * i)) & 0xFFu)};
    }
}

inline void put64(std::vector<std::byte>& bytes, std::size_t offset, std::uint64_t value) {
    for (int i = 0; i < 8; ++i) {
        bytes[offset + static_cast<std::size_t>(i)] =
            std::byte{static_cast<unsigned char>((value >> (8 * i)) & 0xFFu)};
    }
}

inline void put_string(std::vector<std::byte>& bytes, std::size_t offset, const char* text) {
    const std::size_t length = std::strlen(text);
    for (std::size_t i = 0; i <= length; ++i) {
        bytes[offset + i] = std::byte{static_cast<unsigned char>(text[i])};
    }
}

inline std::vector<std::byte> make_test_pe() {
    std::vector<std::byte> bytes(kFileSize, std::byte{0});

    // DOS header.
    bytes[0] = std::byte{'M'};
    bytes[1] = std::byte{'Z'};
    put32(bytes, 0x3C, kE_lfanew);

    // PE signature + COFF header.
    put32(bytes, kE_lfanew, 0x00004550u);
    put16(bytes, kCoffOffset + 0, 0xAA64u);  // Machine: ARM64
    put16(bytes, kCoffOffset + 2, 1);        // NumberOfSections
    put16(bytes, kCoffOffset + 16, 240);     // SizeOfOptionalHeader
    put16(bytes, kCoffOffset + 18, 0x2022u); // Characteristics: EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    // PE32+ optional header.
    put16(bytes, kOptionalOffset + 0, 0x020Bu);          // Magic: PE32+
    put32(bytes, kOptionalOffset + 16, kRvaAlpha);       // AddressOfEntryPoint
    put64(bytes, kOptionalOffset + 24, kImageBase);      // ImageBase
    put32(bytes, kOptionalOffset + 32, 0x1000u);         // SectionAlignment
    put32(bytes, kOptionalOffset + 36, 0x200u);          // FileAlignment
    put16(bytes, kOptionalOffset + 40, 10);              // MajorOperatingSystemVersion
    put16(bytes, kOptionalOffset + 48, 10);              // MajorSubsystemVersion
    put32(bytes, kOptionalOffset + 56, 0x5000u);         // SizeOfImage
    put32(bytes, kOptionalOffset + 60, 0x200u);          // SizeOfHeaders
    put16(bytes, kOptionalOffset + 68, 3);               // Subsystem: console
    put32(bytes, kOptionalOffset + 108, 16);             // NumberOfRvaAndSizes
    put32(bytes, kOptionalOffset + 112, kExportRva);     // DataDirectory[0].VirtualAddress
    put32(bytes, kOptionalOffset + 116, kExportSize);    // DataDirectory[0].Size

    // One section: .rdata.
    put_string(bytes, kSectionTableOffset + 0, ".rdata");
    put32(bytes, kSectionTableOffset + 8, 0x3000u);      // VirtualSize
    put32(bytes, kSectionTableOffset + 12, 0x1000u);     // VirtualAddress
    put32(bytes, kSectionTableOffset + 16, 0x1000u);     // SizeOfRawData
    put32(bytes, kSectionTableOffset + 20, 0x200u);      // PointerToRawData

    // Export directory at RVA 0x1000 (raw 0x200).
    put32(bytes, kExportDirectoryRaw + 0x0C, 0x1180u);   // Name -> "test.dll"
    put32(bytes, kExportDirectoryRaw + 0x10, 5);         // Base ordinal
    put32(bytes, kExportDirectoryRaw + 0x14, 4);         // NumberOfFunctions
    put32(bytes, kExportDirectoryRaw + 0x18, 4);         // NumberOfNames
    put32(bytes, kExportDirectoryRaw + 0x1C, 0x1100u);   // AddressOfFunctions
    put32(bytes, kExportDirectoryRaw + 0x20, 0x1120u);   // AddressOfNames
    put32(bytes, kExportDirectoryRaw + 0x24, 0x1140u);   // AddressOfNameOrdinals
    put_string(bytes, kForwarderRva - kRawToRva, "NTDLL.RtlForward");

    // Export address table.
    put32(bytes, kFunctionsRaw + 0, kRvaAlpha);
    put32(bytes, kFunctionsRaw + 4, kRvaNoStub);
    put32(bytes, kFunctionsRaw + 8, kForwarderRva);
    put32(bytes, kFunctionsRaw + 12, kRvaBeta);

    // Export name pointer table.
    put32(bytes, kNamesRaw + 0, 0x1160u);  // NtAlpha
    put32(bytes, kNamesRaw + 4, 0x1170u);  // NtForwarded
    put32(bytes, kNamesRaw + 8, 0x1190u);  // NtNoStub
    put32(bytes, kNamesRaw + 12, 0x11A0u); // NtBeta

    // Ordinal index table (index into the function table).
    put16(bytes, kOrdinalsRaw + 0, 0);  // NtAlpha   -> function 0
    put16(bytes, kOrdinalsRaw + 2, 2);  // NtForwarded -> function 2 (forwarder)
    put16(bytes, kOrdinalsRaw + 4, 1);  // NtNoStub  -> function 1 (ret only)
    put16(bytes, kOrdinalsRaw + 6, 3);  // NtBeta    -> function 3

    // Names.
    put_string(bytes, 0x360, "NtAlpha");
    put_string(bytes, 0x370, "NtForwarded");
    put_string(bytes, 0x380, "test.dll");
    put_string(bytes, 0x390, "NtNoStub");
    put_string(bytes, 0x3A0, "NtBeta");

    // Code: svc #42; ret | ret | svc #43; ret
    put32(bytes, kCodeRaw + 0, 0xD4000541u);
    put32(bytes, kCodeRaw + 4, 0xD65F03C0u);
    put32(bytes, 0x540, 0xD65F03C0u);
    put32(bytes, 0x544, 0xD65F03C0u);
    put32(bytes, 0x550, 0xD4000561u);
    put32(bytes, 0x554, 0xD65F03C0u);

    return bytes;
}

// One export in the generic synthetic service image below.
struct ServiceExport {
    std::string name;
    std::uint16_t ssn = 0;
};

// Builds a synthetic PE32+ ARM64 image that exports `services` (1..32), each
// pointing at a two-instruction stub `svc #ssn; ret`. Service numbers are
// whatever the caller supplies, so tests can permute them freely and prove
// that nothing hardcodes Windows' real SSN layout.
//
// Layout (file offsets):
//   0x000  DOS/PE headers, one section ".rdata" (VA 0x1000, raw 0x200..)
//   0x200  export directory (RVA 0x1000, size 0x28)
//   0x500  export address table  (RVA 0x1300), N entries
//   0x700  export name table     (RVA 0x1500), N entries
//   0x900  export ordinal table  (RVA 0x1700), N entries (ordinal i -> i)
//   0xA00  DLL name then export names (NUL-terminated, RVA = raw + 0xE00)
//   after strings: code stubs, 8 bytes each: svc #ssn; ret
inline std::vector<std::byte> make_service_pe(const std::vector<ServiceExport>& services,
                                              std::string_view dll_name = "svc.dll",
                                              bool real_stub_slots = false) {
    constexpr std::uint32_t kServiceRawToRva = 0xE00;
    constexpr std::uint32_t kServiceExportRaw = 0x200;
    constexpr std::uint32_t kServiceFuncsRaw = 0x500;
    constexpr std::uint32_t kServiceNamesRaw = 0x700;
    constexpr std::uint32_t kServiceOrdinalsRaw = 0x900;
    constexpr std::uint32_t kServiceStringsRaw = 0xA00;

    const std::size_t count = services.size();
    if (count == 0 || count > 32) {
        return {};
    }

    auto align_up = [](std::uint32_t value, std::uint32_t alignment) {
        return (value + alignment - 1) / alignment * alignment;
    };

    const std::string dll(dll_name);
    std::uint32_t cursor = kServiceStringsRaw;
    const std::uint32_t dll_name_offset = cursor;
    cursor += static_cast<std::uint32_t>(dll.size()) + 1;
    std::vector<std::uint32_t> name_offsets;
    name_offsets.reserve(count);
    for (const ServiceExport& service : services) {
        name_offsets.push_back(cursor);
        cursor += static_cast<std::uint32_t>(service.name.size()) + 1;
    }
    const std::uint32_t code_raw = align_up(cursor + 16, 16);
    const std::uint32_t slot_size = real_stub_slots ? 16u : 8u;
    const std::uint32_t file_size =
        align_up(code_raw + slot_size * static_cast<std::uint32_t>(count), 0x200);
    const std::uint32_t code_rva = code_raw + kServiceRawToRva;
    const std::uint32_t size_of_image =
        align_up(code_rva + slot_size * static_cast<std::uint32_t>(count), 0x1000);

    std::vector<std::byte> bytes(file_size, std::byte{0});

    // DOS header.
    bytes[0] = std::byte{'M'};
    bytes[1] = std::byte{'Z'};
    put32(bytes, 0x3C, kE_lfanew);

    // PE signature + COFF header.
    put32(bytes, kE_lfanew, 0x00004550u);
    put16(bytes, kCoffOffset + 0, 0xAA64u);   // Machine: ARM64
    put16(bytes, kCoffOffset + 2, 1);         // NumberOfSections
    put16(bytes, kCoffOffset + 16, 240);      // SizeOfOptionalHeader
    put16(bytes, kCoffOffset + 18, 0x2022u);  // Characteristics

    // PE32+ optional header.
    put16(bytes, kOptionalOffset + 0, 0x020Bu);  // Magic: PE32+
    put32(bytes, kOptionalOffset + 16, code_rva);  // AddressOfEntryPoint
    put64(bytes, kOptionalOffset + 24, kImageBase);
    put32(bytes, kOptionalOffset + 32, 0x1000u);  // SectionAlignment
    put32(bytes, kOptionalOffset + 36, 0x200u);   // FileAlignment
    put16(bytes, kOptionalOffset + 40, 10);       // MajorOperatingSystemVersion
    put16(bytes, kOptionalOffset + 48, 10);       // MajorSubsystemVersion
    put32(bytes, kOptionalOffset + 56, size_of_image);  // SizeOfImage
    put32(bytes, kOptionalOffset + 60, 0x200u);   // SizeOfHeaders
    put16(bytes, kOptionalOffset + 68, 3);        // Subsystem: console
    put32(bytes, kOptionalOffset + 108, 16);      // NumberOfRvaAndSizes
    put32(bytes, kOptionalOffset + 112, 0x1000u); // DataDirectory[0] export RVA
    put32(bytes, kOptionalOffset + 116, 0x28u);   // DataDirectory[0] export size

    // One section: .rdata.
    put_string(bytes, kSectionTableOffset + 0, ".rdata");
    put32(bytes, kSectionTableOffset + 8, size_of_image - 0x1000u); // VirtualSize
    put32(bytes, kSectionTableOffset + 12, 0x1000u);                // VirtualAddress
    put32(bytes, kSectionTableOffset + 16, file_size - 0x200u);     // SizeOfRawData
    put32(bytes, kSectionTableOffset + 20, 0x200u);                 // PointerToRawData
    // CNT_INITIALIZED_DATA | MEM_EXECUTE | MEM_READ: the synthetic service
    // stubs live in this section and serve as the image entry point.
    put32(bytes, kSectionTableOffset + 36, 0x60000040u);            // Characteristics

    // Export directory.
    put32(bytes, kServiceExportRaw + 0x0C, dll_name_offset + kServiceRawToRva);  // Name
    put32(bytes, kServiceExportRaw + 0x10, 1);                            // Base ordinal
    put32(bytes, kServiceExportRaw + 0x14, static_cast<std::uint32_t>(count));  // NumberOfFunctions
    put32(bytes, kServiceExportRaw + 0x18, static_cast<std::uint32_t>(count));  // NumberOfNames
    put32(bytes, kServiceExportRaw + 0x1C, kServiceFuncsRaw + kServiceRawToRva);        // AddressOfFunctions
    put32(bytes, kServiceExportRaw + 0x20, kServiceNamesRaw + kServiceRawToRva);        // AddressOfNames
    put32(bytes, kServiceExportRaw + 0x24, kServiceOrdinalsRaw + kServiceRawToRva);     // AddressOfNameOrdinals

    put_string(bytes, dll_name_offset, dll.c_str());

    for (std::size_t i = 0; i < count; ++i) {
        const std::uint32_t index = static_cast<std::uint32_t>(i);
        const std::uint32_t stub_rva = code_rva + slot_size * index;
        put32(bytes, kServiceFuncsRaw + 4 * index, stub_rva);
        put32(bytes, kServiceNamesRaw + 4 * index, name_offsets[i] + kServiceRawToRva);
        put16(bytes, kServiceOrdinalsRaw + 2 * index, static_cast<std::uint16_t>(index));
        put_string(bytes, name_offsets[i], services[i].name.c_str());
        // SVC #ssn : 0xD4000001 | (imm16 << 5); then RET.
        put32(bytes, code_raw + slot_size * index,
              0xD4000001u | (static_cast<std::uint32_t>(services[i].ssn) << 5));
        put32(bytes, code_raw + slot_size * index + 4, 0xD65F03C0u);
        // With real_stub_slots the remaining 8 bytes stay zero, matching the
        // observed Windows ARM64 ntdll/win32u layout (svc; ret; .zero 8).
    }

    return bytes;
}

// Parses the synthetic service image into a PeImage ready for SyscallTable.
inline std::optional<PeImage> make_service_image(const std::vector<ServiceExport>& services,
                                                 std::string_view dll_name = "svc.dll",
                                                 bool real_stub_slots = false) {
    const std::vector<std::byte> bytes = make_service_pe(services, dll_name, real_stub_slots);
    if (bytes.empty()) {
        return std::nullopt;
    }
    return PeImage::parse(bytes);
}

}  // namespace windroid::test_fixture
