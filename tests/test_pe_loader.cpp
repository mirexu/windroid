#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "framework.hpp"
#include "hello_pe_fixture.hpp"
#include "pe_fixture.hpp"
#include "windroid/pe_loader.hpp"

using namespace windroid;
using namespace windroid::test_fixture;

namespace {

std::uint32_t load32(const std::vector<std::byte>& bytes, std::size_t at) {
    return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[at])) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[at + 1])) << 8) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[at + 2])) << 16) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[at + 3])) << 24);
}

std::uint64_t load64(const std::vector<std::byte>& bytes, std::size_t at) {
    return static_cast<std::uint64_t>(load32(bytes, at)) |
           (static_cast<std::uint64_t>(load32(bytes, at + 4)) << 32);
}

std::optional<std::uint32_t> synthetic_export_rva(const PeImage& pe_image,
                                                  const std::string& name) {
    const std::vector<std::byte> image(pe_image.data().begin(), pe_image.data().end());
    if (image.size() < 0x40 || load32(image, 0) != 0x00005A4Du) {
        return std::nullopt;
    }
    const std::size_t e_lfanew = load32(image, 0x3C);
    if (e_lfanew + 24 > image.size() || load32(image, e_lfanew) != 0x00004550u) {
        return std::nullopt;
    }
    const std::size_t optional = e_lfanew + 24;
    const std::uint32_t export_rva = load32(image, optional + 112);
    if (export_rva == 0) {
        return std::nullopt;
    }
    const std::size_t section = e_lfanew + 24 + 240;
    const std::uint32_t va = load32(image, section + 12);
    const std::uint32_t raw = load32(image, section + 20);
    const auto raw_of = [&](std::uint32_t rva) -> std::size_t {
        return static_cast<std::size_t>(rva - va + raw);
    };
    const std::size_t dir = raw_of(export_rva);
    const std::uint32_t functions = load32(image, dir + 28);
    const std::uint32_t names = load32(image, dir + 32);
    const std::uint32_t ordinals = load32(image, dir + 36);
    const std::uint32_t name_count = load32(image, dir + 24);
    for (std::uint32_t i = 0; i < name_count; ++i) {
        const std::uint32_t name_rva = load32(image, raw_of(names) + i * 4);
        const std::size_t at = raw_of(name_rva);
        std::string text;
        while (at + text.size() < image.size() &&
               image[at + text.size()] != std::byte{0}) {
            text.push_back(static_cast<char>(std::to_integer<unsigned char>(image[at + text.size()])));
        }
        if (text == name) {
            const std::uint16_t ordinal =
                static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(image[raw_of(ordinals) + i * 2]) |
                                           (std::to_integer<std::uint8_t>(image[raw_of(ordinals) + i * 2 + 1]) << 8));
            return load32(image, raw_of(functions) + static_cast<std::size_t>(ordinal) * 4);
        }
    }
    return std::nullopt;
}

std::vector<std::byte> hello_bytes() {
    std::vector<std::byte> bytes(kHelloPeImageSize);
    for (std::size_t i = 0; i < kHelloPeImageSize; ++i) {
        bytes[i] = static_cast<std::byte>(kHelloPeImage[i]);
    }
    return bytes;
}

}  // namespace

WD_TEST(pe_loader_parses_hello_fixture) {
    const auto bytes = hello_bytes();
    PeLoadError error = PeLoadError::Truncated;
    const auto image = PeExecutable::parse(bytes, &error);
    WD_CHECK(image.has_value());
    WD_CHECK(error == PeLoadError::None);
    if (!image) {
        return;
    }
    WD_CHECK(image->machine() == PeExecutable::kMachineArm64);
    WD_CHECK(image->image_base() == 0x140000000ull);
    WD_CHECK(image->size_of_image() == 0x3000u);
    WD_CHECK(image->size_of_headers() == 0x400u);
    WD_CHECK(image->section_alignment() == 0x1000u);
    WD_CHECK(image->file_alignment() == 0x200u);
    WD_CHECK(image->entry_point_rva() == 0x1000u);
    WD_CHECK(!image->is_dll());
    WD_CHECK(image->dynamic_base());
    // The hello image is linked for its preferred base and has no base
    // relocation directory; relocation support is verified separately on
    // synthetic bytes below.
    WD_CHECK(!image->has_relocations());
    WD_CHECK(image->sections().size() == 2u);
    if (image->sections().size() == 2u) {
        WD_CHECK(image->sections()[0].name == ".text");
        WD_CHECK(image->sections()[0].virtual_address == 0x1000u);
        WD_CHECK(image->sections()[0].raw_pointer == 0x400u);
        WD_CHECK((image->sections()[0].characteristics & PeExecutable::kSectionExecute) != 0);
        WD_CHECK(image->sections()[1].name == ".rdata");
        WD_CHECK(image->sections()[1].virtual_address == 0x2000u);
        WD_CHECK(image->sections()[1].raw_pointer == 0x600u);
        WD_CHECK((image->sections()[1].characteristics & PeExecutable::kSectionExecute) == 0);
    }
    WD_CHECK(image->imports().size() == 4u);
    if (image->imports().size() == 4u) {
        for (const PeLoadImport& import : image->imports()) {
            WD_CHECK(import.library == "ntdll.dll");
            WD_CHECK(!import.by_ordinal());
            WD_CHECK(!import.name.empty());
            WD_CHECK(import.iat_rva >= 0x20C8u);
            WD_CHECK(import.iat_rva < 0x20C8u + 32u);
        }
    }
    for (const char* name : {"NtClose", "NtCreateFile", "NtTerminateProcess", "NtWriteFile"}) {
        bool found = false;
        for (const PeLoadImport& import : image->imports()) {
            if (import.name == name) {
                found = true;
            }
        }
        WD_CHECK(found);
    }
    WD_CHECK(image->rva_to_offset(0u) == 0u);
    WD_CHECK(image->rva_to_offset(0x3FFu) == 0x3FFu);
    WD_CHECK(!image->rva_to_offset(0x3400u).has_value());
    WD_CHECK(!image->rva_to_offset(0x3000u).has_value());
    WD_CHECK(image->data().size() == bytes.size());
}

WD_TEST(pe_loader_layouts_sections_and_zero_fills) {
    const auto bytes = hello_bytes();
    const auto image = PeExecutable::parse(bytes);
    WD_CHECK(image.has_value());
    if (!image) {
        return;
    }
    std::vector<std::byte> mapped;
    PeLoadError error = PeLoadError::Truncated;
    WD_CHECK(image->layout(mapped, &error));
    WD_CHECK(error == PeLoadError::None);
    WD_CHECK(mapped.size() == 0x3000u);
    for (std::size_t i = 0; i < 0x400u; ++i) {
        WD_CHECK(mapped[i] == bytes[i]);
    }
    for (const PeLoadSection& section : image->sections()) {
        for (std::size_t i = 0; i < section.raw_size; ++i) {
            WD_CHECK(mapped[section.virtual_address + i] == bytes[section.raw_pointer + i]);
        }
        for (std::size_t i = section.raw_size; i < section.virtual_size; ++i) {
            WD_CHECK(mapped[section.virtual_address + i] == std::byte{0});
        }
    }
    for (std::size_t i = 0x400u; i < 0x1000u; ++i) {
        WD_CHECK(mapped[i] == std::byte{0});
    }
    WD_CHECK(mapped[0x2200] == std::byte{0});
}

WD_TEST(pe_loader_resolves_imports_into_iat) {
    const auto bytes = hello_bytes();
    const auto image = PeExecutable::parse(bytes);
    WD_CHECK(image.has_value());
    if (!image) {
        return;
    }
    std::vector<std::byte> mapped;
    PeLoadError error = PeLoadError::Truncated;
    WD_CHECK(image->layout(mapped, &error));
    WD_CHECK(error == PeLoadError::None);

    constexpr std::uint64_t kNtdllBase = 0x180000000ull;
    constexpr std::uint64_t kStubBase = 0x180001000ull;
    std::vector<std::string> requested;
    auto resolver = [&](std::string_view library, const PeLoadImport& import) -> std::optional<std::uint64_t> {
        WD_CHECK(library == "ntdll.dll");
        requested.emplace_back(import.name);
        if (import.name == "NtClose") {
            return kStubBase + 0x60u * 8u;
        }
        if (import.name == "NtCreateFile") {
            return kStubBase + 0x63u * 8u;
        }
        if (import.name == "NtWriteFile") {
            return kStubBase + 0x6Du * 8u;
        }
        if (import.name == "NtTerminateProcess") {
            return kStubBase + 0x6Au * 8u;
        }
        return std::nullopt;
    };
    WD_CHECK(resolve_imports(mapped, *image, resolver, &error));
    WD_CHECK(error == PeLoadError::None);
    WD_CHECK(requested.size() == 4u);
    for (const PeLoadImport& import : image->imports()) {
        const std::uint64_t value = load64(mapped, import.iat_rva);
        const std::uint64_t expected = kStubBase +
                                       (import.name == "NtClose"      ? 0x60u
                                        : import.name == "NtCreateFile" ? 0x63u
                                        : import.name == "NtWriteFile"   ? 0x6Du
                                                                          : 0x6Au) *
                                           8u;
        WD_CHECK(value == expected);
    }
    (void)kNtdllBase;
}

WD_TEST(pe_loader_reports_resolution_failures) {
    const auto bytes = hello_bytes();
    const auto image = PeExecutable::parse(bytes);
    WD_CHECK(image.has_value());
    if (!image) {
        return;
    }
    std::vector<std::byte> mapped;
    WD_CHECK(image->layout(mapped));
    PeLoadError error = PeLoadError::None;
    WD_CHECK(!resolve_imports(mapped, *image, {}, &error));
    WD_CHECK(error == PeLoadError::ImportNotResolved);
    bool missing_one = false;
    error = PeLoadError::None;
    WD_CHECK(!resolve_imports(mapped, *image,
                              [&](std::string_view, const PeLoadImport& import) -> std::optional<std::uint64_t> {
                                  if (import.name == "NtWriteFile") {
                                      missing_one = true;
                                      return std::nullopt;
                                  }
                                  return 0x1000ull;
                              },
                              &error));
    WD_CHECK(missing_one);
    WD_CHECK(error == PeLoadError::ImportNotResolved);
    std::vector<std::byte> too_small(0x1000u, std::byte{0});
    error = PeLoadError::None;
    WD_CHECK(!resolve_imports(too_small, *image,
                              [](std::string_view, const PeLoadImport&) -> std::optional<std::uint64_t> {
                                  return 0x1000ull;
                              },
                              &error));
    WD_CHECK(error == PeLoadError::ImageBufferTooSmall);
    std::vector<std::byte> zero_base;
    WD_CHECK(image->layout(zero_base));
    error = PeLoadError::None;
    WD_CHECK(!resolve_imports(zero_base, *image,
                              [](std::string_view, const PeLoadImport&) -> std::optional<std::uint64_t> {
                                  return 0ull;
                              },
                              &error));
    WD_CHECK(error == PeLoadError::ImportNotResolved);
}

WD_TEST(pe_loader_rejects_malformed_images) {
    constexpr std::size_t kOptional = 0x90;
    constexpr std::size_t kSection = 0x180;
    const auto good = hello_bytes();
    auto parse_error = [&](const std::vector<std::byte>& bytes) {
        PeLoadError error = PeLoadError::None;
        const auto image = PeExecutable::parse(bytes, &error);
        WD_CHECK(!image.has_value());
        return error;
    };
    WD_CHECK(parse_error({}) == PeLoadError::Truncated);
    WD_CHECK(parse_error(std::vector<std::byte>(0x40, std::byte{0})) == PeLoadError::BadDosMagic);
    {
        auto bytes = good;
        bytes[0] = std::byte{0x00};
        WD_CHECK(parse_error(bytes) == PeLoadError::BadDosMagic);
    }
    {
        auto bytes = good;
        put32(bytes, 0x3C, 0xFFFFFFF0u);
        WD_CHECK(parse_error(bytes) == PeLoadError::Truncated);
    }
    {
        auto bytes = good;
        put32(bytes, 0x78, 0x12345678u);
        WD_CHECK(parse_error(bytes) == PeLoadError::BadPeSignature);
    }
    {
        auto bytes = good;
        put16(bytes, 0x7C, 0x8664u);
        WD_CHECK(parse_error(bytes) == PeLoadError::UnsupportedMachine);
    }
    {
        auto bytes = good;
        put16(bytes, 0x7C + 2, 97u);
        WD_CHECK(parse_error(bytes) == PeLoadError::TooManySections);
    }
    {
        auto bytes = good;
        put16(bytes, 0x7C + 18, 0x0000u);
        WD_CHECK(parse_error(bytes) == PeLoadError::UnsupportedCharacteristics);
    }
    {
        auto bytes = good;
        put16(bytes, kOptional, 0x010Bu);
        WD_CHECK(parse_error(bytes) == PeLoadError::NotPe32Plus);
    }
    {
        auto bytes = good;
        put32(bytes, kOptional + 32, 0x1800u);
        WD_CHECK(parse_error(bytes) == PeLoadError::BadAlignment);
    }
    {
        auto bytes = good;
        put32(bytes, kOptional + 32, 0x800u);
        WD_CHECK(parse_error(bytes) == PeLoadError::BadAlignment);
    }
    {
        auto bytes = good;
        put32(bytes, kOptional + 36, 0x300u);
        WD_CHECK(parse_error(bytes) == PeLoadError::BadAlignment);
    }
    {
        auto bytes = good;
        put32(bytes, kOptional + 56, 0x3001u);
        WD_CHECK(parse_error(bytes) == PeLoadError::InvalidImageSize);
    }
    {
        auto bytes = good;
        put32(bytes, kOptional + 56, 0u);
        WD_CHECK(parse_error(bytes) == PeLoadError::InvalidImageSize);
    }
    {
        auto bytes = good;
        put32(bytes, kOptional + 60, 0x1000u);  // larger than the file and SizeOfImage
        WD_CHECK(parse_error(bytes) == PeLoadError::InvalidHeadersSize);
    }
    {
        auto bytes = good;
        put32(bytes, kOptional + 60, 0x401u);
        WD_CHECK(parse_error(bytes) == PeLoadError::InvalidHeadersSize);
    }
    {
        auto bytes = good;
        put32(bytes, kOptional + 16, 0x2000u);  // entry into .rdata
        WD_CHECK(parse_error(bytes) == PeLoadError::InvalidEntryPoint);
    }
    {
        auto bytes = good;
        put32(bytes, kOptional + 16, 0x400u);  // entry into headers
        WD_CHECK(parse_error(bytes) == PeLoadError::InvalidEntryPoint);
    }
    {
        auto bytes = good;
        put32(bytes, kSection + 12, 0x1001u);  // .text VA unaligned
        WD_CHECK(parse_error(bytes) == PeLoadError::SectionOutOfBounds);
    }
    {
        auto bytes = good;
        put32(bytes, kSection + 8, 0x3000u);  // .text span beyond SizeOfImage
        WD_CHECK(parse_error(bytes) == PeLoadError::SectionOutOfBounds);
    }
    {
        auto bytes = good;
        put32(bytes, kSection + 16, 0x2000u);  // raw size beyond file
        WD_CHECK(parse_error(bytes) == PeLoadError::BadSectionTable);
    }
    {
        auto bytes = good;
        const std::uint32_t import_rva = load32(bytes, kOptional + 112 + 8);
        const std::size_t desc = static_cast<std::size_t>(import_rva - 0x2000u + 0x600u);
        put32(bytes, desc + 12, 0xFFFFFFF0u);  // library name out of image
        WD_CHECK(parse_error(bytes) == PeLoadError::BadImportName);
    }
    {
        auto bytes = good;
        const std::uint32_t import_rva = load32(bytes, kOptional + 112 + 8);
        const std::size_t desc = static_cast<std::size_t>(import_rva - 0x2000u + 0x600u);
        put32(bytes, desc + 16, 0u);  // FirstThunk zero
        WD_CHECK(parse_error(bytes) == PeLoadError::BadImportTable);
    }
    {
        auto bytes = good;
        put32(bytes, kOptional + 112 + 8, 0x3000u);  // import directory not mapped
        WD_CHECK(parse_error(bytes) == PeLoadError::BadImportTable);
    }
}

WD_TEST(pe_loader_accepts_synthetic_service_dll_layout) {
    // The synthetic ntdll.dll is header-only and has no executable entry
    // point; PeExecutable is only used for real guest images, while service
    // DLLs are parsed by the kernel's PeImage. Here we just check that the
    // synthetic export table yields stubs for every hello import.
    const auto ntdll = make_service_image({{"NtClose", 0x60u},
                                           {"NtCreateFile", 0x63u},
                                           {"NtTerminateProcess", 0x6Au},
                                           {"NtWriteFile", 0x6Du}});
    WD_CHECK(ntdll.has_value());
    if (!ntdll) {
        return;
    }
    for (const char* name : {"NtClose", "NtCreateFile", "NtTerminateProcess", "NtWriteFile"}) {
        const auto rva = synthetic_export_rva(*ntdll, name);
        WD_CHECK(rva.has_value());
        if (rva) {
            WD_CHECK(*rva >= 0x1000u);
        }
    }
    WD_CHECK(!synthetic_export_rva(*ntdll, "NtDoesNotExist").has_value());
}

WD_TEST(pe_loader_accepts_zero_entry_point_only_for_dlls) {
    // Mirrors real ntdll.dll/win32u.dll (IMAGE_FILE_DLL, AddressOfEntryPoint 0).
    auto dll = hello_bytes();
    put16(dll, 0x7C + 18, 0x2022u);     // EXECUTABLE_IMAGE | DLL | LARGE_ADDRESS_AWARE
    put32(dll, 0x90 + 16, 0u);          // AddressOfEntryPoint = 0
    PeLoadError error = PeLoadError::None;
    const auto image = PeExecutable::parse(dll, &error);
    WD_CHECK(image.has_value());
    WD_CHECK(error == PeLoadError::None);
    if (image) {
        WD_CHECK(image->is_dll());
        WD_CHECK_EQ(image->entry_point_rva(), std::uint32_t{0});
    }

    // A non-DLL executable without an entry point is still rejected.
    auto exe = hello_bytes();
    put16(exe, 0x7C + 18, 0x0022u);
    put32(exe, 0x90 + 16, 0u);
    error = PeLoadError::None;
    WD_CHECK(!PeExecutable::parse(exe, &error).has_value());
    WD_CHECK(error == PeLoadError::InvalidEntryPoint);
}
