#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "framework.hpp"
#include "pe_fixture.hpp"
#include "windroid/pe_image.hpp"

using namespace windroid;
using namespace windroid::test_fixture;

WD_TEST(pe_parses_synthetic_arm64_image) {
    const auto bytes = make_test_pe();
    PeError error = PeError::BadDosMagic;
    const auto image = PeImage::parse(bytes, &error);
    WD_CHECK(image.has_value());
    WD_CHECK(error == PeError::None);
    if (!image) {
        return;
    }
    WD_CHECK_EQ(image->machine(), std::uint16_t(0xAA64u));
    WD_CHECK_EQ(image->image_base(), kImageBase);
    WD_CHECK_EQ(image->section_count(), std::size_t(1));
    WD_CHECK_EQ(image->data().size(), std::size_t(kFileSize));
    WD_CHECK_EQ(image->exports().size(), std::size_t(4));
    if (image->exports().size() != 4) {
        return;
    }

    const PeExport& alpha = image->exports()[0];
    WD_CHECK_EQ(alpha.name, std::string("NtAlpha"));
    WD_CHECK_EQ(alpha.ordinal, 5u);
    WD_CHECK_EQ(alpha.rva, kRvaAlpha);
    WD_CHECK(!alpha.forwarder);

    const PeExport& forwarded = image->exports()[1];
    WD_CHECK_EQ(forwarded.name, std::string("NtForwarded"));
    WD_CHECK_EQ(forwarded.ordinal, 7u);
    WD_CHECK_EQ(forwarded.rva, kForwarderRva);
    WD_CHECK(forwarded.forwarder);

    const PeExport& no_stub = image->exports()[2];
    WD_CHECK_EQ(no_stub.name, std::string("NtNoStub"));
    WD_CHECK_EQ(no_stub.ordinal, 6u);
    WD_CHECK_EQ(no_stub.rva, kRvaNoStub);
    WD_CHECK(!no_stub.forwarder);

    const PeExport& beta = image->exports()[3];
    WD_CHECK_EQ(beta.name, std::string("NtBeta"));
    WD_CHECK_EQ(beta.ordinal, 8u);
    WD_CHECK_EQ(beta.rva, kRvaBeta);
    WD_CHECK(!beta.forwarder);
}

WD_TEST(pe_rva_mapping) {
    const auto bytes = make_test_pe();
    const auto image = PeImage::parse(bytes);
    WD_CHECK(image.has_value());
    if (!image) {
        return;
    }
    WD_CHECK_EQ(image->rva_to_offset(0x10), std::optional<std::size_t>(0x10));
    WD_CHECK_EQ(image->rva_to_offset(kRvaAlpha), std::optional<std::size_t>(kCodeRaw));
    WD_CHECK_EQ(image->rva_to_offset(kRvaAlpha + 7), std::optional<std::size_t>(kCodeRaw + 7));
    WD_CHECK(!image->rva_to_offset(0x2500).has_value());  // virtual-only tail, not backed by raw bytes
    WD_CHECK(!image->rva_to_offset(0x4000).has_value());  // past the section
    WD_CHECK(!image->rva_to_offset(0x0FF0).has_value());  // gap between headers and section
}

WD_TEST(pe_view_rva) {
    const auto bytes = make_test_pe();
    const auto image = PeImage::parse(bytes);
    WD_CHECK(image.has_value());
    if (!image) {
        return;
    }

    const auto code = image->view_rva(kRvaAlpha, 8);
    WD_CHECK(code.has_value());
    if (code) {
        WD_CHECK_EQ(code->size(), std::size_t(8));
        WD_CHECK_EQ(std::to_integer<unsigned int>((*code)[0]), 0x41u);  // svc #42, little-endian
        WD_CHECK_EQ(std::to_integer<unsigned int>((*code)[1]), 0x05u);
        WD_CHECK_EQ(std::to_integer<unsigned int>((*code)[2]), 0x00u);
        WD_CHECK_EQ(std::to_integer<unsigned int>((*code)[3]), 0xD4u);
        WD_CHECK_EQ(std::to_integer<unsigned int>((*code)[4]), 0xC0u);  // ret
    }

    const auto headers = image->view_rva(0x10, 4);
    WD_CHECK(headers.has_value() && headers->size() == 4);

    const auto empty = image->view_rva(kRvaAlpha, 0);
    WD_CHECK(empty.has_value() && empty->empty());

    // Crosses from the raw-backed part into the virtual-only tail.
    WD_CHECK(!image->view_rva(kRvaAlpha, 0xD01).has_value());
    // Entirely in the virtual-only tail.
    WD_CHECK(!image->view_rva(0x2500, 4).has_value());
    // Crosses from the headers into the gap.
    WD_CHECK(!image->view_rva(0x1FC, 8).has_value());
    // Unmapped.
    WD_CHECK(!image->view_rva(0x9000, 4).has_value());
}

WD_TEST(pe_rejects_truncated_and_malformed_headers) {
    {
        auto bytes = make_test_pe();
        PeError error = PeError::None;
        WD_CHECK(!PeImage::parse(std::span<const std::byte>(bytes.data(), 0x20), &error).has_value());
        WD_CHECK(error == PeError::Truncated);
    }
    {
        auto bytes = make_test_pe();
        bytes[0] = std::byte{'X'};
        PeError error = PeError::None;
        WD_CHECK(!PeImage::parse(bytes, &error).has_value());
        WD_CHECK(error == PeError::BadDosMagic);
    }
    {
        auto bytes = make_test_pe();
        put32(bytes, kE_lfanew, 0x00000000u);
        PeError error = PeError::None;
        WD_CHECK(!PeImage::parse(bytes, &error).has_value());
        WD_CHECK(error == PeError::BadPeSignature);
    }
    {
        auto bytes = make_test_pe();
        put16(bytes, kCoffOffset, 0x8664u);  // x64, not ARM64
        PeError error = PeError::None;
        WD_CHECK(!PeImage::parse(bytes, &error).has_value());
        WD_CHECK(error == PeError::UnsupportedMachine);
    }
    {
        auto bytes = make_test_pe();
        put16(bytes, kOptionalOffset, 0x010Bu);  // PE32 instead of PE32+
        PeError error = PeError::None;
        WD_CHECK(!PeImage::parse(bytes, &error).has_value());
        WD_CHECK(error == PeError::NotPe32Plus);
    }
    {
        auto bytes = make_test_pe();
        put16(bytes, kCoffOffset + 16, 40);  // optional header too small for PE32+ data directories
        PeError error = PeError::None;
        WD_CHECK(!PeImage::parse(bytes, &error).has_value());
        WD_CHECK(error == PeError::NotPe32Plus);
    }
    {
        auto bytes = make_test_pe();
        put32(bytes, 0x3C, 0xFFFFFFF0u);  // e_lfanew overflow must not wrap
        PeError error = PeError::None;
        WD_CHECK(!PeImage::parse(bytes, &error).has_value());
        WD_CHECK(error == PeError::Truncated);
    }
    {
        auto bytes = make_test_pe();
        put16(bytes, kCoffOffset + 2, 97);
        PeError error = PeError::None;
        WD_CHECK(!PeImage::parse(bytes, &error).has_value());
        WD_CHECK(error == PeError::TooManySections);
    }
    {
        auto bytes = make_test_pe();
        put32(bytes, kSectionTableOffset + 16, 0x4000u);  // raw data runs past EOF
        PeError error = PeError::None;
        WD_CHECK(!PeImage::parse(bytes, &error).has_value());
        WD_CHECK(error == PeError::BadSectionTable);
    }
    {
        auto bytes = make_test_pe();
        put32(bytes, kSectionTableOffset + 20, 0xFFFFFFF0u);  // raw pointer overflow
        put32(bytes, kSectionTableOffset + 16, 0x1000u);
        PeError error = PeError::None;
        WD_CHECK(!PeImage::parse(bytes, &error).has_value());
        WD_CHECK(error == PeError::BadSectionTable);
    }
}

WD_TEST(pe_export_directory_is_validated) {
    {
        auto bytes = make_test_pe();
        put32(bytes, kOptionalOffset + 112, 0x9000u);  // export directory outside every section
        PeError error = PeError::None;
        WD_CHECK(!PeImage::parse(bytes, &error).has_value());
        WD_CHECK(error == PeError::BadExportTable);
    }
    {
        auto bytes = make_test_pe();
        put16(bytes, kOrdinalsRaw + 0, 9);  // ordinal index >= NumberOfFunctions
        PeError error = PeError::None;
        WD_CHECK(!PeImage::parse(bytes, &error).has_value());
        WD_CHECK(error == PeError::BadExportTable);
    }
    {
        auto bytes = make_test_pe();
        put32(bytes, kExportDirectoryRaw + 0x14, 0x10001u);  // absurd function count rejected up front
        PeError error = PeError::None;
        WD_CHECK(!PeImage::parse(bytes, &error).has_value());
        WD_CHECK(error == PeError::BadExportTable);
    }
    {
        auto bytes = make_test_pe();
        put32(bytes, kExportDirectoryRaw + 0x18, 0x10001u);  // absurd name count
        PeError error = PeError::None;
        WD_CHECK(!PeImage::parse(bytes, &error).has_value());
        WD_CHECK(error == PeError::BadExportTable);
    }
    {
        auto bytes = make_test_pe();
        put32(bytes, kNamesRaw + 0, 0x9000u);  // name pointer to unmapped RVA
        PeError error = PeError::None;
        WD_CHECK(!PeImage::parse(bytes, &error).has_value());
        WD_CHECK(error == PeError::BadExportTable);
    }
    {
        auto bytes = make_test_pe();
        for (std::size_t i = 0x360; i < bytes.size(); ++i) {
            bytes[i] = std::byte{'A'};  // no terminator within the image
        }
        PeError error = PeError::None;
        WD_CHECK(!PeImage::parse(bytes, &error).has_value());
        WD_CHECK(error == PeError::BadExportTable);
    }
    {
        auto bytes = make_test_pe();
        put32(bytes, kOptionalOffset + 112, 0);  // no export directory at all
        put32(bytes, kOptionalOffset + 116, 0);
        PeError error = PeError::BadExportTable;
        const auto image = PeImage::parse(bytes, &error);
        WD_CHECK(image.has_value());
        WD_CHECK(error == PeError::None);
        WD_CHECK(image && image->exports().empty());
    }
    {
        auto bytes = make_test_pe();
        put32(bytes, kOptionalOffset + 108, 0);  // NumberOfRvaAndSizes = 0: directories absent
        const auto image = PeImage::parse(bytes);
        WD_CHECK(image.has_value());
        WD_CHECK(image && image->exports().empty());
    }
}
