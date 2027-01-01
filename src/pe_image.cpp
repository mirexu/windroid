#include "windroid/pe_image.hpp"

#include <algorithm>
#include <cstdint>
#include <utility>

namespace windroid {
namespace {

constexpr std::uint16_t kDosMagic = 0x5A4Du;          // "MZ"
constexpr std::uint32_t kPeSignature = 0x00004550u;    // "PE\0\0"
constexpr std::uint16_t kOptionalPe32Plus = 0x020Bu;
constexpr std::uint16_t kMachineArm64 = 0xAA64u;
constexpr std::uint32_t kMaxSections = 96u;
constexpr std::uint32_t kMaxExports = 0x10000u;
constexpr std::uint32_t kSectionHeaderSize = 40u;
constexpr std::uint32_t kOptionalHeaderMinSize = 112u;
constexpr std::size_t kMaxExportNameLength = 512u;

std::uint16_t read_le16(std::span<const std::byte> bytes, std::size_t offset) noexcept {
    return static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(bytes[offset])) |
           static_cast<std::uint16_t>(
               static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(bytes[offset + 1])) << 8);
}

std::uint32_t read_le32(std::span<const std::byte> bytes, std::size_t offset) noexcept {
    return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[offset])) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[offset + 1])) << 8) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[offset + 2])) << 16) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[offset + 3])) << 24);
}

std::uint64_t read_le64(std::span<const std::byte> bytes, std::size_t offset) noexcept {
    return static_cast<std::uint64_t>(read_le32(bytes, offset)) |
           (static_cast<std::uint64_t>(read_le32(bytes, offset + 4)) << 32);
}

}  // namespace

std::string_view to_string(PeError error) noexcept {
    switch (error) {
        case PeError::None:
            return "none";
        case PeError::Truncated:
            return "truncated image";
        case PeError::BadDosMagic:
            return "bad DOS magic";
        case PeError::BadPeSignature:
            return "bad PE signature";
        case PeError::UnsupportedMachine:
            return "unsupported machine (ARM64 required)";
        case PeError::NotPe32Plus:
            return "not a PE32+ image";
        case PeError::TooManySections:
            return "too many sections";
        case PeError::BadSectionTable:
            return "bad section table";
        case PeError::BadDataDirectory:
            return "bad data directory";
        case PeError::BadExportTable:
            return "bad export table";
    }
    return "unknown";
}

std::optional<PeImage> PeImage::parse(std::span<const std::byte> bytes, PeError* error) {
    auto fail = [error](PeError code) -> std::optional<PeImage> {
        if (error != nullptr) {
            *error = code;
        }
        return std::nullopt;
    };
    if (error != nullptr) {
        *error = PeError::None;
    }

    const std::size_t size = bytes.size();
    if (size < 0x40) {
        return fail(PeError::Truncated);
    }
    if (read_le16(bytes, 0) != kDosMagic) {
        return fail(PeError::BadDosMagic);
    }

    const std::uint32_t e_lfanew = read_le32(bytes, 0x3C);
    if (static_cast<std::uint64_t>(e_lfanew) + 24u > size) {
        return fail(PeError::Truncated);
    }
    if (read_le32(bytes, e_lfanew) != kPeSignature) {
        return fail(PeError::BadPeSignature);
    }

    const std::size_t coff = static_cast<std::size_t>(e_lfanew) + 4;
    const std::uint16_t machine = read_le16(bytes, coff);
    if (machine != kMachineArm64) {
        return fail(PeError::UnsupportedMachine);
    }
    const std::uint16_t number_of_sections = read_le16(bytes, coff + 2);
    const std::uint16_t size_of_optional_header = read_le16(bytes, coff + 16);

    const std::uint64_t optional_start = static_cast<std::uint64_t>(coff) + 20u;
    if (optional_start + size_of_optional_header > size) {
        return fail(PeError::Truncated);
    }
    const std::size_t optional = static_cast<std::size_t>(optional_start);
    if (size_of_optional_header < 2 || read_le16(bytes, optional) != kOptionalPe32Plus) {
        return fail(PeError::NotPe32Plus);
    }
    if (size_of_optional_header < kOptionalHeaderMinSize) {
        return fail(PeError::NotPe32Plus);
    }
    if (number_of_sections > kMaxSections) {
        return fail(PeError::TooManySections);
    }

    const std::uint64_t section_table = optional_start + size_of_optional_header;
    if (section_table + static_cast<std::uint64_t>(number_of_sections) * kSectionHeaderSize > size) {
        return fail(PeError::BadSectionTable);
    }

    PeImage image;
    image.data_.assign(bytes.begin(), bytes.end());
    image.machine_ = machine;
    image.image_base_ = read_le64(bytes, optional + 24);
    image.size_of_headers_ = read_le32(bytes, optional + 60);
    image.sections_.reserve(number_of_sections);

    for (std::uint16_t i = 0; i < number_of_sections; ++i) {
        const std::size_t off = static_cast<std::size_t>(section_table) + static_cast<std::size_t>(i) * kSectionHeaderSize;
        Section section;
        section.virtual_size = read_le32(bytes, off + 8);
        section.virtual_address = read_le32(bytes, off + 12);
        section.raw_size = read_le32(bytes, off + 16);
        section.raw_pointer = read_le32(bytes, off + 20);
        if (section.raw_size > 0) {
            const std::uint64_t raw_end = static_cast<std::uint64_t>(section.raw_pointer) + section.raw_size;
            if (raw_end > size) {
                return fail(PeError::BadSectionTable);
            }
        }
        image.sections_.push_back(section);
    }

    const std::uint32_t number_of_directories = read_le32(bytes, optional + 108);
    const std::uint32_t available_directories =
        static_cast<std::uint32_t>((size_of_optional_header - kOptionalHeaderMinSize) / 8u);
    std::uint32_t export_rva = 0;
    std::uint32_t export_size = 0;
    if (number_of_directories > 0 && available_directories > 0) {
        export_rva = read_le32(bytes, optional + 112);
        export_size = read_le32(bytes, optional + 116);
    }
    if (export_rva == 0) {
        return image;
    }

    const auto read_u32_rva = [&image](std::uint32_t rva, std::uint32_t& out) -> bool {
        const auto off = image.rva_to_offset(rva);
        if (!off || *off > image.data_.size() || image.data_.size() - *off < 4) {
            return false;
        }
        out = read_le32(image.data_, *off);
        return true;
    };
    const auto read_dir_field = [&read_u32_rva](std::uint32_t dir_rva, std::uint32_t delta, std::uint32_t& out) -> bool {
        const std::uint64_t rva = static_cast<std::uint64_t>(dir_rva) + delta;
        if (rva > 0xFFFFFFFFu) {
            return false;
        }
        return read_u32_rva(static_cast<std::uint32_t>(rva), out);
    };
    const auto read_string_rva = [&image](std::uint32_t rva, std::string& out) -> bool {
        const auto off = image.rva_to_offset(rva);
        if (!off || *off > image.data_.size()) {
            return false;
        }
        out.clear();
        const std::size_t available = image.data_.size() - *off;
        const std::size_t limit = std::min(available, kMaxExportNameLength);
        for (std::size_t i = 0; i < limit; ++i) {
            const char c = static_cast<char>(std::to_integer<unsigned char>(image.data_[*off + i]));
            if (c == '\0') {
                return true;
            }
            out.push_back(c);
        }
        return false;  // unterminated or longer than any real export name
    };

    std::uint32_t ordinal_base = 0;
    std::uint32_t number_of_functions = 0;
    std::uint32_t number_of_names = 0;
    std::uint32_t address_of_functions = 0;
    std::uint32_t address_of_names = 0;
    std::uint32_t address_of_ordinals = 0;
    if (!read_dir_field(export_rva, 0x10, ordinal_base) ||
        !read_dir_field(export_rva, 0x14, number_of_functions) ||
        !read_dir_field(export_rva, 0x18, number_of_names) ||
        !read_dir_field(export_rva, 0x1C, address_of_functions) ||
        !read_dir_field(export_rva, 0x20, address_of_names) ||
        !read_dir_field(export_rva, 0x24, address_of_ordinals)) {
        return fail(PeError::BadExportTable);
    }
    if (number_of_functions > kMaxExports || number_of_names > kMaxExports) {
        return fail(PeError::BadExportTable);
    }
    image.export_rva_ = export_rva;
    image.export_size_ = export_size;
    image.ordinal_base_ = ordinal_base;
    image.function_rvas_.resize(number_of_functions);
    for (std::uint32_t i = 0; i < number_of_functions; ++i) {
        const std::uint64_t function_slot =
            static_cast<std::uint64_t>(address_of_functions) + static_cast<std::uint64_t>(i) * 4u;
        if (function_slot > 0xFFFFFFFFu ||
            !read_u32_rva(static_cast<std::uint32_t>(function_slot), image.function_rvas_[i])) {
            return fail(PeError::BadExportTable);
        }
    }
    if (number_of_names == 0) {
        return image;
    }

    image.exports_.reserve(number_of_names);
    const std::uint64_t export_end = static_cast<std::uint64_t>(export_rva) + export_size;
    for (std::uint32_t i = 0; i < number_of_names; ++i) {
        std::uint32_t name_rva = 0;
        std::uint32_t function_rva = 0;
        const std::uint64_t name_slot = static_cast<std::uint64_t>(address_of_names) + static_cast<std::uint64_t>(i) * 4u;
        const std::uint64_t ordinal_slot = static_cast<std::uint64_t>(address_of_ordinals) + static_cast<std::uint64_t>(i) * 2u;
        if (name_slot > 0xFFFFFFFFu || ordinal_slot > 0xFFFFFFFFu) {
            return fail(PeError::BadExportTable);
        }
        if (!read_u32_rva(static_cast<std::uint32_t>(name_slot), name_rva)) {
            return fail(PeError::BadExportTable);
        }
        const auto ordinal_off = image.rva_to_offset(static_cast<std::uint32_t>(ordinal_slot));
        if (!ordinal_off || *ordinal_off > image.data_.size() || image.data_.size() - *ordinal_off < 2) {
            return fail(PeError::BadExportTable);
        }
        const std::uint16_t ordinal_index = read_le16(image.data_, *ordinal_off);
        if (ordinal_index >= number_of_functions) {
            return fail(PeError::BadExportTable);
        }
        function_rva = image.function_rvas_[ordinal_index];
        PeExport entry;
        if (!read_string_rva(name_rva, entry.name)) {
            return fail(PeError::BadExportTable);
        }
        const std::uint64_t ordinal = static_cast<std::uint64_t>(ordinal_base) + ordinal_index;
        if (ordinal > 0xFFFFFFFFu) {
            return fail(PeError::BadExportTable);
        }
        entry.ordinal = static_cast<std::uint32_t>(ordinal);
        entry.rva = function_rva;
        // A function RVA that points back into the export directory is a
        // forwarder string ("DLL.Function"), not code.
        entry.forwarder = export_size != 0 && function_rva >= export_rva &&
                          static_cast<std::uint64_t>(function_rva) < export_end;
        image.exports_.push_back(std::move(entry));
    }
    return image;
}

std::optional<PeExport> PeImage::find_export(std::string_view name) const {
    for (const PeExport& entry : exports_) {
        if (entry.name == name) {
            return entry;
        }
    }
    return std::nullopt;
}

std::optional<PeExport> PeImage::find_export_by_ordinal(std::uint32_t ordinal) const {
    if (ordinal < ordinal_base_) {
        return std::nullopt;
    }
    const std::uint64_t index = static_cast<std::uint64_t>(ordinal) - ordinal_base_;
    if (index >= function_rvas_.size()) {
        return std::nullopt;
    }
    const std::uint32_t rva = function_rvas_[static_cast<std::size_t>(index)];
    if (rva == 0) {
        return std::nullopt;  // unused ordinal slot
    }
    PeExport entry;
    entry.ordinal = ordinal;
    entry.rva = rva;
    entry.forwarder = export_size_ != 0 && rva >= export_rva_ &&
                      static_cast<std::uint64_t>(rva) <
                          static_cast<std::uint64_t>(export_rva_) + export_size_;
    return entry;
}

std::optional<std::size_t> PeImage::rva_to_offset(std::uint32_t rva) const noexcept {
    const std::uint64_t r = rva;
    if (r < size_of_headers_ && r < data_.size()) {
        return static_cast<std::size_t>(r);
    }
    for (const Section& section : sections_) {
        const std::uint64_t span = std::max(section.virtual_size, section.raw_size);
        const std::uint64_t start = section.virtual_address;
        if (r < start || r >= start + span) {
            continue;
        }
        const std::uint64_t delta = r - start;
        if (delta >= section.raw_size) {
            return std::nullopt;  // inside virtual size only (zero-filled tail)
        }
        const std::uint64_t off = static_cast<std::uint64_t>(section.raw_pointer) + delta;
        if (off >= data_.size()) {
            return std::nullopt;
        }
        return static_cast<std::size_t>(off);
    }
    return std::nullopt;
}

std::optional<std::span<const std::byte>> PeImage::view_rva(std::uint32_t rva, std::size_t size) const noexcept {
    const auto offset = rva_to_offset(rva);
    if (!offset) {
        return std::nullopt;
    }
    if (size == 0) {
        return std::span<const std::byte>(data_.data() + *offset, 0);
    }
    const std::uint64_t last_rva = static_cast<std::uint64_t>(rva) + size - 1u;
    if (last_rva > 0xFFFFFFFFu) {
        return std::nullopt;
    }
    if (*offset > data_.size() || size > data_.size() - *offset) {
        return std::nullopt;
    }
    const auto last_offset = rva_to_offset(static_cast<std::uint32_t>(last_rva));
    if (!last_offset || *last_offset != *offset + size - 1u) {
        return std::nullopt;
    }
    return std::span<const std::byte>(data_.data() + *offset, size);
}

}  // namespace windroid
