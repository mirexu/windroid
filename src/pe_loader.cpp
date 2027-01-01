#include "windroid/pe_loader.hpp"

#include <algorithm>
#include <cstdint>
#include <utility>

namespace windroid {
namespace {

constexpr std::uint32_t kSectionHeaderSize = 40u;
constexpr std::uint32_t kOptionalHeaderMinSize = 112u;
constexpr std::uint32_t kMaxSections = 96u;
constexpr std::uint32_t kMaxImportDescriptors = 512u;
constexpr std::size_t kMaxImports = 65536u;
constexpr std::size_t kMaxDllName = 256u;
constexpr std::size_t kMaxSymbolName = 256u;
constexpr std::uint64_t kMaxImageSize = 0x40000000ull;  // 1 GiB sanity limit
enum : std::uint32_t {
    kDosMagic = 0x5A4Du,
    kPeSignature = 0x00004550u,
    kOptionalPe32Plus = 0x020Bu,
    kMachineArm64 = 0xAA64u,
    kFileExecutableImage = 0x0002u,
    kSectionExecute = 0x20000000u,
};
constexpr std::uint32_t kImportDirectoryIndex = 1u;
constexpr std::uint32_t kImportDescriptorSize = 20u;
constexpr std::uint32_t kBaseRelocDirectoryIndex = 5u;
constexpr std::uint32_t kDelayImportDirectoryIndex = 13u;
constexpr std::uint64_t kOrdinalFlag = 0x8000000000000000ull;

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

bool is_power_of_two(std::uint32_t value) noexcept {
    return value != 0 && (value & (value - 1u)) == 0;
}

std::string section_name(std::span<const std::byte> bytes, std::size_t offset) {
    std::string name;
    for (std::size_t i = 0; i < 8; ++i) {
        const char c = static_cast<char>(std::to_integer<unsigned char>(bytes[offset + i]));
        if (c == '\0') {
            break;
        }
        name.push_back(c);
    }
    return name;
}

std::string ascii_lower(std::string text) {
    for (char& c : text) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return text;
}

}  // namespace

std::string_view to_string(PeLoadError error) noexcept {
    switch (error) {
        case PeLoadError::None:
            return "none";
        case PeLoadError::Truncated:
            return "truncated image";
        case PeLoadError::BadDosMagic:
            return "bad DOS magic";
        case PeLoadError::BadPeSignature:
            return "bad PE signature";
        case PeLoadError::UnsupportedMachine:
            return "unsupported machine (ARM64 required)";
        case PeLoadError::NotPe32Plus:
            return "not a PE32+ image";
        case PeLoadError::UnsupportedCharacteristics:
            return "unsupported image characteristics";
        case PeLoadError::TooManySections:
            return "too many sections";
        case PeLoadError::BadOptionalHeader:
            return "bad optional header";
        case PeLoadError::BadSectionTable:
            return "bad section table";
        case PeLoadError::BadAlignment:
            return "bad section/file alignment";
        case PeLoadError::InvalidImageSize:
            return "invalid SizeOfImage";
        case PeLoadError::InvalidHeadersSize:
            return "invalid SizeOfHeaders";
        case PeLoadError::SectionOutOfBounds:
            return "section outside the image";
        case PeLoadError::InvalidEntryPoint:
            return "entry point is not inside an executable section (zero is allowed only for DLLs)";
        case PeLoadError::BadImportTable:
            return "bad import table";
        case PeLoadError::BadImportName:
            return "bad import library or symbol name";
        case PeLoadError::TooManyImports:
            return "too many imports";
        case PeLoadError::ImportNotResolved:
            return "import not resolved";
        case PeLoadError::InvalidImportSlot:
            return "invalid IAT slot";
        case PeLoadError::ImageBufferTooSmall:
            return "image buffer smaller than SizeOfImage";
    }
    return "unknown";
}

bool PeExecutable::read_rva_bytes(std::uint32_t rva, std::size_t size,
                                  std::span<const std::byte>& out) const noexcept {
    if (size == 0) {
        out = std::span<const std::byte>();
        return true;
    }
    const auto offset = rva_to_offset(rva);
    if (!offset || *offset > data_.size() || size > data_.size() - *offset) {
        return false;
    }
    const std::uint64_t last_rva = static_cast<std::uint64_t>(rva) + size - 1u;
    if (last_rva > 0xFFFFFFFFu) {
        return false;
    }
    const auto last_offset = rva_to_offset(static_cast<std::uint32_t>(last_rva));
    if (!last_offset || *last_offset != *offset + size - 1u) {
        return false;
    }
    out = std::span<const std::byte>(data_.data() + *offset, size);
    return true;
}

bool PeExecutable::read_rva_u16(std::uint32_t rva, std::uint16_t& out) const noexcept {
    std::span<const std::byte> bytes;
    if (!read_rva_bytes(rva, 2, bytes)) {
        return false;
    }
    out = read_le16(bytes, 0);
    return true;
}

bool PeExecutable::read_rva_u32(std::uint32_t rva, std::uint32_t& out) const noexcept {
    std::span<const std::byte> bytes;
    if (!read_rva_bytes(rva, 4, bytes)) {
        return false;
    }
    out = read_le32(bytes, 0);
    return true;
}

bool PeExecutable::read_rva_u64(std::uint32_t rva, std::uint64_t& out) const noexcept {
    std::span<const std::byte> bytes;
    if (!read_rva_bytes(rva, 8, bytes)) {
        return false;
    }
    out = read_le64(bytes, 0);
    return true;
}

bool PeExecutable::read_rva_string(std::uint32_t rva, std::string& out, std::size_t max_length,
                                   std::size_t max_chars) const {
    std::span<const std::byte> bytes;
    if (!read_rva_bytes(rva, max_length, bytes)) {
        // Fall back to reading a shorter run: try at least one byte, then grow
        // while the range stays inside the image. This keeps names near the end
        // of a section readable without reading past the section.
        for (std::size_t length = 1; length <= max_length; ++length) {
            if (!read_rva_bytes(rva, length, bytes)) {
                break;
            }
            for (std::size_t i = 0; i < length; ++i) {
                const char c = static_cast<char>(std::to_integer<unsigned char>(bytes[i]));
                if (c == '\0') {
                    out.assign(reinterpret_cast<const char*>(bytes.data()), i);
                    return true;
                }
            }
            if (length == max_length) {
                return false;
            }
        }
        return false;
    }
    out.clear();
    for (std::size_t i = 0; i < max_chars && i < max_length; ++i) {
        const char c = static_cast<char>(std::to_integer<unsigned char>(bytes[i]));
        if (c == '\0') {
            return true;
        }
        out.push_back(c);
    }
    return false;
}

std::optional<std::size_t> PeExecutable::rva_to_offset(std::uint32_t rva) const noexcept {
    const std::uint64_t r = rva;
    if (r < size_of_headers_ && r < data_.size()) {
        return static_cast<std::size_t>(r);
    }
    for (const PeLoadSection& section : sections_) {
        const std::uint64_t span = std::max(section.virtual_size, section.raw_size);
        const std::uint64_t start = section.virtual_address;
        if (r < start || r >= start + span) {
            continue;
        }
        const std::uint64_t delta = r - start;
        if (delta >= section.raw_size) {
            return std::nullopt;  // zero-filled virtual tail
        }
        const std::uint64_t offset = static_cast<std::uint64_t>(section.raw_pointer) + delta;
        if (offset >= data_.size()) {
            return std::nullopt;
        }
        return static_cast<std::size_t>(offset);
    }
    return std::nullopt;
}

std::optional<PeExecutable> PeExecutable::parse(std::span<const std::byte> bytes,
                                                PeLoadError* error) {
    auto fail = [error](PeLoadError code) -> std::optional<PeExecutable> {
        if (error != nullptr) {
            *error = code;
        }
        return std::nullopt;
    };
    if (error != nullptr) {
        *error = PeLoadError::None;
    }

    if (bytes.size() < 0x40) {
        return fail(PeLoadError::Truncated);
    }
    if (read_le16(bytes, 0) != kDosMagic) {
        return fail(PeLoadError::BadDosMagic);
    }
    const std::uint32_t e_lfanew = read_le32(bytes, 0x3C);
    if (static_cast<std::uint64_t>(e_lfanew) + 24u > bytes.size()) {
        return fail(PeLoadError::Truncated);
    }
    if (read_le32(bytes, e_lfanew) != kPeSignature) {
        return fail(PeLoadError::BadPeSignature);
    }

    const std::size_t coff = static_cast<std::size_t>(e_lfanew) + 4u;
    const std::uint16_t machine = read_le16(bytes, coff);
    const std::uint16_t number_of_sections = read_le16(bytes, coff + 2);
    const std::uint16_t size_of_optional_header = read_le16(bytes, coff + 16);
    const std::uint16_t characteristics = read_le16(bytes, coff + 18);
    if (machine != kMachineArm64) {
        return fail(PeLoadError::UnsupportedMachine);
    }
    if ((characteristics & kFileExecutableImage) == 0) {
        return fail(PeLoadError::UnsupportedCharacteristics);
    }
    if (number_of_sections == 0) {
        return fail(PeLoadError::BadSectionTable);
    }
    if (number_of_sections > kMaxSections) {
        return fail(PeLoadError::TooManySections);
    }

    const std::uint64_t optional_start = static_cast<std::uint64_t>(coff) + 20u;
    if (optional_start + size_of_optional_header > bytes.size()) {
        return fail(PeLoadError::Truncated);
    }
    if (size_of_optional_header < 2 || read_le16(bytes, static_cast<std::size_t>(optional_start)) !=
                                           kOptionalPe32Plus) {
        return fail(PeLoadError::NotPe32Plus);
    }
    if (size_of_optional_header < kOptionalHeaderMinSize) {
        return fail(PeLoadError::BadOptionalHeader);
    }
    const std::size_t optional = static_cast<std::size_t>(optional_start);
    if (optional + 112u > bytes.size()) {
        return fail(PeLoadError::Truncated);
    }

    const std::uint32_t entry_point = read_le32(bytes, optional + 16);
    const std::uint64_t image_base = read_le64(bytes, optional + 24);
    const std::uint32_t section_alignment = read_le32(bytes, optional + 32);
    const std::uint32_t file_alignment = read_le32(bytes, optional + 36);
    const std::uint32_t size_of_image = read_le32(bytes, optional + 56);
    const std::uint32_t size_of_headers = read_le32(bytes, optional + 60);
    const std::uint16_t dll_characteristics = read_le16(bytes, optional + 70);
    const std::uint32_t number_of_directories = read_le32(bytes, optional + 108);

    // Both alignments must be powers of two; sections are page-aligned or
    // larger and never smaller than the file alignment.
    if (!is_power_of_two(section_alignment) || !is_power_of_two(file_alignment) ||
        section_alignment < 0x1000u || file_alignment < 0x200u ||
        file_alignment > 0x10000u || section_alignment < file_alignment) {
        return fail(PeLoadError::BadAlignment);
    }
    if (size_of_image == 0 || size_of_image > kMaxImageSize ||
        (static_cast<std::uint64_t>(size_of_image) % section_alignment) != 0) {
        return fail(PeLoadError::InvalidImageSize);
    }
    if (size_of_headers < 0x40u || size_of_headers > bytes.size() ||
        size_of_headers > size_of_image || (size_of_headers % file_alignment) != 0) {
        return fail(PeLoadError::InvalidHeadersSize);
    }
    if (static_cast<std::uint64_t>(image_base) % section_alignment != 0) {
        return fail(PeLoadError::BadAlignment);
    }

    const std::uint64_t section_table =
        optional_start + static_cast<std::uint64_t>(size_of_optional_header);
    if (section_table + static_cast<std::uint64_t>(number_of_sections) * kSectionHeaderSize >
        bytes.size()) {
        return fail(PeLoadError::BadSectionTable);
    }

    const std::uint32_t available_directories =
        (static_cast<std::uint32_t>(size_of_optional_header) - kOptionalHeaderMinSize) / 8u;
    const std::uint32_t directory_count = std::min(number_of_directories, available_directories);
    auto directory_rva = [&bytes, optional, directory_count](std::uint32_t index,
                                                             std::uint32_t& rva,
                                                             std::uint32_t& size) {
        if (index >= directory_count) {
            rva = 0;
            size = 0;
            return;
        }
        const std::size_t at = optional + 112u + static_cast<std::size_t>(index) * 8u;
        rva = read_le32(bytes, at);
        size = read_le32(bytes, at + 4u);
    };

    PeExecutable image;
    image.data_.assign(bytes.begin(), bytes.end());
    image.machine_ = machine;
    image.characteristics_ = characteristics;
    image.dll_characteristics_ = dll_characteristics;
    image.image_base_ = image_base;
    image.size_of_image_ = size_of_image;
    image.size_of_headers_ = size_of_headers;
    image.section_alignment_ = section_alignment;
    image.file_alignment_ = file_alignment;
    image.entry_point_rva_ = entry_point;

    std::uint32_t reloc_rva = 0;
    std::uint32_t reloc_size = 0;
    directory_rva(kBaseRelocDirectoryIndex, reloc_rva, reloc_size);
    image.relocation_rva_ = reloc_rva;
    image.relocation_size_ = reloc_size;
    std::uint32_t delay_rva = 0;
    std::uint32_t delay_size = 0;
    directory_rva(kDelayImportDirectoryIndex, delay_rva, delay_size);
    image.delay_import_rva_ = delay_rva;
    image.delay_import_size_ = delay_size;

    image.sections_.reserve(number_of_sections);
    for (std::uint16_t i = 0; i < number_of_sections; ++i) {
        const std::size_t at =
            static_cast<std::size_t>(section_table) + static_cast<std::size_t>(i) * kSectionHeaderSize;
        PeLoadSection section;
        section.name = section_name(bytes, at);
        section.virtual_size = read_le32(bytes, at + 8u);
        section.virtual_address = read_le32(bytes, at + 12u);
        section.raw_size = read_le32(bytes, at + 16u);
        section.raw_pointer = read_le32(bytes, at + 20u);
        section.characteristics = read_le32(bytes, at + 36u);

        if (section.virtual_address < size_of_headers ||
            (static_cast<std::uint64_t>(section.virtual_address) % section_alignment) != 0) {
            return fail(PeLoadError::SectionOutOfBounds);
        }
        const std::uint64_t span = std::max(section.virtual_size, section.raw_size);
        if (span == 0) {
            return fail(PeLoadError::BadSectionTable);
        }
        if (static_cast<std::uint64_t>(section.virtual_address) + span > size_of_image) {
            return fail(PeLoadError::SectionOutOfBounds);
        }
        if (section.raw_size != 0) {
            const std::uint64_t raw_end =
                static_cast<std::uint64_t>(section.raw_pointer) + section.raw_size;
            if (raw_end > bytes.size()) {
                return fail(PeLoadError::BadSectionTable);
            }
        }
        image.sections_.push_back(std::move(section));
    }

    // The entry point must land in an executable, file-backed section. A DLL
    // may instead have AddressOfEntryPoint == 0 (no DllMain): real ntdll.dll
    // and win32u.dll from Windows 11 ARM64 build 26300 both use zero here.
    const bool zero_entry_dll = entry_point == 0 && (characteristics & kFileDll) != 0;
    if (!zero_entry_dll) {
        const PeLoadSection* entry_section = nullptr;
        for (const PeLoadSection& section : image.sections_) {
            const std::uint64_t start = section.virtual_address;
            const std::uint64_t end = start + std::max(section.virtual_size, section.raw_size);
            if (static_cast<std::uint64_t>(entry_point) >= start &&
                static_cast<std::uint64_t>(entry_point) < end) {
                entry_section = &section;
                break;
            }
        }
        if (entry_section == nullptr ||
            (entry_section->characteristics & kSectionExecute) == 0 ||
            (static_cast<std::uint64_t>(entry_point) - entry_section->virtual_address) >=
                entry_section->raw_size) {
            return fail(PeLoadError::InvalidEntryPoint);
        }
    }

    // ---- Import directory ---------------------------------------------------
    std::uint32_t import_rva = 0;
    std::uint32_t import_size = 0;
    directory_rva(kImportDirectoryIndex, import_rva, import_size);
    if (import_rva != 0) {
        for (std::uint32_t descriptor_index = 0; descriptor_index < kMaxImportDescriptors;
             ++descriptor_index) {
            const std::uint64_t descriptor_rva64 =
                static_cast<std::uint64_t>(import_rva) +
                static_cast<std::uint64_t>(descriptor_index) * kImportDescriptorSize;
            if (descriptor_rva64 > 0xFFFFFFFFu) {
                return fail(PeLoadError::BadImportTable);
            }
            std::span<const std::byte> descriptor;
            if (!image.read_rva_bytes(static_cast<std::uint32_t>(descriptor_rva64),
                                      kImportDescriptorSize, descriptor)) {
                return fail(PeLoadError::BadImportTable);
            }
            bool all_zero = true;
            for (const std::byte b : descriptor) {
                if (b != std::byte{0}) {
                    all_zero = false;
                    break;
                }
            }
            if (all_zero) {
                break;
            }
            const std::uint32_t original_first_thunk = read_le32(descriptor, 0);
            const std::uint32_t name_rva = read_le32(descriptor, 12);
            const std::uint32_t first_thunk = read_le32(descriptor, 16);
            if (name_rva == 0 || first_thunk == 0) {
                return fail(PeLoadError::BadImportTable);
            }
            std::string library;
            if (!image.read_rva_string(name_rva, library, kMaxDllName, kMaxDllName) ||
                library.empty()) {
                return fail(PeLoadError::BadImportName);
            }
            library = ascii_lower(std::move(library));
            const std::uint32_t lookup_table =
                original_first_thunk != 0 ? original_first_thunk : first_thunk;

            for (std::uint32_t thunk_index = 0;; ++thunk_index) {
                if (image.imports_.size() >= kMaxImports) {
                    return fail(PeLoadError::TooManyImports);
                }
                const std::uint64_t lookup_rva64 =
                    static_cast<std::uint64_t>(lookup_table) +
                    static_cast<std::uint64_t>(thunk_index) * 8u;
                const std::uint64_t iat_rva64 =
                    static_cast<std::uint64_t>(first_thunk) +
                    static_cast<std::uint64_t>(thunk_index) * 8u;
                if (lookup_rva64 > 0xFFFFFFFFu || iat_rva64 > 0xFFFFFFFFu) {
                    return fail(PeLoadError::BadImportTable);
                }
                std::uint64_t thunk = 0;
                if (!image.read_rva_u64(static_cast<std::uint32_t>(lookup_rva64), thunk)) {
                    return fail(PeLoadError::BadImportTable);
                }
                if (thunk == 0) {
                    break;  // end of this library's thunk table
                }
                const std::uint32_t iat_rva = static_cast<std::uint32_t>(iat_rva64);
                if (iat_rva + 8u > size_of_image ||
                    !image.rva_to_offset(iat_rva).has_value()) {
                    return fail(PeLoadError::InvalidImportSlot);
                }
                PeLoadImport entry;
                entry.library = library;
                entry.lookup_rva = static_cast<std::uint32_t>(lookup_rva64);
                entry.iat_rva = iat_rva;
                if ((thunk & kOrdinalFlag) != 0) {
                    entry.ordinal = static_cast<std::uint16_t>(thunk & 0xFFFFu);
                } else {
                    if (thunk == 0 || thunk > 0xFFFFFFFFu) {
                        return fail(PeLoadError::BadImportTable);
                    }
                    std::uint16_t hint = 0;
                    if (!image.read_rva_u16(static_cast<std::uint32_t>(thunk), hint)) {
                        return fail(PeLoadError::BadImportTable);
                    }
                    (void)hint;
                    if (!image.read_rva_string(static_cast<std::uint32_t>(thunk) + 2u, entry.name,
                                               kMaxSymbolName, kMaxSymbolName) ||
                        entry.name.empty()) {
                        return fail(PeLoadError::BadImportName);
                    }
                }
                image.imports_.push_back(std::move(entry));
            }
        }
    }

    return image;
}

bool PeExecutable::layout(std::vector<std::byte>& image, PeLoadError* error) const {
    auto fail = [error](PeLoadError code) {
        if (error != nullptr) {
            *error = code;
        }
        return false;
    };
    if (error != nullptr) {
        *error = PeLoadError::None;
    }
    if (size_of_image_ == 0 || size_of_image_ > kMaxImageSize) {
        return fail(PeLoadError::InvalidImageSize);
    }
    if (data_.size() < size_of_headers_) {
        return fail(PeLoadError::InvalidHeadersSize);
    }
    image.assign(size_of_image_, std::byte{0});
    std::copy_n(data_.begin(), size_of_headers_, image.begin());
    for (const PeLoadSection& section : sections_) {
        if (section.raw_size == 0) {
            continue;
        }
        if (section.raw_pointer > data_.size() ||
            section.raw_size > data_.size() - section.raw_pointer ||
            section.virtual_address > image.size() ||
            section.raw_size > image.size() - section.virtual_address) {
            return fail(PeLoadError::SectionOutOfBounds);
        }
        std::copy_n(data_.begin() + static_cast<std::ptrdiff_t>(section.raw_pointer),
                    section.raw_size,
                    image.begin() + static_cast<std::ptrdiff_t>(section.virtual_address));
    }
    return true;
}

bool resolve_imports(std::vector<std::byte>& image, const PeExecutable& executable,
                     const PeImportResolver& resolver, PeLoadError* error) {
    if (error != nullptr) {
        *error = PeLoadError::None;
    }
    if (image.size() < executable.size_of_image()) {
        if (error != nullptr) {
            *error = PeLoadError::ImageBufferTooSmall;
        }
        return false;
    }
    for (const PeLoadImport& import : executable.imports()) {
        if (static_cast<std::uint64_t>(import.iat_rva) + 8u > image.size()) {
            if (error != nullptr) {
                *error = PeLoadError::InvalidImportSlot;
            }
            return false;
        }
        if (!resolver) {
            if (error != nullptr) {
                *error = PeLoadError::ImportNotResolved;
            }
            return false;
        }
        const std::optional<std::uint64_t> address = resolver(import.library, import);
        if (!address || *address == 0) {
            if (error != nullptr) {
                *error = PeLoadError::ImportNotResolved;
            }
            return false;
        }
        const std::uint64_t value = *address;
        for (std::size_t i = 0; i < 8; ++i) {
            image[static_cast<std::size_t>(import.iat_rva) + i] =
                std::byte{static_cast<unsigned char>((value >> (8 * i)) & 0xFFu)};
        }
    }
    return true;
}

}  // namespace windroid
