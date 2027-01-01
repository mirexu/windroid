// In-memory image loading for PE32+ ARM64 executables.
//
// PeImage (pe_image.hpp) only reads exports for syscall binding. PeExecutable
// adds what a loader needs before the first instruction of an executable can
// run under WinDroid:
//   * validation of the DOS/NT/optional headers, alignment and section layout;
//   * import directory decoding (name and ordinal imports, IAT slot addresses);
//   * laying file bytes out as a SizeOfImage virtual image with zero-filled
//     gaps, exactly as a loader would map it at ImageBase;
//   * resolving each import through a caller-supplied resolver and patching the
//     resulting addresses into the IAT of that image.
//
// The module is pure, dependency-free host code so it can be unit-tested on
// any platform and reused unchanged inside the Android app.
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace windroid {

enum class PeLoadError {
    None = 0,
    Truncated,
    BadDosMagic,
    BadPeSignature,
    UnsupportedMachine,
    NotPe32Plus,
    UnsupportedCharacteristics,
    TooManySections,
    BadOptionalHeader,
    BadSectionTable,
    BadAlignment,
    InvalidImageSize,
    InvalidHeadersSize,
    SectionOutOfBounds,
    InvalidEntryPoint,
    BadImportTable,
    BadImportName,
    TooManyImports,
    ImportNotResolved,
    InvalidImportSlot,
    ImageBufferTooSmall,
};

std::string_view to_string(PeLoadError error) noexcept;

struct PeLoadSection {
    std::string name;
    std::uint32_t virtual_address = 0;
    std::uint32_t virtual_size = 0;
    std::uint32_t raw_size = 0;
    std::uint32_t raw_pointer = 0;
    std::uint32_t characteristics = 0;
};

struct PeLoadImport {
    std::string library;  // DLL name from the import descriptor, ASCII-lowercased
    std::string name;     // empty when by_ordinal() is true
    std::uint16_t ordinal = 0;
    std::uint32_t lookup_rva = 0;  // slot in the ILT/OFT that described this import
    std::uint32_t iat_rva = 0;     // slot in the IAT that must hold the resolved address

    bool by_ordinal() const noexcept { return !name.empty() ? false : true; }
};

class PeExecutable {
public:
    static std::optional<PeExecutable> parse(std::span<const std::byte> bytes,
                                             PeLoadError* error = nullptr);

    std::uint16_t machine() const noexcept { return machine_; }
    std::uint32_t characteristics() const noexcept { return characteristics_; }
    std::uint64_t image_base() const noexcept { return image_base_; }
    std::uint32_t size_of_image() const noexcept { return size_of_image_; }
    std::uint32_t size_of_headers() const noexcept { return size_of_headers_; }
    std::uint32_t section_alignment() const noexcept { return section_alignment_; }
    std::uint32_t file_alignment() const noexcept { return file_alignment_; }
    std::uint32_t entry_point_rva() const noexcept { return entry_point_rva_; }
    bool is_dll() const noexcept { return (characteristics_ & kFileDll) != 0; }
    bool has_relocations() const noexcept { return relocation_rva_ != 0 && relocation_size_ != 0; }
    std::uint32_t relocation_rva() const noexcept { return relocation_rva_; }
    std::uint32_t relocation_size() const noexcept { return relocation_size_; }
    std::uint32_t delay_import_rva() const noexcept { return delay_import_rva_; }
    std::uint32_t delay_import_size() const noexcept { return delay_import_size_; }
    bool dynamic_base() const noexcept { return (dll_characteristics_ & kDynamicBase) != 0; }
    const std::vector<PeLoadSection>& sections() const noexcept { return sections_; }
    const std::vector<PeLoadImport>& imports() const noexcept { return imports_; }
    std::span<const std::byte> data() const noexcept { return data_; }

    // Translates an RVA to a file offset in the on-disk/image-file layout.
    std::optional<std::size_t> rva_to_offset(std::uint32_t rva) const noexcept;

    // Builds the virtual image a loader maps at ImageBase: headers at RVA 0,
    // each section at its VirtualAddress, and zeros for unbacked/gapped bytes.
    bool layout(std::vector<std::byte>& image, PeLoadError* error = nullptr) const;

    static constexpr std::uint16_t kMachineArm64 = 0xAA64u;
    static constexpr std::uint16_t kDosMagic = 0x5A4Du;
    static constexpr std::uint32_t kPeSignature = 0x00004550u;
    static constexpr std::uint16_t kOptionalPe32Plus = 0x020Bu;
    static constexpr std::uint16_t kFileExecutableImage = 0x0002u;
    static constexpr std::uint16_t kFileDll = 0x2000u;
    static constexpr std::uint16_t kDynamicBase = 0x0040u;
    static constexpr std::uint32_t kSectionExecute = 0x20000000u;

private:
    bool read_rva_bytes(std::uint32_t rva, std::size_t size,
                        std::span<const std::byte>& out) const noexcept;
    bool read_rva_u16(std::uint32_t rva, std::uint16_t& out) const noexcept;
    bool read_rva_u32(std::uint32_t rva, std::uint32_t& out) const noexcept;
    bool read_rva_u64(std::uint32_t rva, std::uint64_t& out) const noexcept;
    bool read_rva_string(std::uint32_t rva, std::string& out, std::size_t max_length,
                         std::size_t max_chars) const;

    std::vector<std::byte> data_;
    std::vector<PeLoadSection> sections_;
    std::vector<PeLoadImport> imports_;
    std::uint16_t machine_ = 0;
    std::uint16_t characteristics_ = 0;
    std::uint16_t dll_characteristics_ = 0;
    std::uint64_t image_base_ = 0;
    std::uint32_t size_of_image_ = 0;
    std::uint32_t size_of_headers_ = 0;
    std::uint32_t section_alignment_ = 0;
    std::uint32_t file_alignment_ = 0;
    std::uint32_t entry_point_rva_ = 0;
    std::uint32_t relocation_rva_ = 0;
    std::uint32_t relocation_size_ = 0;
    std::uint32_t delay_import_rva_ = 0;
    std::uint32_t delay_import_size_ = 0;
};

// Resolves one import to the address it should have in the loaded image.
using PeImportResolver =
    std::function<std::optional<std::uint64_t>(std::string_view library, const PeLoadImport& import)>;

// Patches each import's resolved address into the IAT of an already laid-out
// image. Returns false and sets *error on the first unresolved import or
// invalid IAT slot.
bool resolve_imports(std::vector<std::byte>& image, const PeExecutable& executable,
                     const PeImportResolver& resolver, PeLoadError* error = nullptr);

}  // namespace windroid
