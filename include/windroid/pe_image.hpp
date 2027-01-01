// PE/COFF image reading for WinDroid's user-mode NT kernel.
//
// This module parses the on-disk form of a PE32+ image: DOS/NT/optional
// headers, the section table and the export directory. It is deliberately
// small and dependency-free so that it can be unit-tested on any host and
// reused by both the Android build and desktop experiments.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace windroid {

enum class PeError {
    None = 0,
    Truncated,
    BadDosMagic,
    BadPeSignature,
    UnsupportedMachine,
    NotPe32Plus,
    TooManySections,
    BadSectionTable,
    BadDataDirectory,
    BadExportTable,
};

std::string_view to_string(PeError error) noexcept;

struct PeExport {
    std::string name;
    std::uint32_t ordinal = 0;
    std::uint32_t rva = 0;  // function entry RVA, or forwarder string RVA
    bool forwarder = false;
};

class PeImage {
public:
    // Parses a complete PE32+ ARM64 image held in memory. The bytes are copied
    // into the returned object. On failure returns std::nullopt and, when
    // `error` is non-null, stores a diagnostic code.
    static std::optional<PeImage> parse(std::span<const std::byte> bytes,
                                        PeError* error = nullptr);

    std::uint16_t machine() const noexcept { return machine_; }
    std::uint64_t image_base() const noexcept { return image_base_; }
    const std::vector<PeExport>& exports() const noexcept { return exports_; }
    // Looks up a named export (exact, case-sensitive) or an ordinal exported
    // through the export address table, including ordinals with no name.
    std::optional<PeExport> find_export(std::string_view name) const;
    std::optional<PeExport> find_export_by_ordinal(std::uint32_t ordinal) const;
    std::size_t section_count() const noexcept { return sections_.size(); }
    std::span<const std::byte> data() const noexcept { return data_; }

    // Returns a view of `size` bytes at `rva` in the image's file layout. The
    // range must be contiguous in the file and inside one mapped region.
    std::optional<std::span<const std::byte>> view_rva(std::uint32_t rva,
                                                        std::size_t size) const noexcept;

    // Translates an RVA to a file offset (headers map 1:1; sections use
    // VirtualAddress -> PointerToRawData). Returns nullopt for unbacked or
    // unmapped RVAs.
    std::optional<std::size_t> rva_to_offset(std::uint32_t rva) const noexcept;

private:
    struct Section {
        std::uint32_t virtual_address = 0;
        std::uint32_t virtual_size = 0;
        std::uint32_t raw_size = 0;
        std::uint32_t raw_pointer = 0;
    };

    std::vector<std::byte> data_;
    std::vector<Section> sections_;
    std::vector<PeExport> exports_;
    std::vector<std::uint32_t> function_rvas_;  // export address table, indexed by ordinal-base
    std::uint16_t machine_ = 0;
    std::uint64_t image_base_ = 0;
    std::uint32_t size_of_headers_ = 0;
    std::uint32_t export_rva_ = 0;
    std::uint32_t export_size_ = 0;
    std::uint32_t ordinal_base_ = 0;
};

}  // namespace windroid
