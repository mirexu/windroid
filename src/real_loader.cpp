// Real Windows ARM64 dependency loader core implementation.
#include "windroid/real_loader.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <limits>
#include <utility>

namespace windroid {
namespace {

constexpr std::uint64_t kMaxUserAddress = 0x00007FFFFFFF0000ull;
constexpr std::uint32_t kMaxLoadedModules = 256;
constexpr std::uint32_t kMaxForwarderDepth = 16;
constexpr std::size_t kMaxModuleNameLength = 256;
constexpr std::size_t kMaxSymbolNameLength = 512;
constexpr std::uint32_t kMaxDelayDescriptors = 4096;
constexpr std::uint32_t kMaxDelaySymbols = 65536;

std::uint16_t load_le16(const std::byte* p) noexcept {
    return static_cast<std::uint16_t>(std::to_integer<unsigned>(p[0]) |
                                      (std::to_integer<unsigned>(p[1]) << 8));
}

std::uint32_t load_le32(const std::byte* p) noexcept {
    return static_cast<std::uint32_t>(std::to_integer<unsigned>(p[0])) |
           (static_cast<std::uint32_t>(std::to_integer<unsigned>(p[1])) << 8) |
           (static_cast<std::uint32_t>(std::to_integer<unsigned>(p[2])) << 16) |
           (static_cast<std::uint32_t>(std::to_integer<unsigned>(p[3])) << 24);
}

std::uint64_t load_le64(const std::byte* p) noexcept {
    return static_cast<std::uint64_t>(load_le32(p)) |
           (static_cast<std::uint64_t>(load_le32(p + 4)) << 32);
}

void store_le64(std::byte* p, std::uint64_t value) noexcept {
    for (std::size_t i = 0; i < 8; ++i) {
        p[i] = static_cast<std::byte>((value >> (i * 8)) & 0xFFu);
    }
}

std::string hex64(std::uint64_t value) {
    char buffer[32] = {};
    std::snprintf(buffer, sizeof(buffer), "0x%llx", static_cast<unsigned long long>(value));
    return std::string(buffer);
}

bool is_zero_span(std::span<const std::byte> bytes) noexcept {
    for (const std::byte b : bytes) {
        if (b != std::byte{0}) {
            return false;
        }
    }
    return true;
}

std::string join_labels(const std::vector<std::string>& labels) {
    std::string out;
    for (std::size_t i = 0; i < labels.size(); ++i) {
        if (i != 0) {
            out += " -> ";
        }
        out += labels[i];
    }
    return out;
}

bool read_rva_span(const PeExecutable& pe, std::uint32_t rva, std::size_t size,
                   std::span<const std::byte>& out) noexcept {
    if (size == 0) {
        out = {};
        return true;
    }
    const std::uint64_t last = static_cast<std::uint64_t>(rva) + size - 1;
    if (last > 0xFFFFFFFFull) {
        return false;
    }
    const auto first_offset = pe.rva_to_offset(rva);
    const auto last_offset = pe.rva_to_offset(static_cast<std::uint32_t>(last));
    if (!first_offset || !last_offset) {
        return false;
    }
    if (*last_offset != *first_offset + size - 1) {
        return false;
    }
    if (*first_offset > pe.data().size() || size > pe.data().size() - *first_offset) {
        return false;
    }
    out = pe.data().subspan(*first_offset, size);
    return true;
}

bool read_cstring_span(std::span<const std::byte> bytes, std::size_t offset,
                       std::size_t max_length, std::string& out) {
    if (offset >= bytes.size()) {
        return false;
    }
    std::string value;
    for (std::size_t i = 0; i < max_length; ++i) {
        if (offset + i >= bytes.size()) {
            return false;
        }
        const unsigned char ch = std::to_integer<unsigned char>(bytes[offset + i]);
        if (ch == 0) {
            out = std::move(value);
            return true;
        }
        value.push_back(static_cast<char>(ch));
    }
    return false;
}

bool read_cstring_pe(const PeExecutable& pe, std::uint32_t rva, std::size_t max_length,
                     std::string& out) {
    const auto offset = pe.rva_to_offset(rva);
    if (!offset) {
        return false;
    }
    return read_cstring_span(pe.data(), *offset, max_length, out);
}

bool read_cstring_image(const PeImage& image, std::uint32_t rva, std::size_t max_length,
                        std::string& out) {
    const auto offset = image.rva_to_offset(rva);
    if (!offset) {
        return false;
    }
    return read_cstring_span(image.data(), *offset, max_length, out);
}

}  // namespace

std::string_view to_string(RealLoadError error) noexcept {
    switch (error) {
        case RealLoadError::None: return "None";
        case RealLoadError::BadImage: return "BadImage";
        case RealLoadError::BadApiSetSchema: return "BadApiSetSchema";
        case RealLoadError::ApiSetUnresolved: return "ApiSetUnresolved";
        case RealLoadError::ModuleFileUnavailable: return "ModuleFileUnavailable";
        case RealLoadError::TooManyModules: return "TooManyModules";
        case RealLoadError::RelocationUnsupported: return "RelocationUnsupported";
        case RealLoadError::BadRelocationTable: return "BadRelocationTable";
        case RealLoadError::ImageNotRelocatable: return "ImageNotRelocatable";
        case RealLoadError::BadImportTable: return "BadImportTable";
        case RealLoadError::ImportSymbolMissing: return "ImportSymbolMissing";
        case RealLoadError::ForwarderMalformed: return "ForwarderMalformed";
        case RealLoadError::ForwarderLoop: return "ForwarderLoop";
        case RealLoadError::ForwarderTooDeep: return "ForwarderTooDeep";
        case RealLoadError::BadDelayImportTable: return "BadDelayImportTable";
        case RealLoadError::ImportSlotOutOfBounds: return "ImportSlotOutOfBounds";
        case RealLoadError::NoCodeAddressSpace: return "NoCodeAddressSpace";
    }
    return "Unknown";
}

RealModuleLoader::RealModuleLoader(ApiSetMap api_set, RealModuleReader reader,
                                   RealLoadOptions options)
    : api_set_(std::move(api_set)), reader_(std::move(reader)), options_(options) {
    if (options_.fallback_base_start == 0) {
        options_.fallback_base_start = 0x10000000000ull;
    }
    modules_.reserve(64);
    executables_.reserve(64);
    exports_.reserve(64);
    index_.reserve(64);
    library_cache_.reserve(64);
}

std::string RealModuleLoader::normalize_module_name(std::string_view name) {
    std::string result;
    result.reserve(name.size() + 4);
    for (const char ch : name) {
        const unsigned char byte = static_cast<unsigned char>(ch);
        if (byte == 0 || std::isspace(byte) != 0) {
            continue;
        }
        result.push_back(static_cast<char>(std::tolower(byte)));
    }
    if (result.empty()) {
        return result;
    }
    if (result.find('.') == std::string::npos) {
        result += ".dll";
    }
    return result;
}

bool RealModuleLoader::is_api_set_module(std::string_view name) noexcept {
    return ApiSetMap::is_api_set_name(name);
}

bool RealModuleLoader::fail(RealLoadError code, std::string detail) {
    last_error_ = code;
    error_detail_ = std::move(detail);
    return false;
}

bool RealModuleLoader::patch_slot(std::vector<std::byte>& image, std::uint32_t rva,
                                  std::uint64_t value, const char* what) {
    if (static_cast<std::uint64_t>(rva) + 8 > image.size()) {
        return fail(RealLoadError::ImportSlotOutOfBounds, std::string(what) + " slot at RVA " + hex64(rva) +
                                               " lies outside the mapped image");
    }
    store_le64(image.data() + rva, value);
    return true;
}

bool RealModuleLoader::find_free_base(std::uint64_t preferred, std::uint32_t size,
                                      bool may_relocate, std::uint64_t& base_out) const {
    (void)may_relocate;
    if (size == 0) {
        return false;
    }
    const auto overlaps = [this, size](std::uint64_t base) {
        const std::uint64_t end = base + size;
        for (const auto& module : modules_) {
            const std::uint64_t other_begin = module->base;
            const std::uint64_t other_end = other_begin + module->size_of_image;
            if (base < other_end && other_begin < end) {
                return true;
            }
        }
        return false;
    };
    const std::uint64_t limit = options_.max_load_address == 0
                                    ? kMaxUserAddress
                                    : (options_.max_load_address < kMaxUserAddress
                                           ? options_.max_load_address
                                           : kMaxUserAddress);
    if (size > limit) {
        return false;
    }
    if (preferred != 0 && preferred <= limit - size && !overlaps(preferred)) {
        base_out = preferred;
        return true;
    }
    const std::uint64_t step = (static_cast<std::uint64_t>(size) + 0xFFFFull) & ~0xFFFFull;
    if (step == 0) {
        return false;
    }
    std::uint64_t candidate =
        (options_.fallback_base_start + 0xFFFFull) & ~0xFFFFull;
    for (std::uint32_t i = 0; i < (1u << 22); ++i) {
        if (candidate > limit - size) {
            return false;
        }
        if (!overlaps(candidate)) {
            base_out = candidate;
            return true;
        }
        candidate += step;
    }
    return false;
}

bool RealModuleLoader::apply_relocations(RealLoadedModule& module,
                                         const PeExecutable& executable, std::uint64_t delta) {
    if (delta == 0) {
        module.relocated = false;
        return true;
    }
    const std::uint32_t rva = executable.relocation_rva();
    const std::uint32_t size = executable.relocation_size();
    if (rva == 0 || size < 8 ||
        static_cast<std::uint64_t>(rva) + size > module.image.size()) {
        return fail(RealLoadError::BadRelocationTable, "relocation directory is missing or outside the image of " +
                                            module.name);
    }
    std::uint64_t cursor = 0;
    while (cursor < size) {
        if (size - cursor < 8) {
            return fail(RealLoadError::BadRelocationTable, "trailing bytes in relocation directory of " +
                                                module.name);
        }
        const std::byte* header = module.image.data() + rva + cursor;
        const std::uint32_t page = load_le32(header);
        const std::uint32_t block_size = load_le32(header + 4);
        if (block_size == 0) {
            if (page != 0) {
                return fail(RealLoadError::BadRelocationTable, "zero-sized relocation block in " + module.name);
            }
            break;
        }
        if (block_size < 8 || (block_size & 1u) != 0 || block_size > size - cursor) {
            return fail(RealLoadError::BadRelocationTable, "malformed relocation block in " + module.name);
        }
        ++module.relocation_blocks;
        for (std::uint32_t offset = 8; offset + 2 <= block_size; offset += 2) {
            const std::uint16_t entry = load_le16(header + offset);
            const std::uint32_t type = entry >> 12;
            const std::uint32_t within_page = entry & 0xFFFu;
            if (type == 0) {
                continue;
            }
            if (type != 10u) {
                return fail(RealLoadError::RelocationUnsupported,
                            "unsupported base relocation type " + std::to_string(type) + " in " +
                                module.name + " at block " + hex64(page));
            }
            const std::uint64_t target = static_cast<std::uint64_t>(page) + within_page;
            if (target + 8 > module.image.size()) {
                return fail(RealLoadError::BadRelocationTable, "relocation target outside image of " + module.name);
            }
            std::byte* slot = module.image.data() + target;
            store_le64(slot, load_le64(slot) + delta);
            ++module.relocation_entries;
        }
        cursor += block_size;
    }
    module.relocated = true;
    return true;
}

bool RealModuleLoader::parse_delay_imports(const PeExecutable& executable,
                                          std::vector<RawDelayImport>& out) {
    const std::uint32_t rva = executable.delay_import_rva();
    const std::uint32_t size = executable.delay_import_size();
    if (rva == 0 || size == 0) {
        return true;
    }
    if (size < 32) {
        return fail(RealLoadError::BadDelayImportTable, "delay-load directory is smaller than one descriptor");
    }
    std::uint32_t descriptors = size / 32;
    if (descriptors > kMaxDelayDescriptors) {
        descriptors = kMaxDelayDescriptors;
    }
    for (std::uint32_t i = 0; i < descriptors; ++i) {
        const std::uint64_t desc_off = static_cast<std::uint64_t>(rva) + i * 32u;
        if (desc_off + 32 > executable.size_of_image()) {
            return fail(RealLoadError::BadDelayImportTable, "delay-load descriptor lies outside the image");
        }
        std::span<const std::byte> desc;
        if (!read_rva_span(executable, static_cast<std::uint32_t>(desc_off), 32, desc)) {
            return fail(RealLoadError::BadDelayImportTable, "delay-load descriptor is not file-backed");
        }
        if (is_zero_span(desc)) {
            break;
        }
        const std::uint32_t attributes = load_le32(desc.data());
        if (attributes != 1u) {
            return fail(RealLoadError::BadDelayImportTable,
                        "unsupported delay-load descriptor attributes " +
                            std::to_string(attributes));
        }
        const std::uint32_t name_rva = load_le32(desc.data() + 4);
        const std::uint32_t handle_rva = load_le32(desc.data() + 8);
        const std::uint32_t iat_rva = load_le32(desc.data() + 12);
        const std::uint32_t int_rva = load_le32(desc.data() + 16);
        if (name_rva == 0 || iat_rva == 0 || int_rva == 0 ||
            iat_rva >= executable.size_of_image() || int_rva >= executable.size_of_image() ||
            (handle_rva != 0 &&
             static_cast<std::uint64_t>(handle_rva) + 8 > executable.size_of_image())) {
            return fail(RealLoadError::BadDelayImportTable, "delay-load descriptor has invalid RVAs");
        }
        std::string raw_name;
        if (!read_cstring_pe(executable, name_rva, kMaxModuleNameLength, raw_name)) {
            return fail(RealLoadError::BadDelayImportTable, "delay-load library name is unreadable");
        }
        const std::string library = normalize_module_name(raw_name);
        if (library.empty()) {
            return fail(RealLoadError::BadDelayImportTable, "delay-load descriptor has an empty library name");
        }
        RawDelayImport raw;
        raw.library = library;
        raw.handle_rva = handle_rva;
        raw.iat_rva = iat_rva;
        raw.int_rva = int_rva;
        for (std::uint32_t index = 0;; ++index) {
            if (index >= kMaxDelaySymbols) {
                return fail(RealLoadError::BadDelayImportTable, "too many delay-load symbols in " + library);
            }
            const std::uint64_t thunk_rva = static_cast<std::uint64_t>(int_rva) + index * 8ull;
            const std::uint64_t slot_rva = static_cast<std::uint64_t>(iat_rva) + index * 8ull;
            if (thunk_rva + 8 > executable.size_of_image() ||
                slot_rva + 8 > executable.size_of_image()) {
                return fail(RealLoadError::BadDelayImportTable, "delay-load thunk table overruns image in " +
                                                    library);
            }
            const auto thunk_offset = executable.rva_to_offset(static_cast<std::uint32_t>(thunk_rva));
            if (!thunk_offset || *thunk_offset + 8 > executable.data().size()) {
                return fail(RealLoadError::BadDelayImportTable, "delay-load thunk is not file-backed in " +
                                                    library);
            }
            const std::uint64_t thunk = load_le64(executable.data().data() + *thunk_offset);
            if (thunk == 0) {
                break;
            }
            RawDelaySymbol symbol;
            if ((thunk & 0x8000000000000000ull) != 0) {
                symbol.by_ordinal = true;
                symbol.ordinal = static_cast<std::uint32_t>(thunk & 0xFFFFull);
            } else {
                if (thunk > 0xFFFFFFFFull - 2ull) {
                    return fail(RealLoadError::BadDelayImportTable, "delay-load name thunk is not an RVA in " +
                                                        library);
                }
                std::string name;
                // IMAGE_IMPORT_BY_NAME starts with a 2-byte hint before the name.
                if (!read_cstring_pe(executable, static_cast<std::uint32_t>(thunk + 2ull),
                                     kMaxSymbolNameLength, name) ||
                    name.empty()) {
                    return fail(RealLoadError::BadDelayImportTable, "delay-load symbol name is unreadable in " +
                                                        library);
                }
                symbol.name = std::move(name);
            }
            symbol.iat_rva = static_cast<std::uint32_t>(slot_rva);
            raw.symbols.push_back(std::move(symbol));
        }
        if (raw.symbols.empty()) {
            // A descriptor with an empty name table is legal (for example
            // msvcp_win.dll carries a zero-symbol descriptor for a WinRT error
            // contract that this image never imports at run time). Such a
            // library is never loaded by the Windows delay-load helper, so it
            // contributes no imports and no module to the loaded image set.
            continue;
        }
        out.push_back(std::move(raw));
    }
    return true;
}

bool RealModuleLoader::map_library(const std::string& library, bool require_api_set,
                                   std::string& host, bool& api_set_found,
                                   std::string_view caller_module) {
    const std::string normalized = normalize_module_name(library);
    if (normalized.empty()) {
        return fail(RealLoadError::ApiSetUnresolved, "empty library name");
    }
    const std::string caller = normalize_module_name(caller_module);
    const std::string cache_key = normalized + '\x1f' + caller;
    const auto cached = library_cache_.find(cache_key);
    if (cached != library_cache_.end()) {
        host = cached->second.first;
        api_set_found = cached->second.second;
        if (require_api_set && !api_set_found) {
            return fail(RealLoadError::ApiSetUnresolved, "API set contract not found in schema: " + normalized);
        }
        return true;
    }
    api_set_found = true;
    if (is_api_set_module(normalized)) {
        const ApiSetResolution resolution = api_set_.resolve(normalized, caller);
        if (resolution.found) {
            host = resolution.host;
            api_set_found = true;
        } else {
            host.clear();
            api_set_found = false;
        }
    } else {
        host = normalized;
    }
    library_cache_[cache_key] = {host, api_set_found};
    if (require_api_set && !api_set_found) {
        return fail(RealLoadError::ApiSetUnresolved, "API set contract not found in schema: " + normalized);
    }
    return true;
}

bool RealModuleLoader::add_module(const std::string& name, std::span<const std::byte> bytes,
                                  std::size_t* out_index) {
    if (modules_.size() >= kMaxLoadedModules) {
        return fail(RealLoadError::TooManyModules, "module count limit exceeded while adding " + name);
    }
    PeLoadError load_error = PeLoadError::None;
    auto executable = PeExecutable::parse(bytes, &load_error);
    if (!executable) {
        return fail(RealLoadError::BadImage, "failed to parse PE image " + name + ": " +
                                  std::string(to_string(load_error)));
    }
    PeError image_error = PeError::None;
    auto exports = PeImage::parse(bytes, &image_error);
    if (!exports) {
        return fail(RealLoadError::BadImage, "failed to parse exports of " + name + ": " +
                                  std::string(to_string(image_error)));
    }
    auto module = std::make_unique<RealLoadedModule>();
    module->name = name;
    module->preferred_base = executable->image_base();
    module->size_of_image = executable->size_of_image();
    module->size_of_headers = executable->size_of_headers();
    module->entry_point_rva = executable->entry_point_rva();
    module->is_dll = executable->is_dll();
    if (!executable->layout(module->image, &load_error)) {
        return fail(RealLoadError::BadImage, "failed to lay out PE image " + name + ": " +
                                  std::string(to_string(load_error)));
    }
    std::uint64_t base = 0;
    if (!find_free_base(module->preferred_base, module->size_of_image, true, base)) {
        return fail(RealLoadError::NoCodeAddressSpace, "no free load address for " + name);
    }
    if (base != module->preferred_base) {
        if (!executable->has_relocations()) {
            return fail(RealLoadError::ImageNotRelocatable,
                        name + " has no base relocations but its preferred base " +
                            hex64(module->preferred_base) + " is already occupied");
        }
        if (!apply_relocations(*module, *executable, base - module->preferred_base)) {
            return false;
        }
    }
    module->base = base;
    const std::size_t index = modules_.size();
    index_[name] = index;
    modules_.push_back(std::move(module));
    executables_.push_back(std::move(*executable));
    exports_.push_back(std::move(*exports));
    if (out_index != nullptr) {
        *out_index = index;
    }
    return true;
}

bool RealModuleLoader::ensure_module(const std::string& name, std::size_t* out_index) {
    const std::string normalized = normalize_module_name(name);
    if (normalized.empty()) {
        return fail(RealLoadError::ModuleFileUnavailable, "empty module name requested");
    }
    const auto found = index_.find(normalized);
    if (found != index_.end()) {
        if (out_index != nullptr) {
            *out_index = found->second;
        }
        return true;
    }
    if (!reader_) {
        return fail(RealLoadError::ModuleFileUnavailable, "no module reader configured for " + normalized);
    }
    std::optional<std::vector<std::byte>> bytes = reader_(normalized);
    if (!bytes || bytes->empty()) {
        return fail(RealLoadError::ModuleFileUnavailable, "module file is not available: " + normalized);
    }
    return add_module(normalized, std::span<const std::byte>(*bytes), out_index);
}

bool RealModuleLoader::resolve_export_recursive(const std::string& module_name,
                                                const std::string& symbol, bool by_ordinal,
                                                std::uint32_t ordinal, std::uint32_t depth,
                                                std::unordered_set<std::string>& visited,
                                                std::vector<std::string>& chain,
                                                ResolvedExport& out) {
    if (depth > kMaxForwarderDepth) {
        return fail(RealLoadError::ForwarderTooDeep,
                    "forwarder depth exceeded while resolving " + module_name + "!" +
                        (by_ordinal ? "#" + std::to_string(ordinal) : symbol));
    }
    std::size_t module_index = 0;
    if (!ensure_module(module_name, &module_index)) {
        return false;
    }
    const std::string& actual_name = modules_[module_index]->name;
    const std::string spec = by_ordinal ? "#" + std::to_string(ordinal) : symbol;
    const std::string label = actual_name + "!" + spec;
    if (!visited.insert(label).second) {
        return fail(RealLoadError::ForwarderLoop, "forwarder loop through " + label + " (chain: " +
                                       join_labels(chain) + ")");
    }
    chain.push_back(label);
    std::optional<PeExport> exp = by_ordinal
                                      ? exports_[module_index].find_export_by_ordinal(ordinal)
                                      : exports_[module_index].find_export(symbol);
    if (!exp) {
        return fail(RealLoadError::ImportSymbolMissing,
                    "missing export " + label + " (resolving import of " + chain.front() + ")");
    }
    if (exp->forwarder) {
        std::string forwarder;
        if (!read_cstring_image(exports_[module_index], exp->rva, kMaxSymbolNameLength,
                                forwarder)) {
            return fail(RealLoadError::ForwarderMalformed, "malformed forwarder string at " + label);
        }
        const std::size_t dot = forwarder.rfind('.');
        if (dot == std::string::npos || dot == 0 || dot + 1 >= forwarder.size()) {
            return fail(RealLoadError::ForwarderMalformed,
                        "bad forwarder string \"" + forwarder + "\" at " + label);
        }
        const std::string target_module_raw = forwarder.substr(0, dot);
        const std::string target_symbol_raw = forwarder.substr(dot + 1);
        bool target_by_ordinal = false;
        std::uint32_t target_ordinal = 0;
        std::string target_symbol;
        if (target_symbol_raw[0] == '#') {
            std::uint64_t value = 0;
            bool ok = target_symbol_raw.size() > 1;
            for (std::size_t i = 1; i < target_symbol_raw.size() && ok; ++i) {
                const unsigned char ch = static_cast<unsigned char>(target_symbol_raw[i]);
                if (std::isdigit(ch) == 0) {
                    ok = false;
                    break;
                }
                value = value * 10 + static_cast<std::uint64_t>(ch - '0');
                if (value > std::numeric_limits<std::uint32_t>::max()) {
                    ok = false;
                }
            }
            if (!ok) {
                return fail(RealLoadError::ForwarderMalformed,
                            "bad forwarder ordinal \"" + forwarder + "\" at " + label);
            }
            target_by_ordinal = true;
            target_ordinal = static_cast<std::uint32_t>(value);
        } else {
            target_symbol = target_symbol_raw;
        }
        std::string target_module;
        bool api_set_found = false;
        if (!map_library(target_module_raw, true, target_module, api_set_found,
                         modules_[module_index]->name)) {
            return false;
        }
        ++forwarders_followed_;
        return resolve_export_recursive(target_module, target_symbol, target_by_ordinal,
                                        target_ordinal, depth + 1, visited, chain, out);
    }
    out.module_index = module_index;
    out.export_rva = exp->rva;
    out.depth = depth;
    out.chain = join_labels(chain);
    return true;
}

bool RealModuleLoader::resolve_module(std::size_t module_index) {
    const std::string caller = modules_[module_index]->name;
    std::vector<RawDelayImport> delayed;
    if (!parse_delay_imports(executables_[module_index], delayed)) {
        return false;
    }
    const std::vector<PeLoadImport> imports = executables_[module_index].imports();
    for (const PeLoadImport& imp : imports) {
        std::string host;
        bool api_set_found = false;
        if (!map_library(imp.library, true, host, api_set_found, caller)) {
            return false;
        }
        std::size_t target_index = 0;
        if (!ensure_module(host, &target_index)) {
            return false;
        }
        std::unordered_set<std::string> visited;
        std::vector<std::string> chain;
        ResolvedExport resolved;
        if (!resolve_export_recursive(host, imp.name, imp.by_ordinal(), imp.ordinal, 0, visited,
                                      chain, resolved)) {
            return false;
        }
        const RealLoadedModule& target = *modules_[resolved.module_index];
        const std::uint64_t address = target.base + resolved.export_rva;
        if (!patch_slot(modules_[module_index]->image, imp.iat_rva, address,
                        "regular import")) {
            return false;
        }
        RealLoadedImport record;
        record.library = imp.library;
        record.host = host;
        record.symbol = imp.name;
        record.ordinal = imp.ordinal;
        record.by_ordinal = imp.by_ordinal();
        record.resolved_module = target.name;
        record.export_rva = resolved.export_rva;
        record.address = address;
        record.iat_rva = imp.iat_rva;
        record.forwarder_depth = resolved.depth;
        record.chain = std::move(resolved.chain);
        modules_[module_index]->imports.push_back(std::move(record));
    }
    for (const RawDelayImport& raw : delayed) {
        RealDelayImportLibrary record;
        record.library = raw.library;
        record.handle_rva = raw.handle_rva;
        record.iat_rva = raw.iat_rva;
        record.int_rva = raw.int_rva;
        record.function_count = static_cast<std::uint32_t>(raw.symbols.size());
        std::string host;
        bool api_set_found = false;
        if (!map_library(raw.library, options_.resolve_delay_imports, host, api_set_found,
                         caller)) {
            return false;
        }
        record.host = host;
        record.api_set_found = api_set_found;
        record.resolved = false;
        if (options_.resolve_delay_imports) {
            std::size_t target_index = 0;
            if (!ensure_module(host, &target_index)) {
                return false;
            }
            for (const RawDelaySymbol& symbol : raw.symbols) {
                std::unordered_set<std::string> visited;
                std::vector<std::string> chain;
                ResolvedExport resolved;
                if (!resolve_export_recursive(host, symbol.name, symbol.by_ordinal,
                                              symbol.ordinal, 0, visited, chain, resolved)) {
                    return false;
                }
                const std::uint64_t address =
                    modules_[resolved.module_index]->base + resolved.export_rva;
                if (!patch_slot(modules_[module_index]->image, symbol.iat_rva, address,
                                "delay-load import")) {
                    return false;
                }
            }
            if (raw.handle_rva != 0 &&
                !patch_slot(modules_[module_index]->image, raw.handle_rva,
                            modules_[target_index]->base, "delay-load module handle")) {
                return false;
            }
            record.resolved = true;
        }
        modules_[module_index]->delay_imports.push_back(std::move(record));
    }
    return true;
}

bool RealModuleLoader::load(std::string_view root_name, std::span<const std::byte> root_bytes,
                            RealLoadError* error) {
    modules_.clear();
    executables_.clear();
    exports_.clear();
    index_.clear();
    library_cache_.clear();
    error_detail_.clear();
    last_error_ = RealLoadError::None;
    forwarders_followed_ = 0;
    if (modules_.capacity() < 64) {
        modules_.reserve(64);
        executables_.reserve(64);
        exports_.reserve(64);
    }
    const std::string root = normalize_module_name(root_name);
    if (root.empty() || root_bytes.empty()) {
        fail(RealLoadError::BadImage, "root module name or image bytes are empty");
        if (error != nullptr) {
            *error = last_error_;
        }
        return false;
    }
    std::size_t root_index = 0;
    if (!add_module(root, root_bytes, &root_index)) {
        if (error != nullptr) {
            *error = last_error_;
        }
        return false;
    }
    for (std::size_t i = 0; i < modules_.size(); ++i) {
        if (!resolve_module(i)) {
            if (error != nullptr) {
                *error = last_error_;
            }
            return false;
        }
    }
    last_error_ = RealLoadError::None;
    error_detail_.clear();
    if (error != nullptr) {
        *error = RealLoadError::None;
    }
    return true;
}

}  // namespace windroid
