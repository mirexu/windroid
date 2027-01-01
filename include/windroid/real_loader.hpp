// Real Windows ARM64 dependency loader core.
//
// This is the M2 counterpart of the synthetic PE loader: it lays real
// Windows 11 ARM64 images out as a virtual image, applies base relocations,
// follows API Set Schema mappings and forwarded exports, and patches every
// regular import slot with the final address. Delay-load descriptors are
// decoded and reported; they can optionally be resolved eagerly as well.
//
// The loader never executes guest code and never downloads or embeds Windows
// binaries. Callers supply module bytes: from a user-provided Windows image
// on the host, or from an app-private directory on Android.
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "windroid/api_set.hpp"
#include "windroid/pe_image.hpp"
#include "windroid/pe_loader.hpp"

namespace windroid {

enum class RealLoadError {
    None = 0,
    BadImage,
    BadApiSetSchema,
    ApiSetUnresolved,
    ModuleFileUnavailable,
    TooManyModules,
    RelocationUnsupported,
    BadRelocationTable,
    ImageNotRelocatable,
    BadImportTable,
    ImportSymbolMissing,
    ForwarderMalformed,
    ForwarderLoop,
    ForwarderTooDeep,
    BadDelayImportTable,
    ImportSlotOutOfBounds,
    NoCodeAddressSpace,
};

std::string_view to_string(RealLoadError error) noexcept;

struct RealLoadedImport {
    std::string library;  // normalized library named by the import descriptor
    std::string host;     // module the library maps to directly (after API Set mapping)
    std::string symbol;   // empty for ordinal imports
    std::uint32_t ordinal = 0;
    bool by_ordinal = false;
    std::string resolved_module;  // module that owns the final export RVA
    std::uint32_t export_rva = 0;
    std::uint64_t address = 0;
    std::uint32_t iat_rva = 0;
    std::uint32_t forwarder_depth = 0;
    std::string chain;  // "module!symbol -> ... -> final_module!export"
};

struct RealDelayImportLibrary {
    std::string library;
    std::string host;  // mapped host, or empty when an unresolved API set was skipped
    bool api_set_found = true;
    std::uint32_t handle_rva = 0;
    std::uint32_t iat_rva = 0;
    std::uint32_t int_rva = 0;
    std::uint32_t function_count = 0;
    bool resolved = false;
};

struct RealLoadedModule {
    std::string name;  // normalized lower-case module file name
    std::uint64_t preferred_base = 0;
    std::uint64_t base = 0;
    std::uint32_t size_of_image = 0;
    std::uint32_t size_of_headers = 0;
    std::uint32_t entry_point_rva = 0;
    bool is_dll = false;
    bool relocated = false;
    std::uint32_t relocation_blocks = 0;
    std::uint32_t relocation_entries = 0;
    std::vector<std::byte> image;  // laid-out, relocated image with patched IAT
    std::vector<RealLoadedImport> imports;
    std::vector<RealDelayImportLibrary> delay_imports;
};

struct RealLoadOptions {
    // Resolve delay-load descriptors eagerly (load their libraries, patch the
    // delay IAT and the module-handle slot). Off by default: real Windows
    // modules delay-load many optional components that are not needed for the
    // static import closure.
    bool resolve_delay_imports = false;
    // First address used when a module's preferred base is already occupied.
    std::uint64_t fallback_base_start = 0x10000000000ull;
    // Highest address (exclusive) the loader may place an image at. Zero means
    // the core's default. A host with a smaller user virtual-address space
    // (for example a 39-bit Linux process) can lower this so images whose
    // preferred base is out of reach are relocated into the reachable range.
    std::uint64_t max_load_address = 0;
};

using RealModuleReader =
    std::function<std::optional<std::vector<std::byte>>(std::string_view module_name)>;

class RealModuleLoader {
public:
    RealModuleLoader(ApiSetMap api_set, RealModuleReader reader, RealLoadOptions options = {});

    // Loads `root_name` from caller-provided bytes and recursively resolves its
    // regular import closure through `reader`. On success `modules()` is in
    // load order (root first) and every module's IAT slots are patched.
    bool load(std::string_view root_name, std::span<const std::byte> root_bytes,
              RealLoadError* error = nullptr);

    const std::vector<std::unique_ptr<RealLoadedModule>>& modules() const noexcept {
        return modules_;
    }
    const std::string& error_detail() const noexcept { return error_detail_; }
    std::size_t forwarders_followed() const noexcept { return forwarders_followed_; }
    const ApiSetMap& api_set() const noexcept { return api_set_; }

    static std::string normalize_module_name(std::string_view name);
    static bool is_api_set_module(std::string_view name) noexcept;

private:
    struct RawDelaySymbol {
        std::string name;
        std::uint32_t ordinal = 0;
        bool by_ordinal = false;
        std::uint32_t iat_rva = 0;
    };
    struct RawDelayImport {
        std::string library;
        std::uint32_t handle_rva = 0;
        std::uint32_t iat_rva = 0;
        std::uint32_t int_rva = 0;
        std::vector<RawDelaySymbol> symbols;
    };
    struct ResolvedExport {
        std::size_t module_index = 0;
        std::uint32_t export_rva = 0;
        std::uint32_t depth = 0;
        std::string chain;
    };

    bool fail(RealLoadError code, std::string detail);
    bool add_module(const std::string& name, std::span<const std::byte> bytes,
                    std::size_t* out_index);
    bool ensure_module(const std::string& name, std::size_t* out_index);
    bool map_library(const std::string& library, bool require_api_set, std::string& host,
                     bool& api_set_found, std::string_view caller_module = {});
    bool find_free_base(std::uint64_t preferred, std::uint32_t size, bool may_relocate,
                        std::uint64_t& base_out) const;
    bool apply_relocations(RealLoadedModule& module, const PeExecutable& executable,
                           std::uint64_t delta);
    bool parse_delay_imports(const PeExecutable& executable, std::vector<RawDelayImport>& out);
    bool resolve_export_recursive(const std::string& module_name, const std::string& symbol,
                                  bool by_ordinal, std::uint32_t ordinal, std::uint32_t depth,
                                  std::unordered_set<std::string>& visited,
                                  std::vector<std::string>& chain, ResolvedExport& out);
    bool resolve_module(std::size_t module_index);
    bool patch_slot(std::vector<std::byte>& image, std::uint32_t rva, std::uint64_t value,
                    const char* what);

    ApiSetMap api_set_;
    RealModuleReader reader_;
    RealLoadOptions options_;
    std::vector<std::unique_ptr<RealLoadedModule>> modules_;
    std::vector<PeExecutable> executables_;  // parallel to modules_
    std::vector<PeImage> exports_;           // parallel to modules_
    std::unordered_map<std::string, std::size_t> index_;
    std::unordered_map<std::string, std::pair<std::string, bool>> library_cache_;
    std::string error_detail_;
    RealLoadError last_error_ = RealLoadError::None;
    std::size_t forwarders_followed_ = 0;
};

}  // namespace windroid
