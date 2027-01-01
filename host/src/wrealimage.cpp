// WinDroid host tool: static dependency inspection of a real Windows ARM64
// executable/DLL using WinDroid's own loader core. The user supplies the
// Windows image directory (for example a System32 folder extracted from an ISO
// they own). No Microsoft binary is embedded, downloaded or redistributed.
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "windroid/api_set.hpp"
#include "windroid/real_loader.hpp"

namespace {

using windroid::ApiSetError;
using windroid::ApiSetMap;
using windroid::RealLoadError;
using windroid::RealModuleLoader;

std::string json_escape(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (const char ch : input) {
        if (ch == '"' || ch == '\\') {
            out.push_back('\\');
            out.push_back(ch);
        } else if (static_cast<unsigned char>(ch) < 0x20) {
            out.push_back('?');
        } else {
            out.push_back(ch);
        }
    }
    return out;
}

bool safe_module_name(std::string_view name) {
    if (name.empty() || name.size() > 200) {
        return false;
    }
    for (const char ch : name) {
        const unsigned char byte = static_cast<unsigned char>(ch);
        const bool ok = (byte >= 'a' && byte <= 'z') || (byte >= '0' && byte <= '9') ||
                        byte == '.' || byte == '_' || byte == '-';
        if (!ok) {
            return false;
        }
    }
    return name.find("..") == std::string_view::npos;
}

std::optional<std::vector<std::byte>> read_file(const std::filesystem::path& path) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec)) {
        return std::nullopt;
    }
    const auto size = std::filesystem::file_size(path, ec);
    if (ec || size == 0 || size > (static_cast<std::uintmax_t>(1) << 31)) {
        return std::nullopt;
    }
    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        return std::nullopt;
    }
    std::vector<std::byte> bytes(static_cast<std::size_t>(size));
    stream.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(size));
    if (!stream || static_cast<std::size_t>(stream.gcount()) != bytes.size()) {
        return std::nullopt;
    }
    return bytes;
}

std::uint64_t read_u64(const std::vector<std::byte>& image, std::uint32_t rva) {
    std::uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(std::to_integer<unsigned>(image[rva + i]))
                 << (i * 8);
    }
    return value;
}

}  // namespace

int main(int argc, char** argv) {
    int first = 1;
    if (argc > 1 && std::string_view(argv[1]) == "--app-domain") {
        // Accepted for uniformity with the other probe executables; the static
        // loader does not need to distinguish app from host domains.
        first = 2;
    }
    if (argc - first < 2) {
        std::cerr << "usage: wrealimage <windows-system32-dir> <root-module> "
                     "[--resolve-delay] [--json]\n";
        return 64;
    }
    const std::filesystem::path system_dir = std::filesystem::path(argv[first]);
    std::string root_name = argv[first + 1];
    bool resolve_delay = false;
    bool json = false;
    for (int i = first + 2; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--resolve-delay") {
            resolve_delay = true;
        } else if (arg == "--json") {
            json = true;
        } else {
            std::cerr << "unknown option: " << arg << "\n";
            return 64;
        }
    }
    auto schema_bytes = read_file(system_dir / "apisetschema.dll");
    if (!schema_bytes) {
        std::cerr << "cannot read apisetschema.dll from the supplied directory\n";
        return 2;
    }
    ApiSetError schema_error = ApiSetError::None;
    auto api_set = ApiSetMap::parse_pe(*schema_bytes, &schema_error);
    if (!api_set) {
        std::cerr << "cannot parse API set schema: " << windroid::to_string(schema_error) << "\n";
        return 2;
    }
    const std::string root_path_name = root_name;
    auto root_bytes = read_file(system_dir / RealModuleLoader::normalize_module_name(root_path_name));
    if (!root_bytes) {
        std::cerr << "cannot read root module " << root_path_name << "\n";
        return 2;
    }
    std::vector<std::string> missing;
    windroid::RealModuleReader reader =
        [&system_dir, &missing](std::string_view module_name) -> std::optional<std::vector<std::byte>> {
        const std::string name(module_name);
        if (!safe_module_name(name)) {
            missing.push_back(name + " (rejected name)");
            return std::nullopt;
        }
        auto bytes = read_file(system_dir / name);
        if (!bytes) {
            missing.push_back(name);
        }
        return bytes;
    };
    windroid::RealLoadOptions options;
    options.resolve_delay_imports = resolve_delay;
    RealModuleLoader loader(std::move(*api_set), reader, options);
    RealLoadError load_error = RealLoadError::None;
    const bool ok = loader.load(root_name, *root_bytes, &load_error);

    std::uint64_t total_imports = 0;
    std::uint64_t total_delayed_libraries = 0;
    std::uint64_t total_delayed_symbols = 0;
    std::uint64_t resolved_delayed_libraries = 0;
    std::uint64_t forwarded_imports = 0;
    std::uint64_t max_forwarder_depth = 0;
    std::size_t unresolved_delay_api_sets = 0;
    std::set<std::string> api_set_libraries;
    std::set<std::string> api_set_hosts;
    std::uint64_t iat_mismatches = 0;
    std::uint64_t relocated_modules = 0;
    std::uint64_t relocation_entries = 0;
    for (const auto& module : loader.modules()) {
        total_imports += module->imports.size();
        total_delayed_libraries += module->delay_imports.size();
        if (module->relocated) {
            ++relocated_modules;
            relocation_entries += module->relocation_entries;
        }
        for (const auto& imp : module->imports) {
            if (imp.forwarder_depth > 0) {
                ++forwarded_imports;
                if (imp.forwarder_depth > max_forwarder_depth) {
                    max_forwarder_depth = imp.forwarder_depth;
                }
            }
            if (RealModuleLoader::is_api_set_module(imp.library)) {
                api_set_libraries.insert(imp.library);
                api_set_hosts.insert(imp.host);
            }
            if (static_cast<std::uint64_t>(imp.iat_rva) + 8 > module->image.size() ||
                read_u64(module->image, imp.iat_rva) != imp.address) {
                ++iat_mismatches;
            }
            bool target_found = false;
            for (const auto& candidate : loader.modules()) {
                if (candidate->name == imp.resolved_module) {
                    target_found = imp.address == candidate->base + imp.export_rva &&
                                   imp.export_rva < candidate->size_of_image;
                    break;
                }
            }
            if (!target_found) {
                ++iat_mismatches;
            }
        }
        for (const auto& delay : module->delay_imports) {
            total_delayed_symbols += delay.function_count;
            if (delay.resolved) {
                ++resolved_delayed_libraries;
            }
            if (!delay.api_set_found) {
                ++unresolved_delay_api_sets;
            }
        }
    }
    if (json) {
        std::cout << "{\n";
        std::cout << "  \"status\": \"" << (ok ? "LOADED" : "FAILED") << "\",\n";
        std::cout << "  \"root\": \"" << json_escape(root_name) << "\",\n";
        std::cout << "  \"error\": \"" << (ok ? "" : json_escape(windroid::to_string(load_error))) << "\",\n";
        std::cout << "  \"detail\": \"" << json_escape(loader.error_detail()) << "\",\n";
        std::cout << "  \"modules\": " << loader.modules().size() << ",\n";
        std::cout << "  \"api_set_entries\": " << loader.api_set().entry_count() << ",\n";
        std::cout << "  \"total_imports\": " << total_imports << ",\n";
        std::cout << "  \"forwarded_imports\": " << forwarded_imports << ",\n";
        std::cout << "  \"forwarders_followed\": " << loader.forwarders_followed() << ",\n";
        std::cout << "  \"max_forwarder_depth\": " << max_forwarder_depth << ",\n";
        std::cout << "  \"api_set_libraries\": " << api_set_libraries.size() << ",\n";
        std::cout << "  \"relocated_modules\": " << relocated_modules << ",\n";
        std::cout << "  \"relocation_entries\": " << relocation_entries << ",\n";
        std::cout << "  \"iat_mismatches\": " << iat_mismatches << ",\n";
        std::cout << "  \"delay_libraries\": " << total_delayed_libraries << ",\n";
        std::cout << "  \"delay_symbols\": " << total_delayed_symbols << ",\n";
        std::cout << "  \"delay_libraries_resolved\": " << resolved_delayed_libraries << ",\n";
        std::cout << "  \"unresolved_delay_api_sets\": " << unresolved_delay_api_sets << ",\n";
        std::cout << "  \"module_list\": [";
        for (std::size_t i = 0; i < loader.modules().size(); ++i) {
            const auto& module = loader.modules()[i];
            std::cout << (i == 0 ? "\n" : ",\n");
            std::cout << "    {\"name\": \"" << json_escape(module->name) << "\", \"base\": \"0x"
                      << std::hex << module->base << std::dec << "\", \"size\": " << module->size_of_image
                      << ", \"relocated\": " << (module->relocated ? "true" : "false")
                      << ", \"reloc_blocks\": " << module->relocation_blocks
                      << ", \"reloc_entries\": " << module->relocation_entries
                      << ", \"imports\": " << module->imports.size()
                      << ", \"delay_libraries\": " << module->delay_imports.size()
                      << ", \"delay_symbols\": ";
            std::uint64_t delays = 0;
            for (const auto& delay : module->delay_imports) {
                delays += delay.function_count;
            }
            std::cout << delays << "}";
        }
        std::cout << (loader.modules().empty() ? "]\n" : "\n  ]\n");
        std::cout << "}\n";
    } else {
        std::cout << "WinDroid real-image static loader (no guest code executed)\n";
        std::cout << "root: " << root_name << "  status: " << (ok ? "LOADED" : "FAILED") << "\n";
        std::cout << "api_set_entries: " << loader.api_set().entry_count() << "\n";
        if (!ok) {
            std::cout << "error: " << windroid::to_string(load_error) << "\n";
            std::cout << "detail: " << loader.error_detail() << "\n";
            if (!missing.empty()) {
                std::cout << "missing_files:";
                for (const auto& m : missing) {
                    std::cout << " " << m;
                }
                std::cout << "\n";
            }
            return 1;
        }
        std::cout << "modules: " << loader.modules().size()
                  << "  total_imports: " << total_imports
                  << "  forwarders_followed: " << loader.forwarders_followed()
                  << "  forwarded_imports: " << forwarded_imports
                  << "  max_forwarder_depth: " << max_forwarder_depth << "\n";
        std::cout << "api_set_import_libraries: " << api_set_libraries.size()
                  << "  api_set_hosts: " << api_set_hosts.size()
                  << "  relocated_modules: " << relocated_modules
                  << "  relocation_entries: " << relocation_entries << "\n";
        std::cout << "iat_slots_verified: " << total_imports
                  << "  iat_mismatches: " << iat_mismatches << "\n";
        std::cout << "delay_libraries: " << total_delayed_libraries
                  << "  delay_symbols: " << total_delayed_symbols
                  << "  delay_libraries_resolved: " << resolved_delayed_libraries
                  << "  unresolved_delay_api_sets: " << unresolved_delay_api_sets << "\n";
        for (const auto& module : loader.modules()) {
            std::uint64_t delays = 0;
            std::uint64_t fwd = 0;
            for (const auto& delay : module->delay_imports) {
                delays += delay.function_count;
            }
            for (const auto& imp : module->imports) {
                if (imp.forwarder_depth > 0) {
                    ++fwd;
                }
            }
            std::cout << "  module " << module->name << " base=0x" << std::hex << module->base
                      << " preferred=0x" << module->preferred_base << std::dec
                      << " size=0x" << std::hex << module->size_of_image << std::dec
                      << " is_dll=" << (module->is_dll ? "yes" : "no")
                      << " relocated=" << (module->relocated ? "yes" : "no")
                      << " reloc_blocks=" << module->relocation_blocks
                      << " reloc_entries=" << module->relocation_entries
                      << " imports=" << module->imports.size()
                      << " forwarded=" << fwd
                      << " delay_libs=" << module->delay_imports.size()
                      << " delay_symbols=" << delays << "\n";
        }
        std::cout << "result: PASS (static load, IAT patch and verification only; "
                     "no Windows code was executed)\n";
    }
    if (!ok) {
        return 1;
    }
    return iat_mismatches == 0 ? 0 : 1;
}
