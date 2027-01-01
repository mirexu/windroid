// API Set Schema (apiset v6) reader used by the real-image loader.
//
// Windows 11 ARM64 no longer ships api-ms-win-*.dll contract files in
// System32; imports such as api-ms-win-core-file-l1-1-0.dll are redirected by
// the schema in apisetschema.dll (.apiset section) to a host module such as
// kernelbase.dll. This module parses that namespace and resolves contract
// names using the same exact-then-version-fallback rule the Windows loader
// applies for the images WinDroid targets.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace windroid {

enum class ApiSetError {
    None = 0,
    Truncated,
    BadHeader,
    BadVersion,
    BadTable,
    BadString,
    NoSchemaSection,
};

std::string_view to_string(ApiSetError error) noexcept;

struct ApiSetResolution {
    bool found = false;
    bool version_fallback = false;
    std::string requested;  // normalized contract name (lower-case, .dll suffix)
    std::string host;       // primary host module (lower-case, .dll suffix)
    std::string alias;      // non-empty when the schema names a secondary alias target
};

class ApiSetMap {
public:
    // Parses the raw `.apiset` namespace bytes (the section contents begin
    // with the 7 x u32 version-6 header).
    static std::optional<ApiSetMap> parse(std::span<const std::byte> namespace_bytes,
                                          ApiSetError* error = nullptr);

    // Locates the `.apiset` section inside a PE image (apisetschema.dll) and
    // parses its raw bytes.
    static std::optional<ApiSetMap> parse_pe(std::span<const std::byte> pe_bytes,
                                             ApiSetError* error = nullptr);

    static bool is_api_set_name(std::string_view dll_name) noexcept;

    // `caller_module`, when non-empty, selects a schema value whose redirect
    // source matches the calling module (for example kernel32.dll using a
    // contract that redirects kernel32.dll requests on to kernelbase.dll).
    ApiSetResolution resolve(std::string_view dll_name,
                             std::string_view caller_module = {}) const;
    std::size_t entry_count() const noexcept { return entries_.size(); }

private:
    struct Value {
        std::string name;   // redirect source name in the schema (may be empty)
        std::string value;  // host/alias module name
    };
    struct Entry {
        std::string name;
        std::string family;
        int major = -1;
        int minor = -1;
        int build = -1;
        bool has_version = false;
        std::vector<Value> values;
    };
    std::vector<Entry> entries_;
};

}  // namespace windroid
