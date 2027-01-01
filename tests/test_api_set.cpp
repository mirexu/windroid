#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "framework.hpp"
#include "loader_fixture.hpp"
#include "windroid/api_set.hpp"
#include "windroid/real_loader.hpp"

using namespace windroid;
using namespace windroid::test_fixture;

namespace {

void store_u32(std::vector<std::byte>& bytes, std::size_t offset, std::uint32_t value) {
    if (offset + 4 > bytes.size()) {
        return;
    }
    for (std::size_t i = 0; i < 4; ++i) {
        bytes[offset + i] =
            std::byte{static_cast<unsigned char>((value >> (8 * i)) & 0xFFu)};
    }
}

std::optional<ApiSetMap> parse_default() {
    ApiSetError error = ApiSetError::None;
    const std::vector<std::byte> ns = make_default_api_set_namespace();
    auto map = ApiSetMap::parse(ns, &error);
    return map;
}

}  // namespace

WD_TEST(api_set_detection_and_name_normalization) {
    WD_CHECK(ApiSetMap::is_api_set_name("api-ms-win-core-file-l1-1-0.dll"));
    WD_CHECK(ApiSetMap::is_api_set_name("API-MS-WIN-CORE-FILE-L1-1-0.DLL"));
    WD_CHECK(ApiSetMap::is_api_set_name("ext-ms-win-oobe-query-l1-1-0.dll"));
    WD_CHECK(ApiSetMap::is_api_set_name("api-ms-win-core-file-l1-1-0"));
    WD_CHECK(!ApiSetMap::is_api_set_name("kernelbase.dll"));
    WD_CHECK(!ApiSetMap::is_api_set_name("api-ms"));
    WD_CHECK(!ApiSetMap::is_api_set_name(""));

    WD_CHECK_EQ(RealModuleLoader::normalize_module_name("  KERNEL32 "), std::string("kernel32.dll"));
    WD_CHECK_EQ(RealModuleLoader::normalize_module_name("ntdll"), std::string("ntdll.dll"));
    WD_CHECK_EQ(RealModuleLoader::normalize_module_name("APISetSchema.DLL"),
                std::string("apisetschema.dll"));
    // The loader's normalizer lower-cases and appends .dll when a dot is absent; it
    // does not rewrite names that already contain a dot.
    WD_CHECK_EQ(RealModuleLoader::normalize_module_name("api-ms-win-core-file-l1-1-0.DLL"),
                std::string("api-ms-win-core-file-l1-1-0.dll"));
    WD_CHECK_EQ(RealModuleLoader::normalize_module_name(""), std::string(""));
    WD_CHECK(RealModuleLoader::is_api_set_module("api-ms-win-core-file-l1-1-0.dll"));
    WD_CHECK(!RealModuleLoader::is_api_set_module("kernel32.dll"));
}

WD_TEST(api_set_parses_namespace_and_resolves_exact_entries) {
    auto map = parse_default();
    WD_CHECK(map.has_value());
    if (!map) {
        return;
    }
    WD_CHECK_EQ(map->entry_count(), static_cast<std::size_t>(6));
    const ApiSetResolution file =
        map->resolve("api-ms-win-core-file-l1-1-0.dll");
    WD_CHECK(file.found);
    WD_CHECK(!file.version_fallback);
    WD_CHECK_EQ(file.requested, std::string("api-ms-win-core-file-l1-1-0.dll"));
    WD_CHECK_EQ(file.host, std::string("kernelbase.dll"));
    WD_CHECK_EQ(file.alias, std::string(""));

    const ApiSetResolution with_suffix = map->resolve("API-MS-WIN-CORE-FILE-L1-1-0");
    WD_CHECK(with_suffix.found);
    WD_CHECK_EQ(with_suffix.requested, std::string("api-ms-win-core-file-l1-1-0.dll"));
    WD_CHECK_EQ(with_suffix.host, std::string("kernelbase.dll"));

    WD_CHECK(!map->resolve("kernelbase.dll").found);
    WD_CHECK(!map->resolve("api-ms-win-core-unknown-l1-1-0.dll").found);
    WD_CHECK(!map->resolve("").found);
    // Hostless contracts parse but resolve to nothing.
    const ApiSetResolution hostless = map->resolve("api-ms-win-core-hostless-l1-1-0.dll");
    WD_CHECK(!hostless.found);
    WD_CHECK_EQ(hostless.requested, std::string("api-ms-win-core-hostless-l1-1-0.dll"));
    WD_CHECK_EQ(hostless.host, std::string(""));
}

WD_TEST(api_set_version_fallback_picks_lowest_satisfying_build) {
    auto map = parse_default();
    WD_CHECK(map.has_value());
    if (!map) {
        return;
    }
    const ApiSetResolution v0 = map->resolve("api-ms-win-core-rtlsupport-l1-1-0.dll");
    WD_CHECK(v0.found);
    WD_CHECK(v0.version_fallback);
    WD_CHECK_EQ(v0.host, std::string("kernelbase.dll"));
    WD_CHECK_EQ(v0.requested, std::string("api-ms-win-core-rtlsupport-l1-1-0.dll"));

    const ApiSetResolution v2 = map->resolve("api-ms-win-core-rtlsupport-l1-1-2.dll");
    WD_CHECK(v2.found);
    WD_CHECK(!v2.version_fallback);
    WD_CHECK_EQ(v2.host, std::string("kernelbase.dll"));

    const ApiSetResolution v3 = map->resolve("api-ms-win-core-rtlsupport-l1-1-3.dll");
    WD_CHECK(v3.found);
    WD_CHECK(v3.version_fallback);
    WD_CHECK_EQ(v3.host, std::string("kernelbase.dll"));

    const ApiSetResolution v4 = map->resolve("api-ms-win-core-rtlsupport-l1-1-4.dll");
    WD_CHECK(v4.found);
    WD_CHECK(!v4.version_fallback);

    WD_CHECK(!map->resolve("api-ms-win-core-rtlsupport-l1-1-5.dll").found);
    WD_CHECK(!map->resolve("api-ms-win-core-rtlsupport-l1-2-0.dll").found);
    WD_CHECK(!map->resolve("api-ms-win-core-rtlsupport-l1-0-9.dll").found);
    WD_CHECK(!map->resolve("api-ms-win-core-other-l1-1-3.dll").found);
}

WD_TEST(api_set_caller_aware_secondary_redirect) {
    auto map = parse_default();
    WD_CHECK(map.has_value());
    if (!map) {
        return;
    }
    const std::string contract = "api-ms-win-core-processthreads-l1-1-0.dll";
    const ApiSetResolution primary = map->resolve(contract);
    WD_CHECK(primary.found);
    WD_CHECK_EQ(primary.host, std::string("kernel32.dll"));
    WD_CHECK_EQ(primary.alias, std::string(""));

    const ApiSetResolution from_kernel32 = map->resolve(contract, "kernel32.dll");
    WD_CHECK(from_kernel32.found);
    WD_CHECK_EQ(from_kernel32.host, std::string("kernelbase.dll"));
    WD_CHECK_EQ(from_kernel32.alias, std::string("kernel32.dll"));

    const ApiSetResolution from_upper = map->resolve(contract, "KERNEL32");
    WD_CHECK(from_upper.found);
    WD_CHECK_EQ(from_upper.host, std::string("kernelbase.dll"));

    const ApiSetResolution from_other = map->resolve(contract, "other.dll");
    WD_CHECK(from_other.found);
    WD_CHECK_EQ(from_other.host, std::string("kernel32.dll"));
    WD_CHECK_EQ(from_other.alias, std::string(""));

    const ApiSetResolution from_kernelbase = map->resolve(contract, "kernelbase.dll");
    WD_CHECK(from_kernelbase.found);
    WD_CHECK_EQ(from_kernelbase.host, std::string("kernel32.dll"));
}

WD_TEST(api_set_parse_pe_finds_apiset_section) {
    const std::vector<std::byte> ns = make_default_api_set_namespace();
    std::vector<std::byte> image = make_api_set_pe(ns);
    ApiSetError error = ApiSetError::None;
    auto map = ApiSetMap::parse_pe(image, &error);
    WD_CHECK(map.has_value());
    WD_CHECK_EQ(error, ApiSetError::None);
    if (map) {
        WD_CHECK_EQ(map->entry_count(), static_cast<std::size_t>(6));
        WD_CHECK_EQ(map->resolve("api-ms-win-core-file-l1-1-0.dll").host,
                    std::string("kernelbase.dll"));
    }

    // Rename the section so it is no longer ".apiset".
    constexpr std::size_t kSectionName = 0x148;
    image[kSectionName + 7] = std::byte{'X'};
    const auto missing = ApiSetMap::parse_pe(image, &error);
    WD_CHECK(!missing.has_value());
    WD_CHECK_EQ(error, ApiSetError::NoSchemaSection);

    // A PE shell too short for a DOS header is rejected.
    const std::vector<std::byte> tiny(8, std::byte{0});
    const auto truncated = ApiSetMap::parse_pe(tiny, &error);
    WD_CHECK(!truncated.has_value());
    WD_CHECK_EQ(error, ApiSetError::Truncated);
}

WD_TEST(api_set_rejects_malformed_namespaces) {
    const std::vector<std::byte> good = make_default_api_set_namespace();
    ApiSetError error = ApiSetError::None;
    {
        const std::vector<std::byte> bytes(16, std::byte{0});
        WD_CHECK(!ApiSetMap::parse(bytes, &error).has_value());
        WD_CHECK_EQ(error, ApiSetError::Truncated);
    }
    {
        std::vector<std::byte> bytes = good;
        store_u32(bytes, 0, 5);  // unsupported version
        WD_CHECK(!ApiSetMap::parse(bytes, &error).has_value());
        WD_CHECK_EQ(error, ApiSetError::BadVersion);
    }
    {
        std::vector<std::byte> bytes = good;
        store_u32(bytes, 12, 0);  // no entries
        WD_CHECK(!ApiSetMap::parse(bytes, &error).has_value());
        WD_CHECK_EQ(error, ApiSetError::BadHeader);
    }
    {
        std::vector<std::byte> bytes = good;
        store_u32(bytes, 4, static_cast<std::uint32_t>(bytes.size() + 1));
        WD_CHECK(!ApiSetMap::parse(bytes, &error).has_value());
        WD_CHECK_EQ(error, ApiSetError::BadHeader);
    }
    {
        std::vector<std::byte> bytes = good;
        store_u32(bytes, 16, 0x10);  // entry offset inside header
        WD_CHECK(!ApiSetMap::parse(bytes, &error).has_value());
        WD_CHECK_EQ(error, ApiSetError::BadTable);
    }
    {
        std::vector<std::byte> bytes = good;
        store_u32(bytes, 20, 0x80);  // hash offset before end of value table
        WD_CHECK(!ApiSetMap::parse(bytes, &error).has_value());
        WD_CHECK_EQ(error, ApiSetError::BadTable);
    }
    {
        std::vector<std::byte> bytes = good;
        store_u32(bytes, 0x60 + 20, 0);  // first entry value_count = 0
        WD_CHECK(!ApiSetMap::parse(bytes, &error).has_value());
        WD_CHECK_EQ(error, ApiSetError::BadTable);
    }
    {
        std::vector<std::byte> bytes = good;
        store_u32(bytes, 0x60 + 8, 3);  // odd UTF-16 name length
        WD_CHECK(!ApiSetMap::parse(bytes, &error).has_value());
        WD_CHECK_EQ(error, ApiSetError::BadString);
    }
    {
        std::vector<std::byte> bytes = good;
        const std::uint32_t hash_offset = std::to_integer<std::uint32_t>(bytes[20]) |
                                          (std::to_integer<std::uint32_t>(bytes[21]) << 8) |
                                          (std::to_integer<std::uint32_t>(bytes[22]) << 16) |
                                          (std::to_integer<std::uint32_t>(bytes[23]) << 24);
        std::vector<std::byte> truncated(bytes.begin(),
                                         bytes.begin() + static_cast<std::ptrdiff_t>(hash_offset));
        store_u32(truncated, 4, static_cast<std::uint32_t>(truncated.size()));
        // Names live after hash_offset, so entries pointing at them now point past
        // the end of the truncated namespace.
        WD_CHECK(!ApiSetMap::parse(truncated, &error).has_value());
        WD_CHECK(error == ApiSetError::BadString || error == ApiSetError::BadTable);
    }
}
