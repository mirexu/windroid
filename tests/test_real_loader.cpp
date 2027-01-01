#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "framework.hpp"
#include "loader_fixture.hpp"
#include "windroid/api_set.hpp"
#include "windroid/real_loader.hpp"

using namespace windroid;
using namespace windroid::test_fixture;

namespace {

using ModuleMap = std::map<std::string, std::vector<std::byte>>;

bool load_checked(RealModuleLoader& loader, std::string_view name, std::span<const std::byte> bytes,
                  RealLoadError* error) {
    const bool ok = loader.load(name, bytes, error);
    return ok;
}

RealModuleReader make_reader(ModuleMap& modules, std::vector<std::string>* requested = nullptr) {
    return [&modules, requested](std::string_view name) -> std::optional<std::vector<std::byte>> {
        if (requested != nullptr) {
            requested->emplace_back(name);
        }
        const auto found = modules.find(std::string(name));
        if (found == modules.end()) {
            return std::nullopt;
        }
        return found->second;
    };
}

ApiSetMap default_schema() {
    auto map = ApiSetMap::parse(make_default_api_set_namespace());
    if (!map) {
        return ApiSetMap();
    }
    return std::move(*map);
}

void store_u32(std::vector<std::byte>& bytes, std::size_t offset, std::uint32_t value) {
    for (std::size_t i = 0; i < 4; ++i) {
        bytes[offset + i] = std::byte{static_cast<unsigned char>((value >> (8 * i)) & 0xFFu)};
    }
}

}  // namespace

WD_TEST(real_loader_loads_import_closure_through_api_set_and_forwarder) {
    PeModuleBuilder kernelbase("kernelbase.dll");
    const std::uint32_t kb_file = kernelbase.add_export("NtFileReal");
    const std::uint32_t kb_target = kernelbase.add_export("ForwardedTarget");

    PeModuleBuilder kernel32("kernel32.dll", 0x181000000ull);
    const std::uint32_t k32_create = kernel32.add_export("CreateSomething");
    kernel32.add_forwarder("Forwarded", "kernelbase.ForwardedTarget");

    PeModuleBuilder app("app.exe", 0x140000000ull, false);
    app.add_import("api-ms-win-core-file-l1-1-0.dll", "NtFileReal");
    app.add_import("KERNEL32.DLL", "Forwarded");
    app.add_import("api-ms-win-core-processthreads-l1-1-0.dll", "CreateSomething");

    ModuleMap modules;
    modules["kernelbase.dll"] = kernelbase.build();
    modules["kernel32.dll"] = kernel32.build();
    std::vector<std::string> requested;
    RealModuleLoader loader(default_schema(), make_reader(modules, &requested));
    RealLoadError error = RealLoadError::ForwarderLoop;
    const std::vector<std::byte> app_bytes = app.build();
    WD_CHECK(load_checked(loader, "  APP.EXE", app_bytes, &error));
    WD_CHECK_EQ(error, RealLoadError::None);
    WD_CHECK_EQ(loader.error_detail(), std::string(""));
    WD_CHECK_EQ(loader.modules().size(), static_cast<std::size_t>(3));
    WD_CHECK_EQ(loader.forwarders_followed(), static_cast<std::size_t>(1));
    if (loader.modules().size() != 3) {
        return;
    }
    WD_CHECK_EQ(loader.modules()[0]->name, std::string("app.exe"));
    WD_CHECK_EQ(loader.modules()[1]->name, std::string("kernelbase.dll"));
    WD_CHECK_EQ(loader.modules()[2]->name, std::string("kernel32.dll"));
    // Dependencies are requested in import order using normalized names.
    WD_CHECK_EQ(requested.size(), static_cast<std::size_t>(2));
    if (requested.size() == 2) {
        WD_CHECK_EQ(requested[0], std::string("kernelbase.dll"));
        WD_CHECK_EQ(requested[1], std::string("kernel32.dll"));
    }
    for (const auto& module : loader.modules()) {
        WD_CHECK(!module->relocated);
        WD_CHECK_EQ(module->base, module->preferred_base);
        WD_CHECK_EQ(module->relocation_entries, 0u);
    }
    WD_CHECK(!loader.modules()[0]->is_dll);
    WD_CHECK(loader.modules()[1]->is_dll);
    WD_CHECK(loader.modules()[2]->is_dll);
    WD_CHECK_EQ(loader.modules()[0]->base, 0x140000000ull);
    WD_CHECK_EQ(loader.modules()[1]->base, 0x180000000ull);
    WD_CHECK_EQ(loader.modules()[2]->base, 0x181000000ull);

    const std::vector<RealLoadedImport>& imports = loader.modules()[0]->imports;
    WD_CHECK_EQ(imports.size(), static_cast<std::size_t>(3));
    if (imports.size() != 3) {
        return;
    }
    const std::uint64_t kb_base = loader.modules()[1]->base;
    const std::uint64_t k32_base = loader.modules()[2]->base;
    // 1) API Set import -> kernelbase!NtFileReal
    WD_CHECK_EQ(imports[0].library, std::string("api-ms-win-core-file-l1-1-0.dll"));
    WD_CHECK_EQ(imports[0].host, std::string("kernelbase.dll"));
    WD_CHECK_EQ(imports[0].symbol, std::string("NtFileReal"));
    WD_CHECK(!imports[0].by_ordinal);
    WD_CHECK_EQ(imports[0].resolved_module, std::string("kernelbase.dll"));
    WD_CHECK_EQ(imports[0].export_rva, kb_file);
    WD_CHECK_EQ(imports[0].address, kb_base + kb_file);
    WD_CHECK_EQ(imports[0].forwarder_depth, 0u);
    WD_CHECK_EQ(imports[0].chain, std::string("kernelbase.dll!NtFileReal"));
    WD_CHECK_EQ(imports[0].iat_rva, app.import_iat_rva(0));
    // 2) forwarder kernel32.Forwarded -> kernelbase.ForwardedTarget
    WD_CHECK_EQ(imports[1].library, std::string("kernel32.dll"));
    WD_CHECK_EQ(imports[1].host, std::string("kernel32.dll"));
    WD_CHECK_EQ(imports[1].resolved_module, std::string("kernelbase.dll"));
    WD_CHECK_EQ(imports[1].export_rva, kb_target);
    WD_CHECK_EQ(imports[1].address, kb_base + kb_target);
    WD_CHECK_EQ(imports[1].forwarder_depth, 1u);
    WD_CHECK_EQ(imports[1].chain,
                std::string("kernel32.dll!Forwarded -> kernelbase.dll!ForwardedTarget"));
    // 3) default API Set host (kernel32) direct export
    WD_CHECK_EQ(imports[2].host, std::string("kernel32.dll"));
    WD_CHECK_EQ(imports[2].resolved_module, std::string("kernel32.dll"));
    WD_CHECK_EQ(imports[2].export_rva, k32_create);
    WD_CHECK_EQ(imports[2].address, k32_base + k32_create);
    WD_CHECK_EQ(imports[2].forwarder_depth, 0u);
    WD_CHECK_EQ(imports[2].chain, std::string("kernel32.dll!CreateSomething"));

    // The IAT slots in the laid-out root image hold the final addresses.
    const std::vector<std::byte>& app_image = loader.modules()[0]->image;
    WD_CHECK_EQ(load_u64_image(app_image, app.import_iat_rva(0)), kb_base + kb_file);
    WD_CHECK_EQ(load_u64_image(app_image, app.import_iat_rva(1)), kb_base + kb_target);
    WD_CHECK_EQ(load_u64_image(app_image, app.import_iat_rva(2)), k32_base + k32_create);
    WD_CHECK_EQ(loader.modules()[1]->imports.size(), static_cast<std::size_t>(0));
    WD_CHECK_EQ(loader.modules()[2]->imports.size(), static_cast<std::size_t>(0));
}

WD_TEST(real_loader_uses_caller_aware_api_set_redirect_for_forwarders) {
    PeModuleBuilder kernelbase("kernelbase.dll");
    const std::uint32_t kb_create = kernelbase.add_export("CreateSomething");

    PeModuleBuilder kernel32("kernel32.dll", 0x181000000ull);
    // Self-redirecting contract: primary host is kernel32.dll, but a caller of
    // kernel32.dll itself is redirected to kernelbase.dll.
    kernel32.add_export("CreateSomething");
    kernel32.add_forwarder("Forwarded",
                           "api-ms-win-core-processthreads-l1-1-0.CreateSomething");

    PeModuleBuilder app("app.exe", 0x140000000ull, false);
    app.add_import("kernel32.dll", "Forwarded");

    ModuleMap modules;
    modules["kernel32.dll"] = kernel32.build();
    modules["kernelbase.dll"] = kernelbase.build();
    RealModuleLoader loader(default_schema(), make_reader(modules));
    RealLoadError error = RealLoadError::None;
    const std::vector<std::byte> app_bytes = app.build();
    WD_CHECK(load_checked(loader, "app.exe", app_bytes, &error));
    WD_CHECK_EQ(error, RealLoadError::None);
    WD_CHECK_EQ(loader.modules().size(), static_cast<std::size_t>(3));
    WD_CHECK_EQ(loader.forwarders_followed(), static_cast<std::size_t>(1));
    if (loader.modules().size() != 3) {
        return;
    }
    WD_CHECK_EQ(loader.modules()[0]->name, std::string("app.exe"));
    WD_CHECK_EQ(loader.modules()[1]->name, std::string("kernel32.dll"));
    WD_CHECK_EQ(loader.modules()[2]->name, std::string("kernelbase.dll"));
    const RealLoadedImport& imp = loader.modules()[0]->imports[0];
    WD_CHECK_EQ(imp.resolved_module, std::string("kernelbase.dll"));
    WD_CHECK_EQ(imp.export_rva, kb_create);
    const std::uint64_t expected = loader.modules()[2]->base + kb_create;
    WD_CHECK_EQ(imp.address, expected);
    WD_CHECK_EQ(imp.forwarder_depth, 1u);
    WD_CHECK_EQ(imp.chain,
                std::string("kernel32.dll!Forwarded -> kernelbase.dll!CreateSomething"));
    WD_CHECK_EQ(load_u64_image(loader.modules()[0]->image, app.import_iat_rva(0)), expected);
}

WD_TEST(real_loader_resolves_ordinal_imports_and_forwarded_exports) {
    PeModuleBuilder kernelbase("kernelbase.dll");
    const std::uint32_t kb_ordinal = kernelbase.add_ordinal_export(7);
    kernelbase.add_forwarder("FwdOrd", "kernel32.#9");
    kernelbase.add_forwarder("Alias", "kernel32.RealName");

    PeModuleBuilder kernel32("kernel32.dll", 0x181000000ull);
    const std::uint32_t k32_ordinal = kernel32.add_ordinal_export(9);
    const std::uint32_t k32_named = kernel32.add_export("RealName");

    PeModuleBuilder app("app.exe", 0x140000000ull, false);
    app.add_import_by_ordinal("api-ms-win-core-file-l1-1-0.dll", 7);
    app.add_import("api-ms-win-core-file-l1-1-0.dll", "FwdOrd");
    app.add_import("api-ms-win-core-file-l1-1-0.dll", "Alias");

    ModuleMap modules;
    modules["kernelbase.dll"] = kernelbase.build();
    modules["kernel32.dll"] = kernel32.build();
    RealModuleLoader loader(default_schema(), make_reader(modules));
    RealLoadError error = RealLoadError::None;
    const std::vector<std::byte> app_bytes = app.build();
    WD_CHECK(load_checked(loader, "app.exe", app_bytes, &error));
    WD_CHECK_EQ(error, RealLoadError::None);
    WD_CHECK_EQ(loader.modules().size(), static_cast<std::size_t>(3));
    WD_CHECK_EQ(loader.forwarders_followed(), static_cast<std::size_t>(2));
    if (loader.modules().size() != 3) {
        return;
    }
    const std::uint64_t kb_base = loader.modules()[1]->base;
    const std::uint64_t k32_base = loader.modules()[2]->base;
    const std::vector<RealLoadedImport>& imports = loader.modules()[0]->imports;
    WD_CHECK_EQ(imports.size(), static_cast<std::size_t>(3));
    if (imports.size() != 3) {
        return;
    }
    // ordinal import
    WD_CHECK(imports[0].by_ordinal);
    WD_CHECK_EQ(imports[0].ordinal, 7u);
    WD_CHECK_EQ(imports[0].symbol, std::string(""));
    WD_CHECK_EQ(imports[0].resolved_module, std::string("kernelbase.dll"));
    WD_CHECK_EQ(imports[0].export_rva, kb_ordinal);
    WD_CHECK_EQ(imports[0].address, kb_base + kb_ordinal);
    WD_CHECK_EQ(imports[0].chain, std::string("kernelbase.dll!#7"));
    // named export -> ordinal forwarder
    WD_CHECK(!imports[1].by_ordinal);
    WD_CHECK_EQ(imports[1].resolved_module, std::string("kernel32.dll"));
    WD_CHECK_EQ(imports[1].export_rva, k32_ordinal);
    WD_CHECK_EQ(imports[1].address, k32_base + k32_ordinal);
    WD_CHECK_EQ(imports[1].forwarder_depth, 1u);
    WD_CHECK_EQ(imports[1].chain, std::string("kernelbase.dll!FwdOrd -> kernel32.dll!#9"));
    // named export -> named forwarder
    WD_CHECK_EQ(imports[2].resolved_module, std::string("kernel32.dll"));
    WD_CHECK_EQ(imports[2].export_rva, k32_named);
    WD_CHECK_EQ(imports[2].address, k32_base + k32_named);
    WD_CHECK_EQ(imports[2].chain,
                std::string("kernelbase.dll!Alias -> kernel32.dll!RealName"));
    WD_CHECK_EQ(load_u64_image(loader.modules()[0]->image, app.import_iat_rva(0)),
                kb_base + kb_ordinal);
    WD_CHECK_EQ(load_u64_image(loader.modules()[0]->image, app.import_iat_rva(1)),
                k32_base + k32_ordinal);
    WD_CHECK_EQ(load_u64_image(loader.modules()[0]->image, app.import_iat_rva(2)),
                k32_base + k32_named);
}

WD_TEST(real_loader_follows_multi_hop_forwarder_chain) {
    PeModuleBuilder kernelbase("kernelbase.dll");
    const std::uint32_t kb_target = kernelbase.add_export("Target");
    PeModuleBuilder mid("mid.dll", 0x182000000ull);
    mid.add_forwarder("Step", "mid2.Next");
    PeModuleBuilder mid2("mid2.dll", 0x183000000ull);
    mid2.add_forwarder("Next", "api-ms-win-core-file-l1-1-0.Target");
    PeModuleBuilder kernel32("kernel32.dll", 0x181000000ull);
    kernel32.add_forwarder("Fwd", "mid.Step");
    PeModuleBuilder app("app.exe", 0x140000000ull, false);
    app.add_import("kernel32.dll", "Fwd");

    ModuleMap modules;
    modules["kernel32.dll"] = kernel32.build();
    modules["mid.dll"] = mid.build();
    modules["mid2.dll"] = mid2.build();
    modules["kernelbase.dll"] = kernelbase.build();
    RealModuleLoader loader(default_schema(), make_reader(modules));
    RealLoadError error = RealLoadError::None;
    const std::vector<std::byte> app_bytes = app.build();
    WD_CHECK(load_checked(loader, "app.exe", app_bytes, &error));
    WD_CHECK_EQ(error, RealLoadError::None);
    WD_CHECK_EQ(loader.modules().size(), static_cast<std::size_t>(5));
    WD_CHECK_EQ(loader.forwarders_followed(), static_cast<std::size_t>(3));
    if (loader.modules().size() != 5) {
        return;
    }
    const RealLoadedImport& imp = loader.modules()[0]->imports[0];
    WD_CHECK_EQ(imp.forwarder_depth, 3u);
    WD_CHECK_EQ(imp.resolved_module, std::string("kernelbase.dll"));
    WD_CHECK_EQ(imp.chain, std::string("kernel32.dll!Fwd -> mid.dll!Step -> mid2.dll!Next -> "
                                       "kernelbase.dll!Target"));
    WD_CHECK_EQ(imp.address, loader.modules()[4]->base + kb_target);
    WD_CHECK_EQ(load_u64_image(loader.modules()[0]->image, app.import_iat_rva(0)), imp.address);
}

WD_TEST(real_loader_relocates_colliding_module_and_fixes_its_iat) {
    constexpr std::uint64_t kPreferred = 0x180000000ull;
    PeModuleBuilder lib("lib.dll", kPreferred);
    const std::uint32_t lib_func = lib.add_export("Func");
    const std::uint32_t lib_self_slot = lib.add_reloc_slot(kPreferred + lib_func);
    const std::uint32_t lib_const_slot = lib.add_reloc_slot(0x1122334455667788ull);

    PeModuleBuilder app("app.exe", kPreferred, false);
    const std::uint32_t app_const_slot = app.add_reloc_slot(0xAABBCCDDEEFF0011ull);
    app.add_import("lib.dll", "Func");

    ModuleMap modules;
    modules["lib.dll"] = lib.build();
    RealLoadOptions options;
    options.fallback_base_start = 0x10000000000ull;
    RealModuleLoader loader(default_schema(), make_reader(modules), options);
    RealLoadError error = RealLoadError::None;
    const std::vector<std::byte> app_bytes = app.build();
    WD_CHECK(load_checked(loader, "app.exe", app_bytes, &error));
    WD_CHECK_EQ(error, RealLoadError::None);
    WD_CHECK_EQ(loader.modules().size(), static_cast<std::size_t>(2));
    if (loader.modules().size() != 2) {
        return;
    }
    const RealLoadedModule& root = *loader.modules()[0];
    const RealLoadedModule& relocated = *loader.modules()[1];
    WD_CHECK_EQ(root.base, kPreferred);
    WD_CHECK(!root.relocated);
    WD_CHECK_EQ(root.relocation_blocks, 0u);
    WD_CHECK_EQ(root.relocation_entries, 0u);
    WD_CHECK_EQ(load_u64_image(root.image, app_const_slot), 0xAABBCCDDEEFF0011ull);

    WD_CHECK_EQ(relocated.name, std::string("lib.dll"));
    WD_CHECK_EQ(relocated.preferred_base, kPreferred);
    WD_CHECK_EQ(relocated.base, 0x10000000000ull);
    WD_CHECK(relocated.relocated);
    WD_CHECK_EQ(relocated.relocation_blocks, 1u);
    WD_CHECK_EQ(relocated.relocation_entries, 2u);
    WD_CHECK_EQ(load_u64_image(relocated.image, lib_self_slot), relocated.base + lib_func);
    // Every DIR64 slot receives the delta, including this arbitrary 64-bit value.
    WD_CHECK_EQ(load_u64_image(relocated.image, lib_const_slot),
                0x1122334455667788ull + (relocated.base - kPreferred));
    const RealLoadedImport& imp = root.imports[0];
    WD_CHECK_EQ(imp.resolved_module, std::string("lib.dll"));
    WD_CHECK_EQ(imp.address, relocated.base + lib_func);
    WD_CHECK_EQ(load_u64_image(root.image, app.import_iat_rva(0)), relocated.base + lib_func);
}

WD_TEST(real_loader_reports_delay_imports_without_loading_them) {
    PeModuleBuilder app("app.exe", 0x140000000ull, false);
    app.add_delay_import("api-ms-win-core-delay-l1-1-0.dll", {"OptFunc"});
    app.add_delay_import("api-ms-win-core-hostless-l1-1-0.dll", {"Ghost"});
    app.add_delay_import("api-ms-win-core-file-l1-1-0.dll", {});
    ModuleMap modules;
    RealModuleLoader loader(default_schema(), make_reader(modules));
    RealLoadError error = RealLoadError::None;
    const std::vector<std::byte> app_bytes = app.build();
    WD_CHECK(load_checked(loader, "app.exe", app_bytes, &error));
    WD_CHECK_EQ(error, RealLoadError::None);
    // Only the root is loaded: delay-load libraries stay lazily unloaded.
    WD_CHECK_EQ(loader.modules().size(), static_cast<std::size_t>(1));
    if (loader.modules().size() != 1) {
        return;
    }
    const std::vector<RealDelayImportLibrary>& delays = loader.modules()[0]->delay_imports;
    // The zero-symbol descriptor is skipped; the other two are reported.
    WD_CHECK_EQ(delays.size(), static_cast<std::size_t>(2));
    if (delays.size() != 2) {
        return;
    }
    WD_CHECK_EQ(delays[0].library, std::string("api-ms-win-core-delay-l1-1-0.dll"));
    WD_CHECK_EQ(delays[0].host, std::string("opt.dll"));
    WD_CHECK(delays[0].api_set_found);
    WD_CHECK(!delays[0].resolved);
    WD_CHECK_EQ(delays[0].function_count, 1u);
    WD_CHECK_EQ(delays[0].handle_rva, app.delay_handle_rva(0));
    WD_CHECK_EQ(delays[0].iat_rva, app.delay_iat_rva(0, 0));
    WD_CHECK_EQ(delays[0].int_rva, app.delay_iat_rva(0, 0) + 16u);
    // Lazily unresolved: handle and IAT slot stay as the loader found them.
    WD_CHECK_EQ(load_u64_image(loader.modules()[0]->image, app.delay_handle_rva(0)), 0ull);
    // The fixture's IAT slot still contains the INT-style name RVA.
    WD_CHECK(load_u64_image(loader.modules()[0]->image, app.delay_iat_rva(0, 0)) != 0ull);

    WD_CHECK_EQ(delays[1].library, std::string("api-ms-win-core-hostless-l1-1-0.dll"));
    WD_CHECK_EQ(delays[1].host, std::string(""));
    WD_CHECK(!delays[1].api_set_found);
    WD_CHECK(!delays[1].resolved);
    WD_CHECK_EQ(delays[1].function_count, 1u);
}

WD_TEST(real_loader_resolves_delay_imports_when_requested) {
    PeModuleBuilder opt("opt.dll");
    const std::uint32_t opt_named = opt.add_export("OptFunc");
    const std::uint32_t opt_ordinal = opt.add_ordinal_export(5);
    PeModuleBuilder app("app.exe", 0x140000000ull, false);
    app.add_delay_import("api-ms-win-core-delay-l1-1-0.dll", {"OptFunc", "#5"});
    ModuleMap modules;
    modules["opt.dll"] = opt.build();
    RealLoadOptions options;
    options.resolve_delay_imports = true;
    RealModuleLoader loader(default_schema(), make_reader(modules), options);
    RealLoadError error = RealLoadError::None;
    const std::vector<std::byte> app_bytes = app.build();
    WD_CHECK(load_checked(loader, "app.exe", app_bytes, &error));
    WD_CHECK_EQ(error, RealLoadError::None);
    WD_CHECK_EQ(loader.modules().size(), static_cast<std::size_t>(2));
    if (loader.modules().size() != 2) {
        return;
    }
    WD_CHECK_EQ(loader.modules()[0]->delay_imports.size(), static_cast<std::size_t>(1));
    if (loader.modules()[0]->delay_imports.empty()) {
        return;
    }
    const RealDelayImportLibrary& rec = loader.modules()[0]->delay_imports[0];
    WD_CHECK(rec.resolved);
    WD_CHECK(rec.api_set_found);
    WD_CHECK_EQ(rec.host, std::string("opt.dll"));
    WD_CHECK_EQ(rec.function_count, 2u);
    const std::uint64_t opt_base = loader.modules()[1]->base;
    WD_CHECK_EQ(loader.modules()[1]->name, std::string("opt.dll"));
    WD_CHECK_EQ(load_u64_image(loader.modules()[0]->image, app.delay_iat_rva(0, 0)),
                opt_base + opt_named);
    WD_CHECK_EQ(load_u64_image(loader.modules()[0]->image, app.delay_iat_rva(0, 1)),
                opt_base + opt_ordinal);
    WD_CHECK_EQ(load_u64_image(loader.modules()[0]->image, app.delay_handle_rva(0)), opt_base);
}

WD_TEST(real_loader_rejects_unresolved_api_sets_and_missing_modules) {
    // Unknown API Set contract on a regular import.
    {
        PeModuleBuilder app("app.exe", 0x140000000ull, false);
        app.add_import("api-ms-win-core-unknown-l1-1-0.dll", "Foo");
        ModuleMap modules;
        RealModuleLoader loader(default_schema(), make_reader(modules));
        RealLoadError error = RealLoadError::None;
        const std::vector<std::byte> app_bytes = app.build();
        WD_CHECK(!load_checked(loader, "app.exe", app_bytes, &error));
        WD_CHECK_EQ(error, RealLoadError::ApiSetUnresolved);
        WD_CHECK(loader.error_detail().find("api-ms-win-core-unknown-l1-1-0.dll") !=
                 std::string::npos);
    }
    // Eager delay-load of an unresolved contract also fails.
    {
        PeModuleBuilder app("app.exe", 0x140000000ull, false);
        app.add_delay_import("api-ms-win-core-hostless-l1-1-0.dll", {"Ghost"});
        ModuleMap modules;
        RealLoadOptions options;
        options.resolve_delay_imports = true;
        RealModuleLoader loader(default_schema(), make_reader(modules), options);
        RealLoadError error = RealLoadError::None;
        const std::vector<std::byte> app_bytes = app.build();
        WD_CHECK(!load_checked(loader, "app.exe", app_bytes, &error));
        WD_CHECK_EQ(error, RealLoadError::ApiSetUnresolved);
    }
    // A dependency file missing from the reader is reported by name.
    {
        PeModuleBuilder app("app.exe", 0x140000000ull, false);
        app.add_import("lib.dll", "Func");
        ModuleMap modules;
        RealModuleLoader loader(default_schema(), make_reader(modules));
        RealLoadError error = RealLoadError::None;
        const std::vector<std::byte> app_bytes = app.build();
        WD_CHECK(!load_checked(loader, "app.exe", app_bytes, &error));
        WD_CHECK_EQ(error, RealLoadError::ModuleFileUnavailable);
        WD_CHECK(loader.error_detail().find("lib.dll") != std::string::npos);
    }
    // Missing export on an otherwise available module.
    {
        PeModuleBuilder kernelbase("kernelbase.dll");
        (void)kernelbase.add_export("Exists");
        PeModuleBuilder app("app.exe", 0x140000000ull, false);
        app.add_import("api-ms-win-core-file-l1-1-0.dll", "Missing");
        ModuleMap modules;
        modules["kernelbase.dll"] = kernelbase.build();
        RealModuleLoader loader(default_schema(), make_reader(modules));
        RealLoadError error = RealLoadError::None;
        const std::vector<std::byte> app_bytes = app.build();
        WD_CHECK(!load_checked(loader, "app.exe", app_bytes, &error));
        WD_CHECK_EQ(error, RealLoadError::ImportSymbolMissing);
        WD_CHECK(loader.error_detail().find("Missing") != std::string::npos);
    }
    // A failed load can be followed by a clean load with the same loader.
    {
        PeModuleBuilder lib("lib.dll");
        const std::uint32_t func = lib.add_export("Func");
        PeModuleBuilder app("app.exe", 0x140000000ull, false);
        app.add_import("lib.dll", "Func");
        ModuleMap modules;
        modules["lib.dll"] = lib.build();
        RealModuleLoader loader(default_schema(), make_reader(modules));
        RealLoadError error = RealLoadError::ModuleFileUnavailable;
        const std::vector<std::byte> bad(16, std::byte{0});
        WD_CHECK(!load_checked(loader, "app.exe", bad, &error));
        WD_CHECK_EQ(error, RealLoadError::BadImage);
        const std::vector<std::byte> app_bytes = app.build();
        WD_CHECK(load_checked(loader, "app.exe", app_bytes, &error));
        WD_CHECK_EQ(error, RealLoadError::None);
        WD_CHECK_EQ(loader.modules().size(), static_cast<std::size_t>(2));
        WD_CHECK_EQ(loader.modules()[1]->base + func, loader.modules()[0]->imports[0].address);
    }
}

WD_TEST(real_loader_rejects_forwarder_loops_and_malformed_forwarders) {
    // Mutual loop a.Loop -> b.Loop -> a.Loop.
    {
        PeModuleBuilder a("a.dll", 0x181000000ull);
        a.add_forwarder("Loop", "b.Loop");
        PeModuleBuilder b("b.dll", 0x182000000ull);
        b.add_forwarder("Loop", "a.Loop");
        PeModuleBuilder app("app.exe", 0x140000000ull, false);
        app.add_import("a.dll", "Loop");
        ModuleMap modules;
        modules["a.dll"] = a.build();
        modules["b.dll"] = b.build();
        RealModuleLoader loader(default_schema(), make_reader(modules));
        RealLoadError error = RealLoadError::None;
        const std::vector<std::byte> app_bytes = app.build();
        WD_CHECK(!load_checked(loader, "app.exe", app_bytes, &error));
        WD_CHECK_EQ(error, RealLoadError::ForwarderLoop);
        WD_CHECK(loader.error_detail().find("a.dll!Loop") != std::string::npos);
        WD_CHECK(loader.error_detail().find("b.dll!Loop") != std::string::npos);
    }
    // Self loop.
    {
        PeModuleBuilder a("a.dll");
        a.add_forwarder("Self", "a.Self");
        PeModuleBuilder app("app.exe", 0x140000000ull, false);
        app.add_import("a.dll", "Self");
        ModuleMap modules;
        modules["a.dll"] = a.build();
        RealModuleLoader loader(default_schema(), make_reader(modules));
        RealLoadError error = RealLoadError::None;
        const std::vector<std::byte> app_bytes = app.build();
        WD_CHECK(!load_checked(loader, "app.exe", app_bytes, &error));
        WD_CHECK_EQ(error, RealLoadError::ForwarderLoop);
    }
    // Malformed forwarder string without a dot.
    {
        PeModuleBuilder a("a.dll");
        a.add_forwarder("Bad", "notadottedforwarder");
        PeModuleBuilder app("app.exe", 0x140000000ull, false);
        app.add_import("a.dll", "Bad");
        ModuleMap modules;
        modules["a.dll"] = a.build();
        RealModuleLoader loader(default_schema(), make_reader(modules));
        RealLoadError error = RealLoadError::None;
        const std::vector<std::byte> app_bytes = app.build();
        WD_CHECK(!load_checked(loader, "app.exe", app_bytes, &error));
        WD_CHECK_EQ(error, RealLoadError::ForwarderMalformed);
    }
    // Bad forwarder ordinal.
    {
        PeModuleBuilder a("a.dll", 0x181000000ull);
        a.add_forwarder("BadOrd", "b.#12x");
        PeModuleBuilder b("b.dll", 0x182000000ull);
        (void)b.add_export("Placeholder");
        PeModuleBuilder app("app.exe", 0x140000000ull, false);
        app.add_import("a.dll", "BadOrd");
        ModuleMap modules;
        modules["a.dll"] = a.build();
        modules["b.dll"] = b.build();
        RealModuleLoader loader(default_schema(), make_reader(modules));
        RealLoadError error = RealLoadError::None;
        const std::vector<std::byte> app_bytes = app.build();
        WD_CHECK(!load_checked(loader, "app.exe", app_bytes, &error));
        WD_CHECK_EQ(error, RealLoadError::ForwarderMalformed);
    }
    // Forwarder to an unresolved API set contract.
    {
        PeModuleBuilder a("a.dll");
        a.add_forwarder("Fwd", "api-ms-win-core-unknown-l1-1-0.Foo");
        PeModuleBuilder app("app.exe", 0x140000000ull, false);
        app.add_import("a.dll", "Fwd");
        ModuleMap modules;
        modules["a.dll"] = a.build();
        RealModuleLoader loader(default_schema(), make_reader(modules));
        RealLoadError error = RealLoadError::None;
        const std::vector<std::byte> app_bytes = app.build();
        WD_CHECK(!load_checked(loader, "app.exe", app_bytes, &error));
        WD_CHECK_EQ(error, RealLoadError::ApiSetUnresolved);
    }
}

WD_TEST(real_loader_rejects_unsupported_and_malformed_relocations) {
    constexpr std::uint64_t kPreferred = 0x180000000ull;
    // Unsupported relocation type (HIGHLOW = 3) when relocation is required.
    {
        PeModuleBuilder lib("lib.dll", kPreferred);
        (void)lib.add_export("Func");
        lib.add_raw_reloc_entry(PeModuleBuilder::kRvaBase, 3);
        PeModuleBuilder app("app.exe", kPreferred, false);
        app.add_import("lib.dll", "Func");
        ModuleMap modules;
        modules["lib.dll"] = lib.build();
        RealModuleLoader loader(default_schema(), make_reader(modules));
        RealLoadError error = RealLoadError::None;
        const std::vector<std::byte> app_bytes = app.build();
        WD_CHECK(!load_checked(loader, "app.exe", app_bytes, &error));
        WD_CHECK_EQ(error, RealLoadError::RelocationUnsupported);
        WD_CHECK(loader.error_detail().find("lib.dll") != std::string::npos);
    }
    // Malformed relocation block size (smaller than its header).
    {
        PeModuleBuilder lib("lib.dll", kPreferred);
        const std::uint32_t func = lib.add_export("Func");
        (void)lib.add_reloc_slot(kPreferred + func);
        PeModuleBuilder app("app.exe", kPreferred, false);
        app.add_import("lib.dll", "Func");
        ModuleMap modules;
        std::vector<std::byte> lib_bytes = lib.build();
        store_u32(lib_bytes, PeModuleBuilder::kRawOffsetOfRva(lib.reloc_dir_rva() + 4), 6);
        modules["lib.dll"] = lib_bytes;
        RealModuleLoader loader(default_schema(), make_reader(modules));
        RealLoadError error = RealLoadError::None;
        const std::vector<std::byte> app_bytes = app.build();
        WD_CHECK(!load_checked(loader, "app.exe", app_bytes, &error));
        WD_CHECK_EQ(error, RealLoadError::BadRelocationTable);
    }
    // Preferred base occupied and the image has no relocation directory.
    {
        PeModuleBuilder lib("lib.dll", kPreferred);
        (void)lib.add_export("Func");
        PeModuleBuilder app("app.exe", kPreferred, false);
        app.add_import("lib.dll", "Func");
        ModuleMap modules;
        modules["lib.dll"] = lib.build();
        RealModuleLoader loader(default_schema(), make_reader(modules));
        RealLoadError error = RealLoadError::None;
        const std::vector<std::byte> app_bytes = app.build();
        WD_CHECK(!load_checked(loader, "app.exe", app_bytes, &error));
        WD_CHECK_EQ(error, RealLoadError::ImageNotRelocatable);
        WD_CHECK(loader.error_detail().find("lib.dll") != std::string::npos);
    }
}
