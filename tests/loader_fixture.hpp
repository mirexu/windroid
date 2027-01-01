// Synthetic fixtures for API Set Schema and real-image loader tests.
//
// Everything here is generated in memory; no Windows binaries are embedded.
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "pe_fixture.hpp"

namespace windroid::test_fixture {

struct TestApiSetEntry {
    std::string name;
    std::vector<std::pair<std::string, std::string>> values;  // source -> target
};

inline std::vector<std::byte> make_api_set_namespace(const std::vector<TestApiSetEntry>& entries) {
    constexpr std::uint32_t kEntryOffset = 0x60;
    std::uint32_t value_count = 0;
    for (const TestApiSetEntry& entry : entries) {
        value_count += static_cast<std::uint32_t>(entry.values.size());
    }
    const std::uint32_t entries_bytes = static_cast<std::uint32_t>(entries.size()) * 24u;
    const std::uint32_t values_bytes = value_count * 20u;
    const std::uint32_t hash_offset = kEntryOffset + entries_bytes + values_bytes;

    std::vector<std::byte> strings;
    auto append_utf16 = [&strings](std::string_view text) -> std::pair<std::uint32_t, std::uint32_t> {
        const std::uint32_t offset = static_cast<std::uint32_t>(strings.size());
        for (const char ch : text) {
            strings.push_back(std::byte{static_cast<unsigned char>(ch)});
            strings.push_back(std::byte{0});
        }
        return {offset, static_cast<std::uint32_t>(text.size() * 2)};
    };

    struct PlacedValue {
        std::uint32_t flags = 0;
        std::uint32_t source_offset = 0;
        std::uint32_t source_length = 0;
        std::uint32_t target_offset = 0;
        std::uint32_t target_length = 0;
    };
    struct PlacedEntry {
        std::uint32_t flags = 0;
        std::uint32_t name_offset = 0;
        std::uint32_t name_length = 0;
        std::uint32_t value_offset = 0;
        std::uint32_t value_count = 0;
        std::vector<PlacedValue> values;
    };

    std::vector<PlacedEntry> placed;
    placed.reserve(entries.size());
    std::uint32_t next_value_offset = kEntryOffset + entries_bytes;
    for (const TestApiSetEntry& entry : entries) {
        PlacedEntry pe;
        const auto name_span = append_utf16(entry.name);
        pe.name_offset = name_span.first;
        pe.name_length = name_span.second;
        pe.value_offset = next_value_offset;
        pe.value_count = static_cast<std::uint32_t>(entry.values.size());
        for (const auto& value : entry.values) {
            PlacedValue pv;
            const auto source_span = append_utf16(value.first);
            const auto target_span = append_utf16(value.second);
            pv.source_offset = source_span.first;
            pv.source_length = source_span.second;
            pv.target_offset = target_span.first;
            pv.target_length = target_span.second;
            pe.values.push_back(pv);
            next_value_offset += 20;
        }
        placed.push_back(std::move(pe));
    }

    const std::uint32_t namespace_size = hash_offset + static_cast<std::uint32_t>(strings.size());
    std::vector<std::byte> out(namespace_size, std::byte{0});
    put32(out, 0, 6);  // version
    put32(out, 4, namespace_size);
    put32(out, 8, 0);  // flags
    put32(out, 12, static_cast<std::uint32_t>(placed.size()));
    put32(out, 16, kEntryOffset);
    put32(out, 20, hash_offset);
    put32(out, 24, 31);  // hash factor
    for (std::size_t i = 0; i < placed.size(); ++i) {
        const std::size_t at = kEntryOffset + i * 24u;
        put32(out, at + 0, placed[i].flags);
        put32(out, at + 4, placed[i].name_offset + hash_offset);
        put32(out, at + 8, placed[i].name_length);
        put32(out, at + 12, placed[i].name_length);
        put32(out, at + 16, placed[i].value_offset);
        put32(out, at + 20, placed[i].value_count);
        for (std::size_t v = 0; v < placed[i].values.size(); ++v) {
            const PlacedValue& pv = placed[i].values[v];
            const std::size_t vo = placed[i].value_offset + v * 20u;
            put32(out, vo + 0, pv.flags);
            put32(out, vo + 4, pv.source_offset == 0 && pv.source_length == 0
                                    ? 0
                                    : pv.source_offset + hash_offset);
            put32(out, vo + 8, pv.source_length);
            put32(out, vo + 12, pv.target_offset + hash_offset);
            put32(out, vo + 16, pv.target_length);
        }
    }
    if (!strings.empty()) {
        std::copy(strings.begin(), strings.end(), out.begin() + hash_offset);
    }
    return out;
}

// Wraps `.apiset` namespace bytes in a minimal PE32+ ARM64 image accepted by
// ApiSetMap::parse_pe.
inline std::vector<std::byte> make_api_set_pe(std::span<const std::byte> namespace_bytes) {
    constexpr std::uint32_t kRawPointer = 0x400;
    const std::uint32_t raw_size =
        (static_cast<std::uint32_t>(namespace_bytes.size()) + 0x1FFu) & ~0x1FFu;
    std::vector<std::byte> bytes(kRawPointer + raw_size, std::byte{0});
    bytes[0] = std::byte{'M'};
    bytes[1] = std::byte{'Z'};
    put32(bytes, 0x3C, 0x40);
    put32(bytes, 0x40, 0x00004550u);
    constexpr std::uint32_t kCoff = 0x44;
    put16(bytes, kCoff + 0, 0xAA64u);
    put16(bytes, kCoff + 2, 1);
    put16(bytes, kCoff + 16, 240);
    put16(bytes, kCoff + 18, 0x2022u);
    constexpr std::uint32_t kOptional = 0x58;
    put16(bytes, kOptional + 0, 0x020Bu);
    put32(bytes, kOptional + 32, 0x1000u);
    put32(bytes, kOptional + 36, 0x200u);
    put32(bytes, kOptional + 56, 0x2000u);
    put32(bytes, kOptional + 60, kRawPointer);
    constexpr std::uint32_t kSection = 0x148;
    const char* name = ".apiset";
    for (std::size_t i = 0; i < 7; ++i) {
        bytes[kSection + i] = std::byte{static_cast<unsigned char>(name[i])};
    }
    put32(bytes, kSection + 8, static_cast<std::uint32_t>(namespace_bytes.size()));
    put32(bytes, kSection + 12, 0x1000u);
    put32(bytes, kSection + 16, raw_size);
    put32(bytes, kSection + 20, kRawPointer);
    put32(bytes, kSection + 36, 0x40000040u);
    std::copy(namespace_bytes.begin(), namespace_bytes.end(), bytes.begin() + kRawPointer);
    return bytes;
}

// Default schema used by loader tests. Host modules are synthetic fixtures
// with the same names as real Windows modules, but they contain no Microsoft
// code.
inline std::vector<std::byte> make_default_api_set_namespace() {
    return make_api_set_namespace({
        {"api-ms-win-core-file-l1-1-0.dll", {{"", "kernelbase.dll"}}},
        {"api-ms-win-core-processthreads-l1-1-0.dll",
         {{"", "kernel32.dll"}, {"kernel32.dll", "kernelbase.dll"}}},
        {"api-ms-win-core-rtlsupport-l1-1-2.dll", {{"", "kernelbase.dll"}}},
        {"api-ms-win-core-rtlsupport-l1-1-4.dll", {{"", "kernelbase.dll"}}},
        {"api-ms-win-core-delay-l1-1-0.dll", {{"", "opt.dll"}}},
        {"api-ms-win-core-hostless-l1-1-0.dll", {{"", ""}}},
    });
}

// Minimal synthetic PE32+ ARM64 module builder. One section (`.text`,
// RVA 0x1000, raw 0x400) holds code stubs, export/import/delay tables and
// relocation targets. All state is per instance; call build() once.
class PeModuleBuilder {
public:
    static constexpr std::uint32_t kRvaBase = 0x1000;
    static constexpr std::uint32_t kRawBase = 0x400;
    static constexpr std::uint32_t kRawOffsetOfRva(std::uint32_t rva) {
        return kRawBase + (rva - kRvaBase);
    }

    explicit PeModuleBuilder(std::string dll_name, std::uint64_t image_base = 0x180000000ull,
                             bool is_dll = true)
        : dll_name_(std::move(dll_name)), image_base_(image_base), is_dll_(is_dll) {}

    // Adds a named export backed by a tiny code stub (ARM64 `ret`).
    std::uint32_t add_export(const std::string& name, std::uint32_t ordinal = 0) {
        const std::uint32_t code = add_code_stub();
        add_export_def(name, ordinal, code, false, {});
        return code;
    }

    // Adds a named export whose RVA points inside the export directory to
    // `target` ("module.symbol" or "module.#ordinal").
    void add_forwarder(const std::string& name, const std::string& target,
                       std::uint32_t ordinal = 0) {
        add_export_def(name, ordinal, 0, true, target);
    }

    // Adds an EAT entry with no name, reachable only by ordinal.
    std::uint32_t add_ordinal_export(std::uint32_t ordinal) {
        const std::uint32_t code = add_code_stub();
        ExportDef def;
        def.ordinal = ordinal;
        def.code_rva = code;
        exports_.push_back(std::move(def));
        next_ordinal_ = std::max(next_ordinal_, ordinal + 1);
        return code;
    }

    void add_import(const std::string& library, const std::string& symbol) {
        ImportDef def;
        def.library = library;
        def.symbol = symbol;
        imports_.push_back(std::move(def));
    }

    void add_import_by_ordinal(const std::string& library, std::uint32_t ordinal) {
        ImportDef def;
        def.library = library;
        def.ordinal = ordinal;
        def.by_ordinal = true;
        imports_.push_back(std::move(def));
    }

    void add_delay_import(const std::string& library, const std::vector<std::string>& symbols) {
        DelayDef def;
        def.library = library;
        def.symbols = symbols;
        delays_.push_back(std::move(def));
    }

    // Allocates an 8-byte slot holding `value` and registers a DIR64
    // relocation for it. Returns the slot RVA.
    std::uint32_t add_reloc_slot(std::uint64_t value) {
        const std::uint32_t rva = alloc(8, 8);
        put64(sec_, rva - kRvaBase, value);
        reloc_entries_.push_back({rva, std::uint16_t{10}});
        reloc_slots_.push_back(rva);
        return rva;
    }

    void add_raw_reloc_entry(std::uint32_t rva, std::uint16_t type) {
        reloc_entries_.push_back({rva, type});
    }

    std::vector<std::byte> build() {
        if (built_) {
            return {};
        }
        built_ = true;
        if (first_code_rva_ == 0) {
            (void)add_code_stub();
        }

        build_exports();
        build_imports();
        build_relocations();
        build_delays();
        return build_headers();
    }

    std::uint32_t import_iat_rva(std::size_t index) const {
        return index < import_slots_.size() ? import_slots_[index] : 0;
    }
    std::uint32_t delay_handle_rva(std::size_t index) const {
        return index < delay_handles_.size() ? delay_handles_[index] : 0;
    }
    std::uint32_t delay_iat_rva(std::size_t delay, std::size_t symbol) const {
        return delay < delay_iats_.size() && symbol < delay_iats_[delay].size()
                   ? delay_iats_[delay][symbol]
                   : 0;
    }
    std::uint32_t reloc_slot_rva(std::size_t index) const {
        return index < reloc_slots_.size() ? reloc_slots_[index] : 0;
    }
    std::uint32_t entry_rva() const { return first_code_rva_; }
    std::uint32_t export_dir_rva() const { return export_dir_rva_; }
    std::uint32_t export_size() const { return export_dir_size_; }
    std::uint32_t import_dir_rva() const { return import_dir_rva_; }
    std::uint32_t delay_dir_rva() const { return delay_dir_rva_; }
    std::uint32_t reloc_dir_rva() const { return reloc_dir_rva_; }
    std::uint32_t reloc_dir_size() const { return reloc_dir_size_; }
    std::uint32_t size_of_image() const { return size_of_image_; }
    std::uint64_t image_base() const { return image_base_; }

private:
    struct ExportDef {
        std::string name;
        std::uint32_t ordinal = 0;
        std::uint32_t code_rva = 0;
        bool forwarder = false;
        std::string target;
    };
    struct ImportDef {
        std::string library;
        std::string symbol;
        std::uint32_t ordinal = 0;
        bool by_ordinal = false;
    };
    struct DelayDef {
        std::string library;
        std::vector<std::string> symbols;
    };

    std::uint32_t alloc(std::uint32_t size, std::uint32_t align) {
        while ((sec_.size() % align) != 0) {
            sec_.push_back(std::byte{0});
        }
        const std::uint32_t rva = kRvaBase + static_cast<std::uint32_t>(sec_.size());
        sec_.resize(sec_.size() + size, std::byte{0});
        return rva;
    }
    std::uint32_t alloc_string(const std::string& text, std::uint32_t align = 1) {
        const std::uint32_t rva = alloc(static_cast<std::uint32_t>(text.size() + 1), align);
        put_string(sec_, static_cast<std::size_t>(rva - kRvaBase), text.c_str());
        return rva;
    }
    std::uint32_t add_code_stub() {
        const std::uint32_t rva = alloc(4, 4);
        put32(sec_, rva - kRvaBase, 0xD65F03C0u);  // ARM64 ret
        if (first_code_rva_ == 0) {
            first_code_rva_ = rva;
        }
        return rva;
    }
    void add_export_def(const std::string& name, std::uint32_t ordinal, std::uint32_t code_rva,
                        bool forwarder, const std::string& target) {
        ExportDef def;
        def.name = name;
        def.ordinal = ordinal == 0 ? next_ordinal_ : ordinal;
        def.code_rva = code_rva;
        def.forwarder = forwarder;
        def.target = target;
        next_ordinal_ = std::max(next_ordinal_, def.ordinal + 1);
        exports_.push_back(std::move(def));
    }

    void build_exports() {
        if (exports_.empty()) {
            return;
        }
        std::uint32_t max_ordinal = 0;
        for (const ExportDef& def : exports_) {
            max_ordinal = std::max(max_ordinal, def.ordinal);
        }
        const std::uint32_t ordinal_base = 1;
        const std::uint32_t function_count = max_ordinal - ordinal_base + 1;
        std::vector<std::uint32_t> functions(function_count, 0);
        std::vector<const ExportDef*> named;
        export_dir_rva_ = alloc(40, 4);
        functions_rva_ = alloc(function_count * 4, 4);
        for (const ExportDef& def : exports_) {
            std::uint32_t rva = def.code_rva;
            if (def.forwarder) {
                rva = alloc_string(def.target, 2);
            }
            if (def.ordinal >= ordinal_base && def.ordinal - ordinal_base < function_count) {
                functions[def.ordinal - ordinal_base] = rva;
            }
            if (!def.name.empty()) {
                named.push_back(&def);
            }
        }
        std::vector<std::uint32_t> names(function_count, 0);
        for (std::size_t i = 0; i < named.size(); ++i) {
            names[i] = alloc_string(named[i]->name, 1);
        }
        if (!named.empty()) {
            names_rva_ = alloc(static_cast<std::uint32_t>(named.size()) * 4, 4);
            ordinals_rva_ = alloc(static_cast<std::uint32_t>(named.size()) * 2, 2);
            for (std::size_t i = 0; i < named.size(); ++i) {
                put32(sec_, names_rva_ - kRvaBase + i * 4, names[i]);
                put16(sec_, ordinals_rva_ - kRvaBase + i * 2,
                      static_cast<std::uint16_t>(named[i]->ordinal - ordinal_base));
            }
        }
        for (std::uint32_t i = 0; i < function_count; ++i) {
            put32(sec_, functions_rva_ - kRvaBase + i * 4, functions[i]);
        }
        const std::uint32_t dll_name_rva = alloc_string(dll_name_, 1);
        const std::uint32_t dir = export_dir_rva_ - kRvaBase;
        put32(sec_, dir + 0x04, 0);
        put32(sec_, dir + 0x0C, dll_name_rva);
        put32(sec_, dir + 0x10, ordinal_base);
        put32(sec_, dir + 0x14, function_count);
        put32(sec_, dir + 0x18, static_cast<std::uint32_t>(named.size()));
        put32(sec_, dir + 0x1C, functions_rva_);
        put32(sec_, dir + 0x20, names_rva_);
        put32(sec_, dir + 0x24, ordinals_rva_);
        export_dir_size_ = (kRvaBase + static_cast<std::uint32_t>(sec_.size())) - export_dir_rva_;
    }

    void build_imports() {
        if (imports_.empty()) {
            return;
        }
        import_dir_rva_ = alloc(static_cast<std::uint32_t>(imports_.size() + 1) * 20, 4);
        import_dir_size_ = static_cast<std::uint32_t>(imports_.size() + 1) * 20;
        for (std::size_t i = 0; i < imports_.size(); ++i) {
            const ImportDef& def = imports_[i];
            const std::uint32_t ilt_rva = alloc(16, 8);
            const std::uint32_t iat_rva = alloc(16, 8);
            const std::uint32_t library_rva = alloc_string(def.library, 1);
            std::uint64_t thunk = 0;
            if (def.by_ordinal) {
                thunk = 0x8000000000000000ull | (static_cast<std::uint64_t>(def.ordinal) & 0xFFFFull);
            } else {
                const std::uint32_t hint_rva =
                    alloc(static_cast<std::uint32_t>(def.symbol.size() + 3), 2);
                put16(sec_, hint_rva - kRvaBase, 0);
                put_string(sec_, hint_rva - kRvaBase + 2, def.symbol.c_str());
                thunk = hint_rva;
            }
            put64(sec_, ilt_rva - kRvaBase, thunk);
            put64(sec_, iat_rva - kRvaBase, thunk);
            import_slots_.push_back(iat_rva);
            const std::uint32_t desc = import_dir_rva_ - kRvaBase + static_cast<std::uint32_t>(i) * 20;
            put32(sec_, desc + 0, ilt_rva);
            put32(sec_, desc + 12, library_rva);
            put32(sec_, desc + 16, iat_rva);
        }
    }

    void build_relocations() {
        if (reloc_entries_.empty()) {
            return;
        }
        reloc_dir_rva_ = alloc(0, 4);  // first block begins at this aligned RVA
        std::map<std::uint32_t, std::vector<std::uint16_t>> pages;
        for (const auto& entry : reloc_entries_) {
            pages[entry.first & ~0xFFFu].push_back(
                static_cast<std::uint16_t>((entry.second << 12) | (entry.first & 0xFFFu)));
        }
        std::uint32_t cursor = reloc_dir_rva_;
        reloc_dir_size_ = 0;
        for (const auto& page : pages) {
            const std::uint32_t count = static_cast<std::uint32_t>(page.second.size());
            std::uint32_t block_size = 8 + count * 2;
            if ((block_size % 4) != 0) {
                block_size += 2;
            }
            const std::uint32_t block_rva = alloc(block_size, 4);
            (void)block_rva;
            put32(sec_, cursor - kRvaBase, page.first);
            put32(sec_, cursor - kRvaBase + 4, block_size);
            for (std::uint32_t i = 0; i < count; ++i) {
                put16(sec_, cursor - kRvaBase + 8 + i * 2, page.second[i]);
            }
            cursor += block_size;
            reloc_dir_size_ += block_size;
        }
    }

    void build_delays() {
        if (delays_.empty()) {
            return;
        }
        delay_dir_rva_ = alloc(static_cast<std::uint32_t>(delays_.size() + 1) * 32, 4);
        delay_dir_size_ = static_cast<std::uint32_t>(delays_.size() + 1) * 32;
        delay_handles_.resize(delays_.size(), 0);
        delay_iats_.resize(delays_.size());
        for (std::size_t i = 0; i < delays_.size(); ++i) {
            const DelayDef& def = delays_[i];
            const std::uint32_t library_rva = alloc_string(def.library, 1);
            const std::uint32_t handle_rva = alloc(8, 8);
            const std::uint32_t iat_rva =
                alloc(static_cast<std::uint32_t>(def.symbols.size() + 1) * 8, 8);
            const std::uint32_t int_rva =
                alloc(static_cast<std::uint32_t>(def.symbols.size() + 1) * 8, 8);
            delay_handles_[i] = handle_rva;
            for (std::size_t j = 0; j < def.symbols.size(); ++j) {
                const std::string& symbol = def.symbols[j];
                std::uint64_t thunk = 0;
                if (!symbol.empty() && symbol[0] == '#') {
                    std::uint32_t ordinal = 0;
                    for (std::size_t k = 1; k < symbol.size(); ++k) {
                        ordinal = ordinal * 10u + static_cast<std::uint32_t>(symbol[k] - '0');
                    }
                    thunk = 0x8000000000000000ull | (static_cast<std::uint64_t>(ordinal) & 0xFFFFull);
                } else {
                    const std::uint32_t hint_rva =
                        alloc(static_cast<std::uint32_t>(symbol.size() + 3), 2);
                    put16(sec_, hint_rva - kRvaBase, 0);
                    put_string(sec_, hint_rva - kRvaBase + 2, symbol.c_str());
                    thunk = hint_rva;
                }
                put64(sec_, int_rva - kRvaBase + j * 8, thunk);
                put64(sec_, iat_rva - kRvaBase + j * 8, thunk);
                delay_iats_[i].push_back(iat_rva + static_cast<std::uint32_t>(j) * 8);
            }
            const std::uint32_t desc = delay_dir_rva_ - kRvaBase + static_cast<std::uint32_t>(i) * 32;
            put32(sec_, desc + 0, 1);  // attributes: RVA-based
            put32(sec_, desc + 4, library_rva);
            put32(sec_, desc + 8, handle_rva);
            put32(sec_, desc + 12, iat_rva);
            put32(sec_, desc + 16, int_rva);
        }
    }

    std::vector<std::byte> build_headers() {
        const std::uint32_t raw_size =
            (static_cast<std::uint32_t>(sec_.size()) + 0x1FFu) & ~0x1FFu;
        size_of_image_ = ((kRvaBase + static_cast<std::uint32_t>(sec_.size())) + 0xFFFu) & ~0xFFFu;
        std::vector<std::byte> out(kRawBase + raw_size, std::byte{0});
        out[0] = std::byte{'M'};
        out[1] = std::byte{'Z'};
        put32(out, 0x3C, 0x40);
        put32(out, 0x40, 0x00004550u);
        constexpr std::uint32_t kCoff = 0x44;
        put16(out, kCoff + 0, 0xAA64u);
        put16(out, kCoff + 2, 1);
        put16(out, kCoff + 16, 240);
        put16(out, kCoff + 18, static_cast<std::uint16_t>(0x0022u | (is_dll_ ? 0x2000u : 0u)));
        constexpr std::uint32_t kOptional = 0x58;
        put16(out, kOptional + 0, 0x020Bu);
        put32(out, kOptional + 16, first_code_rva_);
        put64(out, kOptional + 24, image_base_);
        put32(out, kOptional + 32, 0x1000u);
        put32(out, kOptional + 36, 0x200u);
        put16(out, kOptional + 40, 10);
        put16(out, kOptional + 48, 10);
        put32(out, kOptional + 56, size_of_image_);
        put32(out, kOptional + 60, kRawBase);
        put16(out, kOptional + 68, 3);
        put16(out, kOptional + 70, 0x8160u);
        put32(out, kOptional + 108, 16);
        const auto set_directory = [&out](std::uint32_t index, std::uint32_t rva,
                                                     std::uint32_t size) {
            put32(out, kOptional + 112 + index * 8, rva);
            put32(out, kOptional + 112 + index * 8 + 4, size);
        };
        if (export_dir_rva_ != 0) {
            set_directory(0, export_dir_rva_, export_dir_size_);
        }
        if (import_dir_rva_ != 0) {
            set_directory(1, import_dir_rva_, import_dir_size_);
        }
        if (reloc_dir_rva_ != 0) {
            set_directory(5, reloc_dir_rva_, reloc_dir_size_);
        }
        if (delay_dir_rva_ != 0) {
            set_directory(13, delay_dir_rva_, delay_dir_size_);
        }
        constexpr std::uint32_t kSection = 0x148;
        const std::string section_name = ".text";
        for (std::size_t i = 0; i < section_name.size(); ++i) {
            out[kSection + i] = std::byte{static_cast<unsigned char>(section_name[i])};
        }
        put32(out, kSection + 8, static_cast<std::uint32_t>(sec_.size()));
        put32(out, kSection + 12, kRvaBase);
        put32(out, kSection + 16, raw_size);
        put32(out, kSection + 20, kRawBase);
        put32(out, kSection + 36, 0xE0000060u);
        std::copy(sec_.begin(), sec_.end(), out.begin() + kRawBase);
        return out;
    }

    std::string dll_name_;
    std::uint64_t image_base_;
    bool is_dll_;
    bool built_ = false;
    std::uint32_t first_code_rva_ = 0;
    std::uint32_t next_ordinal_ = 1;
    std::vector<std::byte> sec_;
    std::vector<ExportDef> exports_;
    std::vector<ImportDef> imports_;
    std::vector<DelayDef> delays_;
    std::vector<std::pair<std::uint32_t, std::uint16_t>> reloc_entries_;
    std::vector<std::uint32_t> reloc_slots_;
    std::vector<std::uint32_t> import_slots_;
    std::vector<std::vector<std::uint32_t>> delay_iats_;
    std::vector<std::uint32_t> delay_handles_;
    std::uint32_t export_dir_rva_ = 0;
    std::uint32_t export_dir_size_ = 0;
    std::uint32_t functions_rva_ = 0;
    std::uint32_t names_rva_ = 0;
    std::uint32_t ordinals_rva_ = 0;
    std::uint32_t import_dir_rva_ = 0;
    std::uint32_t import_dir_size_ = 0;
    std::uint32_t reloc_dir_rva_ = 0;
    std::uint32_t reloc_dir_size_ = 0;
    std::uint32_t delay_dir_rva_ = 0;
    std::uint32_t delay_dir_size_ = 0;
    std::uint32_t size_of_image_ = 0;
};

inline std::uint64_t load_u64_at_rva(const std::vector<std::byte>& image, std::uint32_t rva) {
    const std::size_t off = PeModuleBuilder::kRawOffsetOfRva(rva);
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(std::to_integer<unsigned char>(image[off + i])) << (8 * i);
    }
    return value;
}

// Reads 8 bytes from a laid-out image (bytes are at their virtual RVA, not at
// the raw file offset used by PeModuleBuilder::kRawOffsetOfRva).
inline std::uint64_t load_u64_image(const std::vector<std::byte>& image, std::uint32_t rva) {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(
                     std::to_integer<unsigned char>(image[static_cast<std::size_t>(rva) + i]))
                 << (8 * i);
    }
    return value;
}

inline std::uint32_t load_u32_at_rva(const std::vector<std::byte>& image, std::uint32_t rva) {
    const std::size_t off = PeModuleBuilder::kRawOffsetOfRva(rva);
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        value |= static_cast<std::uint32_t>(std::to_integer<unsigned char>(image[off + i])) << (8 * i);
    }
    return value;
}

inline void store_u32_at_rva(std::vector<std::byte>& image, std::uint32_t rva,
                             std::uint32_t value) {
    const std::size_t off = PeModuleBuilder::kRawOffsetOfRva(rva);
    for (std::size_t i = 0; i < 4; ++i) {
        image[off + i] = std::byte{static_cast<unsigned char>((value >> (8 * i)) & 0xFFu)};
    }
}

}  // namespace windroid::test_fixture
