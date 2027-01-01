#include "windroid/api_set.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <utility>

namespace windroid {
namespace {

constexpr std::uint32_t kVersion = 6u;
constexpr std::uint32_t kHeaderSize = 7u * 4u;
constexpr std::uint32_t kEntrySize = 6u * 4u;
constexpr std::uint32_t kValueSize = 5u * 4u;
constexpr std::uint32_t kMaxEntries = 20000u;
constexpr std::uint32_t kMaxValuesPerEntry = 16u;
constexpr std::uint32_t kMaxStringBytes = 1024u;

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

std::string ascii_lower(std::string text) {
    for (char& c : text) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return text;
}

std::string normalize_module_name(std::string_view name) {
    std::string result = ascii_lower(std::string(name));
    while (!result.empty() && result.front() == ' ') {
        result.erase(result.begin());
    }
    while (!result.empty() && (result.back() == ' ' || result.back() == '\0')) {
        result.pop_back();
    }
    if (!result.empty() && result.find('.') == std::string::npos) {
        result += ".dll";
    }
    return result;
}

bool parse_uint(std::string_view text, int& out) noexcept {
    if (text.empty() || text.size() > 9) {
        return false;
    }
    int value = 0;
    for (char c : text) {
        if (c < '0' || c > '9') {
            return false;
        }
        value = value * 10 + (c - '0');
    }
    out = value;
    return true;
}

// Splits "family-l<major>-<minor>-<build>.dll" (case insensitive). Returns
// false when the name has no such version suffix.
bool split_contract_name(const std::string& name, std::string& family, int& major, int& minor,
                         int& build) {
    std::string_view text = name;
    if (text.size() >= 4 && text.substr(text.size() - 4) == ".dll") {
        text.remove_suffix(4);
    }
    const std::size_t marker = text.rfind("-l");
    if (marker == std::string_view::npos || marker == 0) {
        return false;
    }
    const std::string_view suffix = text.substr(marker + 2);
    const std::size_t first = suffix.find('-');
    if (first == std::string_view::npos) {
        return false;
    }
    const std::size_t second = suffix.find('-', first + 1);
    if (second == std::string_view::npos) {
        return false;
    }
    if (!parse_uint(suffix.substr(0, first), major) ||
        !parse_uint(suffix.substr(first + 1, second - first - 1), minor) ||
        !parse_uint(suffix.substr(second + 1), build)) {
        return false;
    }
    family.assign(text.substr(0, marker));
    return true;
}

bool read_utf16_string(std::span<const std::byte> bytes, std::uint32_t offset, std::uint32_t length,
                       std::string& out) {
    if ((length & 1u) != 0 || length == 0 || length > kMaxStringBytes) {
        return false;
    }
    if (offset > bytes.size() || length > bytes.size() - offset) {
        return false;
    }
    out.clear();
    out.reserve(length / 2);
    for (std::uint32_t i = 0; i < length; i += 2) {
        const std::uint16_t unit = read_le16(bytes, static_cast<std::size_t>(offset) + i);
        if (unit == 0) {
            continue;  // tolerate a trailing UTF-16 terminator inside NameLength
        }
        if (unit > 0x7Fu) {
            return false;  // API set names are ASCII; reject anything else
        }
        out.push_back(static_cast<char>(unit));
    }
    return true;
}

}  // namespace

std::string_view to_string(ApiSetError error) noexcept {
    switch (error) {
        case ApiSetError::None:
            return "none";
        case ApiSetError::Truncated:
            return "truncated api set namespace";
        case ApiSetError::BadHeader:
            return "bad api set namespace header";
        case ApiSetError::BadVersion:
            return "unsupported api set schema version";
        case ApiSetError::BadTable:
            return "bad api set entry/value table";
        case ApiSetError::BadString:
            return "bad api set string";
        case ApiSetError::NoSchemaSection:
            return "no .apiset section in schema image";
    }
    return "unknown";
}

bool ApiSetMap::is_api_set_name(std::string_view dll_name) noexcept {
    std::string lower;
    lower.reserve(std::min<std::size_t>(dll_name.size(), 8));
    for (std::size_t i = 0; i < dll_name.size() && i < 8; ++i) {
        char c = dll_name[i];
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
        lower.push_back(c);
    }
    return lower.rfind("api-ms-", 0) == 0 || lower.rfind("ext-ms-", 0) == 0;
}

std::optional<ApiSetMap> ApiSetMap::parse(std::span<const std::byte> bytes, ApiSetError* error) {
    auto fail = [error](ApiSetError code) -> std::optional<ApiSetMap> {
        if (error != nullptr) {
            *error = code;
        }
        return std::nullopt;
    };
    if (error != nullptr) {
        *error = ApiSetError::None;
    }
    if (bytes.size() < kHeaderSize) {
        return fail(ApiSetError::Truncated);
    }
    const std::uint32_t version = read_le32(bytes, 0);
    if (version != kVersion) {
        return fail(ApiSetError::BadVersion);
    }
    const std::uint32_t namespace_size = read_le32(bytes, 4);
    const std::uint32_t count = read_le32(bytes, 12);
    const std::uint32_t entry_offset = read_le32(bytes, 16);
    const std::uint32_t hash_offset = read_le32(bytes, 20);
    if (namespace_size < kHeaderSize || namespace_size > bytes.size() || count == 0 ||
        count > kMaxEntries) {
        return fail(ApiSetError::BadHeader);
    }
    const std::uint64_t entry_bytes = static_cast<std::uint64_t>(count) * kEntrySize;
    if (entry_offset < kHeaderSize || entry_offset > namespace_size ||
        entry_bytes > namespace_size - entry_offset) {
        return fail(ApiSetError::BadTable);
    }
    const auto table_end = static_cast<std::uint64_t>(entry_offset) + entry_bytes;
    if (hash_offset < table_end || hash_offset > namespace_size) {
        return fail(ApiSetError::BadTable);
    }

    ApiSetMap map;
    map.entries_.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
        const std::size_t at = static_cast<std::size_t>(entry_offset) + static_cast<std::size_t>(i) * kEntrySize;
        Entry entry;
        const std::uint32_t flags = read_le32(bytes, at);
        (void)flags;
        const std::uint32_t name_offset = read_le32(bytes, at + 4);
        const std::uint32_t name_length = read_le32(bytes, at + 8);
        const std::uint32_t hashed_length = read_le32(bytes, at + 12);
        const std::uint32_t value_offset = read_le32(bytes, at + 16);
        const std::uint32_t value_count = read_le32(bytes, at + 20);
        (void)hashed_length;
        if (value_count == 0 || value_count > kMaxValuesPerEntry) {
            return fail(ApiSetError::BadTable);
        }
        const std::uint64_t value_bytes = static_cast<std::uint64_t>(value_count) * kValueSize;
        if (value_offset < table_end || value_offset > hash_offset ||
            value_bytes > hash_offset - value_offset) {
            return fail(ApiSetError::BadTable);
        }
        if (name_offset > namespace_size || name_length > namespace_size - name_offset) {
            return fail(ApiSetError::BadString);
        }
        if (!read_utf16_string(bytes, name_offset, name_length, entry.name)) {
            return fail(ApiSetError::BadString);
        }
        entry.name = normalize_module_name(entry.name);
        entry.has_version = split_contract_name(entry.name, entry.family, entry.major, entry.minor,
                                                entry.build);
        entry.values.reserve(value_count);
        for (std::uint32_t v = 0; v < value_count; ++v) {
            const std::size_t value_at =
                static_cast<std::size_t>(value_offset) + static_cast<std::size_t>(v) * kValueSize;
            const std::uint32_t value_flags = read_le32(bytes, value_at);
            (void)value_flags;
            const std::uint32_t source_offset = read_le32(bytes, value_at + 4);
            const std::uint32_t source_length = read_le32(bytes, value_at + 8);
            const std::uint32_t target_offset = read_le32(bytes, value_at + 12);
            const std::uint32_t target_length = read_le32(bytes, value_at + 16);
            Value value;
            if (source_length != 0) {
                if (source_offset > namespace_size ||
                    source_length > namespace_size - source_offset) {
                    return fail(ApiSetError::BadString);
                }
                if (!read_utf16_string(bytes, source_offset, source_length, value.name)) {
                    return fail(ApiSetError::BadString);
                }
                value.name = normalize_module_name(value.name);
            }
            if (target_length == 0) {
                // Real schemas contain hostless contracts whose single value
                // has both source and target empty; they resolve to nothing.
                if (source_length != 0) {
                    return fail(ApiSetError::BadString);
                }
            } else {
                if (target_offset > namespace_size ||
                    target_length > namespace_size - target_offset) {
                    return fail(ApiSetError::BadString);
                }
                if (!read_utf16_string(bytes, target_offset, target_length, value.value)) {
                    return fail(ApiSetError::BadString);
                }
                value.value = normalize_module_name(value.value);
            }
            entry.values.push_back(std::move(value));
        }
        map.entries_.push_back(std::move(entry));
    }
    return map;
}

std::optional<ApiSetMap> ApiSetMap::parse_pe(std::span<const std::byte> bytes, ApiSetError* error) {
    auto fail = [error](ApiSetError code) -> std::optional<ApiSetMap> {
        if (error != nullptr) {
            *error = code;
        }
        return std::nullopt;
    };
    if (error != nullptr) {
        *error = ApiSetError::None;
    }
    if (bytes.size() < 0x40) {
        return fail(ApiSetError::Truncated);
    }
    const std::uint32_t lfanew = read_le32(bytes, 0x3C);
    if (static_cast<std::uint64_t>(lfanew) + 24u > bytes.size()) {
        return fail(ApiSetError::Truncated);
    }
    const std::size_t coff = static_cast<std::size_t>(lfanew) + 4u;
    const std::uint16_t section_count = read_le16(bytes, coff + 2);
    const std::uint16_t optional_size = read_le16(bytes, coff + 16);
    const std::uint64_t section_table = static_cast<std::uint64_t>(coff) + 20u + optional_size;
    if (section_count == 0 || section_count > 96 ||
        section_table + static_cast<std::uint64_t>(section_count) * 40u > bytes.size()) {
        return fail(ApiSetError::BadTable);
    }
    for (std::uint16_t i = 0; i < section_count; ++i) {
        const std::size_t at =
            static_cast<std::size_t>(section_table) + static_cast<std::size_t>(i) * 40u;
        std::string name;
        for (std::size_t c = 0; c < 8; ++c) {
            const char ch = static_cast<char>(std::to_integer<unsigned char>(bytes[at + c]));
            if (ch == '\0') {
                break;
            }
            name.push_back(ch);
        }
        if (name != ".apiset") {
            continue;
        }
        const std::uint32_t raw_size = read_le32(bytes, at + 16);
        const std::uint32_t raw_pointer = read_le32(bytes, at + 20);
        if (raw_size < kHeaderSize || raw_pointer > bytes.size() ||
            raw_size > bytes.size() - raw_pointer) {
            return fail(ApiSetError::BadTable);
        }
        return parse(bytes.subspan(raw_pointer, raw_size), error);
    }
    return fail(ApiSetError::NoSchemaSection);
}

ApiSetResolution ApiSetMap::resolve(std::string_view dll_name,
                                    std::string_view caller_module) const {
    ApiSetResolution result;
    result.requested = normalize_module_name(dll_name);
    std::string family;
    int major = 0;
    int minor = 0;
    int build = 0;
    const bool has_version = split_contract_name(result.requested, family, major, minor, build);

    const Entry* exact = nullptr;
    const Entry* fallback = nullptr;
    for (const Entry& entry : entries_) {
        if (entry.name == result.requested) {
            exact = &entry;
            break;
        }
        if (!has_version || !entry.has_version || entry.family != family ||
            entry.major != major || entry.minor != minor || entry.build < build) {
            continue;
        }
        if (fallback == nullptr || entry.build < fallback->build) {
            fallback = &entry;
        }
    }
    const Entry* chosen = exact != nullptr ? exact : fallback;
    if (chosen == nullptr || chosen->values.empty()) {
        return result;
    }
    const std::string caller = normalize_module_name(caller_module);
    const Value* selected = nullptr;
    if (!caller.empty()) {
        for (const Value& value : chosen->values) {
            if (!value.name.empty() && value.name == caller) {
                selected = &value;
                break;
            }
        }
    }
    if (selected == nullptr) {
        selected = &chosen->values.front();
    }
    if (selected->value.empty()) {
        return result;
    }
    result.found = true;
    result.version_fallback = exact == nullptr;
    result.host = selected->value;
    result.alias = selected->name;
    return result;
}

}  // namespace windroid
