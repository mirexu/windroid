#include "windroid/file_system.hpp"

#include <algorithm>
#include <bit>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <limits>
#include <map>
#include <new>
#include <system_error>
#include <unordered_map>
#include <utility>

namespace windroid {

namespace fs = std::filesystem;

namespace {

static_assert(sizeof(void*) == 8, "WinDroid models a 64-bit guest address space");
static_assert(std::endian::native == std::endian::little,
              "guest memory is little-endian and is accessed directly");

constexpr std::uint64_t kInvalidHandleValue = ~std::uint64_t{0};
constexpr std::uint64_t kMaxMemoryFileSize = 256ull * 1024ull * 1024ull;
constexpr std::uint64_t kAllocationUnit = 4096;

// ---------------------------------------------------------------------------
// Serialization helpers (byte buffers are always little-endian)
// ---------------------------------------------------------------------------

void put_u16(std::vector<std::byte>& out, std::uint16_t value) {
    out.push_back(static_cast<std::byte>(value & 0xFFu));
    out.push_back(static_cast<std::byte>((value >> 8) & 0xFFu));
}

void put_u32(std::byte* dst, std::size_t offset, std::uint32_t value) {
    for (std::size_t i = 0; i < 4; ++i) {
        dst[offset + i] = static_cast<std::byte>((value >> (8 * i)) & 0xFFu);
    }
}

void put_u64(std::byte* dst, std::size_t offset, std::uint64_t value) {
    for (std::size_t i = 0; i < 8; ++i) {
        dst[offset + i] = static_cast<std::byte>((value >> (8 * i)) & 0xFFu);
    }
}

std::uint16_t get_u16(const std::byte* src, std::size_t offset) {
    return static_cast<std::uint16_t>(static_cast<unsigned>(src[offset]) |
                                      (static_cast<unsigned>(src[offset + 1]) << 8));
}

std::uint32_t get_u32(const std::byte* src, std::size_t offset) {
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        value |= static_cast<std::uint32_t>(src[offset + i]) << (8 * i);
    }
    return value;
}

std::uint64_t get_u64(const std::byte* src, std::size_t offset) {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(src[offset + i]) << (8 * i);
    }
    return value;
}

// Writes through a guest pointer (direct dereference; see header top).
void write_guest_bytes(std::uint64_t address, const void* data, std::size_t size) noexcept {
    if (size > 0) {
        std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(address)), data, size);
    }
}

// Writes the IOSB and returns the NTSTATUS zero-extended for x0.
std::uint64_t finish_iosb(std::uint64_t iosb_ptr, std::uint32_t status,
                          std::uint64_t information) noexcept {
    if (iosb_ptr != 0) {
        std::byte raw[16] = {};
        put_u32(raw, 0, status);
        put_u64(raw, 8, information);
        write_guest_bytes(iosb_ptr, raw, sizeof(raw));
    }
    return static_cast<std::uint64_t>(status);
}

// ---------------------------------------------------------------------------
// Small text / path helpers
// ---------------------------------------------------------------------------

char ascii_lower(char ch) noexcept {
    return (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch - 'A' + 'a') : ch;
}

char ascii_upper(char ch) noexcept {
    return (ch >= 'a' && ch <= 'z') ? static_cast<char>(ch - 'a' + 'A') : ch;
}

bool is_separator(char ch) noexcept { return ch == '\\' || ch == '/'; }

bool ascii_iequals(std::string_view left, std::string_view right) noexcept {
    if (left.size() != right.size()) {
        return false;
    }
    for (std::size_t i = 0; i < left.size(); ++i) {
        if (ascii_lower(left[i]) != ascii_lower(right[i])) {
            return false;
        }
    }
    return true;
}

std::string fold_ascii(std::string_view text) {
    std::string folded(text);
    for (char& ch : folded) {
        ch = ascii_lower(ch);
    }
    return folded;
}

struct AsciiCaseLess {
    bool operator()(const std::string& left, const std::string& right) const noexcept {
        const std::size_t count = std::min(left.size(), right.size());
        for (std::size_t i = 0; i < count; ++i) {
            const unsigned char a = static_cast<unsigned char>(ascii_lower(left[i]));
            const unsigned char b = static_cast<unsigned char>(ascii_lower(right[i]));
            if (a != b) {
                return a < b;
            }
        }
        return left.size() < right.size();
    }
};

bool ascii_less_fold(const std::string& left, const std::string& right) {
    if (AsciiCaseLess{}(left, right)) {
        return true;
    }
    if (AsciiCaseLess{}(right, left)) {
        return false;
    }
    return left < right;
}

// A single path component must be non-empty, at most 255 bytes and free of
// characters NT does not allow in a name (including ':' and control bytes).
bool valid_component(std::string_view component) noexcept {
    if (component.empty() || component.size() > 255) {
        return false;
    }
    for (const char ch : component) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (c < 0x20u || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' ||
            c == '|') {
            return false;
        }
    }
    return true;
}

bool components_valid(const std::vector<std::string>& components) noexcept {
    for (const std::string& component : components) {
        if (!valid_component(component)) {
            return false;
        }
    }
    return true;
}

// Splits a backend-relative path for the direct population helpers. Unlike
// normalize_nt_path this never resolves "." or "..": they are rejected.
std::uint32_t split_relative(std::string_view relative, std::vector<std::string>& components) {
    components.clear();
    std::size_t i = 0;
    while (i < relative.size()) {
        while (i < relative.size() && is_separator(relative[i])) {
            ++i;
        }
        const std::size_t start = i;
        while (i < relative.size() && !is_separator(relative[i])) {
            ++i;
        }
        if (i == start) {
            continue;
        }
        const std::string_view component = relative.substr(start, i - start);
        if (component == "." || component == ".." || !valid_component(component)) {
            return kStatusObjectNameInvalid;
        }
        components.emplace_back(component);
    }
    if (components.empty()) {
        return kStatusObjectNameInvalid;
    }
    return kStatusSuccess;
}

// True for paths that do not depend on a RootDirectory: anything starting with
// a separator (including the \??\ and \\?\ namespaces), or "X:...".
bool is_absolute_form(std::string_view text) noexcept {
    if (text.empty()) {
        return false;
    }
    if (is_separator(text.front())) {
        return true;
    }
    if (text.size() >= 2 && text[1] == ':' &&
        ((text[0] >= 'A' && text[0] <= 'Z') || (text[0] >= 'a' && text[0] <= 'z'))) {
        return true;
    }
    return false;
}

std::vector<std::string> split_canonical(std::string_view canonical) {
    std::vector<std::string> components;
    std::size_t i = 0;
    while (i < canonical.size()) {
        const std::size_t start = i;
        while (i < canonical.size() && canonical[i] != '/') {
            ++i;
        }
        if (i > start) {
            components.emplace_back(canonical.substr(start, i - start));
        }
        if (i < canonical.size()) {
            ++i;
        }
    }
    return components;
}

// Volume-relative NT name: "\dir\file"; the drive root is "\".
std::string volume_relative(std::string_view canonical) {
    std::string out = "\\";
    for (const char ch : canonical) {
        out.push_back(ch == '/' ? '\\' : ch);
    }
    return out;
}

// DOS wildcard match: '*' any run (including empty), '?' exactly one character,
// ASCII case-insensitive.
bool wildcard_match(std::string_view pattern, std::string_view name) noexcept {
    std::size_t p = 0;
    std::size_t n = 0;
    std::size_t star = std::string_view::npos;
    std::size_t retry = 0;
    while (n < name.size()) {
        if (p < pattern.size() && pattern[p] == '*') {
            star = p;
            ++p;
            retry = n;
        } else if (p < pattern.size() &&
                   (pattern[p] == '?' || ascii_lower(pattern[p]) == ascii_lower(name[n]))) {
            ++p;
            ++n;
        } else if (star != std::string_view::npos) {
            p = star + 1;
            ++retry;
            n = retry;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == '*') {
        ++p;
    }
    return p == pattern.size();
}

// ---------------------------------------------------------------------------
// UTF-8 <-> UTF-16LE
// ---------------------------------------------------------------------------

void append_utf8(std::string& out, std::uint32_t code_point) {
    if (code_point <= 0x7Fu) {
        out.push_back(static_cast<char>(code_point));
    } else if (code_point <= 0x7FFu) {
        out.push_back(static_cast<char>(0xC0u | (code_point >> 6)));
        out.push_back(static_cast<char>(0x80u | (code_point & 0x3Fu)));
    } else if (code_point <= 0xFFFFu) {
        out.push_back(static_cast<char>(0xE0u | (code_point >> 12)));
        out.push_back(static_cast<char>(0x80u | ((code_point >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (code_point & 0x3Fu)));
    } else {
        out.push_back(static_cast<char>(0xF0u | (code_point >> 18)));
        out.push_back(static_cast<char>(0x80u | ((code_point >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((code_point >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (code_point & 0x3Fu)));
    }
}

void push_utf16(std::vector<std::byte>& out, std::uint32_t code_point) {
    if (code_point <= 0xFFFFu) {
        put_u16(out, static_cast<std::uint16_t>(code_point));
        return;
    }
    const std::uint32_t value = code_point - 0x10000u;
    put_u16(out, static_cast<std::uint16_t>(0xD800u + (value >> 10)));
    put_u16(out, static_cast<std::uint16_t>(0xDC00u + (value & 0x3FFu)));
}

std::vector<std::byte> utf8_to_utf16le(std::string_view utf8) {
    std::vector<std::byte> out;
    out.reserve(utf8.size() * 2);
    std::size_t i = 0;
    while (i < utf8.size()) {
        const unsigned char lead = static_cast<unsigned char>(utf8[i]);
        std::uint32_t code_point = 0xFFFDu;
        std::size_t continuation = 0;
        if (lead < 0x80u) {
            code_point = lead;
        } else if ((lead & 0xE0u) == 0xC0u) {
            code_point = lead & 0x1Fu;
            continuation = 1;
        } else if ((lead & 0xF0u) == 0xE0u) {
            code_point = lead & 0x0Fu;
            continuation = 2;
        } else if ((lead & 0xF8u) == 0xF0u) {
            code_point = lead & 0x07u;
            continuation = 3;
        } else {
            ++i;
            push_utf16(out, 0xFFFDu);
            continue;
        }
        if (i + continuation >= utf8.size()) {
            ++i;
            push_utf16(out, 0xFFFDu);
            continue;
        }
        bool valid = true;
        for (std::size_t k = 1; k <= continuation; ++k) {
            const unsigned char next = static_cast<unsigned char>(utf8[i + k]);
            if ((next & 0xC0u) != 0x80u) {
                valid = false;
                break;
            }
            code_point = (code_point << 6) | (next & 0x3Fu);
        }
        if (!valid || code_point > 0x10FFFFu || (code_point >= 0xD800u && code_point <= 0xDFFFu) ||
            (continuation == 1 && code_point < 0x80u) || (continuation == 2 && code_point < 0x800u) ||
            (continuation == 3 && code_point < 0x10000u)) {
            ++i;
            push_utf16(out, 0xFFFDu);
            continue;
        }
        push_utf16(out, code_point);
        i += continuation + 1;
    }
    return out;
}

// ---------------------------------------------------------------------------
// Time / misc helpers
// ---------------------------------------------------------------------------

std::uint64_t now_filetime() noexcept {
    using namespace std::chrono;
    const auto since_epoch = system_clock::now().time_since_epoch();
    const auto ticks = duration_cast<nanoseconds>(since_epoch).count() / 100;
    constexpr std::int64_t kEpochDifference = 116444736000000000LL;  // 1601 -> 1970, 100 ns
    return static_cast<std::uint64_t>(ticks + kEpochDifference);
}

// Approximate conversion from a std::filesystem clock time point using the
// current offset between the filesystem clock and system_clock. Good enough for
// metadata returned to a guest that only cares about ordering / rough values.
std::uint64_t filetime_from_file_clock(fs::file_time_type time_point) noexcept {
    using namespace std::chrono;
    const auto sys_now = system_clock::now();
    const auto file_now = fs::file_time_type::clock::now();
    const auto sys_time = sys_now + duration_cast<system_clock::duration>(time_point - file_now);
    const auto ticks = duration_cast<nanoseconds>(sys_time.time_since_epoch()).count() / 100;
    constexpr std::int64_t kEpochDifference = 116444736000000000LL;
    return static_cast<std::uint64_t>(ticks + kEpochDifference);
}

std::uint64_t fnv1a(std::string_view text) noexcept {
    std::uint64_t hash = 1469598103934665603ull;
    for (const char ch : text) {
        hash ^= static_cast<unsigned char>(ch);
        hash *= 1099511628211ull;
    }
    return hash;
}

std::uint64_t align_up_u64(std::uint64_t value, std::uint64_t alignment) noexcept {
    return (value + alignment - 1) / alignment * alignment;
}

std::size_t align_up8(std::size_t value) noexcept { return (value + 7) & ~std::size_t{7}; }

// ---------------------------------------------------------------------------
// Access masks (GENERIC_* / MAXIMUM_ALLOWED mapping)
// ---------------------------------------------------------------------------

std::uint32_t map_access(std::uint32_t desired) noexcept {
    // Generic bits and MAXIMUM_ALLOWED are request flags, not granted access
    // bits: drop them before adding the specific rights they map to.
    std::uint32_t effective = desired & ~(kFileGenericRead | kFileGenericWrite |
                                          kFileGenericExecute | kFileGenericAll |
                                          kFileMaximumAllowed);
    if ((desired & kFileMaximumAllowed) != 0) {
        effective |= kFileAllAccess;
    }
    if ((desired & kFileGenericRead) != 0) {
        effective |= kFileGenericReadRights;
    }
    if ((desired & kFileGenericWrite) != 0) {
        effective |= kFileGenericWriteRights;
    }
    if ((desired & kFileGenericExecute) != 0) {
        effective |= kFileGenericExecuteRights;
    }
    if ((desired & kFileGenericAll) != 0) {
        effective |= kFileAllAccess;
    }
    return effective;
}

bool access_can_read(std::uint32_t access) noexcept { return (access & kFileReadData) != 0; }
bool access_can_write(std::uint32_t access) noexcept {
    return (access & (kFileWriteData | kFileAppendData)) != 0;
}

FileStat make_directory_stat(std::uint64_t index, std::uint64_t now) {
    FileStat stat;
    stat.is_directory = true;
    stat.attributes = kFileAttributeDirectory;
    stat.creation_time = now;
    stat.last_access_time = now;
    stat.last_write_time = now;
    stat.change_time = now;
    stat.index_number = index;
    return stat;
}

FileStat make_file_stat(std::uint64_t index, std::uint64_t now, std::uint32_t attributes) {
    FileStat stat;
    stat.is_directory = false;
    stat.attributes = attributes;
    stat.creation_time = now;
    stat.last_access_time = now;
    stat.last_write_time = now;
    stat.change_time = now;
    stat.index_number = index;
    return stat;
}

// ---------------------------------------------------------------------------
// Host filesystem helpers
// ---------------------------------------------------------------------------

std::uint32_t status_from_error(const std::error_code& ec) noexcept {
    if (!ec) {
        return kStatusSuccess;
    }
    if (ec == std::errc::permission_denied || ec == std::errc::operation_not_permitted) {
        return kStatusAccessDenied;
    }
    if (ec == std::errc::no_such_file_or_directory || ec == std::errc::not_a_directory ||
        ec == std::errc::too_many_symbolic_link_levels) {
        return kStatusObjectNameNotFound;
    }
    if (ec == std::errc::file_exists || ec == std::errc::directory_not_empty) {
        return kStatusObjectNameCollision;
    }
    if (ec == std::errc::filename_too_long || ec == std::errc::invalid_argument) {
        return kStatusObjectNameInvalid;
    }
    if (ec == std::errc::is_a_directory) {
        return kStatusFileIsADirectory;
    }
    if (ec == std::errc::not_enough_memory || ec == std::errc::no_buffer_space) {
        return kStatusNoMemory;
    }
    return kStatusIoDeviceError;
}

fs::path path_from_utf8(std::string_view text) {
    return fs::path(std::u8string(reinterpret_cast<const char8_t*>(text.data()), text.size()));
}

std::string to_utf8(const fs::path& path) {
    const std::u8string text = path.u8string();
    return std::string(reinterpret_cast<const char*>(text.data()), text.size());
}

// True when candidate's canonical path is canonical_root or lies below it.
bool path_within_root(const fs::path& canonical_root, const fs::path& candidate) {
    std::error_code ec;
    const fs::path canonical = fs::weakly_canonical(candidate, ec);
    if (ec) {
        return false;
    }
    const fs::path relative = canonical.lexically_relative(canonical_root);
    if (relative.empty() || relative == ".") {
        return true;
    }
    if (relative.is_absolute()) {
        return false;
    }
    const auto first = relative.begin();
    return first == relative.end() || *first != "..";
}

// Metadata of a host entry. Symbolic links are not followed.
std::uint32_t stat_host_path(const fs::path& path, FileStat& out) {
    std::error_code ec;
    const fs::file_status status = fs::symlink_status(path, ec);
    if (ec) {
        return status_from_error(ec);
    }
    if (status.type() == fs::file_type::not_found) {
        return kStatusObjectNameNotFound;
    }
    out = FileStat{};
    out.is_directory = fs::is_directory(status);
    if (out.is_directory) {
        out.attributes = kFileAttributeDirectory;
    } else {
        std::uintmax_t size = 0;
        if (fs::is_regular_file(status)) {
            size = fs::file_size(path, ec);
            if (ec) {
                size = 0;
            }
        }
        out.size = size;
        out.allocation_size = align_up_u64(size, kAllocationUnit);
        out.attributes = kFileAttributeArchive;
        if ((status.permissions() & fs::perms::owner_write) == fs::perms::none) {
            out.attributes |= kFileAttributeReadOnly;
        }
    }
    ec.clear();
    const fs::file_time_type modified = fs::last_write_time(path, ec);
    const std::uint64_t stamp = ec ? now_filetime() : filetime_from_file_clock(modified);
    out.creation_time = stamp;
    out.last_access_time = stamp;
    out.last_write_time = stamp;
    out.change_time = stamp;
    out.index_number = fnv1a(to_utf8(path));
    return kStatusSuccess;
}

// Reads an optional UNICODE_STRING passed as a pointer by the guest.
std::uint32_t read_unicode_string(std::uint64_t guest_address, std::string& out, bool& present) {
    out.clear();
    present = false;
    if (guest_address == 0) {
        return kStatusSuccess;
    }
    present = true;
    std::byte raw[16];
    std::memcpy(raw, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(guest_address)),
                sizeof(raw));
    const std::uint16_t length = get_u16(raw, 0);
    const std::uint16_t maximum_length = get_u16(raw, 2);
    const std::uint64_t buffer = get_u64(raw, 8);
    if (length > maximum_length || (length % 2) != 0 || length > 0x8000u) {
        return kStatusObjectNameInvalid;
    }
    if (length == 0) {
        return kStatusSuccess;
    }
    if (buffer == 0) {
        return kStatusAccessViolation;
    }
    std::string encoded(length, '\0');
    std::memcpy(encoded.data(), reinterpret_cast<const void*>(static_cast<std::uintptr_t>(buffer)),
                length);
    if (!utf16le_to_utf8(encoded, out)) {
        return kStatusObjectNameInvalid;
    }
    return kStatusSuccess;
}

}  // namespace

// ---------------------------------------------------------------------------
// FilePath
// ---------------------------------------------------------------------------

std::string FilePath::relative() const {
    std::string out;
    for (std::size_t i = 0; i < components.size(); ++i) {
        if (i > 0) {
            out.push_back('/');
        }
        out += components[i];
    }
    return out;
}

std::string FilePath::nt_path() const {
    std::string out = "\\??\\";
    out.push_back(drive);
    out += ":\\";
    for (std::size_t i = 0; i < components.size(); ++i) {
        if (i > 0) {
            out.push_back('\\');
        }
        out += components[i];
    }
    return out;
}

// ---------------------------------------------------------------------------
// Public parsing helpers
// ---------------------------------------------------------------------------

bool utf16le_to_utf8(std::string_view utf16le, std::string& out) noexcept {
    if ((utf16le.size() % 2) != 0) {
        return false;
    }
    try {
        out.clear();
        out.reserve(utf16le.size() / 2);
        auto unit_at = [&utf16le](std::size_t index) -> std::uint32_t {
            return static_cast<std::uint32_t>(static_cast<unsigned char>(utf16le[index])) |
                   (static_cast<std::uint32_t>(static_cast<unsigned char>(utf16le[index + 1])) << 8);
        };
        for (std::size_t i = 0; i + 1 < utf16le.size(); i += 2) {
            std::uint32_t code_point = unit_at(i);
            if (code_point >= 0xD800u && code_point <= 0xDBFFu) {
                if (i + 3 < utf16le.size()) {
                    const std::uint32_t low = unit_at(i + 2);
                    if (low >= 0xDC00u && low <= 0xDFFFu) {
                        code_point = 0x10000u + ((code_point - 0xD800u) << 10) + (low - 0xDC00u);
                        i += 2;
                    } else {
                        code_point = 0xFFFDu;
                    }
                } else {
                    code_point = 0xFFFDu;
                }
            } else if (code_point >= 0xDC00u && code_point <= 0xDFFFu) {
                code_point = 0xFFFDu;
            }
            append_utf8(out, code_point);
        }
    } catch (...) {
        // Allocation failure in a noexcept function: report as invalid input.
        return false;
    }
    return true;
}

std::uint32_t read_object_attributes(std::uint64_t guest_address, ObjectAttributes& out) noexcept {
    out = ObjectAttributes{};
    if (guest_address == 0) {
        return kStatusAccessViolation;
    }
    std::byte raw[48];
    std::memcpy(raw, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(guest_address)),
                sizeof(raw));
    out.length = get_u32(raw, 0);
    out.root_directory = get_u64(raw, 8);
    const std::uint64_t name_pointer = get_u64(raw, 16);
    out.attributes = get_u32(raw, 24);
    if (out.length != 48) {
        return kStatusInvalidParameter;
    }
    if (name_pointer == 0) {
        return kStatusAccessViolation;
    }
    std::byte encoded[16];
    std::memcpy(encoded, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(name_pointer)),
                sizeof(encoded));
    const std::uint16_t length = get_u16(encoded, 0);
    const std::uint16_t maximum_length = get_u16(encoded, 2);
    const std::uint64_t buffer = get_u64(encoded, 8);
    if (length > maximum_length) {
        return kStatusInvalidParameter;
    }
    if ((length % 2) != 0 || length > 0x8000u) {
        return kStatusObjectNameInvalid;
    }
    if (length == 0) {
        return kStatusSuccess;
    }
    if (buffer == 0) {
        return kStatusAccessViolation;
    }
    std::string utf16(length, '\0');
    std::memcpy(utf16.data(), reinterpret_cast<const void*>(static_cast<std::uintptr_t>(buffer)),
                length);
    try {
        if (!utf16le_to_utf8(utf16, out.object_name)) {
            return kStatusObjectNameInvalid;
        }
    } catch (...) {
        return kStatusNoMemory;
    }
    return kStatusSuccess;
}

std::uint32_t normalize_nt_path(std::string_view raw_path, const FilePath& base, FilePath& out) {
    out = FilePath{};
    if (raw_path.empty()) {
        return kStatusObjectNameInvalid;
    }
    for (const char ch : raw_path) {
        if (ch == '\0') {
            return kStatusObjectNameInvalid;
        }
    }

    char drive = ascii_upper(base.drive);
    std::vector<std::string> parts;

    auto try_drive = [](std::string_view text, char& parsed_drive, std::string_view& tail) -> bool {
        if (text.size() >= 2 && text[1] == ':' &&
            ((text[0] >= 'A' && text[0] <= 'Z') || (text[0] >= 'a' && text[0] <= 'z'))) {
            if (text.size() == 2 || is_separator(text[2])) {
                parsed_drive = ascii_upper(text[0]);
                tail = text.substr(2);
                return true;
            }
        }
        return false;
    };

    std::string_view rest = raw_path;
    bool namespaced = false;
    if (rest.substr(0, 4) == "\\??\\") {
        rest.remove_prefix(4);
        namespaced = true;
    } else if (rest.substr(0, 12) == "\\DosDevices\\") {
        rest.remove_prefix(12);
        namespaced = true;
    } else if (rest.substr(0, 4) == "\\\\?\\") {
        rest.remove_prefix(4);
        namespaced = true;
    }

    char parsed_drive = 0;
    std::string_view tail;
    if (namespaced) {
        if (rest.empty()) {
            return kStatusObjectNameInvalid;
        }
        if (!try_drive(rest, parsed_drive, tail)) {
            return kStatusObjectPathNotFound;  // UNC, volume GUID, device namespace, ...
        }
        drive = parsed_drive;
        rest = tail;
    } else if (try_drive(rest, parsed_drive, tail)) {
        drive = parsed_drive;
        rest = tail;
    } else if (is_separator(rest.front())) {
        // Rooted at the base drive; `parts` stays empty.
    } else {
        // Relative to the base directory.
        parts = base.components;
    }

    std::size_t i = 0;
    while (i < rest.size()) {
        while (i < rest.size() && is_separator(rest[i])) {
            ++i;
        }
        const std::size_t start = i;
        while (i < rest.size() && !is_separator(rest[i])) {
            ++i;
        }
        if (i == start) {
            continue;
        }
        const std::string_view component = rest.substr(start, i - start);
        if (component == ".") {
            continue;
        }
        if (component == "..") {
            if (parts.empty()) {
                return kStatusObjectPathInvalid;  // would escape the drive root
            }
            parts.pop_back();
            continue;
        }
        if (!valid_component(component)) {
            return kStatusObjectNameInvalid;
        }
        parts.emplace_back(component);
    }

    try {
        out.drive = drive;
        out.components = std::move(parts);
    } catch (...) {
        return kStatusNoMemory;
    }
    return kStatusSuccess;
}

// ---------------------------------------------------------------------------
// MemoryFileBackend
// ---------------------------------------------------------------------------

struct MemoryFileBackend::Impl {
    struct Node {
        std::string name;
        bool is_directory = false;
        std::vector<std::byte> data;
        FileStat stat;
        // Key = ASCII-lowercased name; Node::name keeps the original spelling.
        std::map<std::string, std::unique_ptr<Node>> children;
    };

    struct Handle final : BackendFile {
        explicit Handle(Node* node) noexcept : node_(node) {}

        bool is_directory() const noexcept override { return node_->is_directory; }

        std::uint32_t stat(FileStat& out) const override {
            out = node_->stat;
            out.is_directory = node_->is_directory;
            return kStatusSuccess;
        }

        std::uint32_t read(std::uint64_t offset, std::byte* buffer, std::size_t length,
                           std::size_t& bytes_read) override {
            bytes_read = 0;
            if (node_->is_directory) {
                return kStatusInvalidDeviceRequest;
            }
            if (offset >= node_->stat.size) {
                return kStatusSuccess;
            }
            const std::size_t available = static_cast<std::size_t>(node_->stat.size - offset);
            const std::size_t count = std::min(length, available);
            if (count > 0) {
                std::memcpy(buffer, node_->data.data() + static_cast<std::size_t>(offset), count);
            }
            bytes_read = count;
            node_->stat.last_access_time = now_filetime();
            return kStatusSuccess;
        }

        std::uint32_t write(std::uint64_t offset, const std::byte* buffer, std::size_t length,
                            std::size_t& bytes_written) override {
            bytes_written = 0;
            if (node_->is_directory) {
                return kStatusInvalidDeviceRequest;
            }
            if (length > kMaxMemoryFileSize || offset > kMaxMemoryFileSize - length) {
                return kStatusNoMemory;
            }
            const std::uint64_t end = offset + length;
            try {
                if (end > node_->data.size()) {
                    node_->data.resize(static_cast<std::size_t>(end), std::byte{0});
                }
            } catch (const std::bad_alloc&) {
                return kStatusNoMemory;
            }
            if (length > 0 && buffer != nullptr) {
                std::memcpy(node_->data.data() + static_cast<std::size_t>(offset), buffer, length);
            }
            node_->stat.size = node_->data.size();
            node_->stat.allocation_size = align_up_u64(node_->stat.size, kAllocationUnit);
            const std::uint64_t now = now_filetime();
            node_->stat.last_write_time = now;
            node_->stat.change_time = now;
            bytes_written = length;
            return kStatusSuccess;
        }

        std::uint32_t list_directory(std::vector<DirectoryEntry>& entries) const override {
            entries.clear();
            if (!node_->is_directory) {
                return kStatusNotADirectory;
            }
            entries.push_back(DirectoryEntry{".", node_->stat});
            DirectoryEntry parent;
            parent.name = "..";
            parent.stat.is_directory = true;
            parent.stat.attributes = kFileAttributeDirectory;
            entries.push_back(std::move(parent));
            for (const auto& child : node_->children) {
                entries.push_back(DirectoryEntry{child.second->name, child.second->stat});
            }
            return kStatusSuccess;
        }

        Node* node_;
    };

    char drive = 'C';
    Node root;
    std::uint64_t next_index = 1;

    static Node* find_child(Node& parent, std::string_view name) {
        const auto it = parent.children.find(fold_ascii(name));
        return it == parent.children.end() ? nullptr : it->second.get();
    }
};

MemoryFileBackend::MemoryFileBackend(char drive_letter) : impl_(std::make_unique<Impl>()) {
    impl_->drive = ascii_upper(drive_letter);
    impl_->root.is_directory = true;
    impl_->root.stat = make_directory_stat(impl_->next_index++, now_filetime());
}

MemoryFileBackend::~MemoryFileBackend() = default;

char MemoryFileBackend::drive_letter() const noexcept { return impl_->drive; }

std::uint32_t MemoryFileBackend::resolve(const FilePath& path, ResolvedPath& out) const {
    out = ResolvedPath{};
    if (path.drive != impl_->drive) {
        return kStatusObjectPathNotFound;
    }
    if (!components_valid(path.components)) {
        return kStatusObjectNameInvalid;
    }
    const Impl::Node* node = &impl_->root;
    std::string canonical;
    for (std::size_t i = 0; i < path.components.size(); ++i) {
        if (!node->is_directory) {
            return kStatusObjectPathNotFound;
        }
        const auto it = node->children.find(fold_ascii(path.components[i]));
        if (it == node->children.end()) {
            if (i + 1 == path.components.size()) {
                out.exists = false;
                out.canonical =
                    canonical.empty() ? path.components[i] : canonical + "/" + path.components[i];
                return kStatusSuccess;
            }
            return kStatusObjectPathNotFound;
        }
        canonical = canonical.empty() ? it->second->name : canonical + "/" + it->second->name;
        node = it->second.get();
    }
    out.exists = true;
    out.is_directory = node->is_directory;
    out.canonical = canonical;
    out.stat = node->stat;
    out.stat.is_directory = node->is_directory;
    return kStatusSuccess;
}

std::uint32_t MemoryFileBackend::open(const FilePath& path, const OpenFileRequest& request,
                                      std::unique_ptr<BackendFile>& file, OpenOutcome& outcome) {
    outcome = OpenOutcome{};
    file.reset();
    if (path.drive != impl_->drive) {
        return kStatusObjectPathNotFound;
    }
    if (!components_valid(path.components)) {
        return kStatusObjectNameInvalid;
    }

    Impl::Node* node = &impl_->root;
    Impl::Node* parent = nullptr;
    Impl::Node* existing = nullptr;
    std::string canonical;
    std::string parent_canonical;
    const std::size_t count = path.components.size();
    for (std::size_t i = 0; i < count; ++i) {
        if (!node->is_directory) {
            return kStatusObjectPathNotFound;
        }
        parent = node;
        parent_canonical = canonical;
        const auto it = node->children.find(fold_ascii(path.components[i]));
        if (it == node->children.end()) {
            if (i + 1 == count) {
                existing = nullptr;
                break;
            }
            return kStatusObjectPathNotFound;
        }
        canonical = canonical.empty() ? it->second->name : canonical + "/" + it->second->name;
        if (i + 1 == count) {
            existing = it->second.get();
        }
        node = it->second.get();
    }

    Impl::Node* target = (count == 0) ? &impl_->root : existing;
    const FileDisposition disposition = request.disposition;

    if (target != nullptr) {
        if (target->is_directory) {
            if (!request.directory && !request.backup_intent) {
                return kStatusFileIsADirectory;
            }
            if (disposition == FileDisposition::Create) {
                return kStatusObjectNameCollision;
            }
            if (disposition == FileDisposition::Overwrite ||
                disposition == FileDisposition::OverwriteIf ||
                disposition == FileDisposition::Supersede) {
                return kStatusFileIsADirectory;
            }
            outcome.result = OpenResult::Opened;
        } else {
            if (request.directory) {
                return kStatusNotADirectory;
            }
            switch (disposition) {
                case FileDisposition::Create:
                    return kStatusObjectNameCollision;
                case FileDisposition::Open:
                case FileDisposition::OpenIf:
                    outcome.result = OpenResult::Opened;
                    break;
                case FileDisposition::Overwrite:
                case FileDisposition::OverwriteIf:
                    outcome.result = OpenResult::Overwritten;
                    break;
                case FileDisposition::Supersede:
                    outcome.result = OpenResult::Superseded;
                    break;
            }
            if (outcome.result != OpenResult::Opened) {
                target->data.clear();
                target->stat.size = 0;
                target->stat.allocation_size = 0;
                const std::uint64_t now = now_filetime();
                target->stat.last_write_time = now;
                target->stat.change_time = now;
            }
        }
        outcome.is_directory = target->is_directory;
        outcome.canonical = canonical;
        outcome.stat = target->stat;
        outcome.stat.is_directory = target->is_directory;
        file = std::make_unique<Impl::Handle>(target);
        return kStatusSuccess;
    }

    // Target is missing.
    if (disposition == FileDisposition::Open || disposition == FileDisposition::Overwrite) {
        return kStatusObjectNameNotFound;
    }
    if (parent == nullptr || !parent->is_directory) {
        return kStatusObjectPathNotFound;
    }
    const std::string& leaf = path.components.back();
    const std::uint64_t now = now_filetime();
    auto child = std::make_unique<Impl::Node>();
    child->name = leaf;
    child->is_directory = request.directory;
    if (request.directory) {
        child->stat = make_directory_stat(impl_->next_index++, now);
    } else {
        std::uint32_t attributes = request.attributes & ~kFileAttributeDirectory;
        if (attributes == 0) {
            attributes = kFileAttributeArchive;
        }
        child->stat = make_file_stat(impl_->next_index++, now, attributes);
    }
    Impl::Node* raw = child.get();
    parent->children.emplace(fold_ascii(leaf), std::move(child));
    outcome.result = OpenResult::Created;
    outcome.is_directory = raw->is_directory;
    outcome.canonical = parent_canonical.empty() ? leaf : parent_canonical + "/" + leaf;
    outcome.stat = raw->stat;
    file = std::make_unique<Impl::Handle>(raw);
    return kStatusSuccess;
}

std::uint32_t MemoryFileBackend::add_directory(std::string_view relative_path) {
    std::vector<std::string> components;
    std::uint32_t status = split_relative(relative_path, components);
    if (status != kStatusSuccess) {
        return status;
    }
    Impl::Node* node = &impl_->root;
    const std::uint64_t now = now_filetime();
    for (const std::string& component : components) {
        if (!node->is_directory) {
            return kStatusObjectNameCollision;
        }
        const std::string key = fold_ascii(component);
        const auto it = node->children.find(key);
        if (it != node->children.end()) {
            if (!it->second->is_directory) {
                return kStatusObjectNameCollision;
            }
            node = it->second.get();
            continue;
        }
        auto child = std::make_unique<Impl::Node>();
        child->name = component;
        child->is_directory = true;
        child->stat = make_directory_stat(impl_->next_index++, now);
        Impl::Node* raw = child.get();
        node->children.emplace(key, std::move(child));
        node = raw;
    }
    return kStatusSuccess;
}

std::uint32_t MemoryFileBackend::add_file(std::string_view relative_path, std::string_view content,
                                          std::uint32_t attributes) {
    std::vector<std::string> components;
    std::uint32_t status = split_relative(relative_path, components);
    if (status != kStatusSuccess) {
        return status;
    }
    Impl::Node* node = &impl_->root;
    const std::uint64_t now = now_filetime();
    for (std::size_t i = 0; i + 1 < components.size(); ++i) {
        if (!node->is_directory) {
            return kStatusObjectNameCollision;
        }
        const std::string key = fold_ascii(components[i]);
        const auto it = node->children.find(key);
        if (it == node->children.end()) {
            auto child = std::make_unique<Impl::Node>();
            child->name = components[i];
            child->is_directory = true;
            child->stat = make_directory_stat(impl_->next_index++, now);
            Impl::Node* raw = child.get();
            node->children.emplace(key, std::move(child));
            node = raw;
            continue;
        }
        if (!it->second->is_directory) {
            return kStatusObjectNameCollision;
        }
        node = it->second.get();
    }
    if (!node->is_directory) {
        return kStatusObjectNameCollision;
    }
    const std::string& leaf = components.back();
    const std::string key = fold_ascii(leaf);
    auto it = node->children.find(key);
    if (it != node->children.end()) {
        if (it->second->is_directory) {
            return kStatusObjectNameCollision;
        }
        Impl::Node& target = *it->second;
        target.data.resize(content.size());
        if (!content.empty()) {
            std::memcpy(target.data.data(), content.data(), content.size());
        }
        target.stat.size = content.size();
        target.stat.allocation_size = align_up_u64(target.stat.size, kAllocationUnit);
        std::uint32_t attrs = attributes & ~kFileAttributeDirectory;
        if (attrs == 0) {
            attrs = kFileAttributeArchive;
        }
        target.stat.attributes = attrs;
        target.stat.last_access_time = now;
        target.stat.last_write_time = now;
        target.stat.change_time = now;
        return kStatusSuccess;
    }
    auto child = std::make_unique<Impl::Node>();
    child->name = leaf;
    child->is_directory = false;
    std::uint32_t attrs = attributes & ~kFileAttributeDirectory;
    if (attrs == 0) {
        attrs = kFileAttributeArchive;
    }
    child->stat = make_file_stat(impl_->next_index++, now, attrs);
    child->stat.size = content.size();
    child->stat.allocation_size = align_up_u64(child->stat.size, kAllocationUnit);
    child->data.resize(content.size());
    if (!content.empty()) {
        std::memcpy(child->data.data(), content.data(), content.size());
    }
    node->children.emplace(key, std::move(child));
    return kStatusSuccess;
}

bool MemoryFileBackend::contains(std::string_view relative_path) const {
    std::vector<std::string> components;
    if (split_relative(relative_path, components) != kStatusSuccess) {
        return false;
    }
    Impl::Node* node = &impl_->root;
    for (const std::string& component : components) {
        if (!node->is_directory) {
            return false;
        }
        Impl::Node* child = Impl::find_child(*node, component);
        if (child == nullptr) {
            return false;
        }
        node = child;
    }
    return true;
}

std::uint32_t MemoryFileBackend::read_file(std::string_view relative_path, std::string& out) const {
    out.clear();
    std::vector<std::string> components;
    std::uint32_t status = split_relative(relative_path, components);
    if (status != kStatusSuccess) {
        return status;
    }
    Impl::Node* node = &impl_->root;
    for (const std::string& component : components) {
        if (!node->is_directory) {
            return kStatusObjectNameNotFound;
        }
        Impl::Node* child = Impl::find_child(*node, component);
        if (child == nullptr) {
            return kStatusObjectNameNotFound;
        }
        node = child;
    }
    if (node->is_directory) {
        return kStatusFileIsADirectory;
    }
    out.assign(reinterpret_cast<const char*>(node->data.data()), node->data.size());
    return kStatusSuccess;
}

// ---------------------------------------------------------------------------
// HostDirectoryBackend
// ---------------------------------------------------------------------------

struct HostDirectoryBackend::Impl {
    struct Resolution {
        bool exists = false;
        bool is_directory = false;
        fs::path host_path;
        fs::path parent_host;
        std::string parent_canonical;
        std::string leaf;
        std::string canonical;
        FileStat stat;
    };

    struct Handle final : BackendFile {
        explicit Handle(fs::path path) : path_(std::move(path)) {}

        bool is_directory() const noexcept override {
            std::error_code ec;
            return fs::is_directory(fs::symlink_status(path_, ec)) && !ec;
        }

        std::uint32_t stat(FileStat& out) const override { return stat_host_path(path_, out); }

        std::uint32_t read(std::uint64_t offset, std::byte* buffer, std::size_t length,
                           std::size_t& bytes_read) override {
            bytes_read = 0;
            std::ifstream input(path_, std::ios::binary);
            if (!input) {
                return kStatusAccessDenied;
            }
            input.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
            if (!input) {
                return kStatusIoDeviceError;
            }
            std::size_t total = 0;
            while (total < length) {
                const std::size_t chunk = std::min<std::size_t>(length - total, 1u << 20);
                input.read(reinterpret_cast<char*>(buffer + total),
                           static_cast<std::streamsize>(chunk));
                const std::streamsize got = input.gcount();
                if (got <= 0) {
                    break;
                }
                total += static_cast<std::size_t>(got);
            }
            if (input.bad()) {
                return kStatusIoDeviceError;
            }
            bytes_read = total;
            return kStatusSuccess;
        }

        std::uint32_t write(std::uint64_t offset, const std::byte* buffer, std::size_t length,
                            std::size_t& bytes_written) override {
            bytes_written = 0;
            std::error_code ec;
            const std::uintmax_t current_size = fs::file_size(path_, ec);
            if (ec) {
                return status_from_error(ec);
            }
            std::fstream stream(path_, std::ios::in | std::ios::out | std::ios::binary);
            if (!stream) {
                return kStatusAccessDenied;
            }
            if (offset > current_size) {
                // Zero-fill the gap explicitly; Windows does not promise zeroed
                // bytes for a seek past EOF followed by a write.
                std::vector<std::byte> zeros(64 * 1024, std::byte{0});
                stream.seekp(static_cast<std::streamoff>(current_size), std::ios::beg);
                std::uint64_t remaining = offset - current_size;
                while (remaining > 0) {
                    const std::size_t chunk = static_cast<std::size_t>(
                        std::min<std::uint64_t>(remaining, zeros.size()));
                    stream.write(reinterpret_cast<const char*>(zeros.data()),
                                 static_cast<std::streamsize>(chunk));
                    if (!stream) {
                        return kStatusIoDeviceError;
                    }
                    remaining -= chunk;
                }
            } else {
                stream.seekp(static_cast<std::streamoff>(offset), std::ios::beg);
            }
            if (!stream) {
                return kStatusIoDeviceError;
            }
            if (length > 0) {
                stream.write(reinterpret_cast<const char*>(buffer),
                             static_cast<std::streamsize>(length));
                if (!stream) {
                    return kStatusIoDeviceError;
                }
            }
            stream.flush();
            if (!stream) {
                return kStatusIoDeviceError;
            }
            bytes_written = length;
            return kStatusSuccess;
        }

        std::uint32_t list_directory(std::vector<DirectoryEntry>& entries) const override {
            entries.clear();
            std::error_code ec;
            const fs::file_status status = fs::symlink_status(path_, ec);
            if (ec) {
                return status_from_error(ec);
            }
            if (!fs::is_directory(status)) {
                return kStatusNotADirectory;
            }
            FileStat self;
            std::uint32_t result = stat_host_path(path_, self);
            if (result != kStatusSuccess) {
                return result;
            }
            entries.push_back(DirectoryEntry{".", self});
            DirectoryEntry parent;
            parent.name = "..";
            parent.stat.is_directory = true;
            parent.stat.attributes = kFileAttributeDirectory;
            entries.push_back(std::move(parent));

            std::vector<DirectoryEntry> children;
            std::error_code iter_ec;
            fs::directory_iterator it(path_, fs::directory_options::skip_permission_denied,
                                      iter_ec);
            if (iter_ec) {
                return status_from_error(iter_ec);
            }
            const fs::directory_iterator end;
            for (; it != end; it.increment(iter_ec)) {
                if (iter_ec) {
                    return status_from_error(iter_ec);
                }
                DirectoryEntry entry;
                entry.name = to_utf8(it->path().filename());
                std::error_code entry_ec;
                const fs::file_status entry_status = fs::symlink_status(it->path(), entry_ec);
                if (entry_ec) {
                    continue;
                }
                if (fs::is_symlink(entry_status)) {
                    // Never follow links, not even for metadata.
                    entry.stat.is_directory = false;
                    entry.stat.attributes = kFileAttributeArchive;
                    entry.stat.index_number = fnv1a(entry.name);
                } else if (stat_host_path(it->path(), entry.stat) != kStatusSuccess) {
                    continue;
                }
                children.push_back(std::move(entry));
            }
            std::sort(children.begin(), children.end(),
                      [](const DirectoryEntry& left, const DirectoryEntry& right) {
                          return ascii_less_fold(left.name, right.name);
                      });
            entries.insert(entries.end(), std::make_move_iterator(children.begin()),
                           std::make_move_iterator(children.end()));
            return kStatusSuccess;
        }

        fs::path path_;
    };

    fs::path root;
    fs::path canonical_root;
    char drive = 'C';
    bool valid = false;

    static std::uint32_t resolve_path(const fs::path& root_path,
                                      const fs::path& canonical_root_path,
                                      const std::vector<std::string>& components,
                                      Resolution& out);
};

std::uint32_t HostDirectoryBackend::Impl::resolve_path(
    const fs::path& root_path, const fs::path& canonical_root_path,
    const std::vector<std::string>& components, Resolution& out) {
    out = Resolution{};
    if (components.empty()) {
        FileStat root_stat;
        const std::uint32_t status = stat_host_path(root_path, root_stat);
        if (status != kStatusSuccess) {
            return status;
        }
        if (!root_stat.is_directory) {
            return kStatusObjectPathNotFound;
        }
        out.exists = true;
        out.is_directory = true;
        out.host_path = root_path;
        out.parent_host = root_path;
        out.stat = root_stat;
        return kStatusSuccess;
    }

    fs::path current = root_path;
    std::string canonical;
    for (std::size_t i = 0; i < components.size(); ++i) {
        const std::string& wanted = components[i];
        if (!valid_component(wanted)) {
            return kStatusObjectNameInvalid;
        }
        std::error_code ec;
        const fs::file_status current_status = fs::symlink_status(current, ec);
        if (ec || !fs::is_directory(current_status)) {
            return kStatusObjectPathNotFound;
        }

        // Case-insensitive lookup: exact spelling wins, otherwise the
        // case-folded smallest name (deterministic even on case-sensitive
        // hosts with two names differing only in case).
        std::string match;
        bool found = false;
        std::error_code iter_ec;
        fs::directory_iterator it(current, fs::directory_options::none, iter_ec);
        if (iter_ec) {
            return status_from_error(iter_ec);
        }
        const fs::directory_iterator end;
        for (; it != end; it.increment(iter_ec)) {
            if (iter_ec) {
                return status_from_error(iter_ec);
            }
            const std::string name = to_utf8(it->path().filename());
            if (!ascii_iequals(name, wanted)) {
                continue;
            }
            if (name == wanted) {
                match = name;
                found = true;
                break;
            }
            if (!found || ascii_less_fold(name, match)) {
                match = name;
                found = true;
            }
        }
        if (iter_ec) {
            return status_from_error(iter_ec);
        }

        if (!found) {
            if (i + 1 == components.size()) {
                out.exists = false;
                out.parent_host = current;
                out.parent_canonical = canonical;
                out.leaf = wanted;
                out.canonical = canonical.empty() ? wanted : canonical + "/" + wanted;
                out.host_path = current / path_from_utf8(wanted);
                return kStatusSuccess;
            }
            return kStatusObjectPathNotFound;
        }

        const fs::path child = current / path_from_utf8(match);
        ec.clear();
        const fs::file_status child_status = fs::symlink_status(child, ec);
        if (ec) {
            return status_from_error(ec);
        }
        if (fs::is_symlink(child_status) || !path_within_root(canonical_root_path, child)) {
            return kStatusAccessDenied;
        }
        const std::string before = canonical;
        canonical = canonical.empty() ? match : canonical + "/" + match;
        if (i + 1 == components.size()) {
            FileStat child_stat;
            const std::uint32_t status = stat_host_path(child, child_stat);
            if (status != kStatusSuccess) {
                return status;
            }
            out.exists = true;
            out.is_directory = child_stat.is_directory;
            out.host_path = child;
            out.parent_host = current;
            out.parent_canonical = before;
            out.leaf = match;
            out.canonical = canonical;
            out.stat = child_stat;
            return kStatusSuccess;
        }
        current = child;
    }
    return kStatusObjectPathNotFound;
}

HostDirectoryBackend::HostDirectoryBackend(const std::filesystem::path& host_root, char drive_letter)
    : impl_(std::make_unique<Impl>()) {
    impl_->drive = ascii_upper(drive_letter);
    impl_->root = host_root;
    std::error_code ec;
    fs::create_directories(host_root, ec);
    ec.clear();
    const fs::file_status status = fs::status(host_root, ec);
    impl_->valid = !ec && fs::is_directory(status);
    if (impl_->valid) {
        std::error_code canon_ec;
        const fs::path canonical = fs::weakly_canonical(host_root, canon_ec);
        impl_->canonical_root = canon_ec ? fs::absolute(host_root, canon_ec) : canonical;
    }
}

HostDirectoryBackend::~HostDirectoryBackend() = default;

char HostDirectoryBackend::drive_letter() const noexcept { return impl_->drive; }

const std::filesystem::path& HostDirectoryBackend::host_root() const noexcept {
    return impl_->root;
}

bool HostDirectoryBackend::valid() const noexcept { return impl_->valid; }

std::uint32_t HostDirectoryBackend::resolve(const FilePath& path, ResolvedPath& out) const {
    out = ResolvedPath{};
    if (!impl_->valid || path.drive != impl_->drive) {
        return kStatusObjectPathNotFound;
    }
    if (!components_valid(path.components)) {
        return kStatusObjectNameInvalid;
    }
    Impl::Resolution resolution;
    const std::uint32_t status =
        Impl::resolve_path(impl_->root, impl_->canonical_root, path.components, resolution);
    if (status != kStatusSuccess) {
        return status;
    }
    out.exists = resolution.exists;
    out.is_directory = resolution.is_directory;
    out.canonical = resolution.canonical;
    out.stat = resolution.stat;
    return kStatusSuccess;
}

std::uint32_t HostDirectoryBackend::open(const FilePath& path, const OpenFileRequest& request,
                                         std::unique_ptr<BackendFile>& file, OpenOutcome& outcome) {
    outcome = OpenOutcome{};
    file.reset();
    if (!impl_->valid || path.drive != impl_->drive) {
        return kStatusObjectPathNotFound;
    }
    if (!components_valid(path.components)) {
        return kStatusObjectNameInvalid;
    }
    Impl::Resolution resolution;
    std::uint32_t status =
        Impl::resolve_path(impl_->root, impl_->canonical_root, path.components, resolution);
    if (status != kStatusSuccess) {
        return status;
    }

    const FileDisposition disposition = request.disposition;
    if (resolution.exists) {
        if (resolution.is_directory) {
            if (!request.directory && !request.backup_intent) {
                return kStatusFileIsADirectory;
            }
            if (disposition == FileDisposition::Create) {
                return kStatusObjectNameCollision;
            }
            if (disposition == FileDisposition::Overwrite ||
                disposition == FileDisposition::OverwriteIf ||
                disposition == FileDisposition::Supersede) {
                return kStatusFileIsADirectory;
            }
            outcome.result = OpenResult::Opened;
        } else {
            if (request.directory) {
                return kStatusNotADirectory;
            }
            switch (disposition) {
                case FileDisposition::Create:
                    return kStatusObjectNameCollision;
                case FileDisposition::Open:
                case FileDisposition::OpenIf:
                    outcome.result = OpenResult::Opened;
                    break;
                case FileDisposition::Overwrite:
                case FileDisposition::OverwriteIf:
                    outcome.result = OpenResult::Overwritten;
                    break;
                case FileDisposition::Supersede:
                    outcome.result = OpenResult::Superseded;
                    break;
            }
            if (outcome.result != OpenResult::Opened) {
                std::error_code ec;
                fs::resize_file(resolution.host_path, 0, ec);
                if (ec) {
                    return status_from_error(ec);
                }
            }
        }
        FileStat fresh;
        status = stat_host_path(resolution.host_path, fresh);
        if (status != kStatusSuccess) {
            return status;
        }
        outcome.is_directory = resolution.is_directory;
        outcome.canonical = resolution.canonical;
        outcome.stat = fresh;
        file = std::make_unique<Impl::Handle>(resolution.host_path);
        return kStatusSuccess;
    }

    // Target is missing.
    if (disposition == FileDisposition::Open || disposition == FileDisposition::Overwrite) {
        return kStatusObjectNameNotFound;
    }
    if (resolution.parent_host.empty() || !fs::is_directory(resolution.parent_host)) {
        return kStatusObjectPathNotFound;
    }
    if (request.directory) {
        std::error_code ec;
        fs::create_directory(resolution.host_path, ec);
        if (ec) {
            return status_from_error(ec);
        }
    } else {
        std::ofstream output(resolution.host_path, std::ios::binary | std::ios::trunc);
        if (!output) {
            return kStatusAccessDenied;
        }
        output.close();
        if (!output) {
            return kStatusIoDeviceError;
        }
    }
    FileStat fresh;
    status = stat_host_path(resolution.host_path, fresh);
    if (status != kStatusSuccess) {
        return status;
    }
    outcome.result = OpenResult::Created;
    outcome.is_directory = fresh.is_directory;
    outcome.canonical = resolution.canonical;
    outcome.stat = fresh;
    file = std::make_unique<Impl::Handle>(resolution.host_path);
    return kStatusSuccess;
}

// ---------------------------------------------------------------------------
// NtFileServices
// ---------------------------------------------------------------------------

struct NtFileServices::Impl {
    struct OpenFile {
        std::unique_ptr<BackendFile> file;
        char drive = 'C';
        std::string canonical;  // backend-relative, original case
        std::string nt_name;    // volume-relative: "\dir\file" or "\"
        bool is_directory = false;
        std::uint32_t access = 0;  // effective (mapped) access mask
        std::uint32_t share = 0;
        std::uint32_t create_options = 0;
        std::uint32_t create_disposition = 0;
        std::uint32_t file_attributes = 0;
        bool synchronous = false;
        std::uint64_t position = 0;
        // Directory query state.
        bool dir_started = false;
        std::vector<DirectoryEntry> dir_snapshot;
        std::size_t dir_cursor = 0;
        std::string dir_pattern = "*";
    };

    char default_drive = 0;
    std::uint64_t next_handle = 0x100;
    std::unordered_map<char, std::unique_ptr<FileBackend>> backends;
    std::unordered_map<std::uint64_t, std::unique_ptr<OpenFile>> handles;
    ExtendedArgumentReader reader = nullptr;
    void* reader_context = nullptr;

    std::uint64_t ext(std::uint64_t index, std::uint64_t fallback) const noexcept {
        if (reader == nullptr) {
            return fallback;
        }
        std::uint64_t value = fallback;
        if (!reader(reader_context, index, value)) {
            return fallback;
        }
        return value;
    }

    std::uint64_t open_common(SyscallCall& call, bool creating) noexcept;
};

std::uint64_t NtFileServices::Impl::open_common(SyscallCall& call, bool creating) noexcept {
    const std::uint64_t handle_out = call.arguments[0];
    const std::uint32_t desired_access = static_cast<std::uint32_t>(call.arguments[1]);
    const std::uint64_t attributes_ptr = call.arguments[2];
    const std::uint64_t iosb_ptr = call.arguments[3];

    // The IOSB pointer is validated first; once it is known non-NULL every
    // path writes {Status, Information} to it.
    if (iosb_ptr == 0) {
        return kStatusAccessViolation;
    }
    if (handle_out == 0 || attributes_ptr == 0) {
        return finish_iosb(iosb_ptr, kStatusAccessViolation, 0);
    }
    ObjectAttributes attributes;
    std::uint32_t status = read_object_attributes(attributes_ptr, attributes);
    if (status != kStatusSuccess) {
        return finish_iosb(iosb_ptr, status, 0);
    }
    if (std::getenv("WN_DBG_FILE") != nullptr) {
        std::fprintf(stderr, "[DBGFILE] %s access=0x%x name='%s' root=0x%llx\n",
                     creating ? "NtCreateFile" : "NtOpenFile", desired_access,
                     attributes.object_name.c_str(),
                     static_cast<unsigned long long>(attributes.root_directory));
    }

    std::uint32_t file_attributes = 0;
    std::uint32_t share_access = 0;
    std::uint32_t create_options = 0;
    std::uint32_t disposition = kFileOpen;
    if (creating) {
        file_attributes = static_cast<std::uint32_t>(call.arguments[5]);
        share_access = static_cast<std::uint32_t>(call.arguments[6]);
        disposition = static_cast<std::uint32_t>(call.arguments[7]);
        create_options = static_cast<std::uint32_t>(ext(8, 0));
        const std::uint64_t ea_buffer = ext(9, 0);
        const std::uint64_t ea_length = ext(10, 0);
        if (ea_buffer != 0 || ea_length != 0) {
            // Extended attributes are not implemented; refuse instead of
            // silently ignoring the request.
            return finish_iosb(iosb_ptr, kStatusNotSupported, 0);
        }
        if (disposition > kFileOverwriteIf) {
            return finish_iosb(iosb_ptr, kStatusInvalidParameter, 0);
        }
    } else {
        share_access = static_cast<std::uint32_t>(call.arguments[4]);
        create_options = static_cast<std::uint32_t>(call.arguments[5]);
        disposition = kFileOpen;
    }

    if ((create_options & kFileDeleteOnClose) != 0) {
        return finish_iosb(iosb_ptr, kStatusNotSupported, 0);
    }
    const bool directory_flag = (create_options & kFileDirectoryFile) != 0;
    const bool non_directory_flag = (create_options & kFileNonDirectoryFile) != 0;
    const bool attribute_directory =
        creating && ((file_attributes & kFileAttributeDirectory) != 0);
    if ((directory_flag && non_directory_flag) ||
        (attribute_directory && non_directory_flag)) {
        return finish_iosb(iosb_ptr, kStatusInvalidParameter, 0);
    }
    const bool want_directory = directory_flag || attribute_directory;
    const bool backup_intent = (create_options & kFileOpenForBackupIntent) != 0;
    const bool synchronous = (create_options & kFileSynchronousIo) != 0;

    // Base directory for relative names.
    FilePath base;
    const bool absolute = is_absolute_form(attributes.object_name);
    if (!absolute && attributes.root_directory != 0) {
        const auto root_it = handles.find(attributes.root_directory);
        if (root_it == handles.end()) {
            return finish_iosb(iosb_ptr, kStatusInvalidHandle, 0);
        }
        if (!root_it->second->is_directory) {
            return finish_iosb(iosb_ptr, kStatusObjectTypeMismatch, 0);
        }
        base.drive = root_it->second->drive;
        base.components = split_canonical(root_it->second->canonical);
    } else {
        base.drive = default_drive != 0 ? default_drive : 'C';
    }

    FilePath path;
    status = normalize_nt_path(attributes.object_name, base, path);
    if (status != kStatusSuccess) {
        return finish_iosb(iosb_ptr, status, 0);
    }

    const auto backend_it = backends.find(path.drive);
    if (backend_it == backends.end() || !backend_it->second) {
        return finish_iosb(iosb_ptr, kStatusObjectPathNotFound, 0);
    }
    FileBackend& backend = *backend_it->second;
    ResolvedPath resolved;
    status = backend.resolve(path, resolved);
    if (status != kStatusSuccess) {
        if (std::getenv("WN_DBG_FILE") != nullptr) {
            std::fprintf(stderr, "[DBGFILE] resolve failed status=0x%x\n",
                         static_cast<unsigned>(status));
        }
        return finish_iosb(iosb_ptr, status, 0);
    }

    // Share-access check against open handles for the same drive + name.
    const std::uint32_t effective_access = map_access(desired_access);
    const bool new_read = access_can_read(effective_access);
    const bool new_write = access_can_write(effective_access);
    for (const auto& entry : handles) {
        const OpenFile& open = *entry.second;
        if (open.drive != path.drive || !ascii_iequals(open.canonical, resolved.canonical)) {
            continue;
        }
        const bool old_read = access_can_read(open.access);
        const bool old_write = access_can_write(open.access);
        if (old_read && (share_access & kFileShareRead) == 0) {
            return finish_iosb(iosb_ptr, kStatusSharingViolation, 0);
        }
        if (old_write && (share_access & kFileShareWrite) == 0) {
            return finish_iosb(iosb_ptr, kStatusSharingViolation, 0);
        }
        if (new_read && (open.share & kFileShareRead) == 0) {
            return finish_iosb(iosb_ptr, kStatusSharingViolation, 0);
        }
        if (new_write && (open.share & kFileShareWrite) == 0) {
            return finish_iosb(iosb_ptr, kStatusSharingViolation, 0);
        }
    }

    OpenFileRequest request;
    request.disposition = static_cast<FileDisposition>(disposition);
    request.directory = want_directory;
    request.non_directory = non_directory_flag;
    request.backup_intent = backup_intent;
    request.attributes = file_attributes;
    std::unique_ptr<BackendFile> file;
    OpenOutcome outcome;
    status = backend.open(path, request, file, outcome);
    if (status != kStatusSuccess || !file) {
        return finish_iosb(iosb_ptr, status == kStatusSuccess ? kStatusIoDeviceError : status, 0);
    }

    auto open = std::make_unique<OpenFile>();
    open->file = std::move(file);
    open->drive = path.drive;
    open->canonical = std::move(outcome.canonical);
    open->nt_name = volume_relative(open->canonical);
    open->is_directory = outcome.is_directory;
    open->access = effective_access;
    open->share = share_access;
    open->create_options = create_options;
    open->create_disposition = disposition;
    open->file_attributes = outcome.stat.attributes;
    open->synchronous = synchronous;

    std::uint64_t handle = next_handle;
    while (handle == 0 || handle == kInvalidHandleValue ||
           handles.find(handle) != handles.end()) {
        handle += 4;
    }
    next_handle = handle + 4;
    if (next_handle < handle) {
        next_handle = 0x100;  // wrap guard; never reached in practice
    }
    handles.emplace(handle, std::move(open));
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(handle_out)), &handle,
                sizeof(handle));
    return finish_iosb(iosb_ptr, kStatusSuccess, static_cast<std::uint64_t>(outcome.result));
}

// ---------------------------------------------------------------------------
// Thread-local active service + trampolines registered in a SyscallTable
// ---------------------------------------------------------------------------

namespace {

thread_local NtFileServices* g_active_services = nullptr;

std::uint64_t trampoline_create_file(SyscallCall& call) noexcept {
    NtFileServices* services = g_active_services;
    return services != nullptr ? services->nt_create_file(call)
                               : static_cast<std::uint64_t>(kStatusNotImplemented);
}

std::uint64_t trampoline_open_file(SyscallCall& call) noexcept {
    NtFileServices* services = g_active_services;
    return services != nullptr ? services->nt_open_file(call)
                               : static_cast<std::uint64_t>(kStatusNotImplemented);
}

std::uint64_t trampoline_read_file(SyscallCall& call) noexcept {
    NtFileServices* services = g_active_services;
    return services != nullptr ? services->nt_read_file(call)
                               : static_cast<std::uint64_t>(kStatusNotImplemented);
}

std::uint64_t trampoline_write_file(SyscallCall& call) noexcept {
    NtFileServices* services = g_active_services;
    return services != nullptr ? services->nt_write_file(call)
                               : static_cast<std::uint64_t>(kStatusNotImplemented);
}

std::uint64_t trampoline_query_information_file(SyscallCall& call) noexcept {
    NtFileServices* services = g_active_services;
    return services != nullptr ? services->nt_query_information_file(call)
                               : static_cast<std::uint64_t>(kStatusNotImplemented);
}

std::uint64_t trampoline_query_directory_file(SyscallCall& call) noexcept {
    NtFileServices* services = g_active_services;
    return services != nullptr ? services->nt_query_directory_file(call)
                               : static_cast<std::uint64_t>(kStatusNotImplemented);
}

std::uint64_t trampoline_query_directory_file_ex(SyscallCall& call) noexcept {
    NtFileServices* services = g_active_services;
    return services != nullptr ? services->nt_query_directory_file_ex(call)
                               : static_cast<std::uint64_t>(kStatusNotImplemented);
}

std::uint64_t trampoline_close(SyscallCall& call) noexcept {
    NtFileServices* services = g_active_services;
    return services != nullptr ? services->nt_close(call)
                               : static_cast<std::uint64_t>(kStatusNotImplemented);
}

}  // namespace

NtFileServices::NtFileServices() : NtFileServices(Options{}) {}

NtFileServices::NtFileServices(const Options& options) : impl_(std::make_unique<Impl>()) {
    impl_->default_drive = ascii_upper(options.default_drive);
    std::uint64_t first = options.first_handle;
    if (first == 0 || first == kInvalidHandleValue) {
        first = 0x100;
    }
    if ((first & 3u) != 0) {
        first = (first + 3u) & ~std::uint64_t{3};
    }
    if (first == 0 || first == kInvalidHandleValue) {
        first = 0x100;
    }
    impl_->next_handle = first;
}

NtFileServices::~NtFileServices() = default;

void NtFileServices::add_backend(std::unique_ptr<FileBackend> backend) {
    if (!backend) {
        return;
    }
    const char drive = ascii_upper(backend->drive_letter());
    if (drive < 'A' || drive > 'Z') {
        return;
    }
    for (auto it = impl_->handles.begin(); it != impl_->handles.end();) {
        if (it->second->drive == drive) {
            it = impl_->handles.erase(it);
        } else {
            ++it;
        }
    }
    impl_->backends[drive] = std::move(backend);
    if (impl_->default_drive == 0) {
        impl_->default_drive = drive;
    }
}

FileBackend* NtFileServices::backend_for_drive(char drive) noexcept {
    const auto it = impl_->backends.find(ascii_upper(drive));
    return it == impl_->backends.end() ? nullptr : it->second.get();
}

const FileBackend* NtFileServices::backend_for_drive(char drive) const noexcept {
    const auto it = impl_->backends.find(ascii_upper(drive));
    return it == impl_->backends.end() ? nullptr : it->second.get();
}

char NtFileServices::default_drive() const noexcept {
    return impl_->default_drive != 0 ? impl_->default_drive : 'C';
}

void NtFileServices::set_default_drive(char drive) noexcept {
    const char upper = ascii_upper(drive);
    if (upper >= 'A' && upper <= 'Z') {
        impl_->default_drive = upper;
    }
}

std::size_t NtFileServices::register_handlers(SyscallTable& table) noexcept {
    struct Entry {
        const char* name;
        SyscallHandler handler;
    };
    const Entry entries[] = {
        {"NtCreateFile", &trampoline_create_file},
        {"NtOpenFile", &trampoline_open_file},
        {"NtReadFile", &trampoline_read_file},
        {"NtWriteFile", &trampoline_write_file},
        {"NtQueryInformationFile", &trampoline_query_information_file},
        {"NtQueryDirectoryFile", &trampoline_query_directory_file},
        {"NtQueryDirectoryFileEx", &trampoline_query_directory_file_ex},
        {"NtClose", &trampoline_close},
    };
    std::size_t added = 0;
    for (const Entry& entry : entries) {
        if (table.register_handler(entry.name, entry.handler)) {
            ++added;
        }
    }
    return added;
}

void NtFileServices::set_extended_argument_reader(ExtendedArgumentReader reader,
                                                  void* context) noexcept {
    impl_->reader = reader;
    impl_->reader_context = context;
}

NtFileServices::ExtendedArgumentReader NtFileServices::extended_argument_reader() const noexcept {
    return impl_->reader;
}

void* NtFileServices::extended_argument_reader_context() const noexcept {
    return impl_->reader_context;
}

std::size_t NtFileServices::open_handle_count() const noexcept { return impl_->handles.size(); }

bool NtFileServices::handle_is_open(std::uint64_t handle) const noexcept {
    return impl_->handles.find(handle) != impl_->handles.end();
}

std::uint32_t NtFileServices::read_file_contents(
    std::uint64_t handle, std::vector<std::uint8_t>& contents) const noexcept {
    const auto found = impl_->handles.find(handle);
    if (found == impl_->handles.end() || found->second == nullptr ||
        found->second->file == nullptr) {
        return kStatusInvalidHandle;
    }
    const Impl::OpenFile& open = *found->second;
    FileStat stat;
    std::uint32_t status = open.file->stat(stat);
    if (status != kStatusSuccess) {
        return status;
    }
    if (stat.is_directory) {
        return kStatusInvalidParameter;
    }
    // Open-file contents can be large images; guard the allocation against
    // absurd host sizes while keeping real Windows ARM64 images comfortably
    // inside the bound.
    constexpr std::uint64_t kMaxSnapshotBytes = 1ull << 30;
    if (stat.size > kMaxSnapshotBytes) {
        return kStatusInvalidParameter;
    }
    contents.clear();
    contents.resize(static_cast<std::size_t>(stat.size));
    std::size_t total = 0;
    while (total < contents.size()) {
        std::size_t got = 0;
        status = open.file->read(total, reinterpret_cast<std::byte*>(contents.data() + total),
                                 contents.size() - total, got);
        if (status != kStatusSuccess) {
            contents.clear();
            return status;
        }
        if (got == 0) {
            break;
        }
        total += got;
    }
    contents.resize(total);
    return kStatusSuccess;
}

void NtFileServices::close_all() noexcept { impl_->handles.clear(); }

NtFileServices::Activation::Activation(NtFileServices& services) noexcept
    : previous_(g_active_services) {
    g_active_services = &services;
}

NtFileServices::Activation::~Activation() { g_active_services = previous_; }

std::uint64_t NtFileServices::nt_create_file(SyscallCall& call) noexcept {
    return impl_->open_common(call, true);
}

std::uint64_t NtFileServices::nt_open_file(SyscallCall& call) noexcept {
    return impl_->open_common(call, false);
}

std::uint64_t NtFileServices::nt_read_file(SyscallCall& call) noexcept {
    const std::uint64_t handle = call.arguments[0];
    const std::uint64_t iosb_ptr = call.arguments[4];
    const std::uint64_t buffer = call.arguments[5];
    const std::uint32_t length = static_cast<std::uint32_t>(call.arguments[6]);
    const std::uint64_t offset_ptr = call.arguments[7];

    if (iosb_ptr == 0) {
        return kStatusAccessViolation;
    }
    const auto it = impl_->handles.find(handle);
    if (it == impl_->handles.end()) {
        return finish_iosb(iosb_ptr, kStatusInvalidHandle, 0);
    }
    Impl::OpenFile& open = *it->second;
    if (!access_can_read(open.access)) {
        return finish_iosb(iosb_ptr, kStatusAccessDenied, 0);
    }
    if (open.is_directory) {
        return finish_iosb(iosb_ptr, kStatusInvalidDeviceRequest, 0);
    }
    if (length > 0 && buffer == 0) {
        return finish_iosb(iosb_ptr, kStatusAccessViolation, 0);
    }

    std::uint64_t offset = 0;
    const bool explicit_offset = offset_ptr != 0;
    if (explicit_offset) {
        std::int64_t raw = 0;
        std::memcpy(&raw, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(offset_ptr)),
                    sizeof(raw));
        if (raw < 0) {
            return finish_iosb(iosb_ptr, kStatusInvalidParameter, 0);
        }
        offset = static_cast<std::uint64_t>(raw);
    } else {
        if (!open.synchronous) {
            return finish_iosb(iosb_ptr, kStatusInvalidParameter, 0);
        }
        offset = open.position;
    }

    FileStat stat;
    std::uint32_t status = open.file->stat(stat);
    if (status != kStatusSuccess) {
        return finish_iosb(iosb_ptr, status, 0);
    }
    if (length == 0) {
        return finish_iosb(iosb_ptr, kStatusSuccess, 0);
    }
    if (offset >= stat.size) {
        return finish_iosb(iosb_ptr, kStatusEndOfFile, 0);
    }
    const std::size_t wanted = static_cast<std::size_t>(std::min<std::uint64_t>(length, stat.size - offset));
    std::size_t got = 0;
    status = open.file->read(offset,
                             reinterpret_cast<std::byte*>(static_cast<std::uintptr_t>(buffer)),
                             wanted, got);
    if (status != kStatusSuccess) {
        return finish_iosb(iosb_ptr, status, 0);
    }
    if (got == 0) {
        return finish_iosb(iosb_ptr, kStatusEndOfFile, 0);
    }
    if (!explicit_offset) {
        open.position = offset + got;
    }
    return finish_iosb(iosb_ptr, kStatusSuccess, got);
}

std::uint64_t NtFileServices::nt_write_file(SyscallCall& call) noexcept {
    const std::uint64_t handle = call.arguments[0];
    const std::uint64_t iosb_ptr = call.arguments[4];
    const std::uint64_t buffer = call.arguments[5];
    const std::uint32_t length = static_cast<std::uint32_t>(call.arguments[6]);
    const std::uint64_t offset_ptr = call.arguments[7];

    if (iosb_ptr == 0) {
        return kStatusAccessViolation;
    }
    const auto it = impl_->handles.find(handle);
    if (it == impl_->handles.end()) {
        return finish_iosb(iosb_ptr, kStatusInvalidHandle, 0);
    }
    Impl::OpenFile& open = *it->second;
    if (!access_can_write(open.access)) {
        return finish_iosb(iosb_ptr, kStatusAccessDenied, 0);
    }
    if (open.is_directory) {
        return finish_iosb(iosb_ptr, kStatusInvalidDeviceRequest, 0);
    }
    if (length > 0 && buffer == 0) {
        return finish_iosb(iosb_ptr, kStatusAccessViolation, 0);
    }

    const bool append_only =
        (open.access & kFileAppendData) != 0 && (open.access & kFileWriteData) == 0;
    const bool explicit_request = offset_ptr != 0;
    std::uint64_t offset = 0;
    if (explicit_request) {
        std::int64_t raw = 0;
        std::memcpy(&raw, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(offset_ptr)),
                    sizeof(raw));
        if (raw < 0) {
            return finish_iosb(iosb_ptr, kStatusInvalidParameter, 0);
        }
        offset = static_cast<std::uint64_t>(raw);
    } else {
        if (!open.synchronous) {
            return finish_iosb(iosb_ptr, kStatusInvalidParameter, 0);
        }
        offset = open.position;
    }

    FileStat stat;
    std::uint32_t status = open.file->stat(stat);
    if (status != kStatusSuccess) {
        return finish_iosb(iosb_ptr, status, 0);
    }
    if (append_only) {
        // Append-only handles always write at end of file.
        offset = stat.size;
    }
    if (length == 0) {
        return finish_iosb(iosb_ptr, kStatusSuccess, 0);
    }
    std::size_t written = 0;
    status = open.file->write(
        offset, reinterpret_cast<const std::byte*>(static_cast<std::uintptr_t>(buffer)), length,
        written);
    if (status != kStatusSuccess) {
        return finish_iosb(iosb_ptr, status, 0);
    }
    if (written != length) {
        return finish_iosb(iosb_ptr, kStatusIoDeviceError, 0);
    }
    if (!explicit_request || append_only) {
        open.position = offset + written;
    }
    return finish_iosb(iosb_ptr, kStatusSuccess, written);
}

std::uint64_t NtFileServices::nt_query_information_file(SyscallCall& call) noexcept {
    const std::uint64_t handle = call.arguments[0];
    const std::uint64_t iosb_ptr = call.arguments[1];
    const std::uint64_t buffer = call.arguments[2];
    const std::uint32_t length = static_cast<std::uint32_t>(call.arguments[3]);
    const std::uint32_t info_class = static_cast<std::uint32_t>(call.arguments[4]);

    if (iosb_ptr == 0) {
        return kStatusAccessViolation;
    }
    const auto it = impl_->handles.find(handle);
    if (it == impl_->handles.end()) {
        return finish_iosb(iosb_ptr, kStatusInvalidHandle, 0);
    }
    const Impl::OpenFile& open = *it->second;
    if (buffer == 0) {
        return finish_iosb(iosb_ptr, kStatusAccessViolation, 0);
    }
    FileStat stat;
    std::uint32_t status = open.file->stat(stat);
    if (status != kStatusSuccess) {
        return finish_iosb(iosb_ptr, status, 0);
    }

    const auto write_fixed = [&](const std::byte* data, std::size_t size) -> std::uint64_t {
        if (static_cast<std::size_t>(length) < size) {
            return finish_iosb(iosb_ptr, kStatusInfoLengthMismatch, 0);
        }
        write_guest_bytes(buffer, data, size);
        return finish_iosb(iosb_ptr, kStatusSuccess, size);
    };
    const std::uint32_t mode_value = open.create_options & (kFileWriteThrough | kFileSynchronousIo);

    switch (info_class) {
        case 4: {  // FileBasicInformation (40 bytes)
            std::byte raw[40] = {};
            put_u64(raw, 0, stat.creation_time);
            put_u64(raw, 8, stat.last_access_time);
            put_u64(raw, 16, stat.last_write_time);
            put_u64(raw, 24, stat.change_time);
            put_u32(raw, 32, stat.attributes);
            put_u32(raw, 36, 0);
            return write_fixed(raw, sizeof(raw));
        }
        case 5: {  // FileStandardInformation (24 bytes)
            std::byte raw[24] = {};
            put_u64(raw, 0, stat.allocation_size);
            put_u64(raw, 8, stat.size);
            put_u32(raw, 16, 1);  // NumberOfLinks
            raw[20] = std::byte{0};                        // DeletePending
            raw[21] = static_cast<std::byte>(open.is_directory ? 1 : 0);  // Directory
            return write_fixed(raw, sizeof(raw));
        }
        case 6: {  // FileInternalInformation (8 bytes)
            std::byte raw[8] = {};
            put_u64(raw, 0, stat.index_number);
            return write_fixed(raw, sizeof(raw));
        }
        case 7: {  // FileEaInformation (4 bytes)
            std::byte raw[4] = {};
            return write_fixed(raw, sizeof(raw));
        }
        case 8: {  // FileAccessInformation (4 bytes)
            std::byte raw[4] = {};
            put_u32(raw, 0, open.access);
            return write_fixed(raw, sizeof(raw));
        }
        case 9: {  // FileNameInformation (4 + UTF-16 name)
            if (length < 4) {
                return finish_iosb(iosb_ptr, kStatusInfoLengthMismatch, 0);
            }
            const std::vector<std::byte> name = utf8_to_utf16le(open.nt_name);
            const std::size_t need = 4 + name.size();
            if (static_cast<std::size_t>(length) < need) {
                std::byte name_length[4] = {};
                put_u32(name_length, 0, static_cast<std::uint32_t>(name.size()));
                write_guest_bytes(buffer, name_length, sizeof(name_length));
                return finish_iosb(iosb_ptr, kStatusBufferOverflow, 4);
            }
            std::vector<std::byte> raw(need, std::byte{0});
            put_u32(raw.data(), 0, static_cast<std::uint32_t>(name.size()));
            if (!name.empty()) {
                std::memcpy(raw.data() + 4, name.data(), name.size());
            }
            write_guest_bytes(buffer, raw.data(), need);
            return finish_iosb(iosb_ptr, kStatusSuccess, need);
        }
        case 14: {  // FilePositionInformation (8 bytes)
            std::byte raw[8] = {};
            put_u64(raw, 0, open.position);
            return write_fixed(raw, sizeof(raw));
        }
        case 16: {  // FileModeInformation (4 bytes)
            std::byte raw[4] = {};
            put_u32(raw, 0, mode_value);
            return write_fixed(raw, sizeof(raw));
        }
        case 17: {  // FileAlignmentInformation (4 bytes)
            std::byte raw[4] = {};
            return write_fixed(raw, sizeof(raw));
        }
        case 18: {  // FileAllInformation (100 bytes + name)
            const std::vector<std::byte> name = utf8_to_utf16le(open.nt_name);
            const std::size_t need = 100 + name.size();
            if (static_cast<std::size_t>(length) < need) {
                return finish_iosb(iosb_ptr, kStatusInfoLengthMismatch, 0);
            }
            std::vector<std::byte> raw(need, std::byte{0});
            // FileBasicInformation @ 0
            put_u64(raw.data(), 0, stat.creation_time);
            put_u64(raw.data(), 8, stat.last_access_time);
            put_u64(raw.data(), 16, stat.last_write_time);
            put_u64(raw.data(), 24, stat.change_time);
            put_u32(raw.data(), 32, stat.attributes);
            // FileStandardInformation @ 40
            put_u64(raw.data(), 40, stat.allocation_size);
            put_u64(raw.data(), 48, stat.size);
            put_u32(raw.data(), 56, 1);
            raw[60] = std::byte{0};
            raw[61] = static_cast<std::byte>(open.is_directory ? 1 : 0);
            // FileInternalInformation @ 64
            put_u64(raw.data(), 64, stat.index_number);
            // FileEaInformation @ 72
            put_u32(raw.data(), 72, 0);
            // FileAccessInformation @ 76
            put_u32(raw.data(), 76, open.access);
            // FilePositionInformation @ 80
            put_u64(raw.data(), 80, open.position);
            // FileModeInformation @ 88
            put_u32(raw.data(), 88, mode_value);
            // FileAlignmentInformation @ 92
            put_u32(raw.data(), 92, 0);
            // FileNameInformation @ 96
            put_u32(raw.data(), 96, static_cast<std::uint32_t>(name.size()));
            if (!name.empty()) {
                std::memcpy(raw.data() + 100, name.data(), name.size());
            }
            write_guest_bytes(buffer, raw.data(), need);
            return finish_iosb(iosb_ptr, kStatusSuccess, need);
        }
        case 20: {  // FileEndOfFileInformation (8 bytes)
            std::byte raw[8] = {};
            put_u64(raw, 0, stat.size);
            return write_fixed(raw, sizeof(raw));
        }
        case 34: {  // FileNetworkOpenInformation (56 bytes)
            std::byte raw[56] = {};
            put_u64(raw, 0, stat.creation_time);
            put_u64(raw, 8, stat.last_access_time);
            put_u64(raw, 16, stat.last_write_time);
            put_u64(raw, 24, stat.change_time);
            put_u64(raw, 32, stat.allocation_size);
            put_u64(raw, 40, stat.size);
            put_u32(raw, 48, stat.attributes);
            put_u32(raw, 52, 0);
            return write_fixed(raw, sizeof(raw));
        }
        case 35: {  // FileAttributeTagInformation (8 bytes)
            std::byte raw[8] = {};
            put_u32(raw, 0, stat.attributes);
            put_u32(raw, 4, 0);  // ReparseTag
            return write_fixed(raw, sizeof(raw));
        }
        default:
            return finish_iosb(iosb_ptr, kStatusInvalidInfoClass, 0);
    }
}

std::uint64_t NtFileServices::nt_query_directory_file(SyscallCall& call) noexcept {
    return query_directory_impl(call.arguments[0], call.arguments[4], call.arguments[5],
                                static_cast<std::uint32_t>(call.arguments[6]),
                                static_cast<std::uint32_t>(call.arguments[7]),
                                impl_->ext(8, 0) != 0, impl_->ext(9, 0),
                                impl_->ext(10, 0) != 0);
}

std::uint64_t NtFileServices::nt_query_directory_file_ex(SyscallCall& call) noexcept {
    // NtQueryDirectoryFileEx uses 10 arguments: x0..x7 plus stack slots
    // [8] QueryFlags (SL_RESTART_SCAN=1, SL_RETURN_SINGLE_ENTRY=2) and
    // [9] FileName. Unlike NtQueryDirectoryFile there is no separate
    // RestartScan boolean.
    const std::uint64_t flags = impl_->ext(8, 0);
    return query_directory_impl(call.arguments[0], call.arguments[4], call.arguments[5],
                                static_cast<std::uint32_t>(call.arguments[6]),
                                static_cast<std::uint32_t>(call.arguments[7]),
                                (flags & 2u) != 0, impl_->ext(9, 0), (flags & 1u) != 0);
}

std::uint64_t NtFileServices::query_directory_impl(
    std::uint64_t handle, std::uint64_t iosb_ptr, std::uint64_t buffer, std::uint32_t length,
    std::uint32_t info_class, bool return_single, std::uint64_t file_name_ptr,
    bool restart) noexcept {

    if (iosb_ptr == 0) {
        return kStatusAccessViolation;
    }
    const auto it = impl_->handles.find(handle);
    if (it == impl_->handles.end()) {
        return finish_iosb(iosb_ptr, kStatusInvalidHandle, 0);
    }
    Impl::OpenFile& open = *it->second;
    if (!open.is_directory) {
        return finish_iosb(iosb_ptr, kStatusInvalidParameter, 0);
    }
    if (!access_can_read(open.access)) {
        return finish_iosb(iosb_ptr, kStatusAccessDenied, 0);
    }
    if (info_class != 1 && info_class != 2 && info_class != 3) {
        return finish_iosb(iosb_ptr, kStatusInvalidInfoClass, 0);
    }
    if (buffer == 0) {
        return finish_iosb(iosb_ptr, kStatusAccessViolation, 0);
    }

    std::string pattern;
    bool pattern_present = false;
    std::uint32_t status = read_unicode_string(file_name_ptr, pattern, pattern_present);
    if (status != kStatusSuccess) {
        return finish_iosb(iosb_ptr, status, 0);
    }

    if (!open.dir_started || restart) {
        std::vector<DirectoryEntry> snapshot;
        status = open.file->list_directory(snapshot);
        if (status != kStatusSuccess) {
            return finish_iosb(iosb_ptr, status, 0);
        }
        open.dir_snapshot = std::move(snapshot);
        open.dir_cursor = 0;
        open.dir_started = true;
        if (pattern_present) {
            open.dir_pattern = pattern;
        }
    }

    const bool both = (info_class == 3);
    const bool full = (info_class == 2);
    const std::size_t fixed = both ? 94 : (full ? 68 : 64);
    std::vector<std::byte> out;
    std::size_t previous_offset = 0;
    std::size_t last_end = 0;
    std::size_t placed = 0;
    std::size_t next_cursor = open.dir_cursor;

    for (std::size_t i = open.dir_cursor; i < open.dir_snapshot.size(); ++i) {
        const DirectoryEntry& entry = open.dir_snapshot[i];
        if (!wildcard_match(open.dir_pattern, entry.name)) {
            next_cursor = i + 1;
            continue;
        }
        const std::vector<std::byte> name = utf8_to_utf16le(entry.name);
        const std::size_t record = fixed + name.size();
        const std::size_t aligned = align_up8(record);
        if (out.size() + record > static_cast<std::size_t>(length)) {
            if (placed == 0) {
                // The first matching entry does not fit; the cursor stays put.
                open.dir_cursor = i;
                return finish_iosb(iosb_ptr, kStatusInfoLengthMismatch, 0);
            }
            next_cursor = i;
            break;
        }
        const std::size_t offset = out.size();
        out.resize(offset + aligned, std::byte{0});
        if (placed > 0) {
            put_u32(out.data(), previous_offset,
                    static_cast<std::uint32_t>(offset - previous_offset));
        }
        put_u32(out.data(), offset + 4,
                static_cast<std::uint32_t>(entry.stat.index_number & 0xFFFFFFFFu));
        put_u64(out.data(), offset + 8, entry.stat.creation_time);
        put_u64(out.data(), offset + 16, entry.stat.last_access_time);
        put_u64(out.data(), offset + 24, entry.stat.last_write_time);
        put_u64(out.data(), offset + 32, entry.stat.change_time);
        put_u64(out.data(), offset + 40, entry.stat.is_directory ? 0 : entry.stat.size);
        put_u64(out.data(), offset + 48,
                entry.stat.is_directory ? 0 : entry.stat.allocation_size);
        const std::uint32_t attributes =
            entry.stat.is_directory ? (entry.stat.attributes | kFileAttributeDirectory)
                                    : entry.stat.attributes;
        put_u32(out.data(), offset + 56, attributes);
        put_u32(out.data(), offset + 60, static_cast<std::uint32_t>(name.size()));
        if (full || both) {
            put_u32(out.data(), offset + 64, 0);  // EaSize
            if (both) {
                out[offset + 68] = std::byte{0};  // ShortNameLength; ShortName stays zeroed
            }
        }
        if (!name.empty()) {
            std::memcpy(out.data() + offset + fixed, name.data(), name.size());
        }
        previous_offset = offset;
        last_end = offset + record;
        ++placed;
        next_cursor = i + 1;
        if (return_single) {
            break;
        }
    }

    open.dir_cursor = next_cursor;
    if (placed == 0) {
        return finish_iosb(iosb_ptr, kStatusNoMoreFiles, 0);
    }
    write_guest_bytes(buffer, out.data(), last_end);
    return finish_iosb(iosb_ptr, kStatusSuccess, last_end);
}

std::uint64_t NtFileServices::nt_close(SyscallCall& call) noexcept {
    const std::uint64_t handle = call.arguments[0];
    const auto it = impl_->handles.find(handle);
    if (it == impl_->handles.end()) {
        return kStatusInvalidHandle;
    }
    impl_->handles.erase(it);
    return kStatusSuccess;
}

bool read_guest_stack_argument(void* context, std::uint64_t index,
                               std::uint64_t& value) noexcept {
    if (context == nullptr || index < 8) {
        return false;
    }
    std::uint64_t stack_pointer = 0;
    std::memcpy(&stack_pointer, context, sizeof(stack_pointer));
    if (stack_pointer == 0) {
        return false;
    }
    std::memcpy(&value,
                reinterpret_cast<const void*>(
                    static_cast<std::uintptr_t>(stack_pointer + (index - 8) * 8)),
                sizeof(value));
    return true;
}

}  // namespace windroid
