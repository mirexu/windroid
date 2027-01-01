// Tests for the WinDroid file system services (file_system.hpp / .cpp):
// OBJECT_ATTRIBUTES + UTF-16LE path parsing, NT path normalization, the memory
// and host-directory backends, file dispositions, read/write positioning, access
// rights, IOSB handling, information queries, paged directory queries, share
// access, root-directory relative opens, and end-to-end SVC dispatch through
// SyscallTable + SvcTrap.

#include "windroid/file_system.hpp"

#include <algorithm>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "framework.hpp"
#include "pe_fixture.hpp"
#include "windroid/svc_trap.hpp"
#include "windroid/syscall_table.hpp"
#include "windroid/trap_frame.hpp"

namespace {

using windroid::DirectoryEntry;
using windroid::FileBackend;
using windroid::FileDisposition;
using windroid::FilePath;
using windroid::FileStat;
using windroid::HostDirectoryBackend;
using windroid::MemoryFileBackend;
using windroid::NtFileServices;
using windroid::ObjectAttributes;
using windroid::OpenResult;
using windroid::SyscallCall;
using windroid::SyscallTable;
using windroid::TrapFrame;
using windroid::TrapOutcome;
using windroid::SvcTrap;
using windroid::kFileGenericRead;

using u16 = std::uint16_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;

namespace fs = std::filesystem;

static_assert(std::endian::native == std::endian::little,
              "these tests read little-endian guest memory through host structs");

// ---------------------------------------------------------------------------
// Guest memory layout helpers
// ---------------------------------------------------------------------------

// OBJECT_ATTRIBUTES as laid out by Windows on ARM64 (48 bytes):
//   +0 Length u32, +4 pad, +8 RootDirectory u64, +16 ObjectName u64,
//   +24 Attributes u32, +28 pad, +32 SecurityDescriptor u64,
//   +40 SecurityQualityOfService u64.
struct alignas(8) GuestObjectAttributes {
    u32 length = 48;
    u32 pad0 = 0;
    u64 root_directory = 0;
    u64 object_name = 0;
    u32 attributes = 0;
    u32 pad1 = 0;
    u64 security_descriptor = 0;
    u64 security_quality_of_service = 0;
};
static_assert(sizeof(GuestObjectAttributes) == 48);

// UNICODE_STRING on 64-bit: Length u16, MaximumLength u16, pad, Buffer u64.
struct alignas(8) GuestUnicodeString {
    u16 length = 0;
    u16 maximum_length = 0;
    u32 pad = 0;
    u64 buffer = 0;
};
static_assert(sizeof(GuestUnicodeString) == 16);

// IO_STATUS_BLOCK: Status u32 at +0, Information u64 at +8.
struct alignas(8) GuestIosb {
    u32 status = 0xDEADBEEFu;
    u32 pad = 0xDEADBEEFu;
    u64 information = 0xDEADBEEFDEADBEEFull;
};
static_assert(sizeof(GuestIosb) == 16);

template <typename T>
u64 addr_of(T& value) noexcept {
    return static_cast<u64>(reinterpret_cast<std::uintptr_t>(&value));
}

u64 addr_of_ptr(const void* pointer) noexcept {
    return static_cast<u64>(reinterpret_cast<std::uintptr_t>(pointer));
}

u32 u32_at(const void* base, std::size_t offset) noexcept {
    u32 value = 0;
    std::memcpy(&value, static_cast<const std::byte*>(base) + offset, sizeof(value));
    return value;
}

u64 u64_at(const void* base, std::size_t offset) noexcept {
    u64 value = 0;
    std::memcpy(&value, static_cast<const std::byte*>(base) + offset, sizeof(value));
    return value;
}

std::u16string utf16_at(const void* base, std::size_t byte_length) {
    std::u16string text(byte_length / 2, u'\0');
    if (byte_length > 0) {
        std::memcpy(text.data(), base, byte_length);
    }
    return text;
}

// A path name plus the guest UNICODE_STRING and OBJECT_ATTRIBUTES that point at
// it. Non-copyable / non-movable so the guest pointers stay valid.
struct GuestPath {
    std::u16string units;
    GuestUnicodeString name;
    GuestObjectAttributes oa;

    explicit GuestPath(std::u16string text, u64 root_directory = 0) : units(std::move(text)) {
        name.length = static_cast<u16>(units.size() * 2);
        name.maximum_length = static_cast<u16>(units.size() * 2);
        name.buffer = units.empty() ? 0 : addr_of_ptr(units.data());
        oa.root_directory = root_directory;
        oa.object_name = addr_of(name);
    }
    GuestPath(const GuestPath&) = delete;
    GuestPath& operator=(const GuestPath&) = delete;
};

// A UNICODE_STRING used as the NtQueryDirectoryFile FileName pattern.
struct GuestPattern {
    std::u16string units;
    GuestUnicodeString name;

    explicit GuestPattern(std::u16string text) : units(std::move(text)) {
        name.length = static_cast<u16>(units.size() * 2);
        name.maximum_length = static_cast<u16>(units.size() * 2);
        name.buffer = units.empty() ? 0 : addr_of_ptr(units.data());
    }
    GuestPattern(const GuestPattern&) = delete;
    GuestPattern& operator=(const GuestPattern&) = delete;
};

// Extended arguments (index 8, 9, 10) laid out contiguously: sp points at slot8.
struct ExtArgs {
    u64 sp = 0;
    u64 slot8 = 0;
    u64 slot9 = 0;
    u64 slot10 = 0;

    ExtArgs() noexcept { sp = addr_of(slot8); }
    void set(u64 a8, u64 a9 = 0, u64 a10 = 0) noexcept {
        slot8 = a8;
        slot9 = a9;
        slot10 = a10;
    }
};

// One NtFileServices instance plus a guest IOSB/handle and the helpers that
// assemble SyscallCall arguments the same way TrapFrame registers would.
struct FileHarness {
    NtFileServices services;
    ExtArgs ext;
    GuestIosb iosb;
    u64 handle = 0;

    explicit FileHarness(std::unique_ptr<FileBackend> backend) {
        services.add_backend(std::move(backend));
        services.set_extended_argument_reader(&windroid::read_guest_stack_argument, &ext.sp);
    }

    void begin_call() noexcept {
        iosb.status = 0xDEADBEEFu;
        iosb.pad = 0xDEADBEEFu;
        iosb.information = 0xDEADBEEFDEADBEEFull;
        ext.set(0, 0, 0);
    }

    u64 create(const GuestPath& path, u32 access, u32 share, u32 disposition, u32 options = 0,
               u32 attributes = 0, u64 ea_buffer = 0, u64 ea_length = 0) {
        begin_call();
        handle = 0;
        ext.set(options, ea_buffer, ea_length);
        SyscallCall call;
        call.arguments[0] = addr_of(handle);
        call.arguments[1] = access;
        call.arguments[2] = addr_of(path.oa);
        call.arguments[3] = addr_of(iosb);
        call.arguments[5] = attributes;
        call.arguments[6] = share;
        call.arguments[7] = disposition;
        return services.nt_create_file(call);
    }

    u64 open(const GuestPath& path, u32 access, u32 share, u32 options = 0) {
        begin_call();
        handle = 0;
        ext.set(options);
        SyscallCall call;
        call.arguments[0] = addr_of(handle);
        call.arguments[1] = access;
        call.arguments[2] = addr_of(path.oa);
        call.arguments[3] = addr_of(iosb);
        call.arguments[4] = share;
        call.arguments[5] = options;
        return services.nt_open_file(call);
    }

    u64 read(u64 target, void* buffer, u32 length, const std::int64_t* offset = nullptr) {
        begin_call();
        SyscallCall call;
        call.arguments[0] = target;
        call.arguments[4] = addr_of(iosb);
        call.arguments[5] = buffer != nullptr ? addr_of_ptr(buffer) : 0;
        call.arguments[6] = length;
        call.arguments[7] = offset != nullptr ? addr_of(*offset) : 0;
        return services.nt_read_file(call);
    }

    u64 write(u64 target, const void* buffer, u32 length, const std::int64_t* offset = nullptr) {
        begin_call();
        SyscallCall call;
        call.arguments[0] = target;
        call.arguments[4] = addr_of(iosb);
        call.arguments[5] = buffer != nullptr ? addr_of_ptr(buffer) : 0;
        call.arguments[6] = length;
        call.arguments[7] = offset != nullptr ? addr_of(*offset) : 0;
        return services.nt_write_file(call);
    }

    u64 query_info(u64 target, void* buffer, u32 length, u32 info_class) {
        begin_call();
        SyscallCall call;
        call.arguments[0] = target;
        call.arguments[1] = addr_of(iosb);
        call.arguments[2] = buffer != nullptr ? addr_of_ptr(buffer) : 0;
        call.arguments[3] = length;
        call.arguments[4] = info_class;
        return services.nt_query_information_file(call);
    }

    u64 query_dir(u64 target, void* buffer, u32 length, u32 info_class, u32 return_single = 0,
                  const GuestUnicodeString* pattern = nullptr, u32 restart = 0) {
        begin_call();
        ext.set(return_single != 0 ? 1 : 0, pattern != nullptr ? addr_of(*pattern) : 0,
                restart != 0 ? 1 : 0);
        SyscallCall call;
        call.arguments[0] = target;
        call.arguments[4] = addr_of(iosb);
        call.arguments[5] = buffer != nullptr ? addr_of_ptr(buffer) : 0;
        call.arguments[6] = length;
        call.arguments[7] = info_class;
        return services.nt_query_directory_file(call);
    }

    u64 query_dir_ex(u64 target, void* buffer, u32 length, u32 info_class, u32 flags = 0,
                     const GuestUnicodeString* pattern = nullptr) {
        begin_call();
        ext.set(flags, pattern != nullptr ? addr_of(*pattern) : 0);
        SyscallCall call;
        call.arguments[0] = target;
        call.arguments[4] = addr_of(iosb);
        call.arguments[5] = buffer != nullptr ? addr_of_ptr(buffer) : 0;
        call.arguments[6] = length;
        call.arguments[7] = info_class;
        return services.nt_query_directory_file_ex(call);
    }

    u64 close(u64 target) {
        begin_call();
        SyscallCall call;
        call.arguments[0] = target;
        return services.nt_close(call);
    }
};

void check_result(const FileHarness& h, u64 returned, u32 expected_status, u64 expected_info) {
    if (returned != expected_status || h.iosb.status != expected_status ||
        h.iosb.information != expected_info) {
        windroid::test::fail(__FILE__, __LINE__,
                             "call mismatch: returned=" + std::to_string(returned) +
                                 " IOSB={status=" + std::to_string(h.iosb.status) +
                                 ", information=" + std::to_string(h.iosb.information) +
                                 "} expected {status=" + std::to_string(expected_status) +
                                 ", information=" + std::to_string(expected_info) + "}");
    }
}

u64 expected_status(u32 status) noexcept { return static_cast<u64>(status); }

std::uint32_t encode_svc(u16 ssn) noexcept {
    return 0xD4000001u | (static_cast<std::uint32_t>(ssn) << 5);
}

// ---------------------------------------------------------------------------
// Host temp directory / host file helpers
// ---------------------------------------------------------------------------

struct TempDir {
    fs::path path;

    TempDir() {
        static int counter = 0;
        ++counter;
        const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        path = fs::temp_directory_path() /
               ("windroid_files_" + std::to_string(stamp) + "_" + std::to_string(counter));
        std::error_code ec;
        fs::remove_all(path, ec);
        ec.clear();
        fs::create_directories(path, ec);
        WD_CHECK(!ec);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
        WD_CHECK(!ec);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
};

void host_write_file(const fs::path& path, std::string_view content) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    out.close();
    WD_CHECK(static_cast<bool>(out));
}

std::string host_read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

// ---------------------------------------------------------------------------
// Directory record parsing
// ---------------------------------------------------------------------------

struct DirRecord {
    u32 next_offset = 0;
    u32 file_index = 0;
    u64 end_of_file = 0;
    u64 allocation_size = 0;
    u32 attributes = 0;
    u32 name_length = 0;
    std::u16string name;
    std::size_t offset = 0;
};

std::vector<DirRecord> parse_directory_fixed(const std::byte* buffer, std::size_t info_bytes,
                                             std::size_t fixed, bool& well_formed) {
    well_formed = false;
    std::vector<DirRecord> records;
    if (info_bytes == 0) {
        return records;
    }
    std::size_t offset = 0;
    bool terminated = false;
    while (records.size() < 64) {
        if (offset + fixed > info_bytes) {
            return records;
        }
        DirRecord record;
        record.offset = offset;
        record.next_offset = u32_at(buffer + offset, 0);
        record.file_index = u32_at(buffer + offset, 4);
        record.end_of_file = u64_at(buffer + offset, 40);
        record.allocation_size = u64_at(buffer + offset, 48);
        record.attributes = u32_at(buffer + offset, 56);
        record.name_length = u32_at(buffer + offset, 60);
        if ((record.name_length % 2) != 0 || offset + fixed + record.name_length > info_bytes) {
            return records;
        }
        record.name = utf16_at(buffer + offset + fixed, record.name_length);
        records.push_back(std::move(record));
        const DirRecord& last = records.back();
        if (last.next_offset == 0) {
            terminated = (last.offset + fixed + last.name_length == info_bytes);
            break;
        }
        if (last.next_offset < fixed + last.name_length || (last.next_offset % 8) != 0) {
            return records;
        }
        offset += last.next_offset;
    }
    well_formed = terminated;
    return records;
}

std::vector<DirRecord> parse_directory(const std::byte* buffer, std::size_t info_bytes, bool both,
                                       bool& well_formed) {
    return parse_directory_fixed(buffer, info_bytes, both ? 94 : 64, well_formed);
}

void check_names(const std::vector<DirRecord>& records, std::initializer_list<const char16_t*> expected) {
    WD_CHECK_EQ(records.size(), expected.size());
    std::size_t index = 0;
    for (const char16_t* name : expected) {
        if (index < records.size()) {
            WD_CHECK_EQ(records[index].name, std::u16string(name));
        }
        ++index;
    }
}

// ===========================================================================
// UTF-16LE conversion and OBJECT_ATTRIBUTES parsing
// ===========================================================================

WD_TEST(files_utf16_and_object_attributes) {
    std::string out;

    WD_CHECK(windroid::utf16le_to_utf8("", out));
    WD_CHECK_EQ(out, std::string());

    WD_CHECK(windroid::utf16le_to_utf8(std::string("A\0Z\0", 4), out));
    WD_CHECK_EQ(out, std::string("AZ"));

    // U+00E9 -> C3 A9
    WD_CHECK(windroid::utf16le_to_utf8(std::string("\xE9\x00", 2), out));
    WD_CHECK_EQ(out, std::string("\xC3\xA9"));

    // U+6587 -> E6 96 87
    WD_CHECK(windroid::utf16le_to_utf8(std::string("\x87\x65", 2), out));
    WD_CHECK_EQ(out, std::string("\xE6\x96\x87"));

    // Surrogate pair U+1F600 (D83D DE00) -> F0 9F 98 80
    WD_CHECK(windroid::utf16le_to_utf8(std::string("\x3D\xD8\x00\xDE", 4), out));
    WD_CHECK_EQ(out, std::string("\xF0\x9F\x98\x80"));

    // Lone high surrogate and lone low surrogate both become U+FFFD.
    WD_CHECK(windroid::utf16le_to_utf8(std::string("\x3D\xD8", 2), out));
    WD_CHECK_EQ(out, std::string("\xEF\xBF\xBD"));
    WD_CHECK(windroid::utf16le_to_utf8(std::string("\x00\xDE", 2), out));
    WD_CHECK_EQ(out, std::string("\xEF\xBF\xBD"));
    WD_CHECK(windroid::utf16le_to_utf8(std::string("\x3D\xD8" "A\0", 4), out));
    WD_CHECK_EQ(out, std::string("\xEF\xBF\xBD" "A"));

    // Odd byte counts are rejected.
    WD_CHECK(!windroid::utf16le_to_utf8(std::string("A", 1), out));
    WD_CHECK(!windroid::utf16le_to_utf8(std::string("\x00\xD8\x3D", 3), out));

    // ---- read_object_attributes ----
    ObjectAttributes parsed;
    GuestPath path(u"\\??\\C:\\dir\\file.txt");
    path.oa.root_directory = 0x1234;
    path.oa.attributes = 0x40;
    WD_CHECK_EQ(windroid::read_object_attributes(addr_of(path.oa), parsed), windroid::kStatusSuccess);
    WD_CHECK_EQ(parsed.length, u32{48});
    WD_CHECK_EQ(parsed.root_directory, u64{0x1234});
    WD_CHECK_EQ(parsed.attributes, u32{0x40});
    WD_CHECK_EQ(parsed.object_name, std::string("\\??\\C:\\dir\\file.txt"));

    // NULL OBJECT_ATTRIBUTES pointer.
    WD_CHECK_EQ(windroid::read_object_attributes(0, parsed), windroid::kStatusAccessViolation);

    // Length other than 48 is rejected before the name is looked at.
    GuestObjectAttributes bad;
    bad.length = 40;
    WD_CHECK_EQ(windroid::read_object_attributes(addr_of(bad), parsed),
                windroid::kStatusInvalidParameter);
    bad.length = 48;
    bad.object_name = 0;
    WD_CHECK_EQ(windroid::read_object_attributes(addr_of(bad), parsed),
                windroid::kStatusAccessViolation);

    GuestUnicodeString name;
    bad.object_name = addr_of(name);
    // Non-zero length with a NULL buffer.
    name.length = 4;
    name.maximum_length = 4;
    name.buffer = 0;
    WD_CHECK_EQ(windroid::read_object_attributes(addr_of(bad), parsed),
                windroid::kStatusAccessViolation);
    // Length larger than MaximumLength.
    name.length = 6;
    name.maximum_length = 4;
    WD_CHECK_EQ(windroid::read_object_attributes(addr_of(bad), parsed),
                windroid::kStatusInvalidParameter);
    // Odd byte length.
    name.length = 3;
    name.maximum_length = 4;
    WD_CHECK_EQ(windroid::read_object_attributes(addr_of(bad), parsed),
                windroid::kStatusObjectNameInvalid);
    // An empty name parses to an empty string.
    name.length = 0;
    name.maximum_length = 0;
    name.buffer = 0;
    WD_CHECK_EQ(windroid::read_object_attributes(addr_of(bad), parsed), windroid::kStatusSuccess);
    WD_CHECK_EQ(parsed.object_name, std::string());
}

// ===========================================================================
// NT path normalization
// ===========================================================================

WD_TEST(files_normalize_nt_path) {
    FilePath base;
    base.drive = 'c';  // lower-case on purpose; output is upper-case
    base.components = {"Users", "Tester"};
    FilePath result;

    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\C:\\Windows\\System32\\ntdll.dll", base, result),
                windroid::kStatusSuccess);
    WD_CHECK_EQ(result.drive, 'C');
    WD_CHECK_EQ(result.relative(), std::string("Windows/System32/ntdll.dll"));
    WD_CHECK_EQ(result.nt_path(), std::string("\\??\\C:\\Windows\\System32\\ntdll.dll"));

    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\z:\\Temp\\", base, result),
                windroid::kStatusSuccess);
    WD_CHECK_EQ(result.drive, 'Z');
    WD_CHECK_EQ(result.nt_path(), std::string("\\??\\Z:\\Temp"));

    WD_CHECK_EQ(windroid::normalize_nt_path("\\DosDevices\\D:\\a\\b", base, result),
                windroid::kStatusSuccess);
    WD_CHECK_EQ(result.nt_path(), std::string("\\??\\D:\\a\\b"));

    WD_CHECK_EQ(windroid::normalize_nt_path("\\\\?\\E:\\x", base, result),
                windroid::kStatusSuccess);
    WD_CHECK_EQ(result.nt_path(), std::string("\\??\\E:\\x"));

    // Absolute paths ignore the base directory.
    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\C:\\Other\\x", base, result),
                windroid::kStatusSuccess);
    WD_CHECK_EQ(result.relative(), std::string("Other/x"));

    // Relative names resolve against the base directory.
    WD_CHECK_EQ(windroid::normalize_nt_path("sub\\..\\file.txt", base, result),
                windroid::kStatusSuccess);
    WD_CHECK_EQ(result.nt_path(), std::string("\\??\\C:\\Users\\Tester\\file.txt"));

    WD_CHECK_EQ(windroid::normalize_nt_path(".", base, result), windroid::kStatusSuccess);
    WD_CHECK_EQ(result.nt_path(), std::string("\\??\\C:\\Users\\Tester"));

    WD_CHECK_EQ(windroid::normalize_nt_path("..\\..\\Windows", base, result),
                windroid::kStatusSuccess);
    WD_CHECK_EQ(result.nt_path(), std::string("\\??\\C:\\Windows"));

    // One leading separator is rooted at the base drive's root.
    WD_CHECK_EQ(windroid::normalize_nt_path("\\Windows\\win.ini", base, result),
                windroid::kStatusSuccess);
    WD_CHECK_EQ(result.nt_path(), std::string("\\??\\C:\\Windows\\win.ini"));

    // Forward slashes, duplicate separators, "." and a trailing separator.
    WD_CHECK_EQ(windroid::normalize_nt_path("/a//b/./c/", base, result),
                windroid::kStatusSuccess);
    WD_CHECK_EQ(result.relative(), std::string("a/b/c"));

    WD_CHECK_EQ(
        windroid::normalize_nt_path("\\??\\c:\\Users\\Tester\\..\\Tester\\.\\file.txt", base, result),
        windroid::kStatusSuccess);
    WD_CHECK_EQ(result.nt_path(), std::string("\\??\\C:\\Users\\Tester\\file.txt"));

    // Root spellings.
    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\C:\\", base, result),
                windroid::kStatusSuccess);
    WD_CHECK_EQ(result.components.size(), std::size_t{0});
    WD_CHECK_EQ(result.nt_path(), std::string("\\??\\C:\\"));
    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\C:", base, result),
                windroid::kStatusSuccess);
    WD_CHECK_EQ(result.nt_path(), std::string("\\??\\C:\\"));
    WD_CHECK_EQ(windroid::normalize_nt_path("\\", base, result), windroid::kStatusSuccess);
    WD_CHECK_EQ(result.nt_path(), std::string("\\??\\C:\\"));
    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\C:\\a\\b\\..", base, result),
                windroid::kStatusSuccess);
    WD_CHECK_EQ(result.relative(), std::string("a"));
    WD_CHECK_EQ(windroid::normalize_nt_path("C:\\", base, result), windroid::kStatusSuccess);
    WD_CHECK_EQ(result.nt_path(), std::string("\\??\\C:\\"));

    // ".." may not climb above the drive root (absolute or relative).
    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\C:\\..\\x", base, result),
                windroid::kStatusObjectPathInvalid);
    WD_CHECK_EQ(windroid::normalize_nt_path("..\\..\\..\\x", base, result),
                windroid::kStatusObjectPathInvalid);
    WD_CHECK_EQ(windroid::normalize_nt_path("\\..", base, result),
                windroid::kStatusObjectPathInvalid);
    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\C:\\a\\..\\..", base, result),
                windroid::kStatusObjectPathInvalid);
    WD_CHECK_EQ(
        windroid::normalize_nt_path("\\??\\C:\\a\\..\\..\\Windows\\System32", base, result),
        windroid::kStatusObjectPathInvalid);
    WD_CHECK_EQ(windroid::normalize_nt_path("a/../../../../b", base, result),
                windroid::kStatusObjectPathInvalid);

    // Invalid forms.
    WD_CHECK_EQ(windroid::normalize_nt_path("", base, result),
                windroid::kStatusObjectNameInvalid);
    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\", base, result),
                windroid::kStatusObjectNameInvalid);
    WD_CHECK_EQ(windroid::normalize_nt_path("C:relative", base, result),
                windroid::kStatusObjectNameInvalid);
    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\C:\\bad<name", base, result),
                windroid::kStatusObjectNameInvalid);
    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\C:\\a*b", base, result),
                windroid::kStatusObjectNameInvalid);
    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\C:\\a|b", base, result),
                windroid::kStatusObjectNameInvalid);
    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\C:\\a\"b", base, result),
                windroid::kStatusObjectNameInvalid);
    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\C:\\a?b", base, result),
                windroid::kStatusObjectNameInvalid);
    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\C:\\a>b", base, result),
                windroid::kStatusObjectNameInvalid);
    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\C:\\\\", base, result),
                windroid::kStatusSuccess);

    std::string control = "\\??\\C:\\a";
    control.push_back('\x01');
    control += "b";
    WD_CHECK_EQ(windroid::normalize_nt_path(control, base, result),
                windroid::kStatusObjectNameInvalid);

    std::string with_nul = "\\??\\C:\\a";
    with_nul.push_back('\0');
    with_nul += "b";
    WD_CHECK_EQ(windroid::normalize_nt_path(with_nul, base, result),
                windroid::kStatusObjectNameInvalid);

    // Unsupported namespaces (UNC, volume GUID, device) are reported as missing.
    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\UNC\\server\\share\\x", base, result),
                windroid::kStatusObjectPathNotFound);
    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\x",
                                            base, result),
                windroid::kStatusObjectPathNotFound);

    // Component length limit is 255 bytes.
    const std::string long_name(255, 'x');
    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\C:\\" + long_name, base, result),
                windroid::kStatusSuccess);
    WD_CHECK_EQ(result.components.size(), std::size_t{1});
    const std::string too_long_name(256, 'y');
    WD_CHECK_EQ(windroid::normalize_nt_path("\\??\\C:\\" + too_long_name, base, result),
                windroid::kStatusObjectNameInvalid);
}

// ===========================================================================
// Memory backend helpers + open/read via the service
// ===========================================================================

WD_TEST(files_memory_backend_helpers_and_open_read) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    WD_CHECK_EQ(memory.drive_letter(), 'C');
    WD_CHECK_EQ(memory.add_directory("docs"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("docs/readme.txt", "hello world"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("Root.TXT", "root"), windroid::kStatusSuccess);
    WD_CHECK(memory.contains("DOCS\\README.TXT"));
    WD_CHECK(memory.contains("docs"));
    WD_CHECK(!memory.contains("docs\\missing.txt"));
    WD_CHECK(!memory.contains("docs\\readme.txt\\child.txt"));

    std::string content;
    WD_CHECK_EQ(memory.read_file("Docs/Readme.TXT", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string("hello world"));
    WD_CHECK_EQ(memory.read_file("docs", content), windroid::kStatusFileIsADirectory);
    WD_CHECK_EQ(memory.read_file("nope.txt", content), windroid::kStatusObjectNameNotFound);
    WD_CHECK_EQ(memory.read_file("..\\escape.txt", content),
                windroid::kStatusObjectNameInvalid);

    // Direct population errors.
    WD_CHECK_EQ(memory.add_directory("docs/readme.txt"), windroid::kStatusObjectNameCollision);
    WD_CHECK_EQ(memory.add_file("docs/readme.txt/child.txt", "x"),
                windroid::kStatusObjectNameCollision);
    WD_CHECK_EQ(memory.add_file("..\\escape.txt", "x"), windroid::kStatusObjectNameInvalid);
    WD_CHECK_EQ(memory.add_file("", "x"), windroid::kStatusObjectNameInvalid);
    WD_CHECK_EQ(memory.add_directory(""), windroid::kStatusObjectNameInvalid);

    // add_file on an existing file replaces its content.
    WD_CHECK_EQ(memory.add_file("docs/readme.txt", "replaced"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.read_file("docs/readme.txt", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string("replaced"));
    WD_CHECK_EQ(memory.add_file("docs/readme.txt", "hello world"), windroid::kStatusSuccess);

    FileHarness h(std::move(backend));
    GuestPath path(u"\\??\\C:\\Docs\\README.TXT");
    u64 st = h.open(path, windroid::kFileGenericRead,
                    windroid::kFileShareRead | windroid::kFileShareWrite,
                    windroid::kFileSynchronousIoNonAlert);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    WD_CHECK_EQ(h.handle, u64{0x100});
    WD_CHECK(h.services.handle_is_open(h.handle));
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{1});
    const u64 file = h.handle;

    char buffer[32] = {};
    // ByteOffset == NULL: positioned read on a synchronous handle.
    st = h.read(file, buffer, 11, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 11);
    WD_CHECK_EQ(std::string(buffer, 11), std::string("hello world"));

    // Reading at EOF returns STATUS_END_OF_FILE with zero information.
    st = h.read(file, buffer, 4, nullptr);
    check_result(h, st, windroid::kStatusEndOfFile, 0);

    // A zero-length read succeeds without touching the position.
    st = h.read(file, nullptr, 0, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 0);

    // Close invalidates the handle.
    WD_CHECK_EQ(h.close(file), expected_status(windroid::kStatusSuccess));
    WD_CHECK(!h.services.handle_is_open(file));
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{0});
    st = h.read(file, buffer, 1, nullptr);
    check_result(h, st, windroid::kStatusInvalidHandle, 0);
    WD_CHECK_EQ(h.close(file), expected_status(windroid::kStatusInvalidHandle));
}

// ===========================================================================
// Dispositions
// ===========================================================================

WD_TEST(files_dispositions) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    WD_CHECK_EQ(memory.add_file("a/one.txt", "1"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_directory("dir"), windroid::kStatusSuccess);

    FileHarness h(std::move(backend));
    constexpr u32 kRW = windroid::kFileGenericRead | windroid::kFileGenericWrite;
    const u32 share = windroid::kFileShareRead | windroid::kFileShareWrite;
    const u32 sync = windroid::kFileSynchronousIoNonAlert;
    const u64 created = static_cast<u64>(OpenResult::Created);
    const u64 opened = static_cast<u64>(OpenResult::Opened);
    const u64 overwritten = static_cast<u64>(OpenResult::Overwritten);
    const u64 superseded = static_cast<u64>(OpenResult::Superseded);
    std::string content;

    // --- open on a missing file: OPEN and OVERWRITE fail ---
    GuestPath absent(u"\\??\\C:\\a\\absent.txt");
    u64 st = h.open(absent, kRW, share, sync);
    check_result(h, st, windroid::kStatusObjectNameNotFound, 0);
    WD_CHECK_EQ(h.handle, u64{0});
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{0});
    st = h.create(absent, kRW, share, windroid::kFileOpen, sync);
    check_result(h, st, windroid::kStatusObjectNameNotFound, 0);
    WD_CHECK_EQ(h.handle, u64{0});
    st = h.create(absent, kRW, share, windroid::kFileOverwrite, sync);
    check_result(h, st, windroid::kStatusObjectNameNotFound, 0);
    WD_CHECK_EQ(h.handle, u64{0});
    WD_CHECK(!memory.contains("a/absent.txt"));

    // --- OPEN_IF, OVERWRITE_IF and SUPERSEDE create missing files ---
    st = h.create(absent, kRW, share, windroid::kFileOpenIf, sync);
    check_result(h, st, windroid::kStatusSuccess, created);
    WD_CHECK(h.services.handle_is_open(h.handle));
    WD_CHECK(memory.contains("a/absent.txt"));
    WD_CHECK_EQ(memory.read_file("a/absent.txt", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string());
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    GuestPath absent2(u"\\??\\C:\\a\\absent2.txt");
    st = h.create(absent2, kRW, share, windroid::kFileOverwriteIf, sync);
    check_result(h, st, windroid::kStatusSuccess, created);
    WD_CHECK(memory.contains("a/absent2.txt"));
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    GuestPath absent3(u"\\??\\C:\\a\\absent3.txt");
    st = h.create(absent3, kRW, share, windroid::kFileSupersede, sync);
    check_result(h, st, windroid::kStatusSuccess, created);
    WD_CHECK(memory.contains("a/absent3.txt"));
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // --- CREATE on an existing file is a collision ---
    GuestPath one(u"\\??\\C:\\a\\one.txt");
    st = h.create(one, kRW, share, windroid::kFileCreate, sync);
    check_result(h, st, windroid::kStatusObjectNameCollision, 0);
    WD_CHECK_EQ(h.handle, u64{0});
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{0});
    WD_CHECK_EQ(memory.read_file("a/one.txt", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string("1"));

    // --- OPEN and OPEN_IF on an existing file open it unchanged ---
    st = h.open(one, kRW, share, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    st = h.create(one, kRW, share, windroid::kFileOpenIf, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    WD_CHECK_EQ(memory.read_file("a/one.txt", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string("1"));
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // --- OVERWRITE truncates and reports OVERWRITTEN ---
    st = h.create(one, kRW, share, windroid::kFileOverwrite, sync);
    check_result(h, st, windroid::kStatusSuccess, overwritten);
    WD_CHECK_EQ(memory.read_file("a/one.txt", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string());
    st = h.write(h.handle, "AQ", 2, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 2);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(memory.read_file("a/one.txt", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string("AQ"));

    // --- OVERWRITE_IF on an existing file truncates and reports OVERWRITTEN ---
    st = h.create(one, kRW, share, windroid::kFileOverwriteIf, sync);
    check_result(h, st, windroid::kStatusSuccess, overwritten);
    WD_CHECK_EQ(memory.read_file("a/one.txt", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string());
    st = h.write(h.handle, "B", 1, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 1);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(memory.read_file("a/one.txt", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string("B"));

    // --- SUPERSEDE truncates existing files and reports SUPERSEDED ---
    st = h.create(one, kRW, share, windroid::kFileSupersede, sync);
    check_result(h, st, windroid::kStatusSuccess, superseded);
    WD_CHECK_EQ(memory.read_file("a/one.txt", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string());
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // --- a fresh CREATE makes a new file ---
    GuestPath fresh(u"\\??\\C:\\a\\new.txt");
    st = h.create(fresh, kRW, share, windroid::kFileCreate, sync, windroid::kFileAttributeArchive);
    check_result(h, st, windroid::kStatusSuccess, created);
    st = h.write(h.handle, "N", 1, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 1);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    WD_CHECK(memory.contains("a/new.txt"));
    WD_CHECK_EQ(memory.read_file("a/new.txt", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string("N"));

    // --- directories under dispositions ---
    GuestPath dir(u"\\??\\C:\\dir");
    st = h.create(dir, kRW, share, windroid::kFileCreate, sync);
    check_result(h, st, windroid::kStatusFileIsADirectory, 0);
    st = h.create(dir, kRW, share, windroid::kFileCreate, sync, windroid::kFileAttributeDirectory);
    check_result(h, st, windroid::kStatusObjectNameCollision, 0);
    st = h.create(dir, kRW, share, windroid::kFileOverwrite, sync, windroid::kFileAttributeDirectory);
    check_result(h, st, windroid::kStatusFileIsADirectory, 0);
    st = h.create(dir, kRW, share, windroid::kFileOpenIf, sync, windroid::kFileAttributeDirectory);
    check_result(h, st, windroid::kStatusSuccess, opened);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    WD_CHECK(h.services.open_handle_count() == 0);
}

// ===========================================================================
// Directory create/open semantics, flags and options
// ===========================================================================

WD_TEST(files_directory_semantics) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    WD_CHECK_EQ(memory.add_directory("logs"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("logs/a.log", "x"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("plain.txt", "y"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_directory("empty"), windroid::kStatusSuccess);

    FileHarness h(std::move(backend));
    constexpr u32 kRW = windroid::kFileGenericRead | windroid::kFileGenericWrite;
    const u32 share = windroid::kFileShareRead | windroid::kFileShareWrite;
    const u32 sync = windroid::kFileSynchronousIoNonAlert;
    const u64 opened = static_cast<u64>(OpenResult::Opened);
    const u64 created = static_cast<u64>(OpenResult::Created);

    GuestPath logs(u"\\??\\C:\\logs");
    GuestPath plain(u"\\??\\C:\\plain.txt");
    GuestPath newdir(u"\\??\\C:\\newdir");
    GuestPath newdir2(u"\\??\\C:\\newdir2");
    GuestPath both_dir(u"\\??\\C:\\bothdir");
    GuestPath both_file(u"\\??\\C:\\both.txt");
    GuestPath empty(u"\\??\\C:\\empty");

    // A directory without FILE_DIRECTORY_FILE (and without backup intent) fails.
    u64 st = h.open(logs, kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusFileIsADirectory, 0);
    WD_CHECK_EQ(h.handle, u64{0});

    // With FILE_DIRECTORY_FILE it opens.
    st = h.open(logs, kRW, share, sync | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusSuccess, opened);
    WD_CHECK(h.services.open_handle_count() == 1);
    // StandardInformation of a directory: Directory byte at +21 is 1, EOF is 0.
    std::byte buffer[64] = {};
    st = h.query_info(h.handle, buffer, 24, 5);
    check_result(h, st, windroid::kStatusSuccess, 24);
    WD_CHECK_EQ(buffer[21], std::byte{1});
    WD_CHECK_EQ(u64_at(buffer, 8), u64{0});
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // Backup intent allows opening a directory without FILE_DIRECTORY_FILE.
    st = h.open(logs, kFileGenericRead, share, sync | windroid::kFileOpenForBackupIntent);
    check_result(h, st, windroid::kStatusSuccess, opened);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // Directory flag on an existing file.
    st = h.open(plain, kFileGenericRead, share, sync | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusNotADirectory, 0);
    // FILE_NON_DIRECTORY_FILE on an existing file is fine.
    st = h.open(plain, kFileGenericRead, share, sync | windroid::kFileNonDirectoryFile);
    check_result(h, st, windroid::kStatusSuccess, opened);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    // FILE_NON_DIRECTORY_FILE on a directory is rejected as a directory.
    st = h.open(logs, kFileGenericRead, share, sync | windroid::kFileNonDirectoryFile);
    check_result(h, st, windroid::kStatusFileIsADirectory, 0);

    // Directory created from FILE_ATTRIBUTE_DIRECTORY alone.
    st = h.create(newdir, kRW, share, windroid::kFileCreate, sync, windroid::kFileAttributeDirectory);
    check_result(h, st, windroid::kStatusSuccess, created);
    WD_CHECK(memory.contains("newdir"));
    st = h.query_info(h.handle, buffer, 24, 5);
    check_result(h, st, windroid::kStatusSuccess, 24);
    WD_CHECK_EQ(buffer[21], std::byte{1});
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // Directory created from FILE_DIRECTORY_FILE (create options) with OPEN_IF.
    st = h.create(newdir2, kRW, share, windroid::kFileOpenIf, sync | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusSuccess, created);
    WD_CHECK(memory.contains("newdir2"));
    st = h.query_info(h.handle, buffer, 24, 5);
    check_result(h, st, windroid::kStatusSuccess, 24);
    WD_CHECK_EQ(buffer[21], std::byte{1});
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // OPEN_IF on an existing directory opens it.
    st = h.open(empty, kFileGenericRead, share, sync | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusSuccess, opened);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // CREATE on an existing directory is a collision.
    st = h.create(newdir, kRW, share, windroid::kFileCreate, sync | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusObjectNameCollision, 0);

    // Conflicting directory flags / attributes are invalid parameters.
    st = h.open(logs, kRW, share, sync | windroid::kFileDirectoryFile | windroid::kFileNonDirectoryFile);
    check_result(h, st, windroid::kStatusInvalidParameter, 0);
    st = h.create(both_file, kRW, share, windroid::kFileCreate, sync | windroid::kFileDirectoryFile | windroid::kFileNonDirectoryFile);
    check_result(h, st, windroid::kStatusInvalidParameter, 0);
    st = h.create(both_dir, kRW, share, windroid::kFileCreate, sync | windroid::kFileNonDirectoryFile, windroid::kFileAttributeDirectory);
    check_result(h, st, windroid::kStatusInvalidParameter, 0);
    WD_CHECK(!memory.contains("both.txt"));
    WD_CHECK(!memory.contains("bothdir"));

    // Creating a file with the directory attribute over an existing file fails.
    st = h.create(plain, kRW, share, windroid::kFileCreate, sync, windroid::kFileAttributeDirectory);
    check_result(h, st, windroid::kStatusNotADirectory, 0);

    // FILE_DELETE_ON_CLOSE is not supported (reported, never silently ignored).
    st = h.open(plain, windroid::kFileGenericRead, share, sync | windroid::kFileDeleteOnClose);
    check_result(h, st, windroid::kStatusNotSupported, 0);
    WD_CHECK_EQ(h.handle, u64{0});
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{0});
}

// ===========================================================================
// Read / write positioning and current position
// ===========================================================================

WD_TEST(files_read_write_positions) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    FileHarness h(std::move(backend));
    constexpr u32 kRW = windroid::kFileGenericRead | windroid::kFileGenericWrite;
    const u32 share = windroid::kFileShareRead | windroid::kFileShareWrite;
    const u32 sync = windroid::kFileSynchronousIoNonAlert;

    GuestPath io(u"\\??\\C:\\io.bin");
    u64 st = h.create(io, kRW, share, windroid::kFileCreate, sync, windroid::kFileAttributeArchive);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Created));
    u64 file = h.handle;
    WD_CHECK_EQ(file, u64{0x100});

    // Write at the current position (ByteOffset == NULL); the position starts at 0.
    st = h.write(file, "abcdef", 6, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 6);

    // An explicit-offset write does not move the current position.
    const std::int64_t offset2 = 2;
    st = h.write(file, "XY", 2, &offset2);
    check_result(h, st, windroid::kStatusSuccess, 2);
    u64 position = 999;
    st = h.query_info(file, &position, 8, 14);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK_EQ(position, u64{6});

    // Writing at the current position (6) appends.
    st = h.write(file, "gh", 2, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 2);
    std::string content;
    WD_CHECK_EQ(memory.read_file("io.bin", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string("abXYefgh"));
    WD_CHECK_EQ(h.close(file), expected_status(windroid::kStatusSuccess));

    // Reopen; the position starts at 0 again for the new handle.
    st = h.open(io, kRW, share, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    file = h.handle;

    char buffer[32] = {};
    // Explicit-offset read leaves the position untouched (still 0).
    const std::int64_t offset0 = 0;
    st = h.read(file, buffer, 8, &offset0);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK_EQ(std::string(buffer, 8), std::string("abXYefgh"));
    st = h.query_info(file, &position, 8, 14);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK_EQ(position, u64{0});

    // Positioned read advances the position.
    st = h.read(file, buffer, 3, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 3);
    WD_CHECK_EQ(std::string(buffer, 3), std::string("abX"));
    st = h.query_info(file, &position, 8, 14);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK_EQ(position, u64{3});

    // Positioned write at 3; the position becomes 5 (and "XY" gets overwritten).
    st = h.write(file, "PQ", 2, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 2);
    st = h.query_info(file, &position, 8, 14);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK_EQ(position, u64{5});
    WD_CHECK_EQ(memory.read_file("io.bin", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string("abXPQfgh"));

    // A short read at an explicit offset inside the file.
    const std::int64_t offset6 = 6;
    st = h.read(file, buffer, 10, &offset6);
    check_result(h, st, windroid::kStatusSuccess, 2);
    WD_CHECK_EQ(std::string(buffer, 2), std::string("gh"));

    // Reads at or past EOF return STATUS_END_OF_FILE with zero information.
    const std::int64_t offset_eof = 8;
    st = h.read(file, buffer, 1, &offset_eof);
    check_result(h, st, windroid::kStatusEndOfFile, 0);
    const std::int64_t offset_far = 100;
    st = h.read(file, buffer, 4, &offset_far);
    check_result(h, st, windroid::kStatusEndOfFile, 0);

    // Explicit-offset write past EOF zero-fills the gap.
    const std::int64_t offset10 = 10;
    st = h.write(file, "Z", 1, &offset10);
    check_result(h, st, windroid::kStatusSuccess, 1);
    std::string expected("abXPQfgh", 8);
    expected.push_back('\0');
    expected.push_back('\0');
    expected.push_back('Z');
    WD_CHECK_EQ(memory.read_file("io.bin", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, expected);
    // The current position is still 5 (explicit offset), so reading 10 bytes at
    // offset 5 yields "fgh\0\0Z" (6 bytes).
    st = h.read(file, buffer, 10, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 6);
    WD_CHECK_EQ(std::string(buffer, 6), std::string("fgh\0\0Z", 6));
    st = h.query_info(file, &position, 8, 14);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK_EQ(position, u64{11});

    // Zero-length read/write at the current position succeed with information 0.
    st = h.read(file, nullptr, 0, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 0);
    st = h.write(file, nullptr, 0, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 0);
    st = h.query_info(file, &position, 8, 14);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK_EQ(position, u64{11});

    // Negative explicit offsets are rejected.
    const std::int64_t negative = -1;
    st = h.read(file, buffer, 1, &negative);
    check_result(h, st, windroid::kStatusInvalidParameter, 0);
    st = h.write(file, "x", 1, &negative);
    check_result(h, st, windroid::kStatusInvalidParameter, 0);
    st = h.query_info(file, &position, 8, 14);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK_EQ(position, u64{11});

    // NULL buffer with non-zero length is an access violation.
    st = h.read(file, nullptr, 1, nullptr);
    check_result(h, st, windroid::kStatusAccessViolation, 0);
    st = h.write(file, nullptr, 1, nullptr);
    check_result(h, st, windroid::kStatusAccessViolation, 0);
    WD_CHECK_EQ(memory.read_file("io.bin", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, expected);

    // A fresh handle starts at position 0 and reads the written data.
    WD_CHECK_EQ(h.close(file), expected_status(windroid::kStatusSuccess));
    st = h.open(io, kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    file = h.handle;
    st = h.read(file, buffer, 4, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 4);
    WD_CHECK_EQ(std::string(buffer, 4), std::string("abXP"));
    st = h.read(file, buffer, 20, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 7);
    WD_CHECK_EQ(std::string(buffer, 7), std::string("Qfgh\0\0Z", 7));
    st = h.query_info(file, &position, 8, 14);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK_EQ(position, u64{11});
    st = h.read(file, buffer, 1, nullptr);
    check_result(h, st, windroid::kStatusEndOfFile, 0);
    WD_CHECK_EQ(h.close(file), expected_status(windroid::kStatusSuccess));
}

// ===========================================================================
// Append-only handles, async (non-synchronous) handles
// ===========================================================================

WD_TEST(files_append_and_async_io) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    FileHarness h(std::move(backend));
    const u32 share = windroid::kFileShareRead | windroid::kFileShareWrite;
    const u32 sync = windroid::kFileSynchronousIoNonAlert;
    constexpr u32 kRW = windroid::kFileGenericRead | windroid::kFileGenericWrite;
    char buffer[32] = {};
    u64 position = 0;
    std::string content;

    // Prepare append.txt with sync read/write.
    GuestPath append(u"\\??\\C:\\append.txt");
    u64 st = h.create(append, kRW, share, windroid::kFileCreate, sync, windroid::kFileAttributeArchive);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Created));
    st = h.write(h.handle, "one", 3, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 3);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // Append-only handle: FILE_APPEND_DATA without FILE_WRITE_DATA.
    st = h.open(append, windroid::kFileAppendData | windroid::kFileReadData, share, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    u64 file = h.handle;
    // Positioned write appends at EOF even though the current position is 0.
    st = h.write(file, "two", 3, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 3);
    WD_CHECK_EQ(memory.read_file("append.txt", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string("onetwo"));
    st = h.query_info(file, &position, 8, 14);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK_EQ(position, u64{6});

    // Explicit offsets are ignored on append-only handles: always append.
    const std::int64_t offset0 = 0;
    const std::int64_t offset_hundred = 100;
    st = h.write(file, "!", 1, &offset0);
    check_result(h, st, windroid::kStatusSuccess, 1);
    WD_CHECK_EQ(memory.read_file("append.txt", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string("onetwo!"));
    st = h.write(file, "?", 1, &offset_hundred);
    check_result(h, st, windroid::kStatusSuccess, 1);
    WD_CHECK_EQ(memory.read_file("append.txt", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string("onetwo!?"));
    st = h.query_info(file, &position, 8, 14);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK_EQ(position, u64{8});
    st = h.read(file, buffer, 8, &offset0);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK_EQ(std::string(buffer, 8), std::string("onetwo!?"));
    WD_CHECK_EQ(h.close(file), expected_status(windroid::kStatusSuccess));

    // A normal read/write handle uses explicit offsets as given.
    st = h.open(append, kRW, share, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    file = h.handle;
    st = h.write(file, "1", 1, &offset0);
    check_result(h, st, windroid::kStatusSuccess, 1);
    st = h.write(file, "2", 1, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 1);
    WD_CHECK_EQ(memory.read_file("append.txt", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string("2netwo!?"));
    WD_CHECK_EQ(h.close(file), expected_status(windroid::kStatusSuccess));

    // --- asynchronous handle: no FILE_SYNCHRONOUS_IO_* option ---
    GuestPath async(u"\\??\\C:\\async.txt");
    st = h.create(async, kRW, share, windroid::kFileCreate, 0, windroid::kFileAttributeArchive);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Created));
    file = h.handle;
    st = h.write(file, "hello", 5, &offset0);
    check_result(h, st, windroid::kStatusSuccess, 5);
    // NULL ByteOffset is rejected without a synchronous handle; position stays 0.
    st = h.write(file, "x", 1, nullptr);
    check_result(h, st, windroid::kStatusInvalidParameter, 0);
    st = h.read(file, buffer, 5, &offset0);
    check_result(h, st, windroid::kStatusSuccess, 5);
    WD_CHECK_EQ(std::string(buffer, 5), std::string("hello"));
    st = h.read(file, buffer, 1, nullptr);
    check_result(h, st, windroid::kStatusInvalidParameter, 0);
    st = h.query_info(file, &position, 8, 14);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK_EQ(position, u64{0});
    WD_CHECK_EQ(memory.read_file("async.txt", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string("hello"));
    WD_CHECK_EQ(h.close(file), expected_status(windroid::kStatusSuccess));

    // Reopened through NtOpenFile without the synchronous option.
    st = h.open(async, windroid::kFileReadData, share, 0);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    file = h.handle;
    st = h.read(file, buffer, 1, nullptr);
    check_result(h, st, windroid::kStatusInvalidParameter, 0);
    st = h.read(file, buffer, 2, &offset0);
    check_result(h, st, windroid::kStatusSuccess, 2);
    WD_CHECK_EQ(std::string(buffer, 2), std::string("he"));
    WD_CHECK_EQ(h.close(file), expected_status(windroid::kStatusSuccess));
}

// ===========================================================================
// Access rights, generic mapping, invalid handles
// ===========================================================================

WD_TEST(files_access_rights_and_handles) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    WD_CHECK_EQ(memory.add_file("secret.txt", "secret data"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_directory("docs"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("docs/x.txt", "x"), windroid::kStatusSuccess);

    FileHarness h(std::move(backend));
    const u32 share = windroid::kFileShareRead | windroid::kFileShareWrite;
    const u32 sync = windroid::kFileSynchronousIoNonAlert;
    char buffer[32] = {};
    std::string content;
    const std::int64_t offset0 = 0;

    GuestPath secret(u"\\??\\C:\\secret.txt");
    GuestPath docs(u"\\??\\C:\\docs");

    // Write-only handle: reads are denied, writes work.
    u64 st = h.open(secret, windroid::kFileWriteData, share, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    u64 file = h.handle;
    st = h.read(file, buffer, 4, nullptr);
    check_result(h, st, windroid::kStatusAccessDenied, 0);
    st = h.write(file, "X", 1, &offset0);
    check_result(h, st, windroid::kStatusSuccess, 1);
    WD_CHECK_EQ(memory.read_file("secret.txt", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string("Xecret data"));
    st = h.query_info(file, &buffer[0], 4, 8);
    check_result(h, st, windroid::kStatusSuccess, 4);
    WD_CHECK_EQ(u32_at(buffer, 0), windroid::kFileWriteData);
    WD_CHECK_EQ(h.close(file), expected_status(windroid::kStatusSuccess));

    // Read-only handle: writes are denied, reads work.
    st = h.open(secret, windroid::kFileReadData, share, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    file = h.handle;
    st = h.write(file, "Y", 1, &offset0);
    check_result(h, st, windroid::kStatusAccessDenied, 0);
    st = h.read(file, buffer, 11, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 11);
    WD_CHECK_EQ(std::string(buffer, 11), std::string("Xecret data"));
    WD_CHECK_EQ(h.close(file), expected_status(windroid::kStatusSuccess));

    // DesiredAccess 0 opens a handle that can only be queried.
    st = h.open(secret, 0, share, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    file = h.handle;
    st = h.read(file, buffer, 1, nullptr);
    check_result(h, st, windroid::kStatusAccessDenied, 0);
    st = h.write(file, "Z", 1, &offset0);
    check_result(h, st, windroid::kStatusAccessDenied, 0);
    std::byte info_buffer[256] = {};
    st = h.query_info(file, info_buffer, 24, 5);
    check_result(h, st, windroid::kStatusSuccess, 24);
    WD_CHECK_EQ(u64_at(info_buffer, 8), u64{11});
    WD_CHECK_EQ(h.close(file), expected_status(windroid::kStatusSuccess));

    // GENERIC_* and MAXIMUM_ALLOWED expand to their specific rights.
    struct AccessCase {
        u32 requested;
        u32 expected;
    };
    const AccessCase access_cases[] = {
        {windroid::kFileGenericRead, windroid::kFileGenericReadRights},
        {windroid::kFileGenericWrite, windroid::kFileGenericWriteRights},
        {windroid::kFileGenericExecute, windroid::kFileGenericExecuteRights},
        {windroid::kFileGenericAll, windroid::kFileAllAccess},
        {windroid::kFileMaximumAllowed, windroid::kFileAllAccess},
        {windroid::kFileGenericRead | windroid::kFileGenericWrite,
         windroid::kFileGenericReadRights | windroid::kFileGenericWriteRights},
        {windroid::kFileGenericRead | windroid::kFileWriteData,
         windroid::kFileGenericReadRights | windroid::kFileWriteData},
    };
    for (const AccessCase& access_case : access_cases) {
        st = h.open(secret, access_case.requested, share, sync);
        check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
        std::byte access_buffer[4] = {};
        u64 query_status = h.query_info(h.handle, access_buffer, 4, 8);
        check_result(h, query_status, windroid::kStatusSuccess, 4);
        WD_CHECK_EQ(u32_at(access_buffer, 0), access_case.expected);
        WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    }

    // Directory access rights: listing requires FILE_READ_DATA / FILE_LIST_DIRECTORY.
    st = h.open(docs, 0, share, sync | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    u64 dir_handle = h.handle;
    st = h.query_dir(dir_handle, info_buffer, sizeof(info_buffer), 1);
    check_result(h, st, windroid::kStatusAccessDenied, 0);
    WD_CHECK_EQ(h.close(dir_handle), expected_status(windroid::kStatusSuccess));
    st = h.open(docs, windroid::kFileListDirectory, share, sync | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    dir_handle = h.handle;
    st = h.query_dir(dir_handle, info_buffer, sizeof(info_buffer), 1);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    WD_CHECK(h.iosb.information > 0);
    WD_CHECK_EQ(h.close(dir_handle), expected_status(windroid::kStatusSuccess));

    // Unknown / never-allocated handles.
    st = h.read(u64{0xDEADBEEF}, buffer, 1, nullptr);
    check_result(h, st, windroid::kStatusInvalidHandle, 0);
    st = h.write(u64{0xDEADBEEF}, "x", 1, nullptr);
    check_result(h, st, windroid::kStatusInvalidHandle, 0);
    st = h.query_info(u64{0xDEADBEEF}, info_buffer, 8, 14);
    check_result(h, st, windroid::kStatusInvalidHandle, 0);
    st = h.query_dir(u64{0xDEADBEEF}, info_buffer, sizeof(info_buffer), 1);
    check_result(h, st, windroid::kStatusInvalidHandle, 0);
    WD_CHECK_EQ(h.close(u64{0xDEADBEEF}), expected_status(windroid::kStatusInvalidHandle));
    WD_CHECK_EQ(h.close(0), expected_status(windroid::kStatusInvalidHandle));
    st = h.read(0, buffer, 1, nullptr);
    check_result(h, st, windroid::kStatusInvalidHandle, 0);
    // The next handle value is not valid before it is allocated.
    WD_CHECK(!h.services.handle_is_open(0x100));
    WD_CHECK(!h.services.handle_is_open(0x104));
    WD_CHECK(!h.services.handle_is_open(0));

    // A closed handle stops working for every operation.
    st = h.open(secret, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    file = h.handle;
    const u64 closed = file;
    WD_CHECK_EQ(h.close(file), expected_status(windroid::kStatusSuccess));
    WD_CHECK(!h.services.handle_is_open(closed));
    st = h.read(closed, buffer, 1, nullptr);
    check_result(h, st, windroid::kStatusInvalidHandle, 0);
    st = h.write(closed, "x", 1, &offset0);
    check_result(h, st, windroid::kStatusInvalidHandle, 0);
    st = h.query_info(closed, info_buffer, 8, 14);
    check_result(h, st, windroid::kStatusInvalidHandle, 0);
    st = h.query_dir(closed, info_buffer, sizeof(info_buffer), 1);
    check_result(h, st, windroid::kStatusInvalidHandle, 0);
    WD_CHECK_EQ(h.close(closed), expected_status(windroid::kStatusInvalidHandle));
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{0});
}

// ===========================================================================
// IOSB contract and NULL-pointer guards
// ===========================================================================

WD_TEST(files_iosb_and_null_guards) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    WD_CHECK_EQ(memory.add_file("f.txt", "data"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_directory("d"), windroid::kStatusSuccess);
    FileHarness h(std::move(backend));
    const u32 share = windroid::kFileShareAll;
    const u32 sync = windroid::kFileSynchronousIoNonAlert;

    GuestPath f(u"\\??\\C:\\f.txt");
    u64 st = h.open(f, windroid::kFileGenericRead | windroid::kFileGenericWrite, share, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    const u64 file = h.handle;

    char buffer[8] = {};
    std::byte dir_buffer[256] = {};
    std::int64_t offset = 0;

    // A NULL IOSB makes every IOSB-taking call return STATUS_ACCESS_VIOLATION
    // before any handle or argument is looked at.
    {
        SyscallCall call;
        call.arguments[0] = file;
        call.arguments[4] = 0;
        call.arguments[5] = addr_of_ptr(buffer);
        call.arguments[6] = 1;
        call.arguments[7] = addr_of(offset);
        WD_CHECK_EQ(h.services.nt_read_file(call), expected_status(windroid::kStatusAccessViolation));
    }
    {
        SyscallCall call;
        call.arguments[0] = file;
        call.arguments[4] = 0;
        call.arguments[5] = addr_of_ptr(buffer);
        call.arguments[6] = 1;
        call.arguments[7] = addr_of(offset);
        WD_CHECK_EQ(h.services.nt_write_file(call), expected_status(windroid::kStatusAccessViolation));
    }
    {
        SyscallCall call;
        call.arguments[0] = file;
        call.arguments[1] = 0;
        call.arguments[2] = addr_of_ptr(dir_buffer);
        call.arguments[3] = 8;
        call.arguments[4] = 14;
        WD_CHECK_EQ(h.services.nt_query_information_file(call),
                    expected_status(windroid::kStatusAccessViolation));
    }
    {
        SyscallCall call;
        call.arguments[0] = file;
        call.arguments[4] = 0;
        call.arguments[5] = addr_of_ptr(dir_buffer);
        call.arguments[6] = sizeof(dir_buffer);
        call.arguments[7] = 1;
        WD_CHECK_EQ(h.services.nt_query_directory_file(call),
                    expected_status(windroid::kStatusAccessViolation));
    }
    {
        // Also for a bad handle: the NULL IOSB check comes first.
        SyscallCall call;
        call.arguments[0] = 0xDEADBEEF;
        call.arguments[4] = 0;
        WD_CHECK_EQ(h.services.nt_read_file(call), expected_status(windroid::kStatusAccessViolation));
    }
    {
        GuestPath missing(u"\\??\\C:\\created.txt");
        h.begin_call();
        h.handle = 0;
        SyscallCall call;
        call.arguments[0] = addr_of(h.handle);
        call.arguments[1] = windroid::kFileGenericRead;
        call.arguments[2] = addr_of(missing.oa);
        call.arguments[3] = 0;  // IOSB == NULL
        call.arguments[7] = windroid::kFileCreate;
        WD_CHECK_EQ(h.services.nt_create_file(call), expected_status(windroid::kStatusAccessViolation));
        WD_CHECK_EQ(h.handle, u64{0});
    }
    {
        SyscallCall call;
        call.arguments[0] = 0;  // NULL handle output
        call.arguments[1] = windroid::kFileGenericRead;
        call.arguments[2] = addr_of(f.oa);
        call.arguments[3] = addr_of(h.iosb);
        call.arguments[7] = windroid::kFileOpen;
        h.begin_call();
        const u64 ret = h.services.nt_create_file(call);
        check_result(h, ret, windroid::kStatusAccessViolation, 0);
        call.arguments[0] = addr_of(h.handle);
        call.arguments[2] = 0;  // NULL OBJECT_ATTRIBUTES
        h.begin_call();
        const u64 ret2 = h.services.nt_create_file(call);
        check_result(h, ret2, windroid::kStatusAccessViolation, 0);
    }

    // NULL data buffer with a non-zero length is an access violation; with a
    // zero length it is a valid no-op.
    st = h.read(file, nullptr, 1, &offset);
    check_result(h, st, windroid::kStatusAccessViolation, 0);
    st = h.write(file, nullptr, 1, &offset);
    check_result(h, st, windroid::kStatusAccessViolation, 0);
    st = h.read(file, nullptr, 0, &offset);
    check_result(h, st, windroid::kStatusSuccess, 0);
    st = h.write(file, nullptr, 0, &offset);
    check_result(h, st, windroid::kStatusSuccess, 0);
    st = h.query_info(file, nullptr, 24, 5);
    check_result(h, st, windroid::kStatusAccessViolation, 0);

    // QueryDirectory on a directory with a NULL buffer.
    st = h.open(GuestPath(u"\\??\\C:\\d"), windroid::kFileReadData, share,
                sync | windroid::kFileDirectoryFile);
    // (temporary GuestPath is fine: h.open only needs it during the call)
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    const u64 dir_handle = h.handle;
    st = h.query_dir(dir_handle, nullptr, 64, 1);
    check_result(h, st, windroid::kStatusAccessViolation, 0);
    WD_CHECK_EQ(h.close(dir_handle), expected_status(windroid::kStatusSuccess));

    // A malformed OBJECT_ATTRIBUTES (Length != 48) is reported through the IOSB.
    GuestObjectAttributes bad_oa;
    bad_oa.length = 40;
    bad_oa.object_name = addr_of(h.iosb);  // not a UNICODE_STRING, but never read
    {
        SyscallCall call;
        h.begin_call();
        h.handle = 0;
        call.arguments[0] = addr_of(h.handle);
        call.arguments[1] = windroid::kFileGenericRead;
        call.arguments[2] = addr_of(bad_oa);
        call.arguments[3] = addr_of(h.iosb);
        call.arguments[7] = windroid::kFileOpen;
        const u64 ret = h.services.nt_create_file(call);
        check_result(h, ret, windroid::kStatusInvalidParameter, 0);
    }

    // Failed calls never allocate a handle.
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{1});
    WD_CHECK_EQ(h.close(file), expected_status(windroid::kStatusSuccess));
}

// ===========================================================================
// Query information classes
// ===========================================================================

WD_TEST(files_query_information_classes) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    WD_CHECK_EQ(memory.add_file("docs/info.txt", "hello"), windroid::kStatusSuccess);
    FileHarness h(std::move(backend));
    constexpr u32 kRW = windroid::kFileGenericRead | windroid::kFileGenericWrite;
    const u32 share = windroid::kFileShareAll;
    const u32 options = windroid::kFileWriteThrough | windroid::kFileSynchronousIoNonAlert;

    GuestPath info(u"\\??\\C:\\docs\\info.txt");
    u64 st = h.open(info, kRW, share, options);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    const u64 file = h.handle;
    const u32 expected_access =
        windroid::kFileGenericReadRights | windroid::kFileGenericWriteRights;
    const u32 expected_mode = windroid::kFileWriteThrough | windroid::kFileSynchronousIoNonAlert;
    std::byte buffer[512] = {};

    // FileBasicInformation (4): 40 bytes.
    st = h.query_info(file, buffer, 40, 4);
    check_result(h, st, windroid::kStatusSuccess, 40);
    WD_CHECK_EQ(u32_at(buffer, 32), static_cast<u32>(windroid::kFileAttributeArchive));
    WD_CHECK_EQ(u32_at(buffer, 36), u32{0});
    WD_CHECK(u64_at(buffer, 0) != 0);
    WD_CHECK_EQ(u64_at(buffer, 0), u64_at(buffer, 8));
    WD_CHECK_EQ(u64_at(buffer, 0), u64_at(buffer, 16));

    // FileStandardInformation (5): 24 bytes.
    st = h.query_info(file, buffer, 24, 5);
    check_result(h, st, windroid::kStatusSuccess, 24);
    WD_CHECK_EQ(u64_at(buffer, 0), u64{4096});  // AllocationSize
    WD_CHECK_EQ(u64_at(buffer, 8), u64{5});     // EndOfFile
    WD_CHECK_EQ(u32_at(buffer, 16), u32{1});    // NumberOfLinks
    WD_CHECK_EQ(buffer[20], std::byte{0});      // DeletePending
    WD_CHECK_EQ(buffer[21], std::byte{0});      // Directory

    // FileInternalInformation (6): 8 bytes, non-zero index.
    st = h.query_info(file, buffer, 8, 6);
    check_result(h, st, windroid::kStatusSuccess, 8);
    const u64 index_number = u64_at(buffer, 0);
    WD_CHECK(index_number != 0);

    // FileEaInformation (7): 4 bytes, zero.
    st = h.query_info(file, buffer, 4, 7);
    check_result(h, st, windroid::kStatusSuccess, 4);
    WD_CHECK_EQ(u32_at(buffer, 0), u32{0});

    // FileAccessInformation (8): the effective access mask.
    st = h.query_info(file, buffer, 4, 8);
    check_result(h, st, windroid::kStatusSuccess, 4);
    WD_CHECK_EQ(u32_at(buffer, 0), expected_access);

    // FileNameInformation (9): volume-relative "\docs\info.txt" (14 chars).
    std::byte name_buffer[256];
    std::memset(name_buffer, 0xA5, sizeof(name_buffer));
    st = h.query_info(file, name_buffer, sizeof(name_buffer), 9);
    check_result(h, st, windroid::kStatusSuccess, 4 + 28);
    WD_CHECK_EQ(u32_at(name_buffer, 0), u32{28});
    WD_CHECK_EQ(utf16_at(name_buffer + 4, 28), std::u16string(u"\\docs\\info.txt"));
    // Bytes beyond the returned information are untouched.
    WD_CHECK_EQ(name_buffer[32], std::byte{0xA5});

    // FilePositionInformation (14): 8 bytes, starts at 0.
    st = h.query_info(file, buffer, 8, 14);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK_EQ(u64_at(buffer, 0), u64{0});

    // FileModeInformation (16): 4 bytes = WriteThrough | SynchronousIoNonAlert.
    st = h.query_info(file, buffer, 4, 16);
    check_result(h, st, windroid::kStatusSuccess, 4);
    WD_CHECK_EQ(u32_at(buffer, 0), expected_mode);

    // FileAlignmentInformation (17): 4 bytes, zero.
    st = h.query_info(file, buffer, 4, 17);
    check_result(h, st, windroid::kStatusSuccess, 4);
    WD_CHECK_EQ(u32_at(buffer, 0), u32{0});

    // FileAllInformation (18): 100-byte fixed part + name.
    std::memset(buffer, 0x5A, sizeof(buffer));
    st = h.query_info(file, buffer, sizeof(buffer), 18);
    check_result(h, st, windroid::kStatusSuccess, 100 + 28);
    WD_CHECK_EQ(u64_at(buffer, 0), u64_at(buffer, 8));
    WD_CHECK_EQ(u32_at(buffer, 32), static_cast<u32>(windroid::kFileAttributeArchive));
    WD_CHECK_EQ(u64_at(buffer, 40), u64{4096});
    WD_CHECK_EQ(u64_at(buffer, 48), u64{5});
    WD_CHECK_EQ(u32_at(buffer, 56), u32{1});
    WD_CHECK_EQ(buffer[61], std::byte{0});
    WD_CHECK_EQ(u64_at(buffer, 64), index_number);
    WD_CHECK_EQ(u32_at(buffer, 72), u32{0});
    WD_CHECK_EQ(u32_at(buffer, 76), expected_access);
    WD_CHECK_EQ(u64_at(buffer, 80), u64{0});
    WD_CHECK_EQ(u32_at(buffer, 88), expected_mode);
    WD_CHECK_EQ(u32_at(buffer, 92), u32{0});
    WD_CHECK_EQ(u32_at(buffer, 96), u32{28});
    WD_CHECK_EQ(utf16_at(buffer + 100, 28), std::u16string(u"\\docs\\info.txt"));
    WD_CHECK_EQ(buffer[100 + 28], std::byte{0x5A});

    // FileEndOfFileInformation (20): 8 bytes.
    st = h.query_info(file, buffer, 8, 20);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK_EQ(u64_at(buffer, 0), u64{5});

    // FileNetworkOpenInformation (34): 56 bytes.
    st = h.query_info(file, buffer, 56, 34);
    check_result(h, st, windroid::kStatusSuccess, 56);
    WD_CHECK_EQ(u64_at(buffer, 0), u64_at(buffer, 8));
    WD_CHECK_EQ(u64_at(buffer, 32), u64{4096});
    WD_CHECK_EQ(u64_at(buffer, 40), u64{5});
    WD_CHECK_EQ(u32_at(buffer, 48), static_cast<u32>(windroid::kFileAttributeArchive));

    // FileAttributeTagInformation (35): 8 bytes.
    st = h.query_info(file, buffer, 8, 35);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK_EQ(u32_at(buffer, 0), static_cast<u32>(windroid::kFileAttributeArchive));
    WD_CHECK_EQ(u32_at(buffer, 4), u32{0});

    // Unsupported classes.
    st = h.query_info(file, buffer, 64, 0);
    check_result(h, st, windroid::kStatusInvalidInfoClass, 0);
    st = h.query_info(file, buffer, 64, 10);
    check_result(h, st, windroid::kStatusInvalidInfoClass, 0);
    st = h.query_info(file, buffer, 64, 999);
    check_result(h, st, windroid::kStatusInvalidInfoClass, 0);

    // Reading 2 bytes moves the position; FilePositionInformation / AllInformation
    // reflect it.
    char text[4] = {};
    st = h.read(file, text, 2, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 2);
    WD_CHECK_EQ(std::string(text, 2), std::string("he"));
    st = h.query_info(file, buffer, 8, 14);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK_EQ(u64_at(buffer, 0), u64{2});
    st = h.query_info(file, buffer, sizeof(buffer), 18);
    check_result(h, st, windroid::kStatusSuccess, 100 + 28);
    WD_CHECK_EQ(u64_at(buffer, 80), u64{2});
    WD_CHECK_EQ(h.close(file), expected_status(windroid::kStatusSuccess));

    // Directory handle: StandardInformation has Directory = 1; name is "\docs".
    GuestPath docs(u"\\??\\C:\\docs");
    st = h.open(docs, windroid::kFileReadData, share,
                options | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    const u64 dir_handle = h.handle;
    st = h.query_info(dir_handle, buffer, 24, 5);
    check_result(h, st, windroid::kStatusSuccess, 24);
    WD_CHECK_EQ(buffer[21], std::byte{1});
    WD_CHECK_EQ(u64_at(buffer, 8), u64{0});
    st = h.query_info(dir_handle, name_buffer, sizeof(name_buffer), 9);
    check_result(h, st, windroid::kStatusSuccess, 4 + 10);
    WD_CHECK_EQ(u32_at(name_buffer, 0), u32{10});
    WD_CHECK_EQ(utf16_at(name_buffer + 4, 10), std::u16string(u"\\docs"));
    WD_CHECK_EQ(h.close(dir_handle), expected_status(windroid::kStatusSuccess));

    // Drive root: name is a single backslash.
    GuestPath root(u"\\??\\C:\\");
    st = h.open(root, windroid::kFileReadData, share, options | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    const u64 root_handle = h.handle;
    std::memset(name_buffer, 0, sizeof(name_buffer));
    st = h.query_info(root_handle, name_buffer, sizeof(name_buffer), 9);
    check_result(h, st, windroid::kStatusSuccess, 4 + 2);
    WD_CHECK_EQ(u32_at(name_buffer, 0), u32{2});
    WD_CHECK_EQ(utf16_at(name_buffer + 4, 2), std::u16string(u"\\"));
    WD_CHECK_EQ(h.close(root_handle), expected_status(windroid::kStatusSuccess));
}

// ===========================================================================
// Query information buffer boundaries
// ===========================================================================

WD_TEST(files_query_information_buffer_edges) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    WD_CHECK_EQ(memory.add_file("docs/info.txt", "hello"), windroid::kStatusSuccess);
    FileHarness h(std::move(backend));
    GuestPath info(u"\\??\\C:\\docs\\info.txt");
    u64 st = h.open(info, windroid::kFileReadData, windroid::kFileShareAll,
                    windroid::kFileSynchronousIoNonAlert);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    const u64 file = h.handle;
    std::byte buffer[256];

    // Fixed-size classes shorter than their structure return INFO_LENGTH_MISMATCH
    // and zero information.
    struct ShortCase {
        u32 info_class;
        u32 structure_size;
    };
    const ShortCase short_cases[] = {{4, 40}, {5, 24}, {6, 8}, {7, 4}, {8, 4}, {14, 8}, {16, 4},
                                     {17, 4}, {20, 8}, {34, 56}, {35, 8}};
    for (const ShortCase& short_case : short_cases) {
        std::memset(buffer, 0xCC, sizeof(buffer));
        st = h.query_info(file, buffer, short_case.structure_size - 1, short_case.info_class);
        check_result(h, st, windroid::kStatusInfoLengthMismatch, 0);
    }
    // FileAllInformation with one byte too few (100 + 28 = 128).
    st = h.query_info(file, buffer, 127, 18);
    check_result(h, st, windroid::kStatusInfoLengthMismatch, 0);
    st = h.query_info(file, buffer, 99, 18);
    check_result(h, st, windroid::kStatusInfoLengthMismatch, 0);

    // FileNameInformation needs at least 4 bytes for FileNameLength.
    std::memset(buffer, 0xCC, sizeof(buffer));
    st = h.query_info(file, buffer, 3, 9);
    check_result(h, st, windroid::kStatusInfoLengthMismatch, 0);
    st = h.query_info(file, buffer, 0, 9);
    check_result(h, st, windroid::kStatusInfoLengthMismatch, 0);

    // Too small for the whole name: STATUS_BUFFER_OVERFLOW, Information = 4,
    // only FileNameLength (28) is written.
    const u32 name_byte_count = 28;
    const u32 small_lengths[] = {4, 20, 27};
    for (const u32 small : small_lengths) {
        std::memset(buffer, 0xCC, sizeof(buffer));
        st = h.query_info(file, buffer, small, 9);
        check_result(h, st, windroid::kStatusBufferOverflow, 4);
        WD_CHECK_EQ(u32_at(buffer, 0), name_byte_count);
        // Nothing beyond the 4-byte length field was touched.
        for (std::size_t i = 4; i < sizeof(buffer); ++i) {
            if (buffer[i] != std::byte{0xCC}) {
                WD_CHECK(false);
                break;
            }
        }
    }

    // Exact fit and larger buffer: success with Information = 4 + name bytes.
    std::memset(buffer, 0xCC, sizeof(buffer));
    st = h.query_info(file, buffer, 32, 9);
    check_result(h, st, windroid::kStatusSuccess, 32);
    WD_CHECK_EQ(u32_at(buffer, 0), name_byte_count);
    WD_CHECK_EQ(utf16_at(buffer + 4, name_byte_count), std::u16string(u"\\docs\\info.txt"));
    WD_CHECK_EQ(buffer[32], std::byte{0xCC});
    WD_CHECK_EQ(buffer[33], std::byte{0xCC});

    // NULL buffer is an access violation.
    st = h.query_info(file, nullptr, 24, 5);
    check_result(h, st, windroid::kStatusAccessViolation, 0);
    WD_CHECK_EQ(h.close(file), expected_status(windroid::kStatusSuccess));
}

// ===========================================================================
// Directory query: paging, buffer limits, single entry, restart
// ===========================================================================

WD_TEST(files_query_directory_paging) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    WD_CHECK_EQ(memory.add_directory("dir"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("dir/alpha.txt", "a"), windroid::kStatusSuccess);       // 1 byte
    WD_CHECK_EQ(memory.add_file("dir/Beta.txt", "bb"), windroid::kStatusSuccess);       // 2 bytes
    WD_CHECK_EQ(memory.add_file("dir/gamma.log", "ccc"), windroid::kStatusSuccess);     // 3 bytes
    WD_CHECK_EQ(memory.add_file("dir/sub/note.txt", "n"), windroid::kStatusSuccess);    // dir "sub"

    FileHarness h(std::move(backend));
    GuestPath dir(u"\\??\\C:\\dir");
    u64 st = h.open(dir, windroid::kFileGenericRead, windroid::kFileShareAll,
                    windroid::kFileDirectoryFile | windroid::kFileSynchronousIoNonAlert);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    const u64 handle = h.handle;

    std::byte big[1024];
    bool well_formed = false;

    // Whole listing in one call: "." ".." then case-fold-sorted children.
    std::memset(big, 0x5A, sizeof(big));
    st = h.query_dir(handle, big, sizeof(big), 1);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    std::vector<DirRecord> records = parse_directory(big, static_cast<std::size_t>(h.iosb.information), false, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u".", u"..", u"alpha.txt", u"Beta.txt", u"gamma.log", u"sub"});
    if (records.size() == 6) {
        // Record offsets and contents.
        WD_CHECK_EQ(records[0].offset, std::size_t{0});
        WD_CHECK_EQ(records[0].next_offset, u32{72});
        WD_CHECK_EQ(records[1].offset, std::size_t{72});
        WD_CHECK_EQ(records[1].next_offset, u32{72});
        WD_CHECK_EQ(records[2].offset, std::size_t{144});
        WD_CHECK_EQ(records[2].next_offset, u32{88});
        WD_CHECK_EQ(records[3].offset, std::size_t{232});
        WD_CHECK_EQ(records[3].next_offset, u32{80});
        WD_CHECK_EQ(records[4].offset, std::size_t{312});
        WD_CHECK_EQ(records[4].next_offset, u32{88});
        WD_CHECK_EQ(records[5].offset, std::size_t{400});
        WD_CHECK_EQ(records[5].next_offset, u32{0});
        // Information is the unpadded end of the last record.
        WD_CHECK_EQ(h.iosb.information, u64{470});
        WD_CHECK_EQ(records[0].attributes, static_cast<u32>(windroid::kFileAttributeDirectory));
        WD_CHECK_EQ(records[5].attributes, static_cast<u32>(windroid::kFileAttributeDirectory));
        WD_CHECK_EQ(records[2].attributes, static_cast<u32>(windroid::kFileAttributeArchive));
        WD_CHECK_EQ(records[2].name_length, u32{18});
        WD_CHECK_EQ(records[2].end_of_file, u64{1});
        WD_CHECK_EQ(records[2].allocation_size, u64{4096});
        WD_CHECK_EQ(records[3].end_of_file, u64{2});
        WD_CHECK_EQ(records[4].end_of_file, u64{3});
        WD_CHECK_EQ(records[5].end_of_file, u64{0});
        WD_CHECK_EQ(records[5].allocation_size, u64{0});
        WD_CHECK(records[2].file_index != 0);
        WD_CHECK(records[5].file_index != 0);
        WD_CHECK(records[5].file_index != records[2].file_index);
        WD_CHECK(records[0].file_index != 0);  // "." carries the directory's index
        WD_CHECK(records[1].file_index == 0);  // ".." is synthetic
    }

    // The cursor is exhausted: the next call returns STATUS_NO_MORE_FILES and
    // leaves the buffer untouched.
    std::byte untouched[256];
    std::memset(untouched, 0x5A, sizeof(untouched));
    st = h.query_dir(handle, untouched, sizeof(untouched), 1);
    check_result(h, st, windroid::kStatusNoMoreFiles, 0);
    for (const std::byte value : untouched) {
        if (value != std::byte{0x5A}) {
            WD_CHECK(false);
            break;
        }
    }

    // --- explicit restart with pattern "*" ---
    GuestPattern star(u"*");
    st = h.query_dir(handle, big, sizeof(big), 1, 0, &star.name, 1);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    records = parse_directory(big, static_cast<std::size_t>(h.iosb.information), false, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u".", u"..", u"alpha.txt", u"Beta.txt", u"gamma.log", u"sub"});
    st = h.query_dir(handle, big, sizeof(big), 1);
    check_result(h, st, windroid::kStatusNoMoreFiles, 0);

    // --- pattern "*.txt" ---
    GuestPattern txt(u"*.txt");
    st = h.query_dir(handle, big, sizeof(big), 1, 0, &txt.name, 1);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    records = parse_directory(big, static_cast<std::size_t>(h.iosb.information), false, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u"alpha.txt", u"Beta.txt"});
    st = h.query_dir(handle, big, sizeof(big), 1);
    check_result(h, st, windroid::kStatusNoMoreFiles, 0);

    // --- ReturnSingleEntry (ext[8]) yields one record per call ---
    std::byte single_buf[512];
    st = h.query_dir(handle, single_buf, sizeof(single_buf), 1, 1, &txt.name, 1);
    check_result(h, st, windroid::kStatusSuccess, 64 + 18);  // alpha.txt unpadded
    records = parse_directory(single_buf, static_cast<std::size_t>(h.iosb.information), false, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u"alpha.txt"});
    st = h.query_dir(handle, single_buf, sizeof(single_buf), 1, 1);
    check_result(h, st, windroid::kStatusSuccess, 64 + 16);  // Beta.txt
    records = parse_directory(single_buf, static_cast<std::size_t>(h.iosb.information), false, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u"Beta.txt"});
    st = h.query_dir(handle, single_buf, sizeof(single_buf), 1, 1);
    check_result(h, st, windroid::kStatusNoMoreFiles, 0);

    // --- paging across several calls with a 232-byte buffer ---
    // Call 1: "." (72) + ".." (72) + "alpha.txt" (offset 144, record 82 <= 88).
    // "Beta.txt" (needs 80) does not fit after offset 232.
    std::byte page[232];
    std::memset(page, 0, sizeof(page));
    st = h.query_dir(handle, page, sizeof(page), 1, 0, &star.name, 1);
    check_result(h, st, windroid::kStatusSuccess, 144 + 82);
    records = parse_directory(page, static_cast<std::size_t>(h.iosb.information), false, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u".", u"..", u"alpha.txt"});
    if (records.size() == 3) {
        WD_CHECK_EQ(records[0].next_offset, u32{72});
        WD_CHECK_EQ(records[1].next_offset, u32{72});
        WD_CHECK_EQ(records[2].next_offset, u32{0});
    }
    // Call 2: "Beta.txt" at 0 (80) + "gamma.log" at 80 (82); "sub" at 168 (70)
    // would need 238 > 232, so it is left for the next call.
    st = h.query_dir(handle, page, sizeof(page), 1);
    check_result(h, st, windroid::kStatusSuccess, 80 + 82);
    records = parse_directory(page, static_cast<std::size_t>(h.iosb.information), false, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u"Beta.txt", u"gamma.log"});
    if (records.size() == 2) {
        WD_CHECK_EQ(records[0].next_offset, u32{80});
        WD_CHECK_EQ(records[1].next_offset, u32{0});
    }
    // Call 3: "sub" at 0 (64 + 6 = 70).
    st = h.query_dir(handle, page, sizeof(page), 1);
    check_result(h, st, windroid::kStatusSuccess, 70);
    records = parse_directory(page, static_cast<std::size_t>(h.iosb.information), false, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u"sub"});
    // Call 4: exhausted.
    st = h.query_dir(handle, page, sizeof(page), 1);
    check_result(h, st, windroid::kStatusNoMoreFiles, 0);

    // --- the first matching record not fitting is INFO_LENGTH_MISMATCH and
    // leaves the cursor where it was ---
    GuestPattern alpha_only(u"alpha.txt");
    std::byte tiny[20];
    std::memset(tiny, 0xCC, sizeof(tiny));
    st = h.query_dir(handle, tiny, sizeof(tiny), 1, 0, &alpha_only.name, 1);
    check_result(h, st, windroid::kStatusInfoLengthMismatch, 0);
    // Nothing was written to the tiny buffer.
    for (const std::byte value : tiny) {
        if (value != std::byte{0xCC}) {
            WD_CHECK(false);
            break;
        }
    }
    // The same call with a sufficient buffer still returns alpha.txt.
    st = h.query_dir(handle, single_buf, sizeof(single_buf), 1);
    check_result(h, st, windroid::kStatusSuccess, 64 + 18);
    records = parse_directory(single_buf, static_cast<std::size_t>(h.iosb.information), false, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u"alpha.txt"});
    st = h.query_dir(handle, single_buf, sizeof(single_buf), 1);
    check_result(h, st, windroid::kStatusNoMoreFiles, 0);

    // --- a pattern that matches nothing ---
    GuestPattern none(u"*.bin");
    std::memset(single_buf, 0x33, sizeof(single_buf));
    st = h.query_dir(handle, single_buf, sizeof(single_buf), 1, 0, &none.name, 1);
    check_result(h, st, windroid::kStatusNoMoreFiles, 0);
    for (const std::byte value : single_buf) {
        if (value != std::byte{0x33}) {
            WD_CHECK(false);
            break;
        }
    }

    WD_CHECK_EQ(h.close(handle), expected_status(windroid::kStatusSuccess));
}

// ===========================================================================
// Directory query: wildcard patterns and restart/FileName state
// ===========================================================================

WD_TEST(files_query_directory_patterns_and_restart) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    WD_CHECK_EQ(memory.add_directory("p"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("p/a.txt", "7"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("p/dir.txt/inner.txt", "6"), windroid::kStatusSuccess);  // dir "dir.txt"
    WD_CHECK_EQ(memory.add_file("p/notes.md", "4444"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("p/one.txt", "1"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("p/README.TXT", "55555"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("p/three.log", "333"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("p/two.txt", "22"), windroid::kStatusSuccess);

    FileHarness h(std::move(backend));
    GuestPath dir(u"\\??\\C:\\p");
    u64 st = h.open(dir, windroid::kFileGenericRead, windroid::kFileShareAll,
                    windroid::kFileDirectoryFile | windroid::kFileSynchronousIoNonAlert);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    const u64 handle = h.handle;

    std::byte buffer[1024];
    bool well_formed = false;
    auto list = [&](const GuestUnicodeString* pattern, u32 single, u32 restart, std::vector<DirRecord>& out) -> u64 {
        std::memset(buffer, 0x00, sizeof(buffer));
        const u64 status = h.query_dir(handle, buffer, sizeof(buffer), 1, single, pattern, restart);
        if (status == windroid::kStatusSuccess) {
            out = parse_directory(buffer, static_cast<std::size_t>(h.iosb.information), false, well_formed);
            WD_CHECK(well_formed);
        } else {
            out.clear();
        }
        return status;
    };

    std::vector<DirRecord> records;

    // Whole directory with "*": "." ".." then all children in folded order.
    GuestPattern star(u"*");
    st = list(&star.name, 0, 1, records);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    check_names(records, {u".", u"..", u"a.txt", u"dir.txt", u"notes.md", u"one.txt", u"README.TXT",
                          u"three.log", u"two.txt"});
    // The directory entry keeps its directory attribute.
    if (records.size() == 9) {
        WD_CHECK_EQ(records[3].attributes, static_cast<u32>(windroid::kFileAttributeDirectory));
        WD_CHECK_EQ(records[2].attributes, static_cast<u32>(windroid::kFileAttributeArchive));
        WD_CHECK_EQ(records[2].end_of_file, u64{1});
        WD_CHECK_EQ(records[3].end_of_file, u64{0});
    }

    // "*.txt" matches four files regardless of case; directories match too.
    GuestPattern txt(u"*.txt");
    st = list(&txt.name, 0, 1, records);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    check_names(records, {u"a.txt", u"dir.txt", u"one.txt", u"README.TXT", u"two.txt"});

    // "?.txt" matches exactly five-character names.
    GuestPattern one_char(u"?.txt");
    st = list(&one_char.name, 0, 1, records);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    check_names(records, {u"a.txt"});

    // "?.*" matches every two-character-or-more name whose first character is
    // followed by a dot: the synthetic ".." entry plus "a.txt".
    GuestPattern q_dot(u"?.*");
    st = list(&q_dot.name, 0, 1, records);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    check_names(records, {u"..", u"a.txt"});

    // "dir.*" finds the directory named dir.txt.
    GuestPattern dir_dot(u"dir.*");
    st = list(&dir_dot.name, 0, 1, records);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    check_names(records, {u"dir.txt"});
    if (records.size() == 1) {
        WD_CHECK_EQ(records[0].attributes, static_cast<u32>(windroid::kFileAttributeDirectory));
    }

    // "*.log" and a case-insensitive literal name.
    GuestPattern log(u"*.log");
    st = list(&log.name, 0, 1, records);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    check_names(records, {u"three.log"});

    GuestPattern literal(u"readme.txt");
    st = list(&literal.name, 0, 1, records);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    check_names(records, {u"README.TXT"});

    // "?" never matches across the dot; "*" matches any run including none.
    GuestPattern question_all(u"????");
    st = list(&question_all.name, 0, 1, records);
    check_result(h, st, windroid::kStatusNoMoreFiles, 0);

    // --- FileName is only consulted when enumerating (first call or restart) ---
    // Restart with "*.txt", single entry: first match is "a.txt".
    st = list(&txt.name, 1, 1, records);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    check_names(records, {u"a.txt"});
    WD_CHECK_EQ(h.iosb.information, u64{64 + 10});
    // Next call: no restart, pattern "*.log" is ignored, enumeration continues
    // within the "*.txt" snapshot.
    st = list(&log.name, 1, 0, records);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    check_names(records, {u"dir.txt"});

    // Restart without FileName keeps the previous pattern ("*.txt").
    st = list(nullptr, 0, 1, records);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    check_names(records, {u"a.txt", u"dir.txt", u"one.txt", u"README.TXT", u"two.txt"});

    // Restart with "*" replaces the pattern again: every entry is listed.
    st = list(&star.name, 0, 1, records);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    check_names(records, {u".", u"..", u"a.txt", u"dir.txt", u"notes.md", u"one.txt", u"README.TXT",
                          u"three.log", u"two.txt"});

    // An empty FileName pattern matches nothing.
    GuestPattern empty(u"");
    st = list(&empty.name, 0, 1, records);
    check_result(h, st, windroid::kStatusNoMoreFiles, 0);
    // ... and a restart without FileName keeps the empty pattern.
    st = list(nullptr, 0, 1, records);
    check_result(h, st, windroid::kStatusNoMoreFiles, 0);
    // Restoring "*" works.
    st = list(&star.name, 0, 1, records);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    WD_CHECK_EQ(records.size(), std::size_t{9});

    WD_CHECK_EQ(h.close(handle), expected_status(windroid::kStatusSuccess));
}

// ===========================================================================
// FileBothDirectoryInformation and directory query error paths
// ===========================================================================

WD_TEST(files_query_directory_both_and_errors) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    WD_CHECK_EQ(memory.add_directory("b"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("b/file.txt", "abc"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("b/folder/x.txt", "x"), windroid::kStatusSuccess);
    FileHarness h(std::move(backend));
    const u32 share = windroid::kFileShareAll;
    const u32 sync = windroid::kFileSynchronousIoNonAlert;

    GuestPath dir(u"\\??\\C:\\b");
    u64 st = h.open(dir, windroid::kFileGenericRead, share, sync | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    const u64 handle = h.handle;

    std::byte buffer[1024];
    bool well_formed = false;
    GuestPattern star(u"*");
    std::memset(buffer, 0, sizeof(buffer));
    st = h.query_dir(handle, buffer, sizeof(buffer), 3, 0, &star.name, 1);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    std::vector<DirRecord> records = parse_directory(buffer, static_cast<std::size_t>(h.iosb.information), true, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u".", u"..", u"file.txt", u"folder"});
    if (records.size() == 4) {
        // Layout: "." 94+2=96; ".." 94+4=98 -> aligned 104 (placed at 96);
        // "file.txt" at 200 (94+16=110 -> aligned 112); "folder" at 312
        // (94+12=106); information = 312 + 106 = 418.
        WD_CHECK_EQ(records[0].offset, std::size_t{0});
        WD_CHECK_EQ(records[0].next_offset, u32{96});
        WD_CHECK_EQ(records[1].offset, std::size_t{96});
        WD_CHECK_EQ(records[1].next_offset, u32{104});
        WD_CHECK_EQ(records[2].offset, std::size_t{200});
        WD_CHECK_EQ(records[2].next_offset, u32{112});
        WD_CHECK_EQ(records[3].offset, std::size_t{312});
        WD_CHECK_EQ(records[3].next_offset, u32{0});
        WD_CHECK_EQ(h.iosb.information, u64{418});
        WD_CHECK_EQ(records[2].end_of_file, u64{3});
        WD_CHECK_EQ(records[2].attributes, static_cast<u32>(windroid::kFileAttributeArchive));
        WD_CHECK_EQ(records[3].attributes, static_cast<u32>(windroid::kFileAttributeDirectory));
        // FileBothDirectoryInformation extras: EaSize at +64, ShortNameLength at
        // +68, ShortName[12] at +70 (all zero), name at +94.
        const std::size_t file_offset = records[2].offset;
        WD_CHECK_EQ(u32_at(buffer + file_offset, 64), u32{0});  // EaSize
        WD_CHECK_EQ(buffer[file_offset + 68], std::byte{0});     // ShortNameLength
        for (std::size_t i = 70; i < 82; ++i) {
            WD_CHECK_EQ(buffer[file_offset + i], std::byte{0});
        }
        WD_CHECK_EQ(utf16_at(buffer + file_offset + 94, 16), std::u16string(u"file.txt"));
        // Padding between the end of a record and the next record is zeroed.
        WD_CHECK_EQ(buffer[records[2].offset + 94 + 16], std::byte{0});
        WD_CHECK_EQ(buffer[records[2].offset + 94 + 17], std::byte{0});
    }
    // Exhausted.
    st = h.query_dir(handle, buffer, sizeof(buffer), 3);
    check_result(h, st, windroid::kStatusNoMoreFiles, 0);

    // Single FileBothDirectoryInformation entry.
    GuestPattern file_only(u"file.txt");
    std::memset(buffer, 0xEE, sizeof(buffer));
    st = h.query_dir(handle, buffer, sizeof(buffer), 3, 1, &file_only.name, 1);
    check_result(h, st, windroid::kStatusSuccess, 94 + 16);
    records = parse_directory(buffer, static_cast<std::size_t>(h.iosb.information), true, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u"file.txt"});
    if (records.size() == 1) {
        WD_CHECK_EQ(records[0].next_offset, u32{0});
        WD_CHECK_EQ(records[0].offset, std::size_t{0});
    }
    WD_CHECK_EQ(buffer[94 + 16], std::byte{0xEE});

    // "." with "*" and ReturnSingleEntry.
    st = h.query_dir(handle, buffer, sizeof(buffer), 3, 1, &star.name, 1);
    check_result(h, st, windroid::kStatusSuccess, 96);
    records = parse_directory(buffer, static_cast<std::size_t>(h.iosb.information), true, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u"."});

    // --- error classes for query directory ---
    std::memset(buffer, 0, sizeof(buffer));
    const u32 bad_classes[] = {0, 4, 12, 37, 999};
    for (const u32 bad_class : bad_classes) {
        st = h.query_dir(handle, buffer, sizeof(buffer), bad_class);
        check_result(h, st, windroid::kStatusInvalidInfoClass, 0);
    }

    // --- NtQueryDirectoryFileEx and FileFullDirectoryInformation ---
    // QueryFlags = SL_RESTART_SCAN | SL_RETURN_SINGLE_ENTRY returns one
    // record per call, independent of the old boolean stack arguments.
    const u32 restart_single = 0x1u | 0x2u;
    std::memset(buffer, 0xCC, sizeof(buffer));
    st = h.query_dir_ex(handle, buffer, sizeof(buffer), 3, restart_single, &star.name);
    check_result(h, st, windroid::kStatusSuccess, 96);
    records = parse_directory(buffer, static_cast<std::size_t>(h.iosb.information), true, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u"."});

    // QueryFlags = SL_RETURN_SINGLE_ENTRY only: continue from the cursor.
    st = h.query_dir_ex(handle, buffer, sizeof(buffer), 3, 0x2u);
    check_result(h, st, windroid::kStatusSuccess, 98);
    records = parse_directory(buffer, static_cast<std::size_t>(h.iosb.information), true, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u".."});

    // FileFullDirectoryInformation (class 2): fixed part 68 bytes, EaSize at
    // +64, FileName at +68, no ShortName fields.
    std::memset(buffer, 0xCC, sizeof(buffer));
    st = h.query_dir_ex(handle, buffer, sizeof(buffer), 2, restart_single, &star.name);
    check_result(h, st, windroid::kStatusSuccess, 70);
    records = parse_directory_fixed(buffer, static_cast<std::size_t>(h.iosb.information), 68,
                                    well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u"."});
    WD_CHECK_EQ(u32_at(buffer, 64), u32{0});  // EaSize
    WD_CHECK_EQ(utf16_at(buffer + 68, 2), std::u16string(u"."));
    WD_CHECK_EQ(buffer[70], std::byte{0xCC});  // no overrun past Information

    // QueryFlags = SL_RESTART_SCAN alone with a wildcard returns every record.
    st = h.query_dir_ex(handle, buffer, sizeof(buffer), 2, 0x1u, &star.name);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    records = parse_directory_fixed(buffer, static_cast<std::size_t>(h.iosb.information), 68,
                                    well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u".", u"..", u"file.txt", u"folder"});
    if (records.size() == 4) {
        // "." 68+2=70 -> aligned 72; ".." 68+4=72; "file.txt" 68+16=84 -> 88;
        // "folder" 68+12=80. Information = 72 + 72 + 88 + 80 = 312.
        WD_CHECK_EQ(records[0].offset, std::size_t{0});
        WD_CHECK_EQ(records[0].next_offset, u32{72});
        WD_CHECK_EQ(records[1].offset, std::size_t{72});
        WD_CHECK_EQ(records[1].next_offset, u32{72});
        WD_CHECK_EQ(records[2].offset, std::size_t{144});
        WD_CHECK_EQ(records[2].next_offset, u32{88});
        WD_CHECK_EQ(records[3].offset, std::size_t{232});
        WD_CHECK_EQ(records[3].next_offset, u32{0});
        WD_CHECK_EQ(h.iosb.information, u64{312});
        WD_CHECK_EQ(utf16_at(buffer + 232 + 68, 12), std::u16string(u"folder"));
    }
    st = h.query_dir_ex(handle, buffer, sizeof(buffer), 2, 0);
    check_result(h, st, windroid::kStatusNoMoreFiles, 0);

    // A later restart with a name filter drops the previous cursor/pattern.
    GuestPattern file_only_ex(u"file.txt");
    st = h.query_dir_ex(handle, buffer, sizeof(buffer), 3, restart_single, &file_only_ex.name);
    check_result(h, st, windroid::kStatusSuccess, 110);
    records = parse_directory(buffer, static_cast<std::size_t>(h.iosb.information), true, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u"file.txt"});

    // Unsupported information classes and stack arguments are validated.
    st = h.query_dir_ex(handle, buffer, sizeof(buffer), 4, restart_single);
    check_result(h, st, windroid::kStatusInvalidInfoClass, 0);
    {
        SyscallCall call;
        call.arguments[0] = handle;
        call.arguments[4] = 0;
        call.arguments[5] = addr_of_ptr(buffer);
        call.arguments[6] = sizeof(buffer);
        call.arguments[7] = 1;
        h.ext.set(0x2);
        WD_CHECK_EQ(h.services.nt_query_directory_file_ex(call),
                    expected_status(windroid::kStatusAccessViolation));
    }

    // Buffer too small for even the first record.
    std::memset(buffer, 0x77, 16);
    st = h.query_dir(handle, buffer, 16, 1, 0, &star.name, 1);
    check_result(h, st, windroid::kStatusInfoLengthMismatch, 0);

    // Buffer NULL.
    st = h.query_dir(handle, nullptr, 64, 1);
    check_result(h, st, windroid::kStatusAccessViolation, 0);

    // Invalid handle.
    st = h.query_dir(u64{0xDEADBEEF}, buffer, 64, 1);
    check_result(h, st, windroid::kStatusInvalidHandle, 0);

    // NULL IOSB is rejected before anything else.
    {
        SyscallCall call;
        call.arguments[0] = handle;
        call.arguments[4] = 0;
        call.arguments[5] = addr_of_ptr(buffer);
        call.arguments[6] = sizeof(buffer);
        call.arguments[7] = 1;
        WD_CHECK_EQ(h.services.nt_query_directory_file(call),
                    expected_status(windroid::kStatusAccessViolation));
    }
    // A malformed FileName pattern (odd byte length) is reported.
    {
        GuestUnicodeString bad_pattern;
        bad_pattern.length = 3;
        bad_pattern.maximum_length = 4;
        bad_pattern.buffer = addr_of(buffer);
        st = h.query_dir(handle, buffer, sizeof(buffer), 1, 0, &bad_pattern, 1);
        check_result(h, st, windroid::kStatusObjectNameInvalid, 0);
    }
    WD_CHECK_EQ(h.close(handle), expected_status(windroid::kStatusSuccess));

    // A non-directory handle is an invalid parameter for QueryDirectory.
    GuestPath file_path(u"\\??\\C:\\b\\file.txt");
    st = h.open(file_path, windroid::kFileReadData, share, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    st = h.query_dir(h.handle, buffer, sizeof(buffer), 1);
    check_result(h, st, windroid::kStatusInvalidParameter, 0);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // A directory handle without read/list access is denied.
    st = h.open(dir, 0, share, sync | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    st = h.query_dir(h.handle, buffer, sizeof(buffer), 1);
    check_result(h, st, windroid::kStatusAccessDenied, 0);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
}

// ===========================================================================
// Share access
// ===========================================================================

WD_TEST(files_sharing_violations) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    WD_CHECK_EQ(memory.add_file("shared.txt", "abc"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("other.txt", "o"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_directory("dir"), windroid::kStatusSuccess);
    FileHarness h(std::move(backend));
    const u32 sync = windroid::kFileSynchronousIoNonAlert;
    const u32 all = windroid::kFileShareAll;
    const u32 opened = static_cast<u64>(OpenResult::Opened);

    GuestPath shared(u"\\??\\C:\\shared.txt");
    GuestPath shared_upper(u"\\??\\C:\\SHARED.TXT");
    GuestPath other(u"\\??\\C:\\other.txt");

    // An open with share 0 blocks every other open of the same file (any spelling).
    u64 st = h.open(shared, windroid::kFileGenericRead, 0, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    const u64 excl = h.handle;
    st = h.open(shared, windroid::kFileGenericRead, windroid::kFileShareRead, sync);
    check_result(h, st, windroid::kStatusSharingViolation, 0);
    WD_CHECK_EQ(h.handle, u64{0});
    st = h.open(shared_upper, windroid::kFileGenericWrite,
                windroid::kFileShareRead | windroid::kFileShareWrite, sync);
    check_result(h, st, windroid::kStatusSharingViolation, 0);
    st = h.open(other, windroid::kFileGenericRead, 0, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);  // a different file is unaffected
    const u64 other_handle = h.handle;
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{2});
    WD_CHECK_EQ(h.close(other_handle), expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(h.close(excl), expected_status(windroid::kStatusSuccess));

    // Two readers that share READ can coexist.
    st = h.open(shared, windroid::kFileGenericRead, windroid::kFileShareRead, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    const u64 reader1 = h.handle;
    st = h.open(shared_upper, windroid::kFileGenericRead, windroid::kFileShareRead, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    const u64 reader2 = h.handle;
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{2});

    // A reader with share 0 conflicts with the existing readers' READ access.
    st = h.open(shared, windroid::kFileGenericRead, 0, sync);
    check_result(h, st, windroid::kStatusSharingViolation, 0);
    // A writer with share READ|WRITE conflicts because the readers did not share WRITE.
    st = h.open(shared, windroid::kFileGenericWrite,
                windroid::kFileShareRead | windroid::kFileShareWrite, sync);
    check_result(h, st, windroid::kStatusSharingViolation, 0);
    // A writer with share WRITE only conflicts because the readers did not share WRITE either.
    st = h.open(shared, windroid::kFileGenericWrite, windroid::kFileShareWrite, sync);
    check_result(h, st, windroid::kStatusSharingViolation, 0);
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{2});
    WD_CHECK_EQ(h.close(reader1), expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(h.close(reader2), expected_status(windroid::kStatusSuccess));

    // A writer that shares READ|WRITE allows a reader that also shares WRITE.
    st = h.open(shared, windroid::kFileGenericWrite, windroid::kFileShareRead | windroid::kFileShareWrite, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    const u64 writer = h.handle;
    st = h.open(shared, windroid::kFileGenericRead, windroid::kFileShareRead, sync);
    check_result(h, st, windroid::kStatusSharingViolation, 0);  // new share lacks WRITE
    st = h.open(shared, windroid::kFileGenericRead, windroid::kFileShareRead | windroid::kFileShareWrite, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    const u64 reader3 = h.handle;
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{2});
    WD_CHECK_EQ(h.close(reader3), expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(h.close(writer), expected_status(windroid::kStatusSuccess));

    // Write-only handle with share 0 blocks a subsequent read-only open.
    st = h.open(shared, windroid::kFileWriteData, 0, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    const u64 writer_only = h.handle;
    st = h.open(shared, windroid::kFileGenericRead, windroid::kFileShareRead, sync);
    check_result(h, st, windroid::kStatusSharingViolation, 0);
    WD_CHECK_EQ(h.close(writer_only), expected_status(windroid::kStatusSuccess));

    // Directories follow the same sharing rules.
    GuestPath dir(u"\\??\\C:\\dir");
    st = h.open(dir, windroid::kFileGenericRead, 0, sync | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusSuccess, opened);
    const u64 dir_handle = h.handle;
    st = h.open(dir, windroid::kFileGenericRead, all, sync | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusSharingViolation, 0);
    WD_CHECK_EQ(h.close(dir_handle), expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{0});
}

// ===========================================================================
// RootDirectory-relative opens and traversal from a handle
// ===========================================================================

WD_TEST(files_root_directory_relative) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    WD_CHECK_EQ(memory.add_directory("dir"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("dir/inner.txt", "in"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("shared.txt", "abc"), windroid::kStatusSuccess);
    FileHarness h(std::move(backend));
    const u32 share = windroid::kFileShareAll;
    const u32 sync = windroid::kFileSynchronousIoNonAlert;
    constexpr u32 kRW = windroid::kFileGenericRead | windroid::kFileGenericWrite;
    const u64 opened = static_cast<u64>(OpenResult::Opened);
    std::string content;

    // Directory handle to use as RootDirectory.
    GuestPath dir_path(u"\\??\\C:\\dir");
    u64 st = h.open(dir_path, windroid::kFileGenericRead, share, sync | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusSuccess, opened);
    u64 root_handle = h.handle;
    // The root handle itself is a directory, so relative names below work.
    WD_CHECK(h.services.handle_is_open(root_handle));

    // Relative name inside the root directory.
    GuestPath rel(u"inner.txt", root_handle);
    st = h.open(rel, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    u64 inner = h.handle;
    char buffer[16] = {};
    st = h.read(inner, buffer, 2, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 2);
    WD_CHECK_EQ(std::string(buffer, 2), std::string("in"));
    // FileNameInformation is volume-relative.
    std::byte name_buffer[128] = {};
    st = h.query_info(inner, name_buffer, sizeof(name_buffer), 9);
    check_result(h, st, windroid::kStatusSuccess, 4 + 28);  // "\dir\inner.txt" = 14 chars
    WD_CHECK_EQ(utf16_at(name_buffer + 4, 28), std::u16string(u"\\dir\\inner.txt"));
    WD_CHECK_EQ(h.close(inner), expected_status(windroid::kStatusSuccess));

    // ".." resolves against the root handle's directory: "\dir\..\inner.txt"
    // becomes "\inner.txt", which does not exist.
    GuestPath up(u"..\\inner.txt", root_handle);
    st = h.open(up, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectNameNotFound, 0);
    WD_CHECK_EQ(h.handle, u64{0});

    // Climbing above the drive root through a relative root is rejected.
    GuestPath escape(u"..\\..\\shared.txt", root_handle);
    st = h.open(escape, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectPathInvalid, 0);
    GuestPath escape2(u"..\\..\\..\\shared.txt", root_handle);
    st = h.open(escape2, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectPathInvalid, 0);

    // Absolute names ignore RootDirectory entirely.
    GuestPath absolute(u"\\??\\C:\\shared.txt", root_handle);
    st = h.open(absolute, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    st = h.read(h.handle, buffer, 3, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 3);
    WD_CHECK_EQ(std::string(buffer, 3), std::string("abc"));
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // ... even when RootDirectory is not a valid handle.
    GuestPath absolute_bad_root(u"\\??\\C:\\shared.txt", 0xDEADBEEF);
    st = h.open(absolute_bad_root, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // Missing intermediate directory below the root.
    GuestPath deep(u"sub\\inner.txt", root_handle);
    st = h.open(deep, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectPathNotFound, 0);

    // Unknown RootDirectory handle for a relative name.
    GuestPath bad_root(u"dir\\inner.txt", 0xDEADBEEF);
    st = h.open(bad_root, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusInvalidHandle, 0);

    // A file handle used as RootDirectory is a type mismatch.
    GuestPath shared_path(u"\\??\\C:\\shared.txt");
    st = h.open(shared_path, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    u64 file_handle = h.handle;
    GuestPath rel_from_file(u"inner.txt", file_handle);
    st = h.open(rel_from_file, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectTypeMismatch, 0);
    WD_CHECK_EQ(h.close(file_handle), expected_status(windroid::kStatusSuccess));

    // Empty name relative to a directory handle is an invalid name.
    GuestPath empty(u"", root_handle);
    st = h.open(empty, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectNameInvalid, 0);

    // Relative name with RootDirectory == 0 resolves against the default drive root.
    GuestPath from_root(u"dir\\inner.txt");
    st = h.open(from_root, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // Creating a file relative to the directory handle lands inside it.
    GuestPath created(u"created.txt", root_handle);
    st = h.create(created, kRW, share, windroid::kFileCreate, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Created));
    WD_CHECK(memory.contains("dir/created.txt"));
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    WD_CHECK_EQ(h.close(root_handle), expected_status(windroid::kStatusSuccess));
}

// ===========================================================================
// Unicode names (Chinese + emoji) round-trip through paths and directory queries
// ===========================================================================

WD_TEST(files_unicode_names) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    WD_CHECK_EQ(memory.add_file("\xE6\x96\x87\xE4\xBB\xB6.txt", "cjk"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("\xF0\x9F\x98\x80.txt", "emoji"), windroid::kStatusSuccess);
    FileHarness h(std::move(backend));
    const u32 share = windroid::kFileShareAll;
    const u32 sync = windroid::kFileSynchronousIoNonAlert;
    const u64 opened = static_cast<u64>(OpenResult::Opened);

    // U+6587 U+4EF6 -> 文件.txt
    GuestPath cjk(u"\\??\\C:\\\u6587\u4EF6.txt");
    u64 st = h.open(cjk, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    char buffer[16] = {};
    st = h.read(h.handle, buffer, 3, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 3);
    WD_CHECK_EQ(std::string(buffer, 3), std::string("cjk"));
    std::byte name_buffer[128] = {};
    st = h.query_info(h.handle, name_buffer, sizeof(name_buffer), 9);
    check_result(h, st, windroid::kStatusSuccess, 4 + 14);  // "\文件.txt" = 7 units
    WD_CHECK_EQ(u32_at(name_buffer, 0), u32{14});
    WD_CHECK_EQ(utf16_at(name_buffer + 4, 14), std::u16string(u"\\\u6587\u4EF6.txt"));
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // U+1F600 surrogate pair -> emoji.txt
    GuestPath emoji(u"\\??\\C:\\\U0001F600.txt");
    st = h.open(emoji, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    st = h.read(h.handle, buffer, 5, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 5);
    WD_CHECK_EQ(std::string(buffer, 5), std::string("emoji"));
    st = h.query_info(h.handle, name_buffer, sizeof(name_buffer), 9);
    check_result(h, st, windroid::kStatusSuccess, 4 + 14);  // "\" + surrogate pair + ".txt" = 7 units
    WD_CHECK_EQ(u32_at(name_buffer, 0), u32{14});
    WD_CHECK_EQ(utf16_at(name_buffer + 4, 14), std::u16string(u"\\\U0001F600.txt"));
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // Directory listing returns both Unicode names as UTF-16LE.
    GuestPath root(u"\\??\\C:\\");
    st = h.open(root, windroid::kFileGenericRead, share, sync | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusSuccess, opened);
    std::byte dir_buffer[512] = {};
    st = h.query_dir(h.handle, dir_buffer, sizeof(dir_buffer), 1);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    bool well_formed = false;
    std::vector<DirRecord> records =
        parse_directory(dir_buffer, static_cast<std::size_t>(h.iosb.information), false, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u".", u"..", u"\u6587\u4EF6.txt", u"\U0001F600.txt"});
    if (records.size() == 4) {
        // The names decode back to the original UTF-8.
        std::string decoded;
        std::string encoded;
        encoded.assign(12, '\0');
        std::memcpy(encoded.data(), records[2].name.data(), 12);
        WD_CHECK(windroid::utf16le_to_utf8(encoded, decoded));
        WD_CHECK_EQ(decoded, std::string("\xE6\x96\x87\xE4\xBB\xB6.txt"));
        encoded.assign(12, '\0');
        std::memcpy(encoded.data(), records[3].name.data(), 12);
        WD_CHECK(windroid::utf16le_to_utf8(encoded, decoded));
        WD_CHECK_EQ(decoded, std::string("\xF0\x9F\x98\x80.txt"));
    }
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
}

// ===========================================================================
// Drive routing, backend replacement, default drive, options
// ===========================================================================

WD_TEST(files_drives_and_backend_routing) {
    auto c_backend = std::make_unique<MemoryFileBackend>('C');
    WD_CHECK_EQ(c_backend->add_file("c.txt", "c"), windroid::kStatusSuccess);
    FileHarness h(std::move(c_backend));
    const u32 share = windroid::kFileShareAll;
    const u32 sync = windroid::kFileSynchronousIoNonAlert;
    const u64 opened = static_cast<u64>(OpenResult::Opened);

    WD_CHECK_EQ(h.services.default_drive(), 'C');
    WD_CHECK(h.services.backend_for_drive('C') != nullptr);
    WD_CHECK(h.services.backend_for_drive('c') != nullptr);
    WD_CHECK(h.services.backend_for_drive('Z') == nullptr);
    const FileBackend* c_ptr = h.services.backend_for_drive('C');
    const NtFileServices& const_services = h.services;
    WD_CHECK(const_services.backend_for_drive('C') == c_ptr);

    // A drive with no backend: path not found.
    GuestPath z_path(u"\\??\\Z:\\z.txt");
    u64 st = h.open(z_path, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectPathNotFound, 0);

    // Register a second backend on Z:; the default drive stays C.
    auto z_backend = std::make_unique<MemoryFileBackend>('z');
    WD_CHECK_EQ(z_backend->add_file("z.txt", "zz"), windroid::kStatusSuccess);
    MemoryFileBackend* z_raw = z_backend.get();
    h.services.add_backend(std::move(z_backend));
    WD_CHECK_EQ(h.services.default_drive(), 'C');
    WD_CHECK(h.services.backend_for_drive('Z') == z_raw);
    WD_CHECK_EQ(z_raw->drive_letter(), 'Z');

    st = h.open(z_path, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    char buffer[8] = {};
    st = h.read(h.handle, buffer, 2, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 2);
    WD_CHECK_EQ(std::string(buffer, 2), std::string("zz"));
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // Relative names without RootDirectory use the default drive (C).
    GuestPath relative_z(u"z.txt");
    st = h.open(relative_z, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectNameNotFound, 0);
    GuestPath relative_c(u"c.txt");
    st = h.open(relative_c, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // switch the default drive to Z
    h.services.set_default_drive('z');
    WD_CHECK_EQ(h.services.default_drive(), 'Z');
    st = h.open(relative_z, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    // absolute C: paths still reach the C backend
    GuestPath abs_c(u"\\??\\C:\\c.txt");
    st = h.open(abs_c, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    // invalid drive letters are ignored
    h.services.set_default_drive('1');
    h.services.set_default_drive('\0');
    WD_CHECK_EQ(h.services.default_drive(), 'Z');
    h.services.set_default_drive('C');
    WD_CHECK_EQ(h.services.default_drive(), 'C');

    // Replacing a backend closes the handles that referred to the old one.
    GuestPath c_path(u"\\??\\C:\\c.txt");
    st = h.open(c_path, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    const u64 old_handle = h.handle;
    auto c2 = std::make_unique<MemoryFileBackend>('C');
    WD_CHECK_EQ(c2->add_file("new.txt", "n"), windroid::kStatusSuccess);
    h.services.add_backend(std::move(c2));
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{0});
    WD_CHECK(!h.services.handle_is_open(old_handle));
    st = h.read(old_handle, buffer, 1, nullptr);
    check_result(h, st, windroid::kStatusInvalidHandle, 0);
    GuestPath new_path(u"\\??\\C:\\new.txt");
    st = h.open(new_path, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    st = h.open(c_path, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectNameNotFound, 0);

    // Null and invalid backends are ignored.
    h.services.add_backend(nullptr);
    h.services.add_backend(std::make_unique<MemoryFileBackend>('1'));
    WD_CHECK(h.services.backend_for_drive('1') == nullptr);
    WD_CHECK(h.services.backend_for_drive('C') != nullptr);
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{0});
}

// ===========================================================================
// Host directory backend: create / write / read / overwrite round-trip
// ===========================================================================

WD_TEST(files_host_backend_roundtrip) {
    TempDir temp;
    auto backend = std::make_unique<HostDirectoryBackend>(temp.path);
    WD_CHECK(backend->valid());
    WD_CHECK_EQ(backend->host_root(), temp.path);
    WD_CHECK_EQ(backend->drive_letter(), 'C');
    FileHarness h(std::move(backend));
    constexpr u32 kRW = windroid::kFileGenericRead | windroid::kFileGenericWrite;
    const u32 share = windroid::kFileShareRead | windroid::kFileShareWrite;
    const u32 sync = windroid::kFileSynchronousIoNonAlert;
    const u64 created = static_cast<u64>(OpenResult::Created);
    const u64 opened = static_cast<u64>(OpenResult::Opened);
    const u64 overwritten = static_cast<u64>(OpenResult::Overwritten);
    const u64 superseded = static_cast<u64>(OpenResult::Superseded);

    // Create a directory through the service.
    GuestPath work(u"\\??\\C:\\work");
    u64 st = h.create(work, kRW, share, windroid::kFileCreate, sync, windroid::kFileAttributeDirectory);
    check_result(h, st, windroid::kStatusSuccess, created);
    WD_CHECK(fs::is_directory(temp.path / "work"));
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // Create a file and write at the current position.
    GuestPath notes(u"\\??\\C:\\work\\notes.txt");
    st = h.create(notes, kRW, share, windroid::kFileCreate, sync, windroid::kFileAttributeArchive);
    check_result(h, st, windroid::kStatusSuccess, created);
    u64 file = h.handle;
    WD_CHECK(fs::exists(temp.path / "work" / "notes.txt"));
    st = h.write(file, "host content", 12, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 12);
    WD_CHECK_EQ(h.close(file), expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(host_read_file(temp.path / "work" / "notes.txt"), std::string("host content"));

    // Reopen case-insensitively; the name is reported with the on-disk spelling.
    GuestPath upper(u"\\??\\C:\\WORK\\NOTES.TXT");
    st = h.open(upper, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    u64 reader = h.handle;
    char buffer[32] = {};
    st = h.read(reader, buffer, 12, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 12);
    WD_CHECK_EQ(std::string(buffer, 12), std::string("host content"));
    std::byte name_buffer[128] = {};
    st = h.query_info(reader, name_buffer, sizeof(name_buffer), 9);
    check_result(h, st, windroid::kStatusSuccess, 4 + 30);
    WD_CHECK_EQ(u32_at(name_buffer, 0), u32{30});
    WD_CHECK_EQ(utf16_at(name_buffer + 4, 30), std::u16string(u"\\work\\notes.txt"));
    WD_CHECK_EQ(h.close(reader), expected_status(windroid::kStatusSuccess));

    // SUPERSEDE truncates the host file and reports SUPERSEDED.
    st = h.create(notes, kRW, share, windroid::kFileSupersede, sync);
    check_result(h, st, windroid::kStatusSuccess, superseded);
    WD_CHECK_EQ(host_read_file(temp.path / "work" / "notes.txt"), std::string());
    st = h.write(h.handle, "abc", 3, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 3);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(host_read_file(temp.path / "work" / "notes.txt"), std::string("abc"));

    // OVERWRITE_IF truncates and reports OVERWRITTEN.
    st = h.create(notes, kRW, share, windroid::kFileOverwriteIf, sync);
    check_result(h, st, windroid::kStatusSuccess, overwritten);
    WD_CHECK_EQ(host_read_file(temp.path / "work" / "notes.txt"), std::string());
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // OPEN_IF on a missing file creates it; OVERWRITE on a missing file fails.
    GuestPath missing(u"\\??\\C:\\work\\absent.txt");
    st = h.open(missing, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectNameNotFound, 0);
    st = h.create(missing, kRW, share, windroid::kFileOverwrite, sync);
    check_result(h, st, windroid::kStatusObjectNameNotFound, 0);
    WD_CHECK(!fs::exists(temp.path / "work" / "absent.txt"));
    st = h.create(missing, kRW, share, windroid::kFileOpenIf, sync);
    check_result(h, st, windroid::kStatusSuccess, created);
    WD_CHECK(fs::exists(temp.path / "work" / "absent.txt"));
    // CREATE on the existing file is a collision.
    const u64 absent_handle = h.handle;
    st = h.create(notes, kRW, share, windroid::kFileCreate, sync);
    check_result(h, st, windroid::kStatusObjectNameCollision, 0);
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{1});
    WD_CHECK_EQ(h.close(absent_handle), expected_status(windroid::kStatusSuccess));

    // OPEN_IF and OVERWRITE_IF on the existing notes.txt.
    st = h.create(notes, kRW, share, windroid::kFileOpenIf, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    st = h.create(notes, kRW, share, windroid::kFileOverwriteIf, sync);
    check_result(h, st, windroid::kStatusSuccess, overwritten);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // Async host handle: explicit offsets only; a write past EOF zero-fills.
    GuestPath gap(u"\\??\\C:\\work\\gap.bin");
    st = h.create(gap, kRW, share, windroid::kFileCreate, 0, windroid::kFileAttributeArchive);
    check_result(h, st, windroid::kStatusSuccess, created);
    u64 gap_handle = h.handle;
    const std::int64_t offset_zero = 0;
    const std::int64_t offset_four = 4;
    const std::int64_t offset_two = 2;
    st = h.write(gap_handle, "B", 1, &offset_four);
    check_result(h, st, windroid::kStatusSuccess, 1);
    st = h.write(gap_handle, "A", 1, &offset_zero);
    check_result(h, st, windroid::kStatusSuccess, 1);
    WD_CHECK_EQ(host_read_file(temp.path / "work" / "gap.bin"), std::string("A\0\0\0B", 5));
    st = h.read(gap_handle, buffer, 5, &offset_zero);
    check_result(h, st, windroid::kStatusSuccess, 5);
    WD_CHECK_EQ(std::string(buffer, 5), std::string("A\0\0\0B", 5));
    // overwrite in the middle
    st = h.write(gap_handle, "xy", 2, &offset_two);
    check_result(h, st, windroid::kStatusSuccess, 2);
    WD_CHECK_EQ(host_read_file(temp.path / "work" / "gap.bin"), std::string("A\0xyB", 5));
    // NULL offset on an async handle is rejected.
    st = h.read(gap_handle, buffer, 1, nullptr);
    check_result(h, st, windroid::kStatusInvalidParameter, 0);
    st = h.write(gap_handle, "z", 1, nullptr);
    check_result(h, st, windroid::kStatusInvalidParameter, 0);
    st = h.read(gap_handle, buffer, 1, &offset_zero);
    check_result(h, st, windroid::kStatusSuccess, 1);
    WD_CHECK_EQ(buffer[0], 'A');
    WD_CHECK_EQ(h.close(gap_handle), expected_status(windroid::kStatusSuccess));

    // The file is still on the host and readable after all handles are closed.
    WD_CHECK_EQ(host_read_file(temp.path / "work" / "gap.bin"), std::string("A\0xyB", 5));
}

// ===========================================================================
// Host directory backend: directory listing, metadata, host-created files
// ===========================================================================

WD_TEST(files_host_backend_directories_and_metadata) {
    TempDir temp;
    // A file written directly on the host is visible to the guest.
    host_write_file(temp.path / "manual.txt", "manual");
    auto backend = std::make_unique<HostDirectoryBackend>(temp.path);
    WD_CHECK(backend->valid());
    FileHarness h(std::move(backend));
    constexpr u32 kRW = windroid::kFileGenericRead | windroid::kFileGenericWrite;
    const u32 share = windroid::kFileShareAll;
    const u32 sync = windroid::kFileSynchronousIoNonAlert;
    const u64 created = static_cast<u64>(OpenResult::Created);
    const u64 opened = static_cast<u64>(OpenResult::Opened);

    // Directories / files created through the service.
    GuestPath work(u"\\??\\C:\\work");
    u64 st = h.create(work, kRW, share, windroid::kFileCreate, sync, windroid::kFileAttributeDirectory);
    check_result(h, st, windroid::kStatusSuccess, created);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    for (const char16_t* raw : {u"\\??\\C:\\work\\alpha.txt", u"\\??\\C:\\work\\zulu.txt",
                                u"\\??\\C:\\work\\middle.txt"}) {
        GuestPath entry(raw);
        u64 entry_status = h.create(entry, kRW, share, windroid::kFileCreate, sync, windroid::kFileAttributeArchive);
        check_result(h, entry_status, windroid::kStatusSuccess, created);
        WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    }
    GuestPath nested(u"\\??\\C:\\work\\nested");
    st = h.create(nested, kRW, share, windroid::kFileCreate, sync, windroid::kFileAttributeDirectory);
    check_result(h, st, windroid::kStatusSuccess, created);
    // StandardInformation of the new directory reports Directory = 1.
    std::byte info_buffer[64] = {};
    st = h.query_info(h.handle, info_buffer, 24, 5);
    check_result(h, st, windroid::kStatusSuccess, 24);
    WD_CHECK_EQ(info_buffer[21], std::byte{1});
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // Directory listing: ".", "..", then sorted children (folded order).
    st = h.open(work, windroid::kFileGenericRead, share, sync | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusSuccess, opened);
    const u64 dir_handle = h.handle;
    std::byte dir_buffer[1024] = {};
    st = h.query_dir(dir_handle, dir_buffer, sizeof(dir_buffer), 1);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    bool well_formed = false;
    std::vector<DirRecord> records =
        parse_directory(dir_buffer, static_cast<std::size_t>(h.iosb.information), false, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u".", u"..", u"alpha.txt", u"middle.txt", u"nested", u"zulu.txt"});
    if (records.size() == 6) {
        WD_CHECK_EQ(records[0].attributes, static_cast<u32>(windroid::kFileAttributeDirectory));
        WD_CHECK_EQ(records[4].attributes, static_cast<u32>(windroid::kFileAttributeDirectory));
        WD_CHECK_EQ(records[2].attributes, static_cast<u32>(windroid::kFileAttributeArchive));
        WD_CHECK(records[4].file_index != 0);
        WD_CHECK(records[2].file_index != records[4].file_index);
    }
    // Read on a directory handle is an invalid device request; write is denied
    // first because this handle was not opened for write access.
    char char_buffer[16] = {};
    std::int64_t offset_zero = 0;
    st = h.read(dir_handle, char_buffer, 1, &offset_zero);
    check_result(h, st, windroid::kStatusInvalidDeviceRequest, 0);
    st = h.write(dir_handle, "x", 1, &offset_zero);
    check_result(h, st, windroid::kStatusAccessDenied, 0);
    WD_CHECK_EQ(h.close(dir_handle), expected_status(windroid::kStatusSuccess));
    // With write access granted, both directions are invalid device requests.
    st = h.open(work, windroid::kFileGenericRead | windroid::kFileGenericWrite, share,
                sync | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusSuccess, opened);
    const u64 write_dir_handle = h.handle;
    st = h.read(write_dir_handle, char_buffer, 1, &offset_zero);
    check_result(h, st, windroid::kStatusInvalidDeviceRequest, 0);
    st = h.write(write_dir_handle, "x", 1, &offset_zero);
    check_result(h, st, windroid::kStatusInvalidDeviceRequest, 0);
    WD_CHECK_EQ(h.close(write_dir_handle), expected_status(windroid::kStatusSuccess));

    // A host-created file (<root>\manual.txt) opens and reads normally.
    GuestPath manual(u"\\??\\c:\\Manual.TXT");
    st = h.open(manual, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    const u64 manual_handle = h.handle;
    st = h.read(manual_handle, char_buffer, 6, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 6);
    WD_CHECK_EQ(std::string(char_buffer, 6), std::string("manual"));
    // StandardInformation: size 6, allocation 4096, archive, not a directory.
    st = h.query_info(manual_handle, info_buffer, 24, 5);
    check_result(h, st, windroid::kStatusSuccess, 24);
    WD_CHECK_EQ(u64_at(info_buffer, 0), u64{4096});
    WD_CHECK_EQ(u64_at(info_buffer, 8), u64{6});
    WD_CHECK_EQ(info_buffer[21], std::byte{0});
    // FileNameInformation uses the on-disk spelling.
    std::byte name_buffer[128] = {};
    st = h.query_info(manual_handle, name_buffer, sizeof(name_buffer), 9);
    check_result(h, st, windroid::kStatusSuccess, 4 + 22);
    WD_CHECK_EQ(utf16_at(name_buffer + 4, 22), std::u16string(u"\\manual.txt"));
    // Basic / AttributeTag: archive attribute is set, no reparse tag.
    st = h.query_info(manual_handle, info_buffer, 40, 4);
    check_result(h, st, windroid::kStatusSuccess, 40);
    WD_CHECK((u32_at(info_buffer, 32) & static_cast<u32>(windroid::kFileAttributeArchive)) != 0);
    st = h.query_info(manual_handle, info_buffer, 8, 35);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK((u32_at(info_buffer, 0) & static_cast<u32>(windroid::kFileAttributeArchive)) != 0);
    WD_CHECK_EQ(u32_at(info_buffer, 4), u32{0});
    WD_CHECK_EQ(h.close(manual_handle), expected_status(windroid::kStatusSuccess));

    // The root directory itself opens with FILE_DIRECTORY_FILE.
    GuestPath root(u"\\??\\C:\\");
    st = h.open(root, windroid::kFileGenericRead, share, sync | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusSuccess, opened);
    const u64 root_handle = h.handle;
    std::memset(dir_buffer, 0, sizeof(dir_buffer));
    GuestPattern star(u"*");
    st = h.query_dir(root_handle, dir_buffer, sizeof(dir_buffer), 1, 0, &star.name, 1);
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    records = parse_directory(dir_buffer, static_cast<std::size_t>(h.iosb.information), false, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u".", u"..", u"manual.txt", u"work"});
    st = h.query_info(root_handle, name_buffer, sizeof(name_buffer), 9);
    check_result(h, st, windroid::kStatusSuccess, 4 + 2);
    WD_CHECK_EQ(utf16_at(name_buffer + 4, 2), std::u16string(u"\\"));
    WD_CHECK_EQ(h.close(root_handle), expected_status(windroid::kStatusSuccess));
}

// ===========================================================================
// Host directory backend: error paths and containment
// ===========================================================================

WD_TEST(files_host_backend_errors) {
    TempDir temp;
    host_write_file(temp.path / "manual.txt", "manual");
    fs::create_directories(temp.path / "work");
    auto backend = std::make_unique<HostDirectoryBackend>(temp.path);
    WD_CHECK(backend->valid());
    FileHarness h(std::move(backend));
    constexpr u32 kRW = windroid::kFileGenericRead | windroid::kFileGenericWrite;
    const u32 share = windroid::kFileShareAll;
    const u32 sync = windroid::kFileSynchronousIoNonAlert;

    // Traversal escapes are rejected during path normalization, before any
    // host path is touched.
    GuestPath escape(u"\\??\\C:\\..\\outside.txt");
    u64 st = h.open(escape, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectPathInvalid, 0);
    GuestPath escape2(u"\\??\\C:\\work\\..\\..\\outside.txt");
    st = h.open(escape2, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectPathInvalid, 0);
    GuestPath escape3(u"\\..\\..\\outside.txt");
    st = h.open(escape3, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectPathInvalid, 0);
    WD_CHECK(!fs::exists(temp.path.parent_path() / "outside.txt"));

    // Missing intermediate directory.
    GuestPath deep(u"\\??\\C:\\missing\\deep\\file.txt");
    st = h.open(deep, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectPathNotFound, 0);
    st = h.create(deep, kRW, share, windroid::kFileCreate, sync);
    check_result(h, st, windroid::kStatusObjectPathNotFound, 0);
    // A path below a regular file.
    GuestPath below_file(u"\\??\\C:\\manual.txt\\child.txt");
    st = h.open(below_file, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectPathNotFound, 0);
    // Missing final component in an existing directory.
    GuestPath absent(u"\\??\\C:\\work\\absent.txt");
    st = h.open(absent, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectNameNotFound, 0);

    // Directory without FILE_DIRECTORY_FILE.
    GuestPath work(u"\\??\\C:\\work");
    st = h.open(work, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusFileIsADirectory, 0);
    // CREATE on an existing directory.
    st = h.create(work, kRW, share, windroid::kFileCreate, sync);
    check_result(h, st, windroid::kStatusFileIsADirectory, 0);
    st = h.create(work, kRW, share, windroid::kFileCreate, sync, windroid::kFileAttributeDirectory);
    check_result(h, st, windroid::kStatusObjectNameCollision, 0);
    // FILE_DIRECTORY_FILE on an existing file.
    GuestPath manual(u"\\??\\C:\\manual.txt");
    st = h.open(manual, windroid::kFileGenericRead, share, sync | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusNotADirectory, 0);
    // FILE_NON_DIRECTORY_FILE on a directory.
    st = h.open(work, windroid::kFileGenericRead, share, sync | windroid::kFileNonDirectoryFile);
    check_result(h, st, windroid::kStatusFileIsADirectory, 0);
    // OVERWRITE / SUPERSEDE on a directory.
    st = h.create(work, kRW, share, windroid::kFileOverwrite, sync, windroid::kFileAttributeDirectory);
    check_result(h, st, windroid::kStatusFileIsADirectory, 0);
    st = h.create(work, kRW, share, windroid::kFileSupersede, sync, windroid::kFileAttributeDirectory);
    check_result(h, st, windroid::kStatusFileIsADirectory, 0);
    // Existing file + CREATE.
    st = h.create(manual, kRW, share, windroid::kFileCreate, sync);
    check_result(h, st, windroid::kStatusObjectNameCollision, 0);
    // Directory + conflicting flags.
    st = h.open(work, windroid::kFileGenericRead, share,
                sync | windroid::kFileDirectoryFile | windroid::kFileNonDirectoryFile);
    check_result(h, st, windroid::kStatusInvalidParameter, 0);

    // Invalid characters and unknown drives.
    GuestPath bad_name(u"\\??\\C:\\bad<name.txt");
    st = h.open(bad_name, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectNameInvalid, 0);
    GuestPath unknown_drive(u"\\??\\Q:\\x.txt");
    st = h.open(unknown_drive, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectPathNotFound, 0);
    GuestPath unc(u"\\??\\UNC\\server\\share\\x.txt");
    st = h.open(unc, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectPathNotFound, 0);

    // No failed call left a handle behind.
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{0});
    // Nothing outside the root was created.
    WD_CHECK(fs::exists(temp.path / "manual.txt"));
}

// ===========================================================================
// End-to-end: SyscallTable + SvcTrap dispatch into NtFileServices
// ===========================================================================

WD_TEST(files_syscall_table_svc_end_to_end) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    WD_CHECK_EQ(memory.add_directory("trap"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("trap/sub/inside.txt", "in"), windroid::kStatusSuccess);

    SyscallTable table;
    NtFileServices services;
    services.add_backend(std::move(backend));
    const std::size_t registered = services.register_handlers(table);
    WD_CHECK_EQ(registered, std::size_t{8});
    WD_CHECK_EQ(table.handler_count(), std::size_t{8});
    // Registering a second time adds nothing.
    WD_CHECK_EQ(services.register_handlers(table), std::size_t{0});
    WD_CHECK_EQ(table.handler_count(), std::size_t{8});

    // Permuted service numbers so nothing can rely on a fixed SSN layout.
    const std::vector<windroid::test_fixture::ServiceExport> exports = {
        {"NtCreateFile", 7},      {"NtOpenFile", 3},  {"NtReadFile", 5},
        {"NtWriteFile", 2},       {"NtQueryInformationFile", 6},
        {"NtQueryDirectoryFile", 4}, {"NtQueryDirectoryFileEx", 8}, {"NtClose", 1},
    };
    const auto image = windroid::test_fixture::make_service_image(exports, "ntdll.dll");
    WD_CHECK(image.has_value());
    if (!image) {
        return;
    }
    const windroid::BindReport report = table.bind_image(*image, "ntdll.dll");
    WD_CHECK_EQ(report.bound, std::size_t{8});
    WD_CHECK_EQ(report.issues.size(), std::size_t{0});
    WD_CHECK_EQ(table.bound_count(), std::size_t{8});
    // Handlers are registered under their export names; binding attaches numbers.
    WD_CHECK(table.find("NtCreateFile") != nullptr);
    WD_CHECK(table.find("NtOpenFile") != nullptr);
    WD_CHECK(table.find("NtReadFile") != nullptr);
    WD_CHECK(table.find("NtWriteFile") != nullptr);
    WD_CHECK(table.find("NtQueryInformationFile") != nullptr);
    WD_CHECK(table.find("NtQueryDirectoryFile") != nullptr);
    WD_CHECK(table.find("NtQueryDirectoryFileEx") != nullptr);
    WD_CHECK(table.find("NtClose") != nullptr);

    SvcTrap trap(table);
    NtFileServices::Activation activation(services);

    TrapFrame frame{};
    frame.pc = 0x4000;
    services.set_extended_argument_reader(&windroid::read_guest_stack_argument, &frame.sp);

    GuestIosb iosb;
    std::uint64_t handle = 0;
    std::uint64_t stack[3] = {windroid::kFileSynchronousIoNonAlert, 0, 0};
    frame.sp = addr_of(stack[0]);

    // --- NtCreateFile (SSN 7): create + open with CreateOptions read from [sp] ---
    GuestPath create_path(u"\\??\\C:\\trap\\hello.txt");
    frame.x[0] = addr_of(handle);
    frame.x[1] = windroid::kFileGenericRead | windroid::kFileGenericWrite;
    frame.x[2] = addr_of(create_path.oa);
    frame.x[3] = addr_of(iosb);
    frame.x[4] = 0;  // AllocationSize (ignored)
    frame.x[5] = windroid::kFileAttributeArchive;
    frame.x[6] = windroid::kFileShareRead | windroid::kFileShareWrite;
    frame.x[7] = windroid::kFileCreate;
    TrapOutcome out = trap.dispatch(frame, encode_svc(7));
    WD_CHECK(out.is_svc);
    WD_CHECK(out.dispatched);
    WD_CHECK_EQ(out.service, u16{7});
    WD_CHECK(out.entry != nullptr);
    WD_CHECK_EQ(out.result, expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(frame.x[0], expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(frame.pc, u64{0x4004});
    WD_CHECK_EQ(iosb.status, windroid::kStatusSuccess);
    WD_CHECK_EQ(iosb.information, static_cast<u64>(OpenResult::Created));
    WD_CHECK(handle != 0);
    WD_CHECK(services.handle_is_open(handle));
    WD_CHECK(memory.contains("trap/hello.txt"));

    // --- NtWriteFile (SSN 2): positioned write at the current position (sync) ---
    const char payload[] = "hello";
    frame.x[0] = handle;
    frame.x[1] = 0;
    frame.x[2] = 0;
    frame.x[3] = 0;
    frame.x[4] = addr_of(iosb);
    frame.x[5] = addr_of_ptr(payload);
    frame.x[6] = 5;
    frame.x[7] = 0;  // ByteOffset == NULL
    out = trap.dispatch(frame, encode_svc(2));
    WD_CHECK(out.dispatched);
    WD_CHECK_EQ(out.result, expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(frame.x[0], expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(frame.pc, u64{0x4008});
    WD_CHECK_EQ(iosb.status, windroid::kStatusSuccess);
    WD_CHECK_EQ(iosb.information, u64{5});
    std::string content;
    WD_CHECK_EQ(memory.read_file("trap/hello.txt", content), windroid::kStatusSuccess);
    WD_CHECK_EQ(content, std::string("hello"));

    // --- NtReadFile (SSN 5): explicit-offset read back ---
    char readback[8] = {};
    std::int64_t offset_zero = 0;
    frame.x[0] = handle;
    frame.x[4] = addr_of(iosb);
    frame.x[5] = addr_of_ptr(readback);
    frame.x[6] = 5;
    frame.x[7] = addr_of(offset_zero);
    out = trap.dispatch(frame, encode_svc(5));
    WD_CHECK(out.dispatched);
    WD_CHECK_EQ(out.result, expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(frame.pc, u64{0x400C});
    WD_CHECK_EQ(iosb.status, windroid::kStatusSuccess);
    WD_CHECK_EQ(iosb.information, u64{5});
    WD_CHECK_EQ(std::string(readback, 5), std::string("hello"));

    // --- NtQueryInformationFile (SSN 6): position (14) and standard (5) ---
    u64 position = 999;
    frame.x[0] = handle;
    frame.x[1] = addr_of(iosb);
    frame.x[2] = addr_of(position);
    frame.x[3] = 8;
    frame.x[4] = 14;
    out = trap.dispatch(frame, encode_svc(6));
    WD_CHECK(out.dispatched);
    WD_CHECK_EQ(out.result, expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(frame.pc, u64{0x4010});
    WD_CHECK_EQ(iosb.status, windroid::kStatusSuccess);
    WD_CHECK_EQ(iosb.information, u64{8});
    WD_CHECK_EQ(position, u64{5});  // positioned write advanced the position

    std::byte standard[24] = {};
    frame.x[0] = handle;
    frame.x[1] = addr_of(iosb);
    frame.x[2] = addr_of_ptr(standard);
    frame.x[3] = 24;
    frame.x[4] = 5;
    out = trap.dispatch(frame, encode_svc(6));
    WD_CHECK(out.dispatched);
    WD_CHECK_EQ(out.result, expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(frame.pc, u64{0x4014});
    WD_CHECK_EQ(iosb.status, windroid::kStatusSuccess);
    WD_CHECK_EQ(iosb.information, u64{24});
    WD_CHECK_EQ(u64_at(standard, 8), u64{5});
    WD_CHECK_EQ(standard[21], std::byte{0});

    // --- NtCreateFile with CreateOptions = FILE_DIRECTORY_FILE from the stack ---
    GuestPath dir_path(u"\\??\\C:\\trap\\sub");
    std::uint64_t dir_handle = 0;
    stack[0] = windroid::kFileDirectoryFile | windroid::kFileSynchronousIoNonAlert;
    stack[1] = 0;
    stack[2] = 0;
    frame.x[0] = addr_of(dir_handle);
    frame.x[1] = windroid::kFileReadData;
    frame.x[2] = addr_of(dir_path.oa);
    frame.x[3] = addr_of(iosb);
    frame.x[4] = 0;
    frame.x[5] = 0;
    frame.x[6] = windroid::kFileShareAll;
    frame.x[7] = windroid::kFileOpen;
    out = trap.dispatch(frame, encode_svc(7));
    WD_CHECK(out.dispatched);
    WD_CHECK_EQ(out.result, expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(frame.pc, u64{0x4018});
    WD_CHECK_EQ(iosb.status, windroid::kStatusSuccess);
    WD_CHECK_EQ(iosb.information, static_cast<u64>(OpenResult::Opened));
    WD_CHECK(dir_handle != 0);
    WD_CHECK(dir_handle != handle);
    WD_CHECK(services.handle_is_open(dir_handle));

    // --- NtQueryDirectoryFile (SSN 4): ReturnSingleEntry from stack[0] ---
    // stack = { ReturnSingleEntry = 1, FileName = NULL, RestartScan = 1 }.
    stack[0] = 1;
    stack[1] = 0;
    stack[2] = 1;
    std::byte dir_buffer[512] = {};
    frame.x[0] = dir_handle;
    frame.x[1] = 0;
    frame.x[2] = 0;
    frame.x[3] = 0;
    frame.x[4] = addr_of(iosb);
    frame.x[5] = addr_of_ptr(dir_buffer);
    frame.x[6] = sizeof(dir_buffer);
    frame.x[7] = 1;
    out = trap.dispatch(frame, encode_svc(4));
    WD_CHECK(out.dispatched);
    WD_CHECK_EQ(out.result, expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(frame.pc, u64{0x401C});
    WD_CHECK_EQ(iosb.status, windroid::kStatusSuccess);
    // First single entry is "." (64 + 2 = 66 bytes unpadded).
    WD_CHECK_EQ(iosb.information, u64{66});
    bool well_formed = false;
    std::vector<DirRecord> records =
        parse_directory(dir_buffer, static_cast<std::size_t>(iosb.information), false, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u"."});

    // Next single entry: "..".
    stack[0] = 1;
    stack[1] = 0;
    stack[2] = 0;
    frame.x[0] = dir_handle;
    frame.x[4] = addr_of(iosb);
    frame.x[5] = addr_of_ptr(dir_buffer);
    frame.x[6] = sizeof(dir_buffer);
    frame.x[7] = 1;
    out = trap.dispatch(frame, encode_svc(4));
    WD_CHECK(out.dispatched);
    WD_CHECK_EQ(out.result, expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(frame.pc, u64{0x4020});
    // ".." is two UTF-16 code units: 64 + 4 = 68 bytes unpadded.
    WD_CHECK_EQ(iosb.information, u64{68});
    records = parse_directory(dir_buffer, static_cast<std::size_t>(iosb.information), false, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u".."});
    // Third single entry: "inside.txt".
    stack[0] = 1;
    stack[1] = 0;
    stack[2] = 0;
    frame.x[0] = dir_handle;
    out = trap.dispatch(frame, encode_svc(4));
    WD_CHECK(out.dispatched);
    WD_CHECK_EQ(out.result, expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(frame.pc, u64{0x4024});
    records = parse_directory(dir_buffer, static_cast<std::size_t>(iosb.information), false, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u"inside.txt"});
    // Fourth call: no more files (a success-path informational status).
    frame.x[0] = dir_handle;
    out = trap.dispatch(frame, encode_svc(4));
    WD_CHECK(out.dispatched);
    WD_CHECK_EQ(out.result, expected_status(windroid::kStatusNoMoreFiles));
    WD_CHECK_EQ(frame.x[0], expected_status(windroid::kStatusNoMoreFiles));
    WD_CHECK_EQ(iosb.status, windroid::kStatusNoMoreFiles);
    WD_CHECK_EQ(iosb.information, u64{0});

    // --- NtQueryDirectoryFileEx (SSN 8): QueryFlags from stack[0] ---
    // SL_RESTART_SCAN | SL_RETURN_SINGLE_ENTRY resets the scan and reports
    // exactly one entry; stack[1] is the optional FileName pattern.
    stack[0] = 0x1 | 0x2;
    stack[1] = 0;
    frame.x[0] = dir_handle;
    frame.x[1] = 0;
    frame.x[2] = 0;
    frame.x[3] = 0;
    frame.x[4] = addr_of(iosb);
    frame.x[5] = addr_of_ptr(dir_buffer);
    frame.x[6] = sizeof(dir_buffer);
    frame.x[7] = 3;
    out = trap.dispatch(frame, encode_svc(8));
    WD_CHECK(out.dispatched);
    WD_CHECK(out.entry != nullptr && out.entry->name == "NtQueryDirectoryFileEx");
    WD_CHECK_EQ(out.result, expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(frame.pc, u64{0x402C});
    WD_CHECK_EQ(iosb.status, windroid::kStatusSuccess);
    WD_CHECK_EQ(iosb.information, u64{96});
    records = parse_directory(dir_buffer, static_cast<std::size_t>(iosb.information), true,
                              well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u"."});

    // --- NtClose (SSN 1) ---
    frame.x[0] = handle;
    out = trap.dispatch(frame, encode_svc(1));
    WD_CHECK(out.dispatched);
    WD_CHECK(out.entry != nullptr && out.entry->name == "NtClose");
    WD_CHECK_EQ(out.result, expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(frame.pc, u64{0x4030});
    WD_CHECK(!services.handle_is_open(handle));
    WD_CHECK(services.handle_is_open(dir_handle));
    // Double close reports an invalid handle.
    frame.x[0] = handle;
    out = trap.dispatch(frame, encode_svc(1));
    WD_CHECK(out.dispatched);
    WD_CHECK_EQ(out.result, expected_status(windroid::kStatusInvalidHandle));
    // Close the directory handle.
    frame.x[0] = dir_handle;
    out = trap.dispatch(frame, encode_svc(1));
    WD_CHECK(out.dispatched);
    WD_CHECK_EQ(out.result, expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(services.open_handle_count(), std::size_t{0});
}

// ===========================================================================
// Handlers registered in a table need an active Activation; nesting is safe
// ===========================================================================

WD_TEST(files_trampoline_requires_activation) {
    SyscallTable table;
    NtFileServices services;
    auto memory = std::make_unique<MemoryFileBackend>('C');
    WD_CHECK_EQ(memory->add_file("x.txt", "x"), windroid::kStatusSuccess);
    services.add_backend(std::move(memory));
    WD_CHECK_EQ(services.register_handlers(table), std::size_t{8});

    const std::vector<windroid::test_fixture::ServiceExport> close_only = {{"NtClose", 9}};
    const auto close_image = windroid::test_fixture::make_service_image(close_only, "ntdll.dll");
    WD_CHECK(close_image.has_value());
    if (!close_image) {
        return;
    }
    WD_CHECK_EQ(table.bind_image(*close_image, "ntdll.dll").bound, std::size_t{1});

    SvcTrap trap(table);
    TrapFrame frame{};
    frame.pc = 0x100;

    // No Activation: the trampoline reports NOT_IMPLEMENTED, never crashes and
    // never touches the handle table.
    frame.x[0] = 0xDEADBEEF;
    TrapOutcome out = trap.dispatch(frame, encode_svc(9));
    WD_CHECK(out.is_svc);
    WD_CHECK(out.dispatched);
    WD_CHECK_EQ(out.result, expected_status(windroid::kStatusNotImplemented));
    WD_CHECK_EQ(frame.x[0], expected_status(windroid::kStatusNotImplemented));
    WD_CHECK_EQ(frame.pc, u64{0x104});

    // Create a handle in `services` through the direct entry point.
    GuestIosb iosb;
    u64 handle = 0;
    {
        GuestPath path(u"\\??\\C:\\x.txt");
        SyscallCall call;
        call.arguments[0] = addr_of(handle);
        call.arguments[1] = windroid::kFileReadData;
        call.arguments[2] = addr_of(path.oa);
        call.arguments[3] = addr_of(iosb);
        call.arguments[4] = windroid::kFileShareAll;
        call.arguments[5] = 0;
        WD_CHECK_EQ(services.nt_open_file(call), expected_status(windroid::kStatusSuccess));
        WD_CHECK(handle != 0);
        WD_CHECK(services.handle_is_open(handle));
    }

    NtFileServices other(NtFileServices::Options{'C', u64{0x20000}});
    auto other_memory = std::make_unique<MemoryFileBackend>('C');
    WD_CHECK_EQ(other_memory->add_file("y.txt", "y"), windroid::kStatusSuccess);
    other.add_backend(std::move(other_memory));
    u64 other_handle = 0;
    {
        GuestPath path(u"\\??\\C:\\y.txt");
        SyscallCall call;
        call.arguments[0] = addr_of(other_handle);
        call.arguments[1] = windroid::kFileReadData;
        call.arguments[2] = addr_of(path.oa);
        call.arguments[3] = addr_of(iosb);
        call.arguments[4] = windroid::kFileShareAll;
        call.arguments[5] = 0;
        WD_CHECK_EQ(other.nt_open_file(call), expected_status(windroid::kStatusSuccess));
        WD_CHECK(other_handle != 0);
    }

    {
        NtFileServices::Activation outer(services);
        // With `services` active, its handle closes and the other instance's
        // handle is rejected.
        frame.x[0] = other_handle;
        out = trap.dispatch(frame, encode_svc(9));
        WD_CHECK(out.dispatched);
        WD_CHECK_EQ(out.result, expected_status(windroid::kStatusInvalidHandle));

        {
            NtFileServices::Activation inner(other);
            // The nested Activation switches routing to `other`.
            frame.x[0] = other_handle;
            out = trap.dispatch(frame, encode_svc(9));
            WD_CHECK(out.dispatched);
            WD_CHECK_EQ(out.result, expected_status(windroid::kStatusSuccess));
            WD_CHECK(!other.handle_is_open(other_handle));
            WD_CHECK(services.handle_is_open(handle));  // untouched

            frame.x[0] = handle;
            out = trap.dispatch(frame, encode_svc(9));
            WD_CHECK(out.dispatched);
            WD_CHECK_EQ(out.result, expected_status(windroid::kStatusInvalidHandle));
            WD_CHECK(services.handle_is_open(handle));
        }
        // The outer Activation is restored after the inner one ends.
        frame.x[0] = handle;
        out = trap.dispatch(frame, encode_svc(9));
        WD_CHECK(out.dispatched);
        WD_CHECK_EQ(out.result, expected_status(windroid::kStatusSuccess));
        WD_CHECK(!services.handle_is_open(handle));
    }
    // After the outer Activation ends, no service is active again.
    frame.x[0] = 0;
    out = trap.dispatch(frame, encode_svc(9));
    WD_CHECK(out.dispatched);
    WD_CHECK_EQ(out.result, expected_status(windroid::kStatusNotImplemented));
}

// ===========================================================================
// Extended argument defaults and accessor round-trip
// ===========================================================================

WD_TEST(files_extended_arguments_defaults) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    WD_CHECK_EQ(memory.add_directory("d"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("d/x.txt", "x"), windroid::kStatusSuccess);
    FileHarness h(std::move(backend));
    constexpr u32 kRW = windroid::kFileGenericRead | windroid::kFileGenericWrite;
    const u32 share = windroid::kFileShareAll;
    const u64 created = static_cast<u64>(OpenResult::Created);
    const u64 opened = static_cast<u64>(OpenResult::Opened);

    // The accessors report the installed reader and context.
    WD_CHECK(h.services.extended_argument_reader() == &windroid::read_guest_stack_argument);
    WD_CHECK(h.services.extended_argument_reader_context() == &h.ext.sp);

    // Remove the reader: extended arguments are unavailable and the documented
    // defaults apply (CreateOptions = 0, i.e. a non-synchronous handle).
    h.services.set_extended_argument_reader(nullptr, nullptr);
    WD_CHECK(h.services.extended_argument_reader() == nullptr);
    WD_CHECK(h.services.extended_argument_reader_context() == nullptr);

    GuestPath async(u"\\??\\C:\\a.txt");
    // The requested FILE_SYNCHRONOUS_IO_NONALERT is in ext[8] and cannot be
    // read: the handle is asynchronous.
    u64 st = h.create(async, kRW, share, windroid::kFileCreate, windroid::kFileSynchronousIoNonAlert,
                      windroid::kFileAttributeArchive);
    check_result(h, st, windroid::kStatusSuccess, created);
    const u64 file = h.handle;
    st = h.write(file, "abc", 3, nullptr);
    check_result(h, st, windroid::kStatusInvalidParameter, 0);  // no sync flag was applied
    const std::int64_t offset_zero = 0;
    st = h.write(file, "abc", 3, &offset_zero);
    check_result(h, st, windroid::kStatusSuccess, 3);
    // FileModeInformation shows only the bits actually applied (none).
    std::byte mode[4] = {};
    st = h.query_info(file, mode, 4, 16);
    check_result(h, st, windroid::kStatusSuccess, 4);
    WD_CHECK_EQ(u32_at(mode, 0), u32{0});
    WD_CHECK_EQ(h.close(file), expected_status(windroid::kStatusSuccess));

    // FileAttributes (x5) is always available, so a directory can still be
    // created without the reader.
    GuestPath new_dir(u"\\??\\C:\\nd");
    st = h.create(new_dir, kRW, share, windroid::kFileCreate, 0, windroid::kFileAttributeDirectory);
    check_result(h, st, windroid::kStatusSuccess, created);
    WD_CHECK(memory.contains("nd"));
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));

    // NtOpenFile carries OpenOptions in x5, so a directory can be opened and
    // queried. Without the reader, ReturnSingleEntry / FileName / RestartScan
    // are not read: the call behaves as single=0, pattern=NULL, restart=0.
    GuestPath dir_path(u"\\??\\C:\\d");
    st = h.open(dir_path, windroid::kFileReadData, share,
                windroid::kFileDirectoryFile | windroid::kFileSynchronousIoNonAlert);
    check_result(h, st, windroid::kStatusSuccess, opened);
    const u64 dir_handle = h.handle;
    GuestPattern log(u"*.log");
    std::byte dir_buffer[512] = {};
    st = h.query_dir(dir_handle, dir_buffer, sizeof(dir_buffer), 1, 1, &log.name, 1);
    // Even though the harness set ext slots to {1, &"*.log", 1}, they are ignored.
    check_result(h, st, windroid::kStatusSuccess, h.iosb.information);
    std::vector<DirRecord> records;
    bool well_formed = false;
    records = parse_directory(dir_buffer, static_cast<std::size_t>(h.iosb.information), false, well_formed);
    WD_CHECK(well_formed);
    check_names(records, {u".", u"..", u"x.txt"});
    // Second call: no RestartScan bit was read, so the cursor simply continues
    // and is now exhausted.
    st = h.query_dir(dir_handle, dir_buffer, sizeof(dir_buffer), 1);
    check_result(h, st, windroid::kStatusNoMoreFiles, 0);
    WD_CHECK_EQ(h.close(dir_handle), expected_status(windroid::kStatusSuccess));

    // Re-install the reader and verify the extended arguments work again.
    h.services.set_extended_argument_reader(&windroid::read_guest_stack_argument, &h.ext.sp);
    WD_CHECK(h.services.extended_argument_reader() == &windroid::read_guest_stack_argument);
    WD_CHECK(h.services.extended_argument_reader_context() == &h.ext.sp);
    GuestPath sync_path(u"\\??\\C:\\sync.txt");
    st = h.create(sync_path, kRW, share, windroid::kFileCreate, windroid::kFileSynchronousIoNonAlert,
                  windroid::kFileAttributeArchive);
    check_result(h, st, windroid::kStatusSuccess, created);
    st = h.write(h.handle, "z", 1, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 1);
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
}

// ===========================================================================
// Open failure paths, EA handling and option validation
// ===========================================================================

WD_TEST(files_open_failure_paths) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    WD_CHECK_EQ(memory.add_file("f.txt", "data"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_directory("dir"), windroid::kStatusSuccess);
    FileHarness h(std::move(backend));
    constexpr u32 kRW = windroid::kFileGenericRead | windroid::kFileGenericWrite;
    const u32 share = windroid::kFileShareAll;
    const u32 sync = windroid::kFileSynchronousIoNonAlert;
    const std::size_t baseline = h.services.open_handle_count();

    GuestPath fresh(u"\\??\\C:\\fresh.txt");

    // Invalid create dispositions.
    for (const u32 disposition : {u32{6}, u32{7}, u32{99}, u32{0xFFFFFFFFu}}) {
        u64 st = h.create(fresh, kRW, share, disposition, sync);
        check_result(h, st, windroid::kStatusInvalidParameter, 0);
        WD_CHECK_EQ(h.handle, u64{0});
    }
    WD_CHECK(!memory.contains("fresh.txt"));

    // Extended attributes are refused, not ignored.
    std::byte ea[8] = {};
    u64 st = h.create(fresh, kRW, share, windroid::kFileCreate, sync, 0, addr_of_ptr(ea), 0);
    check_result(h, st, windroid::kStatusNotSupported, 0);
    st = h.create(fresh, kRW, share, windroid::kFileCreate, sync, 0, 0, 8);
    check_result(h, st, windroid::kStatusNotSupported, 0);
    st = h.create(fresh, kRW, share, windroid::kFileCreate, sync, 0, addr_of_ptr(ea), 8);
    check_result(h, st, windroid::kStatusNotSupported, 0);
    WD_CHECK(!memory.contains("fresh.txt"));
    WD_CHECK_EQ(h.handle, u64{0});

    // Path shapes.
    GuestPath missing_parent(u"\\??\\C:\\missing\\x.txt");
    st = h.create(missing_parent, kRW, share, windroid::kFileCreate, sync);
    check_result(h, st, windroid::kStatusObjectPathNotFound, 0);
    st = h.open(missing_parent, kRW, share, sync);
    check_result(h, st, windroid::kStatusObjectPathNotFound, 0);

    GuestPath traversal(u"\\??\\C:\\..\\x.txt");
    st = h.create(traversal, kRW, share, windroid::kFileCreate, sync);
    check_result(h, st, windroid::kStatusObjectPathInvalid, 0);
    GuestPath traversal2(u"\\a\\..\\..\\b");
    st = h.open(traversal2, kRW, share, sync);
    check_result(h, st, windroid::kStatusObjectPathInvalid, 0);

    GuestPath unknown_drive(u"\\??\\Q:\\x.txt");
    st = h.create(unknown_drive, kRW, share, windroid::kFileCreate, sync);
    check_result(h, st, windroid::kStatusObjectPathNotFound, 0);
    GuestPath unc(u"\\??\\UNC\\server\\share\\x.txt");
    st = h.open(unc, kRW, share, sync);
    check_result(h, st, windroid::kStatusObjectPathNotFound, 0);

    GuestPath bad_chars(u"\\??\\C:\\bad*name.txt");
    st = h.create(bad_chars, kRW, share, windroid::kFileCreate, sync);
    check_result(h, st, windroid::kStatusObjectNameInvalid, 0);
    const std::string too_long(300, 'z');
    GuestPath long_path(u"\\??\\C:\\" + std::u16string(too_long.begin(), too_long.end()));
    st = h.open(long_path, kRW, share, sync);
    check_result(h, st, windroid::kStatusObjectNameInvalid, 0);
    GuestPath empty_name(u"");
    st = h.create(empty_name, kRW, share, windroid::kFileCreate, sync);
    check_result(h, st, windroid::kStatusObjectNameInvalid, 0);
    GuestPath nul_path(std::u16string(u"\\??\\C:\\a\0b", 10));
    st = h.open(nul_path, kRW, share, sync);
    check_result(h, st, windroid::kStatusObjectNameInvalid, 0);

    // Malformed names inside a UNICODE_STRING (odd byte length).
    {
        GuestUnicodeString odd;
        odd.length = 3;
        odd.maximum_length = 4;
        odd.buffer = addr_of(h.iosb);
        GuestObjectAttributes oa;
        oa.object_name = addr_of(odd);
        SyscallCall call;
        h.begin_call();
        h.handle = 0;
        call.arguments[0] = addr_of(h.handle);
        call.arguments[1] = kRW;
        call.arguments[2] = addr_of(oa);
        call.arguments[3] = addr_of(h.iosb);
        call.arguments[7] = windroid::kFileCreate;
        const u64 ret = h.services.nt_create_file(call);
        check_result(h, ret, windroid::kStatusObjectNameInvalid, 0);
    }

    // NtOpenFile option validation on existing objects.
    GuestPath file_path(u"\\??\\C:\\f.txt");
    GuestPath dir_path(u"\\??\\C:\\dir");
    st = h.open(file_path, kRW, share, sync | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusNotADirectory, 0);
    st = h.open(dir_path, kRW, share, sync | windroid::kFileNonDirectoryFile);
    check_result(h, st, windroid::kStatusFileIsADirectory, 0);
    st = h.open(file_path, kRW, share, sync | windroid::kFileDirectoryFile | windroid::kFileNonDirectoryFile);
    check_result(h, st, windroid::kStatusInvalidParameter, 0);
    st = h.open(dir_path, kRW, share, sync | windroid::kFileDeleteOnClose | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusNotSupported, 0);

    // NtOpenFile ignores CreateDisposition (it is not an argument): opening an
    // existing file works and opening a missing file fails with not-found.
    st = h.open(file_path, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    GuestPath absent(u"\\??\\C:\\absent.txt");
    st = h.open(absent, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusObjectNameNotFound, 0);

    WD_CHECK_EQ(h.services.open_handle_count(), baseline);
    WD_CHECK(!memory.contains("fresh.txt"));
    std::string check_content;
    WD_CHECK_EQ(memory.read_file("f.txt", check_content), windroid::kStatusSuccess);
    WD_CHECK_EQ(check_content, std::string("data"));
}

// ===========================================================================
// Handle table lifecycle: monotonic handles, close_all, custom Options
// ===========================================================================

WD_TEST(files_handle_table_lifecycle) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    WD_CHECK_EQ(memory.add_file("a.txt", "a"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("b.txt", "b"), windroid::kStatusSuccess);
    FileHarness h(std::move(backend));
    const u32 share = windroid::kFileShareAll;
    const u32 sync = windroid::kFileSynchronousIoNonAlert;
    GuestPath a_path(u"\\??\\C:\\a.txt");
    GuestPath b_path(u"\\??\\C:\\b.txt");
    char buffer[4] = {};

    // Handles start at 0x100 and grow by 4; values are never reused.
    u64 st = h.open(a_path, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    const u64 handle_a1 = h.handle;
    WD_CHECK_EQ(handle_a1, u64{0x100});
    st = h.open(b_path, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    const u64 handle_b1 = h.handle;
    WD_CHECK_EQ(handle_b1, u64{0x104});
    st = h.open(a_path, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    const u64 handle_a2 = h.handle;
    WD_CHECK_EQ(handle_a2, u64{0x108});
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{3});
    WD_CHECK(h.services.handle_is_open(handle_a1));
    WD_CHECK(h.services.handle_is_open(handle_b1));
    WD_CHECK(h.services.handle_is_open(handle_a2));

    // Closing the middle handle frees only that one.
    WD_CHECK_EQ(h.close(handle_b1), expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{2});
    WD_CHECK(!h.services.handle_is_open(handle_b1));
    WD_CHECK(h.services.handle_is_open(handle_a1));
    st = h.read(handle_b1, buffer, 1, nullptr);
    check_result(h, st, windroid::kStatusInvalidHandle, 0);

    // Reopening allocates a fresh value, not the released one.
    st = h.open(b_path, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    const u64 handle_b2 = h.handle;
    WD_CHECK_EQ(handle_b2, u64{0x10C});
    WD_CHECK(handle_b2 != handle_b1);

    // close_all() closes everything; handles stay invalid and are not reused.
    h.services.close_all();
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{0});
    WD_CHECK(!h.services.handle_is_open(handle_a1));
    WD_CHECK(!h.services.handle_is_open(handle_a2));
    WD_CHECK(!h.services.handle_is_open(handle_b2));
    st = h.read(handle_a1, buffer, 1, nullptr);
    check_result(h, st, windroid::kStatusInvalidHandle, 0);
    st = h.open(a_path, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    WD_CHECK_EQ(h.handle, u64{0x110});
    WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(h.services.open_handle_count(), std::size_t{0});

    // --- custom Options: first_handle and default_drive ---
    auto custom_backend = std::make_unique<MemoryFileBackend>('C');
    WD_CHECK_EQ(custom_backend->add_file("z.txt", "z"), windroid::kStatusSuccess);
    NtFileServices custom(NtFileServices::Options{'C', u64{0x40000000}});
    custom.add_backend(std::move(custom_backend));
    custom.set_extended_argument_reader(&windroid::read_guest_stack_argument, &h.ext.sp);
    WD_CHECK_EQ(custom.default_drive(), 'C');
    {
        GuestPath custom_path(u"\\??\\C:\\z.txt");
        GuestIosb iosb;
        u64 handle = 0;
        SyscallCall call;
        call.arguments[0] = addr_of(handle);
        call.arguments[1] = windroid::kFileGenericRead;
        call.arguments[2] = addr_of(custom_path.oa);
        call.arguments[3] = addr_of(iosb);
        call.arguments[4] = share;
        call.arguments[5] = 0;
        WD_CHECK_EQ(custom.nt_open_file(call), expected_status(windroid::kStatusSuccess));
        WD_CHECK_EQ(iosb.status, windroid::kStatusSuccess);
        WD_CHECK_EQ(iosb.information, static_cast<u64>(OpenResult::Opened));
        WD_CHECK_EQ(handle, u64{0x40000000});
        WD_CHECK(custom.handle_is_open(handle));
        WD_CHECK(custom.handle_is_open(u64{0x40000000}));
        WD_CHECK(!custom.handle_is_open(u64{0x40000004}));
        WD_CHECK_EQ(custom.open_handle_count(), std::size_t{1});
        // Handle values are full 64-bit: nt_close matches the exact value.
        SyscallCall close_call;
        close_call.arguments[0] = handle;
        WD_CHECK_EQ(custom.nt_close(close_call), expected_status(windroid::kStatusSuccess));
        WD_CHECK_EQ(custom.nt_close(close_call), expected_status(windroid::kStatusInvalidHandle));
        WD_CHECK(!custom.handle_is_open(handle));
        // Never reused: the next handle is 0x40000004.
        WD_CHECK_EQ(custom.nt_open_file(call), expected_status(windroid::kStatusSuccess));
        WD_CHECK_EQ(handle, u64{0x40000004});
        close_call.arguments[0] = handle;
        WD_CHECK_EQ(custom.nt_close(close_call), expected_status(windroid::kStatusSuccess));
    }

    // Invalid / unaligned first_handle values are normalised.
    {
        NtFileServices unaligned(NtFileServices::Options{'C', u64{0x102}});
        auto mem = std::make_unique<MemoryFileBackend>('C');
        WD_CHECK_EQ(mem->add_file("f.txt", "f"), windroid::kStatusSuccess);
        unaligned.add_backend(std::move(mem));
        GuestPath p(u"\\??\\C:\\f.txt");
        GuestIosb iosb;
        u64 handle = 0;
        SyscallCall call;
        call.arguments[0] = addr_of(handle);
        call.arguments[1] = windroid::kFileReadData;
        call.arguments[2] = addr_of(p.oa);
        call.arguments[3] = addr_of(iosb);
        call.arguments[4] = share;
        call.arguments[5] = 0;
        WD_CHECK_EQ(unaligned.nt_open_file(call), expected_status(windroid::kStatusSuccess));
        WD_CHECK_EQ(handle, u64{0x104});
        WD_CHECK_EQ(handle % 4, u64{0});
    }
    {
        NtFileServices zero_first(NtFileServices::Options{'C', u64{0}});
        WD_CHECK_EQ(zero_first.open_handle_count(), std::size_t{0});
        WD_CHECK_EQ(zero_first.default_drive(), 'C');
    }
    {
        // Default-constructed service: default drive 'C' until a backend is added.
        NtFileServices plain;
        WD_CHECK_EQ(plain.default_drive(), 'C');
        WD_CHECK_EQ(plain.open_handle_count(), std::size_t{0});
        WD_CHECK(plain.extended_argument_reader() == nullptr);
        WD_CHECK(plain.extended_argument_reader_context() == nullptr);
    }
}

// ===========================================================================
// read_file_contents: full-file snapshot for section materialization
// ===========================================================================

std::vector<std::uint8_t> bytes_of(std::string_view text) {
    std::vector<std::uint8_t> out;
    out.reserve(text.size());
    for (const char ch : text) {
        out.push_back(static_cast<std::uint8_t>(static_cast<unsigned char>(ch)));
    }
    return out;
}

WD_TEST(files_read_file_contents_snapshot_and_position) {
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    WD_CHECK_EQ(memory.add_directory("dir"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("dir/data.bin", "0123456789"), windroid::kStatusSuccess);
    WD_CHECK_EQ(memory.add_file("empty.bin", ""), windroid::kStatusSuccess);
    FileHarness h(std::move(backend));
    const u32 share = windroid::kFileShareAll;
    const u32 sync = windroid::kFileSynchronousIoNonAlert;
    const u64 opened = static_cast<u64>(OpenResult::Opened);
    const std::vector<std::uint8_t> sentinel = {0xAA, 0xBB};

    auto query_position = [&h](u64 target) -> u64 {
        std::byte position_buffer[8] = {};
        const u64 query_status = h.query_info(target, position_buffer, sizeof(position_buffer), 14);
        WD_CHECK_EQ(query_status, expected_status(windroid::kStatusSuccess));
        WD_CHECK_EQ(h.iosb.status, windroid::kStatusSuccess);
        WD_CHECK_EQ(h.iosb.information, u64{8});
        return u64_at(position_buffer, 0);
    };

    // Handles that were never opened are invalid; failed lookups leave the
    // caller's vector untouched.
    std::vector<std::uint8_t> snapshot = sentinel;
    WD_CHECK_EQ(h.services.read_file_contents(0, snapshot), windroid::kStatusInvalidHandle);
    WD_CHECK_EQ(h.services.read_file_contents(0x100, snapshot), windroid::kStatusInvalidHandle);
    WD_CHECK(snapshot == sentinel);

    // Directory handles are not files: INVALID_PARAMETER, vector untouched.
    GuestPath dir_path(u"\\??\\C:\\dir");
    u64 st = h.open(dir_path, windroid::kFileGenericRead, share, sync | windroid::kFileDirectoryFile);
    check_result(h, st, windroid::kStatusSuccess, opened);
    const u64 dir_handle = h.handle;
    WD_CHECK_EQ(h.services.read_file_contents(dir_handle, snapshot), windroid::kStatusInvalidParameter);
    WD_CHECK(snapshot == sentinel);
    WD_CHECK_EQ(h.close(dir_handle), expected_status(windroid::kStatusSuccess));

    // Open a regular file and advance its current position to 4.
    GuestPath file_path(u"\\??\\C:\\dir\\data.bin");
    st = h.open(file_path, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    const u64 file = h.handle;
    char prefix[8] = {};
    st = h.read(file, prefix, 4, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 4);
    WD_CHECK_EQ(std::string(prefix, 4), std::string("0123"));

    // The snapshot returns the whole file and does not move the position.
    snapshot = sentinel;
    WD_CHECK_EQ(h.services.read_file_contents(file, snapshot), windroid::kStatusSuccess);
    WD_CHECK(snapshot == bytes_of("0123456789"));
    WD_CHECK_EQ(query_position(file), u64{4});

    // A read through the service resumes at the untouched position 4.
    char rest[16] = {};
    st = h.read(file, rest, sizeof(rest), nullptr);
    check_result(h, st, windroid::kStatusSuccess, 6);
    WD_CHECK_EQ(std::string(rest, 6), std::string("456789"));
    WD_CHECK_EQ(query_position(file), u64{10});
    snapshot.clear();
    WD_CHECK_EQ(h.services.read_file_contents(file, snapshot), windroid::kStatusSuccess);
    WD_CHECK(snapshot == bytes_of("0123456789"));

    // Explicit-offset reads never move the position either.
    std::int64_t offset6 = 6;
    char middle[4] = {};
    st = h.read(file, middle, 2, &offset6);
    check_result(h, st, windroid::kStatusSuccess, 2);
    WD_CHECK_EQ(std::string(middle, 2), std::string("67"));
    WD_CHECK_EQ(query_position(file), u64{10});
    snapshot.clear();
    WD_CHECK_EQ(h.services.read_file_contents(file, snapshot), windroid::kStatusSuccess);
    WD_CHECK(snapshot == bytes_of("0123456789"));

    // Closing invalidates the hook as well; the vector is left untouched.
    WD_CHECK_EQ(h.close(file), expected_status(windroid::kStatusSuccess));
    snapshot = sentinel;
    WD_CHECK_EQ(h.services.read_file_contents(file, snapshot), windroid::kStatusInvalidHandle);
    WD_CHECK(snapshot == sentinel);

    // The hook is a kernel-side snapshot: it needs no read-data access on the
    // handle (metadata-only opens are enough for section materialization).
    st = h.open(file_path, 0, share, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    const u64 metadata_only = h.handle;
    snapshot = sentinel;
    WD_CHECK_EQ(h.services.read_file_contents(metadata_only, snapshot), windroid::kStatusSuccess);
    WD_CHECK(snapshot == bytes_of("0123456789"));
    WD_CHECK_EQ(query_position(metadata_only), u64{0});
    char denied[4] = {};
    st = h.read(metadata_only, denied, 1, nullptr);
    check_result(h, st, windroid::kStatusAccessDenied, 0);
    WD_CHECK_EQ(h.close(metadata_only), expected_status(windroid::kStatusSuccess));

    // An empty file produces an empty vector on success (old contents cleared).
    GuestPath empty_path(u"\\??\\C:\\empty.bin");
    st = h.open(empty_path, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, opened);
    const u64 empty_file = h.handle;
    snapshot = sentinel;
    WD_CHECK_EQ(h.services.read_file_contents(empty_file, snapshot), windroid::kStatusSuccess);
    WD_CHECK(snapshot.empty());
    WD_CHECK_EQ(h.close(empty_file), expected_status(windroid::kStatusSuccess));
    snapshot = sentinel;
    WD_CHECK_EQ(h.services.read_file_contents(empty_file, snapshot), windroid::kStatusInvalidHandle);
    WD_CHECK(snapshot == sentinel);
}

WD_TEST(files_read_file_contents_host_backend) {
    TempDir temp;
    auto backend = std::make_unique<HostDirectoryBackend>(temp.path);
    WD_CHECK(backend->valid());
    FileHarness h(std::move(backend));
    constexpr u32 kRW = windroid::kFileGenericRead | windroid::kFileGenericWrite;
    const u32 share = windroid::kFileShareRead | windroid::kFileShareWrite;
    const u32 sync = windroid::kFileSynchronousIoNonAlert;
    const std::string payload = std::string("host snapshot") + '\0' + "payload";
    const std::string direct_payload = std::string("direct") + '\0' + "bytes";

    GuestPath payload_path(u"\\??\\C:\\snapshot.bin");
    u64 st = h.create(payload_path, kRW, share, windroid::kFileCreate, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Created));
    const u64 writer = h.handle;
    st = h.write(writer, payload.data(), static_cast<u32>(payload.size()), nullptr);
    check_result(h, st, windroid::kStatusSuccess, payload.size());
    WD_CHECK_EQ(host_read_file(temp.path / "snapshot.bin"), payload);

    // The writer's position is now at EOF (payload.size()). A second handle
    // opened case-insensitively starts at position 0 and is advanced to 5.
    GuestPath upper_path(u"\\??\\C:\\SNAPSHOT.BIN");
    st = h.open(upper_path, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    const u64 reader = h.handle;
    char head[8] = {};
    st = h.read(reader, head, 5, nullptr);
    check_result(h, st, windroid::kStatusSuccess, 5);
    WD_CHECK_EQ(std::string(head, 5), std::string("host "));

    // Snapshot through the reader: full bytes, position still 5.
    std::vector<std::uint8_t> snapshot = {0xAA};
    WD_CHECK_EQ(h.services.read_file_contents(reader, snapshot), windroid::kStatusSuccess);
    WD_CHECK(snapshot == bytes_of(payload));
    std::byte position_buffer[8] = {};
    st = h.query_info(reader, position_buffer, sizeof(position_buffer), 14);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK_EQ(u64_at(position_buffer, 0), u64{5});

    // The next read on the reader continues at the untouched position 5.
    char tail[64] = {};
    st = h.read(reader, tail, sizeof(tail), nullptr);
    check_result(h, st, windroid::kStatusSuccess, payload.size() - 5);
    WD_CHECK_EQ(std::string(tail, payload.size() - 5), payload.substr(5));

    // The writer's position sits at EOF; a snapshot through it still returns
    // all bytes and leaves the position at EOF (the next read is END_OF_FILE).
    snapshot = {0xAA};
    WD_CHECK_EQ(h.services.read_file_contents(writer, snapshot), windroid::kStatusSuccess);
    WD_CHECK(snapshot == bytes_of(payload));
    st = h.query_info(writer, position_buffer, sizeof(position_buffer), 14);
    check_result(h, st, windroid::kStatusSuccess, 8);
    WD_CHECK_EQ(u64_at(position_buffer, 0), payload.size());
    char eof_probe[4] = {};
    st = h.read(writer, eof_probe, 1, nullptr);
    check_result(h, st, windroid::kStatusEndOfFile, 0);

    // A file placed on the host directly is visible to the snapshot hook too.
    host_write_file(temp.path / "direct.bin", direct_payload);
    GuestPath direct_path(u"\\??\\C:\\direct.bin");
    st = h.open(direct_path, windroid::kFileGenericRead, share, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Opened));
    const u64 direct = h.handle;
    snapshot = {0xEE, 0xEE, 0xEE};
    WD_CHECK_EQ(h.services.read_file_contents(direct, snapshot), windroid::kStatusSuccess);
    WD_CHECK(snapshot == bytes_of(direct_payload));
    WD_CHECK_EQ(h.close(direct), expected_status(windroid::kStatusSuccess));
    snapshot = {0xAA};
    WD_CHECK_EQ(h.services.read_file_contents(direct, snapshot), windroid::kStatusInvalidHandle);
    WD_CHECK(snapshot == (std::vector<std::uint8_t>{0xAA}));

    // OVERWRITE_IF truncates the host file in place; snapshots of the new
    // handle and of the still-open old handles now return no bytes.
    st = h.create(payload_path, kRW, share, windroid::kFileOverwriteIf, sync);
    check_result(h, st, windroid::kStatusSuccess, static_cast<u64>(OpenResult::Overwritten));
    const u64 truncator = h.handle;
    snapshot = {0xAA};
    WD_CHECK_EQ(h.services.read_file_contents(truncator, snapshot), windroid::kStatusSuccess);
    WD_CHECK(snapshot.empty());
    snapshot = {0xAA};
    WD_CHECK_EQ(h.services.read_file_contents(reader, snapshot), windroid::kStatusSuccess);
    WD_CHECK(snapshot.empty());
    snapshot = {0xAA};
    WD_CHECK_EQ(h.services.read_file_contents(writer, snapshot), windroid::kStatusSuccess);
    WD_CHECK(snapshot.empty());
    WD_CHECK_EQ(h.close(truncator), expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(h.close(reader), expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(h.close(writer), expected_status(windroid::kStatusSuccess));
    WD_CHECK_EQ(host_read_file(temp.path / "snapshot.bin"), std::string());
}

// Minimal FileBackend exposing one synthetic file ("probe.bin") whose reported
// size, readable bytes, chunking and failure point are scripted by the test.
// It never allocates reported_size bytes, so the snapshot size guard can be
// exercised without a gigabyte-sized buffer.
class ScriptedBackend final : public windroid::FileBackend {
public:
    struct Spec {
        std::uint64_t reported_size = 0;
        std::string available;           // bytes actually readable
        std::size_t max_chunk = 0;       // 0 = no artificial chunking
        std::size_t fail_on_read_call = 0;  // 1-based read call that fails; 0 = never
        std::uint32_t stat_status = 0;   // non-zero: every stat() fails with this status
    };

    struct Handle final : windroid::BackendFile {
        explicit Handle(ScriptedBackend& owner) noexcept : owner_(&owner) {}

        bool is_directory() const noexcept override { return false; }

        std::uint32_t stat(FileStat& out) const override {
            ++owner_->stat_calls;
            if (owner_->spec.stat_status != 0) {
                return owner_->spec.stat_status;
            }
            out = FileStat{};
            out.size = owner_->spec.reported_size;
            return windroid::kStatusSuccess;
        }

        std::uint32_t read(std::uint64_t offset, std::byte* buffer, std::size_t length,
                           std::size_t& bytes_read) override {
            ++owner_->read_calls;
            bytes_read = 0;
            const Spec& file_spec = owner_->spec;
            if (file_spec.fail_on_read_call != 0 &&
                owner_->read_calls >= file_spec.fail_on_read_call) {
                return windroid::kStatusIoDeviceError;
            }
            if (offset >= file_spec.available.size()) {
                return windroid::kStatusSuccess;
            }
            std::size_t count = std::min(
                length, file_spec.available.size() - static_cast<std::size_t>(offset));
            if (file_spec.max_chunk != 0) {
                count = std::min(count, file_spec.max_chunk);
            }
            if (count > 0) {
                std::memcpy(buffer,
                            file_spec.available.data() + static_cast<std::size_t>(offset), count);
            }
            bytes_read = count;
            owner_->bytes_read_total += count;
            return windroid::kStatusSuccess;
        }

        std::uint32_t write(std::uint64_t, const std::byte*, std::size_t,
                            std::size_t& bytes_written) override {
            bytes_written = 0;
            return windroid::kStatusAccessDenied;
        }

        std::uint32_t list_directory(std::vector<DirectoryEntry>&) const override {
            return windroid::kStatusNotADirectory;
        }

        ScriptedBackend* owner_;
    };

    explicit ScriptedBackend(Spec spec) : spec(std::move(spec)) {}

    char drive_letter() const noexcept override { return 'C'; }

    std::uint32_t resolve(const FilePath& path, windroid::ResolvedPath& out) const override {
        const bool is_root = path.components.empty();
        const bool is_probe = path.components.size() == 1 && path.components[0] == "probe.bin";
        out.exists = is_root || is_probe;
        out.is_directory = is_root;
        out.canonical = is_root ? std::string() : std::string("probe.bin");
        out.stat = FileStat{};
        out.stat.is_directory = is_root;
        out.stat.size = is_root ? 0 : spec.reported_size;
        return windroid::kStatusSuccess;
    }

    std::uint32_t open(const FilePath& path, const windroid::OpenFileRequest&,
                       std::unique_ptr<windroid::BackendFile>& file,
                       windroid::OpenOutcome& outcome) override {
        if (path.components.size() != 1 || path.components[0] != "probe.bin") {
            return windroid::kStatusObjectNameNotFound;
        }
        outcome.result = windroid::OpenResult::Opened;
        outcome.is_directory = false;
        outcome.canonical = "probe.bin";
        outcome.stat = FileStat{};
        outcome.stat.size = spec.reported_size;
        file = std::make_unique<Handle>(*this);
        return windroid::kStatusSuccess;
    }

    Spec spec;
    mutable std::size_t stat_calls = 0;
    mutable std::size_t read_calls = 0;
    mutable std::size_t bytes_read_total = 0;
};

WD_TEST(files_read_file_contents_errors_and_limits) {
    const u32 share = windroid::kFileShareAll;
    const u32 sync = windroid::kFileSynchronousIoNonAlert;
    GuestPath probe(u"\\??\\C:\\probe.bin");
    const std::vector<std::uint8_t> sentinel = {0xAA, 0xBB};

    // Reads are looped in chunks until the reported size is reached.
    {
        ScriptedBackend::Spec spec;
        spec.reported_size = 5;
        spec.available = "abcde";
        spec.max_chunk = 2;
        auto backend = std::make_unique<ScriptedBackend>(std::move(spec));
        ScriptedBackend* raw = backend.get();
        FileHarness h(std::move(backend));
        WD_CHECK_EQ(h.open(probe, windroid::kFileGenericRead, share, sync),
                    expected_status(windroid::kStatusSuccess));
        std::vector<std::uint8_t> snapshot = sentinel;
        WD_CHECK_EQ(h.services.read_file_contents(h.handle, snapshot), windroid::kStatusSuccess);
        WD_CHECK(snapshot == bytes_of("abcde"));
        WD_CHECK_EQ(raw->read_calls, std::size_t{3});  // 2 + 2 + 1 bytes
        WD_CHECK_EQ(raw->bytes_read_total, std::size_t{5});
        WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    }

    // A file larger than the 1 GiB snapshot guard is rejected before any
    // allocation or backend read (the fake backend never allocates the size).
    {
        ScriptedBackend::Spec spec;
        spec.reported_size = (std::uint64_t{1} << 30) + 1;
        auto backend = std::make_unique<ScriptedBackend>(std::move(spec));
        ScriptedBackend* raw = backend.get();
        FileHarness h(std::move(backend));
        WD_CHECK_EQ(h.open(probe, windroid::kFileGenericRead, share, sync),
                    expected_status(windroid::kStatusSuccess));
        std::vector<std::uint8_t> snapshot = sentinel;
        WD_CHECK_EQ(h.services.read_file_contents(h.handle, snapshot),
                    windroid::kStatusInvalidParameter);
        WD_CHECK(snapshot == sentinel);
        WD_CHECK_EQ(raw->read_calls, std::size_t{0});
        WD_CHECK_EQ(raw->bytes_read_total, std::size_t{0});
        WD_CHECK_EQ(raw->stat_calls, std::size_t{1});
        WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    }

    // A stat failure is propagated and leaves the caller's vector untouched.
    {
        ScriptedBackend::Spec spec;
        spec.reported_size = 4;
        spec.available = "abcd";
        spec.stat_status = windroid::kStatusAccessDenied;
        auto backend = std::make_unique<ScriptedBackend>(std::move(spec));
        ScriptedBackend* raw = backend.get();
        FileHarness h(std::move(backend));
        WD_CHECK_EQ(h.open(probe, windroid::kFileGenericRead, share, sync),
                    expected_status(windroid::kStatusSuccess));
        std::vector<std::uint8_t> snapshot = sentinel;
        WD_CHECK_EQ(h.services.read_file_contents(h.handle, snapshot),
                    windroid::kStatusAccessDenied);
        WD_CHECK(snapshot == sentinel);
        WD_CHECK_EQ(raw->read_calls, std::size_t{0});
        WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    }

    // A read failure mid-way clears the partially filled vector and returns
    // the backend's error instead of a truncated file.
    {
        ScriptedBackend::Spec spec;
        spec.reported_size = 8;
        spec.available = "abcdefgh";
        spec.max_chunk = 3;
        spec.fail_on_read_call = 2;
        auto backend = std::make_unique<ScriptedBackend>(std::move(spec));
        ScriptedBackend* raw = backend.get();
        FileHarness h(std::move(backend));
        WD_CHECK_EQ(h.open(probe, windroid::kFileGenericRead, share, sync),
                    expected_status(windroid::kStatusSuccess));
        std::vector<std::uint8_t> snapshot = sentinel;
        WD_CHECK_EQ(h.services.read_file_contents(h.handle, snapshot),
                    windroid::kStatusIoDeviceError);
        WD_CHECK(snapshot.empty());
        WD_CHECK_EQ(raw->read_calls, std::size_t{2});
        WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    }

    // The file shrank between stat and read: the snapshot is the readable
    // prefix and still reports success (a concurrent truncation is not an error).
    {
        ScriptedBackend::Spec spec;
        spec.reported_size = 8;
        spec.available = "abc";
        auto backend = std::make_unique<ScriptedBackend>(std::move(spec));
        ScriptedBackend* raw = backend.get();
        FileHarness h(std::move(backend));
        WD_CHECK_EQ(h.open(probe, windroid::kFileGenericRead, share, sync),
                    expected_status(windroid::kStatusSuccess));
        std::vector<std::uint8_t> snapshot = sentinel;
        WD_CHECK_EQ(h.services.read_file_contents(h.handle, snapshot), windroid::kStatusSuccess);
        WD_CHECK(snapshot == bytes_of("abc"));
        WD_CHECK_EQ(raw->read_calls, std::size_t{2});  // 3 bytes, then a zero-byte EOF read
        WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    }

    // A zero-size file needs no backend read at all.
    {
        ScriptedBackend::Spec spec;
        auto backend = std::make_unique<ScriptedBackend>(std::move(spec));
        ScriptedBackend* raw = backend.get();
        FileHarness h(std::move(backend));
        WD_CHECK_EQ(h.open(probe, windroid::kFileGenericRead, share, sync),
                    expected_status(windroid::kStatusSuccess));
        std::vector<std::uint8_t> snapshot = sentinel;
        WD_CHECK_EQ(h.services.read_file_contents(h.handle, snapshot), windroid::kStatusSuccess);
        WD_CHECK(snapshot.empty());
        WD_CHECK_EQ(raw->read_calls, std::size_t{0});
        WD_CHECK_EQ(h.close(h.handle), expected_status(windroid::kStatusSuccess));
    }
}

}  // namespace
