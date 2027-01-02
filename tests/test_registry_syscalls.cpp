// Unit tests for the guest-facing registry ABI: OBJECT_ATTRIBUTES and
// UNICODE_STRING decoding, KEY_VALUE_* encoders, enumeration ordering,
// argument validation and NtInitializeRegistry no-op semantics.

#include "framework.hpp"
#include "pe_fixture.hpp"

#include "windroid/registry.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

using namespace windroid;

namespace {

struct alignas(8) GuestUnicodeString {
    std::uint16_t length = 0;
    std::uint16_t maximum_length = 0;
    std::uint32_t reserved = 0;
    std::uint64_t buffer = 0;
};
static_assert(sizeof(GuestUnicodeString) == 16);

struct alignas(8) GuestObjectAttributes {
    std::uint32_t length = 48;
    std::uint32_t pad0 = 0;
    std::uint64_t root_directory = 0;
    std::uint64_t object_name = 0;
    std::uint32_t attributes = 0;
    std::uint32_t pad1 = 0;
    std::uint64_t security_descriptor = 0;
    std::uint64_t security_quality_of_service = 0;
};
static_assert(sizeof(GuestObjectAttributes) == 48);

constexpr std::uint64_t kSentinelHandle = 0xDEADBEEFCAFEBABEull;
constexpr std::uint32_t kSentinelU32 = 0xDEADBEEFu;

template <typename T>
std::uint64_t address_of(T& object) {
    return static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(&object));
}

std::uint64_t pointer_value(const void* pointer) {
    return static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(pointer));
}

void bind_unicode(GuestUnicodeString& unicode, std::u16string& storage,
                  std::u16string_view text) {
    storage.assign(text);
    unicode = GuestUnicodeString{};
    unicode.length = static_cast<std::uint16_t>(storage.size() * 2);
    unicode.maximum_length = unicode.length;
    unicode.buffer = storage.empty() ? 0 : address_of(storage[0]);
}

std::vector<std::byte> utf16le(std::u16string_view text, bool with_nul = false) {
    const std::size_t units = text.size() + (with_nul ? 1 : 0);
    std::vector<std::byte> bytes(units * 2);
    for (std::size_t i = 0; i < text.size(); ++i) {
        const std::uint16_t unit = static_cast<std::uint16_t>(text[i]);
        bytes[2 * i] = static_cast<std::byte>(unit & 0xFFu);
        bytes[2 * i + 1] = static_cast<std::byte>((unit >> 8) & 0xFFu);
    }
    return bytes;
}

std::uint32_t le_u32(const std::byte* data) {
    return static_cast<std::uint32_t>(data[0]) |
           (static_cast<std::uint32_t>(data[1]) << 8) |
           (static_cast<std::uint32_t>(data[2]) << 16) |
           (static_cast<std::uint32_t>(data[3]) << 24);
}

std::u16string decode_utf16le(const std::byte* data, std::size_t byte_count) {
    std::u16string text(byte_count / 2, u'\0');
    for (std::size_t i = 0; i < text.size(); ++i) {
        const std::uint16_t unit =
            static_cast<std::uint16_t>(static_cast<std::uint8_t>(data[2 * i])) |
            static_cast<std::uint16_t>(static_cast<std::uint8_t>(data[2 * i + 1]) << 8);
        text[i] = static_cast<char16_t>(unit);
    }
    return text;
}

bool all_bytes_are(const std::byte* data, std::size_t size, std::byte value) {
    for (std::size_t i = 0; i < size; ++i) {
        if (data[i] != value) {
            return false;
        }
    }
    return true;
}

// ---- ABI call helpers ------------------------------------------------------

std::uint64_t open_key_abi(RegistryServices& services, std::uint64_t root_directory,
                           std::u16string_view path, std::uint64_t& handle_slot,
                           std::uint32_t desired_access = 0) {
    std::u16string text;
    GuestUnicodeString unicode;
    bind_unicode(unicode, text, path);
    GuestObjectAttributes attributes;
    attributes.root_directory = root_directory;
    attributes.object_name = address_of(unicode);
    SyscallCall call{};
    call.arguments[0] = address_of(handle_slot);
    call.arguments[1] = desired_access;
    call.arguments[2] = address_of(attributes);
    return services.nt_open_key(call);
}

std::uint64_t create_key_abi(RegistryServices& services, std::uint64_t root_directory,
                             std::u16string_view path, std::uint32_t create_options,
                             std::uint64_t& handle_slot, std::uint32_t* disposition) {
    std::u16string text;
    GuestUnicodeString unicode;
    bind_unicode(unicode, text, path);
    GuestObjectAttributes attributes;
    attributes.root_directory = root_directory;
    attributes.object_name = address_of(unicode);
    SyscallCall call{};
    call.arguments[0] = address_of(handle_slot);
    call.arguments[1] = 0x00020019u;  // desired access, recorded and not enforced
    call.arguments[2] = address_of(attributes);
    call.arguments[5] = create_options;
    call.arguments[6] = disposition != nullptr ? address_of(*disposition) : 0;
    return services.nt_create_key(call);
}

std::uint64_t call_set_value(RegistryServices& services, std::uint64_t handle,
                             std::uint64_t name_pointer, std::uint32_t type,
                             std::uint64_t data_pointer, std::uint64_t data_size,
                             std::uint64_t title_index = 0) {
    SyscallCall call{};
    call.arguments[0] = handle;
    call.arguments[1] = name_pointer;
    call.arguments[2] = title_index;
    call.arguments[3] = type;
    call.arguments[4] = data_pointer;
    call.arguments[5] = data_size;
    return services.nt_set_value_key(call);
}

std::uint64_t call_delete_value(RegistryServices& services, std::uint64_t handle,
                                std::uint64_t name_pointer) {
    SyscallCall call{};
    call.arguments[0] = handle;
    call.arguments[1] = name_pointer;
    return services.nt_delete_value_key(call);
}

std::uint64_t call_query_value(RegistryServices& services, std::uint64_t handle,
                               std::uint64_t name_pointer, std::uint32_t info_class,
                               std::uint64_t buffer_pointer, std::uint64_t length,
                               std::uint64_t result_length_pointer) {
    SyscallCall call{};
    call.arguments[0] = handle;
    call.arguments[1] = name_pointer;
    call.arguments[2] = info_class;
    call.arguments[3] = buffer_pointer;
    call.arguments[4] = length;
    call.arguments[5] = result_length_pointer;
    return services.nt_query_value_key(call);
}

std::uint64_t call_enumerate_value(RegistryServices& services, std::uint64_t handle,
                                   std::uint64_t index, std::uint32_t info_class,
                                   std::uint64_t buffer_pointer, std::uint64_t length,
                                   std::uint64_t result_length_pointer) {
    SyscallCall call{};
    call.arguments[0] = handle;
    call.arguments[1] = index;
    call.arguments[2] = info_class;
    call.arguments[3] = buffer_pointer;
    call.arguments[4] = length;
    call.arguments[5] = result_length_pointer;
    return services.nt_enumerate_value_key(call);
}

const std::u16string_view kProcessorPath =
    u"\\Registry\\Machine\\Hardware\\Description\\System\\CentralProcessor\\0";
const std::u16string_view kSessionManagerPath =
    u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager";
const std::u16string_view kEnvironmentPath =
    u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\Environment";
const std::u16string_view kDosDevicesPath =
    u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\DOS Devices";
const std::u16string_view kIdentifierText =
    u"ARMv8 (64-bit) Family 8 Model 0 Stepping 0";

}  // namespace

WD_TEST(registry_syscalls_open_key_decodes_object_attributes) {
    RegistryServices services;

    std::uint64_t system = kSentinelHandle;
    WD_CHECK_EQ(open_key_abi(services, 0, u"\\Registry\\Machine\\System", system, 0x000F0000u),
                std::uint64_t{kStatusSuccess});
    WD_CHECK(system >= kRegistryHandleBase);
    WD_CHECK(services.is_handle(system));

    // OA.RootDirectory is used for relative paths; the relative string is
    // decoded from OA.ObjectName and walked case-insensitively.
    std::uint64_t session_manager = kSentinelHandle;
    WD_CHECK_EQ(open_key_abi(services, system,
                             u"currentcontrolset\\CONTROL\\session manager", session_manager),
                std::uint64_t{kStatusSuccess});
    WD_CHECK(services.is_handle(session_manager));

    std::uint64_t environment = kSentinelHandle;
    WD_CHECK_EQ(open_key_abi(services, session_manager, u"Environment", environment),
                std::uint64_t{kStatusSuccess});
    WD_CHECK(services.is_handle(environment));

    std::uint64_t root = kSentinelHandle;
    WD_CHECK_EQ(open_key_abi(services, 0, u"\\Registry", root), std::uint64_t{kStatusSuccess});
    std::uint64_t machine = kSentinelHandle;
    WD_CHECK_EQ(open_key_abi(services, root, u"Machine", machine),
                std::uint64_t{kStatusSuccess});
    std::uint64_t hardware = kSentinelHandle;
    WD_CHECK_EQ(open_key_abi(services, machine, u"Hardware", hardware),
                std::uint64_t{kStatusSuccess});

    // Absolute paths ignore root_directory entirely.
    std::uint64_t system_absolute = kSentinelHandle;
    WD_CHECK_EQ(open_key_abi(services, 0xDEADBEEFull, u"\\Registry\\Machine\\System",
                             system_absolute),
                std::uint64_t{kStatusSuccess});
    WD_CHECK(services.is_handle(system_absolute));
    WD_CHECK_EQ(services.handle_count(), std::size_t{7});

    const std::size_t live_before_failures = services.handle_count();
    std::uint64_t out = kSentinelHandle;
    GuestObjectAttributes attributes;
    auto raw_open = [&](std::uint64_t root_directory, std::uint64_t object_name) {
        attributes.root_directory = root_directory;
        attributes.object_name = object_name;
        SyscallCall call{};
        call.arguments[0] = address_of(out);
        call.arguments[2] = address_of(attributes);
        return services.nt_open_key(call);
    };

    // Null out pointer / null OBJECT_ATTRIBUTES.
    {
        SyscallCall call{};
        WD_CHECK_EQ(services.nt_open_key(call), std::uint64_t{kStatusInvalidParameter});
        call.arguments[0] = address_of(out);
        call.arguments[2] = 0;
        WD_CHECK_EQ(services.nt_open_key(call), std::uint64_t{kStatusInvalidParameter});
        call.arguments[0] = 0;
        call.arguments[2] = address_of(attributes);
        WD_CHECK_EQ(services.nt_open_key(call), std::uint64_t{kStatusInvalidParameter});
        WD_CHECK_EQ(out, kSentinelHandle);
    }

    std::u16string raw_storage;
    GuestUnicodeString raw_unicode;
    bind_unicode(raw_unicode, raw_storage, u"\\Registry\\Machine");

    // Null ObjectName -> OBJECT_NAME_INVALID.
    WD_CHECK_EQ(raw_open(0, 0), std::uint64_t{kStatusObjectNameInvalid});
    WD_CHECK_EQ(out, kSentinelHandle);

    // Zero-length UNICODE_STRING -> OBJECT_NAME_INVALID (open requires a name).
    raw_unicode.length = 0;
    raw_unicode.maximum_length = 0;
    raw_unicode.buffer = 0;
    WD_CHECK_EQ(raw_open(0, address_of(raw_unicode)), std::uint64_t{kStatusObjectNameInvalid});

    // Odd Length.
    raw_unicode.length = 3;
    raw_unicode.maximum_length = 3;
    raw_unicode.buffer = address_of(raw_storage[0]);
    WD_CHECK_EQ(raw_open(0, address_of(raw_unicode)), std::uint64_t{kStatusObjectNameInvalid});

    // Length > MaximumLength.
    raw_unicode.length = 4;
    raw_unicode.maximum_length = 2;
    raw_unicode.buffer = address_of(raw_storage[0]);
    WD_CHECK_EQ(raw_open(0, address_of(raw_unicode)), std::uint64_t{kStatusObjectNameInvalid});

    // Length > Options::max_name_bytes (default 2048).
    raw_unicode.length = 2050;
    raw_unicode.maximum_length = 4096;
    raw_unicode.buffer = address_of(raw_storage[0]);
    WD_CHECK_EQ(raw_open(0, address_of(raw_unicode)), std::uint64_t{kStatusObjectNameInvalid});

    // Non-zero Length with a null Buffer.
    raw_unicode.length = 2;
    raw_unicode.maximum_length = 2;
    raw_unicode.buffer = 0;
    WD_CHECK_EQ(raw_open(0, address_of(raw_unicode)), std::uint64_t{kStatusObjectNameInvalid});

    // Valid syntax but absent key -> OBJECT_NAME_NOT_FOUND, output untouched.
    std::uint64_t unknown_out = kSentinelHandle;
    WD_CHECK_EQ(open_key_abi(services, 0, u"\\Registry\\Machine\\NoSuchKey", unknown_out),
                std::uint64_t{kStatusObjectNameNotFound});
    WD_CHECK_EQ(unknown_out, kSentinelHandle);

    WD_CHECK_EQ(out, kSentinelHandle);
    WD_CHECK_EQ(services.handle_count(), live_before_failures);
    WD_CHECK_EQ(live_before_failures, std::size_t{7});
}

WD_TEST(registry_syscalls_query_value_key_writes_partial_information) {
    RegistryServices services;

    std::uint64_t processor = kSentinelHandle;
    WD_CHECK_EQ(open_key_abi(services, 0, kProcessorPath, processor),
                std::uint64_t{kStatusSuccess});

    std::u16string name_storage;
    GuestUnicodeString name;
    bind_unicode(name, name_storage, u"Identifier");
    const std::vector<std::byte> expected_data = utf16le(kIdentifierText, true);
    WD_CHECK_EQ(expected_data.size(), std::size_t{86});  // 42 chars + NUL
    const std::uint32_t required = 12u + static_cast<std::uint32_t>(expected_data.size());
    WD_CHECK_EQ(required, 32u + 66u);

    // Partial information: 12-byte header (TitleIndex=0, Type=REG_SZ, DataLength)
    // followed by UTF-16LE data including the trailing NUL.
    alignas(8) std::byte buffer[256];
    std::memset(buffer, 0xCC, sizeof(buffer));
    std::uint32_t result_length = kSentinelU32;
    WD_CHECK_EQ(call_query_value(services, processor, address_of(name), 2, address_of(buffer),
                                 sizeof(buffer), address_of(result_length)),
                std::uint64_t{kStatusSuccess});
    WD_CHECK_EQ(result_length, required);
    WD_CHECK_EQ(le_u32(buffer + 0), 0u);
    WD_CHECK_EQ(le_u32(buffer + 4), kRegSz);
    WD_CHECK_EQ(le_u32(buffer + 8), static_cast<std::uint32_t>(expected_data.size()));
    for (std::size_t i = 0; i < expected_data.size(); ++i) {
        WD_CHECK(buffer[12 + i] == expected_data[i]);
    }

    // Exact-fit buffer succeeds and ResultLength == bytes written.
    std::vector<std::byte> exact(required, std::byte{0xCC});
    result_length = kSentinelU32;
    WD_CHECK_EQ(call_query_value(services, processor, address_of(name), 2,
                                 pointer_value(exact.data()), exact.size(),
                                 address_of(result_length)),
                std::uint64_t{kStatusSuccess});
    WD_CHECK_EQ(result_length, required);
    WD_CHECK_EQ(le_u32(exact.data() + 0), 0u);
    WD_CHECK_EQ(le_u32(exact.data() + 4), kRegSz);
    WD_CHECK_EQ(le_u32(exact.data() + 8), static_cast<std::uint32_t>(expected_data.size()));
    for (std::size_t i = 0; i < expected_data.size(); ++i) {
        WD_CHECK(exact[12 + i] == expected_data[i]);
    }

    // length == required - 1: BUFFER_TOO_SMALL, ResultLength = required, buffer untouched.
    std::vector<std::byte> one_short(required, std::byte{0xCC});
    result_length = kSentinelU32;
    WD_CHECK_EQ(call_query_value(services, processor, address_of(name), 2,
                                 pointer_value(one_short.data()), required - 1,
                                 address_of(result_length)),
                std::uint64_t{kStatusBufferTooSmall});
    WD_CHECK_EQ(result_length, required);
    WD_CHECK(all_bytes_are(one_short.data(), one_short.size(), std::byte{0xCC}));

    // length == 0: BUFFER_TOO_SMALL, ResultLength = required, buffer untouched.
    std::memset(buffer, 0xCC, sizeof(buffer));
    result_length = kSentinelU32;
    WD_CHECK_EQ(call_query_value(services, processor, address_of(name), 2, address_of(buffer), 0,
                                 address_of(result_length)),
                std::uint64_t{kStatusBufferTooSmall});
    WD_CHECK_EQ(result_length, required);
    WD_CHECK(all_bytes_are(buffer, sizeof(buffer), std::byte{0xCC}));

    // Null buffer is always BUFFER_TOO_SMALL (even with a sufficient Length),
    // and ResultLength still receives the required size.
    result_length = kSentinelU32;
    WD_CHECK_EQ(call_query_value(services, processor, address_of(name), 2, 0, sizeof(buffer),
                                 address_of(result_length)),
                std::uint64_t{kStatusBufferTooSmall});
    WD_CHECK_EQ(result_length, required);

    // Null ResultLength is accepted.
    std::vector<std::byte> no_result(required, std::byte{0xCC});
    WD_CHECK_EQ(call_query_value(services, processor, address_of(name), 2,
                                 pointer_value(no_result.data()), no_result.size(), 0),
                std::uint64_t{kStatusSuccess});
    for (std::size_t i = 0; i < expected_data.size(); ++i) {
        WD_CHECK(no_result[12 + i] == expected_data[i]);
    }

    // Missing value: NOT_FOUND with buffer and ResultLength untouched.
    std::u16string missing_storage;
    GuestUnicodeString missing;
    bind_unicode(missing, missing_storage, u"NoSuchValue");
    std::vector<std::byte> sentinel_buffer(256, std::byte{0xCC});
    result_length = kSentinelU32;
    WD_CHECK_EQ(call_query_value(services, processor, address_of(missing), 2,
                                 pointer_value(sentinel_buffer.data()), sentinel_buffer.size(),
                                 address_of(result_length)),
                std::uint64_t{kStatusObjectNameNotFound});
    WD_CHECK_EQ(result_length, kSentinelU32);
    WD_CHECK(all_bytes_are(sentinel_buffer.data(), sentinel_buffer.size(), std::byte{0xCC}));

    // Null ValueName selects the default value; Processor0 has none -> NOT_FOUND,
    // still without touching buffer or ResultLength.
    result_length = kSentinelU32;
    WD_CHECK_EQ(call_query_value(services, processor, 0, 2,
                                 pointer_value(sentinel_buffer.data()), sentinel_buffer.size(),
                                 address_of(result_length)),
                std::uint64_t{kStatusObjectNameNotFound});
    WD_CHECK_EQ(result_length, kSentinelU32);
    WD_CHECK(all_bytes_are(sentinel_buffer.data(), sentinel_buffer.size(), std::byte{0xCC}));

    // Closed handle -> INVALID_HANDLE with outputs untouched.
    WD_CHECK(services.close_handle(processor));
    result_length = kSentinelU32;
    WD_CHECK_EQ(call_query_value(services, processor, address_of(name), 2,
                                 pointer_value(sentinel_buffer.data()), sentinel_buffer.size(),
                                 address_of(result_length)),
                std::uint64_t{kStatusInvalidHandle});
    WD_CHECK_EQ(result_length, kSentinelU32);
    WD_CHECK(all_bytes_are(sentinel_buffer.data(), sentinel_buffer.size(), std::byte{0xCC}));
}

WD_TEST(registry_syscalls_query_value_key_supports_basic_full_and_rejects_align64) {
    RegistryServices services;

    std::uint64_t processor = kSentinelHandle;
    WD_CHECK_EQ(open_key_abi(services, 0, kProcessorPath, processor),
                std::uint64_t{kStatusSuccess});

    std::u16string name_storage;
    GuestUnicodeString name;
    bind_unicode(name, name_storage, u"Identifier");
    const std::vector<std::byte> expected_data = utf16le(kIdentifierText, true);
    const std::uint32_t name_bytes = 20u;  // "Identifier" = 10 UTF-16 units

    // ---- KeyValueBasicInformation (0): 12-byte header + name bytes, no data ----
    std::vector<std::byte> basic(12 + name_bytes, std::byte{0xCC});
    std::uint32_t result_length = kSentinelU32;
    WD_CHECK_EQ(call_query_value(services, processor, address_of(name), 0,
                                 pointer_value(basic.data()), basic.size(),
                                 address_of(result_length)),
                std::uint64_t{kStatusSuccess});
    WD_CHECK_EQ(result_length, 12u + name_bytes);
    WD_CHECK_EQ(le_u32(basic.data() + 0), 0u);
    WD_CHECK_EQ(le_u32(basic.data() + 4), kRegSz);
    WD_CHECK_EQ(le_u32(basic.data() + 8), name_bytes);
    WD_CHECK(decode_utf16le(basic.data() + 12, name_bytes) == u"Identifier");

    std::vector<std::byte> basic_short(12 + name_bytes, std::byte{0xCC});
    result_length = kSentinelU32;
    WD_CHECK_EQ(call_query_value(services, processor, address_of(name), 0,
                                 pointer_value(basic_short.data()), basic_short.size() - 1,
                                 address_of(result_length)),
                std::uint64_t{kStatusBufferTooSmall});
    WD_CHECK_EQ(result_length, 12u + name_bytes);
    WD_CHECK(all_bytes_are(basic_short.data(), basic_short.size(), std::byte{0xCC}));

    // ---- KeyValueFullInformation (1): 20-byte header, name, 8-aligned data ----
    const std::uint32_t data_offset = 40u;  // align_up(20 + 20, 8)
    const std::uint32_t full_required =
        data_offset + static_cast<std::uint32_t>(expected_data.size());  // 126
    std::vector<std::byte> full(full_required, std::byte{0xCC});
    result_length = kSentinelU32;
    WD_CHECK_EQ(call_query_value(services, processor, address_of(name), 1,
                                 pointer_value(full.data()), full.size(),
                                 address_of(result_length)),
                std::uint64_t{kStatusSuccess});
    WD_CHECK_EQ(result_length, full_required);
    WD_CHECK_EQ(le_u32(full.data() + 0), 0u);
    WD_CHECK_EQ(le_u32(full.data() + 4), kRegSz);
    WD_CHECK_EQ(le_u32(full.data() + 8), data_offset);
    WD_CHECK_EQ(le_u32(full.data() + 12), static_cast<std::uint32_t>(expected_data.size()));
    WD_CHECK_EQ(le_u32(full.data() + 16), name_bytes);
    WD_CHECK_EQ(data_offset % 8u, 0u);
    WD_CHECK(decode_utf16le(full.data() + 20, name_bytes) == u"Identifier");
    for (std::size_t i = 0; i < expected_data.size(); ++i) {
        WD_CHECK(full[data_offset + i] == expected_data[i]);
    }

    // A shorter name exercises the padding between Name and DataOffset:
    // "VendorIdentifier" = 32 name bytes -> align_up(52, 8) = 56; data "ARM"+NUL = 8.
    std::u16string vendor_storage;
    GuestUnicodeString vendor;
    bind_unicode(vendor, vendor_storage, u"VendorIdentifier");
    const std::vector<std::byte> vendor_data = utf16le(u"ARM", true);
    std::vector<std::byte> vendor_full(64, std::byte{0xCC});
    result_length = kSentinelU32;
    WD_CHECK_EQ(call_query_value(services, processor, address_of(vendor), 1,
                                 pointer_value(vendor_full.data()), vendor_full.size(),
                                 address_of(result_length)),
                std::uint64_t{kStatusSuccess});
    WD_CHECK_EQ(result_length, 64u);
    WD_CHECK_EQ(le_u32(vendor_full.data() + 0), 0u);
    WD_CHECK_EQ(le_u32(vendor_full.data() + 4), kRegSz);
    WD_CHECK_EQ(le_u32(vendor_full.data() + 8), 56u);
    WD_CHECK_EQ(le_u32(vendor_full.data() + 12), 8u);
    WD_CHECK_EQ(le_u32(vendor_full.data() + 16), 32u);
    WD_CHECK(decode_utf16le(vendor_full.data() + 20, 32) == u"VendorIdentifier");
    for (std::size_t i = 52; i < 56; ++i) {
        WD_CHECK(vendor_full[i] == std::byte{0x00});  // zero-filled alignment padding
    }
    for (std::size_t i = 0; i < vendor_data.size(); ++i) {
        WD_CHECK(vendor_full[56 + i] == vendor_data[i]);
    }

    // ---- Align64 classes (3/4/5) and unknown classes are rejected ----
    const std::uint32_t unsupported[] = {3u, 4u, 5u, 6u, 99u, 0xFFFFFFFFu};
    for (const std::uint32_t info_class : unsupported) {
        std::vector<std::byte> buffer(256, std::byte{0xCC});
        result_length = kSentinelU32;
        WD_CHECK_EQ(call_query_value(services, processor, address_of(name), info_class,
                                     pointer_value(buffer.data()), buffer.size(),
                                     address_of(result_length)),
                    std::uint64_t{kStatusInvalidInfoClass});
        WD_CHECK_EQ(result_length, kSentinelU32);
        WD_CHECK(all_bytes_are(buffer.data(), buffer.size(), std::byte{0xCC}));
    }

    // Class validation precedes the buffer check: an unsupported class with a
    // null buffer and zero length still reports INVALID_INFO_CLASS.
    result_length = kSentinelU32;
    WD_CHECK_EQ(call_query_value(services, processor, address_of(name), 3, 0, 0,
                                 address_of(result_length)),
                std::uint64_t{kStatusInvalidInfoClass});
    WD_CHECK_EQ(result_length, kSentinelU32);
}

WD_TEST(registry_syscalls_enumerate_value_key_reports_end_before_class_check) {
    RegistryServices services;

    // ---- Empty key: DOS Devices has no values; every index/class is at end ----
    std::uint64_t dos_devices = kSentinelHandle;
    WD_CHECK_EQ(open_key_abi(services, 0, kDosDevicesPath, dos_devices),
                std::uint64_t{kStatusSuccess});

    const std::uint32_t classes[] = {0u, 1u, 2u, 3u, 4u, 5u, 99u};
    for (const std::uint64_t index : {std::uint64_t{0}, std::uint64_t{1}}) {
        for (const std::uint32_t info_class : classes) {
            alignas(8) std::byte buffer[64];
            std::memset(buffer, 0xCC, sizeof(buffer));
            std::uint32_t result_length = kSentinelU32;
            WD_CHECK_EQ(call_enumerate_value(services, dos_devices, index, info_class,
                                             address_of(buffer), sizeof(buffer),
                                             address_of(result_length)),
                        std::uint64_t{kStatusNoMoreEntries});
            WD_CHECK_EQ(result_length, kSentinelU32);
            WD_CHECK(all_bytes_are(buffer, sizeof(buffer), std::byte{0xCC}));
        }
    }

    // ---- Processor0 has three values in UTF-16 code-unit order ----
    std::uint64_t processor = kSentinelHandle;
    WD_CHECK_EQ(open_key_abi(services, 0, kProcessorPath, processor),
                std::uint64_t{kStatusSuccess});
    const std::u16string_view expected_names[] = {
        u"Identifier", u"ProcessorNameString", u"VendorIdentifier"};

    for (std::size_t i = 0; i < 3; ++i) {
        alignas(8) std::byte buffer[256];
        std::memset(buffer, 0xCC, sizeof(buffer));
        std::uint32_t result_length = kSentinelU32;
        WD_CHECK_EQ(call_enumerate_value(services, processor, i, 0, address_of(buffer),
                                         sizeof(buffer), address_of(result_length)),
                    std::uint64_t{kStatusSuccess});
        const std::uint32_t name_bytes =
            static_cast<std::uint32_t>(expected_names[i].size() * 2);
        WD_CHECK_EQ(result_length, 12u + name_bytes);
        WD_CHECK_EQ(le_u32(buffer + 0), 0u);
        WD_CHECK_EQ(le_u32(buffer + 4), kRegSz);
        WD_CHECK_EQ(le_u32(buffer + 8), name_bytes);
        WD_CHECK(decode_utf16le(buffer + 12, name_bytes) == expected_names[i]);
    }

    // Past-the-end index: NO_MORE_ENTRIES before any class validation.
    for (const std::uint32_t info_class : classes) {
        alignas(8) std::byte buffer[64];
        std::memset(buffer, 0xCC, sizeof(buffer));
        std::uint32_t result_length = kSentinelU32;
        WD_CHECK_EQ(call_enumerate_value(services, processor, 3, info_class, address_of(buffer),
                                         sizeof(buffer), address_of(result_length)),
                    std::uint64_t{kStatusNoMoreEntries});
        WD_CHECK_EQ(result_length, kSentinelU32);
        WD_CHECK(all_bytes_are(buffer, sizeof(buffer), std::byte{0xCC}));
    }

    // Non-empty key: enumeration supports Basic and Full; Partial (query-only)
    // and unsupported classes report INVALID_INFO_CLASS without touching outputs.
    const std::uint32_t enumerate_unsupported[] = {2u, 3u, 4u, 5u, 99u};
    for (const std::uint32_t info_class : enumerate_unsupported) {
        std::vector<std::byte> buffer(256, std::byte{0xCC});
        std::uint32_t result_length = kSentinelU32;
        WD_CHECK_EQ(call_enumerate_value(services, processor, 0, info_class,
                                         pointer_value(buffer.data()), buffer.size(),
                                         address_of(result_length)),
                    std::uint64_t{kStatusInvalidInfoClass});
        WD_CHECK_EQ(result_length, kSentinelU32);
        WD_CHECK(all_bytes_are(buffer.data(), buffer.size(), std::byte{0xCC}));
    }

    // Full information for all three values: name + aligned data.
    const std::u16string_view expected_data_text[] = {
        kIdentifierText,
        u"WinDroid Virtual ARM64 Processor",
        u"ARM",
    };
    for (std::size_t i = 0; i < 3; ++i) {
        const std::vector<std::byte> expected_data = utf16le(expected_data_text[i], true);
        std::vector<std::byte> full(256, std::byte{0xCC});
        std::uint32_t result_length = kSentinelU32;
        WD_CHECK_EQ(call_enumerate_value(services, processor, i, 1,
                                         pointer_value(full.data()), full.size(),
                                         address_of(result_length)),
                    std::uint64_t{kStatusSuccess});
        const std::uint32_t data_offset = le_u32(full.data() + 8);
        const std::uint32_t data_length = le_u32(full.data() + 12);
        const std::uint32_t name_bytes = le_u32(full.data() + 16);
        const std::uint32_t expected_name_bytes =
            static_cast<std::uint32_t>(expected_names[i].size() * 2);
        WD_CHECK_EQ(result_length, data_offset + data_length);
        WD_CHECK_EQ(data_offset, ((20u + expected_name_bytes + 7u) / 8u) * 8u);
        WD_CHECK_EQ(data_offset % 8u, 0u);
        WD_CHECK_EQ(le_u32(full.data() + 0), 0u);
        WD_CHECK_EQ(le_u32(full.data() + 4), kRegSz);
        WD_CHECK_EQ(data_length, static_cast<std::uint32_t>(expected_data.size()));
        WD_CHECK_EQ(name_bytes, expected_name_bytes);
        WD_CHECK(decode_utf16le(full.data() + 20, name_bytes) == expected_names[i]);
        WD_CHECK(all_bytes_are(full.data() + 20 + name_bytes,
                               data_offset - (20 + name_bytes), std::byte{0x00}));
        for (std::size_t j = 0; j < expected_data.size(); ++j) {
            WD_CHECK(full[data_offset + j] == expected_data[j]);
        }
    }

    // Too-small Basic buffer: ResultLength = required, buffer untouched.
    std::uint32_t result_length = kSentinelU32;
    std::vector<std::byte> short_buffer(31, std::byte{0xCC});
    WD_CHECK_EQ(call_enumerate_value(services, processor, 0, 0,
                                     pointer_value(short_buffer.data()), short_buffer.size(),
                                     address_of(result_length)),
                std::uint64_t{kStatusBufferTooSmall});
    WD_CHECK_EQ(result_length, 32u);
    WD_CHECK(all_bytes_are(short_buffer.data(), short_buffer.size(), std::byte{0xCC}));

    // Values written at runtime become enumerable, and deletion is visible.
    std::uint64_t environment = kSentinelHandle;
    WD_CHECK_EQ(open_key_abi(services, 0, kEnvironmentPath, environment),
                std::uint64_t{kStatusSuccess});
    {
        alignas(8) std::byte buffer[64];
        std::memset(buffer, 0xCC, sizeof(buffer));
        std::uint32_t empty_result = kSentinelU32;
        WD_CHECK_EQ(call_enumerate_value(services, environment, 0, 0, address_of(buffer),
                                         sizeof(buffer), address_of(empty_result)),
                    std::uint64_t{kStatusNoMoreEntries});
        WD_CHECK_EQ(empty_result, kSentinelU32);
        WD_CHECK(all_bytes_are(buffer, sizeof(buffer), std::byte{0xCC}));
    }

    const std::vector<std::byte> number = utf16le(u"2", true);
    WD_CHECK_EQ(services.set_value(environment, u"NUMBER_OF_PROCESSORS", kRegSz, number),
                kStatusSuccess);
    {
        alignas(8) std::byte buffer[256];
        std::memset(buffer, 0xCC, sizeof(buffer));
        std::uint32_t written = kSentinelU32;
        WD_CHECK_EQ(call_enumerate_value(services, environment, 0, 0, address_of(buffer),
                                         sizeof(buffer), address_of(written)),
                    std::uint64_t{kStatusSuccess});
        const std::u16string_view expected = u"NUMBER_OF_PROCESSORS";
        const std::uint32_t expected_name_bytes =
            static_cast<std::uint32_t>(expected.size() * 2);
        WD_CHECK_EQ(written, 12u + expected_name_bytes);
        WD_CHECK_EQ(le_u32(buffer + 0), 0u);
        WD_CHECK_EQ(le_u32(buffer + 4), kRegSz);
        WD_CHECK_EQ(le_u32(buffer + 8), expected_name_bytes);
        WD_CHECK(decode_utf16le(buffer + 12, expected_name_bytes) == expected);

        WD_CHECK_EQ(call_enumerate_value(services, environment, 1, 0, address_of(buffer),
                                         sizeof(buffer), address_of(written)),
                    std::uint64_t{kStatusNoMoreEntries});
    }
    WD_CHECK_EQ(services.delete_value(environment, u"NUMBER_OF_PROCESSORS"), kStatusSuccess);
    {
        alignas(8) std::byte buffer[64];
        std::memset(buffer, 0xCC, sizeof(buffer));
        std::uint32_t written = kSentinelU32;
        WD_CHECK_EQ(call_enumerate_value(services, environment, 0, 0, address_of(buffer),
                                         sizeof(buffer), address_of(written)),
                    std::uint64_t{kStatusNoMoreEntries});
        WD_CHECK_EQ(written, kSentinelU32);
        WD_CHECK(all_bytes_are(buffer, sizeof(buffer), std::byte{0xCC}));
    }
}

WD_TEST(registry_syscalls_set_and_delete_value_validate_arguments) {
    RegistryServices services;

    std::uint64_t environment = kSentinelHandle;
    WD_CHECK_EQ(open_key_abi(services, 0, kEnvironmentPath, environment),
                std::uint64_t{kStatusSuccess});

    std::u16string name_storage;
    GuestUnicodeString name;
    bind_unicode(name, name_storage, u"NUMBER_OF_PROCESSORS");
    const std::vector<std::byte> value_data = utf16le(u"2", true);

    // Valid REG_SZ set; querying Partial returns the UTF-16LE bytes incl. NUL.
    WD_CHECK_EQ(call_set_value(services, environment, address_of(name), kRegSz,
                               pointer_value(value_data.data()), value_data.size()),
                std::uint64_t{kStatusSuccess});

    const std::uint32_t required = 12u + static_cast<std::uint32_t>(value_data.size());
    std::vector<std::byte> partial(required, std::byte{0xCC});
    std::uint32_t result_length = kSentinelU32;
    WD_CHECK_EQ(call_query_value(services, environment, address_of(name), 2,
                                 pointer_value(partial.data()), partial.size(),
                                 address_of(result_length)),
                std::uint64_t{kStatusSuccess});
    WD_CHECK_EQ(result_length, required);
    WD_CHECK_EQ(le_u32(partial.data() + 0), 0u);
    WD_CHECK_EQ(le_u32(partial.data() + 4), kRegSz);
    WD_CHECK_EQ(le_u32(partial.data() + 8), static_cast<std::uint32_t>(value_data.size()));
    for (std::size_t i = 0; i < value_data.size(); ++i) {
        WD_CHECK(partial[12 + i] == value_data[i]);
    }

    // Delete succeeds once, then reports OBJECT_NAME_NOT_FOUND.
    WD_CHECK_EQ(call_delete_value(services, environment, address_of(name)),
                std::uint64_t{kStatusSuccess});
    {
        std::vector<std::byte> sentinel_buffer(64, std::byte{0xCC});
        result_length = kSentinelU32;
        WD_CHECK_EQ(call_query_value(services, environment, address_of(name), 2,
                                     pointer_value(sentinel_buffer.data()),
                                     sentinel_buffer.size(), address_of(result_length)),
                    std::uint64_t{kStatusObjectNameNotFound});
        WD_CHECK_EQ(result_length, kSentinelU32);
        WD_CHECK(all_bytes_are(sentinel_buffer.data(), sentinel_buffer.size(),
                               std::byte{0xCC}));
    }
    WD_CHECK_EQ(call_delete_value(services, environment, address_of(name)),
                std::uint64_t{kStatusObjectNameNotFound});

    // Null ValueName: set/delete -> INVALID_PARAMETER; query means the default
    // value (absent here) -> OBJECT_NAME_NOT_FOUND.
    WD_CHECK_EQ(call_set_value(services, environment, 0, kRegSz,
                               pointer_value(value_data.data()), value_data.size()),
                std::uint64_t{kStatusInvalidParameter});
    WD_CHECK_EQ(call_delete_value(services, environment, 0),
                std::uint64_t{kStatusInvalidParameter});
    {
        std::vector<std::byte> sentinel_buffer(64, std::byte{0xCC});
        result_length = kSentinelU32;
        WD_CHECK_EQ(call_query_value(services, environment, 0, 2,
                                     pointer_value(sentinel_buffer.data()),
                                     sentinel_buffer.size(), address_of(result_length)),
                    std::uint64_t{kStatusObjectNameNotFound});
        WD_CHECK_EQ(result_length, kSentinelU32);
        WD_CHECK(all_bytes_are(sentinel_buffer.data(), sentinel_buffer.size(),
                               std::byte{0xCC}));
    }

    // Malformed UNICODE_STRING (odd Length, over max, null Buffer with data):
    // value APIs map it to STATUS_INVALID_PARAMETER without mutating anything.
    GuestUnicodeString malformed;
    malformed.length = 3;
    malformed.maximum_length = 3;
    malformed.buffer = address_of(name_storage[0]);
    {
        const std::size_t live_before = services.handle_count();
        std::vector<std::byte> sentinel_buffer(64, std::byte{0xCC});
        result_length = kSentinelU32;
        WD_CHECK_EQ(call_set_value(services, environment, address_of(malformed), kRegDword,
                                   pointer_value(value_data.data()), value_data.size()),
                    std::uint64_t{kStatusInvalidParameter});
        WD_CHECK_EQ(call_delete_value(services, environment, address_of(malformed)),
                    std::uint64_t{kStatusInvalidParameter});
        WD_CHECK_EQ(call_query_value(services, environment, address_of(malformed), 2,
                                     pointer_value(sentinel_buffer.data()),
                                     sentinel_buffer.size(), address_of(result_length)),
                    std::uint64_t{kStatusInvalidParameter});
        WD_CHECK_EQ(result_length, kSentinelU32);
        WD_CHECK(all_bytes_are(sentinel_buffer.data(), sentinel_buffer.size(),
                               std::byte{0xCC}));

        malformed.length = 2050;
        malformed.maximum_length = 4096;
        malformed.buffer = address_of(name_storage[0]);
        WD_CHECK_EQ(call_set_value(services, environment, address_of(malformed), kRegDword,
                                   pointer_value(value_data.data()), value_data.size()),
                    std::uint64_t{kStatusInvalidParameter});
        WD_CHECK_EQ(call_delete_value(services, environment, address_of(malformed)),
                    std::uint64_t{kStatusInvalidParameter});
        WD_CHECK_EQ(call_query_value(services, environment, address_of(malformed), 2, 0, 0,
                                     address_of(result_length)),
                    std::uint64_t{kStatusInvalidParameter});

        malformed.length = 2;
        malformed.maximum_length = 2;
        malformed.buffer = 0;
        WD_CHECK_EQ(call_set_value(services, environment, address_of(malformed), kRegDword,
                                   pointer_value(value_data.data()), value_data.size()),
                    std::uint64_t{kStatusInvalidParameter});
        WD_CHECK_EQ(call_delete_value(services, environment, address_of(malformed)),
                    std::uint64_t{kStatusInvalidParameter});
        WD_CHECK_EQ(call_query_value(services, environment, address_of(malformed), 2,
                                     pointer_value(sentinel_buffer.data()),
                                     sentinel_buffer.size(), address_of(result_length)),
                    std::uint64_t{kStatusInvalidParameter});
        WD_CHECK_EQ(services.handle_count(), live_before);
    }

    // Data == NULL with DataSize > 0 -> INVALID_PARAMETER, and the value is not stored.
    std::u16string empty_storage;
    GuestUnicodeString empty_name;
    bind_unicode(empty_name, empty_storage, u"Empty");
    WD_CHECK_EQ(call_set_value(services, environment, address_of(empty_name), kRegDword, 0, 4),
                std::uint64_t{kStatusInvalidParameter});
    {
        std::vector<std::byte> sentinel_buffer(64, std::byte{0xCC});
        result_length = kSentinelU32;
        WD_CHECK_EQ(call_query_value(services, environment, address_of(empty_name), 2,
                                     pointer_value(sentinel_buffer.data()),
                                     sentinel_buffer.size(), address_of(result_length)),
                    std::uint64_t{kStatusObjectNameNotFound});
        WD_CHECK_EQ(result_length, kSentinelU32);
        WD_CHECK(all_bytes_are(sentinel_buffer.data(), sentinel_buffer.size(),
                               std::byte{0xCC}));
    }

    // Data == NULL with DataSize == 0 stores a zero-length value (not an error).
    WD_CHECK_EQ(call_set_value(services, environment, address_of(empty_name), kRegBinary, 0, 0),
                std::uint64_t{kStatusSuccess});
    {
        std::vector<std::byte> empty_value(12, std::byte{0xCC});
        result_length = kSentinelU32;
        WD_CHECK_EQ(call_query_value(services, environment, address_of(empty_name), 2,
                                     pointer_value(empty_value.data()), empty_value.size(),
                                     address_of(result_length)),
                    std::uint64_t{kStatusSuccess});
        WD_CHECK_EQ(result_length, 12u);
        WD_CHECK_EQ(le_u32(empty_value.data() + 0), 0u);
        WD_CHECK_EQ(le_u32(empty_value.data() + 4), kRegBinary);
        WD_CHECK_EQ(le_u32(empty_value.data() + 8), 0u);
    }

    // Foreign/closed handles are rejected before any guest UNICODE_STRING is
    // decoded (null ValueName does not change the status).
    const std::uint64_t foreign = 0x50000000ull;
    WD_CHECK_EQ(call_set_value(services, foreign, 0, kRegDword,
                               pointer_value(value_data.data()), value_data.size()),
                std::uint64_t{kStatusInvalidHandle});
    WD_CHECK_EQ(call_delete_value(services, foreign, 0), std::uint64_t{kStatusInvalidHandle});
    {
        result_length = kSentinelU32;
        WD_CHECK_EQ(call_query_value(services, foreign, 0, 3, 0, 0, address_of(result_length)),
                    std::uint64_t{kStatusInvalidHandle});
        WD_CHECK_EQ(result_length, kSentinelU32);
    }

    std::uint64_t second = kSentinelHandle;
    WD_CHECK_EQ(open_key_abi(services, 0, kEnvironmentPath, second),
                std::uint64_t{kStatusSuccess});
    WD_CHECK(services.close_handle(second));
    WD_CHECK_EQ(call_set_value(services, second, address_of(name), kRegDword,
                               pointer_value(value_data.data()), value_data.size()),
                std::uint64_t{kStatusInvalidHandle});
    WD_CHECK_EQ(call_delete_value(services, second, address_of(name)),
                std::uint64_t{kStatusInvalidHandle});
    {
        std::vector<std::byte> sentinel_buffer(64, std::byte{0xCC});
        result_length = kSentinelU32;
        WD_CHECK_EQ(call_query_value(services, second, address_of(name), 2,
                                     pointer_value(sentinel_buffer.data()),
                                     sentinel_buffer.size(), address_of(result_length)),
                    std::uint64_t{kStatusInvalidHandle});
        WD_CHECK_EQ(result_length, kSentinelU32);
        WD_CHECK(all_bytes_are(sentinel_buffer.data(), sentinel_buffer.size(),
                               std::byte{0xCC}));
    }
}

WD_TEST(registry_syscalls_create_key_reports_disposition_and_initialize_is_noop) {
    RegistryServices services;

    // New key: disposition REG_CREATED_NEW_KEY and a usable returned handle.
    const std::u16string new_path =
        std::u16string(kSessionManagerPath) + u"\\WinDroidAbiKey";
    std::uint64_t first = kSentinelHandle;
    std::uint32_t disposition = kSentinelU32;
    WD_CHECK_EQ(create_key_abi(services, 0, new_path, 0, first, &disposition),
                std::uint64_t{kStatusSuccess});
    WD_CHECK_EQ(disposition, kRegistryCreatedNewKey);
    WD_CHECK(first != kSentinelHandle);
    WD_CHECK(services.is_handle(first));

    // Existing key: disposition REG_OPENED_EXISTING_KEY, distinct handle.
    std::uint64_t second = kSentinelHandle;
    disposition = kSentinelU32;
    WD_CHECK_EQ(create_key_abi(services, 0, u"\\REGISTRY\\machine\\system\\currentcontrolset\\"
                                            u"control\\SESSION MANAGER\\windroidabikey",
                               0, second, &disposition),
                std::uint64_t{kStatusSuccess});
    WD_CHECK_EQ(disposition, kRegistryOpenedExistingKey);
    WD_CHECK(second != first);
    WD_CHECK(second != kSentinelHandle);
    WD_CHECK(services.is_handle(second));

    // The handle returned by NtCreateKey supports set/query through both handles.
    std::u16string value_name_storage;
    GuestUnicodeString value_name;
    bind_unicode(value_name, value_name_storage, u"ProbeValue");
    const std::vector<std::byte> probe_data = {std::byte{0x01}, std::byte{0x02},
                                               std::byte{0x03}};
    WD_CHECK_EQ(call_set_value(services, first, address_of(value_name), kRegBinary,
                               pointer_value(probe_data.data()), probe_data.size()),
                std::uint64_t{kStatusSuccess});
    const RegistryValue* value = nullptr;
    WD_CHECK_EQ(services.query_value(second, u"probevalue", &value), kStatusSuccess);
    WD_CHECK(value != nullptr);
    if (value != nullptr) {
        WD_CHECK_EQ(value->type, kRegBinary);
        WD_CHECK(value->data == probe_data);
    }

    // Null Disposition is allowed.
    std::uint64_t no_disposition = kSentinelHandle;
    WD_CHECK_EQ(create_key_abi(services, 0, u"\\Registry\\Machine\\WinDroidAbiNoDisp", 0,
                               no_disposition, nullptr),
                std::uint64_t{kStatusSuccess});
    WD_CHECK(services.is_handle(no_disposition));

    // Relative create under a live root handle works as well.
    std::uint64_t session_manager = kSentinelHandle;
    WD_CHECK_EQ(open_key_abi(services, 0, kSessionManagerPath, session_manager),
                std::uint64_t{kStatusSuccess});
    std::uint64_t relative_new = kSentinelHandle;
    disposition = kSentinelU32;
    WD_CHECK_EQ(create_key_abi(services, session_manager, u"WinDroidAbiRelative", 0,
                               relative_new, &disposition),
                std::uint64_t{kStatusSuccess});
    WD_CHECK_EQ(disposition, kRegistryCreatedNewKey);
    WD_CHECK(services.is_handle(relative_new));

    // Missing parent: OBJECT_PATH_NOT_FOUND, outputs untouched, nothing created.
    std::uint64_t missing_out = kSentinelHandle;
    disposition = kSentinelU32;
    WD_CHECK_EQ(create_key_abi(services, 0, u"\\Registry\\Machine\\NoSuchParent\\Child", 0,
                               missing_out, &disposition),
                std::uint64_t{kStatusObjectPathNotFound});
    WD_CHECK_EQ(missing_out, kSentinelHandle);
    WD_CHECK_EQ(disposition, kSentinelU32);
    std::uint64_t probe = kSentinelHandle;
    WD_CHECK_EQ(open_key_abi(services, 0, u"\\Registry\\Machine\\NoSuchParent", probe),
                std::uint64_t{kStatusObjectNameNotFound});
    WD_CHECK_EQ(probe, kSentinelHandle);

    // NtInitializeRegistry is a no-op: arbitrary BootCondition, repeatable, no
    // handle allocation, no reset of seeded keys or written values.
    const std::size_t handles_before_init = services.handle_count();
    SyscallCall init{};
    init.arguments[0] = 1;
    WD_CHECK_EQ(services.nt_initialize_registry(init), std::uint64_t{kStatusSuccess});
    init.arguments[0] = 0;
    WD_CHECK_EQ(services.nt_initialize_registry(init), std::uint64_t{kStatusSuccess});
    init.arguments[0] = 0xDEADBEEFull;
    WD_CHECK_EQ(services.nt_initialize_registry(init), std::uint64_t{kStatusSuccess});
    WD_CHECK_EQ(services.handle_count(), handles_before_init);

    // Seeded Processor0 values are still there after NtInitializeRegistry.
    std::uint64_t processor = kSentinelHandle;
    WD_CHECK_EQ(open_key_abi(services, 0, kProcessorPath, processor),
                std::uint64_t{kStatusSuccess});
    {
        std::u16string identifier_storage;
        GuestUnicodeString identifier;
        bind_unicode(identifier, identifier_storage, u"Identifier");
        std::vector<std::byte> buffer(98, std::byte{0xCC});
        std::uint32_t result_length = kSentinelU32;
        WD_CHECK_EQ(call_query_value(services, processor, address_of(identifier), 2,
                                     pointer_value(buffer.data()), buffer.size(),
                                     address_of(result_length)),
                    std::uint64_t{kStatusSuccess});
        const std::vector<std::byte> expected = utf16le(kIdentifierText, true);
        WD_CHECK_EQ(result_length, 98u);
        WD_CHECK_EQ(le_u32(buffer.data() + 4), kRegSz);
        WD_CHECK_EQ(le_u32(buffer.data() + 8), static_cast<std::uint32_t>(expected.size()));
        for (std::size_t i = 0; i < expected.size(); ++i) {
            WD_CHECK(buffer[12 + i] == expected[i]);
        }
    }
    // The value written before NtInitializeRegistry survived too.
    value = nullptr;
    WD_CHECK_EQ(services.query_value(second, u"ProbeValue", &value), kStatusSuccess);
    WD_CHECK(value != nullptr);
    if (value != nullptr) {
        WD_CHECK(value->data == probe_data);
    }

    // Handler registration: all seven names, second registration adds nothing.
    // SyscallTable::find() resolves bound export names, so bind a synthetic
    // ntdll export table first (permuted SSNs to avoid relying on any layout).
    SyscallTable table;
    WD_CHECK_EQ(services.register_handlers(table), std::size_t{7});
    WD_CHECK_EQ(services.register_handlers(table), std::size_t{0});
    WD_CHECK_EQ(table.handler_count(), std::size_t{7});
    const std::vector<test_fixture::ServiceExport> exports = {
        {"NtOpenKey", 11},          {"NtCreateKey", 12},
        {"NtSetValueKey", 13},      {"NtDeleteValueKey", 14},
        {"NtQueryValueKey", 15},    {"NtEnumerateValueKey", 16},
        {"NtInitializeRegistry", 17},
    };
    const auto image = test_fixture::make_service_image(exports, "ntdll.dll");
    WD_CHECK(image.has_value());
    if (!image) {
        return;
    }
    const BindReport bound = table.bind_image(*image, "ntdll.dll");
    WD_CHECK_EQ(bound.bound, std::size_t{7});
    WD_CHECK_EQ(bound.issues.size(), std::size_t{0});
    for (const test_fixture::ServiceExport& entry : exports) {
        WD_CHECK(table.find(entry.name) != nullptr);
    }

    // Handlers return STATUS_NOT_IMPLEMENTED without an active service and work
    // inside Activation; nested Activation scopes restore the previous service.
    const SyscallEntry* init_entry = table.find("NtInitializeRegistry");
    WD_CHECK(init_entry != nullptr);
    if (init_entry != nullptr) {
        SyscallCall dispatch{};
        dispatch.arguments[0] = 9;
        WD_CHECK_EQ(init_entry->handler(dispatch),
                    std::uint64_t{kStatusNotImplemented});
        {
            RegistryServices::Activation active(services);
            WD_CHECK_EQ(init_entry->handler(dispatch), std::uint64_t{kStatusSuccess});
            {
                RegistryServices::Activation nested(services);
                WD_CHECK_EQ(init_entry->handler(dispatch), std::uint64_t{kStatusSuccess});
            }
            WD_CHECK_EQ(init_entry->handler(dispatch), std::uint64_t{kStatusSuccess});
        }
        WD_CHECK_EQ(init_entry->handler(dispatch),
                    std::uint64_t{kStatusNotImplemented});
    }

    const SyscallEntry* open_entry = table.find("NtOpenKey");
    WD_CHECK(open_entry != nullptr);
    if (open_entry != nullptr) {
        // Outside Activation nothing is dispatched.
        SyscallCall no_active{};
        WD_CHECK_EQ(open_entry->handler(no_active), std::uint64_t{kStatusNotImplemented});

        std::u16string dispatch_storage;
        GuestUnicodeString dispatch_unicode;
        bind_unicode(dispatch_unicode, dispatch_storage, u"\\Registry\\Machine");
        GuestObjectAttributes attributes;
        attributes.root_directory = 0;
        attributes.object_name = address_of(dispatch_unicode);
        std::uint64_t dispatch_handle = kSentinelHandle;
        SyscallCall open_call{};
        open_call.arguments[0] = address_of(dispatch_handle);
        open_call.arguments[2] = address_of(attributes);
        {
            RegistryServices::Activation active(services);
            WD_CHECK_EQ(open_entry->handler(open_call), std::uint64_t{kStatusSuccess});
        }
        WD_CHECK(dispatch_handle != kSentinelHandle);
        WD_CHECK(services.is_handle(dispatch_handle));
        WD_CHECK_EQ(open_entry->handler(open_call), std::uint64_t{kStatusNotImplemented});
    }
}
