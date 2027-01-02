// Guest NT ABI for the registry service.
//
// Decodes the probe-compatible ARM64 calling convention (NTSTATUS-style result,
// arguments[] slots as used by host/src/wnrealinit.cpp) into the typed
// RegistryServices API, and encodes KEY_VALUE_* information buffers back into
// guest memory. Direct memory access is intentional and matches the other
// syscall modules and the host probe: addresses are host-mapped guest addresses.
//
// Supported information classes: KeyValueBasicInformation (0),
// KeyValueFullInformation (1), KeyValuePartialInformation (2, query only).
// Align64 classes (3/4/5) and unknown classes return STATUS_INVALID_INFO_CLASS.
// The ABI layer does not create hives, ACLs, transactions or notifications.

#include "windroid/registry.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace windroid {
namespace {

// ---- Guest memory helpers -------------------------------------------------

std::uint16_t load_u16(std::uint64_t address) noexcept {
    std::uint16_t value = 0;
    std::memcpy(&value, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(address)),
                sizeof(value));
    return value;
}

std::uint64_t load_u64(std::uint64_t address) noexcept {
    std::uint64_t value = 0;
    std::memcpy(&value, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(address)),
                sizeof(value));
    return value;
}

void store_u32(std::uint64_t address, std::uint32_t value) noexcept {
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(address)), &value,
                sizeof(value));
}

void store_u64(std::uint64_t address, std::uint64_t value) noexcept {
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(address)), &value,
                sizeof(value));
}

// ---- UNICODE_STRING / OBJECT_ATTRIBUTES decoding --------------------------

struct DecodedString {
    std::uint32_t status = kStatusSuccess;
    bool present = false;  // false when the pointer argument was null
    std::u16string text;
};

// Reads a guest UNICODE_STRING (Length u16 @+0, MaximumLength u16 @+2, Buffer
// u64 @+8). A null address means "not supplied". Malformed descriptors
// (odd Length, Length > 2048 by default, Length > MaximumLength, or a null
// Buffer with non-zero Length) report STATUS_OBJECT_NAME_INVALID; value APIs
// remap that to STATUS_INVALID_PARAMETER.
DecodedString decode_unicode_string(std::uint64_t address, std::size_t max_name_bytes) {
    DecodedString decoded;
    if (address == 0) {
        return decoded;
    }
    decoded.present = true;
    const std::uint16_t length = load_u16(address);
    const std::uint16_t maximum_length = load_u16(address + 2);
    const std::uint64_t buffer = load_u64(address + 8);
    if (length > maximum_length || (length & 1u) != 0 || length > max_name_bytes ||
        (length > 0 && buffer == 0)) {
        decoded.status = kStatusObjectNameInvalid;
        return decoded;
    }
    if (length != 0) {
        decoded.text.resize(static_cast<std::size_t>(length / 2));
        std::memcpy(decoded.text.data(),
                    reinterpret_cast<const void*>(static_cast<std::uintptr_t>(buffer)), length);
    }
    return decoded;
}

// OBJECT_ATTRIBUTES: RootDirectory at +8, ObjectName (PUNICODE_STRING) at +16.
void load_object_attributes(std::uint64_t address, std::uint64_t& root_directory,
                            std::uint64_t& object_name) noexcept {
    root_directory = load_u64(address + 8);
    object_name = load_u64(address + 16);
}

// ---- KEY_VALUE_* information encoding -------------------------------------

constexpr std::uint32_t kKeyValueBasicInformation = 0;
constexpr std::uint32_t kKeyValueFullInformation = 1;
constexpr std::uint32_t kKeyValuePartialInformation = 2;

bool info_class_supported(std::uint32_t info_class, bool allow_partial) noexcept {
    if (info_class == kKeyValueBasicInformation || info_class == kKeyValueFullInformation) {
        return true;
    }
    return allow_partial && info_class == kKeyValuePartialInformation;
}

void put_u32(std::byte* destination, std::uint32_t value) noexcept {
    destination[0] = static_cast<std::byte>(value & 0xFFu);
    destination[1] = static_cast<std::byte>((value >> 8) & 0xFFu);
    destination[2] = static_cast<std::byte>((value >> 16) & 0xFFu);
    destination[3] = static_cast<std::byte>((value >> 24) & 0xFFu);
}

void put_name(std::byte* destination, std::u16string_view name) noexcept {
    for (std::size_t i = 0; i < name.size(); ++i) {
        const std::uint16_t unit = static_cast<std::uint16_t>(name[i]);
        destination[2 * i] = static_cast<std::byte>(unit & 0xFFu);
        destination[2 * i + 1] = static_cast<std::byte>((unit >> 8) & 0xFFu);
    }
}

struct EncodedValueInfo {
    std::uint32_t status = kStatusSuccess;
    std::uint32_t required = 0;  // exact bytes written / needed
    std::vector<std::byte> bytes;
};

EncodedValueInfo encode_basic(std::u16string_view name, const RegistryValue& value) {
    EncodedValueInfo result;
    const std::uint64_t name_bytes = static_cast<std::uint64_t>(name.size()) * 2;
    const std::uint64_t total = 12 + name_bytes;
    if (total > 0xFFFFFFFFull) {
        result.status = kStatusInvalidParameter;
        return result;
    }
    result.required = static_cast<std::uint32_t>(total);
    result.bytes.assign(static_cast<std::size_t>(total), std::byte{0});
    put_u32(result.bytes.data() + 0, 0);  // TitleIndex
    put_u32(result.bytes.data() + 4, value.type);
    put_u32(result.bytes.data() + 8, static_cast<std::uint32_t>(name_bytes));
    put_name(result.bytes.data() + 12, name);
    return result;
}

EncodedValueInfo encode_full(std::u16string_view name, const RegistryValue& value) {
    EncodedValueInfo result;
    const std::uint64_t name_bytes = static_cast<std::uint64_t>(name.size()) * 2;
    const std::uint64_t data_bytes = static_cast<std::uint64_t>(value.data.size());
    const std::uint64_t data_offset = (20 + name_bytes + 7) & ~std::uint64_t{7};
    const std::uint64_t total = data_offset + data_bytes;
    if (total > 0xFFFFFFFFull) {
        result.status = kStatusInvalidParameter;
        return result;
    }
    result.required = static_cast<std::uint32_t>(total);
    result.bytes.assign(static_cast<std::size_t>(total), std::byte{0});
    put_u32(result.bytes.data() + 0, 0);  // TitleIndex
    put_u32(result.bytes.data() + 4, value.type);
    put_u32(result.bytes.data() + 8, static_cast<std::uint32_t>(data_offset));
    put_u32(result.bytes.data() + 12, static_cast<std::uint32_t>(data_bytes));
    put_u32(result.bytes.data() + 16, static_cast<std::uint32_t>(name_bytes));
    put_name(result.bytes.data() + 20, name);
    if (!value.data.empty()) {
        std::memcpy(result.bytes.data() + static_cast<std::size_t>(data_offset),
                    value.data.data(), value.data.size());
    }
    return result;
}

EncodedValueInfo encode_partial(const RegistryValue& value) {
    EncodedValueInfo result;
    const std::uint64_t data_bytes = static_cast<std::uint64_t>(value.data.size());
    const std::uint64_t total = 12 + data_bytes;
    if (total > 0xFFFFFFFFull) {
        result.status = kStatusInvalidParameter;
        return result;
    }
    result.required = static_cast<std::uint32_t>(total);
    result.bytes.assign(static_cast<std::size_t>(total), std::byte{0});
    put_u32(result.bytes.data() + 0, 0);  // TitleIndex
    put_u32(result.bytes.data() + 4, value.type);
    put_u32(result.bytes.data() + 8, static_cast<std::uint32_t>(data_bytes));
    if (!value.data.empty()) {
        std::memcpy(result.bytes.data() + 12, value.data.data(), value.data.size());
    }
    return result;
}

// Writes a KEY_VALUE_* buffer. Ordering is intentional:
//   1. unsupported class -> INVALID_INFO_CLASS (buffer and ResultLength untouched)
//   2. ResultLength (if non-null) = required size, even when the buffer is too small
//   3. null buffer or too-short Length -> BUFFER_TOO_SMALL with the buffer untouched
//   4. otherwise copy and return success
// On success ResultLength equals the bytes written.
std::uint64_t write_value_info(std::uint32_t info_class, bool allow_partial,
                               std::u16string_view name, const RegistryValue& value,
                               std::uint64_t buffer, std::uint64_t length,
                               std::uint64_t result_length_ptr) noexcept {
    if (!info_class_supported(info_class, allow_partial)) {
        return kStatusInvalidInfoClass;
    }
    EncodedValueInfo encoded;
    if (info_class == kKeyValueBasicInformation) {
        encoded = encode_basic(name, value);
    } else if (info_class == kKeyValueFullInformation) {
        encoded = encode_full(name, value);
    } else {
        encoded = encode_partial(value);
    }
    if (encoded.status != kStatusSuccess) {
        return encoded.status;
    }
    if (result_length_ptr != 0) {
        store_u32(result_length_ptr, encoded.required);
    }
    if (buffer == 0 || length < encoded.required) {
        return kStatusBufferTooSmall;
    }
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(buffer)), encoded.bytes.data(),
                encoded.bytes.size());
    return kStatusSuccess;
}

// ---- Handler trampolines (active service is thread-local) -----------------

thread_local RegistryServices* g_active_registry = nullptr;

std::uint64_t trampoline_open_key(SyscallCall& call) {
    return g_active_registry != nullptr ? g_active_registry->nt_open_key(call)
                                        : kStatusNotImplemented;
}

std::uint64_t trampoline_create_key(SyscallCall& call) {
    return g_active_registry != nullptr ? g_active_registry->nt_create_key(call)
                                        : kStatusNotImplemented;
}

std::uint64_t trampoline_set_value_key(SyscallCall& call) {
    return g_active_registry != nullptr ? g_active_registry->nt_set_value_key(call)
                                        : kStatusNotImplemented;
}

std::uint64_t trampoline_delete_value_key(SyscallCall& call) {
    return g_active_registry != nullptr ? g_active_registry->nt_delete_value_key(call)
                                        : kStatusNotImplemented;
}

std::uint64_t trampoline_query_value_key(SyscallCall& call) {
    return g_active_registry != nullptr ? g_active_registry->nt_query_value_key(call)
                                        : kStatusNotImplemented;
}

std::uint64_t trampoline_enumerate_value_key(SyscallCall& call) {
    return g_active_registry != nullptr ? g_active_registry->nt_enumerate_value_key(call)
                                        : kStatusNotImplemented;
}

std::uint64_t trampoline_initialize_registry(SyscallCall& call) {
    return g_active_registry != nullptr ? g_active_registry->nt_initialize_registry(call)
                                        : kStatusNotImplemented;
}

}  // namespace

// ---- Direct ABI entry points ----------------------------------------------

std::uint64_t RegistryServices::nt_open_key(SyscallCall& call) noexcept {
    const std::uint64_t out_handle = call.arguments[0];
    const std::uint64_t attributes = call.arguments[2];
    if (out_handle == 0 || attributes == 0) {
        return kStatusInvalidParameter;
    }
    std::uint64_t root_directory = 0;
    std::uint64_t object_name = 0;
    load_object_attributes(attributes, root_directory, object_name);
    const DecodedString name = decode_unicode_string(object_name, max_name_bytes());
    if (name.status != kStatusSuccess) {
        return name.status;  // OBJECT_NAME_INVALID
    }
    if (!name.present) {
        return kStatusObjectNameInvalid;
    }
    std::uint64_t handle = 0;
    const std::uint32_t status =
        open_key(root_directory, name.text, static_cast<std::uint32_t>(call.arguments[1]), &handle);
    if (status != kStatusSuccess) {
        return status;
    }
    store_u64(out_handle, handle);
    return kStatusSuccess;
}

std::uint64_t RegistryServices::nt_create_key(SyscallCall& call) noexcept {
    const std::uint64_t out_handle = call.arguments[0];
    const std::uint64_t attributes = call.arguments[2];
    const std::uint64_t disposition_ptr = call.arguments[6];
    if (out_handle == 0 || attributes == 0) {
        return kStatusInvalidParameter;
    }
    std::uint64_t root_directory = 0;
    std::uint64_t object_name = 0;
    load_object_attributes(attributes, root_directory, object_name);
    const DecodedString name = decode_unicode_string(object_name, max_name_bytes());
    if (name.status != kStatusSuccess) {
        return name.status;  // OBJECT_NAME_INVALID
    }
    std::uint64_t handle = 0;
    std::uint32_t disposition = 0;
    const std::uint32_t status = create_key(
        root_directory, name.present ? std::u16string_view(name.text) : std::u16string_view(),
        static_cast<std::uint32_t>(call.arguments[1]), static_cast<std::uint32_t>(call.arguments[5]),
        &handle, &disposition);
    if (status != kStatusSuccess) {
        return status;
    }
    store_u64(out_handle, handle);
    if (disposition_ptr != 0) {
        store_u32(disposition_ptr, disposition);
    }
    return kStatusSuccess;
}

std::uint64_t RegistryServices::nt_set_value_key(SyscallCall& call) noexcept {
    const std::uint64_t handle = call.arguments[0];
    const std::uint64_t name_address = call.arguments[1];
    const std::uint32_t type = static_cast<std::uint32_t>(call.arguments[3]);
    const std::uint64_t data_address = call.arguments[4];
    const std::uint64_t data_size = call.arguments[5];

    // Handle first: a foreign/closed handle never dereferences guest strings.
    if (!is_handle(handle)) {
        return kStatusInvalidHandle;
    }
    const DecodedString name = decode_unicode_string(name_address, max_name_bytes());
    if (name.status != kStatusSuccess || !name.present) {
        return kStatusInvalidParameter;
    }
    if (data_size > max_value_bytes()) {
        return kStatusInvalidParameter;
    }
    if (data_address == 0 && data_size > 0) {
        return kStatusInvalidParameter;
    }
    std::vector<std::byte> data(static_cast<std::size_t>(data_size));
    if (data_size != 0) {
        std::memcpy(data.data(),
                    reinterpret_cast<const void*>(static_cast<std::uintptr_t>(data_address)),
                    static_cast<std::size_t>(data_size));
    }
    return set_value(handle, name.text, type, std::span<const std::byte>(data.data(), data.size()));
}

std::uint64_t RegistryServices::nt_delete_value_key(SyscallCall& call) noexcept {
    const std::uint64_t handle = call.arguments[0];
    const std::uint64_t name_address = call.arguments[1];
    if (!is_handle(handle)) {
        return kStatusInvalidHandle;
    }
    const DecodedString name = decode_unicode_string(name_address, max_name_bytes());
    if (name.status != kStatusSuccess || !name.present) {
        return kStatusInvalidParameter;
    }
    return delete_value(handle, name.text);
}

std::uint64_t RegistryServices::nt_query_value_key(SyscallCall& call) noexcept {
    const std::uint64_t handle = call.arguments[0];
    const std::uint64_t name_address = call.arguments[1];
    const std::uint32_t info_class = static_cast<std::uint32_t>(call.arguments[2]);
    const std::uint64_t buffer = call.arguments[3];
    const std::uint64_t length = call.arguments[4];
    const std::uint64_t result_length_ptr = call.arguments[5];

    if (!is_handle(handle)) {
        return kStatusInvalidHandle;
    }
    const DecodedString name = decode_unicode_string(name_address, max_name_bytes());
    if (name.status != kStatusSuccess) {
        return kStatusInvalidParameter;
    }
    // A null ValueName asks for the default (empty-name) value; a miss leaves
    // both the buffer and ResultLength untouched.
    const std::u16string_view value_name =
        name.present ? std::u16string_view(name.text) : std::u16string_view();
    const RegistryValue* value = nullptr;
    const std::uint32_t status = query_value(handle, value_name, &value);
    if (status != kStatusSuccess) {
        return status;
    }
    return write_value_info(info_class, true, value_name, *value, buffer, length, result_length_ptr);
}

std::uint64_t RegistryServices::nt_enumerate_value_key(SyscallCall& call) noexcept {
    const std::uint64_t handle = call.arguments[0];
    const std::uint64_t index = call.arguments[1];
    const std::uint32_t info_class = static_cast<std::uint32_t>(call.arguments[2]);
    const std::uint64_t buffer = call.arguments[3];
    const std::uint64_t length = call.arguments[4];
    const std::uint64_t result_length_ptr = call.arguments[5];

    if (!is_handle(handle)) {
        return kStatusInvalidHandle;
    }
    // Index exhaustion is reported before the information class is validated,
    // matching the report's compatibility contract (empty or past-the-end keys
    // always return STATUS_NO_MORE_ENTRIES and touch nothing).
    if (index > std::numeric_limits<std::size_t>::max()) {
        return kStatusNoMoreEntries;
    }
    std::u16string_view name;
    const RegistryValue* value = nullptr;
    const std::uint32_t status =
        enumerate_value(handle, static_cast<std::size_t>(index), &name, &value);
    if (status != kStatusSuccess) {
        return status;
    }
    // KeyValuePartialInformation is a query-only class here; enumeration allows
    // Basic and Full only.
    return write_value_info(info_class, false, name, *value, buffer, length, result_length_ptr);
}

std::uint64_t RegistryServices::nt_initialize_registry(SyscallCall& call) noexcept {
    (void)call;  // BootCondition is accepted and ignored; re-invocation changes nothing.
    return kStatusSuccess;
}

// ---- Registration and activation ------------------------------------------

std::size_t RegistryServices::register_handlers(SyscallTable& table) noexcept {
    struct Registration {
        std::string_view name;
        SyscallHandler handler;
    };
    constexpr Registration registrations[] = {
        {"NtOpenKey", &trampoline_open_key},
        {"NtCreateKey", &trampoline_create_key},
        {"NtSetValueKey", &trampoline_set_value_key},
        {"NtDeleteValueKey", &trampoline_delete_value_key},
        {"NtQueryValueKey", &trampoline_query_value_key},
        {"NtEnumerateValueKey", &trampoline_enumerate_value_key},
        {"NtInitializeRegistry", &trampoline_initialize_registry},
    };
    std::size_t added = 0;
    for (const Registration& registration : registrations) {
        if (table.register_handler(registration.name, registration.handler)) {
            ++added;
        }
    }
    return added;
}

RegistryServices::Activation::Activation(RegistryServices& services) noexcept
    : previous_(g_active_registry) {
    g_active_registry = &services;
}

RegistryServices::Activation::~Activation() {
    g_active_registry = previous_;
}

}  // namespace windroid
