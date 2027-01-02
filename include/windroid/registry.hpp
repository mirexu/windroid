#pragma once

// In-memory Windows registry subsystem (Phase 0 research implementation).
//
// Three layers live behind this header:
//   RegistryKeyTree    pure UTF-16 key/value tree with no handle or guest state
//   RegistryServices   opaque handles, path/name policy and the seeded profile
//   Nt* entry points   guest ABI decoding/encoding for the handlers registered
//                      on a SyscallTable (NtOpenKey, NtCreateKey,
//                      NtSetValueKey, NtDeleteValueKey, NtQueryValueKey,
//                      NtEnumerateValueKey, NtInitializeRegistry)
//
// This is NOT a Windows registry: there are no hives, no ACL enforcement, no
// transactions, no change notifications, no symbolic links, no key deletion,
// and no persistence. REG_* types and data are stored verbatim. See
// docs/research/registry-subsystem.md for the capability table and the list of
// missing semantics.

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "windroid/nt_status.hpp"
#include "windroid/syscall_table.hpp"

namespace windroid {

// Registry handles are opaque guest-visible numbers. They are allocated
// sequentially from RegistryServices::Options::first_handle, four values apart;
// closed values are never reused by the same instance.
inline constexpr std::uint64_t kRegistryHandleBase = 0x20000000ull;

// Registry-local status codes (not present in the core nt_status.hpp table).
inline constexpr std::uint32_t kStatusNoMoreEntries = 0x8000001Au;       // STATUS_NO_MORE_ENTRIES (warning)
inline constexpr std::uint32_t kStatusObjectPathNotFound = 0xC000003Au;  // STATUS_OBJECT_PATH_NOT_FOUND

// NtCreateKey disposition values.
inline constexpr std::uint32_t kRegistryCreatedNewKey = 1;       // REG_CREATED_NEW_KEY
inline constexpr std::uint32_t kRegistryOpenedExistingKey = 2;  // REG_OPENED_EXISTING_KEY

// Limits, in UTF-16 code units / bytes.
inline constexpr std::size_t kRegistryMaxKeyNameLength = 255;
inline constexpr std::size_t kRegistryMaxValueNameLength = 16383;
inline constexpr std::size_t kRegistryDefaultMaxKeyDepth = 32;
inline constexpr std::size_t kRegistryDefaultMaxValueBytes = 1u << 20;

// REG_* value type constants. Types are stored verbatim and never coerced.
inline constexpr std::uint32_t kRegNone = 0;
inline constexpr std::uint32_t kRegSz = 1;
inline constexpr std::uint32_t kRegExpandSz = 2;
inline constexpr std::uint32_t kRegBinary = 3;
inline constexpr std::uint32_t kRegDword = 4;
inline constexpr std::uint32_t kRegDwordBigEndian = 5;
inline constexpr std::uint32_t kRegLink = 6;
inline constexpr std::uint32_t kRegMultiSz = 7;
inline constexpr std::uint32_t kRegResourceList = 8;
inline constexpr std::uint32_t kRegFullResourceDescriptor = 9;
inline constexpr std::uint32_t kRegResourceRequirementsList = 10;
inline constexpr std::uint32_t kRegQword = 11;

using RegistryKeyId = std::uint32_t;
inline constexpr RegistryKeyId kInvalidRegistryKey = 0;

// REG_OPTION_VOLATILE. Only the volatile bit is recorded; because this
// implementation has no hive/persistence layer, volatile and non-volatile keys
// behave identically for the lifetime of the instance.
enum class RegistryKeyFlags : std::uint32_t { none = 0, volatile_key = 1 };

struct RegistryValue {
    std::uint32_t type = 0;       // REG_* type, preserved verbatim
    std::vector<std::byte> data;  // raw bytes, never coerced, expanded or NUL-checked
};

struct RegistryKeyInfo {
    std::u16string name;  // original casing
    std::uint32_t flags = 0;  // RegistryKeyFlags bits
    std::size_t subkey_count = 0;
    std::size_t value_count = 0;
};

// Pure in-memory key tree. All names are UTF-16; lookups are ASCII
// case-insensitive (A-Z folded to a-z, every other code unit compared exactly).
// Paths are absolute, rooted at "\Registry": e.g. "\Registry\Machine\System".
// A leading "\" is required. Components are separated by a single "\"; empty
// components (trailing "\", "\\"), "." and ".." components, and paths deeper
// than max_key_depth below the root are rejected. Key ids are never reused.
// There is no key deletion. The tree is single-threaded and not synchronized.
class RegistryKeyTree {
public:
    // Default profile: max depth 32, max value data 1 MiB, seeded with the
    // minimal smss boot profile.
    RegistryKeyTree();
    // Custom limits. When seed_smss_boot_profile is true the default profile is
    // seeded subject to max_key_depth and max_value_bytes (keys/values that do
    // not fit are skipped).
    explicit RegistryKeyTree(std::size_t max_key_depth, std::size_t max_value_bytes,
                             bool seed_smss_boot_profile = true);
    ~RegistryKeyTree();
    RegistryKeyTree(RegistryKeyTree&&) noexcept;
    RegistryKeyTree& operator=(RegistryKeyTree&&) noexcept;
    RegistryKeyTree(const RegistryKeyTree&) = delete;
    RegistryKeyTree& operator=(const RegistryKeyTree&) = delete;

    RegistryKeyId root() const noexcept;  // the "\Registry" key, named "Registry"

    // Adds a direct child of `parent`, or returns the existing child (matched
    // ASCII case-insensitively; its original name and flags are kept). On an
    // invalid parent/name, or when the child would exceed the depth limit or
    // value-data limit, returns kInvalidRegistryKey and writes *created=false
    // when `created` is non-null. Key deletion does not exist, so ids are never
    // reused.
    RegistryKeyId create_key(RegistryKeyId parent, std::u16string_view name,
                             RegistryKeyFlags flags = RegistryKeyFlags::none,
                             bool* created = nullptr);

    // Creates every missing intermediate below "\Registry" (and the leaf) along
    // an absolute path, returning the leaf id. Newly created intermediates get
    // `flags`; existing keys are left untouched. The whole path is validated
    // before anything is created; malformed or over-depth paths return
    // kInvalidRegistryKey without mutating the tree.
    RegistryKeyId create_path(std::u16string_view absolute_path,
                              RegistryKeyFlags flags = RegistryKeyFlags::none);

    // Direct child lookup (single component, no "\").
    RegistryKeyId find_key(RegistryKeyId parent, std::u16string_view name) const noexcept;

    // Absolute-path lookup below "\Registry"; nullopt when the syntax is invalid
    // or any component is missing.
    std::optional<RegistryKeyId> resolve_path(std::u16string_view absolute_path) const noexcept;

    // Stores `value` under `name` (empty name = default/unnamed value), replacing
    // an existing value matched ASCII case-insensitively. Returns false without
    // mutating anything on an invalid key, value name longer than 16383 code
    // units, or data larger than the instance's max_value_bytes.
    bool set_value(RegistryKeyId key, std::u16string_view name, RegistryValue value);

    // Deletes a named/default value. Returns false when the key is invalid or
    // the value does not exist.
    bool delete_value(RegistryKeyId key, std::u16string_view name) noexcept;

    // Pointers returned by find_value / value_at are valid until the next
    // mutating call on this tree.
    const RegistryValue* find_value(RegistryKeyId key, std::u16string_view name) const noexcept;

    // Values are enumerated in lexicographic order by UTF-16 code units of their
    // names. Returns false for an invalid key/index or null out-params, leaving
    // them untouched.
    bool value_at(RegistryKeyId key, std::size_t index, std::u16string_view* name,
                  const RegistryValue** value) const noexcept;

    std::size_t value_count(RegistryKeyId key) const noexcept;

    // Fills *info on success. Returns false (leaving *info untouched) for an
    // invalid key or null `info`.
    bool key_info(RegistryKeyId key, RegistryKeyInfo* info) const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

namespace detail {

// Internal: fills `tree` with the minimal smss boot profile from
// docs/research/registry-subsystem.md section 5.1. Defined in
// src/registry_services.cpp so the seed data lives with the service layer.
// Normal callers use RegistryKeyTree() or RegistryServices::Options.
void seed_registry_smss_boot_profile(RegistryKeyTree& tree);

}  // namespace detail

// Handle-based registry service. A handle is a number in this instance's table;
// foreign handles (including zero, file/section handles, probe synthetic
// handles, and never-allocated numbers in this instance's range) are rejected.
// Single-threaded; no locking. The instance is not copyable.
class RegistryServices {
public:
    struct Options {
        std::uint64_t first_handle = kRegistryHandleBase;
        std::size_t max_name_bytes = 2048;       // guest UNICODE_STRING byte cap (probe-compatible)
        std::size_t max_value_bytes = 1u << 20;  // 1 MiB cap on value data
        std::size_t max_key_depth = 32;          // components below "\Registry"
        bool seed_smss_boot_profile = true;
    };

    // Declare the default out of line: Clang rejects a nested Options default
    // member initializer used inside the enclosing class definition.
    RegistryServices();
    explicit RegistryServices(const Options& options);
    ~RegistryServices();
    RegistryServices(RegistryServices&&) noexcept;
    RegistryServices& operator=(RegistryServices&&) noexcept;
    RegistryServices(const RegistryServices&) = delete;
    RegistryServices& operator=(const RegistryServices&) = delete;

    RegistryKeyTree& tree() noexcept;
    const RegistryKeyTree& tree() const noexcept;

    // Typed API. Out-params are written on success only. A failed open/create
    // does not write its out-params and does not add a handle.
    // `root_directory == 0` selects an absolute path. A relative path needs a
    // live registry handle in `root_directory`; absolute paths ignore it.
    // open_key:   malformed path -> OBJECT_NAME_INVALID; missing key, or
    //             zero/foreign/closed relative root -> OBJECT_NAME_NOT_FOUND.
    // create_key: malformed path -> OBJECT_NAME_INVALID; missing parent, or
    //             zero/foreign/closed relative root -> OBJECT_PATH_NOT_FOUND.
    //             Absent leaf -> disposition kRegistryCreatedNewKey; existing
    //             leaf -> kRegistryOpenedExistingKey. create_options only
    //             records REG_OPTION_VOLATILE (0x1). `disposition` may be null.
    // desired_access is recorded on the handle and never enforced.
    std::uint32_t open_key(std::uint64_t root_directory, std::u16string_view path,
                           std::uint32_t desired_access, std::uint64_t* handle);
    std::uint32_t create_key(std::uint64_t root_directory, std::u16string_view path,
                             std::uint32_t desired_access, std::uint32_t create_options,
                             std::uint64_t* handle, std::uint32_t* disposition);

    // Value API. Names empty -> default/unnamed value. set_value rejects value
    // names longer than 16383 code units and data larger than max_value_bytes
    // (INVALID_PARAMETER); delete of an absent value -> OBJECT_NAME_NOT_FOUND.
    std::uint32_t set_value(std::uint64_t handle, std::u16string_view name,
                            std::uint32_t type, std::span<const std::byte> data);
    std::uint32_t delete_value(std::uint64_t handle, std::u16string_view name);

    // Returned pointers are valid until the next mutating call on this instance.
    // query_value: absent value -> OBJECT_NAME_NOT_FOUND. enumerate_value:
    // index >= value count -> kStatusNoMoreEntries. Both return INVALID_HANDLE
    // for foreign/closed handles and INVALID_PARAMETER for null out-params.
    std::uint32_t query_value(std::uint64_t handle, std::u16string_view name,
                              const RegistryValue** value) const noexcept;
    std::uint32_t enumerate_value(std::uint64_t handle, std::size_t index,
                                  std::u16string_view* name,
                                  const RegistryValue** value) const noexcept;

    // Allocates a new, distinct handle for the same key (closing one handle does
    // not affect the others). Returns false (leaving *duplicate untouched) for a
    // foreign/closed source or a null output pointer.
    bool duplicate_handle(std::uint64_t source, std::uint64_t* duplicate);
    bool close_handle(std::uint64_t handle) noexcept;  // false if foreign/already closed
    bool is_handle(std::uint64_t handle) const noexcept;
    std::size_t handle_count() const noexcept;
    void close_all() noexcept;  // clears live handles; future handles keep advancing

    // NT syscall entry points; callable directly (probe adapter) or through a
    // SyscallTable after register_handlers + Activation. Each returns an
    // NTSTATUS-compatible std::uint64_t.
    std::uint64_t nt_open_key(SyscallCall& call) noexcept;
    std::uint64_t nt_create_key(SyscallCall& call) noexcept;
    std::uint64_t nt_set_value_key(SyscallCall& call) noexcept;
    std::uint64_t nt_delete_value_key(SyscallCall& call) noexcept;
    std::uint64_t nt_query_value_key(SyscallCall& call) noexcept;
    std::uint64_t nt_enumerate_value_key(SyscallCall& call) noexcept;
    std::uint64_t nt_initialize_registry(SyscallCall& call) noexcept;

    // Registers the seven handlers above and returns how many were newly added.
    // Handlers dispatched without an active Activation return
    // STATUS_NOT_IMPLEMENTED.
    std::size_t register_handlers(SyscallTable& table) noexcept;

    // Scopes the thread-local "current registry service" used by handlers
    // registered through register_handlers. Nested activations restore the
    // previous service. The Activation must not outlive the service.
    class Activation {
    public:
        explicit Activation(RegistryServices& services) noexcept;
        ~Activation();
        Activation(const Activation&) = delete;
        Activation& operator=(const Activation&) = delete;

    private:
        RegistryServices* previous_ = nullptr;
    };

private:
    // Options echoed for the ABI layer in src/registry_syscalls.cpp.
    std::size_t max_name_bytes() const noexcept;
    std::size_t max_value_bytes() const noexcept;

    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace windroid
