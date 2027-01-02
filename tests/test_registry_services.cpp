// Unit tests for RegistryServices: handle allocation/close/duplication, relative
// root resolution, create dispositions, value round-trips, limits and foreign
// handle rejection.

#include "framework.hpp"

#include "windroid/registry.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

using namespace windroid;

namespace {

const std::u16string_view kSessionManager =
    u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager";
const std::u16string_view kEnvironment =
    u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\Environment";

const std::vector<std::byte> kDwordOne = {std::byte{0x01}, std::byte{0x00}, std::byte{0x00},
                                          std::byte{0x00}};

}  // namespace

WD_TEST(registry_services_open_key_returns_distinct_sequential_handles) {
    RegistryServices services;
    WD_CHECK_EQ(services.handle_count(), std::size_t{0});

    std::uint64_t first = 0;
    std::uint64_t second = 0;
    WD_CHECK_EQ(services.open_key(0, u"\\Registry\\Machine", 0x000F0000u, &first),
                kStatusSuccess);
    WD_CHECK_EQ(services.open_key(0, u"\\Registry\\Machine\\System", 0x000F0000u, &second),
                kStatusSuccess);

    WD_CHECK(first >= kRegistryHandleBase);
    WD_CHECK(first != second);
    WD_CHECK_EQ(second, first + 4);
    WD_CHECK(services.is_handle(first));
    WD_CHECK(services.is_handle(second));
    WD_CHECK_EQ(services.handle_count(), std::size_t{2});

    // A failed open writes nothing and allocates nothing.
    std::uint64_t sentinel = 0xDEADBEEFCAFEBABEull;
    WD_CHECK_EQ(services.open_key(0, u"\\Registry\\NoSuchKey", 0, &sentinel),
                kStatusObjectNameNotFound);
    WD_CHECK_EQ(sentinel, 0xDEADBEEFCAFEBABEull);
    WD_CHECK_EQ(services.handle_count(), std::size_t{2});

    // Closing invalidates only the handle and never frees its numeric value.
    WD_CHECK(services.close_handle(first));
    WD_CHECK(!services.is_handle(first));
    WD_CHECK(services.is_handle(second));
    WD_CHECK(!services.close_handle(first));
    WD_CHECK_EQ(services.handle_count(), std::size_t{1});

    std::uint64_t third = 0;
    WD_CHECK_EQ(services.open_key(0, u"\\Registry\\Machine\\Hardware", 0, &third),
                kStatusSuccess);
    WD_CHECK_EQ(third, second + 4);
    WD_CHECK(third != first);
    WD_CHECK_EQ(services.handle_count(), std::size_t{2});

    WD_CHECK(services.close_handle(second));
    WD_CHECK(services.close_handle(third));
    WD_CHECK_EQ(services.handle_count(), std::size_t{0});

    WD_CHECK_EQ(services.open_key(0, u"\\Registry", 0, nullptr), kStatusInvalidParameter);
    WD_CHECK_EQ(services.handle_count(), std::size_t{0});
}

WD_TEST(registry_services_resolves_relative_names_under_root_handle) {
    RegistryServices services;

    std::uint64_t sm = 0;
    WD_CHECK_EQ(services.open_key(0, kSessionManager, 0, &sm), kStatusSuccess);
    WD_CHECK(services.is_handle(sm));

    const std::u16string_view children[] = {
        u"Environment",
        u"Memory Management",
        u"DOS Devices",
        u"KnownDlls",
        u"SubSystems",
    };
    std::uint64_t child_handles[5] = {};
    for (std::size_t i = 0; i < 5; ++i) {
        WD_CHECK_EQ(services.open_key(sm, children[i], 0, &child_handles[i]), kStatusSuccess);
        WD_CHECK(services.is_handle(child_handles[i]));
    }

    // Relative names fold ASCII case.
    std::uint64_t lower_environment = 0;
    std::uint64_t upper_subsystems = 0;
    WD_CHECK_EQ(services.open_key(sm, u"environment", 0, &lower_environment), kStatusSuccess);
    WD_CHECK_EQ(services.open_key(sm, u"SUBSYSTEMS", 0, &upper_subsystems), kStatusSuccess);

    // A write through one relative handle is visible through another handle
    // that resolved the same key from a different spelling.
    const std::vector<std::byte> four = {std::byte{'4'}, std::byte{0}, std::byte{0},
                                         std::byte{0}};
    WD_CHECK_EQ(services.set_value(child_handles[0], u"NUMBER_OF_PROCESSORS", kRegSz, four),
                kStatusSuccess);
    const RegistryValue* value = nullptr;
    WD_CHECK_EQ(services.query_value(lower_environment, u"number_of_processors", &value),
                kStatusSuccess);
    WD_CHECK(value != nullptr);
    if (value != nullptr) {
        WD_CHECK_EQ(value->type, kRegSz);
        WD_CHECK(value->data == four);
    }

    // Multi-component relative path from a different root handle.
    std::uint64_t machine = 0;
    std::uint64_t sm_relative = 0;
    WD_CHECK_EQ(services.open_key(0, u"\\Registry\\Machine", 0, &machine), kStatusSuccess);
    WD_CHECK_EQ(services.open_key(machine,
                                  u"System\\CurrentControlSet\\Control\\Session Manager", 0,
                                  &sm_relative),
                kStatusSuccess);
    WD_CHECK(services.is_handle(sm_relative));
    WD_CHECK_EQ(services.set_value(sm_relative, u"RelativeMarker", kRegDword, kDwordOne),
                kStatusSuccess);
    value = nullptr;
    WD_CHECK_EQ(services.query_value(sm, u"RelativeMarker", &value), kStatusSuccess);
    WD_CHECK(value != nullptr);
    if (value != nullptr) {
        WD_CHECK(value->data == kDwordOne);
    }

    // Absolute paths ignore root_directory entirely.
    std::uint64_t absolute_with_root = 0;
    WD_CHECK_EQ(services.open_key(sm, u"\\Registry\\Machine\\Hardware", 0, &absolute_with_root),
                kStatusSuccess);
    WD_CHECK(services.is_handle(absolute_with_root));

    // Relative path with zero, foreign or closed root handle -> OBJECT_NAME_NOT_FOUND.
    const std::size_t live_before = services.handle_count();
    std::uint64_t sentinel = 0xDEADBEEFCAFEBABEull;
    WD_CHECK_EQ(services.open_key(0, u"Environment", 0, &sentinel), kStatusObjectNameNotFound);
    WD_CHECK_EQ(services.open_key(0x40000000ull, u"Environment", 0, &sentinel),
                kStatusObjectNameNotFound);
    WD_CHECK_EQ(services.open_key(0x50000000ull, u"Environment", 0, &sentinel),
                kStatusObjectNameNotFound);
    WD_CHECK_EQ(services.open_key(0x60000000ull, u"Environment", 0, &sentinel),
                kStatusObjectNameNotFound);
    WD_CHECK_EQ(sentinel, 0xDEADBEEFCAFEBABEull);
    WD_CHECK_EQ(services.handle_count(), live_before);

    // A missing relative child under a live root is also NOT_FOUND, untouched.
    WD_CHECK_EQ(services.open_key(sm, u"NoSuchChild", 0, &sentinel), kStatusObjectNameNotFound);
    WD_CHECK_EQ(sentinel, 0xDEADBEEFCAFEBABEull);
    WD_CHECK_EQ(services.handle_count(), live_before);

    // Closing the root handle invalidates it as a relative root.
    WD_CHECK(services.close_handle(machine));
    WD_CHECK_EQ(services.open_key(machine, u"System", 0, &sentinel), kStatusObjectNameNotFound);
    WD_CHECK_EQ(sentinel, 0xDEADBEEFCAFEBABEull);
    WD_CHECK_EQ(services.handle_count(), live_before - 1);
    WD_CHECK(services.is_handle(sm));
    WD_CHECK(services.is_handle(sm_relative));
}

WD_TEST(registry_services_open_ancestors_and_rejects_unseeded_branches) {
    RegistryServices services;

    // Real Windows semantics: every seeded ancestor is openable, not only leaves.
    const std::u16string_view openable[] = {
        u"\\Registry",
        u"\\Registry\\Machine",
        u"\\Registry\\Machine\\System",
        u"\\Registry\\Machine\\System\\CurrentControlSet",
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control",
        kSessionManager,
        kEnvironment,
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\SubSystems",
        u"\\Registry\\Machine\\Hardware",
        u"\\Registry\\Machine\\Hardware\\Description",
        u"\\Registry\\Machine\\Hardware\\Description\\System",
        u"\\Registry\\Machine\\Hardware\\Description\\System\\CentralProcessor",
        u"\\Registry\\Machine\\Hardware\\Description\\System\\CentralProcessor\\0",
    };
    for (const std::u16string_view path : openable) {
        std::uint64_t handle = 0;
        WD_CHECK_EQ(services.open_key(0, path, 0, &handle), kStatusSuccess);
        WD_CHECK(services.is_handle(handle));
        WD_CHECK(services.close_handle(handle));
    }
    WD_CHECK_EQ(services.handle_count(), std::size_t{0});

    // Unseeded branches and siblings remain absent.
    const std::u16string_view absent[] = {
        u"\\Registry\\User",
        u"\\Registry\\Machine\\Software",
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Services",
        u"\\Registry\\Machine\\Hardware\\Description\\System\\CentralProcessor\\1",
    };
    for (const std::u16string_view path : absent) {
        std::uint64_t sentinel = 0xDEADBEEFCAFEBABEull;
        WD_CHECK_EQ(services.open_key(0, path, 0, &sentinel), kStatusObjectNameNotFound);
        WD_CHECK_EQ(sentinel, 0xDEADBEEFCAFEBABEull);
        WD_CHECK_EQ(services.handle_count(), std::size_t{0});
    }

    // The whole absolute prefix is ASCII case-insensitive.
    std::uint64_t lower = 0;
    WD_CHECK_EQ(services.open_key(0, u"\\registry\\MACHINE\\hardware\\description", 0, &lower),
                kStatusSuccess);
    WD_CHECK(services.is_handle(lower));
    WD_CHECK(services.close_handle(lower));
}

WD_TEST(registry_services_create_key_reports_disposition_and_shares_state) {
    RegistryServices services;

    std::uint64_t sm = 0;
    WD_CHECK_EQ(services.open_key(0, kSessionManager, 0, &sm), kStatusSuccess);

    // Relative create of a new leaf.
    std::uint64_t h1 = 0;
    std::uint32_t disposition = 0;
    WD_CHECK_EQ(services.create_key(sm, u"WinDroidTest", 0x00020019u, 0, &h1, &disposition),
                kStatusSuccess);
    WD_CHECK_EQ(disposition, kRegistryCreatedNewKey);
    WD_CHECK(services.is_handle(h1));

    // Same key, different casing: opened existing, fresh handle.
    std::uint64_t h2 = 0;
    disposition = 0;
    WD_CHECK_EQ(services.create_key(sm, u"windroidtest", 0, 0, &h2, &disposition),
                kStatusSuccess);
    WD_CHECK_EQ(disposition, kRegistryOpenedExistingKey);
    WD_CHECK(h2 != h1);
    WD_CHECK(services.is_handle(h1));
    WD_CHECK(services.is_handle(h2));

    // Absolute open and relative open see the same new key.
    const std::u16string_view new_path =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\WinDroidTest";
    std::uint64_t h3 = 0;
    std::uint64_t h4 = 0;
    WD_CHECK_EQ(services.open_key(0, new_path, 0, &h3), kStatusSuccess);
    WD_CHECK_EQ(services.open_key(sm, u"WinDroidTest", 0, &h4), kStatusSuccess);

    const std::vector<std::byte> shared = {std::byte{0x01}, std::byte{0x02}, std::byte{0x03}};
    WD_CHECK_EQ(services.set_value(h1, u"Shared", kRegBinary, shared), kStatusSuccess);
    for (const std::uint64_t reader : {h2, h3, h4}) {
        const RegistryValue* value = nullptr;
        WD_CHECK_EQ(services.query_value(reader, u"shared", &value), kStatusSuccess);
        WD_CHECK(value != nullptr);
        if (value != nullptr) {
            WD_CHECK_EQ(value->type, kRegBinary);
            WD_CHECK(value->data == shared);
        }
    }

    // A missing parent never creates intermediates: OBJECT_PATH_NOT_FOUND.
    const std::size_t count_before = services.handle_count();
    std::uint64_t sentinel_handle = 0xDEADBEEFCAFEBABEull;
    std::uint32_t sentinel_disposition = 0xDEADBEEFu;
    WD_CHECK_EQ(services.create_key(sm, u"NoSuchParent\\Child", 0, 0, &sentinel_handle,
                                    &sentinel_disposition),
                kStatusObjectPathNotFound);
    WD_CHECK_EQ(sentinel_handle, 0xDEADBEEFCAFEBABEull);
    WD_CHECK_EQ(sentinel_disposition, 0xDEADBEEFu);
    WD_CHECK_EQ(services.handle_count(), count_before);
    WD_CHECK_EQ(services.open_key(sm, u"NoSuchParent", 0, &sentinel_handle),
                kStatusObjectNameNotFound);
    WD_CHECK_EQ(services.handle_count(), count_before);

    // Relative create with zero/foreign root -> OBJECT_PATH_NOT_FOUND, no handle.
    WD_CHECK_EQ(services.create_key(0, u"WinDroidRel", 0, 0, &sentinel_handle,
                                    &sentinel_disposition),
                kStatusObjectPathNotFound);
    WD_CHECK_EQ(services.create_key(0x40000000ull, u"WinDroidRel", 0, 0, &sentinel_handle,
                                    &sentinel_disposition),
                kStatusObjectPathNotFound);
    WD_CHECK_EQ(services.create_key(0x50000000ull, u"WinDroidRel", 0, 0, &sentinel_handle,
                                    &sentinel_disposition),
                kStatusObjectPathNotFound);
    WD_CHECK_EQ(sentinel_handle, 0xDEADBEEFCAFEBABEull);
    WD_CHECK_EQ(sentinel_disposition, 0xDEADBEEFu);
    WD_CHECK_EQ(services.handle_count(), count_before);

    // Absolute create works even with a foreign root_directory (which is ignored).
    std::uint64_t absolute_new = 0;
    disposition = 0;
    WD_CHECK_EQ(services.create_key(0x40000000ull, u"\\Registry\\Machine\\WinDroidAbsolute", 0, 0,
                                    &absolute_new, &disposition),
                kStatusSuccess);
    WD_CHECK_EQ(disposition, kRegistryCreatedNewKey);
    std::uint64_t open_absolute = 0;
    WD_CHECK_EQ(services.open_key(0, u"\\Registry\\Machine\\WinDroidAbsolute", 0, &open_absolute),
                kStatusSuccess);
    WD_CHECK(services.is_handle(open_absolute));

    // Creating an existing seeded key reports REG_OPENED_EXISTING_KEY.
    std::uint64_t env_handle = 0;
    disposition = 0;
    WD_CHECK_EQ(services.create_key(0, kEnvironment, 0, 0, &env_handle, &disposition),
                kStatusSuccess);
    WD_CHECK_EQ(disposition, kRegistryOpenedExistingKey);
    WD_CHECK(services.is_handle(env_handle));

    // Null disposition is allowed for a new key.
    std::uint64_t no_disposition = 0;
    WD_CHECK_EQ(services.create_key(0, u"\\Registry\\Machine\\WinDroidNoDisp", 0, 0,
                                    &no_disposition, nullptr),
                kStatusSuccess);
    WD_CHECK(services.is_handle(no_disposition));

    // Creating "\Registry" itself opens the root: disposition 2.
    std::uint64_t root_handle = 0;
    disposition = 0;
    WD_CHECK_EQ(services.create_key(0, u"\\Registry", 0, 0, &root_handle, &disposition),
                kStatusSuccess);
    WD_CHECK_EQ(disposition, kRegistryOpenedExistingKey);
    WD_CHECK(services.is_handle(root_handle));

    // Empty leaf is malformed and must not write outputs.
    WD_CHECK_EQ(services.create_key(sm, u"", 0, 0, &sentinel_handle, &sentinel_disposition),
                kStatusObjectNameInvalid);
    WD_CHECK_EQ(sentinel_handle, 0xDEADBEEFCAFEBABEull);
    WD_CHECK_EQ(sentinel_disposition, 0xDEADBEEFu);

    // Null handle output is rejected with no side effects.
    const std::size_t before_null = services.handle_count();
    WD_CHECK_EQ(services.create_key(0, u"\\Registry\\Machine\\NullOut", 0, 0, nullptr, nullptr),
                kStatusInvalidParameter);
    WD_CHECK_EQ(services.handle_count(), before_null);
    std::uint64_t probe = 0;
    WD_CHECK_EQ(services.open_key(0, u"\\Registry\\Machine\\NullOut", 0, &probe),
                kStatusObjectNameNotFound);
}

WD_TEST(registry_services_set_query_delete_value_round_trip) {
    RegistryServices services;

    std::uint64_t h1 = 0;
    std::uint64_t h2 = 0;
    std::uint64_t duplicate = 0;
    WD_CHECK_EQ(services.open_key(0, kEnvironment, 0, &h1), kStatusSuccess);
    WD_CHECK_EQ(services.open_key(0, kEnvironment, 0, &h2), kStatusSuccess);
    WD_CHECK(services.duplicate_handle(h1, &duplicate));

    const std::vector<std::byte> data = {std::byte{'4'}, std::byte{0}, std::byte{0},
                                         std::byte{0}};
    WD_CHECK_EQ(services.set_value(h1, u"NUMBER_OF_PROCESSORS", kRegSz, data), kStatusSuccess);

    const RegistryValue* value = nullptr;
    WD_CHECK_EQ(services.query_value(h2, u"number_of_processors", &value), kStatusSuccess);
    WD_CHECK(value != nullptr);
    if (value != nullptr) {
        WD_CHECK_EQ(value->type, kRegSz);
        WD_CHECK(value->data == data);
    }
    value = nullptr;
    WD_CHECK_EQ(services.query_value(duplicate, u"NUMBER_OF_PROCESSORS", &value),
                kStatusSuccess);
    WD_CHECK(value != nullptr);
    if (value != nullptr) {
        WD_CHECK(value->data == data);
    }

    // A missing value returns NOT_FOUND and leaves the out pointer untouched.
    const RegistryValue* sentinel = reinterpret_cast<const RegistryValue*>(1);
    value = sentinel;
    WD_CHECK_EQ(services.query_value(h1, u"Absent", &value), kStatusObjectNameNotFound);
    WD_CHECK(value == sentinel);

    // Delete through a different handle; all handles to the key see the removal.
    WD_CHECK_EQ(services.delete_value(h2, u"NUMBER_OF_PROCESSORS"), kStatusSuccess);
    value = sentinel;
    WD_CHECK_EQ(services.query_value(h1, u"NUMBER_OF_PROCESSORS", &value),
                kStatusObjectNameNotFound);
    WD_CHECK(value == sentinel);
    WD_CHECK_EQ(services.query_value(duplicate, u"NUMBER_OF_PROCESSORS", &value),
                kStatusObjectNameNotFound);
    WD_CHECK_EQ(services.delete_value(h1, u"number_of_processors"), kStatusObjectNameNotFound);

    // The default (empty-name) value is reachable through the typed API too.
    const std::vector<std::byte> five = {std::byte{5}, std::byte{0}, std::byte{0}, std::byte{0}};
    WD_CHECK_EQ(services.set_value(h1, u"", kRegDword, five), kStatusSuccess);
    value = nullptr;
    WD_CHECK_EQ(services.query_value(h1, u"", &value), kStatusSuccess);
    WD_CHECK(value != nullptr);
    if (value != nullptr) {
        WD_CHECK_EQ(value->type, kRegDword);
        WD_CHECK(value->data == five);
    }
    WD_CHECK_EQ(services.delete_value(h1, u""), kStatusSuccess);
    WD_CHECK_EQ(services.delete_value(h1, u""), kStatusObjectNameNotFound);

    // Foreign handles are rejected by every value operation.
    const std::uint64_t foreign[] = {0x40000000ull, 0x50000000ull};
    for (const std::uint64_t handle : foreign) {
        WD_CHECK_EQ(services.set_value(handle, u"X", kRegDword, kDwordOne),
                    kStatusInvalidHandle);
        value = sentinel;
        WD_CHECK_EQ(services.query_value(handle, u"X", &value), kStatusInvalidHandle);
        WD_CHECK(value == sentinel);
        WD_CHECK_EQ(services.delete_value(handle, u"X"), kStatusInvalidHandle);
    }

    // A closed handle is rejected by every value operation.
    WD_CHECK(services.close_handle(h2));
    WD_CHECK_EQ(services.set_value(h2, u"AfterClose", kRegDword, kDwordOne),
                kStatusInvalidHandle);
    value = sentinel;
    WD_CHECK_EQ(services.query_value(h2, u"AfterClose", &value), kStatusInvalidHandle);
    WD_CHECK(value == sentinel);
    WD_CHECK_EQ(services.delete_value(h2, u"AfterClose"), kStatusInvalidHandle);

    // Other handles to the same key remain usable.
    WD_CHECK(services.is_handle(h1));
    WD_CHECK(services.is_handle(duplicate));
    const RegistryValue* current = nullptr;
    WD_CHECK_EQ(services.query_value(h1, u"Absent", &current), kStatusObjectNameNotFound);
    WD_CHECK_EQ(services.query_value(h1, u"X", &current), kStatusObjectNameNotFound);

    // Null out pointer is rejected; invalid-handle precedence still holds.
    WD_CHECK_EQ(services.query_value(h1, u"X", nullptr), kStatusInvalidParameter);
    WD_CHECK_EQ(services.query_value(h2, u"X", nullptr), kStatusInvalidHandle);
}

WD_TEST(registry_services_enforces_value_size_without_side_effects) {
    RegistryServices services;
    const std::size_t limit = RegistryServices::Options{}.max_value_bytes;
    WD_CHECK_EQ(limit, kRegistryDefaultMaxValueBytes);

    std::uint64_t env = 0;
    WD_CHECK_EQ(services.open_key(0, kEnvironment, 0, &env), kStatusSuccess);

    // Establish an existing value, then attempt an over-limit replacement.
    const std::vector<std::byte> original = {std::byte{0x11}, std::byte{0x22}, std::byte{0x33},
                                             std::byte{0x44}};
    WD_CHECK_EQ(services.set_value(env, u"Big", kRegBinary, original), kStatusSuccess);

    const std::vector<std::byte> too_big(limit + 1, std::byte{0xEE});
    WD_CHECK_EQ(services.set_value(env, u"Big", kRegBinary, too_big), kStatusInvalidParameter);
    const RegistryValue* value = nullptr;
    WD_CHECK_EQ(services.query_value(env, u"Big", &value), kStatusSuccess);
    WD_CHECK(value != nullptr);
    if (value != nullptr) {
        WD_CHECK_EQ(value->type, kRegBinary);
        WD_CHECK(value->data == original);
    }

    // Exactly max_value_bytes is accepted and stored byte-exactly.
    std::vector<std::byte> exact(limit, std::byte{0xAB});
    exact.front() = std::byte{0x01};
    exact.back() = std::byte{0xFE};
    WD_CHECK_EQ(services.set_value(env, u"Big", kRegBinary, exact), kStatusSuccess);
    value = nullptr;
    WD_CHECK_EQ(services.query_value(env, u"Big", &value), kStatusSuccess);
    WD_CHECK(value != nullptr);
    if (value != nullptr) {
        WD_CHECK_EQ(value->data.size(), limit);
        WD_CHECK(value->data == exact);
    }

    // Null handle outputs are rejected before any lookup/creation side effect.
    const std::size_t count_before = services.handle_count();
    WD_CHECK_EQ(services.open_key(0, u"\\Registry\\Machine", 0, nullptr),
                kStatusInvalidParameter);
    WD_CHECK_EQ(services.handle_count(), count_before);

    std::uint32_t disposition = 0xDEADBEEFu;
    WD_CHECK_EQ(services.create_key(0, u"\\Registry\\Machine\\ShouldNotExist", 0, 0, nullptr,
                                    &disposition),
                kStatusInvalidParameter);
    WD_CHECK_EQ(disposition, 0xDEADBEEFu);
    WD_CHECK_EQ(services.handle_count(), count_before);
    std::uint64_t sentinel = 0xDEADBEEFCAFEBABEull;
    WD_CHECK_EQ(services.open_key(0, u"\\Registry\\Machine\\ShouldNotExist", 0, &sentinel),
                kStatusObjectNameNotFound);
    WD_CHECK_EQ(sentinel, 0xDEADBEEFCAFEBABEull);

    // A failed create (missing parent) writes neither handle nor disposition.
    std::uint64_t handle_out = sentinel;
    disposition = 0xDEADBEEFu;
    WD_CHECK_EQ(services.create_key(0, u"\\Registry\\Machine\\NoParent\\Child", 0, 0,
                                    &handle_out, &disposition),
                kStatusObjectPathNotFound);
    WD_CHECK_EQ(handle_out, 0xDEADBEEFCAFEBABEull);
    WD_CHECK_EQ(disposition, 0xDEADBEEFu);
    WD_CHECK_EQ(services.handle_count(), count_before);
}

WD_TEST(registry_services_duplicate_handle_allocates_independent_handles) {
    RegistryServices services;

    std::uint64_t source = 0;
    WD_CHECK_EQ(services.open_key(0, kEnvironment, 0, &source), kStatusSuccess);
    const std::vector<std::byte> answer = {std::byte{0x2A}, std::byte{0x00}, std::byte{0x00},
                                           std::byte{0x00}};
    WD_CHECK_EQ(services.set_value(source, u"Answer", kRegDword, answer), kStatusSuccess);

    std::uint64_t duplicate1 = 0;
    std::uint64_t duplicate2 = 0;
    WD_CHECK(services.duplicate_handle(source, &duplicate1));
    WD_CHECK(services.is_handle(duplicate1));
    WD_CHECK(duplicate1 != source);
    WD_CHECK(services.duplicate_handle(duplicate1, &duplicate2));
    WD_CHECK(services.is_handle(duplicate2));
    WD_CHECK(duplicate2 != duplicate1);
    WD_CHECK(duplicate2 != source);
    WD_CHECK_EQ(services.handle_count(), std::size_t{3});

    // Closing the source leaves both duplicates usable for reads and enumeration.
    WD_CHECK(services.close_handle(source));
    WD_CHECK(!services.is_handle(source));
    WD_CHECK(services.is_handle(duplicate1));
    WD_CHECK(services.is_handle(duplicate2));
    WD_CHECK_EQ(services.handle_count(), std::size_t{2});

    const RegistryValue* value = nullptr;
    WD_CHECK_EQ(services.query_value(duplicate1, u"Answer", &value), kStatusSuccess);
    WD_CHECK(value != nullptr);
    if (value != nullptr) {
        WD_CHECK_EQ(value->type, kRegDword);
        WD_CHECK(value->data == answer);
    }
    value = nullptr;
    WD_CHECK_EQ(services.query_value(duplicate2, u"answer", &value), kStatusSuccess);
    WD_CHECK(value != nullptr);
    if (value != nullptr) {
        WD_CHECK(value->data == answer);
    }

    std::u16string_view name;
    const RegistryValue* enumerated = nullptr;
    WD_CHECK_EQ(services.enumerate_value(duplicate2, 0, &name, &enumerated), kStatusSuccess);
    WD_CHECK(name == u"Answer");
    WD_CHECK(enumerated != nullptr);
    if (enumerated != nullptr) {
        WD_CHECK_EQ(enumerated->type, kRegDword);
        WD_CHECK(enumerated->data == answer);
    }
    WD_CHECK_EQ(services.enumerate_value(duplicate2, 1, &name, &enumerated),
                kStatusNoMoreEntries);

    // Closing one duplicate invalidates only that handle.
    WD_CHECK(services.close_handle(duplicate1));
    WD_CHECK(!services.is_handle(duplicate1));
    WD_CHECK(services.is_handle(duplicate2));
    WD_CHECK_EQ(services.handle_count(), std::size_t{1});
    value = nullptr;
    WD_CHECK_EQ(services.query_value(duplicate2, u"Answer", &value), kStatusSuccess);
    WD_CHECK(value != nullptr);

    // Closing the last duplicate ends access; no handle remains.
    WD_CHECK(services.close_handle(duplicate2));
    WD_CHECK(!services.is_handle(duplicate2));
    WD_CHECK_EQ(services.handle_count(), std::size_t{0});
    value = nullptr;
    WD_CHECK_EQ(services.query_value(duplicate2, u"Answer", &value), kStatusInvalidHandle);

    // Failed duplication writes nothing and allocates nothing.
    std::uint64_t sentinel = 0xDEADBEEFCAFEBABEull;
    WD_CHECK(!services.duplicate_handle(0x40000000ull, &sentinel));
    WD_CHECK_EQ(sentinel, 0xDEADBEEFCAFEBABEull);
    WD_CHECK(!services.duplicate_handle(source, &sentinel));  // closed
    WD_CHECK_EQ(sentinel, 0xDEADBEEFCAFEBABEull);
    WD_CHECK(!services.duplicate_handle(duplicate2, &sentinel));  // closed
    WD_CHECK(!services.duplicate_handle(0x40000000ull, nullptr));
    WD_CHECK_EQ(services.handle_count(), std::size_t{0});
}

WD_TEST(registry_services_custom_handle_base_and_foreign_handles) {
    RegistryServices::Options options;
    options.first_handle = 0x60000000ull;
    options.seed_smss_boot_profile = false;
    RegistryServices services(options);

    // Empty tree: only the root exists.
    WD_CHECK(!services.tree().resolve_path(u"\\Registry\\Machine").has_value());
    RegistryKeyInfo info;
    WD_CHECK(services.tree().key_info(services.tree().root(), &info));
    WD_CHECK_EQ(info.subkey_count, std::size_t{0});
    WD_CHECK_EQ(info.value_count, std::size_t{0});

    std::uint64_t root_handle = 0;
    WD_CHECK_EQ(services.open_key(0, u"\\Registry", 0, &root_handle), kStatusSuccess);
    WD_CHECK_EQ(root_handle, 0x60000000ull);
    WD_CHECK(root_handle >= options.first_handle);
    WD_CHECK(services.is_handle(root_handle));
    WD_CHECK_EQ(services.handle_count(), std::size_t{1});

    std::uint64_t sentinel = 0xDEADBEEFCAFEBABEull;
    WD_CHECK_EQ(services.open_key(0, u"\\Registry\\Machine", 0, &sentinel),
                kStatusObjectNameNotFound);
    WD_CHECK_EQ(sentinel, 0xDEADBEEFCAFEBABEull);
    WD_CHECK_EQ(services.handle_count(), std::size_t{1});

    // Zero, other-subsystem, probe, default-base, never-allocated custom-range
    // and out-of-range numbers are all foreign to this instance.
    const std::uint64_t foreign[] = {
        0ull,
        kRegistryHandleBase,
        0x10000000ull,
        0x40000000ull,
        0x50000000ull,
        0x60000004ull,
        0xFFFFFFFFull,
    };
    const std::vector<std::byte> data = {std::byte{0x01}, std::byte{0x00}, std::byte{0x00},
                                         std::byte{0x00}};
    for (const std::uint64_t handle : foreign) {
        WD_CHECK(!services.is_handle(handle));
        WD_CHECK(!services.close_handle(handle));
        WD_CHECK_EQ(services.set_value(handle, u"X", kRegDword, data), kStatusInvalidHandle);
        const RegistryValue* value = nullptr;
        WD_CHECK_EQ(services.query_value(handle, u"X", &value), kStatusInvalidHandle);
        WD_CHECK_EQ(services.delete_value(handle, u"X"), kStatusInvalidHandle);
        std::u16string_view name;
        WD_CHECK_EQ(services.enumerate_value(handle, 0, &name, &value),
                    kStatusInvalidHandle);
        std::uint64_t duplicate = sentinel;
        WD_CHECK(!services.duplicate_handle(handle, &duplicate));
        WD_CHECK_EQ(duplicate, 0xDEADBEEFCAFEBABEull);
        WD_CHECK_EQ(services.handle_count(), std::size_t{1});
    }

    // The live root handle still works; foreign values never consumed a slot.
    WD_CHECK(services.is_handle(root_handle));
    const RegistryValue* value = nullptr;
    WD_CHECK_EQ(services.query_value(root_handle, u"X", &value), kStatusObjectNameNotFound);
    WD_CHECK(services.close_handle(root_handle));
    WD_CHECK(!services.close_handle(root_handle));

    std::uint64_t second = 0;
    WD_CHECK_EQ(services.open_key(0, u"\\Registry", 0, &second), kStatusSuccess);
    WD_CHECK_EQ(second, 0x60000004ull);
    WD_CHECK(services.is_handle(second));
}
