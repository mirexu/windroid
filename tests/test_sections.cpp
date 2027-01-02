// Tests for section objects and views (M2): SectionManager directly, plus the
// NtCreateSection / NtOpenSection / NtMapViewOfSection / NtUnmapViewOfSection
// handlers wired into NtKernel through SectionServices.
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include "framework.hpp"
#include "pe_fixture.hpp"
#include "windroid/address_space.hpp"
#include "windroid/nt_kernel.hpp"
#include "windroid/nt_status.hpp"
#include "windroid/section_manager.hpp"
#include "windroid/syscall_table.hpp"

using namespace windroid;
using namespace windroid::test_fixture;
namespace abi = windroid::section_abi;

namespace {

constexpr std::uint64_t kPage = 4096;
constexpr std::uint64_t kGran = 0x10000;
constexpr std::uint64_t kMinAddress = 0x10000;
constexpr std::uint64_t kLimitAddress = 0x800000000000ull;

// Service numbers used by the test ntdll image.
constexpr std::uint16_t kSsnCreateSection = 0x20;
constexpr std::uint16_t kSsnOpenSection = 0x21;
constexpr std::uint16_t kSsnMapView = 0x22;
constexpr std::uint16_t kSsnUnmapView = 0x23;
constexpr std::uint16_t kSsnProtectVirtualMemory = 0x24;

constexpr std::uint32_t encode_svc(std::uint16_t service) {
    return 0xD4000001u | (static_cast<std::uint32_t>(service) << 5);
}

std::uint64_t addr_of(const void* pointer) {
    return static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(pointer));
}

MapViewRequest request_for(std::uint64_t handle, std::uint32_t protection) {
    MapViewRequest request;
    request.section_handle = handle;
    request.inherit_disposition = abi::kViewShare;
    request.allocation_type = abi::kMemCommit;
    request.page_protection = protection;
    return request;
}

bool bytes_equal(const std::uint8_t* a, const std::uint8_t* b, std::size_t n) {
    for (std::size_t i = 0; i < n; ++i) {
        if (a[i] != b[i]) {
            return false;
        }
    }
    return true;
}

std::vector<std::uint8_t> make_pattern(std::size_t size, std::uint8_t seed) {
    std::vector<std::uint8_t> out(size);
    for (std::size_t i = 0; i < size; ++i) {
        out[i] = static_cast<std::uint8_t>(seed + ((i * 7u + 3u) % 251u));
    }
    return out;
}

// Real PE32+ ARM64 bytes from the shared fixture (same bytes the loader tests
// use), as the std::uint8_t vector SectionManager::create_file_section expects.
std::vector<std::uint8_t> make_test_pe_bytes() {
    std::vector<std::byte> raw = make_test_pe();
    // make_test_pe() targets export-table parsing and leaves the .rdata section
    // header without IMAGE_SCN_MEM_EXECUTE, which PeExecutable::parse rejects
    // for a non-zero entry point. Mark the section CODE|EXECUTE|READ so the same
    // fixture is also a loadable image for the SEC_IMAGE layout tests.
    const std::uint32_t executable_section = 0x60000020u;
    for (int i = 0; i < 4; ++i) {
        raw[kSectionTableOffset + 36 + static_cast<std::size_t>(i)] =
            std::byte{static_cast<unsigned char>((executable_section >> (8 * i)) & 0xFFu)};
    }
    std::vector<std::uint8_t> out(raw.size());
    std::memcpy(out.data(), raw.data(), raw.size());
    return out;
}

// ---------------------------------------------------------------------------
// Guest structures used by the service-level tests (x64 host layout matches
// the ARM64 guest layout for these fixed-layout structures).
// ---------------------------------------------------------------------------

struct GuestObjectAttributes {
    std::uint32_t Length = 0;
    std::uint32_t Pad0 = 0;
    std::uint64_t RootDirectory = 0;
    std::uint64_t ObjectName = 0;
    std::uint32_t Attributes = 0;
    std::uint32_t Pad1 = 0;
    std::uint64_t SecurityDescriptor = 0;
    std::uint64_t SecurityQualityOfService = 0;
};
static_assert(sizeof(GuestObjectAttributes) == abi::kObjectAttributesSize,
              "OBJECT_ATTRIBUTES layout");

struct GuestUnicodeString {
    std::uint16_t Length = 0;
    std::uint16_t MaximumLength = 0;
    std::uint32_t Pad = 0;
    std::uint64_t Buffer = 0;
};
static_assert(sizeof(GuestUnicodeString) == abi::kUnicodeStringSize, "UNICODE_STRING layout");

struct GuestName {
    std::u16string text;
    GuestUnicodeString us;
    GuestObjectAttributes oa;

    explicit GuestName(std::u16string_view value) : text(value) {
        us.Length = static_cast<std::uint16_t>(text.size() * 2);
        us.MaximumLength = us.Length;
        us.Buffer = text.empty() ? 0 : addr_of(text.data());
        oa.Length = abi::kObjectAttributesSize;
        oa.ObjectName = addr_of(&us);
    }

    std::uint64_t oa_address() const { return addr_of(&oa); }
};

std::uint32_t invoke(NtKernel& kernel, std::uint16_t service,
                     const std::array<std::uint64_t, 8>& args, std::uint64_t guest_sp = 0) {
    TrapFrame frame;
    for (std::size_t i = 0; i < args.size(); ++i) {
        frame.x[i] = args[i];
    }
    frame.sp = guest_sp;
    frame.x[30] = 0xAB000000u;
    frame.pc = 0x400000u;
    (void)kernel.dispatch(frame, encode_svc(service));
    return static_cast<std::uint32_t>(frame.x[0]);
}

struct ServiceEnv {
    NtKernel kernel;
    // NtKernel now owns the SectionServices instance and binds it around every
    // dispatch, so the helpers talk to the kernel's own instance directly.
    SectionServices& services;

    static NtKernelOptions kernel_options(const SectionServicesOptions& options) {
        NtKernelOptions kernel_options;
        kernel_options.section_services = options;
        return kernel_options;
    }
    explicit ServiceEnv(SectionServicesOptions options = {})
        : kernel(kernel_options(options)), services(kernel.section_services()) {
        const std::vector<ServiceExport> exports = {
            {"NtCreateSection", kSsnCreateSection},
            {"NtOpenSection", kSsnOpenSection},
            {"NtMapViewOfSection", kSsnMapView},
            {"NtUnmapViewOfSection", kSsnUnmapView},
            {"NtProtectVirtualMemory", kSsnProtectVirtualMemory},
        };
        const auto image = make_service_image(exports, "ntdll.dll");
        WD_CHECK(image.has_value());
        if (image) {
            (void)kernel.syscalls().bind_image(*image, "ntdll.dll");
        }
    }
};

std::uint32_t svc_create(ServiceEnv& env, std::uint64_t handle_pointer,
                         std::uint64_t maximum_size_pointer, std::uint32_t protection,
                         std::uint32_t attributes, std::uint64_t oa_pointer,
                         std::uint64_t file_handle) {
    const std::array<std::uint64_t, 8> args = {
        handle_pointer, abi::kSectionAllAccess, oa_pointer, maximum_size_pointer,
        protection,     attributes,          file_handle, 0};
    return invoke(env.kernel, kSsnCreateSection, args);
}

std::uint32_t svc_open(ServiceEnv& env, std::uint64_t handle_pointer,
                       std::uint64_t oa_pointer) {
    const std::array<std::uint64_t, 8> args = {handle_pointer, abi::kSectionAllAccess,
                                               oa_pointer, 0, 0, 0, 0, 0};
    return invoke(env.kernel, kSsnOpenSection, args);
}

// Maps a view with the two stack arguments supplied through a fresh binding at
// a local two-word stack. `offset` may be null to pass a null SectionOffset.
std::uint32_t svc_map(ServiceEnv& env, std::uint64_t handle, std::uint64_t& base,
                      std::uint64_t& view_size, std::uint64_t* offset,
                      std::uint32_t allocation_type, std::uint32_t protection,
                      std::uint32_t inherit = abi::kViewShare,
                      std::uint64_t zero_bits = 0, std::uint64_t commit_size = 0,
                      std::uint64_t process = kCurrentProcessHandle) {
    std::uint64_t stack[2] = {allocation_type, protection};
    const std::array<std::uint64_t, 8> args = {
        handle,
        process,
        addr_of(&base),
        zero_bits,
        commit_size,
        offset == nullptr ? std::uint64_t{0} : addr_of(offset),
        addr_of(&view_size),
        inherit};
    return invoke(env.kernel, kSsnMapView, args, addr_of(stack));
}

std::uint32_t svc_unmap(ServiceEnv& env, std::uint64_t base,
                        std::uint64_t process = kCurrentProcessHandle) {
    const std::array<std::uint64_t, 8> args = {process, base, 0, 0, 0, 0, 0, 0};
    return invoke(env.kernel, kSsnUnmapView, args);
}

// NtProtectVirtualMemory(CurrentProcess, &base, &size, new_protection,
// &old_protection): writes the rounded base/size and the old protection back
// through the guest pointers.
std::uint32_t svc_protect(ServiceEnv& env, std::uint64_t& base, std::uint64_t& size,
                          std::uint32_t new_protection, std::uint32_t* old_protection,
                          std::uint64_t process = kCurrentProcessHandle) {
    const std::array<std::uint64_t, 8> args = {
        process,
        addr_of(&base),
        addr_of(&size),
        new_protection,
        old_protection == nullptr ? std::uint64_t{0} : addr_of(old_protection),
        0,
        0,
        0};
    return invoke(env.kernel, kSsnProtectVirtualMemory, args);
}

// ===========================================================================
// SectionManager: section objects
// ===========================================================================

WD_TEST(section_pagefile_create_rounds_and_describes) {
    AddressSpace space;
    SectionManager manager(space);
    WD_CHECK_EQ(manager.view_count(), 0u);
    WD_CHECK_EQ(manager.section_count(), 0u);
    WD_CHECK_EQ(manager.handle_count(), 0u);

    std::uint64_t handle = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, 5000, 0, &handle),
                kStatusSuccess);
    WD_CHECK_EQ(handle, kSectionHandleBase);
    WD_CHECK(handle >= 0x10000000ull);

    SectionInfo info;
    WD_CHECK_EQ(manager.query_section(handle, info), kStatusSuccess);
    WD_CHECK_EQ(info.kind, SectionKind::Pagefile);
    WD_CHECK_EQ(info.page_protection, kPageReadWrite);
    WD_CHECK_EQ(info.allocation_attributes, 0u);
    WD_CHECK_EQ(info.maximum_size, 8192ull);
    WD_CHECK_EQ(info.file_size, 0ull);
    WD_CHECK_EQ(info.file_offset, 0ull);
    WD_CHECK(info.name.empty());
    WD_CHECK_EQ(info.handle_references, 1u);
    WD_CHECK_EQ(info.view_references, 0u);
    WD_CHECK_EQ(manager.section_count(), 1u);
    WD_CHECK_EQ(manager.handle_count(), 1u);

    // An exact page multiple is not rounded further; SEC_COMMIT is accepted.
    std::uint64_t second = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadOnly, kPage, abi::kSecCommit, &second),
                kStatusSuccess);
    WD_CHECK(second != 0 && second != handle);
    WD_CHECK(second >= kSectionHandleBase);
    SectionInfo second_info;
    WD_CHECK_EQ(manager.query_section(second, second_info), kStatusSuccess);
    WD_CHECK_EQ(second_info.kind, SectionKind::Pagefile);
    WD_CHECK_EQ(second_info.page_protection, kPageReadOnly);
    WD_CHECK_EQ(second_info.allocation_attributes, abi::kSecCommit);
    WD_CHECK_EQ(second_info.maximum_size, kPage);
    WD_CHECK_EQ(manager.section_count(), 2u);
    WD_CHECK_EQ(manager.handle_count(), 2u);

    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(handle), kStatusInvalidHandle);
    WD_CHECK_EQ(manager.close_handle(second), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
    WD_CHECK_EQ(manager.handle_count(), 0u);
}

WD_TEST(section_create_validates_arguments) {
    AddressSpace space;
    SectionManager manager(space);
    std::uint64_t handle = 0xABC;

    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, kPage, 0, nullptr),
                kStatusInvalidParameter);
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, kPage, 0, &handle),
                kStatusSuccess);
    WD_CHECK_EQ(handle, kSectionHandleBase);
    const std::uint64_t first = handle;
    WD_CHECK_EQ(manager.close_handle(first), kStatusSuccess);
    handle = 0xABC;

    const std::uint32_t invalid_protections[] = {
        0u, 3u, 0x100u, 0x200u, 0x400u, 0x41u, 0x81u, 0x10000u, 0x80000000u};
    for (std::uint32_t bad : invalid_protections) {
        WD_CHECK_EQ(manager.create_pagefile_section(bad, kPage, 0, &handle),
                    kStatusInvalidPageProtection);
    }
    WD_CHECK_EQ(handle, 0xABCull);

    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, 0, 0, &handle),
                kStatusInvalidParameter);
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite,
                                                std::numeric_limits<std::uint64_t>::max(), 0,
                                                &handle),
                kStatusInvalidParameter);
    WD_CHECK_EQ(manager.create_pagefile_section(
                    kPageReadWrite, std::numeric_limits<std::uint64_t>::max() - 100, 0, &handle),
                kStatusInvalidParameter);

    const std::uint32_t bad_attributes[] = {
        abi::kSecImage,
        abi::kSecFile,
        abi::kSecNoCache,
        abi::kSecProtectedImage,
        abi::kSecImage | abi::kSecNoCache,
        abi::kSecCommit | abi::kSecNoCache,
    };
    for (std::uint32_t attributes : bad_attributes) {
        WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, kPage, attributes, &handle),
                    kStatusInvalidParameter);
    }
    const std::uint32_t unsupported_attributes[] = {
        abi::kSecReserve, abi::kSecLargePages, abi::kSecWriteCombine, 0x2u, 0x100u};
    for (std::uint32_t attributes : unsupported_attributes) {
        WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, kPage, attributes, &handle),
                    kStatusNotSupported);
    }

    const std::u16string empty;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, kPage, 0, &handle,
                                                std::u16string_view(empty)),
                kStatusObjectNameInvalid);
    std::u16string embedded;
    embedded.push_back(u'a');
    embedded.push_back(u'\0');
    embedded.push_back(u'b');
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, kPage, 0, &handle, embedded),
                kStatusObjectNameInvalid);

    // None of the rejected calls allocated a handle or a section.
    WD_CHECK_EQ(handle, 0xABCull);
    WD_CHECK_EQ(manager.handle_count(), 0u);
    WD_CHECK_EQ(manager.section_count(), 0u);

    // A default-constructed name view is "unnamed" and succeeds.
    WD_CHECK_EQ(manager.create_pagefile_section(
                    kPageReadWrite, kPage, abi::kSecCommit, &handle),
                kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 1u);
    WD_CHECK_EQ(manager.handle_count(), 1u);
    SectionInfo info;
    WD_CHECK_EQ(manager.query_section(handle, info), kStatusSuccess);
    WD_CHECK_EQ(info.allocation_attributes, abi::kSecCommit);
    WD_CHECK_EQ(info.maximum_size, kPage);
    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
}

WD_TEST(section_no_change_rejects_protection_changes_but_allows_unmap) {
    AddressSpace space;
    SectionManager manager(space);
    const std::uint32_t attributes = abi::kSecCommit | abi::kSecNoChange;
    std::uint64_t handle = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, kPage, attributes, &handle),
                kStatusSuccess);
    SectionInfo info;
    WD_CHECK_EQ(manager.query_section(handle, info), kStatusSuccess);
    WD_CHECK_EQ(info.allocation_attributes, attributes);

    ViewInfo view;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadOnly), &view), kStatusSuccess);
    WD_CHECK_EQ(view.allocation_attributes, attributes);
    WD_CHECK_EQ(view.page_protection, kPageReadOnly);

    // Any different protection on a SEC_NO_CHANGE view fails with
    // STATUS_INVALID_PAGE_PROTECTION, even when the target protection is
    // compatible with the section maximum (the secured-VAD check runs before
    // the section compatibility rules). The caller's values are untouched.
    const std::uint32_t rejected[] = {
        kPageReadWrite, kPageWriteCopy, kPageExecuteRead, kPageExecute,
        kPageNoAccess, kPageExecuteReadWrite, kPageExecuteWriteCopy};
    for (std::uint32_t protection : rejected) {
        std::uint64_t base = view.base_address;
        std::uint64_t size = kPage;
        std::uint32_t old_protection = 0xDEADBEEFu;
        WD_CHECK_EQ(manager.protect_view(&base, &size, protection, &old_protection),
                    kStatusInvalidPageProtection);
        WD_CHECK_EQ(base, view.base_address);
        WD_CHECK_EQ(size, kPage);
        WD_CHECK_EQ(old_protection, 0xDEADBEEFu);
    }
    // A one-byte subrange is a protection change too.
    std::uint64_t sub_base = view.base_address + 0x20;
    std::uint64_t sub_size = 8;
    std::uint32_t old_protection = 0xDEADBEEFu;
    WD_CHECK_EQ(manager.protect_view(&sub_base, &sub_size, kPageReadWrite, &old_protection),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(old_protection, 0xDEADBEEFu);

    // Asking for the protection the view already has is a successful no-op:
    // the range is page-rounded and the current protection is reported.
    std::uint64_t same_base = view.base_address + 0x20;
    std::uint64_t same_size = 8;
    old_protection = 0xDEADBEEFu;
    WD_CHECK_EQ(manager.protect_view(&same_base, &same_size, kPageReadOnly, &old_protection),
                kStatusSuccess);
    WD_CHECK_EQ(same_base, view.base_address);
    WD_CHECK_EQ(same_size, kPage);
    WD_CHECK_EQ(old_protection, kPageReadOnly);
    ViewInfo after;
    WD_CHECK_EQ(manager.query_view(view.base_address + 0x40, after), kStatusSuccess);
    WD_CHECK_EQ(after.page_protection, kPageReadOnly);
    WD_CHECK_EQ(after.requested_protection, kPageReadOnly);
    MemoryInfo memory;
    WD_CHECK_EQ(space.query(view.base_address, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.protection, kPageReadOnly);

    // Access is still governed by the effective page protection.
    std::uint8_t byte = 0;
    WD_CHECK_EQ(manager.write_view(view.base_address, 0, &byte, 1), kStatusAccessViolation);
    WD_CHECK_EQ(manager.read_view(view.base_address, 0, &byte, 1), kStatusSuccess);

    // Every view of the section is locked, not only the first one.
    ViewInfo writable;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadWrite), &writable),
                kStatusSuccess);
    const std::uint8_t value = 0x5A;
    WD_CHECK_EQ(manager.write_view(writable.base_address, 0, &value, 1), kStatusSuccess);
    std::uint64_t second_base = writable.base_address;
    std::uint64_t second_size = kPage;
    old_protection = 0;
    WD_CHECK_EQ(manager.protect_view(&second_base, &second_size, kPageReadOnly, &old_protection),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(old_protection, 0u);
    second_base = writable.base_address;
    second_size = kPage;
    WD_CHECK_EQ(manager.protect_view(&second_base, &second_size, kPageReadWrite, &old_protection),
                kStatusSuccess);
    WD_CHECK_EQ(second_base, writable.base_address);
    WD_CHECK_EQ(second_size, kPage);
    WD_CHECK_EQ(old_protection, kPageReadWrite);

    // Unmapping a SEC_NO_CHANGE view is allowed. The section body survives
    // while another view or handle keeps it alive and goes away afterwards.
    WD_CHECK_EQ(manager.unmap_view(writable.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 1u);
    WD_CHECK_EQ(manager.unmap_view(view.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
    WD_CHECK_EQ(manager.view_count(), 0u);
    WD_CHECK_EQ(space.query(view.base_address, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.state, RegionState::Free);
}

WD_TEST(section_duplicate_handle_survives_source_close_and_keeps_views_alive) {
    AddressSpace space;
    SectionManager manager(space);
    std::uint64_t source = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, kPage,
                                                abi::kSecCommit | abi::kSecNoChange, &source),
                kStatusSuccess);
    std::uint64_t duplicate = 0xABC;
    WD_CHECK_EQ(manager.duplicate_handle(source, 4, nullptr), kStatusInvalidParameter);
    WD_CHECK_EQ(manager.duplicate_handle(0xDEADBEEF, 4, &duplicate), kStatusInvalidHandle);
    WD_CHECK_EQ(duplicate, 0xABCull);
    WD_CHECK_EQ(manager.duplicate_handle(source, 4, &duplicate), kStatusSuccess);
    WD_CHECK(duplicate != source && duplicate >= kSectionHandleBase);
    SectionInfo info;
    WD_CHECK_EQ(manager.query_section(source, info), kStatusSuccess);
    WD_CHECK_EQ(info.handle_references, 2u);
    WD_CHECK_EQ(manager.handle_count(), 2u);

    // DUPLICATE_CLOSE_SOURCE removes the old entry but not the new one.
    WD_CHECK_EQ(manager.close_handle(source), kStatusSuccess);
    WD_CHECK_EQ(manager.query_section(source, info), kStatusInvalidHandle);
    WD_CHECK_EQ(manager.query_section(duplicate, info), kStatusSuccess);
    WD_CHECK_EQ(info.handle_references, 1u);
    WD_CHECK_EQ(info.allocation_attributes, abi::kSecCommit | abi::kSecNoChange);

    // The duplicate refers to the same backing object and remains mappable.
    ViewInfo view;
    WD_CHECK_EQ(manager.map_view(request_for(duplicate, kPageReadWrite), &view),
                kStatusSuccess);
    const std::uint8_t byte = 0x5A;
    WD_CHECK_EQ(manager.write_view(view.base_address, 0, &byte, 1), kStatusSuccess);
    std::uint8_t read_back = 0;
    WD_CHECK_EQ(manager.read_view(view.base_address, 0, &read_back, 1), kStatusSuccess);
    WD_CHECK_EQ(read_back, byte);
    WD_CHECK_EQ(manager.close_handle(duplicate), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 1u);
    WD_CHECK_EQ(manager.handle_count(), 0u);
    WD_CHECK_EQ(manager.unmap_view(view.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
}

WD_TEST(section_names_are_case_insensitive) {
    AddressSpace space;
    SectionManager manager(space);
    const std::u16string canonical_name = u"\\basenamedobjects\\sharedmem";
    std::uint64_t first = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, 8192, 0, &first,
                                                u"\\BaseNamedObjects\\SharedMem"),
                kStatusSuccess);
    SectionInfo info;
    WD_CHECK_EQ(manager.query_section(first, info), kStatusSuccess);
    WD_CHECK_EQ(info.name, canonical_name);

    // Same name in any ASCII case collides.
    std::uint64_t duplicate = 0x77;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, 4096, 0, &duplicate,
                                                u"\\BaseNamedObjects\\SharedMem"),
                kStatusObjectNameCollision);
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, 4096, 0, &duplicate,
                                                u"\\BASENAMEDOBJECTS\\sharedMEM"),
                kStatusObjectNameCollision);
    WD_CHECK_EQ(duplicate, 0x77ull);
    WD_CHECK_EQ(manager.section_count(), 1u);
    WD_CHECK_EQ(manager.handle_count(), 1u);

    // Open with a differently cased name.
    std::uint64_t second = 0;
    WD_CHECK_EQ(manager.open_section(u"\\BASENAMEDOBJECTS\\SHAREDMEM", abi::kSectionQuery,
                                     &second),
                kStatusSuccess);
    WD_CHECK(second != 0 && second != first);
    WD_CHECK_EQ(manager.query_section(second, info), kStatusSuccess);
    WD_CHECK_EQ(info.handle_references, 2u);
    WD_CHECK_EQ(info.name, canonical_name);

    // Closing one handle leaves the name (and the other handle) alive.
    WD_CHECK_EQ(manager.close_handle(first), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(first), kStatusInvalidHandle);
    WD_CHECK_EQ(manager.query_section(first, info), kStatusInvalidHandle);
    std::uint64_t third = 0;
    WD_CHECK_EQ(manager.open_section(u"\\basenamedobjects\\sharedmem", abi::kSectionMapRead,
                                     &third),
                kStatusSuccess);
    WD_CHECK(third != 0 && third != first && third != second);
    WD_CHECK_EQ(manager.query_section(second, info), kStatusSuccess);
    WD_CHECK_EQ(info.handle_references, 2u);

    // Closing the last handle drops the name.
    WD_CHECK_EQ(manager.close_handle(second), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(third), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
    WD_CHECK_EQ(manager.handle_count(), 0u);
    std::uint64_t reopened = 0;
    WD_CHECK_EQ(manager.open_section(canonical_name, abi::kSectionAllAccess, &reopened),
                kStatusObjectNameNotFound);

    // The name can be reclaimed by a fresh section.
    std::uint64_t fresh = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadOnly, kPage, 0, &fresh,
                                                u"\\BaseNamedObjects\\SharedMem"),
                kStatusSuccess);
    WD_CHECK_EQ(manager.open_section(canonical_name, abi::kSectionQuery, &reopened),
                kStatusSuccess);
    WD_CHECK(reopened != 0 && reopened != fresh);
    WD_CHECK_EQ(manager.close_handle(reopened), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(fresh), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);

    // Open failures.
    WD_CHECK_EQ(manager.open_section(u"\\BaseNamedObjects\\Absent", abi::kSectionQuery,
                                     &reopened),
                kStatusObjectNameNotFound);
    WD_CHECK_EQ(manager.open_section(u"", abi::kSectionQuery, &reopened),
                kStatusObjectNameNotFound);
    WD_CHECK_EQ(manager.open_section(std::u16string_view(), abi::kSectionQuery, &reopened),
                kStatusObjectNameNotFound);
    std::u16string embedded;
    embedded.push_back(u'x');
    embedded.push_back(u'\0');
    embedded.push_back(u'y');
    WD_CHECK_EQ(manager.open_section(embedded, abi::kSectionQuery, &reopened),
                kStatusObjectNameInvalid);
    WD_CHECK_EQ(manager.open_section(canonical_name, abi::kSectionQuery, nullptr),
                kStatusInvalidParameter);
}

WD_TEST(section_pagefile_views_share_zero_filled_pages) {
    AddressSpace space;
    SectionManager manager(space);
    std::uint64_t handle = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, 8192, 0, &handle),
                kStatusSuccess);

    ViewInfo first;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadWrite), &first), kStatusSuccess);
    WD_CHECK_EQ(first.base_address, kMinAddress);
    WD_CHECK_EQ(first.size, 8192ull);
    WD_CHECK_EQ(first.committed_size, 8192ull);
    WD_CHECK_EQ(first.section_offset, 0ull);
    WD_CHECK_EQ(first.page_protection, kPageReadWrite);
    WD_CHECK_EQ(first.requested_protection, kPageReadWrite);
    WD_CHECK_EQ(first.allocation_type, abi::kMemCommit);
    WD_CHECK_EQ(first.inherit_disposition, abi::kViewShare);
    WD_CHECK_EQ(first.allocation_attributes, 0u);
    WD_CHECK_EQ(first.kind, SectionKind::Pagefile);
    WD_CHECK_EQ(first.section_handle, handle);
    WD_CHECK(first.section_name.empty());

    ViewInfo second;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadWrite), &second), kStatusSuccess);
    WD_CHECK(second.base_address != first.base_address);
    // The second view starts at the next 64 KiB-aligned gap, not directly after
    // the first view.
    WD_CHECK_EQ(second.base_address, 0x20000ull);
    WD_CHECK_EQ(manager.view_count(), 2u);
    SectionInfo section;
    WD_CHECK_EQ(manager.query_section(handle, section), kStatusSuccess);
    WD_CHECK_EQ(section.view_references, 2u);

    // Anonymous pages read as zero.
    std::uint8_t bytes[8] = {};
    std::memset(bytes, 0xAA, sizeof(bytes));
    WD_CHECK_EQ(manager.read_view(first.base_address + 3, 0, bytes, sizeof(bytes)),
                kStatusSuccess);
    for (std::uint8_t value : bytes) {
        WD_CHECK_EQ(value, 0u);
    }

    // A write through one view is visible through the other.
    const std::uint8_t pattern[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    WD_CHECK_EQ(manager.write_view(first.base_address, 0, pattern, sizeof(pattern)),
                kStatusSuccess);
    std::uint8_t out[8] = {};
    WD_CHECK_EQ(manager.read_view(second.base_address, 0, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, pattern, sizeof(pattern)));

    // Any address inside the view resolves; an unaligned address plus an offset
    // reads the same bytes.
    ViewInfo found;
    WD_CHECK_EQ(manager.query_view(second.base_address + 100, found), kStatusSuccess);
    WD_CHECK_EQ(found.base_address, second.base_address);
    std::uint8_t interior[4] = {};
    WD_CHECK_EQ(manager.read_view(second.base_address + 2, 1, interior, sizeof(interior)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(interior, pattern + 3, sizeof(interior)));

    // Closing the handle while views exist keeps the body (and its pages)
    // alive; the section disappears with the last view.
    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 1u);
    WD_CHECK_EQ(manager.handle_count(), 0u);
    ViewInfo removed;
    WD_CHECK_EQ(manager.unmap_view(first.base_address + 500, &removed), kStatusSuccess);
    WD_CHECK_EQ(removed.base_address, first.base_address);
    WD_CHECK_EQ(manager.view_count(), 1u);
    WD_CHECK_EQ(manager.section_count(), 1u);
    std::uint8_t after[8] = {};
    WD_CHECK_EQ(manager.read_view(second.base_address, 0, after, sizeof(after)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(after, pattern, sizeof(pattern)));
    WD_CHECK_EQ(manager.unmap_view(second.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.view_count(), 0u);
    WD_CHECK_EQ(manager.section_count(), 0u);

    // The address ranges were handed back to the address space.
    MemoryInfo memory;
    WD_CHECK_EQ(space.query(first.base_address, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.state, RegionState::Free);
    WD_CHECK_EQ(space.query(second.base_address, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.state, RegionState::Free);
    WD_CHECK_EQ(manager.unmap_view(first.base_address), kStatusNotMappedView);
}

// ===========================================================================
// SectionManager: protections and backing-store access
// ===========================================================================

WD_TEST(section_protection_matrix_matches_helper) {
    // Rows: section protection. Columns: view protection. Order below:
    // NOACCESS, READONLY, READWRITE, WRITECOPY, EXECUTE, EXECUTE_READ,
    // EXECUTE_READWRITE, EXECUTE_WRITECOPY.
    const std::uint32_t all[] = {
        abi::kPageNoAccess,    abi::kPageReadOnly,     abi::kPageReadWrite,
        abi::kPageWriteCopy,   abi::kPageExecute,      abi::kPageExecuteRead,
        abi::kPageExecuteReadWrite, abi::kPageExecuteWriteCopy};
    const bool expected[8][8] = {
        // NA RO RW WC E  ER ERW EWC
        {true, false, false, false, false, false, false, false},  // NOACCESS
        {true, true, false, true, false, false, false, false},    // READONLY
        {true, true, true, true, false, false, false, false},     // READWRITE
        {true, true, false, true, false, false, false, false},    // WRITECOPY
        {true, false, false, false, true, false, false, false},   // EXECUTE
        {true, true, false, true, true, true, false, true},       // EXECUTE_READ
        {true, true, true, true, true, true, true, true},         // EXECUTE_READWRITE
        {true, true, false, true, true, true, false, true},       // EXECUTE_WRITECOPY
    };

    for (std::size_t s = 0; s < 8; ++s) {
        for (std::size_t v = 0; v < 8; ++v) {
            WD_CHECK_EQ(SectionManager::view_protection_allowed(all[s], all[v]),
                        expected[s][v]);
            AddressSpace space;
            SectionManager manager(space);
            std::uint64_t handle = 0;
            WD_CHECK_EQ(manager.create_pagefile_section(all[s], kPage, 0, &handle),
                        kStatusSuccess);
            if (handle == 0) {
                continue;
            }
            ViewInfo info;
            const std::uint32_t status =
                manager.map_view(request_for(handle, all[v]), &info);
            if (expected[s][v]) {
                WD_CHECK_EQ(status, kStatusSuccess);
                WD_CHECK_EQ(info.page_protection, all[v]);
                WD_CHECK_EQ(info.requested_protection, all[v]);
                WD_CHECK_EQ(info.size, kPage);
                WD_CHECK_EQ(manager.view_count(), 1u);
                WD_CHECK_EQ(manager.unmap_view(info.base_address), kStatusSuccess);
                WD_CHECK_EQ(manager.view_count(), 0u);
            } else {
                WD_CHECK_EQ(status, kStatusSectionProtection);
                WD_CHECK_EQ(manager.view_count(), 0u);
            }
            WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);
            WD_CHECK_EQ(manager.section_count(), 0u);
        }
    }
}

WD_TEST(section_views_enforce_read_write_protections) {
    AddressSpace space;
    SectionManager manager(space);
    std::uint64_t handle = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageExecuteReadWrite, 8192, 0, &handle),
                kStatusSuccess);

    ViewInfo ro;
    ViewInfo wc;
    ViewInfo rw;
    ViewInfo execute;
    ViewInfo execute_read;
    ViewInfo execute_read_write;
    ViewInfo execute_write_copy;
    ViewInfo no_access;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadOnly), &ro), kStatusSuccess);
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageWriteCopy), &wc), kStatusSuccess);
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadWrite), &rw), kStatusSuccess);
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageExecute), &execute), kStatusSuccess);
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageExecuteRead), &execute_read),
                kStatusSuccess);
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageExecuteReadWrite),
                                 &execute_read_write),
                kStatusSuccess);
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageExecuteWriteCopy),
                                 &execute_write_copy),
                kStatusSuccess);
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageNoAccess), &no_access),
                kStatusSuccess);
    WD_CHECK_EQ(manager.view_count(), 8u);

    const std::uint8_t p[8] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17};
    const std::uint8_t q[8] = {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27};
    const std::uint8_t z[8] = {0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE};
    WD_CHECK_EQ(manager.write_view(rw.base_address, 0, p, sizeof(p)), kStatusSuccess);
    WD_CHECK_EQ(manager.write_view(rw.base_address, 8, q, sizeof(q)), kStatusSuccess);

    // Readable views see the shared bytes.
    std::uint8_t out[8] = {};
    WD_CHECK_EQ(manager.read_view(ro.base_address, 8, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, q, sizeof(q)));
    WD_CHECK_EQ(manager.read_view(wc.base_address, 8, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, q, sizeof(q)));
    WD_CHECK_EQ(manager.read_view(execute_read.base_address, 8, out, sizeof(out)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(out, q, sizeof(q)));
    WD_CHECK_EQ(manager.read_view(execute_write_copy.base_address, 8, out, sizeof(out)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(out, q, sizeof(q)));

    // EXECUTE-only and NOACCESS views are not readable.
    WD_CHECK_EQ(manager.read_view(execute.base_address, 0, out, sizeof(out)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.read_view(no_access.base_address, 0, out, sizeof(out)),
                kStatusAccessViolation);

    // Denied writes change nothing.
    WD_CHECK_EQ(manager.write_view(ro.base_address, 0, z, sizeof(z)), kStatusAccessViolation);
    WD_CHECK_EQ(manager.write_view(execute.base_address, 0, z, sizeof(z)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.write_view(execute_read.base_address, 0, z, sizeof(z)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.write_view(no_access.base_address, 0, z, sizeof(z)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.read_view(rw.base_address, 0, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, p, sizeof(p)));

    // EXECUTE_READWRITE writes the shared pages directly.
    WD_CHECK_EQ(manager.write_view(execute_read_write.base_address, 8, z, sizeof(z)),
                kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(ro.base_address, 8, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, z, sizeof(z)));
    WD_CHECK_EQ(manager.read_view(rw.base_address, 8, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, z, sizeof(z)));

    // Unaligned view addresses address the same bytes as base + offset.
    std::uint8_t interior[5] = {};
    WD_CHECK_EQ(manager.read_view(rw.base_address + 3, 0, interior, sizeof(interior)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(interior, p + 3, sizeof(interior)));
    const std::uint8_t patch[2] = {0xA1, 0xA2};
    WD_CHECK_EQ(manager.write_view(rw.base_address + 5, 0, patch, sizeof(patch)),
                kStatusSuccess);
    std::uint8_t check[4] = {};
    WD_CHECK_EQ(manager.read_view(ro.base_address, 4, check, sizeof(check)), kStatusSuccess);
    WD_CHECK_EQ(check[0], p[4]);
    WD_CHECK_EQ(check[1], 0xA1u);
    WD_CHECK_EQ(check[2], 0xA2u);
    WD_CHECK_EQ(check[3], p[7]);

    // A null buffer with a non-zero size is an invalid parameter; a zero-length
    // access is still subject to the view's protection.
    WD_CHECK_EQ(manager.read_view(rw.base_address, 0, nullptr, 4), kStatusInvalidParameter);
    WD_CHECK_EQ(manager.write_view(rw.base_address, 0, nullptr, 4), kStatusInvalidParameter);
    WD_CHECK_EQ(manager.read_view(no_access.base_address, 0, nullptr, 4),
                kStatusInvalidParameter);
    WD_CHECK_EQ(manager.read_view(rw.base_address, 0, nullptr, 0), kStatusSuccess);
    WD_CHECK_EQ(manager.write_view(rw.base_address, 0, nullptr, 0), kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(no_access.base_address, 0, nullptr, 0),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.write_view(no_access.base_address, 0, nullptr, 0),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.write_view(execute.base_address, 0, nullptr, 0),
                kStatusAccessViolation);
}

WD_TEST(section_writecopy_views_get_private_pages) {
    AddressSpace space;
    SectionManager manager(space);
    std::uint64_t handle = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageExecuteReadWrite, 8192, 0, &handle),
                kStatusSuccess);
    ViewInfo rw;
    ViewInfo wc1;
    ViewInfo wc2;
    ViewInfo ewc;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadWrite), &rw), kStatusSuccess);
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageWriteCopy), &wc1), kStatusSuccess);
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageWriteCopy), &wc2), kStatusSuccess);
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageExecuteWriteCopy), &ewc),
                kStatusSuccess);

    const std::uint8_t a[16] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                                0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10};
    const std::uint8_t b[16] = {0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
                                0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40};
    WD_CHECK_EQ(manager.write_view(rw.base_address, 0, a, sizeof(a)), kStatusSuccess);
    WD_CHECK_EQ(manager.write_view(rw.base_address, 4096, b, sizeof(b)), kStatusSuccess);

    // Before any write a WRITECOPY view reads the shared pages.
    std::uint8_t out[16] = {};
    WD_CHECK_EQ(manager.read_view(wc1.base_address, 0, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, a, sizeof(a)));

    // First write through wc1 copies page 0 into its private page.
    const std::uint8_t c[8] = {0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7};
    WD_CHECK_EQ(manager.write_view(wc1.base_address, 0, c, sizeof(c)), kStatusSuccess);
    std::uint8_t expected[16] = {};
    std::memcpy(expected, c, 8);
    std::memcpy(expected + 8, a + 8, 8);
    WD_CHECK_EQ(manager.read_view(wc1.base_address, 0, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, expected, sizeof(expected)));
    WD_CHECK_EQ(manager.read_view(wc2.base_address, 0, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, a, sizeof(a)));
    WD_CHECK_EQ(manager.read_view(rw.base_address, 0, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, a, sizeof(a)));
    WD_CHECK_EQ(manager.read_view(ewc.base_address, 0, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, a, sizeof(a)));

    // A later direct write to the shared page is not seen by wc1's private page,
    // but is seen by views that never wrote page 0.
    const std::uint8_t d[8] = {0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7};
    WD_CHECK_EQ(manager.write_view(rw.base_address, 8, d, sizeof(d)), kStatusSuccess);
    std::uint8_t shared_after[16] = {};
    std::memcpy(shared_after, a, 8);
    std::memcpy(shared_after + 8, d, 8);
    WD_CHECK_EQ(manager.read_view(rw.base_address, 0, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, shared_after, sizeof(shared_after)));
    WD_CHECK_EQ(manager.read_view(wc2.base_address, 0, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, shared_after, sizeof(shared_after)));
    WD_CHECK_EQ(manager.read_view(ewc.base_address, 0, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, shared_after, sizeof(shared_after)));
    std::uint8_t wc1_expected[16] = {};
    std::memcpy(wc1_expected, c, 8);
    std::memcpy(wc1_expected + 8, a + 8, 8);
    WD_CHECK_EQ(manager.read_view(wc1.base_address, 0, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, wc1_expected, sizeof(wc1_expected)));

    // wc2 writes its own copy: a snapshot of the shared page at its first write
    // (a[0..8) followed by d), not a reference to the shared page.
    const std::uint8_t e[8] = {0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7};
    WD_CHECK_EQ(manager.write_view(wc2.base_address, 0, e, sizeof(e)), kStatusSuccess);
    std::uint8_t wc2_expected[16] = {};
    std::memcpy(wc2_expected, e, 8);
    std::memcpy(wc2_expected + 8, d, 8);
    WD_CHECK_EQ(manager.read_view(wc2.base_address, 0, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, wc2_expected, sizeof(wc2_expected)));
    WD_CHECK_EQ(manager.read_view(wc1.base_address, 0, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, wc1_expected, sizeof(wc1_expected)));
    WD_CHECK_EQ(manager.read_view(rw.base_address, 0, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, shared_after, sizeof(shared_after)));

    // A write crossing a page boundary copies both pages into private storage.
    const std::uint8_t f[4] = {0xF0, 0xF1, 0xF2, 0xF3};
    WD_CHECK_EQ(manager.write_view(wc1.base_address, 4094, f, sizeof(f)), kStatusSuccess);
    std::uint8_t cross[8] = {};
    WD_CHECK_EQ(manager.read_view(wc1.base_address, 4094, cross, sizeof(cross)),
                kStatusSuccess);
    const std::uint8_t cross_expected[8] = {0xF0, 0xF1, 0xF2, 0xF3, b[2], b[3], b[4], b[5]};
    WD_CHECK(bytes_equal(cross, cross_expected, sizeof(cross_expected)));
    WD_CHECK_EQ(manager.read_view(wc1.base_address, 4096, cross, sizeof(cross)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(cross, cross_expected + 2, 6));
    WD_CHECK_EQ(manager.read_view(rw.base_address, 4096, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, b, sizeof(b)));
    WD_CHECK_EQ(manager.read_view(wc2.base_address, 4096, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, b, sizeof(b)));

    // EXECUTE_WRITECOPY is copy-on-write with execute permission.
    const std::uint8_t g[4] = {0x90, 0x91, 0x92, 0x93};
    WD_CHECK_EQ(manager.write_view(ewc.base_address, 0, g, sizeof(g)), kStatusSuccess);
    std::uint8_t g_out[4] = {};
    WD_CHECK_EQ(manager.read_view(ewc.base_address, 0, g_out, sizeof(g_out)), kStatusSuccess);
    WD_CHECK(bytes_equal(g_out, g, sizeof(g)));
    WD_CHECK_EQ(manager.read_view(rw.base_address, 0, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, shared_after, sizeof(shared_after)));

    // The shared pages are untouched: after all private views are gone, a fresh
    // read-only view sees the shared data.
    WD_CHECK_EQ(manager.unmap_view(wc1.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(wc2.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(ewc.base_address), kStatusSuccess);
    ViewInfo ro;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadOnly), &ro), kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(ro.base_address, 0, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, shared_after, sizeof(shared_after)));
    WD_CHECK_EQ(manager.read_view(ro.base_address, 4096, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, b, sizeof(b)));
}

WD_TEST(section_view_offsets_sizes_and_alignment) {
    AddressSpace space;
    SectionManager manager(space);
    std::uint64_t handle = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, 12288, 0, &handle),
                kStatusSuccess);

    ViewInfo full;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadWrite), &full), kStatusSuccess);
    WD_CHECK_EQ(full.base_address, kMinAddress);
    WD_CHECK_EQ(full.size, 12288ull);
    const std::uint8_t m0 = 0x11;
    const std::uint8_t m1 = 0x22;
    const std::uint8_t m2 = 0x33;
    WD_CHECK_EQ(manager.write_view(full.base_address, 0, &m0, 1), kStatusSuccess);
    WD_CHECK_EQ(manager.write_view(full.base_address, 4096, &m1, 1), kStatusSuccess);
    WD_CHECK_EQ(manager.write_view(full.base_address, 8192, &m2, 1), kStatusSuccess);

    // Offset 1 page, view size 1 page.
    ViewInfo one;
    MapViewRequest request = request_for(handle, kPageReadWrite);
    request.section_offset = 4096;
    request.view_size = 4096;
    WD_CHECK_EQ(manager.map_view(request, &one), kStatusSuccess);
    WD_CHECK_EQ(one.section_offset, 4096ull);
    WD_CHECK_EQ(one.size, 4096ull);
    WD_CHECK_EQ(one.committed_size, 4096ull);
    WD_CHECK(one.base_address % kGran == 0);
    WD_CHECK(one.base_address != full.base_address);
    std::uint8_t value = 0;
    WD_CHECK_EQ(manager.read_view(one.base_address, 0, &value, 1), kStatusSuccess);
    WD_CHECK_EQ(value, m1);
    WD_CHECK_EQ(manager.read_view(one.base_address, 4095, &value, 1), kStatusSuccess);
    WD_CHECK_EQ(value, 0u);
    const std::uint8_t n1 = 0x99;
    WD_CHECK_EQ(manager.write_view(one.base_address, 0, &n1, 1), kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(full.base_address, 4096, &value, 1), kStatusSuccess);
    WD_CHECK_EQ(value, n1);
    WD_CHECK_EQ(manager.read_view(full.base_address, 0, &value, 1), kStatusSuccess);
    WD_CHECK_EQ(value, m0);

    // Offset 2 pages with view_size 0: to the end of the section.
    ViewInfo tail;
    request = request_for(handle, kPageReadWrite);
    request.section_offset = 8192;
    WD_CHECK_EQ(manager.map_view(request, &tail), kStatusSuccess);
    WD_CHECK_EQ(tail.size, 4096ull);
    WD_CHECK_EQ(tail.section_offset, 8192ull);
    WD_CHECK_EQ(manager.read_view(tail.base_address, 0, &value, 1), kStatusSuccess);
    WD_CHECK_EQ(value, m2);
    const std::uint8_t n2 = 0x44;
    WD_CHECK_EQ(manager.write_view(tail.base_address, 0, &n2, 1), kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(full.base_address, 8192, &value, 1), kStatusSuccess);
    WD_CHECK_EQ(value, n2);

    // A view size smaller than a page rounds up to a page.
    ViewInfo small;
    request = request_for(handle, kPageReadWrite);
    request.view_size = 1;
    WD_CHECK_EQ(manager.map_view(request, &small), kStatusSuccess);
    WD_CHECK_EQ(small.size, 4096ull);
    WD_CHECK_EQ(manager.read_view(small.base_address, 4095, &value, 1), kStatusSuccess);
    WD_CHECK_EQ(value, 0u);
    WD_CHECK_EQ(manager.read_view(small.base_address, 4096, &value, 1),
                kStatusInvalidViewSize);
    const std::uint8_t n3 = 0x77;
    WD_CHECK_EQ(manager.write_view(small.base_address, 4095, &n3, 1), kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(full.base_address, 4095, &value, 1), kStatusSuccess);
    WD_CHECK_EQ(value, n3);

    // A full-size request (already page aligned) succeeds.
    ViewInfo exact;
    request = request_for(handle, kPageReadWrite);
    request.view_size = 12288;
    WD_CHECK_EQ(manager.map_view(request, &exact), kStatusSuccess);
    WD_CHECK_EQ(exact.size, 12288ull);
    WD_CHECK_EQ(manager.unmap_view(exact.base_address), kStatusSuccess);

    // Misaligned or out-of-range offsets and sizes.
    request = request_for(handle, kPageReadWrite);
    request.section_offset = 100;
    WD_CHECK_EQ(manager.map_view(request), kStatusMappedAlignment);
    request.section_offset = 2048;
    WD_CHECK_EQ(manager.map_view(request), kStatusMappedAlignment);
    request.section_offset = 12288;
    WD_CHECK_EQ(manager.map_view(request), kStatusInvalidViewSize);
    request.section_offset = 16384;
    WD_CHECK_EQ(manager.map_view(request), kStatusInvalidViewSize);
    request = request_for(handle, kPageReadWrite);
    request.view_size = 12289;
    WD_CHECK_EQ(manager.map_view(request), kStatusInvalidViewSize);
    request = request_for(handle, kPageReadWrite);
    request.section_offset = 8192;
    request.view_size = 4097;
    WD_CHECK_EQ(manager.map_view(request), kStatusInvalidViewSize);
    request.section_offset = 4096;
    request.view_size = 8193;
    WD_CHECK_EQ(manager.map_view(request), kStatusInvalidViewSize);

    // Explicit base addresses.
    request = request_for(handle, kPageReadWrite);
    request.base_address = 0x200000;
    ViewInfo fixed_view;
    WD_CHECK_EQ(manager.map_view(request, &fixed_view), kStatusSuccess);
    WD_CHECK_EQ(fixed_view.base_address, 0x200000ull);
    WD_CHECK_EQ(fixed_view.size, 12288ull);
    request = request_for(handle, kPageReadWrite);
    request.base_address = 0x200000;
    WD_CHECK_EQ(manager.map_view(request), kStatusConflictingAddresses);
    // A base that is not aligned to the allocation granularity fails before any
    // range check runs.
    request.base_address = 0x201000;
    WD_CHECK_EQ(manager.map_view(request), kStatusMappedAlignment);
    request.base_address = 0x210000;
    ViewInfo after;
    WD_CHECK_EQ(manager.map_view(request, &after), kStatusSuccess);
    WD_CHECK_EQ(after.base_address, 0x210000ull);
    request.base_address = 0x200400;
    WD_CHECK_EQ(manager.map_view(request), kStatusMappedAlignment);
    request.base_address = kLimitAddress;
    WD_CHECK_EQ(manager.map_view(request), kStatusInvalidParameter);

    WD_CHECK_EQ(manager.unmap_view(full.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(one.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(tail.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(small.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(fixed_view.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(after.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.view_count(), 0u);
    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
}

WD_TEST(section_map_validates_allocation_arguments) {
    AddressSpace space;
    SectionManager manager(space);
    std::uint64_t page_handle = 0;
    std::uint64_t file_handle = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, 8192, 0, &page_handle),
                kStatusSuccess);
    const std::vector<std::uint8_t> bytes(4096, 0x5A);
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 0, kPageReadOnly, 0, &file_handle),
                kStatusSuccess);

    WD_CHECK_EQ(manager.map_view(request_for(0x9999, kPageReadWrite)), kStatusInvalidHandle);
    WD_CHECK_EQ(manager.map_view(request_for(0, kPageReadWrite)), kStatusInvalidHandle);

    const std::uint32_t invalid_protections[] = {0u,   3u,    0x100u,   0x200u,
                                                 0x400u, 0x41u, 0x10000u, 0xFFFFFFFFu};
    for (std::uint32_t bad : invalid_protections) {
        WD_CHECK_EQ(manager.map_view(request_for(page_handle, bad)),
                    kStatusInvalidPageProtection);
    }

    const std::uint32_t bad_inherit[] = {0u, 3u, 99u, 0xFFFFFFFFu};
    for (std::uint32_t inherit : bad_inherit) {
        MapViewRequest request = request_for(page_handle, kPageReadWrite);
        request.inherit_disposition = inherit;
        WD_CHECK_EQ(manager.map_view(request), kStatusInvalidParameter);
    }

    // AllocationType handling.
    const std::uint32_t bad_allocation[] = {abi::kMemTopDown, 0x40000000u,
                                            abi::kMemCommit | 0x40000000u};
    for (std::uint32_t allocation : bad_allocation) {
        MapViewRequest request = request_for(page_handle, kPageReadWrite);
        request.allocation_type = allocation;
        WD_CHECK_EQ(manager.map_view(request), kStatusInvalidParameter);
    }
    const std::uint32_t reserve_allocation[] = {
        abi::kMemReserve, abi::kMemReserve | abi::kMemCommit,
        abi::kMemReserve | abi::kMemCommit | abi::kMemTopDown,
        abi::kMemReserve | abi::kMemDifferentImageBaseOk};
    for (std::uint32_t allocation : reserve_allocation) {
        MapViewRequest request = request_for(page_handle, kPageReadWrite);
        request.allocation_type = allocation;
        WD_CHECK_EQ(manager.map_view(request), kStatusNotSupported);
    }
    const std::uint32_t good_allocation[] = {0u,
                                             abi::kMemCommit | abi::kMemTopDown,
                                             abi::kMemCommit | abi::kMemDifferentImageBaseOk,
                                             abi::kMemCommit | abi::kMemTopDown |
                                                 abi::kMemDifferentImageBaseOk};
    for (std::uint32_t allocation : good_allocation) {
        MapViewRequest request = request_for(page_handle, kPageReadWrite);
        request.allocation_type = allocation;
        ViewInfo info;
        WD_CHECK_EQ(manager.map_view(request, &info), kStatusSuccess);
        WD_CHECK_EQ(info.allocation_type, allocation);
        WD_CHECK_EQ(manager.unmap_view(info.base_address), kStatusSuccess);
    }

    // ZeroBits.
    MapViewRequest request = request_for(page_handle, kPageReadWrite);
    request.zero_bits = 21;
    WD_CHECK_EQ(manager.map_view(request), kStatusInvalidParameter);
    request.zero_bits = 0xFFFFFFFFu;
    WD_CHECK_EQ(manager.map_view(request), kStatusInvalidParameter);
    request.zero_bits = 20;
    ViewInfo zero_bits_view;
    WD_CHECK_EQ(manager.map_view(request, &zero_bits_view), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(zero_bits_view.base_address), kStatusSuccess);
    request.base_address = 0x300000;
    request.zero_bits = 21;  // ignored when an explicit base address is given
    WD_CHECK_EQ(manager.map_view(request, &zero_bits_view), kStatusSuccess);
    WD_CHECK_EQ(zero_bits_view.base_address, 0x300000ull);
    WD_CHECK_EQ(manager.unmap_view(zero_bits_view.base_address), kStatusSuccess);

    // CommitSize on pagefile views: rounded up to the page and limited by the
    // view size.
    request = request_for(page_handle, kPageReadWrite);
    request.commit_size = 8193;
    WD_CHECK_EQ(manager.map_view(request), kStatusInvalidParameter);
    request.commit_size = 4097;
    WD_CHECK_EQ(manager.map_view(request, &zero_bits_view), kStatusSuccess);
    WD_CHECK_EQ(zero_bits_view.committed_size, 8192ull);
    WD_CHECK_EQ(zero_bits_view.size, 8192ull);
    WD_CHECK_EQ(manager.unmap_view(zero_bits_view.base_address), kStatusSuccess);
    request.commit_size = 1;
    WD_CHECK_EQ(manager.map_view(request, &zero_bits_view), kStatusSuccess);
    WD_CHECK_EQ(zero_bits_view.committed_size, 4096ull);
    WD_CHECK_EQ(manager.unmap_view(zero_bits_view.base_address), kStatusSuccess);
    request.commit_size = 8192;
    WD_CHECK_EQ(manager.map_view(request, &zero_bits_view), kStatusSuccess);
    WD_CHECK_EQ(zero_bits_view.committed_size, 8192ull);
    WD_CHECK_EQ(manager.unmap_view(zero_bits_view.base_address), kStatusSuccess);

    // CommitSize is ignored on file views.
    request = request_for(file_handle, kPageReadOnly);
    request.commit_size = 8192;
    WD_CHECK_EQ(manager.map_view(request, &zero_bits_view), kStatusSuccess);
    WD_CHECK_EQ(zero_bits_view.size, 4096ull);
    WD_CHECK_EQ(zero_bits_view.committed_size, 4096ull);
    WD_CHECK_EQ(manager.unmap_view(zero_bits_view.base_address), kStatusSuccess);
    request.commit_size = 4097;
    WD_CHECK_EQ(manager.map_view(request, &zero_bits_view), kStatusSuccess);
    WD_CHECK_EQ(zero_bits_view.committed_size, 4096ull);
    WD_CHECK_EQ(manager.unmap_view(zero_bits_view.base_address), kStatusSuccess);

    // No gap in the address space is large enough.
    std::uint64_t huge_handle = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, kLimitAddress, 0,
                                                &huge_handle),
                kStatusSuccess);
    WD_CHECK_EQ(manager.map_view(request_for(huge_handle, kPageReadWrite)),
                kStatusNoMemory);
    WD_CHECK_EQ(manager.close_handle(huge_handle), kStatusSuccess);
    WD_CHECK_EQ(manager.view_count(), 0u);

    WD_CHECK_EQ(manager.close_handle(page_handle), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(file_handle), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
}

WD_TEST(section_pagefile_commit_size_limits_access) {
    AddressSpace space;
    SectionManager manager(space);
    std::uint64_t handle = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, 12288, 0, &handle),
                kStatusSuccess);

    // CommitSize 1 -> one committed page out of a three-page view.
    MapViewRequest request = request_for(handle, kPageReadWrite);
    request.commit_size = 1;
    ViewInfo partial;
    WD_CHECK_EQ(manager.map_view(request, &partial), kStatusSuccess);
    WD_CHECK_EQ(partial.size, 12288ull);
    WD_CHECK_EQ(partial.committed_size, 4096ull);
    std::uint8_t buffer[8] = {};
    WD_CHECK_EQ(manager.read_view(partial.base_address, 0, buffer, sizeof(buffer)),
                kStatusSuccess);
    WD_CHECK_EQ(manager.write_view(partial.base_address, 0, buffer, sizeof(buffer)),
                kStatusSuccess);
    WD_CHECK_EQ(manager.write_view(partial.base_address, 4088, buffer, sizeof(buffer)),
                kStatusSuccess);
    WD_CHECK_EQ(manager.write_view(partial.base_address, 4096, buffer, sizeof(buffer)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.read_view(partial.base_address, 4096, buffer, sizeof(buffer)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.read_view(partial.base_address, 4095, buffer, 2),
                kStatusAccessViolation);
    const std::uint8_t crossing[2] = {0xAA, 0xBB};
    WD_CHECK_EQ(manager.write_view(partial.base_address, 4095, crossing, 2),
                kStatusAccessViolation);
    // The failed crossing write did not touch the committed byte.
    std::uint8_t one = 0x55;
    WD_CHECK_EQ(manager.read_view(partial.base_address, 4095, &one, 1), kStatusSuccess);
    WD_CHECK_EQ(one, 0u);
    // A full committed-prefix write works.
    const std::vector<std::uint8_t> page = make_pattern(4096, 0x40);
    WD_CHECK_EQ(manager.write_view(partial.base_address, 0, page.data(), page.size()),
                kStatusSuccess);
    std::uint8_t read_back[16] = {};
    WD_CHECK_EQ(manager.read_view(partial.base_address, 4080, read_back, sizeof(read_back)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(read_back, page.data() + 4080, sizeof(read_back)));
    WD_CHECK_EQ(manager.unmap_view(partial.base_address), kStatusSuccess);

    // CommitSize rounded up: 5000 -> 8192.
    request = request_for(handle, kPageReadWrite);
    request.commit_size = 5000;
    ViewInfo rounded;
    WD_CHECK_EQ(manager.map_view(request, &rounded), kStatusSuccess);
    WD_CHECK_EQ(rounded.committed_size, 8192ull);
    WD_CHECK_EQ(manager.read_view(rounded.base_address, 8191, &one, 1), kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(rounded.base_address, 8192, &one, 1),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.write_view(rounded.base_address, 8191, &one, 1), kStatusSuccess);
    WD_CHECK_EQ(manager.write_view(rounded.base_address, 8192, &one, 1),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.unmap_view(rounded.base_address), kStatusSuccess);

    // CommitSize 0 commits the whole view.
    ViewInfo whole;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadWrite), &whole),
                kStatusSuccess);
    WD_CHECK_EQ(whole.committed_size, 12288ull);
    WD_CHECK_EQ(manager.read_view(whole.base_address, 12287, &one, 1), kStatusSuccess);
    WD_CHECK_EQ(manager.write_view(whole.base_address, 12287, &one, 1), kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(whole.base_address, 12288, &one, 1),
                kStatusInvalidViewSize);
    WD_CHECK_EQ(manager.unmap_view(whole.base_address), kStatusSuccess);

    // CommitSize == view size is accepted.
    request = request_for(handle, kPageReadWrite);
    request.commit_size = 12288;
    ViewInfo full;
    WD_CHECK_EQ(manager.map_view(request, &full), kStatusSuccess);
    WD_CHECK_EQ(full.committed_size, 12288ull);
    WD_CHECK_EQ(manager.unmap_view(full.base_address), kStatusSuccess);

    // CommitSize is relative to the view, not the section.
    request = request_for(handle, kPageReadWrite);
    request.section_offset = 4096;
    request.commit_size = 4096;
    ViewInfo offset_view;
    WD_CHECK_EQ(manager.map_view(request, &offset_view), kStatusSuccess);
    WD_CHECK_EQ(offset_view.size, 8192ull);
    WD_CHECK_EQ(offset_view.committed_size, 4096ull);
    WD_CHECK_EQ(manager.read_view(offset_view.base_address, 4095, &one, 1), kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(offset_view.base_address, 4096, &one, 1),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.unmap_view(offset_view.base_address), kStatusSuccess);

    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
}

// ===========================================================================
// SectionManager: image and file sections
// ===========================================================================

WD_TEST(section_image_sections_follow_image_rules) {
    AddressSpace space;
    SectionManager manager(space);
    std::vector<std::uint8_t> image_bytes(5000);
    for (std::size_t i = 0; i < image_bytes.size(); ++i) {
        image_bytes[i] = static_cast<std::uint8_t>((i * 13u + 1u) & 0xFFu);
    }
    image_bytes[0] = 'M';
    image_bytes[1] = 'Z';

    std::uint64_t image = 0;
    WD_CHECK_EQ(manager.create_file_section(image_bytes, 0, 0, kPageExecuteRead,
                                            abi::kSecImage, &image),
                kStatusSuccess);
    SectionInfo info;
    WD_CHECK_EQ(manager.query_section(image, info), kStatusSuccess);
    WD_CHECK_EQ(info.kind, SectionKind::Image);
    WD_CHECK_EQ(info.page_protection, kPageExecuteRead);
    WD_CHECK_EQ(info.allocation_attributes, abi::kSecImage);
    WD_CHECK_EQ(info.maximum_size, 8192ull);
    WD_CHECK_EQ(info.file_size, 5000ull);
    WD_CHECK_EQ(info.file_offset, 0ull);

    // Creation rejects non-executable protections for SEC_IMAGE.
    const std::uint32_t non_exec[] = {kPageNoAccess, kPageReadOnly, kPageReadWrite,
                                      kPageWriteCopy};
    for (std::uint32_t protection : non_exec) {
        WD_CHECK_EQ(manager.create_file_section(image_bytes, 0, 0, protection, abi::kSecImage,
                                                &image),
                    kStatusInvalidPageProtection);
    }
    // SEC_IMAGE_NO_EXECUTE requires PAGE_READONLY.
    WD_CHECK_EQ(manager.create_file_section(image_bytes, 0, 0, kPageExecuteRead,
                                            abi::kSecImage | abi::kSecNoCache, &image),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(manager.create_file_section(image_bytes, 0, 0, kPageExecute, abi::kSecImage |
                                                                               abi::kSecNoCache,
                                            &image),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(manager.create_file_section(image_bytes, 0, 0, kPageReadOnly,
                                            abi::kSecImage | abi::kSecReserve, &image),
                kStatusNotSupported);
    WD_CHECK_EQ(manager.create_file_section(image_bytes, 0, 0, kPageReadOnly,
                                            abi::kSecImage | abi::kSecLargePages, &image),
                kStatusNotSupported);
    WD_CHECK_EQ(manager.create_file_section(image_bytes, 0, 0, kPageExecuteRead,
                                            abi::kSecImage | abi::kSecProtectedImage, &image),
                kStatusNotSupported);
    WD_CHECK_EQ(manager.create_file_section(image_bytes, 0, 0, kPageExecuteRead,
                                            abi::kSecImage | abi::kSecWriteCombine, &image),
                kStatusNotSupported);
    WD_CHECK_EQ(manager.create_file_section(image_bytes, 0, 0, kPageExecuteRead,
                                            abi::kSecImage | 0x2u, &image),
                kStatusNotSupported);

    // EXECUTE_READ image: the requested view protection is validated as a
    // PAGE_* value, but the effective protection is always the section's.
    MapViewRequest request = request_for(image, kPageReadOnly);
    ViewInfo view;
    WD_CHECK_EQ(manager.map_view(request, &view), kStatusSuccess);
    WD_CHECK_EQ(view.base_address, kMinAddress);
    WD_CHECK_EQ(view.size, 8192ull);
    WD_CHECK_EQ(view.section_offset, 0ull);
    WD_CHECK_EQ(view.page_protection, kPageExecuteRead);
    WD_CHECK_EQ(view.requested_protection, kPageReadOnly);
    WD_CHECK_EQ(view.kind, SectionKind::Image);
    WD_CHECK_EQ(view.allocation_attributes, abi::kSecImage);
    MemoryInfo memory;
    WD_CHECK_EQ(space.query(view.base_address, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.state, RegionState::Commit);
    WD_CHECK_EQ(memory.type, kMemImage);
    WD_CHECK_EQ(memory.protection, kPageExecuteRead);
    WD_CHECK_EQ(memory.allocation_base, view.base_address);
    WD_CHECK_EQ(memory.allocation_protection, kPageExecuteRead);
    WD_CHECK_EQ(memory.base, view.base_address);
    WD_CHECK_EQ(memory.region_size, 8192ull);

    std::uint8_t buffer[8] = {};
    WD_CHECK_EQ(manager.read_view(view.base_address, 0, buffer, sizeof(buffer)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(buffer, image_bytes.data(), sizeof(buffer)));
    WD_CHECK_EQ(manager.read_view(view.base_address, 4992, buffer, sizeof(buffer)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(buffer, image_bytes.data() + 4992, sizeof(buffer)));
    WD_CHECK_EQ(manager.read_view(view.base_address, 5000, buffer, sizeof(buffer)),
                kStatusSuccess);
    for (std::uint8_t byte : buffer) {
        WD_CHECK_EQ(byte, 0u);  // zero tail of the last page
    }
    WD_CHECK_EQ(manager.write_view(view.base_address, 0, buffer, sizeof(buffer)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.unmap_view(view.base_address), kStatusSuccess);

    // A view requesting EXECUTE_READWRITE still runs with EXECUTE_READ.
    request = request_for(image, kPageExecuteReadWrite);
    ViewInfo second;
    WD_CHECK_EQ(manager.map_view(request, &second), kStatusSuccess);
    WD_CHECK_EQ(second.page_protection, kPageExecuteRead);
    WD_CHECK_EQ(second.requested_protection, kPageExecuteReadWrite);
    WD_CHECK_EQ(manager.write_view(second.base_address, 0, buffer, sizeof(buffer)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.unmap_view(second.base_address), kStatusSuccess);

    // Even a NOACCESS request maps with the image's protection.
    request = request_for(image, kPageNoAccess);
    ViewInfo third;
    WD_CHECK_EQ(manager.map_view(request, &third), kStatusSuccess);
    WD_CHECK_EQ(third.page_protection, kPageExecuteRead);
    WD_CHECK_EQ(third.requested_protection, kPageNoAccess);
    WD_CHECK_EQ(manager.read_view(third.base_address, 0, buffer, sizeof(buffer)),
                kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(third.base_address), kStatusSuccess);

    // Image views map as a whole at offset 0.
    request = request_for(image, kPageReadOnly);
    request.section_offset = 4096;
    WD_CHECK_EQ(manager.map_view(request), kStatusInvalidParameter);
    request = request_for(image, kPageReadOnly);
    request.view_size = 4096;
    WD_CHECK_EQ(manager.map_view(request), kStatusInvalidViewSize);
    request = request_for(image, kPageReadOnly);
    request.view_size = 8193;
    WD_CHECK_EQ(manager.map_view(request), kStatusInvalidViewSize);
    request = request_for(image, kPageReadOnly);
    request.view_size = 8192;
    ViewInfo full;
    WD_CHECK_EQ(manager.map_view(request, &full), kStatusSuccess);
    WD_CHECK_EQ(full.size, 8192ull);
    WD_CHECK_EQ(full.section_offset, 0ull);
    WD_CHECK_EQ(full.page_protection, kPageExecuteRead);
    WD_CHECK_EQ(manager.unmap_view(full.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(view.base_address), kStatusNotMappedView);

    // SEC_IMAGE_NO_EXECUTE: only PAGE_READONLY views are accepted; the view is
    // read-only and the address space records MEM_IMAGE.
    std::uint64_t no_exec = 0;
    WD_CHECK_EQ(manager.create_file_section(image_bytes, 0, 0, kPageReadOnly,
                                            abi::kSecImage | abi::kSecNoCache, &no_exec),
                kStatusSuccess);
    SectionInfo no_exec_info;
    WD_CHECK_EQ(manager.query_section(no_exec, no_exec_info), kStatusSuccess);
    WD_CHECK_EQ(no_exec_info.kind, SectionKind::Image);
    WD_CHECK_EQ(no_exec_info.page_protection, kPageReadOnly);
    WD_CHECK_EQ(no_exec_info.allocation_attributes, abi::kSecImage | abi::kSecNoCache);

    const std::uint32_t rejected_views[] = {kPageReadWrite, kPageNoAccess, kPageExecuteRead,
                                            kPageExecuteWriteCopy, kPageExecute};
    for (std::uint32_t protection : rejected_views) {
        WD_CHECK_EQ(manager.map_view(request_for(no_exec, protection)),
                    kStatusSectionProtection);
    }
    request = request_for(no_exec, kPageReadOnly);
    request.section_offset = 4096;
    WD_CHECK_EQ(manager.map_view(request), kStatusInvalidParameter);
    request = request_for(no_exec, kPageReadOnly);
    request.view_size = 4096;
    WD_CHECK_EQ(manager.map_view(request), kStatusInvalidViewSize);
    ViewInfo no_exec_view;
    WD_CHECK_EQ(manager.map_view(request_for(no_exec, kPageReadOnly), &no_exec_view),
                kStatusSuccess);
    WD_CHECK_EQ(no_exec_view.page_protection, kPageReadOnly);
    WD_CHECK_EQ(no_exec_view.requested_protection, kPageReadOnly);
    WD_CHECK_EQ(space.query(no_exec_view.base_address, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.type, kMemImage);
    WD_CHECK_EQ(memory.protection, kPageReadOnly);
    WD_CHECK_EQ(manager.read_view(no_exec_view.base_address, 0, buffer, sizeof(buffer)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(buffer, image_bytes.data(), sizeof(buffer)));
    WD_CHECK_EQ(manager.write_view(no_exec_view.base_address, 0, buffer, sizeof(buffer)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.unmap_view(no_exec_view.base_address), kStatusSuccess);

    // An execute-only image (SEC_IMAGE | SEC_FILE, PAGE_EXECUTE): views are not
    // readable, and SEC_FILE is accepted alongside SEC_IMAGE.
    std::uint64_t exec_only = 0;
    WD_CHECK_EQ(manager.create_file_section(image_bytes, 0, 0, kPageExecute,
                                            abi::kSecImage | abi::kSecFile, &exec_only),
                kStatusSuccess);
    SectionInfo exec_info;
    WD_CHECK_EQ(manager.query_section(exec_only, exec_info), kStatusSuccess);
    WD_CHECK_EQ(exec_info.kind, SectionKind::Image);
    WD_CHECK_EQ(exec_info.page_protection, kPageExecute);
    WD_CHECK_EQ(exec_info.allocation_attributes, abi::kSecImage | abi::kSecFile);
    ViewInfo exec_view;
    WD_CHECK_EQ(manager.map_view(request_for(exec_only, kPageExecute), &exec_view),
                kStatusSuccess);
    WD_CHECK_EQ(exec_view.page_protection, kPageExecute);
    WD_CHECK_EQ(exec_view.requested_protection, kPageExecute);
    WD_CHECK_EQ(manager.read_view(exec_view.base_address, 0, buffer, sizeof(buffer)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.write_view(exec_view.base_address, 0, buffer, sizeof(buffer)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.unmap_view(exec_view.base_address), kStatusSuccess);

    // A writable image maps with EXECUTE_READWRITE and accepts writes.
    std::uint64_t rw_image = 0;
    WD_CHECK_EQ(manager.create_file_section(image_bytes, 0, 0, kPageExecuteReadWrite,
                                            abi::kSecImage, &rw_image),
                kStatusSuccess);
    ViewInfo rw_view;
    WD_CHECK_EQ(manager.map_view(request_for(rw_image, kPageReadOnly), &rw_view),
                kStatusSuccess);
    WD_CHECK_EQ(rw_view.page_protection, kPageExecuteReadWrite);
    WD_CHECK_EQ(rw_view.requested_protection, kPageReadOnly);
    const std::uint8_t patch[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    WD_CHECK_EQ(manager.write_view(rw_view.base_address, 0, patch, sizeof(patch)),
                kStatusSuccess);
    std::uint8_t patched[4] = {};
    WD_CHECK_EQ(manager.read_view(rw_view.base_address, 0, patched, sizeof(patched)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(patched, patch, sizeof(patch)));
    WD_CHECK_EQ(manager.unmap_view(rw_view.base_address), kStatusSuccess);

    WD_CHECK_EQ(manager.close_handle(image), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(no_exec), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(exec_only), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(rw_image), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
    WD_CHECK_EQ(manager.view_count(), 0u);
}

WD_TEST(section_file_sections_copy_backing_bytes) {
    AddressSpace space;
    SectionManager manager(space);
    std::vector<std::uint8_t> bytes(5000);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        bytes[i] = static_cast<std::uint8_t>((i * 7u + 3u) & 0xFFu);
    }
    std::uint64_t handle = 0;
    WD_CHECK_EQ(manager.create_file_section(bytes, 4096, 0, kPageReadOnly, 0, &handle),
                kStatusSuccess);
    SectionInfo info;
    WD_CHECK_EQ(manager.query_section(handle, info), kStatusSuccess);
    WD_CHECK_EQ(info.kind, SectionKind::File);
    WD_CHECK_EQ(info.page_protection, kPageReadOnly);
    WD_CHECK_EQ(info.allocation_attributes, 0u);
    WD_CHECK_EQ(info.maximum_size, 4096ull);
    WD_CHECK_EQ(info.file_size, 904ull);
    WD_CHECK_EQ(info.file_offset, 4096ull);

    ViewInfo ro;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadOnly), &ro), kStatusSuccess);
    WD_CHECK_EQ(ro.size, 4096ull);
    WD_CHECK_EQ(ro.committed_size, 4096ull);
    WD_CHECK_EQ(ro.kind, SectionKind::File);
    WD_CHECK_EQ(ro.page_protection, kPageReadOnly);
    WD_CHECK_EQ(ro.section_offset, 0ull);
    MemoryInfo memory;
    WD_CHECK_EQ(space.query(ro.base_address, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.type, kMemMapped);
    WD_CHECK_EQ(memory.state, RegionState::Commit);
    WD_CHECK_EQ(memory.protection, kPageReadOnly);

    std::vector<std::uint8_t> data(904, 0);
    WD_CHECK_EQ(manager.read_view(ro.base_address, 0, data.data(), data.size()),
                kStatusSuccess);
    WD_CHECK(bytes_equal(data.data(), bytes.data() + 4096, 904));
    std::uint8_t tail[8] = {};
    WD_CHECK_EQ(manager.read_view(ro.base_address, 904, tail, sizeof(tail)), kStatusSuccess);
    for (std::uint8_t byte : tail) {
        WD_CHECK_EQ(byte, 0u);
    }
    std::uint8_t last = 0;
    WD_CHECK_EQ(manager.read_view(ro.base_address, 903, &last, 1), kStatusSuccess);
    WD_CHECK_EQ(last, bytes[4999]);
    std::uint8_t zero = 0xEE;
    WD_CHECK_EQ(manager.read_view(ro.base_address, 904, &zero, 1), kStatusSuccess);
    WD_CHECK_EQ(zero, 0u);

    // The bytes were copied at creation: changing the caller's buffer later does
    // not show up in the section.
    const std::uint8_t first = bytes[4096];
    bytes[4096] = static_cast<std::uint8_t>(first ^ 0xFF);
    std::uint8_t first_read = 0;
    WD_CHECK_EQ(manager.read_view(ro.base_address, 0, &first_read, 1), kStatusSuccess);
    WD_CHECK_EQ(first_read, first);

    // View protections against a read-only file section.
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadWrite)),
                kStatusSectionProtection);
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageExecuteRead)),
                kStatusSectionProtection);
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageExecute)),
                kStatusSectionProtection);
    ViewInfo na;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageNoAccess), &na), kStatusSuccess);
    WD_CHECK_EQ(manager.view_count(), 2u);

    // WRITECOPY views are allowed on a read-only section and stay private.
    ViewInfo wc;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageWriteCopy), &wc), kStatusSuccess);
    const std::uint8_t patch[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    WD_CHECK_EQ(manager.write_view(wc.base_address, 0, patch, sizeof(patch)),
                kStatusSuccess);
    std::uint8_t patched[4] = {};
    WD_CHECK_EQ(manager.read_view(wc.base_address, 0, patched, sizeof(patched)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(patched, patch, sizeof(patch)));
    std::uint8_t original[4] = {};
    WD_CHECK_EQ(manager.read_view(ro.base_address, 0, original, sizeof(original)),
                kStatusSuccess);
    WD_CHECK_EQ(original[0], first);
    WD_CHECK_EQ(original[1], bytes[4097]);
    WD_CHECK_EQ(manager.write_view(ro.base_address, 0, patch, sizeof(patch)),
                kStatusAccessViolation);

    WD_CHECK_EQ(manager.unmap_view(wc.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(ro.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(na.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
}

WD_TEST(section_file_create_validates_arguments) {
    AddressSpace space;
    SectionManager manager(space);
    std::vector<std::uint8_t> bytes(6000);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        bytes[i] = static_cast<std::uint8_t>((i * 11u + 5u) & 0xFFu);
    }
    std::uint64_t dummy = 0;
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 0, kPageReadOnly, 0, nullptr),
                kStatusInvalidParameter);
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 0, 0x100u, 0, &dummy),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 0, 0u, 0, &dummy),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 0, 0x41u, 0, &dummy),
                kStatusInvalidPageProtection);

    // Attribute validation on non-image file sections.
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 0, kPageReadOnly, 0x2u, &dummy),
                kStatusNotSupported);
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 0, kPageReadOnly,
                                            abi::kSecWriteCombine, &dummy),
                kStatusNotSupported);
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 0, kPageReadOnly,
                                            abi::kSecLargePages, &dummy),
                kStatusNotSupported);
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 0, kPageReadOnly, abi::kSecReserve,
                                            &dummy),
                kStatusNotSupported);
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 0, kPageReadOnly,
                                            abi::kSecProtectedImage, &dummy),
                kStatusNotSupported);
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 0, kPageReadOnly, abi::kSecNoCache,
                                            &dummy),
                kStatusInvalidParameter);
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 0, kPageReadOnly, abi::kSecImage,
                                            &dummy),
                kStatusInvalidPageProtection);

    // Offset / length validation. A zero-length request maps to the end of the
    // buffer, so offset == size yields an empty range.
    WD_CHECK_EQ(manager.create_file_section(bytes, 6001, 0, kPageReadOnly, 0, &dummy),
                kStatusInvalidParameter);
    WD_CHECK_EQ(manager.create_file_section(bytes, 6000, 0, kPageReadOnly, 0, &dummy),
                kStatusInvalidParameter);
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 6001, kPageReadOnly, 0, &dummy),
                kStatusInvalidParameter);
    WD_CHECK_EQ(manager.create_file_section(bytes, 100, 5901, kPageReadOnly, 0, &dummy),
                kStatusInvalidParameter);
    std::vector<std::uint8_t> empty;
    WD_CHECK_EQ(manager.create_file_section(empty, 0, 0, kPageReadOnly, 0, &dummy),
                kStatusInvalidParameter);
    std::u16string empty_name;
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 0, kPageReadOnly, 0, &dummy,
                                            std::u16string_view(empty_name)),
                kStatusObjectNameInvalid);
    WD_CHECK_EQ(dummy, 0ull);
    WD_CHECK_EQ(manager.section_count(), 0u);
    WD_CHECK_EQ(manager.handle_count(), 0u);

    // A range inside the buffer: offset 100, length 500.
    std::uint64_t sub = 0;
    WD_CHECK_EQ(manager.create_file_section(bytes, 100, 500, kPageReadOnly, abi::kSecFile,
                                            &sub),
                kStatusSuccess);
    SectionInfo info;
    WD_CHECK_EQ(manager.query_section(sub, info), kStatusSuccess);
    WD_CHECK_EQ(info.kind, SectionKind::File);
    WD_CHECK_EQ(info.file_offset, 100ull);
    WD_CHECK_EQ(info.file_size, 500ull);
    WD_CHECK_EQ(info.maximum_size, 4096ull);
    WD_CHECK_EQ(info.allocation_attributes, abi::kSecFile);
    ViewInfo view;
    WD_CHECK_EQ(manager.map_view(request_for(sub, kPageReadOnly), &view), kStatusSuccess);
    std::vector<std::uint8_t> data(500, 0);
    WD_CHECK_EQ(manager.read_view(view.base_address, 0, data.data(), data.size()),
                kStatusSuccess);
    WD_CHECK(bytes_equal(data.data(), bytes.data() + 100, 500));
    std::uint8_t zero = 0xEE;
    WD_CHECK_EQ(manager.read_view(view.base_address, 500, &zero, 1), kStatusSuccess);
    WD_CHECK_EQ(zero, 0u);
    WD_CHECK_EQ(manager.read_view(view.base_address, 499, &zero, 1), kStatusSuccess);
    WD_CHECK_EQ(zero, bytes[599]);
    WD_CHECK_EQ(manager.unmap_view(view.base_address), kStatusSuccess);

    // Zero length maps to the end of the buffer: offset 100 -> 5900 bytes.
    std::uint64_t tail = 0;
    WD_CHECK_EQ(manager.create_file_section(bytes, 100, 0, kPageReadOnly, 0, &tail),
                kStatusSuccess);
    SectionInfo tail_info;
    WD_CHECK_EQ(manager.query_section(tail, tail_info), kStatusSuccess);
    WD_CHECK_EQ(tail_info.file_offset, 100ull);
    WD_CHECK_EQ(tail_info.file_size, 5900ull);
    WD_CHECK_EQ(tail_info.maximum_size, 8192ull);

    // Explicit full length.
    std::uint64_t whole = 0;
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 6000, kPageReadOnly, 0, &whole),
                kStatusSuccess);
    SectionInfo whole_info;
    WD_CHECK_EQ(manager.query_section(whole, whole_info), kStatusSuccess);
    WD_CHECK_EQ(whole_info.file_offset, 0ull);
    WD_CHECK_EQ(whole_info.file_size, 6000ull);
    WD_CHECK_EQ(whole_info.maximum_size, 8192ull);

    // Image attribute rules that need no view.
    std::uint64_t no_exec = 0;
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 0, kPageReadOnly,
                                            abi::kSecImage | abi::kSecNoCache, &no_exec),
                kStatusSuccess);
    SectionInfo no_exec_info;
    WD_CHECK_EQ(manager.query_section(no_exec, no_exec_info), kStatusSuccess);
    WD_CHECK_EQ(no_exec_info.kind, SectionKind::Image);
    WD_CHECK_EQ(no_exec_info.page_protection, kPageReadOnly);
    WD_CHECK_EQ(no_exec_info.file_size, 6000ull);
    WD_CHECK_EQ(no_exec_info.maximum_size, 8192ull);
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 0, kPageExecuteRead,
                                            abi::kSecImage | abi::kSecReserve, &dummy),
                kStatusNotSupported);
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 0, kPageExecuteRead,
                                            abi::kSecImage | abi::kSecLargePages, &dummy),
                kStatusNotSupported);
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 0, kPageExecuteRead,
                                            abi::kSecImage | abi::kSecProtectedImage, &dummy),
                kStatusNotSupported);
    std::uint64_t image = 0;
    WD_CHECK_EQ(manager.create_file_section(bytes, 0, 0, kPageExecuteRead,
                                            abi::kSecImage | abi::kSecFile, &image),
                kStatusSuccess);
    SectionInfo image_info;
    WD_CHECK_EQ(manager.query_section(image, image_info), kStatusSuccess);
    WD_CHECK_EQ(image_info.kind, SectionKind::Image);
    WD_CHECK_EQ(image_info.allocation_attributes, abi::kSecImage | abi::kSecFile);
    WD_CHECK_EQ(dummy, 0ull);

    WD_CHECK_EQ(manager.close_handle(sub), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(tail), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(whole), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(no_exec), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(image), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
}

// ===========================================================================
// SectionManager: lifecycle, lookup, address space and pure helpers
// ===========================================================================

WD_TEST(section_view_and_section_lifecycle_refcounts) {
    AddressSpace space;
    SectionManager manager(space);
    std::uint64_t first = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, 8192, 0, &first,
                                                u"\\BaseNamedObjects\\Life"),
                kStatusSuccess);
    WD_CHECK_EQ(first, kSectionHandleBase);
    WD_CHECK_EQ(manager.close_handle(first), kStatusSuccess);
    SectionInfo info;
    WD_CHECK_EQ(manager.query_section(first, info), kStatusInvalidHandle);
    WD_CHECK_EQ(manager.section_count(), 0u);
    WD_CHECK_EQ(manager.handle_count(), 0u);
    std::uint64_t reopened = 0;
    WD_CHECK_EQ(manager.open_section(u"\\BaseNamedObjects\\Life", abi::kSectionQuery,
                                     &reopened),
                kStatusObjectNameNotFound);

    // Handle ids are never reused.
    std::uint64_t second = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, 8192, 0, &second,
                                                u"\\BaseNamedObjects\\Life"),
                kStatusSuccess);
    WD_CHECK_EQ(second, first + 4);
    WD_CHECK_EQ(manager.section_count(), 1u);
    WD_CHECK_EQ(manager.handle_count(), 1u);

    ViewInfo view1;
    ViewInfo view2;
    WD_CHECK_EQ(manager.map_view(request_for(second, kPageReadWrite), &view1),
                kStatusSuccess);
    WD_CHECK_EQ(manager.map_view(request_for(second, kPageReadWrite), &view2),
                kStatusSuccess);
    WD_CHECK_EQ(manager.query_section(second, info), kStatusSuccess);
    WD_CHECK_EQ(info.handle_references, 1u);
    WD_CHECK_EQ(info.view_references, 2u);
    WD_CHECK_EQ(info.name, std::u16string(u"\\basenamedobjects\\life"));
    WD_CHECK_EQ(manager.view_count(), 2u);

    // Closing the handle leaves the section alive for its views and drops its
    // name immediately.
    WD_CHECK_EQ(manager.close_handle(second), kStatusSuccess);
    WD_CHECK_EQ(manager.handle_count(), 0u);
    WD_CHECK_EQ(manager.section_count(), 1u);
    WD_CHECK_EQ(manager.open_section(u"\\BaseNamedObjects\\Life", abi::kSectionQuery,
                                     &reopened),
                kStatusObjectNameNotFound);

    // Unmapping by an interior address removes the whole view.
    WD_CHECK_EQ(manager.unmap_view(view1.base_address + 100), kStatusSuccess);
    WD_CHECK_EQ(manager.view_count(), 1u);
    WD_CHECK_EQ(manager.section_count(), 1u);
    WD_CHECK_EQ(manager.unmap_view(view2.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.view_count(), 0u);
    WD_CHECK_EQ(manager.section_count(), 0u);

    // An unnamed section lives exactly as long as its handle.
    std::uint64_t third = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadOnly, kPage, 0, &third),
                kStatusSuccess);
    WD_CHECK_EQ(third, second + 4);
    WD_CHECK_EQ(manager.section_count(), 1u);
    WD_CHECK_EQ(manager.close_handle(third), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
    WD_CHECK_EQ(manager.handle_count(), 0u);
}

WD_TEST(section_view_lookup_and_range_bounds) {
    AddressSpace space;
    SectionManager manager(space);
    std::uint64_t handle = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, 8192, 0, &handle),
                kStatusSuccess);
    ViewInfo view;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadWrite), &view),
                kStatusSuccess);
    const std::uint64_t base = view.base_address;
    WD_CHECK_EQ(base, kMinAddress);
    WD_CHECK_EQ(base + view.size, base + 8192);

    ViewInfo info;
    WD_CHECK_EQ(manager.query_view(base - 1, info), kStatusNotMappedView);
    WD_CHECK_EQ(manager.query_view(base + 8192, info), kStatusNotMappedView);
    WD_CHECK_EQ(manager.query_view(base + 8191, info), kStatusSuccess);
    WD_CHECK_EQ(info.base_address, base);
    WD_CHECK_EQ(manager.query_view(base, info), kStatusSuccess);
    WD_CHECK_EQ(info.size, 8192ull);
    WD_CHECK_EQ(manager.query_view(0, info), kStatusNotMappedView);
    WD_CHECK_EQ(manager.query_view(kLimitAddress, info), kStatusNotMappedView);

    std::uint8_t buffer[8] = {};
    WD_CHECK_EQ(manager.read_view(base - 1, 0, buffer, 1), kStatusNotMappedView);
    WD_CHECK_EQ(manager.read_view(base + 8192, 0, buffer, 1), kStatusNotMappedView);
    WD_CHECK_EQ(manager.read_view(base, 0, buffer, 1), kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(base + 8191, 0, buffer, 1), kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(base, 8192, buffer, 0), kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(base, 8193, buffer, 0), kStatusInvalidViewSize);
    WD_CHECK_EQ(manager.read_view(base, 0, buffer, 8193), kStatusInvalidViewSize);
    std::vector<std::uint8_t> whole(8192, 0x6B);
    WD_CHECK_EQ(manager.read_view(base, 0, whole.data(), whole.size()), kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(base, 0, whole.data(), whole.size()), kStatusSuccess);
    WD_CHECK_EQ(manager.write_view(base, 0, whole.data(), whole.size()), kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(base, 0, whole.data(), whole.size()), kStatusSuccess);
    WD_CHECK_EQ(manager.write_view(base, 8192, buffer, 0), kStatusSuccess);
    WD_CHECK_EQ(manager.write_view(base, 8192, buffer, 1), kStatusInvalidViewSize);
    WD_CHECK_EQ(manager.write_view(base, 8193, buffer, 0), kStatusInvalidViewSize);
    WD_CHECK_EQ(manager.write_view(base + 8192, 0, buffer, 1), kStatusNotMappedView);
    WD_CHECK_EQ(manager.write_view(base - 1, 0, buffer, 1), kStatusNotMappedView);

    // A write crossing the view end is rejected without touching the last byte.
    const std::uint8_t marker = 0x5C;
    WD_CHECK_EQ(manager.write_view(base, 8191, &marker, 1), kStatusSuccess);
    const std::uint8_t crossing[2] = {0xAA, 0xBB};
    WD_CHECK_EQ(manager.write_view(base, 8191, crossing, 2), kStatusInvalidViewSize);
    std::uint8_t check = 0;
    WD_CHECK_EQ(manager.read_view(base, 8191, &check, 1), kStatusSuccess);
    WD_CHECK_EQ(check, marker);
    WD_CHECK_EQ(manager.write_view(base + 8190, 1, crossing, 2), kStatusInvalidViewSize);
    WD_CHECK_EQ(manager.read_view(base, 8191, &check, 1), kStatusSuccess);
    WD_CHECK_EQ(check, marker);
    WD_CHECK_EQ(manager.read_view(base + 8190, 1, buffer, 2), kStatusInvalidViewSize);

    // Unmapping addresses outside the view fails; the view is untouched.
    WD_CHECK_EQ(manager.unmap_view(base + 8192), kStatusNotMappedView);
    WD_CHECK_EQ(manager.unmap_view(base - 1), kStatusNotMappedView);
    WD_CHECK_EQ(manager.unmap_view(0), kStatusNotMappedView);
    WD_CHECK_EQ(manager.view_count(), 1u);
    WD_CHECK_EQ(manager.unmap_view(base + 8191), kStatusSuccess);
    WD_CHECK_EQ(manager.view_count(), 0u);
    WD_CHECK_EQ(manager.query_view(base, info), kStatusNotMappedView);
}

WD_TEST(section_address_space_integrity_with_private_regions) {
    AddressSpace space;
    SectionManager manager(space);

    // A private allocation at 0x100000; the first auto-placed view still goes
    // to the lowest gap (0x10000).
    std::uint64_t private_base = 0x100000;
    std::uint64_t private_size = 0x2000;
    WD_CHECK_EQ(space.allocate(&private_base, &private_size, kMemReserve | kMemCommit,
                               kPageReadWrite),
                kStatusSuccess);
    WD_CHECK_EQ(private_base, 0x100000ull);

    std::uint64_t handle = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, 8192, 0, &handle),
                kStatusSuccess);
    ViewInfo first;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadWrite), &first),
                kStatusSuccess);
    WD_CHECK_EQ(first.base_address, kMinAddress);

    MemoryInfo memory;
    WD_CHECK_EQ(space.query(first.base_address, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.base, first.base_address);
    WD_CHECK_EQ(memory.state, RegionState::Commit);
    WD_CHECK_EQ(memory.type, kMemMapped);
    WD_CHECK_EQ(memory.protection, kPageReadWrite);
    WD_CHECK_EQ(memory.allocation_base, first.base_address);
    WD_CHECK_EQ(memory.allocation_protection, kPageReadWrite);
    WD_CHECK_EQ(memory.region_size, 8192ull);

    // A second auto-placed view starts at the next aligned gap (0x20000).
    ViewInfo second;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadWrite), &second),
                kStatusSuccess);
    WD_CHECK_EQ(second.base_address, 0x20000ull);

    // A view cannot be placed over the private allocation.
    MapViewRequest request = request_for(handle, kPageReadWrite);
    request.base_address = 0x100000;
    WD_CHECK_EQ(manager.map_view(request), kStatusConflictingAddresses);
    WD_CHECK_EQ(manager.view_count(), 2u);

    // An image section view is recorded as MEM_IMAGE with the effective
    // protection of the image section.
    const std::vector<std::uint8_t> image_bytes(4096, 0x4D);
    std::uint64_t image = 0;
    WD_CHECK_EQ(manager.create_file_section(image_bytes, 0, 0, kPageExecuteRead,
                                            abi::kSecImage, &image),
                kStatusSuccess);
    ViewInfo image_view;
    WD_CHECK_EQ(manager.map_view(request_for(image, kPageReadOnly), &image_view),
                kStatusSuccess);
    WD_CHECK_EQ(image_view.base_address, 0x30000ull);
    WD_CHECK_EQ(space.query(image_view.base_address, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.state, RegionState::Commit);
    WD_CHECK_EQ(memory.type, kMemImage);
    WD_CHECK_EQ(memory.protection, kPageExecuteRead);
    WD_CHECK_EQ(memory.allocation_base, image_view.base_address);
    WD_CHECK_EQ(memory.allocation_protection, kPageExecuteRead);

    // AddressSpace refuses to release/decommit/re-protect a mapped view behind
    // SectionManager's back.
    std::uint64_t release_base = first.base_address;
    std::uint64_t release_size = 0;
    WD_CHECK_EQ(space.free(&release_base, &release_size, kMemRelease),
                kStatusFreeVmNotAtBase);
    std::uint64_t decommit_base = second.base_address;
    std::uint64_t decommit_size = kPage;
    WD_CHECK_EQ(space.free(&decommit_base, &decommit_size, kMemDecommit),
                kStatusNotSupported);
    std::uint64_t protect_base = image_view.base_address;
    std::uint64_t protect_size = kPage;
    std::uint32_t old_protection = 0;
    WD_CHECK_EQ(space.protect(&protect_base, &protect_size, kPageReadWrite, &old_protection),
                kStatusNotSupported);
    WD_CHECK_EQ(manager.view_count(), 3u);

    // Unmapping returns the ranges to the address space; the private allocation
    // is untouched.
    WD_CHECK_EQ(manager.unmap_view(first.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(second.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(image_view.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.view_count(), 0u);
    WD_CHECK_EQ(space.query(first.base_address, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.state, RegionState::Free);
    WD_CHECK_EQ(memory.type, 0u);
    WD_CHECK_EQ(space.query(0x20000, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.state, RegionState::Free);
    WD_CHECK_EQ(space.query(0x30000, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.state, RegionState::Free);
    WD_CHECK_EQ(space.query(0x100000, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.state, RegionState::Commit);
    WD_CHECK_EQ(memory.type, kMemPrivate);
    WD_CHECK_EQ(memory.protection, kPageReadWrite);
    WD_CHECK_EQ(memory.region_size, 0x2000ull);
    WD_CHECK_EQ(space.region_count(), 1u);

    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(image), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
}

WD_TEST(section_pure_helpers) {
    const std::uint32_t valid[] = {abi::kPageNoAccess, abi::kPageReadOnly,
                                   abi::kPageReadWrite, abi::kPageWriteCopy,
                                   abi::kPageExecute, abi::kPageExecuteRead,
                                   abi::kPageExecuteReadWrite, abi::kPageExecuteWriteCopy};
    for (std::uint32_t protection : valid) {
        WD_CHECK(SectionManager::is_valid_page_protection(protection));
    }
    const std::uint32_t invalid[] = {0u,    3u,          5u,          0x41u,
                                     0x81u, 0x100u,      0x200u,      0x400u,
                                     0x800u, 0x1000u,   0x10000u,    0x80000000u,
                                     0xFFFFFFFFu};
    for (std::uint32_t protection : invalid) {
        WD_CHECK(!SectionManager::is_valid_page_protection(protection));
    }
    WD_CHECK(!SectionManager::view_protection_allowed(0u, abi::kPageNoAccess));
    WD_CHECK(!SectionManager::view_protection_allowed(abi::kPageNoAccess, 3u));
    WD_CHECK(SectionManager::view_protection_allowed(abi::kPageNoAccess,
                                                     abi::kPageNoAccess));

    WD_CHECK_EQ(SectionManager::canonical_section_name(u"\\BaseNamedObjects\\FooBAR"),
                std::u16string(u"\\basenamedobjects\\foobar"));
    WD_CHECK_EQ(SectionManager::canonical_section_name(u"\u00DCn\u00EFCode\\ABC"),
                std::u16string(u"\u00DCn\u00EFcode\\abc"));
    WD_CHECK(SectionManager::canonical_section_name(u"").empty());
    WD_CHECK_EQ(SectionManager::canonical_section_name(u"ABCxyz019_-[{}]"),
                std::u16string(u"abcxyz019_-[{}]"));
}

// ===========================================================================
// SectionServices: NtCreateSection / NtOpenSection / NtMapViewOfSection /
// NtUnmapViewOfSection through NtKernel
// ===========================================================================

WD_TEST(section_service_kernel_registers_and_binds_sections) {
    // NtKernel registers the four section services by export name itself and
    // binds its own SectionServices around every trap dispatch.
    ServiceEnv env;
    for (const char* name : {"NtCreateSection", "NtOpenSection", "NtMapViewOfSection",
                             "NtUnmapViewOfSection"}) {
        const SyscallEntry* entry = env.kernel.syscalls().find(name);
        WD_CHECK(entry != nullptr);
        if (entry != nullptr) {
            WD_CHECK(entry->handler != nullptr);
        }
    }
    WD_CHECK_EQ(env.kernel.syscalls().handler_count(), std::size_t(30));

    // guest_sp == 0: create/open/unmap work (they need no stack arguments) but
    // NtMapViewOfSection cannot read AllocationType/Win32Protect from the stack.
    std::uint64_t handle = 0;
    std::uint64_t max_size = kPage;
    WD_CHECK_EQ(svc_create(env, addr_of(&handle), addr_of(&max_size), kPageReadWrite, 0, 0, 0),
                kStatusSuccess);
    WD_CHECK(handle >= kSectionHandleBase);
    SectionInfo info;
    WD_CHECK_EQ(env.services.manager().query_section(handle, info), kStatusSuccess);
    WD_CHECK_EQ(info.kind, SectionKind::Pagefile);

    std::uint64_t base = 0;
    std::uint64_t view_size = 0;
    std::uint64_t offset = 0;
    const std::array<std::uint64_t, 8> map_args = {
        handle, kCurrentProcessHandle, addr_of(&base), 0, 0,
        addr_of(&offset), addr_of(&view_size), abi::kViewShare};
    WD_CHECK_EQ(invoke(env.kernel, kSsnMapView, map_args), kStatusNotImplemented);
    WD_CHECK_EQ(env.services.manager().view_count(), 0u);

    // With a guest stack in frame.sp the very same call succeeds, and the
    // kernel's own manager records the view.
    std::uint64_t stack[2] = {abi::kMemCommit, kPageReadWrite};
    WD_CHECK_EQ(invoke(env.kernel, kSsnMapView, map_args, addr_of(stack)), kStatusSuccess);
    WD_CHECK_EQ(base, kMinAddress);
    WD_CHECK_EQ(view_size, std::uint64_t(kPage));
    WD_CHECK_EQ(env.services.manager().view_count(), 1u);

    // NtUnmapViewOfSection needs no stack arguments.
    WD_CHECK_EQ(svc_unmap(env, base), kStatusSuccess);
    WD_CHECK_EQ(env.services.manager().view_count(), 0u);
    WD_CHECK_EQ(env.services.manager().close_handle(handle), kStatusSuccess);
}

WD_TEST(section_service_create_open_named_roundtrip) {
    ServiceEnv env;
    SectionManager& manager = env.services.manager();

    std::uint64_t handle = 0;
    std::uint64_t max_size = 5000;
    GuestName name(u"\\BaseNamedObjects\\SvcShared");
    WD_CHECK_EQ(svc_create(env, addr_of(&handle), addr_of(&max_size), kPageReadWrite, 0,
                           name.oa_address(), 0),
                kStatusSuccess);
    WD_CHECK(handle >= kSectionHandleBase);
    SectionInfo section;
    WD_CHECK_EQ(manager.query_section(handle, section), kStatusSuccess);
    WD_CHECK_EQ(section.kind, SectionKind::Pagefile);
    WD_CHECK_EQ(section.name, std::u16string(u"\\basenamedobjects\\svcshared"));
    WD_CHECK_EQ(section.maximum_size, 8192ull);
    WD_CHECK_EQ(section.handle_references, 1u);
    WD_CHECK_EQ(section.view_references, 0u);

    // Name collision with a differently cased name.
    std::uint64_t duplicate = 0;
    GuestName upper(u"\\BASENAMEDOBJECTS\\SVCSHARED");
    WD_CHECK_EQ(svc_create(env, addr_of(&duplicate), addr_of(&max_size), kPageReadWrite, 0,
                           upper.oa_address(), 0),
                kStatusObjectNameCollision);
    WD_CHECK_EQ(duplicate, 0ull);
    WD_CHECK_EQ(manager.handle_count(), 1u);

    // Open with a differently cased name -> a new handle to the same section.
    std::uint64_t opened = 0;
    GuestName lower(u"\\basenamedobjects\\svcshared");
    WD_CHECK_EQ(svc_open(env, addr_of(&opened), lower.oa_address()), kStatusSuccess);
    WD_CHECK(opened >= kSectionHandleBase);
    WD_CHECK(opened != handle);
    SectionInfo opened_info;
    WD_CHECK_EQ(manager.query_section(opened, opened_info), kStatusSuccess);
    WD_CHECK_EQ(opened_info.handle_references, 2u);
    WD_CHECK_EQ(opened_info.name, section.name);

    // Open failure leaves the output handle untouched.
    std::uint64_t missing = 0x1234;
    GuestName absent(u"\\BaseNamedObjects\\Nope");
    WD_CHECK_EQ(svc_open(env, addr_of(&missing), absent.oa_address()),
                kStatusObjectNameNotFound);
    WD_CHECK_EQ(missing, 0x1234ull);
    GuestObjectAttributes unnamed_attributes;
    unnamed_attributes.Length = abi::kObjectAttributesSize;
    WD_CHECK_EQ(svc_open(env, addr_of(&missing), addr_of(&unnamed_attributes)),
                kStatusObjectNameNotFound);
    WD_CHECK_EQ(svc_open(env, addr_of(&missing), 0), kStatusObjectNameNotFound);

    // An unnamed section created through the service.
    std::uint64_t unnamed = 0;
    WD_CHECK_EQ(svc_create(env, addr_of(&unnamed), addr_of(&max_size), kPageReadOnly, 0, 0, 0),
                kStatusSuccess);
    WD_CHECK(unnamed >= kSectionHandleBase);
    SectionInfo unnamed_info;
    WD_CHECK_EQ(manager.query_section(unnamed, unnamed_info), kStatusSuccess);
    WD_CHECK(unnamed_info.name.empty());

    // Map the named section through the opened handle, with the stack arguments
    // read from the bound guest SP.
    std::uint64_t base = 0;
    std::uint64_t view_size = 0;
    std::uint64_t offset = 0;
    WD_CHECK_EQ(svc_map(env, opened, base, view_size, &offset, abi::kMemCommit,
                        kPageReadWrite),
                kStatusSuccess);
    WD_CHECK_EQ(base, kMinAddress);
    WD_CHECK_EQ(view_size, 8192ull);
    WD_CHECK_EQ(offset, 0ull);
    ViewInfo view;
    WD_CHECK_EQ(manager.query_view(base + 8191, view), kStatusSuccess);
    WD_CHECK_EQ(view.base_address, base);
    WD_CHECK_EQ(view.size, 8192ull);
    WD_CHECK_EQ(view.committed_size, 8192ull);
    WD_CHECK_EQ(view.section_offset, 0ull);
    WD_CHECK_EQ(view.page_protection, kPageReadWrite);
    WD_CHECK_EQ(view.requested_protection, kPageReadWrite);
    WD_CHECK_EQ(view.allocation_type, abi::kMemCommit);
    WD_CHECK_EQ(view.inherit_disposition, abi::kViewShare);
    WD_CHECK_EQ(view.allocation_attributes, 0u);
    WD_CHECK_EQ(view.kind, SectionKind::Pagefile);
    WD_CHECK_EQ(view.section_handle, opened);
    WD_CHECK_EQ(view.section_name, section.name);
    WD_CHECK_EQ(view.requested_protection, kPageReadWrite);

    MemoryInfo memory;
    WD_CHECK_EQ(env.kernel.address_space().query(base, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.state, RegionState::Commit);
    WD_CHECK_EQ(memory.type, kMemMapped);
    WD_CHECK_EQ(memory.protection, kPageReadWrite);
    WD_CHECK_EQ(memory.allocation_base, base);

    // The view's bytes are the section's bytes.
    const std::uint8_t pattern[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    WD_CHECK_EQ(manager.write_view(base, 0, pattern, sizeof(pattern)), kStatusSuccess);
    std::uint8_t out[8] = {};
    WD_CHECK_EQ(manager.read_view(base, 0, out, sizeof(out)), kStatusSuccess);
    WD_CHECK(bytes_equal(out, pattern, sizeof(pattern)));

    // Unmapping through the service resolves the view by address.
    WD_CHECK_EQ(svc_unmap(env, base + 4096), kStatusSuccess);
    WD_CHECK_EQ(manager.view_count(), 0u);
    WD_CHECK_EQ(manager.query_view(base, view), kStatusNotMappedView);
    WD_CHECK_EQ(env.kernel.address_space().query(base, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.state, RegionState::Free);

    // Closing the handles: the name disappears with the last one.
    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(opened), kStatusSuccess);
    WD_CHECK_EQ(svc_open(env, addr_of(&missing), lower.oa_address()),
                kStatusObjectNameNotFound);
    WD_CHECK_EQ(manager.close_handle(unnamed), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
}

WD_TEST(section_service_map_stack_arguments) {
    ServiceEnv env;
    std::uint64_t handle = 0;
    std::uint64_t max_size = 8192;
    WD_CHECK_EQ(svc_create(env, addr_of(&handle), addr_of(&max_size), kPageReadWrite, 0, 0, 0),
                kStatusSuccess);

    std::uint64_t base = 0;
    std::uint64_t view_size = 0;
    std::uint64_t offset = 0;

    // (AllocationType, Win32Protect) = stack[0], stack[1]. The mapping succeeds
    // with PAGE_READONLY from stack[1], proving both words are read.
    std::uint64_t stack1[2] = {abi::kMemCommit, kPageReadOnly};
    WD_CHECK_EQ(svc_map(env, handle, base, view_size, &offset, abi::kMemCommit, kPageReadOnly),
                kStatusSuccess);
    // The helper above uses its own two-word stack; now verify explicit SPs.
    WD_CHECK_EQ(env.services.manager().unmap_view(base), kStatusSuccess);
    base = 0;
    view_size = 0;
    offset = 0;
    auto map_with = [&env](std::uint64_t sp, std::uint64_t service_handle, std::uint64_t& out_base,
                           std::uint64_t& out_view_size, std::uint64_t& out_offset,
                           std::uint64_t zero_bits) {
        const std::array<std::uint64_t, 8> args = {
            service_handle, kCurrentProcessHandle, addr_of(&out_base), zero_bits, 0,
            addr_of(&out_offset), addr_of(&out_view_size), abi::kViewShare};
        return invoke(env.kernel, kSsnMapView, args, sp);
    };
    WD_CHECK_EQ(map_with(addr_of(stack1), handle, base, view_size, offset, 0),
                kStatusSuccess);
    WD_CHECK_EQ(base, kMinAddress);
    WD_CHECK_EQ(view_size, 8192ull);
    ViewInfo info;
    WD_CHECK_EQ(env.services.manager().query_view(base, info), kStatusSuccess);
    WD_CHECK_EQ(info.page_protection, kPageReadOnly);
    WD_CHECK_EQ(info.requested_protection, kPageReadOnly);
    const std::uint8_t byte = 0x5A;
    WD_CHECK_EQ(env.services.manager().write_view(base, 0, &byte, 1), kStatusAccessViolation);
    std::uint8_t read = 0;
    WD_CHECK_EQ(env.services.manager().read_view(base, 0, &read, 1), kStatusSuccess);

    // Bind at &stack[1]: stack[0] holds PAGE_READONLY (garbage for this binding),
    // stack[1] is AllocationType and stack[2] is Win32Protect.
    std::uint64_t stack2[4] = {kPageReadOnly, abi::kMemCommit, kPageReadWrite, kPageReadOnly};
    base = 0;
    view_size = 0;
    offset = 0;
    WD_CHECK_EQ(map_with(addr_of(&stack2[1]), handle, base, view_size, offset, 0),
                kStatusSuccess);
    WD_CHECK_EQ(base, kMinAddress + 0x10000);
    WD_CHECK_EQ(env.services.manager().query_view(base, info), kStatusSuccess);
    WD_CHECK_EQ(info.page_protection, kPageReadWrite);
    WD_CHECK_EQ(info.requested_protection, kPageReadWrite);

    // MEM_RESERVE in AllocationType -> NOT_SUPPORTED, nothing mapped.
    stack1[0] = abi::kMemReserve | abi::kMemCommit;
    stack1[1] = kPageReadWrite;
    base = 0;
    view_size = 0;
    WD_CHECK_EQ(map_with(addr_of(stack1), handle, base, view_size, offset, 0),
                kStatusNotSupported);
    WD_CHECK_EQ(base, 0ull);
    WD_CHECK_EQ(view_size, 0ull);
    WD_CHECK_EQ(env.services.manager().view_count(), 2u);

    // Invalid Win32Protect from the stack.
    stack1[0] = abi::kMemCommit;
    stack1[1] = 0x100;
    WD_CHECK_EQ(map_with(addr_of(stack1), handle, base, view_size, offset, 0),
                kStatusInvalidPageProtection);
    stack1[1] = 0;
    WD_CHECK_EQ(map_with(addr_of(stack1), handle, base, view_size, offset, 0),
                kStatusInvalidPageProtection);

    // AllocationType 0 is how the real ntdll loader maps its anonymous
    // loader bookkeeping section; it commits the view implicitly.
    stack1[0] = 0;
    stack1[1] = kPageReadWrite;
    base = 0;
    view_size = 0;
    WD_CHECK_EQ(map_with(addr_of(stack1), handle, base, view_size, offset, 0),
                kStatusSuccess);
    WD_CHECK_EQ(env.services.manager().query_view(base, info), kStatusSuccess);
    WD_CHECK_EQ(info.page_protection, kPageReadWrite);
    WD_CHECK_EQ(info.allocation_type, 0u);
    WD_CHECK_EQ(env.services.manager().view_count(), 3u);

    // MEM_TOP_DOWN is tolerated alongside MEM_COMMIT.
    stack1[0] = abi::kMemCommit | abi::kMemTopDown;
    stack1[1] = kPageReadWrite;
    base = 0;
    view_size = 0;
    WD_CHECK_EQ(map_with(addr_of(stack1), handle, base, view_size, offset, 0),
                kStatusSuccess);
    WD_CHECK_EQ(env.services.manager().query_view(base, info), kStatusSuccess);
    WD_CHECK_EQ(info.page_protection, kPageReadWrite);
    WD_CHECK_EQ(info.allocation_type, abi::kMemCommit | abi::kMemTopDown);
    WD_CHECK_EQ(env.services.manager().view_count(), 4u);

    // ZeroBits: > 20 with BaseAddress 0 is rejected; 20 is accepted.
    stack1[0] = abi::kMemCommit;
    stack1[1] = kPageReadWrite;
    base = 0;
    view_size = 0;
    WD_CHECK_EQ(map_with(addr_of(stack1), handle, base, view_size, offset, 21),
                kStatusInvalidParameter);
    WD_CHECK_EQ(map_with(addr_of(stack1), handle, base, view_size, offset, 20),
                kStatusSuccess);
    WD_CHECK_EQ(env.services.manager().view_count(), 5u);

    // Unbound / guest_sp == 0: NOT_IMPLEMENTED, nothing mapped.
    base = 0;
    view_size = 0;
    {
        const std::array<std::uint64_t, 8> args = {
            handle, kCurrentProcessHandle, addr_of(&base), 0, 0,
            addr_of(&offset), addr_of(&view_size), abi::kViewShare};
        auto binding = env.services.bind(0);
        WD_CHECK_EQ(invoke(env.kernel, kSsnMapView, args), kStatusNotImplemented);
    }
    WD_CHECK_EQ(invoke(env.kernel, kSsnMapView,
                       {handle, kCurrentProcessHandle, addr_of(&base), 0, 0,
                        addr_of(&offset), addr_of(&view_size), abi::kViewShare}),
                kStatusNotImplemented);
    WD_CHECK_EQ(env.services.manager().view_count(), 5u);
    WD_CHECK_EQ(base, 0ull);
    WD_CHECK_EQ(view_size, 0ull);
}

struct ResolverState {
    std::vector<std::uint8_t> bytes;
    std::uint32_t failure_status = 0xC0000001u;
};

std::uint32_t resolver_callback(void* context, std::uint64_t file_handle,
                                std::vector<std::uint8_t>& contents) {
    ResolverState* state = static_cast<ResolverState*>(context);
    switch (file_handle) {
        case 7:
            contents = state->bytes;
            return kStatusSuccess;
        case 8:
            contents.clear();
            return kStatusSuccess;
        case 9:
            return state->failure_status;
        default:
            return kStatusInvalidHandle;
    }
}

WD_TEST(section_service_file_resolver_and_images) {
    ResolverState state;
    state.bytes = make_pattern(5000, 11);
    SectionServicesOptions options;
    options.file_resolver = &resolver_callback;
    options.file_resolver_context = &state;
    ServiceEnv env(options);
    SectionManager& manager = env.services.manager();
    const std::uint64_t max_size_3000 = 3000;
    const std::uint64_t max_size_5001 = 5001;
    const std::uint64_t max_size_4096 = 4096;

    // File-backed section resolved from FileHandle 7; MaximumSize null -> whole
    // file.
    std::uint64_t handle = 0;
    WD_CHECK_EQ(svc_create(env, addr_of(&handle), 0, kPageReadOnly, abi::kSecFile, 0, 7),
                kStatusSuccess);
    SectionInfo info;
    WD_CHECK_EQ(manager.query_section(handle, info), kStatusSuccess);
    WD_CHECK_EQ(info.kind, SectionKind::File);
    WD_CHECK_EQ(info.maximum_size, 8192ull);
    WD_CHECK_EQ(info.file_size, 5000ull);
    WD_CHECK_EQ(info.file_offset, 0ull);
    WD_CHECK_EQ(info.page_protection, kPageReadOnly);

    std::uint64_t base = 0;
    std::uint64_t view_size = 0;
    std::uint64_t offset = 0;
    WD_CHECK_EQ(svc_map(env, handle, base, view_size, &offset, abi::kMemCommit,
                        kPageReadOnly),
                kStatusSuccess);
    WD_CHECK_EQ(view_size, 8192ull);
    MemoryInfo memory;
    WD_CHECK_EQ(env.kernel.address_space().query(base, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.type, kMemMapped);
    WD_CHECK_EQ(memory.protection, kPageReadOnly);
    std::vector<std::uint8_t> data(5000, 0);
    WD_CHECK_EQ(manager.read_view(base, 0, data.data(), data.size()), kStatusSuccess);
    WD_CHECK(bytes_equal(data.data(), state.bytes.data(), 5000));
    std::uint8_t zero[8] = {};
    WD_CHECK_EQ(manager.read_view(base, 5000, zero, sizeof(zero)), kStatusSuccess);
    for (std::uint8_t byte : zero) {
        WD_CHECK_EQ(byte, 0u);
    }
    WD_CHECK_EQ(svc_unmap(env, base), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);

    // MaximumSize shorter than the file: the section is that many bytes.
    std::uint64_t short_handle = 0;
    WD_CHECK_EQ(svc_create(env, addr_of(&short_handle), addr_of(&max_size_3000), kPageReadOnly,
                           0, 0, 7),
                kStatusSuccess);
    SectionInfo short_info;
    WD_CHECK_EQ(manager.query_section(short_handle, short_info), kStatusSuccess);
    WD_CHECK_EQ(short_info.file_size, 3000ull);
    WD_CHECK_EQ(short_info.maximum_size, 4096ull);
    base = 0;
    view_size = 0;
    WD_CHECK_EQ(svc_map(env, short_handle, base, view_size, &offset, abi::kMemCommit,
                        kPageReadOnly),
                kStatusSuccess);
    std::vector<std::uint8_t> short_data(3000, 0);
    WD_CHECK_EQ(manager.read_view(base, 0, short_data.data(), short_data.size()),
                kStatusSuccess);
    WD_CHECK(bytes_equal(short_data.data(), state.bytes.data(), 3000));
    std::uint8_t tail = 0xEE;
    WD_CHECK_EQ(manager.read_view(base, 3000, &tail, 1), kStatusSuccess);
    WD_CHECK_EQ(tail, 0u);
    WD_CHECK_EQ(svc_unmap(env, base), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(short_handle), kStatusSuccess);

    // MaximumSize larger than the resolved file -> SECTION_TOO_BIG.
    std::uint64_t rejected = 0;
    WD_CHECK_EQ(svc_create(env, addr_of(&rejected), addr_of(&max_size_5001), kPageReadOnly, 0,
                           0, 7),
                kStatusSectionTooBig);
    WD_CHECK_EQ(rejected, 0ull);
    // An empty file -> MAPPED_FILE_SIZE_ZERO (checked before the MaximumSize rule
    // for non-image sections; MaximumSize here is null).
    WD_CHECK_EQ(svc_create(env, addr_of(&rejected), 0, kPageReadOnly, 0, 0, 8),
                kStatusMappedFileSizeZero);
    // Resolver failures are propagated unchanged.
    WD_CHECK_EQ(svc_create(env, addr_of(&rejected), 0, kPageReadOnly, 0, 0, 9),
                state.failure_status);
    WD_CHECK_EQ(svc_create(env, addr_of(&rejected), 0, kPageReadOnly, 0, 0, 5),
                kStatusInvalidHandle);
    WD_CHECK_EQ(rejected, 0ull);
    WD_CHECK_EQ(manager.handle_count(), 0u);

    // Image sections through the resolver.
    std::uint64_t image = 0;
    WD_CHECK_EQ(svc_create(env, addr_of(&image), 0, kPageExecuteRead, abi::kSecImage, 0, 7),
                kStatusSuccess);
    SectionInfo image_info;
    WD_CHECK_EQ(manager.query_section(image, image_info), kStatusSuccess);
    WD_CHECK_EQ(image_info.kind, SectionKind::Image);
    WD_CHECK_EQ(image_info.maximum_size, 8192ull);
    WD_CHECK_EQ(image_info.file_size, 5000ull);
    WD_CHECK_EQ(image_info.page_protection, kPageExecuteRead);

    base = 0;
    view_size = 0;
    WD_CHECK_EQ(svc_map(env, image, base, view_size, &offset, abi::kMemCommit, kPageReadOnly),
                kStatusSuccess);
    ViewInfo image_view;
    WD_CHECK_EQ(manager.query_view(base, image_view), kStatusSuccess);
    WD_CHECK_EQ(image_view.kind, SectionKind::Image);
    WD_CHECK_EQ(image_view.page_protection, kPageExecuteRead);
    WD_CHECK_EQ(image_view.requested_protection, kPageReadOnly);
    WD_CHECK_EQ(env.kernel.address_space().query(base, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.type, kMemImage);
    WD_CHECK_EQ(memory.protection, kPageExecuteRead);
    std::uint8_t bytes8[8] = {};
    WD_CHECK_EQ(manager.read_view(base, 0, bytes8, sizeof(bytes8)), kStatusSuccess);
    WD_CHECK(bytes_equal(bytes8, state.bytes.data(), sizeof(bytes8)));
    WD_CHECK_EQ(manager.write_view(base, 0, bytes8, sizeof(bytes8)), kStatusAccessViolation);
    WD_CHECK_EQ(svc_unmap(env, base), kStatusSuccess);

    // SEC_IMAGE requires MaximumSize == 0.
    std::uint64_t bad_image = 0;
    WD_CHECK_EQ(svc_create(env, addr_of(&bad_image), addr_of(&max_size_4096), kPageExecuteRead,
                           abi::kSecImage, 0, 7),
                kStatusInvalidParameter);
    WD_CHECK_EQ(svc_create(env, addr_of(&bad_image), 0, kPageReadOnly, abi::kSecImage, 0, 7),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(svc_create(env, addr_of(&bad_image), 0, kPageExecuteRead,
                           abi::kSecImage | abi::kSecReserve, 0, 7),
                kStatusNotSupported);
    WD_CHECK_EQ(bad_image, 0ull);

    // SEC_IMAGE_NO_EXECUTE: read-only image.
    std::uint64_t no_exec = 0;
    WD_CHECK_EQ(svc_create(env, addr_of(&no_exec), 0, kPageReadOnly,
                           abi::kSecImage | abi::kSecNoCache, 0, 7),
                kStatusSuccess);
    SectionInfo no_exec_info;
    WD_CHECK_EQ(manager.query_section(no_exec, no_exec_info), kStatusSuccess);
    WD_CHECK_EQ(no_exec_info.kind, SectionKind::Image);
    WD_CHECK_EQ(no_exec_info.page_protection, kPageReadOnly);
    base = 0;
    view_size = 0;
    WD_CHECK_EQ(svc_map(env, no_exec, base, view_size, &offset, abi::kMemCommit,
                        kPageExecuteReadWrite),
                kStatusSectionProtection);
    WD_CHECK_EQ(svc_map(env, no_exec, base, view_size, &offset, abi::kMemCommit,
                        kPageReadWrite),
                kStatusSectionProtection);
    WD_CHECK_EQ(svc_map(env, no_exec, base, view_size, &offset, abi::kMemCommit,
                        kPageNoAccess),
                kStatusSectionProtection);
    WD_CHECK_EQ(svc_map(env, no_exec, base, view_size, &offset, abi::kMemCommit,
                        kPageReadOnly),
                kStatusSuccess);
    WD_CHECK_EQ(env.kernel.address_space().query(base, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.type, kMemImage);
    WD_CHECK_EQ(memory.protection, kPageReadOnly);
    WD_CHECK_EQ(manager.write_view(base, 0, bytes8, sizeof(bytes8)), kStatusAccessViolation);
    WD_CHECK_EQ(svc_unmap(env, base), kStatusSuccess);

    WD_CHECK_EQ(manager.close_handle(image), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(no_exec), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
    WD_CHECK_EQ(manager.view_count(), 0u);

    // A kernel without a resolver answers every non-zero FileHandle with
    // STATUS_INVALID_HANDLE, while pagefile sections still work.
    ServiceEnv bare;
    std::uint64_t bare_file = 0;
    WD_CHECK_EQ(svc_create(bare, addr_of(&bare_file), 0, kPageReadOnly, 0, 0, 7),
                kStatusInvalidHandle);
    std::uint64_t bare_page = 0;
    WD_CHECK_EQ(svc_create(bare, addr_of(&bare_page), addr_of(&max_size_4096), kPageReadOnly, 0,
                           0, 0),
                kStatusSuccess);
    WD_CHECK(bare_page >= kSectionHandleBase);
    WD_CHECK_EQ(bare.services.manager().close_handle(bare_page), kStatusSuccess);
    WD_CHECK_EQ(bare.services.manager().section_count(), 0u);
}

WD_TEST(section_service_error_writeback_and_validation) {
    ServiceEnv env;
    SectionManager& manager = env.services.manager();
    std::uint64_t handle = 0;
    std::uint64_t max_size = 8192;
    WD_CHECK_EQ(svc_create(env, addr_of(&handle), addr_of(&max_size), kPageReadWrite, 0, 0, 0),
                kStatusSuccess);

    // Failed maps leave the caller's in/out values untouched.
    std::uint64_t base = 0xDEADBEEFull;
    std::uint64_t view_size = 0xCAFEull;
    std::uint64_t offset = 0;
    WD_CHECK_EQ(svc_map(env, handle, base, view_size, &offset, abi::kMemCommit | abi::kMemReserve,
                        kPageReadWrite),
                kStatusNotSupported);
    WD_CHECK_EQ(base, 0xDEADBEEFull);
    WD_CHECK_EQ(view_size, 0xCAFEull);
    WD_CHECK_EQ(env.services.manager().view_count(), 0u);
    WD_CHECK_EQ(svc_map(env, handle, base, view_size, &offset, abi::kMemCommit, 0x100),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(base, 0xDEADBEEFull);
    WD_CHECK_EQ(view_size, 0xCAFEull);
    WD_CHECK_EQ(svc_map(env, 0x9999, base, view_size, &offset, abi::kMemCommit, kPageReadWrite),
                kStatusInvalidHandle);
    WD_CHECK_EQ(base, 0xDEADBEEFull);
    WD_CHECK_EQ(view_size, 0xCAFEull);
    WD_CHECK_EQ(manager.view_count(), 0u);

    // A successful map writes back the rounded view size and the base.
    base = 0;
    view_size = 1;
    offset = 0;
    WD_CHECK_EQ(svc_map(env, handle, base, view_size, &offset, abi::kMemCommit, kPageReadWrite),
                kStatusSuccess);
    WD_CHECK_EQ(base, kMinAddress);
    WD_CHECK_EQ(view_size, 4096ull);
    WD_CHECK_EQ(offset, 0ull);
    ViewInfo info;
    WD_CHECK_EQ(manager.query_view(base, info), kStatusSuccess);
    WD_CHECK_EQ(info.size, 4096ull);
    WD_CHECK_EQ(info.committed_size, 4096ull);
    WD_CHECK_EQ(info.section_offset, 0ull);
    WD_CHECK_EQ(manager.view_count(), 1u);

    // SectionOffset is written back and used.
    base = 0;
    view_size = 0;
    offset = 4096;
    WD_CHECK_EQ(svc_map(env, handle, base, view_size, &offset, abi::kMemCommit, kPageReadWrite),
                kStatusSuccess);
    WD_CHECK_EQ(base, 0x20000ull);
    WD_CHECK_EQ(view_size, 4096ull);
    WD_CHECK_EQ(offset, 4096ull);
    WD_CHECK_EQ(manager.query_view(base, info), kStatusSuccess);
    WD_CHECK_EQ(info.section_offset, 4096ull);

    // Null SectionOffset pointer is accepted.
    base = 0;
    view_size = 0;
    WD_CHECK_EQ(svc_map(env, handle, base, view_size, nullptr, abi::kMemCommit, kPageReadWrite),
                kStatusSuccess);
    WD_CHECK_EQ(base, 0x30000ull);
    WD_CHECK_EQ(manager.view_count(), 3u);

    // Null BaseAddress / ViewSize output pointers are invalid parameters.
    std::uint64_t stack[2] = {abi::kMemCommit, kPageReadWrite};
    {
        std::uint64_t size_only = 0;
        const std::array<std::uint64_t, 8> args = {
            handle, kCurrentProcessHandle, 0, 0, 0, 0, addr_of(&size_only), abi::kViewShare};
        WD_CHECK_EQ(invoke(env.kernel, kSsnMapView, args, addr_of(stack)),
                    kStatusInvalidParameter);
        std::uint64_t base_only = 0;
        const std::array<std::uint64_t, 8> args2 = {
            handle, kCurrentProcessHandle, addr_of(&base_only), 0, 0, 0, 0, abi::kViewShare};
        WD_CHECK_EQ(invoke(env.kernel, kSsnMapView, args2, addr_of(stack)),
                    kStatusInvalidParameter);
    }
    WD_CHECK_EQ(manager.view_count(), 3u);

    // NtCreateSection argument validation. Failures never allocate a handle.
    std::uint64_t none = 0;
    WD_CHECK_EQ(svc_create(env, 0, addr_of(&max_size), kPageReadWrite, 0, 0, 0),
                kStatusInvalidParameter);
    WD_CHECK_EQ(svc_create(env, addr_of(&none), addr_of(&max_size), 0x100, 0, 0, 0),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(svc_create(env, addr_of(&none), addr_of(&max_size), kPageReadWrite,
                           abi::kSecImage, 0, 0),
                kStatusInvalidParameter);
    WD_CHECK_EQ(svc_create(env, addr_of(&none), addr_of(&max_size), kPageReadWrite,
                           abi::kSecReserve, 0, 0),
                kStatusNotSupported);
    WD_CHECK_EQ(svc_create(env, addr_of(&none), addr_of(&max_size), kPageReadWrite,
                           0x10u, 0, 0),
                kStatusNotSupported);
    WD_CHECK_EQ(svc_create(env, addr_of(&none), 0, kPageReadWrite, 0, 0, 0),
                kStatusInvalidParameter);  // null MaximumSize -> 0
    const std::int64_t negative = -1;
    WD_CHECK_EQ(svc_create(env, addr_of(&none), addr_of(&negative), kPageReadWrite, 0, 0, 0),
                kStatusInvalidParameter);
    WD_CHECK_EQ(none, 0ull);
    WD_CHECK_EQ(manager.handle_count(), 1u);

    // OBJECT_ATTRIBUTES validation.
    GuestName bad_oa(u"\\BaseNamedObjects\\BadOa");
    bad_oa.oa.Length = 44;
    WD_CHECK_EQ(svc_create(env, addr_of(&none), addr_of(&max_size), kPageReadWrite, 0,
                           bad_oa.oa_address(), 0),
                kStatusInvalidParameter);
    bad_oa.oa.Length = abi::kObjectAttributesSize;
    bad_oa.oa.RootDirectory = 0x1000;
    WD_CHECK_EQ(svc_create(env, addr_of(&none), addr_of(&max_size), kPageReadWrite, 0,
                           bad_oa.oa_address(), 0),
                kStatusNotSupported);
    bad_oa.oa.RootDirectory = 0;
    GuestName odd(u"AB");
    odd.us.Length = 3;
    WD_CHECK_EQ(svc_create(env, addr_of(&none), addr_of(&max_size), kPageReadWrite, 0,
                           odd.oa_address(), 0),
                kStatusObjectNameInvalid);
    odd.us.Length = 2;
    odd.us.MaximumLength = 1;  // MaximumLength < Length
    WD_CHECK_EQ(svc_create(env, addr_of(&none), addr_of(&max_size), kPageReadWrite, 0,
                           odd.oa_address(), 0),
                kStatusObjectNameInvalid);
    std::u16string with_nul;
    with_nul.push_back(u'a');
    with_nul.push_back(u'\0');
    with_nul.push_back(u'b');
    GuestName nul_name(with_nul);
    WD_CHECK_EQ(svc_create(env, addr_of(&none), addr_of(&max_size), kPageReadWrite, 0,
                           nul_name.oa_address(), 0),
                kStatusObjectNameInvalid);
    WD_CHECK_EQ(svc_open(env, addr_of(&none), nul_name.oa_address()),
                kStatusObjectNameInvalid);
    WD_CHECK_EQ(svc_open(env, 0, 0), kStatusInvalidParameter);
    // An OA with a null ObjectName pointer is an unnamed open -> NOT_FOUND.
    bad_oa.oa.ObjectName = 0;
    WD_CHECK_EQ(svc_open(env, addr_of(&none), bad_oa.oa_address()),
                kStatusObjectNameNotFound);
    // The same OA layout with a valid name is accepted.
    GuestName good(u"\\BaseNamedObjects\\GoodOa");
    WD_CHECK_EQ(svc_create(env, addr_of(&none), addr_of(&max_size), kPageReadWrite, 0,
                           good.oa_address(), 0),
                kStatusSuccess);
    WD_CHECK(none >= kSectionHandleBase);

    // Shared section is named; the failed creates left it untouched.
    SectionInfo section_info;
    WD_CHECK_EQ(manager.query_section(handle, section_info), kStatusSuccess);
    WD_CHECK_EQ(section_info.name, std::u16string());
    SectionInfo good_info;
    WD_CHECK_EQ(manager.query_section(none, good_info), kStatusSuccess);
    WD_CHECK_EQ(good_info.name, std::u16string(u"\\basenamedobjects\\goodoa"));

    // Cleanup.
    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(none), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(4), kStatusInvalidHandle);
}

WD_TEST(section_service_nested_bindings_restore_previous) {
    // Drive the four handlers through a plain SyscallTable/SvcTrap so the
    // manual SectionServices bindings (not NtKernel::dispatch) decide the SP.
    NtKernel kernel;
    SectionServices& services = kernel.section_services();
    SectionManager& manager = services.manager();
    SyscallTable table;
    services.register_handlers(table);
    const std::vector<ServiceExport> exports = {
        {"NtCreateSection", kSsnCreateSection},
        {"NtOpenSection", kSsnOpenSection},
        {"NtMapViewOfSection", kSsnMapView},
        {"NtUnmapViewOfSection", kSsnUnmapView},
    };
    const auto image = make_service_image(exports, "ntdll.dll");
    WD_CHECK(image.has_value());
    if (!image) {
        return;
    }
    (void)table.bind_image(*image, "ntdll.dll");
    SvcTrap trap(table);
    auto invoke_raw = [&trap](std::uint16_t service, const std::array<std::uint64_t, 8>& args) {
        TrapFrame frame{};
        for (std::size_t i = 0; i < args.size(); ++i) {
            frame.x[i] = args[i];
        }
        frame.x[30] = 0xAB000000u;
        frame.pc = 0x400000u;
        (void)trap.dispatch(frame, encode_svc(service));
        return static_cast<std::uint32_t>(frame.x[0]);
    };

    std::uint64_t handle = 0;
    std::uint64_t max_size = 8192;
    {
        auto binding = services.bind(0);
        WD_CHECK_EQ(invoke_raw(kSsnCreateSection,
                               {addr_of(&handle), abi::kSectionAllAccess, 0,
                                addr_of(&max_size), kPageReadWrite, 0, 0, 0}),
                    kStatusSuccess);
    }
    WD_CHECK(handle >= kSectionHandleBase);

    std::uint64_t outer_stack[2] = {abi::kMemCommit, kPageReadWrite};
    std::uint64_t inner_stack[2] = {abi::kMemCommit, kPageReadOnly};
    std::uint64_t base = 0;
    std::uint64_t view_size = 0;
    std::uint64_t offset = 0;
    const std::array<std::uint64_t, 8> args = {
        handle, kCurrentProcessHandle, addr_of(&base), 0, 0,
        addr_of(&offset), addr_of(&view_size), abi::kViewShare};

    {
        auto outer = services.bind(addr_of(outer_stack));
        WD_CHECK_EQ(invoke_raw(kSsnMapView, args), kStatusSuccess);
        ViewInfo info;
        WD_CHECK_EQ(manager.query_view(base, info), kStatusSuccess);
        WD_CHECK_EQ(info.page_protection, kPageReadWrite);
        WD_CHECK_EQ(info.requested_protection, kPageReadWrite);
        {
            auto inner = services.bind(addr_of(inner_stack));
            base = 0;
            view_size = 0;
            offset = 0;
            WD_CHECK_EQ(invoke_raw(kSsnMapView, args), kStatusSuccess);
            WD_CHECK_EQ(manager.query_view(base, info), kStatusSuccess);
            WD_CHECK_EQ(info.page_protection, kPageReadOnly);
            WD_CHECK_EQ(info.requested_protection, kPageReadOnly);
            const std::uint8_t byte = 0x11;
            WD_CHECK_EQ(manager.write_view(base, 0, &byte, 1), kStatusAccessViolation);
        }
        // The inner binding is gone: the outer binding (and its SP) is active.
        base = 0;
        view_size = 0;
        offset = 0;
        WD_CHECK_EQ(invoke_raw(kSsnMapView, args), kStatusSuccess);
        WD_CHECK_EQ(manager.query_view(base, info), kStatusSuccess);
        WD_CHECK_EQ(info.page_protection, kPageReadWrite);
        WD_CHECK_EQ(info.requested_protection, kPageReadWrite);
    }
    WD_CHECK_EQ(manager.view_count(), 3u);

    // All bindings released: map is NOT_IMPLEMENTED again, while other section
    // services keep working without a binding.
    base = 0;
    view_size = 0;
    WD_CHECK_EQ(invoke_raw(kSsnMapView, args), kStatusNotImplemented);
    WD_CHECK_EQ(manager.view_count(), 3u);
    GuestName name(u"\\BaseNamedObjects\\Nested");
    std::uint64_t second = 0;
    {
        auto binding = services.bind(0);
        WD_CHECK_EQ(invoke_raw(kSsnCreateSection,
                               {addr_of(&second), abi::kSectionAllAccess, name.oa_address(),
                                addr_of(&max_size), kPageReadOnly, 0, 0, 0}),
                    kStatusSuccess);
    }
    WD_CHECK_EQ(manager.close_handle(second), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);
}

WD_TEST(section_service_kernel_binds_guest_sp_per_dispatch) {
    // Through NtKernel, each dispatch binds the kernel's own SectionServices
    // with frame.sp; the binding is released when dispatch returns.
    ServiceEnv env;
    SectionManager& manager = env.services.manager();
    std::uint64_t handle = 0;
    std::uint64_t max_size = 8192;
    WD_CHECK_EQ(svc_create(env, addr_of(&handle), addr_of(&max_size), kPageReadWrite, 0, 0, 0),
                kStatusSuccess);

    std::uint64_t rw_stack[2] = {abi::kMemCommit, kPageReadWrite};
    std::uint64_t ro_stack[2] = {abi::kMemCommit, kPageReadOnly};
    std::uint64_t base = 0;
    std::uint64_t view_size = 0;
    std::uint64_t offset = 0;
    const std::array<std::uint64_t, 8> args = {
        handle, kCurrentProcessHandle, addr_of(&base), 0, 0,
        addr_of(&offset), addr_of(&view_size), abi::kViewShare};
    ViewInfo info;

    WD_CHECK_EQ(invoke(env.kernel, kSsnMapView, args, addr_of(rw_stack)), kStatusSuccess);
    WD_CHECK_EQ(manager.query_view(base, info), kStatusSuccess);
    WD_CHECK_EQ(info.page_protection, kPageReadWrite);

    base = 0;
    view_size = 0;
    offset = 0;
    WD_CHECK_EQ(invoke(env.kernel, kSsnMapView, args, addr_of(ro_stack)), kStatusSuccess);
    WD_CHECK_EQ(manager.query_view(base, info), kStatusSuccess);
    WD_CHECK_EQ(info.page_protection, kPageReadOnly);
    const std::uint8_t byte = 0x11;
    WD_CHECK_EQ(manager.write_view(base, 0, &byte, 1), kStatusAccessViolation);

    // frame.sp == 0: no binding leak from the previous dispatch -> NOT_IMPLEMENTED.
    std::uint64_t saved_base = 0x1234;
    std::uint64_t saved_size = 0x5678;
    const std::array<std::uint64_t, 8> zero_sp_args = {
        handle, kCurrentProcessHandle, addr_of(&saved_base), 0, 0,
        addr_of(&offset), addr_of(&saved_size), abi::kViewShare};
    WD_CHECK_EQ(invoke(env.kernel, kSsnMapView, zero_sp_args), kStatusNotImplemented);
    WD_CHECK_EQ(saved_base, 0x1234ull);
    WD_CHECK_EQ(saved_size, 0x5678ull);
    WD_CHECK_EQ(manager.view_count(), 2u);

    // A later dispatch with a guest stack still succeeds.
    base = 0;
    view_size = 0;
    offset = 0;
    WD_CHECK_EQ(invoke(env.kernel, kSsnMapView, args, addr_of(rw_stack)), kStatusSuccess);
    WD_CHECK_EQ(manager.view_count(), 3u);
    WD_CHECK_EQ(env.services.manager().close_handle(handle), kStatusSuccess);
}

WD_TEST(section_service_unmap_and_process_handle) {
    ServiceEnv env;
    SectionManager& manager = env.services.manager();
    std::uint64_t handle = 0;
    std::uint64_t max_size = 8192;
    WD_CHECK_EQ(svc_create(env, addr_of(&handle), addr_of(&max_size), kPageReadWrite, 0, 0, 0),
                kStatusSuccess);
    std::uint64_t base = 0;
    std::uint64_t view_size = 0;
    std::uint64_t offset = 0;
    WD_CHECK_EQ(svc_map(env, handle, base, view_size, &offset, abi::kMemCommit, kPageReadWrite),
                kStatusSuccess);
    WD_CHECK_EQ(base, kMinAddress);
    WD_CHECK_EQ(manager.view_count(), 1u);

    // Wrong process handle: rejected, view stays.
    WD_CHECK_EQ(svc_unmap(env, base, 0x1234), kStatusInvalidHandle);
    WD_CHECK_EQ(svc_unmap(env, base, 0), kStatusInvalidHandle);
    WD_CHECK_EQ(manager.view_count(), 1u);

    // Addresses outside the view are not mapped views.
    WD_CHECK_EQ(svc_unmap(env, base - 1), kStatusNotMappedView);
    WD_CHECK_EQ(svc_unmap(env, base + 8192), kStatusNotMappedView);
    WD_CHECK_EQ(svc_unmap(env, 0), kStatusNotMappedView);
    WD_CHECK_EQ(manager.view_count(), 1u);

    // Any interior address unmaps the whole view; no binding is needed.
    WD_CHECK_EQ(svc_unmap(env, base + 4096 + 7), kStatusSuccess);
    WD_CHECK_EQ(manager.view_count(), 0u);
    ViewInfo info;
    WD_CHECK_EQ(manager.query_view(base, info), kStatusNotMappedView);
    MemoryInfo memory;
    WD_CHECK_EQ(env.kernel.address_space().query(base, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.state, RegionState::Free);
    WD_CHECK_EQ(memory.type, 0u);
    WD_CHECK_EQ(svc_unmap(env, base), kStatusNotMappedView);
    WD_CHECK_EQ(manager.section_count(), 1u);  // handle still owns the section
    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);

    // Unmapping a stale view whose section handle was already closed still works
    // and drops the section with it.
    std::uint64_t second = 0;
    WD_CHECK_EQ(svc_create(env, addr_of(&second), addr_of(&max_size), kPageReadOnly, 0, 0, 0),
                kStatusSuccess);
    base = 0;
    view_size = 0;
    WD_CHECK_EQ(svc_map(env, second, base, view_size, &offset, abi::kMemCommit, kPageReadOnly),
                kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(second), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 1u);
    WD_CHECK_EQ(svc_unmap(env, base), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
    WD_CHECK_EQ(manager.view_count(), 0u);
}

// ===========================================================================
// SEC_IMAGE: real PE32+ layout (PeExecutable::parse/layout) and protect_view()
// ===========================================================================

WD_TEST(section_image_pe_layout_places_sections_by_rva) {
    AddressSpace space;
    SectionManager manager(space);
    const std::vector<std::uint8_t> file = make_test_pe_bytes();
    WD_CHECK_EQ(file.size(), static_cast<std::size_t>(kFileSize));

    std::uint64_t handle = 0;
    WD_CHECK_EQ(manager.create_file_section(file, 0, 0, kPageExecuteRead, abi::kSecImage,
                                            &handle),
                kStatusSuccess);
    SectionInfo section;
    WD_CHECK_EQ(manager.query_section(handle, section), kStatusSuccess);
    WD_CHECK_EQ(section.kind, SectionKind::Image);
    WD_CHECK_EQ(section.maximum_size, 0x5000ull);
    WD_CHECK_EQ(section.file_size, 0x1200ull);
    WD_CHECK_EQ(section.file_offset, 0ull);
    WD_CHECK_EQ(section.page_protection, kPageExecuteRead);

    ViewInfo view;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageExecuteRead), &view), kStatusSuccess);
    WD_CHECK_EQ(view.size, 0x5000ull);
    WD_CHECK_EQ(view.page_protection, kPageExecuteRead);
    WD_CHECK_EQ(view.section_offset, 0ull);

    // Read the whole image: headers at RVA 0, .rdata raw bytes at RVA 0x1000,
    // zero-filled gaps between the headers and the section and after the raw
    // bytes up to SizeOfImage.
    std::vector<std::uint8_t> image(0x5000, 0xCD);
    WD_CHECK_EQ(manager.read_view(view.base_address, 0, image.data(), image.size()),
                kStatusSuccess);
    WD_CHECK(bytes_equal(image.data(), file.data(), 0x200));
    WD_CHECK(bytes_equal(image.data() + 0x1000, file.data() + 0x200, 0x1000));
    WD_CHECK(bytes_equal(image.data() + kExportRva, file.data() + kExportDirectoryRaw,
                         kExportSize));
    bool gap_zero = true;
    for (std::size_t i = 0x200; i < 0x1000; ++i) {
        if (image[i] != 0) {
            gap_zero = false;
        }
    }
    WD_CHECK(gap_zero);
    bool tail_zero = true;
    for (std::size_t i = 0x2000; i < 0x5000; ++i) {
        if (image[i] != 0) {
            tail_zero = false;
        }
    }
    WD_CHECK(tail_zero);

    // The export stub at RVA 0x1300 ("svc #42" followed by ret) is visible at
    // its RVA, i.e. the section's raw bytes arrived at VirtualAddress 0x1000.
    std::uint8_t stub[4] = {};
    WD_CHECK_EQ(manager.read_view(view.base_address, kRvaAlpha, stub, sizeof(stub)),
                kStatusSuccess);
    for (std::size_t i = 0; i < sizeof(stub); ++i) {
        WD_CHECK_EQ(stub[i], file[kCodeRaw + i]);
    }
    WD_CHECK_EQ(stub[3], 0xD4u);  // ARM64 SVC encoding

    // The whole image is committed as MEM_IMAGE with the section protection.
    MemoryInfo memory;
    WD_CHECK_EQ(space.query(view.base_address, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.state, RegionState::Commit);
    WD_CHECK_EQ(memory.type, kMemImage);
    WD_CHECK_EQ(memory.region_size, 0x5000ull);
    WD_CHECK_EQ(memory.protection, kPageExecuteRead);

    WD_CHECK_EQ(manager.unmap_view(view.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);
}

WD_TEST(section_image_pe_layout_differs_from_flat_file_section) {
    AddressSpace space;
    SectionManager manager(space);
    const std::vector<std::uint8_t> file = make_test_pe_bytes();

    // Same bytes as SEC_FILE: flat copy, size = file length rounded to a page.
    std::uint64_t flat_handle = 0;
    WD_CHECK_EQ(manager.create_file_section(file, 0, 0, kPageReadOnly, abi::kSecFile,
                                            &flat_handle),
                kStatusSuccess);
    SectionInfo flat_section;
    WD_CHECK_EQ(manager.query_section(flat_handle, flat_section), kStatusSuccess);
    WD_CHECK_EQ(flat_section.kind, SectionKind::File);
    WD_CHECK_EQ(flat_section.maximum_size, 0x2000ull);
    WD_CHECK_EQ(flat_section.file_size, 0x1200ull);
    ViewInfo flat_view;
    WD_CHECK_EQ(manager.map_view(request_for(flat_handle, kPageReadOnly), &flat_view),
                kStatusSuccess);
    WD_CHECK_EQ(flat_view.size, 0x2000ull);
    std::vector<std::uint8_t> flat(0x2000, 0xCD);
    WD_CHECK_EQ(manager.read_view(flat_view.base_address, 0, flat.data(), flat.size()),
                kStatusSuccess);
    WD_CHECK(bytes_equal(flat.data(), file.data(), 0x1200));
    // Flat at 0x1000 is the file's own byte 0x1000, not the RVA 0x1000 section
    // bytes that the image layout places there.
    WD_CHECK_EQ(flat[0x1000], file[0x1000]);
    WD_CHECK(flat[0x1000] != file[kCodeRaw]);

    // SEC_IMAGE over a non-zero file_offset parses the effective slice only.
    std::vector<std::uint8_t> prefixed(0x200, 0xEE);
    prefixed.insert(prefixed.end(), file.begin(), file.end());
    std::uint64_t image_handle = 0;
    WD_CHECK_EQ(manager.create_file_section(prefixed, 0x200, 0, kPageExecuteRead,
                                            abi::kSecImage, &image_handle),
                kStatusSuccess);
    SectionInfo image_section;
    WD_CHECK_EQ(manager.query_section(image_handle, image_section), kStatusSuccess);
    WD_CHECK_EQ(image_section.kind, SectionKind::Image);
    WD_CHECK_EQ(image_section.maximum_size, 0x5000ull);
    WD_CHECK_EQ(image_section.file_size, 0x1200ull);
    WD_CHECK_EQ(image_section.file_offset, 0x200ull);
    ViewInfo image_view;
    WD_CHECK_EQ(manager.map_view(request_for(image_handle, kPageExecuteRead), &image_view),
                kStatusSuccess);
    std::uint8_t first[2] = {};
    WD_CHECK_EQ(manager.read_view(image_view.base_address, 0, first, sizeof(first)),
                kStatusSuccess);
    WD_CHECK_EQ(first[0], file[0]);
    WD_CHECK_EQ(first[1], file[1]);
    std::uint8_t stub[4] = {};
    WD_CHECK_EQ(manager.read_view(image_view.base_address, kRvaBeta, stub, sizeof(stub)),
                kStatusSuccess);
    for (std::size_t i = 0; i < sizeof(stub); ++i) {
        WD_CHECK_EQ(stub[i], file[kCodeRaw + 0x50 + i]);
    }
    WD_CHECK_EQ(manager.unmap_view(image_view.base_address), kStatusSuccess);

    // Truncated PE bytes (headers only, no section table) are not a supported
    // image: the image section falls back to the flat layout.
    std::vector<std::uint8_t> truncated(file.begin(), file.begin() + 0x200);
    std::uint64_t fallback_handle = 0;
    WD_CHECK_EQ(manager.create_file_section(truncated, 0, 0, kPageExecuteRead,
                                            abi::kSecImage, &fallback_handle),
                kStatusSuccess);
    SectionInfo fallback_section;
    WD_CHECK_EQ(manager.query_section(fallback_handle, fallback_section), kStatusSuccess);
    WD_CHECK_EQ(fallback_section.kind, SectionKind::Image);
    WD_CHECK_EQ(fallback_section.maximum_size, 0x1000ull);
    WD_CHECK_EQ(fallback_section.file_size, 0x200ull);
    ViewInfo fallback_view;
    WD_CHECK_EQ(manager.map_view(request_for(fallback_handle, kPageExecuteRead),
                                 &fallback_view),
                kStatusSuccess);
    std::vector<std::uint8_t> fallback(0x1000, 0xCD);
    WD_CHECK_EQ(manager.read_view(fallback_view.base_address, 0, fallback.data(),
                                  fallback.size()),
                kStatusSuccess);
    WD_CHECK(bytes_equal(fallback.data(), truncated.data(), truncated.size()));
    bool fallback_tail_zero = true;
    for (std::size_t i = 0x200; i < 0x1000; ++i) {
        if (fallback[i] != 0) {
            fallback_tail_zero = false;
        }
    }
    WD_CHECK(fallback_tail_zero);

    WD_CHECK_EQ(manager.unmap_view(flat_view.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(fallback_view.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(flat_handle), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(image_handle), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(fallback_handle), kStatusSuccess);
}

WD_TEST(section_protect_view_validates_and_updates_page_ranges) {
    AddressSpace space;
    SectionManager manager(space);
    std::uint64_t handle = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, 0x4000, 0, &handle),
                kStatusSuccess);
    ViewInfo view;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadWrite), &view), kStatusSuccess);
    WD_CHECK_EQ(view.size, 0x4000ull);
    WD_CHECK_EQ(view.committed_size, 0x4000ull);

    // Subrange protection: base+0x1000, size 0x1234 rounds to pages 1..2.
    std::uint64_t base = view.base_address + kPage;
    std::uint64_t size = 0x1234;
    std::uint32_t old = 0;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadOnly, &old), kStatusSuccess);
    WD_CHECK_EQ(base, view.base_address + kPage);
    WD_CHECK_EQ(size, 2 * kPage);
    WD_CHECK_EQ(old, kPageReadWrite);
    ViewInfo info;
    WD_CHECK_EQ(manager.query_view(view.base_address, info), kStatusSuccess);
    WD_CHECK_EQ(info.page_protection, kPageReadOnly);
    WD_CHECK_EQ(info.requested_protection, kPageReadOnly);

    // The AddressSpace now carries three regions: RW page 0, RO pages 1..2,
    // RW page 3. MemoryInfo reports each page's effective protection.
    MemoryInfo page;
    WD_CHECK_EQ(space.query(view.base_address, page), kStatusSuccess);
    WD_CHECK_EQ(page.protection, kPageReadWrite);
    WD_CHECK_EQ(page.region_size, kPage);
    WD_CHECK_EQ(page.type, kMemMapped);
    WD_CHECK_EQ(page.state, RegionState::Commit);
    WD_CHECK_EQ(space.query(view.base_address + kPage, page), kStatusSuccess);
    WD_CHECK_EQ(page.protection, kPageReadOnly);
    WD_CHECK_EQ(page.region_size, 2 * kPage);
    WD_CHECK_EQ(space.query(view.base_address + 2 * kPage, page), kStatusSuccess);
    WD_CHECK_EQ(page.protection, kPageReadOnly);
    WD_CHECK_EQ(page.region_size, 2 * kPage);
    WD_CHECK_EQ(space.query(view.base_address + 3 * kPage, page), kStatusSuccess);
    WD_CHECK_EQ(page.protection, kPageReadWrite);
    WD_CHECK_EQ(page.region_size, kPage);

    // Guest accesses follow the per-page protections.
    const std::uint8_t pattern[4] = {0x21, 0x22, 0x23, 0x24};
    std::uint8_t probe[8] = {};
    WD_CHECK_EQ(manager.write_view(view.base_address, 0, pattern, sizeof(pattern)),
                kStatusSuccess);
    WD_CHECK_EQ(manager.write_view(view.base_address + kPage, 0, pattern, sizeof(pattern)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.write_view(view.base_address + 2 * kPage, 0, pattern,
                                   sizeof(pattern)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.write_view(view.base_address + 3 * kPage, 0, pattern,
                                   sizeof(pattern)),
                kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(view.base_address + kPage, 0, probe, sizeof(probe)),
                kStatusSuccess);
    for (std::uint8_t byte : probe) {
        WD_CHECK_EQ(byte, 0u);
    }
    // A write starting on the writable page 0 and ending on the read-only
    // page 1 is denied before any byte changes.
    WD_CHECK_EQ(manager.write_view(view.base_address + kPage - 2, 0, pattern,
                                   sizeof(pattern)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.read_view(view.base_address + kPage - 2, 0, probe, 2),
                kStatusSuccess);
    WD_CHECK_EQ(probe[0], 0u);
    WD_CHECK_EQ(probe[1], 0u);

    // Unaligned base rounds down, small size rounds up; old is the first page.
    base = view.base_address + 0x105;
    size = 0x10;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageNoAccess, &old), kStatusSuccess);
    WD_CHECK_EQ(base, view.base_address);
    WD_CHECK_EQ(size, kPage);
    WD_CHECK_EQ(old, kPageReadWrite);
    WD_CHECK_EQ(manager.write_view(view.base_address, 0, pattern, sizeof(pattern)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.read_view(view.base_address, 0, probe, sizeof(probe)),
                kStatusAccessViolation);

    // Protecting the whole view back to READWRITE restores one merged region;
    // the old protection is page 0's current value (NOACCESS).
    base = view.base_address;
    size = view.size;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadWrite, &old), kStatusSuccess);
    WD_CHECK_EQ(base, view.base_address);
    WD_CHECK_EQ(size, view.size);
    WD_CHECK_EQ(old, kPageNoAccess);
    WD_CHECK_EQ(space.query(view.base_address + 3 * kPage, page), kStatusSuccess);
    WD_CHECK_EQ(page.protection, kPageReadWrite);
    WD_CHECK_EQ(page.region_size, view.size);
    WD_CHECK_EQ(manager.write_view(view.base_address, 0, pattern, sizeof(pattern)),
                kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(view.base_address + kPage, 0, probe, sizeof(probe)),
                kStatusSuccess);

    // A single page can be made NOACCESS: reads, writes and zero-length probes
    // on that page fail, while its neighbours keep working.
    base = view.base_address + kPage;
    size = kPage;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageNoAccess, &old), kStatusSuccess);
    WD_CHECK_EQ(old, kPageReadWrite);
    WD_CHECK_EQ(manager.read_view(view.base_address + kPage, 0, probe, sizeof(probe)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.write_view(view.base_address + kPage, 0, pattern,
                                   sizeof(pattern)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.read_view(view.base_address + kPage, 0, nullptr, 0),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.write_view(view.base_address + kPage, 0, nullptr, 0),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.read_view(view.base_address, 0, probe, sizeof(probe)),
                kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(view.base_address + 2 * kPage, 0, probe, sizeof(probe)),
                kStatusSuccess);

    // Whole-view READONLY and back; old protection tracks the first page.
    base = view.base_address;
    size = view.size;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadOnly, &old), kStatusSuccess);
    WD_CHECK_EQ(old, kPageReadWrite);
    WD_CHECK_EQ(space.query(view.base_address + 3 * kPage, page), kStatusSuccess);
    WD_CHECK_EQ(page.protection, kPageReadOnly);
    WD_CHECK_EQ(page.region_size, view.size);
    WD_CHECK_EQ(manager.write_view(view.base_address, 0, pattern, sizeof(pattern)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.read_view(view.base_address, 0, probe, sizeof(probe)),
                kStatusSuccess);
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadWrite, &old), kStatusSuccess);
    WD_CHECK_EQ(old, kPageReadOnly);

    // Argument validation: null pointers, zero size, invalid protection.
    base = view.base_address;
    size = kPage;
    old = 0xDEADBEEFu;
    WD_CHECK_EQ(manager.protect_view(nullptr, &size, kPageReadOnly, &old),
                kStatusInvalidParameter);
    WD_CHECK_EQ(manager.protect_view(&base, nullptr, kPageReadOnly, &old),
                kStatusInvalidParameter);
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadOnly, nullptr),
                kStatusInvalidParameter);
    std::uint64_t zero_size = 0;
    WD_CHECK_EQ(manager.protect_view(&base, &zero_size, kPageReadOnly, &old),
                kStatusInvalidParameter);
    WD_CHECK_EQ(manager.protect_view(&base, &size, 0x1234u, &old),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(old, 0xDEADBEEFu);
    WD_CHECK_EQ(base, view.base_address);
    WD_CHECK_EQ(size, kPage);

    // Addresses outside any view are NOT_MAPPED_VIEW; ranges leaving the view
    // are NOT_SUPPORTED; neither changes the view or the caller's values.
    base = view.base_address - kGran;
    size = kPage;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageNoAccess, &old),
                kStatusNotMappedView);
    WD_CHECK_EQ(old, 0xDEADBEEFu);
    base = view.base_address + 3 * kPage;
    size = 2 * kPage;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageNoAccess, &old),
                kStatusNotSupported);
    WD_CHECK_EQ(old, 0xDEADBEEFu);
    WD_CHECK_EQ(base, view.base_address + 3 * kPage);
    WD_CHECK_EQ(size, 2 * kPage);
    WD_CHECK_EQ(space.query(view.base_address + 3 * kPage, page), kStatusSuccess);
    WD_CHECK_EQ(page.protection, kPageReadWrite);

    // A READONLY view of a READWRITE section may be reprotected to any
    // protection compatible with the section's maximum (READWRITE), including
    // directly writable, but never to an executable protection because the
    // section is not executable. The failed request reports SECTION_PROTECTION
    // and leaves the view, AddressSpace and *old untouched.
    ViewInfo ro;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadOnly), &ro), kStatusSuccess);
    base = ro.base_address;
    size = kPage;
    old = 0xDEADBEEFu;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageExecuteRead, &old),
                kStatusSectionProtection);
    WD_CHECK_EQ(old, 0xDEADBEEFu);
    WD_CHECK_EQ(base, ro.base_address);
    WD_CHECK_EQ(size, kPage);
    WD_CHECK_EQ(space.query(ro.base_address, page), kStatusSuccess);
    WD_CHECK_EQ(page.protection, kPageReadOnly);
    // READWRITE is compatible with the READWRITE section maximum.
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadWrite, &old), kStatusSuccess);
    WD_CHECK_EQ(old, kPageReadOnly);
    WD_CHECK_EQ(base, ro.base_address);
    WD_CHECK_EQ(size, kPage);
    WD_CHECK_EQ(space.query(ro.base_address, page), kStatusSuccess);
    WD_CHECK_EQ(page.protection, kPageReadWrite);
    std::uint8_t patched[4] = {0x11, 0x22, 0x33, 0x44};
    WD_CHECK_EQ(manager.write_view(ro.base_address, 0, patched, sizeof(patched)),
                kStatusSuccess);
    // NOACCESS is always allowed on a normal section.
    old = 0xDEADBEEFu;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageNoAccess, &old), kStatusSuccess);
    WD_CHECK_EQ(old, kPageReadWrite);
    WD_CHECK_EQ(manager.read_view(ro.base_address, 0, probe, sizeof(probe)),
                kStatusAccessViolation);

    WD_CHECK_EQ(manager.unmap_view(ro.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(view.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
    WD_CHECK_EQ(manager.view_count(), 0u);
}

WD_TEST(section_protect_view_keeps_writecopy_views_private) {
    AddressSpace space;
    SectionManager manager(space);
    const std::vector<std::uint8_t> file = make_pattern(2 * static_cast<std::size_t>(kPage), 0x30);

    // File-backed WRITECOPY section: shared pages hold the file bytes; WRITECOPY
    // and READONLY views are allowed.
    std::uint64_t wc_handle = 0;
    WD_CHECK_EQ(manager.create_file_section(file, 0, 0, kPageWriteCopy, abi::kSecFile,
                                            &wc_handle),
                kStatusSuccess);
    ViewInfo wc;
    ViewInfo ro;
    WD_CHECK_EQ(manager.map_view(request_for(wc_handle, kPageWriteCopy), &wc),
                kStatusSuccess);
    WD_CHECK_EQ(manager.map_view(request_for(wc_handle, kPageReadOnly), &ro),
                kStatusSuccess);

    const std::uint8_t patch1[4] = {0xA1, 0xA2, 0xA3, 0xA4};
    const std::uint8_t patch2[4] = {0xB1, 0xB2, 0xB3, 0xB4};
    std::uint8_t probe[4] = {};
    // Baseline: a WRITECOPY write is private, READONLY sees the file.
    WD_CHECK_EQ(manager.write_view(wc.base_address, 0, patch1, sizeof(patch1)),
                kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(wc.base_address, 0, probe, sizeof(probe)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(probe, patch1, sizeof(probe)));
    WD_CHECK_EQ(manager.read_view(ro.base_address, 0, probe, sizeof(probe)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(probe, file.data(), sizeof(probe)));
    WD_CHECK_EQ(manager.write_view(ro.base_address, 0, patch1, sizeof(patch1)),
                kStatusAccessViolation);

    // The WRITECOPY section maximum permits making the page directly writable
    // (the loader does this for image data pages) ...
    std::uint64_t base = wc.base_address;
    std::uint64_t size = kPage;
    std::uint32_t old = 0;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadWrite, &old), kStatusSuccess);
    WD_CHECK_EQ(base, wc.base_address);
    WD_CHECK_EQ(size, kPage);
    WD_CHECK_EQ(old, kPageWriteCopy);
    MemoryInfo memory;
    WD_CHECK_EQ(space.query(wc.base_address, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.protection, kPageReadWrite);
    WD_CHECK_EQ(memory.type, kMemMapped);
    WD_CHECK_EQ(memory.region_size, kPage);
    ViewInfo wc_info;
    WD_CHECK_EQ(manager.query_view(wc.base_address, wc_info), kStatusSuccess);
    WD_CHECK_EQ(wc_info.page_protection, kPageReadWrite);
    // ... but the view keeps its copy-on-write origin: every write on it stays
    // private and never reaches the shared page or the READONLY view.
    WD_CHECK_EQ(manager.write_view(wc.base_address, 8, patch2, sizeof(patch2)),
                kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(wc.base_address, 8, probe, sizeof(probe)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(probe, patch2, sizeof(probe)));
    WD_CHECK_EQ(manager.read_view(ro.base_address, 8, probe, sizeof(probe)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(probe, file.data() + 8, sizeof(probe)));

    // A second WRITECOPY view made directly writable gets its own private page.
    ViewInfo wc2;
    WD_CHECK_EQ(manager.map_view(request_for(wc_handle, kPageWriteCopy), &wc2),
                kStatusSuccess);
    base = wc2.base_address;
    size = kPage;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadWrite, &old), kStatusSuccess);
    WD_CHECK_EQ(old, kPageWriteCopy);
    const std::uint8_t patch3[4] = {0xC1, 0xC2, 0xC3, 0xC4};
    WD_CHECK_EQ(manager.write_view(wc2.base_address, 16, patch3, sizeof(patch3)),
                kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(wc2.base_address, 16, probe, sizeof(probe)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(probe, patch3, sizeof(probe)));
    WD_CHECK_EQ(manager.read_view(wc.base_address, 16, probe, sizeof(probe)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(probe, file.data() + 16, sizeof(probe)));
    WD_CHECK_EQ(manager.read_view(ro.base_address, 16, probe, sizeof(probe)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(probe, file.data() + 16, sizeof(probe)));

    // A READONLY view of a WRITECOPY section can be made directly writable as
    // well; its writes also stay private to that view.
    base = ro.base_address;
    size = kPage;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadWrite, &old), kStatusSuccess);
    WD_CHECK_EQ(old, kPageReadOnly);
    const std::uint8_t patch4[4] = {0xD1, 0xD2, 0xD3, 0xD4};
    WD_CHECK_EQ(manager.write_view(ro.base_address, 24, patch4, sizeof(patch4)),
                kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(ro.base_address, 24, probe, sizeof(probe)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(probe, patch4, sizeof(probe)));
    WD_CHECK_EQ(manager.read_view(wc.base_address, 24, probe, sizeof(probe)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(probe, file.data() + 24, sizeof(probe)));
    WD_CHECK_EQ(manager.read_view(wc2.base_address, 24, probe, sizeof(probe)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(probe, file.data() + 24, sizeof(probe)));

    // NOACCESS still governs a directly-writable page.
    base = wc.base_address;
    size = kPage;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageNoAccess, &old), kStatusSuccess);
    WD_CHECK_EQ(old, kPageReadWrite);
    WD_CHECK_EQ(manager.write_view(wc.base_address, 0, patch1, sizeof(patch1)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.read_view(wc.base_address, 0, probe, sizeof(probe)),
                kStatusAccessViolation);

    // EXECUTE_WRITECOPY section maximum: after EXECUTE_READWRITE, writes on the
    // EWC view stay private while an EXECUTE_READ view keeps the file bytes.
    std::uint64_t ewc_handle = 0;
    WD_CHECK_EQ(manager.create_file_section(file, 0, 0, kPageExecuteWriteCopy, abi::kSecFile,
                                            &ewc_handle),
                kStatusSuccess);
    ViewInfo ewc;
    ViewInfo er;
    WD_CHECK_EQ(manager.map_view(request_for(ewc_handle, kPageExecuteWriteCopy), &ewc),
                kStatusSuccess);
    WD_CHECK_EQ(manager.map_view(request_for(ewc_handle, kPageExecuteRead), &er),
                kStatusSuccess);
    base = ewc.base_address;
    size = kPage;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageExecuteReadWrite, &old),
                kStatusSuccess);
    WD_CHECK_EQ(old, kPageExecuteWriteCopy);
    const std::uint8_t patch5[4] = {0xE1, 0xE2, 0xE3, 0xE4};
    WD_CHECK_EQ(manager.write_view(ewc.base_address, 32, patch5, sizeof(patch5)),
                kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(ewc.base_address, 32, probe, sizeof(probe)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(probe, patch5, sizeof(probe)));
    WD_CHECK_EQ(manager.read_view(er.base_address, 32, probe, sizeof(probe)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(probe, file.data() + 32, sizeof(probe)));

    WD_CHECK_EQ(manager.unmap_view(wc.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(wc2.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(ro.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(ewc.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(er.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(wc_handle), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(ewc_handle), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
    WD_CHECK_EQ(manager.view_count(), 0u);
}

WD_TEST(section_protect_view_adjusts_image_pages) {
    AddressSpace space;
    SectionManager manager(space);
    const std::vector<std::uint8_t> file = make_test_pe_bytes();
    std::uint64_t handle = 0;
    WD_CHECK_EQ(manager.create_file_section(file, 0, 0, kPageExecuteRead, abi::kSecImage,
                                            &handle),
                kStatusSuccess);
    ViewInfo view;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageExecuteRead), &view),
                kStatusSuccess);
    WD_CHECK_EQ(view.size, 0x5000ull);

    // The image loader maps the whole image with the section protection, then
    // adjusts pages: the code page (RVA 0x1000) becomes directly writable and
    // the headers page becomes READONLY.
    std::uint64_t base = view.base_address + kPage;
    std::uint64_t size = kPage;
    std::uint32_t old = 0;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageExecuteReadWrite, &old),
                kStatusSuccess);
    WD_CHECK_EQ(old, kPageExecuteRead);
    base = view.base_address;
    size = kPage;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadOnly, &old), kStatusSuccess);
    WD_CHECK_EQ(old, kPageExecuteRead);

    MemoryInfo memory;
    WD_CHECK_EQ(space.query(view.base_address, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.protection, kPageReadOnly);
    WD_CHECK_EQ(memory.type, kMemImage);
    WD_CHECK_EQ(memory.region_size, kPage);
    WD_CHECK_EQ(space.query(view.base_address + kPage, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.protection, kPageExecuteReadWrite);
    WD_CHECK_EQ(memory.type, kMemImage);
    WD_CHECK_EQ(memory.region_size, kPage);
    WD_CHECK_EQ(space.query(view.base_address + 2 * kPage, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.protection, kPageExecuteRead);
    WD_CHECK_EQ(memory.type, kMemImage);
    WD_CHECK_EQ(memory.region_size, 3 * kPage);

    const std::uint8_t patch[4] = {0x77, 0x66, 0x55, 0x44};
    std::uint8_t probe[4] = {};
    // Headers are read-only; the code page is writable; untouched pages keep
    // EXECUTE_READ (readable, not writable).
    WD_CHECK_EQ(manager.write_view(view.base_address + 0x40, 0, patch, sizeof(patch)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.read_view(view.base_address + 0x40, 0, probe, sizeof(probe)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(probe, file.data() + 0x40, sizeof(probe)));
    WD_CHECK_EQ(manager.write_view(view.base_address, kRvaAlpha, patch, sizeof(patch)),
                kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(view.base_address, kRvaAlpha, probe, sizeof(probe)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(probe, patch, sizeof(probe)));
    WD_CHECK_EQ(manager.write_view(view.base_address, 0x2000, patch, sizeof(patch)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.write_view(view.base_address + 2 * kPage, 0, patch,
                                   sizeof(patch)),
                kStatusAccessViolation);
    // A write crossing from the read-only headers into the writable code page
    // is denied before any byte changes.
    WD_CHECK_EQ(manager.write_view(view.base_address + kPage - 2, 0, patch,
                                   sizeof(patch)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.read_view(view.base_address + kPage - 2, 0, probe, 2),
                kStatusSuccess);
    WD_CHECK_EQ(probe[0], 0u);
    WD_CHECK_EQ(probe[1], 0u);

    // Make the code page NOACCESS: guest reads/writes fail, but the host-facing
    // backing read still returns the bytes and accepts any address inside the
    // view.
    base = view.base_address + kPage;
    size = kPage;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageNoAccess, &old), kStatusSuccess);
    WD_CHECK_EQ(old, kPageExecuteReadWrite);
    std::uint8_t backing[4] = {};
    WD_CHECK_EQ(manager.read_view(view.base_address + kRvaAlpha, 0, probe, sizeof(probe)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.write_view(view.base_address + kRvaAlpha, 0, patch,
                                   sizeof(patch)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.read_view_backing(view.base_address + kRvaAlpha, 0, backing,
                                          sizeof(backing)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(backing, patch, sizeof(backing)));
    WD_CHECK_EQ(manager.read_view_backing(view.base_address, kRvaAlpha, backing,
                                          sizeof(backing)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(backing, patch, sizeof(backing)));

    // EXECUTE-only page: guest reads are denied, backing reads still work.
    base = view.base_address + 2 * kPage;
    size = kPage;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageExecute, &old), kStatusSuccess);
    WD_CHECK_EQ(old, kPageExecuteRead);
    WD_CHECK_EQ(manager.read_view(view.base_address + 2 * kPage, 0, probe, sizeof(probe)),
                kStatusAccessViolation);
    std::uint8_t zero_backing[8] = {1, 1, 1, 1, 1, 1, 1, 1};
    WD_CHECK_EQ(manager.read_view_backing(view.base_address + 0x2000, 0, zero_backing,
                                          sizeof(zero_backing)),
                kStatusSuccess);
    for (std::uint8_t byte : zero_backing) {
        WD_CHECK_EQ(byte, 0u);
    }
    // Backing bounds and buffer validation match read_view.
    WD_CHECK_EQ(manager.read_view_backing(view.base_address, view.size, backing, 1),
                kStatusInvalidViewSize);
    WD_CHECK_EQ(manager.read_view_backing(view.base_address, 0, nullptr, 1),
                kStatusInvalidParameter);
    WD_CHECK_EQ(manager.read_view_backing(view.base_address - kPage, 0, backing, 1),
                kStatusNotMappedView);
    WD_CHECK_EQ(manager.read_view_backing(view.base_address + view.size, 0, backing, 1),
                kStatusNotMappedView);

    // Host-style whole-image materialization sees the RVA layout plus the
    // protected-page writes.
    std::vector<std::uint8_t> whole(0x5000, 0xCD);
    WD_CHECK_EQ(manager.read_view_backing(view.base_address, 0, whole.data(), whole.size()),
                kStatusSuccess);
    WD_CHECK(bytes_equal(whole.data(), file.data(), 0x200));
    std::vector<std::uint8_t> expected_page(file.begin() + 0x200, file.begin() + 0x1200);
    std::memcpy(expected_page.data() + (kRvaAlpha - 0x1000), patch, sizeof(patch));
    WD_CHECK(bytes_equal(whole.data() + 0x1000, expected_page.data(), expected_page.size()));
    WD_CHECK(bytes_equal(whole.data() + kRvaAlpha, patch, sizeof(patch)));

    // Image views accept executable protections (the loader may mark a page).
    base = view.base_address + 3 * kPage;
    size = kPage;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageExecuteReadWrite, &old),
                kStatusSuccess);
    WD_CHECK_EQ(old, kPageExecuteRead);
    WD_CHECK_EQ(manager.write_view(view.base_address + 3 * kPage, 0, patch,
                                   sizeof(patch)),
                kStatusSuccess);

    // SEC_IMAGE_NO_EXECUTE: execute protections are rejected by protect_view()
    // and leave *old and the page untouched; non-execute protections work.
    std::uint64_t noexec_handle = 0;
    WD_CHECK_EQ(manager.create_file_section(file, 0, 0, kPageReadOnly,
                                            abi::kSecImageNoExecute, &noexec_handle),
                kStatusSuccess);
    ViewInfo noexec_view;
    WD_CHECK_EQ(manager.map_view(request_for(noexec_handle, kPageReadOnly), &noexec_view),
                kStatusSuccess);
    base = noexec_view.base_address + kPage;
    size = kPage;
    old = 0xDEADBEEFu;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageExecuteRead, &old),
                kStatusSectionProtection);
    WD_CHECK_EQ(old, 0xDEADBEEFu);
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageExecuteReadWrite, &old),
                kStatusSectionProtection);
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageExecute, &old),
                kStatusSectionProtection);
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageExecuteWriteCopy, &old),
                kStatusSectionProtection);
    WD_CHECK_EQ(old, 0xDEADBEEFu);
    WD_CHECK_EQ(space.query(noexec_view.base_address + kPage, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.protection, kPageReadOnly);
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadWrite, &old), kStatusSuccess);
    WD_CHECK_EQ(old, kPageReadOnly);
    WD_CHECK_EQ(manager.write_view(noexec_view.base_address, kRvaAlpha, patch,
                                   sizeof(patch)),
                kStatusSuccess);
    WD_CHECK_EQ(manager.read_view(noexec_view.base_address, kRvaAlpha, probe,
                                  sizeof(probe)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(probe, patch, sizeof(probe)));
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageExecuteRead, &old),
                kStatusSectionProtection);

    WD_CHECK_EQ(manager.unmap_view(view.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(noexec_view.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(noexec_handle), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
    WD_CHECK_EQ(manager.view_count(), 0u);
}

WD_TEST(section_protect_view_ntprotect_routing) {
    ServiceEnv env;
    SectionManager& manager = env.services.manager();
    AddressSpace& space = env.kernel.address_space();

    std::uint64_t handle = 0;
    std::uint64_t max_size = 0x3000;
    WD_CHECK_EQ(svc_create(env, addr_of(&handle), addr_of(&max_size), kPageReadWrite, 0, 0, 0),
                kStatusSuccess);
    std::uint64_t base = 0;
    std::uint64_t view_size = 0;
    std::uint64_t offset = 0;
    WD_CHECK_EQ(svc_map(env, handle, base, view_size, &offset, abi::kMemCommit,
                        kPageReadWrite),
                kStatusSuccess);
    WD_CHECK_EQ(view_size, 0x3000ull);
    WD_CHECK_EQ(manager.view_count(), 1u);

    // NtProtectVirtualMemory(page 1, PAGE_READONLY) routes into protect_view().
    std::uint64_t region_base = base + kPage;
    std::uint64_t region_size = kPage;
    std::uint32_t old = 0;
    WD_CHECK_EQ(svc_protect(env, region_base, region_size, kPageReadOnly, &old),
                kStatusSuccess);
    WD_CHECK_EQ(region_base, base + kPage);
    WD_CHECK_EQ(region_size, kPage);
    WD_CHECK_EQ(old, kPageReadWrite);
    MemoryInfo memory;
    WD_CHECK_EQ(space.query(base + kPage, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.state, RegionState::Commit);
    WD_CHECK_EQ(memory.type, kMemMapped);
    WD_CHECK_EQ(memory.protection, kPageReadOnly);
    ViewInfo view_info;
    WD_CHECK_EQ(manager.query_view(base, view_info), kStatusSuccess);
    WD_CHECK_EQ(view_info.page_protection, kPageReadOnly);
    WD_CHECK_EQ(view_info.requested_protection, kPageReadOnly);
    const std::uint8_t patch[4] = {0x11, 0x22, 0x33, 0x44};
    std::uint8_t probe[4] = {};
    WD_CHECK_EQ(manager.write_view(base, 0, patch, sizeof(patch)), kStatusSuccess);
    WD_CHECK_EQ(manager.write_view(base + kPage, 0, patch, sizeof(patch)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.read_view(base + kPage, 0, probe, sizeof(probe)),
                kStatusSuccess);
    for (std::uint8_t byte : probe) {
        WD_CHECK_EQ(byte, 0u);
    }
    WD_CHECK_EQ(manager.read_view(base + 2 * kPage, 0, probe, sizeof(probe)),
                kStatusSuccess);

    // Unaligned base rounds down, small size rounds up; *old is page 0's value.
    region_base = base + 3;
    region_size = 2;
    old = 0;
    WD_CHECK_EQ(svc_protect(env, region_base, region_size, kPageReadOnly, &old),
                kStatusSuccess);
    WD_CHECK_EQ(region_base, base);
    WD_CHECK_EQ(region_size, kPage);
    WD_CHECK_EQ(old, kPageReadWrite);
    WD_CHECK_EQ(manager.write_view(base, 0, patch, sizeof(patch)),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.read_view(base, 0, probe, sizeof(probe)), kStatusSuccess);

    // Incompatible protection (the pagefile section is not executable) is
    // rejected by protect_view() and leaves guest values and pages untouched.
    region_base = base + kPage;
    region_size = kPage;
    old = 0xDEADBEEFu;
    WD_CHECK_EQ(svc_protect(env, region_base, region_size, kPageExecuteRead, &old),
                kStatusSectionProtection);
    WD_CHECK_EQ(old, 0xDEADBEEFu);
    WD_CHECK_EQ(region_base, base + kPage);
    WD_CHECK_EQ(region_size, kPage);
    WD_CHECK_EQ(space.query(base + kPage, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.protection, kPageReadOnly);

    // A range that leaves the view is NOT_SUPPORTED and changes nothing.
    region_base = base + 2 * kPage;
    region_size = 2 * kPage;
    old = 0xDEADBEEFu;
    WD_CHECK_EQ(svc_protect(env, region_base, region_size, kPageNoAccess, &old),
                kStatusNotSupported);
    WD_CHECK_EQ(old, 0xDEADBEEFu);
    WD_CHECK_EQ(region_base, base + 2 * kPage);
    WD_CHECK_EQ(region_size, 2 * kPage);
    WD_CHECK_EQ(space.query(base + 2 * kPage, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.protection, kPageReadWrite);

    // AddressSpace::protect() still refuses view ranges; protect_view() is the
    // only path that changes view protections.
    std::uint64_t direct_base = base;
    std::uint64_t direct_size = kPage;
    std::uint32_t direct_old = 0;
    WD_CHECK_EQ(space.protect(&direct_base, &direct_size, kPageNoAccess, &direct_old),
                kStatusNotSupported);

    // Private committed memory keeps using AddressSpace::protect().
    std::uint64_t private_base = 0;
    std::uint64_t private_size = 2 * kPage;
    WD_CHECK_EQ(space.allocate(&private_base, &private_size, abi::kMemReserve | abi::kMemCommit,
                               kPageReadWrite),
                kStatusSuccess);
    WD_CHECK_EQ(private_size, 2 * kPage);
    region_base = private_base + 0x123;
    region_size = 0x10;
    old = 0;
    WD_CHECK_EQ(svc_protect(env, region_base, region_size, kPageReadOnly, &old),
                kStatusSuccess);
    WD_CHECK_EQ(region_base, private_base);
    WD_CHECK_EQ(region_size, kPage);
    WD_CHECK_EQ(old, kPageReadWrite);
    WD_CHECK_EQ(space.query(private_base, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.protection, kPageReadOnly);
    WD_CHECK_EQ(memory.type, kMemPrivate);

    // Private-path errors are preserved: below minimum_address and free gaps.
    region_base = 0;
    region_size = kPage;
    old = 0xDEADBEEFu;
    WD_CHECK_EQ(svc_protect(env, region_base, region_size, kPageNoAccess, &old),
                kStatusInvalidParameter);
    WD_CHECK_EQ(old, 0xDEADBEEFu);
    region_base = private_base + private_size;
    region_size = kPage;
    old = 0xDEADBEEFu;
    WD_CHECK_EQ(svc_protect(env, region_base, region_size, kPageNoAccess, &old),
                kStatusNotCommitted);
    WD_CHECK_EQ(old, 0xDEADBEEFu);

    WD_CHECK_EQ(svc_unmap(env, base), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);

    // End-to-end image view: SEC_IMAGE through the resolver, mapped
    // EXECUTE_READ, then NtProtectVirtualMemory makes one page writable.
    ResolverState state;
    state.bytes = make_test_pe_bytes();
    SectionServicesOptions options;
    options.file_resolver = &resolver_callback;
    options.file_resolver_context = &state;
    ServiceEnv image_env(options);
    SectionManager& image_manager = image_env.services.manager();
    std::uint64_t image_handle = 0;
    WD_CHECK_EQ(svc_create(image_env, addr_of(&image_handle), 0, kPageExecuteRead,
                           abi::kSecImage, 0, 7),
                kStatusSuccess);
    SectionInfo image_section;
    WD_CHECK_EQ(image_manager.query_section(image_handle, image_section), kStatusSuccess);
    WD_CHECK_EQ(image_section.kind, SectionKind::Image);
    WD_CHECK_EQ(image_section.maximum_size, 0x5000ull);
    WD_CHECK_EQ(image_section.file_size, 0x1200ull);
    std::uint64_t image_base = 0;
    std::uint64_t image_view_size = 0;
    std::uint64_t image_offset = 0;
    WD_CHECK_EQ(svc_map(image_env, image_handle, image_base, image_view_size, &image_offset,
                        abi::kMemCommit, kPageExecuteRead),
                kStatusSuccess);
    WD_CHECK_EQ(image_view_size, 0x5000ull);
    region_base = image_base + kPage;
    region_size = kPage;
    old = 0;
    WD_CHECK_EQ(svc_protect(image_env, region_base, region_size, kPageExecuteReadWrite,
                            &old),
                kStatusSuccess);
    WD_CHECK_EQ(old, kPageExecuteRead);
    WD_CHECK_EQ(image_manager.write_view(image_base, kRvaAlpha, patch, sizeof(patch)),
                kStatusSuccess);
    WD_CHECK_EQ(image_manager.read_view(image_base, kRvaAlpha, probe, sizeof(probe)),
                kStatusSuccess);
    WD_CHECK(bytes_equal(probe, patch, sizeof(probe)));
    WD_CHECK_EQ(image_manager.write_view(image_base, 0, patch, sizeof(patch)),
                kStatusAccessViolation);
    WD_CHECK_EQ(image_env.kernel.address_space().query(image_base + kPage, memory),
                kStatusSuccess);
    WD_CHECK_EQ(memory.protection, kPageExecuteReadWrite);
    WD_CHECK_EQ(memory.type, kMemImage);
    // The headers page can be made READONLY through the same routing.
    region_base = image_base;
    region_size = kPage;
    WD_CHECK_EQ(svc_protect(image_env, region_base, region_size, kPageReadOnly, &old),
                kStatusSuccess);
    WD_CHECK_EQ(old, kPageExecuteRead);
    WD_CHECK_EQ(image_manager.write_view(image_base, 0, patch, sizeof(patch)),
                kStatusAccessViolation);
    WD_CHECK_EQ(svc_unmap(image_env, image_base), kStatusSuccess);
    WD_CHECK_EQ(image_manager.close_handle(image_handle), kStatusSuccess);
    WD_CHECK_EQ(image_manager.section_count(), 0u);
    WD_CHECK_EQ(image_manager.view_count(), 0u);
}

// SEC_NO_CHANGE creation rules (SEC_IMAGE combination rejected, file-backed
// non-image sections accepted) and the NtProtectVirtualMemory route.
WD_TEST(section_no_change_image_rule_file_backed_and_syscall_route) {
    AddressSpace space;
    SectionManager manager(space);
    const std::vector<std::uint8_t> pe = make_test_pe_bytes();

    // SEC_IMAGE cannot be combined with SEC_NO_CHANGE: NtCreateSection rejects
    // the combination with STATUS_INVALID_PARAMETER and creates nothing.
    std::uint64_t handle = 0x1234;
    WD_CHECK_EQ(manager.create_file_section(pe, 0, 0, kPageExecuteRead,
                                            abi::kSecImage | abi::kSecNoChange, &handle),
                kStatusInvalidParameter);
    WD_CHECK_EQ(handle, 0x1234ull);
    WD_CHECK_EQ(manager.create_file_section(pe, 0, 0, kPageReadOnly,
                                            abi::kSecImageNoExecute | abi::kSecNoChange, &handle),
                kStatusInvalidParameter);
    WD_CHECK_EQ(handle, 0x1234ull);
    WD_CHECK_EQ(manager.section_count(), 0u);
    // Without the conflicting attribute the same image is accepted.
    WD_CHECK_EQ(manager.create_file_section(pe, 0, 0, kPageExecuteRead, abi::kSecImage, &handle),
                kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);

    // Non-image file-backed sections may carry SEC_NO_CHANGE; their views are
    // locked exactly like pagefile-section views.
    const std::vector<std::uint8_t> file_bytes =
        make_pattern(2 * static_cast<std::size_t>(kPage), 21);
    WD_CHECK_EQ(manager.create_file_section(
                    file_bytes, 0, 0, kPageReadWrite,
                    abi::kSecFile | abi::kSecCommit | abi::kSecNoChange, &handle),
                kStatusSuccess);
    SectionInfo info;
    WD_CHECK_EQ(manager.query_section(handle, info), kStatusSuccess);
    WD_CHECK_EQ(info.kind, SectionKind::File);
    WD_CHECK_EQ(info.allocation_attributes & abi::kSecNoChange, abi::kSecNoChange);
    WD_CHECK_EQ(info.maximum_size, 2 * kPage);
    ViewInfo view;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadOnly), &view), kStatusSuccess);
    std::uint64_t base = view.base_address + 0x10;
    std::uint64_t size = 0x20;
    std::uint32_t old_protection = 0xDEADBEEFu;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadWrite, &old_protection),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(old_protection, 0xDEADBEEFu);
    base = view.base_address;
    size = kPage;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadOnly, &old_protection),
                kStatusSuccess);
    WD_CHECK_EQ(old_protection, kPageReadOnly);
    std::uint8_t byte = 0;
    WD_CHECK_EQ(manager.write_view(view.base_address, 0, &byte, 1),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.read_view(view.base_address, 0, &byte, 1), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(view.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);

    // End-to-end through NtCreateSection / NtMapViewOfSection /
    // NtProtectVirtualMemory / NtUnmapViewOfSection.
    ResolverState state;
    state.bytes = pe;
    SectionServicesOptions options;
    options.file_resolver = &resolver_callback;
    options.file_resolver_context = &state;
    ServiceEnv env(options);
    SectionManager& service_manager = env.services.manager();
    std::uint64_t image_handle = 0x7777;
    WD_CHECK_EQ(svc_create(env, addr_of(&image_handle), 0, kPageExecuteRead,
                           abi::kSecImage | abi::kSecNoChange, 0, 7),
                kStatusInvalidParameter);
    WD_CHECK_EQ(image_handle, 0x7777ull);
    WD_CHECK_EQ(service_manager.section_count(), 0u);

    std::uint64_t page_handle = 0;
    const std::uint64_t max_size = 2 * kPage;
    WD_CHECK_EQ(svc_create(env, addr_of(&page_handle), addr_of(&max_size), kPageReadWrite,
                           abi::kSecCommit | abi::kSecNoChange, 0, 0),
                kStatusSuccess);
    WD_CHECK(page_handle >= kSectionHandleBase);
    std::uint64_t view_base = 0;
    std::uint64_t view_size = 0;
    WD_CHECK_EQ(svc_map(env, page_handle, view_base, view_size, nullptr, abi::kMemCommit,
                        kPageReadOnly),
                kStatusSuccess);
    WD_CHECK(view_base != 0 && view_base % kGran == 0);
    WD_CHECK_EQ(view_size, max_size);

    // A different protection is rejected with STATUS_INVALID_PAGE_PROTECTION;
    // the guest values are left untouched.
    std::uint64_t region_base = view_base + 0x30;
    std::uint64_t region_size = 0x20;
    std::uint32_t old = 0xDEADBEEFu;
    WD_CHECK_EQ(svc_protect(env, region_base, region_size, kPageReadWrite, &old),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(region_base, view_base + 0x30);
    WD_CHECK_EQ(region_size, 0x20);
    WD_CHECK_EQ(old, 0xDEADBEEFu);
    region_base = view_base;
    region_size = kPage;
    WD_CHECK_EQ(svc_protect(env, region_base, region_size, kPageNoAccess, &old),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(old, 0xDEADBEEFu);

    // The same protection is a no-op success with page-rounded outputs.
    region_base = view_base + 0x30;
    region_size = 0x20;
    WD_CHECK_EQ(svc_protect(env, region_base, region_size, kPageReadOnly, &old),
                kStatusSuccess);
    WD_CHECK_EQ(region_base, view_base);
    WD_CHECK_EQ(region_size, kPage);
    WD_CHECK_EQ(old, kPageReadOnly);
    // The pages kept their protection: a write through the view still faults.
    std::uint8_t value = 0x33;
    WD_CHECK_EQ(service_manager.write_view(view_base, 0, &value, 1),
                kStatusAccessViolation);
    MemoryInfo memory;
    WD_CHECK_EQ(env.kernel.address_space().query(view_base, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.protection, kPageReadOnly);
    WD_CHECK_EQ(memory.type, kMemMapped);

    WD_CHECK_EQ(svc_unmap(env, view_base), kStatusSuccess);
    WD_CHECK_EQ(service_manager.close_handle(page_handle), kStatusSuccess);
    WD_CHECK_EQ(service_manager.section_count(), 0u);
    WD_CHECK_EQ(service_manager.view_count(), 0u);
}

// SEC_NO_CHANGE as a map-time AllocationType flag locks only the view that
// carried the flag; invalid AllocationType combinations keep their old errors.
WD_TEST(section_no_change_map_time_allocation_flag_locks_only_that_view) {
    AddressSpace space;
    SectionManager manager(space);
    std::uint64_t handle = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(kPageReadWrite, 2 * kPage, abi::kSecCommit,
                                                &handle),
                kStatusSuccess);
    SectionInfo info;
    WD_CHECK_EQ(manager.query_section(handle, info), kStatusSuccess);
    WD_CHECK_EQ(info.allocation_attributes, abi::kSecCommit);

    // SEC_NO_CHANGE in AllocationType locks this view even though the section
    // was not created with SEC_NO_CHANGE.
    MapViewRequest locked_request = request_for(handle, kPageReadOnly);
    locked_request.allocation_type = abi::kMemCommit | abi::kSecNoChange;
    ViewInfo locked;
    WD_CHECK_EQ(manager.map_view(locked_request, &locked), kStatusSuccess);
    WD_CHECK_EQ(locked.allocation_type, abi::kMemCommit | abi::kSecNoChange);
    WD_CHECK_EQ(locked.allocation_attributes & abi::kSecNoChange, 0u);
    WD_CHECK_EQ(locked.page_protection, kPageReadOnly);
    std::uint64_t base = locked.base_address + 0x100;
    std::uint64_t size = 0x200;
    std::uint32_t old_protection = 0xDEADBEEFu;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadWrite, &old_protection),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(old_protection, 0xDEADBEEFu);
    base = locked.base_address;
    size = kPage;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadOnly, &old_protection),
                kStatusSuccess);
    WD_CHECK_EQ(old_protection, kPageReadOnly);

    // A second view of the same section mapped without the flag is not locked.
    ViewInfo normal;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadOnly), &normal), kStatusSuccess);
    WD_CHECK_EQ(normal.allocation_type, abi::kMemCommit);
    base = normal.base_address;
    size = kPage;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadWrite, &old_protection),
                kStatusSuccess);
    WD_CHECK_EQ(old_protection, kPageReadOnly);
    const std::uint8_t value = 0x77;
    WD_CHECK_EQ(manager.write_view(normal.base_address, 0, &value, 1), kStatusSuccess);
    std::uint8_t read_back = 0;
    WD_CHECK_EQ(manager.read_view(normal.base_address, 0, &read_back, 1), kStatusSuccess);
    WD_CHECK_EQ(read_back, value);
    // The locked view still sees its page as read-only.
    WD_CHECK_EQ(manager.write_view(locked.base_address, 0, &read_back, 1),
                kStatusAccessViolation);
    WD_CHECK_EQ(manager.read_view(locked.base_address, 0, &read_back, 1), kStatusSuccess);
    WD_CHECK_EQ(read_back, value);

    // AllocationType == SEC_NO_CHANGE alone (no MEM_COMMIT) is accepted as
    // well: real NtMapViewOfSection accepts the flag, and ntdll maps some
    // sections with AllocationType == 0.
    MapViewRequest flag_only_request = request_for(handle, kPageReadOnly);
    flag_only_request.allocation_type = abi::kSecNoChange;
    ViewInfo flag_only;
    WD_CHECK_EQ(manager.map_view(flag_only_request, &flag_only), kStatusSuccess);
    WD_CHECK_EQ(flag_only.allocation_type, abi::kSecNoChange);
    base = flag_only.base_address;
    size = kPage;
    old_protection = 0;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadWrite, &old_protection),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(old_protection, 0u);

    // Invalid allocation types keep their old errors: an unknown bit, a flag
    // without MEM_COMMIT, and MEM_RESERVE still fail.
    MapViewRequest bad = request_for(handle, kPageReadOnly);
    bad.allocation_type = abi::kMemCommit | abi::kSecNoChange | 0x80u;
    WD_CHECK_EQ(manager.map_view(bad), kStatusInvalidParameter);
    bad = request_for(handle, kPageReadOnly);
    bad.allocation_type = abi::kMemTopDown | abi::kSecNoChange;
    WD_CHECK_EQ(manager.map_view(bad), kStatusInvalidParameter);
    bad = request_for(handle, kPageReadOnly);
    bad.allocation_type = abi::kMemReserve | abi::kSecNoChange;
    WD_CHECK_EQ(manager.map_view(bad), kStatusNotSupported);
    bad = request_for(handle, kPageReadOnly);
    bad.allocation_type = abi::kMemCommit | abi::kSecNoChange | 0x10000u;
    WD_CHECK_EQ(manager.map_view(bad), kStatusInvalidParameter);

    // MEM_TOP_DOWN and MEM_DIFFERENT_IMAGE_BASE_OK combine with the flag.
    MapViewRequest top_down = request_for(handle, kPageReadOnly);
    top_down.allocation_type = abi::kMemCommit | abi::kMemTopDown | abi::kSecNoChange;
    ViewInfo placed;
    WD_CHECK_EQ(manager.map_view(top_down, &placed), kStatusSuccess);
    WD_CHECK_EQ(placed.allocation_type, top_down.allocation_type);
    WD_CHECK_EQ(placed.base_address % kGran, 0ull);
    base = placed.base_address;
    size = kPage;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadWrite, &old_protection),
                kStatusInvalidPageProtection);
    // locked, normal, flag-only and top-down views are all still mapped.
    WD_CHECK_EQ(manager.view_count(), 4u);

    // The map-time flag also locks an image view: a protection change that the
    // image loader would normally be allowed to make is rejected before the
    // image rules run.
    const std::vector<std::uint8_t> pe = make_test_pe_bytes();
    std::uint64_t image_handle = 0;
    WD_CHECK_EQ(manager.create_file_section(pe, 0, 0, kPageExecuteRead, abi::kSecImage,
                                            &image_handle),
                kStatusSuccess);
    MapViewRequest image_locked_request = request_for(image_handle, kPageExecuteRead);
    image_locked_request.allocation_type = abi::kMemCommit | abi::kSecNoChange;
    ViewInfo image_locked;
    WD_CHECK_EQ(manager.map_view(image_locked_request, &image_locked), kStatusSuccess);
    WD_CHECK_EQ(image_locked.page_protection, kPageExecuteRead);
    WD_CHECK_EQ(image_locked.size, 0x5000ull);
    base = image_locked.base_address + kPage;
    size = kPage;
    old_protection = 0xDEADBEEFu;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadWrite, &old_protection),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(old_protection, 0xDEADBEEFu);
    base = image_locked.base_address;
    size = kPage;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageExecuteRead, &old_protection),
                kStatusSuccess);
    WD_CHECK_EQ(old_protection, kPageExecuteRead);

    // Unmapping stays allowed for every view, whether the lock came from the
    // section or from the map-time flag.
    WD_CHECK_EQ(manager.unmap_view(image_locked.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(placed.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(flag_only.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(normal.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.unmap_view(locked.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(image_handle), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
    WD_CHECK_EQ(manager.view_count(), 0u);
}

// Error precedence and range boundaries for protect_view() on a SEC_NO_CHANGE
// view: argument validation, range checks and the secured-VAD check run in
// that order; a same-protection request is a rounded no-op.
WD_TEST(section_no_change_protect_view_validation_and_boundaries) {
    AddressSpace space;
    SectionManager manager(space);
    std::uint64_t handle = 0;
    WD_CHECK_EQ(manager.create_pagefile_section(
                    kPageReadWrite, 2 * kPage, abi::kSecCommit | abi::kSecNoChange, &handle),
                kStatusSuccess);
    ViewInfo view;
    WD_CHECK_EQ(manager.map_view(request_for(handle, kPageReadOnly), &view), kStatusSuccess);
    WD_CHECK_EQ(view.size, 2 * kPage);
    std::uint64_t base = 0;
    std::uint64_t size = 0;
    std::uint32_t old_protection = 0;

    // Argument validation keeps its precedence over the SEC_NO_CHANGE rule.
    WD_CHECK_EQ(manager.protect_view(nullptr, &size, kPageReadWrite, &old_protection),
                kStatusInvalidParameter);
    WD_CHECK_EQ(manager.protect_view(&base, nullptr, kPageReadWrite, &old_protection),
                kStatusInvalidParameter);
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadWrite, nullptr),
                kStatusInvalidParameter);
    base = view.base_address;
    size = 0;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadWrite, &old_protection),
                kStatusInvalidParameter);
    base = view.base_address;
    size = kPage;
    WD_CHECK_EQ(manager.protect_view(&base, &size, 0x1234u, &old_protection),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(old_protection, 0u);

    // Range errors are reported before the secured-VAD check: a request that
    // leaves the view is NOT_SUPPORTED and a start outside the view is
    // NOT_MAPPED_VIEW, even when the requested protection differs.
    base = view.base_address + kPage;
    size = 2 * kPage;
    old_protection = 0xDEADBEEFu;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageNoAccess, &old_protection),
                kStatusNotSupported);
    WD_CHECK_EQ(old_protection, 0xDEADBEEFu);
    base = view.base_address + 3 * kPage;
    size = kPage;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageNoAccess, &old_protection),
                kStatusNotMappedView);
    WD_CHECK_EQ(old_protection, 0xDEADBEEFu);

    // A range starting inside the view and ending exactly at the view end is
    // accepted (and, for the same protection, a no-op).
    base = view.base_address + kPage + 0x10;
    size = kPage - 0x10;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadOnly, &old_protection),
                kStatusSuccess);
    WD_CHECK_EQ(base, view.base_address + kPage);
    WD_CHECK_EQ(size, kPage);
    WD_CHECK_EQ(old_protection, kPageReadOnly);

    // Unaligned start inside the view: rounded down/up; a different protection
    // is still rejected with INVALID_PAGE_PROTECTION.
    base = view.base_address + kPage + 0x21;
    size = 0x10;
    old_protection = 0xDEADBEEFu;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageExecuteRead, &old_protection),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(old_protection, 0xDEADBEEFu);
    base = view.base_address + kPage + 0x21;
    size = 0x10;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadOnly, &old_protection),
                kStatusSuccess);
    WD_CHECK_EQ(base, view.base_address + kPage);
    WD_CHECK_EQ(size, kPage);
    WD_CHECK_EQ(old_protection, kPageReadOnly);

    // The view's whole range still carries its original protection.
    MemoryInfo memory;
    for (std::uint64_t offset = 0; offset < 2 * kPage; offset += kPage) {
        WD_CHECK_EQ(space.query(view.base_address + offset, memory), kStatusSuccess);
        WD_CHECK_EQ(memory.protection, kPageReadOnly);
    }
    // A protection change spanning the entire view is rejected too and leaves
    // the caller's values and the page protections untouched.
    base = view.base_address;
    size = 2 * kPage;
    old_protection = 0xDEADBEEFu;
    WD_CHECK_EQ(manager.protect_view(&base, &size, kPageReadWrite, &old_protection),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(base, view.base_address);
    WD_CHECK_EQ(size, 2 * kPage);
    WD_CHECK_EQ(old_protection, 0xDEADBEEFu);
    WD_CHECK_EQ(space.query(view.base_address, memory), kStatusSuccess);
    WD_CHECK_EQ(memory.protection, kPageReadOnly);

    // Unmapping remains allowed; releasing/decommitting a view range through
    // AddressSpace stays refused, and SEC_NO_CHANGE does not change that.
    std::uint64_t release_base = view.base_address;
    std::uint64_t release_size = 0;
    WD_CHECK_EQ(space.free(&release_base, &release_size, kMemRelease),
                kStatusFreeVmNotAtBase);
    std::uint64_t decommit_base = view.base_address;
    std::uint64_t decommit_size = kPage;
    WD_CHECK_EQ(space.free(&decommit_base, &decommit_size, kMemDecommit),
                kStatusNotSupported);
    WD_CHECK_EQ(manager.unmap_view(view.base_address), kStatusSuccess);
    WD_CHECK_EQ(manager.close_handle(handle), kStatusSuccess);
    WD_CHECK_EQ(manager.section_count(), 0u);
    WD_CHECK_EQ(manager.view_count(), 0u);
}

}  // namespace
