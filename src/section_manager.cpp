// Section objects and view mapping (M2): NtCreateSection, NtOpenSection,
// NtMapViewOfSection, NtUnmapViewOfSection. See section_manager.hpp for the
// contract this implementation follows.
#include "windroid/section_manager.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "windroid/address_space.hpp"
#include "windroid/pe_loader.hpp"

namespace windroid {
namespace abi = section_abi;

namespace {

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

bool round_up(std::uint64_t value, std::uint64_t alignment, std::uint64_t* out) noexcept {
    if (alignment == 0 || out == nullptr) {
        return false;
    }
    const std::uint64_t remainder = value % alignment;
    const std::uint64_t add = remainder == 0 ? 0 : alignment - remainder;
    if (value > std::numeric_limits<std::uint64_t>::max() - add) {
        return false;
    }
    *out = value + add;
    return true;
}

bool is_executable_protection(std::uint32_t protection) noexcept {
    return protection == abi::kPageExecute || protection == abi::kPageExecuteRead ||
           protection == abi::kPageExecuteReadWrite || protection == abi::kPageExecuteWriteCopy;
}

bool is_writable_protection(std::uint32_t protection) noexcept {
    return protection == abi::kPageReadWrite ||
           protection == abi::kPageExecuteReadWrite;
}

bool is_readable_protection(std::uint32_t protection) noexcept {
    return protection == abi::kPageReadOnly || protection == abi::kPageReadWrite ||
           protection == abi::kPageWriteCopy || protection == abi::kPageExecuteRead ||
           protection == abi::kPageExecuteReadWrite ||
           protection == abi::kPageExecuteWriteCopy;
}

bool is_copy_on_write_protection(std::uint32_t protection) noexcept {
    return protection == abi::kPageWriteCopy ||
           protection == abi::kPageExecuteWriteCopy;
}

// Validates and canonicalizes a section name. `named` is false for a default
// constructed view (data() == nullptr). An empty non-null view is an invalid
// empty name.
std::uint32_t prepare_name(std::u16string_view name, bool& named, std::u16string& canonical) {
    named = name.data() != nullptr;
    canonical.clear();
    if (!named) {
        return kStatusSuccess;
    }
    if (name.empty() || name.find(u'\0') != std::u16string_view::npos) {
        return kStatusObjectNameInvalid;
    }
    canonical = SectionManager::canonical_section_name(name);
    return kStatusSuccess;
}

// ---------------------------------------------------------------------------
// Guest memory helpers for the system-service handlers.
//
// The host models a guest address space; guest pointers are host pointers
// (the same convention the rest of the test-support harness uses). Every
// access checks the pointer for null and must never fault: a bad pointer is
// reported as STATUS_ACCESS_VIOLATION.
// ---------------------------------------------------------------------------

bool read_guest(std::uint64_t address, void* out, std::size_t size) noexcept {
    if (address == 0 || out == nullptr || size == 0) {
        return false;
    }
    const void* source = reinterpret_cast<const void*>(static_cast<std::uintptr_t>(address));
    std::memcpy(out, source, size);
    return true;
}

bool write_guest(std::uint64_t address, const void* in, std::size_t size) noexcept {
    if (address == 0 || in == nullptr || size == 0) {
        return false;
    }
    void* target = reinterpret_cast<void*>(static_cast<std::uintptr_t>(address));
    std::memcpy(target, in, size);
    return true;
}

bool read_guest_u16(std::uint64_t address, std::uint16_t& value) noexcept {
    return read_guest(address, &value, sizeof(value));
}

bool read_guest_u32(std::uint64_t address, std::uint32_t& value) noexcept {
    return read_guest(address, &value, sizeof(value));
}

bool read_guest_u64(std::uint64_t address, std::uint64_t& value) noexcept {
    return read_guest(address, &value, sizeof(value));
}

bool write_guest_u64(std::uint64_t address, std::uint64_t value) noexcept {
    return write_guest(address, &value, sizeof(value));
}

// Reads the section name from a guest OBJECT_ATTRIBUTES. Returns
// STATUS_SUCCESS for a valid (named or unnamed) set of attributes, or the
// NTSTATUS to return from the service.
std::uint32_t read_object_name(std::uint64_t object_attributes, std::u16string& name,
                               bool& named, std::uint64_t& root_directory) {
    name.clear();
    named = false;
    root_directory = 0;
    if (object_attributes == 0) {
        return kStatusSuccess;
    }
    std::uint32_t length = 0;
    if (!read_guest_u32(object_attributes, length)) {
        return kStatusAccessViolation;
    }
    if (length != abi::kObjectAttributesSize) {
        return kStatusInvalidParameter;
    }
    if (!read_guest_u64(object_attributes + 8, root_directory)) {
        return kStatusAccessViolation;
    }
    std::uint64_t name_pointer = 0;
    if (!read_guest_u64(object_attributes + 16, name_pointer)) {
        return kStatusAccessViolation;
    }
    if (name_pointer == 0) {
        return kStatusSuccess;
    }
    std::uint16_t length_bytes = 0;
    std::uint16_t maximum_bytes = 0;
    if (!read_guest_u16(name_pointer, length_bytes) ||
        !read_guest_u16(name_pointer + 2, maximum_bytes)) {
        return kStatusAccessViolation;
    }
    std::uint64_t buffer = 0;
    if (!read_guest_u64(name_pointer + 8, buffer)) {
        return kStatusAccessViolation;
    }
    if (length_bytes == 0) {
        return kStatusSuccess;
    }
    if ((length_bytes & 1u) != 0 || maximum_bytes < length_bytes || buffer == 0) {
        return kStatusObjectNameInvalid;
    }
    std::u16string raw(static_cast<std::size_t>(length_bytes / 2), u'\0');
    if (!read_guest(buffer, raw.data(), static_cast<std::size_t>(length_bytes))) {
        return kStatusAccessViolation;
    }
    if (raw.find(u'\0') != std::u16string::npos) {
        return kStatusObjectNameInvalid;
    }
    name = std::move(raw);
    named = true;
    return kStatusSuccess;
}

}  // namespace

// ---------------------------------------------------------------------------
// Internal model
// ---------------------------------------------------------------------------

namespace {

struct ViewObject;

struct SectionObject {
    std::uint64_t id = 0;
    SectionKind kind = SectionKind::Pagefile;
    std::uint32_t page_protection = abi::kPageNoAccess;
    std::uint32_t allocation_attributes = 0;
    std::uint64_t size = 0;         // rounded section size in bytes
    std::uint64_t file_size = 0;    // bytes copied from the file (File/Image)
    std::uint64_t file_offset = 0;  // byte offset of the mapped file range
    std::u16string name;            // canonical name ("" when unnamed)
    std::uint32_t handle_references = 0;
    std::uint32_t view_references = 0;
    std::uint64_t view_references_bytes = 0;
    // Shared backing pages; an absent page reads as zero. A page is allocated
    // lazily on the first direct write to it.
    std::map<std::uint64_t, std::vector<std::uint8_t>> shared_pages;
};

struct HandleEntry {
    std::shared_ptr<SectionObject> section;
    std::uint32_t access = 0;
};

struct ViewObject {
    ViewInfo info;
    std::shared_ptr<SectionObject> section;
    // Private pages of a WRITECOPY view: allocated on first write, after which
    // they shadow the section's shared pages for this view only.
    std::map<std::uint64_t, std::vector<std::uint8_t>> private_pages;
    std::uint64_t handle_references_bytes = 0;
};

}  // namespace

struct SectionManager::Impl {
    explicit Impl(AddressSpace& space) noexcept : address_space(&space) {
        const AddressSpaceConfig& config = space.config();
        page_size = config.page_size;
        granularity = config.allocation_granularity;
    }

    using ViewMap = std::map<std::uint64_t, ViewObject>;
    using ViewIterator = ViewMap::iterator;

    // Returns the view whose address range contains `address`, or end().
    ViewIterator find_view(std::uint64_t address) noexcept {
        if (views.empty()) {
            return views.end();
        }
        auto it = views.upper_bound(address);
        if (it == views.begin()) {
            return views.end();
        }
        --it;
        const std::uint64_t base = it->first;
        const std::uint64_t size = it->second.info.size;
        if (address - base < size) {
            return it;
        }
        return views.end();
    }

    // Reads the effective protection of the page containing `address` from the
    // AddressSpace. Returns false when the page is not a committed view region.
    // Permissions after protect_view() live per page in the AddressSpace, so
    // read_view()/write_view() consult this instead of ViewInfo::page_protection.
    bool page_protection(std::uint64_t address, std::uint32_t& protection) const noexcept {
        if (address_space == nullptr) {
            return false;
        }
        MemoryInfo memory{};
        if (address_space->query(address, memory) != kStatusSuccess) {
            return false;
        }
        if (memory.state != RegionState::Commit) {
            return false;
        }
        protection = memory.protection;
        return true;
    }

    // Removes bookkeeping for a section whose last reference just went away.
    void retire_section(SectionObject& section) {
        if (!section.name.empty()) {
            auto it = names.find(section.name);
            if (it != names.end()) {
                auto owner = it->second.lock();
                if (!owner || owner.get() == &section) {
                    names.erase(it);
                }
            }
        }
        sections.erase(section.id);
    }

    // Removes a section's name from the object namespace once its last handle
    // is closed. The section body (and its views) stay alive without a name.
    void drop_name(SectionObject& section) {
        if (section.name.empty()) {
            return;
        }
        auto it = names.find(section.name);
        if (it != names.end()) {
            auto owner = it->second.lock();
            if (!owner || owner.get() == &section) {
                names.erase(it);
            }
        }
    }

    AddressSpace* address_space = nullptr;
    std::uint64_t page_size = 0;
    std::uint64_t granularity = 0;
    std::uint64_t next_section_id = 1;
    // Section handles live in a high handle-space segment so they never collide
    // with the low handle ids (from 4) that the kernel's NtClose router assigns
    // to synchronous objects. The kernel reserves this segment for sections;
    // callers may assert handle >= kSectionHandleBase.
    std::uint64_t next_handle = kSectionHandleBase;
    // Live sections are those with an entry here whose weak_ptr has not
    // expired; the map holds weak references so a section's lifetime is
    // governed by handles and views only.
    std::map<std::uint64_t, std::weak_ptr<SectionObject>> sections;
    std::map<std::uint64_t, HandleEntry> handles;
    std::map<std::u16string, std::weak_ptr<SectionObject>> names;
    ViewMap views;
};

// ---------------------------------------------------------------------------
// SectionManager: lifetime and helpers
// ---------------------------------------------------------------------------

SectionManager::SectionManager(AddressSpace& address_space) noexcept
    : impl_(std::make_unique<Impl>(address_space)) {}

SectionManager::~SectionManager() = default;

bool SectionManager::is_valid_page_protection(std::uint32_t page_protection) noexcept {
    switch (page_protection) {
        case abi::kPageNoAccess:
        case abi::kPageReadOnly:
        case abi::kPageReadWrite:
        case abi::kPageWriteCopy:
        case abi::kPageExecute:
        case abi::kPageExecuteRead:
        case abi::kPageExecuteReadWrite:
        case abi::kPageExecuteWriteCopy:
            return true;
        default:
            return false;
    }
}

bool SectionManager::view_protection_allowed(std::uint32_t section_protection,
                                             std::uint32_t view_protection) noexcept {
    if (!is_valid_page_protection(section_protection) ||
        !is_valid_page_protection(view_protection)) {
        return false;
    }
    if (view_protection == abi::kPageNoAccess) {
        return true;
    }
    const bool section_read = is_readable_protection(section_protection);
    const bool section_write = is_writable_protection(section_protection);
    const bool section_exec = is_executable_protection(section_protection);
    switch (view_protection) {
        case abi::kPageReadOnly:
        case abi::kPageWriteCopy:
            return section_read;
        case abi::kPageReadWrite:
            return section_write;
        case abi::kPageExecute:
            return section_exec;
        case abi::kPageExecuteRead:
            return section_read && section_exec;
        case abi::kPageExecuteReadWrite:
            return section_write && section_exec;
        case abi::kPageExecuteWriteCopy:
            return section_read && section_exec;
        default:
            return false;
    }
}

std::u16string SectionManager::canonical_section_name(std::u16string_view name) {
    std::u16string result(name);
    for (char16_t& c : result) {
        if (c >= u'A' && c <= u'Z') {
            c = static_cast<char16_t>(c - u'A' + u'a');
        }
    }
    return result;
}

// ---------------------------------------------------------------------------
// SectionManager: section objects
// ---------------------------------------------------------------------------

std::uint32_t SectionManager::create_pagefile_section(std::uint32_t page_protection,
                                                      std::uint64_t maximum_size,
                                                      std::uint32_t allocation_attributes,
                                                      std::uint64_t* handle,
                                                      std::u16string_view name) {
    Impl& d = *impl_;
    if (handle == nullptr) {
        return kStatusInvalidParameter;
    }
    if (!is_valid_page_protection(page_protection)) {
        return kStatusInvalidPageProtection;
    }
    constexpr std::uint32_t kKnownAttributes =
        abi::kSecFile | abi::kSecImage | abi::kSecNoCache | abi::kSecReserve |
        abi::kSecCommit | abi::kSecNoChange | abi::kSecWriteCombine | abi::kSecLargePages |
        abi::kSecProtectedImage;
    if ((allocation_attributes & ~kKnownAttributes) != 0) {
        return kStatusNotSupported;
    }
    if ((allocation_attributes &
         (abi::kSecImage | abi::kSecFile | abi::kSecProtectedImage | abi::kSecNoCache)) != 0) {
        return kStatusInvalidParameter;
    }
    // SEC_NO_CHANGE is recorded with the section and enforced on every view:
    // protect_view() rejects a protection change with INVALID_PAGE_PROTECTION
    // (a request for the current protection is a successful no-op), while
    // unmap_view() stays allowed. smss.exe creates its initial
    // process-parameter section with SEC_COMMIT|SEC_NO_CHANGE.
    if ((allocation_attributes &
         (abi::kSecReserve | abi::kSecLargePages | abi::kSecWriteCombine)) != 0) {
        return kStatusNotSupported;
    }
    if (maximum_size == 0) {
        return kStatusInvalidParameter;
    }
    std::uint64_t rounded = 0;
    if (!round_up(maximum_size, d.page_size, &rounded)) {
        return kStatusInvalidParameter;
    }
    bool named = false;
    std::u16string canonical;
    const std::uint32_t name_status = prepare_name(name, named, canonical);
    if (name_status != kStatusSuccess) {
        return name_status;
    }
    if (named) {
        auto existing = d.names.find(canonical);
        if (existing != d.names.end()) {
            if (!existing->second.expired()) {
                return kStatusObjectNameCollision;
            }
            d.names.erase(existing);
        }
    }
    auto section = std::make_shared<SectionObject>();
    section->id = d.next_section_id++;
    section->kind = SectionKind::Pagefile;
    section->page_protection = page_protection;
    section->allocation_attributes = allocation_attributes;
    section->size = rounded;
    section->name = canonical;
    if (named) {
        d.names.emplace(canonical, std::weak_ptr<SectionObject>(section));
    }
    d.sections.emplace(section->id, std::weak_ptr<SectionObject>(section));
    const std::uint64_t new_handle = d.next_handle;
    d.next_handle += 4;
    section->handle_references = 1;
    d.handles.emplace(new_handle, HandleEntry{section, 0});
    *handle = new_handle;
    return kStatusSuccess;
}

std::uint32_t SectionManager::create_file_section(const std::vector<std::uint8_t>& file_bytes,
                                                  std::uint64_t file_offset,
                                                  std::uint64_t file_length,
                                                  std::uint32_t page_protection,
                                                  std::uint32_t allocation_attributes,
                                                  std::uint64_t* handle,
                                                  std::u16string_view name) {
    Impl& d = *impl_;
    if (handle == nullptr) {
        return kStatusInvalidParameter;
    }
    if (!is_valid_page_protection(page_protection)) {
        return kStatusInvalidPageProtection;
    }
    constexpr std::uint32_t kKnownAttributes =
        abi::kSecFile | abi::kSecImage | abi::kSecNoCache | abi::kSecReserve |
        abi::kSecCommit | abi::kSecNoChange | abi::kSecWriteCombine | abi::kSecLargePages |
        abi::kSecProtectedImage;
    if ((allocation_attributes & ~kKnownAttributes) != 0) {
        return kStatusNotSupported;
    }
    if ((allocation_attributes & (abi::kSecProtectedImage | abi::kSecReserve |
                                  abi::kSecLargePages | abi::kSecWriteCombine)) != 0) {
        return kStatusNotSupported;
    }
    const bool is_image = (allocation_attributes & abi::kSecImage) != 0;
    if (is_image && (allocation_attributes & abi::kSecNoChange) != 0) {
        // SEC_NO_CHANGE cannot be combined with SEC_IMAGE (NtCreateSection
        // returns STATUS_INVALID_PARAMETER for the combination). File-backed
        // non-image sections may carry it; its effect is enforced on views.
        return kStatusInvalidParameter;
    }
    if (is_image) {
        if ((allocation_attributes & abi::kSecNoCache) != 0) {
            // SEC_IMAGE_NO_EXECUTE
            if (page_protection != abi::kPageReadOnly) {
                return kStatusInvalidPageProtection;
            }
        } else if (!is_executable_protection(page_protection)) {
            return kStatusInvalidPageProtection;
        }
    } else if ((allocation_attributes & abi::kSecNoCache) != 0) {
        // SEC_NO_CACHE only applies to image sections.
        return kStatusInvalidParameter;
    }
    if (file_offset > static_cast<std::uint64_t>(file_bytes.size())) {
        return kStatusInvalidParameter;
    }
    const std::uint64_t available =
        static_cast<std::uint64_t>(file_bytes.size()) - file_offset;
    std::uint64_t effective = 0;
    if (file_length == 0) {
        effective = available;
    } else if (file_length > available) {
        return kStatusInvalidParameter;
    } else {
        effective = file_length;
    }
    if (effective == 0) {
        return kStatusInvalidParameter;
    }
    // A SEC_IMAGE section exposes the loader's virtual layout, not the flat
    // on-disk file.  Lay out a real PE32+ image at its section RVAs and size
    // the section by SizeOfImage so RVAs near the end of the image remain
    // addressable even when they lie beyond the raw file length.  Synthetic
    // image fixtures that are not parseable PEs keep the flat file behaviour.
    std::vector<std::uint8_t> laid_out;
    std::uint64_t rounded = 0;
    if (is_image) {
        const auto bytes = std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(file_bytes.data() + file_offset),
            static_cast<std::size_t>(effective));
        const auto executable = PeExecutable::parse(bytes, nullptr);
        if (executable) {
            std::vector<std::byte> image;
            if (executable->layout(image, nullptr) && !image.empty() &&
                round_up(static_cast<std::uint64_t>(image.size()), d.page_size, &rounded)) {
                laid_out.resize(image.size());
                std::memcpy(laid_out.data(), image.data(), image.size());
            } else {
                rounded = 0;
            }
        }
    }
    if (laid_out.empty() && !round_up(effective, d.page_size, &rounded)) {
        return kStatusInvalidParameter;
    }
    bool named = false;
    std::u16string canonical;
    const std::uint32_t name_status = prepare_name(name, named, canonical);
    if (name_status != kStatusSuccess) {
        return name_status;
    }
    if (named) {
        auto existing = d.names.find(canonical);
        if (existing != d.names.end()) {
            if (!existing->second.expired()) {
                return kStatusObjectNameCollision;
            }
            d.names.erase(existing);
        }
    }
    auto section = std::make_shared<SectionObject>();
    section->id = d.next_section_id++;
    section->kind = is_image ? SectionKind::Image : SectionKind::File;
    section->page_protection = page_protection;
    section->allocation_attributes = allocation_attributes;
    section->size = rounded;
    section->file_size = effective;
    section->file_offset = file_offset;
    section->name = canonical;
    // Copy the file range into page-sized shared pages. Bytes past the
    // effective length inside the last page stay zero.
    const std::uint64_t page_count = rounded / d.page_size;
    const std::uint8_t* source = laid_out.empty()
                                     ? file_bytes.data() + static_cast<std::size_t>(file_offset)
                                     : laid_out.data();
    const std::uint64_t source_size =
        laid_out.empty() ? effective : static_cast<std::uint64_t>(laid_out.size());
    for (std::uint64_t page_index = 0; page_index < page_count; ++page_index) {
        const std::uint64_t start = page_index * d.page_size;
        if (start >= source_size) {
            break;
        }
        const std::uint64_t chunk = std::min<std::uint64_t>(d.page_size, source_size - start);
        std::vector<std::uint8_t> page(static_cast<std::size_t>(d.page_size), 0);
        std::memcpy(page.data(), source + static_cast<std::size_t>(start),
                    static_cast<std::size_t>(chunk));
        section->shared_pages.emplace(page_index, std::move(page));
    }
    if (named) {
        d.names.emplace(canonical, std::weak_ptr<SectionObject>(section));
    }
    d.sections.emplace(section->id, std::weak_ptr<SectionObject>(section));
    const std::uint64_t new_handle = d.next_handle;
    d.next_handle += 4;
    section->handle_references = 1;
    d.handles.emplace(new_handle, HandleEntry{section, 0});
    *handle = new_handle;
    return kStatusSuccess;
}

std::uint32_t SectionManager::close_handle(std::uint64_t handle) {
    Impl& d = *impl_;
    auto it = d.handles.find(handle);
    if (it == d.handles.end()) {
        return kStatusInvalidHandle;
    }
    HandleEntry entry = std::move(it->second);
    d.handles.erase(it);
    SectionObject& section = *entry.section;
    if (section.handle_references > 0) {
        --section.handle_references;
    }
    if (section.handle_references == 0) {
        d.drop_name(section);
    }
    if (section.handle_references == 0 && section.view_references == 0) {
        // The caller's shared_ptr keeps the object alive until this function
        // returns; drop the bookkeeping now.
        d.retire_section(section);
    }
    return kStatusSuccess;
}

std::uint32_t SectionManager::duplicate_handle(std::uint64_t handle,
                                               std::uint32_t desired_access,
                                               std::uint64_t* duplicate) {
    Impl& d = *impl_;
    if (duplicate == nullptr) {
        return kStatusInvalidParameter;
    }
    auto it = d.handles.find(handle);
    if (it == d.handles.end()) {
        return kStatusInvalidHandle;
    }
    const std::uint64_t new_handle = d.next_handle;
    d.next_handle += 4;
    ++it->second.section->handle_references;
    d.handles.emplace(new_handle, HandleEntry{it->second.section, desired_access});
    *duplicate = new_handle;
    return kStatusSuccess;
}

std::uint32_t SectionManager::open_section(std::u16string_view name,
                                           std::uint32_t desired_access,
                                           std::uint64_t* handle) {
    Impl& d = *impl_;
    if (handle == nullptr) {
        return kStatusInvalidParameter;
    }
    const std::u16string canonical = canonical_section_name(name);
    if (canonical.find(u'\0') != std::u16string::npos) {
        return kStatusObjectNameInvalid;
    }
    if (canonical.empty()) {
        return kStatusObjectNameNotFound;
    }
    auto it = d.names.find(canonical);
    if (it == d.names.end()) {
        return kStatusObjectNameNotFound;
    }
    std::shared_ptr<SectionObject> section = it->second.lock();
    if (!section) {
        d.names.erase(it);
        return kStatusObjectNameNotFound;
    }
    const std::uint64_t new_handle = d.next_handle;
    d.next_handle += 4;
    ++section->handle_references;
    d.handles.emplace(new_handle, HandleEntry{section, desired_access});
    *handle = new_handle;
    return kStatusSuccess;
}

// ---------------------------------------------------------------------------
// SectionManager: views
// ---------------------------------------------------------------------------

std::uint32_t SectionManager::map_view(const MapViewRequest& request, ViewInfo* mapped) {
    Impl& d = *impl_;
    auto handle_it = d.handles.find(request.section_handle);
    if (handle_it == d.handles.end()) {
        return kStatusInvalidHandle;
    }
    const std::shared_ptr<SectionObject>& section = handle_it->second.section;
    if (!is_valid_page_protection(request.page_protection)) {
        return kStatusInvalidPageProtection;
    }
    if (request.inherit_disposition != abi::kViewShare &&
        request.inherit_disposition != abi::kViewUnmap) {
        return kStatusInvalidParameter;
    }
    if ((request.allocation_type & abi::kMemReserve) != 0) {
        return kStatusNotSupported;
    }
    constexpr std::uint32_t kAllowedAllocationFlags =
        abi::kMemTopDown | abi::kMemDifferentImageBaseOk;
    // SEC_NO_CHANGE is also accepted as a map-time AllocationType flag (it is
    // part of the valid NtMapViewOfSection allocation types): the resulting view
    // is locked to its initial protection even when the section itself was not
    // created with SEC_NO_CHANGE.
    const std::uint32_t other_flags = request.allocation_type & ~abi::kSecNoChange;
    const std::uint32_t remaining =
        other_flags & ~(abi::kMemReserve | kAllowedAllocationFlags);
    // ntdll maps anonymous pagefile-backed sections with AllocationType == 0
    // (for example its loader-owned 0x530-byte process bookkeeping block).
    // Windows therefore accepts an omitted commit flag for every section kind;
    // the view is committed according to the section's allocation attributes.
    if (remaining != abi::kMemCommit && other_flags != 0) {
        return kStatusInvalidParameter;
    }
    const std::uint64_t page = d.page_size;
    const std::uint64_t granularity = d.granularity;
    if (granularity == 0 || page == 0) {
        return kStatusInvalidParameter;
    }
    if (request.section_offset % page != 0) {
        return kStatusMappedAlignment;
    }
    if (request.base_address != 0 && request.base_address % granularity != 0) {
        return kStatusMappedAlignment;
    }
    if (request.base_address == 0 && request.zero_bits > abi::kMaxZeroBits) {
        return kStatusInvalidParameter;
    }
    if (request.section_offset > section->size) {
        return kStatusInvalidViewSize;
    }
    std::uint64_t view_size = 0;
    if (section->kind == SectionKind::Image) {
        if (request.section_offset != 0) {
            return kStatusInvalidParameter;
        }
        if (request.view_size != 0 && request.view_size != section->size) {
            return kStatusInvalidViewSize;
        }
        view_size = section->size;
    } else {
        if (request.section_offset >= section->size) {
            return kStatusInvalidViewSize;
        }
        if (request.view_size == 0) {
            view_size = section->size - request.section_offset;
        } else {
            if (!round_up(request.view_size, page, &view_size)) {
                return kStatusInvalidViewSize;
            }
        }
        if (view_size > section->size - request.section_offset) {
            return kStatusInvalidViewSize;
        }
    }
    std::uint32_t effective_protection = request.page_protection;
    if (section->kind == SectionKind::Image) {
        if ((section->allocation_attributes & abi::kSecNoCache) != 0 &&
            request.page_protection != abi::kPageReadOnly) {
            return kStatusSectionProtection;
        }
        effective_protection = section->page_protection;
    } else if (!view_protection_allowed(section->page_protection, request.page_protection)) {
        return kStatusSectionProtection;
    }
    std::uint64_t committed_size = view_size;
    if (section->kind == SectionKind::Pagefile && request.commit_size != 0) {
        std::uint64_t rounded_commit = 0;
        if (!round_up(request.commit_size, page, &rounded_commit) ||
            rounded_commit > view_size) {
            return kStatusInvalidParameter;
        }
        committed_size = rounded_commit;
    }
    std::uint64_t base = request.base_address;
    std::uint64_t mapped_size = view_size;
    const std::uint32_t map_type =
        section->kind == SectionKind::Image ? kMemImage : kMemMapped;
    const std::uint32_t map_status =
        d.address_space->map(&base, &mapped_size, effective_protection, map_type);
    if (map_status != kStatusSuccess) {
        return map_status;
    }
    ViewInfo info;
    info.base_address = base;
    info.size = mapped_size;
    info.committed_size = committed_size;
    info.section_offset = request.section_offset;
    info.page_protection = effective_protection;
    info.requested_protection = request.page_protection;
    info.allocation_type = request.allocation_type;
    info.inherit_disposition = request.inherit_disposition;
    info.allocation_attributes = section->allocation_attributes;
    info.kind = section->kind;
    info.section_handle = request.section_handle;
    info.section_name = section->name;
    ViewObject object;
    object.info = info;
    object.section = section;
    d.views.emplace(base, std::move(object));
    ++section->view_references;
    if (mapped != nullptr) {
        *mapped = info;
    }
    return kStatusSuccess;
}

std::uint32_t SectionManager::unmap_view(std::uint64_t address, ViewInfo* removed) {
    Impl& d = *impl_;
    auto it = d.find_view(address);
    if (it == d.views.end()) {
        return kStatusNotMappedView;
    }
    // SEC_NO_CHANGE locks a view's protection, not its lifetime: Windows'
    // NtUnmapViewOfSection runs the secured-VAD deletion check, which allows
    // ordinary (non MiSecureVirtualMemory-secured) SEC_NO_CHANGE sections and
    // then removes the VAD, so unmapping stays allowed.
    ViewObject object = std::move(it->second);
    const std::uint64_t base = it->first;
    d.views.erase(it);
    (void)d.address_space->unmap(base);
    SectionObject& section = *object.section;
    if (section.view_references > 0) {
        --section.view_references;
    }
    if (section.handle_references == 0 && section.view_references == 0) {
        d.retire_section(section);
    }
    if (removed != nullptr) {
        *removed = object.info;
    }
    return kStatusSuccess;
}

std::uint32_t SectionManager::query_view(std::uint64_t address, ViewInfo& info) const {
    Impl& d = *impl_;
    auto it = d.find_view(address);
    if (it == d.views.end()) {
        return kStatusNotMappedView;
    }
    info = it->second.info;
    return kStatusSuccess;
}

std::uint32_t SectionManager::protect_view(std::uint64_t* base, std::uint64_t* size,
                                           std::uint32_t new_protection,
                                           std::uint32_t* old_protection) {
    if (impl_ == nullptr || base == nullptr || size == nullptr ||
        old_protection == nullptr) {
        return kStatusInvalidParameter;
    }
    if (!is_valid_page_protection(new_protection)) {
        return kStatusInvalidPageProtection;
    }
    if (*size == 0) {
        return kStatusInvalidParameter;
    }
    Impl& d = *impl_;
    const std::uint64_t page = d.page_size;
    if (page == 0) {
        return kStatusInvalidParameter;
    }
    const std::uint64_t begin = *base - (*base % page);
    if (*size > UINT64_MAX - (page - 1)) {
        return kStatusInvalidParameter;
    }
    const std::uint64_t rounded_size = ((*size + page - 1) / page) * page;
    auto it = d.find_view(begin);
    if (it == d.views.end()) {
        return kStatusNotMappedView;
    }
    ViewObject& view = it->second;
    const std::uint64_t view_end = view.info.base_address + view.info.size;
    if (begin < view.info.base_address || rounded_size > view_end - begin) {
        return kStatusNotSupported;
    }
    // SEC_NO_CHANGE: a view created from a SEC_NO_CHANGE section, or mapped
    // with SEC_NO_CHANGE in its AllocationType, must keep its protection.
    // Windows checks the secured VAD before the section compatibility rules and
    // fails any protection change with STATUS_INVALID_PAGE_PROTECTION; asking
    // for the protection the view already has is a successful no-op. The view
    // can still be unmapped (see unmap_view).
    const bool no_change =
        (view.section->allocation_attributes & abi::kSecNoChange) != 0 ||
        (view.info.allocation_type & abi::kSecNoChange) != 0;
    if (no_change) {
        if (new_protection != view.info.page_protection) {
            return kStatusInvalidPageProtection;
        }
        *base = begin;
        *size = rounded_size;
        *old_protection = view.info.page_protection;
        return kStatusSuccess;
    }
    // NtProtectVirtualMemory on a mapped view may make copy-on-write pages
    // directly writable (ntdll does exactly this for image data pages). A
    // WRITECOPY/EXECUTE_WRITECOPY section maximum therefore permits the
    // corresponding directly-writable protection; the bytes remain private to
    // the view because the backing keeps its copy-on-write origin.
    std::uint32_t effective_maximum = view.section->page_protection;
    if (effective_maximum == abi::kPageWriteCopy) {
        effective_maximum = abi::kPageReadWrite;
    } else if (effective_maximum == abi::kPageExecuteWriteCopy) {
        effective_maximum = abi::kPageExecuteReadWrite;
    }
    // Image views are backed by sections whose individual pages carry their
    // own protections (headers read-only, code execute/read, data read/write).
    // The loader maps the whole image with the section's initial protection
    // and immediately adjusts subranges through NtProtectVirtualMemory, even
    // when the initial protection is PAGE_EXECUTE.  Keep the compatibility
    // restrictions for data/pagefile-backed sections, but let the image
    // loader set valid per-page protections on an image view.  An image
    // created with SEC_IMAGE_NO_EXECUTE must never gain an executable page.
    if (view.section->kind == SectionKind::Image) {
        if ((view.section->allocation_attributes & abi::kSecNoCache) != 0 &&
            is_executable_protection(new_protection)) {
            return kStatusSectionProtection;
        }
    } else if (!view_protection_allowed(effective_maximum, new_protection)) {
        return kStatusSectionProtection;
    }
    std::uint64_t protected_base = begin;
    std::uint64_t protected_size = rounded_size;
    std::uint32_t previous = 0;
    const std::uint32_t status = d.address_space->protect_view_pages(
        &protected_base, &protected_size, new_protection, &previous);
    if (status != kStatusSuccess) {
        return status;
    }
    view.info.page_protection = new_protection;
    view.info.requested_protection = new_protection;
    *base = protected_base;
    *size = protected_size;
    *old_protection = previous;
    return kStatusSuccess;
}

std::uint32_t SectionManager::query_section(std::uint64_t section_handle,
                                            SectionInfo& info) const {
    Impl& d = *impl_;
    auto it = d.handles.find(section_handle);
    if (it == d.handles.end()) {
        return kStatusInvalidHandle;
    }
    const SectionObject& section = *it->second.section;
    info = SectionInfo{};
    info.kind = section.kind;
    info.page_protection = section.page_protection;
    info.allocation_attributes = section.allocation_attributes;
    info.maximum_size = section.size;
    info.file_size = section.file_size;
    info.file_offset = section.file_offset;
    info.name = section.name;
    info.handle_references = section.handle_references;
    info.view_references = section.view_references;
    return kStatusSuccess;
}

// ---------------------------------------------------------------------------
// SectionManager: backing-store access through a view's protections
// ---------------------------------------------------------------------------

std::uint32_t SectionManager::read_view(std::uint64_t view_address, std::uint64_t offset,
                                        void* buffer, std::size_t size) const noexcept {
    Impl& d = *impl_;
    if (buffer == nullptr && size != 0) {
        return kStatusInvalidParameter;
    }
    auto it = d.find_view(view_address);
    if (it == d.views.end()) {
        return kStatusNotMappedView;
    }
    const ViewObject& view = it->second;
    const ViewInfo& info = view.info;
    const std::uint64_t relative = view_address - info.base_address;
    if (offset > info.size - relative) {
        return kStatusInvalidViewSize;
    }
    const std::uint64_t start = relative + offset;
    if (size > info.size - start) {
        return kStatusInvalidViewSize;
    }
    // Permissions are evaluated per page from the AddressSpace, so pages whose
    // protection was changed by protect_view() are enforced individually.
    const std::uint64_t page = d.page_size;
    if (page == 0) {
        return kStatusInvalidParameter;
    }
    const std::uint64_t first_page = start / page;
    const std::uint64_t last_page =
        size == 0 ? (start >= info.size ? (info.size - 1) / page : start / page)
                  : (start + size - 1) / page;
    for (std::uint64_t view_page = first_page; view_page <= last_page; ++view_page) {
        std::uint32_t protection = 0;
        if (!d.page_protection(info.base_address + view_page * page, protection)) {
            return kStatusNotMappedView;
        }
        if (!is_readable_protection(protection)) {
            return kStatusAccessViolation;
        }
    }
    if (info.kind == SectionKind::Pagefile && start + size > info.committed_size) {
        return kStatusAccessViolation;
    }
    if (size == 0) {
        return kStatusSuccess;
    }
    const std::uint64_t first_section_page = info.section_offset / page;
    std::uint8_t* destination = static_cast<std::uint8_t*>(buffer);
    std::uint64_t position = start;
    std::size_t remaining = size;
    while (remaining > 0) {
        const std::uint64_t view_page = position / page;
        const std::uint64_t page_offset = position % page;
        const std::size_t chunk =
            static_cast<std::size_t>(std::min<std::uint64_t>(remaining, page - page_offset));
        const std::uint8_t* source = nullptr;
        auto private_it = view.private_pages.find(view_page);
        if (private_it != view.private_pages.end()) {
            source = private_it->second.data();
        } else {
            auto shared_it = view.section->shared_pages.find(first_section_page + view_page);
            if (shared_it != view.section->shared_pages.end()) {
                source = shared_it->second.data();
            }
        }
        if (source == nullptr) {
            std::memset(destination, 0, chunk);
        } else {
            std::memcpy(destination, source + static_cast<std::size_t>(page_offset), chunk);
        }
        destination += chunk;
        position += chunk;
        remaining -= chunk;
    }
    return kStatusSuccess;
}

std::uint32_t SectionManager::read_view_backing(std::uint64_t view_address, std::uint64_t offset,
                                                void* buffer, std::size_t size) const noexcept {
    Impl& d = *impl_;
    if (buffer == nullptr && size != 0) {
        return kStatusInvalidParameter;
    }
    const auto it = d.find_view(view_address);
    if (it == d.views.end()) {
        return kStatusNotMappedView;
    }
    const ViewObject& view = it->second;
    const ViewInfo& info = view.info;
    const std::uint64_t relative = view_address - info.base_address;
    if (offset > info.size - relative) {
        return kStatusInvalidViewSize;
    }
    const std::uint64_t start = relative + offset;
    if (size > info.size - start) {
        return kStatusInvalidViewSize;
    }
    if (info.kind == SectionKind::Pagefile && start + size > info.committed_size) {
        return kStatusAccessViolation;
    }
    if (size == 0) {
        return kStatusSuccess;
    }
    const std::uint64_t page = d.page_size;
    const std::uint64_t first_section_page = info.section_offset / page;
    std::uint8_t* destination = static_cast<std::uint8_t*>(buffer);
    std::uint64_t position = start;
    std::size_t remaining = size;
    while (remaining > 0) {
        const std::uint64_t view_page = position / page;
        const std::uint64_t page_offset = position % page;
        const std::size_t chunk =
            static_cast<std::size_t>(std::min<std::uint64_t>(remaining, page - page_offset));
        const std::uint8_t* source = nullptr;
        const auto private_it = view.private_pages.find(view_page);
        if (private_it != view.private_pages.end()) {
            source = private_it->second.data();
        } else {
            const auto shared_it =
                view.section->shared_pages.find(first_section_page + view_page);
            if (shared_it != view.section->shared_pages.end()) {
                source = shared_it->second.data();
            }
        }
        if (source == nullptr) {
            std::memset(destination, 0, chunk);
        } else {
            std::memcpy(destination, source + static_cast<std::size_t>(page_offset), chunk);
        }
        destination += chunk;
        position += chunk;
        remaining -= chunk;
    }
    return kStatusSuccess;
}

std::uint32_t SectionManager::write_view(std::uint64_t view_address, std::uint64_t offset,
                                         const void* buffer, std::size_t size) noexcept {
    Impl& d = *impl_;
    if (buffer == nullptr && size != 0) {
        return kStatusInvalidParameter;
    }
    auto it = d.find_view(view_address);
    if (it == d.views.end()) {
        return kStatusNotMappedView;
    }
    ViewObject& view = it->second;
    const ViewInfo& info = view.info;
    const std::uint64_t relative = view_address - info.base_address;
    if (offset > info.size - relative) {
        return kStatusInvalidViewSize;
    }
    const std::uint64_t start = relative + offset;
    if (size > info.size - start) {
        return kStatusInvalidViewSize;
    }
    // Permissions are evaluated per page from the AddressSpace (protect_view()
    // may have changed individual pages). Every page in the range must be
    // writable or copy-on-write before any byte is written.
    const std::uint64_t page = d.page_size;
    if (page == 0) {
        return kStatusInvalidParameter;
    }
    const std::uint64_t first_page = start / page;
    const std::uint64_t last_page =
        size == 0 ? (start >= info.size ? (info.size - 1) / page : start / page)
                  : (start + size - 1) / page;
    for (std::uint64_t view_page = first_page; view_page <= last_page; ++view_page) {
        std::uint32_t protection = 0;
        if (!d.page_protection(info.base_address + view_page * page, protection)) {
            return kStatusNotMappedView;
        }
        if (!is_writable_protection(protection) &&
            !is_copy_on_write_protection(protection)) {
            return kStatusAccessViolation;
        }
    }
    // A WRITECOPY/EXECUTE_WRITECOPY section keeps its copy-on-write origin for
    // every view: even after a page is made directly writable, the write lands
    // in the view's private copy and never in the shared section bytes.
    const bool section_copy_on_write =
        is_copy_on_write_protection(view.section->page_protection);
    if (info.kind == SectionKind::Pagefile && start + size > info.committed_size) {
        return kStatusAccessViolation;
    }
    if (size == 0) {
        return kStatusSuccess;
    }
    const std::uint64_t first_section_page = info.section_offset / page;
    const std::uint8_t* source = static_cast<const std::uint8_t*>(buffer);
    std::uint64_t position = start;
    std::size_t remaining = size;
    while (remaining > 0) {
        const std::uint64_t view_page = position / page;
        const std::uint64_t page_offset = position % page;
        const std::size_t chunk =
            static_cast<std::size_t>(std::min<std::uint64_t>(remaining, page - page_offset));
        std::uint32_t protection = 0;
        if (!d.page_protection(info.base_address + view_page * page, protection)) {
            return kStatusNotMappedView;
        }
        const bool direct = is_writable_protection(protection) && !section_copy_on_write;
        if (direct && view.private_pages.find(view_page) == view.private_pages.end()) {
            auto& shared = view.section->shared_pages[first_section_page + view_page];
            if (shared.empty()) {
                shared.assign(static_cast<std::size_t>(page), 0);
            }
            std::memcpy(shared.data() + static_cast<std::size_t>(page_offset), source, chunk);
        } else {
            auto& private_page = view.private_pages[view_page];
            if (private_page.empty()) {
                private_page.assign(static_cast<std::size_t>(page), 0);
                const auto shared_it =
                    view.section->shared_pages.find(first_section_page + view_page);
                if (shared_it != view.section->shared_pages.end()) {
                    std::memcpy(private_page.data(), shared_it->second.data(),
                                static_cast<std::size_t>(page));
                }
            }
            std::memcpy(private_page.data() + static_cast<std::size_t>(page_offset), source,
                        chunk);
        }
        source += chunk;
        position += chunk;
        remaining -= chunk;
    }
    return kStatusSuccess;
}

// ---------------------------------------------------------------------------
// SectionManager: introspection
// ---------------------------------------------------------------------------

std::size_t SectionManager::view_count() const noexcept {
    return impl_->views.size();
}

std::size_t SectionManager::section_count() const noexcept {
    std::size_t count = 0;
    for (const auto& entry : impl_->sections) {
        if (!entry.second.expired()) {
            ++count;
        }
    }
    return count;
}

std::size_t SectionManager::handle_count() const noexcept {
    return impl_->handles.size();
}

// ---------------------------------------------------------------------------
// SectionServices: binding
// ---------------------------------------------------------------------------

thread_local const SectionServices* SectionServices::g_current = nullptr;
thread_local std::uint64_t SectionServices::g_current_guest_sp = 0;

SectionServices::ScopedBinding::ScopedBinding(const SectionServices& services,
                                              std::uint64_t guest_sp) noexcept
    : previous_services_(SectionServices::g_current),
      previous_sp_(SectionServices::g_current_guest_sp) {
    SectionServices::g_current = &services;
    SectionServices::g_current_guest_sp = guest_sp;
}

SectionServices::ScopedBinding::~ScopedBinding() {
    SectionServices::g_current = previous_services_;
    SectionServices::g_current_guest_sp = previous_sp_;
}

SectionServices::ScopedBinding SectionServices::bind(std::uint64_t guest_sp) const noexcept {
    return ScopedBinding(*this, guest_sp);
}

SectionServices::SectionServices(AddressSpace& address_space,
                                 SectionServicesOptions options)
    : address_space_(&address_space), manager_(address_space), options_(options) {}

SectionServices::~SectionServices() = default;

void SectionServices::register_handlers(SyscallTable& table) const {
    (void)table.register_handler("NtCreateSection", &SectionServices::handle_create_section);
    (void)table.register_handler("NtOpenSection", &SectionServices::handle_open_section);
    (void)table.register_handler("NtMapViewOfSection",
                                 &SectionServices::handle_map_view_of_section);
    (void)table.register_handler("NtUnmapViewOfSection",
                                 &SectionServices::handle_unmap_view_of_section);
}

// ---------------------------------------------------------------------------
// SectionServices: NtCreateSection
//
//   NTSTATUS NtCreateSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess,
//                            POBJECT_ATTRIBUTES ObjectAttributes,
//                            PLARGE_INTEGER MaximumSize, ULONG SectionPageProtection,
//                            ULONG AllocationAttributes, HANDLE FileHandle);
//
// FileHandle == 0 creates a pagefile-backed section; otherwise the configured
// file resolver supplies the bytes of the open file.
// ---------------------------------------------------------------------------

std::uint64_t SectionServices::handle_create_section(SyscallCall& call) {
    const SectionServices* services = g_current;
    if (services == nullptr) {
        return kStatusNotImplemented;
    }
    const std::uint64_t handle_pointer = call.arguments[0];
    const std::uint64_t desired_access = call.arguments[1];
    const std::uint64_t object_attributes = call.arguments[2];
    const std::uint64_t maximum_size_pointer = call.arguments[3];
    const std::uint64_t protection_argument = call.arguments[4];
    const std::uint64_t attributes_argument = call.arguments[5];
    const std::uint64_t file_handle = call.arguments[6];
#if defined(_MSC_VER)
    char* trace_section_value = nullptr;
    std::size_t trace_section_length = 0;
    const bool trace_section =
        _dupenv_s(&trace_section_value, &trace_section_length, "WN_TRACE_SECTION") == 0 &&
        trace_section_value != nullptr;
    std::free(trace_section_value);
#else
    const bool trace_section = std::getenv("WN_TRACE_SECTION") != nullptr;
#endif
    (void)desired_access;
    if (handle_pointer == 0) {
        return kStatusInvalidParameter;
    }
    if (protection_argument > 0xFFFFFFFFull) {
        return kStatusInvalidPageProtection;
    }
    if (attributes_argument > 0xFFFFFFFFull) {
        return kStatusInvalidParameter;
    }
    const std::uint32_t page_protection = static_cast<std::uint32_t>(protection_argument);
    const std::uint32_t attributes = static_cast<std::uint32_t>(attributes_argument);

    std::uint64_t maximum_size = 0;
    if (maximum_size_pointer != 0) {
        std::uint64_t raw = 0;
        if (!read_guest_u64(maximum_size_pointer, raw)) {
            return kStatusAccessViolation;
        }
        if (static_cast<std::int64_t>(raw) < 0) {
            return kStatusInvalidParameter;
        }
        maximum_size = raw;
    }
    if (trace_section) {
        std::uint32_t oa_length = 0;
        std::uint64_t oa_root = 0;
        std::uint64_t oa_name = 0;
        if (object_attributes != 0) {
            (void)read_guest_u32(object_attributes, oa_length);
            (void)read_guest_u64(object_attributes + 8, oa_root);
            (void)read_guest_u64(object_attributes + 16, oa_name);
        }
        std::fprintf(stderr,
                     "[WNSEC] create handle_ptr=0x%llx access=0x%llx oa=0x%llx oa_len=0x%x "
                     "oa_root=0x%llx oa_name=0x%llx max_ptr=0x%llx max=0x%llx "
                     "protect=0x%llx attrs=0x%llx file=0x%llx\n",
                     static_cast<unsigned long long>(handle_pointer),
                     static_cast<unsigned long long>(desired_access),
                     static_cast<unsigned long long>(object_attributes), oa_length,
                     static_cast<unsigned long long>(oa_root),
                     static_cast<unsigned long long>(oa_name),
                     static_cast<unsigned long long>(maximum_size_pointer),
                     static_cast<unsigned long long>(maximum_size),
                     static_cast<unsigned long long>(protection_argument),
                     static_cast<unsigned long long>(attributes_argument),
                     static_cast<unsigned long long>(file_handle));
        std::fflush(stderr);
    }
    std::u16string name;
    bool named = false;
    std::uint64_t root_directory = 0;
    const std::uint32_t name_status =
        read_object_name(object_attributes, name, named, root_directory);
    if (name_status != kStatusSuccess) {
        return name_status;
    }
    if (named && root_directory != 0) {
        // Only the root object directory is modelled.
        return kStatusNotSupported;
    }
    const std::u16string_view name_view =
        named ? std::u16string_view(name) : std::u16string_view();

    SectionManager& manager = services->manager_;
    std::uint64_t handle = 0;
    std::uint32_t status = kStatusSuccess;
    if (file_handle == 0) {
        status = manager.create_pagefile_section(page_protection, maximum_size, attributes,
                                                 &handle, name_view);
    } else {
        if (services->options_.file_resolver == nullptr) {
            return kStatusInvalidHandle;
        }
        std::vector<std::uint8_t> contents;
        status = services->options_.file_resolver(services->options_.file_resolver_context,
                                                  file_handle, contents);
        if (status != kStatusSuccess) {
            return status;
        }
        const bool is_image = (attributes & abi::kSecImage) != 0;
        std::uint64_t file_length = 0;
        if (is_image) {
            if (maximum_size != 0) {
                return kStatusInvalidParameter;
            }
        } else if (maximum_size != 0) {
            if (maximum_size > static_cast<std::uint64_t>(contents.size())) {
                return kStatusSectionTooBig;
            }
            file_length = maximum_size;
        }
        if (contents.empty()) {
            return kStatusMappedFileSizeZero;
        }
        status = manager.create_file_section(contents, 0, file_length, page_protection,
                                             attributes, &handle, name_view);
    }
    if (status != kStatusSuccess) {
        return status;
    }
    if (!write_guest_u64(handle_pointer, handle)) {
        (void)manager.close_handle(handle);
        return kStatusAccessViolation;
    }
    return kStatusSuccess;
}

// ---------------------------------------------------------------------------
// SectionServices: NtOpenSection
//
//   NTSTATUS NtOpenSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess,
//                          POBJECT_ATTRIBUTES ObjectAttributes);
// ---------------------------------------------------------------------------

std::uint64_t SectionServices::handle_open_section(SyscallCall& call) {
    const SectionServices* services = g_current;
    if (services == nullptr) {
        return kStatusNotImplemented;
    }
    const std::uint64_t handle_pointer = call.arguments[0];
    const std::uint64_t desired_access = call.arguments[1];
    const std::uint64_t object_attributes = call.arguments[2];
    if (handle_pointer == 0) {
        return kStatusInvalidParameter;
    }
    std::u16string name;
    bool named = false;
    std::uint64_t root_directory = 0;
    const std::uint32_t name_status =
        read_object_name(object_attributes, name, named, root_directory);
    if (name_status != kStatusSuccess) {
        return name_status;
    }
    std::uint64_t handle = 0;
    std::uint32_t status = kStatusSuccess;
    if (named && root_directory != 0) {
        if (services->options_.open_resolver == nullptr) {
            return kStatusNotSupported;
        }
        status = services->options_.open_resolver(
            services->options_.open_resolver_context, root_directory, name,
            static_cast<std::uint32_t>(desired_access), &handle);
    } else {
        if (!named) {
            return kStatusObjectNameNotFound;
        }
        status = services->manager_.open_section(
            name, static_cast<std::uint32_t>(desired_access), &handle);
    }
    if (status != kStatusSuccess) {
        return status;
    }
    if (!write_guest_u64(handle_pointer, handle)) {
        (void)services->manager_.close_handle(handle);
        return kStatusAccessViolation;
    }
    return kStatusSuccess;
}

// ---------------------------------------------------------------------------
// SectionServices: NtMapViewOfSection
//
//   NTSTATUS NtMapViewOfSection(HANDLE SectionHandle, HANDLE ProcessHandle,
//                               PVOID* BaseAddress, ULONG_PTR ZeroBits,
//                               SIZE_T CommitSize, PLARGE_INTEGER SectionOffset,
//                               PSIZE_T ViewSize, SECTION_INHERIT InheritDisposition,
//                               ULONG AllocationType, ULONG Win32Protect);
//
// The first eight arguments arrive in x0..x7 (SyscallCall::arguments).
// AllocationType and Win32Protect are the two stack arguments that the Windows
// arm64 calling convention places at [guest_sp + 0] and [guest_sp + 8]; the
// guest SP captured by bind() is used to read them from guest memory.
// ---------------------------------------------------------------------------

std::uint64_t SectionServices::handle_map_view_of_section(SyscallCall& call) {
    const SectionServices* services = g_current;
    if (services == nullptr) {
        return kStatusNotImplemented;
    }
    const std::uint64_t guest_sp = g_current_guest_sp;
    if (guest_sp == 0) {
        return kStatusNotImplemented;
    }
    const std::uint64_t section_handle = call.arguments[0];
    const std::uint64_t process_handle = call.arguments[1];
    const std::uint64_t base_pointer = call.arguments[2];
    const std::uint64_t zero_bits = call.arguments[3];
    const std::uint64_t commit_size = call.arguments[4];
    const std::uint64_t offset_pointer = call.arguments[5];
    const std::uint64_t view_size_pointer = call.arguments[6];
    const std::uint64_t inherit_disposition = call.arguments[7];
    if (process_handle != abi::kCurrentProcessHandle) {
        return kStatusInvalidHandle;
    }
    if (base_pointer == 0 || view_size_pointer == 0) {
        return kStatusInvalidParameter;
    }
    if (zero_bits > 0xFFFFFFFFull) {
        return kStatusInvalidParameter;
    }
    if (inherit_disposition > 0xFFFFFFFFull) {
        return kStatusInvalidParameter;
    }
    std::uint64_t base_value = 0;
    if (!read_guest_u64(base_pointer, base_value)) {
        return kStatusAccessViolation;
    }
    std::uint64_t view_size_value = 0;
    if (!read_guest_u64(view_size_pointer, view_size_value)) {
        return kStatusAccessViolation;
    }
    std::uint64_t section_offset = 0;
    if (offset_pointer != 0) {
        std::uint64_t raw = 0;
        if (!read_guest_u64(offset_pointer, raw)) {
            return kStatusAccessViolation;
        }
        if (static_cast<std::int64_t>(raw) < 0) {
            return kStatusInvalidParameter;
        }
        section_offset = raw;
    }
    // AllocationType and Win32Protect are ULONG stack arguments. The ARM64
    // wrappers in ntdll store them with `str wN, [sp]` / `str wN, [sp, #8]`,
    // leaving the upper half of each eight-byte slot undefined. Reading a
    // full 64-bit word here rejects valid mappings (for example resource
    // sections) whenever that padding happens to be non-zero.
    std::uint32_t allocation_type = 0;
    std::uint32_t protection = 0;
    if (!read_guest_u32(guest_sp, allocation_type) ||
        !read_guest_u32(guest_sp + 8, protection)) {
        return kStatusAccessViolation;
    }
    MapViewRequest request;
    request.section_handle = section_handle;
    request.base_address = base_value;
    request.zero_bits = static_cast<std::uint32_t>(zero_bits);
    request.commit_size = commit_size;
    request.section_offset = section_offset;
    request.view_size = view_size_value;
    request.inherit_disposition = static_cast<std::uint32_t>(inherit_disposition);
    request.allocation_type = allocation_type;
    request.page_protection = protection;
    SectionManager& manager = services->manager_;
    ViewInfo mapped;
    const std::uint32_t status = manager.map_view(request, &mapped);
    if (status != kStatusSuccess) {
        return status;
    }
    const auto rollback = [&manager, &mapped]() {
        (void)manager.unmap_view(mapped.base_address);
    };
    if (!write_guest_u64(base_pointer, mapped.base_address)) {
        rollback();
        return kStatusAccessViolation;
    }
    if (!write_guest_u64(view_size_pointer, mapped.size)) {
        rollback();
        return kStatusAccessViolation;
    }
    if (offset_pointer != 0 && !write_guest_u64(offset_pointer, mapped.section_offset)) {
        rollback();
        return kStatusAccessViolation;
    }
    if (services->options_.view_observer != nullptr) {
        services->options_.view_observer(services->options_.view_observer_context, mapped);
    }
    return kStatusSuccess;
}

// ---------------------------------------------------------------------------
// SectionServices: NtUnmapViewOfSection
//
//   NTSTATUS NtUnmapViewOfSection(HANDLE ProcessHandle, PVOID BaseAddress);
// ---------------------------------------------------------------------------

std::uint64_t SectionServices::handle_unmap_view_of_section(SyscallCall& call) {
    const SectionServices* services = g_current;
    if (services == nullptr) {
        return kStatusNotImplemented;
    }
    const std::uint64_t process_handle = call.arguments[0];
    const std::uint64_t base_address = call.arguments[1];
    if (process_handle != abi::kCurrentProcessHandle) {
        return kStatusInvalidHandle;
    }
    return services->manager_.unmap_view(base_address, nullptr);
}

}  // namespace windroid
