// Section objects and view mapping for M2 (NtCreateSection, NtOpenSection,
// NtMapViewOfSection, NtUnmapViewOfSection).
//
// A section is a body of page-granular bytes that can back more than one view.
// There are three kinds:
//   * Pagefile  - anonymous memory, zero filled until written (FileHandle 0).
//   * File      - a copy-on-write backing of a file range. The bytes are copied
//                 at creation time (there is no file cache yet), so later
//                 changes to the source buffer do not leak into the section.
//   * Image     - SEC_IMAGE / SEC_IMAGE_NO_EXECUTE. Mapped as one whole view
//                 at SectionOffset 0; the effective view protection is the
//                 section's page protection, as on Windows.
//
// Backing store is modelled in host memory: SectionManager owns the bytes
// (shared pages per section plus per-view private pages for WRITECOPY views)
// and AddressSpace keeps the address-range bookkeeping (MEM_MAPPED / MEM_IMAGE
// regions of type Commit). SectionManager is the authoritative view table: a
// view base returned by map_view() lives until unmap_view().
//
// Synchronisation: none. One kernel instance is one Windows thread (see
// nt_kernel.hpp), so SectionManager and the thread-local SectionServices
// binding follow the same single-thread contract.
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "windroid/address_space.hpp"
#include "windroid/nt_status.hpp"
#include "windroid/syscall_table.hpp"

namespace windroid {

class AddressSpace;

// Section-specific status codes that do not live in nt_status.hpp (which is
// shared with NtKernel and is not touched by M2). Values are from the NT
// status code list (ntstatus.h).
inline constexpr std::uint32_t kStatusSectionTooBig = 0xC0000040u;
inline constexpr std::uint32_t kStatusMappedFileSizeZero = 0xC000011Eu;
inline constexpr std::uint32_t kStatusSectionProtection = 0xC000004Eu;
inline constexpr std::uint32_t kStatusInvalidFileForSection = 0xC0000020u;
inline constexpr std::uint32_t kStatusSectionNotImage = 0xC0000049u;
inline constexpr std::uint32_t kStatusImageNotAtBase = 0x40000003u;
inline constexpr std::uint32_t kStatusMappedAlignment = 0xC0000220u;
inline constexpr std::uint32_t kStatusFileLockConflict = 0xC0000054u;
inline constexpr std::uint32_t kStatusNotMappedView = 0xC0000019u;
inline constexpr std::uint32_t kStatusInvalidViewSize = 0xC000001Fu;
// First section handle value. Section handles live in the high handle-space
// segment [kSectionHandleBase, ...) (each new handle adds 4); the kernel's
// NtClose router keeps the low ids (from 4) for synchronous objects, so the two
// spaces never overlap. Callers may rely on handle >= kSectionHandleBase.
inline constexpr std::uint64_t kSectionHandleBase = 0x10000000ull;

// ABI constants used by the section services. They mirror the values in the
// Windows SDK headers (winnt.h / ntifs.h) for ARM64.
namespace section_abi {

// NTSTATUS values that already exist in nt_status.hpp, re-exported under the
// section ABI namespace so the handlers read clearly.
inline constexpr std::uint32_t kStatusSuccess = windroid::kStatusSuccess;
inline constexpr std::uint32_t kStatusNotImplemented = windroid::kStatusNotImplemented;
inline constexpr std::uint32_t kStatusInvalidParameter = windroid::kStatusInvalidParameter;
inline constexpr std::uint32_t kStatusInvalidHandle = windroid::kStatusInvalidHandle;
inline constexpr std::uint32_t kStatusAccessViolation = windroid::kStatusAccessViolation;
inline constexpr std::uint32_t kStatusAccessDenied = windroid::kStatusAccessDenied;
inline constexpr std::uint32_t kStatusNoMemory = windroid::kStatusNoMemory;
inline constexpr std::uint32_t kStatusObjectNameInvalid = windroid::kStatusObjectNameInvalid;
inline constexpr std::uint32_t kStatusObjectNameCollision = windroid::kStatusObjectNameCollision;
inline constexpr std::uint32_t kStatusObjectNameNotFound = windroid::kStatusObjectNameNotFound;
inline constexpr std::uint32_t kStatusInvalidPageProtection = windroid::kStatusInvalidPageProtection;

// The current-process pseudo handle. Same value as windroid::kCurrentProcessHandle
// in nt_kernel.hpp; declared under its own name so section_manager.hpp does not
// depend on nt_kernel.hpp (and does not collide with its definition).
inline constexpr std::uint64_t kCurrentProcessHandle = ~std::uint64_t{0};

// PAGE_* protections accepted for a section and for a view.
inline constexpr std::uint32_t kPageNoAccess = 0x01;
inline constexpr std::uint32_t kPageReadOnly = 0x02;
inline constexpr std::uint32_t kPageReadWrite = 0x04;
inline constexpr std::uint32_t kPageWriteCopy = 0x08;
inline constexpr std::uint32_t kPageExecute = 0x10;
inline constexpr std::uint32_t kPageExecuteRead = 0x20;
inline constexpr std::uint32_t kPageExecuteReadWrite = 0x40;
inline constexpr std::uint32_t kPageExecuteWriteCopy = 0x80;

// AllocationAttributes accepted by NtCreateSection.
inline constexpr std::uint32_t kSecFile = 0x00080000;
inline constexpr std::uint32_t kSecImage = 0x01000000;
// The view's protection and mapping are fixed for its lifetime.
inline constexpr std::uint32_t kSecNoChange = 0x00400000;
inline constexpr std::uint32_t kSecReserve = 0x04000000;
inline constexpr std::uint32_t kSecCommit = 0x08000000;
inline constexpr std::uint32_t kSecNoCache = 0x10000000;
inline constexpr std::uint32_t kSecWriteCombine = 0x40000000;
inline constexpr std::uint32_t kSecLargePages = 0x80000000;
// M2-only documented attribute; not accepted yet (see create_file_section).
inline constexpr std::uint32_t kSecProtectedImage = 0x00000001;
inline constexpr std::uint32_t kSecImageNoExecute = kSecImage | kSecNoCache;

// AllocationType bits accepted by NtMapViewOfSection. MEM_RESERVE is rejected
// with STATUS_NOT_SUPPORTED; MEM_COMMIT is the only supported mode.
inline constexpr std::uint32_t kMemCommit = 0x00001000;
inline constexpr std::uint32_t kMemReserve = 0x00002000;
inline constexpr std::uint32_t kMemTopDown = 0x00100000;
inline constexpr std::uint32_t kMemDifferentImageBaseOk = 0x00800000;

// ViewInheritDisposition values accepted by NtMapViewOfSection.
inline constexpr std::uint32_t kViewShare = 1;
inline constexpr std::uint32_t kViewUnmap = 2;

// Maximum ZeroBits accepted when the kernel chooses the view base.
inline constexpr std::uint32_t kMaxZeroBits = 20;

// Standard access masks; recorded on handles but not enforced yet (there is no
// object manager security descriptor in this milestone).
inline constexpr std::uint32_t kSectionAllAccess = 0x000F0000u | 0x0001u;
inline constexpr std::uint32_t kSectionQuery = 0x0001u;
inline constexpr std::uint32_t kSectionMapWrite = 0x0002u;
inline constexpr std::uint32_t kSectionMapRead = 0x0004u;
inline constexpr std::uint32_t kSectionMapExecute = 0x0008u;

// OBJECT_ATTRIBUTES layout on ARM64 (48 bytes).
inline constexpr std::uint32_t kObjectAttributesSize = 48;
// UNICODE_STRING layout on ARM64 (16 bytes).
inline constexpr std::uint32_t kUnicodeStringSize = 16;

}  // namespace section_abi

enum class SectionKind : std::uint8_t {
    Pagefile,
    File,
    Image,
};

// Description of a live section object. `handle_references` counts open handle
// table entries; `view_references` counts live views. The section object is
// destroyed when both drop to zero (and its name, if any, disappears with it).
struct SectionInfo {
    SectionKind kind = SectionKind::Pagefile;
    std::uint32_t page_protection = section_abi::kPageNoAccess;
    std::uint32_t allocation_attributes = 0;
    std::uint64_t maximum_size = 0;   // rounded section size in bytes
    std::uint64_t file_size = 0;      // bytes copied from the file (File/Image)
    std::uint64_t file_offset = 0;    // byte offset of the mapped file range
    std::u16string name;              // canonical lower-case name, empty if unnamed
    std::uint32_t handle_references = 0;
    std::uint32_t view_references = 0;
};

// Description of a live view. `base_address` is the view's base; query_view()
// accepts any address inside the view and reports the enclosing view.
struct ViewInfo {
    std::uint64_t base_address = 0;
    std::uint64_t size = 0;             // rounded view size in bytes
    std::uint64_t committed_size = 0;   // pagefile views: committed prefix; else == size
    std::uint64_t section_offset = 0;   // byte offset into the section (page aligned)
    // Initial effective protection at map time. protect_view() updates both
    // fields to the most recently requested protection; the per-page values in
    // the AddressSpace are authoritative for access checks and NtQueryVirtualMemory.
    std::uint32_t page_protection = section_abi::kPageNoAccess;  // effective protection
    std::uint32_t requested_protection = section_abi::kPageNoAccess;
    std::uint32_t allocation_type = 0;
    std::uint32_t inherit_disposition = 0;
    std::uint32_t allocation_attributes = 0;
    SectionKind kind = SectionKind::Pagefile;
    std::uint64_t section_handle = 0;   // handle used to create the view
    std::u16string section_name;
};

// Arguments of one NtMapViewOfSection call (the two stack arguments included).
struct MapViewRequest {
    std::uint64_t section_handle = 0;
    std::uint64_t base_address = 0;        // 0: let the kernel choose
    std::uint32_t zero_bits = 0;
    std::uint64_t commit_size = 0;         // pagefile only; 0 = commit the whole view
    std::uint64_t section_offset = 0;
    std::uint64_t view_size = 0;           // 0 = to the end of the section
    std::uint32_t inherit_disposition = 0;
    std::uint32_t allocation_type = section_abi::kMemCommit;
    std::uint32_t page_protection = 0;
};

// Section objects and views over one AddressSpace.
//
// Error codes:
//   create_pagefile_section:
//     *handle null -> INVALID_PARAMETER; page_protection not one of the eight
//     PAGE_* values -> INVALID_PAGE_PROTECTION; maximum_size 0 or rounding
//     overflow -> INVALID_PARAMETER; SEC_IMAGE/SEC_FILE/SEC_PROTECTED_IMAGE set
//     -> INVALID_PARAMETER; SEC_COMMIT|SEC_NO_CHANGE is accepted and enforced
//     on every view of the section (see protect_view);
//     SEC_RESERVE/SEC_LARGE_PAGES/SEC_WRITE_COMBINE or an unknown bit ->
//     NOT_SUPPORTED; name invalid (empty only allowed when
//     name==nullptr, see below) or already taken -> OBJECT_NAME_INVALID /
//     OBJECT_NAME_COLLISION. ntdll passes an explicit length; here a
//     std::u16string_view name of empty() with a non-null data() is treated as
//     an empty name -> OBJECT_NAME_INVALID, while a default-constructed view
//     (data()==nullptr) means "unnamed".
//   create_file_section:
//     as above, plus offset/length outside the buffer or zero effective length
//     -> INVALID_PARAMETER; SEC_IMAGE with page_protection not
//     PAGE_EXECUTE* -> INVALID_PAGE_PROTECTION; SEC_IMAGE_NO_EXECUTE requires
//     PAGE_READONLY. SEC_FILE is implied for file-backed sections (explicit or
//     absent both accepted). SEC_IMAGE cannot be combined with SEC_RESERVE,
//     SEC_LARGE_PAGES or SEC_NO_CHANGE (the combination -> INVALID_PARAMETER,
//     as NtCreateSection rejects it). A non-image file-backed section may carry
//     SEC_NO_CHANGE; it is enforced on its views exactly like on pagefile
//     sections.
//   open_section:
//     handle null/name invalid -> INVALID_PARAMETER; name empty -> NOT_FOUND;
//     name not currently present -> OBJECT_NAME_NOT_FOUND.
//   close_handle:
//     unknown handle -> INVALID_HANDLE. It only closes the handle: views need
//     not be unmapped first and stay valid (and keep the section body alive)
//     until unmap_view(). Closing the last handle of a named section drops its
//     name immediately; the name can then be reused.
//   map_view:
//     unknown section handle -> INVALID_HANDLE; unknown view protection ->
//     INVALID_PAGE_PROTECTION; SectionOffset not page aligned or BaseAddress
//     (when non-zero) not allocation-granularity aligned ->
//     MAPPED_ALIGNMENT; zero_bits > 20 with BaseAddress 0 -> INVALID_PARAMETER;
//     section_offset >= section size or view exceeding the section ->
//     INVALID_VIEW_SIZE; image section with non-zero SectionOffset ->
//     INVALID_PARAMETER; image section with a ViewSize other than 0 or the
//     section size -> INVALID_VIEW_SIZE; InheritDisposition not 1 or 2 ->
//     INVALID_PARAMETER; MEM_RESERVE set -> NOT_SUPPORTED; AllocationType
//     (minus MEM_TOP_DOWN/MEM_DIFFERENT_IMAGE_BASE_OK/SEC_NO_CHANGE) not
//     exactly MEM_COMMIT -> INVALID_PARAMETER; SEC_NO_CHANGE in AllocationType
//     is accepted and locks this view to its initial protection even when the
//     section was not created with SEC_NO_CHANGE; commit_size is only
//     meaningful on pagefile views
//     (rounded up to the page; larger than the view -> INVALID_PARAMETER), and
//     is ignored on file/image views; protection incompatible
//     with the section protection -> SECTION_PROTECTION; address conflict ->
//     CONFLICTING_ADDRESSES; no gap large enough -> NO_MEMORY.
//   unmap_view:
//     address not inside any view -> NOT_MAPPED_VIEW. `address` may be any
//     address inside the view; the whole view is removed. SEC_NO_CHANGE does
//     not prevent unmapping: Windows' NtUnmapViewOfSection allows deletion of
//     an ordinary (non MiSecureVirtualMemory-secured) SEC_NO_CHANGE view.
//   read_view / write_view:
//     address not inside a view / offset+size past the view end -> NOT_MAPPED_VIEW
//     / INVALID_VIEW_SIZE (a null buffer with non-zero size -> INVALID_PARAMETER);
//     access not permitted by any page's effective protection, or a range
//     reaching past the committed prefix of a pagefile view (commit_size, or the
//     whole view when commit_size was 0) -> ACCESS_VIOLATION.
//
// Protection compatibility (view must be allowed by the section protection):
//   * NOACCESS view is always allowed.
//   * Direct-write views (READWRITE, EXECUTE_READWRITE) need a writable section
//     (READWRITE or EXECUTE_READWRITE).
//   * Execute views (EXECUTE*, EXECUTE_READ*, EXECUTE_WRITECOPY) need an
//     executable section (EXECUTE*, EXECUTE_READ*, EXECUTE_WRITECOPY).
//   * Read views (READONLY, EXECUTE_READ, EXECUTE_READWRITE, EXECUTE_WRITECOPY)
//     and copy-on-write views (WRITECOPY, EXECUTE_WRITECOPY) need a readable
//     section (anything except NOACCESS and EXECUTE-only).
//   * EXECUTE_WRITECOPY needs both execute and read.
// Image sections ignore the requested view protection for the effective
// protection: the view always runs with the section's page protection; the
// requested value must still be a valid PAGE_* value and, for
// SEC_IMAGE_NO_EXECUTE, must be PAGE_READONLY (else SECTION_PROTECTION).
class SectionManager {
public:
    explicit SectionManager(AddressSpace& address_space) noexcept;
    ~SectionManager();

    SectionManager(const SectionManager&) = delete;
    SectionManager& operator=(const SectionManager&) = delete;

    // --- Section objects ---

    // Creates an anonymous pagefile-backed section of `maximum_size` bytes
    // (rounded up to the page size). `handle` receives the section handle.
    std::uint32_t create_pagefile_section(std::uint32_t page_protection,
                                          std::uint64_t maximum_size,
                                          std::uint32_t allocation_attributes,
                                          std::uint64_t* handle,
                                          std::u16string_view name = {});

    // Creates a file-backed section over file_bytes[file_offset, file_offset +
    // file_length). file_length == 0 maps to the end of the buffer. The bytes
    // are copied, so the caller's buffer may be released afterwards.
    //
    // For SEC_FILE the resulting section size is the effective length rounded
    // up to the page size and the bytes are laid out flat. For SEC_IMAGE the
    // effective bytes are validated with PeExecutable::parse() and, when they
    // form a supported PE32+ image, laid out by RVA with PeExecutable::layout():
    // headers at offset 0, each section's raw bytes at its VirtualAddress and
    // zero-filled gaps, with the section size being SizeOfImage rounded up to
    // the page size. The effective file length is still reported as file_size
    // and file_offset is recorded. Non-PE synthetic image bytes fall back to the
    // flat layout (effective length rounded to the page). An image section maps
    // as a whole at offset 0. SEC_IMAGE requires an executable section
    // protection (PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE or
    // PAGE_EXECUTE_WRITECOPY) and SEC_IMAGE_NO_EXECUTE requires PAGE_READONLY;
    // anything else yields INVALID_PAGE_PROTECTION. SEC_NO_CACHE on a non-image
    // file section yields INVALID_PARAMETER. File/Image sections always accept
    // an explicit SEC_FILE attribute (it is implied when absent).
    std::uint32_t create_file_section(const std::vector<std::uint8_t>& file_bytes,
                                      std::uint64_t file_offset,
                                      std::uint64_t file_length,
                                      std::uint32_t page_protection,
                                      std::uint32_t allocation_attributes,
                                      std::uint64_t* handle,
                                      std::u16string_view name = {});

    // Closes one handle. Unknown handles yield INVALID_HANDLE. Closing the last
    // handle of a named section removes its name; views keep the body alive.
    std::uint32_t close_handle(std::uint64_t handle);

    // Duplicates an open section handle within the same process. On success
    // `duplicate` receives a distinct handle referring to the same section and
    // raises its handle reference count; closing the source leaves the
    // duplicate (and any views) valid. A null output or unknown source yields
    // INVALID_PARAMETER or INVALID_HANDLE respectively.
    std::uint32_t duplicate_handle(std::uint64_t handle, std::uint32_t desired_access,
                                   std::uint64_t* duplicate);

    // Opens an existing named section and returns a new handle. `desired_access`
    // is recorded on the handle; access checks are not enforced in M2. An empty
    // name yields OBJECT_NAME_NOT_FOUND; an embedded NUL yields
    // OBJECT_NAME_INVALID.
    std::uint32_t open_section(std::u16string_view name,
                               std::uint32_t desired_access,
                               std::uint64_t* handle);

    // --- Views ---

    // Maps the section named by request.section_handle. On success `mapped`
    // (when non-null) receives the view description.
    std::uint32_t map_view(const MapViewRequest& request, ViewInfo* mapped = nullptr);

    // Unmaps the view containing `address` (any address inside works; on
    // success *removed, when non-null, receives the removed view).
    std::uint32_t unmap_view(std::uint64_t address, ViewInfo* removed = nullptr);

    // Reports the view containing `address` (base/limit included). Returns
    // NOT_MAPPED_VIEW when address is not inside a view.
    std::uint32_t query_view(std::uint64_t address, ViewInfo& info) const;

    // Changes the protection of pages inside one live section view. This is
    // the SectionManager side of NtProtectVirtualMemory on a mapped view:
    // *base and *size are rounded to the page size, the requested protection
    // is validated against the section's maximum protection, the per-page
    // AddressSpace regions are updated, ViewInfo::page_protection and
    // requested_protection are set to the new protection, and *old_protection
    // receives the first page's previous effective protection. The per-page
    // AddressSpace protections are authoritative for later read_view(),
    // write_view() and NtQueryVirtualMemory calls, so a subrange can carry a
    // different protection from the rest of the view. A null argument or zero
    // size yields INVALID_PARAMETER; a range that is not covered by one view
    // yields NOT_MAPPED_VIEW (or NOT_SUPPORTED when it leaves the view); an
    // incompatible protection yields SECTION_PROTECTION; a SEC_NO_CHANGE view
    // (section created with SEC_NO_CHANGE, or view mapped with SEC_NO_CHANGE in
    // AllocationType) rejects any protection different from its current one
    // with INVALID_PAGE_PROTECTION, checked before the compatibility rules,
    // while a request for the current protection is a successful no-op that
    // still rounds *base/*size and reports the current protection as
    // *old_protection.
    //
    // Data/pagefile-backed sections keep the normal view-protection
    // compatibility rules; a WRITECOPY/EXECUTE_WRITECOPY section maximum also
    // permits the corresponding directly-writable protection (ntdll makes image
    // data pages directly writable) while writes on those views stay private to
    // the view (copy-on-write origin). Image views accept any valid PAGE_*
    // protection so the image loader can adjust individual pages after mapping;
    // an executable protection on a SEC_IMAGE_NO_EXECUTE image yields
    // SECTION_PROTECTION.
    std::uint32_t protect_view(std::uint64_t* base, std::uint64_t* size,
                               std::uint32_t new_protection,
                               std::uint32_t* old_protection);

    // Reports the section behind `section_handle`; INVALID_HANDLE otherwise.
    std::uint32_t query_section(std::uint64_t section_handle, SectionInfo& info) const;

    // Reads/writes the modelled backing store through a view's protections.
    // Permissions are evaluated per page from the AddressSpace, so pages whose
    // protection was changed by protect_view() can differ from the rest of the
    // view:
    //   * READONLY/EXECUTE_READ/READWRITE/EXECUTE_READWRITE and the WRITECOPY
    //     variants are readable; NOACCESS and EXECUTE-only pages are not.
    //   * READWRITE/EXECUTE_READWRITE pages write shared section pages directly,
    //     except on a view of a WRITECOPY/EXECUTE_WRITECOPY section: those
    //     keep their copy-on-write origin and always write into the view's
    //     private pages. A view that already owns a private page keeps writing
    //     to it.
    //   * WRITECOPY/EXECUTE_WRITECOPY pages copy the page into the view's
    //     private pages on first write; other views of the same section keep
    //     the original contents.
    //   * EXECUTE/NOACCESS pages are not writable; a denied access returns
    //     ACCESS_VIOLATION and changes nothing. The whole range is validated
    //     for readability/writability before any byte is copied.
    // `view_address` is any address inside the view; `offset` is relative to it
    // and the range must stay inside the view. On a pagefile view the range must
    // also stay inside the committed prefix (commit_size, or the whole view when
    // commit_size was 0); anything past it yields ACCESS_VIOLATION.
    std::uint32_t read_view(std::uint64_t view_address, std::uint64_t offset, void* buffer,
                            std::size_t size) const noexcept;
    // Copies the view's backing bytes without consulting the guest page
    // protection. Hosts with real page tables use this to materialize views
    // mapped with PAGE_EXECUTE (or PAGE_NOACCESS before a later protect), where
    // read_view correctly reports ACCESS_VIOLATION for guest reads.
    // `view_address` may be any address inside the view (like read_view) and
    // `offset` is relative to it; the range must stay inside the view and, on a
    // pagefile view, inside the committed prefix. Bounds and buffer validation
    // match read_view, but page protections are not consulted.
    std::uint32_t read_view_backing(std::uint64_t view_address, std::uint64_t offset, void* buffer,
                                    std::size_t size) const noexcept;
    std::uint32_t write_view(std::uint64_t view_address, std::uint64_t offset,
                             const void* buffer, std::size_t size) noexcept;

    // --- Introspection ---

    std::size_t view_count() const noexcept;
    std::size_t section_count() const noexcept;  // live section objects (handles or views)
    std::size_t handle_count() const noexcept;   // open section handles

    // Protection helpers (also usable by NtProtectVirtualMemory integration).
    // A valid page protection is exactly one of the eight PAGE_* base values;
    // cache/guard modifiers are not accepted for sections and views in M2.
    static bool is_valid_page_protection(std::uint32_t page_protection) noexcept;
    static bool view_protection_allowed(std::uint32_t section_protection,
                                        std::uint32_t view_protection) noexcept;

    // Canonical name form: ASCII 'A'..'Z' folded to lower case; every other
    // UTF-16 code unit is kept. Windows object names are compared
    // case-insensitively for ASCII.
    static std::u16string canonical_section_name(std::u16string_view name);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Returns bytes of the open file identified by `file_handle`. Returns
// STATUS_SUCCESS on success; any other value aborts NtCreateSection.
using SectionFileResolver = std::uint32_t (*)(void* context, std::uint64_t file_handle,
                                              std::vector<std::uint8_t>& contents);

// Resolves NtOpenSection for a name relative to a non-null RootDirectory
// handle. The callback owns any object-directory policy (for example the
// KnownDlls directory) and returns a section handle on success.
using SectionOpenResolver = std::uint32_t (*)(void* context, std::uint64_t root_directory,
                                              std::u16string_view name,
                                              std::uint32_t desired_access,
                                              std::uint64_t* handle);

// Notified after NtMapViewOfSection has both installed the view and published
// its base/size to the caller. A host with real page tables can use this to
// copy the section's backing bytes into the freshly materialised pages. The
// view is already committed and no observer failure can roll it back.
using SectionViewObserver = void (*)(void* context, const ViewInfo& view);

// Options for SectionServices.
struct SectionServicesOptions {
    // Resolves a guest FileHandle passed to NtCreateSection into file bytes.
    // nullptr means "no files are open": any non-zero FileHandle is answered
    // with STATUS_INVALID_HANDLE.
    SectionFileResolver file_resolver = nullptr;
    void* file_resolver_context = nullptr;
    // When null, opening a section relative to a non-null RootDirectory keeps
    // answering STATUS_NOT_SUPPORTED.
    SectionOpenResolver open_resolver = nullptr;
    void* open_resolver_context = nullptr;
    // Optional observer invoked after a view has been mapped successfully.
    SectionViewObserver view_observer = nullptr;
    void* view_observer_context = nullptr;
};

// Wiring for the four section system services.
//
// NtMapViewOfSection takes its last two arguments (AllocationType and
// PageProtection) on the stack, which SyscallCall does not carry. The handler
// therefore reads them from guest memory at the guest SP captured by bind().
// One kernel is one guest thread, so the binding is thread-local; NtKernel is
// expected to construct one SectionServices next to its AddressSpace and wrap
// each trap dispatch:
//
//     auto binding = services.bind(frame.sp);   // before trap_.dispatch(...)
//     trap_.dispatch(frame, instruction);
//
// (ScopedBinding restores the previous binding on scope exit, so recursive or
// nested dispatch works; binding from another thread does not leak across
// threads.)
//
// Handlers answer STATUS_NOT_IMPLEMENTED when no SectionServices is bound.
// NtMapViewOfSection also answers STATUS_NOT_IMPLEMENTED when the current
// binding carries guest_sp == 0 (the stack arguments are unreadable), which is
// how a direct handler invocation without bind() behaves.
//
// NtCreateSection file-backed sections need file contents from somewhere. The
// resolver callback receives the guest FileHandle value and returns the bytes
// of that file together with a status. With no resolver installed, a non-zero
// FileHandle yields STATUS_INVALID_HANDLE without touching memory. The
// callback may return any NTSTATUS; a failure is propagated unchanged. For
// images (SEC_IMAGE), MaximumSize must be 0 (INVALID_PARAMETER otherwise) and
// for non-image file sections MaximumSize larger than the resolved file
// yields STATUS_SECTION_TOO_BIG.
class SectionServices {
public:
    using FileResolver = SectionFileResolver;

    explicit SectionServices(AddressSpace& address_space, SectionServicesOptions options = {});
    ~SectionServices();

    SectionServices(const SectionServices&) = delete;
    SectionServices& operator=(const SectionServices&) = delete;

    // Registers NtCreateSection, NtOpenSection, NtMapViewOfSection and
    // NtUnmapViewOfSection by export name. Call before binding an ntdll image.
    void register_handlers(SyscallTable& table) const;

    // RAII binding of "the SectionServices handling traps on this thread" plus
    // the guest SP for stack arguments. Non-copyable, non-movable.
    class ScopedBinding {
    public:
        ScopedBinding(const SectionServices& services, std::uint64_t guest_sp) noexcept;
        ~ScopedBinding();
        ScopedBinding(const ScopedBinding&) = delete;
        ScopedBinding& operator=(const ScopedBinding&) = delete;

    private:
        const SectionServices* previous_services_;
        std::uint64_t previous_sp_;
    };

    [[nodiscard]] ScopedBinding bind(std::uint64_t guest_sp = 0) const noexcept;

    SectionManager& manager() noexcept { return manager_; }
    const SectionManager& manager() const noexcept { return manager_; }
    const AddressSpace& address_space() const noexcept { return *address_space_; }

private:
    static std::uint64_t handle_create_section(SyscallCall& call);
    static std::uint64_t handle_open_section(SyscallCall& call);
    static std::uint64_t handle_map_view_of_section(SyscallCall& call);
    static std::uint64_t handle_unmap_view_of_section(SyscallCall& call);

    AddressSpace* address_space_;
    // Mutable so that handlers reached through the thread-local const
    // SectionServices binding can still map/unmap views.
    mutable SectionManager manager_;
    SectionServicesOptions options_;

    static thread_local const SectionServices* g_current;
    static thread_local std::uint64_t g_current_guest_sp;
};

}  // namespace windroid
