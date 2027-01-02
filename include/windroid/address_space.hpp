// User-mode AddressSpace: a pure bookkeeping model of Windows virtual memory.
//
// This is the M1/M2 memory model: it tracks which ranges are reserved,
// committed or free, with their protection attributes, and it records section
// views as committed allocations of type MEM_MAPPED or MEM_IMAGE (see map()).
// It does NOT map host memory, touch page tables or translate protections to
// mprotect; the section backing bytes live in SectionManager, which owns the
// view table (see section_manager.hpp). Keeping the logic pure makes every
// rule unit-testable on any host.
//
// Semantics follow the documented NtAllocateVirtualMemory,
// NtFreeVirtualMemory, NtProtectVirtualMemory and NtQueryVirtualMemory
// contracts as closely as an M1 prototype needs; divergences are listed in
// docs/research/memory-model.md and in the comments below.
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "windroid/nt_status.hpp"

namespace windroid {

// Defaults for a 4 KB-page ARM64 target. A 16 KB-page device needs an explicit
// configuration; nothing here silently assumes the host page size.
inline constexpr std::uint64_t kDefaultPageSize = 4096;
inline constexpr std::uint64_t kDefaultAllocationGranularity = 0x10000;
inline constexpr std::uint64_t kDefaultMinimumUserAddress = 0x10000;
inline constexpr std::uint64_t kDefaultMaximumUserAddress = 0x800000000000ull;  // 1 << 47

// winnt.h memory constants (stable Windows ABI values).
inline constexpr std::uint32_t kMemCommit = 0x00001000u;
inline constexpr std::uint32_t kMemReserve = 0x00002000u;
inline constexpr std::uint32_t kMemDecommit = 0x00004000u;
inline constexpr std::uint32_t kMemRelease = 0x00008000u;
inline constexpr std::uint32_t kMemFree = 0x00010000u;
inline constexpr std::uint32_t kMemPrivate = 0x00020000u;
inline constexpr std::uint32_t kMemMapped = 0x00040000u;
inline constexpr std::uint32_t kMemImage = 0x01000000u;

// winnt.h page protection flags. Values match the public ABI.
inline constexpr std::uint32_t kPageNoAccess = 0x01u;
inline constexpr std::uint32_t kPageReadOnly = 0x02u;
inline constexpr std::uint32_t kPageReadWrite = 0x04u;
inline constexpr std::uint32_t kPageWriteCopy = 0x08u;
inline constexpr std::uint32_t kPageExecute = 0x10u;
inline constexpr std::uint32_t kPageExecuteRead = 0x20u;
inline constexpr std::uint32_t kPageExecuteReadWrite = 0x40u;
inline constexpr std::uint32_t kPageExecuteWriteCopy = 0x80u;
inline constexpr std::uint32_t kPageGuard = 0x100u;
inline constexpr std::uint32_t kPageNoCache = 0x200u;
inline constexpr std::uint32_t kPageWriteCombine = 0x400u;

enum class RegionState : std::uint32_t {
    Free = 0,
    Reserve = 1,
    Commit = 2,
};

// A maximal contiguous range with identical state, protection, type and
// allocation base. Adjacent ranges with identical attributes are always merged.
struct MemoryRegion {
    std::uint64_t base = 0;
    std::uint64_t size = 0;
    RegionState state = RegionState::Free;
    std::uint32_t protection = 0;             // PAGE_*; 0 for free, PAGE_NOACCESS for reserved
    std::uint32_t type = 0;                   // MEM_PRIVATE / MEM_MAPPED / MEM_IMAGE; 0 for free
    std::uint64_t allocation_base = 0;        // base of the MM_ALLOCATION that owns this range
    std::uint32_t allocation_protection = 0;  // initial protection of that allocation (0 if none)
};

// Snapshot returned for a query on one address (Windows MEMORY_BASIC_INFORMATION).
struct MemoryInfo {
    std::uint64_t base = 0;
    std::uint64_t allocation_base = 0;
    std::uint32_t allocation_protection = 0;
    std::uint64_t region_size = 0;
    RegionState state = RegionState::Free;
    std::uint32_t protection = 0;
    std::uint32_t type = 0;
};

struct AddressSpaceConfig {
    std::uint64_t page_size = kDefaultPageSize;
    std::uint64_t allocation_granularity = kDefaultAllocationGranularity;
    std::uint64_t minimum_address = kDefaultMinimumUserAddress;
    std::uint64_t limit_address = kDefaultMaximumUserAddress;  // exclusive
};

class AddressSpace {
public:
    explicit AddressSpace(const AddressSpaceConfig& config = {}) noexcept;

    const AddressSpaceConfig& config() const noexcept { return config_; }
    bool valid() const noexcept { return valid_; }

    // NtAllocateVirtualMemory semantics.
    //   allocation_type must contain MEM_RESERVE and/or MEM_COMMIT (in M1 the
    //   only accepted bits; type is recorded as MEM_PRIVATE).
    //   *base == 0: caller lets the kernel choose. By default the lowest free
    //     gap at or above minimum_address, aligned to allocation_granularity,
    //     is used. With top_down set, the highest such gap below
    //     limit_address is used instead (MEM_TOP_DOWN placement).
    //     Requires MEM_RESERVE.
    //   *base != 0: rounded down to allocation_granularity for a reservation
    //     (with or without commit) or to page_size for commit-only.
    //   *size is rounded up to page_size.
    //   A reservation must not overlap any existing region. A commit-only call
    //   must cover only reserved pages of one or more allocations; any
    //   committed page yields ALREADY_COMMITTED, any free page yields
    //   CONFLICTING_ADDRESSES.
    //   On success *base and *size hold the rounded values.
    std::uint32_t allocate(std::uint64_t* base, std::uint64_t* size,
                           std::uint32_t allocation_type, std::uint32_t protection,
                           bool top_down = false);

    // NtFreeVirtualMemory semantics.
    //   MEM_RELEASE: *size must be 0 and *base must equal an allocation base;
    //     the whole allocation (all its regions) is removed. Returns
    //     FREE_VM_NOT_AT_BASE otherwise. On success *base is unchanged, *size 0.
    //     Mapped views (MEM_MAPPED/MEM_IMAGE) are not private allocations:
    //     MEM_RELEASE on one yields FREE_VM_NOT_AT_BASE. Unmap them with
    //     unmap()/SectionManager::unmap_view() instead.
    //   MEM_DECOMMIT: *base rounded down to page_size, *size rounded up. Every
    //     page must belong to an allocation (reserved or committed); committed
    //     pages become reserved with PAGE_NOACCESS, reserved pages are
    //     unchanged. Free gaps yield MEMORY_NOT_ALLOCATED. A range intersecting
    //     a mapped view yields NOT_SUPPORTED: views in this model stay wholly
    //     committed until unmapped.
    //   Other values of free_type yield INVALID_PARAMETER.
    std::uint32_t free(std::uint64_t* base, std::uint64_t* size, std::uint32_t free_type);

    // NtProtectVirtualMemory semantics.
    //   Only committed pages can be protected; any free or merely reserved
    //   page in the range yields NOT_COMMITTED (or INVALID_PARAMETER for
    //   free ranges below minimum_address). new_protection must be a valid
    //   PAGE_* value (base protection bits plus optional GUARD/NOCACHE/
    //   WRITECOMBINE). *base rounded down to page_size, *size rounded up to
    //   page_size. *old_protection receives the protection of the first page.
    //   A range intersecting a mapped view yields NOT_SUPPORTED: SectionManager
    //   owns a view's protection (validated against the section's maximum
    //   protection), so it must not be changed behind its back.
    //   NtProtectVirtualMemory routes ranges inside a section view to
    //   SectionManager::protect_view(), which validates the request and calls
    //   protect_view_pages(); protect() itself still rejects mapped views.
    std::uint32_t protect(std::uint64_t* base, std::uint64_t* size,
                          std::uint32_t new_protection, std::uint32_t* old_protection);

    // Changes page protections for a range backed entirely by section views.
    // This is the low-level half of NtProtectVirtualMemory on mapped views:
    // SectionManager validates the requested protection against the section's
    // maximum and keeps its ViewInfo in sync before calling this. Unlike
    // protect(), this method accepts only kMemMapped/kMemImage committed
    // regions and returns NOT_SUPPORTED for private or mixed ranges. It does not
    // update the view's allocation_protection; NtQueryVirtualMemory reports the
    // per-page protection through MemoryInfo::protection and keeps the original
    // allocation protection in MemoryInfo::allocation_protection.
    std::uint32_t protect_view_pages(std::uint64_t* base, std::uint64_t* size,
                                     std::uint32_t new_protection,
                                     std::uint32_t* old_protection);

    // NtQueryVirtualMemory(MemoryBasicInformation) semantics.
    //   The page containing `address` is located. For a free gap, base is the
    //   queried page, region_size reaches the next region or the limit, state
    //   is free and the other fields are zero. Returns INVALID_ADDRESS when
    //   address >= limit_address or the configuration is invalid.
    std::uint32_t query(std::uint64_t address, MemoryInfo& info) const noexcept;

    // --- Section views (M2) ---
    //
    // map() installs a section view as one committed allocation of `type`
    // (MEM_MAPPED or MEM_IMAGE). The allocation_base is the view base and
    // allocation_protection is the view's effective protection. It is the
    // bookkeeping half of NtMapViewOfSection; SectionManager calls it after it
    // has validated the section handle, offset, size and protection, and keeps
    // the authoritative view table (base -> section, offset, private pages).
    //   *base == 0: lowest free gap at or above minimum_address aligned to
    //     allocation_granularity is used.
    //   *base != 0: the view is placed exactly at *base; *base must be
    //     allocation_granularity aligned (INVALID_PARAMETER otherwise) and must
    //     not overlap any existing region (CONFLICTING_ADDRESSES).
    //   *size is rounded up to page_size; zero or overflowing size yields
    //     INVALID_PARAMETER.
    //   protection must be a valid PAGE_* value, type must be MEM_MAPPED or
    //     MEM_IMAGE. On failure nothing is recorded.
    //   On success *base and *size hold the rounded values.
    std::uint32_t map(std::uint64_t* base, std::uint64_t* size,
                      std::uint32_t protection, std::uint32_t type);

    // unmap() removes the mapped allocation whose base equals `base` (all its
    // regions) and re-exposes the address range as free. Returns SUCCESS, or
    // FREE_VM_NOT_AT_BASE when `base` is not the base of a mapped allocation.
    // SectionManager::unmap_view() resolves any address inside a view to its
    // base and holds the authoritative view table.
    std::uint32_t unmap(std::uint64_t base);

    std::size_t region_count() const noexcept { return regions_.size(); }
    const std::vector<MemoryRegion>& regions() const noexcept { return regions_; }

private:
    AddressSpaceConfig config_{};
    bool valid_ = false;
    std::vector<MemoryRegion> regions_;
};

}  // namespace windroid
