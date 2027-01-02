#include "windroid/address_space.hpp"

#include <algorithm>
#include <cstdint>
#include <vector>

namespace windroid {
namespace {

bool is_power_of_two(std::uint64_t value) noexcept {
    return value != 0 && (value & (value - 1)) == 0;
}

std::uint64_t align_down(std::uint64_t value, std::uint64_t alignment) noexcept {
    return value & ~(alignment - 1);
}

bool align_up(std::uint64_t value, std::uint64_t alignment, std::uint64_t* out) noexcept {
    const std::uint64_t mask = alignment - 1;
    if (value > UINT64_MAX - mask) {
        return false;
    }
    *out = (value + mask) & ~mask;
    return true;
}

bool is_valid_protection(std::uint32_t protection) noexcept {
    if ((protection & ~0x7FFu) != 0) {
        return false;
    }
    switch (protection & 0xFFu) {
        case kPageNoAccess:
        case kPageReadOnly:
        case kPageReadWrite:
        case kPageWriteCopy:
        case kPageExecute:
        case kPageExecuteRead:
        case kPageExecuteReadWrite:
        case kPageExecuteWriteCopy:
            return true;
        default:
            return false;
    }
}

bool same_attributes(const MemoryRegion& a, const MemoryRegion& b) noexcept {
    return a.state == b.state && a.protection == b.protection && a.type == b.type &&
           a.allocation_base == b.allocation_base &&
           a.allocation_protection == b.allocation_protection;
}

// Sorts regions by base and merges adjacent ranges with identical attributes.
void normalize(std::vector<MemoryRegion>& regions) {
    std::sort(regions.begin(), regions.end(),
              [](const MemoryRegion& a, const MemoryRegion& b) { return a.base < b.base; });
    std::vector<MemoryRegion> merged;
    merged.reserve(regions.size());
    for (const MemoryRegion& region : regions) {
        if (!merged.empty() && merged.back().base + merged.back().size == region.base &&
            same_attributes(merged.back(), region)) {
            merged.back().size += region.size;
            continue;
        }
        merged.push_back(region);
    }
    regions.swap(merged);
}

// Splits regions at `begin` and `end` and applies `mutate` to the overlapping
// pieces; pieces outside the range are kept as they are. The caller has
// already validated that [begin, end) is covered by regions.
template <typename Mutate>
void rewrite_range(std::vector<MemoryRegion>& regions, std::uint64_t begin, std::uint64_t end,
                   Mutate&& mutate) {
    std::vector<MemoryRegion> next;
    next.reserve(regions.size() + 2);
    for (const MemoryRegion& region : regions) {
        const std::uint64_t region_end = region.base + region.size;
        if (region_end <= begin || region.base >= end) {
            next.push_back(region);
            continue;
        }
        const std::uint64_t overlap_begin = std::max(region.base, begin);
        const std::uint64_t overlap_end = std::min(region_end, end);
        if (region.base < overlap_begin) {
            MemoryRegion before = region;
            before.size = overlap_begin - region.base;
            next.push_back(before);
        }
        MemoryRegion middle = region;
        middle.base = overlap_begin;
        middle.size = overlap_end - overlap_begin;
        mutate(middle);
        next.push_back(middle);
        if (overlap_end < region_end) {
            MemoryRegion after = region;
            after.base = overlap_end;
            after.size = region_end - overlap_end;
            next.push_back(after);
        }
    }
    normalize(next);
    regions.swap(next);
}

bool range_fully_covered(const std::vector<MemoryRegion>& regions, std::uint64_t begin,
                         std::uint64_t end) noexcept {
    std::uint64_t cursor = begin;
    for (const MemoryRegion& region : regions) {
        const std::uint64_t region_end = region.base + region.size;
        if (region_end <= cursor) {
            continue;
        }
        if (region.base > cursor) {
            return false;
        }
        cursor = std::min(region_end, end);
        if (cursor >= end) {
            return true;
        }
    }
    return cursor >= end;
}

}  // namespace

AddressSpace::AddressSpace(const AddressSpaceConfig& config) noexcept : config_(config) {
    const std::uint64_t page = config_.page_size;
    const std::uint64_t granularity = config_.allocation_granularity;
    valid_ = is_power_of_two(page) && is_power_of_two(granularity) && granularity >= page &&
             config_.minimum_address < config_.limit_address &&
             (config_.minimum_address % page) == 0 && (config_.limit_address % page) == 0;
}

std::uint32_t AddressSpace::allocate(std::uint64_t* base, std::uint64_t* size,
                                     std::uint32_t allocation_type,
                                     std::uint32_t protection, bool top_down) {
    if (!valid_ || base == nullptr || size == nullptr) {
        return kStatusInvalidParameter;
    }
    constexpr std::uint32_t kAllowedTypes = kMemCommit | kMemReserve;
    if (allocation_type == 0 || (allocation_type & ~kAllowedTypes) != 0) {
        return kStatusInvalidParameter;
    }
    bool reserve = (allocation_type & kMemReserve) != 0;
    const bool commit = (allocation_type & kMemCommit) != 0;
    if (commit && !is_valid_protection(protection)) {
        return kStatusInvalidPageProtection;
    }
    const std::uint32_t effective_protection = commit ? protection : 0;

    const std::uint64_t page = config_.page_size;
    const std::uint64_t granularity = config_.allocation_granularity;

    std::uint64_t rounded_size = 0;
    if (*size == 0 || !align_up(*size, page, &rounded_size)) {
        return kStatusInvalidParameter;
    }

    const std::uint64_t hint = *base;
    // Windows accepts MEM_COMMIT without MEM_RESERVE when the caller lets the
    // kernel choose the address (*base == 0). The new allocation is implicitly
    // reserved and committed; commit-only over an explicit hint remains
    // limited to an existing reservation.
    if (hint == 0 && !reserve) {
        reserve = true;
    }
    std::uint64_t chosen_base = 0;
    if (hint == 0) {
        // Kernel picks a free range aligned to allocation granularity.
        if (!reserve) {
            return kStatusInvalidParameter;
        }
        if (top_down) {
            // Highest gap below the exclusive limit_address. regions_ is sorted
            // ascending, so walk downward and move below each conflicting hole.
            if (config_.limit_address < config_.minimum_address ||
                rounded_size > config_.limit_address - config_.minimum_address) {
                return kStatusNoMemory;
            }
            std::uint64_t candidate = align_down(config_.limit_address - rounded_size, granularity);
            if (candidate < config_.minimum_address) {
                return kStatusNoMemory;
            }
            for (auto it = regions_.rbegin(); it != regions_.rend(); ++it) {
                const std::uint64_t region_end = it->base + it->size;
                if (region_end <= candidate) {
                    break;  // This and every lower region lie below the gap.
                }
                if (it->base >= candidate + rounded_size) {
                    continue;  // Region lies above the gap.
                }
                if (it->base < rounded_size) {
                    return kStatusNoMemory;
                }
                candidate = align_down(it->base - rounded_size, granularity);
                if (candidate < config_.minimum_address) {
                    return kStatusNoMemory;
                }
            }
            chosen_base = candidate;
        } else {
            std::uint64_t candidate = 0;
            if (!align_up(config_.minimum_address, granularity, &candidate)) {
                return kStatusNoMemory;
            }
            for (const MemoryRegion& region : regions_) {
                const std::uint64_t region_end = region.base + region.size;
                if (region_end <= candidate) {
                    continue;
                }
                if (candidate <= region.base && rounded_size <= region.base - candidate) {
                    break;  // Fits in the gap before this region.
                }
                if (!align_up(region_end, granularity, &candidate)) {
                    return kStatusNoMemory;
                }
            }
            if (candidate > config_.limit_address ||
                rounded_size > config_.limit_address - candidate) {
                return kStatusNoMemory;
            }
            chosen_base = candidate;
        }
    } else {
        chosen_base = align_down(hint, reserve ? granularity : page);
        if (chosen_base < config_.minimum_address || chosen_base >= config_.limit_address ||
            rounded_size > config_.limit_address - chosen_base) {
            return kStatusInvalidParameter;
        }
        if (reserve) {
            const std::uint64_t end = chosen_base + rounded_size;
            for (const MemoryRegion& region : regions_) {
                if (region.base < end && chosen_base < region.base + region.size) {
                    return kStatusConflictingAddresses;
                }
            }
        }
    }

    if (!reserve) {
        // Commit-only: every page must be reserved (not committed, not free).
        const std::uint64_t end = chosen_base + rounded_size;
        std::uint64_t cursor = chosen_base;
        for (const MemoryRegion& region : regions_) {
            const std::uint64_t region_end = region.base + region.size;
            if (region_end <= cursor) {
                continue;
            }
            if (cursor >= end) {
                break;
            }
            if (region.base > cursor) {
                return kStatusConflictingAddresses;
            }
            if (region.state == RegionState::Commit) {
                return kStatusAlreadyCommitted;
            }
            cursor = std::min(region_end, end);
        }
        if (cursor < end) {
            return kStatusConflictingAddresses;
        }
    }

    if (reserve) {
        MemoryRegion region;
        region.base = chosen_base;
        region.size = rounded_size;
        region.state = commit ? RegionState::Commit : RegionState::Reserve;
        region.protection = commit ? effective_protection : kPageNoAccess;
        region.type = kMemPrivate;
        region.allocation_base = chosen_base;
        region.allocation_protection = commit ? effective_protection : 0;
        regions_.push_back(region);
        normalize(regions_);
    } else {
        rewrite_range(regions_, chosen_base, chosen_base + rounded_size,
                      [effective_protection](MemoryRegion& region) {
                          region.state = RegionState::Commit;
                          region.protection = effective_protection;
                          region.allocation_protection = effective_protection;
                      });
    }

    *base = chosen_base;
    *size = rounded_size;
    return kStatusSuccess;
}

std::uint32_t AddressSpace::free(std::uint64_t* base, std::uint64_t* size,
                                 std::uint32_t free_type) {
    if (!valid_ || base == nullptr || size == nullptr) {
        return kStatusInvalidParameter;
    }
    const std::uint64_t page = config_.page_size;

    if (free_type == kMemRelease) {
        // Win11 ARM64 ntdll passes the original allocation size when releasing
        // a region (observed in RtlQueryRegistryValuesEx cleanup). Windows
        // ignores RegionSize for MEM_RELEASE and releases the whole allocation;
        // the output size is still normalized to zero below.
        const std::uint64_t allocation = *base;
        if (allocation < config_.minimum_address || allocation >= config_.limit_address ||
            (allocation % page) != 0) {
            return kStatusFreeVmNotAtBase;
        }
        bool found = false;
        bool mapped = false;
        for (const MemoryRegion& region : regions_) {
            if (region.allocation_base == allocation) {
                found = true;
                if (region.type == kMemMapped || region.type == kMemImage) {
                    mapped = true;
                }
            }
        }
        // Mapped views are not private allocations; they are removed with
        // unmap()/NtUnmapViewOfSection, never with MEM_RELEASE.
        if (!found || mapped) {
            return kStatusFreeVmNotAtBase;
        }
        regions_.erase(std::remove_if(regions_.begin(), regions_.end(),
                                      [allocation](const MemoryRegion& region) {
                                          return region.allocation_base == allocation;
                                      }),
                       regions_.end());
        *base = allocation;
        *size = 0;
        return kStatusSuccess;
    }

    if (free_type == kMemDecommit) {
        if (*size == 0) {
            return kStatusInvalidParameter;
        }
        const std::uint64_t begin = align_down(*base, page);
        std::uint64_t rounded_size = 0;
        if (!align_up(*size, page, &rounded_size)) {
            return kStatusInvalidParameter;
        }
        if (begin < config_.minimum_address || begin >= config_.limit_address ||
            rounded_size > config_.limit_address - begin) {
            return kStatusInvalidParameter;
        }
        const std::uint64_t end = begin + rounded_size;
        for (const MemoryRegion& region : regions_) {
            if (region.base < end && begin < region.base + region.size &&
                (region.type == kMemMapped || region.type == kMemImage)) {
                return kStatusNotSupported;
            }
        }
        if (!range_fully_covered(regions_, begin, end)) {
            return kStatusMemoryNotAllocated;
        }
        rewrite_range(regions_, begin, end, [](MemoryRegion& region) {
            if (region.state == RegionState::Commit) {
                region.state = RegionState::Reserve;
                region.protection = kPageNoAccess;
                region.allocation_protection = 0;
            }
        });
        *base = begin;
        *size = rounded_size;
        return kStatusSuccess;
    }

    return kStatusInvalidParameter;
}

std::uint32_t AddressSpace::protect(std::uint64_t* base, std::uint64_t* size,
                                    std::uint32_t new_protection,
                                    std::uint32_t* old_protection) {
    if (!valid_ || base == nullptr || size == nullptr || old_protection == nullptr) {
        return kStatusInvalidParameter;
    }
    if (!is_valid_protection(new_protection)) {
        return kStatusInvalidPageProtection;
    }
    if (*size == 0) {
        return kStatusInvalidParameter;
    }
    const std::uint64_t page = config_.page_size;
    const std::uint64_t begin = align_down(*base, page);
    std::uint64_t rounded_size = 0;
    if (!align_up(*size, page, &rounded_size)) {
        return kStatusInvalidParameter;
    }
    if (begin < config_.minimum_address || begin >= config_.limit_address ||
        rounded_size > config_.limit_address - begin) {
        return kStatusInvalidParameter;
    }
    const std::uint64_t end = begin + rounded_size;

    // Only committed pages may be protected; find the first page's old value.
    std::uint64_t cursor = begin;
    std::uint32_t previous = 0;
    bool first = true;
    for (const MemoryRegion& region : regions_) {
        const std::uint64_t region_end = region.base + region.size;
        if (region_end <= cursor) {
            continue;
        }
        if (cursor >= end) {
            break;
        }
        if (region.base > cursor) {
            return kStatusNotCommitted;
        }
        if (region.state != RegionState::Commit) {
            return kStatusNotCommitted;
        }
        if (region.type == kMemMapped || region.type == kMemImage) {
            // View protection is owned by SectionManager, which enforces the
            // section's maximum protection; AddressSpace does not change it
            // behind the view table's back.
            return kStatusNotSupported;
        }
        if (first) {
            previous = region.protection;
            first = false;
        }
        cursor = std::min(region_end, end);
    }
    if (cursor < end) {
        return kStatusNotCommitted;
    }

    rewrite_range(regions_, begin, end, [new_protection](MemoryRegion& region) {
        region.protection = new_protection;
    });
    *base = begin;
    *size = rounded_size;
    *old_protection = previous;
    return kStatusSuccess;
}

std::uint32_t AddressSpace::protect_view_pages(std::uint64_t* base, std::uint64_t* size,
                                               std::uint32_t new_protection,
                                               std::uint32_t* old_protection) {
    if (!valid_ || base == nullptr || size == nullptr || old_protection == nullptr) {
        return kStatusInvalidParameter;
    }
    if (!is_valid_protection(new_protection)) {
        return kStatusInvalidPageProtection;
    }
    if (*size == 0) {
        return kStatusInvalidParameter;
    }
    const std::uint64_t page = config_.page_size;
    const std::uint64_t begin = align_down(*base, page);
    std::uint64_t rounded_size = 0;
    if (!align_up(*size, page, &rounded_size)) {
        return kStatusInvalidParameter;
    }
    if (begin < config_.minimum_address || begin >= config_.limit_address ||
        rounded_size > config_.limit_address - begin) {
        return kStatusInvalidParameter;
    }
    const std::uint64_t end = begin + rounded_size;

    std::uint64_t cursor = begin;
    std::uint32_t previous = 0;
    bool first = true;
    for (const MemoryRegion& region : regions_) {
        const std::uint64_t region_end = region.base + region.size;
        if (region_end <= cursor) {
            continue;
        }
        if (cursor >= end) {
            break;
        }
        if (region.base > cursor) {
            return kStatusNotCommitted;
        }
        if (region.state != RegionState::Commit) {
            return kStatusNotCommitted;
        }
        if (region.type != kMemMapped && region.type != kMemImage) {
            return kStatusNotSupported;
        }
        if (first) {
            previous = region.protection;
            first = false;
        }
        cursor = std::min(region_end, end);
    }
    if (cursor < end) {
        return kStatusNotCommitted;
    }

    rewrite_range(regions_, begin, end, [new_protection](MemoryRegion& region) {
        region.protection = new_protection;
    });
    *base = begin;
    *size = rounded_size;
    *old_protection = previous;
    return kStatusSuccess;
}

std::uint32_t AddressSpace::map(std::uint64_t* base, std::uint64_t* size,
                                std::uint32_t protection, std::uint32_t type) {
    if (!valid_ || base == nullptr || size == nullptr) {
        return kStatusInvalidParameter;
    }
    if (type != kMemMapped && type != kMemImage) {
        return kStatusInvalidParameter;
    }
    if (!is_valid_protection(protection)) {
        return kStatusInvalidPageProtection;
    }
    const std::uint64_t page = config_.page_size;
    const std::uint64_t granularity = config_.allocation_granularity;

    std::uint64_t rounded_size = 0;
    if (*size == 0 || !align_up(*size, page, &rounded_size)) {
        return kStatusInvalidParameter;
    }

    const std::uint64_t hint = *base;
    std::uint64_t chosen_base = 0;
    if (hint == 0) {
        // Kernel picks the lowest free range aligned to allocation granularity.
        std::uint64_t candidate = 0;
        if (!align_up(config_.minimum_address, granularity, &candidate)) {
            return kStatusNoMemory;
        }
        for (const MemoryRegion& region : regions_) {
            const std::uint64_t region_end = region.base + region.size;
            if (region_end <= candidate) {
                continue;
            }
            if (candidate <= region.base && rounded_size <= region.base - candidate) {
                break;  // Fits in the gap before this region.
            }
            if (!align_up(region_end, granularity, &candidate)) {
                return kStatusNoMemory;
            }
        }
        if (candidate > config_.limit_address ||
            rounded_size > config_.limit_address - candidate) {
            return kStatusNoMemory;
        }
        chosen_base = candidate;
    } else {
        if ((hint % granularity) != 0) {
            return kStatusInvalidParameter;
        }
        chosen_base = hint;
        if (chosen_base < config_.minimum_address || chosen_base >= config_.limit_address ||
            rounded_size > config_.limit_address - chosen_base) {
            return kStatusInvalidParameter;
        }
        const std::uint64_t end = chosen_base + rounded_size;
        for (const MemoryRegion& region : regions_) {
            if (region.base < end && chosen_base < region.base + region.size) {
                return kStatusConflictingAddresses;
            }
        }
    }

    MemoryRegion region;
    region.base = chosen_base;
    region.size = rounded_size;
    region.state = RegionState::Commit;
    region.protection = protection;
    region.type = type;
    region.allocation_base = chosen_base;
    region.allocation_protection = protection;
    regions_.push_back(region);
    normalize(regions_);

    *base = chosen_base;
    *size = rounded_size;
    return kStatusSuccess;
}

std::uint32_t AddressSpace::unmap(std::uint64_t base) {
    if (!valid_) {
        return kStatusInvalidParameter;
    }
    bool found = false;
    for (const MemoryRegion& region : regions_) {
        if (region.allocation_base == base &&
            (region.type == kMemMapped || region.type == kMemImage)) {
            found = true;
            break;
        }
    }
    if (!found) {
        return kStatusFreeVmNotAtBase;
    }
    regions_.erase(std::remove_if(regions_.begin(), regions_.end(),
                                  [base](const MemoryRegion& region) {
                                      return region.allocation_base == base &&
                                             (region.type == kMemMapped ||
                                              region.type == kMemImage);
                                  }),
                   regions_.end());
    return kStatusSuccess;
}

std::uint32_t AddressSpace::query(std::uint64_t address, MemoryInfo& info) const noexcept {
    if (!valid_) {
        return kStatusInvalidParameter;
    }
    if (address >= config_.limit_address) {
        return kStatusInvalidAddress;
    }
    const std::uint64_t page_base = align_down(address, config_.page_size);
    for (const MemoryRegion& region : regions_) {
        const std::uint64_t region_end = region.base + region.size;
        if (page_base >= region.base && page_base < region_end) {
            info.base = region.base;
            info.allocation_base = region.allocation_base;
            info.allocation_protection = region.allocation_protection;
            info.region_size = region.size;
            info.state = region.state;
            info.protection = region.protection;
            info.type = region.type;
            return kStatusSuccess;
        }
        if (region.base > page_base) {
            info = MemoryInfo{};
            info.base = page_base;
            info.region_size = region.base - page_base;
            info.state = RegionState::Free;
            return kStatusSuccess;
        }
    }
    info = MemoryInfo{};
    info.base = page_base;
    info.region_size = config_.limit_address - page_base;
    info.state = RegionState::Free;
    return kStatusSuccess;
}

}  // namespace windroid
