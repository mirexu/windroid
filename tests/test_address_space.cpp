#include <cstdint>

#include "framework.hpp"
#include "windroid/address_space.hpp"
#include "windroid/nt_status.hpp"

using namespace windroid;

namespace {

constexpr std::uint64_t kHint = 0x10000000ull;
constexpr std::uint64_t kHint2 = 0x20000000ull;

}  // namespace

WD_TEST(address_space_auto_base_picks_lowest_granularity_aligned_gap) {
    AddressSpace space;
    std::uint64_t base = 0;
    std::uint64_t size = 0x1234;
    const std::uint32_t status =
        space.allocate(&base, &size, kMemCommit | kMemReserve, kPageReadWrite);
    WD_CHECK_EQ(status, kStatusSuccess);
    WD_CHECK_EQ(base, std::uint64_t(0x10000));
    WD_CHECK_EQ(size, std::uint64_t(0x2000));
    WD_CHECK_EQ(space.region_count(), std::size_t(1));

    MemoryInfo info;
    WD_CHECK_EQ(space.query(0x10000, info), kStatusSuccess);
    WD_CHECK_EQ(info.base, std::uint64_t(0x10000));
    WD_CHECK_EQ(info.allocation_base, std::uint64_t(0x10000));
    WD_CHECK_EQ(info.allocation_protection, kPageReadWrite);
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x2000));
    WD_CHECK(info.state == RegionState::Commit);
    WD_CHECK_EQ(info.protection, kPageReadWrite);
    WD_CHECK_EQ(info.type, kMemPrivate);

    // Second automatic allocation starts at the next 64 KB boundary.
    base = 0;
    size = 0x1000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemReserve | kMemCommit, kPageReadOnly),
                kStatusSuccess);
    WD_CHECK_EQ(base, std::uint64_t(0x20000));
    WD_CHECK_EQ(size, std::uint64_t(0x1000));
    WD_CHECK_EQ(space.region_count(), std::size_t(2));

    // A free gap reports its whole extent up to the next region.
    WD_CHECK_EQ(space.query(0x15000, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Free);
    WD_CHECK_EQ(info.base, std::uint64_t(0x15000));
    WD_CHECK_EQ(info.region_size, std::uint64_t(0xB000));
    WD_CHECK_EQ(info.protection, std::uint32_t(0));
    WD_CHECK_EQ(info.allocation_base, std::uint64_t(0));
    WD_CHECK_EQ(info.allocation_protection, std::uint32_t(0));
    WD_CHECK_EQ(info.type, std::uint32_t(0));

    // A hint inside an existing allocation conflicts.
    std::uint64_t conflict_base = 0x10000;
    std::uint64_t conflict_size = 0x1000;
    WD_CHECK_EQ(space.allocate(&conflict_base, &conflict_size, kMemReserve, kPageReadWrite),
                kStatusConflictingAddresses);
    WD_CHECK_EQ(space.region_count(), std::size_t(2));
}

WD_TEST(address_space_commit_splits_reserved_region_and_query_reports_each_part) {
    AddressSpace space;
    std::uint64_t base = kHint;
    std::uint64_t size = 0x3000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemReserve, kPageReadWrite), kStatusSuccess);
    WD_CHECK_EQ(base, std::uint64_t(kHint));
    WD_CHECK_EQ(size, std::uint64_t(0x3000));

    MemoryInfo info;
    WD_CHECK_EQ(space.query(kHint + 0x2FFF, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Reserve);
    WD_CHECK_EQ(info.protection, std::uint32_t(kPageNoAccess));
    WD_CHECK_EQ(info.allocation_protection, std::uint32_t(0));
    WD_CHECK_EQ(info.allocation_base, std::uint64_t(kHint));
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x3000));
    WD_CHECK_EQ(info.type, kMemPrivate);

    // Commit the middle page only.
    base = kHint + 0x1000;
    size = 0x1000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemCommit, kPageReadWrite), kStatusSuccess);
    WD_CHECK_EQ(base, std::uint64_t(kHint + 0x1000));
    WD_CHECK_EQ(size, std::uint64_t(0x1000));
    WD_CHECK_EQ(space.region_count(), std::size_t(3));

    WD_CHECK_EQ(space.query(kHint, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Reserve);
    WD_CHECK_EQ(info.base, kHint);
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x1000));
    WD_CHECK_EQ(space.query(kHint + 0x1000, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Commit);
    WD_CHECK_EQ(info.base, kHint + 0x1000);
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x1000));
    WD_CHECK_EQ(info.protection, kPageReadWrite);
    WD_CHECK_EQ(info.allocation_protection, kPageReadWrite);
    WD_CHECK_EQ(space.query(kHint + 0x2000, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Reserve);
    WD_CHECK_EQ(info.base, kHint + 0x2000);
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x1000));

    // Committing the last page with a different protection leaves three
    // regions: reserved prefix, read-write commit, execute-read commit.
    base = kHint + 0x2000;
    size = 0x1000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemCommit, kPageExecuteRead), kStatusSuccess);
    WD_CHECK_EQ(space.region_count(), std::size_t(3));
    WD_CHECK_EQ(space.query(kHint + 0x2000, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Commit);
    WD_CHECK_EQ(info.protection, kPageExecuteRead);
    WD_CHECK_EQ(info.allocation_protection, kPageExecuteRead);
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x1000));

    // Already committed: one page, and a range crossing committed + reserved.
    base = kHint + 0x1000;
    size = 0x1000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemCommit, kPageReadWrite),
                kStatusAlreadyCommitted);
    base = kHint + 0x1000;
    size = 0x2000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemCommit, kPageReadWrite),
                kStatusAlreadyCommitted);
    WD_CHECK_EQ(space.query(kHint + 0x2000, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Commit);

    // Committing in free space is a conflict, not a silent reservation.
    base = kHint2;
    size = 0x1000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemCommit, kPageReadWrite),
                kStatusConflictingAddresses);
    WD_CHECK_EQ(space.region_count(), std::size_t(3));
}

WD_TEST(address_space_rounds_base_by_request_kind) {
    AddressSpace space;
    std::uint64_t base = kHint;
    std::uint64_t size = 0x3000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemReserve, 0), kStatusSuccess);

    // Commit-only rounds the hint down to a page, not to 64 KB.
    base = kHint + 0x1123;
    size = 0x10;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemCommit, kPageReadOnly), kStatusSuccess);
    WD_CHECK_EQ(base, std::uint64_t(kHint + 0x1000));
    WD_CHECK_EQ(size, std::uint64_t(0x1000));
    MemoryInfo info;
    WD_CHECK_EQ(space.query(kHint + 0x1000, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Commit);
    WD_CHECK_EQ(info.protection, kPageReadOnly);
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x1000));

    // A reservation rounds the hint down to allocation granularity.
    base = 0x2000ABCD;
    size = 0x10;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemReserve, 0), kStatusSuccess);
    WD_CHECK_EQ(base, std::uint64_t(0x20000000));
    WD_CHECK_EQ(size, std::uint64_t(0x1000));
}

WD_TEST(address_space_allocate_validates_arguments) {
    AddressSpace space;
    std::uint64_t base = 0;
    std::uint64_t size = 0x1000;
    WD_CHECK_EQ(space.allocate(nullptr, &size, kMemCommit | kMemReserve, kPageReadWrite),
                kStatusInvalidParameter);
    WD_CHECK_EQ(space.allocate(&base, nullptr, kMemCommit | kMemReserve, kPageReadWrite),
                kStatusInvalidParameter);
    size = 0;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemCommit | kMemReserve, kPageReadWrite),
                kStatusInvalidParameter);
    base = 0;
    size = 0x1000;
    WD_CHECK_EQ(space.allocate(&base, &size, 0, kPageReadWrite), kStatusInvalidParameter);
    WD_CHECK_EQ(space.allocate(&base, &size, kMemCommit | kMemReserve, 0x1234),
                kStatusInvalidPageProtection);
    WD_CHECK_EQ(space.allocate(&base, &size, kMemCommit | kMemReserve, 0),
                kStatusInvalidPageProtection);
    // Reservation hint is rounded down to 64 KB and then checked for overlap.
    base = 0x10008000;
    size = 0x1000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemReserve, 0), kStatusSuccess);
    WD_CHECK_EQ(base, std::uint64_t(0x10000000));
    WD_CHECK_EQ(space.region_count(), std::size_t(1));

    // Hint below the minimum user address, or a range crossing the limit.
    base = 0x9000;
    size = 0x1000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemReserve, 0), kStatusInvalidParameter);
    base = kDefaultMaximumUserAddress - 0x1000;
    size = 0x20000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemReserve, 0), kStatusInvalidParameter);
    WD_CHECK_EQ(space.region_count(), std::size_t(1));
}

WD_TEST(address_space_commit_only_without_base_creates_a_committed_allocation) {
    AddressSpace space;
    // Observed in real Windows 11 ARM64 ntdll: RtlQueryRegistryValuesEx calls
    // NtAllocateVirtualMemory(NULL, ..., MEM_COMMIT, PAGE_READWRITE) and expects
    // a zeroed, writable buffer. A null base must therefore choose and commit
    // a new allocation even when MEM_RESERVE was not passed.
    std::uint64_t base = 0;
    std::uint64_t size = 0x1234;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemCommit, kPageReadWrite), kStatusSuccess);
    WD_CHECK_EQ(base, std::uint64_t(0x10000));
    WD_CHECK_EQ(size, std::uint64_t(0x2000));
    WD_CHECK_EQ(space.region_count(), std::size_t(1));

    MemoryInfo info;
    WD_CHECK_EQ(space.query(base, info), kStatusSuccess);
    WD_CHECK_EQ(info.base, std::uint64_t(0x10000));
    WD_CHECK_EQ(info.allocation_base, std::uint64_t(0x10000));
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x2000));
    WD_CHECK_EQ(info.allocation_protection, kPageReadWrite);
    WD_CHECK_EQ(info.protection, kPageReadWrite);
    WD_CHECK(info.state == RegionState::Commit);
    WD_CHECK_EQ(info.type, kMemPrivate);

    // The implicit allocation owns its full range and can be released as one.
    std::uint64_t pbase = base + 0x1000;
    std::uint64_t psize = 0x1000;
    std::uint32_t old = 0;
    WD_CHECK_EQ(space.protect(&pbase, &psize, kPageReadOnly, &old), kStatusSuccess);
    WD_CHECK_EQ(old, kPageReadWrite);
    WD_CHECK_EQ(space.region_count(), std::size_t(2));
    std::uint64_t rbase = base;
    std::uint64_t rsize = 0;
    WD_CHECK_EQ(space.free(&rbase, &rsize, kMemRelease), kStatusSuccess);
    WD_CHECK_EQ(space.region_count(), std::size_t(0));

    // A second commit-only allocation chooses the next free 64 KB slot.
    base = 0;
    size = 0x1000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemCommit, kPageReadOnly), kStatusSuccess);
    WD_CHECK_EQ(base, std::uint64_t(0x10000));
    WD_CHECK_EQ(space.query(base, info), kStatusSuccess);
    WD_CHECK_EQ(info.allocation_protection, kPageReadOnly);
    WD_CHECK(info.state == RegionState::Commit);
}

WD_TEST(address_space_protect_changes_only_committed_ranges) {
    AddressSpace space;
    std::uint64_t base = kHint;
    std::uint64_t size = 0x3000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemCommit | kMemReserve, kPageReadWrite),
                kStatusSuccess);

    std::uint64_t pbase = kHint + 0x1000;
    std::uint64_t psize = 0x1000;
    std::uint32_t old = 0xDEADu;
    WD_CHECK_EQ(space.protect(&pbase, &psize, kPageExecuteRead, &old), kStatusSuccess);
    WD_CHECK_EQ(pbase, std::uint64_t(kHint + 0x1000));
    WD_CHECK_EQ(psize, std::uint64_t(0x1000));
    WD_CHECK_EQ(old, kPageReadWrite);
    WD_CHECK_EQ(space.region_count(), std::size_t(3));

    MemoryInfo info;
    WD_CHECK_EQ(space.query(kHint, info), kStatusSuccess);
    WD_CHECK_EQ(info.base, kHint);
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x1000));
    WD_CHECK_EQ(info.protection, kPageReadWrite);
    WD_CHECK_EQ(space.query(kHint + 0x1000, info), kStatusSuccess);
    WD_CHECK_EQ(info.protection, kPageExecuteRead);
    WD_CHECK_EQ(info.allocation_protection, kPageReadWrite);  // original allocation attribute
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x1000));
    WD_CHECK_EQ(space.query(kHint + 0x2000, info), kStatusSuccess);
    WD_CHECK_EQ(info.protection, kPageReadWrite);
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x1000));

    // Unaligned base/size round to pages; old protection is the first page's.
    pbase = kHint + 0x1023;
    psize = 0x10;
    old = 0;
    WD_CHECK_EQ(space.protect(&pbase, &psize, kPageReadOnly, &old), kStatusSuccess);
    WD_CHECK_EQ(pbase, std::uint64_t(kHint + 0x1000));
    WD_CHECK_EQ(psize, std::uint64_t(0x1000));
    WD_CHECK_EQ(old, kPageExecuteRead);
    WD_CHECK_EQ(space.query(kHint + 0x1000, info), kStatusSuccess);
    WD_CHECK_EQ(info.protection, kPageReadOnly);
    WD_CHECK_EQ(space.region_count(), std::size_t(3));

    // Protecting back to the neighbours' attributes merges the three regions.
    pbase = kHint + 0x1000;
    psize = 0x1000;
    old = 0;
    WD_CHECK_EQ(space.protect(&pbase, &psize, kPageReadWrite, &old), kStatusSuccess);
    WD_CHECK_EQ(old, kPageReadOnly);
    WD_CHECK_EQ(space.region_count(), std::size_t(1));
    WD_CHECK_EQ(space.query(kHint, info), kStatusSuccess);
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x3000));

    // GUARD is part of the protection value.
    pbase = kHint + 0x1000;
    psize = 0x1000;
    old = 0;
    WD_CHECK_EQ(space.protect(&pbase, &psize, kPageReadWrite | kPageGuard, &old),
                kStatusSuccess);
    WD_CHECK_EQ(old, kPageReadWrite);
    WD_CHECK_EQ(space.region_count(), std::size_t(3));
    WD_CHECK_EQ(space.query(kHint + 0x1000, info), kStatusSuccess);
    WD_CHECK_EQ(info.protection, kPageReadWrite | kPageGuard);

    // Invalid protection is rejected without touching the old value or state.
    old = 0x7777u;
    pbase = kHint;
    psize = 0x1000;
    WD_CHECK_EQ(space.protect(&pbase, &psize, 0x1234, &old), kStatusInvalidPageProtection);
    WD_CHECK_EQ(old, std::uint32_t(0x7777));
    WD_CHECK_EQ(pbase, std::uint64_t(kHint));
    WD_CHECK_EQ(space.region_count(), std::size_t(3));

    // Reserved-only and free ranges cannot be protected.
    std::uint64_t rbase = kHint2;
    std::uint64_t rsize = 0x1000;
    WD_CHECK_EQ(space.allocate(&rbase, &rsize, kMemReserve, 0), kStatusSuccess);
    old = 0;
    WD_CHECK_EQ(space.protect(&rbase, &rsize, kPageReadWrite, &old), kStatusNotCommitted);
    std::uint64_t fbase = 0x30000000;
    std::uint64_t fsize = 0x1000;
    WD_CHECK_EQ(space.protect(&fbase, &fsize, kPageReadWrite, &old), kStatusNotCommitted);

    // A range that starts committed but crosses into free space is rejected whole.
    std::uint64_t xbase = kHint;
    std::uint64_t xsize = 0x4000;
    WD_CHECK_EQ(space.protect(&xbase, &xsize, kPageExecuteRead, &old), kStatusNotCommitted);
    WD_CHECK_EQ(space.query(kHint, info), kStatusSuccess);
    WD_CHECK_EQ(info.protection, kPageReadWrite);

    xbase = kHint;
    xsize = 0;
    WD_CHECK_EQ(space.protect(&xbase, &xsize, kPageReadWrite, &old), kStatusInvalidParameter);
    WD_CHECK_EQ(space.protect(nullptr, &xsize, kPageReadWrite, &old), kStatusInvalidParameter);
    WD_CHECK_EQ(space.protect(&xbase, &xsize, kPageReadWrite, nullptr),
                kStatusInvalidParameter);
}

WD_TEST(address_space_decommit_splits_and_merges_reserved_pages) {
    AddressSpace space;
    std::uint64_t base = kHint;
    std::uint64_t size = 0x4000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemCommit | kMemReserve, kPageReadWrite),
                kStatusSuccess);

    std::uint64_t fbase = kHint + 0x1000;
    std::uint64_t fsize = 0x1000;
    WD_CHECK_EQ(space.free(&fbase, &fsize, kMemDecommit), kStatusSuccess);
    WD_CHECK_EQ(fbase, std::uint64_t(kHint + 0x1000));
    WD_CHECK_EQ(fsize, std::uint64_t(0x1000));
    WD_CHECK_EQ(space.region_count(), std::size_t(3));

    MemoryInfo info;
    WD_CHECK_EQ(space.query(kHint, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Commit);
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x1000));
    WD_CHECK_EQ(space.query(kHint + 0x1000, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Reserve);
    WD_CHECK_EQ(info.protection, std::uint32_t(kPageNoAccess));
    WD_CHECK_EQ(info.allocation_protection, std::uint32_t(0));
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x1000));
    WD_CHECK_EQ(space.query(kHint + 0x2000, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Commit);
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x2000));

    // Decommitting an already-reserved range (with unaligned arguments) is a no-op success.
    fbase = kHint + 0x1567;
    fsize = 0x10;
    WD_CHECK_EQ(space.free(&fbase, &fsize, kMemDecommit), kStatusSuccess);
    WD_CHECK_EQ(fbase, std::uint64_t(kHint + 0x1000));
    WD_CHECK_EQ(fsize, std::uint64_t(0x1000));
    WD_CHECK_EQ(space.region_count(), std::size_t(3));

    // Decommitting committed + reserved pages turns everything reserved and merges.
    fbase = kHint;
    fsize = 0x3000;
    WD_CHECK_EQ(space.free(&fbase, &fsize, kMemDecommit), kStatusSuccess);
    WD_CHECK_EQ(space.region_count(), std::size_t(2));
    WD_CHECK_EQ(space.query(kHint, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Reserve);
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x3000));
    WD_CHECK_EQ(info.protection, std::uint32_t(kPageNoAccess));
    WD_CHECK_EQ(space.query(kHint + 0x3000, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Commit);
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x1000));

    // Failures leave state untouched.
    fbase = kHint2;
    fsize = 0x1000;
    WD_CHECK_EQ(space.free(&fbase, &fsize, kMemDecommit), kStatusMemoryNotAllocated);
    fbase = kHint;
    fsize = 0x5000;  // extends past the allocation
    WD_CHECK_EQ(space.free(&fbase, &fsize, kMemDecommit), kStatusMemoryNotAllocated);
    fbase = kHint;
    fsize = 0;
    WD_CHECK_EQ(space.free(&fbase, &fsize, kMemDecommit), kStatusInvalidParameter);
    fbase = kHint;
    fsize = 0x1000;
    WD_CHECK_EQ(space.free(&fbase, &fsize, 0x1234), kStatusInvalidParameter);
    WD_CHECK_EQ(space.free(nullptr, &fsize, kMemDecommit), kStatusInvalidParameter);
    WD_CHECK_EQ(space.free(&fbase, nullptr, kMemDecommit), kStatusInvalidParameter);
    WD_CHECK_EQ(space.region_count(), std::size_t(2));
    WD_CHECK_EQ(space.query(kHint + 0x3000, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Commit);
}

WD_TEST(address_space_release_requires_allocation_base_and_reuses_address) {
    AddressSpace space;
    std::uint64_t base = kHint;
    std::uint64_t size = 0x3000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemCommit | kMemReserve, kPageReadWrite),
                kStatusSuccess);

    // Split into three regions first, so release must remove the whole allocation.
    std::uint64_t pbase = kHint + 0x1000;
    std::uint64_t psize = 0x1000;
    std::uint32_t old = 0;
    WD_CHECK_EQ(space.protect(&pbase, &psize, kPageExecuteRead, &old), kStatusSuccess);
    WD_CHECK_EQ(space.region_count(), std::size_t(3));

    std::uint64_t rbase = kHint + 0x1000;
    std::uint64_t rsize = 0;
    WD_CHECK_EQ(space.free(&rbase, &rsize, kMemRelease), kStatusFreeVmNotAtBase);
    rbase = kHint2;
    rsize = 0;
    WD_CHECK_EQ(space.free(&rbase, &rsize, kMemRelease), kStatusFreeVmNotAtBase);
    rbase = kHint;
    rsize = 0x1000;
    WD_CHECK_EQ(space.free(&rbase, &rsize, kMemFree), kStatusInvalidParameter);
    WD_CHECK_EQ(space.free(&rbase, nullptr, kMemRelease), kStatusInvalidParameter);
    WD_CHECK_EQ(space.region_count(), std::size_t(3));

    rbase = kHint;
    rsize = 0;
    WD_CHECK_EQ(space.free(&rbase, &rsize, kMemRelease), kStatusSuccess);
    WD_CHECK_EQ(rbase, std::uint64_t(kHint));
    WD_CHECK_EQ(rsize, std::uint64_t(0));
    WD_CHECK_EQ(space.region_count(), std::size_t(0));

    MemoryInfo info;
    WD_CHECK_EQ(space.query(kHint, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Free);
    WD_CHECK_EQ(info.region_size, kDefaultMaximumUserAddress - kHint);

    // The freed address range is reusable.
    base = kHint;
    size = 0x1000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemCommit | kMemReserve, kPageReadWrite),
                kStatusSuccess);
    WD_CHECK_EQ(base, std::uint64_t(kHint));

    // Releasing one allocation leaves a neighbouring allocation intact.
    const std::uint64_t a_base = kHint2;
    const std::uint64_t a_size = 0x10000;
    base = a_base;
    size = a_size;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemReserve, 0), kStatusSuccess);
    WD_CHECK_EQ(base, a_base);
    const std::uint64_t b_base = kHint2 + 0x10000;
    base = b_base;
    size = 0x1000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemCommit | kMemReserve, kPageReadOnly),
                kStatusSuccess);
    WD_CHECK_EQ(space.region_count(), std::size_t(3));

    rbase = a_base;
    rsize = 0;
    WD_CHECK_EQ(space.free(&rbase, &rsize, kMemRelease), kStatusSuccess);
    WD_CHECK_EQ(space.region_count(), std::size_t(2));
    WD_CHECK_EQ(space.query(a_base, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Free);
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x10000));  // gap up to allocation B
    WD_CHECK_EQ(space.query(b_base, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Commit);
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x1000));

    rbase = b_base;
    rsize = 0;
    WD_CHECK_EQ(space.free(&rbase, &rsize, kMemRelease), kStatusSuccess);
    WD_CHECK_EQ(space.region_count(), std::size_t(1));
    WD_CHECK_EQ(space.query(a_base, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Free);
    WD_CHECK_EQ(info.region_size, kDefaultMaximumUserAddress - a_base);
}

WD_TEST(address_space_release_accepts_nonzero_size_passed_by_ntdll) {
    AddressSpace space;
    std::uint64_t base = 0;
    std::uint64_t size = 0x1000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemCommit, kPageReadWrite), kStatusSuccess);
    WD_CHECK_EQ(base, std::uint64_t(0x10000));
    // Retail ARM64 ntdll calls NtFreeVirtualMemory(MEM_RELEASE) with the
    // original allocation size. MEM_RELEASE still frees the entire allocation.
    WD_CHECK_EQ(space.free(&base, &size, kMemRelease), kStatusSuccess);
    WD_CHECK_EQ(base, std::uint64_t(0x10000));
    WD_CHECK_EQ(size, std::uint64_t(0));
    WD_CHECK_EQ(space.region_count(), std::size_t(0));
    MemoryInfo info;
    WD_CHECK_EQ(space.query(0x10000, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Free);
}

WD_TEST(address_space_query_reports_free_ranges_and_limits) {
    AddressSpace space;
    MemoryInfo info;
    WD_CHECK_EQ(space.query(0x10000, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Free);
    WD_CHECK_EQ(info.base, std::uint64_t(0x10000));
    WD_CHECK_EQ(info.region_size, kDefaultMaximumUserAddress - 0x10000);
    WD_CHECK_EQ(info.allocation_base, std::uint64_t(0));
    WD_CHECK_EQ(info.allocation_protection, std::uint32_t(0));
    WD_CHECK_EQ(info.protection, std::uint32_t(0));
    WD_CHECK_EQ(info.type, std::uint32_t(0));

    WD_CHECK_EQ(space.query(0, info), kStatusSuccess);
    WD_CHECK_EQ(info.base, std::uint64_t(0));
    WD_CHECK_EQ(info.region_size, kDefaultMaximumUserAddress);

    WD_CHECK_EQ(space.query(kDefaultMaximumUserAddress, info), kStatusInvalidAddress);
    WD_CHECK_EQ(space.query(kDefaultMaximumUserAddress - 1, info), kStatusSuccess);
    WD_CHECK_EQ(info.base, kDefaultMaximumUserAddress - 0x1000);
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x1000));
    WD_CHECK(info.state == RegionState::Free);

    // A reservation between two free gaps ends the first gap and starts the next.
    std::uint64_t base = kHint;
    std::uint64_t size = 0x1000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemReserve, 0), kStatusSuccess);
    WD_CHECK_EQ(space.query(kHint - 1, info), kStatusSuccess);
    WD_CHECK_EQ(info.base, kHint - 0x1000);
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x1000));
    WD_CHECK_EQ(space.query(kHint + 0x1000, info), kStatusSuccess);
    WD_CHECK_EQ(info.base, kHint + 0x1000);
    WD_CHECK_EQ(info.region_size, kDefaultMaximumUserAddress - (kHint + 0x1000));
}

WD_TEST(address_space_supports_custom_page_size_and_rejects_bad_config) {
    AddressSpaceConfig config;
    config.page_size = 0x4000;  // 16 KB pages
    config.allocation_granularity = 0x10000;
    config.minimum_address = 0x40000;
    config.limit_address = 0x100000000ull;
    AddressSpace space(config);
    WD_CHECK(space.valid());

    std::uint64_t base = 0;
    std::uint64_t size = 0x5000;
    WD_CHECK_EQ(space.allocate(&base, &size, kMemCommit | kMemReserve, kPageReadWrite),
                kStatusSuccess);
    WD_CHECK_EQ(base, std::uint64_t(0x40000));
    WD_CHECK_EQ(size, std::uint64_t(0x8000));  // rounded to 16 KB pages
    MemoryInfo info;
    WD_CHECK_EQ(space.query(0x40000, info), kStatusSuccess);
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x8000));
    WD_CHECK(info.state == RegionState::Commit);

    AddressSpaceConfig bad;
    bad.page_size = 0;
    AddressSpace invalid(bad);
    WD_CHECK(!invalid.valid());
    base = 0;
    size = 0x1000;
    WD_CHECK_EQ(invalid.allocate(&base, &size, kMemCommit | kMemReserve, kPageReadWrite),
                kStatusInvalidParameter);
    MemoryInfo bad_info;
    WD_CHECK_EQ(invalid.query(0x10000, bad_info), kStatusInvalidParameter);

    AddressSpaceConfig bad_granularity;
    bad_granularity.allocation_granularity = 0x800;  // smaller than the page
    AddressSpace invalid2(bad_granularity);
    WD_CHECK(!invalid2.valid());
}
