#include "guest_memory.hpp"

#include <cerrno>
#include <cstring>
#include <iterator>
#include <utility>
#include <vector>

#if !defined(__linux__)
#error "guest_memory.cpp requires a POSIX/Linux host (Android or Linux arm64)"
#endif

#include <sys/mman.h>
#include <unistd.h>

#include "windroid/address_space.hpp"

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

namespace windroid::host {
namespace {

std::string errno_text(const char* what, int err) {
    return std::string(what) + ": " + std::strerror(err);
}

int host_protection(std::uint32_t windows_protection) {
    const std::uint32_t base = windows_protection & 0xFFu;
    switch (base) {
        case 0:
        case kPageNoAccess:
            return PROT_NONE;
        case kPageReadOnly:
            return PROT_READ;
        case kPageReadWrite:
        case kPageWriteCopy:
            return PROT_READ | PROT_WRITE;
        case kPageExecute:
            // Windows loader code reads image headers from executable-only
            // views; keep the host mapping readable so those direct guest
            // reads can complete (core AddressSpace still enforces guest
            // PAGE_EXECUTE semantics for NtReadVirtualMemory).
            return PROT_READ | PROT_EXEC;
        case kPageExecuteRead:
            return PROT_READ | PROT_EXEC;
        case kPageExecuteReadWrite:
        case kPageExecuteWriteCopy:
            return PROT_READ | PROT_WRITE | PROT_EXEC;
        default:
            return PROT_NONE;
    }
}

}  // namespace

GuestMemory::~GuestMemory() { reset(); }

void GuestMemory::reset() noexcept {
    for (auto it = pages_.begin(); it != pages_.end();) {
        const std::uint64_t start = it->first;
        std::uint64_t length = kDefaultPageSize;
        auto next = std::next(it);
        while (next != pages_.end() && next->first == start + length) {
            length += kDefaultPageSize;
            ++next;
        }
        (void)::munmap(reinterpret_cast<void*>(static_cast<std::uintptr_t>(start)),
                       static_cast<std::size_t>(length));
        it = next;
    }
    pages_.clear();
}

bool GuestMemory::sync(const AddressSpace& space, std::string* error) {
    const std::uint64_t page_size = kDefaultPageSize;
    const long host_page = ::sysconf(_SC_PAGESIZE);
    if (host_page != static_cast<long>(page_size)) {
        if (error != nullptr) {
            *error = "GuestMemory requires 4 KiB host pages (got " +
                     std::to_string(host_page) + ")";
        }
        return false;
    }

    // Build the desired page table from the bookkeeping model. Only committed
    // pages need a host mapping; reserve-only pages stay virtual. Every region
    // must be page aligned; AddressSpace guarantees this, check defensively.
    std::map<std::uint64_t, int> desired;
    for (const MemoryRegion& region : space.regions()) {
        if (region.size == 0 || (region.base % page_size) != 0 || (region.size % page_size) != 0) {
            if (error != nullptr) {
                *error = "GuestMemory: unaligned region";
            }
            return false;
        }
        if (region.state != RegionState::Commit) {
            continue;
        }
        int prot = host_protection(region.protection);
        if (region.type == kMemImage) {
            // The real Windows loader writes image cookies and relocations
            // directly into mapped section pages before it later applies
            // section-level protections. Keep image backing writable on the
            // host; the core AddressSpace still models the guest protection
            // and enforces it through Nt* syscalls.
            prot |= PROT_READ | PROT_WRITE;
        }
        for (std::uint64_t addr = region.base; addr < region.base + region.size;
             addr += page_size) {
            desired[addr] = prot;
        }
    }

    // Unmap pages that left the model, batching contiguous runs into one call.
    for (auto it = pages_.begin(); it != pages_.end();) {
        if (desired.find(it->first) == desired.end()) {
            const std::uint64_t start = it->first;
            std::uint64_t length = page_size;
            auto next = std::next(it);
            while (next != pages_.end() && desired.find(next->first) == desired.end() &&
                   next->first == start + length) {
                length += page_size;
                ++next;
            }
            if (::munmap(reinterpret_cast<void*>(static_cast<std::uintptr_t>(start)),
                         static_cast<std::size_t>(length)) != 0) {
                if (error != nullptr) {
                    *error = errno_text("munmap failed", errno);
                }
                return false;
            }
            it = pages_.erase(it, next);
        } else {
            ++it;
        }
    }

    // Create new committed ranges PROT_NONE first, then set protection; this
    // avoids momentarily mapping data writable before the final protections
    // apply. Contiguous pages are mapped with one mmap call.
    std::vector<std::pair<std::uint64_t, std::uint64_t>> created;
    for (auto it = desired.begin(); it != desired.end();) {
        if (pages_.find(it->first) != pages_.end()) {
            ++it;
            continue;
        }
        const std::uint64_t start = it->first;
        std::uint64_t length = page_size;
        auto next = std::next(it);
        while (next != desired.end() && pages_.find(next->first) == pages_.end() &&
               next->first == start + length) {
            length += page_size;
            ++next;
        }
        void* const mapped = ::mmap(reinterpret_cast<void*>(static_cast<std::uintptr_t>(start)),
                                    static_cast<std::size_t>(length), PROT_NONE,
                                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (mapped == MAP_FAILED) {
            const int err = errno;
            for (const auto& [undo_start, undo_length] : created) {
                for (std::uint64_t addr = undo_start; addr < undo_start + undo_length;
                     addr += page_size) {
                    pages_.erase(addr);
                }
                (void)::munmap(reinterpret_cast<void*>(static_cast<std::uintptr_t>(undo_start)),
                               static_cast<std::size_t>(undo_length));
            }
            if (error != nullptr) {
                *error = errno_text("mmap at fixed guest address failed", err);
            }
            return false;
        }
        created.emplace_back(start, length);
        for (std::uint64_t addr = start; addr < start + length; addr += page_size) {
            pages_[addr] = Page{PROT_NONE};
        }
        it = next;
    }

    // Apply protection changes, batching neighbouring pages that share the
    // same host protection and both need updating.
    for (auto it = desired.begin(); it != desired.end();) {
        const std::uint64_t start = it->first;
        const int prot = it->second;
        if (pages_.at(start).protection == prot) {
            ++it;
            continue;
        }
        std::uint64_t length = page_size;
        auto next = std::next(it);
        while (next != desired.end() && next->second == prot &&
               pages_.at(next->first).protection != prot && next->first == start + length) {
            length += page_size;
            ++next;
        }
        if (::mprotect(reinterpret_cast<void*>(static_cast<std::uintptr_t>(start)),
                       static_cast<std::size_t>(length), prot) != 0) {
            if (error != nullptr) {
                *error = errno_text("mprotect failed", errno);
            }
            return false;
        }
        for (std::uint64_t addr = start; addr < start + length; addr += page_size) {
            pages_.at(addr).protection = prot;
        }
        it = next;
    }
    return true;
}

bool GuestMemory::write_bytes(std::uint64_t address, const void* source, std::size_t size,
                              std::string* error) {
    if (source == nullptr && size != 0) {
        if (error != nullptr) {
            *error = "write_bytes: null source";
        }
        return false;
    }
    if ((address % kDefaultPageSize) != 0 || (size % kDefaultPageSize) != 0) {
        if (error != nullptr) {
            *error = "write_bytes: range is not page aligned";
        }
        return false;
    }
    for (std::uint64_t page = address; page < address + size; page += kDefaultPageSize) {
        if (pages_.find(page) == pages_.end()) {
            if (error != nullptr) {
                *error = "write_bytes: guest page is not committed";
            }
            return false;
        }
    }
    const auto* bytes = static_cast<const std::uint8_t*>(source);
    for (std::uint64_t page = address; page < address + size; page += kDefaultPageSize) {
        Page& entry = pages_.at(page);
        void* const target = reinterpret_cast<void*>(static_cast<std::uintptr_t>(page));
        if (::mprotect(target, static_cast<std::size_t>(kDefaultPageSize),
                       PROT_READ | PROT_WRITE) != 0) {
            if (error != nullptr) {
                *error = errno_text("write_bytes: mprotect writable failed", errno);
            }
            return false;
        }
        std::memcpy(target, bytes + (page - address), static_cast<std::size_t>(kDefaultPageSize));
        if (::mprotect(target, static_cast<std::size_t>(kDefaultPageSize), entry.protection) != 0) {
            if (error != nullptr) {
                *error = errno_text("write_bytes: mprotect restore failed", errno);
            }
            return false;
        }
    }
    return true;
}

}  // namespace windroid::host
