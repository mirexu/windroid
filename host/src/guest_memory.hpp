// Host page-table mirror for AddressSpace (POSIX/Android, 4 KiB guest pages).
//
// GuestMemory watches the portable AddressSpace bookkeeping and keeps real
// anonymous mappings in the host process in sync: committed pages carry the
// Windows protection translated to host PROT_* bits, while free and
// reserve-only pages are not mapped. Reserve-only regions can span gigabytes
// (thread stacks, heaps and other loader reservations), so materialising them
// eagerly would spend millions of host mappings on address space that is never
// touched. Windows guest code and the host probe therefore share one address
// space for every committed page and can dereference the same pointers.
#pragma once

#include <cstdint>
#include <map>
#include <string>

#include "windroid/virtual_memory_backend.hpp"

namespace windroid::host {

class GuestMemory final : public VirtualMemoryBackend {
public:
    GuestMemory() = default;
    ~GuestMemory() override;

    GuestMemory(const GuestMemory&) = delete;
    GuestMemory& operator=(const GuestMemory&) = delete;

    // Number of committed pages currently backed by a host mapping.
    std::size_t mapped_pages() const noexcept { return pages_.size(); }

    bool sync(const AddressSpace& space, std::string* error) override;

    // Copies bytes into already committed guest pages, temporarily lifting
    // their host protection when needed and restoring each page's previous
    // protection afterwards. Used to materialise section backing stores into
    // views that the portable core has mapped as host pages.
    bool write_bytes(std::uint64_t address, const void* source, std::size_t size,
                     std::string* error);

    // Tear down every mapping created by this object.
    void reset() noexcept;

private:
    struct Page {
        int protection = 0;  // host PROT_* bits
    };
    std::map<std::uint64_t, Page> pages_;
};

}  // namespace windroid::host
