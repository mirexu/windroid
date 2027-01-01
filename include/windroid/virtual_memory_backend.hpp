// Optional host page-table backend for AddressSpace.
//
// AddressSpace stays a portable bookkeeping model: it tracks Windows
// reservation/commit/protection state but never calls mmap or mprotect. A
// real host probe can install a VirtualMemoryBackend in NtKernelOptions so
// that after each trapped service the backend mirrors the bookkeeping state
// into real, fixed-address mappings in the process. If the mirror cannot be
// applied, NtKernel records the error and turns a successful service result
// into STATUS_NO_MEMORY in the trapped frame instead of silently letting
// guest code touch unmapped memory.
#pragma once

#include <string>

namespace windroid {

class AddressSpace;

class VirtualMemoryBackend {
public:
    virtual ~VirtualMemoryBackend() = default;

    // Make the host mappings for `space` match its current regions: reserve
    // pages PROT_NONE, committed pages readable/writable/executable as the
    // Windows protection requires, free pages unmapped. Returns false and
    // fills *error (when non-null) if the host cannot honour the state.
    virtual bool sync(const AddressSpace& space, std::string* error) = 0;
};

}  // namespace windroid
