// User-mode NT kernel: wires together the SyscallTable, the AddressSpace
// bookkeeping model, the SVC trap dispatcher and the M2 service families
// (memory, synchronization objects, sections/views, files and one kernel-wide
// NtClose), all registered by export name.
//
// Handle spaces are disjoint so the unified NtClose can route a handle to its
// owner without guessing: synchronization objects use small 4-aligned handles
// starting at 4 (ObjectManager), sections use handles >= kSectionHandleBase
// (0x10000000) and files use handles >= kFileHandleBase (0x40000000). NtClose
// closes whichever open handle matches and returns STATUS_INVALID_HANDLE when
// no manager owns it. NtClose is registered before the service families so
// they skip that name and every handle kind is closed through handle_close().
//
// Memory access model (M1): handlers read/write guest pointers by direct
// dereference because the Windows guest and wnkernel share one process
// address space. This is NOT fault-safe: only valid pointers to readable or
// writable host memory of the same process are supported. Fault probing and
// real page backing arrive with the Android host layer; see
// docs/research/memory-model.md.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "windroid/address_space.hpp"
#include "windroid/file_system.hpp"
#include "windroid/object_manager.hpp"
#include "windroid/section_manager.hpp"
#include "windroid/svc_trap.hpp"
#include "windroid/virtual_memory_backend.hpp"

namespace windroid {

// The current-process pseudo handle returned by NtCurrentProcess() on ARM64
// Windows is (HANDLE)-1.
inline constexpr std::uint64_t kCurrentProcessHandle = ~std::uint64_t{0};

// First handle allocated by the kernel's file services. Section handles start
// at kSectionHandleBase (section_manager.hpp) and synchronization handles at 4.
inline constexpr std::uint64_t kFileHandleBase = 0x40000000ull;

struct NtKernelOptions {
    AddressSpaceConfig address_space{};
    SectionServicesOptions section_services{};
    SyscallTraceSink trace_sink = nullptr;
    void* trace_user_data = nullptr;
    // Optional: mirror AddressSpace into real host mappings after each
    // dispatched service. Null keeps the pure bookkeeping model.
    VirtualMemoryBackend* memory_backend = nullptr;
};

// A PE image mapped into the guest address space. Recorded so that
// NtQueryVirtualMemory(MemoryImageInformation) can describe it the way the
// Windows loader and RtlLookupFunctionTable expect.
struct LoadedImageInfo {
    std::uint64_t base = 0;
    std::uint64_t size = 0;
};

class NtKernel {
public:
    explicit NtKernel(const NtKernelOptions& options = {});

    NtKernel(const NtKernel&) = delete;
    NtKernel& operator=(const NtKernel&) = delete;

    SyscallTable& syscalls() noexcept { return syscalls_; }
    const SyscallTable& syscalls() const noexcept { return syscalls_; }
    AddressSpace& address_space() noexcept { return address_space_; }
    const AddressSpace& address_space() const noexcept { return address_space_; }
    SyncServices& sync_services() noexcept { return sync_services_; }
    const SyncServices& sync_services() const noexcept { return sync_services_; }
    SectionServices& section_services() noexcept { return section_services_; }
    const SectionServices& section_services() const noexcept { return section_services_; }
    NtFileServices& file_services() noexcept { return file_services_; }
    const NtFileServices& file_services() const noexcept { return file_services_; }

    // Registers a mapped PE image (base + SizeOfImage) for image queries.
    void register_loaded_image(std::uint64_t base, std::uint64_t size) {
        loaded_images_.push_back(LoadedImageInfo{base, size});
    }

    // Dispatches `instruction` (the 32-bit little-endian word at frame.pc).
    // Unbound services are answered with STATUS_NOT_IMPLEMENTED and traced;
    // they never crash the session. Not re-entrant per kernel object: one
    // Windows thread per kernel instance until threading is introduced.
    TrapOutcome dispatch(TrapFrame& frame, std::uint32_t instruction) noexcept;

    // Closes one handle through the built-in managers (sync objects, sections,
    // files). Host front-ends that augment NtClose can delegate ordinary
    // handles here after handling their own synthetic handles.
    std::uint64_t close_handle(std::uint64_t raw) noexcept;

    // Set by NtTerminateProcess for the current process. The Android host
    // layer is responsible for turning this flag into process exit.
    bool termination_requested() const noexcept { return termination_requested_; }
    std::uint32_t exit_status() const noexcept { return exit_status_; }

    // Host page-table backend diagnostics. memory_backend_failed() latches
    // after the first failed sync; memory_backend_error() describes it.
    bool memory_backend_failed() const noexcept { return memory_backend_failed_; }
    const std::string& memory_backend_error() const noexcept { return memory_backend_error_; }

private:
    void register_builtin_handlers();
    static NtFileServices::Options file_services_options() noexcept;

    static std::uint64_t handle_close(SyscallCall& call) noexcept;
    static std::uint64_t handle_terminate_process(SyscallCall& call) noexcept;
    static std::uint64_t handle_allocate_virtual_memory(SyscallCall& call) noexcept;
    static std::uint64_t handle_allocate_virtual_memory_ex(SyscallCall& call) noexcept;
    static std::uint64_t handle_free_virtual_memory(SyscallCall& call) noexcept;
    static std::uint64_t handle_protect_virtual_memory(SyscallCall& call) noexcept;
    static std::uint64_t handle_query_virtual_memory(SyscallCall& call) noexcept;
    static std::uint64_t handle_query_system_information(SyscallCall& call) noexcept;
    static std::uint64_t handle_query_system_information_ex(SyscallCall& call) noexcept;
    static std::uint64_t handle_alpc_set_information(SyscallCall& call) noexcept;

    // Declaration order matters: trap_ references syscalls_, section_services_
    // references address_space_, and the service members are constructed
    // before register_builtin_handlers() runs in the constructor body.
    SyscallTable syscalls_;
    AddressSpace address_space_;
    SyncServices sync_services_;
    SectionServices section_services_;
    NtFileServices file_services_;
    SvcTrap trap_;
    bool termination_requested_ = false;
    std::uint32_t exit_status_ = 0;
    VirtualMemoryBackend* memory_backend_ = nullptr;
    bool memory_backend_failed_ = false;
    std::string memory_backend_error_;
    std::vector<LoadedImageInfo> loaded_images_;
};

}  // namespace windroid
