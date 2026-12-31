// Minimal user-mode NT kernel for M1: wires together the SyscallTable,
// the AddressSpace bookkeeping model and the SVC trap dispatcher, and
// registers the first six NT handlers by export name.
//
// Memory access model (M1): handlers read/write guest pointers by direct
// dereference because the Windows guest and wnkernel share one process
// address space. This is NOT fault-safe: only valid pointers to readable or
// writable host memory of the same process are supported. Fault probing and
// real page backing arrive with the Android host layer; see
// docs/research/memory-model.md.
#pragma once

#include <cstdint>

#include "windroid/address_space.hpp"
#include "windroid/svc_trap.hpp"

namespace windroid {

// The current-process pseudo handle returned by NtCurrentProcess() on ARM64
// Windows is (HANDLE)-1.
inline constexpr std::uint64_t kCurrentProcessHandle = ~std::uint64_t{0};

struct NtKernelOptions {
    AddressSpaceConfig address_space{};
    SyscallTraceSink trace_sink = nullptr;
    void* trace_user_data = nullptr;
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

    // Dispatches `instruction` (the 32-bit little-endian word at frame.pc).
    // Unbound services are answered with STATUS_NOT_IMPLEMENTED and traced;
    // they never crash the session. Not re-entrant per kernel object: one
    // Windows thread per kernel instance until threading is introduced.
    TrapOutcome dispatch(TrapFrame& frame, std::uint32_t instruction) noexcept;

    // Set by NtTerminateProcess for the current process. The Android host
    // layer is responsible for turning this flag into process exit.
    bool termination_requested() const noexcept { return termination_requested_; }
    std::uint32_t exit_status() const noexcept { return exit_status_; }

private:
    void register_builtin_handlers();

    static std::uint64_t handle_terminate_process(SyscallCall& call) noexcept;
    static std::uint64_t handle_allocate_virtual_memory(SyscallCall& call) noexcept;
    static std::uint64_t handle_free_virtual_memory(SyscallCall& call) noexcept;
    static std::uint64_t handle_protect_virtual_memory(SyscallCall& call) noexcept;
    static std::uint64_t handle_query_virtual_memory(SyscallCall& call) noexcept;
    static std::uint64_t handle_query_system_information(SyscallCall& call) noexcept;

    // Declaration order matters: trap_ references syscalls_.
    SyscallTable syscalls_;
    AddressSpace address_space_;
    SvcTrap trap_;
    bool termination_requested_ = false;
    std::uint32_t exit_status_ = 0;
};

}  // namespace windroid
