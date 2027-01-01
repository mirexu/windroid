#include "windroid/nt_kernel.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "windroid/nt_status.hpp"

namespace windroid {
namespace {

static_assert(sizeof(std::uintptr_t) == sizeof(std::uint64_t),
              "WinDroid requires a 64-bit host (AArch64 Android or 64-bit desktop tests)");

// The kernel whose dispatch() is currently running on this thread. Handlers
// are plain function pointers in the SyscallTable, so they find their kernel
// through this thread-local pointer. Cleared on return even on failure paths.
thread_local NtKernel* g_current_kernel = nullptr;

constexpr std::uint32_t state_to_u32(RegionState state) noexcept {
    switch (state) {
        case RegionState::Free:
            return kMemFree;
        case RegionState::Reserve:
            return kMemReserve;
        case RegionState::Commit:
            return kMemCommit;
    }
    return 0;
}

void put_u32(std::byte* raw, std::size_t offset, std::uint32_t value) noexcept {
    for (int i = 0; i < 4; ++i) {
        raw[offset + static_cast<std::size_t>(i)] =
            static_cast<std::byte>((value >> (8 * i)) & 0xFFu);
    }
}

void put_u16(std::byte* raw, std::size_t offset, std::uint16_t value) noexcept {
    raw[offset] = static_cast<std::byte>(value & 0xFFu);
    raw[offset + 1] = static_cast<std::byte>((value >> 8) & 0xFFu);
}

void put_u64(std::byte* raw, std::size_t offset, std::uint64_t value) noexcept {
    for (int i = 0; i < 8; ++i) {
        raw[offset + static_cast<std::size_t>(i)] =
            static_cast<std::byte>((value >> (8 * i)) & 0xFFu);
    }
}

bool read_guest_u64(std::uint64_t address, std::uint64_t& value) noexcept {
    if (address == 0) {
        return false;
    }
    std::memcpy(&value, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(address)),
                sizeof(value));
    return true;
}

bool write_guest_u64(std::uint64_t address, std::uint64_t value) noexcept {
    if (address == 0) {
        return false;
    }
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(address)), &value,
                sizeof(value));
    return true;
}

bool write_guest_u32(std::uint64_t address, std::uint32_t value) noexcept {
    if (address == 0) {
        return false;
    }
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(address)), &value,
                sizeof(value));
    return true;
}

bool write_guest_bytes(std::uint64_t address, const void* data, std::size_t size) noexcept {
    if (address == 0) {
        return false;
    }
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(address)), data, size);
    return true;
}

}  // namespace

NtKernel::NtKernel(const NtKernelOptions& options)
    : syscalls_(),
      address_space_(options.address_space),
      sync_services_(),
      section_services_(address_space_, options.section_services),
      file_services_(file_services_options()),
      trap_(syscalls_, options.trace_sink, options.trace_user_data),
      memory_backend_(options.memory_backend) {
    register_builtin_handlers();
}

NtFileServices::Options NtKernel::file_services_options() noexcept {
    NtFileServices::Options options;
    options.first_handle = kFileHandleBase;
    return options;
}

void NtKernel::register_builtin_handlers() {
    // Registered strictly by export name; service numbers come from the
    // target image via SyscallTable::bind_image.
    // The kernel-wide NtClose is registered first; the service families skip
    // names that are already present, so every handle kind is closed through
    // handle_close().
    (void)syscalls_.register_handler("NtClose", &NtKernel::handle_close);
    (void)syscalls_.register_handler("NtTerminateProcess", &NtKernel::handle_terminate_process);
    (void)syscalls_.register_handler("NtAllocateVirtualMemory",
                                      &NtKernel::handle_allocate_virtual_memory);
    (void)syscalls_.register_handler("NtAllocateVirtualMemoryEx",
                                      &NtKernel::handle_allocate_virtual_memory_ex);
    (void)syscalls_.register_handler("NtFreeVirtualMemory", &NtKernel::handle_free_virtual_memory);
    (void)syscalls_.register_handler("NtProtectVirtualMemory",
                                     &NtKernel::handle_protect_virtual_memory);
    (void)syscalls_.register_handler("NtQueryVirtualMemory",
                                     &NtKernel::handle_query_virtual_memory);
    (void)syscalls_.register_handler("NtQuerySystemInformation",
                                      &NtKernel::handle_query_system_information);
    (void)syscalls_.register_handler("NtQuerySystemInformationEx",
                                      &NtKernel::handle_query_system_information_ex);
    (void)sync_services_.register_handlers(syscalls_);
    section_services_.register_handlers(syscalls_);
    (void)file_services_.register_handlers(syscalls_);
}

TrapOutcome NtKernel::dispatch(TrapFrame& frame, std::uint32_t instruction) noexcept {
    NtKernel* const previous = g_current_kernel;
    g_current_kernel = this;
    SyncServices::Activation sync_activation(sync_services_);
    NtFileServices::Activation file_activation(file_services_);
    const NtFileServices::ExtendedArgumentReader saved_reader =
        file_services_.extended_argument_reader();
    void* const saved_reader_context = file_services_.extended_argument_reader_context();
    file_services_.set_extended_argument_reader(&read_guest_stack_argument, &frame.sp);
    TrapOutcome outcome{};
    {
        auto section_binding = section_services_.bind(frame.sp);
        outcome = trap_.dispatch(frame, instruction);
    }
    if (memory_backend_ != nullptr && outcome.is_svc && outcome.dispatched) {
        std::string error;
        if (!memory_backend_->sync(address_space_, &error)) {
            memory_backend_failed_ = true;
            memory_backend_error_ = error.empty() ? std::string("host memory sync failed")
                                                   : std::move(error);
            if (frame.x[0] == kStatusSuccess) {
                frame.x[0] = kStatusNoMemory;
            }
            outcome.result = frame.x[0];
        }
    }
    file_services_.set_extended_argument_reader(saved_reader, saved_reader_context);
    g_current_kernel = previous;
    return outcome;
}

std::uint64_t NtKernel::handle_close(SyscallCall& call) noexcept {
    NtKernel* const kernel = g_current_kernel;
    if (kernel == nullptr) {
        return kStatusNotImplemented;
    }
    const std::uint64_t raw = call.arguments[0];

    // Synchronization objects: small 4-aligned handles owned by ObjectManager.
    ObjectManager::Handle sync_handle = 0;
    if (ObjectManager::decode_handle(raw, sync_handle) &&
        kernel->sync_services_.objects().is_open(sync_handle)) {
        return kernel->sync_services_.objects().close(sync_handle) ? kStatusSuccess
                                                                   : kStatusInvalidHandle;
    }

    // Sections: handles allocated by SectionManager (>= kSectionHandleBase).
    SectionInfo section_info;
    if (kernel->section_services_.manager().query_section(raw, section_info) == kStatusSuccess) {
        return kernel->section_services_.manager().close_handle(raw);
    }

    // Files: handles allocated by NtFileServices (>= kFileHandleBase).
    if (kernel->file_services_.handle_is_open(raw)) {
        return kernel->file_services_.nt_close(call);
    }
    return kStatusInvalidHandle;
}

std::uint64_t NtKernel::handle_terminate_process(SyscallCall& call) noexcept {
    NtKernel* const kernel = g_current_kernel;
    if (kernel == nullptr) {
        return kStatusNotImplemented;
    }
    const std::uint64_t process = call.arguments[0];
    // M1 models only the current process. Windows' NtTerminateProcess also
    // accepts NULL as "the current process"; a real handle table arrives in M2.
    if (process != kCurrentProcessHandle && process != 0) {
        return kStatusInvalidHandle;
    }
    kernel->termination_requested_ = true;
    kernel->exit_status_ = static_cast<std::uint32_t>(call.arguments[1]);
    return kStatusSuccess;
}

std::uint64_t NtKernel::handle_allocate_virtual_memory(SyscallCall& call) noexcept {
    NtKernel* const kernel = g_current_kernel;
    if (kernel == nullptr) {
        return kStatusNotImplemented;
    }
    if (call.arguments[0] != kCurrentProcessHandle) {
        return kStatusInvalidHandle;
    }
    // x1 = PVOID* BaseAddress, x2 = ULONG_PTR ZeroBits (ignored in M1),
    // x3 = PSIZE_T RegionSize, x4 = ULONG AllocationType, x5 = ULONG Protect.
    std::uint64_t base = 0;
    std::uint64_t size = 0;
    if (!read_guest_u64(call.arguments[1], base) || !read_guest_u64(call.arguments[3], size)) {
        return kStatusAccessViolation;
    }
    const std::uint32_t allocation_type = static_cast<std::uint32_t>(call.arguments[4]);
    const std::uint32_t protection = static_cast<std::uint32_t>(call.arguments[5]);
    const std::uint32_t status =
        kernel->address_space_.allocate(&base, &size, allocation_type, protection);
    if (status != kStatusSuccess) {
        return status;
    }
    if (!write_guest_u64(call.arguments[1], base) ||
        !write_guest_u64(call.arguments[3], size)) {
        // Best-effort rollback so a failed call leaves no hidden allocation.
        std::uint64_t rollback_base = base;
        std::uint64_t rollback_size = 0;
        if ((allocation_type & kMemReserve) != 0) {
            (void)kernel->address_space_.free(&rollback_base, &rollback_size, kMemRelease);
        } else {
            rollback_size = size;
            (void)kernel->address_space_.free(&rollback_base, &rollback_size, kMemDecommit);
        }
        return kStatusAccessViolation;
    }
    return kStatusSuccess;
}

std::uint64_t NtKernel::handle_allocate_virtual_memory_ex(SyscallCall& call) noexcept {
    NtKernel* const kernel = g_current_kernel;
    if (kernel == nullptr) {
        return kStatusNotImplemented;
    }
    if (call.arguments[0] != kCurrentProcessHandle) {
        return kStatusInvalidHandle;
    }
    // NtAllocateVirtualMemoryEx: x1 = PVOID* BaseAddress, x2 = PSIZE_T RegionSize,
    // x3 = ULONG AllocationType, x4 = ULONG PageProtection,
    // x5 = MEM_EXTENDED_PARAMETER*, x6 = ULONG ExtendedParameterCount.
    // Extended parameters are accepted but not interpreted yet.
    const std::uint32_t parameter_count = static_cast<std::uint32_t>(call.arguments[6]);
    if (parameter_count != 0 && call.arguments[5] == 0) {
        return kStatusInvalidParameter;
    }
    std::uint64_t base = 0;
    std::uint64_t size = 0;
    if (!read_guest_u64(call.arguments[1], base) || !read_guest_u64(call.arguments[2], size)) {
        return kStatusAccessViolation;
    }
    const std::uint32_t allocation_type = static_cast<std::uint32_t>(call.arguments[3]);
    const std::uint32_t protection = static_cast<std::uint32_t>(call.arguments[4]);
    // MEM_TOP_DOWN is a placement hint; allocate from the normal range until
    // top-down placement is modelled.
    constexpr std::uint32_t kMemTopDown = 0x00100000u;
    const std::uint32_t status =
        kernel->address_space_.allocate(&base, &size, allocation_type & ~kMemTopDown, protection);
    if (status != kStatusSuccess) {
        return status;
    }
    if (!write_guest_u64(call.arguments[1], base) ||
        !write_guest_u64(call.arguments[2], size)) {
        std::uint64_t rollback_base = base;
        std::uint64_t rollback_size = 0;
        if ((allocation_type & kMemReserve) != 0) {
            (void)kernel->address_space_.free(&rollback_base, &rollback_size, kMemRelease);
        } else {
            rollback_size = size;
            (void)kernel->address_space_.free(&rollback_base, &rollback_size, kMemDecommit);
        }
        return kStatusAccessViolation;
    }
    return kStatusSuccess;
}

std::uint64_t NtKernel::handle_free_virtual_memory(SyscallCall& call) noexcept {
    NtKernel* const kernel = g_current_kernel;
    if (kernel == nullptr) {
        return kStatusNotImplemented;
    }
    if (call.arguments[0] != kCurrentProcessHandle) {
        return kStatusInvalidHandle;
    }
    // x1 = PVOID* BaseAddress, x2 = PSIZE_T RegionSize, x3 = ULONG FreeType.
    std::uint64_t base = 0;
    std::uint64_t size = 0;
    if (!read_guest_u64(call.arguments[1], base) || !read_guest_u64(call.arguments[2], size)) {
        return kStatusAccessViolation;
    }
    const std::uint32_t free_type = static_cast<std::uint32_t>(call.arguments[3]);
    const std::uint32_t status = kernel->address_space_.free(&base, &size, free_type);
    if (status != kStatusSuccess) {
        return status;
    }
    if (!write_guest_u64(call.arguments[1], base) || !write_guest_u64(call.arguments[2], size)) {
        return kStatusAccessViolation;
    }
    return kStatusSuccess;
}

std::uint64_t NtKernel::handle_protect_virtual_memory(SyscallCall& call) noexcept {
    NtKernel* const kernel = g_current_kernel;
    if (kernel == nullptr) {
        return kStatusNotImplemented;
    }
    if (call.arguments[0] != kCurrentProcessHandle) {
        return kStatusInvalidHandle;
    }
    // x1 = PVOID* BaseAddress, x2 = PSIZE_T RegionSize, x3 = ULONG NewProtect,
    // x4 = PULONG OldProtect.
    std::uint64_t base = 0;
    std::uint64_t size = 0;
    if (!read_guest_u64(call.arguments[1], base) || !read_guest_u64(call.arguments[2], size)) {
        return kStatusAccessViolation;
    }
    const std::uint32_t new_protection = static_cast<std::uint32_t>(call.arguments[3]);
    std::uint32_t old_protection = 0;
    // Section views carry their own protection table; route ranges inside a
    // view through SectionManager so its ViewInfo and the AddressSpace region
    // stay consistent. Private ranges keep using AddressSpace::protect.
    ViewInfo view{};
    const bool in_view =
        kernel->section_services_.manager().query_view(base, view) == kStatusSuccess;
    const std::uint32_t status =
        in_view ? kernel->section_services_.manager().protect_view(
                      &base, &size, new_protection, &old_protection)
                : kernel->address_space_.protect(&base, &size, new_protection,
                                                 &old_protection);
    if (status != kStatusSuccess) {
        return status;
    }
    if (!write_guest_u64(call.arguments[1], base) || !write_guest_u64(call.arguments[2], size) ||
        !write_guest_u32(call.arguments[4], old_protection)) {
        return kStatusAccessViolation;
    }
    return kStatusSuccess;
}

std::uint64_t NtKernel::handle_query_virtual_memory(SyscallCall& call) noexcept {
    NtKernel* const kernel = g_current_kernel;
    if (kernel == nullptr) {
        return kStatusNotImplemented;
    }
    if (call.arguments[0] != kCurrentProcessHandle) {
        return kStatusInvalidHandle;
    }
    // x1 = PVOID BaseAddress, x2 = MEMORY_INFORMATION_CLASS, x3 = PVOID Buffer,
    // x4 = SIZE_T Length, x5 = PSIZE_T ReturnLength (optional).
    const std::uint64_t address = call.arguments[1];
    const std::uint32_t info_class = static_cast<std::uint32_t>(call.arguments[2]);
    const std::uint64_t buffer = call.arguments[3];
    const std::uint64_t length = call.arguments[4];
    const std::uint64_t return_length = call.arguments[5];

    if (info_class == 6u) {  // MemoryImageInformation
        constexpr std::size_t kMiiSize = 24;
        if (length < kMiiSize) {
            return kStatusInfoLengthMismatch;
        }
        if (buffer == 0) {
            return kStatusAccessViolation;
        }
        const LoadedImageInfo* match = nullptr;
        for (const LoadedImageInfo& image : kernel->loaded_images_) {
            if (address >= image.base && address - image.base < image.size) {
                match = &image;
                break;
            }
        }
        if (match == nullptr) {
            return kStatusInvalidAddress;
        }
        // MEMORY_IMAGE_INFORMATION: ImageBase, SizeOfImage, ImageFlags.
        std::byte raw[kMiiSize] = {};
        put_u64(raw, 0, match->base);
        put_u64(raw, 8, match->size);
        put_u32(raw, 16, 0);
        if (!write_guest_bytes(buffer, raw, kMiiSize)) {
            return kStatusAccessViolation;
        }
        if (return_length != 0 && !write_guest_u64(return_length, kMiiSize)) {
            return kStatusAccessViolation;
        }
        return kStatusSuccess;
    }
    if (info_class == 0xeu) {  // MemoryImageExtensionInformation (24H2+)
        // MEMORY_IMAGE_EXTENSION_INFORMATION is 24 bytes on 64-bit:
        // ExtensionType (input, preserved), Flags, ExtensionImageBaseRva,
        // ExtensionSize. WinDroid images carry no CFG/SCP extension, so an
        // absent extension is reported with a zero RVA and size.
        constexpr std::size_t kMieiSize = 24;
        if (length < kMieiSize) {
            return kStatusInfoLengthMismatch;
        }
        if (buffer == 0) {
            return kStatusAccessViolation;
        }
        const LoadedImageInfo* match = nullptr;
        for (const LoadedImageInfo& image : kernel->loaded_images_) {
            if (address >= image.base && address - image.base < image.size) {
                match = &image;
                break;
            }
        }
        if (match == nullptr) {
            return kStatusInvalidAddress;
        }
        std::uint64_t input = 0;
        if (!read_guest_u64(buffer, input)) {
            return kStatusAccessViolation;
        }
        std::byte raw[kMieiSize] = {};
        put_u32(raw, 0, static_cast<std::uint32_t>(input & 0xFFFFFFFFull));
        if (!write_guest_bytes(buffer, raw, kMieiSize)) {
            return kStatusAccessViolation;
        }
        if (return_length != 0 && !write_guest_u64(return_length, kMieiSize)) {
            return kStatusAccessViolation;
        }
        return kStatusSuccess;
    }
    if (info_class == 3u) {  // MemoryRegionInformation
        // MEMORY_REGION_INFORMATION on 64-bit Windows (48 bytes):
        //   0  PVOID    AllocationBase
        //   8  ULONG    AllocationProtect
        //   12 ULONG    RegionType (the MEM_* allocation type, e.g. MEM_IMAGE)
        //   16 SIZE_T   RegionSize
        //   24 SIZE_T   CommitSize
        //   32 ULONG_PTR PartitionId
        //   40 ULONG_PTR NodePreference
        // The loader uses this class (not MemoryBasicInformation) while it
        // maps MUI/resource files to size the view. Returning INVALID_INFO_CLASS
        // here makes it unmap the resource and fall back without strings.
        constexpr std::size_t kMriSize = 48;
        if (length < kMriSize) {
            return kStatusInfoLengthMismatch;
        }
        if (buffer == 0) {
            return kStatusAccessViolation;
        }
        MemoryInfo info;
        const std::uint32_t status = kernel->address_space_.query(address, info);
        if (status != kStatusSuccess) {
            return status;
        }
        std::byte raw[kMriSize] = {};
        put_u64(raw, 0, info.allocation_base);
        put_u32(raw, 8, info.allocation_protection);
        put_u32(raw, 12, info.type);
        put_u64(raw, 16, info.region_size);
        put_u64(raw, 24, info.state == RegionState::Commit ? info.region_size : 0);
        put_u64(raw, 32, 0);                 // PartitionId: single partition
        put_u64(raw, 40, 0xFFFFFFFFull);     // NodePreference: no NUMA node
        if (!write_guest_bytes(buffer, raw, kMriSize)) {
            return kStatusAccessViolation;
        }
        if (return_length != 0 && !write_guest_u64(return_length, kMriSize)) {
            return kStatusAccessViolation;
        }
        return kStatusSuccess;
    }
    if (info_class != 0u) {  // MemoryBasicInformation
        return kStatusInvalidInfoClass;
    }
    constexpr std::size_t kMbiSize = 48;
    if (length < kMbiSize) {
        return kStatusInfoLengthMismatch;
    }
    if (buffer == 0) {
        return kStatusAccessViolation;
    }
    MemoryInfo info;
    const std::uint32_t status = kernel->address_space_.query(address, info);
    if (status != kStatusSuccess) {
        return status;
    }

    // MEMORY_BASIC_INFORMATION on 64-bit Windows (48 bytes):
    //   0  PVOID  BaseAddress
    //   8  PVOID  AllocationBase
    //   16 DWORD  AllocationProtect
    //   20 WORD   PartitionId (+ 2 bytes padding)
    //   24 SIZE_T RegionSize
    //   32 DWORD  State
    //   36 DWORD  Protect
    //   40 DWORD  Type
    //   44 4 bytes padding
    std::byte raw[kMbiSize] = {};
    put_u64(raw, 0, info.base);
    put_u64(raw, 8, info.allocation_base);
    put_u32(raw, 16, info.allocation_protection);
    put_u64(raw, 24, info.region_size);
    put_u32(raw, 32, state_to_u32(info.state));
    put_u32(raw, 36, info.protection);
    put_u32(raw, 40, info.type);
    if (!write_guest_bytes(buffer, raw, kMbiSize)) {
        return kStatusAccessViolation;
    }
    if (return_length != 0 && !write_guest_u64(return_length, kMbiSize)) {
        return kStatusAccessViolation;
    }
    return kStatusSuccess;
}

std::uint64_t NtKernel::handle_query_system_information(SyscallCall& call) noexcept {
    NtKernel* const kernel = g_current_kernel;
    if (kernel == nullptr) {
        return kStatusNotImplemented;
    }
    // x0 = SYSTEM_INFORMATION_CLASS, x1 = PVOID Buffer, x2 = ULONG Length,
    // x3 = PULONG ReturnLength (optional).
    const std::uint32_t info_class = static_cast<std::uint32_t>(call.arguments[0]);
    const std::uint64_t buffer = call.arguments[1];
    const std::uint64_t length = call.arguments[2];
    const std::uint64_t return_length = call.arguments[3];

    // SystemEmulationBasicInformation (0x3E) returns the same
    // SYSTEM_BASIC_INFORMATION as SystemBasicInformation on ARM64; ntdll's
    // process initialization treats a failure of this query as fatal.
    if (info_class != 0u && info_class != 0x3eu) {
        if (info_class == 0x37u) {  // SystemNumaProcessorMap
            constexpr std::size_t kMapSize = 0x408;
            if (length < kMapSize) {
                if (return_length != 0) {
                    (void)write_guest_u64(return_length, kMapSize);
                }
                return kStatusInfoLengthMismatch;
            }
            if (buffer == 0) {
                return kStatusAccessViolation;
            }
            // One NUMA node containing the single modelled processor.
            std::byte raw[kMapSize] = {};
            if (!write_guest_bytes(buffer, raw, kMapSize)) {
                return kStatusAccessViolation;
            }
            if (return_length != 0 && !write_guest_u64(return_length, kMapSize)) {
                return kStatusAccessViolation;
            }
            return kStatusSuccess;
        }
        return kStatusNotImplemented;
    }
    constexpr std::size_t kSbiSize = 64;
    if (length < kSbiSize) {
        return kStatusInfoLengthMismatch;
    }
    if (buffer == 0) {
        return kStatusAccessViolation;
    }
    const AddressSpaceConfig& config = kernel->address_space_.config();

    // SYSTEM_BASIC_INFORMATION on 64-bit Windows (64 bytes):
    //   0  ULONG     Reserved
    //   4  ULONG     TimerResolution
    //   8  ULONG     PageSize
    //   12 ULONG     NumberOfPhysicalPages
    //   16 ULONG     LowestPhysicalPageNumber
    //   20 ULONG     HighestPhysicalPageNumber
    //   24 ULONG     AllocationGranularity
    //   28 4 bytes padding
    //   28->32 ULONG_PTR MinimumUserModeAddress
    //   40 ULONG_PTR MaximumUserModeAddress
    //   48 ULONG_PTR ActiveProcessorsAffinityMask
    //   56 CCHAR     NumberOfProcessors
    //   57 7 bytes padding
    std::byte raw[kSbiSize] = {};
    put_u32(raw, 0, 0);        // Reserved
    put_u32(raw, 4, 156250);   // TimerResolution: standard 15.625 ms tick (placeholder)
    put_u32(raw, 8, static_cast<std::uint32_t>(config.page_size));
    put_u32(raw, 12, 0);       // NumberOfPhysicalPages: not modelled yet
    put_u32(raw, 16, 0);       // LowestPhysicalPageNumber: not modelled yet
    put_u32(raw, 20, 0);       // HighestPhysicalPageNumber: not modelled yet
    put_u32(raw, 24, static_cast<std::uint32_t>(config.allocation_granularity));
    put_u64(raw, 32, config.minimum_address);
    put_u64(raw, 40, config.limit_address);
    put_u64(raw, 48, 1ull);    // ActiveProcessorsAffinityMask: one CPU modelled
    raw[56] = std::byte{1};    // NumberOfProcessors
    if (!write_guest_bytes(buffer, raw, kSbiSize)) {
        return kStatusAccessViolation;
    }
    if (return_length != 0 && !write_guest_u64(return_length, kSbiSize)) {
        return kStatusAccessViolation;
    }
    return kStatusSuccess;
}

std::uint64_t NtKernel::handle_query_system_information_ex(SyscallCall& call) noexcept {
    NtKernel* const kernel = g_current_kernel;
    if (kernel == nullptr) {
        return kStatusNotImplemented;
    }
    // NtQuerySystemInformationEx:
    //   x0 = SYSTEM_INFORMATION_CLASS, x1 = InputBuffer, x2 = InputLength,
    //   x3 = OutputBuffer, x4 = OutputLength, x5 = ReturnLength.
    const std::uint32_t info_class = static_cast<std::uint32_t>(call.arguments[0]);
    const std::uint64_t input = call.arguments[1];
    const std::uint64_t input_length = call.arguments[2];
    const std::uint64_t output = call.arguments[3];
    const std::uint64_t output_length = call.arguments[4];
    const std::uint64_t return_length = call.arguments[5];
    if (info_class != 0x6bu) {  // SystemLogicalProcessorAndGroupInformation
        return kStatusNotImplemented;
    }
    if (input == 0 || input_length < 4) {
        return kStatusInfoLengthMismatch;
    }
    std::uint32_t relationship = 0;
    std::memcpy(&relationship,
                reinterpret_cast<const void*>(static_cast<std::uintptr_t>(input)),
                sizeof(relationship));
    if (relationship != 4u) {  // RelationGroup
        return kStatusInvalidParameter;
    }
    // SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX for RelationGroup with one group
    // and one active processor (80 bytes on ARM64).
    constexpr std::size_t kGroupInfoSize = 0x50;
    if (output_length < kGroupInfoSize) {
        if (return_length != 0 && !write_guest_u64(return_length, kGroupInfoSize)) {
            return kStatusAccessViolation;
        }
        return kStatusInfoLengthMismatch;
    }
    if (output == 0) {
        return kStatusAccessViolation;
    }
    std::byte raw[kGroupInfoSize] = {};
    put_u32(raw, 0, 4);  // Relationship = RelationGroup
    put_u32(raw, 4, kGroupInfoSize);
    put_u16(raw, 8, 1);   // MaximumGroupCount
    put_u16(raw, 10, 1);  // ActiveGroupCount
    raw[0x20] = std::byte{1};  // MaximumProcessorCount
    raw[0x21] = std::byte{1};  // ActiveProcessorCount
    put_u64(raw, 0x48, 1);     // ActiveProcessorMask
    if (!write_guest_bytes(output, raw, kGroupInfoSize)) {
        return kStatusAccessViolation;
    }
    if (return_length != 0 && !write_guest_u64(return_length, kGroupInfoSize)) {
        return kStatusAccessViolation;
    }
    return kStatusSuccess;
}

}  // namespace windroid
