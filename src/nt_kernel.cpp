#include "windroid/nt_kernel.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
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
    (void)syscalls_.register_handler("NtAlpcSetInformation",
                                      &NtKernel::handle_alpc_set_information);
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

std::uint64_t NtKernel::close_handle(std::uint64_t raw) noexcept {
    SyscallCall call{};
    call.arguments[0] = raw;
    NtKernel* const previous = g_current_kernel;
    g_current_kernel = this;
    const std::uint64_t status = handle_close(call);
    g_current_kernel = previous;
    return status;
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
    // A null base chooses a fresh allocation even for commit-only requests, so
    // rollback must release the whole allocation rather than decommit it.
    const bool new_allocation = base == 0 || (allocation_type & kMemReserve) != 0;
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
        if (new_allocation) {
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
    // Extended parameters are accepted but not interpreted yet. Placement
    // hints in AllocationType are handled here rather than by the core model.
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
    const bool new_allocation = base == 0 || (allocation_type & kMemReserve) != 0;
    constexpr std::uint32_t kMemTopDown = 0x00100000u;
    const bool top_down = (allocation_type & kMemTopDown) != 0;
    const std::uint32_t status =
        kernel->address_space_.allocate(&base, &size, allocation_type & ~kMemTopDown, protection,
                                        top_down);
    if (status != kStatusSuccess) {
        return status;
    }
    if (!write_guest_u64(call.arguments[1], base) ||
        !write_guest_u64(call.arguments[2], size)) {
        std::uint64_t rollback_base = base;
        std::uint64_t rollback_size = 0;
        if (new_allocation) {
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
    if (std::getenv("WN_TRACE_VM") != nullptr) {
        std::printf("[WNVM] free base=0x%llx size=0x%llx type=0x%x -> 0x%x\n",
                    static_cast<unsigned long long>(base),
                    static_cast<unsigned long long>(size), free_type, status);
    }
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
    if (info_class == 1u) {  // SystemProcessorInformation (12-byte legacy query)
        // SYSTEM_PROCESSOR_INFORMATION: USHORT ProcessorArchitecture, Level,
        // Revision, MaximumProcessors; ULONG ProcessorFeatureBits.
        // PROCESSOR_ARCHITECTURE_ARM64 is 12. smss.exe uses this class to choose
        // its native architecture-specific startup path. Optional feature bits
        // stay clear rather than claiming instructions the runtime does not
        // guarantee.
        constexpr std::size_t kProcessorInfoSize = 12;
        if (return_length != 0 &&
            !write_guest_u32(return_length, static_cast<std::uint32_t>(kProcessorInfoSize))) {
            return kStatusAccessViolation;
        }
        if (length < kProcessorInfoSize) {
            return kStatusInfoLengthMismatch;
        }
        if (buffer == 0) {
            return kStatusAccessViolation;
        }
        std::byte raw[kProcessorInfoSize] = {};
        put_u16(raw, 0, 12);  // PROCESSOR_ARCHITECTURE_ARM64
        put_u16(raw, 6, 1);   // MaximumProcessors
        if (!write_guest_bytes(buffer, raw, kProcessorInfoSize)) {
            return kStatusAccessViolation;
        }
        return kStatusSuccess;
    }
    if (info_class == 0x9du) {  // SystemManufacturingInformation
        // SYSTEM_MANUFACTURING_INFORMATION on 64-bit Windows (24 bytes):
        //   ULONG Options (bit 0 = manufacturing mode); 4 bytes padding;
        //   UNICODE_STRING ProfileName (16 bytes).
        // A retail installation is not in manufacturing mode and has no
        // profile name. Keep the profile buffer NULL and the string empty.
        constexpr std::size_t kManufacturingSize = 24;
        if (return_length != 0 &&
            !write_guest_u32(return_length, static_cast<std::uint32_t>(kManufacturingSize))) {
            return kStatusAccessViolation;
        }
        if (length < kManufacturingSize) {
            return kStatusInfoLengthMismatch;
        }
        if (buffer == 0) {
            return kStatusAccessViolation;
        }
        std::byte raw[kManufacturingSize] = {};
        if (!write_guest_bytes(buffer, raw, kManufacturingSize)) {
            return kStatusAccessViolation;
        }
        return kStatusSuccess;
    }
    if (info_class != 0u && info_class != 0x3eu) {
        if (info_class == 0x37u) {  // SystemNumaProcessorMap
            constexpr std::size_t kMapSize = 0x408;
            if (length < kMapSize) {
                if (return_length != 0) {
                    (void)write_guest_u32(return_length, static_cast<std::uint32_t>(kMapSize));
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
            if (return_length != 0 &&
                !write_guest_u32(return_length, static_cast<std::uint32_t>(kMapSize))) {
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
    if (info_class == 0xe6u) {
        // SystemSupportedPowerActions (0xE6), queried by smss.exe with an
        // 8-byte input buffer. The result is a zero-terminated ULONG array.
        // A single zero terminator reports no extra supported actions and
        // keeps the boot-time power policy probe on its normal path.
        constexpr std::uint32_t kActionsBytes = 4;
        if (output == 0 || output_length < kActionsBytes) {
            if (return_length != 0 &&
                !write_guest_u32(return_length, kActionsBytes)) {
                return kStatusAccessViolation;
            }
            return kStatusBufferTooSmall;
        }
        const std::byte terminator[kActionsBytes] = {};
        if (!write_guest_bytes(output, terminator, kActionsBytes) ||
            (return_length != 0 &&
             !write_guest_u32(return_length, kActionsBytes))) {
            return kStatusAccessViolation;
        }
        return kStatusSuccess;
    }
    if (info_class != 0x6bu) {  // SystemLogicalProcessorInformationEx
        return kStatusNotImplemented;
    }
    if (input == 0 || input_length < 4) {
        return kStatusInfoLengthMismatch;
    }
    std::uint32_t relationship = 0;
    std::memcpy(&relationship,
                reinterpret_cast<const void*>(static_cast<std::uintptr_t>(input)),
                sizeof(relationship));
    // 0 Core, 1 NumaNode, 2 Cache, 3 Package, 4 Group, 5 Die,
    // 6 NumaNodeEx, 7 Module (LOGICAL_PROCESSOR_RELATIONSHIP).
    if (relationship > 7u) {
        return kStatusInvalidParameter;
    }
    // SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX for a single active processor.
    // RelationCache has an extra 8-byte tail before its GROUP_AFFINITY.
    // RelationGroup is 80 bytes; processor/NUMA relationships are 48 bytes.
    const std::size_t required =
        relationship == 4u ? 0x50u : relationship == 2u ? 0x38u : 0x30u;
    if (std::getenv("WN_TRACE_TOPOLOGY") != nullptr) {
        std::fprintf(stderr,
                     "[wnkernel] NtQuerySystemInformationEx class=0x%x relationship=%u in=%llu out_len=%llu out=%08llx\n",
                     info_class, relationship,
                     static_cast<unsigned long long>(input_length),
                     static_cast<unsigned long long>(output_length),
                     static_cast<unsigned long long>(output));
    }
    if (output_length < required || output == 0) {
        if (return_length != 0 && !write_guest_u32(return_length, static_cast<std::uint32_t>(required))) {
            return kStatusAccessViolation;
        }
        return kStatusInfoLengthMismatch;
    }
    std::byte raw[0x50] = {};
    put_u32(raw, 0, relationship);
    put_u32(raw, 4, static_cast<std::uint32_t>(required));
    if (relationship == 4u) {
        put_u16(raw, 8, 1);        // MaximumGroupCount
        put_u16(raw, 10, 1);       // ActiveGroupCount
        raw[0x20] = std::byte{1};  // MaximumProcessorCount
        raw[0x21] = std::byte{1};  // ActiveProcessorCount
        put_u64(raw, 0x48, 1);     // ActiveProcessorMask
    } else if (relationship == 2u) {
        raw[8] = std::byte{1};     // Level
        raw[9] = std::byte{8};     // Associativity
        put_u16(raw, 10, 64);      // LineSize
        put_u32(raw, 12, 32768);   // CacheSize
        put_u32(raw, 16, 0);       // CacheUnified
        put_u16(raw, 38, 1);       // GroupCount
        put_u64(raw, 40, 1);       // GroupMask[0].Mask
    } else if (relationship == 1u || relationship == 6u) {
        // NUMA_NODE_RELATIONSHIP / NumaNodeEx: NodeNumber=0, GroupCount at
        // 22, affinity at 24. NumaNodeEx is relationship 6.
        put_u16(raw, 30, 1);
        put_u64(raw, 32, 1);
    } else {
        // PROCESSOR_RELATIONSHIP (Core=0, Package=3, Die=5, Module=7):
        // one group with affinity for processor zero.
        put_u16(raw, 30, 1);    // GroupCount
        put_u64(raw, 32, 1);    // GroupMask[0].Mask
    }
    if (!write_guest_bytes(output, raw, required)) {
        return kStatusAccessViolation;
    }
    if (return_length != 0 && !write_guest_u32(return_length, static_cast<std::uint32_t>(required))) {
        return kStatusAccessViolation;
    }
    return kStatusSuccess;
}

std::uint64_t NtKernel::handle_alpc_set_information(SyscallCall& call) noexcept {
    // NtAlpcSetInformation: x0 = port handle, x1 = information class,
    // x2 = information buffer, x3 = information length.
    // Class 2 is AlpcAssociateCompletionPortInformation, whose input is
    // { HANDLE CompletionPort; PVOID CompletionKey; } (16 bytes on ARM64).
    // smss.exe associates a completion port with its ALPC port early in
    // startup. The synthetic ALPC port is synchronous and has no completion
    // queue yet, so record the request as satisfied without dispatching
    // completions. Rejecting it sends smss.exe into its hard-error path.
    constexpr std::uint32_t kAssociateCompletionPort = 2;
    constexpr std::uint64_t kAssociateInfoSize = 16;
    const std::uint64_t port = call.arguments[0];
    const std::uint32_t info_class = static_cast<std::uint32_t>(call.arguments[1]);
    const std::uint64_t info = call.arguments[2];
    const std::uint64_t length = call.arguments[3];
    if (port == 0 || info == 0) {
        return kStatusInvalidParameter;
    }
    if (info_class != kAssociateCompletionPort) {
        return kStatusNotImplemented;
    }
    if (length != kAssociateInfoSize) {
        return kStatusInfoLengthMismatch;
    }
    return kStatusSuccess;
}

}  // namespace windroid
