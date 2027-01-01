#include <array>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <memory>
#include <string>
#include <vector>

#include "framework.hpp"
#include "pe_fixture.hpp"
#include "trace_capture.hpp"
#include "windroid/nt_kernel.hpp"
#include "windroid/nt_status.hpp"

using namespace windroid;
using namespace windroid::test_fixture;
using namespace windroid::test_support;

namespace {

constexpr std::uint32_t encode_svc(std::uint16_t service) {
    return 0xD4000001u | (static_cast<std::uint32_t>(service) << 5);
}

constexpr std::uint16_t kSsnTerminate = 0x10;
constexpr std::uint16_t kSsnAllocate = 0x11;
constexpr std::uint16_t kSsnFree = 0x12;
constexpr std::uint16_t kSsnProtect = 0x13;
constexpr std::uint16_t kSsnQueryVm = 0x14;
constexpr std::uint16_t kSsnQuerySi = 0x15;

std::uint64_t addr_of(const void* pointer) {
    return static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(pointer));
}

BindReport bind_kernel(NtKernel& kernel, std::initializer_list<ServiceExport> services,
                       const char* module_name = "ntdll.dll") {
    const std::vector<ServiceExport> list(services);
    const auto image = make_service_image(list, module_name);
    if (!image) {
        return {};
    }
    return kernel.syscalls().bind_image(*image, module_name);
}

BindReport bind_all(NtKernel& kernel) {
    return bind_kernel(kernel,
                       {{"NtTerminateProcess", kSsnTerminate},
                        {"NtAllocateVirtualMemory", kSsnAllocate},
                        {"NtFreeVirtualMemory", kSsnFree},
                        {"NtProtectVirtualMemory", kSsnProtect},
                        {"NtQueryVirtualMemory", kSsnQueryVm},
                        {"NtQuerySystemInformation", kSsnQuerySi}});
}

struct Invocation {
    TrapOutcome outcome{};
    TrapFrame frame{};
};

Invocation invoke(NtKernel& kernel, std::uint16_t service,
                  const std::array<std::uint64_t, 8>& args, std::uint64_t pc = 0x400000) {
    Invocation invocation;
    for (int i = 0; i < 8; ++i) {
        invocation.frame.x[i] = args[i];
    }
    invocation.frame.x[30] = 0xAB000000u;
    invocation.frame.pc = pc;
    invocation.outcome = kernel.dispatch(invocation.frame, encode_svc(service));
    return invocation;
}

std::uint32_t get_u32(const std::byte* raw, std::size_t offset) {
    std::uint32_t value = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        value |= static_cast<std::uint32_t>(raw[offset + i]) << (8 * i);
    }
    return value;
}

std::uint64_t get_u64(const std::byte* raw, std::size_t offset) {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(raw[offset + i]) << (8 * i);
    }
    return value;
}

}  // namespace

WD_TEST(nt_kernel_registers_builtin_handlers_by_name) {
    NtKernel kernel;
    // 9 core services + 9 unique synchronization services + 4 section services
    // + 7 unique file services (NtClose is shared and registered once).
    WD_CHECK_EQ(kernel.syscalls().handler_count(), std::size_t(29));
    WD_CHECK_EQ(kernel.syscalls().bound_count(), std::size_t(0));
    WD_CHECK(kernel.syscalls().find("NtTerminateProcess") == nullptr);  // registered, not yet bound

    const BindReport bound = bind_all(kernel);
    WD_CHECK_EQ(bound.bound, std::size_t(6));
    WD_CHECK_EQ(kernel.syscalls().bound_count(), std::size_t(6));
    for (const char* name : {"NtTerminateProcess", "NtAllocateVirtualMemory", "NtFreeVirtualMemory",
                             "NtProtectVirtualMemory", "NtQueryVirtualMemory",
                             "NtQuerySystemInformation"}) {
        const SyscallEntry* entry = kernel.syscalls().find(name);
        WD_CHECK(entry != nullptr);
        if (entry != nullptr) {
            WD_CHECK(entry->handler != nullptr);
            WD_CHECK_EQ(entry->module, std::string("ntdll.dll"));
        }
    }
    WD_CHECK(kernel.syscalls().find("NtDoesNotExist") == nullptr);
    WD_CHECK(!kernel.termination_requested());
    WD_CHECK_EQ(kernel.exit_status(), std::uint32_t(0));
}

WD_TEST(nt_kernel_mirrors_address_space_through_optional_host_backend) {
    struct RecordingBackend final : VirtualMemoryBackend {
        int calls = 0;
        bool fail = false;
        std::uint64_t last_allocated = 0;
        bool sync(const AddressSpace& space, std::string* error) override {
            calls += 1;
            if (fail) {
                if (error != nullptr) {
                    *error = "injected page-table failure";
                }
                return false;
            }
            last_allocated = 0;
            for (const MemoryRegion& region : space.regions()) {
                if (region.state == RegionState::Commit) {
                    last_allocated += region.size;
                }
            }
            return true;
        }
    };

    RecordingBackend backend;
    NtKernelOptions options;
    options.memory_backend = &backend;
    NtKernel kernel(options);
    WD_CHECK_EQ(bind_kernel(kernel, {{"NtAllocateVirtualMemory", kSsnAllocate}}).bound,
                std::size_t(1));

    std::uint64_t base = 0x10000000;
    std::uint64_t size = 0x2000;
    Invocation call = invoke(kernel, kSsnAllocate,
                             {kCurrentProcessHandle, addr_of(&base), 0, addr_of(&size),
                              kMemCommit | kMemReserve, kPageReadWrite, 0, 0});
    WD_CHECK_EQ(call.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(backend.calls, 1);
    WD_CHECK_EQ(backend.last_allocated, std::uint64_t(0x2000));
    WD_CHECK(!kernel.memory_backend_failed());

    // A failing host mirror turns the successful model result into
    // STATUS_NO_MEMORY in the trapped frame and latches the diagnostic.
    backend.fail = true;
    std::uint64_t base2 = 0x20000000;
    std::uint64_t size2 = 0x1000;
    Invocation failed = invoke(kernel, kSsnAllocate,
                               {kCurrentProcessHandle, addr_of(&base2), 0, addr_of(&size2),
                                kMemCommit | kMemReserve, kPageReadWrite, 0, 0});
    WD_CHECK_EQ(failed.outcome.result, std::uint64_t(kStatusNoMemory));
    WD_CHECK_EQ(failed.frame.x[0], std::uint64_t(kStatusNoMemory));
    WD_CHECK_EQ(failed.outcome.result, failed.frame.x[0]);
    WD_CHECK(kernel.memory_backend_failed());
    WD_CHECK_EQ(kernel.memory_backend_error(), std::string("injected page-table failure"));
}

WD_TEST(nt_kernel_serves_allocate_query_protect_decommit_release_roundtrip) {
    NtKernel kernel;
    const BindReport bound = bind_all(kernel);
    WD_CHECK_EQ(bound.bound, std::size_t(6));
    WD_CHECK_EQ(bound.issues.size(), std::size_t(0));

    // NtAllocateVirtualMemory(CurrentProcess, &base, 0, &size, COMMIT|RESERVE, RW, 0, 0)
    std::uint64_t base = 0x10000000;
    std::uint64_t size = 0x2000;
    TrapFrame frame;
    frame.x[0] = kCurrentProcessHandle;
    frame.x[1] = addr_of(&base);
    frame.x[3] = addr_of(&size);
    frame.x[4] = kMemCommit | kMemReserve;
    frame.x[5] = kPageReadWrite;
    frame.x[7] = 0x7777;
    frame.x[30] = 0xAB000000u;
    frame.pc = 0x1000;
    const TrapOutcome allocated = kernel.dispatch(frame, encode_svc(kSsnAllocate));
    WD_CHECK(allocated.is_svc);
    WD_CHECK(allocated.dispatched);
    WD_CHECK_EQ(allocated.service, kSsnAllocate);
    WD_CHECK_EQ(allocated.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(allocated.entry->name, std::string("NtAllocateVirtualMemory"));
    WD_CHECK_EQ(frame.x[0], std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(frame.x[7], std::uint64_t(0x7777));
    WD_CHECK_EQ(frame.x[30], std::uint64_t(0xAB000000u));
    WD_CHECK_EQ(frame.pc, std::uint64_t(0x1004));
    WD_CHECK_EQ(base, std::uint64_t(0x10000000));
    WD_CHECK_EQ(size, std::uint64_t(0x2000));
    WD_CHECK_EQ(kernel.address_space().region_count(), std::size_t(1));

    // NtQueryVirtualMemory -> MEMORY_BASIC_INFORMATION (48 bytes).
    std::byte mbi[48] = {};
    std::uint64_t return_length = 0;
    auto query_vm = [&](std::uint64_t address, std::uint32_t info_class, std::byte* buffer,
                        std::uint64_t length, std::uint64_t return_length_pointer) {
        const Invocation call = invoke(
            kernel, kSsnQueryVm,
            {kCurrentProcessHandle, address, info_class, addr_of(buffer), length,
             return_length_pointer, 0, 0},
            0x2000);
        return call;
    };

    return_length = 0;
    Invocation q = query_vm(0x10001000, 0, mbi, 48, addr_of(&return_length));
    WD_CHECK(q.outcome.dispatched);
    WD_CHECK_EQ(q.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(q.frame.pc, std::uint64_t(0x2004));
    WD_CHECK_EQ(return_length, std::uint64_t(48));
    WD_CHECK_EQ(get_u64(mbi, 0), std::uint64_t(0x10000000));   // BaseAddress
    WD_CHECK_EQ(get_u64(mbi, 8), std::uint64_t(0x10000000));   // AllocationBase
    WD_CHECK_EQ(get_u32(mbi, 16), kPageReadWrite);              // AllocationProtect
    WD_CHECK_EQ(get_u32(mbi, 20), std::uint32_t(0));            // padding
    WD_CHECK_EQ(get_u64(mbi, 24), std::uint64_t(0x2000));       // RegionSize
    WD_CHECK_EQ(get_u32(mbi, 32), kMemCommit);                  // State
    WD_CHECK_EQ(get_u32(mbi, 36), kPageReadWrite);              // Protect
    WD_CHECK_EQ(get_u32(mbi, 40), kMemPrivate);                 // Type
    WD_CHECK_EQ(get_u32(mbi, 44), std::uint32_t(0));            // padding

    // Free address query: State = MEM_FREE, remaining fields zero.
    std::byte free_mbi[48] = {};
    q = query_vm(0x20000000, 0, free_mbi, 48, 0);
    WD_CHECK_EQ(q.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(get_u64(free_mbi, 0), std::uint64_t(0x20000000));
    WD_CHECK_EQ(get_u64(free_mbi, 8), std::uint64_t(0));
    WD_CHECK_EQ(get_u32(free_mbi, 16), std::uint32_t(0));
    WD_CHECK_EQ(get_u64(free_mbi, 24),
                kDefaultMaximumUserAddress - std::uint64_t(0x20000000));
    WD_CHECK_EQ(get_u32(free_mbi, 32), kMemFree);
    WD_CHECK_EQ(get_u32(free_mbi, 36), std::uint32_t(0));
    WD_CHECK_EQ(get_u32(free_mbi, 40), std::uint32_t(0));

    // NtProtectVirtualMemory(CurrentProcess, &base, &size, RO, &old).
    std::uint64_t pbase = 0x10000000;
    std::uint64_t psize = 0x1000;
    std::uint32_t old_protection = 0xDEADu;
    Invocation prot = invoke(kernel, kSsnProtect,
                             {kCurrentProcessHandle, addr_of(&pbase), addr_of(&psize),
                              kPageReadOnly, addr_of(&old_protection), 0, 0, 0},
                             0x3000);
    WD_CHECK(prot.outcome.dispatched);
    WD_CHECK_EQ(prot.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(prot.frame.pc, std::uint64_t(0x3004));
    WD_CHECK_EQ(old_protection, kPageReadWrite);
    WD_CHECK_EQ(pbase, std::uint64_t(0x10000000));
    WD_CHECK_EQ(psize, std::uint64_t(0x1000));
    MemoryInfo info;
    WD_CHECK_EQ(kernel.address_space().query(0x10000000, info), kStatusSuccess);
    WD_CHECK_EQ(info.protection, kPageReadOnly);
    WD_CHECK_EQ(info.allocation_protection, kPageReadWrite);
    WD_CHECK_EQ(info.region_size, std::uint64_t(0x1000));

    // NtFreeVirtualMemory(MEM_DECOMMIT) on the second page.
    std::uint64_t fbase = 0x10001000;
    std::uint64_t fsize = 0x1000;
    Invocation dec = invoke(kernel, kSsnFree,
                            {kCurrentProcessHandle, addr_of(&fbase), addr_of(&fsize),
                             kMemDecommit, 0, 0, 0, 0},
                            0x4000);
    WD_CHECK_EQ(dec.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(dec.frame.pc, std::uint64_t(0x4004));
    WD_CHECK_EQ(fbase, std::uint64_t(0x10001000));
    WD_CHECK_EQ(fsize, std::uint64_t(0x1000));
    WD_CHECK_EQ(kernel.address_space().query(0x10001000, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Reserve);
    WD_CHECK_EQ(info.protection, kPageNoAccess);

    // NtFreeVirtualMemory(MEM_RELEASE) on the allocation base.
    std::uint64_t rbase = 0x10000000;
    std::uint64_t rsize = 0;
    Invocation rel = invoke(kernel, kSsnFree,
                            {kCurrentProcessHandle, addr_of(&rbase), addr_of(&rsize),
                             kMemRelease, 0, 0, 0, 0},
                            0x5000);
    WD_CHECK_EQ(rel.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(rel.frame.pc, std::uint64_t(0x5004));
    WD_CHECK_EQ(rbase, std::uint64_t(0x10000000));
    WD_CHECK_EQ(rsize, std::uint64_t(0));
    WD_CHECK_EQ(kernel.address_space().region_count(), std::size_t(0));
    WD_CHECK_EQ(kernel.address_space().query(0x10000000, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Free);
}

WD_TEST(nt_kernel_terminate_process_checks_handle_and_records_exit_status) {
    NtKernel kernel;
    WD_CHECK_EQ(bind_kernel(kernel, {{"NtTerminateProcess", kSsnTerminate}}).bound,
                std::size_t(1));

    Invocation bad = invoke(kernel, kSsnTerminate, {0x1234, 9, 0, 0, 0, 0, 0, 0}, 0x1000);
    WD_CHECK(bad.outcome.dispatched);
    WD_CHECK_EQ(bad.outcome.result, std::uint64_t(kStatusInvalidHandle));
    WD_CHECK_EQ(bad.frame.pc, std::uint64_t(0x1004));
    WD_CHECK(!kernel.termination_requested());
    WD_CHECK_EQ(kernel.exit_status(), std::uint32_t(0));

    // NULL handle also means the current process.
    Invocation null_handle = invoke(kernel, kSsnTerminate, {0, 7, 0, 0, 0, 0, 0, 0});
    WD_CHECK_EQ(null_handle.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK(kernel.termination_requested());
    WD_CHECK_EQ(kernel.exit_status(), std::uint32_t(7));

    // Exit status is truncated to the low 32 bits.
    NtKernel second;
    WD_CHECK_EQ(bind_kernel(second, {{"NtTerminateProcess", kSsnTerminate}}).bound,
                std::size_t(1));
    Invocation current = invoke(
        second, kSsnTerminate,
        {kCurrentProcessHandle, 0xFFFF'FFFF'12345678ull, 0, 0, 0, 0, 0, 0}, 0x2000);
    WD_CHECK_EQ(current.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(current.frame.pc, std::uint64_t(0x2004));
    WD_CHECK(second.termination_requested());
    WD_CHECK_EQ(second.exit_status(), std::uint32_t(0x12345678u));

    // A non-SVC instruction never terminates the process.
    NtKernel third;
    TrapFrame frame;
    frame.x[0] = kCurrentProcessHandle;
    frame.pc = 0x3000;
    const TrapOutcome not_svc = third.dispatch(frame, 0xD503201Fu);
    WD_CHECK(!not_svc.is_svc);
    WD_CHECK(!third.termination_requested());
    WD_CHECK_EQ(frame.pc, std::uint64_t(0x3000));
}

WD_TEST(nt_kernel_allocation_and_protection_report_errors_without_side_effects) {
    NtKernel kernel;
    WD_CHECK_EQ(bind_kernel(kernel,
                            {{"NtAllocateVirtualMemory", kSsnAllocate},
                             {"NtFreeVirtualMemory", kSsnFree},
                             {"NtProtectVirtualMemory", kSsnProtect}})
                    .bound,
                std::size_t(3));

    std::uint64_t base = 0x10000000;
    std::uint64_t size = 0x2000;

    // Bad process handle.
    Invocation r = invoke(kernel, kSsnAllocate,
                          {0x1234, addr_of(&base), 0, addr_of(&size),
                           kMemCommit | kMemReserve, kPageReadWrite, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusInvalidHandle));
    WD_CHECK_EQ(base, std::uint64_t(0x10000000));
    WD_CHECK_EQ(size, std::uint64_t(0x2000));

    // NULL BaseAddress / RegionSize pointers.
    r = invoke(kernel, kSsnAllocate,
               {kCurrentProcessHandle, 0, 0, addr_of(&size), kMemCommit | kMemReserve,
                kPageReadWrite, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusAccessViolation));
    r = invoke(kernel, kSsnAllocate,
               {kCurrentProcessHandle, addr_of(&base), 0, 0, kMemCommit | kMemReserve,
                kPageReadWrite, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusAccessViolation));
    WD_CHECK_EQ(kernel.address_space().region_count(), std::size_t(0));

    // Zero size, missing allocation type, invalid protection.
    std::uint64_t zero = 0;
    r = invoke(kernel, kSsnAllocate,
               {kCurrentProcessHandle, addr_of(&base), 0, addr_of(&zero),
                kMemCommit | kMemReserve, kPageReadWrite, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusInvalidParameter));
    r = invoke(kernel, kSsnAllocate,
               {kCurrentProcessHandle, addr_of(&base), 0, addr_of(&size), 0, kPageReadWrite, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusInvalidParameter));
    r = invoke(kernel, kSsnAllocate,
               {kCurrentProcessHandle, addr_of(&base), 0, addr_of(&size),
                kMemCommit | kMemReserve, 0x1234, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusInvalidPageProtection));
    WD_CHECK_EQ(kernel.address_space().region_count(), std::size_t(0));

    // Reserve 2 pages (hint rounded down to 64 KB), then commit the second page.
    base = 0x10008000;
    size = 0x1234;
    r = invoke(kernel, kSsnAllocate,
               {kCurrentProcessHandle, addr_of(&base), 0, addr_of(&size), kMemReserve,
                kPageExecuteReadWrite, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(base, std::uint64_t(0x10000000));
    WD_CHECK_EQ(size, std::uint64_t(0x2000));
    WD_CHECK_EQ(kernel.address_space().region_count(), std::size_t(1));

    std::uint64_t cbase = 0x10001000;
    std::uint64_t csize = 0x1000;
    r = invoke(kernel, kSsnAllocate,
               {kCurrentProcessHandle, addr_of(&cbase), 0, addr_of(&csize), kMemCommit,
                kPageExecuteRead, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(cbase, std::uint64_t(0x10001000));
    WD_CHECK_EQ(csize, std::uint64_t(0x1000));
    WD_CHECK_EQ(kernel.address_space().region_count(), std::size_t(2));
    MemoryInfo info;
    WD_CHECK_EQ(kernel.address_space().query(0x10001000, info), kStatusSuccess);
    WD_CHECK(info.state == RegionState::Commit);
    WD_CHECK_EQ(info.protection, kPageExecuteRead);
    WD_CHECK_EQ(info.allocation_protection, kPageExecuteRead);

    // Already committed and free-space commits fail and leave state alone.
    r = invoke(kernel, kSsnAllocate,
               {kCurrentProcessHandle, addr_of(&cbase), 0, addr_of(&csize), kMemCommit,
                kPageReadWrite, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusAlreadyCommitted));
    cbase = 0x20000000;
    r = invoke(kernel, kSsnAllocate,
               {kCurrentProcessHandle, addr_of(&cbase), 0, addr_of(&csize), kMemCommit,
                kPageReadWrite, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusConflictingAddresses));
    WD_CHECK_EQ(kernel.address_space().region_count(), std::size_t(2));

    // Free / protect error paths.
    std::uint64_t fbase = 0x30000000;
    std::uint64_t fsize = 0x1000;
    r = invoke(kernel, kSsnFree,
               {kCurrentProcessHandle, addr_of(&fbase), addr_of(&fsize), kMemDecommit, 0, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusMemoryNotAllocated));
    fbase = 0x10000000;
    fsize = 0x1000;
    r = invoke(kernel, kSsnFree,
               {kCurrentProcessHandle, addr_of(&fbase), addr_of(&fsize), 0x1234, 0, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusInvalidParameter));
    fbase = 0x10001000;
    fsize = 0;
    r = invoke(kernel, kSsnFree,
               {kCurrentProcessHandle, addr_of(&fbase), addr_of(&fsize), kMemRelease, 0, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusFreeVmNotAtBase));
    r = invoke(kernel, kSsnFree, {kCurrentProcessHandle, 0, addr_of(&fsize), kMemRelease, 0, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusAccessViolation));

    std::uint64_t pbase = 0x10000000;  // reserved only
    std::uint64_t psize = 0x1000;
    std::uint32_t old = 0xDEADu;
    r = invoke(kernel, kSsnProtect,
               {kCurrentProcessHandle, addr_of(&pbase), addr_of(&psize), kPageReadWrite,
                addr_of(&old), 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusNotCommitted));
    WD_CHECK_EQ(old, std::uint32_t(0xDEADu));

    pbase = 0x10001000;
    psize = 0x1000;
    r = invoke(kernel, kSsnProtect,
               {kCurrentProcessHandle, addr_of(&pbase), addr_of(&psize), 0x1234,
                addr_of(&old), 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusInvalidPageProtection));
    WD_CHECK_EQ(old, std::uint32_t(0xDEADu));
    WD_CHECK_EQ(kernel.address_space().region_count(), std::size_t(2));

    // Release the whole allocation.
    fbase = 0x10000000;
    fsize = 0;
    r = invoke(kernel, kSsnFree,
               {kCurrentProcessHandle, addr_of(&fbase), addr_of(&fsize), kMemRelease, 0, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(kernel.address_space().region_count(), std::size_t(0));
}

WD_TEST(nt_kernel_query_virtual_memory_validates_class_length_buffer_and_address) {
    NtKernel kernel;
    WD_CHECK_EQ(bind_kernel(kernel, {{"NtQueryVirtualMemory", kSsnQueryVm}}).bound,
                std::size_t(1));
    std::uint64_t base = 0x10000000;
    std::uint64_t size = 0x2000;
    WD_CHECK_EQ(kernel.address_space().allocate(&base, &size, kMemCommit | kMemReserve,
                                                kPageReadWrite),
                kStatusSuccess);
    std::uint64_t rbase = 0x30000000;
    std::uint64_t rsize = 0x3000;
    WD_CHECK_EQ(kernel.address_space().allocate(&rbase, &rsize, kMemReserve, 0), kStatusSuccess);

    std::byte buffer[48] = {};
    std::uint64_t return_length = 0;
    const std::array<std::uint64_t, 8> no_args = {};

    Invocation r = invoke(kernel, kSsnQueryVm,
                          {kCurrentProcessHandle, 0x10000000, 1, addr_of(buffer), 48,
                           addr_of(&return_length), 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusInvalidInfoClass));
    WD_CHECK_EQ(return_length, std::uint64_t(0));

    r = invoke(kernel, kSsnQueryVm,
               {kCurrentProcessHandle, 0x10000000, 0, addr_of(buffer), 47,
                addr_of(&return_length), 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusInfoLengthMismatch));

    r = invoke(kernel, kSsnQueryVm,
               {kCurrentProcessHandle, 0x10000000, 0, 0, 48, addr_of(&return_length), 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusAccessViolation));

    r = invoke(kernel, kSsnQueryVm,
               {kCurrentProcessHandle, kDefaultMaximumUserAddress, 0, addr_of(buffer), 48,
                addr_of(&return_length), 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusInvalidAddress));

    // Reservation query: state MEM_RESERVE, PAGE_NOACCESS, AllocationProtect 0.
    r = invoke(kernel, kSsnQueryVm,
               {kCurrentProcessHandle, 0x30001000, 0, addr_of(buffer), 48,
                addr_of(&return_length), 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(return_length, std::uint64_t(48));
    WD_CHECK_EQ(get_u64(buffer, 0), std::uint64_t(0x30000000));
    WD_CHECK_EQ(get_u64(buffer, 8), std::uint64_t(0x30000000));
    WD_CHECK_EQ(get_u32(buffer, 16), std::uint32_t(0));
    WD_CHECK_EQ(get_u64(buffer, 24), std::uint64_t(0x3000));
    WD_CHECK_EQ(get_u32(buffer, 32), kMemReserve);
    WD_CHECK_EQ(get_u32(buffer, 36), kPageNoAccess);
    WD_CHECK_EQ(get_u32(buffer, 40), kMemPrivate);

    // Bad process handle.
    r = invoke(kernel, kSsnQueryVm,
               {0x1234, 0x30001000, 0, addr_of(buffer), 48, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusInvalidHandle));

    // Optional ReturnLength: NULL is accepted, and a 1-page free gap is reported.
    std::byte gap[48] = {};
    std::uint64_t gap_address = 0x10002000;  // second page of the allocation? committed. Use free.
    gap_address = 0x20000000;
    r = invoke(kernel, kSsnQueryVm,
               {kCurrentProcessHandle, gap_address, 0, addr_of(gap), 48, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(get_u64(gap, 0), gap_address);
    WD_CHECK_EQ(get_u32(gap, 32), kMemFree);
    WD_CHECK_EQ(get_u32(gap, 36), std::uint32_t(0));
    (void)no_args;
}

WD_TEST(nt_kernel_query_virtual_memory_reports_region_information) {
    NtKernel kernel;
    WD_CHECK_EQ(bind_kernel(kernel, {{"NtQueryVirtualMemory", kSsnQueryVm}}).bound,
                std::size_t(1));
    std::uint64_t base = 0x10000000;
    std::uint64_t size = 0x2000;
    WD_CHECK_EQ(kernel.address_space().allocate(&base, &size, kMemCommit | kMemReserve,
                                                kPageReadWrite),
                kStatusSuccess);
    std::uint64_t image_base = 0x20000000;
    std::uint64_t image_size = 0x4000;
    WD_CHECK_EQ(kernel.address_space().map(&image_base, &image_size, kPageExecuteWriteCopy,
                                           kMemImage),
                kStatusSuccess);

    std::byte buffer[48] = {};
    std::uint64_t return_length = 0;
    Invocation r = invoke(kernel, kSsnQueryVm,
                          {kCurrentProcessHandle, 0x10001000, 3, addr_of(buffer), 48,
                           addr_of(&return_length), 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(return_length, std::uint64_t(48));
    WD_CHECK_EQ(get_u64(buffer, 0), std::uint64_t(0x10000000));   // AllocationBase
    WD_CHECK_EQ(get_u32(buffer, 8), kPageReadWrite);               // AllocationProtect
    WD_CHECK_EQ(get_u32(buffer, 12), kMemPrivate);                 // RegionType
    WD_CHECK_EQ(get_u64(buffer, 16), std::uint64_t(0x2000));      // RegionSize
    WD_CHECK_EQ(get_u64(buffer, 24), std::uint64_t(0x2000));      // CommitSize
    WD_CHECK_EQ(get_u64(buffer, 32), std::uint64_t(0));           // PartitionId
    WD_CHECK_EQ(get_u64(buffer, 40), std::uint64_t(0xFFFFFFFFu)); // NodePreference

    // A mapped image is reported as the image allocation type (0x01000000),
    // which is what RtlpResMappingSize-family code expects at offset 12.
    r = invoke(kernel, kSsnQueryVm,
               {kCurrentProcessHandle, 0x20002000, 3, addr_of(buffer), 48,
                addr_of(&return_length), 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(get_u64(buffer, 0), std::uint64_t(0x20000000));
    WD_CHECK_EQ(get_u32(buffer, 8), kPageExecuteWriteCopy);
    WD_CHECK_EQ(get_u32(buffer, 12), kMemImage);
    WD_CHECK_EQ(get_u64(buffer, 16), std::uint64_t(0x4000));

    r = invoke(kernel, kSsnQueryVm,
               {kCurrentProcessHandle, 0x10000000, 3, addr_of(buffer), 47,
                addr_of(&return_length), 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusInfoLengthMismatch));
    r = invoke(kernel, kSsnQueryVm,
               {kCurrentProcessHandle, 0x10000000, 3, 0, 48,
                addr_of(&return_length), 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusAccessViolation));
    r = invoke(kernel, kSsnQueryVm,
               {kCurrentProcessHandle, kDefaultMaximumUserAddress, 3, addr_of(buffer), 48,
                addr_of(&return_length), 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusInvalidAddress));
}

WD_TEST(nt_kernel_query_system_information_serves_basic_class_with_custom_config) {
    NtKernelOptions options;
    options.address_space.page_size = 0x4000;
    options.address_space.allocation_granularity = 0x10000;
    options.address_space.minimum_address = 0x40000;
    options.address_space.limit_address = 0x100000000ull;
    TraceCapture capture;
    options.trace_sink = capture_sink;
    options.trace_user_data = &capture;
    NtKernel kernel(options);
    WD_CHECK_EQ(bind_kernel(kernel,
                            {{"NtQuerySystemInformation", kSsnQuerySi},
                             {"NtAllocateVirtualMemory", kSsnAllocate}})
                    .bound,
                std::size_t(2));

    std::byte sbi[64] = {};
    std::uint64_t return_length = 0;
    Invocation r = invoke(kernel, kSsnQuerySi,
                          {0, addr_of(sbi), 64, addr_of(&return_length), 0, 0, 0, 0}, 0x6000);
    WD_CHECK(r.outcome.dispatched);
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(r.frame.pc, std::uint64_t(0x6004));
    WD_CHECK_EQ(return_length, std::uint64_t(64));
    WD_CHECK_EQ(get_u32(sbi, 0), std::uint32_t(0));        // Reserved
    WD_CHECK_EQ(get_u32(sbi, 4), std::uint32_t(156250));   // TimerResolution
    WD_CHECK_EQ(get_u32(sbi, 8), std::uint32_t(0x4000));   // PageSize from config
    WD_CHECK_EQ(get_u32(sbi, 12), std::uint32_t(0));       // NumberOfPhysicalPages
    WD_CHECK_EQ(get_u32(sbi, 16), std::uint32_t(0));       // LowestPhysicalPageNumber
    WD_CHECK_EQ(get_u32(sbi, 20), std::uint32_t(0));       // HighestPhysicalPageNumber
    WD_CHECK_EQ(get_u32(sbi, 24), std::uint32_t(0x10000)); // AllocationGranularity
    WD_CHECK_EQ(get_u64(sbi, 32), std::uint64_t(0x40000));
    WD_CHECK_EQ(get_u64(sbi, 40), std::uint64_t(0x100000000ull));
    WD_CHECK_EQ(get_u64(sbi, 48), std::uint64_t(1));
    WD_CHECK_EQ(static_cast<unsigned>(sbi[56]), 1u);        // NumberOfProcessors
    for (std::size_t i = 57; i < 64; ++i) {
        WD_CHECK_EQ(static_cast<unsigned>(sbi[i]), 0u);
    }

    // ReturnLength may be NULL.
    r = invoke(kernel, kSsnQuerySi, {0, addr_of(sbi), 64, 0, 0, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusSuccess));

    // Length and buffer validation.
    r = invoke(kernel, kSsnQuerySi, {0, addr_of(sbi), 63, 0, 0, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusInfoLengthMismatch));
    r = invoke(kernel, kSsnQuerySi, {0, 0, 64, 0, 0, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusAccessViolation));
    WD_CHECK_EQ(capture.count, std::size_t(0));

    // Unsupported class: bound handler answers NOT_IMPLEMENTED and is traced.
    r = invoke(kernel, kSsnQuerySi, {1, 0, 0, 0, 0, 0, 0, 0}, 0x7000);
    WD_CHECK(r.outcome.dispatched);
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(capture.count, std::size_t(1));
    WD_CHECK(capture.bound);
    WD_CHECK(!capture.implemented);
    WD_CHECK_EQ(capture.name, std::string("NtQuerySystemInformation"));
    WD_CHECK_EQ(capture.module, std::string("ntdll.dll"));
    WD_CHECK_EQ(capture.service, kSsnQuerySi);
    WD_CHECK_EQ(capture.pc, std::uint64_t(0x7000));
    WD_CHECK_EQ(capture.result, std::uint64_t(kStatusNotImplemented));

    // Allocation follows the configured 16 KB page size.
    std::uint64_t base = 0;
    std::uint64_t size = 0x5000;
    r = invoke(kernel, kSsnAllocate,
               {kCurrentProcessHandle, addr_of(&base), 0, addr_of(&size),
                kMemCommit | kMemReserve, kPageReadWrite, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(base, std::uint64_t(0x40000));
    WD_CHECK_EQ(size, std::uint64_t(0x8000));
}

WD_TEST(nt_kernel_traces_unbound_services_and_keeps_working_then) {
    TraceCapture capture;
    NtKernelOptions options;
    options.trace_sink = capture_sink;
    options.trace_user_data = &capture;
    NtKernel kernel(options);
    WD_CHECK_EQ(bind_kernel(kernel, {{"NtTerminateProcess", kSsnTerminate}}).bound,
                std::size_t(1));

    TrapFrame frame;
    for (int i = 0; i < 8; ++i) {
        frame.x[i] = 0x22220000u + static_cast<std::uint64_t>(i);
    }
    frame.pc = 0x8000;
    const TrapOutcome missing = kernel.dispatch(frame, encode_svc(0x77));
    WD_CHECK(missing.is_svc);
    WD_CHECK(!missing.dispatched);
    WD_CHECK(missing.entry == nullptr);
    WD_CHECK_EQ(missing.result, std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(frame.x[0], std::uint64_t(kStatusNotImplemented));
    WD_CHECK_EQ(frame.pc, std::uint64_t(0x8004));
    WD_CHECK(!kernel.termination_requested());

    WD_CHECK_EQ(capture.count, std::size_t(1));
    WD_CHECK(!capture.bound);
    WD_CHECK(!capture.implemented);
    WD_CHECK_EQ(capture.service, std::uint16_t(0x77));
    WD_CHECK_EQ(capture.pc, std::uint64_t(0x8000));
    WD_CHECK_EQ(capture.module, std::string());
    WD_CHECK_EQ(capture.name, std::string());
    for (int i = 0; i < 8; ++i) {
        WD_CHECK_EQ(capture.arguments[i], 0x22220000u + static_cast<std::uint64_t>(i));
    }

    // The next bound call still succeeds and is not traced.
    frame.x[0] = kCurrentProcessHandle;
    frame.x[1] = 3;
    frame.pc = 0x9000;
    const TrapOutcome ok = kernel.dispatch(frame, encode_svc(kSsnTerminate));
    WD_CHECK(ok.dispatched);
    WD_CHECK_EQ(ok.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(frame.pc, std::uint64_t(0x9004));
    WD_CHECK_EQ(frame.x[0], std::uint64_t(kStatusSuccess));
    WD_CHECK(kernel.termination_requested());
    WD_CHECK_EQ(kernel.exit_status(), std::uint32_t(3));
    WD_CHECK_EQ(capture.count, std::size_t(1));
}

WD_TEST(nt_kernel_routes_nt_close_across_service_families) {
    constexpr std::uint16_t kSsnCreateEvent = 0x30;
    constexpr std::uint16_t kSsnCreateSection = 0x31;
    constexpr std::uint16_t kSsnCreateFile = 0x32;
    constexpr std::uint16_t kSsnReadFile = 0x33;
    constexpr std::uint16_t kSsnClose = 0x34;

    NtKernel kernel;
    auto backend = std::make_unique<MemoryFileBackend>('C');
    MemoryFileBackend& memory = *backend;
    WD_CHECK_EQ(memory.add_file("hello.txt", "hello"), kStatusSuccess);
    kernel.file_services().add_backend(std::move(backend));
    const BindReport bound = bind_kernel(kernel,
                                         {{"NtCreateEvent", kSsnCreateEvent},
                                          {"NtCreateSection", kSsnCreateSection},
                                          {"NtCreateFile", kSsnCreateFile},
                                          {"NtReadFile", kSsnReadFile},
                                          {"NtClose", kSsnClose}});
    WD_CHECK_EQ(bound.bound, std::size_t(5));
    WD_CHECK_EQ(bound.issues.size(), std::size_t(0));

    // --- synchronization handle: create/open, then close through kernel NtClose.
    std::uint64_t event_handle = 0;
    Invocation r = invoke(kernel, kSsnCreateEvent, {addr_of(&event_handle), 0, 0, 0, 1, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK(kernel.sync_services().objects().is_open(
        static_cast<ObjectManager::Handle>(event_handle)));
    r = invoke(kernel, kSsnClose, {event_handle, 0, 0, 0, 0, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK(!kernel.sync_services().objects().is_open(
        static_cast<ObjectManager::Handle>(event_handle)));
    r = invoke(kernel, kSsnClose, {event_handle, 0, 0, 0, 0, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusInvalidHandle));

    // --- pagefile section handle: created and closed through kernel dispatch.
    std::uint64_t section_handle = 0;
    std::uint64_t max_size = 0x4000;
    r = invoke(kernel, kSsnCreateSection,
               {addr_of(&section_handle), windroid::section_abi::kSectionAllAccess, 0,
                addr_of(&max_size), windroid::section_abi::kPageReadWrite, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK(section_handle >= 0x10000000ull && section_handle < 0x40000000ull);
    SectionInfo section_info;
    WD_CHECK_EQ(kernel.section_services().manager().query_section(section_handle, section_info),
                kStatusSuccess);
    r = invoke(kernel, kSsnClose, {section_handle, 0, 0, 0, 0, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(kernel.section_services().manager().query_section(section_handle, section_info),
                kStatusInvalidHandle);
    r = invoke(kernel, kSsnClose, {section_handle, 0, 0, 0, 0, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusInvalidHandle));

    // --- file handle: create with stack-passed CreateOptions/Ea arguments,
    // read through the kernel, then close through kernel NtClose.
    struct alignas(8) GuestUnicodeString {
        std::uint16_t length;
        std::uint16_t maximum_length;
        std::uint32_t pad;
        std::uint64_t buffer;
    };
    struct alignas(8) GuestObjectAttributes {
        std::uint32_t length;
        std::uint32_t pad0;
        std::uint64_t root_directory;
        std::uint64_t object_name;
        std::uint32_t attributes;
        std::uint32_t pad1;
        std::uint64_t security_descriptor;
        std::uint64_t security_quality_of_service;
    };
    struct alignas(8) GuestIosb {
        std::uint32_t status;
        std::uint32_t pad;
        std::uint64_t information;
    };
    const std::u16string units = u"\\??\\C:\\hello.txt";
    GuestUnicodeString name{};
    name.length = static_cast<std::uint16_t>(units.size() * 2);
    name.maximum_length = name.length;
    name.buffer = reinterpret_cast<std::uint64_t>(units.data());
    GuestObjectAttributes oa{};
    oa.length = sizeof(oa);
    oa.object_name = addr_of(&name);
    GuestIosb iosb{};
    std::uint64_t file_handle = 0;
    // Synchronous (non-alert) IO so a NULL ByteOffset reads from the handle position.
    std::uint64_t ext_args[3] = {kFileNonDirectoryFile | kFileSynchronousIoNonAlert, 0, 0};
    auto invoke_with_sp = [&kernel](std::uint16_t service,
                                    const std::array<std::uint64_t, 8>& args,
                                    std::uint64_t sp) {
        Invocation invocation;
        for (int i = 0; i < 8; ++i) {
            invocation.frame.x[i] = args[i];
        }
        invocation.frame.x[30] = 0xAB000000u;
        invocation.frame.pc = 0x400000;
        invocation.frame.sp = sp;
        invocation.outcome = kernel.dispatch(invocation.frame, encode_svc(service));
        return invocation;
    };
    r = invoke_with_sp(kSsnCreateFile,
                       {addr_of(&file_handle), kFileGenericRead, addr_of(&oa), addr_of(&iosb), 0,
                        0x80, kFileShareAll, kFileOpenIf},
                       addr_of(&ext_args[0]));
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(iosb.status, std::uint32_t(kStatusSuccess));
    WD_CHECK_EQ(iosb.information, std::uint64_t(1));  // FILE_OPENED
    WD_CHECK(file_handle >= kFileHandleBase);
    WD_CHECK(kernel.file_services().handle_is_open(file_handle));

    std::byte buffer[5] = {};
    iosb = GuestIosb{};
    r = invoke(kernel, kSsnReadFile,
               {file_handle, 0, 0, 0, addr_of(&iosb), addr_of(buffer), 5, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK_EQ(iosb.information, std::uint64_t(5));
    WD_CHECK(std::string(reinterpret_cast<const char*>(buffer), 5) == "hello");

    r = invoke(kernel, kSsnClose, {file_handle, 0, 0, 0, 0, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusSuccess));
    WD_CHECK(!kernel.file_services().handle_is_open(file_handle));
    r = invoke(kernel, kSsnClose, {file_handle, 0, 0, 0, 0, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusInvalidHandle));

    // Raw never-issued handles in any family's range are rejected.
    r = invoke(kernel, kSsnClose, {0xDEADBEEFull, 0, 0, 0, 0, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusInvalidHandle));
    r = invoke(kernel, kSsnClose, {0, 0, 0, 0, 0, 0, 0, 0});
    WD_CHECK_EQ(r.outcome.result, std::uint64_t(kStatusInvalidHandle));
}
