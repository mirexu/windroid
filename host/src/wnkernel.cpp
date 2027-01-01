// wnkernel: the WinDroid NT kernel probe for AArch64 Linux and Android arm64.
//
// This program runs the real in-process M2 NtKernel through the real guest
// syscall path on hardware:
//
//   raw ARM64 `svc #imm` (imm16 = NT service number, x8 = 18)
//     -> seccomp RET_TRAP on Linux syscall 18
//     -> SIGSYS -> ucontext -> TrapFrame -> NtKernel::dispatch
//     -> bound PE-derived handler -> x0/pc written back -> resume at svc + 4.
//
// The service numbers are not hardcoded into the kernel: they are decoded from
// a synthetic PE32+ ntdll.dll image (the same header-only fixture the host
// tests use) and bound by export name. A MemoryFileBackend('C') with
// C:\hello.txt = "hello" backs the file service exercises.
//
// Everything runs in one unprivileged process; no root, no ptrace, no kernel
// module. `--app-domain` is accepted for symmetry with wnprobe (the inherited
// app-domain filter only helps: it already traps Linux syscall 18).
#include <array>
#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <ucontext.h>
#include <sys/prctl.h>
#include <unistd.h>

#include "pe_fixture.hpp"
#include "seccomp_filter.hpp"
#include "ucontext_bridge.hpp"
#include "windroid/address_space.hpp"
#include "windroid/arm64.hpp"
#include "windroid/file_system.hpp"
#include "windroid/nt_kernel.hpp"
#include "windroid/nt_status.hpp"
#include "windroid/object_manager.hpp"
#include "windroid/pe_image.hpp"
#include "windroid/section_manager.hpp"
#include "windroid/syscall_table.hpp"
#include "windroid/trap_frame.hpp"

namespace {

using windroid::NtKernel;
using windroid::TrapFrame;
using windroid::TrapOutcome;

extern "C" void wnkernel_sigsys_handler(int signal_number, siginfo_t* info,
                                        void* raw_context) noexcept;

constexpr std::uint32_t kLinuxTrapNr = 18;
constexpr std::uint64_t kAfterMarker = 0x5A;
constexpr std::size_t kAltStackSize = 64 * 1024;
alignas(16) std::byte g_altstack[kAltStackSize];

// Synthetic SSNs for the probe's synthetic ntdll.dll. The kernel never sees
// these values directly: they are bound from the PE export stubs by name.
#define WNKERNEL_SSN_QUERY_SYSTEM_INFORMATION 0x60
#define WNKERNEL_SSN_ALLOCATE_VIRTUAL_MEMORY 0x61
#define WNKERNEL_SSN_PROTECT_VIRTUAL_MEMORY 0x62
#define WNKERNEL_SSN_QUERY_VIRTUAL_MEMORY 0x63
#define WNKERNEL_SSN_FREE_VIRTUAL_MEMORY 0x64
#define WNKERNEL_SSN_CREATE_EVENT 0x65
#define WNKERNEL_SSN_SET_EVENT 0x66
#define WNKERNEL_SSN_WAIT_FOR_SINGLE_OBJECT 0x67
#define WNKERNEL_SSN_CREATE_SECTION 0x68
#define WNKERNEL_SSN_CREATE_FILE 0x69
#define WNKERNEL_SSN_READ_FILE 0x6A
#define WNKERNEL_SSN_CLOSE 0x6B
#define WNKERNEL_SSN_TERMINATE_PROCESS 0x6C
#define WNKERNEL_SSN_UNBOUND 0x1A2C
constexpr std::uint16_t kSsnQuerySystemInformation = WNKERNEL_SSN_QUERY_SYSTEM_INFORMATION;
constexpr std::uint16_t kSsnAllocateVirtualMemory = WNKERNEL_SSN_ALLOCATE_VIRTUAL_MEMORY;
constexpr std::uint16_t kSsnProtectVirtualMemory = WNKERNEL_SSN_PROTECT_VIRTUAL_MEMORY;
constexpr std::uint16_t kSsnQueryVirtualMemory = WNKERNEL_SSN_QUERY_VIRTUAL_MEMORY;
constexpr std::uint16_t kSsnFreeVirtualMemory = WNKERNEL_SSN_FREE_VIRTUAL_MEMORY;
constexpr std::uint16_t kSsnCreateEvent = WNKERNEL_SSN_CREATE_EVENT;
constexpr std::uint16_t kSsnSetEvent = WNKERNEL_SSN_SET_EVENT;
constexpr std::uint16_t kSsnWaitForSingleObject = WNKERNEL_SSN_WAIT_FOR_SINGLE_OBJECT;
constexpr std::uint16_t kSsnCreateSection = WNKERNEL_SSN_CREATE_SECTION;
constexpr std::uint16_t kSsnCreateFile = WNKERNEL_SSN_CREATE_FILE;
constexpr std::uint16_t kSsnReadFile = WNKERNEL_SSN_READ_FILE;
constexpr std::uint16_t kSsnClose = WNKERNEL_SSN_CLOSE;
constexpr std::uint16_t kSsnTerminateProcess = WNKERNEL_SSN_TERMINATE_PROCESS;
// Not exported by the synthetic image, so it must resolve to nothing.
constexpr std::uint16_t kUnboundSsn = WNKERNEL_SSN_UNBOUND;

// Plain-data counters written from the signal handler. Single-threaded, so a
// volatile std::uint64_t is enough (no atomics that could require libatomic).
struct HandlerState {
    NtKernel* kernel = nullptr;
    volatile std::sig_atomic_t in_handler = 0;
    volatile std::uint64_t invocations = 0;
    volatile std::uint64_t altstack_hits = 0;
    volatile std::uint64_t siginfo_rejects = 0;
    volatile std::uint64_t locate_failures = 0;
    volatile std::uint64_t bad_outcomes = 0;
    volatile std::uint64_t last_service = 0;
    volatile std::uint64_t last_result = 0;
};
HandlerState g_state;

struct TraceCapture {
    std::uint32_t count = 0;
    bool last_bound = true;
    bool last_implemented = true;
    bool last_name_empty = false;
    std::uint16_t last_service = 0;
    std::uint64_t last_result = 0;
};

void trace_sink(const windroid::SyscallTrace& trace, void* user_data) noexcept {
    TraceCapture* const capture = static_cast<TraceCapture*>(user_data);
    if (capture == nullptr) {
        return;
    }
    capture->count += 1;
    capture->last_bound = trace.bound;
    capture->last_implemented = trace.implemented;
    capture->last_name_empty = trace.name.empty();
    capture->last_service = trace.service;
    capture->last_result = trace.result;
}

struct GuestSvcResult {
    std::uint64_t x0 = 0;
    std::uint64_t after = 0;
    std::uint64_t svc_pc = 0;
};

// Inline-asm guest stub: args -> x0..x7, x8 = 18, x10 = ext (optional pointer
// to stack arguments). When ext is non-null, SP is pointed at ext for the SVC
// so the SIGSYS frame carries frame.sp = ext, which is where
// windroid::read_guest_stack_argument() expects extended arguments (index 8 at
// sp + 0). The original SP is saved in x9 and restored right after the SVC.
#define WNKERNEL_STRINGIFY_INNER(value) #value
#define WNKERNEL_STRINGIFY(value) WNKERNEL_STRINGIFY_INNER(value)

#define WNKERNEL_DEFINE_SVC(function_name, immediate_literal)                               \
    inline GuestSvcResult function_name(const std::array<std::uint64_t, 8>& args,            \
                                        const std::uint64_t* ext) noexcept {                 \
        register std::uint64_t x0 __asm__("x0") = args[0];                                   \
        register std::uint64_t x1 __asm__("x1") = args[1];                                   \
        register std::uint64_t x2 __asm__("x2") = args[2];                                   \
        register std::uint64_t x3 __asm__("x3") = args[3];                                   \
        register std::uint64_t x4 __asm__("x4") = args[4];                                   \
        register std::uint64_t x5 __asm__("x5") = args[5];                                   \
        register std::uint64_t x6 __asm__("x6") = args[6];                                   \
        register std::uint64_t x7 __asm__("x7") = args[7];                                   \
        register std::uint64_t x8 __asm__("x8") = kLinuxTrapNr;                              \
        register std::uint64_t x10 __asm__("x10") =                                          \
            reinterpret_cast<std::uint64_t>(ext);                                            \
        std::uint64_t after = 0;                                                             \
        std::uint64_t svc_pc = 0;                                                            \
        __asm__ volatile(                                                                    \
            "mov x9, sp\n\t"                                                                 \
            "cbz x10, 1f\n\t"                                                                \
            "mov sp, x10\n\t"                                                                \
            "1:\n\t"                                                                         \
            "adr %[svcpc], .\n\t"                                                            \
            "add %[svcpc], %[svcpc], #8\n\t"                                                 \
            "svc #" WNKERNEL_STRINGIFY(immediate_literal) "\n\t"                             \
            "mov sp, x9\n\t"                                                                 \
            "movz %[after], #0x5a\n\t"                                                       \
            : [ret] "+r"(x0), [after] "=&r"(after), [svcpc] "=&r"(svc_pc)                    \
            : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x6), "r"(x7), "r"(x8),        \
              "r"(x10)                                                                       \
            : "x9", "memory");                                                               \
        return GuestSvcResult{static_cast<std::uint64_t>(x0), after, svc_pc};                \
    }

WNKERNEL_DEFINE_SVC(svc_query_system_information, WNKERNEL_SSN_QUERY_SYSTEM_INFORMATION)
WNKERNEL_DEFINE_SVC(svc_allocate_virtual_memory, WNKERNEL_SSN_ALLOCATE_VIRTUAL_MEMORY)
WNKERNEL_DEFINE_SVC(svc_protect_virtual_memory, WNKERNEL_SSN_PROTECT_VIRTUAL_MEMORY)
WNKERNEL_DEFINE_SVC(svc_query_virtual_memory, WNKERNEL_SSN_QUERY_VIRTUAL_MEMORY)
WNKERNEL_DEFINE_SVC(svc_free_virtual_memory, WNKERNEL_SSN_FREE_VIRTUAL_MEMORY)
WNKERNEL_DEFINE_SVC(svc_create_event, WNKERNEL_SSN_CREATE_EVENT)
WNKERNEL_DEFINE_SVC(svc_set_event, WNKERNEL_SSN_SET_EVENT)
WNKERNEL_DEFINE_SVC(svc_wait_for_single_object, WNKERNEL_SSN_WAIT_FOR_SINGLE_OBJECT)
WNKERNEL_DEFINE_SVC(svc_create_section, WNKERNEL_SSN_CREATE_SECTION)
WNKERNEL_DEFINE_SVC(svc_create_file, WNKERNEL_SSN_CREATE_FILE)
WNKERNEL_DEFINE_SVC(svc_read_file, WNKERNEL_SSN_READ_FILE)
WNKERNEL_DEFINE_SVC(svc_close, WNKERNEL_SSN_CLOSE)
WNKERNEL_DEFINE_SVC(svc_terminate_process, WNKERNEL_SSN_TERMINATE_PROCESS)
WNKERNEL_DEFINE_SVC(svc_unbound, WNKERNEL_SSN_UNBOUND)

#undef WNKERNEL_DEFINE_SVC
#undef WNKERNEL_STRINGIFY
#undef WNKERNEL_STRINGIFY_INNER

bool install_sigsys_handler(NtKernel& kernel, int* error_out) noexcept {
    g_state.kernel = &kernel;
    stack_t stack{};
    stack.ss_sp = g_altstack;
    stack.ss_size = kAltStackSize;
    stack.ss_flags = 0;
    if (::sigaltstack(&stack, nullptr) != 0) {
        if (error_out != nullptr) {
            *error_out = errno;
        }
        return false;
    }
    struct sigaction action {};
    action.sa_sigaction = &wnkernel_sigsys_handler;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    ::sigemptyset(&action.sa_mask);
    if (::sigaction(SIGSYS, &action, nullptr) != 0) {
        if (error_out != nullptr) {
            *error_out = errno;
        }
        return false;
    }
    if (error_out != nullptr) {
        *error_out = 0;
    }
    return true;
}

}  // namespace

// The SIGSYS handler: async-signal-safe subset only (no heap, stdio or locks).
// It captures the kernel ucontext into a TrapFrame, locates the SVC word,
// calls NtKernel::dispatch and restores the resulting x0/pc.
extern "C" void wnkernel_sigsys_handler(int signal_number, siginfo_t* info, void* raw_context) noexcept {
    (void)signal_number;
    HandlerState& state = g_state;
    state.in_handler = 1;

    const std::byte* const stack_probe = reinterpret_cast<const std::byte*>(&stack_probe);
    if (stack_probe >= g_altstack && stack_probe < g_altstack + kAltStackSize) {
        state.altstack_hits = state.altstack_hits + 1;
    }
    state.invocations = state.invocations + 1;

    if (info == nullptr || raw_context == nullptr || state.kernel == nullptr) {
        state.siginfo_rejects = state.siginfo_rejects + 1;
        state.in_handler = 0;
        return;
    }
    ucontext_t* const context = static_cast<ucontext_t*>(raw_context);
    TrapFrame frame{};
    windroid::host::capture_ucontext(*context, frame);
    const std::uint64_t raw_pc = frame.pc;

    // seccomp-generated SIGSYS has si_code == SYS_SECCOMP (1) and si_syscall ==
    // the trapped Linux syscall number in x8. Anything else is not ours.
    constexpr std::uint32_t kSysSeccomp = 1;
    if (static_cast<std::uint32_t>(info->si_code) != kSysSeccomp ||
        static_cast<std::int64_t>(info->si_syscall) != static_cast<std::int64_t>(kLinuxTrapNr)) {
        state.siginfo_rejects = state.siginfo_rejects + 1;
        state.in_handler = 0;
        return;
    }

    // Normal arm64 leaves PC at svc + 4 on entry to the handler; accept the
    // SVC word at raw_pc when the kernel left PC on the instruction instead.
    std::uint64_t svc_pc = 0;
    std::uint32_t instruction = 0;
    bool located = false;
    if (raw_pc >= 4) {
        const std::uint32_t candidate =
            *reinterpret_cast<const std::uint32_t*>(static_cast<std::uintptr_t>(raw_pc - 4));
        if (windroid::arm64::is_svc(candidate)) {
            svc_pc = raw_pc - 4;
            instruction = candidate;
            located = true;
        }
    }
    if (!located) {
        const std::uint32_t candidate =
            *reinterpret_cast<const std::uint32_t*>(static_cast<std::uintptr_t>(raw_pc));
        if (windroid::arm64::is_svc(candidate)) {
            svc_pc = raw_pc;
            instruction = candidate;
            located = true;
        }
    }
    if (!located) {
        state.locate_failures = state.locate_failures + 1;
        frame.x[0] = static_cast<std::uint64_t>(windroid::kStatusNotImplemented);
        frame.pc = raw_pc + 4;
        windroid::host::restore_ucontext(frame, *context);
        state.in_handler = 0;
        return;
    }

    frame.pc = svc_pc;
    const TrapOutcome outcome = state.kernel->dispatch(frame, instruction);
    windroid::host::restore_ucontext(frame, *context);

    if (!outcome.is_svc || outcome.result != frame.x[0]) {
        state.bad_outcomes = state.bad_outcomes + 1;
    }
    state.last_service = outcome.service;
    state.last_result = frame.x[0];
    state.in_handler = 0;
}

namespace {

struct GuestSbi {
    std::uint32_t reserved;
    std::uint32_t timer_resolution;
    std::uint32_t page_size;
    std::uint32_t number_of_physical_pages;
    std::uint32_t lowest_physical_page_number;
    std::uint32_t highest_physical_page_number;
    std::uint32_t allocation_granularity;
    std::uint32_t pad0;
    std::uint64_t minimum_user_mode_address;
    std::uint64_t maximum_user_mode_address;
    std::uint64_t active_processors_affinity_mask;
    std::uint8_t number_of_processors;
    std::uint8_t pad1[7];
};
static_assert(sizeof(GuestSbi) == 64);

struct GuestMbi {
    std::uint64_t base_address;
    std::uint64_t allocation_base;
    std::uint32_t allocation_protect;
    std::uint32_t partition_id;
    std::uint64_t region_size;
    std::uint32_t state;
    std::uint32_t protect;
    std::uint32_t type;
    std::uint32_t pad;
};
static_assert(sizeof(GuestMbi) == 48);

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

template <typename T>
inline std::uint64_t addr_of(const T* pointer) noexcept {
    return static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(pointer));
}

struct Checker {
    int checks = 0;
    int failures = 0;

    void operator()(bool condition, const std::string& label) {
        checks += 1;
        if (condition) {
            std::printf("[PASS] %s\n", label.c_str());
        } else {
            failures += 1;
            std::printf("[FAIL] %s\n", label.c_str());
        }
    }
};

}  // namespace

int main(int argc, char** argv) {
    (void)argc;
    (void)argv;  // --app-domain is accepted and has no special meaning here.
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    std::printf("wnkernel: WinDroid user-mode NT kernel probe (arm64, real SIGSYS path)\n");

    const long page_long = ::sysconf(_SC_PAGESIZE);
    const std::uint32_t host_page =
        (page_long == 4096 || page_long == 16384 || page_long == 65536)
            ? static_cast<std::uint32_t>(page_long)
            : 4096u;
    std::printf("[INFO] host page size=%u, trapping Linux syscall nr=%u via seccomp SIGSYS\n",
                static_cast<unsigned>(host_page), static_cast<unsigned>(kLinuxTrapNr));

    Checker check;

    // ---- 1. Kernel, synthetic ntdll.dll binding, memory file backend --------
    TraceCapture trace;
    windroid::NtKernelOptions options{};
    options.address_space.page_size = host_page;
    options.trace_sink = &trace_sink;
    options.trace_user_data = &trace;
    NtKernel kernel(options);

    std::unique_ptr<windroid::MemoryFileBackend> backend =
        std::make_unique<windroid::MemoryFileBackend>('C');
    const std::uint32_t add_status = backend->add_file("hello.txt", "hello");
    kernel.file_services().add_backend(std::move(backend));
    if (add_status != windroid::kStatusSuccess) {
        check(false, "memory file backend accepts C:\\hello.txt");
    }

    const std::vector<windroid::test_fixture::ServiceExport> services = {
        {"NtQuerySystemInformation", kSsnQuerySystemInformation},
        {"NtAllocateVirtualMemory", kSsnAllocateVirtualMemory},
        {"NtProtectVirtualMemory", kSsnProtectVirtualMemory},
        {"NtQueryVirtualMemory", kSsnQueryVirtualMemory},
        {"NtFreeVirtualMemory", kSsnFreeVirtualMemory},
        {"NtCreateEvent", kSsnCreateEvent},
        {"NtSetEvent", kSsnSetEvent},
        {"NtWaitForSingleObject", kSsnWaitForSingleObject},
        {"NtCreateSection", kSsnCreateSection},
        {"NtCreateFile", kSsnCreateFile},
        {"NtReadFile", kSsnReadFile},
        {"NtClose", kSsnClose},
        {"NtTerminateProcess", kSsnTerminateProcess},
    };
    const std::optional<windroid::PeImage> image =
        windroid::test_fixture::make_service_image(services, "ntdll.dll");
    if (!image.has_value()) {
        check(false, "synthetic ntdll.dll PE image could not be built");
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }
    const windroid::BindReport bind_report = kernel.syscalls().bind_image(*image, "ntdll.dll");
    const windroid::SyscallEntry* const close_entry = kernel.syscalls().find("NtClose");
    const windroid::SyscallEntry* const create_file_entry =
        kernel.syscalls().find("NtCreateFile");
    const bool bind_ok = bind_report.bound == services.size() && bind_report.issues.empty() &&
                         kernel.syscalls().handler_count() == 26 &&
                         kernel.syscalls().bound_count() == services.size() &&
                         close_entry != nullptr &&
                         close_entry->number == kSsnClose &&
                         create_file_entry != nullptr &&
                         create_file_entry->number == kSsnCreateFile &&
                         kernel.syscalls().resolve(kUnboundSsn) == nullptr;
    check(bind_ok, "bind 13 NT services by name from synthetic PE export stubs (handler_count=26, unbound SSN free)");
    if (!bind_ok) {
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }

    // ---- 2. Install the SIGSYS handler, then trap x8=18 in-process ----------
    int handler_errno = 0;
    const bool handler_ok = install_sigsys_handler(kernel, &handler_errno);
    if (!handler_ok) {
        check(false, "install SIGSYS handler on 64 KiB alternate signal stack (errno=" +
                         std::to_string(handler_errno) + ")");
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }
    int filter_errno = 0;
    const bool filter_ok =
        ::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 &&
        windroid::host::install_probe_filter(kLinuxTrapNr, &filter_errno);
    if (filter_ok) {
        std::printf("[INFO] installed in-process seccomp filter: TRAP only Linux syscall nr=%u\n",
                    static_cast<unsigned>(kLinuxTrapNr));
    } else {
        std::printf("[WARN] in-process seccomp filter install failed (errno=%d); relying on inherited app-domain filter\n",
                    filter_errno);
    }

    // ---- 3. Guest syscall helper (counts calls and post-SVC resumption) ------
    std::uint64_t guest_calls = 0;
    std::uint64_t guest_resumed = 0;
    const auto guest = [&guest_calls, &guest_resumed](
                           GuestSvcResult (*function)(const std::array<std::uint64_t, 8>&,
                                                      const std::uint64_t*),
                           const std::array<std::uint64_t, 8>& arguments,
                           const std::uint64_t* ext = nullptr) {
        const GuestSvcResult result = function(arguments, ext);
        guest_calls += 1;
        if (result.after == kAfterMarker && result.svc_pc != 0) {
            guest_resumed += 1;
        }
        return result;
    };

    // ---- 4. NtQuerySystemInformation (uses host page size) -------------------
    GuestSbi sbi{};
    std::uint64_t sbi_return_length = 0;
    GuestSvcResult r = guest(svc_query_system_information,
                             {0, addr_of(&sbi), sizeof(sbi), addr_of(&sbi_return_length),
                              0, 0, 0, 0});
    check(r.x0 == windroid::kStatusSuccess && sbi_return_length == sizeof(sbi) &&
              sbi.page_size == host_page && sbi.allocation_granularity == 0x10000u &&
              sbi.minimum_user_mode_address == 0x10000ull &&
              sbi.maximum_user_mode_address == 0x800000000000ull &&
              sbi.active_processors_affinity_mask == 1 && sbi.number_of_processors == 1,
          "NtQuerySystemInformation: SYSTEM_BASIC_INFORMATION reports host page size and model limits");

    // ---- 5. Virtual memory: reserve+commit, query, protect, release ----------
    std::uint64_t region_base = 0;
    std::uint64_t region_size = 0x8500;
    const std::uint64_t expected_region_size =
        (region_size + host_page - 1) / host_page * host_page;
    r = guest(svc_allocate_virtual_memory,
              {windroid::kCurrentProcessHandle, addr_of(&region_base), 0,
               addr_of(&region_size), windroid::kMemReserve | windroid::kMemCommit,
               windroid::kPageReadWrite, 0, 0});
    check(r.x0 == windroid::kStatusSuccess && region_base >= 0x10000ull &&
              (region_base % 0x10000ull) == 0 && region_size == expected_region_size,
          "NtAllocateVirtualMemory: reserve+commit 0x8500 bytes, base granularity-aligned, size page-rounded");

    GuestMbi mbi{};
    std::uint64_t mbi_return_length = 0;
    r = guest(svc_query_virtual_memory,
              {windroid::kCurrentProcessHandle, region_base, 0, addr_of(&mbi),
               sizeof(mbi), addr_of(&mbi_return_length), 0, 0});
    const bool mbi_ok = r.x0 == windroid::kStatusSuccess &&
                        mbi_return_length == sizeof(mbi) && mbi.base_address == region_base &&
                        mbi.allocation_base == region_base &&
                        mbi.region_size == region_size &&
                        mbi.state == windroid::kMemCommit &&
                        mbi.protect == windroid::kPageReadWrite &&
                        mbi.allocation_protect == windroid::kPageReadWrite &&
                        mbi.type == windroid::kMemPrivate;
    check(mbi_ok, "NtQueryVirtualMemory: MEMORY_BASIC_INFORMATION matches the committed region");

    std::uint64_t protect_base = region_base;
    std::uint64_t protect_size = region_size;
    std::uint32_t old_protect = 0;
    r = guest(svc_protect_virtual_memory,
              {windroid::kCurrentProcessHandle, addr_of(&protect_base),
               addr_of(&protect_size), windroid::kPageReadOnly, addr_of(&old_protect),
               0, 0, 0});
    GuestMbi mbi_after_protect{};
    const std::uint64_t status_query_after_protect = guest(
        svc_query_virtual_memory,
        {windroid::kCurrentProcessHandle, region_base, 0, addr_of(&mbi_after_protect),
         sizeof(mbi_after_protect), 0, 0, 0}).x0;
    check(r.x0 == windroid::kStatusSuccess && old_protect == windroid::kPageReadWrite &&
              protect_base == region_base && protect_size == region_size &&
              status_query_after_protect == windroid::kStatusSuccess &&
              mbi_after_protect.protect == windroid::kPageReadOnly &&
              mbi_after_protect.allocation_protect == windroid::kPageReadWrite,
          "NtProtectVirtualMemory: PAGE_READWRITE -> PAGE_READONLY, old protection returned");

    std::uint64_t free_base = region_base;
    std::uint64_t free_size = 0;
    r = guest(svc_free_virtual_memory,
              {windroid::kCurrentProcessHandle, addr_of(&free_base), addr_of(&free_size),
               windroid::kMemRelease, 0, 0, 0, 0});
    windroid::MemoryInfo released_info{};
    const std::uint32_t status_after_release =
        kernel.address_space().query(region_base, released_info);
    check(r.x0 == windroid::kStatusSuccess &&
              status_after_release == windroid::kStatusSuccess &&
              released_info.state == windroid::RegionState::Free,
          "NtFreeVirtualMemory: MEM_RELEASE frees the allocation (query now reports RegionState::Free)");

    // ---- 6. Synchronization: manual-reset event, set, wait, close ------------
    std::uint64_t event_handle = 0;
    r = guest(svc_create_event,
              {addr_of(&event_handle), 0, 0, 0 /*EventNotification (manual reset)*/,
               0 /*initial state: non-signaled*/, 0, 0, 0});
    const bool event_created =
        r.x0 == windroid::kStatusSuccess && event_handle != 0 && (event_handle & 3u) == 0 &&
        kernel.sync_services().objects().is_open(
            static_cast<windroid::ObjectManager::Handle>(event_handle));
    check(event_created, "NtCreateEvent: manual-reset event handle issued by ObjectManager");

    std::int32_t previous_state = -1;
    r = guest(svc_set_event, {event_handle, addr_of(&previous_state), 0, 0, 0, 0, 0, 0});
    check(r.x0 == windroid::kStatusSuccess && previous_state == 0,
          "NtSetEvent: previous state was non-signaled (0)");

    std::int64_t zero_timeout = 0;
    r = guest(svc_wait_for_single_object,
              {event_handle, 0 /*Alertable*/, addr_of(&zero_timeout), 0, 0, 0, 0, 0});
    check(r.x0 == windroid::kStatusSuccess,
          "NtWaitForSingleObject: signaled event completes with zero timeout");

    r = guest(svc_close, {event_handle, 0, 0, 0, 0, 0, 0, 0});
    const std::uint64_t event_status_after_close =
        kernel.sync_services().objects().is_open(
            static_cast<windroid::ObjectManager::Handle>(event_handle))
            ? 1ull
            : 0ull;
    const std::uint64_t second_event_close =
        guest(svc_close, {event_handle, 0, 0, 0, 0, 0, 0, 0}).x0;
    check(r.x0 == windroid::kStatusSuccess && event_status_after_close == 0 &&
              second_event_close == windroid::kStatusInvalidHandle,
          "NtClose(event): unified kernel close removes the handle; stale close rejected");

    // ---- 7. Section: pagefile-backed section create, query, close ------------
    std::uint64_t section_handle = 0;
    std::uint64_t section_max_size = 0x4000;
    r = guest(svc_create_section,
              {addr_of(&section_handle), windroid::section_abi::kSectionAllAccess, 0,
               addr_of(&section_max_size), windroid::section_abi::kPageReadWrite, 0, 0, 0});
    windroid::SectionInfo section_info{};
    const std::uint32_t section_query_status =
        kernel.section_services().manager().query_section(section_handle, section_info);
    check(r.x0 == windroid::kStatusSuccess && section_handle >= 0x10000000ull &&
              section_handle < windroid::kFileHandleBase &&
              section_query_status == windroid::kStatusSuccess,
          "NtCreateSection: pagefile-backed section created in the section handle range");

    r = guest(svc_close, {section_handle, 0, 0, 0, 0, 0, 0, 0});
    const std::uint32_t section_status_after_close =
        kernel.section_services().manager().query_section(section_handle, section_info);
    const std::uint64_t second_section_close =
        guest(svc_close, {section_handle, 0, 0, 0, 0, 0, 0, 0}).x0;
    check(r.x0 == windroid::kStatusSuccess &&
              section_status_after_close == windroid::kStatusInvalidHandle &&
              second_section_close == windroid::kStatusInvalidHandle,
          "NtClose(section): section handle closed; query and stale close rejected");

    // ---- 8. File: extended arguments arrive through the SIGSYS frame SP ------
    const std::u16string units = u"\\??\\C:\\hello.txt";
    GuestUnicodeString name{};
    name.length = static_cast<std::uint16_t>(units.size() * 2);
    name.maximum_length = name.length;
    name.buffer = addr_of(units.data());
    GuestObjectAttributes oa{};
    oa.length = sizeof(oa);
    oa.object_name = addr_of(&name);
    GuestIosb iosb{};
    std::uint64_t file_handle = 0;
    alignas(16) std::uint64_t ext_args[3] = {
        windroid::kFileNonDirectoryFile | windroid::kFileSynchronousIoNonAlert, 0, 0};
    r = guest(svc_create_file,
              {addr_of(&file_handle), windroid::kFileGenericRead, addr_of(&oa), addr_of(&iosb),
               0, 0x80, windroid::kFileShareAll, windroid::kFileOpenIf},
              &ext_args[0]);
    const bool create_file_ok =
        r.x0 == windroid::kStatusSuccess && iosb.status == windroid::kStatusSuccess &&
        iosb.information == 1 /*FILE_OPENED*/ && file_handle >= windroid::kFileHandleBase &&
        kernel.file_services().handle_is_open(file_handle);
    check(create_file_ok,
          "NtCreateFile: CreateOptions/Ea extended arguments read from frame.sp set by the real SIGSYS frame");

    std::byte file_buffer[5] = {};
    GuestIosb read_iosb{};
    r = guest(svc_read_file,
              {file_handle, 0, 0, 0, addr_of(&read_iosb), addr_of(file_buffer), 5, 0});
    const bool read_ok = r.x0 == windroid::kStatusSuccess &&
                         read_iosb.status == windroid::kStatusSuccess &&
                         read_iosb.information == 5 &&
                         std::memcmp(file_buffer, "hello", 5) == 0;
    check(read_ok, "NtReadFile: reads 5 bytes \"hello\" from memory-backed C:\\hello.txt");

    r = guest(svc_close, {file_handle, 0, 0, 0, 0, 0, 0, 0});
    const bool file_open_after_close = kernel.file_services().handle_is_open(file_handle);
    const std::uint64_t second_file_close =
        guest(svc_close, {file_handle, 0, 0, 0, 0, 0, 0, 0}).x0;
    check(r.x0 == windroid::kStatusSuccess && !file_open_after_close &&
              second_file_close == windroid::kStatusInvalidHandle,
          "NtClose(file): file handle closed; stale close rejected");

    // ---- 9. Unbound service, invalid handle, termination request -------------
    r = guest(svc_unbound, {0, 0, 0, 0, 0, 0, 0, 0});
    check(r.x0 == static_cast<std::uint64_t>(windroid::kStatusNotImplemented) &&
              trace.count == 1 && !trace.last_bound && !trace.last_implemented &&
              trace.last_name_empty && trace.last_service == kUnboundSsn &&
              trace.last_result == windroid::kStatusNotImplemented,
          "unbound SSN 0x1A2C: STATUS_NOT_IMPLEMENTED returned and traced (no crash)");

    r = guest(svc_close, {0xDEADBEEFull, 0, 0, 0, 0, 0, 0, 0});
    check(r.x0 == windroid::kStatusInvalidHandle,
          "error path: NtClose(0xDEADBEEF) returns STATUS_INVALID_HANDLE");

    r = guest(svc_terminate_process, {windroid::kCurrentProcessHandle, 42, 0, 0, 0, 0, 0, 0});
    check(r.x0 == windroid::kStatusSuccess && kernel.termination_requested() &&
              kernel.exit_status() == 42u,
          "NtTerminateProcess: current process termination flag raised with exit status 42");

    // ---- 10. Whole-path accounting -------------------------------------------
    check(guest_calls > 0 && guest_resumed == guest_calls &&
              g_state.invocations == guest_calls && g_state.bad_outcomes == 0 &&
              g_state.siginfo_rejects == 0 && g_state.locate_failures == 0,
          "all " + std::to_string(guest_calls) +
              " guest svc instructions trapped, dispatched and resumed after svc+4");
    check(g_state.altstack_hits == g_state.invocations && g_state.invocations > 0,
          "SIGSYS handler ran on the 64 KiB alternate signal stack for all invocations");

    if (check.failures == 0) {
        std::printf("ALL PASS (%d checks)\n", check.checks);
        return 0;
    }
    std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
    return 1;
}
