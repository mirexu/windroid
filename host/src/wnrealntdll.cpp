// wnrealntdll: initial load + run validation against the user's own real
// Windows 11 ARM64 ntdll.dll, supplied at runtime and never packaged.
//
// The user's ntdll.dll is parsed with the portable PE reader, every syscall
// export stub is patched in memory to the gate shape used by WinDroid's own
// seccomp/SIGSYS transport, exported Nt* services are bound by name to the
// in-process NtKernel, and the self-made hello_real PE (which never touches
// x8 itself) is mapped and entered. The four imported calls are served with
// the real image's own SSNs and the file output is verified.
//
// Nothing here is privileged. Microsoft binaries stay on the device; this
// probe only reads a path given on the command line.
#include <algorithm>
#include <array>
#include <cerrno>
#include <csignal>
#include <csetjmp>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <sys/mman.h>
#include <sys/prctl.h>
#include <ucontext.h>
#include <unistd.h>

#include "hello_real_pe_fixture.hpp"
#include "pe_fixture.hpp"
#include "seccomp_filter.hpp"
#include "ucontext_bridge.hpp"
#include "windroid/address_space.hpp"
#include "windroid/arm64.hpp"
#include "windroid/file_system.hpp"
#include "windroid/gate_stub.hpp"
#include "windroid/nt_kernel.hpp"
#include "windroid/nt_status.hpp"
#include "windroid/pe_image.hpp"
#include "windroid/pe_loader.hpp"
#include "windroid/service_stub_scan.hpp"
#include "windroid/trap_frame.hpp"

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

namespace {

using windroid::TrapFrame;
using windroid::TrapOutcome;

constexpr std::uint32_t kLinuxTrapNr = 18;
constexpr std::size_t kAltStackSize = 64 * 1024;
alignas(16) std::byte g_altstack[kAltStackSize];

constexpr int kMaxEvents = 16;

struct HandlerState {
    windroid::NtKernel* kernel = nullptr;
    volatile std::sig_atomic_t armed = 0;
    volatile std::sig_atomic_t crash_signal = 0;
    volatile std::uint64_t invocations = 0;
    volatile std::uint64_t altstack_hits = 0;
    volatile std::uint64_t bad_outcomes = 0;
    volatile std::uint64_t bad_traps = 0;
    volatile std::uint64_t locate_failures = 0;
    volatile std::uint64_t event_count = 0;
    volatile std::uint64_t services[kMaxEvents] = {};
    volatile std::uint64_t results[kMaxEvents] = {};
};

HandlerState g_state;
sigjmp_buf g_exit_env;

extern "C" void wnreal_sigsys_handler(int signal_number, siginfo_t* info,
                                      void* raw_context) noexcept;
extern "C" void wnreal_crash_handler(int signal_number, siginfo_t* info,
                                     void* raw_context) noexcept;

}  // namespace

extern "C" void wnreal_sigsys_handler(int signal_number, siginfo_t* info,
                                      void* raw_context) noexcept {
    (void)signal_number;
    HandlerState& state = g_state;
    if (!state.armed || state.kernel == nullptr || info == nullptr || raw_context == nullptr) {
        state.bad_traps = state.bad_traps + 1;
        if (state.armed) {
            siglongjmp(g_exit_env, 1);
        }
        return;
    }
    const std::byte* const stack_probe = reinterpret_cast<const std::byte*>(&stack_probe);
    if (stack_probe >= g_altstack && stack_probe < g_altstack + kAltStackSize) {
        state.altstack_hits = state.altstack_hits + 1;
    }
    state.invocations = state.invocations + 1;

    ucontext_t* const context = static_cast<ucontext_t*>(raw_context);
    TrapFrame frame{};
    windroid::host::capture_ucontext(*context, frame);
    const std::uint64_t raw_pc = frame.pc;

    constexpr std::uint32_t kSysSeccomp = 1;
    if (static_cast<std::uint32_t>(info->si_code) != kSysSeccomp ||
        static_cast<std::int64_t>(info->si_syscall) != static_cast<std::int64_t>(kLinuxTrapNr)) {
        state.bad_traps = state.bad_traps + 1;
        siglongjmp(g_exit_env, 1);
    }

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
        siglongjmp(g_exit_env, 1);
    }

    frame.pc = svc_pc;
    const TrapOutcome outcome = state.kernel->dispatch(frame, instruction);
    if (!outcome.is_svc || outcome.result != frame.x[0]) {
        state.bad_outcomes = state.bad_outcomes + 1;
    }
    const std::uint64_t event = state.event_count;
    if (event < static_cast<std::uint64_t>(kMaxEvents)) {
        state.services[event] = outcome.service;
        state.results[event] = frame.x[0];
        state.event_count = event + 1;
    }

    if (state.kernel->termination_requested()) {
        siglongjmp(g_exit_env, 1);
    }
    windroid::host::restore_ucontext(frame, *context);
}

extern "C" void wnreal_crash_handler(int signal_number, siginfo_t* info,
                                     void* raw_context) noexcept {
    (void)info;
    (void)raw_context;
    HandlerState& state = g_state;
    if (state.armed) {
        state.crash_signal = signal_number;
        siglongjmp(g_exit_env, 1);
    }
    _exit(128 + signal_number);
}

namespace {

std::uint64_t align_up(std::uint64_t value, std::uint64_t alignment) {
    return (value + alignment - 1) & ~(alignment - 1);
}

std::optional<std::vector<std::byte>> read_whole_file(const char* path) {
    std::FILE* file = std::fopen(path, "rb");
    if (file == nullptr) {
        return std::nullopt;
    }
    if (std::fseek(file, 0, SEEK_END) != 0) {
        std::fclose(file);
        return std::nullopt;
    }
    const long length = std::ftell(file);
    if (length <= 0 || length > 64 * 1024 * 1024) {
        std::fclose(file);
        return std::nullopt;
    }
    std::rewind(file);
    std::vector<std::byte> bytes(static_cast<std::size_t>(length));
    const std::size_t got = std::fread(bytes.data(), 1, bytes.size(), file);
    std::fclose(file);
    if (got != bytes.size()) {
        return std::nullopt;
    }
    return bytes;
}

std::optional<std::uint64_t> map_guest_image(const std::vector<std::byte>& image,
                                             const std::array<std::uint64_t, 5>& candidates,
                                             std::uint32_t host_page) {
    const std::uint64_t size = align_up(image.size(), host_page);
    for (const std::uint64_t candidate : candidates) {
        if ((candidate % 0x10000u) != 0) {
            continue;
        }
        void* const placed = ::mmap(reinterpret_cast<void*>(static_cast<std::uintptr_t>(candidate)),
                                    static_cast<std::size_t>(size), PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (placed == MAP_FAILED) {
            continue;
        }
        if (reinterpret_cast<std::uintptr_t>(placed) != candidate) {
            ::munmap(placed, static_cast<std::size_t>(size));
            continue;
        }
        std::memcpy(placed, image.data(), image.size());
        if (::mprotect(placed, static_cast<std::size_t>(size), PROT_READ | PROT_EXEC) != 0) {
            ::munmap(placed, static_cast<std::size_t>(size));
            return std::nullopt;
        }
        return candidate;
    }
    return std::nullopt;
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
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    const char* path = "/data/local/tmp/ntdll.dll";
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--app-domain") == 0) {
            continue;
        }
        path = argv[i];
    }
    std::printf("wnrealntdll: load and run with a user-supplied ARM64 ntdll.dll\n");
    const std::optional<std::vector<std::byte>> file_bytes = read_whole_file(path);
    if (!file_bytes) {
        std::printf("[SKIP] real ntdll.dll not supplied or unreadable at %s\n", path);
        std::printf("SKIP (real ntdll.dll not supplied)\n");
        return 0;
    }

    const long page_long = ::sysconf(_SC_PAGESIZE);
    const std::uint32_t host_page =
        (page_long == 4096 || page_long == 16384 || page_long == 65536)
            ? static_cast<std::uint32_t>(page_long)
            : 4096u;
    std::printf("[INFO] host page size=%u, ntdll bytes=%zu\n",
                static_cast<unsigned>(host_page), file_bytes->size());
    Checker check;

    // ---- 1. Parse the user's real ntdll.dll and scan its SVC stubs ----------
    const std::optional<windroid::PeImage> ntdll = windroid::PeImage::parse(*file_bytes);
    windroid::PeLoadError load_error = windroid::PeLoadError::Truncated;
    const std::optional<windroid::PeExecutable> ntdll_exec =
        windroid::PeExecutable::parse(*file_bytes, &load_error);
    const bool parse_ok = ntdll.has_value() && ntdll_exec.has_value() &&
                          load_error == windroid::PeLoadError::None;
    check(parse_ok, "user-supplied ntdll.dll parses as ARM64 PE32+ (PeImage + PeExecutable)");
    if (!parse_ok || !ntdll) {
        std::printf("[INFO] ntdll parse error: %s\n",
                    std::string(windroid::to_string(load_error)).c_str());
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }

    const windroid::ServiceStubScan scan = windroid::scan_service_stubs(*ntdll);
    std::printf("[INFO] exports named=%zu svc_stubs=%zu aligned=%zu returning=%zu "
                "zero_padded=%zu unique_ssn=%zu\n",
                scan.named_exports, scan.svc_stubs, scan.aligned_slots, scan.returning_stubs,
                scan.zero_padded_stubs, scan.unique_ssn);
    const bool scan_ok = scan.svc_stubs > 0 && scan.aligned_slots == scan.svc_stubs &&
                         scan.returning_stubs == scan.svc_stubs &&
                         scan.zero_padded_stubs == scan.svc_stubs;
    check(scan_ok, "every ntdll syscall stub has the 16-byte aligned svc/ret/zero shape");
    if (!scan_ok) {
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }

    auto find_stub = [&scan](std::string_view name) -> const windroid::ServiceStub* {
        for (const windroid::ServiceStub& stub : scan.stubs) {
            if (stub.name == name) {
                return &stub;
            }
        }
        return nullptr;
    };
    auto find_export = [&ntdll](std::string_view name) -> const windroid::PeExport* {
        for (const windroid::PeExport& entry : ntdll->exports()) {
            if (!entry.forwarder && entry.name == name) {
                return &entry;
            }
        }
        return nullptr;
    };
    const windroid::ServiceStub* const create_stub = find_stub("NtCreateFile");
    const windroid::ServiceStub* const write_stub = find_stub("NtWriteFile");
    const windroid::ServiceStub* const close_stub = find_stub("NtClose");
    const windroid::ServiceStub* const term_stub = find_stub("NtTerminateProcess");
    const bool stubs_found =
        create_stub != nullptr && write_stub != nullptr && close_stub != nullptr &&
        term_stub != nullptr;
    check(stubs_found, "real ntdll exports NtCreateFile/NtWriteFile/NtClose/NtTerminateProcess stubs");
    if (!stubs_found) {
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }
    const std::uint16_t ssn_create = create_stub->ssn;
    const std::uint16_t ssn_write = write_stub->ssn;
    const std::uint16_t ssn_close = close_stub->ssn;
    const std::uint16_t ssn_term = term_stub->ssn;
    std::printf("[INFO] real SSNs: NtCreateFile=0x%x NtWriteFile=0x%x NtClose=0x%x "
                "NtTerminateProcess=0x%x\n",
                static_cast<unsigned>(ssn_create), static_cast<unsigned>(ssn_write),
                static_cast<unsigned>(ssn_close), static_cast<unsigned>(ssn_term));

    // ---- 2. Kernel + memory file backend ------------------------------------
    windroid::NtKernelOptions options{};
    options.address_space.page_size = host_page;
    windroid::NtKernel kernel(options);
    std::unique_ptr<windroid::MemoryFileBackend> backend =
        std::make_unique<windroid::MemoryFileBackend>('C');
    windroid::MemoryFileBackend* const backend_view = backend.get();
    kernel.file_services().add_backend(std::move(backend));
    const std::uint32_t pre_status = backend_view->add_file("windroid-hello.txt", "");
    check(pre_status == windroid::kStatusSuccess,
          "memory backend creates C:\\windroid-hello.txt for FILE_OVERWRITE_IF");

    // ---- 3. Bind services by export name from the real image -----------------
    const windroid::BindReport bind_report = kernel.syscalls().bind_image(*ntdll, "ntdll.dll");
    std::printf("[INFO] bind: bound=%zu issues=%zu handlers=%zu\n", bind_report.bound,
                bind_report.issues.size(), kernel.syscalls().handler_count());
    const windroid::SyscallEntry* const create_entry = kernel.syscalls().find("NtCreateFile");
    const windroid::SyscallEntry* const write_entry = kernel.syscalls().find("NtWriteFile");
    const windroid::SyscallEntry* const close_entry = kernel.syscalls().find("NtClose");
    const windroid::SyscallEntry* const term_entry = kernel.syscalls().find("NtTerminateProcess");
    const bool entries_ok =
        create_entry != nullptr && create_entry->number == ssn_create &&
        write_entry != nullptr && write_entry->number == ssn_write &&
        close_entry != nullptr && close_entry->number == ssn_close &&
        term_entry != nullptr && term_entry->number == ssn_term;
        const bool bind_ok = bind_report.bound == 29u && bind_report.issues.empty() && entries_ok;
    check(bind_ok, "bind all 29 implemented NT services by export name with real PE-derived SSNs");
    if (!entries_ok) {
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }

    // ---- 4. Lay out ntdll, rewrite its real stubs to the gate shape ----------
    std::vector<std::byte> ntdll_layout;
    const bool layout_ok = ntdll_exec->layout(ntdll_layout, &load_error);
    check(layout_ok && load_error == windroid::PeLoadError::None &&
              ntdll_layout.size() == ntdll_exec->size_of_image(),
          "real ntdll.dll sections laid out at their RVAs (SizeOfImage bytes)");
    if (!layout_ok) {
        std::printf("[INFO] layout failed: %s\n",
                    std::string(windroid::to_string(load_error)).c_str());
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }
    const windroid::GateRewriteReport rewrite =
        windroid::rewrite_service_stubs(ntdll_layout, *ntdll);
    std::printf("[INFO] gate rewrite: requested=%zu patched=%zu skipped=%zu\n",
                rewrite.requested, rewrite.patched, rewrite.skipped);
    const bool rewrite_ok = rewrite.requested == scan.stubs.size() && rewrite.patched == rewrite.requested &&
                            rewrite.skipped == 0;
    check(rewrite_ok, "rewrite every real ntdll syscall stub in memory to movz x8,#18; svc #ssn; ret");
    if (!rewrite_ok) {
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }

    // ---- 5. Map the rewritten ntdll image into guest memory ------------------
    const std::optional<std::uint64_t> ntdll_base =
        map_guest_image(ntdll_layout, {0x180000000ull, 0x190000000ull, 0x1A0000000ull,
                                       0x1C0000000ull, 0x200000000ull},
                        host_page);
    if (!ntdll_base) {
        check(false, "map rewritten ntdll.dll at a fixed 64 KiB-aligned address (RX)");
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }
    std::uint64_t ntdll_map_base = *ntdll_base;
    std::uint64_t ntdll_map_size = align_up(ntdll_layout.size(), host_page);
    const std::uint32_t ntdll_map_status = kernel.address_space().map(
        &ntdll_map_base, &ntdll_map_size, windroid::kPageExecuteRead, windroid::kMemImage);
    windroid::MemoryInfo ntdll_info{};
    bool mapped_stubs_ok = true;
    for (const windroid::ServiceStub* const stub : {create_stub, write_stub, close_stub, term_stub}) {
        const std::uint32_t w0 = *reinterpret_cast<const std::uint32_t*>(
            reinterpret_cast<const std::byte*>(static_cast<std::uintptr_t>(*ntdll_base)) + stub->rva);
        const std::uint32_t w1 = *reinterpret_cast<const std::uint32_t*>(
            reinterpret_cast<const std::byte*>(static_cast<std::uintptr_t>(*ntdll_base)) + stub->rva + 4);
        const std::uint32_t w2 = *reinterpret_cast<const std::uint32_t*>(
            reinterpret_cast<const std::byte*>(static_cast<std::uintptr_t>(*ntdll_base)) + stub->rva + 8);
        mapped_stubs_ok = mapped_stubs_ok && w0 == windroid::kArm64MovzX8Trap &&
                          w1 == (0xD4000001u | (static_cast<std::uint32_t>(stub->ssn) << 5)) &&
                          w2 == windroid::kArm64RetEncoding;
        const windroid::PeExport* const export_entry = find_export(stub->name);
        if (export_entry == nullptr || export_entry->rva != stub->rva) {
            std::printf("[INFO] export/stub mismatch for %s\n", stub->name.c_str());
        }
    }
    const bool ntdll_node_ok =
        ntdll_map_status == windroid::kStatusSuccess && ntdll_map_base == *ntdll_base &&
        kernel.address_space().query(*ntdll_base, ntdll_info) == windroid::kStatusSuccess &&
        ntdll_info.state == windroid::RegionState::Commit &&
        ntdll_info.protection == windroid::kPageExecuteRead && mapped_stubs_ok;
    check(ntdll_node_ok,
          "AddressSpace records the rewritten RX ntdll.dll image and its mapped stubs have gate shape");

    // ---- 6. Parse and lay out hello_real.exe ---------------------------------
    const std::optional<windroid::PeExecutable> hello = windroid::PeExecutable::parse(
        std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(windroid::test_fixture::kHelloRealPeImage),
            windroid::test_fixture::kHelloRealPeImageSize),
        &load_error);
    if (!hello) {
        std::printf("[INFO] parse failed: %s\n",
                    std::string(windroid::to_string(load_error)).c_str());
        check(false, "hello_real.exe parses as ARM64 PE32+ (PeExecutable::parse)");
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }
    check(load_error == windroid::PeLoadError::None,
          "hello_real.exe (sets x8=0xFFFF before imported calls) parses as ARM64 PE32+");
    std::vector<std::byte> hello_layout;
    const bool hello_layout_ok = hello->layout(hello_layout, &load_error);
    check(hello_layout_ok && load_error == windroid::PeLoadError::None &&
              hello_layout.size() == hello->size_of_image() && hello->imports().size() == 4u,
          "hello_real.exe sections laid out at RVAs (SizeOfImage bytes, 4 named imports)");
    if (!hello_layout_ok) {
        std::printf("[INFO] layout failed: %s\n",
                    std::string(windroid::to_string(load_error)).c_str());
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }

    // ---- 7. Resolve its IAT against the real ntdll exports -------------------
    std::vector<std::uint64_t> resolved_iat;
    auto resolver = [&ntdll_base, &find_export, &resolved_iat](
                        std::string_view library,
                        const windroid::PeLoadImport& import) -> std::optional<std::uint64_t> {
        if (library != "ntdll.dll" || import.by_ordinal()) {
            return std::nullopt;
        }
        const windroid::PeExport* const entry = find_export(import.name);
        if (entry == nullptr) {
            return std::nullopt;
        }
        const std::uint64_t address = *ntdll_base + entry->rva;
        resolved_iat.push_back(address);
        return address;
    };
    const bool resolve_ok = windroid::resolve_imports(hello_layout, *hello, resolver, &load_error);
    check(resolve_ok && load_error == windroid::PeLoadError::None && resolved_iat.size() == 4u,
          "resolve_imports patches all 4 IAT slots with real ntdll export addresses");
    if (!resolve_ok) {
        std::printf("[INFO] resolve failed: %s\n",
                    std::string(windroid::to_string(load_error)).c_str());
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }

    // ---- 8. Map hello_real.exe and record it in AddressSpace -----------------
    const std::optional<std::uint64_t> hello_base =
        map_guest_image(hello_layout, {0x140000000ull, 0x120000000ull, 0x160000000ull,
                                       0x100000000ull, 0x1B0000000ull},
                        host_page);
    if (!hello_base) {
        check(false, "map hello_real.exe at a fixed 64 KiB-aligned guest address (RX)");
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }
    std::uint64_t hello_map_base = *hello_base;
    std::uint64_t hello_map_size = align_up(hello_layout.size(), host_page);
    const std::uint32_t hello_map_status = kernel.address_space().map(
        &hello_map_base, &hello_map_size, windroid::kPageExecuteRead, windroid::kMemImage);
    windroid::MemoryInfo hello_info{};
    const bool hello_node_ok =
        hello_map_status == windroid::kStatusSuccess && hello_map_base == *hello_base &&
        kernel.address_space().query(*hello_base, hello_info) == windroid::kStatusSuccess &&
        hello_info.state == windroid::RegionState::Commit &&
        hello_info.protection == windroid::kPageExecuteRead;
    check(hello_node_ok, "AddressSpace records hello_real.exe as an RX MEM_IMAGE allocation");

    // ---- 9. Signal handlers and seccomp filter -------------------------------
    stack_t altstack{};
    altstack.ss_sp = g_altstack;
    altstack.ss_size = kAltStackSize;
    altstack.ss_flags = 0;
    if (::sigaltstack(&altstack, nullptr) != 0) {
        check(false, "install 64 KiB alternate signal stack");
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }
    struct sigaction sys_action {};
    sys_action.sa_sigaction = &wnreal_sigsys_handler;
    sys_action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    ::sigemptyset(&sys_action.sa_mask);
    struct sigaction crash_action {};
    crash_action.sa_sigaction = &wnreal_crash_handler;
    crash_action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    ::sigemptyset(&crash_action.sa_mask);
    const bool handlers_ok =
        ::sigaction(SIGSYS, &sys_action, nullptr) == 0 &&
        ::sigaction(SIGSEGV, &crash_action, nullptr) == 0 &&
        ::sigaction(SIGILL, &crash_action, nullptr) == 0 &&
        ::sigaction(SIGBUS, &crash_action, nullptr) == 0 &&
        ::sigaction(SIGABRT, &crash_action, nullptr) == 0;
    check(handlers_ok, "install SIGSYS service handler and SIGSEGV/SIGILL/SIGBUS/SIGABRT crash handlers");
    if (!handlers_ok) {
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }
    int filter_errno = 0;
    const bool filter_ok =
        ::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 &&
        windroid::host::install_probe_filter(kLinuxTrapNr, &filter_errno);
    if (!filter_ok) {
        std::printf("[WARN] in-process seccomp filter install failed (errno=%d), relying on app-domain filter\n",
                    filter_errno);
    }

    // ---- 10. Enter hello_real.exe; its calls only set x8 inside our stub -----
    g_state.kernel = &kernel;
    g_state.armed = 1;
    using EntryPoint = std::int64_t (*)();
    EntryPoint entry = nullptr;
    static_assert(sizeof(entry) == sizeof(void*));
    const std::uint64_t entry_address = *hello_base + hello->entry_point_rva();
    std::memcpy(&entry, &entry_address, sizeof(entry));
    std::printf("[INFO] entering hello_real.exe at 0x%llx, real ntdll base 0x%llx\n",
                static_cast<unsigned long long>(entry_address),
                static_cast<unsigned long long>(*ntdll_base));

    volatile std::int64_t guest_return = 0;
    const int jumped = sigsetjmp(g_exit_env, 1);
    if (jumped == 0) {
        guest_return = entry();
    }
    g_state.armed = 0;
    const bool terminated_by_jump = jumped != 0 && g_state.crash_signal == 0;
    std::printf("[INFO] guest %s (returned=0x%llx, invocations=%llu, events=%llu)\n",
                g_state.crash_signal != 0 ? "crashed"
                : jumped == 0 ? "returned"
                              : "terminated via NtTerminateProcess",
                static_cast<unsigned long long>(guest_return),
                static_cast<unsigned long long>(g_state.invocations),
                static_cast<unsigned long long>(g_state.event_count));
    for (std::uint64_t i = 0; i < g_state.event_count &&
                                 i < static_cast<std::uint64_t>(kMaxEvents);
         ++i) {
        std::printf("[INFO] event[%llu]: ssn=0x%x result=0x%08x\n",
                    static_cast<unsigned long long>(i),
                    static_cast<unsigned>(g_state.services[i]),
                    static_cast<unsigned>(g_state.results[i]));
    }
    std::printf("[INFO] kernel termination=%d exit_status=0x%08x\n",
                kernel.termination_requested() ? 1 : 0,
                static_cast<unsigned>(kernel.exit_status()));

    check(g_state.crash_signal == 0, "guest executed without SIGSEGV/SIGILL/SIGBUS/SIGABRT");
    if (g_state.crash_signal != 0) {
        std::printf("[INFO] crash signal=%d (SIGILL=%d SIGSEGV=%d SIGBUS=%d)\n",
                    static_cast<int>(g_state.crash_signal), SIGILL, SIGSEGV, SIGBUS);
    }
    check(terminated_by_jump && kernel.termination_requested() && kernel.exit_status() == 0,
          "guest reached NtTerminateProcess(CurrentProcess, 0) via a real gated ntdll stub");

    const bool sequence_ok =
        g_state.event_count == 4u &&
        g_state.services[0] == ssn_create && g_state.results[0] == windroid::kStatusSuccess &&
        g_state.services[1] == ssn_write && g_state.results[1] == windroid::kStatusSuccess &&
        g_state.services[2] == ssn_close && g_state.results[2] == windroid::kStatusSuccess &&
        g_state.services[3] == ssn_term && g_state.results[3] == windroid::kStatusSuccess;
    check(sequence_ok,
          "guest called the real-SSN sequence NtCreateFile -> NtWriteFile -> NtClose -> NtTerminateProcess, all STATUS_SUCCESS");
    check(g_state.bad_outcomes == 0 && g_state.bad_traps == 0 && g_state.locate_failures == 0 &&
              g_state.invocations == 4u && g_state.altstack_hits == g_state.invocations,
          "all 4 guest svc traps from rewritten ntdll stubs dispatched/resumed on the alternate stack");

    // ---- 11. Verify the guest's file output -----------------------------------
    std::string written;
    const std::uint32_t read_status = backend_view->read_file("windroid-hello.txt", written);
    const std::string expected = "Hello from ARM64 PE in WinDroid!\n";
    check(read_status == windroid::kStatusSuccess && written == expected,
          "C:\\windroid-hello.txt contains the 33-byte message written through real ntdll SSNs");
    if (read_status == windroid::kStatusSuccess && written != expected) {
        std::printf("[INFO] backend file is %zu bytes: \"%s\"\n", written.size(), written.c_str());
    }

    if (check.failures == 0) {
        std::printf("ALL PASS (%d checks)\n", check.checks);
        return 0;
    }
    std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
    return 1;
}
