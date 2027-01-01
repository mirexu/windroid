// wnpe: load and run a real ARM64 Windows PE inside the current unprivileged
// process, entirely through WinDroid's user-mode NT kernel.
//
// Pipeline exercised on hardware:
//   hello.exe (self-made ARM64 PE32+, linked against a synthetic ntdll.dll)
//     -> PeExecutable::parse -> layout -> resolve_imports (IAT patched exactly
//        like the Windows loader would)
//     -> mmap RW, copy mapped image, mprotect RX, register in AddressSpace
//     -> call the PE entry point
//     -> guest `blr` into ntdll export stub `svc #ssn; ret` (x8 = 18)
//     -> seccomp RET_TRAP -> SIGSYS -> TrapFrame -> NtKernel::dispatch
//     -> bound PE-derived handler -> x0 written back, resume after `svc`
//     -> NtCreateFile/NtWriteFile/NtClose/NtTerminateProcess executed
//     -> file content verified in MemoryFileBackend('C') and exit status = 0.
//
// Nothing here is privileged: no root, no ptrace, no kernel module. The guest
// is deliberately minimal (no CRT, no TLS, no relocations) so this milestone
// proves loading + service dispatch + real execution without overclaiming a
// general Windows loader.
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

#include "hello_pe_fixture.hpp"
#include "pe_fixture.hpp"
#include "seccomp_filter.hpp"
#include "ucontext_bridge.hpp"
#include "windroid/address_space.hpp"
#include "windroid/arm64.hpp"
#include "windroid/file_system.hpp"
#include "windroid/nt_kernel.hpp"
#include "windroid/nt_status.hpp"
#include "windroid/pe_image.hpp"
#include "windroid/pe_loader.hpp"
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

constexpr std::uint16_t kSsnCreateFile = 0x69;
constexpr std::uint16_t kSsnClose = 0x6B;
constexpr std::uint16_t kSsnTerminateProcess = 0x6C;
constexpr std::uint16_t kSsnWriteFile = 0x6D;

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

extern "C" void wnpe_sigsys_handler(int signal_number, siginfo_t* info,
                                    void* raw_context) noexcept;
extern "C" void wnpe_crash_handler(int signal_number, siginfo_t* info,
                                   void* raw_context) noexcept;

}  // namespace

extern "C" void wnpe_sigsys_handler(int signal_number, siginfo_t* info, void* raw_context) noexcept {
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
        // NtTerminateProcess never returns to the guest; unwind straight back
        // to the host harness instead of resuming the stub's `ret`.
        siglongjmp(g_exit_env, 1);
    }
    windroid::host::restore_ucontext(frame, *context);
}

extern "C" void wnpe_crash_handler(int signal_number, siginfo_t* info, void* raw_context) noexcept {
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

std::uint16_t read_le16(const std::byte* bytes, std::size_t at) {
    return static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(bytes[at])) |
           static_cast<std::uint16_t>(
               static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(bytes[at + 1])) << 8);
}

std::uint32_t read_le32(const std::byte* bytes, std::size_t at) {
    return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[at])) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[at + 1])) << 8) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[at + 2])) << 16) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[at + 3])) << 24);
}

std::uint64_t align_up(std::uint64_t value, std::uint64_t alignment) {
    return (value + alignment - 1u) / alignment * alignment;
}

// Maps a file-layout PE32+ image into its in-memory (RVA) layout. Used only for
// the synthetic ntdll.dll fixture, whose layout we control; hello.exe itself
// is laid out by PeExecutable::layout.
std::optional<std::vector<std::byte>> layout_synthetic_image(const std::vector<std::byte>& file,
                                                             std::uint32_t& size_of_image_out) {
    if (file.size() < 0x40 || read_le32(file.data(), 0) != 0x00005A4Du) {
        return std::nullopt;
    }
    const std::size_t e_lfanew = read_le32(file.data(), 0x3C);
    if (e_lfanew + 24 > file.size() || read_le32(file.data(), e_lfanew) != 0x00004550u) {
        return std::nullopt;
    }
    const std::size_t coff = e_lfanew + 4;
    const std::size_t optional = coff + 20;
    if (optional + 112 > file.size()) {
        return std::nullopt;
    }
    const std::uint16_t sections = read_le16(file.data(), coff + 2);
    const std::uint16_t optional_size = read_le16(file.data(), coff + 16);
    const std::uint32_t size_of_image = read_le32(file.data(), optional + 56);
    const std::uint32_t size_of_headers = read_le32(file.data(), optional + 60);
    if (size_of_image == 0 || size_of_image > 0x100000u || size_of_headers > file.size() ||
        size_of_headers > size_of_image) {
        return std::nullopt;
    }
    std::vector<std::byte> mapped(size_of_image, std::byte{0});
    std::copy_n(file.begin(), size_of_headers, mapped.begin());
    const std::size_t table = optional + optional_size;
    for (std::uint16_t i = 0; i < sections; ++i) {
        const std::size_t at = table + static_cast<std::size_t>(i) * 40u;
        if (at + 40u > file.size()) {
            return std::nullopt;
        }
        const std::uint32_t virtual_size = read_le32(file.data(), at + 8);
        const std::uint32_t virtual_address = read_le32(file.data(), at + 12);
        const std::uint32_t raw_size = read_le32(file.data(), at + 16);
        const std::uint32_t raw_pointer = read_le32(file.data(), at + 20);
        const std::size_t span = raw_size != 0 ? raw_size : virtual_size;
        if (span > file.size() || raw_pointer > file.size() - span ||
            virtual_address > mapped.size() || span > mapped.size() - virtual_address) {
            return std::nullopt;
        }
        std::copy_n(file.begin() + static_cast<std::ptrdiff_t>(raw_pointer), span,
                    mapped.begin() + static_cast<std::ptrdiff_t>(virtual_address));
    }
    size_of_image_out = size_of_image;
    return mapped;
}

// Reserves RW memory at a fixed 64 KiB-aligned guest address and copies the
// RVA-layout image into it. The page protection is changed to RX afterwards.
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
    (void)argc;
    (void)argv;  // --app-domain is accepted for symmetry with wnprobe/wnkernel.
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    std::printf("wnpe: load and execute an ARM64 PE32+ through the WinDroid NT kernel\n");

    const long page_long = ::sysconf(_SC_PAGESIZE);
    const std::uint32_t host_page =
        (page_long == 4096 || page_long == 16384 || page_long == 65536)
            ? static_cast<std::uint32_t>(page_long)
            : 4096u;
    std::printf("[INFO] host page size=%u, Linux trap nr=%u (seccomp SIGSYS)\n",
                static_cast<unsigned>(host_page), static_cast<unsigned>(kLinuxTrapNr));
    Checker check;

    // ---- 1. Kernel + memory file backend ------------------------------------
    windroid::NtKernelOptions options{};
    options.address_space.page_size = host_page;
    windroid::NtKernel kernel(options);
    std::unique_ptr<windroid::MemoryFileBackend> backend =
        std::make_unique<windroid::MemoryFileBackend>('C');
    windroid::MemoryFileBackend* const backend_view = backend.get();
    kernel.file_services().add_backend(std::move(backend));
    const std::uint32_t pre_status = backend_view->add_file("windroid-hello.txt", "");
    if (pre_status != windroid::kStatusSuccess) {
        check(false, "memory backend creates C:\\windroid-hello.txt for FILE_OVERWRITE_IF");
    }

    // ---- 2. Synthetic ntdll.dll: bind four services from PE export stubs ----
    const std::vector<windroid::test_fixture::ServiceExport> services = {
        {"NtCreateFile", kSsnCreateFile},
        {"NtWriteFile", kSsnWriteFile},
        {"NtClose", kSsnClose},
        {"NtTerminateProcess", kSsnTerminateProcess},
    };
    const std::optional<windroid::PeImage> ntdll =
        windroid::test_fixture::make_service_image(services, "ntdll.dll");
    if (!ntdll.has_value()) {
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures + 1);
        return 1;
    }
    const windroid::BindReport bind_report = kernel.syscalls().bind_image(*ntdll, "ntdll.dll");
    const windroid::SyscallEntry* const write_entry = kernel.syscalls().find("NtWriteFile");
    const windroid::SyscallEntry* const term_entry = kernel.syscalls().find("NtTerminateProcess");
    const bool bind_ok = bind_report.bound == services.size() && bind_report.issues.empty() &&
                         kernel.syscalls().handler_count() == 26 &&
                         write_entry != nullptr && write_entry->number == kSsnWriteFile &&
                         term_entry != nullptr && term_entry->number == kSsnTerminateProcess;
    check(bind_ok, "bind NtCreateFile/NtWriteFile/NtClose/NtTerminateProcess by name from synthetic ntdll.dll exports");
    if (!bind_ok) {
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }

    // ---- 3. Load synthetic ntdll.dll into guest memory ----------------------
    std::uint32_t ntdll_image_size = 0;
    const std::vector<std::byte> ntdll_file(ntdll->data().begin(), ntdll->data().end());
    const std::optional<std::vector<std::byte>> ntdll_mapped =
        layout_synthetic_image(ntdll_file, ntdll_image_size);
    if (!ntdll_mapped.has_value()) {
        check(false, "synthetic ntdll.dll can be laid out in memory");
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }
    const std::optional<std::uint64_t> ntdll_base =
        map_guest_image(*ntdll_mapped, {0x180000000ull, 0x190000000ull, 0x1A0000000ull,
                                         0x1C0000000ull, 0x200000000ull},
                        host_page);
    if (!ntdll_base) {
        check(false, "map synthetic ntdll.dll at a fixed 64 KiB-aligned address (RX)");
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }
    std::uint64_t ntdll_map_base = *ntdll_base;
    std::uint64_t ntdll_map_size = align_up(ntdll_mapped->size(), host_page);
    const std::uint32_t ntdll_map_status = kernel.address_space().map(
        &ntdll_map_base, &ntdll_map_size, windroid::kPageExecuteRead, windroid::kMemImage);
    windroid::MemoryInfo ntdll_info{};
    const bool ntdll_node_ok =
        ntdll_map_status == windroid::kStatusSuccess && ntdll_map_base == *ntdll_base &&
        kernel.address_space().query(*ntdll_base, ntdll_info) == windroid::kStatusSuccess &&
        ntdll_info.state == windroid::RegionState::Commit &&
        ntdll_info.protection == windroid::kPageExecuteRead;
    check(ntdll_node_ok, "AddressSpace records the RX ntdll.dll image at its guest base");

    // ---- 4. Parse and lay out hello.exe --------------------------------------
    windroid::PeLoadError load_error = windroid::PeLoadError::Truncated;
    const std::optional<windroid::PeExecutable> hello = windroid::PeExecutable::parse(
        std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(windroid::test_fixture::kHelloPeImage),
            windroid::test_fixture::kHelloPeImageSize),
        &load_error);
    if (!hello) {
        std::printf("[INFO] parse failed: %s\n", std::string(windroid::to_string(load_error)).c_str());
        check(false, "hello.exe parses as ARM64 PE32+ (PeExecutable::parse)");
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }
    check(load_error == windroid::PeLoadError::None, "hello.exe parses as ARM64 PE32+ (PeExecutable::parse)");

    std::vector<std::byte> hello_layout;
    const bool layout_ok = hello->layout(hello_layout, &load_error);
    check(layout_ok && load_error == windroid::PeLoadError::None &&
              hello_layout.size() == hello->size_of_image() &&
              hello->imports().size() == 4u,
          "hello.exe sections laid out at RVAs (SizeOfImage bytes, 4 named imports expected)");
    if (!layout_ok) {
        std::printf("[INFO] layout failed: %s\n", std::string(windroid::to_string(load_error)).c_str());
        std::printf("FAILED (checks=%d failures=%d)\n", check.checks, check.failures);
        return 1;
    }

    const std::optional<std::uint64_t> hello_base =
        map_guest_image(hello_layout, {0x140000000ull, 0x120000000ull, 0x160000000ull,
                                       0x100000000ull, 0x1B0000000ull},
                        host_page);
    if (!hello_base) {
        check(false, "map hello.exe at a fixed 64 KiB-aligned guest address (RX)");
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
    check(hello_node_ok, "AddressSpace records hello.exe as an RX MEM_IMAGE allocation");

    // ---- 5. Resolve imports against ntdll exports, patch the IAT -----------
    std::vector<std::uint64_t> resolved_iat;
    auto resolver = [&ntdll, &ntdll_base, &resolved_iat](
                        std::string_view library,
                        const windroid::PeLoadImport& import) -> std::optional<std::uint64_t> {
        if (library != "ntdll.dll" || import.by_ordinal()) {
            return std::nullopt;
        }
        for (const windroid::PeExport& export_entry : ntdll->exports()) {
            if (!export_entry.forwarder && export_entry.name == import.name) {
                const std::uint64_t address = *ntdll_base + export_entry.rva;
                resolved_iat.push_back(address);
                return address;
            }
        }
        return std::nullopt;
    };
    const bool resolve_ok =
        windroid::resolve_imports(hello_layout, *hello, resolver, &load_error);
    if (!resolve_ok) {
        std::printf("[INFO] resolve failed: %s\n", std::string(windroid::to_string(load_error)).c_str());
    }
    check(resolve_ok && load_error == windroid::PeLoadError::None && resolved_iat.size() == 4u,
          "resolve_imports patches all 4 IAT slots with synthetic ntdll export addresses");

    // Write the patched image back into the executable mapping (it was mapped
    // before resolution so the final bytes must be copied now, while RX).
    if (resolve_ok) {
        if (::mprotect(reinterpret_cast<void*>(static_cast<std::uintptr_t>(*hello_base)),
                       static_cast<std::size_t>(hello_map_size), PROT_READ | PROT_WRITE) != 0) {
            check(false, "temporarily make hello.exe mapping writable to store patched IAT");
        } else {
            bool iat_matches = true;
            for (const windroid::PeLoadImport& import : hello->imports()) {
                std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(*hello_base) + import.iat_rva),
                            &hello_layout[import.iat_rva], 8);
            }
            std::uint64_t probe = 0;
            for (const windroid::PeLoadImport& import : hello->imports()) {
                std::memcpy(&probe,
                            reinterpret_cast<const void*>(static_cast<std::uintptr_t>(*hello_base) + import.iat_rva),
                            8);
                bool found = false;
                for (const windroid::PeExport& export_entry : ntdll->exports()) {
                    if (!export_entry.forwarder && export_entry.name == import.name &&
                        probe == *ntdll_base + export_entry.rva) {
                        found = true;
                    }
                }
                iat_matches = iat_matches && found;
            }
            if (::mprotect(reinterpret_cast<void*>(static_cast<std::uintptr_t>(*hello_base)),
                           static_cast<std::size_t>(hello_map_size), PROT_READ | PROT_EXEC) != 0) {
                check(false, "restore RX protection on hello.exe after IAT patch");
            }
            check(iat_matches, "guest IAT entries hold ntdll_base + export RVA (as Windows loader would)");
        }
    }

    // ---- 6. Signal handlers: SIGSYS for services, crash signals report ------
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
    sys_action.sa_sigaction = &wnpe_sigsys_handler;
    sys_action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    ::sigemptyset(&sys_action.sa_mask);
    struct sigaction crash_action {};
    crash_action.sa_sigaction = &wnpe_crash_handler;
    crash_action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    ::sigemptyset(&crash_action.sa_mask);
    const bool handlers_ok =
        ::sigaction(SIGSYS, &sys_action, nullptr) == 0 &&
        ::sigaction(SIGSEGV, &crash_action, nullptr) == 0 &&
        ::sigaction(SIGILL, &crash_action, nullptr) == 0 &&
        ::sigaction(SIGBUS, &crash_action, nullptr) == 0 && ::sigaction(SIGABRT, &crash_action, nullptr) == 0;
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

    // ---- 7. Enter the PE entry point -----------------------------------------
    g_state.kernel = &kernel;
    g_state.armed = 1;
    using EntryPoint = std::int64_t (*)();
    EntryPoint entry = nullptr;
    static_assert(sizeof(entry) == sizeof(void*));
    const std::uint64_t entry_address = *hello_base + hello->entry_point_rva();
    std::memcpy(&entry, &entry_address, sizeof(entry));
    std::printf("[INFO] entering hello.exe at 0x%llx (image base 0x%llx), ntdll base 0x%llx\n",
                static_cast<unsigned long long>(entry_address),
                static_cast<unsigned long long>(*hello_base),
                static_cast<unsigned long long>(*ntdll_base));

    volatile std::int64_t guest_return = 0;
    const int jumped = sigsetjmp(g_exit_env, 1);
    if (jumped == 0) {
        guest_return = entry();
    }
    g_state.armed = 0;
    const bool terminated_by_jump = jumped != 0 && g_state.crash_signal == 0;
    const bool returned_without_terminate = jumped == 0;
    std::printf("[INFO] guest %s (returned=0x%llx, invocations=%llu, events=%llu)\n",
                g_state.crash_signal != 0 ? "crashed"
                : returned_without_terminate ? "returned"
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
          "guest reached NtTerminateProcess(CurrentProcess, 0); kernel termination requested, exit status 0");

    const bool sequence_ok =
        g_state.event_count == 4u &&
        g_state.services[0] == kSsnCreateFile && g_state.results[0] == windroid::kStatusSuccess &&
        g_state.services[1] == kSsnWriteFile && g_state.results[1] == windroid::kStatusSuccess &&
        g_state.services[2] == kSsnClose && g_state.results[2] == windroid::kStatusSuccess &&
        g_state.services[3] == kSsnTerminateProcess && g_state.results[3] == windroid::kStatusSuccess;
    check(sequence_ok,
          "guest called NtCreateFile(0x69) -> NtWriteFile(0x6D) -> NtClose(0x6B) -> NtTerminateProcess(0x6C), all STATUS_SUCCESS");
    check(g_state.bad_outcomes == 0 && g_state.bad_traps == 0 && g_state.locate_failures == 0 &&
              g_state.invocations == 4u && g_state.altstack_hits == g_state.invocations,
          "all 4 guest svc traps dispatched/resumed correctly on the 64 KiB alternate signal stack");

    // ---- 8. Verify the guest's file output -----------------------------------
    std::string written;
    const std::uint32_t read_status = backend_view->read_file("windroid-hello.txt", written);
    const std::string expected = "Hello from ARM64 PE in WinDroid!\n";
    check(read_status == windroid::kStatusSuccess && written == expected,
          "C:\\windroid-hello.txt contains the 33-byte message written by the PE guest");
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
