// wnrealinit: experimental WinDroid probe that maps a real Windows ARM64
// executable and its DLL closure, builds the minimum user-mode Windows
// environment (TEB/PEB/loader lists/process parameters/KUSER_SHARED_DATA),
// rewrites every ntdll service stub to the WinDroid gate shape and enters the
// real ntdll LdrInitializeThunk. Trapped services are dispatched to NtKernel;
// the harness implements NtContinue as a resume-context service so that the
// loader can jump to the process entry point through the same trap path.
//
// Not yet part of the product app: this is the device-sized probe used to
// discover which parts of real ntdll initialization the kernel must serve.

#include <cerrno>
#include <csignal>
#include <csetjmp>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/time.h>
#include <ucontext.h>
#include <unistd.h>

#include "guest_memory.hpp"
#include "seccomp_filter.hpp"
#include "ucontext_bridge.hpp"
#include "windroid/address_space.hpp"
#include "windroid/api_set.hpp"
#include "windroid/arm64.hpp"
#include "windroid/file_system.hpp"
#include "windroid/gate_stub.hpp"
#include "windroid/nt_kernel.hpp"
#include "windroid/nt_status.hpp"
#include "windroid/pe_image.hpp"
#include "windroid/pe_loader.hpp"
#include "windroid/process_creation.hpp"
#include "windroid/real_loader.hpp"
#include "windroid/service_stub_scan.hpp"
#include "windroid/syscall_table.hpp"
#include "windroid/trap_frame.hpp"

extern "C" {
// host/src/win_trampoline.S
int64_t wn_call_windows(void* fn, uint64_t arg0, uint64_t arg1, uint64_t arg2,
                        uint64_t teb, uint64_t guest_stack_top);
void wn_restore_host_x18();
void wn_set_x18(uint64_t value);
}

namespace {

using windroid::TrapFrame;
using windroid::TrapOutcome;

constexpr std::uint32_t kLinuxTrapNr = 18;
constexpr const char* kVersion = "0.6.0";
constexpr std::size_t kAltStackSize = 64 * 1024;
alignas(16) std::byte g_altstack[kAltStackSize];

constexpr int kMaxEvents = 4096;

// Guest CONTEXT layout (ARM64): Cpsr at 0x04, X0..X28 at 0x08..0xE8,
// X29 0xF0, X30 0xF8, Sp 0x100, Pc 0x108. This is also the public Windows
// ARM64 CONTEXT layout, so ntdll can pass the pointer back unmodified.
constexpr std::uint64_t kCtxCpsr = 0x04;
constexpr std::uint64_t kCtxX0 = 0x08;
constexpr std::uint64_t kCtxX29 = 0xF0;
constexpr std::uint64_t kCtxX30 = 0xF8;
constexpr std::uint64_t kCtxSp = 0x100;
constexpr std::uint64_t kCtxPc = 0x108;

struct PendingContinue {
    bool set = false;
    std::uint64_t x[31] = {};
    std::uint64_t sp = 0;
    std::uint64_t pc = 0;
    std::uint64_t cpsr = 0;
};

// Prototype NtDuplicateObject support for file handles: the duplicated handle
// shares the same guest value and the original NtClose only drops a reference.
// Section handles are duplicated with their own handle-table entry below.
windroid::NtFileServices* g_file_services = nullptr;
std::unordered_map<std::uint64_t, std::uint32_t> g_file_handle_refs;
std::unordered_map<std::uint64_t, std::uint32_t> g_synthetic_handle_refs;
// Host-owned dispatcher objects (I/O completion ports, worker factories,
// wait-completion packets). The single-threaded prototype has no scheduler,
// so these handles reserve the object identity and keep NtClose coherent.
std::unordered_map<std::uint64_t, std::uint32_t> g_synthetic_handles;
std::uint64_t g_next_synthetic_handle = 0x50000000u;  // kind 1=iocp 2=worker 3=waitpacket 4=timer 5=alpc 6=registry env 7=registry session manager
windroid::SyscallTable* g_syscall_table = nullptr;

std::uint64_t make_synthetic_handle(std::uint32_t kind) {
    const std::uint64_t handle = g_next_synthetic_handle;
    g_next_synthetic_handle += 4;
    g_synthetic_handles.emplace(handle, kind);
    return handle;
}

bool is_synthetic_registry_key(std::uint32_t kind) {
    return (kind >= 6 && kind <= 10) || (kind >= 26 && kind <= 28);
}

// Read and fold an object-manager name from OBJECT_ATTRIBUTES for diagnostics
// and for distinguishing the loader's KnownDlls directory from boot-created
// directories. The buffer is guest memory shared with this process.
std::u16string read_object_attributes_name(std::uint64_t object_attributes) {
    if (object_attributes == 0) {
        return {};
    }
    std::uint64_t unicode = 0;
    std::memcpy(&unicode, reinterpret_cast<const void*>(
                              static_cast<std::uintptr_t>(object_attributes + 16)), 8);
    if (unicode == 0) {
        return {};
    }
    std::uint16_t length = 0;
    std::uint64_t buffer = 0;
    std::memcpy(&length, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(unicode)), 2);
    std::memcpy(&buffer, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(unicode + 8)), 8);
    if (buffer == 0 || length < 2 || (length & 1u) != 0 || length > 4096) {
        return {};
    }
    std::u16string name(static_cast<std::size_t>(length / 2), u'\0');
    std::memcpy(name.data(), reinterpret_cast<const void*>(static_cast<std::uintptr_t>(buffer)),
                length);
    for (char16_t& ch : name) {
        if (ch >= u'A' && ch <= u'Z') {
            ch = static_cast<char16_t>(ch + (u'a' - u'A'));
        }
    }
    return name;
}

void trace_object_name(const char* operation, const std::u16string& name) {
    if (std::getenv("WN_TRACE_OBJECT") == nullptr) {
        return;
    }
    std::string printable;
    printable.reserve(name.size());
    for (const char16_t ch : name) {
        printable.push_back(ch < 0x80 ? static_cast<char>(ch) : '?');
    }
    std::printf("[WNOBJ] %s name='%s'\n", operation, printable.c_str());
    std::fflush(stdout);
}

struct HandlerState {
    windroid::NtKernel* kernel = nullptr;
    volatile std::sig_atomic_t armed = 0;
    volatile std::sig_atomic_t crash_signal = 0;
    volatile std::uint64_t invocations = 0;
    volatile std::uint64_t event_count = 0;
    volatile std::uint64_t bad_outcomes = 0;
    volatile std::uint64_t bad_traps = 0;
    volatile std::uint64_t continuations = 0;
    volatile std::uint64_t crash_addr = 0;
    volatile std::uint64_t crash_pc = 0;
    volatile std::uint64_t crash_lr = 0;
    volatile std::uint64_t crash_sp = 0;
    volatile std::uint64_t crash_x[31] = {};
    volatile std::uint64_t services[kMaxEvents] = {};
    volatile std::uint64_t results[kMaxEvents] = {};
    volatile std::uint64_t callers[kMaxEvents] = {};
    volatile std::uint64_t arg0s[kMaxEvents] = {};
    volatile std::uint64_t arg1s[kMaxEvents] = {};
    volatile std::uint64_t arg2s[kMaxEvents] = {};
    volatile std::uint64_t arg3s[kMaxEvents] = {};
    volatile std::uint64_t arg4s[kMaxEvents] = {};
    volatile std::uint64_t arg5s[kMaxEvents] = {};
    volatile std::uint64_t arg6s[kMaxEvents] = {};
    volatile std::uint64_t arg7s[kMaxEvents] = {};
    volatile std::uint64_t stacks[kMaxEvents] = {};
    // WN_EVENT_DETAIL prints the first 16 words; WN_DEEP_STACK asks for a
    // wider window so frame-pointer chains from nested ntdll helpers can be
    // followed during bring-up. This is diagnostic output only.
    static constexpr int kCapturedStackWords = 48;
    volatile std::uint64_t stack_words[kMaxEvents][kCapturedStackWords] = {};
    volatile std::uint64_t pre_arg1[kMaxEvents] = {};
    volatile std::uint64_t pre_arg2[kMaxEvents] = {};
    volatile std::uint64_t post_arg1[kMaxEvents] = {};
    volatile std::uint64_t post_arg2[kMaxEvents] = {};
    volatile std::uint64_t materialize_failures = 0;
};

HandlerState g_state;
bool g_trace_svc = false;
bool g_trace_create_decode = false;
bool g_verbose = false;
int g_trap_skip = 0;
PendingContinue g_pending;
sigjmp_buf g_exit_env;
// Guest SP captured at the SVC trap that is currently being dispatched, so
// handlers for syscalls with stack-passed arguments (x8..x10, 11-argument
// ARM64 ABI) can read them. Set immediately before NtKernel::dispatch.
std::uint64_t g_dispatch_guest_sp = 0;
std::uint64_t g_process_peb = 0;
std::uint64_t g_process_teb = 0;
std::string g_windows_dir;
std::uint64_t g_nls_base = 0;
std::uint64_t g_nls_size = 0;
windroid::HostDirectoryBackend* g_host_backend = nullptr;

// NtMapViewOfSection installs a view in the portable core before the kernel
// syncs the host page-table mirror. Remember the freshly mapped range, then
// copy its backing bytes into the real guest pages once dispatch returns.
struct MappedViewWatch {
    windroid::SectionManager* manager = nullptr;
    windroid::host::GuestMemory* memory = nullptr;
    volatile std::sig_atomic_t pending = 0;
    volatile std::uint64_t base = 0;
    volatile std::uint64_t size = 0;
    volatile std::uint32_t kind = 0;
};

MappedViewWatch g_view_watch;

// Probe-only workaround for Android hosts: replace `mrs x16, CurrentEL`
// with `mov x16, #0` so CRT CPU-feature probes use their EL0 fallback path
// instead of raising SIGILL for a privileged system-register read.
std::size_t patch_currentel_probes(void* base, std::size_t size) {
    auto* const bytes = static_cast<std::uint8_t*>(base);
    std::size_t patched = 0;
    constexpr std::uint32_t kMrsCurrentEl = 0xD5384250u;
    constexpr std::uint32_t kMovX16Zero = 0xD2800010u;
    for (std::size_t offset = 0; offset + 4 <= size; ++offset) {
        std::uint32_t insn = 0;
        std::memcpy(&insn, bytes + offset, sizeof(insn));
        if (insn == kMrsCurrentEl) {
            std::memcpy(bytes + offset, &kMovX16Zero, sizeof(kMovX16Zero));
            ++patched;
            offset += 3;
        }
    }
    return patched;
}

void observe_mapped_view(void* context, const windroid::ViewInfo& view) {
    auto* const watch = static_cast<MappedViewWatch*>(context);
    if (watch == nullptr) {
        return;
    }
    watch->base = view.base_address;
    watch->size = view.size;
    watch->kind = static_cast<std::uint32_t>(view.kind);
    watch->pending = 1;
    if (std::getenv("WN_DBG_FILE") != nullptr) {
        std::fprintf(stderr,
                     "[DBGVIEW] base=0x%llx size=0x%llx kind=%u attrs=0x%x prot=0x%x name='",
                     static_cast<unsigned long long>(view.base_address),
                     static_cast<unsigned long long>(view.size),
                     static_cast<unsigned>(view.kind), view.allocation_attributes,
                     view.page_protection);
        for (const char16_t ch : view.section_name) {
            std::fputc(ch < 0x80 ? static_cast<char>(ch) : '?', stderr);
        }
        std::fputs("'\n", stderr);
    }
}

// A SEC_IMAGE view handed to NtMapViewOfSection represents the image as if it
// were resident at the view's base address.  The backing stored in the section
// is the raw laid-out file at the image's preferred base, so apply the PE base
// relocations (DIR64 slots) before exposing the view to ntdll.
bool relocate_mapped_image(std::vector<std::uint8_t>& image, std::uint64_t view_base,
                           std::string* error) {
    auto read16 = [&image](std::size_t offset) {
        std::uint16_t value = 0;
        std::memcpy(&value, image.data() + offset, sizeof(value));
        return value;
    };
    auto read32 = [&image](std::size_t offset) {
        std::uint32_t value = 0;
        std::memcpy(&value, image.data() + offset, sizeof(value));
        return value;
    };
    auto read64 = [&image](std::size_t offset) {
        std::uint64_t value = 0;
        std::memcpy(&value, image.data() + offset, sizeof(value));
        return value;
    };
    auto write64 = [&image](std::size_t offset, std::uint64_t value) {
        std::memcpy(image.data() + offset, &value, sizeof(value));
    };
    if (image.size() < 0x100) {
        if (error != nullptr) {
            *error = "image too small";
        }
        return false;
    }
    const std::size_t pe = read32(0x3c);
    if (pe > image.size() - 0x100 || read32(pe) != 0x00004550u ||
        read16(pe + 24) != 0x020bu) {
        if (error != nullptr) {
            *error = "not a PE32+ image";
        }
        return false;
    }
    const std::uint64_t preferred = read64(pe + 24 + 24);
    const std::uint64_t delta = view_base - preferred;
    if (delta == 0) {
        return true;
    }
    const std::size_t directory = pe + 24 + 112 + 5 * 8;
    if (directory + 8 > image.size()) {
        if (error != nullptr) {
            *error = "missing relocation directory";
        }
        return false;
    }
    const std::uint32_t reloc_rva = read32(directory);
    const std::uint32_t reloc_size = read32(directory + 4);
    if (reloc_rva == 0 || reloc_size < 8 ||
        static_cast<std::uint64_t>(reloc_rva) + reloc_size > image.size()) {
        if (error != nullptr) {
            *error = "relocation directory outside image";
        }
        return false;
    }
    std::size_t cursor = 0;
    while (cursor < reloc_size) {
        if (reloc_size - cursor < 8) {
            if (error != nullptr) {
                *error = "trailing relocation bytes";
            }
            return false;
        }
        const std::size_t block = static_cast<std::size_t>(reloc_rva) + cursor;
        const std::uint32_t page = read32(block);
        const std::uint32_t block_size = read32(block + 4);
        if (block_size == 0) {
            break;
        }
        if (block_size < 8 || (block_size & 1u) != 0 || block_size > reloc_size - cursor) {
            if (error != nullptr) {
                *error = "malformed relocation block";
            }
            return false;
        }
        for (std::uint32_t offset = 8; offset + 2 <= block_size; offset += 2) {
            const std::uint16_t entry = read16(block + offset);
            const std::uint32_t type = entry >> 12;
            if (type == 0) {
                continue;
            }
            if (type != 10u) {
                if (error != nullptr) {
                    *error = "unsupported relocation type " + std::to_string(type);
                }
                return false;
            }
            const std::uint64_t target = static_cast<std::uint64_t>(page) + (entry & 0x0fffu);
            if (target + 8 > image.size()) {
                if (error != nullptr) {
                    *error = "relocation target outside image";
                }
                return false;
            }
            write64(static_cast<std::size_t>(target), read64(static_cast<std::size_t>(target)) + delta);
        }
        cursor += block_size;
    }
    return true;
}

// Harness-private NtContinue: reads the guest CONTEXT and asks the SIGSYS
// handler to overwrite the trapped register frame after dispatch returns.
std::uint64_t handle_nt_continue(windroid::SyscallCall& call) {
    const std::uint64_t context = call.arguments[0];
    if (context == 0 || (context & 7u) != 0) {
        return windroid::kStatusInvalidParameter;
    }
    const std::uintptr_t base = static_cast<std::uintptr_t>(context);
    PendingContinue pending{};
    for (int i = 0; i < 29; ++i) {
        std::memcpy(&pending.x[i], reinterpret_cast<const void*>(base + kCtxX0 + 8 * i), 8);
    }
    std::memcpy(&pending.x[29], reinterpret_cast<const void*>(base + kCtxX29), 8);
    std::memcpy(&pending.x[30], reinterpret_cast<const void*>(base + kCtxX30), 8);
    // On Windows ARM64 x18 is the platform register holding the TEB. Guest
    // CONTEXT blocks do not necessarily carry it, and the kernel restores the
    // TEB on context resume; never let NtContinue zero the platform register.
    pending.x[18] = g_process_teb;
    std::memcpy(&pending.sp, reinterpret_cast<const void*>(base + kCtxSp), 8);
    std::memcpy(&pending.pc, reinterpret_cast<const void*>(base + kCtxPc), 8);
    std::memcpy(&pending.cpsr, reinterpret_cast<const void*>(base + kCtxCpsr), 4);
    if (std::getenv("WN_TRACE_CONTINUE") != nullptr) {
        std::printf("[CONTINUE] pc=0x%llx sp=0x%llx lr=0x%llx x0=0x%llx x1=0x%llx x2=0x%llx x3=0x%llx\n",
                    static_cast<unsigned long long>(pending.pc),
                    static_cast<unsigned long long>(pending.sp),
                    static_cast<unsigned long long>(pending.x[30]),
                    static_cast<unsigned long long>(pending.x[0]),
                    static_cast<unsigned long long>(pending.x[1]),
                    static_cast<unsigned long long>(pending.x[2]),
                    static_cast<unsigned long long>(pending.x[3]));
        std::fflush(stdout);
    }
    pending.set = true;
    g_pending = pending;
    return windroid::kStatusSuccess;
}

// Minimal NtQueryInformationProcess for the bootstrap path. ntdll's
// RtlEncodePointer/RtlDecodePointer obtain a per-process cookie through
// ProcessCookie (36) on first use and raise an exception when the query fails;
// ProcessBasicInformation (0) is used by several RTL helpers as well.
std::uint64_t handle_query_information_process(windroid::SyscallCall& call) {
    const std::uint64_t process = call.arguments[0];
    const std::uint32_t info_class = static_cast<std::uint32_t>(call.arguments[1]);
    const std::uint64_t buffer = call.arguments[2];
    const std::uint64_t length = call.arguments[3];
    const std::uint64_t return_length = call.arguments[4];
    const bool diagnostic_empty_process =
        process == 0 && std::getenv("WN_BYPASS_SMSS_INIT") != nullptr;
    if (process != 0xFFFFFFFFFFFFFFFFull && !diagnostic_empty_process) {
        return windroid::kStatusInvalidHandle;
    }
    if (info_class == 0x24u) {  // ProcessCookie
        if (length < 4 || buffer == 0) {
            return windroid::kStatusInfoLengthMismatch;
        }
        const std::uint32_t cookie = 0x5A3C96E1u;
        std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(buffer)), &cookie, 4);
        if (return_length != 0) {
            const std::uint32_t written = 4;
            std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(return_length)),
                        &written, 4);
        }
        return windroid::kStatusSuccess;
    }
    if (info_class == 0u) {  // ProcessBasicInformation
        constexpr std::size_t kPbiSize = 48;
        if (length < kPbiSize || buffer == 0) {
            return windroid::kStatusInfoLengthMismatch;
        }
        std::byte raw[kPbiSize] = {};
        const std::uint64_t peb = g_process_peb;
        const std::uint64_t pid = 0x1000;
        const std::uint64_t parent = 0x4;
        std::memcpy(raw + 8, &peb, 8);
        const std::uint64_t affinity = 1;
        std::memcpy(raw + 16, &affinity, 8);
        std::memcpy(raw + 32, &pid, 8);
        std::memcpy(raw + 40, &parent, 8);
        std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(buffer)), raw, kPbiSize);
        if (return_length != 0) {
            const std::uint32_t written = static_cast<std::uint32_t>(kPbiSize);
            std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(return_length)),
                        &written, 4);
        }
        return windroid::kStatusSuccess;
    }
    if (info_class == 0x0Cu) {  // ProcessDefaultHardErrorMode
        // kernelbase's error-mode helpers round-trip a ULONG through this
        // class. A headless guest reports the default (no error dialog bits).
        if (length < 4 || buffer == 0) {
            return windroid::kStatusInfoLengthMismatch;
        }
        const std::uint32_t mode = 0;
        std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(buffer)), &mode, 4);
        if (return_length != 0) {
            const std::uint32_t written = 4;
            std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(return_length)),
                        &written, 4);
        }
        return windroid::kStatusSuccess;
    }
    return windroid::kStatusNotImplemented;
}

// ntdll extends its process TLS vector through
// NtSetInformationProcess(ProcessTlsInformation = 0x23). The probe has no
// per-thread Win32 TLS consumers yet, so accepting the (already validated by
// ntdll) request lets the loader finish publishing its TLS slots. Unknown
// classes still report STATUS_NOT_IMPLEMENTED.
std::uint64_t handle_set_information_process(windroid::SyscallCall& call) {
    const std::uint64_t process = call.arguments[0];
    const std::uint32_t info_class = static_cast<std::uint32_t>(call.arguments[1]);
    const std::uint64_t buffer = call.arguments[2];
    const std::uint64_t length = call.arguments[3];
    if (process != 0xFFFFFFFFFFFFFFFFull) {
        return windroid::kStatusInvalidHandle;
    }
    if (info_class == 0x23u && buffer != 0 && length >= 0x10) {
        return windroid::kStatusSuccess;
    }
    if (info_class == 0x0Cu && buffer != 0 && length >= 4) {
        // ProcessDefaultHardErrorMode: the guest is headless, accept the
        // update so kernelbase's old-mode save/restore round trip succeeds.
        return windroid::kStatusSuccess;
    }
    return windroid::kStatusNotImplemented;
}

// NtInitializeNlsFiles(PVOID *BaseAddress, PLARGE_INTEGER DefaultCasingTableSize,
//                      PVOID /*Reserved*/). kernelbase asks ntdll for the
// mapped locale.nls image during its first DLL initialization. The probe
// preloads the same file into a reserved guest range before entering ntdll.
std::uint64_t handle_initialize_nls_files(windroid::SyscallCall& call) {
    const std::uint64_t base_out = call.arguments[0];
    const std::uint64_t size_out = call.arguments[1];
    if (base_out == 0 || g_nls_base == 0 || g_nls_size == 0) {
        return windroid::kStatusNotImplemented;
    }
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(base_out)),
                &g_nls_base, 8);
    if (size_out != 0) {
        const std::uint64_t size = g_nls_size;
        std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(size_out)),
                    &size, 8);
    }
    return windroid::kStatusSuccess;
}

// Minimal volume information for redirected cmd output. Cmd/CreateFile probes
// FileFsDeviceInformation (class 4) to classify the new handle as a regular
// disk file; returning STATUS_NOT_IMPLEMENTED makes redirection fail.
std::uint64_t handle_query_volume_information_file(windroid::SyscallCall& call) {
    const std::uint64_t handle = call.arguments[0];
    const std::uint64_t iosb_ptr = call.arguments[1];
    const std::uint64_t buffer = call.arguments[2];
    const std::uint64_t length = call.arguments[3];
    const std::uint32_t info_class = static_cast<std::uint32_t>(call.arguments[4]);
    if (handle == 0xFFFFFFFFFFFFFFFFull || handle == 0xFFFFFFFFFFFFFFFEull) {
        return windroid::kStatusInvalidHandle;
    }
    if (iosb_ptr == 0) {
        return windroid::kStatusAccessViolation;
    }
    std::uint32_t info = 0;
    std::uint32_t status = windroid::kStatusNotImplemented;
    if (std::getenv("WN_DBG_FILE") != nullptr) {
        std::fprintf(stderr,
                     "[DBGVOL] handle=0x%llx class=%u length=%llu buffer=0x%llx iosb=0x%llx\n",
                     static_cast<unsigned long long>(handle),
                     static_cast<unsigned>(info_class),
                     static_cast<unsigned long long>(length),
                     static_cast<unsigned long long>(buffer),
                     static_cast<unsigned long long>(iosb_ptr));
    }
    if (info_class == 1u) {  // FileFsVolumeInformation
        // { VolumeCreationTime, VolumeSerialNumber, VolumeLabelLength,
        //   SupportsObjects, VolumeLabel[] }. cmd's dir asks for this on the
        // directory handle before enumerating entries.
        constexpr std::uint16_t kLabel[] = {u'W', u'i', u'n', u'D', u'r', u'o', u'i', u'd'};
        constexpr std::uint32_t kLabelBytes = sizeof(kLabel);
        constexpr std::uint32_t kHeaderBytes = 18u;
        if (buffer == 0 || length < kHeaderBytes + kLabelBytes) {
            status = windroid::kStatusInfoLengthMismatch;
        } else {
            std::uint8_t data[kHeaderBytes + kLabelBytes] = {};
            const std::uint64_t creation_time = 132223104000000000ull;
            const std::uint32_t serial = 0x57494E44u;  // 'WIND'
            // Match the shape returned by a real NTFS volume; cmd's dir
            // path expects SupportsObjects to be a BOOLEAN one byte removed
            // from the label array.
            const std::uint8_t supports_objects = 1;
            std::memcpy(data + 0, &creation_time, 8);
            std::memcpy(data + 8, &serial, 4);
            std::memcpy(data + 12, &kLabelBytes, 4);
            std::memcpy(data + 16, &supports_objects, 1);
            std::memcpy(data + kHeaderBytes, kLabel, kLabelBytes);
            std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(buffer)),
                        data, sizeof(data));
            info = static_cast<std::uint32_t>(sizeof(data));
            status = windroid::kStatusSuccess;
        }
    } else if (info_class == 4u) {  // FileFsDeviceInformation: {DeviceType, Characteristics}
        if (buffer == 0 || length < 8) {
            status = windroid::kStatusInfoLengthMismatch;
        } else {
            const std::uint32_t device_type = 7u;  // FILE_DEVICE_DISK
            // FILE_DEVICE_IS_MOUNTED | FILE_DEVICE_SECURE_OPEN, as returned
            // by NtQueryVolumeInformationFile on a mounted Windows volume.
            const std::uint32_t characteristics = 0x00020020u;
            std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(buffer)),
                        &device_type, 4);
            std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(buffer) + 4),
                        &characteristics, 4);
            info = 8;
            status = windroid::kStatusSuccess;
        }
    } else if (info_class == 5u) {  // FileFsAttributeInformation
        // { FileSystemAttributes, MaximumComponentNameLength,
        //   FileSystemNameLength, FileSystemName[] }. cmd.exe's dir queries
        // this before it opens the directory for enumeration.
        // Typical NTFS attribute mask (case-sensitive search, case
        // preservation, Unicode, ACLs, compression, named streams, ...).
        constexpr std::uint32_t kFsAttributes = 0x03E72EFFu;
        constexpr std::uint32_t kMaxComponent = 255u;
        constexpr std::uint32_t kNameBytes = 8u;
        if (buffer == 0 || length < 20) {
            status = windroid::kStatusInfoLengthMismatch;
        } else {
            std::uint8_t data[20] = {};
            std::memcpy(data + 0, &kFsAttributes, 4);
            std::memcpy(data + 4, &kMaxComponent, 4);
            std::memcpy(data + 8, &kNameBytes, 4);
            data[12] = 'N';
            data[13] = 0;
            data[14] = 'T';
            data[15] = 0;
            data[16] = 'F';
            data[17] = 0;
            data[18] = 'S';
            data[19] = 0;
            std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(buffer)),
                        data, sizeof(data));
            info = 20;
            status = windroid::kStatusSuccess;
        }
    }
    // IO_STATUS_BLOCK is 16 bytes on ARM64: an 8-byte status/pointer union
    // followed by an 8-byte Information field. Zero both fields in full so
    // no stale stack bytes survive in the upper halves; kernelbase's volume
    // wrappers treat Information as ULONG_PTR, not ULONG.
    std::uint8_t iosb[16] = {};
    std::uint64_t iosb_status = static_cast<std::uint64_t>(status);
    std::uint64_t iosb_information = static_cast<std::uint64_t>(info);
    std::memcpy(iosb + 0, &iosb_status, 8);
    std::memcpy(iosb + 8, &iosb_information, 8);
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(iosb_ptr)),
                iosb, sizeof(iosb));
    return status;
}

// NtDuplicateObject(SourceProcessHandle, SourceHandle, TargetProcessHandle,
//                   TargetHandle, DesiredAccess, HandleAttributes, Options)
// Handles same-process duplication for file, synthetic and section objects.
std::uint64_t handle_duplicate_object(windroid::SyscallCall& call) {
    const std::uint64_t source_process = call.arguments[0];
    const std::uint64_t source_handle = call.arguments[1];
    const std::uint64_t target_process = call.arguments[2];
    const std::uint64_t target_handle_out = call.arguments[3];
    const std::uint64_t duplicate_access = call.arguments[4];
    const std::uint64_t options = call.arguments[6];
    if (source_process != 0xFFFFFFFFFFFFFFFFull ||
        target_process != 0xFFFFFFFFFFFFFFFFull) {
        return windroid::kStatusInvalidHandle;
    }
    if (target_handle_out == 0) {
        return windroid::kStatusInvalidParameter;
    }
    // smss.exe creates its process-parameter section with
    // SEC_COMMIT|SEC_NO_CHANGE, maps it, then duplicates the section handle
    // into the target slot with DUPLICATE_CLOSE_SOURCE. Give the duplicate its
    // own section handle so mapping through the new value remains valid.
    if (g_state.kernel != nullptr) {
        std::uint64_t duplicate = 0;
        const std::uint32_t status =
            g_state.kernel->section_services().manager().duplicate_handle(
                source_handle, static_cast<std::uint32_t>(duplicate_access), &duplicate);
        if (status == windroid::kStatusSuccess) {
            std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(target_handle_out)),
                        &duplicate, 8);
            if ((options & 1u) != 0) {
                (void)g_state.kernel->section_services().manager().close_handle(source_handle);
            }
            return windroid::kStatusSuccess;
        }
        if (status != windroid::kStatusInvalidHandle) {
            return status;
        }
    }
    if (g_file_services == nullptr) {
        return windroid::kStatusInvalidParameter;
    }
    if (g_synthetic_handles.find(source_handle) != g_synthetic_handles.end()) {
        std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(target_handle_out)),
                    &source_handle, 8);
        ++g_synthetic_handle_refs[source_handle];
        return windroid::kStatusSuccess;
    }
    if (!g_file_services->handle_is_open(source_handle) &&
        g_file_handle_refs.find(source_handle) == g_file_handle_refs.end()) {
        return windroid::kStatusInvalidHandle;
    }
    const std::uint64_t duplicate = source_handle;
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(target_handle_out)),
                &duplicate, 8);
    ++g_file_handle_refs[source_handle];
    return windroid::kStatusSuccess;
}

// NtCreateIoCompletion(IoCompletionHandle, DesiredAccess, ObjectAttributes, Count)
std::uint64_t handle_create_io_completion(windroid::SyscallCall& call) {
    if (call.arguments[0] == 0) {
        return windroid::kStatusAccessViolation;
    }
    const std::uint64_t handle = make_synthetic_handle(1);
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(call.arguments[0])),
                &handle, sizeof(handle));
    return windroid::kStatusSuccess;
}

// NtCreateWorkerFactory(WorkerFactoryHandle, DesiredAccess, ObjectAttributes,
//   IoCompletionHandle, WorkerProcessHandle, StartRoutine, StartParameter,
//   MaxThreadCount, StackReserve, StackCommit)
std::uint64_t handle_create_worker_factory(windroid::SyscallCall& call) {
    if (call.arguments[0] == 0) {
        return windroid::kStatusAccessViolation;
    }
    const std::uint64_t handle = make_synthetic_handle(2);
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(call.arguments[0])),
                &handle, sizeof(handle));
    return windroid::kStatusSuccess;
}

// NtCreateWaitCompletionPacket(WaitCompletionPacketHandle, DesiredAccess,
//   ObjectAttributes)
std::uint64_t handle_create_wait_completion_packet(windroid::SyscallCall& call) {
    if (call.arguments[0] == 0) {
        return windroid::kStatusAccessViolation;
    }
    const std::uint64_t handle = make_synthetic_handle(3);
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(call.arguments[0])),
                &handle, sizeof(handle));
    return windroid::kStatusSuccess;
}

// NtCreateTimer2(TimerHandle, ObjectAttributes, TimerAttributes, TimerType, Reserved)
std::uint64_t handle_create_timer2(windroid::SyscallCall& call) {
    if (call.arguments[0] == 0) {
        return windroid::kStatusAccessViolation;
    }
    const std::uint64_t handle = make_synthetic_handle(4);
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(call.arguments[0])),
                &handle, sizeof(handle));
    return windroid::kStatusSuccess;
}

// NtAlpcCreatePort(PortHandle, ObjectAttributes, PortAttributes)
// smss.exe creates its local ALPC port before establishing the subsystem
// connection. No client can connect to the single-threaded prototype yet, so
// the port is a bookkeeping handle for now.
std::uint64_t handle_alpc_create_port(windroid::SyscallCall& call) {
    if (call.arguments[0] == 0) {
        return windroid::kStatusAccessViolation;
    }
    const std::uint64_t handle = make_synthetic_handle(5);
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(call.arguments[0])),
                &handle, sizeof(handle));
    return windroid::kStatusSuccess;
}

// NtSetInformationWorkerFactory(WorkerFactoryHandle, WorkerFactoryInformationClass,
//   WorkerFactoryInformation, WorkerFactoryInformationLength)
// Thread creation is not scheduled by the single-threaded prototype; accept
// the pool configuration so ntdll can finish initializing its object graph.
std::uint64_t handle_set_information_worker_factory(windroid::SyscallCall& call) {
    const std::uint64_t handle = call.arguments[0];
    const auto found = g_synthetic_handles.find(handle);
    if (found == g_synthetic_handles.end() || found->second != 2) {
        return windroid::kStatusInvalidHandle;
    }
    return windroid::kStatusSuccess;
}

// NtShutdownWorkerFactory(WorkerFactoryHandle, WorkerFactoryStack)
std::uint64_t handle_shutdown_worker_factory(windroid::SyscallCall& call) {
    const std::uint64_t handle = call.arguments[0];
    const auto found = g_synthetic_handles.find(handle);
    if (found == g_synthetic_handles.end() || found->second != 2) {
        return windroid::kStatusInvalidHandle;
    }
    return windroid::kStatusSuccess;
}

// NtAssociateWaitCompletionPacket(WaitCompletionPacketHandle, IoCompletionHandle,
//   TargetObjectHandle, KeyContext, ApcContext, IoStatus, IoStatusInformation)
std::uint64_t handle_associate_wait_completion_packet(windroid::SyscallCall& call) {
    const std::uint64_t packet = call.arguments[0];
    const std::uint64_t port = call.arguments[1];
    const auto packet_it = g_synthetic_handles.find(packet);
    const auto port_it = g_synthetic_handles.find(port);
    if (packet_it == g_synthetic_handles.end() || packet_it->second != 3 ||
        port_it == g_synthetic_handles.end() || port_it->second != 1) {
        return windroid::kStatusInvalidHandle;
    }
    return windroid::kStatusSuccess;
}

// NtCancelWaitCompletionPacket(WaitCompletionPacketHandle, Flags)
// Wait completion packets are bookkeeping objects in this single-threaded
// prototype: associating one never arms a real kernel wait, so cancellation
// completes synchronously. ntdll's TpReleaseWait requires SUCCESS (or
// PENDING/CANCELLED) and otherwise raises STATUS_INVALID_PARAMETER.
std::uint64_t handle_cancel_wait_completion_packet(windroid::SyscallCall& call) {
    const std::uint64_t packet = call.arguments[0];
    const std::uint64_t flags = call.arguments[1];
    const auto packet_it = g_synthetic_handles.find(packet);
    if (packet_it == g_synthetic_handles.end() || packet_it->second != 3) {
        return windroid::kStatusInvalidHandle;
    }
    if ((flags & ~1ull) != 0) {
        return windroid::kStatusInvalidParameter;
    }
    return windroid::kStatusSuccess;
}

// Refcount-aware NtClose paired with handle_duplicate_object. Normal handles
// go straight to the portable file service.
std::uint64_t handle_close_file(windroid::SyscallCall& call) {
    const std::uint64_t handle = call.arguments[0];
    const auto synthetic_alias = g_synthetic_handle_refs.find(handle);
    if (synthetic_alias != g_synthetic_handle_refs.end() && synthetic_alias->second > 0) {
        --synthetic_alias->second;
        if (synthetic_alias->second == 0) {
            g_synthetic_handle_refs.erase(synthetic_alias);
        }
        return windroid::kStatusSuccess;
    }
    if (g_synthetic_handles.erase(handle) != 0) {
        return windroid::kStatusSuccess;
    }
    const auto alias = g_file_handle_refs.find(handle);
    if (alias != g_file_handle_refs.end() && alias->second > 0) {
        --alias->second;
        if (alias->second == 0) {
            g_file_handle_refs.erase(alias);
        }
        return windroid::kStatusSuccess;
    }
    if (g_file_services == nullptr) {
        return windroid::kStatusNotImplemented;
    }
    // NtCreateMutant/NtCreateEvent above core's file service produce ordinary
    // small ObjectManager handles. The root probe replaces NtClose to track
    // synthetic and aliased file handles, so delegate the remaining kinds to
    // the kernel instead of dropping sync/section handles on the floor.
    if (g_state.kernel != nullptr) {
        const std::uint64_t status = g_state.kernel->close_handle(handle);
        if (status != windroid::kStatusInvalidHandle) {
            return status;
        }
    }
    return g_file_services->nt_close(call);
}

// smss.exe opens the Session Manager Environment key while setting up the
// subsystem process environment. The single-threaded prototype has no full
// registry hive yet; expose only that key as a synthetic handle so the
// optional MiniNT and SafeBoot probes report "not found" as on a normal retail
// boot. Other registry names are intentionally not fabricated.
std::uint64_t handle_open_key(windroid::SyscallCall& call) {
    const std::uint64_t out_pointer = call.arguments[0];
    const std::uint64_t object_attributes = call.arguments[2];
    if (out_pointer == 0 || object_attributes == 0) {
        return windroid::kStatusInvalidParameter;
    }
    std::uint64_t unicode = 0;
    std::uint64_t root_directory = 0;
    std::memcpy(&unicode, reinterpret_cast<const void*>(
                              static_cast<std::uintptr_t>(object_attributes + 16)), 8);
    std::memcpy(&root_directory, reinterpret_cast<const void*>(
                                       static_cast<std::uintptr_t>(object_attributes + 8)), 8);
    if (unicode == 0) {
        return windroid::kStatusObjectNameInvalid;
    }
    std::uint16_t length = 0;
    std::uint64_t buffer = 0;
    std::memcpy(&length, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(unicode)), 2);
    std::memcpy(&buffer, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(unicode + 8)), 8);
    if (buffer == 0 || length < 2 || (length & 1u) != 0 || length > 2048) {
        return windroid::kStatusObjectNameInvalid;
    }
    std::u16string name(static_cast<std::size_t>(length / 2), u'\0');
    std::memcpy(name.data(), reinterpret_cast<const void*>(static_cast<std::uintptr_t>(buffer)),
                length);
    for (char16_t& ch : name) {
        if (ch >= u'A' && ch <= u'Z') {
            ch = static_cast<char16_t>(ch + (u'a' - u'A'));
        }
    }
    if (std::getenv("WN_TRACE_REGISTRY") != nullptr) {
        std::string printable;
        printable.reserve(name.size());
        for (const char16_t ch : name) {
            printable.push_back(ch < 0x80 ? static_cast<char>(ch) : '?');
        }
        std::printf("[WNREG] NtOpenKey name='%s' access=0x%llx root=0x%llx\n", printable.c_str(),
                    static_cast<unsigned long long>(call.arguments[1]),
                    static_cast<unsigned long long>(root_directory));
        std::fflush(stdout);
    }
    constexpr std::u16string_view kSessionManagerKey =
        u"\\registry\\machine\\system\\currentcontrolset\\control\\session manager";
    constexpr std::u16string_view kEnvironmentKey =
        u"\\registry\\machine\\system\\currentcontrolset\\control\\session manager\\environment";
    constexpr std::u16string_view kMemoryManagementKey =
        u"\\registry\\machine\\system\\currentcontrolset\\control\\session manager\\memory management";
    constexpr std::u16string_view kDosDevicesKey =
        u"\\registry\\machine\\system\\currentcontrolset\\control\\session manager\\dos devices";
    constexpr std::u16string_view kKnownDllsKey =
        u"\\registry\\machine\\system\\currentcontrolset\\control\\session manager\\knowndlls";
    constexpr std::u16string_view kProcessor0Key =
        u"\\registry\\machine\\hardware\\description\\system\\centralprocessor\\0";
    std::uint32_t kind = 0;
    if (name == kSessionManagerKey) {
        // smss.exe queries Session Manager values through RtlQueryRegistryValuesEx.
        // The key exists on retail Windows; its values are queried individually.
        kind = 7;
    } else if (name == kEnvironmentKey) {
        kind = 6;
    } else if (name == u"environment" && root_directory != 0) {
        const auto parent = g_synthetic_handles.find(root_directory);
        if (parent != g_synthetic_handles.end() && parent->second == 7) {
            kind = 6;
        }
    } else if (name == kMemoryManagementKey) {
        kind = 8;
    } else if (name == u"memory management" && root_directory != 0) {
        // RtlQueryRegistryValuesEx opens this subkey relative to the Session
        // Manager handle after processing the Session Manager table.
        const auto parent = g_synthetic_handles.find(root_directory);
        if (parent != g_synthetic_handles.end() && parent->second == 7) {
            kind = 8;
        }
    } else if (name == kDosDevicesKey) {
        kind = 9;
    } else if (name == u"dos devices" && root_directory != 0) {
        const auto parent = g_synthetic_handles.find(root_directory);
        if (parent != g_synthetic_handles.end() && parent->second == 7) {
            kind = 9;
        }
    } else if (name == kKnownDllsKey) {
        kind = 10;
    } else if (name == u"knowndlls" && root_directory != 0) {
        const auto parent = g_synthetic_handles.find(root_directory);
        if (parent != g_synthetic_handles.end() && parent->second == 7) {
            kind = 10;
        }
    } else if (name == kProcessor0Key) {
        // smss.exe reads CPU description values after publishing its Session
        // Manager settings. Values are reported as absent so callers fall back
        // to their built-in defaults; the key itself must exist.
        kind = 27;
    } else if (name == u"subsystems" && root_directory != 0) {
        const auto parent = g_synthetic_handles.find(root_directory);
        if (parent != g_synthetic_handles.end() && parent->second == 7) {
            kind = 28;
        }
    } else {
        return windroid::kStatusObjectNameNotFound;
    }
    const std::uint64_t handle = make_synthetic_handle(kind);
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(out_pointer)),
                &handle, sizeof(handle));
    return windroid::kStatusSuccess;
}

// NtSetValueKey(KeyHandle, ValueName, TitleIndex, Type, Data, DataSize)
// The Environment key is a synthetic handle. Record a successful write for
// values such as NUMBER_OF_PROCESSORS; child-process environment construction
// is not modelled yet, so no hive persistence is claimed.
std::uint64_t handle_create_key(windroid::SyscallCall& call) {
    if (call.arguments[0] == 0 || call.arguments[2] == 0) {
        return windroid::kStatusInvalidParameter;
    }
    const std::u16string name = read_object_attributes_name(call.arguments[2]);
    if (std::getenv("WN_TRACE_REGISTRY") != nullptr) {
        std::string printable;
        printable.reserve(name.size());
        for (const char16_t ch : name) {
            printable.push_back(ch < 0x80 ? static_cast<char>(ch) : '?');
        }
        std::printf("[WNREG] NtCreateKey name='%s' access=0x%llx\n", printable.c_str(),
                    static_cast<unsigned long long>(call.arguments[1]));
        std::fflush(stdout);
    }
    const std::uint64_t handle = make_synthetic_handle(26);
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(call.arguments[0])),
                &handle, sizeof(handle));
    if (call.arguments[6] != 0) {
        const std::uint32_t disposition = 1;  // REG_CREATED_NEW_KEY
        std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(call.arguments[6])),
                    &disposition, sizeof(disposition));
    }
    return windroid::kStatusSuccess;
}

std::uint64_t handle_set_value_key(windroid::SyscallCall& call) {
    const auto key = g_synthetic_handles.find(call.arguments[0]);
    if (key == g_synthetic_handles.end() || !is_synthetic_registry_key(key->second)) {
        return windroid::kStatusInvalidHandle;
    }
    if (call.arguments[1] == 0 || call.arguments[3] == 0 || call.arguments[4] == 0) {
        return windroid::kStatusInvalidParameter;
    }
    return windroid::kStatusSuccess;
}

// NtDeleteValueKey(KeyHandle, ValueName)
std::uint64_t handle_delete_value_key(windroid::SyscallCall& call) {
    const auto key = g_synthetic_handles.find(call.arguments[0]);
    if (key == g_synthetic_handles.end() || !is_synthetic_registry_key(key->second)) {
        return windroid::kStatusInvalidHandle;
    }
    // The prototype never stores a pre-existing SAFEBOOT_OPTION value.
    return windroid::kStatusObjectNameNotFound;
}

// NtQueryValueKey(KeyHandle, ValueName, KeyValueInformationClass,
//                 KeyValueInformation, Length, ResultLength)
// The synthetic Session Manager key has no pre-existing values: report each
// name as not found so RtlQueryRegistryValuesEx applies the caller-supplied
// defaults instead of failing the whole query.
std::uint64_t handle_query_value_key(windroid::SyscallCall& call) {
    const auto key = g_synthetic_handles.find(call.arguments[0]);
    if (key == g_synthetic_handles.end() || !is_synthetic_registry_key(key->second)) {
        return windroid::kStatusInvalidHandle;
    }
    std::u16string name;
    if (call.arguments[1] != 0) {
        std::uint16_t length = 0;
        std::uint64_t buffer = 0;
        std::memcpy(&length, reinterpret_cast<const void*>(
                                  static_cast<std::uintptr_t>(call.arguments[1])), 2);
        std::memcpy(&buffer, reinterpret_cast<const void*>(
                                  static_cast<std::uintptr_t>(call.arguments[1] + 8)), 8);
        if (buffer != 0 && length >= 2 && length <= 2048 && (length & 1u) == 0) {
            name.resize(static_cast<std::size_t>(length / 2));
            std::memcpy(name.data(), reinterpret_cast<const void*>(
                                        static_cast<std::uintptr_t>(buffer)), length);
        }
    }
    if (std::getenv("WN_TRACE_REGISTRY") != nullptr) {
        std::string printable;
        printable.reserve(name.size());
        for (const char16_t ch : name) {
            printable.push_back(ch < 0x80 ? static_cast<char>(ch) : '?');
        }
        std::printf("[WNREG] NtQueryValueKey kind=%u name='%s'\n", key->second, printable.c_str());
        std::fflush(stdout);
    }
    if (key->second == 27) {
        // Only the values consumed by smss.exe's startup identity formatting
        // are synthesized. They are stable labels, not a claim to enumerate
        // the host CPU. All other processor values remain absent.
        std::u16string text;
        if (name == u"Identifier") {
            text = u"ARMv8 (64-bit) Family 8 Model 0 Stepping 0";
        } else if (name == u"VendorIdentifier") {
            text = u"ARM";
        } else if (name == u"ProcessorNameString") {
            text = u"WinDroid Virtual ARM64 Processor";
        }
        if (!text.empty()) {
            if (call.arguments[2] != 2) {  // KeyValuePartialInformation
                return windroid::kStatusInvalidInfoClass;
            }
            const std::uint32_t data_bytes =
                static_cast<std::uint32_t>((text.size() + 1) * sizeof(char16_t));
            const std::uint32_t total = 12 + data_bytes;
            if (call.arguments[5] != 0) {
                const std::uint32_t written = total;
                std::memcpy(reinterpret_cast<void*>(
                                static_cast<std::uintptr_t>(call.arguments[5])),
                            &written, sizeof(written));
            }
            if (call.arguments[3] == 0 || call.arguments[4] < total) {
                return windroid::kStatusBufferTooSmall;
            }
            std::byte header[12] = {};
            const std::uint32_t type = 1;  // REG_SZ
            std::memcpy(header + 4, &type, 4);
            std::memcpy(header + 8, &data_bytes, 4);
            std::memcpy(reinterpret_cast<void*>(
                            static_cast<std::uintptr_t>(call.arguments[3])),
                        header, sizeof(header));
            std::memcpy(reinterpret_cast<void*>(
                            static_cast<std::uintptr_t>(call.arguments[3] + 12)),
                        text.c_str(), data_bytes);
            return windroid::kStatusSuccess;
        }
    }
    return windroid::kStatusObjectNameNotFound;
}

// NtEnumerateValueKey(KeyHandle, Index, KeyValueInformationClass,
//                     KeyValueInformation, Length, ResultLength)
// The prototype's DOS Devices key is an empty sandbox namespace. A driver
// enumerating it must observe the ordinary end-of-enumeration warning, not
// an unimplemented syscall (which the real boot code treats as corruption).
std::uint64_t handle_enumerate_value_key(windroid::SyscallCall& call) {
    const auto key = g_synthetic_handles.find(call.arguments[0]);
    if (key == g_synthetic_handles.end() || !is_synthetic_registry_key(key->second)) {
        return windroid::kStatusInvalidHandle;
    }
    if (std::getenv("WN_TRACE_REGISTRY") != nullptr) {
        std::printf("[WNREG] NtEnumerateValueKey kind=%u index=%llu\n", key->second,
                    static_cast<unsigned long long>(call.arguments[1]));
        std::fflush(stdout);
    }
    return 0x8000001Au;  // STATUS_NO_MORE_ENTRIES
}

// The loader checks whether candidate DLLs exist with NtQueryAttributesFile.
// Answer from the same System32 directory that RealModuleLoader mapped. The
// probe's files are stored in lowercase, so fold the Win32 path's basename.
std::uint64_t handle_query_attributes_file(windroid::SyscallCall& call) {
    const std::uint64_t object_attributes = call.arguments[0];
    const std::uint64_t basic_info = call.arguments[1];
    if (object_attributes == 0 || basic_info == 0) {
        return windroid::kStatusInvalidParameter;
    }
    std::uint64_t unicode = 0;
    std::memcpy(&unicode, reinterpret_cast<const void*>(
                              static_cast<std::uintptr_t>(object_attributes + 16)), 8);
    if (unicode == 0) {
        return windroid::kStatusObjectNameInvalid;
    }
    std::uint16_t length = 0;
    std::uint64_t buffer = 0;
    std::memcpy(&length, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(unicode)), 2);
    std::memcpy(&buffer, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(unicode + 8)), 8);
    if (buffer == 0 || length < 2 || (length & 1u) != 0 || length > 2048) {
        return windroid::kStatusObjectNameInvalid;
    }
    // Windows UNICODE_STRING is UTF-16 while Android's wchar_t is 32-bit.
    std::u16string path(static_cast<std::size_t>(length / 2), u'\0');
    std::memcpy(path.data(), reinterpret_cast<const void*>(static_cast<std::uintptr_t>(buffer)),
                length);
    if (std::getenv("WN_DBG_FILE") != nullptr) {
        std::string printable;
        printable.reserve(path.size());
        for (const char16_t ch : path) {
            printable.push_back(ch < 0x80 ? static_cast<char>(ch) : '?');
        }
        std::fprintf(stderr, "[DBGFILE] NtQueryAttributesFile name='%s'\n", printable.c_str());
    }
    // Decode the UTF-16 path into UTF-8 and resolve it through the portable
    // filesystem backend, so directories, nested paths and the drive root all
    // answer from the staged host tree with case-insensitive lookup.
    std::string utf8;
    for (std::size_t i = 0; i < path.size(); ++i) {
        std::uint32_t cp = static_cast<std::uint16_t>(path[i]);
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < path.size()) {
            const std::uint32_t low = static_cast<std::uint16_t>(path[++i]);
            if (low >= 0xDC00 && low <= 0xDFFF) {
                cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
            }
        }
        if (cp < 0x80) {
            utf8.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            utf8.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            utf8.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            utf8.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            utf8.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            utf8.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            utf8.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            utf8.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            utf8.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            utf8.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }
    if (g_host_backend == nullptr) {
        return windroid::kStatusNotImplemented;
    }
    windroid::FilePath normalized;
    const std::uint32_t normalize_status =
        windroid::normalize_nt_path(utf8, windroid::FilePath{}, normalized);
    if (normalize_status != windroid::kStatusSuccess) {
        return normalize_status;
    }
    windroid::ResolvedPath resolved;
    const std::uint32_t resolve_status = g_host_backend->resolve(normalized, resolved);
    if (resolve_status != windroid::kStatusSuccess) {
        return resolve_status;
    }
    if (!resolved.exists) {
        return windroid::kStatusObjectNameNotFound;
    }
    std::byte raw[40] = {};
    std::uint32_t attributes = resolved.stat.attributes;
    if (resolved.is_directory) {
        attributes |= windroid::kFileAttributeDirectory;
    }
    if (attributes == 0) {
        attributes = windroid::kFileAttributeArchive;
    }
    std::int64_t creation = static_cast<std::int64_t>(resolved.stat.creation_time);
    std::int64_t access = static_cast<std::int64_t>(resolved.stat.last_access_time);
    std::int64_t write = static_cast<std::int64_t>(resolved.stat.last_write_time);
    std::int64_t change = static_cast<std::int64_t>(resolved.stat.change_time);
    std::memcpy(raw + 0, &creation, 8);
    std::memcpy(raw + 8, &access, 8);
    std::memcpy(raw + 16, &write, 8);
    std::memcpy(raw + 24, &change, 8);
    std::memcpy(raw + 32, &attributes, 4);
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(basic_info)), raw, sizeof(raw));
    return windroid::kStatusSuccess;
}

// NtAreMappedFilesTheSame(BaseAddress1, BaseAddress2) asks whether two mapped
// views refer to the same file. ntdll uses it while building its loader module
// list: when a KnownDll section is already mapped and the same DLL is then
// opened from disk, a successful answer lets the loader merge/discard the
// duplicate view instead of mapping and initializing the DLL twice. Returning
// NOT_IMPLEMENTED here caused kernelbase to be mapped at two bases and run its
// DllMain twice (the second copy then saw modified ProcessParameters). For the
// probe's laid-out SEC_IMAGE views, matching PE headers plus equal view
// geometry identify the same image; different images answer NOT_SAME_DEVICE.
std::uint64_t handle_are_mapped_files_the_same(windroid::SyscallCall& call) {
    const std::uint64_t first = call.arguments[0];
    const std::uint64_t second = call.arguments[1];
    windroid::SectionManager* const manager = g_view_watch.manager;
    constexpr std::uint32_t kStatusNotSameDevice = 0xC00000D4u;
    if (manager == nullptr) {
        return windroid::kStatusNotImplemented;
    }
    windroid::ViewInfo a;
    windroid::ViewInfo b;
    const std::uint32_t status_a = manager->query_view(first, a);
    const std::uint32_t status_b = manager->query_view(second, b);
    if (status_a != windroid::kStatusSuccess || status_b != windroid::kStatusSuccess) {
        return windroid::kStatusInvalidAddress;
    }
    if (first == second) {
        return windroid::kStatusSuccess;
    }
    // Two ranges of the same section object are trivially the same file.
    if (a.section_handle == b.section_handle && a.section_offset == b.section_offset) {
        return windroid::kStatusSuccess;
    }
    if (a.kind != windroid::SectionKind::Image || b.kind != windroid::SectionKind::Image ||
        a.size != b.size) {
        return kStatusNotSameDevice;
    }
    // File-backed and KnownDll section objects are distinct here even when
    // both carry the same image, so compare the laid-out PE headers. ntdll has
    // already compared the 48-byte optional header before calling us; checking
    // the full DOS/NT headers catches different images with coincidental size.
    constexpr std::size_t kHeaderBytes = 0x400;
    std::byte header_a[kHeaderBytes] = {};
    std::byte header_b[kHeaderBytes] = {};
    if (a.size < kHeaderBytes || b.size < kHeaderBytes) {
        return kStatusNotSameDevice;
    }
    if (manager->read_view_backing(a.base_address, 0, header_a, sizeof(header_a)) !=
            windroid::kStatusSuccess ||
        manager->read_view_backing(b.base_address, 0, header_b, sizeof(header_b)) !=
            windroid::kStatusSuccess) {
        return windroid::kStatusNotImplemented;
    }
    // Probe-only workaround: merging the file view into ntdll's KnownDll entry
    // leaves ntdll's loader work queue reprocessing the same load forever in
    // this synthetic environment. Let the loader keep the freshly created
    // file-backed view instead while the loader-list layout is unfinished.
    return kStatusNotSameDevice;
}

// The loader opens the \KnownDlls object directory during initialization.
// Return a probe-private directory handle; a later NtOpenSection with this
// handle as its RootDirectory resolves the section through the harness image
// set.
constexpr std::uint64_t kKnownDllsDirectoryHandle = 0x7F00D100ull;
std::uint64_t handle_open_directory_object(windroid::SyscallCall& call) {
    const std::uint64_t handle_pointer = call.arguments[0];
    if (handle_pointer == 0) {
        return windroid::kStatusInvalidParameter;
    }
    const std::u16string name = read_object_attributes_name(call.arguments[2]);
    trace_object_name("NtOpenDirectoryObject", name);
    const std::uint64_t handle =
        name == u"\\knowndlls" ? kKnownDllsDirectoryHandle : make_synthetic_handle(20);
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(handle_pointer)),
                &handle, sizeof(handle));
    return windroid::kStatusSuccess;
}

// smss.exe builds its session namespace at boot by creating directory and
// symbolic-link objects. The single-process prototype keeps their identities
// so handles can be closed coherently; lookup semantics are added as the
// guest actually exercises them.
std::uint64_t handle_create_directory_object(windroid::SyscallCall& call) {
    if (call.arguments[0] == 0) {
        return windroid::kStatusInvalidParameter;
    }
    trace_object_name("NtCreateDirectoryObject", read_object_attributes_name(call.arguments[2]));
    const std::uint64_t handle = make_synthetic_handle(20);
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(call.arguments[0])),
                &handle, sizeof(handle));
    return windroid::kStatusSuccess;
}

std::uint64_t handle_create_symbolic_link_object(windroid::SyscallCall& call) {
    if (call.arguments[0] == 0) {
        return windroid::kStatusInvalidParameter;
    }
    trace_object_name("NtCreateSymbolicLinkObject",
                      read_object_attributes_name(call.arguments[2]));
    const std::uint64_t handle = make_synthetic_handle(21);
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(call.arguments[0])),
                &handle, sizeof(handle));
    return windroid::kStatusSuccess;
}

// Named pipes live in the \Device\NamedPipe object namespace, not on the C:
// file backend. smss.exe creates a protected RPC pipe during boot; give it a
// host-owned pipe identity while every ordinary file open still goes through
// the real NtFileServices handler.
std::uint64_t handle_create_file_with_pipe(windroid::SyscallCall& call) {
    const std::u16string name = read_object_attributes_name(call.arguments[2]);
    const bool named_pipe = name.rfind(u"\\device\\namedpipe\\", 0) == 0;
    const bool mailslot = name.rfind(u"\\device\\mailslot\\", 0) == 0;
    if (named_pipe || mailslot) {
        trace_object_name(named_pipe ? "NtCreateFile(pipe)" : "NtCreateFile(mailslot)", name);
        if (call.arguments[0] == 0 || call.arguments[3] == 0) {
            return windroid::kStatusAccessViolation;
        }
        const std::uint64_t handle = make_synthetic_handle(named_pipe ? 22 : 23);
        std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(call.arguments[0])),
                    &handle, sizeof(handle));
        const std::uint64_t status = 0;
        const std::uint64_t information = 2;  // FILE_CREATED
        std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(call.arguments[3])),
                    &status, sizeof(status));
        std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(call.arguments[3] + 8)),
                    &information, sizeof(information));
        return windroid::kStatusSuccess;
    }
    if (g_file_services == nullptr) {
        return windroid::kStatusNotImplemented;
    }
    return g_file_services->nt_create_file(call);
}

// smss.exe also opens the NamedPipe device directory (for example while
// setting up its protected RPC endpoint). Keep that in the synthetic device
// namespace rather than asking the C: file backend to resolve a device path.
std::uint64_t handle_open_file_with_pipe(windroid::SyscallCall& call) {
    const std::u16string name = read_object_attributes_name(call.arguments[2]);
    if (name.rfind(u"\\device\\namedpipe", 0) == 0 ||
        name.rfind(u"\\device\\mailslot", 0) == 0) {
        trace_object_name("NtOpenFile(device)", name);
        if (call.arguments[0] == 0 || call.arguments[3] == 0) {
            return windroid::kStatusAccessViolation;
        }
        const std::uint64_t handle = make_synthetic_handle(24);
        std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(call.arguments[0])),
                    &handle, sizeof(handle));
        const std::uint64_t status = 0;
        const std::uint64_t information = 1;  // FILE_OPENED
        std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(call.arguments[3])),
                    &status, sizeof(status));
        std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(call.arguments[3] + 8)),
                    &information, sizeof(information));
        return windroid::kStatusSuccess;
    }
    if (g_file_services == nullptr) {
        return windroid::kStatusNotImplemented;
    }
    return g_file_services->nt_open_file(call);
}

std::uint64_t handle_open_process_token(windroid::SyscallCall& call) {
    if (call.arguments[2] == 0) {
        return windroid::kStatusAccessViolation;
    }
    const std::uint64_t handle = make_synthetic_handle(25);
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(call.arguments[2])),
                &handle, sizeof(handle));
    return windroid::kStatusSuccess;
}

// smss.exe applies a security descriptor to its protected RPC device
// directory after opening it. The synthetic namespace has no ACL enforcement
// yet, so accept the assignment for host-owned handles.
std::uint64_t handle_set_security_object(windroid::SyscallCall& call) {
    if (g_synthetic_handles.find(call.arguments[0]) == g_synthetic_handles.end()) {
        return windroid::kStatusInvalidHandle;
    }
    return windroid::kStatusSuccess;
}

std::uint64_t handle_adjust_privileges_token(windroid::SyscallCall& call) {
    const auto token = g_synthetic_handles.find(call.arguments[0]);
    if (token == g_synthetic_handles.end() || token->second != 25) {
        return windroid::kStatusInvalidHandle;
    }
    return windroid::kStatusSuccess;
}

std::uint64_t handle_initialize_registry(windroid::SyscallCall&) {
    return windroid::kStatusSuccess;
}

std::uint64_t handle_release_worker_factory_worker(windroid::SyscallCall& call) {
    const auto factory = g_synthetic_handles.find(call.arguments[0]);
    if (factory == g_synthetic_handles.end() || factory->second != 2) {
        return windroid::kStatusInvalidHandle;
    }
    return windroid::kStatusSuccess;
}

// NtWaitForMultipleObjects(HandleArray, WaitType, Alertable, Timeout).
// The portable core models single-object waiter semantics. smss startup uses
// a one-element wait on its signalled global event; delegate that shape to the
// core handler and leave multi-object waits explicitly unsupported.
std::uint64_t handle_wait_for_multiple_objects(windroid::SyscallCall& call) {
    const std::uint64_t handle_count = call.arguments[0];
    const std::uint64_t handles_pointer = call.arguments[1];
    const std::uint64_t wait_type = call.arguments[2];
    if (handle_count == 0 || handle_count > 64 || (wait_type & ~1ull) != 0) {
        return windroid::kStatusInvalidParameter;
    }
    if (handle_count != 1 || handles_pointer == 0 || g_syscall_table == nullptr) {
        return windroid::kStatusNotImplemented;
    }
    std::uint64_t handle = 0;
    std::memcpy(&handle, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(handles_pointer)),
                sizeof(handle));
    if (handle == 0 && std::getenv("WN_BYPASS_SMSS_INIT") != nullptr) {
        return windroid::kStatusSuccess;
    }
    const windroid::SyscallEntry* const single =
        g_syscall_table->find("NtWaitForSingleObject");
    if (single == nullptr || single->handler == nullptr) {
        return windroid::kStatusNotImplemented;
    }
    windroid::SyscallCall single_call{};
    single_call.arguments[0] = handle;
    single_call.arguments[1] = call.arguments[3];
    single_call.arguments[2] = call.arguments[4];
    return single->handler(single_call);
}

constexpr std::uint64_t kKnownDllPathLinkHandle = 0x7F00D200ull;
constexpr std::string_view kKnownDllPathTarget = "\\SystemRoot\\System32";
std::uint64_t handle_open_symbolic_link_object(windroid::SyscallCall& call) {
    const std::uint64_t handle_pointer = call.arguments[0];
    if (handle_pointer == 0) {
        return windroid::kStatusInvalidParameter;
    }
    const std::uint64_t handle = kKnownDllPathLinkHandle;
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(handle_pointer)),
                &handle, sizeof(handle));
    return windroid::kStatusSuccess;
}

std::uint64_t handle_query_symbolic_link_object(windroid::SyscallCall& call) {
    const std::uint64_t link_handle = call.arguments[0];
    const std::uint64_t target_pointer = call.arguments[1];
    const std::uint64_t return_length_pointer = call.arguments[2];
    if (link_handle != kKnownDllPathLinkHandle || target_pointer == 0) {
        return windroid::kStatusInvalidHandle;
    }
    std::uint16_t length = 0;
    std::uint16_t maximum_length = 0;
    std::uint64_t buffer = 0;
    std::memcpy(&length, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(target_pointer)), 2);
    std::memcpy(&maximum_length,
                reinterpret_cast<const void*>(static_cast<std::uintptr_t>(target_pointer + 2)), 2);
    std::memcpy(&buffer,
                reinterpret_cast<const void*>(static_cast<std::uintptr_t>(target_pointer + 8)), 8);
    (void)length;
    const std::uint32_t needed = static_cast<std::uint32_t>(kKnownDllPathTarget.size() * 2);
    if (return_length_pointer != 0) {
        const std::uint32_t reported = needed;
        std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(return_length_pointer)),
                    &reported, 4);
    }
    if (maximum_length < needed || buffer == 0) {
        return windroid::kStatusBufferTooSmall;
    }
    char16_t wide[32] = {};
    for (std::size_t i = 0; i < kKnownDllPathTarget.size(); ++i) {
        wide[i] = static_cast<char16_t>(static_cast<unsigned char>(kKnownDllPathTarget[i]));
    }
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(buffer)), wide, needed);
    const std::uint16_t new_length = static_cast<std::uint16_t>(needed);
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(target_pointer)),
                &new_length, 2);
    return windroid::kStatusSuccess;
}

// KnownDlls sections are created on demand from the same read-only image
// files that RealModuleLoader mapped. NtOpenSection with the probe-private
// directory handle is routed here by SectionServicesOptions::open_resolver.
struct KnownDllSections {
    windroid::SectionManager* manager = nullptr;
    const std::unordered_map<std::string, std::vector<std::byte>>* files = nullptr;
};

std::uint32_t resolve_known_dll_section(void* context, std::uint64_t root_directory,
                                        std::u16string_view name,
                                        std::uint32_t desired_access,
                                        std::uint64_t* handle) {
    KnownDllSections* known = static_cast<KnownDllSections*>(context);
    if (known == nullptr || known->manager == nullptr || known->files == nullptr ||
        handle == nullptr || root_directory != kKnownDllsDirectoryHandle) {
        return windroid::kStatusInvalidHandle;
    }
    std::string ascii;
    ascii.reserve(name.size());
    for (char16_t c : name) {
        if (c > 0x7F) {
            return windroid::kStatusObjectNameNotFound;
        }
        ascii.push_back(static_cast<char>(c));
    }
    const std::string key = windroid::RealModuleLoader::normalize_module_name(ascii);
    const std::u16string section_name(key.begin(), key.end());
    if (known->manager->open_section(section_name, desired_access, handle) ==
        windroid::kStatusSuccess) {
    std::printf("[INFO] KnownDlls reopened section '%s'\n", key.c_str());
        return windroid::kStatusSuccess;
    }
    const auto found = known->files->find(key);
    if (found == known->files->end()) {
        return windroid::kStatusObjectNameNotFound;
    }
    windroid::PeLoadError layout_error = windroid::PeLoadError::None;
    const auto parsed = windroid::PeExecutable::parse(found->second, &layout_error);
    std::vector<std::byte> laid_out;
    if (!parsed || !parsed->layout(laid_out, &layout_error)) {
        std::printf("[FAIL] KnownDlls layout '%s' failed (%d)\n", key.c_str(),
                    static_cast<int>(layout_error));
        return windroid::kStatusInvalidParameter;
    }
    std::vector<std::uint8_t> section_image(laid_out.size());
    std::memcpy(section_image.data(), laid_out.data(), laid_out.size());
    const std::uint32_t created = known->manager->create_file_section(
        section_image,
        0, 0, windroid::section_abi::kPageExecuteWriteCopy,
        windroid::section_abi::kSecImage, handle, section_name);
    std::printf("[INFO] KnownDlls create section '%s' size=0x%zx status=0x%x\n", key.c_str(),
                section_image.size(), created);
    return created;
}

// Bridges NtCreateSection(FileHandle != NULL) to the probe's open file table.
struct SectionFileContext {
    windroid::NtFileServices* files = nullptr;
};

std::uint32_t resolve_section_file(void* context, std::uint64_t file_handle,
                                   std::vector<std::uint8_t>& contents) {
    auto* const bridge = static_cast<SectionFileContext*>(context);
    if (bridge == nullptr || bridge->files == nullptr) {
        return windroid::kStatusInvalidHandle;
    }
    return bridge->files->read_file_contents(file_handle, contents);
}

// Address-space backed memory view for the NtCreateUserProcess decode gate.
// The gate only reads committed, readable guest pages and checks that output
// buffers are writable; it never writes through this interface. Reading is
// gated on the portable AddressSpace model so a bad guest pointer is rejected
// with STATUS_ACCESS_VIOLATION instead of faulting the host process.
class HostProcessCreationMemory final : public windroid::ProcessCreationMemory {
public:
    explicit HostProcessCreationMemory(windroid::NtKernel* kernel) : kernel_(kernel) {}

    bool readable(std::uint64_t address, std::size_t size) const override {
        return check(address, size, false);
    }

    bool writable(std::uint64_t address, std::size_t size) const override {
        return check(address, size, true);
    }

    bool read(std::uint64_t address, void* destination, std::size_t size) const override {
        if (!readable(address, size)) {
            return false;
        }
        if (size != 0) {
            std::memcpy(destination,
                        reinterpret_cast<const void*>(static_cast<std::uintptr_t>(address)), size);
        }
        return true;
    }

private:
    bool check(std::uint64_t address, std::size_t size, bool for_write) const {
        if (kernel_ == nullptr || size == 0) {
            return false;
        }
        const windroid::AddressSpace& space = kernel_->address_space();
        const windroid::AddressSpaceConfig& config = space.config();
        // Use the address space's own user bounds and guard against overflow
        // when checking [address, address + size).
        if (address < config.minimum_address || address >= config.limit_address ||
            static_cast<std::uint64_t>(size) > config.limit_address - address) {
            return false;
        }
        const std::uint64_t end = address + static_cast<std::uint64_t>(size);
        std::uint64_t cursor = address;
        while (cursor < end) {
            windroid::MemoryInfo info{};
            if (space.query(cursor, info) != windroid::kStatusSuccess ||
                info.state != windroid::RegionState::Commit) {
                return false;
            }
            // Guard pages raise on any access whatever their base protection;
            // the portable predicate also rejects NOACCESS / execute-only for
            // reads and read-only protections for writes.
            if (for_write ? !windroid::protection_allows_write(info.protection)
                          : !windroid::protection_allows_read(info.protection)) {
                return false;
            }
            const std::uint64_t region_end = info.base + info.region_size;
            if (region_end <= cursor) {
                return false;
            }
            cursor = region_end < end ? region_end : end;
        }
        return true;
    }

    windroid::NtKernel* kernel_ = nullptr;
};

// NtCreateUserProcess: fail-closed decode gate (M1). Real process creation
// still needs the process/thread/section/loader/token semantics tracked in
// docs/research/smss-boot-map.md, so this handler only decodes the 11-argument
// request (x0..x7 plus the stack-passed x8..x10) and always answers
// STATUS_NOT_IMPLEMENTED for a well-formed request. Malformed pointers or
// structures are reported as STATUS_ACCESS_VIOLATION /
// STATUS_INVALID_PARAMETER by the portable decoder. It never writes guest
// memory: ProcessHandle/ThreadHandle and the client-id/image-info outputs are
// untouched. Set WN_TRACE_CREATE_DECODE=1 to print the decoded live request.
std::uint64_t handle_create_user_process(windroid::SyscallCall& call) {
    windroid::NtCreateUserProcessArguments args{};
    args.process_handle = call.arguments[0];
    args.thread_handle = call.arguments[1];
    args.process_desired_access = call.arguments[2];
    args.thread_desired_access = call.arguments[3];
    args.process_object_attributes = call.arguments[4];
    args.thread_object_attributes = call.arguments[5];
    args.process_flags = static_cast<std::uint32_t>(call.arguments[6]);
    args.thread_flags = static_cast<std::uint32_t>(call.arguments[7]);

    // The ARM64 11-argument ABI passes ProcessParameters, CreateInfo and
    // AttributeList in x8..x10, i.e. in three consecutive words at SP.
    HostProcessCreationMemory memory(g_state.kernel);
    std::uint64_t stack_arguments[3] = {};
    const std::uint64_t sp = g_dispatch_guest_sp;
    if (sp != 0 && memory.readable(sp, sizeof(stack_arguments))) {
        std::memcpy(stack_arguments,
                    reinterpret_cast<const void*>(static_cast<std::uintptr_t>(sp)),
                    sizeof(stack_arguments));
        args.process_parameters = stack_arguments[0];
        args.create_info = stack_arguments[1];
        args.attribute_list = stack_arguments[2];
        args.stack_arguments_readable = true;
    } else {
        args.stack_arguments_readable = false;
    }

    const windroid::NtCreateUserProcessDecode result =
        windroid::decode_nt_create_user_process(args, memory);
    if (g_trace_create_decode) {
        const std::string text = windroid::format_nt_create_user_process_decode(result);
        std::printf("%s\n", text.c_str());
        std::fflush(stdout);
    }
    return result.status;
}

}  // namespace

extern "C" void wnrealinit_sigsys_handler(int signal_number, siginfo_t* info,
                                          void* raw_context) noexcept {
    (void)signal_number;
    // The guest runs with x18 = Windows TEB. Host C++/Bionic code must run with
    // the host platform register value; frame.x[18] still carries the guest TEB
    // and restore_ucontext() writes it back so rt_sigreturn resumes the guest.
    wn_restore_host_x18();
    HandlerState& state = g_state;
    if (!state.armed || state.kernel == nullptr || info == nullptr || raw_context == nullptr) {
        state.bad_traps = state.bad_traps + 1;
        if (state.armed) {
            siglongjmp(g_exit_env, 1);
        }
        return;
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
        state.bad_traps = state.bad_traps + 1;
        siglongjmp(g_exit_env, 1);
    }

    frame.pc = svc_pc;
    const std::uint64_t caller_lr = frame.x[30];
    static std::uint64_t watched_cookie = 0x2b992ddfa232ull;
    const auto check_cookie = [&](const char* where) {
        if (!g_verbose) {
            return;
        }
        const std::uint64_t now = *reinterpret_cast<const volatile std::uint64_t*>(0x14007c000ull);
        if (now != watched_cookie) {
            char cookie_buf[128];
            const int cookie_n = std::snprintf(
                cookie_buf, sizeof(cookie_buf),
                "WNCOOKIE %s event=%llu value=0x%llx\n", where,
                static_cast<unsigned long long>(state.event_count),
                static_cast<unsigned long long>(now));
            if (cookie_n > 0) {
                ::write(2, cookie_buf, static_cast<std::size_t>(cookie_n));
            }
            watched_cookie = now;
        }
    };
    check_cookie("entry");
    const std::uint64_t first_arg = frame.x[0];
    const std::uint64_t second_arg = frame.x[1];
    const std::uint64_t third_arg = frame.x[2];
    const std::uint64_t fourth_arg = frame.x[3];
    const std::uint64_t fifth_arg = frame.x[4];
    const std::uint64_t sixth_arg = frame.x[5];
    const std::uint64_t seventh_arg = frame.x[6];
    const std::uint64_t eighth_arg = frame.x[7];
    const std::uint64_t caller_sp = frame.sp;
    g_dispatch_guest_sp = caller_sp;
    const TrapOutcome outcome = state.kernel->dispatch(frame, instruction);
    if (g_view_watch.pending != 0) {
        g_view_watch.pending = 0;
        const std::uint64_t view_base = g_view_watch.base;
        const std::uint64_t view_size = g_view_watch.size;
        bool materialized = false;
        if (g_view_watch.manager != nullptr && g_view_watch.memory != nullptr &&
            view_size != 0 && view_size <= (std::uint64_t{1} << 30)) {
            std::vector<std::uint8_t> backing(static_cast<std::size_t>(view_size), 0);
            std::string materialize_error;
            const std::uint32_t read_status = g_view_watch.manager->read_view_backing(
                view_base, 0, backing.data(), backing.size());
            const bool is_image =
                g_view_watch.kind == static_cast<std::uint32_t>(windroid::SectionKind::Image);
            bool view_ready = read_status == windroid::kStatusSuccess;
            if (view_ready && is_image) {
                view_ready = relocate_mapped_image(backing, view_base, &materialize_error) &&
                    [&]() {
                    // WinDroid has no ConDrv console host. kernelbase selects
                    // its pseudo-console connection path when ConsoleHandle is
                    // zero here; select the ordinary "no console" (-1) fallback
                    // instead, leaving the surrounding initialization intact.
                    if (backing.size() >= 0xd3a78) {
                        std::uint32_t insn = 0;
                        std::memcpy(&insn, backing.data() + 0xd3a74, sizeof(insn));
                        if (insn == 0xF9400A81u) {
                            const std::uint32_t mov_x1_minus_one = 0x92800001u;
                            std::memcpy(backing.data() + 0xd3a74, &mov_x1_minus_one,
                                        sizeof(mov_x1_minus_one));
                            if (g_verbose) {
                                std::printf("[INFO] kernelbase console handle forced -1 at view 0x%llx\n",
                                            static_cast<unsigned long long>(view_base));
                            }
                        }
                    }
                    // ucrtbase reads the privileged
                    // CurrentEL system register during CPU feature probing.
                    // On Android this raises SIGILL; take its EL0 fallback path.
                    const std::size_t patched =
                        patch_currentel_probes(backing.data(), backing.size());
                    if (g_verbose && patched != 0) {
                        {
                            std::printf("[INFO] CurrentEL probes patched=%zu at view 0x%llx\n",
                                        patched, static_cast<unsigned long long>(view_base));
                        }
                    }
                    return g_view_watch.memory->write_bytes(
                        view_base, backing.data(), backing.size(), &materialize_error);
                }();
            } else if (view_ready) {
                // File-backed (non-image) views already contain the raw bytes
                // read from the backing file; no relocation applies.
                materialized = g_view_watch.memory->write_bytes(
                    view_base, backing.data(), backing.size(), &materialize_error);
                view_ready = materialized;
            }
            if (view_ready && is_image) {
                materialized = true;
            }
            if (materialized && is_image) {
                state.kernel->register_loaded_image(view_base, view_size);
                if (const char* trap_abs = std::getenv("WN_TRAP_ABS"); trap_abs != nullptr) {
                    const std::uint64_t trap_address = std::strtoull(trap_abs, nullptr, 0);
                    if (trap_address >= view_base && trap_address + 4 <= view_base + view_size) {
                        const std::uint32_t brk = 0xD43E0000u | ((0x777u & 0xFFFFu) << 5);
                        std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(trap_address)),
                                    &brk, sizeof(brk));
                        char trap_buf[128];
                        const int trap_n = std::snprintf(
                            trap_buf, sizeof(trap_buf),
                            "[INFO] diagnostic breakpoint at 0x%llx\n",
                            static_cast<unsigned long long>(trap_address));
                        if (trap_n > 0) {
                            ::write(2, trap_buf, static_cast<std::size_t>(trap_n));
                        }
                    }
                }
            }
            if (!materialized && !materialize_error.empty()) {
                char fail_buf[160];
                const int fail_n = std::snprintf(fail_buf, sizeof(fail_buf),
                                                 "[FAIL] view materialize: %s\n",
                                                 materialize_error.c_str());
                if (fail_n > 0) {
                    ::write(2, fail_buf, static_cast<std::size_t>(fail_n));
                }
            }
        }
        if (!materialized) {
            state.materialize_failures = state.materialize_failures + 1;
            char materialize_buf[192];
            const int materialize_n = std::snprintf(
                materialize_buf, sizeof(materialize_buf),
                "[FAIL] materialize view base=0x%llx size=0x%llx kind=%u\n",
                static_cast<unsigned long long>(view_base),
                static_cast<unsigned long long>(view_size),
                static_cast<unsigned>(g_view_watch.kind));
            if (materialize_n > 0) {
                ::write(2, materialize_buf, static_cast<std::size_t>(materialize_n));
            }
        }
    }
    check_cookie("exit");
    if (!outcome.is_svc || outcome.result != frame.x[0]) {
        state.bad_outcomes = state.bad_outcomes + 1;
    }
    const std::uint64_t event = state.event_count;
    if (event < static_cast<std::uint64_t>(kMaxEvents)) {
        state.services[event] = outcome.service;
        state.results[event] = frame.x[0];
        state.callers[event] = caller_lr;
        state.arg0s[event] = first_arg;
        state.arg1s[event] = second_arg;
        state.arg2s[event] = third_arg;
        state.arg3s[event] = fourth_arg;
        state.arg4s[event] = fifth_arg;
        state.arg5s[event] = sixth_arg;
        state.arg6s[event] = seventh_arg;
        state.arg7s[event] = eighth_arg;
        state.stacks[event] = caller_sp;
        const auto* words = reinterpret_cast<const std::uint64_t*>(
            static_cast<std::uintptr_t>(caller_sp));
        const int requested_words =
            std::getenv("WN_DEEP_STACK") != nullptr ? HandlerState::kCapturedStackWords : 16;
        for (int word = 0; word < requested_words; ++word) {
            // Diagnostics must not read past the top of the guest stack: the
            // signal handler runs in the host process and an over-read there
            // would fault the emulator rather than the guest.
            if (caller_sp + static_cast<std::uint64_t>(word + 1) * sizeof(std::uint64_t) > 0x7FFC0000ull) {
                break;
            }
            state.stack_words[event][word] = words[word];
        }
        if (g_verbose && event == 60) {
            for (int base = 0; base < 64; base += 8) {
                char stack_dump[192];
                const int stack_n = std::snprintf(
                    stack_dump, sizeof(stack_dump),
                    "WNSTACK60 +%02x: %016llx %016llx %016llx %016llx %016llx %016llx %016llx %016llx\n",
                    base * 8,
                    static_cast<unsigned long long>(words[base + 0]),
                    static_cast<unsigned long long>(words[base + 1]),
                    static_cast<unsigned long long>(words[base + 2]),
                    static_cast<unsigned long long>(words[base + 3]),
                    static_cast<unsigned long long>(words[base + 4]),
                    static_cast<unsigned long long>(words[base + 5]),
                    static_cast<unsigned long long>(words[base + 6]),
                    static_cast<unsigned long long>(words[base + 7]));
                if (stack_n > 0) {
                    ::write(2, stack_dump, static_cast<std::size_t>(stack_n));
                }
            }
        }
        if (g_verbose && event >= 95 && event < 133 && second_arg >= 0x10000 && third_arg >= 0x10000) {
            std::uint64_t v1 = 0;
            std::uint64_t v2 = 0;
            std::memcpy(&v1, reinterpret_cast<const void*>(second_arg), sizeof(v1));
            std::memcpy(&v2, reinterpret_cast<const void*>(third_arg), sizeof(v2));
            char line[256];
            const int n = std::snprintf(line, sizeof(line),
                                        "WNADD %llu *x1=0x%llx *x2=0x%llx ret=0x%llx\n",
                                        static_cast<unsigned long long>(event),
                                        static_cast<unsigned long long>(v1),
                                        static_cast<unsigned long long>(v2),
                                        static_cast<unsigned long long>(frame.x[0]));
            if (n > 0) {
                ::write(2, line, static_cast<std::size_t>(n));
            }
        }
        if (g_verbose && event == 134 && first_arg >= 0x10000) {
            std::uint64_t name_ptr = 0;
            std::memcpy(&name_ptr, reinterpret_cast<const void*>(first_arg + 0x10),
                        sizeof(name_ptr));
            if (name_ptr >= 0x10000) {
                std::uint16_t name_len = 0;
                std::uint64_t buffer = 0;
                std::memcpy(&name_len, reinterpret_cast<const void*>(name_ptr), sizeof(name_len));
                std::memcpy(&buffer, reinterpret_cast<const void*>(name_ptr + 8),
                            sizeof(buffer));
                char path[260] = {};
                if (buffer >= 0x10000 && name_len < 500) {
                    for (std::uint16_t i = 0; i < name_len / 2 && i < 250; ++i) {
                        std::uint16_t c = 0;
                        std::memcpy(&c, reinterpret_cast<const void*>(buffer + i * 2), 2);
                        path[i] = c < 128 ? static_cast<char>(c) : '?';
                    }
                }
                char line[352];
                const int n = std::snprintf(line, sizeof(line), "WNATTR path='%s'\n", path);
                if (n > 0) {
                    ::write(2, line, static_cast<std::size_t>(n));
                }
            }
        }
        state.event_count = event + 1;
        if (g_trace_svc) {
            char trace[400];
            const int n = std::snprintf(
                trace, sizeof(trace),
                "WNTRACE %llu ssn=0x%x -> 0x%llx lr=0x%llx x0=0x%llx x1=0x%llx x2=0x%llx x3=0x%llx x4=0x%llx\n",
                static_cast<unsigned long long>(event),
                static_cast<unsigned>(state.services[event]),
                static_cast<unsigned long long>(frame.x[0]),
                static_cast<unsigned long long>(caller_lr),
                static_cast<unsigned long long>(first_arg),
                static_cast<unsigned long long>(second_arg),
                static_cast<unsigned long long>(third_arg),
                static_cast<unsigned long long>(fourth_arg),
                static_cast<unsigned long long>(fifth_arg));
            if (n > 0) {
                ::write(2, trace, static_cast<std::size_t>(n));
            }
            if (const char* const dump_at = std::getenv("WN_TRACE_STACK_AT");
                dump_at != nullptr &&
                event == static_cast<std::uint64_t>(std::strtoull(dump_at, nullptr, 0))) {
                for (int word = 0; word < HandlerState::kCapturedStackWords; ++word) {
                    char stack_line[96];
                    const int stack_n = std::snprintf(
                        stack_line, sizeof(stack_line), "WNTRACE_STACK +%03x: %016llx\n",
                        word * 8,
                        static_cast<unsigned long long>(state.stack_words[event][word]));
                    if (stack_n > 0) {
                        ::write(2, stack_line, static_cast<std::size_t>(stack_n));
                    }
                }
                std::uint64_t frame = state.stack_words[event][0];
                for (int depth = 0; depth < 24 && frame >= 0x7FF00000ull &&
                                    frame + 16 <= 0x7FFC0000ull;
                     ++depth) {
                    std::uint64_t next = 0;
                    std::uint64_t saved_lr = 0;
                    std::memcpy(&next, reinterpret_cast<const void*>(frame), 8);
                    std::memcpy(&saved_lr, reinterpret_cast<const void*>(frame + 8), 8);
                    char frame_line[128];
                    const int frame_n = std::snprintf(
                        frame_line, sizeof(frame_line),
                        "WNTRACE_FRAME %d fp=0x%llx next=0x%llx lr=0x%016llx\n", depth,
                        static_cast<unsigned long long>(frame),
                        static_cast<unsigned long long>(next),
                        static_cast<unsigned long long>(saved_lr));
                    if (frame_n > 0) {
                        ::write(2, frame_line, static_cast<std::size_t>(frame_n));
                    }
                    if (next <= frame) {
                        break;
                    }
                    frame = next;
                }
            }
        }
    }

    if (state.kernel->termination_requested()) {
        siglongjmp(g_exit_env, 1);
    }
    if (g_pending.set) {
        PendingContinue pending = g_pending;
        g_pending.set = false;
        for (int i = 0; i < 31; ++i) {
            frame.x[i] = pending.x[i];
        }
        frame.sp = pending.sp;
        frame.pc = pending.pc;
        frame.pstate = pending.cpsr;
        state.continuations = state.continuations + 1;
    }
    windroid::host::restore_ucontext(frame, *context);
}
extern "C" void wnrealinit_sigsys_handler(int signal_number, siginfo_t* info,
                                          void* raw_context) noexcept;
extern "C" void wnrealinit_crash_handler(int signal_number, siginfo_t* info,
                                         void* raw_context) noexcept {
    wn_restore_host_x18();
    HandlerState& state = g_state;
    // Snapshot the interrupted register state before any C code or syscall
    // clobbers caller-saved registers.
    TrapFrame trapped{};
    const bool have_frame = raw_context != nullptr;
    if (have_frame) {
        windroid::host::capture_ucontext(*static_cast<ucontext_t*>(raw_context), trapped);
    }
    if (signal_number == SIGTRAP) {
        static volatile std::sig_atomic_t trap_entries = 0;
        trap_entries = trap_entries + 1;
        if (trap_entries <= g_trap_skip) {
            trapped.pc += 4;
            if (have_frame) {
                windroid::host::restore_ucontext(trapped, *static_cast<ucontext_t*>(raw_context));
            }
            return;
        }
        if (trap_entries < 4) {
            const auto readable = [&](std::uint64_t address, std::uint64_t span) {
                if (address < 0x10000u || address > 0x7fffffffffffu || span > 0x1000u ||
                    address + span < address) {
                    return false;
                }
                windroid::MemoryInfo info{};
                return state.kernel->address_space().query(address, info) ==
                           windroid::kStatusSuccess &&
                       info.state == windroid::RegionState::Commit &&
                       (info.protection & 0xEEu) != 0;
            };
            const int armed = state.armed ? 1 : 0;
            char buf[160];
            const int n = std::snprintf(buf, sizeof(buf),
                "WNTRAP entry=%d armed=%d pc=0x%llx lr=0x%llx sp=0x%llx x0=0x%llx x1=0x%llx x2=0x%llx x3=0x%llx\n",
                static_cast<int>(trap_entries), armed,
                static_cast<unsigned long long>(trapped.pc),
                static_cast<unsigned long long>(trapped.x[30]),
                static_cast<unsigned long long>(trapped.sp),
                static_cast<unsigned long long>(trapped.x[0]),
                static_cast<unsigned long long>(trapped.x[1]),
                static_cast<unsigned long long>(trapped.x[2]),
                static_cast<unsigned long long>(trapped.x[3]));
            if (n > 0) {
                ::write(2, buf, static_cast<std::size_t>(n));
            }
            if (readable(trapped.x[1], 0x40u)) {
                const auto base = static_cast<std::uintptr_t>(trapped.x[1]);
                std::uint32_t magic = 0;
                std::uint32_t lfanew = 0;
                std::uint32_t pe_sig = 0;
                std::memcpy(&magic, reinterpret_cast<const void*>(base), 4);
                std::memcpy(&lfanew, reinterpret_cast<const void*>(base + 0x3c), 4);
                if (lfanew < 0x10000000u && readable(trapped.x[1] + lfanew, 4u)) {
                    std::memcpy(&pe_sig, reinterpret_cast<const void*>(base + lfanew), 4);
                }
                char hbuf[160];
                const int hn = std::snprintf(
                    hbuf, sizeof(hbuf),
                    "WNHEAD base=0x%llx magic=0x%x lfanew=0x%x pe=0x%x\n",
                    static_cast<unsigned long long>(trapped.x[1]),
                    static_cast<unsigned>(magic), static_cast<unsigned>(lfanew),
                    static_cast<unsigned>(pe_sig));
                if (hn > 0) {
                    ::write(2, hbuf, static_cast<std::size_t>(hn));
                }
            }
            char rbuf[512];
            int pos = 0;
            for (int i = 0; i < 31 && pos < static_cast<int>(sizeof(rbuf)) - 32; ++i) {
                const int r = std::snprintf(rbuf + pos, sizeof(rbuf) - static_cast<std::size_t>(pos),
                    "%sx%d=0x%llx", i == 0 ? "WNREGS " : " ",
                    i, static_cast<unsigned long long>(trapped.x[i]));
                if (r > 0) {
                    pos += r;
                }
            }
            if (pos > 0 && pos + 1 < static_cast<int>(sizeof(rbuf))) {
                rbuf[pos++] = '\n';
                ::write(2, rbuf, static_cast<std::size_t>(pos));
            }
            // Probe-only: walk the guest frame chain at a diagnostic trap.
            std::uint64_t fp = trapped.x[29];
            for (int frame_index = 0; frame_index < 8; ++frame_index) {
                if ((fp & 7u) != 0 || !readable(fp, 16u)) {
                    break;
                }
                const auto* const words =
                    reinterpret_cast<const std::uint64_t*>(static_cast<std::uintptr_t>(fp));
                std::uint64_t previous = 0;
                std::uint64_t return_address = 0;
                std::memcpy(&previous, &words[0], sizeof(previous));
                std::memcpy(&return_address, &words[1], sizeof(return_address));
                char fbuf[160];
                const int fn = std::snprintf(
                    fbuf, sizeof(fbuf), "WNFRAME %d fp=0x%llx prev=0x%llx ret=0x%llx\n",
                    frame_index, static_cast<unsigned long long>(fp),
                    static_cast<unsigned long long>(previous),
                    static_cast<unsigned long long>(return_address));
                if (fn > 0) {
                    ::write(2, fbuf, static_cast<std::size_t>(fn));
                }
                if (previous <= fp) {
                    break;
                }
                fp = previous;
            }
            if (readable(trapped.x[20], 64u)) {
                const auto* const words = reinterpret_cast<const std::uint64_t*>(
                    static_cast<std::uintptr_t>(trapped.x[20]));
                char mbuf[320];
                int mpos = 0;
                for (int w = 0; w < 8 && mpos < static_cast<int>(sizeof(mbuf)) - 32; ++w) {
                    std::uint64_t value = 0;
                    std::memcpy(&value, &words[w], sizeof(value));
                    const int mn = std::snprintf(mbuf + mpos,
                        sizeof(mbuf) - static_cast<std::size_t>(mpos), "%s0x%llx",
                        w == 0 ? "WNMEM x20:" : " ", static_cast<unsigned long long>(value));
                    if (mn > 0) {
                        mpos += mn;
                    }
                }
                if (mpos > 0 && mpos + 1 < static_cast<int>(sizeof(mbuf))) {
                    mbuf[mpos++] = '\n';
                    ::write(2, mbuf, static_cast<std::size_t>(mpos));
                }
            }
        }
    }
    if (state.armed) {
        state.crash_signal = signal_number;
        if (info != nullptr) {
            state.crash_addr = reinterpret_cast<std::uintptr_t>(info->si_addr);
        }
        if (have_frame) {
            state.crash_pc = trapped.pc;
            state.crash_lr = trapped.x[30];
            state.crash_sp = trapped.sp;
            for (int i = 0; i < 31; ++i) {
                state.crash_x[i] = trapped.x[i];
            }
        }
        siglongjmp(g_exit_env, 1);
    }
    _exit(128 + signal_number);
}

extern "C" void wnrealinit_sample_handler(int signal_number, siginfo_t* info,
                                         void* raw_context) noexcept {
    (void)signal_number;
    (void)info;
    wn_restore_host_x18();
    if (raw_context == nullptr) {
        return;
    }
    const ucontext_t* const context = static_cast<const ucontext_t*>(raw_context);
    char buf[160];
    const int n = std::snprintf(
        buf, sizeof(buf), "WNSAMPLE pc=0x%llx lr=0x%llx sp=0x%llx x0=0x%llx x1=0x%llx x8=0x%llx\n",
        static_cast<unsigned long long>(context->uc_mcontext.pc),
        static_cast<unsigned long long>(context->uc_mcontext.regs[30]),
        static_cast<unsigned long long>(context->uc_mcontext.sp),
        static_cast<unsigned long long>(context->uc_mcontext.regs[0]),
        static_cast<unsigned long long>(context->uc_mcontext.regs[1]),
        static_cast<unsigned long long>(context->uc_mcontext.regs[8]));
    if (n > 0) {
        ::write(2, buf, static_cast<std::size_t>(n));
    }
}

namespace {

std::uint64_t align_up(std::uint64_t value, std::uint64_t alignment) {
    return (value + alignment - 1) & ~(alignment - 1);
}

std::string hex(std::uint64_t value) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "0x%llx", static_cast<unsigned long long>(value));
    return std::string(buffer);
}

std::optional<std::vector<std::byte>> read_whole_file(const std::string& path) {
    std::FILE* file = std::fopen(path.c_str(), "rb");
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

void put_u16(std::uint64_t address, std::uint16_t value) {
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(address)), &value, sizeof(value));
}
void put_u32(std::uint64_t address, std::uint32_t value) {
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(address)), &value, sizeof(value));
}
void put_u64(std::uint64_t address, std::uint64_t value) {
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(address)), &value, sizeof(value));
}

std::uint64_t write_wide(std::uint64_t address, std::u16string_view text) {
    char16_t* destination = reinterpret_cast<char16_t*>(static_cast<std::uintptr_t>(address));
    for (std::size_t i = 0; i < text.size(); ++i) {
        destination[i] = text[i];
    }
    destination[text.size()] = 0;
    return (text.size() + 1) * 2;
}

std::u16string widen_ascii(std::string_view text) {
    std::u16string out;
    out.reserve(text.size());
    for (const char c : text) {
        out.push_back(static_cast<char16_t>(static_cast<unsigned char>(c)));
    }
    return out;
}

void put_unicode_string(std::uint64_t address, std::uint64_t buffer, std::size_t chars) {
    put_u16(address + 0x00, static_cast<std::uint16_t>(chars * 2));
    put_u16(address + 0x02, static_cast<std::uint16_t>(chars * 2 + 2));
    put_u32(address + 0x04, 0);
    put_u64(address + 0x08, buffer);
}

struct GuestLayout {
    std::uint64_t teb = 0;
    std::uint64_t peb = 0;
    std::uint64_t params = 0;
    std::uint64_t ldr = 0;
    std::uint64_t stack_base = 0;
    std::uint64_t stack_top = 0;
    std::uint64_t env = 0;
    std::uint64_t kusd = 0;
    std::uint64_t context = 0;
    std::uint64_t apiset_base = 0;
};

bool allocate_fixed(windroid::NtKernel& kernel, windroid::host::GuestMemory& guest,
                    std::uint64_t base, std::uint64_t size, std::uint32_t protection,
                    std::string& error) {
    std::uint64_t address = base;
    std::uint64_t length = align_up(size, 4096);
    const std::uint32_t status = kernel.address_space().allocate(
        &address, &length, windroid::kMemReserve | windroid::kMemCommit, protection);
    if (status != windroid::kStatusSuccess || address != base) {
        error = "allocate fixed " + hex(base) + " failed status=" + hex(status) +
                " got=" + hex(address);
        return false;
    }
    std::string sync_error;
    if (!guest.sync(kernel.address_space(), &sync_error)) {
        error = "sync after allocate " + hex(base) + ": " + sync_error;
        return false;
    }
    return true;
}

std::uint32_t combine_protection(std::uint32_t a, std::uint32_t b) {
    std::uint32_t flags = 0;
    for (const std::uint32_t p : {a, b}) {
        switch (p & 0xFFu) {
            case windroid::kPageNoAccess: break;
            case windroid::kPageReadOnly: flags |= 1; break;
            case windroid::kPageReadWrite:
            case windroid::kPageWriteCopy: flags |= 3; break;
            case windroid::kPageExecute: flags |= 4; break;
            case windroid::kPageExecuteRead: flags |= 5; break;
            case windroid::kPageExecuteReadWrite:
            case windroid::kPageExecuteWriteCopy: flags |= 7; break;
            default: break;
        }
    }
    switch (flags) {
        case 1: return windroid::kPageReadOnly;
        case 2: return windroid::kPageReadWrite;
        case 3: return windroid::kPageReadWrite;
        case 4: return windroid::kPageExecute;
        case 5: return windroid::kPageExecuteRead;
        case 6: return windroid::kPageExecuteRead;
        case 7: return windroid::kPageExecuteReadWrite;
        default: return windroid::kPageNoAccess;
    }
}

std::uint32_t section_protection(std::uint32_t characteristics) {
    const bool execute = (characteristics & 0x20000000u) != 0;
    const bool read = (characteristics & 0x40000000u) != 0;
    const bool write = (characteristics & 0x80000000u) != 0;
    (void)read;
    if (execute) {
        return write ? windroid::kPageExecuteReadWrite : windroid::kPageExecuteRead;
    }
    return write ? windroid::kPageReadWrite : windroid::kPageReadOnly;
}

std::uint64_t lookup_export_rva(const windroid::PeImage& image, std::string_view name) {
    for (const auto& entry : image.exports()) {
        if (!entry.forwarder && entry.name == name) {
            return entry.rva;
        }
    }
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::printf("wnrealinit %s - real ntdll user-mode initialization probe\n", kVersion);
    bool app_domain = false;
    std::string system_dir;
    std::string root_name = "cmd.exe";
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--app-domain") {
            app_domain = true;
        } else if (system_dir.empty()) {
            system_dir = std::string(arg);
        } else {
            root_name = std::string(arg);
        }
    }
    if (system_dir.empty()) {
        std::printf("usage: wnrealinit [--app-domain] <System32 directory> [root.exe]\n");
        return 2;
    }
    // Remove trailing slash.
    while (!system_dir.empty() && (system_dir.back() == '/' || system_dir.back() == '\\')) {
        system_dir.pop_back();
    }
    g_verbose = std::getenv("WN_VERBOSE") != nullptr;
    // The file backend is rooted at the simulated C:\ tree. A caller may pass
    // either the legacy <staging>/System32 layout (backend below <staging>/root)
    // or a self-contained <root>/Windows/System32 tree, in which case <root>
    // itself is C:\.
    const std::filesystem::path configured_dir(system_dir);
    const auto ascii_lower = [](std::string value) {
        for (char& ch : value) {
            if (ch >= 'A' && ch <= 'Z') {
                ch = static_cast<char>(ch - 'A' + 'a');
            }
        }
        return value;
    };
    std::filesystem::path backend_root;
    if (ascii_lower(configured_dir.filename().string()) == "system32" &&
        ascii_lower(configured_dir.parent_path().filename().string()) == "windows") {
        backend_root = configured_dir.parent_path().parent_path();
    } else {
        backend_root = configured_dir / "root";
    }
    g_windows_dir = backend_root.string();
    std::printf("[INFO] system dir: %s backend root: %s root: %s app_domain=%d\n", system_dir.c_str(),
                g_windows_dir.c_str(), root_name.c_str(), app_domain ? 1 : 0);

    // ---- load the API Set schema and the real import closure -----------------
    const auto schema_bytes = read_whole_file(system_dir + "/apisetschema.dll");
    if (!schema_bytes) {
        std::printf("[FAIL] cannot read apisetschema.dll\n");
        return 1;
    }
    windroid::ApiSetError schema_error = windroid::ApiSetError::None;
    auto api_set = windroid::ApiSetMap::parse_pe(*schema_bytes, &schema_error);
    if (!api_set) {
        std::printf("[FAIL] apisetschema.dll parse failed (%d)\n", static_cast<int>(schema_error));
        return 1;
    }
    const auto root_bytes = read_whole_file(system_dir + "/" + root_name);
    if (!root_bytes) {
        std::printf("[FAIL] cannot read root %s\n", root_name.c_str());
        return 1;
    }
    std::unordered_map<std::string, std::vector<std::byte>> file_cache;
    file_cache.emplace(windroid::RealModuleLoader::normalize_module_name(root_name), *root_bytes);

    windroid::RealModuleReader reader = [&](std::string_view module_name)
        -> std::optional<std::vector<std::byte>> {
        const std::string key = windroid::RealModuleLoader::normalize_module_name(module_name);
        const auto cached = file_cache.find(key);
        if (cached != file_cache.end()) {
            return cached->second;
        }
        auto bytes = read_whole_file(system_dir + "/" + key);
        if (!bytes) {
            return std::nullopt;
        }
        file_cache.emplace(key, *bytes);
        return bytes;
    };
    windroid::RealLoadOptions load_options;
    // Android arm64 processes here use a 39-bit user virtual-address space
    // (max ~512 GiB), while Windows ARM64 images prefer bases around 1 TiB.
    // Keep every image inside a compact reachable window; the loader applies
    // base relocations whenever a preferred base is out of reach.
    load_options.fallback_base_start = 0x200000000ull;
    load_options.max_load_address = 0x1000000000ull;
    windroid::RealModuleLoader loader(std::move(*api_set), reader, load_options);
    windroid::RealLoadError load_error = windroid::RealLoadError::None;
    if (!loader.load(root_name, *root_bytes, &load_error)) {
        std::printf("[FAIL] RealModuleLoader: %s (%s)\n", loader.error_detail().c_str(),
                    std::to_string(static_cast<int>(load_error)).c_str());
        return 1;
    }
    const auto& modules = loader.modules();
    std::printf("[INFO] real closure: %zu modules\n", modules.size());
    const windroid::RealLoadedModule* ntdll_module = nullptr;
    for (const auto& module : modules) {
        std::printf("[INFO]   %-14s base=%s size=0x%x entry=0x%x%s\n", module->name.c_str(),
                    hex(module->base).c_str(), module->size_of_image, module->entry_point_rva,
                    module->relocated ? " relocated" : "");
        if (module->name == "ntdll.dll") {
            ntdll_module = module.get();
        }
    }
    if (ntdll_module == nullptr) {
        std::printf("[FAIL] closure has no ntdll.dll\n");
        return 1;
    }

    const auto ntdll_bytes = read_whole_file(system_dir + "/ntdll.dll");
    if (!ntdll_bytes) {
        std::printf("[FAIL] cannot read ntdll.dll\n");
        return 1;
    }
    windroid::PeError pe_error = windroid::PeError::None;
    auto ntdll_image = windroid::PeImage::parse(*ntdll_bytes, &pe_error);
    if (!ntdll_image) {
        std::printf("[FAIL] ntdll PeImage parse failed (%d)\n", static_cast<int>(pe_error));
        return 1;
    }
    windroid::PeLoadError ntdll_load_error = windroid::PeLoadError::None;
    auto ntdll_sections = windroid::PeExecutable::parse(*ntdll_bytes, &ntdll_load_error);
    if (!ntdll_sections) {
        std::printf("[FAIL] ntdll PeExecutable parse failed (%d)\n",
                    static_cast<int>(ntdll_load_error));
        return 1;
    }
    const windroid::ServiceStubScan stub_scan = windroid::scan_service_stubs(*ntdll_image);
    std::unordered_map<std::uint16_t, std::string> service_names;
    for (const auto& stub : stub_scan.stubs) {
        auto [it, inserted] = service_names.emplace(stub.ssn, stub.name);
        if (!inserted && it->second.rfind("Zw", 0) == 0 && stub.name.rfind("Nt", 0) == 0) {
            it->second = stub.name;
        }
    }
    std::printf("[INFO] ntdll exports=%zu svc_stubs=%zu unique_ssn=%zu\n",
                stub_scan.named_exports, stub_scan.svc_stubs, stub_scan.unique_ssn);

    const std::uint64_t ldri_rva = lookup_export_rva(*ntdll_image, "LdrInitializeThunk");
    if (ldri_rva == 0) {
        std::printf("[FAIL] ntdll has no LdrInitializeThunk export\n");
        return 1;
    }

    // ---- kernel with host page-table mirror --------------------------------
    windroid::host::GuestMemory guest;
    windroid::NtKernelOptions options{};
    options.address_space.page_size = 4096;
    options.memory_backend = &guest;
    KnownDllSections known_sections;
    SectionFileContext section_file_context;
    options.section_services.open_resolver = &resolve_known_dll_section;
    options.section_services.open_resolver_context = &known_sections;
    options.section_services.view_observer = &observe_mapped_view;
    options.section_services.view_observer_context = &g_view_watch;
    options.section_services.file_resolver = &resolve_section_file;
    options.section_services.file_resolver_context = &section_file_context;
    windroid::NtKernel kernel(options);
    g_syscall_table = &kernel.syscalls();
    known_sections.manager = &kernel.section_services().manager();
    known_sections.files = &file_cache;
    section_file_context.files = &kernel.file_services();
    g_view_watch.manager = &kernel.section_services().manager();
    g_view_watch.memory = &guest;
    // Serve C:\Windows\System32 from the staged lowercase files through the
    // portable directory backend (probe-private root mirrors the Win32 tree).
    auto file_backend = std::make_unique<windroid::HostDirectoryBackend>(
        std::filesystem::path(g_windows_dir), 'C');
    g_host_backend = file_backend.get();
    kernel.file_services().add_backend(std::move(file_backend));
    g_file_services = &kernel.file_services();
    if (!kernel.syscalls().replace_handler("NtClose", &handle_close_file)) {
        std::printf("[FAIL] could not wrap built-in NtClose\n");
        return 1;
    }
    kernel.file_services().register_handlers(kernel.syscalls());
    if (!kernel.syscalls().replace_handler("NtCreateFile", &handle_create_file_with_pipe)) {
        std::printf("[FAIL] could not wrap built-in NtCreateFile\n");
        return 1;
    }
    if (!kernel.syscalls().replace_handler("NtOpenFile", &handle_open_file_with_pipe)) {
        std::printf("[FAIL] could not wrap built-in NtOpenFile\n");
        return 1;
    }
    kernel.syscalls().register_handler("NtDuplicateObject", &handle_duplicate_object);
    kernel.syscalls().register_handler("NtOpenProcessToken", &handle_open_process_token);
    kernel.syscalls().register_handler("NtAdjustPrivilegesToken", &handle_adjust_privileges_token);
    kernel.syscalls().register_handler("NtSetSecurityObject", &handle_set_security_object);
    kernel.syscalls().register_handler("NtInitializeRegistry", &handle_initialize_registry);
    kernel.syscalls().register_handler("NtReleaseWorkerFactoryWorker",
                                       &handle_release_worker_factory_worker);
    kernel.syscalls().register_handler("NtWaitForMultipleObjects",
                                       &handle_wait_for_multiple_objects);
    kernel.syscalls().register_handler("NtContinue", &handle_nt_continue);
    kernel.syscalls().register_handler("NtCreateIoCompletion", &handle_create_io_completion);
    kernel.syscalls().register_handler("NtCreateWorkerFactory", &handle_create_worker_factory);
    kernel.syscalls().register_handler("NtCreateWaitCompletionPacket",
                                       &handle_create_wait_completion_packet);
    kernel.syscalls().register_handler("NtCreateTimer2", &handle_create_timer2);
    kernel.syscalls().register_handler("NtAlpcCreatePort", &handle_alpc_create_port);
    kernel.syscalls().register_handler("NtSetInformationWorkerFactory",
                                       &handle_set_information_worker_factory);
    kernel.syscalls().register_handler("NtShutdownWorkerFactory",
                                       &handle_shutdown_worker_factory);
    kernel.syscalls().register_handler("NtAssociateWaitCompletionPacket",
                                       &handle_associate_wait_completion_packet);
    kernel.syscalls().register_handler("NtCancelWaitCompletionPacket",
                                       &handle_cancel_wait_completion_packet);
    kernel.syscalls().register_handler("NtQueryInformationProcess", &handle_query_information_process);
    kernel.syscalls().register_handler("NtSetInformationProcess", &handle_set_information_process);
    kernel.syscalls().register_handler("NtInitializeNlsFiles", &handle_initialize_nls_files);
    kernel.syscalls().register_handler("NtQueryVolumeInformationFile", &handle_query_volume_information_file);
    kernel.syscalls().register_handler("NtOpenDirectoryObject", &handle_open_directory_object);
    kernel.syscalls().register_handler("NtOpenSymbolicLinkObject", &handle_open_symbolic_link_object);
    kernel.syscalls().register_handler("NtCreateDirectoryObject", &handle_create_directory_object);
    kernel.syscalls().register_handler("NtCreateSymbolicLinkObject",
                                       &handle_create_symbolic_link_object);
    kernel.syscalls().register_handler("NtQuerySymbolicLinkObject", &handle_query_symbolic_link_object);
    kernel.syscalls().register_handler("NtQueryAttributesFile", &handle_query_attributes_file);
    kernel.syscalls().register_handler("NtOpenKey", &handle_open_key);
    kernel.syscalls().register_handler("NtCreateKey", &handle_create_key);
    kernel.syscalls().register_handler("NtSetValueKey", &handle_set_value_key);
    kernel.syscalls().register_handler("NtDeleteValueKey", &handle_delete_value_key);
    kernel.syscalls().register_handler("NtQueryValueKey", &handle_query_value_key);
    kernel.syscalls().register_handler("NtEnumerateValueKey", &handle_enumerate_value_key);
    kernel.syscalls().register_handler("NtAreMappedFilesTheSame", &handle_are_mapped_files_the_same);
    kernel.syscalls().register_handler("NtCreateUserProcess", &handle_create_user_process);
    const windroid::BindReport bind_report = kernel.syscalls().bind_image(*ntdll_image, "ntdll.dll");
    std::printf("[INFO] bound %zu handlers to real ntdll SSNs (already_bound=%zu ignored=%zu issues=%zu)\n",
                bind_report.bound, bind_report.already_bound, bind_report.ignored,
                bind_report.issues.size());
    if (bind_report.bound < 20) {
        std::printf("[FAIL] too few handlers bound\n");
        return 1;
    }

    // ---- map the real modules, rewriting every ntdll stub to gate shape ----
    std::string error;
    for (const auto& module : modules) {
        if ((module->base & 0xFFFFu) != 0) {
            std::printf("[FAIL] module %s base %s not 64K aligned\n", module->name.c_str(),
                        hex(module->base).c_str());
            return 1;
        }
        const std::uint64_t image_size = align_up(module->size_of_image, 4096);
        if (!allocate_fixed(kernel, guest, module->base, image_size,
                            windroid::kPageReadWrite, error)) {
            std::printf("[FAIL] map module %s: %s\n", module->name.c_str(), error.c_str());
            return 1;
        }
        std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(module->base)),
                    module->image.data(), module->image.size());
        if (module.get() != ntdll_module) {
            const std::size_t patched = patch_currentel_probes(
                reinterpret_cast<void*>(static_cast<std::uintptr_t>(module->base)),
                module->image.size());
            if (g_verbose && patched != 0) {
                std::printf("[INFO] initial CurrentEL probes patched=%zu in %s\n", patched,
                            module->name.c_str());
            }
        }
        if (module->name == "smss.exe" && std::getenv("WN_BYPASS_SMSS_INIT") != nullptr) {
            constexpr std::uint64_t kSmWait = 0x14C70;
            const std::uint32_t stub[2] = {0x52800000u, 0xD65F03C0u};  // mov w0,#0; ret
            std::memcpy(reinterpret_cast<void*>(
                            static_cast<std::uintptr_t>(module->base + kSmWait)),
                        stub, sizeof(stub));
            std::printf("[INFO] diagnostic smss wait bypass installed at +0x%llx\n",
                        static_cast<unsigned long long>(kSmWait));
        }
        if (module.get() == ntdll_module && std::getenv("WN_SYNC_TP") != nullptr) {
            // Research-only: smss's sole posted callback ignores its arguments.
            // Redirect ntdll's exported TpPostWork to that callback and make
            // TpWaitForWork return once the callback has completed inline.
            constexpr std::uint32_t kDirectCallback[2] = {0xF9402809u, 0xD61F0120u};
            constexpr std::uint32_t kReturn[1] = {0xD65F03C0u};
            std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(module->base + 0xAC930)),
                        kDirectCallback, sizeof(kDirectCallback));
            std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(module->base + 0xACAE0)),
                        kReturn, sizeof(kReturn));
            std::printf("[INFO] diagnostic synchronous TpPostWork hook installed\n");
        }
        kernel.register_loaded_image(module->base, module->size_of_image);
        if (const char* trap_module = std::getenv("WN_TRAP_MODULE"); trap_module != nullptr &&
            module->name == trap_module) {
            if (const char* trap_rva = std::getenv("WN_TRAP_RVA"); trap_rva != nullptr) {
                const std::uint64_t rva = std::strtoull(trap_rva, nullptr, 16);
                if (rva + 4 <= module->image.size()) {
                    const std::uint32_t brk = 0xD43E0000u | ((0x777u & 0xFFFFu) << 5);
                    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(module->base + rva)),
                                &brk, sizeof(brk));
                    std::printf("[INFO] diagnostic breakpoint at %s+0x%llx\n", trap_module,
                                static_cast<unsigned long long>(rva));
                }
            }
        }
        if (module.get() == ntdll_module) {
            std::span<std::byte> mapped(reinterpret_cast<std::byte*>(
                                            static_cast<std::uintptr_t>(module->base)),
                                        module->image.size());
            const windroid::GateRewriteReport rewrite =
                windroid::rewrite_service_stubs(mapped, *ntdll_image);
            std::printf("[INFO] ntdll gate rewrite: requested=%zu patched=%zu skipped=%zu\n",
                        rewrite.requested, rewrite.patched, rewrite.skipped);
            if (rewrite.patched == 0) {
                std::printf("[FAIL] no ntdll stubs rewritten\n");
                return 1;
            }
            // WinDroid has no CSRSS port. The exported Win32 subsystem
            // bootstrap is neutralised to success; the PEB pointers it would
            // publish are supplied by the in-process environment instead.
            const std::uint64_t csr_rva =
                lookup_export_rva(*ntdll_image, "CsrClientConnectToServer");
            if (csr_rva == 0 || csr_rva + 8 > mapped.size()) {
                std::printf("[FAIL] CsrClientConnectToServer export missing from ntdll\n");
                return 1;
            }
            {
                const std::uint32_t stub[2] = {0x52800000u, 0xD65F03C0u};  // mov w0,#0; ret
                std::memcpy(mapped.data() + csr_rva, stub, sizeof(stub));
                if (g_verbose) {
                    std::printf("[INFO] CsrClientConnectToServer stubbed at ntdll+0x%llx\n",
                                static_cast<unsigned long long>(csr_rva));
                }
            }
            // Probe-only diagnostics: patch one ntdll RVA with BRK so the crash
            // handler can report the registers at that point in the loader.
            if (const char* trap_rva = std::getenv("WN_TRAP_RVA"); trap_rva != nullptr) {
                const std::uint64_t rva = std::strtoull(trap_rva, nullptr, 16);
                if (rva + 4 <= mapped.size()) {
                    const std::uint32_t brk = 0xD43E0000u | ((0x777u & 0xFFFFu) << 5);
                    std::memcpy(mapped.data() + rva, &brk, sizeof(brk));
                    std::printf("[INFO] diagnostic breakpoint at ntdll+0x%llx\n",
                                static_cast<unsigned long long>(rva));
                }
            }
        }
        // Apply section page protections from the parsed PE metadata. The
        // lay-out pass placed headers at RVA 0 and every section at its RVA.
        const auto* source = &*ntdll_sections;
        std::optional<windroid::PeExecutable> parsed_other;
        if (module.get() != ntdll_module) {
            const auto found = file_cache.find(module->name);
            if (found == file_cache.end()) {
                std::printf("[FAIL] section source bytes missing for %s\n", module->name.c_str());
                return 1;
            }
            windroid::PeLoadError other_error = windroid::PeLoadError::None;
            parsed_other = windroid::PeExecutable::parse(found->second, &other_error);
            if (!parsed_other) {
                std::printf("[FAIL] cannot parse sections of %s\n", module->name.c_str());
                return 1;
            }
            source = &*parsed_other;
        }
        const std::size_t page_count = (static_cast<std::size_t>(module->size_of_image) + 4095) / 4096;
        std::vector<std::uint32_t> page_prot(page_count, windroid::kPageReadOnly);
        for (const auto& section : source->sections()) {
            if (section.virtual_size == 0) {
                continue;
            }
            const std::uint32_t p = section_protection(section.characteristics);
            const std::uint64_t begin = section.virtual_address / 4096;
            const std::uint64_t end = align_up(static_cast<std::uint64_t>(section.virtual_address) +
                                                   section.virtual_size,
                                               4096) / 4096;
            for (std::uint64_t i = begin; i < end && i < page_count; ++i) {
                page_prot[static_cast<std::size_t>(i)] =
                    combine_protection(page_prot[static_cast<std::size_t>(i)], p);
            }
        }
        std::size_t index = 0;
        while (index < page_count) {
            const std::uint32_t prot = page_prot[index];
            std::size_t run = 1;
            while (index + run < page_count && page_prot[index + run] == prot) {
                ++run;
            }
            std::uint64_t protect_base = module->base + index * 4096;
            std::uint64_t protect_size = run * 4096;
            std::uint32_t old_protection = 0;
            const std::uint32_t status = kernel.address_space().protect(
                &protect_base, &protect_size, prot, &old_protection);
            if (status != windroid::kStatusSuccess) {
                std::printf("[FAIL] protect %s + 0x%llx status=%s\n", module->name.c_str(),
                            static_cast<unsigned long long>(protect_base - module->base),
                            hex(status).c_str());
                return 1;
            }
            index += run;
        }
        std::string sync_error;
        if (!guest.sync(kernel.address_space(), &sync_error)) {
            std::printf("[FAIL] sync protections for %s: %s\n", module->name.c_str(),
                        sync_error.c_str());
            return 1;
        }
    }

    // ---- map the API Set namespace image (optional metadata for ntdll) -----
    windroid::PeLoadError schema_load_error = windroid::PeLoadError::None;
    auto schema_exec = windroid::PeExecutable::parse(*schema_bytes, &schema_load_error);
    if (!schema_exec) {
        std::printf("[FAIL] apisetschema PeExecutable parse failed\n");
        return 1;
    }
    std::vector<std::byte> schema_image;
    if (!schema_exec->layout(schema_image, &schema_load_error)) {
        std::printf("[FAIL] apisetschema layout failed\n");
        return 1;
    }
    std::uint32_t apiset_rva = 0;
    for (const auto& section : schema_exec->sections()) {
        if (section.name == ".apiset") {
            apiset_rva = section.virtual_address;
        }
    }
    if (apiset_rva == 0) {
        std::printf("[FAIL] apisetschema has no .apiset section\n");
        return 1;
    }
    const std::uint64_t apiset_base = 0x7FF000000ull;
    if (!allocate_fixed(kernel, guest, apiset_base, align_up(schema_image.size(), 4096),
                        windroid::kPageReadWrite, error)) {
        std::printf("[FAIL] map apisetschema: %s\n", error.c_str());
        return 1;
    }
    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(apiset_base)),
                schema_image.data(), schema_image.size());

    // ---- guest user-mode structures ----------------------------------------
    GuestLayout layout{};
    layout.teb = 0x7FF00000ull;
    layout.peb = 0x7FF10000ull;
    layout.params = 0x7FF20000ull;
    layout.ldr = 0x7FF30000ull;
    layout.stack_base = 0x7FF40000ull;
    layout.stack_top = 0x7FFC0000ull;
    layout.env = 0x7FFD0000ull;
    layout.kusd = 0x7FFE0000ull;
    layout.context = layout.teb + 0x800;
    layout.apiset_base = apiset_base;
    const std::uint64_t stack_size = layout.stack_top - layout.stack_base;
    if (!allocate_fixed(kernel, guest, layout.teb, 0x2000, windroid::kPageReadWrite, error) ||
        !allocate_fixed(kernel, guest, layout.peb, 0x1000, windroid::kPageReadWrite, error) ||
        !allocate_fixed(kernel, guest, layout.params, 0x8000, windroid::kPageReadWrite, error) ||
        !allocate_fixed(kernel, guest, layout.ldr, 0x10000, windroid::kPageReadWrite, error) ||
        !allocate_fixed(kernel, guest, layout.stack_base, stack_size, windroid::kPageReadWrite, error) ||
        !allocate_fixed(kernel, guest, layout.env, 0x10000, windroid::kPageReadWrite, error) ||
        !allocate_fixed(kernel, guest, layout.kusd, 0x1000, windroid::kPageReadWrite, error)) {
        std::printf("[FAIL] map environment: %s\n", error.c_str());
        return 1;
    }
    // Publish a copy of the real locale.nls next to the DLLs for
    // NtInitializeNlsFiles. The file is loaded from the user's Windows
    // installation and never committed to the repository.
    {
        const std::string nls_path = system_dir + "/locale.nls";
        std::FILE* const nls_file = std::fopen(nls_path.c_str(), "rb");
        if (nls_file != nullptr) {
            std::fseek(nls_file, 0, SEEK_END);
            const long nls_length = std::ftell(nls_file);
            std::rewind(nls_file);
            if (nls_length > 0) {
                std::vector<std::uint8_t> nls_bytes(static_cast<std::size_t>(nls_length));
                if (std::fread(nls_bytes.data(), 1, nls_bytes.size(), nls_file) == nls_bytes.size()) {
                    g_nls_base = 0x10000000ull;
                    g_nls_size = static_cast<std::uint64_t>(nls_bytes.size());
                    if (!allocate_fixed(kernel, guest, g_nls_base, align_up(g_nls_size, 4096),
                                        windroid::kPageReadWrite, error)) {
                        std::printf("[FAIL] map locale.nls: %s\n", error.c_str());
                        std::fclose(nls_file);
                        return 1;
                    }
                    std::memcpy(reinterpret_cast<void*>(static_cast<std::uintptr_t>(g_nls_base)),
                                nls_bytes.data(), nls_bytes.size());
                    if (!guest.sync(kernel.address_space(), &error)) {
                        std::printf("[FAIL] sync locale.nls: %s\n", error.c_str());
                        std::fclose(nls_file);
                        return 1;
                    }
                    std::printf("[INFO] locale.nls mapped at 0x%llx size=0x%llx\n",
                                static_cast<unsigned long long>(g_nls_base),
                                static_cast<unsigned long long>(g_nls_size));
                }
            }
            std::fclose(nls_file);
        }
    }

    const windroid::RealLoadedModule& root = *modules.front();
    const std::u16string system32 = u"\\Windows\\System32\\";
    const std::u16string windows_dir = u"C:\\Windows";
    const std::u16string root_full = u"C:" + system32 + widen_ascii(root.name);
    const std::u16string current_dir = u"C:\\";
    std::u16string command_line = root_full;
    bool expect_cmd_outputs = false;
    if (const char* extra = std::getenv("WN_CMD"); extra != nullptr && extra[0] != '\0') {
        command_line += u" ";
        command_line += widen_ascii(extra);
        std::printf("[INFO] guest command line override: %s\n", extra);
    } else if (windroid::RealModuleLoader::normalize_module_name(root_name) == "cmd.exe") {
        command_line += u" /c ver > C:\\windroid-ver.txt & dir C:\\ > C:\\windroid-dir.txt";
        expect_cmd_outputs = true;
    }

    const std::uint64_t strings = layout.params + 0x2000;
    std::uint64_t strings_cursor = strings;
    const std::uint64_t current_dir_address = strings_cursor;
    strings_cursor += write_wide(strings_cursor, current_dir);
    strings_cursor = align_up(strings_cursor, 8);
    const std::uint64_t dll_path_address = strings_cursor;
    const std::u16string dll_directory = u"C:" + system32.substr(0, system32.size() - 1);
    strings_cursor += write_wide(strings_cursor, dll_directory);
    strings_cursor = align_up(strings_cursor, 8);
    const std::uint64_t image_path_address = strings_cursor;
    strings_cursor += write_wide(strings_cursor, root_full);
    strings_cursor = align_up(strings_cursor, 8);
    const std::uint64_t command_line_address = strings_cursor;
    strings_cursor += write_wide(strings_cursor, command_line);
    strings_cursor = align_up(strings_cursor, 8);
    {
        const std::u16string env_text =
            u"SystemRoot=C:\\Windows\0"
            u"windir=C:\\Windows\0"
            u"Path=C:\\Windows\\System32;C:\\Windows\0"
            u"ComSpec=C:\\Windows\\System32\\cmd.exe\0"
            u"TEMP=C:\\Temp\0"
            u"TMP=C:\\Temp\0\0";
        char16_t* destination = reinterpret_cast<char16_t*>(static_cast<std::uintptr_t>(layout.env));
        std::memcpy(destination, env_text.data(), env_text.size() * 2);
    }
    const std::uint64_t params_length =
        ((strings_cursor - layout.params) + 15u) & ~std::uint64_t{15u};
    if (params_length > 0x8000u) {
        std::printf("[FAIL] process parameters strings exceed the region\n");
        return 1;
    }

    // RTL_USER_PROCESS_PARAMETERS
    // The layout must cover the inline strings at +0x2000: ntdll duplicates
    // this block by allocating Length bytes and rebasing every embedded pointer
    // by (new_base - old_base).
    put_u32(layout.params + 0x00, 0x8000);
    put_u32(layout.params + 0x04, static_cast<std::uint32_t>(params_length));
    put_u32(layout.params + 0x08, 1);
    // A console-less process uses an invalid console handle. With zero here
    // kernelbase treats the process as a pseudo-console client and tries to
    // connect to \Device\ConDrv\Server during DLL initialization.
    put_u64(layout.params + 0x10, ~std::uint64_t{0});
    put_u32(layout.params + 0x18, 0);
    put_unicode_string(layout.params + 0x38, current_dir_address, current_dir.size());
    put_u64(layout.params + 0x48, 0);
    put_unicode_string(layout.params + 0x50, dll_path_address, dll_directory.size());
    put_unicode_string(layout.params + 0x60, image_path_address, root_full.size());
    // RTL_USER_PROCESS_PARAMETERS::CommandLine.Length is in bytes and must
    // cover every argument; using the image path length silently truncated
    // "/c ver" and "dir ..." away, leaving cmd.exe to start with no command.
    put_unicode_string(layout.params + 0x70, command_line_address, command_line.size());
    put_u64(layout.params + 0x80, layout.env);

    // PEB_LDR_DATA and the three loader lists.
    put_u32(layout.ldr + 0x00, 0x58);
    put_u32(layout.ldr + 0x04, 1);
    constexpr std::uint64_t kEntrySize = 0x120;
    const std::uint64_t entries_base = layout.ldr + 0x100;
    std::uint64_t string_cursor = align_up(entries_base + modules.size() * kEntrySize, 8);
    std::vector<std::uint64_t> entry_addresses;
    for (std::size_t i = 0; i < modules.size(); ++i) {
        const auto& module = *modules[i];
        const std::uint64_t entry = entries_base + i * kEntrySize;
        entry_addresses.push_back(entry);
        const std::u16string full_name = u"C:" + system32 + widen_ascii(module.name);
        const std::uint64_t full_buffer = string_cursor;
        string_cursor += write_wide(string_cursor, full_name);
        string_cursor = align_up(string_cursor, 8);
        const std::uint64_t base_buffer = string_cursor;
        string_cursor += write_wide(string_cursor, widen_ascii(module.name));
        string_cursor = align_up(string_cursor, 8);
        put_u64(entry + 0x30, module.base);
        put_u64(entry + 0x38, module.base + module.entry_point_rva);
        put_u32(entry + 0x40, module.size_of_image);
        put_unicode_string(entry + 0x48, full_buffer, full_name.size());
        put_unicode_string(entry + 0x58, base_buffer, module.name.size());
        put_u32(entry + 0x68, module.is_dll ? 4u : 0u);
        put_u16(entry + 0x6C, 0xFFFF);
    }
    auto link_list = [&](std::uint64_t head, std::uint64_t link_offset, const std::vector<std::size_t>& indices) {
        if (indices.empty()) {
            put_u64(head + 0, head);
            put_u64(head + 8, head);
            return;
        }
        put_u64(head + 0, entry_addresses[indices.front()] + link_offset);
        put_u64(head + 8, entry_addresses[indices.back()] + link_offset);
        for (std::size_t i = 0; i < indices.size(); ++i) {
            const std::uint64_t node = entry_addresses[indices[i]] + link_offset;
            const std::uint64_t next = (i + 1 < indices.size()) ? entry_addresses[indices[i + 1]] + link_offset : head;
            const std::uint64_t prev = (i > 0) ? entry_addresses[indices[i - 1]] + link_offset : head;
            put_u64(node + 0, next);
            put_u64(node + 8, prev);
        }
    };
    std::vector<std::size_t> load_order;
    std::vector<std::size_t> init_order;
    for (std::size_t i = 0; i < modules.size(); ++i) {
        load_order.push_back(i);
        if (modules[i]->is_dll) {
            init_order.push_back(i);
        }
    }
    link_list(layout.ldr + 0x10, 0x00, load_order);
    link_list(layout.ldr + 0x20, 0x10, load_order);
    link_list(layout.ldr + 0x30, 0x20, init_order);

    // PEB
    put_u64(layout.peb + 0x10, root.base);
    put_u64(layout.peb + 0x18, layout.ldr);
    put_u64(layout.peb + 0x20, layout.params);
    put_u64(layout.peb + 0x30, 0);
    put_u64(layout.peb + 0x38, 0);
    put_u64(layout.peb + 0x68, apiset_base + apiset_rva);
    // Stand-in for the CSR shared-memory pointers that
    // CsrClientConnectToServer normally publishes in the PEB. Keep them
    // inside the already mapped, zero-filled environment allocation.
    {
        const std::uint64_t fake_shared = layout.env + 0xF000;
        const std::uint64_t fake_static = layout.env + 0xF800;
        put_u64(fake_static + 8, fake_shared);
        put_u64(layout.peb + 0x88, fake_shared);
        put_u64(layout.peb + 0x98, fake_static);
        put_u64(layout.peb + 0x380, fake_shared);
    }
    put_u32(layout.peb + 0xB8, 1);
    put_u32(layout.peb + 0x118, 10);
    put_u32(layout.peb + 0x11C, 0);
    put_u16(layout.peb + 0x120, 26300);
    put_u16(layout.peb + 0x122, 0);
    put_u32(layout.peb + 0x124, 2);
    put_u32(layout.peb + 0x128, 3);
    put_u32(layout.peb + 0x12C, 6);
    put_u32(layout.peb + 0x130, 0);
    put_u64(layout.peb + 0x138, 1);

    // TEB
    put_u64(layout.teb + 0x08, layout.stack_top);
    put_u64(layout.teb + 0x10, layout.stack_base);
    put_u64(layout.teb + 0x30, layout.teb);
    put_u64(layout.teb + 0x40, 0x1000);
    put_u64(layout.teb + 0x48, 0x1004);
    put_u64(layout.teb + 0x58, 0);
    put_u64(layout.teb + 0x60, layout.peb);
    put_u64(layout.teb + 0x1478, layout.stack_base);
    put_u16(layout.teb + 0x17EE, 0);

    // KUSER_SHARED_DATA (read-only after filling).
    put_u32(layout.kusd + 0x04, 0x0FA00000u);
    put_u16(layout.kusd + 0x2C, 0xAA64);
    put_u16(layout.kusd + 0x2E, 0xAA64);
    write_wide(layout.kusd + 0x30, windows_dir);
    put_u32(layout.kusd + 0x260, 26300);
    put_u32(layout.kusd + 0x264, 1);
    put_u32(layout.kusd + 0x268, 1);
    put_u32(layout.kusd + 0x26C, 10);
    put_u32(layout.kusd + 0x270, 0);
    put_u32(layout.kusd + 0x2D0, 0x100);
    put_u32(layout.kusd + 0x2E8, 0x400000);
    std::uint64_t kusd_base = layout.kusd;
    std::uint64_t kusd_size = 0x1000;
    std::uint32_t kusd_old = 0;
    if (kernel.address_space().protect(&kusd_base, &kusd_size, windroid::kPageReadOnly, &kusd_old) !=
        windroid::kStatusSuccess) {
        std::printf("[FAIL] protect KUSER_SHARED_DATA\n");
        return 1;
    }
    std::string sync_error;
    if (!guest.sync(kernel.address_space(), &sync_error)) {
        std::printf("[FAIL] sync KUSER_SHARED_DATA: %s\n", sync_error.c_str());
        return 1;
    }

    // Initial guest CONTEXT for LdrInitializeThunk -> NtContinue -> entry.
    const std::uint64_t entry_pc = root.base + root.entry_point_rva;
    put_u32(layout.context + 0x00, 0x0040000Fu);
    put_u32(layout.context + kCtxCpsr, 0);
    // Native subsystem processes such as smss.exe expect their first argument
    // to be the PEB. cmd.exe happened not to depend on x0, which masked this
    // missing part of the real process-entry contract.
    put_u64(layout.context + kCtxX0, layout.peb);
    put_u64(layout.context + kCtxX0 + 18 * 8, layout.teb);
    put_u64(layout.context + kCtxSp, layout.stack_top - 0x200);
    put_u64(layout.context + kCtxPc, entry_pc);
    std::printf("[INFO] LdrInitializeThunk=%s entry=%s teb=%s peb=%s sp=%s\n",
                hex(ntdll_module->base + ldri_rva).c_str(), hex(entry_pc).c_str(),
                hex(layout.teb).c_str(), hex(layout.peb).c_str(),
                hex(layout.stack_top - 0x200).c_str());

    // ---- signals + seccomp --------------------------------------------------
    stack_t altstack{};
    altstack.ss_sp = g_altstack;
    altstack.ss_size = kAltStackSize;
    altstack.ss_flags = 0;
    if (::sigaltstack(&altstack, nullptr) != 0) {
        std::printf("[FAIL] sigaltstack\n");
        return 1;
    }
    struct sigaction sys_action {};
    sys_action.sa_sigaction = &wnrealinit_sigsys_handler;
    sys_action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    ::sigemptyset(&sys_action.sa_mask);
    struct sigaction crash_action {};
    crash_action.sa_sigaction = &wnrealinit_crash_handler;
    crash_action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    ::sigemptyset(&crash_action.sa_mask);
    if (::sigaction(SIGSYS, &sys_action, nullptr) != 0 ||
        ::sigaction(SIGSEGV, &crash_action, nullptr) != 0 ||
        ::sigaction(SIGILL, &crash_action, nullptr) != 0 ||
        ::sigaction(SIGBUS, &crash_action, nullptr) != 0 ||
        ::sigaction(SIGABRT, &crash_action, nullptr) != 0 ||
        ::sigaction(SIGTRAP, &crash_action, nullptr) != 0) {
        std::printf("[FAIL] sigaction\n");
        return 1;
    }
    if (std::getenv("WN_SAMPLE_PC") != nullptr) {
        struct sigaction sample_action {};
        sample_action.sa_sigaction = &wnrealinit_sample_handler;
        sample_action.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
        ::sigemptyset(&sample_action.sa_mask);
        if (::sigaction(SIGALRM, &sample_action, nullptr) != 0) {
            std::printf("[FAIL] sigaction SIGALRM\n");
            return 1;
        }
        struct itimerval timer {};
        timer.it_value.tv_usec = 150000;
        timer.it_interval.tv_usec = 150000;
        ::setitimer(ITIMER_REAL, &timer, nullptr);
    }
    int filter_errno = 0;
    const bool filter_ok = ::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 &&
                           windroid::host::install_probe_filter(kLinuxTrapNr, &filter_errno);
    if (!filter_ok) {
        std::printf("[WARN] in-process seccomp install failed (errno=%d)\n", filter_errno);
    }

    // ---- enter the real loader ---------------------------------------------
    g_process_peb = layout.peb;
    g_process_teb = layout.teb;
    g_state.kernel = &kernel;
    g_trace_svc = std::getenv("WN_TRACE_SVC") != nullptr;
    if (const char* create_trace = std::getenv("WN_TRACE_CREATE_DECODE"); create_trace != nullptr) {
        g_trace_create_decode = create_trace[0] != '\0' && create_trace[0] != '0';
    }
    if (const char* skip_text = std::getenv("WN_TRAP_SKIP"); skip_text != nullptr) {
        g_trap_skip = std::atoi(skip_text);
        if (g_trap_skip < 0) {
            g_trap_skip = 0;
        }
    }
    g_state.armed = 1;
    const int jumped = sigsetjmp(g_exit_env, 1);
    std::int64_t guest_return = 0;
    if (jumped == 0) {
        guest_return = wn_call_windows(
            reinterpret_cast<void*>(static_cast<std::uintptr_t>(ntdll_module->base + ldri_rva)),
            layout.context, ntdll_module->base, 0, layout.teb, layout.stack_top - 0x100);
    } else {
        wn_restore_host_x18();
    }
    g_state.armed = 0;

    if (g_state.crash_signal != 0) {
    std::printf("[INFO] crash pc=0x%llx signal=%d x0=0x%llx x1=0x%llx x2=0x%llx x3=0x%llx x19=0x%llx x20=0x%llx x21=0x%llx x22=0x%llx x23=0x%llx x28=0x%llx x29=0x%llx\n",
                static_cast<unsigned long long>(g_state.crash_pc),
                static_cast<int>(g_state.crash_signal),
                static_cast<unsigned long long>(g_state.crash_x[0]),
                static_cast<unsigned long long>(g_state.crash_x[1]),
                static_cast<unsigned long long>(g_state.crash_x[2]),
                static_cast<unsigned long long>(g_state.crash_x[3]),
                static_cast<unsigned long long>(g_state.crash_x[19]),
                static_cast<unsigned long long>(g_state.crash_x[20]),
                static_cast<unsigned long long>(g_state.crash_x[21]),
                static_cast<unsigned long long>(g_state.crash_x[22]),
                static_cast<unsigned long long>(g_state.crash_x[23]),
                static_cast<unsigned long long>(g_state.crash_x[28]),
                static_cast<unsigned long long>(g_state.crash_x[29]));
        for (int i = 0; i < 31; ++i) {
            std::printf("%sx%d=0x%llx", (i % 4 == 0) ? "[REGS]" : "", i,
                        static_cast<unsigned long long>(g_state.crash_x[i]));
            if (i % 4 == 3 || i == 30) {
                std::printf("\n");
            }
        }
    }
    if (g_state.crash_signal != 0) {
        const auto describe = [&](const char* label, std::uint64_t address) {
            windroid::MemoryInfo info{};
            const std::uint32_t st = kernel.address_space().query(address, info);
            std::printf("[INFO] crash %s=0x%llx query=0x%08x state=%u prot=0x%x type=0x%x region_base=0x%llx region_size=0x%llx alloc_base=0x%llx\n",
                        label, static_cast<unsigned long long>(address), st,
                        static_cast<unsigned>(info.state), info.protection, info.type,
                        static_cast<unsigned long long>(info.base),
                        static_cast<unsigned long long>(info.region_size),
                        static_cast<unsigned long long>(info.allocation_base));
        };
        describe("x0", g_state.crash_x[0]);
        describe("x19", g_state.crash_x[19]);
        describe("x20", g_state.crash_x[20]);
        describe("x1", g_state.crash_x[1]);
        describe("sp", g_state.crash_sp);
        for (std::uint64_t i = 50;
             std::getenv("WN_NO_POST") == nullptr && i < g_state.event_count &&
             i < kMaxEvents;
             ++i) {
            const auto read64 = [](std::uint64_t address, std::uint64_t& value) {
                value = 0;
                if (address < 0x10000) {
                    return false;
                }
                value = *reinterpret_cast<const volatile std::uint64_t*>(
                    static_cast<std::uintptr_t>(address));
                return true;
            };
            std::uint64_t base_value = 0;
            std::uint64_t size_value = 0;
            (void)read64(g_state.arg1s[i], base_value);
            (void)read64(g_state.arg2s[i], size_value);
            std::printf("[INFO] post %llu x1=0x%llx -> [0x%llx] x2=0x%llx -> [0x%llx]\n",
                        static_cast<unsigned long long>(i),
                        static_cast<unsigned long long>(g_state.arg1s[i]),
                        static_cast<unsigned long long>(base_value),
                        static_cast<unsigned long long>(g_state.arg2s[i]),
                        static_cast<unsigned long long>(size_value));
        }
        const std::uint64_t stack = g_state.crash_sp & ~std::uint64_t{7};
        std::printf("[INFO] crash stack base=0x%llx:", static_cast<unsigned long long>(stack));
        for (int i = 0; i < 40; ++i) {
            const std::uint64_t word =
                *reinterpret_cast<const volatile std::uint64_t*>(
                    static_cast<std::uintptr_t>(stack + static_cast<std::uint64_t>(i) * 8));
            std::printf(" %llx", static_cast<unsigned long long>(word));
        }
        std::printf("\n");
        windroid::MemoryInfo x20info{};
        (void)kernel.address_space().query(g_state.crash_x[20], x20info);
        if (x20info.state == windroid::RegionState::Commit &&
            g_state.crash_x[20] != 0) {
            const auto* raw = reinterpret_cast<const std::uint16_t*>(
                static_cast<std::uintptr_t>(g_state.crash_x[20]));
            std::printf("[INFO] crash x20 u16[0]=0x%x u16[1]=0x%x text=", raw[0], raw[1]);
            for (int i = 0; i < 96; ++i) {
                const std::uint16_t ch = raw[i];
                if (ch == 0) {
                    break;
                }
                std::putchar(ch < 0x80 ? static_cast<int>(ch) : '?');
            }
            std::printf("\n");
        }
        windroid::MemoryInfo x19info{};
        (void)kernel.address_space().query(g_state.crash_x[19], x19info);
        if (x19info.state == windroid::RegionState::Commit &&
            (x19info.protection & (0x02u | 0x04u | 0x20u | 0x40u)) != 0 &&
            g_state.crash_x[19] != 0) {
            std::printf("[INFO] crash x19 data:");
            const auto* raw = reinterpret_cast<const volatile std::uint16_t*>(
                static_cast<std::uintptr_t>(g_state.crash_x[19]));
            for (int i = 0; i < 48; ++i) {
                std::printf(" %04x", static_cast<unsigned>(raw[i]));
            }
            std::printf("\n");
        }
    }
    std::printf("[INFO] guest %s returned=0x%llx invocations=%llu events=%llu continuations=%llu "
                "bad_outcomes=%llu bad_traps=%llu crash_signal=%d crash_addr=%s crash_pc=%s "
                "crash_lr=%s crash_sp=%s\n",
                g_state.crash_signal != 0 ? "crashed"
                : jumped == 0 ? "returned"
                              : "terminated",
                static_cast<long long>(guest_return),
                static_cast<unsigned long long>(g_state.invocations),
                static_cast<unsigned long long>(g_state.event_count),
                static_cast<unsigned long long>(g_state.continuations),
                static_cast<unsigned long long>(g_state.bad_outcomes),
                static_cast<unsigned long long>(g_state.bad_traps),
                static_cast<int>(g_state.crash_signal), hex(g_state.crash_addr).c_str(),
                hex(g_state.crash_pc).c_str(), hex(g_state.crash_lr).c_str(),
                hex(g_state.crash_sp).c_str());
    std::printf("[INFO] kernel termination=%d exit_status=0x%x memory_backend_failed=%d error=%s\n",
                kernel.termination_requested() ? 1 : 0, kernel.exit_status(),
                kernel.memory_backend_failed() ? 1 : 0, kernel.memory_backend_error().c_str());
    const std::uint64_t shown =
        g_verbose ? (g_state.event_count < 24 ? g_state.event_count : 24) : 0;
    for (std::uint64_t i = 0; i < shown; ++i) {
        const std::uint64_t ssn = g_state.services[i];
        const auto name = service_names.find(static_cast<std::uint16_t>(ssn));
        std::printf("[SVC %3llu] ssn=0x%04llx %-34s -> 0x%08llx lr=0x%llx x0=0x%llx x1=0x%llx x2=0x%llx\n",
                    static_cast<unsigned long long>(i), static_cast<unsigned long long>(ssn),
                    name != service_names.end() ? name->second.c_str() : "(unbound)",
                    static_cast<unsigned long long>(g_state.results[i]),
                    static_cast<unsigned long long>(g_state.callers[i]),
                    static_cast<unsigned long long>(g_state.arg0s[i]),
                    static_cast<unsigned long long>(g_state.arg1s[i]),
                    static_cast<unsigned long long>(g_state.arg2s[i]));
    }
    const bool event_detail = std::getenv("WN_EVENT_DETAIL") != nullptr;
    const std::uint64_t tail_begin =
        !g_verbose
            ? (event_detail
                   ? (g_state.event_count > 240 ? g_state.event_count - 240 : 0)
                   : g_state.event_count)
            : (std::getenv("WN_FULL_EVENTS") != nullptr
                   ? 0
                   : (g_state.event_count > 200 ? g_state.event_count - 200 : 0));
    for (std::uint64_t i = tail_begin; i < g_state.event_count; ++i) {
        const std::uint64_t ssn = g_state.services[i];
        const auto name = service_names.find(static_cast<std::uint16_t>(ssn));
        std::printf("[SVCTAIL %3llu] %-34s -> 0x%08llx lr=0x%llx x0=0x%llx x1=0x%llx x2=0x%llx sp=0x%llx\n",
                    static_cast<unsigned long long>(i),
                    name != service_names.end() ? name->second.c_str() : "(unbound)",
                    static_cast<unsigned long long>(g_state.results[i]),
                    static_cast<unsigned long long>(g_state.callers[i]),
                    static_cast<unsigned long long>(g_state.arg0s[i]),
                    static_cast<unsigned long long>(g_state.arg1s[i]),
                    static_cast<unsigned long long>(g_state.arg2s[i]),
                    static_cast<unsigned long long>(g_state.stacks[i]));
        if (event_detail && ((i >= 20 && i <= 41) || i >= 48)) {
            std::printf("[ARGS %3llu] x3=0x%llx x4=0x%llx x5=0x%llx x6=0x%llx x7=0x%llx\n",
                        static_cast<unsigned long long>(i),
                        static_cast<unsigned long long>(g_state.arg3s[i]),
                        static_cast<unsigned long long>(g_state.arg4s[i]),
                        static_cast<unsigned long long>(g_state.arg5s[i]),
                        static_cast<unsigned long long>(g_state.arg6s[i]),
                        static_cast<unsigned long long>(g_state.arg7s[i]));
            std::printf("[MEM  %3llu] pre=[0x%llx,0x%llx] post=[0x%llx,0x%llx]\n",
                        static_cast<unsigned long long>(i),
                        static_cast<unsigned long long>(g_state.pre_arg1[i]),
                        static_cast<unsigned long long>(g_state.pre_arg2[i]),
                        static_cast<unsigned long long>(g_state.post_arg1[i]),
                        static_cast<unsigned long long>(g_state.post_arg2[i]));
        }
        if (event_detail && ((i >= 17 && i <= 41) || i >= 48)) {
            const int stack_words = std::getenv("WN_DEEP_STACK") != nullptr ? 48 : 16;
            std::printf("[STACK %3llu]", static_cast<unsigned long long>(i));
            for (int word = 0; word < stack_words; ++word) {
                std::printf(" %llx", static_cast<unsigned long long>(g_state.stack_words[i][word]));
            }
            std::printf("\n");
        }
        if (std::getenv("WN_TRACE_CREATE") != nullptr && i == 477) {
            const auto dump_guest = [](const char* label, std::uint64_t pointer, std::size_t size) {
                std::printf("[CREATE] %s @0x%llx\n", label,
                            static_cast<unsigned long long>(pointer));
                for (std::size_t offset = 0; offset < size; offset += 32) {
                    std::printf("[CREATE]   +%03zx:", offset);
                    for (std::size_t word = 0; word < 32 && offset + word < size; word += 4) {
                        std::uint32_t value = 0;
                        std::memcpy(&value,
                                    reinterpret_cast<const void*>(
                                        static_cast<std::uintptr_t>(pointer + offset + word)),
                                    sizeof(value));
                        std::printf(" %08x", value);
                    }
                    std::printf("\n");
                }
            };
            dump_guest("ProcessObjectAttributes", g_state.arg4s[i], 0x30);
            dump_guest("ThreadObjectAttributes", g_state.arg5s[i], 0x30);
            dump_guest("ProcessParameters", g_state.stack_words[i][0], 0x120);
            dump_guest("CreateInfo", g_state.stack_words[i][1], 0x60);
            dump_guest("AttributeList", g_state.stack_words[i][2], 0x80);
        }
    }
    const bool clean_exit = g_state.crash_signal == 0 && kernel.termination_requested() &&
                            kernel.exit_status() == 0;
    const bool cmd_root = windroid::RealModuleLoader::normalize_module_name(root_name) == "cmd.exe";
    if (clean_exit && g_state.bad_traps == 0 && g_state.bad_outcomes == 0) {
        std::printf("[PASS] real ARM64 ntdll loader initialized %s and the process exited with status 0\n",
                    root_name.c_str());
        bool outputs_ok = true;
        if (expect_cmd_outputs && cmd_root) {
            const auto read_output = [](const std::filesystem::path& path) {
                std::string contents;
                std::FILE* const file = std::fopen(path.string().c_str(), "rb");
                if (file == nullptr) {
                    return contents;
                }
                std::fseek(file, 0, SEEK_END);
                const long length = std::ftell(file);
                std::rewind(file);
                if (length > 0 && length <= (1 << 20)) {
                    contents.resize(static_cast<std::size_t>(length));
                    if (std::fread(contents.data(), 1, contents.size(), file) != contents.size()) {
                        contents.clear();
                    }
                }
                std::fclose(file);
                return contents;
            };
            const std::filesystem::path backend(g_windows_dir);
            const std::string ver = read_output(backend / "windroid-ver.txt");
            if (ver.find("Microsoft Windows") != std::string::npos &&
                ver.find("10.0.26300.0") != std::string::npos) {
                std::printf("[PASS] cmd.exe `ver` produced 'Microsoft Windows [Version 10.0.26300.0]'\n");
            } else {
                outputs_ok = false;
                std::printf("[FAIL] cmd.exe `ver` output missing or unexpected (bytes=%zu)\n", ver.size());
            }
            const std::string dir = read_output(backend / "windroid-dir.txt");
            if (dir.size() > 100 && dir.find("WinDroid") != std::string::npos &&
                dir.find("Windows") != std::string::npos) {
                std::printf("[PASS] cmd.exe `dir C:\\` produced a directory listing of C:\\ (%zu bytes)\n", dir.size());
            } else {
                outputs_ok = false;
                std::printf("[FAIL] cmd.exe `dir C:\\` output missing or unexpected (bytes=%zu)\n", dir.size());
            }
        }
        if (outputs_ok) {
            std::printf("result: PASS real Windows ARM64 %s ran in-process and exited cleanly\n",
                        root_name.c_str());
            return 0;
        }
    }
    std::printf("[FAIL] real Windows ARM64 %s did not complete cleanly "
                "(crash_signal=%d bad_traps=%llu bad_outcomes=%llu exit_status=0x%x)\n",
                root_name.c_str(),
                static_cast<int>(g_state.crash_signal),
                static_cast<unsigned long long>(g_state.bad_traps),
                static_cast<unsigned long long>(g_state.bad_outcomes),
                kernel.termination_requested() ? kernel.exit_status() : 0xFFFFFFFFu);
    std::printf("result: FAIL real Windows ARM64 %s run\n", root_name.c_str());
    return 1;
}
