// Host trap-frame bridge and per-thread runtime support for AArch64 Linux and
// Android arm64-v8a.
//
// capture_ucontext()/restore_ucontext() are called from the SIGSYS handler
// (see host/src/wnrealinit.cpp): they translate between the kernel ucontext
// and windroid::TrapFrame.  W1 adds:
//   * explicit snapshot/restore of the thread's FPSIMD state (registered in
//     uc_mcontext.__reserved as an fpsimd_context record), and
//   * a per-thread alternate signal stack manager (a guest worker thread does
//     not inherit its creator's stack).
// The kernel's rt_sigreturn already restores FPSIMD for a normal trap handler;
// the snapshot keeps the bridge self-contained and is the unit a future
// context switch between guest threads would save/restore.
#include "ucontext_bridge.hpp"

#include "fpsimd_state.hpp"
#include "thread_runtime.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>

#if defined(__ANDROID__)
#include "windroid/trap_frame_android.hpp"
#elif !(defined(__aarch64__) && defined(__linux__))
#error "wnprobe's ucontext bridge supports only AArch64 Linux (glibc) and Android arm64-v8a"
#endif

#if defined(__linux__)
#include <signal.h>
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace windroid::host {
namespace {

#if defined(__ANDROID__)

void capture_gprs(const ucontext_t& context, windroid::TrapFrame& frame) noexcept {
    windroid::capture_trap_frame(context, frame);
}

void restore_gprs(const windroid::TrapFrame& frame, ucontext_t& context) noexcept {
    windroid::restore_trap_frame(frame, context);
}

#else

// glibc aarch64: mcontext_t has the same field layout as struct sigcontext from
// <asm/sigcontext.h>: fault_address, regs[31], sp, pc, pstate, then the 4096-
// byte extension-record area __reserved (16-byte aligned, offset 0x120).
void capture_gprs(const ucontext_t& context, windroid::TrapFrame& frame) noexcept {
    const mcontext_t& machine = context.uc_mcontext;
    for (std::size_t i = 0; i < 31; ++i) {
        frame.x[i] = machine.regs[i];
    }
    frame.sp = machine.sp;
    frame.pc = machine.pc;
    frame.pstate = machine.pstate;
}

void restore_gprs(const windroid::TrapFrame& frame, ucontext_t& context) noexcept {
    mcontext_t& machine = context.uc_mcontext;
    for (std::size_t i = 0; i < 31; ++i) {
        machine.regs[i] = frame.x[i];
    }
    machine.sp = frame.sp;
    machine.pc = frame.pc;
    machine.pstate = frame.pstate;
}

#endif

static_assert(offsetof(mcontext_t, __reserved) == 0x120,
              "unexpected AArch64 mcontext_t layout: __reserved must follow pstate");
static_assert(sizeof(((mcontext_t*)nullptr)->__reserved) == kSignalRecordAreaSize,
              "unexpected AArch64 signal record area size");

// ---------------------------------------------------------------------------
// FPSIMD state
// ---------------------------------------------------------------------------

// Per-thread copy of the FPSIMD state captured at trap entry.  It is written
// back at trap exit; a future context switch can build on the same record.
struct SavedFpsimd {
    FpsimdState state;
    std::size_t record_offset = 0;
    bool valid = false;
};
thread_local SavedFpsimd g_saved_fpsimd;

void save_fpsimd(const ucontext_t& context) noexcept {
    g_saved_fpsimd = SavedFpsimd{};
    FpsimdState state;
    std::size_t offset = 0;
    if (find_fpsimd_record(context.uc_mcontext.__reserved,
                           sizeof(context.uc_mcontext.__reserved), offset, state)) {
        g_saved_fpsimd.state = state;
        g_saved_fpsimd.record_offset = offset;
        g_saved_fpsimd.valid = true;
    }
}

void restore_fpsimd(ucontext_t& context) noexcept {
    const SavedFpsimd& saved = g_saved_fpsimd;
    if (!saved.valid) {
        return;
    }
    unsigned char* area = context.uc_mcontext.__reserved;
    if (saved.record_offset > sizeof(context.uc_mcontext.__reserved) - kFpsimdRecordSize) {
        return;
    }
    (void)encode_fpsimd_record(saved.state, area + saved.record_offset, kFpsimdRecordSize);
}

// ---------------------------------------------------------------------------
// Alternate signal stack (one per host thread)
// ---------------------------------------------------------------------------

void set_error(int* error_out, int value) noexcept {
    if (error_out != nullptr) {
        *error_out = value;
    }
}

// Owns one thread's mapping: [guard page][usable stack].  The guard page sits
// below the usable region because the AArch64 stack grows down, so an overflow
// in a signal handler faults instead of corrupting adjacent memory.
struct AltStackState {
    void* mapping = nullptr;
    std::size_t mapping_size = 0;
    void* usable_base = nullptr;
    std::size_t usable_size = 0;

    ~AltStackState() {
        if (mapping == nullptr) {
            return;
        }
        stack_t current{};
        if (::sigaltstack(nullptr, &current) == 0 &&
            (current.ss_flags & SS_DISABLE) == 0 &&
            current.ss_sp == usable_base && current.ss_size == usable_size) {
            stack_t disabled{};
            disabled.ss_flags = SS_DISABLE;
            (void)::sigaltstack(&disabled, nullptr);
        }
        ::munmap(mapping, mapping_size);
    }
};
thread_local AltStackState g_altstack;

}  // namespace

void capture_ucontext(const ucontext_t& context, windroid::TrapFrame& frame) noexcept {
    capture_gprs(context, frame);
    save_fpsimd(context);
}

void restore_ucontext(const windroid::TrapFrame& frame, ucontext_t& context) noexcept {
    restore_gprs(frame, context);
    restore_fpsimd(context);
}

#if defined(__linux__)

bool install_thread_altstack(int* error_out) noexcept {
    set_error(error_out, 0);
    const long page_raw = ::sysconf(_SC_PAGESIZE);
    if (page_raw <= 0) {
        set_error(error_out, EINVAL);
        return false;
    }
    const std::size_t page = static_cast<std::size_t>(page_raw);
    const std::size_t usable = (kThreadAltStackSize + page - 1) & ~(page - 1);
    const std::size_t total = usable + page;

    // Reject a call made while already running on an alternate stack: replacing
    // it underneath the current handler would be unsafe.
    stack_t current{};
    if (::sigaltstack(nullptr, &current) != 0) {
        set_error(error_out, errno);
        return false;
    }
    if ((current.ss_flags & SS_ONSTACK) != 0) {
        set_error(error_out, EPERM);
        return false;
    }

    void* mapping = ::mmap(nullptr, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) {
        set_error(error_out, errno);
        return false;
    }
    unsigned char* usable_base = static_cast<unsigned char*>(mapping) + page;
    if (::mprotect(usable_base, usable, PROT_READ | PROT_WRITE) != 0) {
        const int error = errno;
        ::munmap(mapping, total);
        set_error(error_out, error);
        return false;
    }

    stack_t stack{};
    stack.ss_sp = usable_base;
    stack.ss_size = usable;
    stack.ss_flags = 0;
    if (::sigaltstack(&stack, nullptr) != 0) {
        const int error = errno;
        ::munmap(mapping, total);
        set_error(error_out, error);
        return false;
    }

    // A successful sigaltstack() atomically replaces any previous stack; free
    // the mapping this helper owned, if any.
    void* old_mapping = g_altstack.mapping;
    const std::size_t old_mapping_size = g_altstack.mapping_size;
    g_altstack.mapping = mapping;
    g_altstack.mapping_size = total;
    g_altstack.usable_base = usable_base;
    g_altstack.usable_size = usable;
    if (old_mapping != nullptr) {
        ::munmap(old_mapping, old_mapping_size);
    }
    return true;
}

bool uninstall_thread_altstack(int* error_out) noexcept {
    set_error(error_out, 0);
    if (g_altstack.mapping == nullptr) {
        return true;
    }
    stack_t current{};
    if (::sigaltstack(nullptr, &current) != 0) {
        set_error(error_out, errno);
        return false;
    }
    const bool ours_is_current = (current.ss_flags & SS_DISABLE) == 0 &&
                                 current.ss_sp == g_altstack.usable_base &&
                                 current.ss_size == g_altstack.usable_size;
    if (ours_is_current) {
        if ((current.ss_flags & SS_ONSTACK) != 0) {
            set_error(error_out, EPERM);
            return false;
        }
        stack_t disabled{};
        disabled.ss_flags = SS_DISABLE;
        if (::sigaltstack(&disabled, nullptr) != 0) {
            set_error(error_out, errno);
            return false;
        }
    }
    ::munmap(g_altstack.mapping, g_altstack.mapping_size);
    g_altstack.mapping = nullptr;
    g_altstack.mapping_size = 0;
    g_altstack.usable_base = nullptr;
    g_altstack.usable_size = 0;
    return true;
}

bool thread_altstack_installed() noexcept {
    if (g_altstack.mapping == nullptr) {
        return false;
    }
    stack_t current{};
    if (::sigaltstack(nullptr, &current) != 0) {
        return false;
    }
    return (current.ss_flags & SS_DISABLE) == 0 &&
           current.ss_sp == g_altstack.usable_base &&
           current.ss_size == g_altstack.usable_size;
}

bool thread_altstack_range(void** base, std::size_t* size) noexcept {
    if (!thread_altstack_installed()) {
        return false;
    }
    if (base != nullptr) {
        *base = g_altstack.usable_base;
    }
    if (size != nullptr) {
        *size = g_altstack.usable_size;
    }
    return true;
}

#endif  // defined(__linux__)

}  // namespace windroid::host

// C-linkage accessor used by win_trampoline.S.  Keeping the accessor here (in
// host C++ code) means the assembly never has to know how the thread_local slot
// is implemented; the call happens before guest entry or after guest return.
extern "C" __attribute__((visibility("default")))
windroid::host::TrampolineSlot* wn_trampoline_slot() noexcept {
    return &windroid::host::trampoline_slot();
}
