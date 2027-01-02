#include "seccomp_filter.hpp"

#include <cerrno>
#include <cstddef>

#include <linux/audit.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace windroid::host {
namespace {

constexpr std::uint16_t kLdAbsWord = static_cast<std::uint16_t>(BPF_LD | BPF_W | BPF_ABS);
constexpr std::uint16_t kJeqK = static_cast<std::uint16_t>(BPF_JMP | BPF_JEQ | BPF_K);
constexpr std::uint16_t kRetK = static_cast<std::uint16_t>(BPF_RET | BPF_K);

constexpr sock_filter allow_insn() noexcept {
    return sock_filter{kRetK, 0, 0, SECCOMP_RET_ALLOW};
}

}  // namespace

std::vector<sock_filter> build_probe_filter(std::uint32_t probe_syscall) {
    constexpr std::uint32_t kArchOffset = offsetof(seccomp_data, arch);
    constexpr std::uint32_t kNrOffset = offsetof(seccomp_data, nr);
    static_assert(kArchOffset == 4, "struct seccomp_data::arch must follow nr");
    static_assert(kNrOffset == 0, "struct seccomp_data::nr must be first");

    std::vector<sock_filter> program;
    program.reserve(7);

    // 0: A = seccomp_data.arch
    program.push_back(sock_filter{kLdAbsWord, 0, 0, kArchOffset});
    // 1: if (A == AUDIT_ARCH_AARCH64) goto 3 else goto 2
    program.push_back(sock_filter{kJeqK, 1, 0, AUDIT_ARCH_AARCH64});
    // 2: return ALLOW (wrong architecture: never trap)
    program.push_back(allow_insn());
    // 3: A = seccomp_data.nr
    program.push_back(sock_filter{kLdAbsWord, 0, 0, kNrOffset});
    // 4: if (A == probe_syscall) goto 6 else goto 5
    program.push_back(sock_filter{kJeqK, 1, 0, probe_syscall});
    // 5: return ALLOW (every other syscall)
    program.push_back(allow_insn());
    // 6: return TRAP (only the probe syscall reaches here)
    program.push_back(sock_filter{kRetK, 0, 0, SECCOMP_RET_TRAP});
    return program;
}

bool install_probe_filter(std::uint32_t probe_syscall, int* error_out) noexcept {
    // Built before the filter is active; the vector only frees memory after
    // prctl() has copied the program into the kernel, which the filter allows.
    const std::vector<sock_filter> program = build_probe_filter(probe_syscall);
    if (program.size() > 0xFFFFu) {
        if (error_out != nullptr) {
            *error_out = EINVAL;
        }
        return false;
    }
    sock_fprog description{};
    description.len = static_cast<unsigned short>(program.size());
    description.filter = const_cast<sock_filter*>(program.data());

    // No SECCOMP_FILTER_FLAG_TSYNC: the calling thread only. The caller must
    // already have set PR_SET_NO_NEW_PRIVS (seccomp refuses the filter
    // otherwise for an unprivileged process).
    const int rc = ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &description, 0UL, 0UL);
    if (rc != 0) {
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

bool install_probe_filter_tsync(std::uint32_t probe_syscall, int* error_out) noexcept {
    // Built before the filter is active; the vector only frees memory after the
    // kernel has copied the program, which the filter allows.
    const std::vector<sock_filter> program = build_probe_filter(probe_syscall);
    if (program.size() > 0xFFFFu) {
        if (error_out != nullptr) {
            *error_out = EINVAL;
        }
        return false;
    }
    sock_fprog description{};
    description.len = static_cast<unsigned short>(program.size());
    description.filter = const_cast<sock_filter*>(program.data());

    // seccomp(2) is the only interface that accepts SECCOMP_FILTER_FLAG_TSYNC;
    // prctl(PR_SET_SECCOMP) cannot express the flag.  TSYNC requires every
    // thread to share the same filter ancestry; threads created afterwards
    // inherit the filter from their creator.  The caller must already have set
    // PR_SET_NO_NEW_PRIVS (seccomp refuses the filter otherwise).
    const long rc = ::syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                              SECCOMP_FILTER_FLAG_TSYNC, &description);
    if (rc != 0) {
        if (error_out != nullptr) {
            // On failure seccomp(2) returns -1 and sets errno.  If TSYNC could
            // not be applied to every thread, the kernel instead returns the
            // positive TID of a thread that caused the failure.
            *error_out = (rc > 0) ? static_cast<int>(rc) : errno;
        }
        return false;
    }
    if (error_out != nullptr) {
        *error_out = 0;
    }
    return true;
}

}  // namespace windroid::host
