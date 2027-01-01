// seccomp-BPF program for wnprobe.
//
// The filter traps exactly one Linux system call number on AArch64 and allows
// everything else. It is installed on the calling thread only: no TSYNC, so
// the parent (and any other thread) is never affected.
#pragma once

#include <cstdint>
#include <vector>

#include <linux/filter.h>

namespace windroid::host {

// Builds the cBPF program:
//   load seccomp_data.arch;  if arch != AUDIT_ARCH_AARCH64 -> ALLOW
//   load seccomp_data.nr;    if nr == probe_syscall        -> TRAP
//                            else                           -> ALLOW
// A non-AArch64 caller can therefore never reach the TRAP return, which is
// the conventional seccomp arch check. 7 instructions.
std::vector<sock_filter> build_probe_filter(std::uint32_t probe_syscall);

// Installs build_probe_filter(probe_syscall) with
// prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) on the calling thread
// only. PR_SET_NO_NEW_PRIVS must already have been set. On failure returns
// false and, when non-null, stores errno in *error_out.
bool install_probe_filter(std::uint32_t probe_syscall, int* error_out = nullptr) noexcept;

}  // namespace windroid::host
