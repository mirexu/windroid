# WinDroid host tools: portable wrealinspect / wrealimage and native probes
# wnprobe, wnkernel, wnpe, wnrealntdll and wnrealinit (Linux arm64 /
# Android arm64-v8a).
#
# The root CMakeLists.txt adds this directory on every platform. Both programs
# are AArch64 Linux programs:
#   * wnprobe  - executes raw `svc` instructions and maps an arm64 signal
#                ucontext onto windroid::TrapFrame (the bare trap path).
#   * wnkernel - runs the real in-process NtKernel through that same path:
#                raw `svc #imm` -> seccomp RET_TRAP -> SIGSYS -> SvcTrap ->
#                bound PE-derived handler -> resume at svc + 4.
#   * wnpe     - loads a self-made ARM64 Windows PE32+ executable, resolves its
#                IAT against a synthetic ntdll.dll and enters the PE entry
#                point; the guest's imported-service calls take the same
#                seccomp/SIGSYS/NtKernel path end to end.
#   * wnrealntdll - rewrites real ntdll service gates in memory and runs a
#                self-made guest against them.
#   * wnrealinit  - initializes real Windows user-mode loader state and executes
#                a user-supplied ARM64 cmd.exe in-process (v0.6.0); samples are
#                never bundled or downloaded.
# They are built only when the target is AArch64 Linux or Android arm64-v8a;
# everywhere else configuration succeeds, these targets are skipped with a
# status message, and Windows MSVC / x86_64 host builds stay green.

# Portable real-image inspector: reads a Windows ARM64 PE32+ file chosen by the
# user and prints derived facts using only windroid_core. It never embeds or
# downloads Microsoft images, so it is built on every host platform.
add_executable(wrealinspect src/wrealinspect.cpp)
target_link_libraries(wrealinspect PRIVATE windroid_core)
target_compile_features(wrealinspect PRIVATE cxx_std_20)
if (MSVC)
    target_compile_options(wrealinspect PRIVATE /W4 /permissive-)
else()
    target_compile_options(wrealinspect PRIVATE -Wall -Wextra -Wpedantic)
endif()

# Portable real Windows ARM64 static loader probe: resolves API Set contracts,
# follows forwarded exports, applies base relocations and patches IAT slots
# using only windroid_core. Built on every host platform; the caller supplies
# a local Windows image directory and the executable/DLL to inspect.
add_executable(wrealimage src/wrealimage.cpp)
target_link_libraries(wrealimage PRIVATE windroid_core)
target_compile_features(wrealimage PRIVATE cxx_std_20)
if (MSVC)
    target_compile_options(wrealimage PRIVATE /W4 /permissive-)
else()
    target_compile_options(wrealimage PRIVATE -Wall -Wextra -Wpedantic)
endif()
if (ANDROID)
    # Android 15+ 16 KiB-page devices require every packaged ELF to be PIE with
    # 16 KiB PT_LOAD alignment; this executable is packaged in the probe APK.
    target_link_options(wrealimage PRIVATE -pie "-Wl,-z,max-page-size=16384")
endif()

if (ANDROID)
    if (NOT CMAKE_ANDROID_ARCH_ABI STREQUAL "arm64-v8a")
        message(STATUS "WinDroid wnprobe: skipped (Android ABI '${CMAKE_ANDROID_ARCH_ABI}' is not arm64-v8a)")
        return()
    endif()
elseif (NOT (CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$"))
    message(STATUS "WinDroid wnprobe: skipped (requires AArch64 Linux or Android arm64-v8a; current target is '${CMAKE_SYSTEM_NAME} ${CMAKE_SYSTEM_PROCESSOR}')")
    return()
endif()

add_executable(wnprobe
    src/wnprobe.cpp
    src/seccomp_filter.cpp
    src/ucontext_bridge.cpp
    src/sigsys_dispatch.cpp
    src/probe_services.cpp
)

# Reuses the portable core (SyscallTable, SvcTrap, TrapFrame, PE reader).
target_link_libraries(wnprobe PRIVATE windroid_core)

# tests/ is needed only for the header-only tests/pe_fixture.hpp that builds
# the synthetic ntdll.dll service image; no test source is compiled here.
target_include_directories(wnprobe PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../tests
)

target_compile_features(wnprobe PRIVATE cxx_std_20)

# Same warning set as windroid_core; CI additionally passes -Werror.
target_compile_options(wnprobe PRIVATE -Wall -Wextra -Wpedantic -fPIE)
# PIE executable: Android arm64 requires it, and Linux gets the same layout so
# the probe exercises identical position-independent code on both targets.
# max-page-size=16384 makes every PT_LOAD p_align 16 KiB, which Android 15+
# devices with 16 KiB pages require (and checks even for packaged native libs
# extracted from the APK).
target_link_options(wnprobe PRIVATE -pie "-Wl,-z,max-page-size=16384")

add_executable(wnkernel
    src/wnkernel.cpp
    src/seccomp_filter.cpp
    src/ucontext_bridge.cpp
)

# Links the portable core: NtKernel (object manager, sync, sections, files),
# AddressSpace, SyscallTable, SvcTrap, PE reader and the PE fixture's
# synthetic ntdll.dll image.
target_link_libraries(wnkernel PRIVATE windroid_core)

# tests/ provides only the header-only tests/pe_fixture.hpp (synthetic PE32+
# service image).
target_include_directories(wnkernel PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../tests
)

target_compile_features(wnkernel PRIVATE cxx_std_20)
target_compile_options(wnkernel PRIVATE -Wall -Wextra -Wpedantic -fPIE)
target_link_options(wnkernel PRIVATE -pie "-Wl,-z,max-page-size=16384")

add_executable(wnpe
    src/wnpe.cpp
    src/seccomp_filter.cpp
    src/ucontext_bridge.cpp
)

# Links the portable core plus the PE loader (PeExecutable): NtKernel, PE image
# reader, IAT resolution and the synthetic hello.exe / ntdll.dll fixtures.
target_link_libraries(wnpe PRIVATE windroid_core)

# tests/ provides the header-only tests/pe_fixture.hpp and
# tests/hello_pe_fixture.hpp (synthetic ntdll.dll and the self-made ARM64 PE).
target_include_directories(wnpe PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../tests
)

target_compile_features(wnpe PRIVATE cxx_std_20)
target_compile_options(wnpe PRIVATE -Wall -Wextra -Wpedantic -fPIE)
target_link_options(wnpe PRIVATE -pie "-Wl,-z,max-page-size=16384")

add_executable(wnrealntdll
    src/wnrealntdll.cpp
    src/seccomp_filter.cpp
    src/ucontext_bridge.cpp
)

# Reads a user-supplied real Windows ARM64 ntdll.dll at runtime (never embedded
# or downloaded), rewrites its syscall stubs in memory to the gate shape, binds
# services by name and runs the self-made hello_real PE on the real SSNs.
target_link_libraries(wnrealntdll PRIVATE windroid_core)

target_include_directories(wnrealntdll PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../tests
)

target_compile_features(wnrealntdll PRIVATE cxx_std_20)
target_compile_options(wnrealntdll PRIVATE -Wall -Wextra -Wpedantic -fPIE)
target_link_options(wnrealntdll PRIVATE -pie "-Wl,-z,max-page-size=16384")

# Experimental real-image bootstrap probe: maps a user-supplied ARM64 Windows
# image closure at its preferred addresses, builds PEB/TEB/process parameters,
# and enters the real ntdll LdrInitializeThunk under the app-domain trap path.
enable_language(ASM)
add_executable(wnrealinit
    src/wnrealinit.cpp
    src/guest_memory.cpp
    src/win_trampoline.S
    src/seccomp_filter.cpp
    src/ucontext_bridge.cpp
)
target_link_libraries(wnrealinit PRIVATE windroid_core)
target_include_directories(wnrealinit PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/../tests
)
target_compile_features(wnrealinit PRIVATE cxx_std_20)
target_compile_options(wnrealinit PRIVATE -Wall -Wextra -Wpedantic -fPIE)
target_link_options(wnrealinit PRIVATE -pie "-Wl,-z,max-page-size=16384")
