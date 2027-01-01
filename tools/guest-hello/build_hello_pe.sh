#!/usr/bin/env bash
# Rebuild the minimal ARM64 Windows PE guest and refresh its embedded header.
#
# Requires an Android NDK r27+ (clang with the aarch64-windows-msvc target,
# llvm-dlltool and ld.lld). Set ANDROID_NDK_HOME (or ANDROID_NDK_ROOT), or let
# the script pick the newest NDK under the standard Android SDK location.
#
# The checked-in tests/hello_pe_fixture.hpp is what the normal CMake build
# consumes; this script only needs to run when hello.S or ntdll.def changes.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$here"

ndk="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$ndk" ]; then
    sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/AppData/Local/Android/Sdk}}"
    ndk="$(ls -d "$sdk"/ndk/* 2>/dev/null | sort -V | tail -n 1 || true)"
fi
if [ -z "$ndk" ] || [ ! -d "$ndk" ]; then
    echo "error: Android NDK not found; set ANDROID_NDK_HOME" >&2
    exit 1
fi

host=""
for candidate in linux-x86_64 windows-x86_64 darwin-arm64 darwin-x86_64; do
    if [ -x "$ndk/toolchains/llvm/prebuilt/$candidate/bin/clang" ] ||
       [ -x "$ndk/toolchains/llvm/prebuilt/$candidate/bin/clang.exe" ]; then
        host="$candidate"
        break
    fi
done
if [ -z "$host" ]; then
    echo "error: no LLVM toolchain under $ndk/toolchains/llvm/prebuilt" >&2
    exit 1
fi
bin="$ndk/toolchains/llvm/prebuilt/$host/bin"
exe=""
if [ -x "$bin/clang.exe" ]; then
    exe=".exe"
fi

mkdir -p build
"$bin/clang$exe" --target=aarch64-windows-msvc -c hello.S -o build/hello.obj
"$bin/clang$exe" --target=aarch64-windows-msvc -DWINDROID_REAL_NTDLL_GATE \
    -c hello.S -o build/hello_real.obj
"$bin/llvm-dlltool$exe" -m arm64 -d ntdll.def -l build/ntdll.lib
# MSYS/Git Bash would otherwise rewrite the /option:value switches into paths.
MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1 \
    "$bin/ld.lld$exe" -flavor link /entry:entry /subsystem:console /nodefaultlib \
    /machine:arm64 /Brepro /out:build/hello.exe build/hello.obj build/ntdll.lib
MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1 \
    "$bin/ld.lld$exe" -flavor link /entry:entry /subsystem:console /nodefaultlib \
    /machine:arm64 /Brepro /out:build/hello_real.exe build/hello_real.obj build/ntdll.lib

python_bin=""
for candidate in python3 python; do
    # On Windows, "python3" can be the Microsoft Store alias, which exists on
    # PATH but cannot run scripts. Probe that the interpreter really works.
    if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys' >/dev/null 2>&1; then
        python_bin="$candidate"
        break
    fi
done
if [ -z "$python_bin" ]; then
    echo "error: no working Python 3 interpreter found" >&2
    exit 1
fi
"$python_bin" embed.py build/hello.exe ../../tests/hello_pe_fixture.hpp
"$python_bin" embed.py build/hello_real.exe ../../tests/hello_real_pe_fixture.hpp kHelloRealPeImage
