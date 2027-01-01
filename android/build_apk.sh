#!/usr/bin/env bash
# Build the WinDroid probe APK without Gradle: Android SDK tools + JDK only.
#
# Steps: NDK cross-build of `wnprobe`, `wnkernel`, `wnpe`, `wnrealntdll`,
# `wrealimage` and `wnrealinit` (arm64-v8a) -> javac ->
# d8 -> aapt2 -> merge classes.dex and lib/arm64-v8a/lib{wnprobe,wnkernel,wnpe,wnrealntdll,wrealimage,wnrealinit}_exec.so
# -> zipalign -> apksigner (debug key). Works on Linux CI and in Git Bash on
# Windows.
#
# Environment overrides:
#   ANDROID_HOME / ANDROID_SDK_ROOT  Android SDK root (auto-detected)
#   ANDROID_NDK_HOME                 NDK root (default: $SDK/ndk/27.2.12479018)
#   ANDROID_PLATFORM                 platform dir (default: android-35)
#   BUILD_TOOLS_VERSION              build-tools version (default: 35.0.0)
#   PYTHON_BIN                       Python 3 interpreter (default: python, else python3)
#   WINDROID_KEYSTORE                debug keystore (default: ~/.android/debug.keystore)
#   WINDROID_APK_OUT                 output dir (default: android/build)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${WINDROID_APK_OUT:-$ROOT/android/build}"
OUT="${OUT%/}"

ANDROID_PLATFORM="${ANDROID_PLATFORM:-android-35}"
BUILD_TOOLS_VERSION="${BUILD_TOOLS_VERSION:-35.0.0}"
NDK_VERSION="${NDK_VERSION:-27.2.12479018}"

log() { printf '[build_apk] %s\n' "$*"; }
die() { printf '[build_apk] error: %s\n' "$*" >&2; exit 1; }

# Convert a POSIX path to a native path for Windows .exe/.bat tools when
# running under Git Bash/MSYS; on Linux this is an identity function.
native_path() {
    if command -v cygpath >/dev/null 2>&1; then
        cygpath -m "$1"
    else
        printf '%s' "$1"
    fi
}

# ---------------------------------------------------------------- SDK / NDK
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "$SDK" ]; then
    if [ -d "$HOME/Android/Sdk" ]; then
        SDK="$HOME/Android/Sdk"
    elif [ -d "/c/Users/$USERNAME/AppData/Local/Android/Sdk" ]; then
        SDK="/c/Users/$USERNAME/AppData/Local/Android/Sdk"
    fi
fi
[ -n "$SDK" ] && [ -d "$SDK" ] || die "Android SDK not found; set ANDROID_HOME"
SDK="${SDK%/}"

NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$NDK" ]; then
    if [ -d "$SDK/ndk/$NDK_VERSION" ]; then
        NDK="$SDK/ndk/$NDK_VERSION"
    else
        NDK="$(ls -d "$SDK"/ndk/* 2>/dev/null | sort -V | tail -1 || true)"
    fi
fi
[ -n "$NDK" ] && [ -f "$NDK/build/cmake/android.toolchain.cmake" ] || die "NDK not found; set ANDROID_NDK_HOME"

BT="$SDK/build-tools/$BUILD_TOOLS_VERSION"
if [ ! -d "$BT" ]; then
    BT="$(ls -d "$SDK"/build-tools/* 2>/dev/null | sort -V | tail -1 || true)"
fi
[ -n "$BT" ] && [ -d "$BT" ] || die "Android build-tools not found in $SDK/build-tools"

PLATFORM_DIR="$SDK/platforms/$ANDROID_PLATFORM"
if [ ! -f "$PLATFORM_DIR/android.jar" ]; then
    PLATFORM_DIR="$(ls -d "$SDK"/platforms/android-* 2>/dev/null | sort -V | tail -1 || true)"
fi
ANDROID_JAR="$PLATFORM_DIR/android.jar"
[ -f "$ANDROID_JAR" ] || die "android.jar not found in $SDK/platforms"

# ---------------------------------------------------------------- toolchain
for tool in javac jar keytool python; do
    command -v "$tool" >/dev/null 2>&1 || die "'$tool' not found on PATH (install a JDK 17+ and Python 3)"
done
[ -f "$BT/aapt2" ] || [ -f "$BT/aapt2.exe" ] || die "aapt2 not found in $BT"
[ -f "$BT/zipalign" ] || [ -f "$BT/zipalign.exe" ] || die "zipalign not found in $BT"
[ -f "$BT/lib/d8.jar" ] || die "d8.jar not found in $BT/lib"
[ -f "$BT/lib/apksigner.jar" ] || die "apksigner.jar not found in $BT/lib"
AAPT2="$BT/aapt2"; [ -x "$AAPT2" ] || AAPT2="$BT/aapt2.exe"
ZIPALIGN="$BT/zipalign"; [ -x "$ZIPALIGN" ] || ZIPALIGN="$BT/zipalign.exe"

PYTHON_BIN="${PYTHON_BIN:-}"
if [ -z "$PYTHON_BIN" ]; then
    # Prefer `python` when present: on Windows/Git Bash `python3` may resolve to
    # the Microsoft Store stub, which exits 49 without doing anything.
    if command -v python >/dev/null 2>&1; then PYTHON_BIN=python
    elif command -v python3 >/dev/null 2>&1; then PYTHON_BIN=python3
    else die "Python 3 not found (set PYTHON_BIN)"
    fi
fi

# Prefer the SDK's CMake + Ninja (both available on CI and local SDK installs).
CMAKE_BIN="${CMAKE_BIN:-}"
if [ -z "$CMAKE_BIN" ]; then
    if [ -x "$SDK/cmake/3.22.1/bin/cmake" ]; then
        CMAKE_BIN="$SDK/cmake/3.22.1/bin/cmake"
    elif [ -f "$SDK/cmake/3.22.1/bin/cmake.exe" ]; then
        CMAKE_BIN="$SDK/cmake/3.22.1/bin/cmake.exe"
    else
        CMAKE_BIN="$(command -v cmake || true)"
    fi
fi
[ -n "$CMAKE_BIN" ] || die "cmake not found; install cmake or SDK cmake;3.22.1"
CMAKE_DIR="$(dirname "$CMAKE_BIN")"
if command -v cygpath >/dev/null 2>&1; then
    CMAKE_DIR="$(cygpath -u "$CMAKE_DIR")"
fi
PATH="$CMAKE_DIR:$PATH"
export PATH
command -v ninja >/dev/null 2>&1 || die "ninja not found (expected next to cmake or on PATH)"

log "SDK=$SDK"
log "NDK=$NDK"
log "build-tools=$BT"
log "android.jar=$ANDROID_JAR"

mkdir -p "$OUT"
rm -rf "$OUT/native" "$OUT/classes" "$OUT/dex" "$OUT/package"
mkdir -p "$OUT/classes" "$OUT/dex" "$OUT/package/lib/arm64-v8a"

# ---------------------------------------------------------------- native probe
log "configuring native probes (arm64-v8a, android-29, Release)"
"$CMAKE_BIN" -S "$(native_path "$ROOT")" -B "$(native_path "$OUT/native")" \
    -G Ninja \
    -DCMAKE_MAKE_PROGRAM="$(native_path "$(command -v ninja)")" \
    -DCMAKE_TOOLCHAIN_FILE="$(native_path "$NDK/build/cmake/android.toolchain.cmake")" \
    -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-29 -DANDROID_STL=c++_static \
    -DCMAKE_BUILD_TYPE=Release -DWINDROID_BUILD_TESTS=OFF
log "building wnprobe, wnkernel, wnpe, wnrealntdll, wrealimage and wnrealinit"
"$CMAKE_BIN" --build "$(native_path "$OUT/native")" --target wnprobe wnkernel wnpe wnrealntdll wrealimage wnrealinit --parallel
NATIVE_DIR="$OUT/native/host"
for pair in "wnprobe:libwnprobe_exec.so" "wnkernel:libwnkernel_exec.so" "wnpe:libwnpe_exec.so" "wnrealntdll:libwnrealntdll_exec.so" "wrealimage:libwrealimage_exec.so" "wnrealinit:libwnrealinit_exec.so"; do
    target="${pair%%:*}"
    libname="${pair#*:}"
    [ -f "$NATIVE_DIR/$target" ] || die "$target binary not produced at $NATIVE_DIR/$target"
    cp "$NATIVE_DIR/$target" "$OUT/package/lib/arm64-v8a/$libname"
    log "native probe $target: $(wc -c < "$OUT/package/lib/arm64-v8a/$libname") bytes"
done

# ---------------------------------------------------------------- Java -> dex
log "compiling Java sources"
SOURCES_LIST="$OUT/java-sources.txt"
: > "$SOURCES_LIST"
while IFS= read -r src; do
    native_path "$src" >> "$SOURCES_LIST"
    printf '\n' >> "$SOURCES_LIST"
done < <(find "$ROOT/android/src" -name '*.java' -print | sort)
"${JAVAC:-javac}" -encoding UTF-8 -source 11 -target 11 -Xlint:-options \
    -classpath "$(native_path "$ANDROID_JAR")" \
    -d "$(native_path "$OUT/classes")" "@$(native_path "$SOURCES_LIST")"

CLASSES_JAR="$OUT/package/classes.jar"
"${JAR:-jar}" cf "$(native_path "$CLASSES_JAR")" -C "$(native_path "$OUT/classes")" .
log "dexing"
JAVA_BIN="${JAVA_BIN:-java}"
"$JAVA_BIN" -cp "$(native_path "$BT/lib/d8.jar")" com.android.tools.r8.D8 \
    --release --min-api 29 --lib "$(native_path "$ANDROID_JAR")" \
    --output "$(native_path "$OUT/dex")" "$(native_path "$CLASSES_JAR")"
[ -f "$OUT/dex/classes.dex" ] || die "d8 did not produce classes.dex"

# ---------------------------------------------------------------- resources
log "compiling and linking resources"
RES_ZIP="$OUT/compiled_res.zip"
BASE_APK="$OUT/base.apk"
rm -f "$RES_ZIP" "$BASE_APK"
"$AAPT2" compile --dir "$(native_path "$ROOT/android/res")" -o "$(native_path "$RES_ZIP")"
"$AAPT2" link -o "$(native_path "$BASE_APK")" \
    --manifest "$(native_path "$ROOT/android/AndroidManifest.xml")" \
    -I "$(native_path "$ANDROID_JAR")" \
    --min-sdk-version 29 --target-sdk-version 34 \
    --version-code 6 --version-name 0.6.0 \
    "$(native_path "$RES_ZIP")"

# ---------------------------------------------------------------- assemble APK
UNSIGNED_APK="$OUT/WinDroid-probe-unsigned.apk"
ALIGNED_APK="$OUT/WinDroid-probe-aligned.apk"
OUT_APK="$OUT/WinDroid-probe-debug.apk"
rm -f "$UNSIGNED_APK" "$ALIGNED_APK" "$OUT_APK"
log "packaging APK"
"$PYTHON_BIN" - "$(native_path "$BASE_APK")" "$(native_path "$OUT/dex")" \
    "$(native_path "$OUT/package/lib/arm64-v8a/libwnprobe_exec.so")" \
    "$(native_path "$OUT/package/lib/arm64-v8a/libwnkernel_exec.so")" \
    "$(native_path "$OUT/package/lib/arm64-v8a/libwnpe_exec.so")" \
    "$(native_path "$OUT/package/lib/arm64-v8a/libwnrealntdll_exec.so")" \
    "$(native_path "$OUT/package/lib/arm64-v8a/libwrealimage_exec.so")" \
    "$(native_path "$OUT/package/lib/arm64-v8a/libwnrealinit_exec.so")" \
    "$(native_path "$UNSIGNED_APK")" <<'PY'
import os
import sys
import zipfile

base_apk, dex_dir, wnprobe_lib, wnkernel_lib, wnpe_lib, wnrealntdll_lib, wrealimage_lib, wnrealinit_lib, out_apk = sys.argv[1:10]
with zipfile.ZipFile(base_apk, "r") as src, zipfile.ZipFile(out_apk, "w", zipfile.ZIP_DEFLATED) as dst:
    for item in src.infolist():
        data = src.read(item.filename)
        dst.writestr(item, data)
    dst.write(os.path.join(dex_dir, "classes.dex"), "classes.dex")
    # Native probes: stored uncompressed so zipalign -P 16 can page-align them;
    # all ELFs are linked with 16 KiB PT_LOAD alignment.
    dst.write(wnprobe_lib, "lib/arm64-v8a/libwnprobe_exec.so", compress_type=zipfile.ZIP_STORED)
    dst.write(wnkernel_lib, "lib/arm64-v8a/libwnkernel_exec.so", compress_type=zipfile.ZIP_STORED)
    dst.write(wnpe_lib, "lib/arm64-v8a/libwnpe_exec.so", compress_type=zipfile.ZIP_STORED)
    # wnrealntdll embeds no Microsoft binary: it reads the user's ntdll.dll path.
    dst.write(wnrealntdll_lib, "lib/arm64-v8a/libwnrealntdll_exec.so", compress_type=zipfile.ZIP_STORED)
    # wrealimage embeds no Microsoft binary: it reads a user-supplied directory.
    dst.write(wrealimage_lib, "lib/arm64-v8a/libwrealimage_exec.so", compress_type=zipfile.ZIP_STORED)
    # wnrealinit embeds no Microsoft binary: it executes a user-supplied Windows tree.
    dst.write(wnrealinit_lib, "lib/arm64-v8a/libwnrealinit_exec.so", compress_type=zipfile.ZIP_STORED)
print("packaged:", out_apk)
PY

"$ZIPALIGN" -f -P 16 4 "$(native_path "$UNSIGNED_APK")" "$(native_path "$ALIGNED_APK")"
"$ZIPALIGN" -c -P 16 4 "$(native_path "$ALIGNED_APK")" >/dev/null

# ---------------------------------------------------------------- sign (debug)
KEYSTORE="${WINDROID_KEYSTORE:-$HOME/.android/debug.keystore}"
if [ ! -f "$KEYSTORE" ]; then
    log "generating debug keystore at $KEYSTORE"
    mkdir -p "$(dirname "$KEYSTORE")"
    "${KEYTOOL:-keytool}" -genkeypair -v \
        -keystore "$(native_path "$KEYSTORE")" \
        -storepass android -keypass android \
        -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
        -dname "CN=Android Debug,O=Android,C=US" >/dev/null
fi
log "signing APK (debug key)"
"$JAVA_BIN" -jar "$(native_path "$BT/lib/apksigner.jar")" sign \
    --ks "$(native_path "$KEYSTORE")" --ks-key-alias androiddebugkey \
    --ks-pass pass:android --key-pass pass:android \
    --out "$(native_path "$OUT_APK")" "$(native_path "$ALIGNED_APK")"
"$JAVA_BIN" -jar "$(native_path "$BT/lib/apksigner.jar")" verify --verbose "$(native_path "$OUT_APK")" \
    | sed -n '1,4p'

rm -f "$OUT/package/classes.jar"
log "done: $OUT_APK ($(wc -c < "$OUT_APK") bytes)"
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$OUT_APK"
fi
