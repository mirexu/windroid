# WinDroid Android 探针 APK（`dev.windroid.app`）

这是一个**用于验证运行时链路、用户态 NT 内核核心与 PE 加载执行路径**的可安装 Android 应用：它在普通 App 进程（应用 UID，无 root）里依次启动三个内置原生探针——`wnprobe` 验证「guest `svc` → seccomp `SECCOMP_RET_TRAP` → `SIGSYS` → `SvcTrap` → 用户态处理器 → 寄存器写回并前进 PC」；`wnkernel` 通过同一条 SIGSYS 链路驱动真实的 `NtKernel`，验证 PE 导出服务绑定、虚拟内存、事件、区段、文件与 `NtClose` 统一关闭；`wnpe` 加载并进入项目自制的 ARM64 PE32+ 可执行文件 `hello.exe`，修复 IAT、映射 RX 内存，由 PE 内的导入调用经同一条链路驱动 `NtKernel` 完成文件写入与进程终止。

> 它**不是 Windows 兼容层本体**，不会运行真实 Windows 程序：`wnkernel` 的服务绑定使用 `tests/pe_fixture.hpp` 生成的合成 PE 镜像，`wnpe` 执行的是项目自制的最小 `hello.exe`（`tools/guest-hello/`），它导入的 `ntdll.dll` 也是合成导出桩（每个桩 `svc #ssn; ret`）。原版 `ntdll.dll`/系统进程/PEB-TEB/完整加载器与会话守护仍是路线图上的后续工作。当前 APK 为 **debug 签名**，只适合开发/测试设备，不是正式发布包。

## 规格

| 项目 | 值 |
| --- | --- |
| 包名 | `dev.windroid.app` |
| 版本 | `versionCode 3` / `versionName 0.3.0`（界面显示） |
| minSdk / targetSdk | 29 / 34 |
| ABI | `arm64-v8a` |
| 原生探针 | `lib/arm64-v8a/libwnprobe_exec.so`（`host/CMakeLists.txt` 的 `wnprobe` 目标）、`lib/arm64-v8a/libwnkernel_exec.so`（`wnkernel` 目标）与 `lib/arm64-v8a/libwnpe_exec.so`（`wnpe` 目标），均为 PIE、16 KiB PT_LOAD 对齐 |
| 构建方式 | **免 Gradle**：`android/build_apk.sh` + Android SDK（NDK/CMake、`javac`、`d8`、`aapt2`、`zipalign`、`apksigner`） |
| CI 产物 | GitHub Actions 工作流 **Android APK**，artifact 名 `windroid-probe-apk` |

## 目录结构

| 路径 | 作用 |
| --- | --- |
| `android/AndroidManifest.xml` | 单 Activity 应用；`debuggable="true"`、`extractNativeLibs="true"`（需要把原生探针释放为可执行文件并从 `nativeLibraryDir` 运行） |
| `android/res/values/strings.xml` | 应用名 `WinDroid` |
| `android/res/drawable/ic_launcher.xml` | 矢量图标 |
| `android/src/dev/windroid/app/MainActivity.java` | 无依赖的纯 Java UI：设备/系统信息卡、状态卡（ALL PASS / FAILED）、「重新运行探针」按钮、终端式日志区 |
| `android/src/dev/windroid/app/ProbeRunner.java` | 依次定位 `nativeLibraryDir` 下的 `libwnprobe_exec.so`、`libwnkernel_exec.so` 与 `libwnpe_exec.so`，各以 `--app-domain` 启动子进程并捕获 stdout，按阶段统计 `[PASS]/[FAIL]`，合并三个阶段的完整报告写入 `files/probe-report.txt` |
| `android/build_apk.sh` | 一键构建脚本（见下） |
| `docs/evidence/` | 真机验证报告与截图（仓库根下） |
| `.github/workflows/android-apk.yml` | 在 `ubuntu-latest` 上构建 APK 并上传 artifact |

## 构建

需要（本地 Git Bash / Linux / macOS）：

- Android SDK：`platforms;android-35`、`build-tools;35.0.0`、`ndk;27.2.12479018`、`cmake;3.22.1`（脚本在 `$ANDROID_HOME/cmake/3.22.1/bin` 或 `$ANDROID_HOME/cmake/<ver>/bin` 中查找 `cmake`/`ninja`）；
- JDK 17（`java`、`javac`、`keytool` 在 PATH）；Python 3（用于打包 zip；可用 `PYTHON_BIN` 指定解释器）；
- 可用的 debug keystore：默认 `~/.android/debug.keystore`（不存在时脚本会用 `keytool` 生成，store/key 密码 `android`，alias `androiddebugkey`）。

```sh
export ANDROID_HOME="$HOME/Android/Sdk"     # 或你的 SDK 路径
bash android/build_apk.sh
```

脚本流程：

1. 用 Android NDK 工具链 CMake + Ninja 配置并构建 root 工程的 `wnprobe`、`wnkernel` 与 `wnpe` 目标（`-DWINDROID_BUILD_TESTS=OFF`，输出到 `android/build/native`），并把 `libwnprobe_exec.so`、`libwnkernel_exec.so`、`libwnpe_exec.so` 复制到打包目录 `android/build/package/lib/arm64-v8a/`；
2. `javac` 编译 Java 源码（`-source 11 -target 11`，只依赖 `android.jar`）；
3. `d8` 生成 `classes.dex`；
4. `aapt2` 编译/链接资源与 manifest，生成基础 APK；
5. Python `zipfile` 把 `classes.dex` 和三个原生探针合并进 APK：`classes.dex` 压缩，原生库以 **`ZIP_STORED`**（不压缩）加入，便于按页对齐（脚本优先使用 `python`，找不到时再用 `python3`）；
6. `zipalign -f -P 16 4` 对齐（未压缩 `.so` 按 16 KiB），再 `zipalign -c -P 16 4` 自检；
7. `apksigner` 用 debug key 签名（v2/v3）。

产物：`android/build/WinDroid-probe-debug.apk`（构建目录被 `.gitignore` 忽略）。脚本末尾会打印 APK 的字节数与 SHA-256。

## 安装与运行

```sh
adb install -r android/build/WinDroid-probe-debug.apk
adb shell am start -n dev.windroid.app/.MainActivity

# 查看 App 私有目录中的原始报告（debuggable 应用可用 run-as）
adb shell run-as dev.windroid.app cat files/probe-report.txt
adb logcat -s WinDroidProbe:I
```

- 启动后自动依次运行三个阶段各一次；界面绿色 **ALL PASS** 表示合计 47 项检查全部通过（`wnprobe` 14 项 + `wnkernel` 20 项 + `wnpe` 13 项，`exit=0`），状态卡与日志区显示完整输出；点「重新运行探针」可再次执行。
- 在真机首次安装若系统已有旧版本，建议先 `adb uninstall dev.windroid.app` 再安装新包，避免旧的兼容性警告/旧原生库缓存。

## 16 KiB 页对齐（Android 15+ 要求）

HONOR Android 17 实测：原生库未按 16 KiB 对齐时，系统会弹出「此应用不符合 16 KB 对齐要求。ELF 文件对齐检查失败：`lib/arm64-v8a/libwnprobe_exec.so` LOAD 区段未对齐」。修复分两层（`wnprobe`、`wnkernel` 与 `wnpe` 三个目标都适用）：

1. `host/CMakeLists.txt`：三个目标都链接 `-pie "-Wl,-z,max-page-size=16384"`，使 ELF 的 PT_LOAD `Align` 为 `0x4000`；
2. `android/build_apk.sh`：原生库以 `ZIP_STORED` 打包，并用 `zipalign -P 16` 做 16 KiB 页对齐（APK 内 `.so` 的偏移对齐）。

核对方法：

```sh
llvm-readelf -l android/build/package/lib/arm64-v8a/libwnprobe_exec.so | grep LOAD   # 期望 Align 0x4000
llvm-readelf -l android/build/package/lib/arm64-v8a/libwnkernel_exec.so | grep LOAD  # 期望 Align 0x4000
llvm-readelf -l android/build/package/lib/arm64-v8a/libwnpe_exec.so | grep LOAD     # 期望 Align 0x4000
zipalign -c -P 16 4 android/build/WinDroid-probe-debug.apk                            # 期望无输出、退出码 0
```

## 为什么使用 `--app-domain`

App 进程由 zygote fork，会继承系统已安装的 seccomp 过滤器。在 HONOR Android 17 上实测：没有自行安装 SIGSYS 处理器的 App 父进程执行 raw `svc` + x8=18（`__NR_lookup_dcookie`）时，会被继承策略 `SECCOMP_RET_TRAP` 终止（Java `Process.waitFor` 得到退出值 `159`，即 SIGSYS 31），导致首次未加参数的真机运行 `result=FAIL checks=0 ... exit=159`。

因此 `ProbeRunner` 对三个阶段都固定传入 `--app-domain`：子进程仍完整执行自己的过滤器与 guest `svc` 陷阱；`wnprobe` 父进程跳过它自己的 x8=18 隔离探测（其第 14 项改为确认父进程 raw `svc #0` `getpid()` 正常且 pid 不变）；`wnkernel` 自行安装只 TRAP Linux syscall 18 的过滤器后在当前进程内运行 21 次 guest `svc`，覆盖 13 个 NT 服务；`wnpe` 同样自行安装 SIGSYS 处理器与过滤器后加载并进入 `hello.exe`，4 次 guest `svc`（0x69/0x6D/0x6B/0x6C）全部经陷阱由 `NtKernel` 应答。HONOR 真机实测三个阶段均 `ALL PASS`，合计 **47 项检查全部通过**（14 + 20 + 13，v0.3.0，`result=PASS checks=47 failures=0 exit=0 elapsedMs=317`）。

## CI 产物

`.github/workflows/android-apk.yml` 在 push/PR（涉及 `android/**`、`host/**`、`src/**`、`include/**`、`tests/**`、`tools/guest-hello/**`、`CMakeLists.txt` 或工作流自身）以及手动 `workflow_dispatch` 时触发：

- 安装 `platforms;android-35`、`build-tools;35.0.0`、`ndk;27.2.12479018`、`cmake;3.22.1`；
- 执行 `bash android/build_apk.sh`；
- 输出 APK 大小与 SHA-256，并通过 `actions/upload-artifact@v4` 上传 `windroid-probe-apk`（保留 30 天）。

下载方式：进入仓库 **Actions → Android APK → 对应运行记录 → Artifacts → windroid-probe-apk**。

## 已验证证据

见 [`docs/evidence/README.md`](../docs/evidence/README.md)：HONOR BKQ-AN00（Android 17 / API 37，arm64-v8a）上 App 域 47/47 通过（`wnprobe` 14 + `wnkernel` 20 + `wnpe` 13，含 `hello.exe` 执行）的 v0.3.0 原始合并报告与界面截图；另保留 v0.2.0（34/34）与 v0.1.0（14/14）的历史证据。
