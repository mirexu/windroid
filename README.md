<div align="center">

# WinDroid

**在普通 Android 手机上运行 Windows 程序 —— 无需 Root、无需虚拟机**

[![CI](https://github.com/mirexu/windroid/actions/workflows/ci.yml/badge.svg)](https://github.com/mirexu/windroid/actions/workflows/ci.yml)
[![Android APK](https://github.com/mirexu/windroid/actions/workflows/android-apk.yml/badge.svg)](https://github.com/mirexu/windroid/actions/workflows/android-apk.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Stage: research prototype](https://img.shields.io/badge/stage-research%20prototype-orange.svg)](docs/roadmap.md)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C.svg)](https://en.cppreference.com/w/cpp/20)
[![Platform: Android / Windows ARM64](https://img.shields.io/badge/platform-Android%20%7C%20Windows%20ARM64-3DDC84.svg)](docs/architecture.md)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)
[![Discussions](https://img.shields.io/badge/Discussions-join-blue.svg)](https://github.com/mirexu/windroid/discussions)

[架构设计](docs/architecture.md) · [路线图](docs/roadmap.md) · [参与贡献](CONTRIBUTING.md) · [Discussions](https://github.com/mirexu/windroid/discussions) · [Issues](https://github.com/mirexu/windroid/issues)

</div>

> **项目状态：research prototype（v0.6.0，M2 真机里程碑已达成）。** 2027-01-01 在 **HONOR BKQ-AN00（Android 17 / API 37，arm64-v8a）** 的普通 Android App 进程内，WinDroid 0.6.0 依次通过 **70/70 项检查**。第六阶段 `wnrealinit` 加载用户自备的真实 Windows 11 ARM64（build 26300）`cmd.exe`、`ucrtbase.dll`、`ntdll.dll`、`kernelbase.dll`、`kernel32.dll` 以及系统资源，进入微软用户态加载器路径，在同一个 Android 进程里实际执行了 `cmd.exe /c ver` 与 `cmd.exe /c dir C:\`，内核以退出码 `0` 正常终止：
>
> - `ver` 输出 `Microsoft Windows [Version 10.0.26300.0]`；
> - `dir C:\` 输出 C 盘卷标 `WinDroid` 与目录列表（437 字节）。
>
> 真机完整报告与截图见 [docs/evidence/app-domain-real-cmd-exec-honor-bkq-an00.txt](docs/evidence/app-domain-real-cmd-exec-honor-bkq-an00.txt)、[结果截图](docs/evidence/app-domain-real-cmd-exec-honor-bkq-an00.png)、[第六阶段终端截图](docs/evidence/app-domain-real-cmd-terminal-honor-bkq-an00.png)。APK 与仓库**不包含任何微软二进制**；`cmd.exe` 等文件由用户从自己的 Windows 镜像提取并放入 App 私有目录。

## 这是什么

WinDroid 是一个独立的**用户态 Windows NT 兼容层**：

- **不 Root、不解锁 Bootloader、不跑虚拟机、不依赖 Wine**。
- 每个 Windows 进程就是一个普通的 Android/Linux 进程。WinDroid 在进程里运行用 C++20 编写的用户态 NT 内核 `NtKernel`，负责虚拟内存、对象/句柄、同步、区段、文件、系统信息与进程终止等服务。
- ARM64 Windows 系统调用桩中的 `svc` 由 Android 进程的 seccomp 过滤器转成 `SIGSYS` 交给用户态处理器。`ntdll` 的 syscall 桩在映射时被改写成带 `x8=18` 的门控桩，再由 `NtKernel` 按从真实 `ntdll.dll` 扫描出的 SSN 分派到按 `Nt*` 名称注册的处理器。
- 真实 Windows 用户态二进制负责高层逻辑：`ntdll`、`kernelbase`、`kernel32`、`ucrtbase`、`cmd.exe` 等都来自用户自备的镜像；WinDroid 提供它们运行所需的内核行为和最小宿主垫片。
- 当前只支持 **ARM64 原生程序**。x64/x86 计划交由 Windows 11 Arm 的 Prism，详见 [ADR-0004](docs/adr/0004-x64-via-prism.md)。

### 独立实现

WinDroid 是独立设计、独立实现的用户态 NT 内核项目（[ADR-0002](docs/adr/0002-clean-room-from-scratch.md)）：**不依赖任何同类项目的代码、运行库、分支或发行版**。我们借鉴公开资料中经过验证的方法论和 ABI 事实，架构、接口、实现与发布由本项目自主维护。

## 实际能力与边界（v0.6.0）

**已经真机验证：**

- 普通 Android App 进程内的 `svc` → seccomp `SECCOMP_RET_TRAP` → `SIGSYS` → 用户态处理器 → 寄存器/PC 写回链路。
- 可移植核心 `windroid_core`：PE32+ 导入/导出解析、API Set Schema 解析、真实镜像加载器（转发导出、重定位、IAT）、服务桩扫描、门控桩改写、地址空间与真实宿主页后备、对象/句柄、同步、区段（文件/页文件/匿名/图像，视图物化与保护）、文件与卷信息、系统信息、进程、线程池属性、NLS、注册表 Hive 静态解析等；**154 个宿主单元测试**在 Linux GCC/Clang 与 Windows MSVC 通过。
- `NtKernel` 提供 **29 个内置服务处理器**；`wnrealinit` 在真机从真实 `ntdll.dll` 的 2509 个命名导出、979 个服务桩、489 个唯一 SSN 中按名字绑定 40 个处理器，并将 979/979 个桩改写为门控桩。
- 真实微软用户态代码的**端到端执行**：在 v0.6.0 App 域第六阶段中，`wnrealinit` 使用真实的 `LdrInitializeThunk`、加载器初始化、KnownDlls、NLS 与文件/区段路径完成 `cmd.exe` 初始化。一次真机运行完成 1558 次系统调用分派，`bad_outcomes=0`、`bad_traps=0`、`crash_signal=0`，最终 `NtTerminateProcess` 退出码 `0`，`ver` 与 `dir C:\` 的实际输出通过校验。
- 可安装 Android 探针 APK `dev.windroid.app` v0.6.0（versionCode 6，minSdk 29 / targetSdk 34，arm64-v8a，debug 签名，16 KiB 页对齐）：一个 App 进程内依次运行六个原生阶段并以 **70/70 PASS**。本次最终重建并安装复测的本地 APK 为 29,926,329 字节，SHA-256 `49fa95dacb0bd4f8cfc9330503210b888019ed6ff139afc533cf68e8c2acfd02`。

**尚未实现 / 当前限制：**

- 这仍是**研究原型和受控运行器**，不是可以直接双击任意 Windows 程序的成品兼容层。当前真实执行范围是 `cmd.exe` 的 `ver`、`dir` 内置命令，由 `wnrealinit` 使用命令行 `/c` 与重定向到 `C:\` 验证；**没有交互式控制台、真实 CSR/ConDrv、完整 Win32 图形/窗口子系统、注册表在线服务、网络、音频、多进程会话或 `win32u`/GDI**。
- 运行时当前由单个研究探针拉起，使用约 40 个针对该 `cmd.exe` 路径补齐的服务和宿主侧垫片（文件后端、CSR/控制台最小替身、NLS 映射、固定 PEB/TEB/共享用户数据等）。尚未形成通用进程模型、线程创建、异常分发、APC、完整加载器与系统调用覆盖。
- `RealModuleLoader` 是独立的静态/装载组件；真机执行走 `wnrealinit` 在宿主进程内建立的用户态 NT 环境。两者共享大量核心代码，但并非同一个“安装 Windows”的通用产品入口。
- 已知输入只有一份 Windows 11 ARM64 build 26300 样本与一台 HONOR BKQ-AN00；其它版本、其它 SoC/内核、多机兼容矩阵、性能与稳定性尚未验证。
- 微软二进制由用户自备，不随 APK 分发、不在 CI 下载、不入库。

## 真机分工况结果

| 版本 | 阶段 | 真机结果 |
| --- | --- | --- |
| v0.1.x | `wnprobe`：svc/SIGSYS/TrapFrame | 14/14 |
| v0.2.0 | + `wnkernel`：真实 `NtKernel` 经 SIGSYS | 34/34 |
| v0.3.0 | + `wnpe`：自制 ARM64 PE `hello.exe` 执行 | 47/47 |
| v0.4.0 | + `wnrealntdll`：真实 `ntdll.dll` 979 桩改写与门控调用 | 65/65 |
| v0.5.0 | + `wrealimage`：真实 `cmd.exe` 闭包静态加载校验 | 66/66 |
| **v0.6.0** | + `wnrealinit`：真实 `cmd.exe` 在 App 域进程内运行 `ver` / `dir C:\` 并干净退出 | **70/70** |

v0.6.0 分项：`wnprobe` 14 + `wnkernel` 20 + `wnpe` 13 + `wnrealntdll` 18 + `wrealimage` 1 + `wnrealinit` 4 = **70**。真实 `ntdll.dll`、`system32/` 或 Windows 目录树未提供时，对应可选阶段打印 `SKIP` 并以 0 退出，不计入 PASS 检查；只有提供相应文件后才会出现 70 项全通过。

## 架构一览

```mermaid
flowchart TB
  subgraph APP["普通 Android App 进程（应用沙箱 UID，无 Root）"]
    UI["MainActivity · 运行与结果界面"]
    RUN["ProbeRunner · 六个原生阶段"]
    subgraph WIN["同一 Linux 进程内的 ARM64 Windows 执行环境"]
      WK["NtKernel · svc/seccomp/SIGSYS 分派"]
      GM["GuestMemory · 宿主固定地址页后备"]
      RT["真实 ntdll + kernelbase + kernel32 + ucrtbase + cmd.exe"]
    end
  end
  UI --> RUN --> WIN
  RT -->|门控 svc| WK
  WK -->|同步页后备| GM
  WK -->|文件/区段/注册表/系统查询| HOST["宿主侧最小垫片：目录后端、NLS、资源、命令输出"]
```

完整长期架构与约束见 [docs/architecture.md](docs/architecture.md)；当前运行路径、机制和限制见 [ADR-0008](docs/adr/0008-real-cmd-execution.md)。

## 仓库内容

| 路径 | 内容 |
| --- | --- |
| `include/windroid/`、`src/` | 可移植 C++20 核心 `windroid_core` |
| `host/src/` | Linux/Android arm64 宿主探针：`wnprobe`、`wnkernel`、`wnpe`、`wnrealntdll`、`wrealimage`、`wnrealinit`、`wrealinspect` |
| `android/` | 免 Gradle 的探针 APK 构建脚本、Java 界面与六个原生阶段的打包 |
| `tests/` | 154 项核心单元测试 |
| `tools/guest-hello/` | 自制 ARM64 测试 PE 与真实 `ntdll` 门控调用 guest |
| `docs/` | 架构、路线图、研究笔记、ADR、真机证据 |
| `.github/workflows/` | CI 与 Android APK 的自动构建 |

## 快速开始（开发者）

只需 CMake ≥ 3.22 与支持 C++20 的编译器（GCC 11+、Clang 14+、MSVC 2022）：

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

CI 包含 Ubuntu GCC/Clang 与 Windows MSVC 单测、Android NDK `arm64-v8a` 交叉编译，以及 `ubuntu-24.04-arm` 上原生构建并运行宿主探针的 job（没有微软样本时相关探针 SKIP，CI 不下载任何微软二进制）。

### 在 Android 真机上构建探针 APK

需要 Android SDK：`platforms;android-35`、`build-tools;35.0.0`、`ndk;27.2.12479018`、`cmake;3.22.1`，以及 JDK 17。脚本用 Bash 运行（Windows 可用 Git Bash）：

```sh
export ANDROID_HOME="$HOME/Android/Sdk"   # 或你的 SDK 路径
bash android/build_apk.sh                 # 产物：android/build/WinDroid-probe-debug.apk
adb install -r android/build/WinDroid-probe-debug.apk
adb shell am start -n dev.windroid.app/.MainActivity
```

GitHub Actions 的 `Android APK` workflow 也每次构建并上传 `windroid-probe-apk` 产物。`android/README.md` 说明 App 结构、16 KiB 对齐、各阶段输入目录与查看报告的 `run-as` 命令。

### 真机运行真实 `cmd.exe`

`files/root/Windows/System32/cmd.exe` 存在时 App 会自动运行第六阶段；它需要同目录下用户自备的 ARM64 Windows 文件树（实测包含 `ntdll.dll`、`kernelbase.dll`、`kernel32.dll`、`ucrtbase.dll`、`kernel.appcore.dll`、`msvcrt.dll`、`apisetschema.dll`、`locale.nls`、`cmd.exe`、`en-US/cmd.exe.mui`、`en-US/kernelbase.dll.mui` 等）。把文件树放好后运行 App，或直接用 `run-as dev.windroid.app` 写入应用私有目录；步骤与已测文件见 [docs/evidence/README.md](docs/evidence/README.md)。

也可以单独构建宿主 arm64 探针 `wnrealinit` 并运行其 `--help`；所有 `WN_*` 环境变量都是**可选研究诊断开关**，默认运行时不需要设置。原始报告由 App 写到私有目录 `files/probe-report.txt`。

## 文档地图

| 文档 | 内容 |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | 长期总架构契约、组件、约束与未决问题 |
| [docs/vision.md](docs/vision.md) | 为什么做、与既有方案的关系、成功标准 |
| [docs/roadmap.md](docs/roadmap.md) | M0–M6 里程碑、任务清单、退出标准 |
| [docs/adr/](docs/adr/) | 架构决策记录（0001–0008） |
| [docs/research/real-windows-images.md](docs/research/real-windows-images.md) | 真实 Windows Arm 镜像服务桩、API Set 与加载器研究 |
| [host/README.md](host/README.md) | 各宿主探针/工具的构建、运行、机制、参数与限制 |
| [android/README.md](android/README.md) | Android 探针 APK 的构建、六个阶段、目录放置与证据获取 |
| [docs/evidence/README.md](docs/evidence/README.md) | 真机证据索引与 v0.6.0 复现方法 |
| [CONTRIBUTING.md](CONTRIBUTING.md) | 参与方式、开发环境、代码风格、DCO |
| [SECURITY.md](SECURITY.md) | 威胁模型与漏洞报告 |

## 如何参与

项目需要内核/C++、Android 系统、图形、测试、文档与真实设备验证等贡献。可从 `good first issue` 或路线图认领任务，也欢迎在 Discussions 提出 RFC。

- 提交前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)，提交需带 DCO `Signed-off-by`（`git commit -s`）。
- clean-room：**请勿粘贴其他同类项目、Wine、ReactOS 等项目的源码**。
- AI 辅助贡献欢迎，但提交者需对结果负责，并在 PR 中如实说明。

## 安全提示

WinDroid **不是安全沙箱**。Windows 程序以 App 的 Linux UID 运行，可访问该 App 能访问的文件与网络；请只运行你信任的程序。原理性限制见 [SECURITY.md](SECURITY.md)。

## 许可与致谢

- 代码与文档以 [AGPL-3.0](LICENSE) 发布（[ADR-0003](docs/adr/0003-license-agpl-3.0.md)）。若将修改后的项目作为网络服务提供给远程用户交互，须按 AGPL-3.0 第 13 条向这些用户提供对应源码。项目不包含、不分发任何微软文件；Windows 镜像由用户自备并从微软合法渠道获取。
- 感谢所有公开分享 NT 内部机制、系统调用 ABI 与用户态内核实践的开源社区与研究者；WinDroid 的代码独立实现，不依赖任何同类项目。
- “WinDroid”为工作名，若与既有项目/商标冲突将在发布前调整。

---

### English summary

**WinDroid** is an independent open-source (AGPL-3.0) research project building a **user-mode Windows NT compatibility layer for ordinary ARM64 Android phones, without root or a VM**. A normal app process traps ARM64 guest `svc` instructions through seccomp/SIGSYS and dispatches them to WinDroid's portable C++20 NT kernel. Syscall numbers are discovered from user-supplied Windows `ntdll.dll` stubs, and those stubs are rewritten in memory into gated 16-byte stubs.

**Status: v0.6.0 research prototype; the M2 real-device milestone is met.** The `windroid-core` test suite has **154 passing tests** (Linux GCC/Clang, Windows MSVC), and the Android probe APK (`dev.windroid.app`, v0.6.0, arm64-v8a, API 29+, debug-signed, built without Gradle) passed **70/70 checks in the app domain on a HONOR BKQ-AN00 (Android 17 / API 37)** on 2027-01-01. In stage 6 (`wnrealinit`), inside one ordinary app process, WinDroid initialized the real Microsoft user-mode loader path with user-supplied Windows 11 ARM64 build 26300 binaries (`ntdll`, `kernelbase`, `kernel32`, `ucrtbase`, `cmd.exe`, locale and MUI resources), ran real `cmd.exe /c ver` and `cmd.exe /c dir C:\` (1558 syscall events in one validated run; exit status 0), and verified the actual outputs `Microsoft Windows [Version 10.0.26300.0]` and a 437-byte C:\ directory listing. Evidence lives in [docs/evidence](docs/evidence/).

This is **not yet a general Windows runtime**: real execution is currently demonstrated for built-in `cmd.exe` commands through a controlled research harness and host-side shims; there is no interactive console, Win32 GUI, networking stack, registry service, multi-process session manager or broad application compatibility. Microsoft binaries are never included in the APK or repository; users supply their own legally obtained images.
