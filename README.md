<div align="center">

# WinDroid

**在普通 Android 手机上运行 Windows 程序 —— 无需 Root、无需虚拟机**

[![CI](https://github.com/mirexu/windroid/actions/workflows/ci.yml/badge.svg)](https://github.com/mirexu/windroid/actions/workflows/ci.yml)
[![Android APK](https://github.com/mirexu/windroid/actions/workflows/android-apk.yml/badge.svg)](https://github.com/mirexu/windroid/actions/workflows/android-apk.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Stage: pre-alpha](https://img.shields.io/badge/stage-pre--alpha-orange.svg)](docs/roadmap.md)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C.svg)](https://en.cppreference.com/w/cpp/20)
[![Platform: Android / Windows ARM64](https://img.shields.io/badge/platform-Android%20%7C%20Windows%20ARM64-3DDC84.svg)](docs/architecture.md)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)
[![Discussions](https://img.shields.io/badge/Discussions-join-blue.svg)](https://github.com/mirexu/windroid/discussions)
[![GitHub stars](https://img.shields.io/github/stars/mirexu/windroid?style=social)](https://github.com/mirexu/windroid/stargazers)

[架构设计](docs/architecture.md) · [路线图](docs/roadmap.md) · [参与贡献](CONTRIBUTING.md) · [Discussions](https://github.com/mirexu/windroid/discussions) · [公告帖](https://github.com/mirexu/windroid/discussions/10) · [Issues](https://github.com/mirexu/windroid/issues)

</div>

> **项目状态：pre-alpha（架构 + 用户态 NT 内核核心 + 真机 PE 执行探针 APK）。** 目前仓库里是架构文档、决策记录、社区规范和**可测试的核心模块**（PE32+ 导出表与导入表解析、PE 镜像映射与导入解析、ARM64 `SVC` 服务桩解码与扫描、系统调用表、地址空间模型、trap 分派，以及对象/句柄、等待同步、区段、文件等 NT 服务族，**120 个宿主单元测试**在 CI 通过；含 Android NDK `arm64-v8a` 交叉编译、Linux arm64 宿主探针 `wnprobe`/`wnkernel`/`wnpe` 原生 CI 运行，以及**可安装的 Android 探针 APK** `dev.windroid.app` v0.3.0）。2027-01-01 在 **HONOR BKQ-AN00（Android 17 / API 37）** 上实测：普通 App 进程内成功接管 `svc`（seccomp/SIGSYS → `SvcTrap` → 用户态处理器 → 寄存器写回）；真实的 `NtKernel` 经同一条 SIGSYS 链路完成了 PE 导出服务绑定、虚拟内存、事件、区段、文件与 `NtClose` 的统一关闭；`wnpe` 加载并进入一个**自制的 ARM64 PE32+ 可执行文件 `hello.exe`**，修复 IAT、映射可执行内存，由 PE 内的导入调用经 `NtCreateFile`/`NtWriteFile`/`NtClose`/`NtTerminateProcess` 驱动同一套 `NtKernel` 服务并写出 `C:\windroid-hello.txt`，**47/47 项检查通过（14 项链路 + 20 项内核 + 13 项 PE 执行）**，证据见 [docs/evidence/](docs/evidence/)。此外，便携工具 `wrealinspect` 已对用户本机提供的 **真实 Windows 11 ARM64 build 26300.9457** 镜像做结构扫描（样本不入库）：`ntdll.dll` 2509 个命名导出、979 个 `svc #imm; ret` 服务桩（489 个唯一 SSN，`0x0..0x1e8`），`win32u.dll` 1552 个命名导出、1499 个服务桩（`0x1000..0x15da`），全部 16 字节对齐；`PeExecutable` 已能解析并布局这些真实镜像（修正了 DLL 零入口点），详见 [真实镜像验证笔记](docs/research/real-windows-images.md)。**尚未运行真实 Windows 二进制**：当前 PE 执行使用自制的 `hello.exe` 与合成 `ntdll.dll` 导出桩（`svc #ssn; ret`），还没有 PEB/TEB、完整加载器、真实 `ntdll` 的执行、完整的 Android 运行时壳/会话守护；而且真实服务桩并不设置 `x8`，当前以 `x8=18` 为门控的 seccomp 原型不能直接接管原版 `ntdll`，拦截方案是 M2 的首要架构决策。

## 这是什么

WinDroid 想用**用户态 NT 内核**的方式运行 Windows：

- **不 Root、不解锁 Bootloader、不跑虚拟机、不装 Wine**。
- 每个 Windows 进程就是一个普通的 Android/Linux 进程；进程里有原版 Windows 程序、原版 `ntdll.dll`，以及我们用 C++ 写的用户态 NT 内核 `wnkernel`。
- 当 Windows 代码执行 `svc #imm` 时，seccomp 把它交回用户态；`wnkernel` 按服务号查表，调用按 `Nt*` 名字注册的处理器，再把结果写回寄存器。
- 加载器、`smss`/`csrss`/`services` 等系统进程、Win32 子系统都由**微软自己的用户态二进制**完成——我们只补上它们期待的内核行为。
- 首阶段只支持 ARM64 原生程序；x64/x86 计划交给 Windows 11 Arm 自带的 Prism（不自己写指令翻译器）。

### 独立实现

WinDroid 是独立设计、独立实现的用户态 NT 内核项目（[ADR-0002](docs/adr/0002-clean-room-from-scratch.md)）：**不依赖任何同类项目的代码、运行库、分支或发行版**。我们借鉴公开资料中经过验证的方法论和 ABI 事实，但架构、接口、实现与发布都由本项目自主维护。

## 架构一览

```mermaid
flowchart TB
  subgraph APP["一个普通 Android App（应用沙箱 UID，无 Root）"]
    UI["Kotlin UI · 引导下载 · 前台 Service"]
    HOST["libwindroid-host.so<br/>控制通道 · 帧缓冲 · 输入"]
    subgraph SESSION["会话进程"]
      SD["session 守护<br/>对象命名空间 · 句柄/进程表 · 共享内存"]
      ZYG["fork 服务器（装 seccomp 前 fork）"]
      subgraph WP["每个 Windows 进程 = 一个 Linux 进程"]
        WK["wnkernel<br/>trap 层 · 服务表 · Nt* 处理器"]
        GUEST["原版 ntdll + Windows 程序"]
      end
    end
  end
  UI --> HOST --> SD --> ZYG --> WP
  WK --> GUEST
```

完整内容见 [docs/architecture.md](docs/architecture.md)：进程模型、内存/对象/句柄、启动链、文件与注册表、Win32k、Android 平台约束、安全威胁模型、版本兼容策略。

## 现在有什么、还没有什么

| 已有 | 还没有 |
| --- | --- |
| 架构设计、5 篇 ADR、路线图、术语表 | 真实 Windows 二进制（原版 `ntdll.dll`/系统进程/应用）的运行、PEB/TEB、`KUSER_SHARED_DATA`、完整加载器、进程/线程服务 |
| `windroid_core`（C++20）：PE32+ 导出表/导入表解析、PE 镜像映射与导入解析（`PeExecutable`）、ARM64 服务桩解码与扫描（`scan_service_stubs`）、系统调用表、地址空间模型、TrapFrame 与 `SvcTrap`、`NtKernel` 与 26 个内置处理器（内存、同步、区段、文件）；`NtKernel` 已由 `wnkernel` 在真机上经 SIGSYS 驱动；`wnpe` 已在真机上加载、修复 IAT 并执行自制 ARM64 PE32+ `hello.exe`；已对真实 Windows 11 ARM64 26300.9457 的 `ntdll`/`win32u`/`kernel32`/`KernelBase`/`cmd.exe` 做只读结构扫描与加载器解析校准（原版二进制未入库、未运行） | 完整的 Android 运行时壳与 JNI 集成、会话守护、fork 服务器、多进程会话 |
| 对象/句柄管理、等待与同步、区段与视图映射、文件服务（内存后端/宿主目录后端）、`NtClose` 跨服务族统一关闭 | — |
| `host/wnprobe`（raw `svc`、seccomp `SECCOMP_RET_TRAP`、`SIGSYS`、`ucontext` 映射）、`host/wnkernel`（经同一 SIGSYS 链路驱动真实 `NtKernel`）与 `host/wnpe`（加载并进入 PE32+、修复 IAT、经 SIGSYS 驱动 `NtKernel`）三个宿主探针，便携工具 `host/wrealinspect`（任意宿主平台扫描 PE 服务桩并验证加载器布局），以及 120 个宿主单元测试；[真实镜像验证笔记](docs/research/real-windows-images.md)与派生证据 | 真实 Windows 镜像的运行时加载与执行（PEB/TEB、API Set、重定位、真实桩拦截）、注册表、图形与音频、更多机型的兼容性矩阵 |
| **可安装的 Android 探针 APK**（`dev.windroid.app` v0.3.0，minSdk 29 / targetSdk 34，debug 签名，16 KiB 页对齐）：内置 `wnprobe`、`wnkernel` 与 `wnpe` 并在启动时于 App 进程内依次运行；在 HONOR BKQ-AN00（Android 17 / API 37）上 **47/47 PASS**（14 项链路检查 + 20 项内核检查 + 13 项 PE 执行检查，含自制 `hello.exe` 真实执行并写出 33 字节消息）。由免 Gradle 的 `android/build_apk.sh` 与 GitHub Actions 构建 | 完整的 Windows 兼容层（ALPC、Win32k、GDI、网络等）；正式发布签名与多机型兼容矩阵；真实 Windows 程序运行 |
| CI（Ubuntu GCC/Clang、Windows MSVC、Android NDK arm64 交叉编译、Linux arm64 原生 `wnprobe`/`wnkernel`/`wnpe`、Android APK 构建与产物上传）、Issue/PR 模板、社区规范 | — |

逐项任务与退出标准见 **[roadmap](docs/roadmap.md)**。

## 快速开始（开发者）

只需要 CMake ≥ 3.22 与支持 C++20 的编译器（GCC 11+、Clang 14+、MSVC 2022）：

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

当前 `windroid_core` 完全可移植，不依赖 Android 或 Windows SDK。CI 包含 Android NDK `arm64-v8a` 交叉编译 job，以及在 `ubuntu-24.04-arm` runner 上原生构建并运行 `host/wnprobe`、`host/wnkernel` 与 `host/wnpe` 的 job；宿主探针的构建与运行说明见 [host/README.md](host/README.md)。

### 在 Android 真机上运行探针 APK

仓库里已经有一个**可安装的探针 APK**（包名 `dev.windroid.app`，v0.3.0，minSdk 29，targetSdk 34，arm64-v8a，debug 签名，仅用于测试）。它不依赖 Gradle：`android/build_apk.sh` 使用 Android SDK 的 NDK/CMake、`javac`、`d8`、`aapt2`、`zipalign`、`apksigner` 直接产出 APK；GitHub Actions 的 [Android APK workflow](https://github.com/mirexu/windroid/actions/workflows/android-apk.yml) 每次构建并上传名为 `windroid-probe-apk` 的产物。

```sh
# 1) 本地构建（需要 Android SDK：platforms;android-35、build-tools;35.0.0、ndk;27.2.12479018、cmake;3.22.1，JDK 17）
export ANDROID_HOME="$HOME/Android/Sdk"    # 或指向你的 SDK 路径
bash android/build_apk.sh                  # 产物：android/build/WinDroid-probe-debug.apk

# 2) 安装到已开启 USB 调试的 arm64 真机
adb install -r android/build/WinDroid-probe-debug.apk
adb shell am start -n dev.windroid.app/.MainActivity
```

也可以在 Actions 的 Android APK 运行记录里直接下载构建产物。App 启动后会在应用进程内依次运行三个阶段的原生探针：`wnprobe`（`lib/arm64-v8a/libwnprobe_exec.so`，验证 `svc` → seccomp/SIGSYS → 用户态处理器 → 寄存器写回）；`wnkernel`（`lib/arm64-v8a/libwnkernel_exec.so`，通过同一条链路驱动真实的 `NtKernel`，覆盖 PE 导出服务绑定、虚拟内存、事件、区段、文件与 `NtClose` 统一关闭）；`wnpe`（`lib/arm64-v8a/libwnpe_exec.so`，解析并映射自制 ARM64 PE32+ `hello.exe`、修复 IAT、映射可执行内存、进入入口点，由 PE 内的导入调用经同一链路驱动 `NtKernel` 完成文件写入与进程终止）。界面显示设备/系统信息、**ALL PASS**（47 项）或失败输出。原始报告写在 App 私有目录，可通过 `adb shell run-as dev.windroid.app cat files/probe-report.txt` 查看。已验证环境与证据见 [docs/evidence/](docs/evidence/)。

> 说明：探针验证的是“普通 App 进程内 `svc` → seccomp/SIGSYS → 用户态处理器 → 寄存器写回”这条链路，`NtKernel` 的核心服务能在真实 App 进程里经该链路正确应答，以及 `wnpe` 能加载、映射、修复导入并进入一个**自制的** ARM64 PE32+ 可执行文件 `hello.exe`（`make_guest` 源码在 `tools/guest-hello/`）。这个 `hello.exe` 导入的是合成 `ntdll.dll`（每个导出只是 `svc #ssn; ret` 桩），所以它验证的是 PE 加载/执行路径和内核服务闭环，**还不是运行真实 Windows 程序**；原版 `ntdll.dll`、PEB/TEB、`KUSER_SHARED_DATA`、完整加载器与会话守护仍在路线图 M1/M2 中。

## 文档地图

| 文档 | 内容 |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | 总架构契约：机制、组件、约束、未决问题 |
| [docs/vision.md](docs/vision.md) | 为什么做、与既有方案的关系、成功标准 |
| [docs/roadmap.md](docs/roadmap.md) | M0–M6 里程碑、任务清单、退出标准 |
| [docs/glossary.md](docs/glossary.md) | NT/Android/项目术语 |
| [docs/research/memory-model.md](docs/research/memory-model.md) | M1 内存模型与地址空间：已实现的记账语义、首批 NT 处理器、与 Windows 的差异和已知限制 |
| [host/README.md](host/README.md) | 宿主探针 `wnprobe`、`wnkernel`、`wnpe` 与便携工具 `wrealinspect`：seccomp/SIGSYS 链路、真实 `NtKernel` 真机探针、PE 加载执行、真实镜像结构扫描、构建方法、已验证与未验证事项 |
| [android/README.md](android/README.md) | Android 探针 APK：无需 Gradle 的构建脚本、应用结构、CI 产物、16 KiB 页对齐 |
| [docs/evidence/README.md](docs/evidence/README.md) | 真机验证证据：HONOR BKQ-AN00（Android 17 / API 37）App 域 47/47 检查通过的报告与截图（含 `hello.exe` 执行与输出文件）、复现命令 |
| [docs/adr/](docs/adr/) | 架构决策记录（路线、clean-room、许可证、Prism、服务号绑定） |
| [CONTRIBUTING.md](CONTRIBUTING.md) | 如何参与、开发环境、代码风格、DCO |
| [GOVERNANCE.md](GOVERNANCE.md) | 治理、共识与 RFC 流程 |
| [SECURITY.md](SECURITY.md) | 威胁模型与漏洞报告 |

## 如何参与

这个项目需要**内核/C++、Android 系统、图形、测试、文档与真实设备验证**等各类贡献。第一次参与可以从 [`good first issue`](https://github.com/mirexu/windroid/labels/good%20first%20issue) 或路线图里认领一项任务开始；也欢迎在 [Discussions](https://github.com/mirexu/windroid/discussions) 提出 RFC 与问题。

- 提交前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)，提交需带 DCO `Signed-off-by`（`git commit -s`）。
- 本项目为 clean-room 实现：**请勿粘贴其他同类项目、Wine、ReactOS 等项目的源码**。
- AI 辅助贡献欢迎，但提交者需对结果负责，并在 PR 中如实说明。

### 帮忙让更多人看到 WinDroid

项目还在早期，**Star、Watch、分享和真实的试用反馈**对吸引贡献者非常重要：

- 点右上角 **Star** 收藏项目，点 **Watch → Custom → Releases** 订阅里程碑；
- 把[公告帖](https://github.com/mirexu/windroid/discussions/10)分享给做 Android 系统、虚拟化、模拟器、逆向、ARM64 或 Windows 内核的朋友；
- 在 [X/Twitter](https://twitter.com/intent/tweet?text=%E5%9C%A8%E6%99%AE%E9%80%9A%20Android%20%E6%89%8B%E6%9C%BA%E4%B8%8A%E5%85%8D%20Root%20%E8%BF%90%E8%A1%8C%20Windows%20ARM64%20%E7%A8%8B%E5%BA%8F%E7%9A%84%E5%BC%80%E6%BA%90%E7%94%A8%E6%88%B7%E6%80%81%20NT%20%E5%86%85%E6%A0%B8%E9%A1%B9%E7%9B%AE&url=https://github.com/mirexu/windroid)、[Reddit](https://www.reddit.com/submit?url=https://github.com/mirexu/windroid&title=WinDroid%3A%20run%20Windows%20ARM64%20user-mode%20programs%20on%20Android%20without%20root) 或 [Hacker News](https://news.ycombinator.com/submitlink?u=https://github.com/mirexu/windroid&t=WinDroid) 转发；
- 把自己的真机型号、Android 版本和测试结果回复到公告帖或兼容性矩阵 Issue，帮助后来者。

## 安全提示

WinDroid **不是安全沙箱**。Windows 程序以 App 的 Linux UID 运行，可访问该 App 能访问的文件与网络；请只运行你信任的程序。原理性限制见 [SECURITY.md](SECURITY.md)。

## 许可与致谢

- 代码与文档以 [AGPL-3.0](LICENSE) 发布（[ADR-0003](docs/adr/0003-license-agpl-3.0.md)）。若将修改后的项目作为网络服务提供给远程用户交互，须按 AGPL-3.0 第 13 条向这些用户提供对应源码。项目不包含、不分发任何微软文件；Windows 镜像由用户自备并从微软合法渠道获取。
- 感谢所有公开分享 NT 内部机制、系统调用 ABI 与用户态内核实践的开源社区与研究者；WinDroid 的代码独立实现，不依赖任何同类项目。
- “WinDroid”为工作名，若与既有项目/商标冲突将在发布前调整。

---

### English summary

**WinDroid** is an open-source (AGPL-3.0) project to run Windows programs natively on ordinary ARM64 Android phones **without root or a VM**, using a user-mode NT kernel (`wnkernel`) inside a normal app. Each Windows process is a Linux process; guest `svc` instructions are trapped and dispatched to handlers registered by `Nt*` name, with service numbers discovered dynamically from the image's `ntdll.dll`/`win32u.dll` stubs. Real Windows user-mode binaries (including Microsoft's loader) do the rest. x64/x86 support is planned via Windows 11 Arm's Prism, not a custom translator. WinDroid is an independent implementation: it does not depend on any other project's code, runtime or fork.

**Status: pre-alpha.** Architecture, ADRs, roadmap and community docs are in place; the host-testable C++20 core (`windroid_core`: PE32+ export/import parsing, PE image mapping and import resolution, ARM64 `SVC` stub decoding, syscall table, `TrapFrame`/`SvcTrap` dispatch, bookkeeping `AddressSpace` model, and 26 named `NtKernel` handlers covering memory, synchronization objects, sections and files) is implemented with 120 unit tests passing in CI on Linux (GCC/Clang) and Windows (MSVC), plus an Android NDK `arm64-v8a` cross-compile check. Three host probes run on Linux arm64 CI: `host/wnprobe` exercises raw `svc`, seccomp `SECCOMP_RET_TRAP`, `SIGSYS` handling and `ucontext` ↔ `TrapFrame` mapping; `host/wnkernel` drives the real `NtKernel` through the same SIGSYS path (PE export binding, virtual memory, events, sections, files, unified `NtClose`); and `host/wnpe` loads and enters a self-made ARM64 PE32+ `hello.exe`, resolves its imports against synthetic `ntdll.dll` stubs, and drives `NtKernel` from inside the guest. The repository also ships an installable debug-signed **Android probe APK** (`dev.windroid.app` v0.3.0, arm64-v8a, API 29+, built without Gradle by `android/build_apk.sh` and uploaded as a GitHub Actions artifact) that runs all three probes inside a normal app process. On a real **HONOR BKQ-AN00 (Android 17 / API 37)** it passed **47/47 checks in the app domain** (14 chain + 20 kernel + 13 PE-execution checks, evidence in [docs/evidence/](docs/evidence/)); because the app inherits the zygote seccomp policy, which traps Linux syscall 18, the parent isolation probe for that syscall is skipped in `--app-domain` mode. Running **real Windows binaries** (original `ntdll.dll`, system processes, PEB/TEB, the full Windows loader), the full Android runtime shell and real backing stores are **not implemented yet** (the guest is a self-made `hello.exe` importing synthetic stubs). See [docs/architecture.md](docs/architecture.md), [docs/roadmap.md](docs/roadmap.md), [docs/research/memory-model.md](docs/research/memory-model.md), [host/README.md](host/README.md) and [android/README.md](android/README.md) (Chinese; English translations welcome) to contribute.
