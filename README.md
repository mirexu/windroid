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

> **项目状态：research prototype（v0.7.0，精简镜像导入已真机验证；M2 真机里程碑于 v0.6.0 达成）。** 2027-01-01 在 **HONOR BKQ-AN00（Android 17 / API 37，arm64-v8a）** 的普通 Android App 进程内，清空用户文件后 v0.7.0 自动探针先得到无镜像的 **47/47**（可选阶段 SKIP）；通过系统文件选择器导入用户自备的 **6,240,043 字节 `cmd-core` `.wdimg` 精简镜像**后，App 校验清单、大小与逐文件 SHA-256、替换 `files/root/` 并自动重跑，六阶段达到 **70/70 PASS**（`exit=0`，`elapsedMs=1416`）。第六阶段 `wnrealinit` 加载真实 Windows 11 ARM64（build 26300）`cmd.exe`、`ucrtbase.dll`、`ntdll.dll`、`kernelbase.dll`、`kernel32.dll`、`apisetschema.dll`、`locale.nls` 与 `en-US/cmd.exe.mui`，进入微软用户态加载器路径，在同一个 Android 进程里实际执行了 `cmd.exe /c ver` 与 `cmd.exe /c dir C:\`，内核以退出码 `0` 正常终止：
>
> - `ver` 输出 `Microsoft Windows [Version 10.0.26300.0]`；
> - `dir C:\` 输出 C 盘卷标 `WinDroid` 与目录列表（437 字节）。
>
> v0.7.0 导入后报告与截图见 [报告](docs/evidence/windroid-image-import-v070-probe-report.txt)、[导入前 47 项](docs/evidence/windroid-image-before-import-v070-honor-bkq-an00.png)、[导入后 70 项](docs/evidence/windroid-image-imported-v070-honor-bkq-an00.png)。另用故意翻转 1 字节的 `.wdimg` 真机复测：导入被拒绝（`invalid entry CRC`），界面明确显示“原 files/root/ 未被替换”，既有镜像与探针结果保留，见[拒绝损坏镜像截图](docs/evidence/windroid-image-rejected-v070-honor-bkq-an00.png)。v0.6.0 的[完整报告](docs/evidence/app-domain-real-cmd-exec-honor-bkq-an00.txt)与[第六阶段终端截图](docs/evidence/app-domain-real-cmd-terminal-honor-bkq-an00.png)保留作历史证据。APK 与仓库**不包含任何微软二进制**；`cmd.exe` 等文件由用户从自己的 Windows 镜像提取，或打包为精简 `.wdimg` 后用 App 导入。

> **分支状态（2027-01-02，`bringup/smss-real-image` 实验分支）**：以上 v0.7.0 结果属于已发布主线（基线 `f0c56d1`）。当前分支在 v0.7.0 之上做**实验性真实镜像启动**（真实 `smss.exe`），真实启动链**未完成**、不属于 v0.7.0 功能。`WN_SYNC_TP`、`WN_BYPASS_SMSS_INIT` 等 `WN_*` 开关是宿主探针的**非生产诊断捷径**；仓库**不存在** `RegistryHive`/离线 Hive 解析器，也未注册 `NtEnumerateKey`。当前实验分支宿主有 30 个内置核心服务名、共 64 个注册服务名（研究分支快照，非发布声明），详见 [NT 接口台账](docs/research/nt-interface-ledger.md) 与[研究笔记索引](docs/research/README.md)。

## 这是什么

WinDroid 是一个独立的**用户态 Windows NT 兼容层**：

- **不 Root、不解锁 Bootloader、不跑虚拟机、不依赖 Wine**。
- 每个 Windows 进程就是一个普通的 Android/Linux 进程。WinDroid 在进程里运行用 C++20 编写的用户态 NT 内核 `NtKernel`，负责虚拟内存、对象/句柄、同步、区段、文件、系统信息与进程终止等服务。
- ARM64 Windows 系统调用桩中的 `svc` 由 Android 进程的 seccomp 过滤器转成 `SIGSYS` 交给用户态处理器。`ntdll` 的 syscall 桩在映射时被改写成带 `x8=18` 的门控桩，再由 `NtKernel` 按从真实 `ntdll.dll` 扫描出的 SSN 分派到按 `Nt*` 名称注册的处理器。
- 真实 Windows 用户态二进制负责高层逻辑：`ntdll`、`kernelbase`、`kernel32`、`ucrtbase`、`cmd.exe` 等都来自用户自备的镜像；WinDroid 提供它们运行所需的内核行为和最小宿主垫片。
- 当前只支持 **ARM64 原生程序**。x64/x86 计划交由 Windows 11 Arm 的 Prism，详见 [ADR-0004](docs/adr/0004-x64-via-prism.md)。

### 独立实现

WinDroid 是独立设计、独立实现的用户态 NT 内核项目（[ADR-0002](docs/adr/0002-clean-room-from-scratch.md)）：**不依赖任何同类项目的代码、运行库、分支或发行版**。我们借鉴公开资料中经过验证的方法论和 ABI 事实，架构、接口、实现与发布由本项目自主维护。

## 实际能力与边界（已发布主线 v0.7.0）

**已经真机验证：**

- 普通 Android App 进程内的 `svc` → seccomp `SECCOMP_RET_TRAP` → `SIGSYS` → 用户态处理器 → 寄存器/PC 写回链路。
- 可移植核心 `windroid_core`：PE32+ 导入/导出解析、API Set Schema 解析、真实镜像加载器（转发导出、重定位、IAT）、服务桩扫描、门控桩改写、地址空间与真实宿主页后备、对象/句柄、同步、区段（文件/页文件/匿名/图像，视图物化与保护）、文件与卷信息、系统信息、进程、线程池属性、NLS、**宿主侧合成/固定注册表查询**等；v0.7.0 时点 **154 个宿主单元测试**在 Linux GCC/Clang 与 Windows MSVC 通过。当前实验分支工作树已增至 **188 项**（2027-01-02 12:22 本机重建二进制运行 188/188；注册表工作仍在并行落地，数量以 [NT 接口台账](docs/research/nt-interface-ledger.md) 与实际运行为准）。**不存在 `RegistryHive`/离线 Hive 解析器。**
- `NtKernel` 在 v0.7.0 主线上提供 **29 个内置服务处理器**；`wnrealinit` 在真机从真实 `ntdll.dll` 的 2509 个命名导出、979 个服务桩、489 个唯一 SSN 中按名字绑定 40 个处理器，并将 979/979 个桩改写为门控桩。当前 `bringup/smss-real-image` 实验分支工作树：**30 个内置核心服务名、宿主共注册 64 个服务名**（其中 30 个为 synthetic/research-only 处理器；研究分支快照，非 v0.7.0 发布声明；详见 [NT 接口台账](docs/research/nt-interface-ledger.md)）。
- 真实微软用户态代码的**端到端执行**：在 v0.6.0 App 域第六阶段中，`wnrealinit` 使用真实的 `LdrInitializeThunk`、加载器初始化、KnownDlls、NLS 与文件/区段路径完成 `cmd.exe` 初始化。一次真机运行完成 1558 次系统调用分派，`bad_outcomes=0`、`bad_traps=0`、`crash_signal=0`，最终 `NtTerminateProcess` 退出码 `0`，`ver` 与 `dir C:\` 的实际输出通过校验。
- **精简 Windows 镜像工作流（v0.7.0）**：`tools/windroid_image.py` 从用户自备的 Windows ARM64 系统树按 `cmd-core` 白名单生成 `.wdimg`（ZIP 容器 + `manifest.json` + 逐文件 SHA-256）。同一 build 26300 样本实测把 **8 个文件、17,012,408 字节**原始文件打成 **6,240,043 字节**镜像（约 36.7% 的原始大小；不是完整 Windows 发行版）。Android 端通过系统 SAF 文件选择器导入：只在所有条目、解压大小、SHA-256 与 ZIP CRC 校验通过后才原子替换 `files/root/`，并自动重跑探针。**当前仅支持 `windroid-image/1` + `cmd-core` + `arm64` 这一精确 8 文件配置**；不会把任意 ISO 直接变成可运行系统，也不是部分安装/通用压缩器。
- 可安装 Android 探针 APK `dev.windroid.app` v0.7.0（versionCode 7，minSdk 29 / targetSdk 34，arm64-v8a，debug 签名，16 KiB 页对齐）：App 进程内依次运行六个原生阶段，导入前后分别为 **47/47**（缺可选样本时 SKIP）与 **70/70 PASS**。本次构建并安装复测的本地 APK 为 29,942,713 字节，SHA-256 `0c03a9c3d519298760eae59af8debcfe41a53a80c88d50e21710d2838dbdb680`。

**尚未实现 / 当前限制：**

- 这仍是**研究原型和受控运行器**，不是可以直接双击任意 Windows 程序的成品兼容层。当前真实执行范围是 `cmd.exe` 的 `ver`、`dir` 内置命令，由 `wnrealinit` 使用命令行 `/c` 与重定向到 `C:\` 验证；**没有交互式控制台、真实 CSR/ConDrv、完整 Win32 图形/窗口子系统、通用注册表服务（仅有宿主侧合成/固定查询；无离线 Hive 解析与 `NtEnumerateKey`）、网络、音频、多进程会话或 `win32u`/GDI**。
- 运行时当前由单个研究探针拉起，v0.7.0 时使用约 40 个针对该 `cmd.exe` 路径补齐的服务和宿主侧垫片（文件后端、CSR/控制台最小替身、NLS 映射、固定 PEB/TEB/共享用户数据等）；实验分支宿主共注册 64 个服务名，其中 30 个是 synthetic/research-only（见 [NT 接口台账](docs/research/nt-interface-ledger.md)）。尚未形成通用进程模型、线程创建、异常分发、APC、完整加载器与系统调用覆盖。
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
| v0.6.0 | + `wnrealinit`：真实 `cmd.exe` 在 App 域进程内运行 `ver` / `dir C:\` 并干净退出 | 70/70 |
| **v0.7.0** | + `.wdimg` 精简镜像校验导入；清空后导入真实镜像自动重跑；损坏镜像拒绝且保留旧树 | **47/47（无镜像）→ 70/70（导入后）；损坏镜像被拒绝** |

v0.6.0 分项：`wnprobe` 14 + `wnkernel` 20 + `wnpe` 13 + `wnrealntdll` 18 + `wrealimage` 1 + `wnrealinit` 4 = **70**。真实 `ntdll.dll`、`system32/` 或 Windows 目录树未提供时，对应可选阶段打印 `SKIP` 并以 0 退出，不计入 PASS 检查；只有提供相应文件后才会出现 70 项全通过。

## 架构一览

```mermaid
flowchart TB
  subgraph APP["普通 Android App 进程（应用沙箱 UID，无 Root）"]
    UI["MainActivity · 运行与结果界面"]
    RUN["ProbeRunner · 六个原生阶段"]
    IMP["ImageImporter · .wdimg 校验与原子替换"]
    subgraph WIN["同一 Linux 进程内的 ARM64 Windows 执行环境"]
      WK["NtKernel · svc/seccomp/SIGSYS 分派"]
      GM["GuestMemory · 宿主固定地址页后备"]
      RT["真实 ntdll + kernelbase + kernel32 + ucrtbase + cmd.exe"]
    end
  end
  UI --> IMP -->|全部校验通过后写入| HOST
  UI --> RUN --> WIN
  RT -->|门控 svc| WK
  WK -->|同步页后备| GM
  WK -->|文件/区段/系统查询/合成注册表| HOST["宿主侧最小垫片：目录后端、NLS、资源、命令输出"]
```

完整长期架构与约束见 [docs/architecture.md](docs/architecture.md)；当前运行路径、机制和限制见 [ADR-0008](docs/adr/0008-real-cmd-execution.md) 与精简镜像导入的 [ADR-0009](docs/adr/0009-slim-image-import.md)。

## 仓库内容

| 路径 | 内容 |
| --- | --- |
| `include/windroid/`、`src/` | 可移植 C++20 核心 `windroid_core` |
| `host/src/` | Linux/Android arm64 宿主探针：`wnprobe`、`wnkernel`、`wnpe`、`wnrealntdll`、`wrealimage`、`wnrealinit`、`wrealinspect` |
| `android/` | 免 Gradle 的探针 APK 构建脚本、Java 界面与六个原生阶段的打包 |
| `tests/` | 核心单元测试（v0.7.0 发布时 154 项；当前实验分支 188 项，2027-01-02 快照，见 [NT 接口台账](docs/research/nt-interface-ledger.md)） |
| `tools/windroid_image.py`、`tests/tools/` | 精简 Windows 镜像打包/校验/解包工具与 20 项 Python 单测（不包含任何微软二进制） |
| `tools/guest-hello/` | 自制 ARM64 测试 PE 与真实 `ntdll` 门控调用 guest |
| `docs/` | 架构、路线图、研究笔记、ADR、真机证据 |
| `.github/workflows/` | CI 与 Android APK 的自动构建 |

## 快速开始（开发者）

只需 CMake ≥ 3.22 与支持 C++20 的编译器（GCC 11+、Clang 14+、MSVC 2022）：

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure

# 可选：镜像工具单测（只依赖 Python 3 标准库）
python -m unittest discover -s tests/tools -p "test_*.py"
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

也可以单独构建宿主 arm64 探针 `wnrealinit` 并运行其 `--help`；所有 `WN_*` 环境变量都是**可选研究诊断开关**（包括实验分支的 `WN_SYNC_TP`、`WN_BYPASS_SMSS_INIT`，均为非生产诊断捷径），默认运行时不需要设置。原始报告由 App 写到私有目录 `files/probe-report.txt`。

### 生成并导入精简 `.wdimg` 镜像（v0.7.0）

`.wdimg` 只是工具定义的 ZIP 容器：第一项 `manifest.json` 描述 profile、架构、文件清单与 SHA-256，其余成员是允许的精确相对路径。打包工具不会下载 Windows，也不复制白名单之外的文件；生成物应留在你的本机，`.gitignore` 已排除 `*.wdimg` 与 `*.mui`。

```sh
# 输入目录需含 Windows/System32 下的 8 个 cmd-core 文件（见 docs/adr/0009-slim-image-import.md）
python tools/windroid_image.py pack /path/to/user-owned/windows-root -o windroid-cmd-core.wdimg --profile cmd-core
python tools/windroid_image.py verify windroid-cmd-core.wdimg
python tools/windroid_image.py extract windroid-cmd-core.wdimg --output /path/to/empty-dir
```

把生成的 `.wdimg` 通过 `adb push windroid-cmd-core.wdimg /sdcard/Download/`（或任意本机文件位置）放到手机，然后在 App 点「导入精简 Windows 镜像（.wdimg）」，在系统文件选择器中选择它。工具在设备端逐文件校验并原子替换 `files/root/`；导入失败时显示原因并保留原目录。仅发行自备的合法 Windows 副本生成镜像；不要在公开 Issue 中上传微软二进制或镜像。

## 文档地图

| 文档 | 内容 |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | 长期总架构契约、组件、约束与未决问题 |
| [docs/vision.md](docs/vision.md) | 为什么做、与既有方案的关系、成功标准 |
| [docs/roadmap.md](docs/roadmap.md) | M0–M6 里程碑、任务清单、退出标准 |
| [docs/adr/](docs/adr/) | 架构决策记录（0001–0009） |
| [docs/research/real-windows-images.md](docs/research/real-windows-images.md) | 真实 Windows Arm 镜像服务桩、API Set 与加载器研究 |
| [docs/research/README.md](docs/research/README.md) | 研究笔记索引与状态（NT 接口台账、注册表、线程池路径等） |
| [host/README.md](host/README.md) | 各宿主探针/工具的构建、运行、机制、参数与限制 |
| [android/README.md](android/README.md) | Android 探针 APK 的构建、六个阶段、目录放置与证据获取 |
| [docs/evidence/README.md](docs/evidence/README.md) | 真机证据索引与 v0.7.0/v0.6.0 复现方法 |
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

**Status: v0.7.0 research prototype; the M2 real-device milestone remains met, and slim user-supplied image import is now verified on-device.** The `windroid-core` suite had **154 passing C++ tests** at v0.7.0, plus **20 Python tooling tests**; the experimental `bringup/smss-real-image` working tree currently reports 188 tests (188/188 in a rebuilt local binary on 2027-01-02; the ledger snapshot records 166 while registry work lands in parallel; counts tracked in the [NT interface ledger](docs/research/nt-interface-ledger.md)). In v0.7.0 (`dev.windroid.app`, versionCode 7, arm64-v8a, API 29+, debug-signed, built without Gradle), a clean HONOR BKQ-AN00 (Android 17 / API 37) first ran with no Windows image and passed **47/47** automated stage checks (image-dependent stages SKIP). A user-supplied **6,240,043-byte `cmd-core` `.wdimg`** (8 files, 17,012,408 raw bytes, from the user's own Windows 11 ARM64 build 26300 copy) was then selected through the system document picker. The app verified its manifest, sizes, per-file SHA-256 and ZIP CRCs, replaced `files/root/` only after all checks passed, and automatically ran all stages to **70/70 PASS** (`exit=0`, `elapsedMs=1416`). Stage 6 (`wnrealinit`) again executed real `cmd.exe /c ver` and `/c dir C:\` in-process and verified `Microsoft Windows [Version 10.0.26300.0]` and the 437-byte listing. A deliberately corrupted copy was rejected with `invalid entry CRC` and the previously installed tree stayed intact. Evidence lives in [docs/evidence](docs/evidence/); design and limits are in [ADR-0009](docs/adr/0009-slim-image-import.md).

**Branch status (2027-01-02):** `bringup/smss-real-image` is experimental. Real `smss.exe` boot is incomplete and not part of released v0.7.0; `WN_SYNC_TP` and `WN_BYPASS_SMSS_INIT` are non-production diagnostic shortcuts in the host probe. There is no `RegistryHive`/offline hive parser and no `NtEnumerateKey` handler. The experimental host currently has 30 built-in core service names and 64 registered names in total (a research-branch snapshot, not a release claim).

This is **not yet a general Windows runtime**: real execution is currently demonstrated for built-in `cmd.exe` commands through a controlled research harness and host-side shims; there is no interactive console, Win32 GUI, networking stack, general registry service (only host-side synthetic/fixed queries; no hive parsing or `NtEnumerateKey`), multi-process session manager or broad application compatibility. The `.wdimg` importer accepts only the validated `windroid-image/1` `cmd-core`/ARM64 profile (8 exact paths), not arbitrary ISOs or other Windows programs/builds. Microsoft binaries are never included in the APK or repository; users pack and import their own legally obtained images.
