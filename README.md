<div align="center">

# WinDroid

**在普通 Android 手机上运行 Windows 程序 —— 无需 Root、无需虚拟机**

[![CI](https://github.com/mirexu/windroid/actions/workflows/ci.yml/badge.svg)](https://github.com/mirexu/windroid/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)
[![Stage: pre-alpha](https://img.shields.io/badge/stage-pre--alpha-orange.svg)](docs/roadmap.md)

[架构设计](docs/architecture.md) · [路线图](docs/roadmap.md) · [参与贡献](CONTRIBUTING.md) · [Discussions](https://github.com/mirexu/windroid/discussions) · [Issues](https://github.com/mirexu/windroid/issues)

</div>

> **项目状态：pre-alpha（架构阶段）。** 目前仓库里是架构文档、决策记录、社区规范和**第一个可测试的核心模块**（PE 导出表解析、ARM64 `SVC` 服务桩解码、系统调用表），**还没有 APK**。想现在就在手机上运行 Windows 程序，请直接使用 [PocketNT](https://github.com/everettjf/PocketNT)。

## 这是什么

WinDroid 想用 **iDroid 的方式**运行 Windows：

- **不 Root、不解锁 Bootloader、不跑虚拟机、不装 Wine**。
- 每个 Windows 进程就是一个普通的 Android/Linux 进程；进程里有原版 Windows 程序、原版 `ntdll.dll`，以及我们用 C++ 写的用户态 NT 内核 `wnkernel`。
- 当 Windows 代码执行 `svc #imm` 时，seccomp 把它交回用户态；`wnkernel` 按服务号查表，调用按 `Nt*` 名字注册的处理器，再把结果写回寄存器。
- 加载器、`smss`/`csrss`/`services` 等系统进程、Win32 子系统都由**微软自己的用户态二进制**完成——我们只补上它们期待的内核行为。
- 首阶段只支持 ARM64 原生程序；x64/x86 计划交给 Windows 11 Arm 自带的 Prism（不自己写指令翻译器）。

### 为什么相信它可行

| 先例 | 它证明了什么 |
| --- | --- |
| [iDroid](https://github.com/tiann/iDroid) | 普通 Android App 里用用户态内核（`ikernel`）可以跑起另一个系统的完整用户态；20 多天从首个提交到多个公开版本，社区+AI 协作可以极快推进 |
| [PocketNT](https://github.com/everettjf/PocketNT) | 同样的方法对 Windows 成立：用户态 NT 内核 + 原版 `ntdll` 加载器 + Prism，可以运行 Windows 11 Arm 用户态程序 |

WinDroid 不是 PocketNT 的分支，而是独立实现（[ADR-0002](docs/adr/0002-clean-room-from-scratch.md)）；详细调研见 [docs/research/](docs/research/)。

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
| 架构设计、5 篇 ADR、路线图、术语表、可行性调研 | **可安装的 APK** |
| `windroid_core`（C++20）：PE32+ 导出表解析、ARM64 服务桩解码、系统调用表 | Android 壳、trap 层、会话守护、fork 服务器 |
| 宿主单元测试（畸形输入、冲突检测、分派行为） | 真正的 NT 处理器、地址空间、对象/句柄管理 |
| CI（Ubuntu GCC/Clang + Windows MSVC）、Issue/PR 模板、社区规范 | 真机验证、镜像下载/解包、图形与音频 |

逐项任务与退出标准见 **[roadmap](docs/roadmap.md)**。

## 快速开始（开发者）

只需要 CMake ≥ 3.22 与支持 C++20 的编译器（GCC 11+、Clang 14+、MSVC 2022）：

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

当前 `windroid_core` 完全可移植，不依赖 Android 或 Windows SDK。Android NDK 交叉编译、真机演示会在 M0/M1 逐步加入（见路线图）。

## 文档地图

| 文档 | 内容 |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | 总架构契约：机制、组件、约束、未决问题 |
| [docs/vision.md](docs/vision.md) | 为什么做、与既有方案的关系、成功标准 |
| [docs/roadmap.md](docs/roadmap.md) | M0–M6 里程碑、任务清单、退出标准 |
| [docs/glossary.md](docs/glossary.md) | NT/Android/项目术语 |
| [docs/adr/](docs/adr/) | 架构决策记录（路线、clean-room、许可证、Prism、服务号绑定） |
| [docs/research/](docs/research/) | 可行性调研、iDroid/PocketNT 案例、合规分支指南（备选路线） |
| [CONTRIBUTING.md](CONTRIBUTING.md) | 如何参与、开发环境、代码风格、DCO |
| [GOVERNANCE.md](GOVERNANCE.md) | 治理、共识与 RFC 流程 |
| [SECURITY.md](SECURITY.md) | 威胁模型与漏洞报告 |

## 如何参与

这个项目需要**内核/C++、Android 系统、图形、测试、文档与真实设备验证**等各类贡献。第一次参与可以从 [`good first issue`](https://github.com/mirexu/windroid/labels/good%20first%20issue) 或路线图里认领一项任务开始；也欢迎在 [Discussions](https://github.com/mirexu/windroid/discussions) 提出 RFC 与问题。

- 提交前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)，提交需带 DCO `Signed-off-by`（`git commit -s`）。
- 本项目为 clean-room 实现：**请勿粘贴 PocketNT、iDroid、Wine、ReactOS 等项目的源码**。
- AI 辅助贡献欢迎，但提交者需对结果负责，并在 PR 中如实说明。

## 安全提示

WinDroid **不是安全沙箱**。Windows 程序以 App 的 Linux UID 运行，可访问该 App 能访问的文件与网络；请只运行你信任的程序。原理性限制见 [SECURITY.md](SECURITY.md)。

## 许可与致谢

- 代码与文档以 [GPL-3.0](LICENSE) 发布（[ADR-0003](docs/adr/0003-license-gpl-3.0.md)）。项目不包含、不分发任何微软文件；Windows 镜像由用户自备并从微软合法渠道获取。
- 感谢 [iDroid](https://github.com/tiann/iDroid) 与 [PocketNT](https://github.com/everettjf/PocketNT) 的开创性工作；WinDroid 的研究文档记录了它们的公开信息，代码独立实现。
- “WinDroid”为工作名，若与既有项目/商标冲突将在发布前调整。

---

### English summary

**WinDroid** is an open-source (GPL-3.0) project to run Windows programs natively on ordinary ARM64 Android phones **without root or a VM**, in the spirit of iDroid: a user-mode NT kernel (`wnkernel`) inside a normal app. Each Windows process is a Linux process; guest `svc` instructions are trapped and dispatched to handlers registered by `Nt*` name, with service numbers discovered dynamically from the image's `ntdll.dll`/`win32u.dll` stubs. Real Windows user-mode binaries (including Microsoft's loader) do the rest. x64/x86 support is planned via Windows 11 Arm's Prism, not a custom translator.

**Status: pre-alpha.** Architecture, ADRs, roadmap and community docs are in place; the first host-testable C++20 core module (PE32+ export parsing, ARM64 `SVC` stub decoding, syscall table with tests) is implemented and built in CI. There is **no APK yet**. See [docs/architecture.md](docs/architecture.md) and [docs/roadmap.md](docs/roadmap.md) (Chinese; English translations welcome) to contribute.
