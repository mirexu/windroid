# 术语表（Glossary）

| 术语 | 含义 |
| --- | --- |
| WinDroid | 本项目工作名：在普通 Android 手机上以用户态 NT 内核运行 Windows 程序的开源项目。仓库 `mirexu/windroid`。 |
| `wnkernel` | WinDroid 的用户态 NT 内核：负责 trap 分派、系统调用处理器、对象/内存/进程等内核语义。工作名，正式名称待定。 |
| NT 内核语义 | 用户态 Windows 程序通过 `ntdll` 等依赖的内核服务与结构（系统调用、对象、句柄、虚拟内存、进程/线程、ALPC 等），由我们的用户态代码提供。 |
| 服务号 / SSN | System Service Number。Windows 每个系统调用的数字编号；同一 build 固定，不同 build 可能变化。ARM64 上编码在 `svc #imm16` 立即数中。 |
| 服务桩（stub） | `ntdll.dll`/`win32u.dll` 中导出的 `Nt*`/`NtUser*`/`NtGdi*` 等函数，其入口以 `svc #imm16; ret` 陷入内核。 |
| `SVC` | ARM64 管理员调用指令；Windows 用户态→内核的陷入方式。编码 `0xD4000001 | (imm16 << 5)`。 |
| `Nt*` / `Zw*` | NT 原生系统调用在用户态（`Nt*`）与内核态（`Zw*`）的导出名；用户态桩只绑定 `Nt*` 名字。 |
| `ntdll.dll` | Windows 用户态进入内核的接口层与加载器宿主；WinDroid 运行原版文件，让其自身加载器完成 DLL 初始化。 |
| `win32u.dll` | 用户态窗口/图形相关系统调用桩（`NtUser*`/`NtGdi*`）所在的系统 DLL，后续阶段绑定。 |
| PEB / TEB | Process/Thread Environment Block。Windows 用户态进程/线程环境块；ARM64 约定 TEB 指针常驻 `x18`。 |
| `KUSER_SHARED_DATA` | 内核与用户态共享的只读数据页，位置由 Windows 版本固定；需按目标 build 适配。 |
| `LdrInitializeThunk` | `ntdll` 中的初始化入口，`wnkernel` 构造好初始环境后跳入，让 Windows 自己的加载器接管后续。 |
| seccomp / SIGSYS | Linux 系统调用过滤机制；用 BPF 规则拦截 guest 发出的 `svc`，以信号（`SIGSYS`）交回用户态处理。 |
| zygote / fork 服务器 | 在安装 seccomp 之前启动的进程，负责 fork 出新的 Windows 进程（每个 Windows 进程 = 一个 Linux 进程）。 |
| 侧车（sidecar） | 无特权的辅助进程：GPU（Vulkan 提交）、音频、镜像解包等。 |
| Win32k | Windows 内核中的窗口/GDI 子系统；WinDroid 用用户态等价层实现其所需语义。 |
| DWM / DComp | Desktop Window Manager / DirectComposition，Windows 合成器。 |
| UMD | User-Mode Display Driver，用户态图形驱动；WinDroid 计划把 D3D 命令经 UMD 转到 Vulkan。 |
| WARP | Windows Advanced Rasterization Platform，微软软件渲染器；无 GPU 时的兜底路径。 |
| Prism | Windows 11 Arm 自带的 x64/x86 指令兼容层；WinDroid 不自己写翻译器（ADR-0004）。 |
| ALPC | Advanced Local Procedure Call，NT 本地进程间通信；启动链与 RPC 的基础。 |
| RPC4 / COM | Windows 的远程过程调用与组件对象模型；后续用户态子系统底座。 |
| PnP / WNF | Plug and Play / Windows Notification Facility，启动链与系统组件依赖的数据/通知机制。 |
| 清洁室（Clean-room） | 不复制受版权保护代码、仅根据公开规范/事实/独立实现完成的自研方式（ADR-0002）。 |
| PocketNT | 已存在的用户态 NT 内核开源项目（GPL-3.0），本项目的可行性先例与研究来源，但 WinDroid 不是它的分支。 |
| iDroid | 在普通 Android 手机上以用户态 XNU 内核运行 iOS 的开源项目，本项目的方法论参照。 |
| W^X | 内存页“可写与可执行互斥”的安全策略；Android 上影响 guest 代码页映射方式。 |
| PhantomProcessKiller | Android 12+ 限制应用 fork 过多子进程的机制，可能导致会话进程被回收，需真机验证与应对。 |
