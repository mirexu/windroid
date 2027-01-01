# 路线图（Roadmap）

> 文档不承诺日历日期；每个里程碑用**可复现的退出标准**定义“完成”。
> 当前阶段：**M0/M1 进行中，M2 核心服务已在宿主侧落地并进入真机探针，最小 ARM64 PE32+ 加载与执行已在真机跑通**——仓库已建立，架构与 ADR 已落地，`windroid_core` 已包含 PE32+ 导出表/导入表解析、PE 镜像布局与导入解析（`PeExecutable`）、ARM64 SVC 服务桩解码与扫描、系统调用表、TrapFrame/`SvcTrap`、地址空间记账模型、`NtKernel` 与对象/句柄、等待同步、区段、文件等服务族（26 个按名字注册的内置处理器，**120 个宿主单元测试**，Linux GCC/Clang 与 Windows MSVC CI 通过）；`host/wnprobe`、`host/wnkernel` 与 `host/wnpe` 已在 Linux arm64 CI 运行。**Android 探针 APK v0.3.0**（`dev.windroid.app`）在普通 App 进程内完成 seccomp/SIGSYS → `SvcTrap` → 用户态处理器链路（`wnprobe` 14 项），由 `wnkernel` 经同一条链路驱动真实 `NtKernel` 完成 PE 导出服务绑定、虚拟内存、事件、区段、文件与 `NtClose`（20 项），并由 `wnpe` 加载、映射、修复 IAT 后**真实进入自制 ARM64 PE32+ `hello.exe`**，guest 内的导入调用经 4 次 `svc`（0x69/0x6D/0x6B/0x6C）驱动同一套 `NtKernel` 打开并写入 `C:\windroid-hello.txt`、请求终止（13 项）；HONOR BKQ-AN00（Android 17 / API 37）app 域合计 **47/47 通过**（证据见 [evidence](evidence/)；16 KiB 页对齐）。完整 Android 运行时壳、会话守护与**真实 Windows 二进制/原版 `ntdll.dll`** 的运行仍未完成（当前 guest 是项目自制的最小 PE，导入合成 `ntdll.dll` 导出桩）；真实 Windows 11 ARM64 26300.9457 样本已完成只读结构扫描与加载器解析校准，但原版二进制尚未运行（[真实镜像验证](research/real-windows-images.md)）。
> 状态标记：`[x]` 已完成 · `[~]` 进行中 · `[ ]` 未开始 · `?` 待真机验证。

## M0 · 架构与基石（当前）

目标：把“可协作的工程骨架”和“可验证的基础假设”立起来。

- [x] 可行性调研与路线比较
- [x] 架构文档、5 个 ADR、社区协作规范与模板
- [x] GitHub 仓库、CI（Ubuntu GCC/Clang + Windows MSVC）、议题与里程碑
- [x] 核心模块：PE32+ 导出表解析（ARM64）、SVC 服务桩解码、按名字注册/按 SSN 绑定的系统调用表 + 单元测试
- [~] 真实手机兼容性矩阵（Android 版本、内核、页大小、SELinux/W^X、PhantomProcessKiller 行为）：已在 HONOR BKQ-AN00（Android 17 / API 37，4 KiB 内核页但要求 ELF 16 KiB 对齐）验证探针 App 域 **47/47** 通过（`wnprobe` 14 项 + `wnkernel` 20 项 + `wnpe` 13 项，v0.3.0）；更多机型待补
- [x] 在 **真实 Windows Arm 镜像** 上验证 `ntdll.dll`/`win32u.dll` 服务桩格式：Windows 11 ARM64 build 26300.9457 样本（用户本机提供、不入库）由便携工具 `wrealinspect` 扫描——`ntdll` 2509 个命名导出 / 979 个服务桩 / 489 个唯一 SSN（`0x0..0x1e8`），`win32u` 1552 个命名导出 / 1499 个服务桩 / 1499 个唯一 SSN（`0x1000..0x15da`），全部 16 字节对齐且为 `svc #imm; ret` + 8 字节零填充；`PeExecutable` 已能解析/布局五个真实镜像（零入口仅对 DLL 允许）。详见 [真实镜像验证](research/real-windows-images.md)。**单一 build 样本**，扩大样本到多个 build 仍待做
- [x] Android NDK `arm64-v8a` 交叉编译 job：CI 已编译 `windroid_core`（后续再逐步纳入最小 native 库、host/system）
- [ ] 用最小 Android 工程跑通“前台 Service 拉起 native 进程 + 共享内存回显”的空壳演示

**退出标准**：新贡献者按 README/CONTRIBUTING 能在本机跑通全部测试；CI 绿；真机空壳演示有录屏/日志；架构文档通过至少一轮外部评审。

## M1 · 最小用户态内核（真机从 0 到 1）

目标：在真实 ARM64 手机上演示“guest 执行 `svc` → 用户态内核应答”。

> 当前进度：宿主可测试的纯逻辑部分已完成——`TrapFrame`、`SyscallTable`（按名字注册/按 SSN 绑定）、`SvcTrap`（非 `SVC` 指令不触碰现场；已绑定调用并写回 `x0`、前进 PC；未绑定返回 `STATUS_NOT_IMPLEMENTED` 并记录追踪）、`AddressSpace` 纯记账模型、`NtKernel` 内置的 26 个处理器、PE32+ 加载器 `PeExecutable` 以及 **120 个宿主单元测试**；Windows MSVC / Linux GCC / Clang 构建并经 Android NDK `arm64-v8a` 交叉编译检查。宿主探针 `host/wnprobe`（raw `svc` + seccomp `SECCOMP_RET_TRAP` + `SIGSYS` 处理器 + `ucontext` ↔ `TrapFrame` 映射）、`host/wnkernel`（驱动真实 `NtKernel` 的虚拟内存、同步、区段、文件与 `NtClose` 处理器）与 `host/wnpe`（加载并进入自制 ARM64 PE32+ `hello.exe`，修复 IAT，由 guest 内导入调用驱动 `NtKernel`）均在 `ubuntu-24.04-arm` CI 原生运行，并被封装进 **Android 探针 APK v0.3.0**（`dev.windroid.app`）。2027-01-01 在 HONOR BKQ-AN00（Android 17 / API 37）的普通 App 进程内 **47/47** 通过（14 项链路 + 20 项内核 + 13 项 PE 执行）：备用信号栈、`SIGSYS` 派发、寄存器写回与 PC 前进均已真机验证；`wnkernel` 通过真实 SIGSYS 帧的 `x0..x7`/`sp` 取参，完成了 13 个 NT 服务的 PE 导出绑定与 21 次 guest `svc` 的陷阱-分派-恢复；`wnpe` 真实进入了 `hello.exe` 入口 `0x140001000`，4 次 guest `svc` 由 `NtKernel` 全部成功应答，guest 写出的 `C:\windroid-hello.txt` 内容为 33 字节消息；App 域继承的 zygote seccomp 策略会 trap Linux syscall 18，探针以 `--app-domain` 跳过父进程该隔离调用。**尚未完成**：真实 guest/wkernel 的完整 seccomp 规则、真实后端存储、真实 Windows 二进制（原版 `ntdll.dll`/`cmd.exe`/系统进程）与完整加载器的执行。详细语义与限制见 [研究笔记：内存模型与地址空间](research/memory-model.md)，真机证据见 [evidence](evidence/)。

- [~] seccomp 规则原型：guest `svc` 触发 `SIGSYS`，`wnkernel` 自身 `svc` 正常放行（RFC-0001）：`wnprobe` 与 `wnkernel` 已在 Linux arm64 CI 与 HONOR 真机 App 域验证 guest `svc` → `SIGSYS` 与自身 raw `getpid` 放行；`wnkernel` 自行安装只 TRAP Linux syscall 18 的进程内过滤器，21 次 guest `svc` 全部经其 SIGSYS 处理器分派恢复；App 域继承的 zygote 策略对 x8=18 返回 TRAP，完整 guest/内核放行规则待定
- [~] 寄存器现场保存/恢复：可移植 `TrapFrame` 结构已实现；备用信号栈、`SIGSYS` 处理与 `ucontext_t` 映射已在 `wnprobe` 与 `wnkernel` 真机 App 域验证；`wnkernel` 已从真实 SIGSYS 帧构造 `SyscallCall`（`x0..x7` 为参数，`sp` 承载文件/区段的扩展参数），面向任意 Windows 线程的通用装配仍待 Android 运行时实现
- [x] `SvcTrap`：从指令字取服务号 → `SyscallTable::resolve` → 调用处理器 → 写回 `x0`（宿主单测与真机探针覆盖）
- [x] **Android 探针 APK v0.3.0**：`dev.windroid.app`（debug 签名，minSdk 29 / targetSdk 34，arm64-v8a，三个原生探针均 16 KiB ELF/zip 对齐），由 `android/build_apk.sh` 免 Gradle 构建，GitHub Actions `Android APK` 上传 `windroid-probe-apk` 产物；启动即在应用进程内依次运行 `wnprobe`（链路，14 项）、`wnkernel`（真实 `NtKernel`，20 项）与 `wnpe`（PE 加载与执行，13 项），真机 47/47 通过（[evidence](evidence/)）
- [x] 首批处理器：`NtTerminateProcess`、`NtAllocateVirtualMemory`、`NtFreeVirtualMemory`、`NtProtectVirtualMemory`、`NtQueryVirtualMemory`、`NtQuerySystemInformation`（M1 最小实现：宿主单测通过，guest 指针访问尚未故障安全、内存尚无真实后备，详见研究笔记）
- [x] 地址空间最小模型（`AddressSpace` region 表 + 单元测试）
- [x] PE32+ 加载器（`src/pe_loader.cpp`，`PeExecutable`）：DOS/COFF/可选头/节表/导入表解析、`layout`/`layout_section` 节与 RVA 布局（零填充、越界/畸形输入拒绝）、`resolve_imports`（按名字/序号解析、IAT 写入、缺失导出报告）与单元测试；自制 guest `tools/guest-hello/hello.exe`（GNU as + ld.lld，2048 字节，4 个 `ntdll.dll` 导入）及其内嵌 fixture
- [x] 真机最小 ARM64 PE 执行：`host/wnpe`（v0.3.0）在 HONOR BKQ-AN00 App 进程内解析并映射 `hello.exe`（RX `MEM_IMAGE`）、按名字绑定合成 `ntdll.dll` 的 4 个导出（0x69/0x6B/0x6C/0x6D）、修复 4 个 IAT 槽、登记 `AddressSpace`、进入入口 `0x140001000`；guest 内 4 次导入调用经 seccomp/SIGSYS 驱动 `NtKernel` 打开并写入 `C:\windroid-hello.txt`（33 字节消息）后正常终止，真机 13/13 通过（[evidence](evidence/)）
- [~] 最小自定义 ARM64 PE（hello-world）在真机由 `wnpe` 加载、映射并执行，经 `svc` 得到内核应答并正常退出：已完成（写入 `C:\windroid-hello.txt` 后经 `NtTerminateProcess` 退出码 0）；**打印字符串到宿主控制台/日志**的变体仍待做（当前输出到内核内存文件后端）
- [ ] 运行日志与崩溃转储最小方案（guest PC/LR/SP、SSN、模块）

**退出标准**：一台真实 ARM64 手机上，可重复演示 hello-world PE 经 `svc` 得到内核应答并正常退出；日志可定位每条未实现服务号；全部 core 单测在 CI 通过。→ **主体已达成**（2027-01-01，HONOR BKQ-AN00，自制 `hello.exe` 经 4 次 `svc` 驱动 `NtKernel` 写出 33 字节文件并以退出码 0 终止，`wnpe` 13/13；120 项 core 单测 CI 通过）；真实 Windows 镜像的结构验证也已完成（见 M0）。剩余：宿主控制台打印变体。

## M2 · 加载器与基本 NT 调用

目标：让**原版微软 `ntdll` + `cmd.exe`** 跑起来。

- 宿主侧进度（M2）：对象/句柄管理器、等待与同步服务、区段与视图映射、文件服务（内存后端 + 宿主目录后端）已实现并通过 120 个宿主单元测试；`NtKernel` 通过 `NtClose` 统一关闭三个服务族的句柄，文件扩展参数（CreateOptions/Ea）经 guest 栈读取。真机 `wnkernel` 探针已把这些路径接到真实 SIGSYS 帧上：按名字绑定合成 PE 导出桩的 13 个服务、26 个内置处理器就位，虚拟内存保留/提交/查询/保护/释放、事件创建/置位/等待、页文件区段、C 盘内存文件创建/读取与统一 `NtClose` 全部通过。`wnpe` 进一步让自制 ARM64 PE32+ `hello.exe` 真正运行起来：PE 解析/布局/映射/IAT 修复全部在真机完成，guest 内 `NtCreateFile`→`NtWriteFile`→`NtClose`→`NtTerminateProcess` 全部经 SIGSYS 到达 `NtKernel`。新增 `scan_service_stubs` 与便携工具 `wrealinspect` 对真实 Windows 11 ARM64 26300.9457 的 `ntdll`/`win32u`/`kernel32`/`KernelBase`/`cmd.exe` 做了只读结构扫描与加载器解析校准：`ntdll` 979 个服务桩（489 个唯一 SSN，`Nt*`/`Zw*` 共享编号）、`win32u` 1499 个服务桩（SSN `0x1000..0x15da` 与 ntdll 不重叠），全部 16 字节对齐；`PeExecutable` 修正为允许 DLL 的零入口点。**关键限制**：真实桩不设置 `x8`，当前依赖 `x8=18` 的 seccomp 门控无法直接接管原版 `ntdll`，需要新的拦截设计（见 [真实镜像验证 §4](research/real-windows-images.md)）。它们还不是完整的 Windows 兼容层，离 `cmd.exe` 可运行仍有下述工作。
- [ ] 映射原版 `ntdll.dll` 与 `cmd.exe`，构造 PEB/TEB/`KUSER_SHARED_DATA`（按固定目标 build）；用户已提供 Windows 11 Arm64 简体中文 ISO（`tools/win11-arm-iso/`，不入库）用于提取原版系统二进制
- [ ] 设计并真机验证真实 `svc` 桩的拦截方案（加载期门控槽位重写/门控 thunk 与全程 trap 两条候选路线；seccomp-BPF 不能检查 PC 或 `SVC` 立即数）；在方案确定并验证前不直接映射执行原版 `ntdll`（真实桩不写 `x8`，当前原型仅 TRAP `x8==18`）
- [ ] 进入 `LdrInitializeThunk`，让微软加载器完成 DLL 解析与初始化
- [x] 文件服务首批（宿主核心已实现）：`NtCreateFile`/`NtOpenFile`/`NtReadFile`/`NtWriteFile`/`NtQueryInformationFile`/`NtQueryDirectoryFile` + `NtClose`
- [x] 等待与同步（宿主核心已实现）：`NtCreateEvent`/`NtSetEvent`/`NtResetEvent`/`NtPulseEvent`/`NtWaitForSingleObject`、`NtCreateMutant`/`NtReleaseMutant`、`NtCreateSemaphore`/`NtReleaseSemaphore`
- [ ] 进程/线程：`NtCreateThreadEx`、`NtCreateProcessEx`（fork 服务器最小版）、`NtTerminateProcess`、线程退出
- [x] 区段与映射（宿主核心已实现）：`NtCreateSection`/`NtOpenSection`/`NtMapViewOfSection`/`NtUnmapViewOfSection`（匿名/页文件区段与文件区段；真实后备存储仍为下一步）
- [ ] 控制台/CSR 最小路径，使 `cmd.exe` 输出可见（经调试通道或 Android 视图）

**退出标准**：原版 `cmd.exe` 在真实手机上启动，执行 `ver`、`dir C:\`，正常退出；`ntdll` 初始化不报未处理异常。

## M3 · 文件系统、注册表与多进程

- [ ] `C:\` 镜像只读层 + 可写覆盖层；`Z:\` 宿主目录映射；大小写不敏感与共享锁
- [ ] 离线 hive 注册表读取；写日志/覆盖层（不破坏原文件）；`regedit` 可打开并读键值
- [ ] 对象命名空间、跨进程句柄、session 共享对象表；多进程控制台程序
- [ ] 系统信息服务（`NtQuerySystemInformation`/`Process`/`Thread` 的各项）按需补齐
- [ ] 子进程环境、当前目录、标准句柄继承

**退出标准**：同时启动多个控制台程序并互相通过命名对象/管道通信；注册表编辑器可读；重启后覆盖层恢复。

## M4 · 用户态启动链与 ALPC

- [ ] 最小 ALPC（端口、连接、消息、属性）与命名端口对象
- [ ] 启动 `smss`/`csrss`/`wininit`/`services`/`lsass` 的最小路径
- [ ] RPC4/COM 底座的最小可用路径（按服务控制管理器需要）
- [ ] WNF、事件日志、电源、时区等基础查询逐项补齐

**退出标准**：`services`/SCM 能启动，`sc query` 有输出；至少一个依赖 ALPC/RPC 的 Windows 系统组件稳定运行。

## M5 · 图形、桌面与输入

- [ ] Win32k 等价层：窗口/消息/菜单/输入/剪贴板；GDI DC/绘制/字体
- [ ] DWM/DComp 合成最小路径；Android 帧缓冲共享内存 + 脏矩形；触摸/键盘/IME/手柄
- [ ] dxgk ↔ UMD ↔ GPU 侧车（Vulkan）；WARP 软件渲染兜底
- [ ] 桌面外壳（优先 Windows 自带 Explorer/或经评估的最小替代）与常用对话框
- [ ] 音频输出侧车最小版

**退出标准**：真实手机上显示桌面；记事本可新建、输入（含中文 IME）、保存；画笔/资源管理器可打开；旋转/分辨率变化不崩溃。

## M6 · 实用兼容性与发布

- [ ] x64/x86 经 Prism：识别其 NT 语义依赖并补齐（RFC-0005）
- [ ] .NET、MSI、常见压缩/办公/浏览器类程序按清单逐项验证（清单由社区维护）
- [ ] 网络（AFD）、剪贴板、多窗口、打印等
- [ ] 性能与内存优化；日志/崩溃上报（本地、明示同意）
- [ ] 合规发布：APK 签名、隐私说明、已知不支持清单、许可证与来源说明

**退出标准**：公开的“已验证程序清单”中全部可复现；有可安装的发布 APK 与完整用户文档；安全提示与已知限制显式声明。

## 横向工作流（贯穿所有阶段）

- **文档**：每个 RFC 定稿后更新架构/ADR；兼容矩阵按 build 维护。
- **测试**：core 先测后用；设备相关功能必须有真机日志/录屏作为验收证据。
- **社区**：每完成一个里程碑整理一批 `good first issue`；每月（或每个版本）公开 changelog。
- **安全**：SECURITY.md 与威胁模型同步更新；不引入会静默提升权限/绕过沙箱的设计。
