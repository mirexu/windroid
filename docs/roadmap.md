# 路线图（Roadmap）

> 文档不承诺日历日期；每个里程碑用**可复现的退出标准**定义“完成”。
> 当前阶段：**M0/M1 进行中，M2 核心服务已在宿主侧落地并进入真机探针，最小 ARM64 PE32+ 加载与执行、真实 `ntdll.dll` 的内存门控改写与首次执行、真实 `cmd.exe` 闭包的静态加载验证均已跑通**——仓库已建立，架构与 7 个 ADR 已落地，`windroid_core` 已包含 PE32+ 导出表/导入表解析、PE 镜像布局与导入解析（`PeExecutable`）、API Set 映射（`ApiSetMap`）、真实镜像静态加载器（`RealModuleLoader`，含转发导出、基址重定位、IAT 修复与校验、延迟导入解析）、ARM64 SVC 服务桩解码与扫描、门控桩改写（`apply_gate_rewrites`）、系统调用表、TrapFrame/`SvcTrap`、地址空间记账模型、`NtKernel` 与对象/句柄、等待同步、区段、文件等服务族（26 个按名字注册的内置处理器，**143 个宿主单元测试**，Linux GCC/Clang 与 Windows MSVC CI 通过）；`host/wnprobe`、`host/wnkernel`、`host/wnpe`、`host/wnrealntdll` 已在 Linux arm64 CI 运行，`wrealimage` 已在所有平台构建并用于真实镜像验证。**Android 探针 APK v0.5.0**（`dev.windroid.app`）在普通 App 进程内完成 seccomp/SIGSYS → `SvcTrap` → 用户态处理器链路（`wnprobe` 14 项），由 `wnkernel` 经同一条链路驱动真实 `NtKernel` 完成 PE 导出服务绑定、虚拟内存、事件、区段、文件与 `NtClose`（20 项），由 `wnpe` 加载、映射、修复 IAT 后**真实进入自制 ARM64 PE32+ `hello.exe`**（13 项）；`wnrealntdll` 加载用户自备的真实 Windows 11 ARM64 `ntdll.dll`（26300.9457，样本不入库/不入 APK），在内存中把 **979 个 16 字节 `svc #imm; ret` 服务槽全部改写为 `x8=18` 门控桩**（489 个唯一 SSN/槽位，`Nt*`/`Zw*` 别名共享槽位只改写一次），绑定 26 个 NT 服务，再由自制 `hello_real.exe` 经真实 `ntdll` 的 `NtCreateFile(0x55)`/`NtWriteFile(0x8)`/`NtClose(0xf)`/`NtTerminateProcess(0x2c)` 驱动 `NtKernel` 写出并读回 `C:\windroid-hello.txt`（18 项）；新增第五阶段 `wrealimage` 对用户自备真实 `cmd.exe` 及其 `apisetschema.dll` 闭包做**静态加载验证**（5 个模块、2439 个导入全部修复并校验、0 不匹配，1 项；不执行微软代码）。HONOR BKQ-AN00（Android 17 / API 37）app 域合计 **66/66 通过**（14+20+13+18+1，证据见 [evidence](evidence/)；16 KiB 页对齐）。完整 Android 运行时壳、会话守护与**真实 Windows 程序/系统进程（如 `cmd.exe`）的实际执行**仍未完成：当前可执行的 guest 仍是项目自制的最小 PE；真实 `ntdll.dll` 的服务桩代码已被执行，但真实 `cmd.exe`/`kernel32.dll` 的入口点尚未被调用，PEB/TEB、`KUSER_SHARED_DATA`、异常分发、完整 Windows 加载器初始化与 Win32 子系统尚未实现（[真实镜像验证](research/real-windows-images.md)、[ADR-0006](adr/0006-gate-stub-rewrite.md)、[ADR-0007](adr/0007-real-image-static-loader.md)）。
> 状态标记：`[x]` 已完成 · `[~]` 进行中 · `[ ]` 未开始 · `?` 待真机验证。

## M0 · 架构与基石（当前）

目标：把“可协作的工程骨架”和“可验证的基础假设”立起来。

- [x] 可行性调研与路线比较
- [x] 架构文档、7 个 ADR、社区协作规范与模板
- [x] GitHub 仓库、CI（Ubuntu GCC/Clang + Windows MSVC）、议题与里程碑
- [x] 核心模块：PE32+ 导出表解析（ARM64）、SVC 服务桩解码、按名字注册/按 SSN 绑定的系统调用表 + 单元测试
- [~] 真实手机兼容性矩阵（Android 版本、内核、页大小、SELinux/W^X、PhantomProcessKiller 行为）：已在 HONOR BKQ-AN00（Android 17 / API 37，4 KiB 内核页但要求 ELF 16 KiB 对齐）验证探针 App 域 **66/66** 通过（`wnprobe` 14 项 + `wnkernel` 20 项 + `wnpe` 13 项 + `wnrealntdll` 18 项 + `wrealimage` 静态加载校验 1 项，v0.5.0，用户自备真实 `ntdll.dll` 与 `cmd.exe` 闭包样本）；更多机型待补
- [x] 在 **真实 Windows Arm 镜像** 上验证 `ntdll.dll`/`win32u.dll` 服务桩格式：Windows 11 ARM64 build 26300.9457 样本（用户本机提供、不入库）由便携工具 `wrealinspect` 扫描——`ntdll` 2509 个命名导出 / 979 个服务桩 / 489 个唯一 SSN（`0x0..0x1e8`），`win32u` 1552 个命名导出 / 1499 个服务桩 / 1499 个唯一 SSN（`0x1000..0x15da`），全部 16 字节对齐且为 `svc #imm; ret` + 8 字节零填充；`PeExecutable` 已能解析/布局五个真实镜像（零入口仅对 DLL 允许）。详见 [真实镜像验证](research/real-windows-images.md)。**单一 build 样本**，扩大样本到多个 build 仍待做
- [x] Android NDK `arm64-v8a` 交叉编译 job：CI 已编译 `windroid_core`（后续再逐步纳入最小 native 库、host/system）
- [ ] 用最小 Android 工程跑通“前台 Service 拉起 native 进程 + 共享内存回显”的空壳演示

**退出标准**：新贡献者按 README/CONTRIBUTING 能在本机跑通全部测试；CI 绿；真机空壳演示有录屏/日志；架构文档通过至少一轮外部评审。

## M1 · 最小用户态内核（真机从 0 到 1）

目标：在真实 ARM64 手机上演示“guest 执行 `svc` → 用户态内核应答”。

> 当前进度：宿主可测试的纯逻辑部分已完成——`TrapFrame`、`SyscallTable`（按名字注册/按 SSN 绑定）、`SvcTrap`（非 `SVC` 指令不触碰现场；已绑定调用并写回 `x0`、前进 PC；未绑定返回 `STATUS_NOT_IMPLEMENTED` 并记录追踪）、`AddressSpace` 纯记账模型、`NtKernel` 内置的 26 个处理器、PE32+ 加载器 `PeExecutable`、API Set 映射 `ApiSetMap`、真实镜像静态加载器 `RealModuleLoader`、门控桩改写 `apply_gate_rewrites` 以及 **143 个宿主单元测试**；Windows MSVC / Linux GCC / Clang 构建并经 Android NDK `arm64-v8a` 交叉编译检查。宿主探针 `host/wnprobe`（raw `svc` + seccomp `SECCOMP_RET_TRAP` + `SIGSYS` 处理器 + `ucontext` ↔ `TrapFrame` 映射）、`host/wnkernel`（驱动真实 `NtKernel` 的虚拟内存、同步、区段、文件与 `NtClose` 处理器）、`host/wnpe`（加载并进入自制 ARM64 PE32+ `hello.exe`，修复 IAT，由 guest 内导入调用驱动 `NtKernel`）、`host/wnrealntdll`（加载用户自备真实 `ntdll.dll`，内存改写 979 个服务槽后由自制 `hello_real.exe` 经真实 `ntdll` 桩调用 `NtKernel`）均在 `ubuntu-24.04-arm` CI 原生运行（`wnrealntdll` 无样本时干净 SKIP）；静态工具 `host/wrealimage` 在所有平台构建，并被封装进 **Android 探针 APK v0.5.0**（`dev.windroid.app`）。2027-01-01 在 HONOR BKQ-AN00（Android 17 / API 37）的普通 App 进程内 **66/66** 通过（14 项链路 + 20 项内核 + 13 项 PE 执行 + 18 项真实 `ntdll.dll` 加载/门控调用 + 1 项真实 `cmd.exe` 静态加载验证）：备用信号栈、`SIGSYS` 派发、寄存器写回与 PC 前进均已真机验证；`wnkernel` 通过真实 SIGSYS 帧的 `x0..x7`/`sp` 取参，完成了 13 个 NT 服务的 PE 导出绑定与 21 次 guest `svc` 的陷阱-分派-恢复；`wnpe` 真实进入了 `hello.exe` 入口 `0x140001000`，4 次 guest `svc` 由 `NtKernel` 全部成功应答，guest 写出的 `C:\windroid-hello.txt` 内容为 33 字节消息；`wnrealntdll` 在真机 App 域扫描真实 `ntdll.dll` 的 979 个服务槽并全部改写（489 个唯一 SSN 的槽位，`Nt*`/`Zw*` 别名共享槽位），4 次经真实 `ntdll` 门控桩的 `svc`（0x55/0x8/0xf/0x2c）由 `NtKernel` 应答并写出/读回 `C:\windroid-hello.txt`；`wrealimage` 静态加载真实 `cmd.exe` 闭包 5 个模块、2439 个导入并完成 IAT 校验（0 不匹配，不执行微软代码）；App 域继承的 zygote seccomp 策略会 trap Linux syscall 18，探针以 `--app-domain` 跳过父进程该隔离调用。**尚未完成**：真实 Windows 程序/系统进程（`cmd.exe` 等）的实际执行、`win32u` 运行时、PEB/TEB、`KUSER_SHARED_DATA`、异常/调试端口、`win32u.dll` 服务桩、真实 Windows 引擎与非服务桩 `ntdll` 函数。详细语义与限制见 [研究笔记：内存模型与地址空间](research/memory-model.md)，静态加载器见 [ADR-0007](adr/0007-real-image-static-loader.md)，真机证据见 [evidence](evidence/)。

- [~] seccomp 规则原型：guest `svc` 触发 `SIGSYS`，`wnkernel` 自身 `svc` 正常放行（RFC-0001）：`wnprobe` 与 `wnkernel` 已在 Linux arm64 CI 与 HONOR 真机 App 域验证 guest `svc` → `SIGSYS` 与自身 raw `getpid` 放行；`wnkernel` 自行安装只 TRAP Linux syscall 18 的进程内过滤器，21 次 guest `svc` 全部经其 SIGSYS 处理器分派恢复；App 域继承的 zygote 策略对 x8=18 返回 TRAP，完整 guest/内核放行规则待定
- [~] 寄存器现场保存/恢复：可移植 `TrapFrame` 结构已实现；备用信号栈、`SIGSYS` 处理与 `ucontext_t` 映射已在 `wnprobe` 与 `wnkernel` 真机 App 域验证；`wnkernel` 已从真实 SIGSYS 帧构造 `SyscallCall`（`x0..x7` 为参数，`sp` 承载文件/区段的扩展参数），面向任意 Windows 线程的通用装配仍待 Android 运行时实现
- [x] `SvcTrap`：从指令字取服务号 → `SyscallTable::resolve` → 调用处理器 → 写回 `x0`（宿主单测与真机探针覆盖）
- [x] **Android 探针 APK v0.3.0**：`dev.windroid.app`（debug 签名，minSdk 29 / targetSdk 34，arm64-v8a，三个原生探针均 16 KiB ELF/zip 对齐），由 `android/build_apk.sh` 免 Gradle 构建，GitHub Actions `Android APK` 上传 `windroid-probe-apk` 产物；启动即在应用进程内依次运行 `wnprobe`（链路，14 项）、`wnkernel`（真实 `NtKernel`，20 项）与 `wnpe`（PE 加载与执行，13 项），真机 47/47 通过（[evidence](evidence/)）
- [x] **Android 探针 APK v0.4.0**：第四个原生探针 `wnrealntdll` + 自制 `hello_real.exe`（真实 `ntdll.dll` 的 4 个导入），APK 无任何微软二进制；用户把自备 `ntdll.dll` 放入 App 私有 `files/ntdll.dll` 后，第四阶段在真机 App 域 18/18 通过（真实 `ntdll` 979 个服务槽全部门控改写，`NtCreateFile/NtWriteFile/NtClose/NtTerminateProcess` 经真实 `ntdll` 桩的 0x55/0x8/0xf/0x2c 驱动 `NtKernel` 写出并读回 33 字节文件），四阶段合计 65/65（[evidence](evidence/)、[ADR-0006](adr/0006-gate-stub-rewrite.md)）
- [x] **Android 探针 APK v0.5.0**：第五阶段 `wrealimage` 打包为 `libwrealimage_exec.so`（可选，需用户把自备真实 System32 文件子集放入 App 私有 `files/system32/`）；真机 App 域对真实 `cmd.exe` 闭包静态加载 5 模块 / 2439 导入 / IAT 0 不匹配，五阶段合计 66/66（[evidence](evidence/)、[ADR-0007](adr/0007-real-image-static-loader.md)）
- [x] 首批处理器：`NtTerminateProcess`、`NtAllocateVirtualMemory`、`NtFreeVirtualMemory`、`NtProtectVirtualMemory`、`NtQueryVirtualMemory`、`NtQuerySystemInformation`（M1 最小实现：宿主单测通过，guest 指针访问尚未故障安全、内存尚无真实后备，详见研究笔记）
- [x] 地址空间最小模型（`AddressSpace` region 表 + 单元测试）
- [x] PE32+ 加载器（`src/pe_loader.cpp`，`PeExecutable`）：DOS/COFF/可选头/节表/导入表解析、`layout`/`layout_section` 节与 RVA 布局（零填充、越界/畸形输入拒绝）、`resolve_imports`（按名字/序号解析、IAT 写入、缺失导出报告）与单元测试；自制 guest `tools/guest-hello/hello.exe`（GNU as + ld.lld，2048 字节，4 个 `ntdll.dll` 导入）及其内嵌 fixture
- [x] 真机最小 ARM64 PE 执行：`host/wnpe`（v0.3.0）在 HONOR BKQ-AN00 App 进程内解析并映射 `hello.exe`（RX `MEM_IMAGE`）、按名字绑定合成 `ntdll.dll` 的 4 个导出（0x69/0x6B/0x6C/0x6D）、修复 4 个 IAT 槽、登记 `AddressSpace`、进入入口 `0x140001000`；guest 内 4 次导入调用经 seccomp/SIGSYS 驱动 `NtKernel` 打开并写入 `C:\windroid-hello.txt`（33 字节消息）后正常终止，真机 13/13 通过（[evidence](evidence/)）
- [x] **真实 `ntdll.dll` 的加载、内存门控改写与首次执行**：`gate_stub.hpp/.cpp`（允许 16 字节门控槽/别名共享槽位/幂等/冲突拒绝）+ 8 项宿主单测；`host/wnrealntdll`（v0.4.0）在真机加载用户自备的 Windows 11 ARM64 `ntdll.dll`（4,359,168 字节，SHA-256 `60ef561645b50dce71ad0919dbbef3ad334a0489432cde718e75b73b558c7997`），扫描 2509 个命名导出/979 个服务槽（489 个唯一 SSN），改写 979/979 个槽位、绑定 26 个服务，进入自制 `hello_real.exe`，经真实 `ntdll` 门控桩的 4 次 `svc` 全部成功应答，写出并读回 `C:\windroid-hello.txt`（33 字节），真机 18/18 通过（[evidence](evidence/)、[ADR-0006](adr/0006-gate-stub-rewrite.md)）
- [~] 最小自定义 ARM64 PE（hello-world）在真机由 `wnpe` 加载、映射并执行，经 `svc` 得到内核应答并正常退出：已完成（写入 `C:\windroid-hello.txt` 后经 `NtTerminateProcess` 退出码 0）；**打印字符串到宿主控制台/日志**的变体仍待做（当前输出到内核内存文件后端）
- [ ] 运行日志与崩溃转储最小方案（guest PC/LR/SP、SSN、模块）

**退出标准**：一台真实 ARM64 手机上，可重复演示 hello-world PE 经 `svc` 得到内核应答并正常退出；日志可定位每条未实现服务号；全部 core 单测在 CI 通过。→ **主体已达成**（2027-01-01，HONOR BKQ-AN00，自制 `hello.exe` 经 4 次 `svc` 驱动 `NtKernel` 写出 33 字节文件并以退出码 0 终止，`wnpe` 13/13；自制 `hello_real.exe` 经真实 `ntdll.dll` 门控桩完成同样的文件写入与退出，`wnrealntdll` 18/18；143 项 core 单测 CI 通过）；真实 Windows 镜像的结构验证也已完成（见 M0）。剩余：宿主控制台打印变体。

## M2 · 加载器与基本 NT 调用

目标：让**原版微软 `ntdll` + `cmd.exe`** 跑起来。

- 宿主侧进度（M2）：对象/句柄管理器、等待与同步服务、区段与视图映射、文件服务（内存后端 + 宿主目录后端）已实现并通过 143 个宿主单元测试；`NtKernel` 通过 `NtClose` 统一关闭三个服务族的句柄，文件扩展参数（CreateOptions/Ea）经 guest 栈读取。真机 `wnkernel` 探针已把这些路径接到真实 SIGSYS 帧上：按名字绑定合成 PE 导出桩的 13 个服务、26 个内置处理器就位，虚拟内存保留/提交/查询/保护/释放、事件创建/置位/等待、页文件区段、C 盘内存文件创建/读取与统一 `NtClose` 全部通过。`wnpe` 进一步让自制 ARM64 PE32+ `hello.exe` 真正运行起来：PE 解析/布局/映射/IAT 修复全部在真机完成，guest 内 `NtCreateFile`→`NtWriteFile`→`NtClose`→`NtTerminateProcess` 全部经 SIGSYS 到达 `NtKernel`。新增 `scan_service_stubs` 与便携工具 `wrealinspect` 对真实 Windows 11 ARM64 26300.9457 的 `ntdll`/`win32u`/`kernel32`/`KernelBase`/`cmd.exe` 做了只读结构扫描与加载器解析校准：`ntdll` 979 个服务桩（489 个唯一 SSN，`Nt*`/`Zw*` 共享编号）、`win32u` 1499 个服务桩（SSN `0x1000..0x15da` 与 ntdll 不重叠），全部 16 字节对齐；`PeExecutable` 修正为允许 DLL 的零入口点。**v0.4.0 已落地 ADR-0006 的门控改写**：`wnrealntdll` 在真机 App 域加载用户自备真实 `ntdll.dll`，在内存中把 979/979 个服务槽改写为 `movz x8,#18; svc #ssn; ret` 门控桩（489 个唯一 SSN，`Nt*`/`Zw*` 别名共享槽位只改写一次），绑定 26 个服务并执行自制 `hello_real.exe` 经真实门控桩调用（SSN `0x55/0x8/0xf/0x2c`，18/18，四阶段合计 65/65）。**v0.5.0 落地真实镜像静态加载器**（ADR-0007）：`ApiSetMap` 解析 v6 `apisetschema.dll`（984 条目、版本回退、调用方感知二级重定向），`RealModuleLoader` 加载 `cmd.exe` 导入闭包（5 模块、2439 导入、60 转发、3 模块 235250 条 `DIR64` 重定位、IAT 0 不匹配），`wrealimage` 在真机 App 域 1 项 PASS（五阶段合计 66/66），并在本机对 `cmd.exe`/`user32.dll`/`win32u.dll` 三个根完成静态验证。**剩余限制**：只覆盖 `ntdll` 的 16 字节服务槽，不改写 `win32u.dll` 的 1499 个桩；未绑定的门控服务返回 `STATUS_NOT_IMPLEMENTED` 而非透明透传；真实 Windows 程序（`cmd.exe` 等）尚未执行（目前只做了静态加载/重定位/IAT 验证），PEB/TEB、加载器初始化、异常/调试端口与 Win32 子系统尚待实现（见 [ADR-0006](adr/0006-gate-stub-rewrite.md)、[ADR-0007](adr/0007-real-image-static-loader.md) 与 [真实镜像验证 §4](research/real-windows-images.md)）。
- [~] 映射原版 `ntdll.dll` 与 `cmd.exe`，构造 PEB/TEB/`KUSER_SHARED_DATA`（按固定目标 build）：真实 `cmd.exe` 及其 `ucrtbase`/`ntdll`/`kernelbase`/`kernel32` 闭包已由 `RealModuleLoader` 在内存中完成静态加载、API Set/转发解析、重定位与 IAT 校验（`wrealimage`，见 ADR-0007）；PEB/TEB/`KUSER_SHARED_DATA` 的构造与真实入口执行仍待实现。用户已提供 Windows 11 Arm64 简体中文 ISO（`tools/win11-arm-iso/`，不入库）用于提取原版系统二进制
- [~] 设计并真机验证真实 `svc` 桩的拦截方案：v0.4.0 已选择并落地加载期门控槽位改写（ADR-0006，`ntdll` 979 个 16 字节 `svc; ret; 零填充`槽在内存中改写为带 `movz x8,#18` 的 16 字节门控桩），真机 18/18、四阶段 65/65；通用 thunk 覆盖（非 16 字节槽、`win32u.dll` 的 1499 个桩、`Nt*` 之外的重定位/CFG）与更广的原版调用方仍待验证
- [ ] 进入 `LdrInitializeThunk`，让微软加载器完成 DLL 解析与初始化
- [x] 真实镜像静态加载器（ADR-0007）：`ApiSetMap`（API Set v6 模式解析与版本回退）+ `RealModuleLoader`（`cmd.exe` 闭包按需加载、调用方感知的转发导出解析、`DIR64` 基址重定位、IAT 修复与校验、延迟导入解析）+ `host/wrealimage` 命令与 Android 第五阶段探针；`tests/test_api_set.cpp`、`tests/test_real_loader.cpp` 等共 143 项单测通过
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
