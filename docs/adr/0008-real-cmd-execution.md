# ADR-0008：在 App 域进程内执行真实 Windows `cmd.exe`（M2 研究运行时）

- 状态：已采纳并真机验证（v0.6.0，2027-01-01）
- 关联：[ADR-0006](0006-gate-stub-rewrite.md)、[ADR-0007](0007-real-image-static-loader.md)、[路线图 M2](../roadmap.md)、[v0.6.0 真机证据](../evidence/app-domain-real-cmd-exec-honor-bkq-an00.txt)

## 背景

M2 的目标是让原版微软 `ntdll.dll` 与 `cmd.exe` 在普通 Android ARM64 App 进程内、无 Root 地跑起来。真实 Windows 加载器的用户态初始化会消费 PEB/TEB/LDR、`KUSER_SHARED_DATA`、KnownDlls 区段、文件与 MUI 资源、NLS、注册表配置查询、大量同步/系统查询；只把 `cmd.exe` 静态重定位并修复 IAT 还不够。

## 决策

1. **真实进程内用户态 NT 环境，而不是静态加载即止。** 新增 `host/src/wnrealinit.cpp`，作为 App 第六阶段打包进 `libwnrealinit_exec.so`。它构造最小 PEB/TEB/TEB TLS、stack、`KUSER_SHARED_DATA`、`RTL_USER_PROCESS_PARAMETERS`、LDR 链表与 guest 环境块，加载真实 `cmd.exe` 及其 `ucrtbase/ntdll/kernelbase/kernel32` 闭包，进入真实 `ntdll` 的 `LdrInitializeThunk`。宿主 arm64 内存/寄存器桥（`win_trampoline.S`）以 `x18=TEB`、guest 栈调用真实入口，`SIGSYS` 在备用栈上捕获并用 `siglongjmp` 退出 guest。
2. **继续使用门控桩 + seccomp SIGSYS。** 979 个真实 `ntdll` 服务槽全部改写为 `movz x8,#18; svc #ssn; ret`；服务号从真实镜像扫描得到，`NtKernel` 按名字绑定 **40 个处理器**（v0.6.0 时点：29 个核心内置 + 运行时注册的扩展处理器；当前实验分支为 30 个内置核心服务名、宿主共注册 64 个服务名，见 [NT 接口台账](../research/nt-interface-ledger.md)）。复杂处理器把语义委托核心服务族（`FileServices`、`SectionManager`、对象/句柄服务与合成注册表查询等；**仓库不存在 `RegistryHive` 或离线 Hive 解析器**）。遇未实现服务先返回 `STATUS_NOT_IMPLEMENTED`，用 `WN_TRACE_SVC` 的事件流定位加载器实际调用链后逐项补齐。
3. **真实宿主内存页后备。** `VirtualMemoryBackend` 抽象与宿主 `GuestMemory` 通过固定地址 `mmap/mprotect/munmap` 把 `AddressSpace` 的保留/提交/保护同步到宿主 ARM64 可执行页；客户机/内核共用的 `GuestMemory::sync` 不再是每次都扫全部页，而是仅同步脏区，避免大型保留引发的按调用 O(n) 开销。内存写时复制通过宿主页保护与内核页记录协同。
4. **真实映像文件与区段语义。** `NtCreateSection` 的 `SEC_IMAGE` 构建按 PE 节表布局、按 `SizeOfImage` 定长的镜像；文件/页文件区段视图按需物化到 guest 地址；已知 DLL 区段从用户目录读取并在视图物化时应用基址重定位。MUI、`kernel.appcore`、`msvcrt` 等后续模块走同样的文件/区段路径。`NtQueryVirtualMemory`、`NtProtectVirtualMemory`、`NtAllocateVirtualMemoryEx` 等按用户态加载器实际消费结构实现。
5. **宿主侧只做最小平台垫片。** 目录后端把 `C:\` 映射到 `files/root/`（`Windows/System32` 等在 App 私有目录）；卷信息、文件属性/全属性/目录枚举/位置/重命名/删除、`NtQueryDirectoryFileEx`、**合成/固定注册表查询**（无离线 Hive 解析，也未注册 `NtEnumerateKey` 处理器）、NLS（`locale.nls`）、`NtInitializeNlsFiles`、系统/进程/线程池信息等补齐加载器与 `cmd.exe` 所需的最小行为。`RtlGetCurrentPeb` 等读取真实 TEB/PEB；`CsrClientConnectToServer` 在受控模式下使用最小本地替身以避免依赖真实 CSRSS/ALPC（此实现仅为本轮研究运行时，不是通用 Win32 子系统）。
6. **`NtContinue` 与技术验证输出。** `NtContinue` 处理器直接覆盖被捕获的 `ucontext` 寄存器与 PC，并保持 `x18=TEB` 等 ABI 关键寄存器。为了可重复验收，`wnrealinit` 在 `C:\` 上运行 `cmd.exe /c ver > C:\windroid-ver.txt` 与 `/c dir C:\ > C:\windroid-dir.txt`，再由宿主读取文件并校验实际内容；`NtWriteFile` 等真实内核路径完成写入，而不是宿主伪造输出字符串。App 设置 `WN_REQUIRE_REAL=1`，要求真实 `cmd.exe` 输出证据全部通过。

## 结果（2027-01-01，HONOR BKQ-AN00 / Android 17 API 37 / arm64-v8a）

- App 域执行第六阶段：真实 `cmd.exe` 成功初始化并执行两条内置命令；一次代表性运行 `invocations=1558 events=1558 continuations=1 bad_outcomes=0 bad_traps=0 crash_signal=0`，`NtTerminateProcess` 退出码 `0`。
- `ver` 实际输出：`Microsoft Windows [Version 10.0.26300.0]`。
- `dir C:\` 实际输出：`Volume in drive C is WinDroid`、`Directory of C:\` 与目录列表（437 字节）。
- App 六阶段合计 **70/70 PASS**（14+20+13+18+1+4）；宿主核心 **154 个单元测试**通过（v0.6.0/v0.7.0 时点；当前实验分支工作树 188，2027-01-02 重建二进制 188/188 快照，见 [NT 接口台账](../research/nt-interface-ledger.md)）。

## 边界与后续

这是**受控研究运行时**的单路径里程碑，不是“任意 Windows 程序已可运行”：`cmd.exe` 运行在 `wnrealinit` 的研究探针中，依赖宿主侧目录/NLS/合成注册表/CLI 等垫片；没有交互式控制台（CSR/ConDrv）、通用线程/多进程、APC/异常分发、Win32k/GDI、网络/用户态服务、完整注册表服务与多版本兼容矩阵。`WN_*` 环境变量是可选诊断开关，不应在产品路径依赖。下一阶段应把该运行时拆分为稳定的用户态子系统/服务与真正的会话/控制台模型，扩展真实二进制回归范围，并补齐路线图 M3–M6。微软二进制始终由用户自备，不入库、不随 APK 分发。

> **分支附注（2027-01-02，`bringup/smss-real-image` 实验分支）**：真实 `smss.exe` 启动**未完成**，不属于 v0.7.0；未修改的 `smss` 止于未注册的 `NtCreateUserProcess`。`WN_SYNC_TP`、`WN_BYPASS_SMSS_INIT` 是非生产诊断捷径；当前宿主为 30 个内置核心服务名、共 64 个注册服务名，注册表仅有内存/合成路径，无 Hive 读取，也无 `NtEnumerateKey`；详见 [线程池路径与启动阻塞点](../research/threadpool-path.md) 与 [NT 接口台账](../research/nt-interface-ledger.md)。
