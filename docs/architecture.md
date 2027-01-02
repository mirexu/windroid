# 架构设计（Architecture）

> 状态：Draft v0.1 · 2026-12-31
> 本文是 WinDroid 的总架构契约。代码与 RFC 与本文件冲突时，以更新的 ADR 为准；ADR 编号见 [docs/adr/](adr/)。
>
> 当前实现附注（v0.7.0，2027-01-01）：M2 已由 ADR-0008 在真机受控验证（六阶段 70/70，真实 `cmd.exe /c ver`、`/c dir C:\`）；v0.7.0 增加用户自备 `cmd-core` `.wdimg` 的系统选择器导入与全量校验（ADR-0009），无镜像 47/47、导入后 70/70、损坏镜像拒绝且保留旧树。导入器只服务精确 8 文件白名单，**不是**通用镜像展开或启动链实现；下文 §5.3/§5.7/§5.10 中的通用多进程、桌面启动链与 ALPC 等仍为长期设计目标。
>
> 分支附注（2027-01-02，`bringup/smss-real-image` 实验分支）：主线 v0.7.0 仍是上述已验证基线。本分支在真实镜像启动（`smss.exe`）上做实验：真实 `smss` 启动**未完成**，不属于 v0.7.0；`WN_SYNC_TP`、`WN_BYPASS_SMSS_INIT` 是宿主探针的非生产诊断捷径；仓库不存在 `RegistryHive`/离线 Hive 解析器，也未注册 `NtEnumerateKey`。当前工作树宿主为 30 个内置核心服务名、共 64 个注册服务名（研究分支快照，非发布声明）；详见 [NT 接口台账](research/nt-interface-ledger.md)、[研究笔记索引](research/README.md) 与 §5.3/§5.4/§5.8 的现状附注。

## 1. 一句话架构

**每个 Windows 进程就是一个普通的 Android/Linux 进程**：它的地址空间里放着 Windows PE 程序、原版 `ntdll.dll` 和我们的用户态 NT 内核 `wnkernel`。Windows 程序执行 `svc #imm` 时被内核规则（seccomp + SIGSYS）交回用户态，`wnkernel` 按**服务号**查表、执行**按 `Nt*` 名字注册**的处理函数，再把结果写回寄存器。Windows 的加载器、系统进程和 Win32 子系统全部由微软自己的用户态二进制完成；我们只提供它们期待的内核行为。

这条路线不 Root、不虚拟机、不翻译 ARM64 指令、不修改 Windows 用户态二进制；WinDroid 是独立设计、独立实现的工程，不依赖任何同类项目的代码或运行库。

## 2. 范围与非目标

### 2.1 目标（随时间逐步交付）

- 普通 ARM64 Android 应用（minSdk 29 / Android 10，初始目标）内运行 Windows 11 Arm 用户态程序。
- 使用用户自备的合法 Windows 镜像（运行时下载/导入并在端上解包校验；仓库不分发微软文件）；端上不要求 Root。
- 先 ARM64 原生程序（`cmd.exe`、控制台工具等），再 x64/x86（依赖 Windows 11 Arm 的 Prism，见 ADR-0004），再到 Win32 图形桌面与常用软件。
- 文档、ADR、测试与 CI 同步演进；社区可参与、可评审、可复现。

### 2.2 非目标（当前阶段明确不做）

- 不运行 Windows 内核模式驱动、不提供反作弊/DRM 绕过、不承诺内核级安全软件可用。
- 不做 Android 虚拟机/容器、不依赖 Root、不要求解锁 Bootloader。
- 不实现 x86/x64 指令翻译器（Prism 由微软运行时提供）。
- 不承诺 Windows 11 的 Store/UWP/打包应用、Windows Update、完整系统设置。
- 不以 ReactOS/Wine 的二进制或源码作为内核实现。

## 3. 设计原则

1. **用户态优先**：能在 Linux 进程内实现的内核语义，绝不放进 Root、虚拟机或内核模块。
2. **按名字绑定、不硬编码服务号**：Windows 内部版本会改变服务号。我们从目标镜像的 `ntdll.dll`/`win32u.dll` 导出桩中读取服务号，启动时绑定到按 `Nt*` 名字注册的处理器（ADR-0005）。
3. **让微软的代码做微软的事**：PE 加载、DLL 解析、TEB/PEB 布局约束下的初始化、ALPC/COM 等用户态逻辑尽量由原版 Windows 二进制完成；`wnkernel` 专注于它们无法自己完成的内核语义。
4. **一个会话一个真相源**：跨 Windows 进程的对象（窗口、句柄、进程/线程表、命名对象）放在 session 共享内存，由单线程事件循环或明确的锁协议维护，避免多进程各算各的。
5. **外部边界最小化**：Android 壳只通过版本化的控制套接字和共享内存与内核会话交互。
6. **先原生 ARM64，再 x64/x86**；先控制台，再桌面；每一阶段有真机可演示的退出标准。
7. **Clean-room**：自研路线不复制其他同类项目、Wine/ReactOS 的代码；文档只记录事实并注明出处（ADR-0002）。
8. **可测试的核心**：与 Android 无关的算法（PE 解析、桩解码、服务表、后来的地址空间/句柄表）放在可在 PC 上单元测试的 `windroid_core`；Android 专属部分做薄适配层。

## 4. 系统总览

```mermaid
flowchart TB
  subgraph APP["一个普通 Android App（UID = 应用沙箱）"]
    UI["MainActivity / 设置 / 引导<br/>Kotlin"]
    SVC["前台 Service<br/>下载与解包 · 会话保活 · 通知"]
    HOST["libwindroid-host.so<br/>控制通道 · 帧缓冲桥 · 输入 · 安装器"]
    subgraph SESSION["内核会话进程（--session）"]
      SD["会话守护：对象命名空间 · 句柄/进程表<br/>共享内存 arena · ALPC 邮箱"]
      ZYG["fork 服务器（类 zygote）<br/>安装 seccomp 之前 fork"]
      subgraph WP["每个 Windows 进程 = 一个 Linux 进程"]
        WK["wnkernel：trap 层 + 系统调用处理器<br/>PE 映像 · PEB/TEB · KUSER_SHARED_DATA"]
        GUEST["原版 ntdll.dll + Windows 用户态二进制<br/>（由微软加载器自行初始化）"]
      end
      GPU["GPU 侧车：Vulkan 提交"]
      AUD["音频侧车"]
    end
  end
  UI --> HOST
  SVC --> HOST
  HOST -->|"socket + SCM_RIGHTS"| SD
  SD --> ZYG
  ZYG --> WP
  WK -->|"共享内存帧缓冲 / 事件"| SD
  SD --> GPU
  SD --> AUD
```

**进程角色**

| 角色 | 数量 | 说明 |
| --- | --- | --- |
| Android UI / 前台 Service | 1 个 App 进程 | 用户界面、权限、镜像管理、保活；不解析 Windows 数据 |
| host | 1（App native 侧） | 控制套接字、共享内存帧缓冲、触摸/键盘/IME、生命周期握手 |
| session 守护 | 1 | 命名对象、进程/线程表、跨进程句柄、共享对象内存；首次启动时准备 root 视图并拉起启动链 |
| fork 服务器 | 1 | 在安装 seccomp **之前**启动，收到创建请求后 fork 出新 Windows 进程 |
| Windows 进程 | N | 每个都包含 `wnkernel` 与 guest 地址空间；互相通过共享内存对象通信 |
| GPU / 音频 / 安装器侧车 | 按需 | 无特权辅助进程；Vulkan、音频输出、镜像解包与校验 |

> 初始实现可将 session 守护与 fork 服务器合并在同一进程中，等需要再拆（见 RFC 待办）。

## 5. 核心机制

### 5.1 服务号发现与绑定（已实现于 `windroid_core`）

- ARM64 Windows 的用户态系统调用桩（`ntdll.dll` 的 `Nt*`/`Zw*`，`win32u.dll` 的 `NtUser*`/`NtGdi*`）入口第一条指令是 `svc #imm16`，低 16 位立即数就是服务号（SSN）。服务号**不在**寄存器里。
- 启动时读取已加载/已解包的映像：解析 PE32+ 导出目录（跳过 forwarder），对每个已注册处理器的导出名，解码入口的 `SVC` 立即数，把 `SSN → (名字, 处理器)` 写入服务表。
- 冲突即失败并记录：同一名字映射到不同 SSN、或同一 SSN 被两个不同名字占用，说明镜像与处理器注册表不匹配，宁可不绑定也不静默覆盖。
- 处理器只按名字注册（如 `NtAllocateVirtualMemory`），因此适配新的 Windows build 不需要改处理器的数字编号。首批处理器清单见 [roadmap](roadmap.md)。
- 当前代码：[include/windroid/pe_image.hpp](../include/windroid/pe_image.hpp)、[arm64.hpp](../include/windroid/arm64.hpp)、[syscall_table.hpp](../include/windroid/syscall_table.hpp)，测试在 [tests/](../tests/)。
- **真实镜像验证（2027-01-01，build 26300.9457，单一样本、样本不入库）**：`ntdll.dll` 有 979 个命名服务桩 / 489 个唯一 SSN（`0x0..0x1e8`，`Nt*`/`Zw*` 共享），`win32u.dll` 有 1499 个服务桩 / 1499 个唯一 SSN（`0x1000..0x15da`，与 ntdll 不重叠）；全部 16 字节对齐、入口即 `svc #imm16`、随后 `ret` 与 8 字节零填充；`kernel32`/`KernelBase` 没有服务桩，`cmd.exe` 无导出。`scan_service_stubs` 与便携工具 `wrealinspect` 可在任意宿主平台复核，详见 [真实镜像验证](research/real-windows-images.md)。

### 5.2 陷入、分派与返回

1. 进程启动早期安装 seccomp-BPF 过滤器：仅允许 `wnkernel`/libc 自身代码段的 `svc` 走正常路径；来自 guest 映像地址范围的 `svc` 一律触发 `SIGSYS`（具体判定方式需在 M1 真机原型验证，见 RFC-0001）。
   - **门控桩原型（v0.4.0 引入，v0.6.0 真实 cmd.exe 沿用）**：guest 在调用门控桩前先设 `x8=18`，进程 seccomp 只 TRAP Linux syscall 18，`SIGSYS` 处理器再从指令立即数取 SSN 并交给 `NtKernel`。seccomp-BPF 不能检查 PC 或 `SVC` 立即数，而真实 Windows 服务桩不设置 `x8`（真实镜像扫描已确认）；因此 `wnrealntdll` 在启动 guest 之前对**内存中的**真实 `ntdll.dll` 做门控改写：把 979 个 16 字节 `svc #imm; ret` 槽改为 `mov w8,#18; svc #ssn; ret`（`apply_gate_rewrites`，ADR-0006），磁盘文件不变，样本不入库/不入 APK。真机验证结果：979/979 槽位改写成功（489 个唯一 SSN，别名共享槽位只改写一次），自制 `hello_real.exe` 经真实 `ntdll` 的门控桩以 SSN `0x55/0x8/0xf/0x2c` 驱动 `NtKernel` 成功。这仍是受控原型：只处理严格 16 字节 `svc; ret; 零填充` 槽，只覆盖 `ntdll.dll` 的 `svc` 服务桩，不覆盖 `win32u.dll` 的 1499 个服务桩，也不意味着未绑定服务会透明透传。
2. 信号处理函数运行在专用备用栈（`sigaltstack`）上：从 `ucontext` 读取 guest 现场，构造 `SyscallCall`（寄存器参数 + 结果槽）。
3. 从 `SIGSYS` 信息/指令字取出服务号（指令地址处的 `SVC` 立即数），`SyscallTable::resolve` 查表；命中的处理器在 guest 现场上执行。
4. 结果写回 guest `x0` 并恢复现场。未注册的服务号返回 `STATUS_NOT_IMPLEMENTED` 并记录（带模块名与调用者地址），不得崩溃整个会话。
- 信号处理函数内不做非异步安全的重活：复杂等待/阻塞操作通过“进入宿主阻塞 → 唤醒后重入 guest”的方式实现，具体协议在实现 `NtWaitForSingleObject` 时定稿。
- **当前实现进度（v0.6.0）**：可移植层已实现 `TrapFrame`（`include/windroid/trap_frame.hpp`）、`SvcTrap`（`include/windroid/svc_trap.hpp`）、按名字注册/按 SSN 绑定的 `SyscallTable`、门控桩扫描/改写（`include/windroid/gate_stub.hpp`），以及 `NtKernel`（v0.6.0 时 29 个内置处理器，并支持运行时注册扩展处理器、统一 `NtClose` 路由与宿主页后备；当前实验分支为 30 个内置核心服务名、宿主共注册 64 个服务名，见 [NT 接口台账](research/nt-interface-ledger.md)）。宿主探针 `wnprobe` 验证 raw `svc` → seccomp `SECCOMP_RET_TRAP` → `SIGSYS` → `ucontext`/`TrapFrame` → `SvcTrap` → 寄存器与 PC 写回；`wnkernel` 经真实 SIGSYS 链路驱动 `NtKernel`（20 项）；`wnpe` 加载执行自制 ARM64 PE32+ `hello.exe`（13 项）；`wnrealntdll` 在内存改写真实 `ntdll.dll` 979 个服务桩并用自制 `hello_real.exe` 经真实门控桩调用（18 项）；`wrealimage` 对真实 `cmd.exe` 闭包做静态加载校验（1 项）；**v0.6.0 `wnrealinit` 在同一 App 进程内经真实用户态加载器初始化并执行用户自备的真实 `cmd.exe`**（4 项）。2027-01-01 在 HONOR BKQ-AN00（Android 17 / API 37，arm64-v8a）App 域六个阶段合计 **70/70 PASS**，154 项核心宿主单测通过（v0.6.0/v0.7.0 时点；当前实验分支工作树 188，2027-01-02 重建二进制 188/188 快照，以台账与实际运行为准）；详见 [evidence](evidence/)、[ADR-0006](adr/0006-gate-stub-rewrite.md)、[ADR-0007](adr/0007-real-image-static-loader.md)、[ADR-0008](adr/0008-real-cmd-execution.md) 与 [host/README.md](../host/README.md)。**尚未完成/边界**：当前是受控研究运行时，不是通用 Windows 环境；没有交互式控制台（CSR/ConDrv）、通用线程与多进程、APC/异常分发、完整 Win32/Win32k 图形/网络/音频/用户态服务，`win32u.dll` 的 1499 个服务桩未改写；真实执行仅覆盖 `wnrealinit` 的 `cmd.exe /c ver` 与 `/c dir C:\` 重定向输出，依赖宿主侧最小目录/NLS/合成注册表/MUI/CLI 垫片。

### 5.3 进程创建

- `NtCreateProcessEx` → `wnkernel` 通过控制套接字请求 fork 服务器。fork 服务器（未装 seccomp）`fork()` 出子进程，经 `SCM_RIGHTS` 传递继承的句柄 fd 与启动描述（`BootSpec`）。
- 子进程安装 seccomp、映射 `ntdll` 与目标 PE、建立 PEB/TEB 与 `KUSER_SHARED_DATA`，进入 `LdrInitializeThunk`，之后一切加载行为由原版 `ntdll` 完成。
- 父子关系、Windows PID/TID 与 Linux pid/tid 的映射、退出码上报集中在 session 的进程表；由宿主 `wait` 回收僵尸进程。

- **实验分支现状（2027-01-02，见 [线程池路径与启动阻塞点](research/threadpool-path.md)）**：真实 `smss.exe` 启动仍未完成。未修改的 `smss` 已推进到 `NtCreateUserProcess`（SSN `0xd1`），因该处理器尚未注册而收到 `STATUS_NOT_IMPLEMENTED`；启动阻塞点在进程创建，而非线程池。`WN_BYPASS_SMSS_INIT` 只是诊断性绕过 `smss` 初始化的非生产捷径。

### 5.4 线程、寄存器与同步

- 一个 Windows 线程 = 宿主进程内的一个 pthread（或 clone 线程）。每线程拥有 TEB 与 Windows 栈；`x18` 在 guest 执行期间保持为 TEB 指针（Windows ARM64 ABI 的平台寄存器约定）。
- 等待类服务（事件、互斥体、信号量、可等待计时器、线程/进程对象）由等待分发器实现：先检查对象状态与超时，未满足则阻塞宿主线程，由会话事件源唤醒；可警报（alertable）等待需要 APC 队列支持。
- 跨进程同步对象的状态位于 session 共享内存，每个对象带等待队列；首个版本允许粗粒度锁，正确性优先。

- **实验分支现状（2027-01-02，见 [线程池路径与启动阻塞点](research/threadpool-path.md)）**：线程运行时仍是 M3 前置缺口——核心只跟踪一个 guest 线程；`NtWaitForSingleObject` 不阻塞（只在对象已置信号时成功），`NtWaitForMultipleObjects` 等待多于 1 个对象未实现，`NtDelayExecution` 未注册；`WN_SYNC_TP` 只是在单个宿主线程上同步调用回调的诊断，不是线程池实现。`wnrealinit` 的 `cmd.exe` 路径也仍是单研究探针线程。

### 5.5 地址空间与内存

- **当前实现进度（v0.6.0，宿主真实页后备）**：`AddressSpace`（`include/windroid/address_space.hpp`）保留区域表、保护/allocation 归属与查询语义；新增 `VirtualMemoryBackend`/`GuestMemory` 把提交页、`mprotect`、`munmap` 与视图保护同步到宿主固定地址 `mmap` 页（含脏页/写时复制支持），不再只是纯记账模型。`NtKernel` 的虚拟内存、视图保护、系统信息与进程查询处理器经该后备服务真实 `cmd.exe`；仍有限制：并非完整 Windows 内存管理器（如完整缺页/页面文件/大页/分页/内存映像写时复制语义、全部信息类与性能优化待补），详见研究笔记 [内存模型与地址空间](research/memory-model.md)。
- `AddressSpace` 维护 Region 表：`[基址, 长度)`、状态（`MEM_FREE`/`MEM_RESERVE`/`MEM_COMMIT`）、保护属性、类型（`MEM_IMAGE`/`MEM_MAPPED`/`MEM_PRIVATE`）。`NtAllocateVirtualMemory`/`NtFreeVirtualMemory`/`NtProtectVirtualMemory`/`NtQueryVirtualMemory` 全部在此模型上实现。
- 后备存储：`MEM_PRIVATE` 用宿主匿名 `mmap`；`MEM_IMAGE`/`MEM_MAPPED` 用文件映射，多个进程映射同一 Windows 映像时共享清洁页。保护位翻译为宿主 `mprotect`；guard/no-access 页用 `PROT_NONE` 加故障处理。
- **待定问题**：Linux 用户态拿不到 guest 缺页异常（除非用 `userfaultfd` 或 `SIGSEGV` 补页）。首个原型对提交内存采取“分配即映射、按需触碰为零页”的务实策略，并在 RFC 中评估 `userfaultfd`/`SIGSEGV` 补页的可行性与 Android 内核限制。
- 不硬编码地址常量：用户态地址范围、`KUSER_SHARED_DATA` 位置、栈/堆布局都固定在首个目标 build 的单独适配层，并由构建期/启动期检查。

### 5.6 对象与句柄

- 对象类型：Event/Mutant/Semaphore/Timer/Thread/Process/File/Section/Key/Token/Port（ALPC）/Directory/SymbolicLink 等。每对象有引用计数、类型、名字（可空）、会话内唯一 ID；安全描述符首版为宽松/最小实现，后续再补访问检查。
- 每进程维护句柄表 `句柄值 → 对象`；跨进程共享通过 session 共享对象表 + 每进程句柄项。关闭句柄、进程退出、最后一个引用释放时触发对象析构/等待唤醒。
- 命名空间（`\BaseNamedObjects`、`\KnownDlls`、`\Device`、`\REGISTRY` 等）由 session 守护维护。
- **当前实现进度（M2 v0.6.0）**：`object_manager.hpp` 实现对象/句柄与等待同步服务；`section_manager.hpp` 支持匿名/页文件/文件/真实映像区段、视图物化、重定位与保护，借助宿主页后备让加载器消费的真实映像与数据可读写执行；`file_system.hpp` 支持内存后端与宿主目录后端、创建/打开/读写/查询/设置信息、目录枚举、卷信息、属性与文件位置/重命名/删除。`NtKernel` 保留 29 个内置处理器并按名字注册运行时扩展（`wnrealinit` 共绑定 40 个处理器；均为 v0.6.0 时点数字。当前实验分支内置核心 30 个、宿主共注册 64 个服务名，见 [NT 接口台账](research/nt-interface-ledger.md)）；2027-01-01 `wnkernel` 真机 20/20 验证对象、等待、区段、内存、文件与统一关闭，`wnrealinit` 在同一 App 进程内以真实 SIGSYS 链路运行完整 `cmd.exe`。仍属单进程研究运行时：句柄表/对象在进程内，跨进程共享、session 命名空间、多线程同步竞争、异步 I/O、EA/oplock/ACL、完整目录变更通知等未完成，详见头文件与 [ADR-0008](adr/0008-real-cmd-execution.md)。

### 5.7 启动链与加载器

- 目标镜像目录作为 `C:\`（只读基础层 + 可写覆盖层）。启动链从 `smss.exe` 开始：`csrss`、`wininit`、`services`、`lsass`、用户会话（`userinit`/外壳）。每个阶段可独立开关，早期允许只启动到 `cmd.exe`。
- `ntdll` 由 `wnkernel` 初始映射后，经 `LdrInitializeThunk` 让 Windows 自己的加载器完成 PEB→`LdrLoadDll`→入口点。任何“替 ntdll 做加载”的捷径都会偏离真实语义，只作为诊断手段。
- 首个固定验证目标：**Windows 11 Arm 26H1（build 28020 系列）**。镜像来源为用户自行从微软获取的合法渠道；哈希与版本号记录在用户端，不入库。

- **加载器进度（v0.5.0 静态验证 → v0.6.0 真机执行）**：`ApiSetMap`（`.apiset` v6、UTF-16LE、版本回退、调用方感知二级重定向）与 `RealModuleLoader`（导入闭包、转发、`DIR64` 重定位、IAT 修复/校验、延迟导入）在 `wrealimage` 中对真实 `cmd.exe` 5 模块/2439 导入/60 转发/IAT 0 不匹配完成静态验证（[ADR-0007](adr/0007-real-image-static-loader.md)）。**v0.6.0 `wnrealinit` 已把真实执行接上**：它构造最小 PEB/TEB/`KUSER_SHARED_DATA`/`RTL_USER_PROCESS_PARAMETERS`/LDR 表与宿主栈/页后备，加载真实 `ntdll/kernelbase/kernel32/ucrtbase/cmd.exe`、`locale.nls` 与 MUI，建立 KnownDlls/文件/区段/合成注册表查询/系统查询等最小服务（**无离线 Hive 解析**），进入真实 `LdrInitializeThunk` 的微软加载器路径；真机输出 `ver`=`Microsoft Windows [Version 10.0.26300.0]`、`dir C:\` 为 437 字节目录列表，进程经 `NtTerminateProcess` 退出码 0（[ADR-0008](adr/0008-real-cmd-execution.md)）。当前仍不是通用启动链：`wnrealinit` 使用受控研究运行时与宿主侧最小 CSR/目录/NLS/资源/CLI 垫片，尚未实现通用多进程 `smss/csrss/wininit` 启动、交互式控制台、完整 ALPC/Win32 子系统，也未对其它 Windows build 或任意程序做兼容承诺（[真实镜像验证](research/real-windows-images.md)、[host/README.md](../host/README.md)）。真实 `smss.exe` 启动仅为实验分支探索且**未完成**，不属于 v0.7.0 发布范围；诊断捷径见 §5.3/§5.4。

### 5.8 文件系统与注册表

- 文件系统：`C:\` 基于解包镜像（覆盖层写时复制到 App 私有目录），`Z:\` 映射到用户选择的宿主目录（SAF/共享存储的桥接）；路径大小写不敏感；共享模式与锁表在会话内维护。
- `NtCreateFile/NtOpenFile/NtReadFile/NtWriteFile/NtQueryDirectoryFile/NtQueryInformationFile/NtSetInformationFile/NtDeviceIoControlFile` 为首批文件服务；AFD（网络）、命名管道、mailslot 等设备另设类型处理器。
- 注册表：解析离线 hive（`SYSTEM`/`SOFTWARE`/`SAM`/`SECURITY`/`DEFAULT` 与用户 `NTUSER.DAT`），读取走内存索引；写入进追加日志/覆盖层，退出时合并，不直接破坏原 hive 文件。
- **注册表实现状态（2027-01-02）**：以上离线 Hive 解析/写覆盖层是 **M3 设计目标，尚未实现**；当前树不存在 `RegistryHive`/Hive 读取器。真实探针路径目前只有 `wnrealinit` 内的**合成/固定命名空间查询**（`NtOpenKey`/`NtQueryValueKey` 等对固定键与固定值应答，写入不持久化，见 [注册表子系统研究](research/registry-subsystem.md)）；**没有离线 Hive 解析器，也没有 `NtEnumerateKey` 处理器**。实验分支已另行入库可单测的内存键树与注册表服务（`include/windroid/registry.hpp`、`src/registry_*.cpp`），尚未接入 `NtKernel`/`wnrealinit` 的真实探针路由，仍不读取 Hive（以当前树与 [NT 接口台账](research/nt-interface-ledger.md) 为准）。
- **当前实现进度（v0.6.0）**：`MemoryFileBackend` 与 `HostDirectoryBackend` 已实现；文件服务支持六种 CreateDisposition、共享模式、大小写不敏感路径、创建/打开/读写、查询信息、`NtQueryDirectoryFile`/`NtQueryDirectoryFileEx`、`NtQueryAttributesFile`/`NtQueryFullAttributesFile`、`NtQueryVolumeInformationFile`、`NtSetInformationFile`（位置/重命名/删除/基本类）等；`wnrealinit` 使用 `C:\` 宿主目录后端（`files/root/`）完成真实 `cmd.exe` 的 NLS/MUI/配置读取与重定向输出。注册表仅由宿主侧合成/固定查询应答（见上条），**不是** Hive 解析；尚未实现完整可写注册表覆盖层/合并、`NtDeviceIoControlFile`/AFD 网络、ACL/共享锁跨进程语义、重解析点/稀疏/压缩/加密/配额、异步 I/O 与 `regedit` 可视化；`C:\` 当前直接映射宿主目录，没有通用只读镜像+可写覆盖层。

### 5.9 窗口、图形、输入

- Win32k 等价层由用户态实现，逻辑上属于 session：窗口/消息/菜单/光标/剪贴板/GDI DC 与对象、DWM/DComp 合成、`dxgk` 设备接口。跨进程窗口对象放共享内存，消息通过等待对象传递。
- 首批图形路径：微软 D3D 运行时 → 我们的 UMD（`d3d10warp`/`d3dum` 形态待定）→ GPU 侧车 Vulkan；无可用 GPU 时保留 WARP 软件渲染兜底。远端桌面/帧缓冲协议：Android ↔ host 通过共享内存传递帧缓冲、脏矩形与输入事件；触摸→鼠标、软键盘/IME、物理键盘、手柄。
- 分辨率、DPI、刷新率由 App 启动参数与 Android 窗口状态驱动。

### 5.10 用户态子系统（ALPC / RPC / COM）

- 先打通启动链需要的最小 ALPC 路径（`NtAlpcCreatePort`/`NtAlpcConnectPort`/`NtAlpcSendWaitReceivePort`、端口命名对象、消息属性）；再逐步支撑 RPC4、COM、服务控制管理器（SCM）、WMI/WNF/事件日志。
- 这些子系统优先让原版 Windows 二进制跑起来，不用自写替代品；只有被证明无法通过内核语义满足时才写最小用户态服务器。

### 5.11 x64 / x86

- Windows 11 Arm 的 Prism 在用户态翻译 x64/x86 指令，并提供第二套 ARM64 的 DLL 视图；内核需要为 Prism 的行为补齐它依赖的 NT 语义（异常分发、TEB/PEB 双视图、内存与栈布局等）。
- 顺序：ARM64 原生可跑 → 观察 Prism 依赖 → 补齐。**不写自己的指令翻译器**，不承诺具体时间。

## 6. Android 壳与平台约束

- 一个普通 App（无 Root、无额外特权），native 库只提供 `arm64-v8a`；前台 Service + 常驻通知保活。
- 平台风险（全部列入 M0 真机验证清单，不得凭文档想当然）：
  - Android 12+ 的 PhantomProcessKiller/子进程限制可能回收 App fork 出的进程；部分机型需要用户在开发者选项调整或通过文档指引处理。
  - W^X / SELinux：guest 代码需要可执行匿名映射而非直接执行 App 私有目录里的文件；镜像加载必须走 `mmap`/`memfd` 等合规路径。
  - 16 KB 页大小设备：初始内核按 4 KB 设计时，App 需检测页大小并在不支持时明确拒绝（或后续适配）。
  - 存储：镜像下载/解包需要约 14 GB 以上可用空间（6.4 GB 下载包 + 解包余量）；使用 App 专属目录/SAF，不请求全盘访问。
  - 应用商店政策：本项目按开源侧载/社区构建分发，不声称可直接上架 Play。

## 7. 安全模型与威胁模型

- **WinDroid 不是安全沙箱**：Windows 程序运行在 App 的 Linux UID 下，可读写该 App 可访问的文件与网络；`wnkernel` 处理的是攻击面不可信的 guest 输入。不要在未评估来源的情况下运行陌生可执行文件。
- 内核自身的约束：应用沙箱边界就是全部边界（不是 Root），不提供 Windows 安全模型中的完整令牌/ACL 强制，首版不做 HVCI/安全启动/驱动隔离。
- Android 侧权限只在必要时申请（通知、网络、存储目录由用户选择）。
- 漏洞报告见 [SECURITY.md](../SECURITY.md)。

## 8. 性能与资源预算（初始目标，仅作设计约束）

- 参考设备：8 GB RAM、ARM64、Android 12+、有 Vulkan 支持；首个真实测试机待定。
- 共享映像清洁页在 Windows 进程间复用；每进程 `wnkernel` 只保留 trap 层、处理器注册表、句柄表与必要常驻结构。
- 系统调用分派首版走信号路径，优先保证正确性；热路径优化（避免不必要信号、批处理帧）在可运行后基于测量再做。
- 图形经 Vulkan 侧车；CPU 软件渲染作为兜底。

## 9. 仓库目录与模块依赖（目标形态）

```text
WinDroid/
├─ README.md / LICENSE / 社区文档
├─ docs/                 架构、愿景、路线图、ADR、研究笔记、术语表
├─ include/windroid/     可移植核心头文件（host 与 Android 共用）
├─ src/                  windroid_core：PE/桩解码/系统调用表/trap 分派/地址空间/NtKernel/对象/区段/文件（后续：真实后备存储、映像加载、进程与线程服务）
├─ tests/                宿主单元测试（CTest；不依赖 Android）
├─ app/                  Android 壳（Kotlin + JNI + 前台服务 + 引导下载）——待建
├─ host/                 Linux arm64 / Android 宿主原型 wnprobe（seccomp/SIGSYS/ucontext 桥）；Android native 壳、会话守护、fork 服务器——待建
├─ system/               内核语义：对象、句柄、内存、等待、文件系统、注册表——待建（M1 首批内存/查询处理器以纯记账模型暂驻 windroid_core）
├─ win32k/               窗口/消息/GDI/DWM/UMD——待建
├─ media/               Android 帧缓冲/输入/音频侧车——待建
└─ .github/              CI、模板、协作配置
```

依赖方向：`windroid_core` 只依赖 C++20 标准库（后续可引入小型第三方库，但须经 ADR）。Android/NDK 专属代码只能调用 core，不可反向依赖。

## 10. 构建与测试策略

- Host 单元测试：CMake ≥ 3.22 + C++20，GitHub Actions 在 Ubuntu（GCC、Clang）与 Windows（MSVC）上构建并运行 `ctest`（见 `.github/workflows/ci.yml`）。
- Android 交叉编译：NDK r27+ 的 `arm64-v8a`；CI 的 `android-arm64` job 用 NDK 编译 `windroid_core`（含 `host/wnprobe`）做编译检查（不在 CI 里跑 Android 真机）。CI 另有 `host-wnprobe-linux-arm64` job 在 `ubuntu-24.04-arm` 上原生构建并运行 `wnprobe`。
- 真机验证：每个里程碑都需要一台真实 ARM64 手机上的演示与录像/日志；Android 模拟器不能验证本项目的关键假设，不作为验收依据。
- 测试风格：core 模块先写失败用例再实现；解析不可信输入必须有截断/畸形样本；所有退出标准必须可复现。

## 11. 版本与兼容策略

- 服务号：永不硬编码，启动时从当前镜像的 `ntdll`/`win32u` 解析绑定。
- 未文档化结构布局：集中在按目标 build 标识的适配层，启动时做魔数/版本探测；不支持的 build 给出明确提示而不是崩溃。
- ADR 变更记录决策与理由；首次发布前 API 不承诺稳定，但兼容矩阵（build ↔ 已验证功能）必须保持更新。

## 12. 未决问题（欢迎在 Discussions/RFC 中认领）

- RFC-0001：seccomp 判定“guest `svc`”的可靠方式与信号路径细节（含 Android 各版本/SELinux 差异、`svc` 立即数读取、备选方案）。
- RFC-0002：缺页与 guard page 语义（`userfaultfd`/`SIGSEGV` 补页 vs 预提交）在 Android 内核上的可行性与代价。
- RFC-0003：fork 服务器与 session 守护的边界、共享内存布局与对象表锁协议。
- RFC-0004：win32k/图形侧车的接口与 UMD 形态。
- RFC-0005：Prism 对 NT 内核语义的最小需求清单。

## 13. 相关文档

- [愿景与定位](vision.md) · [路线图](roadmap.md) · [术语表](glossary.md)
- ADR：[0001 用户态 NT 内核](adr/0001-user-mode-nt-kernel.md) · [0002 Clean-room](adr/0002-clean-room-from-scratch.md) · [0003 AGPL-3.0](adr/0003-license-agpl-3.0.md) · [0004 x64 经 Prism](adr/0004-x64-via-prism.md) · [0005 动态绑定服务号](adr/0005-dynamic-service-binding.md) · [0006 门控桩改写](adr/0006-gate-stub-rewrite.md) · [0007 真实镜像静态加载器](adr/0007-real-image-static-loader.md) · [0008 真实命令执行](adr/0008-real-cmd-execution.md) · [0009 精简镜像导入](adr/0009-slim-image-import.md)
- 研究笔记：[研究笔记索引](research/README.md) · [内存模型与地址空间](research/memory-model.md) · [真实镜像验证](research/real-windows-images.md) · [注册表子系统研究](research/registry-subsystem.md) · [线程池路径与启动阻塞点](research/threadpool-path.md)
