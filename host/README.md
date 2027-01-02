# WinDroid 原生主机探针 `wnprobe`、`wnkernel`、`wnpe`、`wnrealntdll`、`wnrealinit` 与静态/扫描工具 `wrealimage`、`wrealinspect`（`host/`）

> **v0.7.0 补充（2027-01-01）**：本目录的原生探针没有改变（仍是六个可打包探针，核心 **154** 项单测，为 v0.7.0 时点数字）；新增的是仓库根目录 `tools/windroid_image.py`（仅 Python 标准库的 `.wdimg` 打包/校验/解包，20 项工具单测）和 Android `ImageImporter`。真机导入用户自备 `cmd-core` 精简镜像后仍得到 **70/70**、`ver`/`dir C:\` 真实输出不变，详见 [ADR-0009](../docs/adr/0009-slim-image-import.md) 与 [证据](../docs/evidence/README.md)。以下 §0f 与 v0.6.0 探针说明保留为该里程碑的详尽记录；`.wdimg` **不是**完整 WIM/ISO 展开，也不建立系统启动。
>
> **分支状态（2027-01-02，`bringup/smss-real-image` 实验分支）**：本文件描述的是已发布 v0.7.0 基线及其历史探针记录。实验分支正在探索真实 `smss.exe` 启动，**未完成**、不属于 v0.7.0（未修改的 `smss` 止于未注册的 `NtCreateUserProcess`）；`WN_SYNC_TP`、`WN_BYPASS_SMSS_INIT` 是宿主探针的非生产诊断捷径。当前实验分支宿主为 30 个内置核心服务名、共 64 个注册服务名，无 `RegistryHive`/离线 Hive 解析器、无 `NtEnumerateKey`；详见 [NT 接口台账](../docs/research/nt-interface-ledger.md) 与 [线程池路径与启动阻塞点](../docs/research/threadpool-path.md)。

`wnprobe` 是第一个 **AArch64 Linux / Android arm64-v8a 用户态程序**，用来在真实内核上端到端验证 WinDroid 的 guest 系统调用路径：

```
raw `svc #0x1A2B`（x8 = Linux 探针调用号 18）
  → seccomp-BPF RET_TRAP → SIGSYS（备用信号栈上的 handler）
  → 从 ucontext 还原 TrapFrame；从 si_call_addr / ucontext.pc 定位 SVC 指令字
  → SvcTrap::dispatch → SyscallTable（从合成 PE 服务映像 bind 而来）
  → NtProbeSvc handler：校验 8 个参数，返回 0x57494E44（"WIND"）写入 x0
  → handler 把 ucontext.pc 设为 svc_pc + 4，内核在 SVC 的下一条指令恢复执行
  → 记录“已越过 SVC”的标记 0x5A，确认返回地址正是 SVC 之后
```

宿主目录包含六个可在 AArch64 Linux / Android arm64-v8a 构建的原生探针/加载目标（`wnprobe`、`wnkernel`、`wnpe`、`wnrealntdll`、`wrealimage`、`wnrealinit`）与一个任意宿主平台结构扫描器 `wrealinspect` 的源码。根 `CMakeLists.txt` 通过 `if (EXISTS host/CMakeLists.txt) add_subdirectory(host)` 引入本目录；`wnprobe` 链接根工程的 `windroid_core`（`SyscallTable`、`SvcTrap`、`TrapFrame`、PE 读取与 arm64 指令解码），不把测试 framework/引擎的任何代码编译进 host 目标（`tests/pe_fixture.hpp` 仅作纯头文件使用，等价于真实 `bind_image` 的 PE 服务导出表）。

`wnkernel` 是第二个原生探针（v0.2.0 新增）：它**不 fork**，在同一个 AArch64 Linux / Android arm64-v8a 进程内自行安装 SIGSYS 处理器与 seccomp 过滤器，然后通过同一条 `svc → SECCOMP_RET_TRAP → SIGSYS` 链路驱动**真实 `NtKernel`**（v0.6.0 时 `windroid_core` 的 29 个按名字注册的处理器；当前实验分支为 30 个内置核心服务名、宿主共注册 64 个服务名，见 [NT 接口台账](../docs/research/nt-interface-ledger.md)），而不是 `wnprobe` 里的测试桩。详见下文 [§0](#0-wnkernel经真实-sigsys-链路驱动-ntkernel)。

`wnpe` 是第三个原生探针（v0.3.0 新增）：它加载并进入一个**自制的 ARM64 PE32+ 可执行文件 `hello.exe`**——`PeExecutable` 解析并映射 PE 镜像（RX `MEM_IMAGE` 分配）、合成 `ntdll.dll` 导出桩按名字绑定 `NtKernel` 服务、`resolve_imports` 修复 4 个 IAT 槽位、把可执行镜像写入 `AddressSpace`、安装 SIGSYS/SIGSEGV/SIGILL/SIGBUS/SIGABRT 处理器后跳入 PE 入口点；guest 内部的导入调用（`NtCreateFile` → `NtWriteFile` → `NtClose` → `NtTerminateProcess`）全部经同一条 `svc → seccomp → SIGSYS` 链路回到 `NtKernel`，最终写出 `C:\windroid-hello.txt`。详见下文 [§0b](#0b-wnpe加载并进入自制-arm64-pe32-helloexe)。

`wnrealntdll` 是第四个原生探针（v0.4.0 新增）：它在同一进程内加载**用户自备的真实 Windows 11 ARM64 `ntdll.dll`**（`ntdll` 路径作为参数，默认 `/data/local/tmp/ntdll.dll`；无文件时输出 `SKIP` 并以 0 退出），把内存镜像中 979 个 16 字节 `svc #imm; ret` 槽改写为 `movz x8,#18; svc #ssn; ret` 门控桩（489 个唯一 SSN，`Nt*`/`Zw*` 别名共享槽位），按名字绑定 `NtKernel` 已实现的 NT 服务（v0.4.0 时为 26 个，v0.6.0 时为 29 个；当前实验分支内置核心 30 个、宿主共注册 64 个服务名，见 [NT 接口台账](../docs/research/nt-interface-ledger.md)），再映射并进入自制 `hello_real.exe`（`-DWINDROID_REAL_NTDLL` 构建，导入真实 `ntdll.dll` 的 4 个函数），由 guest 经真实、已改写的 `ntdll` 桩以 SSN `0x55/0x8/0xf/0x2c` 驱动 `NtKernel`。详见 [§0d](#0d-wnrealntdll真实-ntdlldll-的内存门控改写与-hello_realexe-执行) 与 [ADR-0006](../docs/adr/0006-gate-stub-rewrite.md)。

`wrealimage` 是 v0.5.0 新增的静态真实镜像加载工具（任意宿主平台可构建，不是 guest 执行器）：它把用户自备的真实 `cmd.exe` 及其 `apisetschema.dll` 导入闭包读入内存，用 `ApiSetMap` 与 `RealModuleLoader` 解析 API Set（v6，版本回退、调用方感知的二级重定向）、跟随转发导出、应用 `DIR64` 基址重定位、修复并校验 IAT；**该工具自身只做静态验证，不执行任何微软代码**。详见 [§0e](#0e-wrealimage真实镜像静态加载验证api-set转发重定位与-iat)。 `wnrealinit` 是 v0.6.0 新增的第六个原生探针，接管真实执行：在同一 App 进程中运行微软用户态加载器路径并受控执行真实 `cmd.exe`，详见 [§0f](#0f-wnrealinit真实-windows-arm64-cmd.exe-的进程内加载与执行v060)。v0.7.0 时点 `windroid_core` 共有 **154 个宿主单元测试**通过（MSVC Release 与 Linux GCC/Clang CI）；当前 `bringup/smss-real-image` 实验分支工作树为 188 项（2027-01-02 重建二进制 188/188 快照；台账快照记录 166），数量以 [NT 接口台账](../docs/research/nt-interface-ledger.md) 为准。

> **当前状态（2027-01-01，v0.6.0）**：本开发机是 Windows x64，不能直接运行 aarch64 ELF；六个原生目标均已在 Android NDK 27.2 下构建并打包进 `dev.windroid.app` v0.6.0（versionCode 6，六个 STORED lib + 16 KiB 对齐）。 GitHub Actions `ubuntu-24.04-arm`（Linux glibc）原生构建 `wnprobe`、`wnkernel`、`wnpe`、`wnrealntdll`、`wrealimage`、`wnrealinit`，运行 `wnprobe`、`wnkernel`、`wnpe` 并校验 `wnrealntdll` 无样本时干净 SKIP；`wnrealinit` 只编译（CI 不提供微软样本也不执行真实镜像）；所有平台构建 `wrealimage`、`wrealinspect`。 真机 **HONOR BKQ-AN00（Android 17 / API 37，arm64-v8a）** 的普通 App 进程域中，`wnprobe` 也以 `adb shell`（shell 域，14/14）历史验证；v0.6.0 App 域六阶段合计 **70/70 PASS，退出码 0**：14 项链路 + 20 项内核（`handler_count=29`）+ 13 项 PE 执行 + 18 项真实 `ntdll.dll` 加载/门控调用 + 1 项真实 `cmd.exe` 静态加载 + **4 项 `wnrealinit` 真实 `cmd.exe` 加载、执行、`ver` 与 `dir C:\` 输出验证**（`result=PASS checks=70 failures=0 exit=0 elapsedMs=1725`，2027-01-01 17:45:55）；历史 v0.5.0 66/66、v0.4.0 65/65、v0.3.0 47/47、v0.2.0 34/34、v0.1.0 14/14。 当前报告 [`docs/evidence/app-domain-real-cmd-exec-honor-bkq-an00.txt`](../docs/evidence/app-domain-real-cmd-exec-honor-bkq-an00.txt)、截图 [`app-domain-real-cmd-exec-honor-bkq-an00.png`](../docs/evidence/app-domain-real-cmd-exec-honor-bkq-an00.png) / [`app-domain-real-cmd-terminal-honor-bkq-an00.png`](../docs/evidence/app-domain-real-cmd-terminal-honor-bkq-an00.png)，历史证据索引见 [`docs/evidence/README.md`](../docs/evidence/README.md)。 **这是受控研究原型已能在单机型上运行真实 `cmd.exe` 的受控命令，不是通用 Windows 环境**：没有交互式控制台/CSR、通用多进程/线程、完整 Win32/Win32k、图形/网络/音频，`win32u.dll` 的 1499 个服务桩未改写；真实执行使用宿主侧最小目录/NLS/合成注册表/MUI/CLI 垫片并只验证 `cmd.exe /c ver` 与 `/c dir C:\` 重定向到 `C:\` 的输出；注册表能力仅为宿主侧合成/固定查询，**没有**离线 Hive 解析器或 `NtEnumerateKey`。见 [ADR-0008](../docs/adr/0008-real-cmd-execution.md)。 APK 构建/签名/安装说明见 [`android/README.md`](../android/README.md)。本机仍验证 MSVC Release 154 tests（v0.6.0/v0.7.0 时点）、Windows 根构建 `wrealinspect`/`wrealimage`、Android NDK 交叉编译链接与真机安装运行；arm64 Linux glibc 路径由 CI 构建运行。

---

## 0f. `wnrealinit`：真实 Windows ARM64 `cmd.exe` 的进程内加载与执行（v0.6.0）

`host/src/wnrealinit.cpp` 是 v0.6.0 新增的第六个原生探针，也是 M2 的核心结果：在 **普通 Android App 进程内**构造最小 NT 用户态环境，加载用户自备的真实 Windows 11 ARM64 build 26300.9457 `cmd.exe` 及其导入闭包，进入真实 `ntdll.dll` 的 `LdrInitializeThunk` 微软加载器路径完成初始化，再进入 `cmd.exe` 入口；通过 `cmd.exe /c ver > C:\windroid-ver.txt` 与 `/c dir C:\ > C:\windroid-dir.txt` 经真实内核文件路径写出结果，宿主读取并校验后进程经 `NtTerminateProcess` 干净退出。**该探针自身是目标研究运行时，不是独立的通用 Windows 兼容层；应用不分发任何微软二进制，APK、CI、仓库均不含样本。**

### 0f.1 实测结果（2027-01-01，HONOR BKQ-AN00，Android 17 / API 37，arm64-v8a）

- App 进程域六阶段合并报告：`result=PASS checks=70 failures=0 exit=0 elapsedMs=1725`（`time=2027-01-01 17:45:55`）；`stage 6` 的 4 项检查全部 `[PASS]`，报告 [`docs/evidence/app-domain-real-cmd-exec-honor-bkq-an00.txt`](../docs/evidence/app-domain-real-cmd-exec-honor-bkq-an00.txt)，界面截图 [`app-domain-real-cmd-exec-honor-bkq-an00.png`](../docs/evidence/app-domain-real-cmd-exec-honor-bkq-an00.png) 与终端截图 [`app-domain-real-cmd-terminal-honor-bkq-an00.png`](../docs/evidence/app-domain-real-cmd-terminal-honor-bkq-an00.png)。
- 真实系统目录为 App 私有 `files/root/Windows/System32/`（用户自备，27 个样本文件，含 `cmd.exe`、`ntdll.dll`、`kernelbase.dll`、`kernel32.dll`、`ucrtbase.dll`、`kernel.appcore.dll`、`msvcrt.dll`、`apisetschema.dll`、`locale.nls`、`en-US/cmd.exe.mui`、`en-US/kernelbase.dll.mui` 等相邻依赖）；报告记录 `real closure: 5 modules`，`cmd.exe base=0x140000000 size=0xc4000 entry=0x9580`、`ucrtbase.dll base=0x180000000 size=0x229000 entry=0xc680`、`ntdll.dll base=0x20000000 size=0x437000 entry=0x0 relocated`、`kernelbase.dll base=0x2006e000 size=0x6e000 entry=0xc040 relocated`、`kernel32.dll base=0x20045000 size=0x16b000 entry=0x70a0 relocated`。
- 真实 `ntdll.dll`：`exports=2509 svc_stubs=979 unique_ssn=489`；`bound 40 handlers to real ntdll SSNs (already_bound=0 ignored=2469 issues=0)`；`ntdll gate rewrite: requested=979 patched=979 skipped=0`；`NtKernel` 内置 `handler_count=29`，其余经运行时注册，合计绑定 40 个处理器（均为 v0.6.0 时点数字；当前实验分支内置核心 30 个、宿主共注册 64 个服务名，见 [NT 接口台账](../docs/research/nt-interface-ledger.md)）。`locale.nls mapped at 0x10000000 size=0xd2a58`，`LdrInitializeThunk=0x2000e00d0 entry=0x140009580`。
- 执行结果：`guest terminated returned=0x0 invocations=1558 events=1558 continuations=1 bad_outcomes=0 bad_traps=0 crash_signal=0 crash_addr=0x0 crash_pc=0x0`；`kernel termination=1 exit_status=0x0 memory_backend_failed=0 error=`；`[PASS] real ARM64 ntdll loader initialized cmd.exe and the process exited with status 0`；`ver` 得 **`Microsoft Windows [Version 10.0.26300.0]`**；`dir C:\` 得 C 盘卷标 `WinDroid` 的 **437 字节目录列表**；末行 `result: PASS real Windows ARM64 cmd.exe ran in-process and exited cleanly`。
- APK `dev.windroid.app` v0.6.0（`versionCode 6`），六个 STORED `lib/arm64-v8a/lib*_exec.so`，ELF PT_LOAD 16 KiB 对齐；最终重建并安装复测的 APK 为 29,926,329 字节，SHA-256 `49fa95dacb0bd4f8cfc9330503210b888019ed6ff139afc533cf68e8c2acfd02`；样本与真实用户目录均不提交。

### 0f.2 工作方式与关键实现

- **真实 NT 环境与陷阱桥**：`win_trampoline.S`/内核 `TrapFrame` 在处理任何宿主 C++ 调用前保存 guest `x18=TEB`，宿主异常处理后恢复 guest 寄存器与 `x18`；真实 `ntdll` 979 个 16 字节服务槽在内存副本中改写为 `movz x8,#18; svc #ssn; ret`，由 seccomp `SIGSYS` → `ucontext`/`TrapFrame` → `SvcTrap` → PE 导出服务绑定 → `NtKernel` 应答，`NtContinue` 恢复帧。应用自身的运行期 handler 注册与真实 `ntdll` 服务绑定结合起来扩展服务面，不需要修改微软磁盘文件。
- **固定地址宿主页后备**：`VirtualMemoryBackend`/`GuestMemory`（`include/windroid/virtual_memory_backend.hpp`、`host/src/guest_memory.cpp` 等）把提交页、mprotect、munmap 和映像/数据视图同步到宿主固定地址 `mmap` 页，包含脏页同步、写时复制与页保护。`src/section_manager.cpp` 与内核支持真实 `SEC_IMAGE` 节布局/SizeOfImage、文件与 KnownDlls 区段、视图物化和重定位；`RealModuleLoader`/`ApiSetMap` 负责 API Set v6、转发导出、`DIR64` 重定位和 IAT。
- **用户态加载器与最小服务面**：由 `wnrealinit.cpp` 构造 PEB/TEB/`KUSER_SHARED_DATA`/`RTL_USER_PROCESS_PARAMETERS`/LDR 表与初始栈，映射 `locale.nls` 和 MUI，创建 KnownDlls/文件/区段，提供 `NtQuery*`、**合成/固定注册表查询**（没有离线 Hive 解析，也没有 `NtEnumerateKey` 处理器）、系统信息/进程参数、目录与卷信息等服务。`NtKernel` 原有 29 个内置处理器（v0.6.0 时点；当前实验分支 30 个内置核心、共 64 个注册服务名，见 [NT 接口台账](../docs/research/nt-interface-ledger.md)；v0.6.0 相较 v0.4 增加通用目录 Ex、映像与扩展参数支持）；有极大未实现面（见下）。
- **真实文件后端**：`HostDirectoryBackend` 用 App 私有树提供 `C:\`（`files/root/`），真实 `cmd.exe` 通过内核路径创建/读取 `C:\windroid-ver.txt`、`C:\windroid-dir.txt` 和 NLS/MUI 文件；`MemoryFileBackend` 保留给隔离测试；**不存在离线 Hive 实现**，注册表查询由宿主固定/合成应答。
- **Android App 域**：`ProbeRunner` 在 App 进程内以 `--app-domain` 执行 `libwnrealinit_exec.so --app-domain /data/user/0/dev.windroid.app/files/root/Windows/System32 cmd.exe`（实际路径由 APK 私有目录解析）；App 继承 zygote seccomp 策略，不能单独使用 root 或 shell 绕过；第六阶段依赖用户自行放置的真实系统树，缺失时干净 SKIP。

### 0f.3 构建与运行

`host/CMakeLists.txt` 的 `wnrealinit` 目标只在 Android arm64-v8a / Linux aarch64 下定义，包含 `src/wnrealinit.cpp`、`src/guest_memory.cpp`、`src/win_trampoline.S`、`src/seccomp_filter.cpp`、`src/ucontext_bridge.cpp`，链接 `windroid_core`。`android/build_apk.sh` 打包为 `lib/arm64-v8a/libwnrealinit_exec.so`。本机只有 Windows x64，故只能交叉编译并用真机运行；Linux arm64 runner 在 CI 可构建目标本身，但无用户样本时不运行它。无参数运行时打印 `usage: wnrealinit [--app-domain] <System32 directory> [root.exe]` 并退出 2。

```bash
# arm64 Linux / Android NDK 交叉构建后，在设备 shell 中（App 域建议使用 ProbeRunner/--app-domain）
# ./build-android/host/wnrealinit --app-domain /path/to/files/root/Windows/System32 cmd.exe
# 输出：result: PASS real Windows ARM64 cmd.exe ran in-process and exited cleanly
```

源码保留若干 **默认关闭、仅研究/诊断用** 的环境变量开关：`WN_VERBOSE`（更多日志）、`WN_TRAP_RVA`/`WN_TRAP_ABS`/`WN_TRAP_MODULE`（故障注入/陷阱定位）、`WN_TRAP_SKIP`（实验性跳过指令，不能用于真实执行恢复）、`WN_CMD`（附加命令文本）、`WN_SAMPLE_PC`、`WN_TRACE_SVC`、`WN_NO_POST`、`WN_FULL_EVENTS`、`WN_EVENT_DETAIL`，以及宿主调试打印 `WN_DBG_FILE`（文件服务跟踪）。实验分支另有 `WN_SYNC_TP`（在单个宿主线程上同步调用线程池回调的探针诊断，**不是线程池实现**）与 `WN_BYPASS_SMSS_INIT`（诊断性绕过 `smss` 初始化，**非生产**），均见 [线程池路径与启动阻塞点](../docs/research/threadpool-path.md)。这些不是产品 API 或稳定功能，生产 App 不设置它们；默认路径应保持静默、无样本不外发。

### 0f.4 边界与未验证项（如实声明）

- **已证明的是受控的研究运行时结果**：真机 App 域中真实 `ntdll` 加载器初始化真实 `cmd.exe` 并执行 `ver`、`dir C:\` 到重定向文件、干净退出；不是通用 Windows 桌面/子系统，也未证明所有 Windows 应用可运行。
- **未实现/不完整**：交互式控制台与 CSR/ConDrv、通用多进程与线程创建/APC/异常分发、完整 Win32/Win32k 用户态服务（`win32u.dll` 1499 个服务桩仍未改写）、网络/AFD、音频、图形、完整注册表可写与 Hive 解析/合并（当前无 `RegistryHive`/离线 Hive 解析器，也无 `NtEnumerateKey`）、ACL/共享锁跨进程、异步 I/O/EA/oplock、完整内存分页/大页/错误语义/通用异常；宿主侧目录/NLS/合成注册表/MUI/CLI 是研究垫片，不能推广为微软实现的完整兼容。`C:\` 当前直接映射宿主目录，无完整只读镜像+可写覆盖层。
- **环境范围有限**：仅 HONOR BKQ-AN00 / Android 17 / API 37 / arm64-v8a、用户自备 Windows 11 ARM64 build 26300.9457 样本、debug 签名探针 APK；未验证其他 OEM/Android 内核/Windows build、不可调试发布包、独立宿主守护/JNI 或多用户进程隔离。真实用户目录与系统二进制不入库，CI 不下载样本。

---

## 0d. `wnrealntdll`：真实 `ntdll.dll` 的内存门控改写与 `hello_real.exe` 执行

### 0d.1 目的

`wnpe` 的门控依赖合成桩或 guest 自行设置 `x8=18`，而真实 `ntdll.dll` 的 `svc #imm; ret` 桩不设置 `x8`（见 [真实镜像验证 §4](../docs/research/real-windows-images.md)）。`wnrealntdll` 验证一条受控的桥接路径：**磁盘上的微软二进制保持不变，进程内只改内存副本**，把服务槽改写为自己的门控桩后交给自制 guest 执行。

### 0d.2 执行流程

1. （可选，仅 App 域）`ProbeRunner` 传入 `files/ntdll.dll`；找不到文件时打印 `SKIP (real ntdll.dll not supplied)` 并退出 0。探针不下载、不内嵌任何微软二进制，APK/CI/仓库也都不包含它。
2. `PeImage` + `PeExecutable` 解析并布局真实 `ntdll.dll`（兼容 DLL 零入口点与真实镜像的 `SizeOfHeaders`/节区），`scan_service_stubs` 校验全部服务桩严格为 16 字节对齐的 `svc #imm16; ret; 零填充`。
3. 从真实导出表按名字绑定 `NtKernel` 已实现的 NT 服务（v0.4.0 时 26 个、v0.6.0 时 29 个；当前实验分支内置核心 30 个，见 [NT 接口台账](../docs/research/nt-interface-ledger.md)），使用真实 SSN，如 `NtCreateFile=0x55`、`NtWriteFile=0x8`、`NtClose=0xf`、`NtTerminateProcess=0x2c`。
4. `apply_gate_rewrites` 在可写内存副本上改写门控桩。实测 `requested=979 patched=979 skipped=0`；`Nt*`/`Zw*` 别名共享同一 RVA 与 SSN，同一轮中重复遇到同 RVA/同 SSN 且槽位已改写时按已处理计数；同一 RVA 出现不同 SSN 则拒绝。追加调用幂等。
5. 将改写后的真实 `ntdll.dll` 以 RX `MEM_IMAGE` 映射到 `0x180000000` 并登记 `AddressSpace`；加载自制 `hello_real.exe`（`-DWINDROID_REAL_NTDLL`，导入真实 `ntdll` 的 `NtCreateFile/NtWriteFile/NtClose/NtTerminateProcess`），按名字解析真实 `ntdll` 导出地址、修复 4 个 IAT 槽，映射到 `0x140001000`。
6. 在当前进程安装 SIGSYS/SIGSEGV/SIGILL/SIGBUS/SIGABRT 处理器、备用信号栈与只 TRAP Linux syscall 18 的 seccomp 过滤器后进入 guest；guest 的 4 次导入调用落在真实、已改写的 `ntdll` 桩上，经 `x8=18` 触发 SIGSYS，由 `NtKernel` 按真实 SSN 应答，写出并读回 `C:\windroid-hello.txt`（33 字节）。

### 0d.3 构建与运行

`host/CMakeLists.txt` 目标 `wnrealntdll` 编译 `host/src/wnrealntdll.cpp`、`host/src/seccomp_filter.cpp`、`host/src/ucontext_bridge.cpp` 并链接 `windroid_core`，同样使用 PIE 与 `-Wl,-z,max-page-size=16384`。`android/build_apk.sh` 已将其打包为 `lib/arm64-v8a/libwnrealntdll_exec.so`。本地 MSVC 主机构建不构建 arm64 host 目标；用 Android NDK 交叉编译或 GitHub Actions `ubuntu-24.04-arm` 构建。

```sh
# Linux arm64 宿主（CI 同款）：无样本时退出 0 并 SKIP
cmake -S . -B build-linux-arm64 -DCMAKE_BUILD_TYPE=Release -DWINDROID_BUILD_TESTS=OFF
cmake --build build-linux-arm64 --target wnrealntdll --parallel
./build-linux-arm64/host/wnrealntdll /path/to/user-owned/ntdll.dll
```

真机 App 域通过 `dev.windroid.app` v0.4.0 启动：需用户自行把本机合法持有的真实 `ntdll.dll` 放入 App 私有目录 `files/ntdll.dll`（见 [`android/README.md`](../android/README.md)）。2027-01-01 HONOR BKQ-AN00（Android 17 / API 37）结果：stage 4 18/18 通过，四阶段合计 `result=PASS checks=65 failures=0 exit=0 elapsedMs=1122`；原始报告 [`docs/evidence/app-domain-real-ntdll-honor-bkq-an00.txt`](../docs/evidence/app-domain-real-ntdll-honor-bkq-an00.txt)。

### 0d.4 调试记录与边界

- 首轮真机 stage 4 失败于 `gate rewrite: requested=979 patched=489 skipped=490`：`Nt*`/`Zw*` 别名共享槽位，第一遍改写后第二遍把它们当作“非 `svc` 槽”跳过。`src/gate_stub.cpp` 修正为同轮内按“同 RVA + 同 SSN + 槽位已是该 SSN 的 16 字节门控桩”计为已改写，冲突 SSN 仍拒绝；`tests/test_gate_stub.cpp` 增加别名与冲突覆盖，115→127 项单测通过。
- 边界（详见 [ADR-0006](../docs/adr/0006-gate-stub-rewrite.md)）：只改写 `ntdll.dll` 的 16 字节 `svc; ret; 零填充` 服务槽；不改写 `win32u.dll` 的 1499 个服务桩，不实现 API Set、PEB/TEB、`KUSER_SHARED_DATA`、重定位、完整导入/加载器或 Win32 子系统；自制 `hello_real.exe` 的 `_start` 在调用导入前预置 `x8=0xFFFF`，以实际证明门控由改写后的真实 `ntdll` 桩提供而非 guest 配合；未绑定的门控服务会进入 SIGSYS 并返回 `STATUS_NOT_IMPLEMENTED`，不是透明透传；真实 Windows 程序/系统进程尚未运行。

---

## 0e. `wrealimage`：真实镜像静态加载验证（API Set、转发、重定位与 IAT）

`host/src/wrealimage.cpp` 是 v0.5.0 新增的任意宿主平台命令行工具（随 MSVC/NDK 根构建产出，不执行 guest 代码）；Android 探针 APK 中打包为 `lib/arm64-v8a/libwrealimage_exec.so`，作为第五阶段可选运行。它验证 `windroid_core` 新增的 `ApiSetMap`（`include/windroid/api_set.hpp`、`src/api_set.cpp`）与 `RealModuleLoader`（`include/windroid/real_loader.hpp`、`src/real_loader.cpp`），决策见 [ADR-0007](../docs/adr/0007-real-image-static-loader.md)。

```sh
# 任意宿主平台构建（根 CMake；Windows 为 build/host/Release/wrealimage.exe）
cmake --build build --config Release --target wrealimage

# 运行：System32 目录、根模块名；可选 --app-domain（Android App 兼容，被忽略）、--resolve-delay、--json
wrealimage /path/to/System32 cmd.exe
wrealimage --app-domain /path/to/System32 cmd.exe
```

加载流程：

1. 解析 `apisetschema.dll` 的 `.apiset` 节（版本 6，明文 UTF-16LE 契约名与宿主名）；对每个导入库/转发目标做精确匹配，否则按同主/次版本且 build ≥ 请求值中的最小版本回退。
2. 从根模块（要求可执行 PE32+ ARM64，如 `cmd.exe`）开始建立模块闭包：库名规范化为小写并补 `.dll`，经 API Set 映射选宿主，**调用方感知的二级重定向**在转发导出解析与导入解析中生效；在 System32 目录按需加载，缺失则报 `RealLoadError::ImageNotFound`，重复名字复用同一模块。
3. 为每个模块分配基址并应用 `IMAGE_REL_BASED_DIR64` 基址重定位（首选基址冲突或被占用时按页对齐放置新基址并重定位，不可重定位且冲突时报 `ImageNotRelocatable`；跨模块指针一并按新基址修复）。
4. 解析转发导出（支持 API Set 目标、模块名与导出名；限制最大深度并检测循环），修复每个 IAT 槽；`iat_slots_verified` 与 `iat_mismatches` 给出校验计数。
5. 延迟导入默认只解析并报告（`delay_libraries`、`delay_symbols`、`unresolved_delay_api_sets`、`delay_libraries_resolved`）；`--resolve-delay` 会强制解析并加载延迟导入库。零符号的延迟导入描述符合法并按空项跳过（真实 `msvcp_win.dll`/`user32.dll` 中出现）。

真实镜像验证（本机，用户自备 Windows 11 ARM64 build 26300.9457，二进制不入库）：

- `cmd.exe`：`status=LOADED`，`api_set: entries=984`，模块 5 个（`cmd.exe`、`ucrtbase.dll`、`ntdll.dll`、`kernelbase.dll`、`kernel32.dll`），总导入 2439、转发导入 60、最大转发深度 1、重定位模块 3 个 / 235250 条目、IAT 校验 2439 槽 0 不匹配；结果 PASS。`kernel32.dll` 因首选基址 `0x180000000` 冲突被重定位到 `0x10000450000`，`kernelbase.dll` 在 `0x100006e0000`。
- `user32.dll`：`status=LOADED`，9 个模块、4296 个导入、106 个转发导入、重定位 8 个模块 / 248696 条目、IAT 4296 槽 0 不匹配；PASS。`win32u.dll` 闭包同样 PASS。原始输出见 `docs/evidence/real-image-loader-host.txt`、`real-image-loader-user32-host.txt`、`real-image-loader-win32u-host.txt`。
- 真机 App 域（v0.5.0，HONOR BKQ-AN00，Android 17）：把用户自备的 6 个文件临时放入 App 私有 `files/system32/` 后，第五阶段 `libwrealimage_exec.so --app-domain files/system32 cmd.exe` 输出 `root: cmd.exe status: LOADED`、`modules: 5 total_imports: 2439 iat_slots_verified: 2439 iat_mismatches: 0`、`result: PASS`；五阶段合计 66/66（`docs/evidence/app-domain-real-image-loader-honor-bkq-an00.txt`），测试后已从设备移除真实样本。

边界（如实声明）：只做静态加载、重定位与 IAT 修复/校验，**不执行任何真实 Windows 镜像代码**；不建立 PEB/TEB/`KUSER_SHARED_DATA`/TLS、不处理异常展开、资源、安全目录或 Win32 子系统，不修改磁盘文件；`--resolve-delay` 在缺少某些可选延迟 DLL（如 `winbrand.dll`）时会报告缺失而不是静默忽略；真实 `cmd.exe`/`kernel32.dll` 的入口点执行与运行时行为仍未验证。测试 `tests/test_api_set.cpp`、`tests/test_real_loader.cpp` 使用合成 PE/API Set 夹具覆盖 API Set 回退与多值重定向、多跳转发、循环与未解析目标、基址冲突重定位、IAT 校验、延迟导入与错误恢复；`tests/loader_fixture.hpp` 仅用于测试。

---

## 0b. `wnpe`：加载并进入自制 ARM64 PE32+ `hello.exe`

### 0b.1 目的与实测结果

`wnkernel` 证明真实 `NtKernel` 可以经 SIGSYS 链路应答服务调用，但调用方仍是 C++ 探针代码。`wnpe` 把调用方换成一个**真实的 ARM64 PE32+ 可执行镜像**：`tools/guest-hello/` 用 GNU `as` + `ld.lld` 生成 `hello.exe`（入口 `_start`，导入 `ntdll.dll!NtCreateFile/NtWriteFile/NtClose/NtTerminateProcess`），它的代码里没有生成的 guest SVC 内联汇编，而是通过 IAT 间接调用合成的 `ntdll.dll` 导出桩（每个桩 8 字节 `svc #ssn; ret`；guest 在调用前把 `w8` 设为 Linux 探针号 18，见 §0b.3）。

2027-01-01 在 HONOR BKQ-AN00（Android 17 / API 37）的普通 App 进程内实测：`wnpe` 输出 13 项 `[PASS]`、`ALL PASS (13 checks)`；同一份报告中 `wnprobe` 14 项 + `wnkernel` 20 项 + `wnpe` 13 项，`result=PASS checks=47 failures=0 exit=0 elapsedMs=317`（v0.3.0 APK，`dev.windroid.app`，界面截图与报告见 [`docs/evidence/app-domain-windroid-pe-honor-bkq-an00.png`](../docs/evidence/app-domain-windroid-pe-honor-bkq-an00.png)、[`docs/evidence/app-domain-windroid-pe-honor-bkq-an00.txt`](../docs/evidence/app-domain-windroid-pe-honor-bkq-an00.txt)）。本轮调试中发现并修复的一个 guest 侧问题：`hello.S` 中路径 `.short` 行前的 `//` 注释以反斜杠结尾，GNU 汇编器的 C 预处理器会做行拼接而吞掉下一行，导致路径字符串中 `C:\windroid` 缺失、`NtCreateFile` 返回 `0xC0000033`（`STATUS_OBJECT_NAME_INVALID`）；修正注释后回归通过（详情见 `tools/guest-hello/hello.S` 内 NOTE 注释）。

### 0b.2 执行流程

1. 安装 64 KiB 备用信号栈；SIGSYS（seccomp trap）处理器复用 `SvcTrap` + `NtKernel::dispatch`；另装 SIGSEGV/SIGILL/SIGBUS/SIGABRT 处理器记录 guest 崩溃（在没有崩溃时这些处理器不被触发）。
2. 构造 `NtKernel`（v0.3.0 时注册 29 个内置处理器；当前实验分支为 30 个内置核心服务名）；其合成 `ntdll.dll` 只导出 `hello.exe` 导入的 4 个服务：`NtCreateFile` 0x69、`NtClose` 0x6B、`NtTerminateProcess` 0x6C、`NtWriteFile` 0x6D（SSN 由 `make_service_image` 生成，导出表按名字解析）。`kernel.syscalls().bind_image(ntdll, "ntdll.dll")` 绑定这 4 个服务；校验 `bind_report.bound == 4`、无问题、`handler_count == 29`（当时值；当前实验分支见 [NT 接口台账](../docs/research/nt-interface-ledger.md)），并检查 `find("NtWriteFile")->ssn == 0x6D`。四桩的机器码为 `svc #ssn; ret`（`svc` 的 imm16 是上述 SSN；guest 调用前须将 `w8` 设为 Linux 探针号 18，`ld.lld` 生成的 `hello.exe` 在每次 IAT 调用前显式写入 `w8=18`，此约定比真实 Windows `ntdll` 多一步，属于本原型 ABI）。
3. 把合成 `ntdll.dll` 的可执行导出桩区域映射到当前进程的 RX 内存（`mmap`），得到 `ntdll_base`（本机实测 `0x180000000`），并在 `NtKernel` 的地址空间中登记为 RX `MEM_IMAGE` 区域。
4. `PeExecutable::parse` 解析内置的 `hello.exe`（PE32+ ARM64，`tests/hello_pe_fixture.hpp`，2048 字节；`.text` VA 0x1000 raw 0x400、`.rdata` VA 0x2000 raw 0x600），`layout` 将其按 `SizeOfImage`（0x3000）布局到缓冲区（零填充），再映射为 RX `MEM_IMAGE` 内存（`hello_base`，本机实测 `0x140000000`，与 PE 首选 ImageBase 一致）。该镜像没有重定位目录/基址重定位（`has_relocations() == false`），必须映射到其首选基址（原型按固定基址执行）。
5. `resolve_imports` 按名字在合成 `ntdll.dll` 的导出表中解析 4 个导入，把每个 IAT 槽写成 `ntdll_base + export_rva`；校验 4 个 IAT 槽全部被改写且值等于 `ntdll_base + rva`。
6. 进入 `hello.exe` 入口点（guest PC = `0x140001000`）；guest 依次调用 `NtCreateFile`（0x69，打开 `\??\C:\windroid-hello.txt`，CreateOptions 含非目录/非 alert 同步位，`CreateDisposition=FILE_OPEN_IF` 等参数放到扩展参数区）→ `NtWriteFile`（0x6D，写 33 字节 `Hello from ARM64 PE in WinDroid!\n`）→ `NtClose`（0x6B）→ `NtTerminateProcess`（0x6C，`CurrentProcess(-1)`，退出码 0）。四条调用均经 `ntdll` 桩的 `svc` 被 `SECCOMP_RET_TRAP` 捕获，`SvcTrap::dispatch` 进入 `NtKernel`；`NtKernel` 置位终止标志并记录退出码 0，`wnpe` 恢复后看到终止标志即停止并检查结果。

### 0b.3 13 项检查覆盖与边界

检查包括：4 个导入按名字绑定且 `find("NtWriteFile")` 的 SSN 为 0x6D；`AddressSpace` 记录 RX `ntdll.dll` 镜像于其 guest 基址；`hello.exe` 能按 PE32+ ARM64 解析；节表布局与 4 个导入符合预期；`AddressSpace` 将 `hello.exe` 记录为 RX `MEM_IMAGE`；`resolve_imports` 修复全部 4 个 IAT 槽；IAT 值等于 `ntdll_base + export_rva`；SIGSYS 与崩溃信号处理器安装成功；进入入口点（`0x140001000`）；guest 无 SIGSEGV/SIGILL/SIGBUS/SIGABRT；guest 到达 `NtTerminateProcess` 且内核终止/退出码为 0；4 个 guest `svc` 依次为 0x69→0x6D→0x6B→0x6C 且全部 `STATUS_SUCCESS`，全部经 `SvcTrap` 派发并在 64 KiB 备用栈上于 `svc+4` 恢复；`C:\windroid-hello.txt`（内存文件后端）内容为 33 字节消息。

**边界（如实声明）**：`hello.exe` 是项目自制的 2048 字节最小 guest，导入的是合成 `ntdll.dll` 导出桩，不是微软原版 `ntdll.dll`；`ntdll` 桩只是 `svc #ssn; ret`，不模拟真实 Windows 系统调用桩的栈/寄存器约定（guest 自行把 `w8=18`）；无 PEB/TEB、`KUSER_SHARED_DATA`、基址重定位/ASLR、导入转发/绑定导入/延迟导入/异常目录、真实加载器与会话守护；`AddressSpace` 仍是记账模型，guest 指针由处理器直接读写。真实 Windows 11 ARM64 镜像（ISO 留在 `tools/win11-arm-iso/`，不入库）中的原版 `ntdll.dll` 等已完成只读结构扫描（见 §0c），但真实 Windows 二进制仍未运行，真实桩拦截方案待定。

## 0c. `wrealinspect`：真实 Windows ARM64 镜像结构扫描

`host/src/wrealinspect.cpp` 是一个**任意宿主平台**可构建的便携命令行工具（不限于 AArch64，也不执行 guest 代码），只依赖 `windroid_core`：读取磁盘上的 PE32+ 文件，调用 `PeImage` 解析导出目录，用 `scan_service_stubs` 统计并检查每个服务桩，再用 `PeExecutable::parse` + `layout` 校准加载器对真实镜像的头部/节表/导入表解析。

```sh
wrealinspect <pe-file> [--list]      # --list 逐个列出带名字的服务桩：名字、序号、RVA、SSN 与槽位标志
```

2027-01-01 在 Windows 11 ARM64 build 26300.9457 样本上的结果（由用户本机 ISO 提取、**不入库**）：

| 文件 | 命名导出 | 服务桩 | 唯一 SSN | SSN 范围 | forwarder | 加载器解析/布局 |
|---|---:|---:|---:|---|---:|---|
| `ntdll.dll` | 2509 | 979 | 489 | `0x0..0x1e8` | 0 | ok（DLL 零入口） |
| `win32u.dll` | 1552 | 1499 | 1499 | `0x1000..0x15da` | 0 | ok（DLL 零入口） |
| `kernel32.dll` | 1691 | 0 | 0 | — | 207 | ok |
| `KernelBase.dll` | 2033 | 0 | 0 | — | 102 | ok |
| `cmd.exe` | 0 | 0 | 0 | — | 0 | ok（非 DLL 入口 `0x9580`） |

全部 979 + 1499 个真实服务桩均 16 字节对齐、入口 `svc #imm16`、随后 `ret`、后 8 字节零填充；`ntdll` 的 `Nt*`/`Zw*` 成对共享 SSN。原输出存于 [`docs/evidence/real-image-scan-windows11-26300.9457.txt`](../docs/evidence/real-image-scan-windows11-26300.9457.txt)，完整分析、样本哈希与关键限制见 [研究笔记：真实 Windows 镜像验证](../docs/research/real-windows-images.md)。

发现并修正的加载器问题：真实 `ntdll`/`win32u` 是带 `IMAGE_FILE_DLL` 标记且 `AddressOfEntryPoint == 0` 的 DLL，原 `PeExecutable::parse` 过严地拒绝了零入口；现在**仅对 DLL 允许**零入口（非 DLL 零入口或非零但不在可执行节内仍报 `InvalidEntryPoint`）。

**这不是“原版 Windows 已能运行”**：工具不执行任何 Windows 代码；真实服务桩不设置 `x8`，当前 Android 原型的 seccomp 仅 TRAP `x8==18`，因此原版 `ntdll` 的拦截方案仍需新的 ADR/RFC 与真机实验。

## 0. `wnkernel`：经真实 SIGSYS 链路驱动 `NtKernel`

### 0.1 目的与实测结果

`wnprobe` 证明的是“guest `svc` 能可靠交回用户态并恢复”，但它绑定的处理器只是测试桩 `NtProbeSvc`。`wnkernel` 把这条链路接到**真正的用户态 NT 内核**上：合成 `ntdll.dll` 的 ARM64 导出桩 → `SyscallTable::bind_image` → `NtKernel` 内置处理器 → `SvcTrap` 派发 → SIGSYS 帧写回。2027-01-01 在 HONOR BKQ-AN00（Android 17 / API 37，`ro.debuggable=0`）的普通 App 进程内实测 **`ALL PASS (20 checks)`**；与 `wnprobe` 的 14 项合计 `result=PASS checks=34 failures=0 exit=0 elapsedMs=222`，原始报告 [`docs/evidence/app-domain-winkernel-honor-bkq-an00.txt`](../docs/evidence/app-domain-winkernel-honor-bkq-an00.txt)、截图 [`docs/evidence/app-domain-winkernel-honor-bkq-an00.png`](../docs/evidence/app-domain-winkernel-honor-bkq-an00.png)。CI `host-wnprobe-linux-arm64`（显示名 `host probes (Linux arm64 native run)`）在 `ubuntu-24.04-arm` 上原生运行 `wnprobe` 与 `wnkernel`。

### 0.2 工作方式

1. 进程启动后把 stdout 设为行缓冲，安装 64 KiB 备用信号栈与 `sa_flags = SA_SIGINFO | SA_ONSTACK` 的 SIGSYS 处理器；复用 `seccomp_filter.cpp` 的 7 条 cBPF 程序（只对 `AUDIT_ARCH_AARCH64 && nr == 18` 返回 `SECCOMP_RET_TRAP`，其余 `ALLOW`），经 `PR_SET_NO_NEW_PRIVS` + `PR_SET_SECCOMP` 安装到**当前线程**（`wnkernel` 自身是单线程探针，过滤器无法移除，但只影响 Linux 系统调用号 18，`write`/`exit_group` 等全部放行）。
2. 创建 `NtKernel`（v0.2.0 时注册 29 个内置处理器；当前实验分支为 30 个内置核心服务名，见 [NT 接口台账](../docs/research/nt-interface-ledger.md)），用 `tests/pe_fixture.hpp` 的 `make_service_image` 生成带 13 个导出桩的合成 `ntdll.dll`，`kernel.syscalls().bind_image(image, "ntdll.dll")` 按名字解析导出表并绑定 SSN：`NtAllocateVirtualMemory`=0x60、`NtFreeVirtualMemory`=0x61、`NtProtectVirtualMemory`=0x62、`NtQueryVirtualMemory`=0x63、`NtQuerySystemInformation`=0x64、`NtCreateEvent`=0x65、`NtSetEvent`=0x66、`NtWaitForSingleObject`=0x67、`NtCreateSection`=0x68、`NtCreateFile`=0x69、`NtReadFile`=0x6A、`NtClose`=0x6B、`NtTerminateProcess`=0x6C；0x1A2C 故意保持未绑定。校验 `handler_count == 29`（当时值）、`bound == 13`、无绑定问题。
3. 每条 guest 调用是内联汇编包装（`guest_svc.hpp` 的 `WNKERNEL_DEFINE_SVC` 宏）：把一个通用寄存器保存为 `svc_pc`，把参数装入 `x0..x7`，令 `x8 = 18`（Linux 探针调用号），执行 `svc #<SSN>`，返回后写 `0x5A` 标记，再通过额外输出操作数取回 `x0` 与 `svc_pc`。探针另提供 `svc #0` 的 `getpid` 与 `svc #0x1A2C`（未绑定）两个对照/错误路径调用。
4. SIGSYS handler 复用 `ucontext_bridge` 还原 `TrapFrame`，用 quirk 容忍的候选扫描（`si_call_addr-4` → `raw_pc-4` → `raw_pc`）定位 SVC 指令字，然后调用 `kernel.dispatch(frame, insn)`：`NtKernel` 从 `frame.x[0..7]` 取 8 个参数，把 `sp` 交给 `extended_argument_reader` 让 `NtCreateFile` 读取 `CreateOptions`/`Ea` 等扩展参数，把 SSN 查表后的结果写入 `x0` 并前进 `pc` 到 `svc_pc + 4`；未绑定 SSN 返回 `STATUS_NOT_IMPLEMENTED` 并发出 1 条 trace。handler 把 `frame` 写回 `ucontext`。
5. 主流程在每次陷阱返回后检查返回值与恢复现场，并把这些观察汇总为 20 项 `[PASS]/[FAIL]`；全过打印 `ALL PASS (20 checks)` 并退出 0。`--app-domain` 参数被接受并记录（用于 APK 中以相同命令启动）；与 `wnprobe` 不同，`wnkernel` 的检查全部经自装过滤器完成，不需要跳过任何父进程探测。

### 0.3 20 项检查覆盖

| 领域 | 检查要点（与报告逐行对应） |
| --- | --- |
| 绑定 | 13 个 NT 服务按名字绑定到合成 PE 导出桩，`handler_count=26`，未绑定 SSN 空闲 |
| 系统信息 | `NtQuerySystemInformation(SYSTEM_BASIC_INFORMATION)` 报告宿主页大小（HONOR 上为 4096）与模型限制 |
| 虚拟内存 | 保留+提交 0x8500 字节（基址按 64 KiB 粒度对齐、大小按页向上取整）；查询返回匹配的 `MEMORY_BASIC_INFORMATION`；保护从 `PAGE_READWRITE` 改为 `PAGE_READONLY` 并返回旧保护；`MEM_RELEASE` 释放后查询报告 `RegionState::Free` |
| 事件 | `NtCreateEvent` 分配对象句柄；`NtSetEvent` 返回旧状态 0（非信号）；`NtWaitForSingleObject` 对已置位事件零超时完成；`NtClose` 统一关闭并拒绝陈旧句柄 |
| 区段 | `NtCreateSection` 创建页文件区段（句柄落在区段句柄区间）；`NtClose` 后查询与陈旧关闭均被拒绝 |
| 文件 | `NtCreateFile` 从真实 SIGSYS 帧的 `sp` 读出扩展参数（`CreateOptions`/`Ea`）并打开 `C:\hello.txt`（内存后端）；`NtReadFile` 读出 5 字节 `hello`；`NtClose` 关闭后陈旧关闭被拒绝 |
| 错误路径 | 未绑定 SSN 0x1A2C 返回 `STATUS_NOT_IMPLEMENTED` 并被 trace（不崩溃）；`NtClose(0xDEADBEEF)` 返回 `STATUS_INVALID_HANDLE` |
| 终止 | `NtTerminateProcess` 置位当前进程终止标志并记录退出码 42（探针不真正退出） |
| 陷阱整合 | 21 条 guest `svc` 全部被陷阱、分派并在 `svc+4` 恢复；全部 SIGSYS handler 调用均运行在 64 KiB 备用信号栈上 |

### 0.4 边界与未完成事项（如实声明）

- **v0.4.0 时点的边界（v0.6.0 已推进，详见 §0f / ADR-0008）**：`wnkernel`/`wnpe` 的服务绑定来自合成 PE 镜像；v0.4.0 的 `wnrealntdll` 已加载用户自备的真实 `ntdll.dll` 并在内存中改写其 979 个门控槽、执行自制 `hello_real.exe`，但不是完整 Windows 加载器/子系统。**v0.6.0 起** `wnrealinit` 增加了宿主固定地址页后备的 `GuestMemory`/`VirtualMemoryBackend`、真实 SEC_IMAGE 节布局与视图保护/重定位、真实 PEB/TEB/`KUSER_SHARED_DATA`/LDR、NLS/MUI/合成注册表/目录后端与真实的微软 `LdrInitializeThunk` 加载器路径；`wnkernel`/`wnpe` 本身仍是受控原型，真实执行不等于完整通用 Win32 子系统，也未验证多进程会话、线程创建、APC/异常分发、`win32u` 运行时或其它 Windows build。
- 这是真机 **App 进程内**的探针：它在同一个可调试应用的进程里运行，尚未做成独立 `libwindroid-host.so`/JNI/会话守护，也未验证不可调试发布包、多进程或其它 OEM/Android 版本。
- 处理器对扩展参数的 `sp` 偏移由 `NtKernel` 的 `extended_argument_reader` 约定（WinDroid 自己的 trap ABI），与真实 Windows ARM64 `ntdll` 系统调用桩的栈布局是否一致仍需用真实 `ntdll.dll` 映像验证（见 §6）。
- 构建 / 运行：`host/CMakeLists.txt` 的 `wnkernel` 目标（`src/wnkernel.cpp`、`src/seccomp_filter.cpp`、`src/ucontext_bridge.cpp`，链接 `windroid_core`，包含 `host/src` 与 `../tests`，同样 `-fPIE -pie -Wl,-z,max-page-size=16384`）。NDK 构建：`bash android/build_apk.sh` 同时产出 `libwnprobe_exec.so`、`libwnkernel_exec.so`、`libwnpe_exec.so` 与 `libwnrealntdll_exec.so`；Linux arm64 原生：

```bash
cmake -S . -B build-linux-arm64 -DCMAKE_BUILD_TYPE=Release -DWINDROID_BUILD_TESTS=OFF
cmake --build build-linux-arm64 --target wnprobe wnkernel --parallel
./build-linux-arm64/host/wnprobe   # ALL PASS (14 checks)
./build-linux-arm64/host/wnkernel  # ALL PASS (20 checks)
```

---

## 1. 文件清单

| 文件 | 作用 |
| --- | --- |
| `host/CMakeLists.txt` | `wrealinspect` 与 `wrealimage` 在所有平台构建；仅在 Android arm64-v8a 或 Linux aarch64 时定义 `wnprobe`、`wnkernel`、`wnpe`、`wnrealntdll` 与 `wnrealinit` 五个原生目标，其它平台打印 `skipped` 并 `return()`。原生目标均使用 `-Wall -Wextra -Wpedantic -fPIE`、`-pie "-Wl,-z,max-page-size=16384"`（16 KiB 页对齐，Android 15+ 要求）并链接 `windroid_core`；`wnrealinit` 另外编译 `guest_memory.cpp`、`win_trampoline.S`、`seccomp_filter.cpp`、`ucontext_bridge.cpp`（`enable_language(ASM)`）。`tests/` 只给纯头文件 fixture。 |
| `host/src/probe_protocol.hpp` | 共享常量、子进程阶段/退出码枚举、`HandlerRecord` / `TraceRecord` / `ProbeReport` POD 布局。 |
| `host/src/seccomp_filter.hpp/.cpp` | 生成并安装 7 条 cBPF 的 seccomp 过滤器：仅对 `AUDIT_ARCH_AARCH64` 且 `nr == 18` 返回 `SECCOMP_RET_TRAP`，其余一切 `ALLOW`。 |
| `host/src/sigsys_dispatch.hpp/.cpp` | `sigaltstack` + `sigaction(SIGSYS, SA_SIGINFO \| SA_ONSTACK)` 安装；SIGSYS handler 本体（signal-safe）以及 SVC 定位与 `SvcTrap` 派发、`ucontext` 写回。 |
| `host/src/ucontext_bridge.hpp/.cpp` | 平台 `ucontext_t` ↔ `windroid::TrapFrame`：Android arm64-v8a 复用 core 的 `capture_trap_frame`/`restore_trap_frame`；AArch64 Linux(glibc) 直接读写 `uc_mcontext`（`struct sigcontext`）。 |
| `host/src/guest_svc.hpp` | `wnprobe` 的三条 raw SVC 包装（`raw_svc_probe_ssn` 等）以及 `wnkernel` 使用的 `WNKERNEL_DEFINE_SVC` 宏族（`svc #<SSN>` + x8=18，保存/恢复 `sp`，返回 `x0`、`svc_pc` 与 SVC 后标记 `0x5A`）。 |
| `host/src/probe_services.hpp/.cpp` | `NtProbeSvc` handler、trace sink、`build_probe_service()`（`register_handler` + `make_service_image` + `bind_image`）、`publish_probe_report()`。 |
| `host/src/wnprobe.cpp` | `main(int argc, char** argv)`：支持 `--app-domain`；行缓冲 stdout；建表/绑定/共享内存 → `fork` → 子进程实验（安装信号处理、`NO_NEW_PRIVS`、过滤器、对照调用、两次 guest 陷阱）→ 父进程等待/超时/父隔离对照/14 项检查/打印报告、退出码。App 域模式跳过父进程对 raw `svc` x8=18 的隔离探测，检查 14 改为确认父进程 raw `svc #0` getpid 正常且 pid 不变。 |
| `host/src/wnkernel.cpp` | `wnkernel` 探针：安装信号栈/SIGSYS 处理器与 seccomp 过滤器，构造 `NtKernel`、绑定 13 个合成 PE 导出桩，在当前进程执行 21 条 guest `svc` 并检查 20 项（见 §0）。 |
| `host/src/wnpe.cpp` | `wnpe` 探针：构造 `NtKernel` 与含 4 个导出桩（0x69/0x6B/0x6C/0x6D）的合成 `ntdll.dll`，`PeExecutable::parse/layout` 加载自制 `hello.exe`，映射 RX 内存、登记 `AddressSpace`、`resolve_imports` 修复 IAT、进入入口点 `0x140001000`，由 guest 内导入调用经 SIGSYS 驱动 `NtKernel` 完成文件写入与终止，检查 13 项（见 §0b）。 |
| `src/pe_loader.cpp`、`include/windroid/pe_loader.hpp` | PE32+ 加载器：`PeExecutable` 解析 DOS/COFF/可选头/节表/导入表，`layout`/`layout_section` 布局与节 RVA 映射关系，`resolve_imports` 按名字/序号解析并写 IAT，`has_relocations`。 |
| `tools/guest-hello/` | 自制 guest：`hello.S`（入口 + 四个 IAT 导入调用包装，每次调用前置 `w8=18`）、`ntdll.def`（4 个导出）、`build_hello_pe.sh`（GNU `as` + `ld.lld` + 嵌入脚本），生成 `tools/guest-hello/build/hello.exe` 与 `tests/hello_pe_fixture.hpp`。 |
| `host/README.md` | 本文件（设计、内核依据、构建证据、CI、未验证项）。 |
| `android/` | Android 探针 APK 工程（`dev.windroid.app` v0.7.0，versionCode 7；早期 v0.6.0 为 versionCode 6）：`build_apk.sh` 免 Gradle 构建六个原生目标；`ProbeRunner`/`MainActivity` 在应用进程内依次运行 `libwnprobe_exec.so --app-domain`、`libwnkernel_exec.so --app-domain`、`libwnpe_exec.so --app-domain` 及可选阶段的 `libwnrealntdll_exec.so`、`libwrealimage_exec.so`、`libwnrealinit_exec.so`；第六阶段读取 App 私有 `files/root/Windows/System32/cmd.exe` 并执行受控 `ver`/`dir C:\` 检查，缺少样本时 SKIP；16 KiB 对齐与 CI 工作流，见 [`android/README.md`](../android/README.md)。 |

---

## 2. 探针调用矩阵与 14 项检查

子进程（过滤器仅装在 fork 出的子进程线程上；**无 `TSYNC`**，父进程从不安装过滤器或 SIGSYS handler）：

| 步骤 | 指令 / 调用 | x8 | 预期 |
| --- | --- | --- | --- |
| 1 | `sigaltstack` + `sigaction(SIGSYS)` | — | 64 KiB 静态备用栈；`SA_SIGINFO \| SA_ONSTACK`，**无 `SA_RESTART`**，空 mask |
| 2 | `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` | — | 非特权进程安装 seccomp 的前提，同时阻止提权 |
| 3 | `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)` | — | 7 条 cBPF 仅装到当前线程 |
| 4 | raw `svc #0` → `getpid` | 172 | 允许；返回子进程 pid |
| 5 | libc `getpid()` | — | 允许；返回与 4 相同的 pid |
| 6 | **对照**：raw `svc #0x1A2B`，但 x8=172 | 172 | 内核忽略 imm16，按普通 `getpid` 处理：返回 pid，**不进入** SIGSYS handler（证明过滤器按 x8 系统调用号匹配，而不是按指令编码） |
| 7 | raw `svc #0` → `write(1, msg, len)` | 64 | 允许；返回写入字节数 |
| 8 | **探针**：raw `svc #0x1A2B`，x0..x7 = 哨兵参数 | 18 | seccomp `RET_TRAP` → SIGSYS → `NtProbeSvc` 返回 `0x57494E44` 到 x0；SVC 后标记 0x5A 被执行 |
| 9 | **未绑定**：raw `svc #0x1A2C`，同样 x8=18、x0..x7 哨兵 | 18 | 无绑定项：`SvcTrap` 把 `STATUS_NOT_IMPLEMENTED`（`0xC0000002`）写入 x0，发出 1 条 trace，pc 仍前进到 SVC+4，标记 0x5A 被执行 |

参数：`x0 = 0x0123456789ABCDEF`，`x_i = 0x1111111111111111 * i`（i=1..7）。**x0 低 32 位是 `0x89ABCDEF`，刻意远离 `-ERESTART*` 区间（-512/-513/-514/-516）**，避免 arm64 信号重启逻辑把 x0 当作 syscall 返回值处理（详见 §5.4）。

父进程在 `waitpid()` 之后做 **14 项 `[PASS]/[FAIL]` 检查**（全过打印 `ALL PASS (14 checks)` 并退出 0；有失败退出 1，诊断/框架错误退出 2）：

1. PE 绑定：`NtProbeSvc` 从合成 `ntdll.dll` 绑定到 SSN `0x1A2B`；`0x1A2C` 未绑定；`resolve(0x1A2B)` 命中 handler。
2. 子进程正常退出（status 0）。
3. 子进程 raw `svc #0` getpid 与 libc getpid 都返回 fork 出的 pid。
4. 对照调用（`svc #0x1A2B` + x8=172）返回 pid，未被捕获。
5. 子进程 raw `svc #0` write 返回写入长度。
6. 探针：x0 == `0x57494E44` 且 SVC 后标记 == `0x5A`。
7. 未绑定：x0 == `0xC0000002` 且标记 == `0x5A`。
8. SIGSYS handler 恰好进入 2 次（探针 + 未绑定），`SYS_SECCOMP`、`si_syscall == 18`、无定位失败/无记录溢出。
9. handler 运行在备用信号栈上（`altstack_hits == handler_invocations`）。
10. 探针记录：`si_code == 1 (SYS_SECCOMP)`、`si_syscall == 18`、`si_errno == 0`、SVC 立即数 == `0x1A2B`、指令字 == `0xD4000001 | (0x1A2B << 5)`、定位到的 `svc_pc` 等于包装器用 `ADR` 算出的地址、`raw_pc ∈ {svc_pc, svc_pc+4}`、`si_call_addr ∈ {svc_pc, svc_pc+4}`、在备用栈上、`bound=1, dispatched=1`、结果 `0x57494E44`、恢复后 `pc == svc_pc + 4`。
11. 未绑定记录：同上（立即数 `0x1A2C`、`bound=0, dispatched=0`、结果 `0xC0000002`、恢复后 `pc == svc_pc+4`）。
12. trace：恰好 1 条；`trace.pc == svc_pc`、`service == 0x1A2C`、`bound=0, implemented=0`、`result == 0xC0000002`、`module/name` 为空；x0..x7 与期望参数一致；已成功处理的探针调用不产生 trace。
13. `NtProbeSvc` 恰好执行 1 次，8 个参数全部匹配，返回 `0x57494E44`。
14. 父进程隔离：父进程 raw `svc #0` getpid 仍正常；父进程 raw `svc #0` + **x8=18** 零参数到达真实内核并返回负数 errno（`[-4095, -1]`，Ubuntu 24.04 内核 ≥ 6.8 上 `nr 18` 是 `sys_ni_syscall`，预期 `-ENOSYS = -38`；≤6.6 上是只读 `lookup_dcookie(0, NULL, 0)`，只返回错误）。若过滤器泄漏到父进程，该调用会被 SIGSYS 杀死或得到探针 magic，检查即失败。

子进程各阶段写入共享报告 `child_stage`（0..10，10=done），失败时返回 `kExit*` 退出码（10..19，见 `probe_protocol.hpp`）；父进程超时 20 秒会用 `SIGKILL` 结束子进程，防止 handler 缺陷导致死循环挂住 CI。

**`--app-domain` 模式（Android App 进程内）**：普通 App 由 zygote fork，已继承系统 seccomp 策略；探针在 HONOR BKQ-AN00 / Android 17 上实测发现，**未安装 SIGSYS 处理器的父进程执行 raw `svc #0` + x8=18（`__NR_lookup_dcookie`）时直接被 `SECCOMP_RET_TRAP` 终止**（Java 观察到 `exit=159`，即 SIGSYS=31 的退出状态），此前 `probe-report.txt` 只有 `result=FAIL checks=0 ... exit=159`。因此 `ProbeRunner` 传入 `--app-domain`：子进程仍完整运行过滤器和两次 guest `svc` 陷阱；父进程跳过自身 x8=18 探测，检查 14 变为 `app-domain parent: raw svc #0 getpid() works and pid is unchanged (raw x8=18 isolation probe skipped)`，其余 13 项不变，总数仍为 14。`setvbuf(stdout, nullptr, _IOLBF, ...)` 让输出行缓冲，避免父进程异常终止时丢失整段报告。

---

## 3. 构建与已验证证据

环境：Windows x64；NDK `C:\Users\Administrator\AppData\Local\Android\Sdk\ndk\27.2.12479018`（Clang 18.0.3）；CMake 3.22.1 与 Ninja 在 `...\Android\Sdk\cmake\3.22.1\bin`；MSVC 为 VS 2022 BuildTools（19.44.35228.0）。

### 3.1 Android arm64-v8a（NDK 交叉编译，本机已验证通过）

```powershell
$sdk   = 'C:\Users\Administrator\AppData\Local\Android\Sdk'
$cmake = "$sdk\cmake\3.22.1\bin\cmake.exe"
$ninja = "$sdk\cmake\3.22.1\bin\ninja.exe"
$ndk   = "$sdk\ndk\27.2.12479018"

& $cmake -S . -B build-host-ndk -G Ninja `
  -DCMAKE_MAKE_PROGRAM="$ninja" `
  -DCMAKE_TOOLCHAIN_FILE="$ndk\build\cmake\android.toolchain.cmake" `
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-29 `
  -DCMAKE_BUILD_TYPE=Release -DWINDROID_BUILD_TESTS=OFF

& $cmake --build build-host-ndk --target wnprobe wnkernel wnpe -j 4
```

本机结果（`--clean-first` 全量重编译）：

- configure exit 0；build exit 0，共 18 步：`windroid_core` 的 11 个源文件（含 `src/trap_frame_android.cpp`）→ `libwindroid_core.a` → host 5 个源文件 → `Linking CXX executable host\wnprobe`。
- 产物：`build-host-ndk/host/wnprobe`（加 16 KiB 对齐链接选项后为 1,767,520 字节；`/build-*/` 已被 `.gitignore` 忽略）。
- `llvm-readelf -h`：`Class: ELF64`、`Type: DYN (Shared object file)`、`Machine: AArch64`；`llvm-readelf -d`：`FLAGS_1: NOW PIE`、`BIND_NOW`，`NEEDED: libm.so, libdl.so, libc.so`；`INTERP: /system/bin/linker64`（NDK 目标为 Android API 29，故产物是 **Android 可执行文件**，不是 glibc Linux 可执行文件——它不能在 Ubuntu 上直接原生运行，见 §3.2/§7）。
- 独立复核（更严格的警告选项）：用 NDK `clang++.exe --target=aarch64-linux-android29 --sysroot=<ndk sysroot> -std=c++20 -O2 -g -DANDROID -fPIE -fstack-protector-strong -Wall -Wextra -Wpedantic -Werror` 逐个编译 `src/{arm64,pe_image,syscall_table,svc_trap,trap_frame,trap_frame_android}.cpp` 与 `host/src/*.cpp`，再 `-pie` 链接到 `build-host-ndk/isolated/wnprobe`（1,435,080 字节）：**0 warning、0 error、link exit 0**（隔离目录仅用于更严格编译检查）。

反汇编核对（`llvm-objdump -d build-host-ndk/host/wnprobe`，产物中 7 条 `svc`）：

```asm
; 对照：x8=getpid(172)，立即数却是 0x1a2b
16c14: mov  w8, #0xac          // 172
16c18: adr  x10, 0x16c18
16c1c: add  x10, x10, #0x8
16c20: svc  #0x1a2b
16c24: mov  x9, #0x5a          // SVC 之后才会执行的标记
; 探针：x8=18（运行时值），x0..x7 为哨兵，立即数 0x1a2b
16cdc: adr  x10, 0x16cdc
16ce0: add  x10, x10, #0x8
16ce4: svc  #0x1a2b
16ce8: mov  x9, #0x5a
; 未绑定：x8=18，立即数 0x1a2c
16d2c: adr  x10, 0x16d2c
16d30: add  x10, x10, #0x8
16d34: svc  #0x1a2c
16d38: mov  x9, #0x5a
```

可见 `ADR` 始终算出 `svc_pc = ADR地址 + 8`（即 `svc` 指令字地址），SVC 后紧邻 `mov x9, #0x5a`（`after_marker` 在编译器的分配下落在 x9/x10/x26 等输出寄存器）。

### 3.2 Linux aarch64（原生构建；CI 已验证运行）

`host/CMakeLists.txt` 同时接受 **Linux aarch64/arm64**（glibc）原生构建；`ucontext_bridge.cpp` 的 glibc 分支直接读写 `ucontext_t::uc_mcontext`（`struct sigcontext` 的 `regs[31]`、`sp`、`pc`、`pstate`）。在 arm64 Linux 机器/runner 上（CI 原生构建六个目标：运行 `wnprobe`、`wnkernel`、`wnpe`，校验 `wnrealntdll` 无样本时 SKIP；`wrealimage` 与 `wnrealinit` 在 arm job 只构建，后者需要用户自备 Windows 样本才能运行）：

```bash
cmake -S . -B build-linux-arm64 -DCMAKE_BUILD_TYPE=Release -DWINDROID_BUILD_TESTS=OFF
cmake --build build-linux-arm64 --target wnprobe wnkernel wnpe wnrealntdll wrealimage wnrealinit --parallel
./build-linux-arm64/host/wnprobe        # 预期退出码 0，最后一行：ALL PASS (14 checks)
./build-linux-arm64/host/wnkernel       # 预期退出码 0，最后一行：ALL PASS (20 checks)
./build-linux-arm64/host/wnpe           # 预期退出码 0，最后一行：ALL PASS (13 checks)
```

- 这条路径在 Windows x64 开发机上不能直接编译/运行（NDK 产物是 Android/bionic ELF，需要 `/system/bin/linker64`），但 **CI 的 `ubuntu-24.04-arm` job 已原生构建并运行 `host/wnprobe`（14/14）与 `host/wnkernel`（20/20）通过，退出码 0**。glibc 分支已由 CI 实测验证；本次 `wnkernel` 真机验证是在 Windows 本机用 NDK 交叉编译后安装 APK 完成的。
- 运行时若需要更详细的证据，直接看 stdout 的 `[INFO] record[i]` 行：它会打印 `raw_pc`（相对 `svc_pc` 的关系）、`si_call_addr`（相对 `svc_pc` 的关系）、`si_syscall`、`si_code`、`si_errno`、`via`（定位方式）等真实值。

### 3.3 Windows MSVC 根构建（host 干净跳过，本机已验证）

```powershell
$cmake = 'C:\Users\Administrator\AppData\Local\Android\Sdk\cmake\3.22.1\bin\cmake.exe'
& $cmake -S . -B build-host-msvc -G "Visual Studio 17 2022" -A x64 `
  -DCMAKE_BUILD_TYPE=Release -DWINDROID_BUILD_TESTS=OFF
& $cmake --build build-host-msvc --config Release -j 4
```

本机结果：

- configure exit 0，输出包含：`-- WinDroid wnprobe: skipped (requires AArch64 Linux or Android arm64-v8a; current target is 'Windows AMD64')`。
- build exit 0：`windroid_core.vcxproj -> build-host-msvc\Release\windroid_core.lib`；`build-host-msvc` 中没有生成任何 host 目标（`CMakeCache.txt` 不含 `wnprobe`），host 目录下只有 CMake 自动生成的脚手架。
- 说明：`build-host-msvc` 是本任务新建的独立构建目录，未触碰其它成员正在使用的 `build/`。

### 3.4 Android 真机运行：shell 域与 App 域（已验证）

测试设备：**HONOR BKQ-AN00**（型号 `BKQ_AN00`），Android 17 / API 37，arm64-v8a，内核 `6.12.81-android16-6-g890797cbdad4-abogki586174351-4k`，SELinux shell 域 `u:r:shell:s0`；通过无线 ADB 连接 `192.168.4.4:37735`。

**（a）shell 域直接运行**：`wnprobe` 构建产物为独立 Android arm64 ELF（`/system/bin/linker64`、bionic、`PIE`、`BIND_NOW`）。`adb push build-host-ndk/host/wnprobe /data/local/tmp/wnprobe && adb shell chmod 755 /data/local/tmp/wnprobe && adb shell /data/local/tmp/wnprobe` 实测退出码 0、`ALL PASS (14 checks)`，其中包含父进程 raw `svc #0` + x8=18 的隔离探测（shell 域未被 zygote 策略 trap）。

**（b）普通 App 进程域（探针 APK `dev.windroid.app`）**：APK 打包可执行文件为 `lib/arm64-v8a/libwnprobe_exec.so`（16 KiB 对齐），App 进程（应用 UID，非 root）启动后由 `ProbeRunner` 执行 `exec --app-domain`，界面显示结果并把报告写入 App 私有目录 `files/probe-report.txt`。2027-01-01 10:10:43 实测：**`result=PASS checks=14 failures=0 exit=0 elapsedMs=104`、`ALL PASS (14 checks)`**，原始报告见 [`docs/evidence/app-domain-probe-honor-bkq-an00.txt`](../docs/evidence/app-domain-probe-honor-bkq-an00.txt)，界面截图见 [`docs/evidence/app-domain-probe-honor-bkq-an00.png`](../docs/evidence/app-domain-probe-honor-bkq-an00.png)。关键观察：`si_syscall=18`、`si_code=1 (SYS_SECCOMP)`、`si_errno=0`、`raw_pc = si_call_addr = svc_pc+4`、`via=si_call_addr-4`、handler 进入 2 次且均运行在备用信号栈（`altstack_hits=2`）、探针 `x0=0x57494E44`、未绑定 `x0=0xC0000002`、恢复 `pc=svc_pc+4`、trace 仅 1 条（未绑定调用）。

**（c）v0.2.0 普通 App 进程域（`wnprobe` + `wnkernel` 串联）**：2027-01-01 10:34:34 全新安装后的实测：**`result=PASS checks=34 failures=0 exit=0 elapsedMs=222`**；stage 1 `wnprobe` 为 `ALL PASS (14 checks)`，stage 2 `wnkernel` 为 `ALL PASS (20 checks)`。`wnkernel` 日志显示 `[INFO] host page size=4096, trapping Linux syscall nr=18 via seccomp SIGSYS`、`[INFO] installed in-process seccomp filter: TRAP only Linux syscall nr=18`，最终 `[PASS] all 21 guest svc instructions trapped, dispatched and resumed after svc+4` 与 `[PASS] SIGSYS handler ran on the 64 KiB alternate signal stack for all invocations`。合并报告见 [`docs/evidence/app-domain-winkernel-honor-bkq-an00.txt`](../docs/evidence/app-domain-winkernel-honor-bkq-an00.txt)（66 行），截图见 [`docs/evidence/app-domain-winkernel-honor-bkq-an00.png`](../docs/evidence/app-domain-winkernel-honor-bkq-an00.png)；APK 6,525,562 字节、SHA-256 `e9b90f1c40e9f94f32dae16083094e6e540bf7ba4f4417c18e9cfdea0360340e`，两个 `.so` 的 PT_LOAD `Align` 均为 `0x4000`（`llvm-readelf -l`）。

**（d）v0.3.0 普通 App 进程域（`wnprobe` + `wnkernel` + `wnpe` 串联，PE 执行）**：2027-01-01 10:58 在 HONOR BKQ-AN00（Android 17 / API 37，4 KiB 页）上全新重建并安装：**`result=PASS checks=47 failures=0 exit=0 elapsedMs=317`**，stage 1 `wnprobe` 14/14、stage 2 `wnkernel` 20/20、stage 3 `wnpe` 13/13。`wnpe` 关键日志：`[INFO] host page size=4096, Linux trap nr=18 (seccomp SIGSYS)`；绑定 `NtCreateFile/NtWriteFile/NtClose/NtTerminateProcess` by name from synthetic `ntdll.dll` exports；`entering hello.exe at 0x140001000 (image base 0x140000000), ntdll base 0x180000000`；`guest terminated via NtTerminateProcess (returned=0x0, invocations=4, events=4)`；事件依次 `ssn=0x69 result=0`、`ssn=0x6d result=0`、`ssn=0x6b result=0`、`ssn=0x6c result=0`；`kernel termination=1 exit_status=0x00000000`；`ALL PASS (13 checks)`，其中最后一项确认 `C:\windroid-hello.txt` 含 guest 写入的 33 字节消息。合并报告见 [`docs/evidence/app-domain-windroid-pe-honor-bkq-an00.txt`](../docs/evidence/app-domain-windroid-pe-honor-bkq-an00.txt)（91 行），截图见 [`docs/evidence/app-domain-windroid-pe-honor-bkq-an00.png`](../docs/evidence/app-domain-windroid-pe-honor-bkq-an00.png)；APK 11,547,333 字节、SHA-256 `290c51c13d2b316cc23c2009f27d7a599e51c06804935416d4ddd2de11335c5c`，三个 `.so` 的 PT_LOAD `Align` 均为 `0x4000`，NDK 构建 0 warning。调试记录：首轮真机运行 stage 3 失败于 `NtCreateFile → 0xC0000033`（`STATUS_OBJECT_NAME_INVALID`），原因是 `hello.S` 的 `//` 注释以反斜杠结尾触发 C 预处理器行拼接，吞掉了路径字符串的 `C:\windroid` 部分；修正注释并重建 `hello.exe`/fixture 后通过。

**（e）v0.4.0 普通 App 进程域（`wnprobe` + `wnkernel` + `wnpe` + 可选 `wnrealntdll`，真实 `ntdll.dll` 内存门控改写与 `hello_real.exe` 执行）**：2027-01-01 11:28 在 HONOR BKQ-AN00（Android 17 / API 37，arm64-v8a）上实测：**`result=PASS checks=65 failures=0 exit=0 elapsedMs=1122`**，stage 1 `wnprobe` 14/14、stage 2 `wnkernel` 20/20、stage 3 `wnpe` 13/13、stage 4 `wnrealntdll` 18/18。第四阶段的真实 `ntdll.dll` 由用户本机提供（Windows 11 ARM64 build 26300.9457，`ntdll.dll` 4,359,168 字节，SHA-256 `60ef561645b50dce71ad0919dbbef3ad334a0489432cde718e75b73b558c7997`，放于 App 私有目录 `files/ntdll.dll`，不入库、不入 APK）；APK 16,794,391 字节（SHA-256 `78716d6f024d351c119d1a5aedf84350d27f8180d48799f8958516df20cc4d84`，`versionCode 4` / `0.4.0`，四个 `lib*_exec.so` 的 ELF PT_LOAD `Align` 均为 `0x4000`；NDK 构建 0 warning）。关键日志：`ntdll.zip=4359168`、`ntdll layout: SizeOfImage=0x437000, SizeOfHeaders=0x600, sections=18`；导出扫描 `exports=2509, service_slots=979, unique_ssn=489, svc_range=0x0..0x1e8`；按名字绑定 `NtCreateFile(0x55)`、`NtWriteFile(0x8)`、`NtClose(0xf)`、`NtTerminateProcess(0x2c)` 等 26 个服务；`gate rewrite: requested=979 patched=979 skipped=0`（`Nt*`/`Zw*` 别名共享槽位，489 个唯一 SSN）；映射真实 `ntdll` 于 `0x180000000`（`AddressSpace` RX `MEM_IMAGE`），进入 `hello_real.exe` 于 `0x140001000`（`x8=0xffff` 预置证明门控来自真实桩）；事件 `ssn=0x55/0x8/0xf/0x2c` 全部 `STATUS_SUCCESS`，4 次陷阱在 64 KiB 备用信号栈上恢复；`C:\windroid-hello.txt` 含 33 字节消息。原始报告见 [`docs/evidence/app-domain-real-ntdll-honor-bkq-an00.txt`](../docs/evidence/app-domain-real-ntdll-honor-bkq-an00.txt)；本轮未保存界面截图（设备锁屏导致 `screencap` 仅得到黑屏/锁屏画面，已移除无关 PNG，以文本报告为准）。首轮真机 stage 4 曾失败于 `requested=979 patched=489 skipped=490`：`Nt*`/`Zw*` 别名共享槽位被第二遍当作非 `svc` 槽跳过；`gate_stub.cpp` 改为同轮内按“同 RVA + 同 SSN + 槽位已是该 SSN 的 16 字节门控桩”计为已改写，冲突仍拒绝，单测增至 127 项后真机 18/18、四阶段 65/65。

**应用域与 shell 域的关键差异**：App 进程由 zygote fork，继承系统已有的 seccomp 过滤器；在 HONOR Android 17 上，没有自装 SIGSYS 处理器的父进程执行 raw `svc #0` + x8=18 时被内核以 `SECCOMP_RET_TRAP` 终止（SIGSYS，Java `Process.waitFor` 得到 `exit=159`），所以 `--app-domain` 跳过父进程的 x8=18 隔离探测（见 §2）。这证明 app 域上「我们自己的过滤器 + 继承的过滤器」嵌套生效：探针 BPF 对 x8=18 的 TRAP 在子进程安装 SIGSYS 处理器后正常可接管；其余系统调用（x8=172/64 等）仍被继承策略放行。其它 Android 版本/OEM 的继承策略可能不同，见 §6。

**16 KiB 页对齐（Android 15+ 要求）**：最初链接未指定 `max-page-size`，`llvm-readelf -l` 显示 PT_LOAD `Align 0x1000`；在 HONOR 上安装/启动时系统弹出兼容性警告「此应用不符合 16 KB 对齐要求。ELF 文件对齐检查失败：lib/arm64-v8a/libwnprobe_exec.so LOAD 区段未对齐」。修复：`host/CMakeLists.txt` 对 `wnprobe` 与 `wnkernel` 两个目标都加入 `-Wl,-z,max-page-size=16384`（PT_LOAD `Align 0x4000`）；`android/build_apk.sh` 将两个原生库以 `ZIP_STORED` 打包并用 `zipalign -P 16` 对齐后自检。v0.2.0 重新构建后全新安装，两个库均为 `0x4000`，兼容性警告未再出现，界面正常显示 **ALL PASS 34 项**。

APK 构建、安装、产物与 CI 说明见 [`android/README.md`](../android/README.md)。

---

## 4. 关键设计

### 4.1 seccomp 过滤器：只按“探针调用号”拦截

`build_probe_filter(18)` 生成 **7 条 cBPF**（`seccomp_filter.cpp`）：

```
0: A = seccomp_data.arch                       (offset 4)
1: if A == AUDIT_ARCH_AARCH64 goto 3 else goto 2
2: return SECCOMP_RET_ALLOW                    (非 AArch64 永不 TRAP)
3: A = seccomp_data.nr                         (offset 0)
4: if A == 18 goto 6 else goto 5
5: return SECCOMP_RET_ALLOW                    (其余所有系统调用放行)
6: return SECCOMP_RET_TRAP                     (data=0 → si_errno=0)
```

- 只 trap Linux 系统调用号 `18`（`__NR_lookup_dcookie`；无 libc 包装，探针期间 libc 不会调用它；≥6.8 内核为 `sys_ni_syscall`）。
- 过滤器只看 `arch` 与 `nr`，**不匹配 SVC 立即数**；`svc #0x1A2B` + x8=172 的对照调用证明拦截来自 x8 而非指令编码。
- 安装顺序：先 `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`，再 `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)`；**不带 `SECCOMP_FILTER_FLAG_TSYNC`**，仅作用于调用线程（子进程），父进程与其它线程完全不受影响；父进程末尾的 raw `svc #0` + x8=18 对照检查过滤器没有泄漏。
- `install_probe_filter()` 在过滤器生效前用 `std::vector` 构造程序，`prctl` 由内核拷贝后才析构；`prctl` 之后子进程路径不再分配内存（`run_child` 只用内联包装、libc `getpid`、`_exit`）。

### 4.2 SIGSYS 安装与 async-signal-safe 约束

- 备用信号栈：`alignas(16) std::byte g_altstack[64 * 1024]`（静态 BSS，不依赖 `SIGSTKSZ` 宏的 libc 差异），`sigaltstack()` 注册；`sigaction(SIGSYS, ...)` 使用 `SA_SIGINFO | SA_ONSTACK`，**不加 `SA_RESTART`**，空信号掩码。
- handler 入口只做 **async-signal-safe** 操作：
  - 对静态/共享 POD 的普通读写：`g_sigsys_state`、`ProbeReport`（`mmap(MAP_SHARED | MAP_ANONYMOUS)` 预分配，placement-new 在 fork 前完成；无指针、无 `std::string`、无堆对象）；固定大小数组（`records[4]`、`trace[8]`、`char module[24]/name[32]`）。
  - 纯函数 `windroid::arm64::is_svc()` / `svc_immediate()`、`SvcTrap::dispatch()`（固定数组查表 + 至多一次绑定 handler/trace sink 调用）、`capture_ucontext()` / `restore_ucontext()`（寄存器逐项拷贝）。
  - 绑定 handler `handle_nt_probe_svc()` 只校验参数并写 POD 计数器；trace sink `record_trace()` 只做定长拷贝。
  - **没有** `malloc/new/free`、`std::vector/std::string`、`printf/stdio`、`mutex/锁`、`errno` 访问、线程局部初始化、动态链接惰性解析（APK/Android 默认 `BIND_NOW`；构建产物亦 `BIND_NOW`）或任何系统调用（handler 内不调用 `write`，所有输出由父进程在 `waitpid` 之后打印）。
  - 局部变量取地址仅用于判定“当前是否在备用栈上”（`altstack_hits`），不越界访问。
- Android 构建下直接复用 `windroid_core` 的 `capture_trap_frame`/`restore_trap_frame`（`src/trap_frame_android.cpp` 仅在 `ANDROID && arm64-v8a` 编入 core）；Linux glibc 分支在 `ucontext_bridge.cpp` 中直接读写 `uc_mcontext` 的 `regs/sp/pc/pstate`，不动 FPSIMD/SVE、`fault_address`、信号掩码与保留区。
- `si_call_addr` / `si_syscall` 在 glibc/bionic 头文件里是宏（`_sifields._sigsys._call_addr` 等）；`sigsys_dispatch.cpp` 在包含任何头之前定义 `_GNU_SOURCE`，报告结构体字段改名为 `sig_call_addr` / `sig_syscall` 以避免宏展开冲突。

### 4.3 关键问题：`ucontext.pc` 指向哪条指令？`si_call_addr` 是什么？

这是本任务最容易想当然的地方，下面按 Linux v6.12 源码逐条给出依据（链接见 §8）：

1. **arm64 进入 SVC 时硬件把 ELR_EL1 设为 SVC 的下一条指令（SVC+4）**，所以 `pt_regs.pc == SVC+4`。`arch/arm64/kernel/syscall.c` 的 `do_el0_svc()` 调用 `el0_svc_common(regs, regs->regs[8], __NR_syscalls, sys_call_table)`：系统调用号取自 `x8`，**SVC 的 imm16 被完全忽略**；`el0_svc_common()` 保存 `regs->orig_x0 = regs->regs[0]`、`regs->syscallno = scno`。
2. **seccomp `RET_TRAP`**（`kernel/seccomp.c`）：
   ```c
   case SECCOMP_RET_TRAP:
       /* Show the handler the original registers. */
       syscall_rollback(current, current_pt_regs());
       /* Let the filter pass back 16 bits of data. */
       force_sig_seccomp(this_syscall, data, false);
       goto skip;
   ```
   `syscall_rollback()` 在 arm64（`arch/arm64/include/asm/syscall.h`）**只恢复 x0**：`regs->regs[0] = regs->orig_x0;`，**不回退 PC**。
3. **`force_sig_seccomp()`**（`kernel/signal.c`）：
   ```c
   info.si_signo = SIGSYS;
   info.si_code  = SYS_SECCOMP;
   info.si_call_addr = (void __user *)KSTK_EIP(current);
   info.si_errno = reason;          // 我们的 RET_TRAP data = 0 → si_errno = 0
   info.si_arch = syscall_get_arch(current);
   info.si_syscall = syscall;       // 这里是 x8 的原系统调用号 18
   ```
   而 `arch/arm64/include/asm/processor.h` 定义 `KSTK_EIP(tsk) = ((unsigned long)task_pt_regs(tsk)->pc)`。**因此 Linux 源码里 `si_call_addr` 是“信号生成时的 `regs->pc`”，在正常 arm64 路径上等于 `SVC+4`（SVC 的下一条指令），而不是 SVC 指令自身的地址**。`man 2 seccomp` 把它描述为“the address of the system call instruction”，与 arm64 源码的实际取值存在歧义；不同架构/内核也可能不同。**探针不盲信 `si_call_addr`**：
   - 先用 `si_call_addr - 4` 读指令，但只在 `si_call_addr == raw_pc || si_call_addr == raw_pc + 4` 时才尝试（保证读的是内核刚刚执行过的 SVC 邻域，不会读野地址）；
   - 否则回退到 `raw_pc - 4`，再回退到 `raw_pc`；每个候选都必须通过 `arm64::is_svc()` 解码校验。
4. **信号帧里的 `uc_mcontext.pc`**（`arch/arm64/kernel/signal.c`）：`setup_sigframe()` 先把 `regs->regs[0..30]/sp/pc/pstate` 写入信号帧的 `uc_mcontext`，之后才由 `setup_return()` 把 `regs->pc` 改成 handler 入口、`regs->sp` 改成备用栈。所以 handler 看到的 **`ucontext.pc` 是“被中断时的 pc”**，正常路径为 `SVC+4`，且 `x0..x7` 保持用户态原值（`syscall_rollback` 已恢复 orig x0）。
5. **重启 quirk（x0 被当作 syscall 返回值）**：`arch/arm64/kernel/signal.c` 的 `do_signal()` 在 `in_syscall(regs)` 时执行：
   ```c
   continue_addr = regs->pc;                    // 正常 = SVC+4
   restart_addr  = continue_addr - 4;           // = SVC
   retval = regs->regs[0];                      // 32 位截断后比较
   switch (retval) {
   case -ERESTARTNOHAND: case -ERESTARTSYS:
   case -ERESTARTNOINTR: case -ERESTART_RESTARTBLOCK:
       regs->regs[0] = regs->orig_x0;
       regs->pc = restart_addr;                 // 先假定要重启
       break;
   }
   ```
   接着在 `get_signal(&ksig)` 成功后，对 `-ERESTARTNOHAND`、`-ERESTART_RESTARTBLOCK`、以及无 `SA_RESTART` 的 `-ERESTARTSYS` 会回退：`regs->regs[0] = -EINTR; regs->pc = continue_addr;`；但 **`-ERESTARTNOINTR`（-513）不在回退条件里**，于是：
   - `x0` 的 32 位值等于 `-ERESTARTNOINTR` 时：**handler 看到的 `ucontext.pc == SVC`（被回退到 `restart_addr`），x0 仍是原始 x0**；`si_call_addr` 在步骤 3 已经取值为 `SVC+4`（早于 `do_signal` 的重启处理），因此可能出现 `si_call_addr = raw_pc + 4` 而 `raw_pc = svc_pc`。
   - x0 的 32 位值等于 `-ERESTARTSYS/-ERESTARTNOHAND/-ERESTART_RESTARTBLOCK` 时：**x0 被内核改写为 `-EINTR`（-4）**，且 `pc = SVC+4`。
   - gVisor 的 systrap 平台专门记录了这一 arm64 内核行为（`pkg/sentry/platform/systrap/subprocess_arm64.go` 注释与 `if sysno := int32(regs.Regs[8]); sysno >= 0 && int32(regs.Regs[0]) == -int32(ERESTARTNOINTR) { regs.Pc += arch.SyscallWidth }`），相关 issue 见 #15511/#15514。
6. **探针的应对**：
   - 探针参数 `x0 = 0x0123456789ABCDEF`（低 32 位 `0x89ABCDEF`）不等于任何 `-ERESTART*` 码，所以正常内核上 `do_signal()` 不会回退 PC、也不会改写 x0：预期 `raw_pc = SVC+4`、`si_call_addr = SVC+4`、handler 看到 x0 哨兵，SvcTrap 收到 8 个原始参数并返回 `0x57494E44`。
   - 即使某个内核/沙箱（如 gVisor 等）出现 `raw_pc = SVC` 或 `si_call_addr = SVC+4` 的 quirk，定位算法也会命中：`raw_pc = SVC, si_call_addr = SVC+4` 时 `call_addr == raw_pc + 4` 成立 → 尝试 `call_addr - 4 = SVC` 并通过 `is_svc` → 仍能定位并派发。
   - **恢复规则**：定位到 `svc_pc` 后，handler 把 `frame.pc = svc_pc`，调用 `SvcTrap::dispatch(frame, instruction)`（其契约要求 `frame.pc` 指向 SVC；成功/未绑定路径都会写 `x0 = result` 并 `pc += 4`），再把 `frame.x[0]`、`frame.pc = svc_pc + 4` 写回 ucontext。因此无论处理前 `raw_pc` 是 `svc_pc+4` 还是 `svc_pc`，**返回用户态时都从 `SVC+4` 继续**，SVC 不会重放。
   - **兜底**：若 `si_code != SYS_SECCOMP`、`si_syscall != 18`、`trap == nullptr`，或三个候选位置都不是 `svc` 指令：不调用 `dispatch`，写 `x0 = 0xBAD0D15A`（`kResultNotDispatched`）、`pc = raw_pc + 4`，累加 `bad_siginfo` 或 `locate_failures`，保证不会崩溃、不会在原指令上无限重陷；对应检查会失败并打印原始记录，便于定位。若 `raw_pc` 恰为 SVC 且后续候选也都不是 SVC（理论上不应发生），同样进入该兜底。

真实运行输出中的关键证据行长这样（字段全部来自内核给出/处理器观察，不做推断替换）：

```
[INFO] record[0]: raw_pc=0x... (svc_pc+4) si_call_addr=0x... (svc_pc+4) si_syscall=18 si_code=1 si_errno=0 | svc_pc=0x... insn=0xd4000d57 ssn=0x1a2b via=si_call_addr-4 | restored_pc=svc_pc+4=1 result=0x57494e44 dispatched=1 bound=1 altstack=1
```

（`insn` 的值：`0xD4000001 | (0x1A2B << 5) = 0xD4034561`；`0x1A2C` 对应 `0xD4034581`，均由 `llvm-objdump` 在产物中确认为 `svc #0x1a2b` / `svc #0x1a2c`。`via` 预期为 `si_call_addr-4`；若真机出现 `pc-4` 或 `pc`，记录与检查同样接受并在 `[INFO]` 中体现。）

### 4.4 raw SVC 内联汇编与编译器约束（`guest_svc.hpp`）

为什么不用 `syscall()`/libc：guest ABI 把 Windows 服务号放在 SVC 的 imm16，而 Linux arm64 从 x8 取号——`svc #0x1A2B` 同时携带“x8 = Linux 调用号”和“imm16 = guest SSN”，任何 libc 包装都无法表达；还必须精确控制/观察 SVC 之后是否真的执行了下一条指令。

每个包装（`raw_svc_probe_ssn` / `raw_svc_unbound_ssn` / `raw_svc_zero`）的汇编模板：

```asm
adr  <svc_pc>, .          ; svc_pc = 本 ADR 的地址
add  <svc_pc>, <svc_pc>, #8  ; +8 = SVC 指令字地址（ADR 在 SVC 之前 2 条指令）
svc  #<imm16>             ; 进入内核；x8 选择 Linux 调用号
movz <after>, #0x5a       ; 只有从 SVC+4 恢复才会执行
```

约束设计（全部用显式寄存器变量 / 输出操作数，避免硬编码临时寄存器）：

- 输入：`x0` 为读写输出 `"+r"(x0)`（同时作为第 0 个参数和返回值），`x1..x7`、`x8` 为只读输入 `"r"(xN)`；`x8` 是**运行时** Linux 调用号（`linux_nr`），不是立即数。
- 输出：`after` 与 `svc_pc` 都是 **early-clobber** `"=&r"`：它们在 asm 内被写，编译器不能把它们分配到任何输入寄存器或 `x0`，也不会与彼此重叠；`"+r"(x0)` 与固定寄存器 `x1..x8` 不冲突。
- `"memory"` clobber：告知编译器系统调用可能读写内存；不设 `"cc"`，因为 `adr/add(无 S)/movz/svc` 都不改 NZCV 条件标志（`add` 没有 `S` 后缀）。
- 立即数用两层字符串化宏生成 `svc #0x1A2B` 等；`svc_pc` 在 `SVC` 之前由 `ADR+8` 计算，即使执行被重启也得到同一地址。标记 `0x5A` 由编译器自行分配目标寄存器，不依赖硬编码 `x9`（反汇编可见编译结果为 `mov x9, #0x5a` / `mov x10, #0x5a` / `mov x26, #0x5a`，均在 SVC 之后、结果返回之前）。
- 包装返回 `GuestSvcResult{x0, after_marker, svc_pc}`；探针在子进程内核对 `x0` 与 `after`，父进程在 waitpid 后再次核对 `guest_probe_x0/after/svc_pc` 与 handler 记录的 `svc_pc` 一致（证明 SVC 地址确实就是 `ADR+8` 算出的 guest 指令地址）。

### 4.5 PE 服务绑定（真实 `bind_image` 路径，不引入 framework/引擎）

`build_probe_service()`（`probe_services.cpp`）：

1. `table.register_handler("NtProbeSvc", &handle_nt_probe_svc)`；
2. 用 `tests/pe_fixture.hpp`（纯头文件，`windroid::test_fixture::make_service_image({{"NtProbeSvc", 0x1A2B}}, "ntdll.dll")`）构造带导出表/服务桩 `svc #ssn; ret` 的合成 PE 映像；
3. `table.bind_image(*image, "ntdll.dll")` —— 与真实 PE 映像绑定完全相同的导出表解析路径（`SyscallTable` + `PeImage`）；
4. 校验 `BindReport`（`bound == 1, already_bound == 0, ignored == 0, issues.empty()`）、`handler_count == 1`、`bound_count == 1`、`resolve(0x1A2B)` 命中 `NtProbeSvc`/`ntdll.dll`/本 handler、`resolve(0x1A2C) == nullptr`。

host 目标不编译 `tests/*.cpp`，不链接测试 framework；`tests/` 仅用于 include 这个头文件。`SvcTrap` 是 core 的 `include/windroid/svc_trap.hpp` 真实实现；trace 回调 `record_trace` 与 handler 均只写预分配共享报告。

### 4.6 共享报告、父子隔离与超时

- `mmap(nullptr, sizeof(ProbeReport), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0)` → placement-new `ProbeReport{}`（fork 前，纯 POD、无指针）；`publish_probe_report()` 发布给 handler 与 trace sink；`SvcTrap trap(table, &record_trace, report)` 在 fork 前构造，`table` 此后只读。
- 子进程 `run_child()` 只返回退出码，由父进程 `_exit(code)`（不跑 atexit/析构/stdio flush）；父进程在 `waitpid` 成功后才读取共享报告——子进程退出与父进程读取之间由 `waitpid` 建立先后关系；报告中的 `child_stage` 即使子进程被意外杀死也能说明执行到哪一步。
- 父进程用 `SIGALRM`（20s）+ `waitpid` 循环：超时后 `kill(child, SIGKILL)` 并标记 `timed_out`，检查 2 失败，不会挂住 CI。
- 父进程自身在等待前后都不装过滤器/SIGSYS handler；父隔离检查确认 raw `svc #0` getpid 正常、raw `svc #0` + x8=18 得到内核负 errno（而非探针 magic）。

---

## 5. 本机验证记录（摘要）

| 项目 | 结果 | 证据 |
| --- | --- | --- |
| NDK 27.2 arm64-v8a CMake configure | 通过，exit 0 | `build-host-ndk/` |
| NDK arm64-v8a `--target wnprobe wnkernel` | 通过，exit 0；APK 构建产物 `libwnprobe_exec.so`（1,767,520 B）与 `libwnkernel_exec.so`（4,730,952 B） | `android/build/package/lib/arm64-v8a/` |
| ELF 检查 | ELF64 AArch64 **DYN / PIE**（`FLAGS_1: NOW PIE`），`INTERP=/system/bin/linker64` | `llvm-readelf -h/-d/-l` |
| 独立严格编译（`-Werror`，`aarch64-linux-android29`） | 0 warning / 0 error / link exit 0 | `build-host-ndk/isolated/wnprobe`（1,435,080 B） |
| SVC 反汇编核对 | 7 条 `svc`：`svc #0`×4、`svc #0x1a2b`×2、`svc #0x1a2c`×1（指令字分别为 `0xd4000001`、`0xd4034561`、`0xd4034581`）；三条包装的 `ADR+8` 地址均指向对应 SVC；SVC 后紧跟 `mov x?, #0x5a` | `llvm-objdump -d` |
| MSVC 根 configure | 通过，exit 0；输出 `WinDroid wnprobe: skipped (... current target is 'Windows AMD64')` | `build-host-msvc/` |
| MSVC 根 build（Release） | 通过，exit 0；只构建 `windroid_core.lib`，无 host 目标 | `build-host-msvc/Release/windroid_core.lib` |
| **实际运行 `wnprobe`（Linux arm64）** | **通过**：CI `ubuntu-24.04-arm` job，退出码 0，`ALL PASS (14 checks)` | Actions `ci.yml` 日志 |
| **实际运行 `wnprobe`（HONOR 真机 shell 域）** | **通过**：`adb shell` 直接执行，退出码 0，`ALL PASS (14 checks)`（含父进程 x8=18 探测） | 见 §3.4(a) |
| **实际运行 `wnprobe`（HONOR 真机 App 域，v0.1.0 历史证据）** | **通过**：探针 APK `dev.windroid.app` v0.1.0，2027-01-01 10:10:43，`result=PASS checks=14 failures=0 exit=0 elapsedMs=104`，`ALL PASS (14 checks)` | [`docs/evidence/app-domain-probe-honor-bkq-an00.txt`](../docs/evidence/app-domain-probe-honor-bkq-an00.txt)、[`.png`](../docs/evidence/app-domain-probe-honor-bkq-an00.png) |
| **实际运行 `wnkernel`（Linux arm64）** | **通过**：CI `ubuntu-24.04-arm` job 原生构建并运行 `host/wnkernel`，退出码 0，20 项检查通过 | Actions `ci.yml` 日志 |
| **实际运行 `wnprobe` + `wnkernel`（HONOR 真机 App 域，v0.2.0）** | **通过**：探针 APK `dev.windroid.app` v0.2.0，2027-01-01 10:34:34，`result=PASS checks=34 failures=0 exit=0 elapsedMs=222`（14 + 20） | [`docs/evidence/app-domain-winkernel-honor-bkq-an00.txt`](../docs/evidence/app-domain-winkernel-honor-bkq-an00.txt)、[`.png`](../docs/evidence/app-domain-winkernel-honor-bkq-an00.png) |
| **实际运行 `wnprobe` + `wnkernel` + `wnpe`（HONOR 真机 App 域，v0.3.0）** | **通过**：探针 APK `dev.windroid.app` v0.3.0，2027-01-01 10:58，`result=PASS checks=47 failures=0 exit=0 elapsedMs=317`（14 + 20 + 13）；自制 ARM64 PE32+ `hello.exe` 经加载器进入并写出 `C:\windroid-hello.txt`（33 字节） | [`docs/evidence/app-domain-windroid-pe-honor-bkq-an00.txt`](../docs/evidence/app-domain-windroid-pe-honor-bkq-an00.txt)、[`.png`](../docs/evidence/app-domain-windroid-pe-honor-bkq-an00.png) |
| **实际运行 `wnrealntdll`（HONOR 真机 App 域，v0.4.0，真实 `ntdll.dll`）** | **通过**：探针 APK `dev.windroid.app` v0.4.0，2027-01-01 11:28，`result=PASS checks=65 failures=0 exit=0 elapsedMs=1122`（14 + 20 + 13 + 18）；真实 `ntdll.dll`（SHA-256 `60ef5616…`）979/979 服务槽内存门控改写，`hello_real.exe` 经真实门控桩以 SSN `0x55/0x8/0xf/0x2c` 写出并读回 `C:\windroid-hello.txt` | [`docs/evidence/app-domain-real-ntdll-honor-bkq-an00.txt`](../docs/evidence/app-domain-real-ntdll-honor-bkq-an00.txt) |
| Android 探针 APK（16 KiB 对齐） | 构建、签名、安装、`zipalign -c -P 16 4` 与四个库的 ELF PT_LOAD `Align 0x4000` 均通过；全新安装后 HONOR 兼容性警告消失 | `android/build/WinDroid-probe-debug.apk`、§3.4 |

复现命令见 §3.1 / §3.3 / §3.4；本机 `build-host-ndk/`、`build-host-msvc/` 与 `android/build/` 均被 `.gitignore` 忽略，不进入版本库。

---

## 6. 未验证项与风险（如实声明）

1. **运行时行为已实测，但本机（Windows x64）不能直接执行 aarch64 ELF**：`wnprobe` 的实际运行证据来自 CI `ubuntu-24.04-arm`（Linux glibc）与 HONOR BKQ-AN00 真机（`adb shell` shell 域与 `dev.windroid.app` App 域）。三处均观察到 14 行 `[PASS]`、`ALL PASS (14 checks)`、退出码 0，包括：
   - SIGSYS 在专用备用信号栈上送达，handler 进入 2 次、记录 2 条、`altstack_hits=2`、无定位失败/溢出；
   - 在 HONOR Android 17 上 `raw_pc = si_call_addr = svc_pc+4`、`via=si_call_addr-4`；探针 `x0=0x57494E44`、未绑定 `x0=0xC0000002`、SVC 后标记 `0x5A`、trace 仅 1 条（未绑定调用）；父进程隔离探测在 shell 域通过。
   证据见 [`docs/evidence/`](../docs/evidence/README.md) 与 CI 日志。
2. **Linux glibc aarch64 构建分支**：`ucontext_bridge.cpp` 的 glibc 分支已由 CI `ubuntu-24.04-arm` 原生构建并运行通过；本机 Windows x64 仍只验证 NDK（bionic）路径。
3. **Android 真机验证范围有限**：已在 HONOR BKQ-AN00（Android 17 / API 37，内核 6.12.81-android16）验证 shell 域与 App 域；App 域通过 `dev.windroid.app` 内置的 PIE 可执行文件 `libwnprobe_exec.so`（`extractNativeLibs=true`，APK 内 STORED + `zipalign -P 16`，ELF PT_LOAD `Align 0x4000`）运行。**实测发现**：App 进程继承的 zygote seccomp 策略会在父进程未装 SIGSYS 处理器时对 raw `svc` x8=18 返回 TRAP（进程被 SIGSYS 终止，Java 侧 `exit=159`），因此 `--app-domain` 跳过该父进程探测并 14/14 通过。其它 Android 版本/OEM/内核的继承策略、SELinux 域差异、W^X/可执行文件加载限制、SIGSYS 在更多设备上的行为、以及未来真实 guest 代码仍需在更多机型上验证；当前 APK 是 debug 签名的探针应用，不是正式发布包。
3b. **GCC 零警告**：Ubuntu 24.04 GCC 13 的构建与测试已由 CI 验证通过；本机仍只有 MSVC 与 NDK Clang 18。
4. **内核版本/平台差异**：内核结论基于 Linux v6.12 源码，并用 gVisor 的注释交叉验证了 ERESTART quirk；不同内核版本、Android GKI 或 gVisor/systrap 等沙箱可能表现不同。handler 已同时兼容 `raw_pc = svc_pc+4` 与 `raw_pc = svc_pc`，且对异常 siginfo/定位失败有兜底；若在非常规内核上检查失败，`[INFO] record[...]` 行会给出实际的 `raw_pc`/`si_call_addr`/`via`，便于判定。
5. **`__NR_lookup_dcookie`（18）的假设**：≥6.8 内核（含 Ubuntu 24.04 的 6.8）上为 `sys_ni_syscall` → 父进程调用返回 `-ENOSYS`；≤6.6 为只读 `lookup_dcookie(0, NULL, 0)` → 负 errno。检查只要求 `x0 ∈ [-4095, -1]` 且不等于探针 magic。若某些内核/沙箱对此号有其它行为（返回 0、正数或杀死进程），父隔离检查会失败并打印 `parent:` 行；在 **App 域（Android zygote 子进程）** 上已实测此号被继承的 seccomp 策略 TRAP（不是负 errno），故 `--app-domain` 跳过父进程该探测；若要在其它 App 域用回隔离探测，需要更换探针调用号（`probe_protocol.hpp` 中的 `kProbeLinuxSyscall`）或安装 SIGSYS 处理器。
6. **`si_errno == 0` 依赖**：过滤器使用 `SECCOMP_RET_TRAP`（data=0），`force_sig_seccomp(..., reason=0, ...)` 把 `si_errno` 设为 `reason=0`（源码见 §4.3）。若未来改成带 data 的 `SECCOMP_RET_TRAP`，检查需同步调整。
7. **`--target` 为 Android API 29 的 bionic 语义**（如 `SIGSTKSZ` 差异被静态 64 KiB 数组规避）；NDK 版本固定 r27.2。链接选项 `-Wl,-z,max-page-size=16384` 是 Android 15+ 16 KiB 页对齐的硬要求（HONOR Android 17 实测会弹兼容性警告）。
8. **检查 14 的“负 errno”范围**按 Linux `MAX_ERRNO=4095` 设定（`[-4095, -1]`）。
9. **`wnkernel`、`wnpe` 与 `wnrealntdll` 的验证边界**：`wnkernel` 证明真实 `NtKernel` 的 13 个服务能在普通 App 进程内经 SIGSYS 帧正确应答（HONOR Android 17 / API 37，`--app-domain`，20/20；Linux arm64 CI run `53077173778` 同样 `ALL PASS (20 checks)`，退出码 0），但服务绑定用的是合成 PE。`wnpe` 证明加载器（`PeExecutable::parse/layout`、`resolve_imports`）与进入点执行能在真机上跑通自制 ARM64 PE32+ `hello.exe` 并经 4 个合成 `ntdll.dll` 导出桩回调 `NtKernel`（`--app-domain`，13/13，2027-01-01 10:58，v0.3.0）。用户提供的 Windows 11 ARM64 镜像中的原版 `ntdll.dll` 等系统二进制已完成结构扫描与加载器解析校准（`wrealinspect`，单一样本 build 26300.9457，见 [真实镜像验证](../docs/research/real-windows-images.md)）：真实 `ntdll` 有 979 个 `svc #imm; ret` 服务桩（489 个唯一 SSN）、`win32u` 有 1499 个（SSN 区间与 ntdll 不重叠），全部 16 字节对齐。**v0.4.0（2027-01-01 11:28，`wnrealntdll`，真机 App 域 18/18）进一步在进程内加载真实 `ntdll.dll`、把 979/979 服务槽改写成 `movz x8,#18; svc #ssn; ret` 门控桩（489 唯一 SSN，`Nt*`/`Zw*` 别名共享槽位），按名字绑定 26 个服务，并运行自制 `hello_real.exe`（导入真实 `ntdll` 的 4 个函数；guest 调用前故意设置 `x8=0xffff` 以证明门控来自改写后的真实桩），经真实 SSN `0x55/0x8/0xf/0x2c` 驱动 `NtKernel` 写出并读回 `C:\windroid-hello.txt`；四阶段合计 65/65 `[PASS]`，退出码 0（[报告](../docs/evidence/app-domain-real-ntdll-honor-bkq-an00.txt)、[ADR-0006](../docs/adr/0006-gate-stub-rewrite.md)）。****v0.4.0 时仍未运行真实 Windows 程序****：`hello_real.exe` 是项目自制的最小 guest（无重定位/PEB/TEB/`KUSER_SHARED_DATA`），`win32u.dll` 的 1499 个服务桩不改写、API Set/完整加载器/Win32 子系统/线程创建未实现，未绑定的门控服务会返回 `STATUS_NOT_IMPLEMENTED` 而非透明透传；`AddressSpace`、区段、文件仍是内存记账模型，guest 指针直接读写、无故障安全的用户内存访问；`NtTerminateProcess` 只置位终止标志；仓库/APK/CI 均不包含微软二进制（用户自备）。**以上是 v0.4.0 时点边界；v0.6.0 已在 HONOR BKQ-AN00 Android 17 App 域加载并执行用户自备的真实 `cmd.exe`，`ver`/`dir C:\` 输出验证通过、70/70、退出码 0（§0f、ADR-0008、`docs/evidence/app-domain-real-cmd-exec-honor-bkq-an00.txt`），但仍是受控研究运行时，不是通用 Windows 兼容层。** 探针检查项是项目自检，不能替代对 Windows 行为的兼容性验证。
10. **`wnkernel` 的扩展参数 ABI**：`NtCreateFile` 的 `CreateOptions`/`Ea` 由 `NtKernel` 的 `extended_argument_reader` 从 `frame.sp` 之后读取；这是 WinDroid 当前 trap ABI 的约定，与真实 Windows ARM64 `ntdll` 桩的调用约定（如 X8 是否传栈参数等）是否一致，需要在真实 `ntdll.dll` + 真实 guest 代码上复核。`wnkernel` 同一进程内安装过滤器后无法移除（seccomp 语义），探针只 TRAP Linux syscall 18，故其余 libc 调用不受影响；真实运行时需要独立进程隔离。

---

## 7. CI 现状与复现命令

以下 job 已落地在 `.github/workflows/ci.yml`：`host-wnprobe-linux-arm64`（显示名 `host probes (Linux arm64 native run)`）在 `ubuntu-24.04-arm` 上原生配置并构建 `wnprobe wnkernel wnpe wnrealntdll wrealimage wnrealinit`，运行 `wnprobe`、`wnkernel`、`wnpe` 并校验 `wnrealntdll` 无样本时干净 SKIP（CI 不提供微软样本，`wrealimage`/`wnrealinit` 只构建不运行）；`android-arm64` job 做全部目标的 NDK 交叉编译；Android 探针 APK 由 `.github/workflows/android-apk.yml` 构建并上传 `windroid-probe-apk` 产物（同时打包六个原生目标）。保留命令如下供手动复现（节选为早期版本，当前目标列表以本节文字与 `.github/workflows/ci.yml` 为准）：

### 7.1 `host-wnprobe-linux-arm64`（原生运行 wnprobe/wnkernel/wnpe；无样本时 wnrealntdll SKIP）

```yaml
  host-wnprobe-linux-arm64:
    runs-on: ubuntu-24.04-arm
    steps:
      - uses: actions/checkout@v4
      - name: Configure
        run: cmake -S . -B build-linux-arm64 -DCMAKE_BUILD_TYPE=Release -DWINDROID_BUILD_TESTS=OFF
      - name: Build native host probes (wnprobe wnkernel wnpe wnrealntdll wrealimage wnrealinit)
        run: cmake --build build-linux-arm64 --target wnprobe wnkernel wnpe wnrealntdll wrealimage wnrealinit --parallel
      - name: Run wnprobe
        run: ./build-linux-arm64/host/wnprobe
      - name: Run wnkernel
        run: ./build-linux-arm64/host/wnkernel
      - name: Run wnpe
        run: ./build-linux-arm64/host/wnpe
```

- `runs-on: ubuntu-24.04-arm` 是 GitHub 托管 arm64 公开 runner 的标签（若仓库/计划无此 runner，可改成团队自托管 aarch64 runner 的标签；命令相同）。
- 实测：退出码 0，`wnprobe` 输出 14 行 `[PASS]`、`ALL PASS (14 checks)`，`wnkernel` 输出 20 行 `[PASS]`、`ALL PASS (20 checks)`；`wnpe` 输出 13 行 `[PASS]`、`ALL PASS (13 checks)`；`wnrealntdll` 无样本时 `SKIP` 并退出 0。`wnrealinit` 只构建，不提供微软样本时不运行。若首次运行失败，保留 `[INFO]` 等完整日志用于定位。
- 说明：该 job 构建 `windroid_core`（含其他成员的源文件）在 Linux aarch64/GCC 下；host 目录只用 core 的 `SyscallTable`/`SvcTrap`/`PeImage`/arm64。

### 7.2 `host-wnprobe-android-arm64`（NDK 交叉编译冒烟，可选）

GitHub `ubuntu-latest` runner 自带 Android SDK/NDK；可按镜像实际版本用 `$ANDROID_NDK_HOME`（或安装固定 r27.2）：

```yaml
  host-wnprobe-android-arm64:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Configure (NDK arm64-v8a)
        run: |
          cmake -S . -B build-android-wnprobe -G Ninja \
            -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
            -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-29 \
            -DCMAKE_BUILD_TYPE=Release -DWINDROID_BUILD_TESTS=OFF
      - name: Build wnprobe
        run: cmake --build build-android-wnprobe --target wnprobe --parallel
      - name: Check ELF (PIE/AArch64)
        run: |
          file build-android-wnprobe/host/wnprobe
          "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf" -h -d build-android-wnprobe/host/wnprobe | grep -E 'Machine|Type:|PIE|NEEDED'
```

（若 runner 未设 `ANDROID_NDK_HOME`，可改用 `$ANDROID_NDK_LATEST_HOME` 或先 `sdkmanager "ndk;27.2.12479018"` 并指向对应路径；本机已验证的 NDK 版本为 r27.2.12479018、CMake 3.22.1、Ninja。）

### 7.3 手动/等价运行命令（给 lead 直接复制）

```bash
# arm64 Linux runner / 真机（真正运行）：预期 wnprobe ALL PASS (14 checks)、wnkernel ALL PASS (20 checks)、wnpe ALL PASS (13 checks)；wnrealntdll/wnrealinit 需要用户自备样本
cmake -S . -B build-linux-arm64 -DCMAKE_BUILD_TYPE=Release -DWINDROID_BUILD_TESTS=OFF \
  && cmake --build build-linux-arm64 --target wnprobe wnkernel wnpe wnrealntdll wrealimage wnrealinit --parallel \
  && ./build-linux-arm64/host/wnprobe \
  && ./build-linux-arm64/host/wnkernel \
  && ./build-linux-arm64/host/wnpe
```

---

## 8. 参考链接（Linux v6.12 / gVisor master）

- `arch/arm64/kernel/syscall.c`（`do_el0_svc` 取 `regs->regs[8]`；`el0_svc_common` 保存 `orig_x0`/`syscallno`）：<https://github.com/torvalds/linux/blob/v6.12/arch/arm64/kernel/syscall.c>
- `kernel/seccomp.c`（`SECCOMP_RET_TRAP` → `syscall_rollback` + `force_sig_seccomp`）：<https://github.com/torvalds/linux/blob/v6.12/kernel/seccomp.c>
- `arch/arm64/include/asm/syscall.h`（`syscall_rollback`: `regs->regs[0] = regs->orig_x0;`）：<https://github.com/torvalds/linux/blob/v6.12/arch/arm64/include/asm/syscall.h>
- `kernel/signal.c`（`force_sig_seccomp`: `si_call_addr = KSTK_EIP(current)`、`si_errno = reason`、`si_syscall`）：<https://github.com/torvalds/linux/blob/v6.12/kernel/signal.c>
- `arch/arm64/include/asm/processor.h`（`#define KSTK_EIP(tsk) ((unsigned long)task_pt_regs(tsk)->pc)`）：<https://github.com/torvalds/linux/blob/v6.12/arch/arm64/include/asm/processor.h>
- `arch/arm64/kernel/signal.c`（`setup_sigframe` 写入 `uc_mcontext.pc = regs->pc`；`setup_return` 改 `regs->pc = handler`；`do_signal` 的 `continue_addr/restart_addr` 与 ERESTART 回退条件）：<https://github.com/torvalds/linux/blob/v6.12/arch/arm64/kernel/signal.c>
- gVisor systrap arm64 对 ERESTARTNOINTR/信号帧行为的注释与修正：<https://github.com/google/gvisor/blob/master/pkg/sentry/platform/systrap/subprocess_arm64.go>
- gVisor issues：#15511、#15514（arm64 信号路径对 x0/PC 的异常处理）
- `man 2 seccomp`（`SECCOMP_RET_TRAP`、`SIGSYS`、`si_call_addr`/`si_syscall`/`si_errno` 字段说明）
