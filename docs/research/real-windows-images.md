# 真实 Windows 11 ARM64 镜像验证（build 26300.9457）

> 日期：2027-01-01 · 样本：Windows 11 Pro China Only ARM64（简体中文）ISO 内的 `sources/install.wim`
> 工具：`wrealinspect`（[host/src/wrealinspect.cpp](../../host/src/wrealinspect.cpp)）+ `windroid_core` 的 `PeImage`、`service_stub_scan`、`PeExecutable`
> 原始输出：[docs/evidence/real-image-scan-windows11-26300.9457.txt](../evidence/real-image-scan-windows11-26300.9457.txt)

## 1. 样本与边界

测试文件从用户本机提供的 Windows 11 ARM64 ISO 中提取（ISO 在仓库外，已被 `.gitignore` 忽略）。**微软二进制文件不进入本仓库、不随 APK 分发、不在 CI 中下载**；仓库只记录哈希、计数、服务号映射等可复核的派生事实。本文所有数字都可由 `wrealinspect <dll>` 在本机重现。

| 文件 | 字节数 | SHA-256 |
|---|---:|---|
| `ntdll.dll` | 4,359,168 | `60ef561645b50dce71ad0919dbbef3ad334a0489432cde718e75b73b558c7997` |
| `win32u.dll` | 383,000 | `7c26ded92fd6fbc140184e7c032aa2fb92a2e2a2744523f2460dfec234fc5470` |
| `kernel32.dll` | 1,472,296 | `6a7bd4daff9c0c4cc8b9478ecd9828c3f19be257a4a18db9559cae929197fffa` |
| `KernelBase.dll` | 7,185,240 | `26be64c26bac33368a650372cb5fb1e3235f1bd7883471bd3291dbf6372ae274` |
| `cmd.exe` | 549,888 | `dc2c9b12465ac5833bdc418b66c7c2c71365aa548bd9ba641ef3c5a0f3db4d81` |

样本文件版本为 Windows 11 build 26300.9457（`ntdll.dll` 文件版本 10.0.26100.9457），`zh-cn`，ARM64（PE machine `0xAA64`）。这只是**一个 build** 的样本；跨 build 的导出集合/编号变化仍需更多样本验证（roadmap M0 的后续项）。

## 2. 扫描结果总览

`wrealinspect` 对每个命名导出：forwarder 单列；非 forwarder 若入口前 4 字节可解码为 `svc #imm16` 则记为服务桩，并检查其 16 字节槽位（对齐、第二条指令是否为 `ret`、后 8 字节是否全零）。

| 文件 | 命名导出 | SVC 服务桩 | 唯一 SSN | SSN 范围 | forwarder | 非桩导出 | 16 字节对齐 | `ret` 正确 | 零填充 |
|---|---:|---:|---:|---|---:|---:|---:|---:|---:|
| `ntdll.dll` | 2509 | 979 | 489 | `0x0..0x1e8` | 0 | 1530 | 979/979 | 979/979 | 979/979 |
| `win32u.dll` | 1552 | 1499 | 1499 | `0x1000..0x15da` | 0 | 53 | 1499/1499 | 1499/1499 | 1499/1499 |
| `kernel32.dll` | 1691 | 0 | 0 | — | 207 | 1484 | — | — | — |
| `KernelBase.dll` | 2033 | 0 | 0 | — | 102 | 1931 | — | — | — |
| `cmd.exe` | 0 | 0 | 0 | — | 0 | 0 | — | — | — |

要点：

- **真实桩形态与 ADR-0005 / `arm64::decode_service_stub` 的假设一致**：入口第一条指令是 `svc #imm16`（编码 `0xD4000001 | (imm16 << 5)`），第二条是 `ret`（`0xD65F03C0`），后 8 字节为零，整个槽位 16 字节对齐。`ntdll` 的 979 个以及 `win32u` 的 1499 个桩全部满足，没有发现以 `bti c`/`pacibsp` 开头的服务桩（这些出现在非桩函数入口）。
- `ntdll` 的 979 个命名桩只对应 **489 个唯一 SSN**：`Nt*`/`Zw*` 成对共享编号（例如 `NtClose`/`ZwClose` 都是 `0x0f`），`RtlGetNativeSystemInformation` 与 `NtQuerySystemInformation` 共享 `0x36`。`win32u` 的 1499 个桩则对应 1499 个唯一 SSN。
- `win32u` 的 SSN 位于 `0x1000..0x15da`，与本样本 `ntdll` 的 `0x0..0x1e8` **不重叠**；验证了“`win32u` 编号区间与 `ntdll` 不同”的架构假设。当前 `SyscallTable` 以 SSN 为唯一键；后续同时绑定两个模块时应保持该不重叠前提或引入模块维度，避免不同 build 出现区间交叉时被冲突规则拒绝。
- `kernel32.dll` 与 `KernelBase.dll` 没有 `svc` 桩：API 经 forwarder/普通函数进入 `ntdll`/`win32u`；`cmd.exe` 无导出目录。这与“服务桩只存在于 ntdll/win32u”的认知一致。
- `PeImage` 只遍历**命名导出**；`ntdll` 导出地址表有 2510 个函数槽（命名导出 2509 个），存在未命名的序号槽。按名字绑定不受影响，按序号导入时 `PeExecutable` 的导入解析仍按序号表处理。

### 本样本中部分真实 SSN（仅作数据记录，禁止在处理器实现里写死）

| 服务 | 本样本 SSN | 服务 | 本样本 SSN |
|---|---|---|---|
| `NtClose` | `0x0f` | `NtCreateFile` | `0x55` |
| `NtOpenFile` | `0x33` | `NtReadFile` | `0x06` |
| `NtWriteFile` | `0x08` | `NtQueryInformationFile` | `0x11` |
| `NtQueryDirectoryFile` | `0x35` | `NtTerminateProcess` | `0x2c` |
| `NtAllocateVirtualMemory` | `0x18` | `NtProtectVirtualMemory` | `0x50` |
| `NtFreeVirtualMemory` | `0x1e` | `NtQueryVirtualMemory` | `0x23` |
| `NtQuerySystemInformation` | `0x36` | `NtDelayExecution` | `0x34` |
| `NtCreateSection` | `0x4a` | `NtOpenSection` | `0x37` |
| `NtMapViewOfSection` | `0x28` | `NtUnmapViewOfSection` | `0x2a` |
| `NtWaitForSingleObject` | `0x04` | `NtCreateEvent` | `0x48` |
| `NtSetEvent` | `0x0e` | `NtResetEvent` | `0x187` |
| `NtCreateMutant` | `0xba` | `NtReleaseMutant` | `0x20` |
| `NtCreateSemaphore` | `0xc7` | `NtReleaseSemaphore` | `0x0a` |
| `NtCreateThreadEx` | `0xc9` | `NtCreateUserProcess` | `0xd1` |

与自制探针里使用的合成 SSN（`0x60..0x6C`）明显不同：**这从真实样本上再次说明处理器只能按名字注册、启动时绑定**。

## 3. 加载器校准：`AddressOfEntryPoint == 0` 的 DLL

第一次用 `PeExecutable::parse` 解析真实 `ntdll.dll` / `win32u.dll` 时被拒绝，错误为 `InvalidEntryPoint`：两者都有 `IMAGE_FILE_DLL`（Characteristics `0x2022`）且 `AddressOfEntryPoint == 0`（没有 DllMain）。原实现要求入口必须位于可执行节，对这类“无入口 DLL”过严。

修正（`src/pe_loader.cpp`，带单元测试 `pe_loader_accepts_zero_entry_point_only_for_dlls`）：

- `AddressOfEntryPoint == 0` **且** Characteristics 含 `IMAGE_FILE_DLL` → 允许，入口保持 0；
- 非 DLL 的零入口、以及非零但不在可执行/文件后备节内的入口 → 仍然 `InvalidEntryPoint`。

修正后的真实镜像解析/布局结果：

| 文件 | `PeExecutable::parse` | 节数 | 导入数 | `SizeOfImage` | `layout` |
|---|---|---:|---:|---|---|
| `ntdll.dll` | ok（`dll=1`，`entry_rva=0x0`，`has_relocations=1`，`dynamic_base=1`） | 18 | 0 | `0x437000` | ok，4,419,584 字节 |
| `win32u.dll` | ok（`dll=1`，`entry_rva=0x0`，`has_relocations=1`，`dynamic_base=1`） | 8 | 1 | `0x61000` | ok，397,312 字节 |
| `kernel32.dll` | ok（`dll=1`） | 11 | 1023 | `0x16b000` | ok，1,486,848 字节 |
| `KernelBase.dll` | ok（`dll=1`） | 10 | 749 | `0x6e0000` | ok，7,208,960 字节 |
| `cmd.exe` | ok（`dll=0`，入口 `0x9580`） | 10 | 282 | `0xc4000` | ok，802,816 字节 |

这证明 `windroid_core` 的头部/节表/导出表/导入表解析与静态布局已能处理真实系统镜像的结构规模（18 节、2509 个命名导出、4 MiB+ 镜像）。**它不等于“原版 ntdll/cmd.exe 已经能运行”**：当时还没有 PEB/TEB、`KUSER_SHARED_DATA`、API Set/forwarder 解析、重定位应用、TLS/延迟导入、异常展开与真实的区段后备，也没有进入过 `ntdll` 入口。**后续进展（v0.5.0）**：API Set、转发导出、基址重定位、延迟导入报告与 IAT 校验已由 `ApiSetMap`/`RealModuleLoader`/`wrealimage` 补上并在真实镜像上验证（见 §7）；PEB/TEB、`KUSER_SHARED_DATA`、TLS/异常/资源、真实区段后备与真实入口执行仍未实现。

## 4. 关键发现：真实桩不设置 `x8`

反汇编/扫描全部 979 + 1499 个真实桩得到同一种形态：

```asm
    svc  #imm16      ; imm16 = SSN，槽位 16 字节对齐
    ret
    .zero 8
```

真实桩**没有** `mov w8, #18` 之类的门控指令，服务号只在 `SVC` 立即数里。当前 Android 真机原型（`wnpe`/`wnkernel`）的拦截依赖：约定 guest 在调用合成桩前把 `x8` 设为 18，进程的 seccomp 过滤器只 TRAP `x8 == 18` 的 Linux 系统调用；`SIGSYS` 处理器再从指令立即数解码 SSN 交给 `NtKernel`。因此：

- 合成桩 + `x8=18` 的约定在**自制 PE 的受控调用路径**上工作良好（v0.3.0 真机 47/47 通过）；
- **原版 Windows 代码不会遵守这个约定**：它对 `x8` 的使用是任意的，也不会在调用 `ntdll` 桩前设置 18。若把真实 `ntdll` 直接映射后执行，`svc #imm16` 在 Linux 上并不会按立即数发起系统调用（Linux 只看 `x8`），在只有 `x8==18` 规则时既不会稳定进入我们的处理器，也可能按 guest 当时 `x8` 的值误入宿主系统调用；
- seccomp-BPF 不能检查“指令来自哪个地址”或 `SVC` 的立即数。面向原版 `ntdll`/`cmd.exe` 需要新的拦截设计，候选方向：
  1. 加载期把 guest 使用的服务桩槽位改写成自己的门控桩（先设置 trap 标记 `x8=18`，再执行 `svc #原SSN`，返回后恢复现场），或把导入解析到门控 thunk；CLR/CFG/`pacibsp` 与代码完整性校验需要评估；
  2. guest 线程运行期间 trap 全部来自 guest 的 `svc`（需要可靠区分内核自身 syscall，例如独立的宿主服务线程/进程或信号处理路径），并保证 `x8` 不触发真实 Linux 系统调用；
  3. 其它经硬件/内核支持的陷入或重写方案。

**后续进展（2027-01-01，v0.4.0）**：已选择候选方向 1 并落地为 [ADR-0006](../adr/0006-gate-stub-rewrite.md)。`apply_gate_rewrites` 在**内存中**把真实 `ntdll.dll` 的 979 个服务槽（489 个唯一 SSN；`Nt*`/`Zw*` 别名共享槽位）改写为 `movz x8,#18; svc #ssn; ret` 门控桩；`host/wnrealntdll` 在 HONOR BKQ-AN00 App 域用真实 `ntdll.dll`（SHA-256 `60ef561645b50dce71ad0919dbbef3ad334a0489432cde718e75b73b558c7997`）验证 `requested=979 patched=979 skipped=0`，并由自制 `hello_real.exe` 经真实 `ntdll` 门控桩以 `NtCreateFile=0x55`、`NtWriteFile=0x8`、`NtClose=0xf`、`NtTerminateProcess=0x2c` 驱动 `NtKernel`，四阶段合计 65/65（[evidence](../evidence/)）。这解决了“真实桩不设 `x8`”在**ntdll 服务桩**上的门控问题，但仍未验证真实 Windows 程序（见 ADR-0006 的代价与限制）。

**后续进展（2027-01-01，v0.5.0）**：静态加载路径（[ADR-0007](../adr/0007-real-image-static-loader.md)）已补上真实镜像的 API Set（`.apiset` v6、984 条目、版本回退、调用方感知二级重定向）、转发导出（限制深度/循环）、`IMAGE_REL_BASED_DIR64` 基址重定位与 IAT 修复校验。`wrealimage` 对 `cmd.exe` 闭包得到 5 个模块、2439 个导入全部修复、IAT 0 不匹配；`user32.dll`（9 模块、4296 导入）与 `win32u.dll` 闭包同样 PASS；真机 App 域第五阶段同样 PASS（五阶段 66/66，[evidence](../evidence/)）。这些都只是**静态加载验证**，不执行微软代码：入口执行仍需解决门控覆盖（`win32u` 的 1499 个桩、非服务桩函数）、PEB/TEB/`KUSER_SHARED_DATA`、TLS、异常分发与真实 NT 服务覆盖。

**后续进展（2027-01-01，v0.6.0）**：M2 的真实执行里程碑已达成：`wnrealinit` 在普通 Android App 进程内构造 PEB/TEB/`KUSER_SHARED_DATA`/LDR 与宿主页后备，加载用户自备的真实 `cmd.exe` 闭包与 NLS/MUI，经真实 `ntdll.dll` 的 `LdrInitializeThunk` 加载器路径初始化并受控执行 `cmd.exe /c ver` 与 `/c dir C:\`，真机 App 域六阶段 **70/70 PASS**（`result=PASS checks=70 failures=0 exit=0 elapsedMs=1725`），`ver` 输出 `Microsoft Windows [Version 10.0.26300.0]`，进程干净退出。实现、边界与证据见 [ADR-0008](../adr/0008-real-cmd-execution.md) 与 [evidence](../evidence/README.md)。这仍是受控研究运行时，不是通用 Windows 会话：尚无交互式控制台/CSR、通用多进程与线程/异常/APC、`win32u` 服务桩覆盖、网络、图形与完整 Win32 子系统；其它 Windows build/OEM 未验证。

## 5. 工程化与测试

- 新增 core 模块 `include/windroid/service_stub_scan.hpp` / `src/service_stub_scan.cpp`：`scan_service_stubs(const PeImage&)` 返回每个桩的名字、序号、RVA、SSN，以及 16 字节对齐/`ret`/零填充标志和统计（命名导出、桩数、唯一 SSN 数、SSN 范围、forwarder 数、非桩数）。
- 新增便携工具 `host/src/wrealinspect.cpp`（任意宿主平台构建，包括 Windows MSVC 与 Linux CI）：`wrealinspect <pe-file> [--list]`，只依赖 `windroid_core`，输出扫描与 `PeExecutable` 解析/布局结果；不下载、不内嵌任何微软文件。
- 新增单元测试 `tests/test_service_stub_scan.cpp`（合成 PE 覆盖分类、唯一 SSN 别名、畸形 `ret`/填充与未对齐桩），以及 `tests/test_pe_loader.cpp` 的零入口 DLL 用例。宿主测试总数 116 → 120。
- 证据文件只含工具输出文本；所有真实二进制保留在仓库外。

## 6. 下一步

1. ~~为真实桩拦截方案写 ADR/RFC~~ → 已完成（[ADR-0006](../adr/0006-gate-stub-rewrite.md)、[ADR-0007](../adr/0007-real-image-static-loader.md)）；剩余：把门控覆盖从 `ntdll` 16 字节服务槽扩展到 `win32u`/非服务桩函数与更广的原版调用方。
2. 扩样本到更多 Windows 11 ARM64 build 与 24H2/25H2 等版本，验证 SSN 区间/冲突、导出集合变化与桩形态（CI 不含真实镜像，人工本地执行 `wrealinspect` 并更新派生元数据）。
3. ~~准备 API Set/forwarder 与重定位~~ → 已完成静态加载器（`ApiSetMap`/`RealModuleLoader`）；~~迈向执行真实 `ntdll.dll`/`cmd.exe` 入口~~ → v0.6.0 已在单机型、用户自备 build 26300.9457 样本上受控执行真实 `cmd.exe /c ver`、`/c dir C:\`（ADR-0008，70/70）。剩余：交互式控制台/CSR、通用进程/线程/TLS/异常/APC、完整 NT 服务与 `win32u` 运行时覆盖，其它 Windows build 与机型验证；在此之前不宣称“可运行任意真实 Windows 程序”。
4. 静态加载器后续：为 `wrealimage` 增加更多真实根与不确定性检查（保护视图、TLS 目录、控制流守卫等）、在 Android 真机上作为可选第五阶段持续保留；证据仅保存工具输出，不保存微软二进制。
