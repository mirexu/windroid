# 研究笔记：M1 内存模型与地址空间

> 本文记录 WinDroid M1 阶段 `AddressSpace` 与首批内存相关 NT 处理器的**已实现语义**、与 Windows 文档语义的差异，以及后续接入真实后备存储时的边界。代码见
> [include/windroid/address_space.hpp](../../include/windroid/address_space.hpp)、
> [src/address_space.cpp](../../src/address_space.cpp)、
> [include/windroid/nt_kernel.hpp](../../include/windroid/nt_kernel.hpp)、
> [src/nt_kernel.cpp](../../src/nt_kernel.cpp)，宿主单元测试见
> [tests/test_address_space.cpp](../../tests/test_address_space.cpp) 与
> [tests/test_nt_kernel.cpp](../../tests/test_nt_kernel.cpp)。

## 1. 定位：纯记账模型（bookkeeping only）

M1 的 `AddressSpace` 只维护虚拟地址的**区域表**：哪些范围处于 `MEM_RESERVE` / `MEM_COMMIT` / `MEM_FREE`，各自的保护属性、类型、所属 allocation 以及初始分配保护。它**不**：

- 调用 `mmap`/`mprotect` 分配或改变宿主内存；
- 触碰页表、处理缺页、模拟 guard page；
- 区分 `MEM_IMAGE` / `MEM_MAPPED`（M1 所有分配一律记为 `MEM_PRIVATE`）。

这样做的目的是先把 Windows 虚拟内存 API 的状态机、对齐/取整、拆分/合并与错误码语义做成可在任意宿主（Windows MSVC、Linux GCC/Clang、Android NDK）上单测的纯逻辑；真实后备存储与保护位翻译在 Android 宿主层和后续里程碑接入（接口不变，在 `AddressSpace` 内部加后端）。

## 2. 配置与默认值

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `page_size` | `4096` | 必须是 2 的幂 |
| `allocation_granularity` | `0x10000` (64 KB) | 必须是 2 的幂且 ≥ `page_size` |
| `minimum_address` | `0x10000` | 用户态下界，须按页对齐 |
| `limit_address` | `0x800000000000` (`1 << 47`) | 上界（不含），须按页对齐 |

- 配置不合法时对象 `valid() == false`，所有操作返回 `STATUS_INVALID_PARAMETER`。
- 16 KB 页设备必须显式传入 `AddressSpaceConfig`；代码不静默假设宿主页大小。
- 真实 Windows ARM64 的用户态地址范围随 build 变化，后续由按 build 的适配层提供配置，不在内核逻辑里硬编码。

## 3. 区域（Region）模型与不变量

每个 `MemoryRegion` 记录：

- `base` / `size`：页对齐的范围 `[base, base+size)`；
- `state`：`Reserve` 或 `Commit`（`Free` 不显式存储，由间隙表示）；
- `protection`：当前 `PAGE_*`；保留区为 `PAGE_NOACCESS`；
- `type`：M1 恒为 `MEM_PRIVATE`；
- `allocation_base`：所属 allocation 的基址（即 reservation 的基址）；
- `allocation_protection`：该 allocation 的“初始保护”（见 §4 的 M1 简化说明）。

不变量：

1. 区域表按 `base` 升序、互不重叠，且全部位于 `[minimum_address, limit_address)` 内；
2. 任意相邻且 `state`、`protection`、`type`、`allocation_base`、`allocation_protection` 完全相同的区域会被合并（`normalize`），因此 `region_count()` 是规范化后的最大区域数；
3. 区间修改（commit-only、protect、decommit）通过 `rewrite_range` 在边界处拆分并重新规范化，保证不跨区域泄漏或覆盖。

`MemoryInfo` 是单个地址查询的快照（对应 Windows 的 `MEMORY_BASIC_INFORMATION` 语义字段）。

## 4. 已实现的调用语义

### 4.1 `AddressSpace::allocate`（对应 `NtAllocateVirtualMemory` 的记账部分）

- 仅接受 `MEM_RESERVE`、`MEM_COMMIT` 或其组合；其它类型位返回 `STATUS_INVALID_PARAMETER`。`MEM_COMMIT` 时必须给出合法 `PAGE_*` 保护，否则 `STATUS_INVALID_PAGE_PROTECTION`。
- `size` 为 0 或向上取整溢出返回 `STATUS_INVALID_PARAMETER`；成功时写回取整后的 `size`。
- **给出基址**：预约（含 `MEM_RESERVE`）向下对齐到 `allocation_granularity`；仅提交（commit-only）向下对齐到 `page_size`。越界返回 `STATUS_INVALID_PARAMETER`。
- **基址为 0**：仅允许 `MEM_RESERVE`（否则 `STATUS_INVALID_PARAMETER`）；选择 `minimum_address` 之上、按粒度对齐、能容纳申请大小的最低空闲间隙；放不下返回 `STATUS_NO_MEMORY`。
- **预约与已有区域重叠**：`STATUS_CONFLICTING_ADDRESSES`。
- **仅提交（commit-only）**：目标范围必须完全由已预约页组成，可以跨越多个 reservation；遇到任一已提交页返回 `STATUS_ALREADY_COMMITTED`，遇到空闲页返回 `STATUS_CONFLICTING_ADDRESSES`，且不做任何部分修改。成功后目标页变为 `Commit`，保护与 `allocation_protection` 更新为本次传入的保护（M1 简化：Windows 上 allocation 初始保护通常保持 reservation 时的语义，这里为了最小状态机每段提交记录自己的当前保护；`allocation_protection` 随最近一次 commit-only 更新，decommit 时清零）。
- **预约并提交**：创建 `Commit` 区域；`allocation_protection` 为该次保护。**纯预约**：创建 `Reserve` 区域，`protection = PAGE_NOACCESS`，`allocation_protection = 0`。
- `ZeroBits` 参数在 M1 处理器中**被忽略**。

### 4.2 `AddressSpace::free`（对应 `NtFreeVirtualMemory`）

- `MEM_RELEASE`：`size` 必须为 0 且 `base` 必须是某个 allocation 的基址（否则 `STATUS_FREE_VM_NOT_AT_BASE`）；删除属于该 `allocation_base` 的全部区域，地址可被后续分配复用。成功时 `base` 不变、`size` 归零。
- `MEM_DECOMMIT`：`base` 向下、`size` 向上按页取整并做范围检查；范围必须全部被区域覆盖（否则 `STATUS_MEMORY_NOT_ALLOCATED`）。已提交页变为 `Reserve` 且 `PAGE_NOACCESS`、`allocation_protection = 0`；原本保留的页保持不变。页被释放后相邻同属性保留区会合并。
- 其它 `free_type` 返回 `STATUS_INVALID_PARAMETER`。

### 4.3 `AddressSpace::protect`（对应 `NtProtectVirtualMemory`）

- 校验参数、新保护合法性（基础保护位 + 可选 `PAGE_GUARD`/`PAGE_NOCACHE`/`PAGE_WRITECOMBINE`）；非法返回 `STATUS_INVALID_PAGE_PROTECTION`，不修改任何状态。
- `base` 向下、`size` 向上取整到页；范围为 0 或越界返回 `STATUS_INVALID_PARAMETER`。
- 范围内**所有页**必须都是已提交页；任何保留或空闲页使整个调用失败并返回 `STATUS_NOT_COMMITTED`，不做部分修改。
- 成功时范围内已提交页的保护设为 `new_protection`（不同保护会在边界拆分区域，改回相邻属性会合并），首段原保护写入 `*old_protection`，并写回取整后的 `base`/`size`。`allocation_protection` 不变。

### 4.4 `AddressSpace::query`（对应 `NtQueryVirtualMemory` 的 `MemoryBasicInformation`）

- 地址 ≥ `limit_address` 或配置不合法返回 `STATUS_INVALID_ADDRESS`（注意：内核处理器对非法配置直接返回该错误，M1 单测按此约定）。
- 命中的页返回所在区域的 `base`、`allocation_base`、`allocation_protection`、`region_size`、`state`、`protection`、`type`。
- 落在空闲间隙时，返回 `state = Free`、`base = 查询页`、`region_size` 到下一个区域或上界、其余字段清零。

## 5. `NtKernel` 首批处理器

`NtKernel` 构造时按**导出名**注册 6 个处理器（服务号由 `SyscallTable::bind_image` 从目标镜像的 `ntdll.dll`/`win32u.dll` 桩解析，不硬编码）：

1. `NtTerminateProcess`：M1 只建模当前进程；句柄必须是 `(HANDLE)-1`（`NtCurrentProcess()`）或 0（Windows 接受 NULL 表示当前进程），否则 `STATUS_INVALID_HANDLE`。成功置 `termination_requested()` 并记录 `exit_status()`（低 32 位）。**退出动作由 Android 宿主层负责**，内核只发信号。
2. `NtAllocateVirtualMemory`：x0 必须是当前进程伪句柄；x1 指向 `BaseAddress`、x3 指向 `RegionSize`、x4 `AllocationType`、x5 `Protect`。成功写回取整后的基址与大小。
3. `NtFreeVirtualMemory`：x0 必须为当前进程；x1/x2 为基址与大小指针，x3 为 `FreeType`。
4. `NtProtectVirtualMemory`：x0 必须为当前进程；x3 为新保护，x4 为 `PULONG OldProtect`。
5. `NtQueryVirtualMemory`：x0 必须为当前进程；x2 信息类仅支持 `MemoryBasicInformation`（0，否则 `STATUS_INVALID_INFO_CLASS`）；x4 长度至少 48，否则 `STATUS_INFO_LENGTH_MISMATCH`；x3 缓冲区写入 48 字节 MBI（字段偏移见 `src/nt_kernel.cpp` 注释），x5 可选的 `ReturnLength` 写入 48。
6. `NtQuerySystemInformation`：只支持 `SystemBasicInformation`（0，其它信息类返回 `STATUS_NOT_IMPLEMENTED`）；长度至少 64；按 `AddressSpace` 配置填写页大小、分配粒度、用户地址范围等，`NumberOfPhysicalPages = 0`、`Lowest/HighestPhysicalPageNumber = 0`、`TimerResolution = 156250`（100ns 单位占位）、`NumberOfProcessors = 1`、`ActiveProcessorsAffinityMask = 1` 为 M1 占位值，不代表真实设备能力。缓冲区为空指针时返回 `STATUS_ACCESS_VIOLATION`。

成功返回时，处理器把结果（NTSTATUS）作为系统调用返回值写回 guest `x0`。

## 6. 已知差异与限制（必须在后续里程碑收敛）

- **无宿主后备存储**：commit 不分配真实内存，protect 不改变真实权限；guest 此时访问这些地址会触发真实宿主缺页，而内核尚未安装故障处理器，因此 M1 只保证记账 API 的自洽，不保证 guest 能读写“已提交”的地址。M1 真机演示计划采用静态映射的测试映像，内存服务仅作为调度/应答练习。
- **guest 指针直接解引用**：`NtKernel` 读写 guest 传入的指针时直接访问当前进程地址空间（guest 与 `wnkernel` 共享同一 Linux 进程地址空间）。这对非法或仅部分可写的缓冲区**不是故障安全的**，可能崩溃会话而不是返回 `STATUS_ACCESS_VIOLATION`；指针探测与安全拷贝（以及信号保护恢复）在 Android 宿主层实现。
- **部分写入失败无回滚**：`NtProtectVirtualMemory` 等处理器若在写回多个输出参数时中途遇到不可写地址，前面的写回或状态修改可能已发生；仅 `NtAllocateVirtualMemory` 做了尽力而为的回滚。M1 测试只覆盖合法输出指针或空指针路径。
- **每 kernel 对象单线程**：`NtKernel::dispatch` 通过 `thread_local` 当前指针把处理器关联回所属内核，声明为不可重入；多 Windows 线程需要后续改造（每线程 dispatch 上下文或显式传递）。
- **句柄空间**：只识别当前进程伪句柄 `-1`（`NtTerminateProcess` 额外接受 0）；真实句柄表、跨进程对象在 M2 引入。
- **信息类与字段覆盖面**：`NtQueryVirtualMemory` 仅支持 MBI 类；`NtQuerySystemInformation` 仅支持 `SystemBasicInformation` 且物理内存字段为占位 0。`NtQueryVirtualMemory` 中的 `MemoryWorkingSetInformation` 等其它类、`NtSetInformationVirtualMemory` 等尚未实现。
- **类型与布局**：M1 所有分配类型均为 `MEM_PRIVATE`，尚未支持 `MEM_IMAGE`/`MEM_MAPPED`/section 视图、`PAGE_WRITECOPY` 实际写时复制、guard page 触发以及 `PAGE_TARGETS_INVALID`/CFG 等属性。
- **平台假设**：`NtKernel` 的寄存器调用约定与 `syscall_table` 的桩解码针对 64 位小端 ARM64；32 位宿主或非 ARM64 目标不在支持范围。服务号冲突/未绑定行为见 [ADR-0005](../adr/0005-dynamic-service-binding.md)。

## 7. 测试覆盖（宿主）

`tests/test_address_space.cpp`（9 个用例）覆盖：自动选基址的最低间隙与粒度对齐、预约后提交拆分、对齐取整规则、非法参数与保护、protect 的拆分/合并/全提交校验/新旧保护、decommit 拆分与合并、release 必须基址且释放后地址复用、空闲查询与越界、自定义页大小与非法配置。

`tests/test_nt_kernel.cpp`（8 个用例）覆盖：按名字注册、绑定后往返（allocate→query→protect→decommit→release）、`NtTerminateProcess` 句柄与退出码、分配/保护错误路径无副作用、`NtQueryVirtualMemory` 类/长度/缓冲区/地址校验、`NtQuerySystemInformation` 基本类与自定义配置、未绑定服务追踪后继续工作。

`tests/test_svc_trap.cpp`（6 个用例）覆盖非 SVC 指令不触碰现场、绑定处理器的调用与 PC 前进、16 位服务号解码与未绑定追踪、处理器返回 `STATUS_NOT_IMPLEMENTED` 的追踪、64 位返回值与跨模块表。合计宿主测试 40 个，CI 在 Linux（GCC/Clang）与 Windows（MSVC）上构建运行；另有 Android NDK `arm64-v8a` 交叉编译 job 验证 `windroid_core` 可编译（不含测试）。

## 8. 后续工作

1. **宿主层（Android）**：实现信号/陷入路径后，把 `TrapFrame` 映射到 `ucontext_t`；为 `AddressSpace` 增加真实后备（`mmap`/`mprotect`，提交即映射清零页的务实策略），并实现安全的 guest 内存读写/探测。
2. **补齐语义**：真实 Windows build 的 `NtQueryVirtualMemory` / `NtQuerySystemInformation` 字段对照；`MEM_IMAGE`/section、`ZeroBits`、guard 页、工作集类、`NtFlushInstructionCache` 等。
3. **线程与多进程**：每线程独立 trap 上下文、句柄表、进程地址空间隔离与 fork 服务器集成（见 [架构文档](../architecture.md) 与 RFC 待办）。
4. **可观测性**：未实现服务、地址冲突、保护变更等的追踪事件统一接入 `SyscallTraceSink` 与日志子系统。
