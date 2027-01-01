# ADR-0006：真实 ntdll 服务桩的内存门控改写入

- 状态：已接受（Accepted，受控原型）
- 日期：2027-01-01
- 相关：[架构设计 §5.2](../architecture.md) · [真实镜像验证](../research/real-windows-images.md) · 代码：[gate_stub.hpp](../../include/windroid/gate_stub.hpp) · [gate_stub.cpp](../../src/gate_stub.cpp) · 探针：[wnrealntdll.cpp](../../host/src/wnrealntdll.cpp)

## 背景

`host/wnpe`（v0.3.0）使用的合成 `ntdll.dll` 导出桩是一个门控 16 字节槽：guest 先设置 `x8=18` 再执行 `svc #ssn; ret`，进程只 TRAP Linux syscall 18（`__NR_lookup_dcookie`）。真实 Windows 11 ARM64 `ntdll.dll` 的服务桩则是 16 字节对齐的 `svc #imm16; ret` 加 8 字节零填充，**不设置 `x8`**；seccomp-BPF 既不能读 `x8` 之外的指令立即数，也不能按 PC 过滤（`SECCOMP_RET_TRAP` 只能产生 `SIGSYS`，不能在其中选择指令）。因此在保持“只 TRAP Linux syscall 18”这一 zygote 继承策略友好的前提下，原版服务桩无法直接触发可区分的陷阱。

## 决策

对**用户自备的真实 `ntdll.dll` 镜像做进程内、内存中的门控改写**，落盘文件不改动：

1. `scan_service_stubs` 解析 PE 导出表，只接受严格 16 字节对齐、`svc #imm16` 后紧跟 `ret`、剩余 8 字节为零的槽位；逐个导出名收集 `(rva, ssn)`。
2. 映射可执行镜像前，在可写内存副本中把每个唯一槽位改写为 16 字节的门控桩：`mov w8, #18; svc #ssn; ret` 加零填充（`apply_gate_rewrites`）。`Nt*`/`Zw*` 别名经常共享同一个 `rva` 与同一个 `ssn`；同一轮中再次遇到已改写且 `ssn` 相同的槽位时按“已处理”计数，同一 `rva` 出现不同 `ssn` 则拒绝改写该项。函数是幂等的：对已改写镜像再次调用会跳过全部槽位。
3. 只绑定 `NtKernel` 实际提供且有访问地处理的 26 个 NT 服务；未绑定服务的门控槽会进入 `SIGSYS` 并由未绑定处理器返回 `STATUS_NOT_IMPLEMENTED`（不是透明透传）。
4. `wnrealntdll` 在 App 私有进程内验证：加载真实 `ntdll.dll`（`0x180000000`），扫描 979 个服务槽（489 个唯一 SSN），全部改写成功（`requested=979 patched=979 skipped=0`），再加载自制 `hello_real.exe`（`0x140001000`）经其导入表调用改名后的真实 `ntdll` 桩，4 次 `svc` 的 SSN 取自镜像本身：`NtCreateFile=0x55`、`NtWriteFile=0x8`、`NtClose=0xf`、`NtTerminateProcess=0x2c`。
5. 真实 `ntdll.dll` 从不进入仓库、CI 或 APK；CI 中 `wnrealntdll` 在未提供文件时输出 `SKIP` 并以 0 退出。

## 后果

**正面**

- 真实微软 `ntdll.dll` 的服务桩代码第一次在 Android 真机普通 App 进程内被加载、改写并执行，经 `x8=18` seccomp/SIGSYS 链路进入 `NtKernel`；真机 `wnrealntdll` 18/18 通过，APK 四阶段合计 65/65。
- 不需要 root、不需要修改系统属性、不需要放宽 seccomp 到所有 syscall；只拦截一个几乎不用的 Linux syscall 号。
- 校准了真实镜像的别名语义：`Nt*`/`Zw*` 共享槽位（979 个导出名对应 489 个唯一 SSN/槽位 + 一个 `RtlGetNativeSystemInformation` 共享槽位），改写逻辑对别名安全且可重复执行。

**代价与限制**

- 这是一项**受控原型**：依赖服务桩严格符合 16 字节 `svc; ret; 零填充` 形态；若未来 build 改变桩形态或 `ntdll` 使用 `svc` 以外的陷入方式，扫描/改写的覆盖范围需要在真机镜像上重新验证（`wrealinspect` 可做静态盘点）。
- 只改写 `ntdll.dll` 的 `svc` 槽，不改写 `win32u.dll` 的 1499 个用户态图形服务桩，也不提供 `kernel32`/`KernelBase` 转发、API Set、PEB/TEB、TEB 栈、重定位或真正的 DLL 加载器；真实 `ntdll` 的非服务桩代码（如 `Rtl*`、加载器）尚未执行。
- 仍只 TRAP Linux syscall 18；未绑定服务的编号虽可被捕获，但会返回 `STATUS_NOT_IMPLEMENTED`，真实 `Nt*` 服务的完整参数语义、对象引用计数、等待/ALTERABLE 状态和进程/线程模型仍在 M2。
- 真实程序若直接内联 `svc` 或使用自己的副本/不同的 syscall stub 形态，不会经过改写，需另行处理。

## 备选方案（未采纳）

- **增加 seccomp 规则去 TRAP 所有 `svc` 编号**：会与 Android zygote 的既有 syscall 策略冲突、扩大拦截面并可能干扰普通系统调用；被本次否决。
- **在 `SIGSYS` 处理器里向前检查 `svc` 指令**：只能对已经触发的陷阱做检查；没有可区分的 seccomp 门控时无法保证只在 guest 服务桩上触发，也无法区分普通 Linux `svc`。被否决。
- **硬件调试/断点或 ptrace 拦截**：普通 App 无法对自身设置硬件断点覆盖大量桩，ptrace 受 SELinux/可调试性限制；被否决。

## 验证

- 宿主：`tests/test_gate_stub.cpp`（门控桩编码/改写、别名共享槽位只改写一次且 979 项按导出名全部计数、同槽位不同 SSN 冲突被跳过、幂等）。
- 真机：HONOR BKQ-AN00（Android 17 / API 37，`dev.windroid.app` v0.4.0），`docs/evidence/app-domain-real-ntdll-honor-bkq-an00.txt`，`result=PASS checks=65 failures=0 exit=0`。
