# 研究笔记索引（experimental）

本目录保存实验分支（`bringup/smss-real-image`）与早期里程碑的研究报告、设计提案和静态台账。它们是**时点快照或提案，不是发布声明**：当前已发布主线仍是 v0.7.0（`f0c56d1`）；真实 `smss.exe` 启动仅在实验分支探索且**未完成**，不属于 v0.7.0。

> 读前须知：本目录的报告各自标注了基线提交与状态。接口清单/处理器数量以生成的 [NT 接口台账](nt-interface-ledger.md) 为准；能力边界以根 [README](../../README.md) 与 [证据索引](../evidence/README.md) 为准。历史发布证据（v0.6.0/v0.7.0 的真实 `cmd.exe`）见 [docs/evidence/README.md](../evidence/README.md)。

| 文档 | 日期 / 基线 | 类型与状态 | 内容摘要 |
| --- | --- | --- | --- |
| [memory-model.md](memory-model.md) | M1（v0.1.0 时期） | 已实现语义记录（历史） | 记录 M1 `AddressSpace` 与首批内存 NT 处理器的已实现语义、与 Windows 文档语义差异及后续真实页后备的边界；当时为纯记账模型。 |
| [real-windows-images.md](real-windows-images.md) | 2027-01-01，样本 build 26300.9457 | 已验证的只读结构扫描 | 对用户自备真实 Windows 11 ARM64 镜像的 `ntdll.dll`/`win32u.dll`/`kernel32.dll`/`KernelBase.dll`/`cmd.exe` 做导出/服务桩扫描与加载器解析校准；结论为结构可解析、服务桩可改写，**不涉及执行原版镜像**。原始输出见 [docs/evidence/real-image-scan-windows11-26300.9457.txt](../evidence/real-image-scan-windows11-26300.9457.txt)。 |
| [registry-subsystem.md](registry-subsystem.md) | 2027-01-02，基线 `4c79bcd` | 设计提案 + 现状盘点（只读分析，未改代码） | 盘点 `wnrealinit` 内嵌的合成注册表，提出拆分为 `RegistryKeyTree` + `RegistryServices`（内存键树、句柄表、NT ABI、启动配置）；明确记录“无 `RegistryHive`/离线 Hive 解析器、无 `NtEnumerateKey`、无 Hive 文件读写”，并在 §1.4 列出当时文档中的不实/过时表述。该文是设计提案（非实现声明）；提案的 P0 最小切片仅为内存键树（不读 Hive）。实验分支已另行提交可单测的内存注册表服务/键树代码，但尚未接入真实探针的注册表路由；以当前树与台账为准。 |
| [nt-interface-ledger.md](nt-interface-ledger.md) | 2027-01-02，基线 `4c79bcd`，由工作树生成 | 自动生成台账（证据分级） | 由 [tools/nt_interface_ledger.py](../../tools/nt_interface_ledger.py) 生成：列出已注册 NT 服务、handler 位置、测试定位与实现状态（implemented-for-tested-paths / partial / synthetic-research-only / host-overlay）。台账快照记录 30 个内置核心服务名、共 64 个注册服务名、166 项 `WD_TEST` 定义与 166/166 测试结果；审计时当前工作树仍为 30/64，但静态 `WD_TEST` 已增至 188 项（18 个测试文件），本机重建二进制 188/188 通过（2027-01-02）。**注册表工作正在并行落地，数量以重新生成的台账与实际运行为准**。 |
| [threadpool-path.md](threadpool-path.md) | 2027-01-02，基线 `4c79bcd`（引用源文件当时未变） | 研究笔记（只读分析；未应用代码改动） | 说明真实 ARM64 Windows 线程池需要哪些宿主/内核 substrate；指出 `WN_SYNC_TP=1` 只是**单宿主线程同步回调的诊断**（改写 `TpPostWork`/`TpWaitForWork`），不是线程池实现；未修改 `smss.exe` 在 `NtCreateUserProcess`（SSN `0xd1`）收到 `STATUS_NOT_IMPLEMENTED`，缺口在进程创建而非线程池。 |
| [smss-boot-map.md](smss-boot-map.md) | 2027-01-02，基线 `4c79bcd`/`11eea1f` | 分析报告（只读，**未重新运行探针、不声称启动成功**） | 从真实 `smss.exe` 失败点向后映射启动依赖链：`WN_SYNC_TP=1` 下真实 `smss` 执行 486 次 NT 调用，最后一个成功调用是事件 476 `NtAllocateVirtualMemoryEx`，事件 477 `NtCreateUserProcess` → `0xC0000002`（未注册）；失败调用是 `SmpStartCsr` 启动第二个 `smss.exe` 实例。列出后续依赖（注册表枚举/查询、进程与线程创建、ALPC/CSR 等）与证据出处；trace 原始日志在仓库外，报告只记录派生事实。 |
| [process-creation.md](process-creation.md) | 2027-01-02，基线 `4c79bcd`（分析期间树已推进至 `63ae545`） | 分析报告（只读，**未重新运行探针、未改代码、不声称启动成功**） | 精确解码事件 477 `NtCreateUserProcess`：11 个参数（含 3 个栈参数）、`PS_CREATE_INFO`（Size=0x58、State=0、InitFlags=4）与 5 项 `PS_ATTRIBUTE_LIST`（TotalLength=0xa8：ClientId/ImageInfo 为输出，ImageName/StdHandleInfo/ProtectionLevel 为输入），并按 ntdll `RtlCreateUserProcessEx` 内部 `0x1110d0` 的构造逻辑核对每一字段与 `ProcessFlags=0x1c4`/`ThreadFlags=1` 的来源；以镜像路径/命令行字节长度（0x38/0x5e）及两个继承的 section 句柄（`0x10000008`、`0x10000004`）证明被创建的是**第二个 `smss.exe` 子实例**（命令行 `C:\Windows\System32\smss.exe 10000008 10000004 `），不是 `csrss.exe`；给出 `NtCreateUserProcess` 必须读写的完整契约、真实成功所需的进程/地址空间/线程/handle substrate、合成 ack 能证明与不能证明什么、事件 477 成功后按序出现的 5 个阻塞点，以及可并行的模块级工作包 P0–P6（对齐 `smss-boot-map.md` WP1–WP8）。 |

## 状态判定

- **已验证/factual**：`real-windows-images.md` 的结构扫描可在本机用 `wrealinspect` 复现；`nt-interface-ledger.md` 由生成器从当前树扫描得到（测试计数是定位器而非覆盖率）。
- **研究/提案**：`registry-subsystem.md`、`threadpool-path.md`、`smss-boot-map.md` 描述的是缺口、设计与启动阻塞点，**不代表功能已交付**；其中代码改动由对应所有者另行落地。
- **实验边界**：`WN_SYNC_TP`、`WN_BYPASS_SMSS_INIT` 是无样本/探针诊断用的非生产环境开关，不是产品功能；真实 `smss.exe` 启动尚未完成，不能据此宣称通用 Windows 启动或兼容。
