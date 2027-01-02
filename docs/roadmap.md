# 路线图（Roadmap）

> 文档不承诺日历日期；每个里程碑用**可复现的退出标准**定义“完成”。
> 当前阶段：**v0.7.0（2027-01-01）——在 v0.6.0 M2 真机里程碑（70/70）之上加入用户自备 `.wdimg` 精简镜像的工具与 App 内校验导入**：清空样本后 47/47，经系统文件选择器导入 `cmd-core` 镜像后自动重跑为 70/70，故意损坏的镜像被拒绝且保留旧树。当前仍是**受控研究原型**；`cmd-core` 只是当前已验证的精简配置，**不是完整的 Windows 镜像展开或系统启动**。下一步转向真实镜像完整展开、启动链（`smss`/`csrss`/`wininit` 等）与通用子系统适配。
> 分支状态（2027-01-02，`bringup/smss-real-image` 实验分支）：在 v0.7.0 基线上做实验性真实镜像 `smss.exe` 启动探索；真实启动链**未完成**、不属于 v0.7.0，M3 仍是部分基础落地。当前无离线 Hive 解析器、无 `NtEnumerateKey`；真实探针路径的注册表仍是宿主侧合成/固定查询，可单测的内存注册表服务已另行入库但尚未接入真实探针（见 [NT 接口台账](research/nt-interface-ledger.md)）。线程运行时与进程创建是前置缺口（见 [线程池路径与启动阻塞点](research/threadpool-path.md)）。`WN_SYNC_TP`、`WN_BYPASS_SMSS_INIT` 是诊断捷径，非生产功能。
> 状态标记：`[x]` 已完成 · `[~]` 进行中（含已达成退出标准但仍有后续工程）· `[ ]` 未开始 · `?` 待真机验证。

## M0 · 架构与基石

目标：把“可协作的工程骨架”和“可验证的基础假设”立起来。

- [x] 可行性调研与路线比较
- [x] 架构文档、9 个 ADR（0001–0009）、社区协作规范与模板
- [x] GitHub 仓库、CI（Ubuntu GCC/Clang + Windows MSVC + Ubuntu arm64 原生探针）、议题与社区模板
- [x] 核心模块：PE32+/API Set/真实镜像加载器、ARM64 服务桩扫描/门控改写、按名字注册与按 SSN 绑定的系统调用表、完整单元测试（v0.7.0 时点 154 项；当前实验分支工作树 188，2027-01-02 重建二进制 188/188 快照，数量以 [NT 接口台账](research/nt-interface-ledger.md) 为准）
- [~] 真实手机兼容性矩阵：已在 HONOR BKQ-AN00（Android 17 / API 37，4 KiB 内核页但要求 ELF 16 KiB 对齐）验证 App 域 **70/70**（v0.6.0，含用户自备真实 Windows 树）；更多 SoC/厂商/Android 版本待补
- [x] 真实 Windows Arm 镜像验证：Windows 11 ARM64 build 26300.9457 的 `ntdll`（2509 命名导出 / 979 服务桩 / 489 唯一 SSN）与 `win32u`（1552 / 1499 / 1499）全部 16 字节对齐；详见 [真实镜像验证](research/real-windows-images.md)。扩大系统 build 与版本范围仍待做
- [x] Android NDK `arm64-v8a` 交叉编译六个原生探针与 APK
- [ ] “前台 Service + 共享内存 + 通用 native 会话进程”空壳演示

**退出标准**：新贡献者按 README/CONTRIBUTING 能跑通全部测试；CI 绿；真机空壳演示有日志；架构通过外审。→ **CI/测试/真机探针已满足，通用 Service 空壳仍待做。**

## M1 · 最小用户态内核（真机从 0 到 1）

目标：在真实 ARM64 手机上演示“guest 执行 `svc` → 用户态内核应答”。

- [x] seccomp `RET_TRAP` → `SIGSYS` → `ucontext`/`TrapFrame` 分派、备用信号栈、寄存器与 PC 写回：`wnprobe`、`wnkernel` 在 Linux arm64 CI 与真机 App 域验证（14 项链路检查）
- [x] `NtKernel` 服务注册/绑定、虚拟内存、对象/句柄、等待同步、区段、文件与统一 `NtClose`（v0.2.0，20 项内核检查）
- [x] 最小 ARM64 PE 在真机由 `wnpe` 加载、重定位、修复 IAT、进入 entry 并写出 `C:\windroid-hello.txt` 后正常退出（v0.3.0，13 项）
- [x] 真实 `ntdll.dll` 的加载、内存改写 979 个服务槽为门控桩、绑定真实 SSN 并执行自制 `hello_real.exe` 经门控桩驱动内核（v0.4.0，18 项）
- [x] 真实 `cmd.exe` 闭包的 API Set / 转发导出 / 重定位 / IAT 静态加载验证（v0.5.0，1 项）
- [x] 可安装 Android 探针 APK、免 Gradle 构建、GitHub Actions 产物上传、16 KiB ELF/zip 对齐

**退出标准**：真实 ARM64 手机可重复演示自制 hello-world PE 经 `svc` 得到内核应答并正常退出，日志可定位未实现服务号，core 单测在 CI 通过。→ **已达成（2027-01-01，v0.3.0/v0.4.0）。**

## M2 · 加载器与基本 NT 调用（v0.6.0 里程碑已达成）

目标：让**真实微软 `ntdll` + `cmd.exe`** 跑起来。

- [x] 映射真实加载器闭包并构造最小 PEB/TEB/`KUSER_SHARED_DATA`/`RTL_USER_PROCESS_PARAMETERS`/LDR 表；加载真实 `locale.nls`，建立 KnownDlls 区段、文件与 MUI 资源路径；对象/文件/区段/系统信息的通用、精确到 PE 结构与用户态加载器实际消费格式的实现。
- [x] 进入真实 `LdrInitializeThunk` → `LdrpInitialize` 路径完成 `cmd.exe` 的 DLL 解析与初始化；在真机进程内执行真实 `cmd.exe /c ver` 与 `/c dir C:\` 并正常退出，`ntdll` 初始化无未处理异常。
- [x] 真实结果校验：`Microsoft Windows [Version 10.0.26300.0]`、437 字节 `C:\` 目录列表（卷标 `WinDroid`）；App 域 70/70，报告与截图见 [evidence](evidence/README.md)。
- [x] 宿主 arm64 探针 `wnrealinit`（宿主内存页后备、宿主目录文件后端、Peb/Teb、NLS/MUI、KnownDlls/区段物化、用户态加载器执行与验证、可选研究诊断开关）封装进 App 第六阶段。
- [x] 文件与卷扩展：`NtQueryDirectoryFileEx`、`NtQueryAttributesFile`、`NtQueryFullAttributesFile`、`NtQueryVolumeInformationFile`、`NtSetInformationFile`（位置/删除/重命名）、`NtQueryInformationFile` 多类、真实 `FILE_FS_*` 信息布局与内存页视图。核心单测 154 项（v0.6.0/v0.7.0 时点；当前实验分支 188，2027-01-02 重建二进制 188/188 快照，见 [NT 接口台账](research/nt-interface-ledger.md)）。
- [x] `NtKernel` 真实宿主页后备 `VirtualMemoryBackend`/`GuestMemory`、内存页 `munmap/mprotect` 镜像、SIGSYS 嵌套分派与 `NtContinue`/CONTEXT 恢复；Windows 语义本轮路径已覆盖内存/同步/文件/区段/合成注册表查询/系统与进程查询等 40 个绑定处理器（v0.6.0 时点；当前实验分支内置核心 30 个、宿主共注册 64 个服务名，见 [NT 接口台账](research/nt-interface-ledger.md)）。
- [~] 区段与文件服务已通用化到真机执行所需程度；剩余通用项：完整 `MEM_IMAGE`/写时复制/控制区、全量 `NtQueryVirtualMemory` 类、异步 I/O、锁与 oplock、重解析点/ACL 等。
- [ ] 交互式控制台/CSR：当前 `wnrealinit` 通过 `/c` 命令重定向到 `C:\` 文件与宿主侧最小垫片验证内置命令输出，尚无真实 console/CSR/ConDrv 与交互输入输出。
- [ ] 通用线程/多进程：`NtCreateThreadEx`/完整 `NtCreateProcessEx`/APC/异常分发/TLS、fork 服务器最小版；当前真实 `cmd.exe` 路径在单研究探针线程中运行。
- [ ] 把 `wnrealinit` 的沙盒直接服务（目录、NLS、注册表/配置、资源、CLI 垫片等）系统化为可复用的用户态子系统，支持任意 Windows ARM64 CLI 程序而不仅当前验证的 `cmd.exe` 内置命令。
- [ ] 扩大真实二进制执行范围（更多 `cmd.exe` 命令、PowerShell/其它 CLI、多进程管道与作业）并建立回归矩阵。

**退出标准**：原版 `cmd.exe` 在真实手机上启动，执行 `ver`、`dir C:\`，正常退出；`ntdll` 初始化不报未处理异常。→ **2027-01-01 在 HONOR BKQ-AN00 v0.6.0 达成；证据见 [evidence](evidence/README.md)。** 达成范围与限制见 [ADR-0008](adr/0008-real-cmd-execution.md)，不等同于完整通用运行时。

## M3 · 文件系统、注册表与多进程（部分基础已落地）

- [~] v0.7.0 用户自备镜像打包/导入：`tools/windroid_image.py` 与 App `ImageImporter` 仅支持 `windroid-image/1`、ARM64、精确 8 文件 `cmd-core` 白名单；清空后真机导入 → 70/70，损坏镜像拒绝且保留旧树（[ADR-0009](adr/0009-slim-image-import.md)）。**尚不支持**直接读取/展开真实 WIM/ESD/ISO、完整系统树、注册表配置单元/驱动/启动文件或其它 profile；不得把此阶段描述为通用镜像展开。
- [ ] 真实 Windows 镜像完整展开与安装布局：合法读取 WIM/ESD/ISO（或明确的双阶段宿主机展开工具），完整 `Windows/System32`、`WinSxS`、`SysWOW64`、驱动/配置单元、`System32\config`、`Boot`/`EFI` 等；保持清单校验与原子替换，大文件与手机存储约束另行设计。
- [~] `C:\` 宿主目录映射/文件后端已用于本轮；通用只读镜像层 + 可写覆盖层、`Z:\` 宿主目录映射、大小写不敏感与共享锁仍待补齐
- [ ] 离线注册表 Hive 解析（`SYSTEM`/`SOFTWARE`/`SAM`/`SECURITY`/`DEFAULT` 与用户 `NTUSER.DAT`）：**尚未实现**；当前树无 `RegistryHive` 解析器，也无 `NtEnumerateKey` 处理器。真实探针路径的能力仅是 `wnrealinit` 内针对加载器/`cmd.exe` 的合成/固定注册表查询（`NtOpenKey`/`NtQueryValueKey` 等，写入不持久化）；实验分支已另行入库可单测的内存键树/注册表服务代码（`include/windroid/registry.hpp`、`src/registry_*.cpp`），但尚未接入 `NtKernel`/`wnrealinit` 的真实探针路由，仍不读 Hive（以当前树与 [NT 接口台账](research/nt-interface-ledger.md) 为准，见 [注册表子系统研究](research/registry-subsystem.md)）。写日志/覆盖层、`regedit` 可视化仍待做。设计目标见 [架构 §5.8](architecture.md)
- [ ] 对象命名空间、跨进程句柄、session 共享对象表；多进程控制台程序
- [~] 系统信息服务已覆盖本轮 `cmd.exe` 所需的查询；`NtQuerySystemInformation` `Process`/`Thread` 等余项按需补齐
- [ ] 子进程环境、当前目录、标准句柄继承
- [ ] 线程运行时与进程创建（M3 前置缺口）：核心目前只跟踪一个 guest 线程；`NtWaitForSingleObject` 不阻塞（只在对象已置信号时成功），`NtWaitForMultipleObjects` 等待多于 1 个对象未实现，`NtDelayExecution` 未注册；未修改的 `smss.exe` 止于 `NtCreateUserProcess` 返回 `STATUS_NOT_IMPLEMENTED`（无该处理器）。`WN_SYNC_TP` 只是单宿主线程同步回调诊断，不是线程池实现（见 [线程池路径与启动阻塞点](research/threadpool-path.md)）

**退出标准**：同时启动多个控制台程序并通过命名对象/管道通信；注册表编辑器可读；重启后覆盖层恢复。

## M4 · 用户态启动链与 ALPC

- [ ] 最小 ALPC（端口、连接、消息、属性）与命名端口对象
- [ ] 启动 `smss`/`csrss`/`wininit`/`services`/`lsass` 的最小路径（实验分支仅开始 `smss` 探索，**未完成**；不属于 v0.7.0，见 [线程池路径与启动阻塞点](research/threadpool-path.md)）
- [ ] RPC/COM 底座最小路径、WNF、事件日志、电源、时区等基础查询
- [ ] 完整 CSR/ConDrv 控制台消息与交互式标准 I/O

**退出标准**：`services`/SCM 能启动，`sc query` 有输出；至少一个依赖 ALPC/RPC 的 Windows 系统组件稳定运行。

## M5 · 图形、桌面与输入

- [ ] Win32k 等价层：窗口/消息/菜单/输入/剪贴板；GDI DC/绘制/字体
- [ ] DWM/DComp 合成最小路径；Android 帧缓冲共享内存 + 脏矩形；触摸/键盘/IME/手柄
- [ ] dxgk ↔ UMD ↔ GPU 侧车（Vulkan）；WARP 软件渲染兜底
- [ ] 桌面外壳（优先 Windows 自带 Explorer 或经评估的最小替代）与常用对话框
- [ ] 音频输出侧车最小版

**退出标准**：真实手机上显示桌面；记事本可新建、输入（含中文 IME）、保存；画笔/资源管理器可打开；旋转/分辨率变化不崩溃。

## M6 · 实用兼容性与发布

- [ ] x64/x86 经 Prism：识别其 NT 语义依赖并补齐
- [ ] .NET、MSI、常见压缩/办公/浏览器类程序按社区清单逐项验证
- [ ] 网络（AFD）、剪贴板、多窗口、打印等
- [ ] 性能与内存优化；本地、明示同意的日志/崩溃上报
- [ ] 合规发布：正式 APK 签名、隐私说明、已知不支持清单、许可证与来源说明

**退出标准**：公开的“已验证程序清单”全部可复现；有可安装的发布 APK 与完整用户文档；安全提示与已知限制显式声明。

## 横向工作流（贯穿所有阶段）

- **文档**：每个 RFC 定稿后更新架构/ADR；兼容矩阵按 build 维护。
- **测试**：core 先测后用；设备相关功能必须有真机日志/截图作为验收证据；任何探针检查数变化同步更新 App 与文档。
- **社区**：每完成一个里程碑整理一批 `good first issue`；每月（或每个版本）公开 changelog。
- **安全**：SECURITY.md 与威胁模型同步更新；不引入会静默提升权限/绕过沙箱的设计。
