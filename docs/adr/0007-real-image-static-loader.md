# ADR-0007：真实 Windows 镜像的静态加载验证（API Set、转发导出、重定位与 IAT 修复）

- 状态：已接受并实现（2027-01-01）；v0.6.0 的真实执行路径由 [ADR-0008](0008-real-cmd-execution.md) 补充，本 ADR 的 `RealModuleLoader`/`ApiSetMap` 继续作为加载基础，`wrealimage` 工具仍只做静态验证。
- 决策者：WinDroid 核心团队
- 相关：[ADR-0005](0005-dynamic-service-binding.md)、[ADR-0006](0006-gate-stub-rewrite.md)、[真实 Windows 镜像验证](../research/real-windows-images.md)

## 背景

`wnpe` 已能加载并执行自制 ARM64 PE，`wnrealntdll` 已能改写并调用真实 `ntdll.dll` 的门控桩，但真实 Windows 程序（例如 `cmd.exe`）的导入并不直接指向 `ntdll`：它们大量依赖 API Set 契约名（`api-ms-win-*`、`ext-ms-win-*`）、转发导出、基址冲突下的重定位以及 `apisetschema.dll` 中的映射表。M2 的下一步是先证明**真实镜像的静态加载闭包**能够被正确解析和修复，再谈执行。

## 决策

在 `windroid_core` 中新增可移植的 API Set 解析器（`ApiSetMap`）与静态镜像加载器（`RealModuleLoader`），并提供宿主工具 `host/wrealimage` 与可选的 Android 第五阶段探针 `libwrealimage_exec.so`。加载器只做解析、映射记账、重定位与 IAT 修复/校验，**不执行任何真实 Windows 映像的代码**。

### API Set（`apisetschema.dll` v6）

- 只读解析 `.apiset` 节：7 个 `uint32` 头部（Version=6、Size、Flags、Count、EntryOffset、HashOffset、HashFactor）、每个条目 24 字节、每个值项 20 字节；字符串为 NUL 结尾的 UTF-16LE，位于命名空间末尾，边界按 `Size` 严格校验。
- 精确匹配优先；否则按“去掉末尾版本段、同主/次版本且构建号 ≥ 请求值中的最小值”回退。
- 值项中 `NameOffset == 0` 表示宿主即目标模块；`NameLength/ValueLength == 0` 表示该值项为空（无宿主占位项）或宿主即 API Set 自身，均视为合法。
- 多值条目支持**调用方感知的二级重定向**：`values[i].name` 与发起导入的模块名（或转发导出的所属模块）匹配时选该值项的宿主，否则选首个值项。这是 `kernel32.dll` 的转发导出（如 `DeleteProcThreadAttributeList` 经 `api-ms-win-core-processthreads-l1-1-0` 又回到 `kernel32.dll`）能正确落到 `kernelbase.dll` 的关键。
- 缓存键为“规范化后的 API Set 名 + 调用方模块名”，避免不同调用方拿到错误宿主。

### 静态加载器（`RealModuleLoader`）

- `load(root_path, options)` / `resolve_forwarder` 的流程：解析根镜像 → 逐模块解析导入表与延迟导入表 → API Set 映射 → 模块名规范化（小写、补 `.dll`）→ 按需在目录中加载闭包 → 分配基址并应用 `IMAGE_REL_BASED_DIR64`（类型 10）重定位（修复跨模块指针；首选基址冲突或已占用时按页对齐放置新基址，不可重定位时报错）→ 解析转发导出（限制最大深度，检测循环）→ 对每个 IAT 槽写入目标地址 → 统计并校验 IAT 槽与预期一致。
- 延迟导入默认只解析并报告（`--resolve-delay` 才强制解析其真实依赖）。零符号的延迟导入描述符（如 `msvcp_win.dll` 中指向 `api-ms-win-core-winrt-error-l1-1-1.dll` 的占位项）合法，视作空延迟导入跳过。
- 严格校验：PE 魔数、节表、导入/延迟导入目录、API Set 字符串、序号导入；对导入符号缺失、API Set 无法映射、转发循环、不可重定位等返回结构化 `RealLoadError`。
- 限制与边界：不执行镜像代码，不构建 PEB/TEB/`KUSER_SHARED_DATA`，不处理 TLS、异常展开、资源、安全目录与 Win32k；不处理 `wnrealntdll` 的 `x8=18` 门控改写（那是执行期机制，属于 ADR-0006）。加载结果只证明“真实 `cmd.exe` 的模块图、重定位与 IAT 在结构上被正确解析和修复”。

## 验证

- 宿主单元测试：`tests/test_pe_loader.cpp`、`tests/test_api_set.cpp`、`tests/test_real_loader.cpp`（共享夹具 `tests/loader_fixture.hpp`：合成 API Set、二级重定向、多跳转发、循环检测、基址冲突重定位、IAT 不匹配、错误恢复），总计 143 项测试在 Linux GCC/Clang 与 Windows MSVC 通过。
- 真实镜像（本机，不入库）：用户自备的 Windows 11 ARM64 build 26300.9457 `System32` 目录。`wrealimage` 对 `cmd.exe` 的静态加载闭包为 5 个模块（`cmd.exe`、`ucrtbase.dll`、`ntdll.dll`、`kernelbase.dll`、`kernel32.dll`），2439 个导入、60 个转发导入，2439 个 IAT 槽全部校验通过、0 不匹配；API Set 表 984 条；`user32.dll` 闭包 9 个模块、4296 个导入、0 不匹配；`win32u.dll` 闭包亦通过。宿主证据见 `docs/evidence/real-image-loader-host.txt`、`real-image-loader-user32-host.txt`、`real-image-loader-win32u-host.txt`。
- 真机验证：APK v0.5.0 在 HONOR BKQ-AN00（Android 17 / API 37）普通 App 域的五阶段探针中，第五阶段 `wrealimage` 对 App 私有目录临时放入的 6 个用户自备文件（`cmd.exe`、`apisetschema.dll`、`ucrtbase.dll`、`ntdll.dll`、`kernelbase.dll`、`kernel32.dll`）输出 `root: cmd.exe status: LOADED`、`modules: 5 total_imports: 2439 forwarders_followed: 60 iat_slots_verified: 2439 iat_mismatches: 0`、`result: PASS`；五阶段合计 66/66。报告见 `docs/evidence/app-domain-real-image-loader-honor-bkq-an00.txt`；真实样本测试后已从设备 App 目录移除，未入库、未随 APK 分发。

## 后果

- 真实镜像的“API Set + 转发 + 重定位 + IAT”静态加载路径已验证；不改变现有 `wnpe`/`wnrealntdll` 的行为，也**不宣称** `cmd.exe` 或任何真实 Windows 程序可运行。
- 尚未解决：PEB/TEB、`KUSER_SHARED_DATA`、执行真实入口点、Win32 子系统、延迟导入真实宿主、`win32u` 服务桩和更多系统 DLL 的运行时闭包。下一步是让真实 `cmd.exe` 的镜像映射与导入修复接入执行路径，并在用户自备系统镜像的前提下逐步补齐缺失结构。
