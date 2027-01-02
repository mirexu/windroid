# 真机验证证据

这里保存 WinDroid 探针在真实 Android 设备上的原始运行结果，供复查与回归对比。

> 说明（2027-01-02）：以下均为已发布版本的历史真机证据（最新为 v0.7.0）。当前 `bringup/smss-real-image` 实验分支的真实 `smss.exe` 启动**尚未完成**，不属于 v0.7.0；本文件不声称这些二进制/测试结果覆盖了实验分支。实验分支当前接口与测试数量以 [NT 接口台账](../research/nt-interface-ledger.md) 为准，研究笔记见[索引](../research/README.md)。

## 2027-01-01 · HONOR BKQ-AN00 · Android 17 / API 37 · v0.7.0（用户自备精简镜像经 SAF 校验导入：47/47 → 70/70；损坏镜像被拒绝）

| 项目 | 结果 |
| --- | --- |
| 测试包 | `dev.windroid.app`，debug 签名，versionCode 7 / versionName 0.7.0，minSdk 29 / targetSdk 34，arm64-v8a；29,942,713 字节，SHA-256 `0c03a9c3d519298760eae59af8debcfe41a53a80c88d50e21710d2838dbdb680`。 |
| 清空 | `adb install -r` 后 `force-stop`；通过 `run-as dev.windroid.app` 删除旧 `files/root`、staging/backup、`files/image-summary.txt`、旧报告及用户样本诊断文件；确认 `files/` 空。此后没有 `run-as` 复制任何 DLL/EXE 进私有目录。 |
| 导入前 | 冷启动 App，自动探针 `result=PASS checks=47 failures=0 exit=0 elapsedMs=416`；stage 4/5/6 因缺可选样本 SKIP；界面显示 v0.7.0、`47 项检查全部通过` 与“Windows 镜像 未导入”。截图 [`windroid-image-before-import-v070-honor-bkq-an00.png`](windroid-image-before-import-v070-honor-bkq-an00.png)（1256×2760，374,229 字节）。 |
| 用户自备文件 | Windows 11 ARM64 build 26300.9457；本阶段 `.wdimg` 只含 `cmd-core` 8 文件：`Windows/System32/{cmd.exe,ntdll.dll,kernelbase.dll,kernel32.dll,ucrtbase.dll,apisetschema.dll,locale.nls}` 与 `Windows/System32/en-US/cmd.exe.mui`。原始大小合计 **17,012,408 字节**；未提交到仓库/APK/CI。 |
| 精简容器 | `python tools/windroid_image.py pack <user-tree> -o windroid-cmd-core.wdimg --profile cmd-core`；`windroid-image/1`，ARM64，`manifest.json`+8 文件，DEFLATE；**6,240,043 字节**，SHA-256 `d0125362dc2a1579286ae481ec12f79ba75f09e10d4969982ca979f4006550b9`。它只是本项目白名单 ZIP 容器，不是微软 WIM/ESD，也不是完整系统展开。 |
| 真机导入 | 把 `.wdimg` `adb push` 到 `/sdcard/Download/`；App 按钮打开 Android DocumentsUI，搜索并选中 `windroid-cmd-core.wdimg`。App 在后台流式校验清单、精确路径、大小、ZIP CRC 与 SHA-256；全部通过后替换 `files/root/`。界面状态变为“Windows 镜像 已就绪 / 精简镜像 cmd-core · 8 个文件 · 17,012,408 字节 · 导入于 2027-01-01 18:12:09”，并自动重跑。 |
| 导入后探针 | `result=PASS checks=70 failures=0 exit=0 elapsedMs=1416`，报告时间 `2027-01-01 18:12:10`；无镜像时跳过的第四/五/六阶段现为 18/1/4 项 PASS，合计 14+20+13+18+1+4=70。真实第六阶段 `invocations=1531 events=1531 continuations=1 bad_outcomes=0 bad_traps=0 crash_signal=0`、退出码 0，`ver` 仍输出 `Microsoft Windows [Version 10.0.26300.0]`，`dir C:\` 仍为 437 字节目录列表。 |
| 持久化检查 | `run-as ... ls -lR files/root` 仅见 8 个导入文件、`Windows`/`en-US` 目录及检测生成的 `windroid-ver.txt`（44 字节）、`windroid-dir.txt`（437 字节）；无手工拷贝样本的残留。`files/image-summary.txt` 共 91 字节，UTF-8 摘要与界面一致。 |
| 负向真机验证 | 同一镜像副本倒数第 4096 字节 XOR `0x5A`（SHA-256 `25e153d5ba66760da5032aa35675d4fc355d384fa6a60538e31aa4032ec9fa12`），push 后再次经 SAF 导入。5 秒后界面显示红色“镜像导入失败 / 原 files/root/ 未被替换 · invalid entry CRC (expected 0x2d0de18a but got 0x84812b68)”。`image-summary.txt` 仍为 18:12:09 的旧摘要；`files/` 仅 `image-summary.txt`、`probe-report.txt`、`root`，无 staging/backup 残留；旧报告仍为 70/70、`cmd.exe` 549,888 字节时间戳未变。 |
| 自动化 | Python 工具单测 20 项（`tests/tools/test_windroid_image.py`）：本机 Windows 19 通过、1 项大小写冲突用例因不区分大小写文件系统跳过；覆盖清单/路径冲突/CRC/截断/超限/解包等。Android APK 构建脚本 `exit 0` 并 `apksigner verify` 通过；宿主核心 C++ 单测 154 项通过（v0.7.0 时点，回归见构建日志/CI；当前实验分支工作树 188，2027-01-02 重建二进制 188/188 快照，见 [NT 接口台账](../research/nt-interface-ledger.md)）。 |

**v0.7.0 证据文件：**

- [`windroid-image-before-import-v070-honor-bkq-an00.png`](windroid-image-before-import-v070-honor-bkq-an00.png)：清空后、导入前，v0.7.0，`ALL PASS 47`，状态“Windows 镜像 未导入”；SHA-256 `cdbdd39f97c9acb0415a64743a612ef2c993c0df0278795e5f3e9b577ea3aef0`。
- [`windroid-image-imported-v070-honor-bkq-an00.png`](windroid-image-imported-v070-honor-bkq-an00.png)：经系统文件选择器导入后，v0.7.0，`ALL PASS 70 项 · exit=0 · 1416 ms`，状态“Windows 镜像 已就绪，cmd-core · 8 个文件 · 17,012,408 字节 · 导入于 2027-01-01 18:12:09”；SHA-256 `ae339f6a72e6d8ecca913c6a4718326ee27d66e5cc50c1b26ff8e340a070d63e`。
- [`windroid-image-rejected-v070-honor-bkq-an00.png`](windroid-image-rejected-v070-honor-bkq-an00.png)：故意损坏镜像，界面显示“镜像导入失败；原 files/root/ 未被替换；invalid entry CRC (expected 0x2d0de18a but got 0x84812b68)”，状态卡仍是 18:12:09 已就绪旧镜像；SHA-256 `81d38bff8b2a38ed86d7ae0abf6662e5dd0439bad702ef52a6e10a0ada8eb4d9`。
- [`windroid-image-import-v070-probe-report.txt`](windroid-image-import-v070-probe-report.txt)：真机 App 私有 `files/probe-report.txt` 原样取回（LF 规范化，14,711 字节，SHA-256 `5fbf04587134cb622c4460f593360b93a9bd86fac3333b719c5e55a88b8234ca`），含完整 `result=PASS checks=70`、导入文件的报告阶段 18/1/4 项与真实 `cmd.exe` 三条最终 PASS。不含微软二进制。

**v0.7.0 边界：** 这次真机验证证明“用户自备的合法精简容器能经系统选择器安全进入 App、校验失败不破坏旧安装、成功即自动运行”。它**没有**证明 WIM/ESD/ISO 解析、完整 Windows 目录展开、驱动/注册表/启动文件安装、注册表 Hive 解析、`NtEnumerateKey` 或系统启动；这些能力当前不存在或未完成。当前只接受 `cmd-core` 的精确 8 个文件；`windroid_image.py` 是白名单打包器，不是通用压缩/解压器。系统启动适配属于后续阶段（[ADR-0009](../adr/0009-slim-image-import.md)、[路线图 M3](../roadmap.md)）。

## 2027-01-01 · HONOR BKQ-AN00 · Android 17 / API 37 · v0.6.0（真实 `cmd.exe` 在 App 域进程内执行，70/70）

| 项目 | 值 |
| --- | --- |
| 设备与系统 | HONOR `BKQ-AN00`（`ro.product.model=BKQ_AN00`、`ro.product.device=HNBKQS`）；Android 17 / API 37，arm64-v8a；kernel `6.12.81-android16-6-g890797cbdad4-abogki586174351-4k`；系统 build type `user`、`ro.debuggable=0` |
| 测试包 | `dev.windroid.app`，debug 签名，versionCode 6 / versionName 0.6.0（界面显示），minSdk 29 / targetSdk 34，arm64-v8a。六个打包原生库（`wnprobe`、`wnkernel`、`wnpe`、`wnrealntdll`、`wrealimage`、`wnrealinit`）均 16 KiB 对齐。本次证据对应的已安装 APK 为 29,926,329 字节，SHA-256 `49fa95dacb0bd4f8cfc9330503210b888019ed6ff139afc533cf68e8c2acfd02`。 |
| 用户自备样本 | Windows 11 ARM64 build 26300.9457（样本为用户本机 Windows 11 Pro China Only 提取，ISO 与二进制均不入库）。设备 App 私有目录 `files/root/Windows/System32/` 包含真实 `cmd.exe`（549,888 字节）、`ntdll.dll`（4,359,168 字节）、`kernelbase.dll`（7,185,240）、`kernel32.dll`（1,472,296）、`ucrtbase.dll`（2,266,592）、`kernel.appcore.dll`、`msvcrt.dll`、`apisetschema.dll`（183,808）、`locale.nls`，以及 `en-US/cmd.exe.mui`、`en-US/kernelbase.dll.mui` 和 `advapi32/bcrypt/bcryptprimitives/combase/gdi32/imm32/msvcp_win/ole32/oleaut32/powrprof/rpcrt4/sechost/user32/win32u/wintrust` 等相邻 DLL（实测 `find` 共 27 个文件）。**完整样本树不入库、不随 APK 分发，CI 也不下载**。 |
| 运行方式 | 安装并启动 App；普通应用进程 UID 内 `ProbeRunner` 依次以 `--app-domain` 启动六个原生阶段。第六阶段 `wnrealinit` 检测到 `files/root/Windows/System32/cmd.exe` 后自动运行。 |
| 主要结果 | `result=PASS checks=70 failures=0 exit=0 elapsedMs=1725`。分项：`wnprobe` 14/14、`wnkernel` 20/20（`handler_count=29`）、`wnpe` 13/13、`wnrealntdll` 18/18（绑定 29 个已实现服务）、`wrealimage` `result: PASS` 静态加载 1 项、`wnrealinit` 4/4。 |
| 第六阶段真实执行 | 真实闭包 5 个模块：`cmd.exe`、`ucrtbase.dll`、`ntdll.dll`、`kernelbase.dll`、`kernel32.dll`；`ntdll` 服务扫描：2509 个命名导出、979 个服务桩、489 个唯一 SSN；全部 979/979 桩改写为门控桩；`bound 40 handlers to real ntdll SSNs (already_bound=0 ignored=2469 issues=0)`；`locale.nls` 映射在 `0x10000000`、大小 `0xd2a58`。进入真实加载器后一次完整运行：`guest terminated returned=0x0 invocations=1558 events=1558 continuations=1 bad_outcomes=0 bad_traps=0 crash_signal=0`；`kernel termination=1 exit_status=0x0`。 |
| 输出校验 | 报告含 `[PASS] cmd.exe` 的 ver 输出证据：`produced 'Microsoft Windows [Version 10.0.26300.0]'`；dir 证据：`produced a directory listing of C:\ (437 bytes)`（卷标 `WinDroid`）；末尾 `result: PASS real Windows ARM64 cmd.exe ran in-process and exited cleanly`。输出由 `cmd.exe /c ver > C:\windroid-ver.txt`、`cmd.exe /c dir C:\ > C:\windroid-dir.txt` 经真实内核文件路径写出后由宿主读取校验。 |

文件：

- [`app-domain-real-cmd-exec-honor-bkq-an00.txt`](app-domain-real-cmd-exec-honor-bkq-an00.txt)：`adb exec-out run-as dev.windroid.app cat files/probe-report.txt` 取回的完整原始报告（`time=2027-01-01 17:45:55`，14,711 字节，SHA-256 `1d2d26fb7f18519c708666891b0fcb5ce788281f72d4e1b015bb836b5364ca48`）。
- [`app-domain-real-cmd-exec-honor-bkq-an00.png`](app-domain-real-cmd-exec-honor-bkq-an00.png)：真机界面滚动至状态卡片处的截图（1256×2760），显示六阶段说明结尾、设备信息、应用版本 `v0.6.0`、绿色 `ALL PASS`、`70 项检查全部通过 · exit=0 · 1725 ms` 与第一阶段日志。SHA-256 `81b0fd9f397798b0e54a7053a8e9922ed9f5322934a30c7a3bfb0f87e91498a9`。
- [`app-domain-real-cmd-terminal-honor-bkq-an00.png`](app-domain-real-cmd-terminal-honor-bkq-an00.png)：真机界面滚动至第六阶段输出后的截图（1256×2760），可见真实 `files/root/Windows/System32/cmd.exe` 路径、五模块、`bound 40 handlers`、`979 patched`、`locale.nls`、`invocations=1558 events=1558 ... crash_signal=0`、退出码 0 及三条 `[PASS]`/`result: PASS`。SHA-256 `ff64d7c1089750e5f2141c256d94ab75c92a8f442f546b12eae971067ea38e19`。

证据边界：这证明了**真实 Windows 用户态代码（微软 `ntdll` 加载器、`kernelbase/kernel32/ucrtbase`、`cmd.exe`）可以在普通 Android App 进程内经 WinDroid 用户态 NT 内核完成受控执行**，是 M2 的里程碑突破；当前范围是 `wnrealinit` 研究运行时中的 `cmd.exe` 内建 `ver`/`dir` 命令与重定向输出，依赖宿主侧最小目录/NLS/合成注册表/MUI/CLI 垫片。它不是交互式 Windows 终端，不是任意 Windows 程序可运行，也不含 Win32k/GUI、网络、多进程会话。样本树仅用于本机验证，未提交/未随 APK 分发；复跑前需自行准备合法样本。设计记录见 [ADR-0008](../adr/0008-real-cmd-execution.md)。

## 2027-01-01 · HONOR BKQ-AN00 · Android 17 / API 37 · v0.5.0（五阶段，含真实 `cmd.exe` 静态加载验证，66/66）

| 项目 | 值 |
| --- | --- |
| 设备 | HONOR `BKQ-AN00`（`ro.product.model=BKQ_AN00`，`ro.product.device=HNBKQS`） |
| 系统 | Android 17 / API 37，arm64-v8a，build type `user`、`ro.debuggable=0` |
| 内核 | `6.12.81-android16-6-g890797cbdad4-abogki586174351-4k` |
| 测试包 | `dev.windroid.app`（debug 签名，minSdk 29 / targetSdk 34，versionCode 5 / versionName 0.5.0，APK 20,460,392 字节，SHA-256 `559ae70dbfa07694a4e04cb37b2e83c8bf0f35ec8f2e4ba6790a52111011e373`，五个原生库均 16 KiB 页对齐） |
| 真实样本 | 用户自备的 Windows 11 Pro China Only ARM64 build 26300.9457：`cmd.exe`（549,888 字节）、`apisetschema.dll`（183,808）、`ucrtbase.dll`（2,266,592）、`ntdll.dll`（4,359,168）、`kernelbase.dll`（7,185,240）、`kernel32.dll`（1,472,296），仅在真机测试时临时放入 App 私有 `files/ntdll.dll` 与 `files/system32/`，**不入库、不随 APK 分发，测试后已从设备移除** |
| 运行方式 | 安装 APK 后启动 App：普通应用进程内依次运行 `libwnprobe_exec.so`（14 项）、`libwnkernel_exec.so`（20 项）、`libwnpe_exec.so`（13 项）、`libwnrealntdll_exec.so`（18 项）与 `libwrealimage_exec.so`（1 项静态加载结果） |
| 结果 | **`result=PASS checks=66 failures=0 exit=0 elapsedMs=512`；stage 1 `ALL PASS (14 checks)`；stage 2 `ALL PASS (20 checks)`；stage 3 `ALL PASS (13 checks)`；stage 4 `ALL PASS (18 checks)`；stage 5 `root: cmd.exe status: LOADED`、`result: PASS`** |

文件：

- [`app-domain-real-image-loader-honor-bkq-an00.txt`](app-domain-real-image-loader-honor-bkq-an00.txt)：`adb exec-out run-as dev.windroid.app cat files/probe-report.txt` 取回的完整原始报告（2027-01-01 12:07:37）。第五阶段关键实际输出行：
  - `==== stage 5/5: wrealimage - optional user-supplied Windows System32 dir: static API Set / forwarder / relocation / IAT loader validation (no Windows code executed) ====`
  - `api_set: entries=984 api_set_hosts=4 api_set_import_libraries=112`（真实 `apisetschema.dll` v6 表，含版本回退与调用方感知的二级重定向）
  - `root: cmd.exe  status: LOADED`
  - `modules: 5  total_imports: 2439  forwarders_followed: 60  forwarded_imports: 60  max_forwarder_depth: 1`
  - `relocated_modules: 3  relocation_entries: 235250`、`iat_slots_verified: 2439  iat_mismatches: 0`
  - `delay_libraries: 64  delay_symbols: 267  delay_libraries_resolved: 0  unresolved_delay_api_sets: 1`（延迟导入默认只解析报告，不强制加载）
  - `result: PASS (static load, IAT patch and verification only; no Windows code was executed)`
- 说明：本次设备处于锁屏状态，`am start` 仍将 Activity 置于前台运行并产出报告，但无法采集可读的 App 界面截图；v0.5.0 的真机权威证据是上述原始文本报告。设备上临时放入的 `files/system32/` 与 `/data/local/tmp/windroid-sys32` 已删除；此前的 `files/ntdll.dll` 仍在 App 私有目录中（仅本机调试）。APK 内不含任何微软二进制；缺少 `files/system32/cmd.exe` 时 stage 5 输出 `SKIP` 并以 0 退出（前四阶段 65 项或仅前三阶段 47 项）。
- `host/src/wrealimage.cpp` 支持可选的 `--app-domain` 首参数以与其它探针一致；`android/build_apk.sh` 将其作为第五个原生库打包，`MainActivity` 显示 v0.5.0、五个阶段与五阶段探针输出。实现与决策见 [ADR-0007](../adr/0007-real-image-static-loader.md)；代码 `include/windroid/api_set.hpp`、`src/api_set.cpp`、`include/windroid/real_loader.hpp`、`src/real_loader.cpp`、`host/src/wrealimage.cpp`。

## 2027-01-01 · 宿主侧真实镜像静态加载验证（非真机、非执行证据）

- 工具：`host/wrealimage`（任意宿主平台可构建，不执行 guest 代码），对用户本机提供的 Windows 11 ARM64 build 26300.9457 `System32` 目录做静态加载。
- [`real-image-loader-host.txt`](real-image-loader-host.txt)：`cmd.exe` 闭包。`status=LOADED`，984 条 API Set、5 个模块（`cmd.exe`、`ucrtbase.dll`、`ntdll.dll`、`kernelbase.dll`、`kernel32.dll`，后两者因首选基址 `0x180000000` 冲突被重定位到不同基址），总导入 2439、转发导入 60、最大转发深度 1、重定位模块 3 个 / 条目 235250、IAT 校验 2439 槽 0 不匹配；延迟导入 64 个库 / 267 个符号。`result: PASS`.
- [`real-image-loader-win32u-host.txt`](real-image-loader-win32u-host.txt)：`win32u.dll` 闭包，`status=LOADED`，`result: PASS`.
- [`real-image-loader-user32-host.txt`](real-image-loader-user32-host.txt)：`user32.dll` 闭包，9 个模块、4296 个导入、106 个转发导入、最大转发深度 1、重定位 8 个模块 / 248696 条目、IAT 4296 槽 0 不匹配；`result: PASS`.
- 这些输出证明真实 `cmd.exe`/`user32.dll`/`win32u.dll` 的导入闭包可以被解析、重定位并修复 IAT；**不等于真实 Windows 程序已可执行**。样本二进制不入库。

## 2027-01-01 · HONOR BKQ-AN00 · Android 17 / API 37 · v0.4.0（真实 `ntdll.dll` 加载、内存门控改写与自制 `hello_real.exe` 执行，65/65）

| 项目 | 值 |
| --- | --- |
| 设备 | HONOR `BKQ-AN00`（`ro.product.model=BKQ_AN00`，`ro.product.device=HNBKQS`） |
| 系统 | Android 17 / API 37，arm64-v8a，build type `user`、`ro.debuggable=0` |
| 内核 | `6.12.81-android16-6-g890797cbdad4-abogki586174351-4k` |
| 测试包 | `dev.windroid.app`（debug 签名，minSdk 29 / targetSdk 34，versionCode 4 / versionName 0.4.0，APK 16,794,391 字节，SHA-256 `78716d6f024d351c119d1a5aedf84350d27f8180d48799f8958516df20cc4d84`，四个原生库均 16 KiB 对齐） |
| 真实样本 | 用户自备的 Windows 11 Pro China Only ARM64 build 26300.9457 `ntdll.dll`（4,359,168 字节，SHA-256 `60ef561645b50dce71ad0919dbbef3ad334a0489432cde718e75b73b558c7997`），仅在真机测试时临时放入 App 私有 `files/ntdll.dll`，**不入库、不随 APK 分发** |
| 运行方式 | 安装 APK 后把 `ntdll.dll` 放入 `files/`，启动 App：普通应用进程内依次运行 `libwnprobe_exec.so`（14 项）、`libwnkernel_exec.so`（20 项）、`libwnpe_exec.so`（13 项）与 `libwnrealntdll_exec.so`（18 项） |
| 结果 | **`result=PASS checks=65 failures=0 exit=0 elapsedMs=1122`；stage 1 `ALL PASS (14 checks)`；stage 2 `ALL PASS (20 checks)`；stage 3 `ALL PASS (13 checks)`；stage 4 `ALL PASS (18 checks)`** |

文件：

- [`app-domain-real-ntdll-honor-bkq-an00.txt`](app-domain-real-ntdll-honor-bkq-an00.txt)：`adb exec-out run-as dev.windroid.app cat files/probe-report.txt` 取回的完整原始合并报告（2027-01-01 11:28:09）。stage 4 关键实际输出行：
  - `[PASS] user-supplied ntdll.dll parses as ARM64 PE32+ (PeImage + PeExecutable)`
  - `[PASS] every ntdll syscall stub has the 16-byte aligned svc/ret/zero shape`
  - `[PASS] real ntdll exports NtCreateFile/NtWriteFile/NtClose/NtTerminateProcess stubs`
  - `[PASS] bind all 26 implemented NT services by export name with real PE-derived SSNs`
  - `[PASS] real ntdll.dll sections laid out at their RVAs (SizeOfImage bytes)`
  - `[INFO] gate rewrite: requested=979 patched=979 skipped=0`
  - `[PASS] rewrite every real ntdll syscall stub in memory to movz x8,#18; svc #ssn; ret`
  - `[PASS] AddressSpace records the rewritten RX ntdll.dll image and its mapped stubs have gate shape`
  - `[PASS] hello_real.exe (sets x8=0xFFFF before imported calls) parses as ARM64 PE32+`
  - `[PASS] resolve_imports patches all 4 IAT slots with real ntdll export addresses`
  - `[PASS] AddressSpace records hello_real.exe as an RX MEM_IMAGE allocation`
  - `[PASS] install SIGSYS service handler and SIGSEGV/SIGILL/SIGBUS/SIGABRT crash handlers`
  - `[INFO] event[0]: ssn=0x55 result=0x00000000`、`event[1]: ssn=0x8`、`event[2]: ssn=0xf`、`event[3]: ssn=0x2c`（SSN 取自真实 `ntdll.dll` 导出桩，而非合成表）
  - `[PASS] guest executed without SIGSEGV/SIGILL/SIGBUS/SIGABRT`
  - `[PASS] guest reached NtTerminateProcess(CurrentProcess, 0) via a real gated ntdll stub`
  - `[PASS] guest called the real-SSN sequence NtCreateFile -> NtWriteFile -> NtClose -> NtTerminateProcess, all STATUS_SUCCESS`
  - `[PASS] all 4 guest svc traps from rewritten ntdll stubs dispatched/resumed on the alternate stack`
  - `[PASS] C:\windroid-hello.txt contains the 33-byte message written through real ntdll SSNs`
  - `ALL PASS (18 checks)`
- 说明：本次未采集界面截图（设备锁屏导致 `screencap` 只能得到黑屏/锁屏画面，已从证据目录移除该无关 PNG）；权威证据是上述 App 原始合并报告。真实 `ntdll.dll` 仅在本机与真机使用；APK 内不含任何微软二进制，未放置 `files/ntdll.dll` 时 stage 4 输出 `SKIP (real ntdll.dll not supplied)` 并以 0 退出（前三阶段 47 项）。
- 调试记录（不掩盖问题）：v0.4.0 首轮 stage 4 失败于 `gate rewrite: requested=979 patched=489 skipped=490`。原因：真实 `ntdll.dll` 的 `Nt*`/`Zw*` 别名导出共享同一 16 字节槽位，第一遍逐导出改写后，第二遍遇到的是已改写槽位而被跳过；修复后 `src/gate_stub.cpp` 在同一轮内对“同 RVA + 同 SSN 且槽位已是该 SSN 的门控桩”按已处理计数（冲突 SSN 仍拒绝），并新增宿主单测覆盖别名与冲突场景，真机重跑通过。
- 实现与决策见 [ADR-0006](../adr/0006-gate-stub-rewrite.md)；代码 `include/windroid/gate_stub.hpp`、`src/gate_stub.cpp`、`host/src/wnrealntdll.cpp`、`tools/guest-hello/hello.S`（`-DWINDROID_REAL_NTDLL`）。

## 2027-01-01 · 真实 Windows 11 ARM64 build 26300.9457 · `wrealinspect` 结构扫描（非运行证据）

- 样本来源：用户本机提供的 Windows 11 Pro China Only ARM64 简体中文 ISO（仓库外，不入库）；提取的微软二进制不进入本仓库。
- 工具：`host/wrealinspect`（便携命令行，只读扫描 PE 导出目录与服务桩，并验证 `PeExecutable` 解析/布局）。
- [`real-image-scan-windows11-26300.9457.txt`](real-image-scan-windows11-26300.9457.txt)：`ntdll.dll`、`win32u.dll`、`kernel32.dll`、`KernelBase.dll`、`cmd.exe` 五个镜像的完整原始输出。`ntdll` 2509 个命名导出 / 979 个服务桩 / 489 个唯一 SSN（`0x0..0x1e8`）；`win32u` 1552 个命名导出 / 1499 个服务桩 / 1499 个唯一 SSN（`0x1000..0x15da`）；全部服务桩 16 字节对齐、`svc #imm16; ret` + 8 字节零填充。五个镜像均通过 `PeExecutable::parse` 与 `layout`。
- 分析、样本哈希与重要限制见 [真实 Windows 镜像验证](../research/real-windows-images.md)。**本条目本身是结构验证，不是运行验证**；随后发布的 v0.4.0 `wnrealntdll` 已在真机加载该真实 `ntdll.dll` 并在内存中把 979 个服务槽改写为 `x8=18` 门控桩后由自制 `hello_real.exe` 执行（见上一条）。该验证仍不是“运行真实 Windows 程序”：`win32u`/`kernel32`/`cmd.exe` 等尚未执行。

## 2027-01-01 · HONOR BKQ-AN00 · Android 17 / API 37 · v0.2.0（wnprobe + wnkernel，34/34）

| 项目 | 值 |
| --- | --- |
| 设备 | HONOR `BKQ-AN00`（`ro.product.model=BKQ_AN00`，`ro.product.device=HNBKQS`） |
| 系统 | Android 17 / API 37，arm64-v8a，build type `user`、`ro.debuggable=0` |
| 内核 | `6.12.81-android16-6-g890797cbdad4-abogki586174351-4k` |
| 测试包 | `dev.windroid.app`（debug 签名，minSdk 29 / targetSdk 34，versionCode 2 / versionName 0.2.0，两个原生库均 16 KiB 对齐） |
| 运行方式 | 全新安装后启动 App：普通应用进程内依次运行 `lib/arm64-v8a/libwnprobe_exec.so --app-domain` 与 `lib/arm64-v8a/libwnkernel_exec.so --app-domain` |
| 结果 | **`result=PASS checks=34 failures=0 exit=0 elapsedMs=222`；stage 1 `ALL PASS (14 checks)`；stage 2 `ALL PASS (20 checks)`** |

文件：

- [`app-domain-winkernel-honor-bkq-an00.txt`](app-domain-winkernel-honor-bkq-an00.txt)：`adb exec-out run-as dev.windroid.app cat files/probe-report.txt` 取回的完整原始合并报告（2027-01-01 10:34:34，66 行）。`wnkernel` 阶段关键行：
  - `[PASS] bind 13 NT services by name from synthetic PE export stubs (handler_count=26, unbound SSN free)`
  - `[INFO] installed in-process seccomp filter: TRAP only Linux syscall nr=18`
  - `[PASS] NtQuerySystemInformation: SYSTEM_BASIC_INFORMATION reports host page size and model limits`
  - `[PASS] NtAllocateVirtualMemory: reserve+commit 0x8500 bytes, base granularity-aligned, size page-rounded`
  - `[PASS] NtProtectVirtualMemory: PAGE_READWRITE -> PAGE_READONLY, old protection returned`
  - `[PASS] NtFreeVirtualMemory: MEM_RELEASE frees the allocation (query now reports RegionState::Free)`
  - `[PASS] NtSetEvent: previous state was non-signaled (0)` / `[PASS] NtWaitForSingleObject: signaled event completes with zero timeout`
  - `[PASS] NtCreateSection: pagefile-backed section created in the section handle range`
  - `[PASS] NtCreateFile: CreateOptions/Ea extended arguments read from frame.sp set by the real SIGSYS frame`
  - `[PASS] NtReadFile: reads 5 bytes "hello" from memory-backed C:\hello.txt`
  - `[PASS] unbound SSN 0x1A2C: STATUS_NOT_IMPLEMENTED returned and traced (no crash)`
  - `[PASS] NtTerminateProcess: current process termination flag raised with exit status 42`
  - `[PASS] all 21 guest svc instructions trapped, dispatched and resumed after svc+4`
  - `[PASS] SIGSYS handler ran on the 64 KiB alternate signal stack for all invocations`
- [`app-domain-winkernel-honor-bkq-an00.png`](app-domain-winkernel-honor-bkq-an00.png)：同一版本的界面截图，显示绿色 **ALL PASS**、`34 项检查全部通过 · exit=0 · 222 ms`、应用 `dev.windroid.app v0.2.0`，两个阶段标题与日志可见。

## 2027-01-01 · HONOR BKQ-AN00 · Android 17 / API 37 · v0.1.0（仅 wnprobe 链路探针，14/14）

| 项目 | 值 |
| --- | --- |
| 设备 | HONOR `BKQ-AN00`（`ro.product.model=BKQ_AN00`，`ro.product.device=HNBKQS`） |
| 系统 | Android 17 / API 37，arm64-v8a，build type `user`、`ro.debuggable=0` |
| 内核 | `6.12.81-android16-6-g890797cbdad4-abogki586174351-4k` |
| 测试包 | `dev.windroid.app`（debug 签名，minSdk 29 / targetSdk 34，versionName 0.1.0） |
| 运行方式 | 安装探针 APK，普通 App 进程（应用 UID）内启动 `lib/arm64-v8a/libwnprobe_exec.so --app-domain` |
| 结果 | **`result=PASS checks=14 failures=0 exit=0 elapsedMs=104`、`ALL PASS (14 checks)`** |

文件：

- [`app-domain-probe-honor-bkq-an00.txt`](app-domain-probe-honor-bkq-an00.txt)：v0.1.0 的完整原始报告（2027-01-01 10:10:43，仅 `wnprobe`）。关键行：
  - `[PASS] child: guest svc #0x1A2B returns NtProbeSvc's 0x57494E44 in x0 and resumes at the instruction after the SVC`
  - `[PASS] child: unbound svc #0x1A2C returns STATUS_NOT_IMPLEMENTED in x0 and resumes at the instruction after the SVC`
  - `[PASS] SIGSYS handler entered exactly twice (probe + unbound); SYS_SECCOMP siginfo for syscall 18; no locate failures/overflow`
  - `[PASS] SIGSYS handler ran on the dedicated alternate signal stack (sa_flags = SA_SIGINFO|SA_ONSTACK; sigaltstack)`
  - `[PASS] app-domain parent: raw svc #0 getpid() works and pid is unchanged (raw x8=18 isolation probe skipped)`
  - `[INFO] record[0]: raw_pc=... (svc_pc+4) si_call_addr=... (svc_pc+4) si_syscall=18 si_code=1 si_errno=0 ... via=si_call_addr-4 | restored_pc=svc_pc+4=1 result=0x57494e44 dispatched=1 bound=1 altstack=1`
- [`app-domain-probe-honor-bkq-an00.png`](app-domain-probe-honor-bkq-an00.png)：v0.1.0（16 KiB 对齐、卸载旧包后重新安装）的界面截图，显示绿色 **ALL PASS**、`14 项检查全部通过 · exit=0 · 104 ms`，系统兼容性警告已消失。

## 复现步骤

```sh
# 1) 构建（或从 GitHub Actions 的 Android APK 运行记录下载 windroid-probe-apk）
export ANDROID_HOME="$HOME/Android/Sdk"
bash android/build_apk.sh

# 2) 全新安装并启动（设备需开启 USB 调试；首次安装或升级版本建议先卸载旧包，避免旧兼容性警告/旧原生库缓存）
adb uninstall dev.windroid.app 2>/dev/null
adb install android/build/WinDroid-probe-debug.apk
adb shell am start -n dev.windroid.app/.MainActivity

# 3) 取回报告（v0.6.0：六个阶段都具备条件时期望 result=PASS checks=70 failures=0 exit=0；
#    无微软样本时仅前三阶段 47 项；可选 stage 4/5/6 缺失时各自 SKIP，不计入检查数）
adb shell run-as dev.windroid.app cat files/probe-report.txt
adb exec-out run-as dev.windroid.app cat files/probe-report.txt > probe-report.txt

# 3b) （可选，仅本机调试）把用户自备的真实 Windows 11 ARM64 ntdll.dll 放入 App 私有目录；样本不入库、不随 APK 分发
adb push ntdll.dll /data/local/tmp/ntdll.dll
adb shell "cat /data/local/tmp/ntdll.dll | run-as dev.windroid.app sh -c 'cat > files/ntdll.dll'"

# 3c) （可选，仅本机调试）把用户自备的真实 ARM64 Windows 系统目录树放入 App 私有
#     files/root/Windows/System32/（含 en-US/ 与 locale.nls）；第五/第四阶段会优先复用该树，
#     第六阶段 wnrealinit 需要它。样本不入库、不随 APK 分发，也不在 CI 下载。
#     真机做法：先 adb push 到 /data/local/tmp/windroid-sys32/root/Windows/SYSTEM32/，
#     再由 run-as dev.windroid.app 在设备上逐文件 cp/cat 进 files/root/Windows/System32/；
#     已验证 cmd.exe/ntdll/kernelbase/kernel32/ucrtbase/kernel.appcore/msvcrt/apisetschema/
#     locale.nls/en-US MUI 等 27 个文件。完成后删除临时副本与测试样本。
```

## 同一设备的其它已验证路径

- **adb shell（shell 域）直接运行独立 `wnprobe`**：`adb push build-host-ndk/host/wnprobe /data/local/tmp/wnprobe && adb shell chmod 755 /data/local/tmp/wnprobe && adb shell /data/local/tmp/wnprobe` → `ALL PASS (14 checks)`、退出码 0（此路径保留父进程 raw `svc` x8=18 隔离探测）。
- **Linux arm64 CI**：`ubuntu-24.04-arm` 原生构建并运行 `host/wnprobe`（14/14）与 `host/wnkernel`（20/20），退出码 0（见 Actions `ci.yml` 日志）。
- **16 KiB 对齐**：修复前 `llvm-readelf -l` 显示 PT_LOAD `Align 0x1000`，HONOR 弹出「此应用不符合 16 KB 对齐要求」兼容性对话框；修复后两个原生库 PT_LOAD `Align` 均为 `0x4000`，`zipalign -c -P 16 4` 通过，全新安装后无警告。

## 已知差异与限制

- 应用进程继承 zygote 的 seccomp 策略：在 HONOR Android 17 上，未装 SIGSYS 处理器时父进程的 raw `svc #0` x8=18 被 `SECCOMP_RET_TRAP` 终止（Java 侧 `exit=159`），所以 App 模式使用 `--app-domain` 跳过父进程该隔离探测，14 项检查中第 14 项相应变为确认父进程 `getpid()` 正常。其它机型/Android 版本/OEM 的策略可能不同，欢迎提交兼容性矩阵报告。
- v0.1–v0.4 的历史证据证明探针链路、`wnkernel` 驱动的 `NtKernel` 核心服务，以及真实 `ntdll.dll` 服务槽的门控改写；v0.5.0 增加真实镜像静态加载。**v0.6.0 起，证据进一步覆盖普通 App 进程内真实微软用户态加载器与真实 `cmd.exe` 的受控执行**（见 v0.6.0 节、[ADR-0008](../adr/0008-real-cmd-execution.md)）；v0.7.0 增加用户自备 `cmd-core` `.wdimg` 的系统选择器导入、全量校验、失败保留旧树与自动重跑（见顶部 v0.7.0 节、[ADR-0009](../adr/0009-slim-image-import.md)）。`wnkernel`/`wnpe` 的历史报告仍基于合成 PE 或自制 guest，`wrealimage` 仍只做静态加载；v0.7.0 没有新增对完整 WIM/ISO 或系统启动的支持。
- 报告中的 PID、地址、耗时每次运行都会变化，属正常现象；**v0.6.0/v0.7.0 完整样本判定**以 `result=PASS checks=70 failures=0 exit=0`、各阶段标题 `stage N/6`、`wnrealinit` 的 `[PASS] cmd.exe` 输出证据与 `result: PASS real Windows ARM64 cmd.exe ran in-process and exited cleanly` 为准；缺少可选样本时 SKIP 不计入检查数（无镜像 v0.7.0 为 47）。v0.5.0 历史证据以 `checks=66` 为准，v0.4.0 以 `checks=65` 为准，v0.3.0 以 `checks=47` 为准，v0.2.0 以 `checks=34` 为准，v0.1.0 以 `checks=14` 为准。
- v0.5.0 的 `wrealimage` 静态加载器只做解析、重定位和 IAT 校验，不执行任何微软代码；v0.6.0 的真实执行发生在独立的 `wnrealinit` 研究探针中，当前覆盖 `cmd.exe /c ver`、`/c dir C:\` 经重定向到 `C:\` 的输出。仍**没有**交互式控制台、完整 Win32k/GDI、网络、多进程会话、通用异常/APC/线程模型与任意 Windows 应用的广泛兼容；`win32u` 运行时与通用系统服务仍是后续路线图工作。
- 历史报告中的计数是当时快照：v0.6.0 为 29 个内置/40 个绑定处理器，v0.7.0 为 154 项宿主单测；当前 `bringup/smss-real-image` 实验分支工作树为 30 个内置核心服务名、64 个注册服务名、188 项测试（2027-01-02 重建二进制 188/188；台账快照记录 166，注册表工作并行落地，以 [NT 接口台账](../research/nt-interface-ledger.md) 与实际运行为准）。该分支的真实 `smss.exe` 启动未完成，`WN_SYNC_TP`、`WN_BYPASS_SMSS_INIT` 是非生产诊断捷径；仓库不存在 `RegistryHive`/离线 Hive 解析器，也未注册 `NtEnumerateKey`。本文件最新真机证据仍为 v0.7.0。
