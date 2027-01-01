# 真机验证证据

这里保存 WinDroid 探针在真实 Android 设备上的原始运行结果，供复查与回归对比。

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

# 3) 取回报告（v0.5.0：五个阶段都具备条件时期望 result=PASS checks=66 failures=0 exit=0；缺少可选样本时 stage 4/5 为 SKIP 且 checks 相应为 47 或 65）
adb shell run-as dev.windroid.app cat files/probe-report.txt
adb exec-out run-as dev.windroid.app cat files/probe-report.txt > probe-report.txt

# 3b) （可选，仅本机调试）把用户自备的真实 Windows 11 ARM64 ntdll.dll 放入 App 私有目录；样本不入库、不随 APK 分发
adb push ntdll.dll /data/local/tmp/ntdll.dll
adb shell "cat /data/local/tmp/ntdll.dll | run-as dev.windroid.app sh -c 'cat > files/ntdll.dll'"

# 3c) （可选，仅本机调试）把用户自备的真实 System32 子集放入 App 私有 files/system32/，供第五阶段 wrealimage 静态加载
#     需要 cmd.exe、apisetschema.dll、ucrtbase.dll、ntdll.dll、kernelbase.dll、kernel32.dll；样本不入库、不随 APK 分发
adb shell "run-as dev.windroid.app mkdir -p files/system32"
for f in cmd.exe apisetschema.dll ucrtbase.dll ntdll.dll kernelbase.dll kernel32.dll; do
  adb push "$f" "/data/local/tmp/$f" >/dev/null
  adb shell "run-as dev.windroid.app sh -c 'cat /data/local/tmp/$f > files/system32/$f'"
done
```

## 同一设备的其它已验证路径

- **adb shell（shell 域）直接运行独立 `wnprobe`**：`adb push build-host-ndk/host/wnprobe /data/local/tmp/wnprobe && adb shell chmod 755 /data/local/tmp/wnprobe && adb shell /data/local/tmp/wnprobe` → `ALL PASS (14 checks)`、退出码 0（此路径保留父进程 raw `svc` x8=18 隔离探测）。
- **Linux arm64 CI**：`ubuntu-24.04-arm` 原生构建并运行 `host/wnprobe`（14/14）与 `host/wnkernel`（20/20），退出码 0（见 Actions `ci.yml` 日志）。
- **16 KiB 对齐**：修复前 `llvm-readelf -l` 显示 PT_LOAD `Align 0x1000`，HONOR 弹出「此应用不符合 16 KB 对齐要求」兼容性对话框；修复后两个原生库 PT_LOAD `Align` 均为 `0x4000`，`zipalign -c -P 16 4` 通过，全新安装后无警告。

## 已知差异与限制

- 应用进程继承 zygote 的 seccomp 策略：在 HONOR Android 17 上，未装 SIGSYS 处理器时父进程的 raw `svc #0` x8=18 被 `SECCOMP_RET_TRAP` 终止（Java 侧 `exit=159`），所以 App 模式使用 `--app-domain` 跳过父进程该隔离探测，14 项检查中第 14 项相应变为确认父进程 `getpid()` 正常。其它机型/Android 版本/OEM 的策略可能不同，欢迎提交兼容性矩阵报告。
- 证据证明**探针链路**（`svc` → seccomp/SIGSYS → `SvcTrap` → 用户态处理器 → 寄存器写回）与 **`wnkernel` 驱动的 `NtKernel` 核心服务**在普通 App 进程内可运行；v0.4.0 进一步证明真实 `ntdll.dll` 的 979 个服务槽可在内存中被门控改写（489 个唯一 SSN，别名共享槽位）并由自制 `hello_real.exe` 调用真实 `ntdll` 门控桩驱动 `NtKernel`。但这**不代表**已实现真实 Windows 程序/系统进程、`win32u`/Win32 子系统、PEB/TEB 或完整加载器；`wnkernel`/`wnpe` 的绑定仍基于合成 PE 镜像，`wnrealntdll` 的 guest 仍是自制 PE。
- 报告中的 PID、地址、耗时每次运行都会变化，属正常现象；v0.5.0 判定以 `result=PASS`、`checks=66`、`failures=0`、`exit=0`、前四阶段 `ALL PASS` 与第五阶段 `result: PASS` 为准（缺少真实 `ntdll.dll` 时为 47/47 + SKIP；有 `ntdll.dll` 但缺 `system32/` 时为 65/65 + SKIP）；v0.4.0 历史证据以 `checks=65` 为准，v0.2.0 以 `checks=34` 为准，v0.1.0 以 `checks=14` 为准。
- v0.5.0 新增的真实镜像静态加载器（`RealModuleLoader`）只做解析、重定位和 IAT 修复校验，**不执行任何真实 Windows 镜像的代码**；真实 `cmd.exe`/`kernel32.dll`/`win32u.dll` 的可执行性、PEB/TEB、`KUSER_SHARED_DATA`、完整运行时加载器与 Win32 子系统仍未实现。
