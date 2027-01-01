# 真机验证证据

这里保存 WinDroid 探针在真实 Android 设备上的原始运行结果，供复查与回归对比。

## 2027-01-01 · HONOR BKQ-AN00 · Android 17 / API 37

| 项目 | 值 |
| --- | --- |
| 设备 | HONOR `BKQ-AN00`（`ro.product.model=BKQ_AN00`，`ro.product.device=HNBKQS`） |
| 系统 | Android 17 / API 37，arm64-v8a，build type `user`、`ro.debuggable=0` |
| 内核 | `6.12.81-android16-6-g890797cbdad4-abogki586174351-4k` |
| 测试包 | `dev.windroid.app`（debug 签名，minSdk 29 / targetSdk 34，versionName 0.1.0） |
| 运行方式 | 安装探针 APK，普通 App 进程（应用 UID）内启动 `lib/arm64-v8a/libwnprobe_exec.so --app-domain` |
| 结果 | **`result=PASS checks=14 failures=0 exit=0 elapsedMs=104`、`ALL PASS (14 checks)`** |

文件：

- [`app-domain-probe-honor-bkq-an00.txt`](app-domain-probe-honor-bkq-an00.txt)：App 通过 `adb shell run-as dev.windroid.app cat files/probe-report.txt` 取回的完整原始报告（2027-01-01 10:10:43）。关键行：
  - `[PASS] child: guest svc #0x1A2B returns NtProbeSvc's 0x57494E44 in x0 and resumes at the instruction after the SVC`
  - `[PASS] child: unbound svc #0x1A2C returns STATUS_NOT_IMPLEMENTED in x0 and resumes at the instruction after the SVC`
  - `[PASS] SIGSYS handler entered exactly twice (probe + unbound); SYS_SECCOMP siginfo for syscall 18; no locate failures/overflow`
  - `[PASS] SIGSYS handler ran on the dedicated alternate signal stack (sa_flags = SA_SIGINFO|SA_ONSTACK; sigaltstack)`
  - `[PASS] app-domain parent: raw svc #0 getpid() works and pid is unchanged (raw x8=18 isolation probe skipped)`
  - `[INFO] record[0]: raw_pc=... (svc_pc+4) si_call_addr=... (svc_pc+4) si_syscall=18 si_code=1 si_errno=0 ... via=si_call_addr-4 | restored_pc=svc_pc+4=1 result=0x57494e44 dispatched=1 bound=1 altstack=1`
- [`app-domain-probe-honor-bkq-an00.png`](app-domain-probe-honor-bkq-an00.png)：同一版本（16 KiB 对齐、卸载旧包后重新安装）的界面截图，显示绿色 **ALL PASS**、`14 项检查全部通过 · exit=0 · 104 ms`，系统兼容性警告已消失。

## 复现步骤

```sh
# 1) 构建（或从 GitHub Actions 的 Android APK 运行记录下载 windroid-probe-apk）
export ANDROID_HOME="$HOME/Android/Sdk"
bash android/build_apk.sh

# 2) 全新安装并启动（设备需开启 USB 调试；首次安装建议先卸载旧包）
adb uninstall dev.windroid.app 2>/dev/null
adb install android/build/WinDroid-probe-debug.apk
adb shell am start -n dev.windroid.app/.MainActivity

# 3) 取回报告（等待几秒让探针运行完毕）
adb shell run-as dev.windroid.app cat files/probe-report.txt
adb exec-out run-as dev.windroid.app cat files/probe-report.txt > probe-report.txt
```

## 同一设备的其它已验证路径

- **adb shell（shell 域）直接运行独立 `wnprobe`**：`adb push build-host-ndk/host/wnprobe /data/local/tmp/wnprobe && adb shell chmod 755 /data/local/tmp/wnprobe && adb shell /data/local/tmp/wnprobe` → `ALL PASS (14 checks)`、退出码 0（此路径保留父进程 raw `svc` x8=18 隔离探测）。
- **Linux arm64 CI**：`ubuntu-24.04-arm` 原生构建并运行 `host/wnprobe`，退出码 0、14/14 通过（见 Actions `ci.yml` 日志）。
- **16 KiB 对齐**：修复前 `llvm-readelf -l` 显示 PT_LOAD `Align 0x1000`，HONOR 弹出「此应用不符合 16 KB 对齐要求」兼容性对话框；修复后 PT_LOAD `Align 0x4000`，`zipalign -c -P 16 4` 通过，安装后无警告。

## 已知差异与限制

- 应用进程继承 zygote 的 seccomp 策略：在 HONOR Android 17 上，未装 SIGSYS 处理器时父进程的 raw `svc #0` x8=18 被 `SECCOMP_RET_TRAP` 终止（Java 侧 `exit=159`），所以 App 模式使用 `--app-domain` 跳过父进程该隔离探测，14 项检查中第 14 项相应变为确认父进程 `getpid()` 正常。其它机型/Android 版本/OEM 的策略可能不同，欢迎提交兼容性矩阵报告。
- 证据仅证明**探针链路**（`svc` → seccomp/SIGSYS → `SvcTrap` → 用户态处理器 → 寄存器写回）在普通 App 进程内可运行；**不代表**已实现 PE 加载/执行、Win32 子系统或可运行 Windows 程序。
- 报告中的 PID、地址、耗时每次运行都会变化，属正常现象；判定以 `result=PASS`、`checks=14`、`failures=0`、`exit=0` 及 `ALL PASS` 为准。
