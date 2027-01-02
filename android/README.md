# WinDroid Android 探针 APK（`dev.windroid.app` v0.7.0）

这是一个**用于验证用户态 NT 内核与真实 Windows 用户态二进制执行路径**的可安装 Android 应用：它在普通 App 进程（应用 UID，无 root）里依次启动内置原生阶段，并在合并结果与界面显示每条断言：

1. `wnprobe`：guest `svc` → seccomp `SECCOMP_RET_TRAP` → `SIGSYS` → `SvcTrap` → 用户态处理器 → 寄存器/PC 写回（14 项）。
2. `wnkernel`：经同一条链路驱动真实 `NtKernel`，验证 PE 导出服务绑定、虚拟内存、事件、区段、文件与 `NtClose` 统一关闭（20 项）。
3. `wnpe`：项目自制 ARM64 PE32+ `hello.exe` 加载、映射、IAT 修复并经内核写文件后退出（13 项）。
4. `wnrealntdll`（可选）：加载用户自备真实 Windows 11 ARM64 `ntdll.dll`，在内存把 979 个服务槽改写为 `movz x8,#18; svc #ssn; ret` 门控桩，再让自制 `hello_real.exe` 经真实门控桩驱动 `NtKernel`（18 项）。
5. `wrealimage`（可选）：对用户自备真实 `cmd.exe` 导入闭包做 API Set、转发导出、基址重定位、IAT 静态加载校验，不执行微软代码（1 项）。
6. `wnrealinit`（可选，v0.6.0 新增）：在**本 App 进程内**加载并执行用户自备真实 Windows 11 ARM64 `cmd.exe`、`ntdll.dll`、`kernelbase.dll`、`kernel32.dll`、`ucrtbase.dll` 与 NLS/MUI 资源，经真实用户态加载器初始化后运行 `cmd.exe /c ver` 与 `cmd.exe /c dir C:\`，由 `NtKernel` 终止进程并校验真实输出（4 项）。

**v0.7.0 真机结果（2027-01-01，HONOR BKQ-AN00 / Android 17 API 37 / arm64-v8a）**：经系统文件选择器导入用户自备的 `cmd-core` `.wdimg` 后自动重跑，六阶段 **70/70 PASS**（14+20+13+18+1+4，`exit=0`，`elapsedMs=1416`）。第六阶段真实 `cmd.exe` 输出 `Microsoft Windows [Version 10.0.26300.0]` 与 437 字节 `C:\` 目录列表（卷标 `WinDroid`）。报告见 [`docs/evidence/windroid-image-import-v070-probe-report.txt`](../docs/evidence/windroid-image-import-v070-probe-report.txt)、[导入后界面](../docs/evidence/windroid-image-imported-v070-honor-bkq-an00.png)。清空样本后的导入前基线为 **47/47**（[截图](../docs/evidence/windroid-image-before-import-v070-honor-bkq-an00.png)）；v0.6.0 历史证据见[报告](../docs/evidence/app-domain-real-cmd-exec-honor-bkq-an00.txt)与[终端截图](../docs/evidence/app-domain-real-cmd-terminal-honor-bkq-an00.png)。

> **边界**：它仍是研究原型，不是通用 Windows 运行器。真实执行仅覆盖当前受控 `wnrealinit` 路径中的 `cmd.exe` 内置命令；没有交互式控制台、完整 Win32k/GUI、网络、音频、多进程会话与通用兼容层。v0.7.0 的 `.wdimg` 导入只接受固定 8 文件 `cmd-core` 配置，是受控精简文件导入，**不是**完整 WIM/ISO 展开或系统启动；完整镜像展开与启动链是后续路线。**仓库、APK 与 CI 均不包含微软二进制**；可选阶段所需文件由用户自备、仅放在设备 App 私有目录，缺失时该阶段干净 `SKIP` 并以 0 退出。App 是 **debug 签名**，只适合开发/测试设备，不是正式发布包。设计与限制见 [ADR-0008](../docs/adr/0008-real-cmd-execution.md) 与 [ADR-0009](../docs/adr/0009-slim-image-import.md)。
>
> **分支状态（2027-01-02，`bringup/smss-real-image` 实验分支）**：本文件描述 v0.7.0 发布基线。实验分支的真实 `smss.exe` 启动**未完成**、不属于 v0.7.0；`WN_SYNC_TP`、`WN_BYPASS_SMSS_INIT` 仅用于宿主探针诊断，非生产功能。仓库不存在 `RegistryHive`/离线 Hive 解析器，也未注册 `NtEnumerateKey`；当前实验分支宿主为 30 个内置核心服务名、共 64 个注册服务名（见 [NT 接口台账](../docs/research/nt-interface-ledger.md)）。

## 规格

| 项目 | 值 |
| --- | --- |
| 包名 | `dev.windroid.app` |
| 版本 | `versionCode 7` / `versionName 0.7.0` |
| minSdk / targetSdk | 29 / 34 |
| ABI | `arm64-v8a` |
| 原生探针 | `lib/arm64-v8a/libwnprobe_exec.so`、`libwnkernel_exec.so`、`libwnpe_exec.so`、`libwnrealntdll_exec.so`、`libwrealimage_exec.so`、`libwnrealinit_exec.so`；均 PIE、16 KiB PT_LOAD 对齐 |
| 构建方式 | **免 Gradle**：`android/build_apk.sh` + Android SDK（NDK/CMake、`javac`、`d8`、`aapt2`、`zipalign`、`apksigner`） |
| CI 产物 | GitHub Actions **Android APK**，artifact `windroid-probe-apk`（内容随源码提交更新，需下载该次提交的构建） |

## 目录结构与源码

| 路径 | 作用 |
| --- | --- |
| `android/AndroidManifest.xml` | 单 Activity；`debuggable="true"`、`extractNativeLibs="true"`（释放原生探针并从 `nativeLibraryDir` 启动） |
| `android/src/dev/windroid/app/MainActivity.java` | 纯 Java 界面：设备/系统信息卡、六阶段介绍、状态卡（`ALL PASS` / FAILED）、「重新运行探针」、终端日志区 |
| `android/src/dev/windroid/app/ProbeRunner.java` | 在独立子进程以 `--app-domain` 依次运行六个原生探针，捕获输出并按 `[PASS]/[FAIL]/result:` 统计，合并报告写入 `files/probe-report.txt` |
| `android/src/dev/windroid/app/ImageImporter.java` | v0.7.0 `.wdimg` 导入器：后台校验清单/ZIP 条目/大小/CRC/SHA-256，写 staging，成功后原子替换并保留备份以便失败恢复；无额外依赖 |
| `android/build_apk.sh` | 一键 NDK 构建六原生库、编译 dex、打包、16 KiB 对齐、debug 签名 |
| `host/src/wnrealinit.cpp` | v0.6.0 真机执行研究运行时：PEB/TEB/LDR、KnownDlls、页后备、NLS/MUI、真实加载器初始化、受控 `cmd.exe` 运行与验收 |
| `.github/workflows/android-apk.yml` | 在 `ubuntu-latest` 构建 APK 并上传 artifact |

## 构建

需要（本地 Git Bash / Linux / macOS）：

- Android SDK：`platforms;android-35`、`build-tools;35.0.0`、`ndk;27.2.12479018`、`cmake;3.22.1`；
- JDK 17（`java`、`javac`、`keytool` 在 PATH）；Python 3（用于打包 zip，可用 `PYTHON_BIN` 指定）；生成 `hello.exe`/`hello_real.exe` 内嵌数组需要 NDK 的 `llvm-readobj`/`llvm-objcopy` 或 `LLVM_BIN`；
- 可用的 debug keystore：默认 `~/.android/debug.keystore`（不存在时脚本用 `keytool` 生成）。

```sh
export ANDROID_HOME="$HOME/Android/Sdk"   # 或你的 SDK 路径
bash android/build_apk.sh                 # 产物：android/build/WinDroid-probe-debug.apk
```

脚本流程：

1. 用 NDK 工具链 CMake + Ninja 配置并构建 root 工程的 `wnprobe`、`wnkernel`、`wnpe`、`wnrealntdll`、`wrealimage`、`wnrealinit`（`-DWINDROID_BUILD_TESTS=OFF`，输出 `android/build/native`），把六个 `lib*_exec.so` 复制到 `android/build/package/lib/arm64-v8a/`；
2. `javac`（`-source 11 -target 11`，只依赖 `android.jar`）→ `d8` 生成 `classes.dex`；
3. `aapt2` 编译链接资源与 manifest；
4. Python `zipfile` 把 `classes.dex` 与六个原生库合并进 APK：dex 压缩，原生库为 **`ZIP_STORED`**；
5. `zipalign -f -P 16 4` 对齐并 `zipalign -c -P 16 4` 自检；
6. `apksigner` 用 debug key 签名（v2/v3），打印 APK 字节数与 SHA-256。

## 安装与运行

```sh
adb install -r android/build/WinDroid-probe-debug.apk
adb shell am start -n dev.windroid.app/.MainActivity

# 查看 App 私有目录中的原始报告（debuggable 应用可用 run-as）
adb exec-out run-as dev.windroid.app cat files/probe-report.txt > probe-report.txt
adb logcat -s WinDroidProbe:I
```

- 启动后自动依次运行六个阶段。没有微软样本时前三阶段 **47 项 PASS**；可选阶段缺失分别 SKIP。v0.7.0 导入合格 `cmd-core` 镜像或手工放好所需文件时 **70 项 PASS**。界面显示 `App 版本 v0.7.0`、`ALL PASS`、检查数、退出码与耗时，以及“Windows 镜像 未导入/已就绪/失败”状态。
- 状态判定要求每个已运行阶段 exit=0、至少一条检查、无 FAIL 且包含 `ALL PASS` 或 `result: PASS`；跳过阶段退出 0 且不计数。任一已运行阶段失败，合并 `result=FAIL`。第六阶段由 `NtKernel` 终止报告退出状态，单阶段超时 90 秒。
- 若设备前次已装旧版，建议 `adb uninstall dev.windroid.app` 后重装，避免旧版本或旧原生库缓存。

### 可选输入文件（用户自备，不入库）

`run-as` 无权直接读取 `/data/local/tmp` 下其他所有者的文件，需先 `adb push` 到 `/data/local/tmp/…` 再由 App 自己复制进私有目录；以下步骤在设备上执行，完成或测试后删除样本/临时副本。

**v0.7.0 推荐入口：导入 `.wdimg`。** 在开发机用用户自备的 Windows ARM64 副本按 [`docs/adr/0009-slim-image-import.md`](../docs/adr/0009-slim-image-import.md) 的白名单生成镜像：

```sh
python tools/windroid_image.py pack /path/to/user-owned/windows-root -o windroid-cmd-core.wdimg --profile cmd-core
python tools/windroid_image.py verify windroid-cmd-core.wdimg
adb push windroid-cmd-core.wdimg /sdcard/Download/
```

在 App 点「导入精简 Windows 镜像（.wdimg）」，从系统文件选择器选择该文件。导入器只支持 `windroid-image/1`、ARM64、`cmd-core` 的精确 8 个路径，全部校验通过后替换 `files/root/` 并自动重跑探针。真机实测 6,240,043 字节镜像（8 文件，原始 17,012,408 字节）导入后 70/70；翻转 1 字节的副本报 `invalid entry CRC`，显示“原 files/root/ 未被替换”，旧镜像与旧报告保留。`tools/windroid_image.py` 只做本项目的精简 ZIP 容器，不解析 WIM/ESD/ISO，也不下载微软文件。导入后 `files/image-summary.txt` 记录 profile、文件数、原始字节数与导入时间。

1. **第四阶段 `ntdll.dll`**：优先使用 `files/root/Windows/System32/ntdll.dll`，否则使用 `files/ntdll.dll`。最简单是先按第 3 步准备完整树；只测第四阶段也可这样放入旧路径：

   ```sh
   adb push /path/to/user-owned/ntdll.dll /data/local/tmp/ntdll.dll
   adb shell run-as dev.windroid.app mkdir -p files
   adb shell run-as dev.windroid.app cp /data/local/tmp/ntdll.dll files/ntdll.dll
   adb shell rm /data/local/tmp/ntdll.dll
   ```

   已测样本 Windows 11 ARM64 build 26300.9457 `ntdll.dll`（4,359,168 字节，SHA-256 `60ef561645b50dce71ad0919dbbef3ad334a0489432cde718e75b73b558c7997`）。独立验证阶段时不存在真实样本会 SKIP；不匹配/不可解析的文件会让第四阶段 FAIL。

2. **第五阶段静态加载**：若存在旧的 `files/system32/cmd.exe`，`wrealimage` 读取该目录；否则读取 `files/root/Windows/System32/`。最少需要 `cmd.exe`、`apisetschema.dll`、`ucrtbase.dll`、`ntdll.dll`、`kernelbase.dll`、`kernel32.dll`。只做静态校验，输出 `root: cmd.exe status: LOADED`、模块/导入/转发数、IAT 校验与 `result: PASS`。

3. **第六阶段真实执行**：必须存在 `files/root/Windows/System32/cmd.exe`。把用户自备的 ARM64 Windows 系统目录放到 App 私有 `files/root/Windows/System32/`，保持相对结构（`en-US/` MUI 子目录与 `locale.nls` 均位于 System32 内；建议保留完整原树的相对结构）。真机 `find` 实测该目录共 27 个文件，除五个核心模块外还含 `apisetschema.dll`、`kernel.appcore.dll`、`msvcrt.dll`、`locale.nls`、`en-US/cmd.exe.mui`、`en-US/kernelbase.dll.mui` 以及 `advapi32/bcrypt/bcryptprimitives/combase/gdi32/gdi32full/imm32/msvcp_win/ole32/oleaut32/powrprof/rpcrt4/sechost/user32/win32u/wintrust` 等相邻 DLL，清单见 [`docs/evidence/README.md`](../docs/evidence/README.md)。脚本无需修改：App 检测到 `cmd.exe` 就自动执行第六阶段，输出写入 `C:\windroid-ver.txt` 与 `C:\windroid-dir.txt`，报告在 `files/probe-report.txt`。

## 16 KiB 页对齐（Android 15+ 要求）

HONOR Android 17 实测：`lib/arm64-v8a/libwnprobe_exec.so` LOAD 未 16 KiB 对齐时系统弹出「此应用不符合 16 KB 对齐要求」。修复分两层，六个原生目标都适用：

1. `host/CMakeLists.txt`：原生探针以 PIE 链接并加 `-Wl,-z,max-page-size=16384`，使 ELF PT_LOAD `Align=0x4000`；`wnrealinit` 含 AArch64 汇编桥，同时满足对齐。
2. `android/build_apk.sh`：`.so` 以 `ZIP_STORED` 打包并用 `zipalign -P 16` 按 16 KiB 对齐偏移。

核对（NDK llvm-readelf 或对应 llvm-readelf 均可）：

```sh
for f in wnprobe wnkernel wnpe wnrealntdll wrealimage wnrealinit; do
  llvm-readelf -l android/build/package/lib/arm64-v8a/lib${f}_exec.so | grep LOAD   # 期望 Align 0x4000
done
zipalign -c -P 16 4 android/build/WinDroid-probe-debug.apk                            # 期望退出 0、无输出
```

## 为什么使用 `--app-domain`

App 进程继承 zygote 的 seccomp 过滤器：在 HONOR Android 17 上，未安装 SIGSYS 处理器的 App 父进程执行 raw `svc` + `x8=18`（Linux `__NR_lookup_dcookie`，也是 WinDroid 的门控号）会被继承策略 `SECCOMP_RET_TRAP` 以 SIGSYS（状态 159）终止。因此 `ProbeRunner` 给全部六个阶段传 `--app-domain`：前三阶段跳过父进程不安全的原始探测，各 guest 在执行前自行安装备用信号栈、SIGSYS 处理器与只 TRAP syscall 18 的过滤器；`wnrealntdll/wrealimage` 接收 `--app-domain` 走受控路径；`wnrealinit` 在该模式下安装门控、加载真实 `cmd.exe` 并完成真实调用。真机 v0.6.0 六阶段完整通过，报告见上。

## CI 产物

`.github/workflows/android-apk.yml` 在相关 push/PR 与手动 `workflow_dispatch` 时运行：安装 Android SDK 组件 → `bash android/build_apk.sh` → 输出 APK 大小/SHA-256 → `actions/upload-artifact@v4` 上传 `windroid-probe-apk`（保留 30 天）。下载：**Actions → Android APK → 对应运行记录 → Artifacts → windroid-probe-apk**。

## 已验证证据

索引见 [`docs/evidence/README.md`](../docs/evidence/README.md)。HONOR BKQ-AN00（Android 17 / API 37，arm64-v8a）App 域：

- **v0.7.0**：清空样本后 **47/47**（无可用镜像，可选阶段 SKIP）；经真实 SAF 选择器导入用户自备 `cmd-core` `.wdimg`（6,240,043 字节）后 **70/70**（exit=0，elapsedMs=1416）；篡改镜像被 CRC 校验拒绝，原文件树与报告未变。证据见[导入后截图](../docs/evidence/windroid-image-imported-v070-honor-bkq-an00.png)、[拒绝损坏镜像截图](../docs/evidence/windroid-image-rejected-v070-honor-bkq-an00.png)、[报告](../docs/evidence/windroid-image-import-v070-probe-report.txt)。
- **v0.6.0**：70/70（14+20+13+18+1+4，exit=0，elapsedMs=1725）。第六阶段真实执行 `cmd.exe /c ver` 与 `/c dir C:\`，真实输出见[报告](../docs/evidence/app-domain-real-cmd-exec-honor-bkq-an00.txt)、[结果截图](../docs/evidence/app-domain-real-cmd-exec-honor-bkq-an00.png)、[第六阶段终端截图](../docs/evidence/app-domain-real-cmd-terminal-honor-bkq-an00.png)。样本由用户自备，不入库。
- **v0.5.0**：66/66，报告 [`app-domain-real-image-loader-honor-bkq-an00.txt`](../docs/evidence/app-domain-real-image-loader-honor-bkq-an00.txt)。
- **v0.4.0**：65/65，报告 [`app-domain-real-ntdll-honor-bkq-an00.txt`](../docs/evidence/app-domain-real-ntdll-honor-bkq-an00.txt)。
- **v0.3.0**：47/47，[报告](../docs/evidence/app-domain-windroid-pe-honor-bkq-an00.txt)、[截图](../docs/evidence/app-domain-windroid-pe-honor-bkq-an00.png)。历史 v0.2.0（34/34）与 v0.1.x（14/14）也在 `docs/evidence/`。
