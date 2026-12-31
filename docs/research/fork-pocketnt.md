# 路线 B 操作指南：基于 PocketNT 做一个合规的自己的分支

> 适用：你决定「尽快有自己的、能装上手机的软件」。目标仓库 <https://github.com/everettjf/PocketNT>（`main`，`versionName 0.5.5`，`versionCode 59`）。
> **先读**：这是工程与合规清单，不是已验证的构建日志——本机（Windows，无 WSL）尚未实际构建过。上游构建说明见仓库 `docs/development.md`。

---

## 0. 先做的最小验证（半小时，不需要写代码）

1. 准备一台 **ARM64、Android 10+** 的手机，约 14 GB 空闲空间，6–8 GB 内存更佳；确认不是 16 KB 页大小的机型（App 会提示）。
2. 装官方 APK：<https://github.com/everettjf/PocketNT/releases/latest>（文件形如 `PocketNT-0.5.5.apk`）。
3. 首次启动按引导从微软服务器下载 Windows 11 Arm 镜像（约 6.4 GB，App 内显示进度与校验）。
4. 可能需要在开发者选项允许子进程（Android 13+ 的 phantom process killer；类似 iDroid 的 `Allow processes` 步骤）。以 App 内提示与上游 `docs/install.md` 为准。
5. 验证：进桌面，运行记事本/资源管理器/cmd，试一个 x64 程序（如 7-Zip 或 Node）。记录你的机型、Android 版本、芯片、内存、GPU（Vulkan 支持）、启动耗时与问题。
6. 备好 Windows 11 授权（微软零售/数字许可），并知晓「不要在此环境运行不可信程序」的安全提示。

> 真机测试是唯一验收方式。上游 `AGENTS.md` 明确要求：**不要用 Android 模拟器**；只用真机（adb）测试；不要替用户输入锁屏 PIN 或改动手机设置。

---

## 1. 合规改名清单（GPL-3.0 + ADDITIONAL-TERMS）

先读仓库根的 `LICENSE`、`ADDITIONAL-TERMS.md`、`TRADEMARKS` 类说明。要求汇总：

- [ ] 衍生作品以 **GPL-3.0** 发布并公开完整源码（含你的修改）。
- [ ] 换一个**自己的名字**：不能叫 "PocketNT"，不能加前后缀或近似名。**建议不要叫 "WinDroid"**（GitHub 已有两个同名项目），例如自拟一个独特名字。
- [ ] 换**自己的图标**（`app/res/drawable/ic_launcher*.xml`）。
- [ ] 换**应用 ID**（不能是 `com.pocketnt.app`）。
- [ ] 在 README/关于页注明「这是基于 PocketNT 的修改版」并说明改了什么；可保留对 PocketNT 的致谢与版权声明。
- [ ] Update（检查更新）与 Report a problem（反馈）链接改到**自己的仓库**。
- [ ] 不要用 PocketNT 或作者名义为你的版本做宣传；不要在发布页暗示由原作者维护。

### 1.1 具体要改的文件（基于 `main` 快照 0.5.5 的检索结果，改前请再核对）

| 位置 | 现状 | 改成 |
| --- | --- | --- |
| `app/AndroidManifest.xml` | `package="com.pocketnt.app"`，`versionCode 59`，`versionName 0.5.5`；provider authorities 含 `com.pocketnt.app.files` / `com.pocketnt.app.documents` | 你的包名（如 `com.yourname.yourapp`）+ 自己的版本号；authorities 同步换成 `<你的包名>.files` / `.documents` |
| `app/res/values/strings.xml`（及 `values-*` 共约 25 个语言文件） | `app_name` 等文案含 "PocketNT" | 改成你的产品名（`app_name` 原为 `translatable=false`，其余语言里的显示名也一并替换） |
| `app/src/com/pocketnt/app/Updates.java` | `:33 REPO="everettjf/PocketNT"`，`:118` 拼 `PocketNT-<version>.apk` 下载链，`:158` 调 GitHub API | 指向你的仓库、你的发布 APK 文件名 |
| `app/src/com/pocketnt/app/Report.java` | `:54 NEW_ISSUE="https://github.com/everettjf/PocketNT/issues/new"` | 你的仓库 issues |
| `app/src/com/pocketnt/app/About.java` | `:14 SITE="https://pocketnt.com"`、`SOURCE="https://github.com/everettjf/PocketNT"` | 你的站点/源码仓库；保留一句 "based on PocketNT (GPL-3.0)" |
| `app/src/com/pocketnt/app/Kept.java` | `:22 MORE="https://pocketnt.com/docs/use#when-android-ends-windows"` | 你的文档或改为致谢页 |
| `app/src/com/pocketnt/app/Star.java` | `:14 PAGE="https://github.com/everettjf/PocketNT"` | 你的项目页（或移除） |
| `app/res/drawable/ic_launcher*.xml` | 旧图标（前景/背景/单色自适应图标） | 你的图标 |
| Java 源码中的 `com.pocketnt.app` 包名 | 约 51 个 Java 文件引用 "PocketNT" 文本/包名 | 字符串替换即可；`com.pocketnt.app` 作为代码包名属于允许保留的「源码内部命名」，但换成自己的包名更干净，也能避免应用 ID 冲突 |
| `scripts/build_apk.sh` | 用 `POCKETNT_APP_ID`（默认 `com.pocketnt.app`）做 `--rename-manifest-package` 并 `sed` 重写 provider authorities | 可继续用该脚本传环境变量；或按上表手工改 manifest 后保持一致 |
| README / 发布页 | 上游介绍 | 你的介绍 + "This is a modified version of PocketNT, licensed under GPL-3.0. Changes: ..." + 保留原始版权与 LICENSE |

> 名字替换时注意不要改坏协议/标识符/上游目录约定；只改**面向用户的名字、图标、包名、链接**，内部的 `pocketnt` 可执行名、`libpocketnt.so` 等保持不动（这是上游明确允许的）。

---

## 2. 构建环境

上游 `docs/development.md` 要求（macOS 或 Linux）：

| 工具 | 用途 |
| --- | --- |
| Android NDK | 编内核/图形/声音/安装器 native 库（`scripts/build_kernel.sh`，NDK + CMake + Ninja → `build/android/`） |
| Android SDK build-tools | aapt2 / d8 / apksigner（`scripts/build_apk.sh`） |
| CMake、Ninja | 内核构建 |
| **Zig** | 编 Windows 侧的 shell（`scripts/build_shell.sh` → `build/guest/pntshell*.exe`）和驱动基础 |
| **llvm-mingw**（release 必需，ARM64EC 交叉编译） | 编 Windows 侧驱动 DLL（`scripts/build_driver.sh`：`pntd3d`/`pntaudio`/`pntvk`/`pntgl`/`pntsxs`/`pntui` 等，含 ARM64EC 变体） |
| Python 3、JDK | 辅助脚本与 Java 编译 |
| 签名密钥 | 默认 `~/.android/debug.keystore`（storepass/keypass `android`）；发布用你自己的 keystore |

构建顺序：`build_kernel.sh` →（如从源码构建）`build_shell.sh`、`build_driver.sh` → `build_apk.sh`（最后执行）。debug 构建可设 `POCKETNT_RELEASE` 不定义以保留调试能力。构建后的 APK 位于脚本输出目录（上游文档写 `build-apk/PocketNT.apk`；你改包名/名后文件名可能不同）。

### 2.1 本机（Windows）现状

- 已有：JDK 21、Android SDK（platforms 35/36/37、build-tools 34/35/36、NDK 27/29、CMake 3.22.1、platform-tools）。**缺：WSL/Linux 环境、Zig、llvm-mingw、Ninja（需确认）、以及上游脚本本身可能只兼容 Unix shell。**
- 现实做法（任选其一，需你确认后再动）：
  1. **安装 WSL2 + Ubuntu**（`wsl --install`，通常需要管理员权限并重启；然后在 Ubuntu 内装 NDK/SDK 命令行工具、Zig、llvm-mingw、Python、JDK）；
  2. 用 **Linux 云主机 / CI（GitHub Actions `ubuntu-latest`）** 构建 APK 并下载；
  3. 本机 Git Bash + Windows 原生工具链：不推荐，脚本依赖 Unix 工具与路径假设，调试成本高。
- 上游文档假设的工具安装路径以其 `docs/development.md` 为准；第一次构建前把该文档完整读一遍。

---

## 3. 建议的分支工作流

1. Fork <https://github.com/everettjf/PocketNT>，clone（如本机 GitHub 网络不稳，可用 `https://ghproxy.net/https://github.com/<you>/<repo>.git` 或 `git clone` 后配置代理；API/raw 有限速，见下）。
2. 新建分支 `windroid-m0-rename`：完成第 1 节全部改名、图标、包名、链接、README 改动；保留 `LICENSE` 与 `ADDITIONAL-TERMS.md`。
3. 本地构建出第一个 APK（保持功能零改动），在真机安装、确认版本名/图标/包名/更新链接均为你自己的。
4. 发布：GitHub Release 附 APK + 源码 tag；README 标注 GPL-3.0、修改说明、功能/已知限制、安全提示、Windows 许可提示。
5. 之后才做差异化：例如中文优先的桌面/镜像引导、更明确的权限与安全边界提示、对特定机型（国内品牌）兼容性修复。每项改动写进 CHANGELOG / README「Changes」。
6. 可选：把通用修复以 PR 回馈上游（注意上游可能要求保留其应用 ID 与名字用于官方构建）。

### 3.1 网络与下载备忘（本机实测）

- `github.com` / `raw.githubusercontent.com` / `cdn.jsdelivr.net` 直连经常被重置或超时；`api.github.com` 可用但共享 IP 易限流；`codeload.github.com` 慢但可用。
- 可用镜像前缀：`https://ghproxy.net/https://...`（实测可读 raw 文件）；大文件建议发布时用 Release 附件或网盘，自建/可信镜像。
- 下载后校验 SHA-256，并在构建脚本里避免把 Windows 镜像/微软文件打进仓库或 APK。

---

## 4. 验收清单（M0 分支）

- [ ] 真机（Android 10+、ARM64）安装成功，启动进入自己的桌面
- [ ] 桌面/图标/应用名/包名/关于页/检查更新/反馈链接全部是自有标识
- [ ] 能启动一个 Windows 程序（如记事本、cmd、7-Zip）
- [ ] 源码已公开（GPL-3.0），README 说明「基于 PocketNT 的修改版」及修改项，保留原 LICENSE 与版权声明
- [ ] 安全提示（勿运行不可信程序）、不捆绑 Windows 文件、提示自备 Windows 11 许可

---

## 5. 常见问题

| 现象 | 可能原因 / 处理 |
| --- | --- |
| 启动提示 16 KB 页 | 机型不兼容，明确告知用户 |
| 下载镜像失败/校验不通过 | 微软服务器网络问题或 storage 不足；确保网络与空间，重试；不要提供来路不明的镜像 |
| 子进程被杀 | Android 13+ phantom process killer：按 App 引导在开发者选项允许子进程 |
| 图形卡/黑屏 | GPU/Vulkan 驱动兼容；先用 WARP 路径，反馈给上游时附机型 |
| 只有自写壳而非 Windows 开始菜单 | 微软打包应用（含 Windows 自带 Explorer/任务栏/设置）上游暂不支持，属于已知限制 |
| 构建报缺 arm64ec-w64-mingw32-clang++ | 安装 llvm-mingw，或做非 release 构建（驱动退回 Zig x64 方案；release 强制要求） |
