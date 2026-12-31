# 调研报告：iDroid 的原理，以及 Android 免 root 运行 Windows 的可行路线

> 检索日期：2026-12-31（Asia/Shanghai）。以下内容来自公开仓库 README、`docs/architecture.md`、`docs/install.md`、`docs/windows-image.md`、`docs/roadmap.md`，以及公开搜索结果。链接见文末。

---

## 1. iDroid 是什么，它到底怎么工作

[tiann/iDroid](https://github.com/tiann/iDroid) 的目标：**在不 root、不刷机、不做 CPU 模拟的普通 Android App 里，原生运行未修改的 iOS**（默认 iOS 27.2.1 for iPhone 14，也实验性支持 iPadOS、macOS、watchOS、tvOS、visionOS）。许可证 GPL-3.0（含商标条款：修改版必须换名字和图标）。

核心机制（来自 `docs/architecture.md`）：

- **`ikernel` 扮演 XNU。** 一个静态链接的 C++20 arm64 程序，映射固件的 dyld shared cache、`dyld` 和目标 Mach-O 可执行文件，然后进入 guest 代码执行。
- **每个 `svc #0x80` 都被 seccomp 拦下。** seccomp 过滤器按「指令地址」区分：`ikernel` 自己的系统调用放行，iOS 代码发出的 `svc #0x80` 变成 `SIGSYS`，由 `ikernel` 按调用号分派：BSD 系统调用、Mach trap、Mach IPC（端口/权限/消息/端口集/MIG）、`kqueue`/`kevent`、pthread workqueue、IOKit。
- **每个 iOS 进程 = 一个 Linux 进程**（由 `fork` 创建）。跨进程共享的内核状态（端口、消息、进程表、IOSurface、内存条目）放在一块共享内存 arena 里。
- **固件预处理（`fwprep cache`）**：把 dyld shared cache 重定位到 slide 0、改写线程指针读取；arm64e 代码在关闭指针认证（PAC key）的方式下运行；对缺少 Armv8.3 特性（PAuth/RCpc/JSCVT/LSE 等）的 CPU 做指令改写或在 `ikernel` 里软件模拟不支持指令。
- **硬件是「描述」出来的，不是模拟的**：IOKit 注册表由手机自己的 device tree 生成；无 GPU 加速时用 framebuffer 软件渲染；有 GPU 时 Metal 跑在 Vulkan 上（`gpu/`：reims-vgpu / metal2vulkan）；音频由 iOS 内的驱动插件转给 Android。
- **Android App 就是手机本身**：App 把 `ikernel`、`fwprep`、`gpu-host` 打包成 `lib/arm64/` 下的 native library（Android 只允许执行 App 自身 native 库目录里的文件），固件下载到 App 私有目录，启动 `launchd`，把画面显示出来、把音频放出来。所有 iOS 进程都是 App 进程的子进程。
- **不含苹果代码**：固件由 App 在首次启动时直接从苹果服务器下载（iOS 约 11 GB），苹果软件受苹果许可约束。

iDroid 的硬件门槛（其 README「Requirements」）：

| 项目 | 要求 |
| --- | --- |
| CPU | arm64 且支持 LSE 原子指令 |
| 内核 | Linux 4.19+（无 PAC）；带 PAC 的需 Linux 5.13+ 或回移了 PAC key 控制的 Android 5.10 GKI |
| 内存 | 最低 6 GB（推荐 8 GB）；4 GB 及以下不支持 |
| 存储 | iOS 需约 50 GB 空闲（其他系统 24–65 GB） |
| GPU | Android 11+ 且 GPU 在支持列表内；否则只能用很慢的 CPU 渲染 |
| 固件 | 从苹果服务器下载，用户自行遵守苹果许可 |

> 一句话概括这个思想：**不虚拟 CPU、不做指令翻译；在普通 App 的进程里放一个「用户态内核」，用 seccomp 把 guest 发给内核的陷入（trap）截下来，自己以用户态代码替内核应答；guest 的每个进程就是宿主的一个普通进程。** 这要求 guest 与宿主指令集相同（arm64），且 guest 是「系统调用/SVC 陷入式」调用内核的，才能被 seccomp 按指令地址区分。

---

## 2. Windows 的对应物已经存在：PocketNT

[everettjf/PocketNT](https://github.com/everettjf/PocketNT) 的 README 第一句：

> **Run Windows programs on Android, and in beta on Linux and macOS: ARM64 natively, x64 and 32-bit x86 too.** PocketNT is a user-mode NT kernel. It loads unmodified Windows programs and Microsoft's own DLLs into ordinary processes, where ARM64 code runs directly on the phone's CPU, and it answers the system calls they make. There is no virtual machine.

README 的「Thanks」明确写着：**受 iDroid 启发**（"To iDroid, which runs iOS on Android. It showed that another system's programs can run natively on a phone, on a kernel made for them, and gave us the idea for PocketNT."）。所以它就是我们想要的「Windows 版 iDroid」。

### 2.1 架构（来自 `docs/architecture.md`）

- **一个 Windows 进程 = 一个运行着 `pocketnt` 的 Linux 进程。** 内核与 Windows 代码共享该进程地址空间；`AddressSpace`（`vm.hpp`）维护 Windows 视角的每一段内存（分配基址、状态、保护属性、类型）。
- **启动（`boot.cpp`）**：映射 `ntdll.dll` 和目标程序，构造 PEB、首个线程的 TEB、`KUSER_SHARED_DATA`、进程参数、API set schema、NLS 表；线程跳进 `LdrInitializeThunk`，由 **微软自己的 Windows 加载器**接管：加载 DLL、跑初始化器、调用程序入口。PocketNT 只负责应答系统调用。
- **系统调用拦截**：ARM64 Windows 用 `svc #0` 进内核，服务号放 `x8`。`trap.cpp` 安装 seccomp 过滤器，只放行内核自身代码和 libc 的 `svc`，其余 `svc` 触发 `SIGSYS`；handler 保存 Windows 寄存器、切换 `x18`（Windows 把 TEB 放这里），再按号分派。
- **调用号不写死**：启动时 `bind_syscalls`（`syscall.hpp`）读取 `ntdll` 每个导出的 `Nt*` 桩函数里的 `svc` 立即数（之后还有 `win32u`），把号绑定到按名字注册的 handler（`NTSYS(NtSomething)`），因此不绑定某一个 Windows build。
- **进程模型**：子进程由 `zygote`（进程会话开始时、装 seccomp 之前 fork 出来的内核副本）fork 产生；父进程通过控制 socket 传 `BootSpec` 和继承句柄对应的文件描述符；跨进程共享状态放 session 共享内存（窗口、GDI 对象、注册表改动、跨进程内核对象，见 `win32k/session.cpp`、`ke.hpp`）。
- **NT 侧功能面**（`kernel/src/nt/`，约 60 个文件）：虚拟内存/节/映像、对象与句柄、文件系统（C: 是 root，Z: 是宿主 `/`，大小写不敏感，inotify 监视）、注册表（原地读 hive，改动记在旁边的日志里）、事件/互斥/信号量/定时器/等待、IOCP、命名管道、进程与线程、控制台/condrv、CSRSS、系统信息/性能计数器、ALPC（本地 RPC/COM 的底座）、AFD/NSI/DNS/ICMP（网络）、令牌与安全、声音、账户、时区、WNF、文件锁与共享模式、挂载管理器、PnP 设备枚举、服务触发器等。
- **win32k**（`kernel/src/win32k/`，约 40 个文件）：窗口、消息、菜单、键盘、光标、剪贴板、GDI/DC/绘制、字体、DWM/DComp、`dxgk`（显示驱动接口）、Vulkan 等。
- **图形**：微软的 Direct3D 运行时加载 PocketNT 的显示驱动（`pntd3d*.dll`，UMD），交给 `pntgpu`（Android 进程）用手机 Vulkan 驱动画；GPU 不可用时用微软软件渲染器 WARP。现状：Direct3D 9/11 与 OpenGL 3.3 走 GPU，Direct2D/DirectWrite/DirectComposition 可用，Direct3D 12 在 CPU 上。
- **x64 / x86 程序**：跑的是 Windows 自己的 Prism 翻译器。Windows 的 DLL 对 x64 程序有第二套视图（仍是 ARM64 代码），只有程序自身代码过 Prism；PocketNT 替 Prism 做 Windows 内核该做的事。ARM64 版程序最快。
- **共享映像**：`image.cpp` 把 `C:\Windows` 等目录的 PE 按内存布局预处理到 `rootfs.images` 并重定位到相同地址，DLL 页在内存里只存一份（Pixel 上桌面 13 个进程约 255 MB，否则 620 MB）。
- **Android App**：`app/` 是**不用 Gradle 的小型 Java App**（`scripts/build_apk.sh`：aapt2 + javac + d8 + apksigner）。内核以 `lib/arm64-v8a/libpocketnt.so` 形式打包（Android 只允许执行 native 库目录），`pntgpu`→`libpntgpu.so`、`pntsound`→`libpntsound.so`、`pntsetup`→`libpntsetup.so`；`pntshell.exe`、`pntd3d.dll` 等作为 assets 放进 root。`Session` 启动内核（`--session`）并用前台服务保活；`MainActivity` 显示桌面，`ProgramActivity` 显示单个程序窗口；每个 Activity 通过 socket 连到 host，拿共享内存帧缓冲和脏矩形，发送输入。
- **在手机上装 Windows**：`setup/` 是 `pntsetup`，在设备上读 Windows 镜像（ISO 的 UDF、WIM 的 LZX/LZMS 压缩），多线程解包并按校验和验证。App 知道微软服务器上的文件、大小和 SHA-256，下载后交给它；新 root 完整后才替换旧 root，并迁移用户文件夹。

### 2.2 能做什么、不能做什么（README「Status」与 `docs/install.md`、`docs/windows-image.md`）

**要求**：arm64 手机/平板，**Android 10 或以上**，约 **14 GB 空闲空间**（下载 6.4 GB 左右），**Windows 11 授权**，无需 root、无需电脑。16 KB 内存页的手机不能跑 Windows，App 会提示。不需要 root 或解锁。

**支持现状（v0.5.5，取自 README/CHANGELOG）**：

| 领域 | 现状 |
| --- | --- |
| 桌面/Shell | 自带 Start 菜单、任务栏、窗口切换器、通知区（**不是** Windows 自带的，因为后者是打包应用）；文件资源管理器/控制面板等能跑 |
| 程序 | Edge、Firefox、VS Code、LibreOffice、Paint.NET、VLC、7-Zip、Notepad++、Git、Node.js、Python 等；Windows 自带的记事本、注册表编辑器、任务管理器 |
| x64 / x86 | 通过 Windows 11 Arm 的 Prism；MSI 安装包、.NET 10 / .NET Framework 4.8（WinForms/WPF）、PowerShell 5/7、Electron、WebView2 |
| 图形 | Direct3D 9/11、OpenGL 3.3 走手机 GPU（Vulkan）；WARP 兜底；D3D12 在 CPU |
| 声音 | 通过 Android 音频播放/录音 |
| 网络 | socket、DNS、HTTPS、ping；出站共享 Android 网络，内部监听服务限制在回环 |
| 其他 | 用户账户登录、服务、lsass、本地 RPC/COM、时区、剪贴板、手机文件作 D: 盘、ISO 挂载、Android 窗口内单程序运行、手柄 |
| 实验性 | 电脑版 Linux（beta）、macOS（beta，通过小虚拟机）——与我们的手机目标无关 |

**明确不支持（至少目前）**：

- 微软商店和其他打包应用（packaged apps）——包括 Windows 11 自带的开始菜单、任务栏、设置；
- 打印、AAC 音频、Windows 防火墙、任务计划程序；
- **安全边界**：README 直言 Inside, PocketNT does not enforce Windows' own boundaries: file permissions, restricted tokens and app containers are kept but not checked. 浏览器 sandbox 能起来但保护弱于 Windows。**不要用它打开不可信的程序/文件**。程序权限 = Android 宿主 App 的权限。
- 只在 Pixel 10 Pro 和 Pixel 6 上测试过（文档如此说）；其它机型靠用户反馈。

**镜像来源**：`docs/windows-image.md` 列出的 Windows 11 Pro 26H2 build 26300.10251 的 `.esd` 直链（如英文 6.44 GB、简体中文 6.66 GB，均带 SHA-256）。PocketNT 不含 Windows 文件，下载源是微软服务器（`dl.delivery.mp.microsoft.com`，HTTP 不加密，靠校验和验证每个字节）；只支持 .esd，不支持 ISO 直接导入；用户需自备 Windows 11 许可。

### 2.3 规模与许可

- 源码（zip `main`，2026-12-31 抓取）：约 1219 个文件、11.5 MB；代码文件（C/C++/头/汇编/Java/Python/Go/脚本）约 560 个、**约 14.7 万行**。其中 `kernel/` 约 190 个文件、`app/` 含资源约 136 个文件、`tests/` 611 个文件。
- 版本：manifest `versionName 0.5.5`、`versionCode 59`；README 提到 0.5.3/0.5.2/0.5.1/0.5.0 的更新；`docs/roadmap.md` 已有 0.5.6/0.5.7 计划。
- **许可：GPL-3.0 + 附加条款（`ADDITIONAL-TERMS.md`）**：
  - 分发基于它的修改版必须同样 GPL-3.0 并公开源码；
  - 修改版**必须用自己的名字**（不能是 "PocketNT" 或前后加词或近似名）、**自己的图标**；
  - 应用 ID 不能是 `com.pocketnt.app`；
  - 要说明这是修改版以及改了什么；不得用 PocketNT/作者名义为修改版做宣传；
  - `Update` 与 `Report a problem` 必须指向自己的仓库（`Updates.java`、`Report.java`）；
  - 源码里保留 PocketNT 作为版权/出处说明是允许且欢迎的（"based on PocketNT" 可以）。
  - 源码内保留 PocketNT 作为包名/文件名/变量名是允许的。
- 仓库自称 clean room：原创代码，只依据公开文档、公开结构布局和运行时观察；不含微软代码。Windows 和所运行程序各有自己的许可。
- 构建环境：**需要 macOS 或 Linux** + Android NDK、SDK build-tools、CMake、Ninja、[Zig](https://ziglang.org)、[llvm-mingw](https://github.com/mstorsjo/llvm-mingw)（ARM64EC 驱动；非 release 构建可退回 Zig x64）、Python 3、JDK。`scripts/build_kernel.sh`（NDK+CMake+Ninja 产 `pocketnt`/`pntgpu`/`pntvk`/`pntsound`/`pntsetup`）、`build_driver.sh`（Zig 编 Windows DLL）、`build_shell.sh`（Zig 编 `pntshell*.exe`）、`build_apk.sh`（无 Gradle 手工打包，最后运行）。

---

## 3. 其他已有方案（Wine / Box64 路线）

- **[Winlator](https://github.com/winebox64/winlator)**：Android 上通过 Wine + Box86/Box64 + Vulkan 运行 Windows x86_64 应用/游戏，**无需 root**（官网/文档明确）。本质：Wine 重新实现 Win32 API，Box64 把 x86_64 指令翻译成 ARM64；不是原生 Windows 内核。
- **[Chiyang001/WinDroid](https://github.com/Chiyang001/WinDroid)**：README 标题「在 ARM64 安卓手机上运行 Windows x86 / x64 应用 · Wine + Box64」。与我们的工作目录同名！它和我们的目标相近但技术路线不同。
- **[fenzirong/WinDroid](https://github.com/fenzirong/WinDroid)**：Kotlin + Jetpack Compose + 内置 X11 Server，Wine + Box64 + PRoot 容器管理与交互式演示桌面。

Wine 路线 vs 用户态 NT 内核路线：

| | 用户态 NT 内核（iDroid 思路 / PocketNT） | Wine + Box64（Winlator / WinDroid） |
| --- | --- | --- |
| 原理 | 运行未修改的 Windows 二进制 + 微软 DLL；自己应答 NT 系统调用 | Wine 重写 Win32 API 实现；Box64 翻译 x86/x64 指令 |
| ARM64 程序 | 原生执行，最快 | 取决于 Wine/Box64 支持（ARM64EC 等），不保证 |
| x86/x64 程序 | 走 Windows 11 Arm 自带 Prism | 走 Box64 翻译（通常更慢/兼容性视程序而定） |
| 系统组件 | 能跑真 Explorer、注册表、.NET、MSI 等真实 Windows 组件 | Wine 兼容层行为，部分深依赖 Windows 内核的程序跑不了 |
| 文件 | 需要用户自备 Windows 11 镜像 + 授权，下载 6 GB+ | 镜像/容器小得多 |
| 门槛 | 架构极深，但从「原生」角度是真正对标 iDroid | 工程上更成熟、下载更小、普通应用兼容性好 |
| 名称 | — | WinDroid 这个名字已被占用 |

---

## 4. 可行性判断

### 4.1 结论

1. **「Android 免 root 原生跑 Windows 程序」在技术上已被验证可行，PocketNT 就是 iDroid 思路的 Windows 版。** 你的目标不需要从零发明；要么直接用，要么在它上面做自己的产品。
2. **如果坚持从零自研一个同等能力的引擎**：工作量在 10 万行代码 / 多年级别，且核心难点不是 Android 壳，而是 NT 语义的完整度（加载器、内存、对象/句柄、ALPC/COM、win32k、图形栈、注册表、文件系统、Prism 对 x64/x86 的适配……）。一个人从零起步，建议只把它当学习项目，先做「最小用户态内核原型」，不要承诺「完整可用的 Windows」。
3. **想尽快得到一款自己的、能装上手机的软件**：路线 B（基于 PocketNT 的合规 GPL 分支）最现实。它是 GPL-3.0，允许 fork；只要换名换图标换包名、公开源码并标明修改即可。唯一现实障碍是**构建环境**：官方只支持 macOS/Linux 构建，本机是 Windows 且未装 WSL。
4. **想先感受效果**：路线 A——拿一台 ARM64 Android 10+ 手机装官方 PocketNT APK 即可验证。

### 4.2 技术门槛（对用户设备）

- CPU：**必须 arm64**（且最好有 ARMv8.1+ LSE 原子指令；ARMv8.0 由 PocketNT 用软件替换原子指令，可能可行但慢）；x86/x64 程序依赖 Windows 11 Arm 的 Prism（所以仍是 arm64 手机）。
- 系统：Android 10+；部分机型因 16 KB 页大小等被拒；子进程限制（phantom process killer）需要开发者选项/ADB 放行（iDroid 文档明确提到 Android 13+ 要在开发者选项允许子进程；PocketNT 文档也有 "Allow processes" 类似步骤）。
- 存储/内存：约 14 GB 空闲（其中 6.4 GB 下载）；建议 6–8 GB 以上内存。
- GPU：Vulkan 支持越好越流畅；否则 WARP 软件渲染很慢。
- Windows 11 授权（用户自备）。
- 装好后的 APK 自己不含 Windows 文件，首次启动需从微软服务器下载并校验。

### 4.3 法律与合规要点

- **PocketNT**：GPL-3.0 + 附加条款。分发修改版：
  1. 以 GPL-3.0 发布整个衍生作品源码（包括我们的修改）；
  2. 换产品名和图标，不能叫 PocketNT 或近似名；
  3. 应用 ID 不能是 `com.pocketnt.app`（`POCKETNT_APP_ID` 环境变量或改 manifest）；
  4. 在 README/关于页说明「基于 PocketNT 的修改版」及改动；
  5. Update / Report 链接改成自己的仓库（`Updates.java`、`Report.java`、`Star.java`、`About.java`、`Kept.java` 里的 pocketnt.com 链接）；
  6. 保留 LICENSE 与版权声明。
- **iDroid**：GPL-3.0，仅作思路参考；如果我们不复制其代码，就没有额外义务（但「受启发」致谢是应有之义）。
- **微软**：不要分发 Windows 文件；App 必须让用户自行从微软下载（或用户自备镜像）；提醒用户自备 Windows 许可；产品名/图标不要用微软商标让人误以为是微软产品。
- **名称 "WinDroid"**：已有同名开源项目；如发布，建议换一个更独特的名字。
- **安全**：PocketNT 不强制 Windows 安全边界；我们这个分支也应明确提示「勿运行不可信程序」，并考虑在后续版本加强隔离（例如限制网络/文件访问范围）。

---

## 5. 待你决定

- 路线 A：先试用官方 PocketNT（最快验证）。
- 路线 B：做基于 PocketNT 的合规分支（推荐作为「自己的软件」的起点）。需要决定：产品名/图标、是否已有一台 Linux 机器或是否允许我尝试在本机搭构建环境（WSL2 安装通常需管理员/重启）。
- 路线 C：从零自研原型的范围与时间预期。
- 路线 D：Wine + Box64。

---

## 6. 参考链接

- iDroid：<https://github.com/tiann/iDroid>（README、`docs/architecture.md`、`KNOWN-ISSUES.md`、`TRADEMARKS.md`）
- PocketNT：<https://github.com/everettjf/PocketNT>（README、`docs/architecture.md`、`docs/development.md`、`docs/install.md`、`docs/windows-image.md`、`docs/roadmap.md`、`ADDITIONAL-TERMS.md`、`LICENSE`）；官网 <https://pocketnt.com>；软件列表 <https://pocketnt.com/software>
- PocketNT 源码快照：`main` 分支 zip，抓取于 2026-12-31，本地解压于临时目录供调研（未纳入本仓库）
- Winlator：<https://github.com/winebox64/winlator>；安装说明 <https://winlator.dev/setup-winlator/>
- Chiyang001/WinDroid：<https://github.com/Chiyang001/WinDroid>
- fenzirong/WinDroid：<https://github.com/fenzirong/WinDroid>
- PocketNT 发布页（APK）：<https://github.com/everettjf/PocketNT/releases/latest>
- iDroid 发布页（APK）：<https://github.com/tiann/iDroid/releases/latest>
