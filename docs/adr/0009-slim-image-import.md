# ADR-0009：由用户自备 Windows 副本生成 `cmd-core` 精简镜像并在 App 内校验导入

- 状态：已采纳并在真机验证（v0.7.0，2027-01-01）
- 关联：[ADR-0008](0008-real-cmd-execution.md)、[v0.7.0 证据](../evidence/README.md)、[路线图 M3](../roadmap.md)

## 背景

v0.6.0 证明了真实 Windows 11 ARM64 `cmd.exe` 能在普通 App 进程内运行，但安装系统树需要把几十个文件逐个通过 `run-as` 复制进 `files/root/`。本阶段先解决“用户自备的文件如何可靠、可验证地进入应用私有目录”，同时**不把任何微软二进制放入仓库、APK 或 CI**，也不假装已经实现通用 Windows 启动或任意程序兼容。

## 决策

1. **先做明确的文件清单，不做模糊的“提取几个 DLL”。** `tools/windroid_image.py` 只读取用户给定的已解包 Windows ARM64 树。第一版 profile `cmd-core` 精确保留 8 个相对 `Windows/System32` 的文件：`cmd.exe`、`ntdll.dll`、`kernelbase.dll`、`kernel32.dll`、`ucrtbase.dll`、`apisetschema.dll`、`locale.nls`、`en-US/cmd.exe.mui`。它不读取或下载 ISO/WIM，不把白名单之外的文件装入镜像。扩大为完整系统树或直接展开真实 WIM/ISO 是后续工作，不能由本 ADR 的 8 文件结果替代。
2. **`.wdimg` 是可审计的确定性 ZIP 容器。** `windroid-image/1` 的 `manifest.json` 固定为第一项；其文件列表记录相对路径、大小与小写 SHA-256。打包按路径排序、固定 ZIP 时间戳、DEFLATE 压缩；拒绝重复项、重名（含大小写折叠冲突）、越界路径、符号链接、未知文件与超限输入。输出是项目自定义格式，**不是**微软 WIM/ESD，也不是可直接启动的磁盘镜像。
3. **App 只接受全部验证通过的镜像。** `ImageImporter` 使用系统 Storage Access Framework 的文件选择 Uri；它检查 profile/架构/版本/精确清单、有界条目数与大小、路径白名单、不支持的压缩方式、ZIP CRC 以及逐文件 SHA-256。只有全部 8 个负载写入 staging 并校验成功后才替换 `files/root/`。旧目录先重命名为备份，替换失败则恢复；`recoverIfNeeded` 在启动时修复被中断的交换，不启用不完整镜像。
4. **导入与执行解耦。** 成功替换后只显示摘要并重新运行已有六阶段探针；导入器不修改 `NtKernel`、`wnrealinit` 或安全边界。权限仍仅为 App 自身 UID 的私有目录。

## 结果（2027-01-01，HONOR BKQ-AN00 / Android 17 API 37 / arm64-v8a）

- 用用户自备的 Windows 11 ARM64 build 26300 文件的 8 文件子集打包：原始 17,012,408 字节 → `.wdimg` **6,240,043 字节**；归档 SHA-256 `d0125362dc2a1579286ae481ec12f79ba75f09e10d4969982ca979f4006550b9`。
- 清空 App 私有 `files/root/` 及诊断文件后冷启动 v0.7.0：**47/47 PASS**，可选第四/五/六阶段 SKIP。
- 经真实系统文件选择器选中该镜像后，界面显示“Windows 镜像 已就绪：精简镜像 cmd-core · 8 个文件 · 17,012,408 字节”；自动重跑得到 **70/70 PASS**、`exit=0`、`elapsedMs=1416`；真实 `cmd.exe` 的 `ver`/`dir C:\` 验收输出仍通过。
- 把同一镜像拷贝的倒数第 4096 字节翻转一个位后再次导入：拒绝并显示 `invalid entry CRC (expected 0x2d0de18a but got 0x84812b68)`、“原 files/root/ 未被替换”；原 `image-summary.txt`、70 项报告、`cmd.exe` 与输出文件的时间戳/内容保持不变。
- 工具单测 20 项在本机通过（1 项 Windows 大小写不敏感文件系统冲突用例按平台跳过，Linux CI 可实际运行）；Android APK v0.7.0 为 29,942,713 字节，SHA-256 `0c03a9c3d519298760eae59af8debcfe41a53a80c88d50e21710d2838dbdb680`。

## 边界与后续

- 本版是**受控精简文件分发与导入**，不是“展开完整 Windows 镜像”，也没有建立系统启动。只能导入一个固定的 `cmd-core`/ARM64/8 文件配置；改变文件名、增删文件或其它 Windows build 未验证，可能被清单校验拒绝。
- 尚不支持 WIM/ESD/ISO 的读取、解压、分区/启动文件布局（`Boot`、`EFI`、注册表配置单元、`WinSxS`、驱动、完整 `System32`），也不支持增量更新、加密/签名验证、磁盘映像挂载或执行镜像内任意程序。
- 下一步应把已验证的“有界、全量校验、失败不破坏旧树”的事务语义扩展到完整文件系统树，并在宿主机/设备端支持真实镜像的合法展开；同时研究 `smss.exe`/`csrss.exe`/`wininit.exe` 等启动链所需的 NT 对象、进程/线程、ALPC/CSR 与注册表服务。任何微软二进制继续由用户自备、只在设备端使用，不入库、不入 APK。
