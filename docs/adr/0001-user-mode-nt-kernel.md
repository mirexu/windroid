# ADR-0001：采用用户态 NT 内核（iDroid 式）路线

- 状态：已接受（Accepted）
- 日期：2026-12-31
- 相关：[架构设计](../architecture.md) · [可行性调研](../research/feasibility.md)

## 背景

要在不 Root、不解锁的普通 Android 手机上运行 Windows 程序，常见路线有：

1. **Wine + 指令翻译器**（Winlator 等）：把 Win32 调用翻译为 POSIX；对 ARM64 原生 Windows 程序要重新实现加载与运行环境，x86 还需翻译。
2. **虚拟机/Root 容器**：需要 Root、解锁或外部虚拟机，不符合“普通 App、不要 Root”的前提。
3. **用户态 NT 内核**（PocketNT 先例，iDroid 同构）：把真实 Windows 用户态二进制和微软 `ntdll` 跑在 app 进程里，由用户态代码回答它们向内核提出的问题；ARM64 原生，x64 借助 Windows 11 Arm 的 Prism。
4. **合规分支 PocketNT**：最快得到可用 APK，但产品与代码均受上游约束和既有架构影响。

## 决策

WinDroid 采用路线 3：**自研用户态 NT 内核**，以普通 Android App 形态运行原版 ARM64 Windows 用户态二进制。PocketNT 分支作为研究参考与用户当下可用的替代方案记录在 `docs/research/fork-pocketnt.md`，不作为本项目代码基线。

## 理由

- 不 Root、不虚拟机，符合用户初始约束。
- 与 iDroid 同构，方法论已被验证；PocketNT 证明 Windows 侧关键假设成立（原版 ntdll 加载器可在用户态内核上运行，x64 可经 Prism 运行）。
- 不重写加载器与用户态子系统，长期复杂度低于 Wine 式翻译方案。
- 自主架构便于把核心做成可跨平台单元测试的模块，也便于社区协作和文档化。

## 后果

- 需要实现大量 NT 内核语义（对象、内存、进程、线程、ALPC、Win32k 等），周期长；路线图按真机验收分阶段。
- 必须严格保持 clean-room（ADR-0002），研究阶段只记录事实与出处。
- 安全边界弱是原理性的：不是 Windows 安全沙箱（见 SECURITY.md）。
- 硬件前提：ARM64 Android；首个目标固定为一个 Windows 11 Arm build，再逐步扩展。

## 备选方案为何未选

- **PocketNT 分支**：上手最快，但不符合“建立自己的架构并长期共建”的目标；保留为研究的现实参照与用户可立刻使用的方案。
- **Wine/Winlator**：与“运行真实 Windows 用户态”方向不同，且 ARM64 原生程序支持依赖重实现。
- **Root/虚拟机**：直接违反用户约束。
