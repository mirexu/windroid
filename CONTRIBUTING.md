# 贡献指南（Contributing）

感谢你愿意参与 WinDroid！这是一个 pre-alpha 的开源工程——现在的每一份架构评审、测试、真机实验和文档修正，都会直接影响这个项目能不能真的在普通 Android 手机上跑起 Windows 程序。

> English speakers are welcome. Issues/PRs in English are fine; core docs are currently in Chinese and translations are appreciated.

## 可以做什么

- **写代码**：`windroid_core`（C++20，可移植）、未来的 Android 壳/native trap 层/内核语义模块（见 [roadmap](docs/roadmap.md)）。从 [`good first issue`](https://github.com/mirexu/windroid/labels/good%20first%20issue) 或 [`help wanted`](https://github.com/mirexu/windroid/labels/help%20wanted) 开始。
- **真机验证**：在不同品牌/Android 版本/内核上跑后续的原型，提交设备兼容性报告（型号、Android 版本、内核、页大小、日志截图/录屏）。
- **研究与评审**：补全 Windows 11 Arm 各 build 的服务桩样本、公开文档整理、RFC 评审（见 [Discussions](https://github.com/mirexu/windroid/discussions)）。
- **文档与翻译**：修正架构文档错误、写中文/英文互译、改进新手引导。
- **测试与 CI**：补畸形输入用例、跨平台构建、后续的 Android NDK 编译 job。

不确定从哪开始？在 Discussions 的 "Ideas" 或任一相关 Issue 下打个招呼即可。

## 两条硬规则

### 1. Clean-room：不要粘贴上游源码

WinDroid 是从零独立实现（[ADR-0002](docs/adr/0002-clean-room-from-scratch.md)）。研究 PocketNT、iDroid、Wine、ReactOS 等公开项目时：

- 可以记录**事实、接口名、行为规律、已知坑**，并注明来源链接；
- **不要**复制、翻译、改写其代码片段（包括 AI 生成的“参照某项目实现”代码）到本仓库；
- 在研究笔记中引用必要的事实性表格时标明出处；实现代码必须是你自己根据规范/实验写出的。

### 2. DCO：每个提交带签名

项目不使用 CLA。请在提交时加 `-s`（`git commit -s`），即提交信息末尾包含：

```text
Signed-off-by: Your Name <your@email>
```

这表示你确认有权按 GPL-3.0 提交该贡献。忘记时可用 `git commit --amend -s` 或 rebase 补上。

## 开发环境与构建

当前核心只要求 **CMake ≥ 3.22** 与支持 **C++20** 的编译器（GCC 11+ / Clang 14+ / MSVC 2022）。不依赖 Android SDK 或 Windows SDK。

```sh
git clone https://github.com/mirexu/windroid.git
cd windroid
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

- Windows 上若使用 Visual Studio 生成器，`--config Release` 与 `-C Release` 是必需的（多配置生成器）。
- 也可以只跑测试可执行文件：`build/Release/windroid_core_tests.exe`（或 `build/windroid_core_tests`）。
- 后续 Android 构建会需要 NDK r27+（`arm64-v8a`）与 JDK 17+，CURRENT 阶段尚未纳入。

## 代码风格

- C++20；命名空间 `windroid`。
- 类型 `PascalCase`（`PeImage`、`SyscallTable`）；函数与方法 `snake_case`（`rva_to_offset`、`bind_image`）；常量 `kPascalCase`；文件 `snake_case`。
- 解析不可信输入（PE、镜像、guest 内存）时：**不抛异常作为常规错误路径**，用返回值/`std::optional`/错误结构；任何越界读取都要先检查长度；不使用未对齐的指针强转（按字节小端读取）。
- 头文件放 `include/windroid/`，实现放 `src/`；新模块需要配套测试（`tests/`）。
- 修改行为时同步更新测试与文档；架构级变更先写/改 ADR 或 RFC（见 [GOVERNANCE.md](GOVERNANCE.md)）。
- 格式化以 `.editorconfig` 为准（4 空格缩进 C++，LF，UTF-8）。

## 提交与 Pull Request

- 提交信息使用 [Conventional Commits](https://www.conventionalcommits.org/)：`feat(core): ...`、`fix(pe): ...`、`docs: ...`、`test: ...`、`ci: ...`、`refactor: ...`。
- 一个 PR 做一件事；说明动机、方案、如何测试；关联 Issue（`Closes #123`）。
- 需要通过的检查：CI 全绿；新增/修改行为有测试；文档/ADR 同步；提交带 DCO 签名。
- **AI 辅助**：欢迎使用，但提交者对所提交内容负责；请在 PR 描述中简要说明是否使用 AI 及用于哪部分；不得粘贴来源不明或许可证不兼容的代码。
- 评审：维护者会给出意见；达成共识并 CI 通过后合并（squash 或 merge commit，见 [GOVERNANCE.md](GOVERNANCE.md)）。

## 报告问题与安全漏洞

- 普通 bug / 功能建议 / 研究任务：使用仓库的 Issue 模板。
- 安全漏洞：**不要开公开 Issue**，按 [SECURITY.md](SECURITY.md) 私密报告。
- 行为准则问题：按 [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) 联系维护者。

## 真机测试报告模板（M0 起使用）

```text
设备型号 / 市场版本：
Android 版本 / 安全补丁：
内核版本（uname -a）：
页面大小（getconf PAGE_SIZE）：
ABI / RAM / 可用存储：
构建来源（commit / workflow run）：
步骤与结果（附 adb logcat / 录屏）：
已知限制是否命中（PhantomProcessKiller、W^X、16KB 页等）：
```

再次感谢——慢慢来，把每一步做扎实。
