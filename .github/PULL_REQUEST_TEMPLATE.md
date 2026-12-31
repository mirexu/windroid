## 摘要

<!-- 这个 PR 做了什么、为什么？关联 Issue：Closes #123 -->

## 改动类型

- [ ] feat（新功能）
- [ ] fix（缺陷修复）
- [ ] docs / ADR / RFC
- [ ] test / ci / build
- [ ] refactor（无行为变化）

## 如何验证

<!-- 列出本地执行的命令与结果；真机验证请附设备/Android/内核/页大小与日志或录屏链接 -->

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

## 检查清单

- [ ] 新增/修改行为有对应测试，且 `ctest` 全部通过
- [ ] 已更新受影响文档（架构/ADR/README）
- [ ] 未复制其他同类用户态 Windows 兼容项目、Wine、ReactOS 等项目的源码；研究资料仅作事实引用并注明出处
- [ ] 提交带 DCO `Signed-off-by`（`git commit -s`）
- [ ] 如使用 AI 辅助，已在下方说明用途；由我本人对全部内容负责
- [ ] 无破坏性变更，或已在下方说明迁移方式

## AI 辅助说明（可选但请如实填写）

<!-- 例：用 AI 起草了测试用例；核心实现手写并逐步验证。 -->

## 备注 / 破坏性变更
