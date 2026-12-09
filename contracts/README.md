# 契约文件

这里保存来自 Go 版本的权威契约，Rust 实现必须逐项对齐：

- `modules.json`：28 个模块的清单、构建档位与体积信息。
- `openapi.json`：Go 版根语言 OpenAPI 3.0.3 产物。
- `locales/*.json`：后端 i18n 译文，中文原文即键。

这些文件在迁移期作为回归测试基准；Rust 生成器输出必须能与之逐项比对。后续需要补充 `web/src/locales`、`docs/api/<lang>`、`deploy/openwrt` 与 `website` 的契约快照。
