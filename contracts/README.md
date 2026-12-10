# 契约文件

这里保存来自 Go 版本的权威契约，Rust 实现必须逐项对齐：

- `modules.json`：28 个模块的清单、构建档位与体积信息。
- `openapi.json`：Go 版根语言 OpenAPI 3.0.3 产物。
- `locales/*.json`：后端 i18n 译文，中文原文即键。
- `docs/api/<lang>/`：Go 版多语言 OpenAPI 与 API.md 产物。
- `web/src/locales/`：前端 i18n 资源。

这些文件在迁移期作为回归测试基准；Rust 生成器输出必须能与之逐项比对。`deploy/`（含 `openwrt/feed/luci-app-gately`）与 `website/` 已从 Go 仓库逐文件同步到仓库根目录，分别作为 Rust 发布链的部署资源与站点源码参考。后续仍需在 Rust 生成器与发布流程中消费这些资源。
