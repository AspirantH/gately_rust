# Gately Rust

这是 Gately 的 Rust 1:1 重写仓库，独立于 Go 版本 `gately_rclone` 开发。

当前状态：**后端迁移与本地/CI 验收已完成，发布链路已接入，尚未发布正式 Rust 版本**。仓库可以编译出 `gately` release 二进制；`Release` workflow 已就绪但还未执行 dry-run，因此交叉编译产物和 OpenWrt/fnOS/Debian 实机安装仍需验证。在完成发布 dry-run 与真机验收前，不建议直接替换生产实例。

已实现的主要内容：

- HTTP 服务、配置持久化、会话与 API token、TOTP、Passkey、i18n 和 OpenAPI 文档。
- 核心模块与自动防火墙：`guard`、nftables/iptables 规则、端口敲门、握手确认与封禁表。
- 业务模块运行时：`nettools`、`cron`、`notify`、`webterminal`。
- Docker 模块：Engine 客户端、容器/镜像/网络/卷、升级与批量升级、容器文件管理、Compose 项目，以及自身升级辅助容器。
- OpenWrt feed、LuCI 插件、单包集成脚本，以及 fnOS、Debian 打包脚本。
- `contracts/modules.json` 与 `contracts/openapi.json` 保持与 Go 权威文件逐字节一致。

目标：

- 复刻 Go 版全部后端模块、API、配置、认证、i18n、自动防火墙和 OpenWrt 集成。
- 保持当前分叉特性：rclone 整合进 `storage`、安全入口 `safePath` 与 OpenWrt UCI 回写、`GitHubToken`、无独立 rclone 模块。
- 复用现有 Vue 前端、OpenAPI 契约、i18n 语料和 OpenWrt feed，确保迁移期间可逐项对照。

## 本地构建与验收

```bash
cargo build --release --bin gately
./target/release/gately -version
```

```bash
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

与 Go 权威仓库相邻检出时，可复核契约文件：

```bash
cmp contracts/modules.json ../gately_rclone/modules.json
cmp contracts/openapi.json ../gately_rclone/docs/api/openapi.json
```

## 发布

`.github/workflows/release.yml` 提供两条入口：

- 手动触发 `Release` workflow，默认 `dry_run=true`，只上传 artifact，不创建 Release。
- 推送 `v*` tag 触发正式发布，创建 **Rust 仓库** 的 Release。

产物包括 Linux、Windows、FreeBSD 和 macOS 压缩包，以及 fnOS `.fpk`、OpenWrt `.ipk/.apk`（含单包集成版与 LuCI 插件）、Debian `.deb`、SBOM 和 `checksums.txt`。发布流程不会创建或修改 Go 仓库的 tag/Release。

## 文档

详见 `ROADMAP.md` 与 `MIGRATION_CONTRACT.md`。
