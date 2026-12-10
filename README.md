# Gately Rust

这是 Gately 的 Rust 1:1 重写仓库，独立于 Go 版本 `gately_rclone` 开发。

当前状态：**阶段 3 进行中**。已建立 Cargo workspace、基础设施 crate、两阶段模块注册表、app 生命周期骨架、迁移契约文档和来自 Go 仓库的契约文件；`nettools` 与 `cron` 已完成纯函数与模块骨架迁移（端口/禁止列表/扫描网段/MAC/测速 URL/标题，以及任务校验/重试边界/cron 表达式/URL 脱敏/输出摘要均有等价测试）。HTTP 服务、工具执行器与其余业务模块尚未迁移，不能替代当前 Go 版运行。

目标：

- 复刻 Go 版全部后端模块、API、配置、认证、i18n、自动防火墙和 OpenWrt 集成。
- 保持当前分叉特性：存储整合 rclone、安全入口 `safePath` 与 UCI 回写、`GitHubToken`、无独立 rclone 模块。
- 复用现有 Vue 前端、OpenAPI 契约、i18n 语料和 OpenWrt feed，确保迁移期间可逐项对照。

详见 `ROADMAP.md` 与 `MIGRATION_CONTRACT.md`。
