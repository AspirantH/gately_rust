# 迁移契约摘要

## 配置与文件

- 配置目录默认 `data`，可用 `GATELY_CONFIG_DIR` 或 `-c` 覆盖。
- 目录权限 0700、文件权限 0600；写文件使用临时文件 + fsync + rename。
- 关键文件：`gately.json`、`account.json`、`tokens.json`、`fileusers.json`、`update-check.json`、`pending-confirm.state`、`history/<name>/<id>.json`、`logs/`。
- 每个模块一个 `<id>.json`，模块名正则 `^[a-z0-9][a-z0-9_-]*$`。

## 模块系统

- 公共接口：`id/title/init/start/stop/routes`；可选能力包含 `PublicRouter`、`Migrator`、`LogSourcer`、`AccessLogger`、`Summarizer`、`SelfChecker`、`HTTPClientAware`。
- 默认 28 个模块；`webservice` 依赖 `ssl` 和 `waf`，`ftp`/`webdav` 依赖 `ssl`，`backup` 编译期依赖 `storage`。
- 已关闭模块返回 403，未编译模块返回 404；启停和逆序 Stop 语义必须保留。

## HTTP 与安全

中间件由外到内顺序：`limitBodyRead` → `securityHeaders` → `httpcompress` → `i18n` → `accessControl` → `SameOrigin` → `apiSecurityHeaders` → `/api/` 保护链 → handler。

会话令牌：`base64url(payload).base64url(HMAC-SHA256(payload, secret))`，payload 字段 `u/e/r/v/n/j`。API token：`gtl_` + SHA-256 存储，权限 `<domain>:read|write`。

安全入口 `safePath`：命令行覆盖、无效值忽略、入口 Cookie、图标签名、UCI 回写 `uci set gately.main.safe_path`。`GitHubToken` 只在 binstall 下载 release 时使用，更新检查保持匿名。

## rclone 整合

- 没有独立 `rclone` 模块；rclone 是 `storage` 模块的一种挂载类型。
- 内嵌资源按目标平台生成，解压到 `<配置目录>/bin/rclone`；用户上传/在线安装优先。
- 凭据写 0600 独立配置，使用 rclone obscure 算法；参数不经过 shell。
- 稳定 remote 名 `gately_<name>`；VFS 缓存路径固定；启停使用 supervisor + 挂载表轮询清理。

## i18n / API / 部署

- 源语言键是中文原文，输出边界翻译；locale `.json.gz` 必须与 JSON 同步。
- OpenAPI 3.0.3 由路由和类型生成，含 `x-required-scope` / `x-token-allowed` / `x-scope-domains`。
- OpenWrt 保留三种包：普通 gately 包、LuCI 插件包、单包集成版；集成包只带 `gately.zh-cn.lmo`。
- apk 冲突用 `!gately` 依赖表达，不以 `conflicts` 元数据字段表达。
- Release 需继续生成 `checksums.txt`、minisign 签名、cosign bundle、provenance、SBOM。
