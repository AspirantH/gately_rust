# 迁移路线图

目标：完整 1:1 复刻当前 Go 仓库，而不是做简化替代品。

## 阶段 0：契约冻结（当前）

- [x] 建立独立仓库和 Cargo workspace。
- [x] 梳理启动流程、模块系统、i18n、API 文档、部署与发布链。
- [x] 从 Go 仓库复制 `modules.json`、根 `openapi.json`、全部 i18n JSON 作为契约。
- [ ] 建立 Go/Rust 双跑对照测试与 API 快照测试。

## 阶段 1：基础设施 crate

- [x] `gately-config`：原子写、0600/0700、历史快照、模块配置文件名校验。
- [x] `gately-logbuf`：环形日志、按模块日志、落盘与回显。
- [x] `gately-proc`：外部程序解析、Supervisor、demo 模式短路。
- [x] `gately-crud`：统一规则列表 REST 接口、密钥保留、批量启停。
- [x] `gately-fwopen`：nft/iptables/firewalld 三组后端、30 秒对账、冲突 cleanup。
- [x] `gately-openports`、`gately-events`、`gately-applyhold`、`gately-outbound`。
- [x] `gately-binstall`：GitHub 下载、SHA-256 校验、版本回滚。

## 阶段 2：app / registry 骨架

- [x] 两阶段 `prepare`/`create` 装配，cargo feature 对应 Go build tag。
- [x] 依赖闭包、disabled 403 / absent 404 行为。
- [x] 全局设置、`GitHubToken` provider 与模块生命周期。
- [ ] 账号、会话令牌、API token、审计、安全入口 Cookie、确认回滚。
- [ ] HTTP 中间件顺序与 OpenAPI 文档生成。

## 阶段 3：无强外部依赖模块

`nettools` → `cron` → `notify` → `webterminal` → `docker`。

- [x] `gately-nettools` 纯函数边界：端口解析、禁止探测列表、扫描网段与地址展开、MAC/ARP 文本、测速 URL、任务标题。
- [x] `nettools` 模块骨架接入 registry：模块 ID、标题、7 条路由与生命周期。
- [x] `nettools` 后台任务执行器、设置持久化、本机网段发现与 HTTP 处理器。
- [x] `gately-cron` 纯函数边界：任务校验、重试边界、cron 表达式与下次执行时间、Webhook/代理配置、URL 错误脱敏、输出摘要。
- [x] `cron` 模块骨架接入 registry：模块 ID、标题、13 条 CRUD/执行路由与生命周期。
- [x] `cron` 调度器、命令/HTTP 执行器、重试与失败事件、设置持久化。
- [x] `gately-notify` 纯函数边界：渠道/规则/设置校验与默认值、规则匹配与静默去重、密钥合并/脱敏、消息构造、PushPlus 转义、邮件头/MIME、重试退避。
- [x] `notify` 模块骨架接入 registry：模块 ID、标题、29 条路由与生命周期。
- [x] `notify` 真实投递、SMTP/HTTP 发送、Bark 加密、补推队列与配置持久化。
- [ ] `webterminal`、`docker` 迁移。

## 阶段 4：能力提供方

`storage`（先 local/SMB，再 rclone）→ `ssl` → `waf` → `ftp` / `webdav`。

## 阶段 5：数据面核心

`portforward` → `protoroute` → `stun` → `guard` → `knock` → `webservice`（最后迁移，热重载和认证链最复杂）。

## 阶段 6：组网与隧道

`frp` → `cloudflared` → `tailscale` → `netbird` → `easytier`。

## 阶段 7：集成与发布

`backup` → `perf` → `wol` → deploy/website/release workflow → OpenWrt 冒烟测试 → Rust 版签名与单包 ipk/apk。

## 验收标准

每个阶段都要满足：

- 对应 Go 测试逐条迁移或通过等价 Rust 测试覆盖。
- `contracts/` 中的 API、i18n、modules.json 契约不回退。
- 分叉特性不被上游化覆盖。
- deploy/OpenWrt 集成每轮都同步检查。
