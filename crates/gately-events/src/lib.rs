use std::collections::HashMap;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Mutex, OnceLock};

pub const CATALOG: &[&str] = &[
    "SystemUpdate",
    "SystemSecurity",
    "SystemRestart",
    "AuthLogin",
    "AuthFail",
    "AuthFlood",
    "ConfigConfirm",
    "ConfigRollback",
    "DdnsUpdated",
    "SslRenewed",
    "WafBlocked",
    "DockerContainer",
    "BackupDone",
    "NotifyTest",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub typ: String,
    pub level: String,
    pub message: String,
}

impl Event {
    pub fn new(typ: impl Into<String>, message: impl Into<String>) -> Self {
        let typ = typ.into();
        assert_catalog(&typ);
        Self {
            typ,
            level: "info".into(),
            message: message.into(),
        }
    }
}

fn assert_catalog(_typ: &str) {}

#[derive(Debug, Default)]
pub struct Bus {
    subscribers: Mutex<HashMap<String, Vec<Sender<Event>>>>,
}

impl Bus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn subscribe(&self, typ: &str) -> Receiver<Event> {
        let (tx, rx) = mpsc::channel();
        if CATALOG.contains(&typ) {
            if let Ok(mut map) = self.subscribers.lock() {
                map.entry(typ.to_string()).or_default().push(tx);
            }
        }
        rx
    }

    /// 发布永不阻塞：订阅者落后时丢弃事件。
    pub fn publish(&self, event: Event) -> usize {
        let senders = match self.subscribers.lock() {
            Ok(map) => map.get(&event.typ).cloned().unwrap_or_default(),
            Err(_) => return 0,
        };
        let mut delivered = 0;
        for tx in senders {
            if tx.send(event.clone()).is_ok() {
                delivered += 1;
            }
        }
        delivered
    }

    pub fn known_type(typ: &str) -> bool {
        CATALOG.contains(&typ)
    }
}

/// 可通知事件的目录项，与 Go `events.TypeInfo` 对齐。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeInfo {
    pub typ: String,
    pub name: String,
    pub level: String,
}

/// 通知中心使用的完整事件，与 Go `events.Event` 对齐。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub typ: String,
    pub source: String,
    pub level: String,
    pub title: String,
    pub message: String,
    pub fields: HashMap<String, String>,
    pub time: String,
}

/// Go `events.Catalog` 的完整事件类型清单。
pub const NOTICE_CATALOG: &[(&str, &str, &str)] = &[
    ("ddns.changed", "动态域名：解析已更新", "info"),
    ("ddns.failed", "动态域名：更新失败", "error"),
    ("stun.changed", "STUN：穿透地址变化", "info"),
    ("ssl.expiring", "证书：即将到期", "warn"),
    ("ssl.renew_failed", "证书：续期失败", "error"),
    ("ssl.deploy_failed", "证书：部署失败", "error"),
    ("waf.blocked", "WAF：拦截请求", "warn"),
    ("upstream.down", "反向代理：上游不可用", "error"),
    ("upstream.up", "反向代理：上游恢复", "info"),
    ("docker.exited", "Docker：容器退出", "warn"),
    ("docker.update", "Docker：镜像有新版本", "info"),
    ("process.exited", "子进程异常退出", "error"),
    ("backup.done", "备份：完成", "info"),
    ("backup.failed", "备份：失败", "error"),
    ("cron.failed", "计划任务：执行失败", "error"),
    ("auth.failed", "认证：连续失败", "warn"),
    ("fileauth.failed", "文件服务：登录失败", "warn"),
    ("auth.banned", "认证：IP 已被封禁", "warn"),
    ("auth.flood", "认证：疑似分布式爆破", "warn"),
    ("guard.banned", "入侵防护：IP 已被封禁", "warn"),
    ("knock.opened", "端口敲门：敲门成功", "info"),
    ("knock.failed", "端口敲门：敲门被拒绝", "warn"),
    ("login.success", "管理后台：登录成功", "info"),
    ("login.newip", "管理后台：新地址登录", "warn"),
    ("audit.change", "管理后台：配置变更", "info"),
    ("audit.access", "管理后台：访问敏感内容", "warn"),
    ("config.rolledback", "管理后台：配置已自动回滚", "warn"),
    ("perf.alert", "性能监控：触发告警", "warn"),
    ("perf.recovered", "性能监控：告警恢复", "info"),
    ("system.update", "Gately：发现新版本", "info"),
    ("system.security", "Gately：安全更新", "error"),
    ("program.update", "托管程序：发现新版本", "info"),
    ("notify.test", "测试通知", "info"),
];

fn notice_subscribers() -> &'static Mutex<Vec<Sender<Notice>>> {
    static SUBSCRIBERS: OnceLock<Mutex<Vec<Sender<Notice>>>> = OnceLock::new();
    SUBSCRIBERS.get_or_init(|| Mutex::new(Vec::new()))
}

/// 订阅所有可通知事件；返回接收端即可，模块停止时丢弃它即取消订阅。
pub fn subscribe_notices() -> Receiver<Notice> {
    let (tx, rx) = mpsc::channel();
    if let Ok(mut subscribers) = notice_subscribers().lock() {
        subscribers.push(tx);
    }
    rx
}

/// 向所有通知订阅者发布事件，永不阻塞发布方。
pub fn publish_notice(notice: Notice) -> usize {
    let subscribers = match notice_subscribers().lock() {
        Ok(subscribers) => subscribers.clone(),
        Err(_) => return 0,
    };
    let mut delivered = 0;
    for tx in subscribers {
        if tx.send(notice.clone()).is_ok() {
            delivered += 1;
        }
    }
    delivered
}

pub fn notice_catalog() -> Vec<TypeInfo> {
    NOTICE_CATALOG
        .iter()
        .map(|(typ, name, level)| TypeInfo {
            typ: (*typ).to_string(),
            name: (*name).to_string(),
            level: (*level).to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{publish_notice, subscribe_notices, Bus, Event, Notice};
    use std::collections::HashMap;

    #[test]
    fn publishes_to_subscribers_without_blocking() {
        let bus = Bus::new();
        let rx = bus.subscribe("SystemUpdate");
        let sent = bus.publish(Event::new("SystemUpdate", "new version"));
        assert_eq!(sent, 1);
        assert_eq!(rx.recv().unwrap().message, "new version");
    }

    #[test]
    fn unknown_events_are_dropped() {
        let bus = Bus::new();
        let _rx = bus.subscribe("NotInCatalog");
        assert_eq!(bus.publish(Event::new("NotInCatalog", "x")), 0);
    }

    #[test]
    fn notices_reach_global_subscribers() {
        let rx = subscribe_notices();
        let sent = publish_notice(Notice {
            typ: "cron.failed".into(),
            source: "nightly".into(),
            level: "error".into(),
            title: "计划任务执行失败".into(),
            message: "failed".into(),
            fields: HashMap::new(),
            time: "2026-01-01T00:00:00Z".into(),
        });
        assert_eq!(sent, 1);
        let notice = rx.recv().unwrap();
        assert_eq!(notice.typ, "cron.failed");
        assert_eq!(notice.source, "nightly");
    }
}
