//! Go 版 `internal/trustsrc` 的可信来源注册表。
//!
//! 各模块登记已确认身份的来源地址；入侵防护的诱饵端口与扫描检测据此跳过这些来源。
//! 登记内容变化时使用一个合并式通知标志，等价于 Go 中容量为 1 的信号通道。

use gately_iplist::unmap;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// `None` 对应 Go 中的无效地址，登记时会被忽略。
    pub addr: Option<IpAddr>,
    /// 非 0 时表示来源与本机该 TCP 端口存在已建立连接即可信。
    pub port: i32,
    /// 在此之前无论连接是否存在都可信。
    pub until: SystemTime,
}

impl Default for Source {
    fn default() -> Self {
        Self {
            addr: None,
            port: 0,
            until: UNIX_EPOCH,
        }
    }
}

impl Source {
    pub fn new(addr: IpAddr, port: i32, until: SystemTime) -> Self {
        Self {
            addr: Some(addr),
            port,
            until,
        }
    }
}

pub struct Notification<'a> {
    registry: &'a Registry,
}

impl Notification<'_> {
    /// 取走待处理的变化信号；多次变化会合并为一次。
    pub fn try_recv(&self) -> bool {
        self.registry.take_notice()
    }
}

/// 可独立测试的可信来源注册表。
#[derive(Default)]
pub struct Registry {
    entries: Mutex<HashMap<String, Vec<Source>>>,
    pending: AtomicBool,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    fn signal(&self) {
        self.pending.store(true, Ordering::Release);
    }

    pub fn take_notice(&self) -> bool {
        self.pending.swap(false, Ordering::AcqRel)
    }

    pub fn notify(&self) -> Notification<'_> {
        Notification { registry: self }
    }

    /// 覆盖 owner 的登记；空列表等同清除，无效地址被忽略。
    pub fn set(&self, owner: &str, list: &[Source]) {
        let next: Vec<Source> = list
            .iter()
            .filter_map(|source| {
                let addr = source.addr?;
                Some(Source {
                    addr: Some(unmap(addr)),
                    ..source.clone()
                })
            })
            .collect();
        let mut entries = self.entries.lock().unwrap();
        if next.is_empty() {
            if entries.remove(owner).is_some() {
                drop(entries);
                self.signal();
            }
            return;
        }
        if entries.get(owner).is_some_and(|old| *old == next) {
            return;
        }
        entries.insert(owner.to_string(), next);
        drop(entries);
        self.signal();
    }

    pub fn clear(&self, owner: &str) {
        self.set(owner, &[]);
    }

    pub fn all(&self) -> Vec<Source> {
        let entries = self.entries.lock().unwrap();
        entries.values().flatten().cloned().collect()
    }
}

static DEFAULT: OnceLock<Registry> = OnceLock::new();

pub fn default_registry() -> &'static Registry {
    DEFAULT.get_or_init(Registry::new)
}

pub fn set(owner: &str, list: &[Source]) {
    default_registry().set(owner, list);
}

pub fn clear(owner: &str) {
    default_registry().clear(owner);
}

pub fn all() -> Vec<Source> {
    default_registry().all()
}

pub fn notify() -> Notification<'static> {
    default_registry().notify()
}

pub fn take_notice() -> bool {
    default_registry().take_notice()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn addr(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn set_clear_notify() {
        let registry = Registry::new();
        let notice = registry.notify();
        assert!(!notice.try_recv());
        let until = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        registry.set(
            "a",
            &[
                Source::new(addr("::ffff:1.2.3.4"), 7000, until),
                Source::default(),
            ],
        );
        assert!(notice.try_recv());
        let got = registry.all();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].addr, Some(addr("1.2.3.4")));
        assert_eq!(got[0].port, 7000);
        assert_eq!(got[0].until, until);

        registry.set("a", &[Source::new(addr("1.2.3.4"), 7000, until)]);
        assert!(!notice.try_recv());

        registry.set("b", &[Source::new(addr("2001:db8::1"), 0, UNIX_EPOCH)]);
        registry.take_notice();
        assert_eq!(registry.all().len(), 2);

        registry.clear("a");
        assert!(notice.try_recv());
        registry.clear("a");
        assert!(!notice.try_recv());
        let got = registry.all();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].addr, Some(addr("2001:db8::1")));
    }

    #[test]
    fn notices_are_coalesced() {
        let registry = Registry::new();
        registry.set("a", &[Source::new(addr("1.1.1.1"), 1, UNIX_EPOCH)]);
        registry.set("b", &[Source::new(addr("2.2.2.2"), 2, UNIX_EPOCH)]);
        registry.set("c", &[Source::new(addr("3.3.3.3"), 3, UNIX_EPOCH)]);
        assert!(registry.take_notice());
        assert!(!registry.take_notice());
        assert_eq!(registry.all().len(), 3);
    }
}
