//! Go 版 `internal/openports` 的 Rust 等价实现。
//!
//! 记录各模块登记的监听端口与动态端口，供入侵防护避让；`Hold` 用引用计数
//! 跟踪运行时真实监听的端口，启动窗口内不启用诱饵端口，避免启动顺序竞争。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

const HOLD_OWNER: &str = "listeners";

/// 闭区间端口范围。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Range {
    pub lo: u16,
    pub hi: u16,
}

/// 一个 owner 登记的内容；空范围且非动态等同清除。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Entry {
    pub ranges: Vec<Range>,
    pub dynamic: bool,
}

/// `Hold` 返回的释放句柄；离开作用域后减少端口引用计数。
pub struct Hold<'a> {
    registry: &'a Registry,
    port: Option<u16>,
}

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        if let Some(port) = self.port.take() {
            self.registry.release_hold(port);
        }
    }
}

#[derive(Debug, Default)]
pub struct Registry {
    entries: Mutex<HashMap<String, Entry>>,
    holds: Mutex<HashMap<u16, usize>>,
    starting: AtomicBool,
    notice: AtomicBool,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// 标记模块正在启动；此时 `ready()` 为 false。
    pub fn begin_startup(&self) {
        self.starting.store(true, Ordering::Release);
    }

    /// 模块启动结束，恢复就绪并发出一次端口变化通知。
    pub fn end_startup(&self) {
        if self.starting.swap(false, Ordering::AcqRel) {
            self.notify();
        }
    }

    /// 端口登记是否已完整；没有标记启动窗口时始终为 true。
    pub fn ready(&self) -> bool {
        !self.starting.load(Ordering::Acquire)
    }

    /// 消费一次端口变化通知；多次变化会合并为一个信号。
    pub fn take_notice(&self) -> bool {
        self.notice.swap(false, Ordering::AcqRel)
    }

    fn notify(&self) {
        self.notice.store(true, Ordering::Release);
    }

    /// 覆盖 owner 的登记；内容不变时不通知，避免周期性重复登记引发刷新。
    pub fn set(&self, owner: &str, entry: Entry) {
        let next = Entry {
            ranges: merge_ranges(&entry.ranges),
            dynamic: entry.dynamic,
        };
        let mut entries = self.entries.lock().unwrap();
        if next.ranges.is_empty() && !next.dynamic {
            if entries.remove(owner).is_some() {
                drop(entries);
                self.notify();
            }
            return;
        }
        if entries.get(owner) == Some(&next) {
            return;
        }
        entries.insert(owner.to_owned(), next);
        drop(entries);
        self.notify();
    }

    /// 以离散端口覆盖 owner 的登记。
    pub fn set_ports(&self, owner: &str, ports: &[u16]) {
        let list: Vec<u16> = ports
            .iter()
            .copied()
            .filter(|port| *port > 0)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut ranges: Vec<Range> = Vec::new();
        for port in list {
            if let Some(last) = ranges.last_mut() {
                if last.hi.saturating_add(1) == port {
                    last.hi = port;
                    continue;
                }
            }
            ranges.push(Range { lo: port, hi: port });
        }
        self.set(
            owner,
            Entry {
                ranges,
                dynamic: false,
            },
        );
    }

    pub fn clear(&self, owner: &str) {
        self.set(
            owner,
            Entry {
                ranges: Vec::new(),
                dynamic: false,
            },
        );
    }

    pub fn clear_owner(&self, owner: &str) {
        self.clear(owner);
    }

    /// 返回所有登记端口范围与动态端口的 owner；动态 owner 按名称排序。
    pub fn all(&self) -> (Vec<Range>, Vec<String>) {
        let entries = self.entries.lock().unwrap();
        let mut ranges = Vec::new();
        let mut dynamic = Vec::new();
        for (owner, entry) in entries.iter() {
            ranges.extend(entry.ranges.iter().copied());
            if entry.dynamic {
                dynamic.push(owner.clone());
            }
        }
        ranges.sort_unstable();
        dynamic.sort_unstable();
        (ranges, dynamic)
    }

    pub fn ports(&self) -> Vec<u16> {
        let (ranges, _) = self.all();
        let mut out = Vec::new();
        for range in ranges {
            for port in range.lo..=range.hi {
                out.push(port);
            }
        }
        out
    }

    pub fn owner(&self, port: u16) -> Option<String> {
        let entries = self.entries.lock().unwrap();
        entries.iter().find_map(|(owner, entry)| {
            entry
                .ranges
                .iter()
                .any(|range| range.lo <= port && port <= range.hi)
                .then(|| owner.clone())
        })
    }

    /// 登记一个真实监听端口；返回句柄，释放时自动减少引用计数。
    pub fn hold(&self, host: &str, port: u16) -> Hold<'_> {
        if port == 0 || is_loopback_host(host) {
            return Hold {
                registry: self,
                port: None,
            };
        }
        {
            let mut holds = self.holds.lock().unwrap();
            *holds.entry(port).or_insert(0) += 1;
        }
        self.publish_holds();
        Hold {
            registry: self,
            port: Some(port),
        }
    }

    fn release_hold(&self, port: u16) {
        {
            let mut holds = self.holds.lock().unwrap();
            let remove = holds.get(&port).is_some_and(|count| *count <= 1);
            if remove {
                holds.remove(&port);
            } else if let Some(count) = holds.get_mut(&port) {
                *count -= 1;
            }
        }
        self.publish_holds();
    }

    fn publish_holds(&self) {
        let holds = self.holds.lock().unwrap();
        let ports: Vec<u16> = holds.keys().copied().collect();
        drop(holds);
        self.set_ports(HOLD_OWNER, &ports);
    }
}

fn is_loopback_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    matches!(host.parse::<IpAddr>(), Ok(addr) if addr.is_loopback())
}

fn merge_ranges(input: &[Range]) -> Vec<Range> {
    let mut list = input.to_vec();
    list.retain(|range| range.lo > 0 && range.lo <= range.hi);
    list.sort_unstable();
    let mut out: Vec<Range> = Vec::new();
    for range in list {
        if let Some(last) = out.last_mut() {
            if u32::from(range.lo) <= u32::from(last.hi) + 1 {
                last.hi = last.hi.max(range.hi);
                continue;
            }
        }
        out.push(range);
    }
    out
}

/// 从监听地址提取端口，支持 `:16680`、`0.0.0.0:16680`、`[::]:16680`。
pub fn listen_port(listen: &str) -> Option<u16> {
    let (_, port) = listen.rsplit_once(':')?;
    port.parse().ok()
}

/// 管理端口集合，用于诱饵端口避让。
pub fn admin_ports(listen: &str, https_listen: &str) -> Vec<u16> {
    [listen, https_listen]
        .iter()
        .filter_map(|s| listen_port(s))
        .collect()
}

static DEFAULT: OnceLock<Registry> = OnceLock::new();

pub fn default_registry() -> &'static Registry {
    DEFAULT.get_or_init(Registry::new)
}

pub fn begin_startup() {
    default_registry().begin_startup();
}

pub fn end_startup() {
    default_registry().end_startup();
}

pub fn ready() -> bool {
    default_registry().ready()
}

pub fn set(owner: &str, entry: Entry) {
    default_registry().set(owner, entry);
}

pub fn set_ports(owner: &str, ports: &[u16]) {
    default_registry().set_ports(owner, ports);
}

pub fn clear(owner: &str) {
    default_registry().clear(owner);
}

pub fn all() -> (Vec<Range>, Vec<String>) {
    default_registry().all()
}

pub fn ports() -> Vec<u16> {
    default_registry().ports()
}

pub fn hold(host: &str, port: u16) -> Hold<'static> {
    default_registry().hold(host, port)
}

pub fn take_notice() -> bool {
    default_registry().take_notice()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_listen_addresses() {
        assert_eq!(listen_port(":16680"), Some(16680));
        assert_eq!(listen_port("[::]:8443"), Some(8443));
        assert_eq!(admin_ports(":16680", ":16443"), vec![16680, 16443]);
    }

    #[test]
    fn tracks_ports_by_owner() {
        let reg = Registry::new();
        reg.set_ports("frp", &[7001]);
        reg.set_ports("webservice", &[7002]);
        assert_eq!(reg.ports(), vec![7001, 7002]);
        assert_eq!(reg.owner(7001).as_deref(), Some("frp"));
        reg.clear("frp");
        assert_eq!(reg.ports(), vec![7002]);
    }

    #[test]
    fn merge_and_notify_only_on_change() {
        let reg = Registry::new();
        reg.set(
            "dyn",
            Entry {
                ranges: vec![Range { lo: 100, hi: 102 }, Range { lo: 101, hi: 105 }],
                dynamic: true,
            },
        );
        assert!(reg.take_notice());
        assert_eq!(reg.all().0, vec![Range { lo: 100, hi: 105 }]);
        assert_eq!(reg.all().1, vec!["dyn".to_owned()]);
        reg.set(
            "dyn",
            Entry {
                ranges: vec![Range { lo: 100, hi: 105 }],
                dynamic: true,
            },
        );
        assert!(!reg.take_notice());
    }

    #[test]
    fn startup_window_defers_trap_ports() {
        let reg = Registry::new();
        assert!(reg.ready());
        reg.begin_startup();
        assert!(!reg.ready());
        reg.end_startup();
        assert!(reg.ready());
        assert!(reg.take_notice());
        assert!(!reg.take_notice());
    }

    #[test]
    fn hold_uses_reference_counting() {
        let reg = Registry::new();
        let first = reg.hold("", 9000);
        let second = reg.hold("0.0.0.0", 9000);
        assert_eq!(reg.ports(), vec![9000]);
        drop(first);
        assert_eq!(reg.ports(), vec![9000]);
        drop(second);
        assert!(reg.ports().is_empty());
        let loopback = reg.hold("127.0.0.1", 9001);
        assert!(reg.ports().is_empty());
        drop(loopback);
    }
}
