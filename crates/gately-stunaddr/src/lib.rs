//! Go 版 `internal/stunaddr` 的公网地址注册表与变量解析。
//!
//! STUN 规则把当前公网地址登记到进程内表，Web 服务重定向、动态域名和 Webhook
//! 通过 `{STUN_规则名_PORT/IP/ADDR}` 引用。地址查询与变量扫描都是纯内存操作。

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{OnceLock, RwLock};

const VAR_PARTS: [&str; 3] = ["_PORT", "_IP", "_ADDR"];

#[derive(Debug, Clone)]
struct Entry {
    name: String,
    addr: SocketAddr,
}

/// 保存各 STUN 规则当前公网地址的可测试注册表。
#[derive(Debug, Default)]
pub struct Registry {
    addrs: RwLock<HashMap<String, Entry>>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// 按规则 key 记录地址；改名后旧名字不会残留。
    pub fn set(&self, key: impl Into<String>, name: impl Into<String>, addr: SocketAddr) {
        self.addrs.write().unwrap().insert(
            key.into(),
            Entry {
                name: name.into(),
                addr,
            },
        );
    }

    pub fn delete(&self, key: &str) {
        self.addrs.write().unwrap().remove(key);
    }

    /// 按规则名查找；多条同名规则取 key 最小的一条，没有同名时再按 key 查找。
    pub fn lookup(&self, name: &str) -> Option<SocketAddr> {
        let addrs = self.addrs.read().unwrap();
        let mut keys: Vec<&str> = addrs
            .iter()
            .filter(|(_, entry)| entry.name == name)
            .map(|(key, _)| key.as_str())
            .collect();
        keys.sort_unstable();
        if let Some(key) = keys.first() {
            return addrs.get(*key).map(|entry| entry.addr);
        }
        addrs.get(name).map(|entry| entry.addr)
    }

    pub fn resolve(&self, name: &str) -> (String, bool, bool) {
        let Some((rule, part)) = parse_var(name) else {
            return (String::new(), false, false);
        };
        let Some(addr) = self.lookup(rule) else {
            return (String::new(), true, false);
        };
        (format_addr(addr, part), true, true)
    }

    /// 扫描文本中的变量，返回已解析的值与暂无公网地址的规则名。
    pub fn vars<'a, I>(&self, texts: I) -> (HashMap<String, String>, Vec<String>)
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut values = HashMap::new();
        let mut seen = HashSet::new();
        let mut missing = Vec::new();
        for text in texts {
            let mut rest = text;
            while let Some(end) = rest.find('}') {
                let start = rest[..end].rfind('{');
                let name = start.map(|start| &rest[start + 1..end]);
                rest = &rest[end + 1..];
                let Some(name) = name else {
                    continue;
                };
                let (value, is_var, found) = self.resolve(name);
                if !is_var {
                    continue;
                }
                if found {
                    values.insert(name.to_string(), value);
                    continue;
                }
                if let Some((rule, _)) = parse_var(name) {
                    if seen.insert(rule.to_string()) {
                        missing.push(rule.to_string());
                    }
                }
            }
        }
        (values, missing)
    }
}

static DEFAULT: OnceLock<Registry> = OnceLock::new();

pub fn default_registry() -> &'static Registry {
    DEFAULT.get_or_init(Registry::new)
}

pub fn set(key: impl Into<String>, name: impl Into<String>, addr: SocketAddr) {
    default_registry().set(key, name, addr);
}

pub fn delete(key: &str) {
    default_registry().delete(key);
}

pub fn lookup(name: &str) -> Option<SocketAddr> {
    default_registry().lookup(name)
}

pub fn resolve(name: &str) -> (String, bool, bool) {
    default_registry().resolve(name)
}

pub fn vars<'a, I>(texts: I) -> (HashMap<String, String>, Vec<String>)
where
    I: IntoIterator<Item = &'a str>,
{
    default_registry().vars(texts)
}

/// 解析 `STUN_规则名_PORT`、`_IP` 或 `_ADDR`；规则名可以包含下划线。
pub fn parse_var(name: &str) -> Option<(&str, &'static str)> {
    let rest = name.strip_prefix("STUN_")?;
    for part in VAR_PARTS {
        if let Some(rule) = rest.strip_suffix(part) {
            if !rule.is_empty() {
                return Some((rule, part.strip_prefix('_').unwrap_or(part)));
            }
        }
    }
    None
}

/// 按变量后缀取端口、IP 或 `IP:端口`。
pub fn format_addr(addr: SocketAddr, part: &str) -> String {
    match part {
        "PORT" => addr.port().to_string(),
        "IP" => addr.ip().to_string(),
        _ => addr.to_string(),
    }
}

/// 判断文本是否引用指定规则名的 STUN 变量。
pub fn references(text: &str, rule: &str) -> bool {
    VAR_PARTS
        .iter()
        .any(|part| text.contains(&format!("{{STUN_{rule}{part}}}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn socket(value: &str) -> SocketAddr {
        value.parse().unwrap()
    }

    #[test]
    fn set_lookup_delete() {
        let registry = Registry::new();
        let a = socket("203.0.113.1:40000");
        let b = socket("203.0.113.2:40001");
        registry.set("k2", "web", b);
        registry.set("k1", "web", a);
        registry.set("k3", "", a);

        assert_eq!(registry.lookup("web"), Some(a));
        assert_eq!(registry.lookup("k3"), Some(a));
        assert_eq!(registry.lookup("none"), None);

        registry.set("k1", "web2", a);
        assert_eq!(registry.lookup("web"), Some(b));
        registry.delete("k2");
        assert_eq!(registry.lookup("web"), None);
        assert_eq!(registry.lookup("web2"), Some(a));
    }

    #[test]
    fn parse_var_and_vars() {
        for (name, want) in [
            ("STUN_web_PORT", ("web", "PORT")),
            ("STUN_my_rule_IP", ("my_rule", "IP")),
            ("STUN_a_b_ADDR", ("a_b", "ADDR")),
            ("STUN_规则名_PORT", ("规则名", "PORT")),
        ] {
            assert_eq!(parse_var(name), Some(want), "ParseVar({name})");
        }
        for name in ["STUN__PORT", "STUN_web", "web_PORT", "ipv4Addr"] {
            assert!(parse_var(name).is_none(), "ParseVar({name})");
        }

        let registry = Registry::new();
        registry.set("kv", "web", socket("203.0.113.5:40000"));
        let (values, missing) = registry.vars([
            "{STUN_web_IP}:{STUN_web_PORT}",
            "{ipv4Addr} {STUN_web_ADDR} {STUN_gone_PORT} {STUN_gone_IP}",
        ]);
        assert_eq!(values.len(), 3);
        assert_eq!(values["STUN_web_IP"], "203.0.113.5");
        assert_eq!(values["STUN_web_PORT"], "40000");
        assert_eq!(values["STUN_web_ADDR"], "203.0.113.5:40000");
        assert_eq!(missing, ["gone"]);
        assert!(references("port={STUN_web_PORT}", "web"));
        assert!(!references("{STUN_web2_PORT}", "web"));
    }

    #[test]
    fn vars_in_json_body() {
        let registry = Registry::new();
        registry.set("kj", "web", socket("203.0.113.6:40001"));
        let (values, missing) = registry.vars([
            r#"{"port":"{STUN_web_PORT}","addr":"{STUN_web_ADDR}","x":{"y":"{STUN_none_IP}"}}"#,
        ]);
        assert_eq!(values.len(), 2);
        assert_eq!(values["STUN_web_PORT"], "40001");
        assert_eq!(values["STUN_web_ADDR"], "203.0.113.6:40001");
        assert_eq!(missing, ["none"]);

        let (values, missing) = registry.vars(["}{", "{", "}"]);
        assert!(values.is_empty());
        assert!(missing.is_empty());
    }

    #[test]
    fn format_ipv6_and_unresolved() {
        let registry = Registry::new();
        let (value, is_var, found) = registry.resolve("STUN_absent_PORT");
        assert_eq!(value, "");
        assert!(is_var);
        assert!(!found);
        let (_, is_var, found) = registry.resolve("plain");
        assert!(!is_var);
        assert!(!found);
        assert_eq!(
            format_addr(socket("[2001:db8::1]:443"), "ADDR"),
            "[2001:db8::1]:443"
        );
    }
}
