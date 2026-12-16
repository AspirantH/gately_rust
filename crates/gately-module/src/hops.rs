//! 访问路径追踪用的进程内 hops registry，对应 Go `internal/hops`。
//!
//! 转发模块在本机目标连接上登记一跳；管理端按对端地址反向追溯。跨请求传递的
//! webservice 跳使用 HMAC 签名，外部伪造的头会被忽略。

use gately_core::crypto::{base64url_decode, base64url_encode, hmac_sha256};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, OnceLock};

/// 携带签名 hop 信息的请求头。
pub const HEADER: &str = "X-Gately-Hop";
/// 追溯跳数上限，防止异常登记形成环。
pub const MAX_CHAIN: usize = 8;

/// 一跳转发信息；`prev` 按由内向外排列更外层的 Web 服务跳。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Hop {
    pub module: String,
    pub rule: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub route: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub site: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub listen: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub peer: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub client: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub prev: Vec<Hop>,
    /// 发往本实例另一个 Web 服务监听器时的目标端口，用于校验外层请求头。
    #[serde(skip_serializing_if = "is_zero")]
    pub to_port: u16,
}

fn is_zero(value: &u16) -> bool {
    *value == 0
}

impl Hop {
    /// 按 Go 的 `Chain()` 语义展开为内→外顺序；自身不再携带 `prev` 与 `toPort`。
    pub fn chain(&self) -> Vec<Hop> {
        let mut inner = self.clone();
        inner.prev.clear();
        inner.to_port = 0;
        let mut out = vec![inner];
        out.extend(self.prev.iter().cloned());
        out
    }
}

struct Registry {
    entries: HashMap<String, (u64, Hop)>,
    next_id: u64,
}

fn registry() -> &'static Mutex<Registry> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        Mutex::new(Registry {
            entries: HashMap::new(),
            next_id: 1,
        })
    })
}

fn sign_key() -> &'static [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    KEY.get_or_init(|| {
        let mut key = [0u8; 32];
        if getrandom::getrandom(&mut key).is_err() {
            let seed = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
                ^ (u128::from(std::process::id()) << 64);
            let bytes = seed.to_le_bytes();
            for (index, byte) in key.iter_mut().enumerate() {
                *byte =
                    bytes[index % bytes.len()] ^ bytes[(index + 7) % bytes.len()] ^ (index as u8);
            }
        }
        key
    })
}

/// 规范化连接地址：IPv4-mapped IPv6 还原为 IPv4，去掉 zone；无法解析时原样保留。
pub fn normalize(address: &str) -> String {
    let trimmed = address.trim();
    let cleaned = if let Some(close) = trimmed.find(']') {
        if let Some(percent) = trimmed[..close].find('%') {
            format!("{}{}", &trimmed[..percent], &trimmed[close..])
        } else {
            trimmed.to_owned()
        }
    } else {
        trimmed.to_owned()
    };
    let Ok(parsed) = cleaned.parse::<SocketAddr>() else {
        return cleaned;
    };
    match parsed {
        SocketAddr::V4(_) => parsed.to_string(),
        // Go 的 netip.Unmap 只还原 ::ffff:a.b.c.d，不会把 :: 变成 0.0.0.0。
        SocketAddr::V6(addr) if addr.ip().is_unspecified() => parsed.to_string(),
        SocketAddr::V6(addr) => match addr.ip().to_ipv4() {
            Some(ipv4) => SocketAddr::new(IpAddr::V4(ipv4), addr.port()).to_string(),
            None => parsed.to_string(),
        },
    }
}

/// 登记一跳；`listen` 为接入连接的本地地址，`outbound` 为拨出连接的本地地址（下一跳看到的对端），
/// `peer` 为接入连接的对端。返回的 guard 离开作用域时自动撤销。
pub fn track(
    listen: Option<SocketAddr>,
    outbound: Option<SocketAddr>,
    peer: &str,
    mut hop: Hop,
) -> Option<Guard> {
    let outbound = outbound?;
    let key = normalize(&outbound.to_string());
    if key.is_empty() {
        return None;
    }
    hop.listen = listen
        .map(|address| normalize(&address.to_string()))
        .unwrap_or_default();
    hop.peer = normalize(peer);
    let mut registry = registry().lock().unwrap_or_else(|error| error.into_inner());
    let id = registry.next_id;
    registry.next_id = registry.next_id.wrapping_add(1);
    registry.entries.insert(key.clone(), (id, hop));
    Some(Guard {
        keys: vec![key],
        id,
    })
}

/// 撤销登记；只删除本 guard 登记的版本，避免误删同地址的新连接。
pub struct Guard {
    keys: Vec<String>,
    id: u64,
}

impl Drop for Guard {
    fn drop(&mut self) {
        let mut registry = registry().lock().unwrap_or_else(|error| error.into_inner());
        for key in &self.keys {
            if registry
                .entries
                .get(key)
                .is_some_and(|(id, _)| *id == self.id)
            {
                registry.entries.remove(key);
            }
        }
    }
}

/// 按对端地址查找一跳。
pub fn lookup(peer: &str) -> Option<Hop> {
    let registry = registry().lock().unwrap_or_else(|error| error.into_inner());
    let peer = normalize(peer);
    registry.entries.get(&peer).map(|(_, hop)| hop.clone())
}

/// 生成带签名的 hop 头，格式与 Go 一致：`base64(json).base64(hmac)`。
pub fn encode(hop: &Hop) -> Option<String> {
    let payload = serde_json::to_vec(hop).ok()?;
    let encoded = base64url_encode(&payload);
    let mac = hmac_sha256(sign_key(), encoded.as_bytes());
    Some(format!("{encoded}.{}", base64url_encode(&mac)))
}

/// 校验并解码 hop 头；签名不匹配时返回 None。
pub fn decode(header: &str) -> Option<Hop> {
    let (payload, signature) = header.trim().split_once('.')?;
    let expected = hmac_sha256(sign_key(), payload.as_bytes());
    let supplied = base64url_decode(signature)?;
    if supplied.len() != expected.len()
        || !supplied
            .iter()
            .zip(expected.iter())
            .fold(0u8, |diff, (left, right)| diff | (left ^ right))
            .eq(&0)
    {
        return None;
    }
    let payload = base64url_decode(payload)?;
    serde_json::from_slice(&payload).ok()
}

#[cfg(test)]
mod tests {
    use super::{decode, encode, lookup, normalize, track, Hop};

    #[test]
    fn normalizes_mapped_ipv6_and_zone() {
        assert_eq!(normalize("[::ffff:127.0.0.1]:80"), "127.0.0.1:80");
        assert_eq!(normalize("[::]:80"), "[::]:80");
        assert_eq!(normalize("[fe80::1%eth0]:80"), "[fe80::1]:80");
        assert_eq!(normalize("inproc#abc"), "inproc#abc");
    }

    #[test]
    fn track_lookup_and_drop() {
        let listen = "127.0.0.1:23456".parse().unwrap();
        let outbound = "127.0.0.1:34567".parse().unwrap();
        let hop = Hop {
            module: "portforward".into(),
            rule: "pf".into(),
            ..Hop::default()
        };
        let guard = track(Some(listen), Some(outbound), "203.0.113.9:5000", hop).unwrap();
        let tracked = lookup("127.0.0.1:34567").unwrap();
        assert_eq!(tracked.rule, "pf");
        assert_eq!(tracked.listen, "127.0.0.1:23456");
        assert_eq!(tracked.peer, "203.0.113.9:5000");
        drop(guard);
        assert!(lookup("127.0.0.1:34567").is_none());
    }

    #[test]
    fn encoded_header_rejects_tampering() {
        let hop = Hop {
            module: "webservice".into(),
            rule: "lk".into(),
            site: "sa".into(),
            ..Hop::default()
        };
        let signed = encode(&hop).unwrap();
        assert_eq!(decode(&signed).unwrap().rule, "lk");
        let mut changed = signed.clone();
        changed.push('x');
        assert!(decode(&changed).is_none());
        assert!(decode("e30.forged").is_none());
    }

    #[test]
    fn chain_orders_inner_to_outer() {
        let outer = Hop {
            module: "webservice".into(),
            rule: "out".into(),
            to_port: 444,
            ..Hop::default()
        };
        let inner = Hop {
            module: "webservice".into(),
            rule: "in".into(),
            to_port: 80,
            prev: vec![outer],
            ..Hop::default()
        };
        let chain = inner.chain();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].rule, "in");
        assert_eq!(chain[0].to_port, 0);
        assert!(chain[0].prev.is_empty());
        assert_eq!(chain[1].rule, "out");
    }
}
