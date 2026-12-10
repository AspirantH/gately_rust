//! Go 版 `internal/webprobe` 的请求与 TLS 握手失败上报桥接。
//!
//! Web 服务在请求结束时同步调用注册的处理函数，未注册时只有一次读取开销；
//! TLS 握手失败按原因归类后交给入侵防护注册的处理函数。

use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};

/// Web 服务处理完的一次请求。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hit {
    /// 客户端地址（已按可信代理、PROXY 协议还原）；`None` 对应 Go 中的无效地址。
    pub addr: Option<IpAddr>,
    /// 监听的 key。
    pub listener: String,
    /// 处理请求的站点 key；无任何站点处理时为空。
    pub site: String,
    /// 域名未匹配任何站点，由默认站点处理或直接返回 404。
    pub unknown: bool,
    pub method: String,
    pub host: String,
    /// 已解码、未规范化的请求路径。
    pub path: String,
    /// 响应状态码，断开连接记为 444。
    pub status: i32,
}

/// 可注册的处理函数；同一时间只有一个。
pub type Handler<T> = Arc<dyn Fn(T) + Send + Sync + 'static>;

static HANDLER: OnceLock<Mutex<Option<Handler<Hit>>>> = OnceLock::new();

fn handler_slot() -> &'static Mutex<Option<Handler<Hit>>> {
    HANDLER.get_or_init(|| Mutex::new(None))
}

/// 注册请求处理函数，传 `None` 取消注册。
pub fn set_handler(handler: Option<Handler<Hit>>) {
    *handler_slot().lock().unwrap() = handler;
}

/// 在请求结束时调用，没有注册处理函数时直接返回。
pub fn report(hit: Hit) {
    let handler = handler_slot().lock().unwrap().clone();
    if let Some(handler) = handler {
        handler(hit);
    }
}

/// 对端在握手中途关闭连接（EOF、unexpected EOF）。
pub const TLS_EOF: &str = "eof";
/// 对端重置连接（connection reset、broken pipe）。
pub const TLS_RESET: &str = "reset";
/// 握手超时（i/o timeout、deadline exceeded）。
pub const TLS_TIMEOUT: &str = "timeout";
/// 对端发来的不是有效的 TLS。
pub const TLS_PROTOCOL: &str = "protocol";
/// 双方没有共同的套件、密钥交换、曲线或应用层协议。
pub const TLS_NEGOTIATION: &str = "negotiation";
/// 请求了本监听器不提供的域名。
pub const TLS_NO_CERT: &str = "nocert";
/// 对端发来 TLS 警报并中止握手。
pub const TLS_ALERT: &str = "alert";
/// 其他原因。
pub const TLS_OTHER: &str = "other";

/// 全部原因类别，顺序即规则校验与界面选择顺序。
pub const TLS_KINDS: &[&str] = &[
    TLS_EOF,
    TLS_RESET,
    TLS_TIMEOUT,
    TLS_PROTOCOL,
    TLS_NEGOTIATION,
    TLS_NO_CERT,
    TLS_ALERT,
    TLS_OTHER,
];

/// 一次 TLS 握手失败。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TLSFail {
    /// 客户端地址（已按可信代理、PROXY 协议还原）；`None` 对应 Go 中的无效地址。
    pub addr: Option<IpAddr>,
    /// 监听的 key。
    pub listener: String,
    /// 原因类别，见 `TLS_*` 常量。
    pub kind: &'static str,
    /// `crypto/tls`、`net/http` 给出的原始原因。
    pub reason: String,
}

static TLS_HANDLER: OnceLock<Mutex<Option<Handler<TLSFail>>>> = OnceLock::new();

fn tls_handler_slot() -> &'static Mutex<Option<Handler<TLSFail>>> {
    TLS_HANDLER.get_or_init(|| Mutex::new(None))
}

/// 注册握手失败处理函数，传 `None` 取消注册。
pub fn set_tls_handler(handler: Option<Handler<TLSFail>>) {
    *tls_handler_slot().lock().unwrap() = handler;
}

/// 返回是否有处理函数，调用方据此跳过分类等准备工作。
pub fn tls_enabled() -> bool {
    tls_handler_slot().lock().unwrap().is_some()
}

/// 在握手失败时调用，没有注册处理函数时直接返回。
pub fn report_tls(fail: TLSFail) {
    let handler = tls_handler_slot().lock().unwrap().clone();
    if let Some(handler) = handler {
        handler(fail);
    }
}

/// 握手失败原因中表示对端发来的不是有效 TLS 的片段（小写）。
const TLS_PROTOCOL_REASONS: &[&str] = &[
    "client sent an http request to an https server",
    "first record does not look like a tls handshake",
    "unsupported sslv2 handshake received",
    "oversized record received",
    "client offered only unsupported versions",
    "remote error: tls: protocol version not supported",
    "tls: record overflow",
    "tls: unexpected message",
    "tls: received record with version",
    "tls: handshake message",
];

/// 握手失败原因中表示双方无法协商出共同参数的片段（小写）。
const TLS_NEGOTIATION_REASONS: &[&str] = &[
    "no cipher suite supported by both client and server",
    "no key exchanges supported by both client and server",
    "no supported elliptic curves offered",
    "client requested unsupported application protocols",
    "handshake failure",
    "no application protocol",
];

/// 按握手失败原因归类。
///
/// 缺少证书的原因由证书模块的错误句给出，格式属于 Web 服务，不在这里识别。
pub fn classify_tls(reason: &str) -> &'static str {
    let lower = reason.to_lowercase();
    if lower == TLS_EOF || lower.contains("unexpected eof") {
        return TLS_EOF;
    }
    if lower.contains("connection reset") || lower.contains("broken pipe") {
        return TLS_RESET;
    }
    if lower.contains("i/o timeout") || lower.contains("deadline exceeded") {
        return TLS_TIMEOUT;
    }
    if contains_any(&lower, TLS_PROTOCOL_REASONS) {
        return TLS_PROTOCOL;
    }
    if contains_any(&lower, TLS_NEGOTIATION_REASONS) {
        return TLS_NEGOTIATION;
    }
    if lower.contains("remote error: tls:") {
        return TLS_ALERT;
    }
    TLS_OTHER
}

fn contains_any(s: &str, subs: &[&str]) -> bool {
    subs.iter().any(|sub| s.contains(sub))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn classify_tls_reasons() {
        let cases = [
            ("EOF", TLS_EOF),
            ("unexpected EOF", TLS_EOF),
            (
                "read tcp 1.2.3.4:443->5.6.7.8:1: read: connection reset by peer",
                TLS_RESET,
            ),
            (
                "write tcp 1.2.3.4:443->5.6.7.8:1: write: broken pipe",
                TLS_RESET,
            ),
            ("read tcp 1.2.3.4:443->5.6.7.8:1: i/o timeout", TLS_TIMEOUT),
            ("read tcp: context deadline exceeded", TLS_TIMEOUT),
            (
                "client sent an HTTP request to an HTTPS server",
                TLS_PROTOCOL,
            ),
            (
                "tls: first record does not look like a TLS handshake",
                TLS_PROTOCOL,
            ),
            ("tls: unsupported SSLv2 handshake received", TLS_PROTOCOL),
            (
                "tls: client offered only unsupported versions: [301 302]",
                TLS_PROTOCOL,
            ),
            (
                "tls: oversized record received with length 20527",
                TLS_PROTOCOL,
            ),
            (
                "remote error: tls: protocol version not supported",
                TLS_PROTOCOL,
            ),
            ("tls: record overflow", TLS_PROTOCOL),
            ("tls: unexpected message", TLS_PROTOCOL),
            ("tls: received record with version 0x0300", TLS_PROTOCOL),
            ("tls: handshake message too short", TLS_PROTOCOL),
            (
                "tls: no cipher suite supported by both client and server",
                TLS_NEGOTIATION,
            ),
            (
                "tls: no key exchanges supported by both client and server",
                TLS_NEGOTIATION,
            ),
            (
                "tls: client requested unsupported application protocols ([x])",
                TLS_NEGOTIATION,
            ),
            ("tls: no supported elliptic curves offered", TLS_NEGOTIATION),
            ("remote error: tls: handshake failure", TLS_NEGOTIATION),
            ("tls: no application protocol", TLS_NEGOTIATION),
            ("remote error: tls: bad certificate", TLS_ALERT),
            (
                "remote error: tls: unknown certificate authority",
                TLS_ALERT,
            ),
            ("没有匹配 \"scan.test\" 的证书", TLS_OTHER),
            ("something new", TLS_OTHER),
            ("", TLS_OTHER),
        ];
        for (reason, want) in cases {
            assert_eq!(classify_tls(reason), want, "{reason:?} 分类错误");
        }
    }

    #[test]
    fn tls_kinds_are_unique_and_ordered() {
        assert_eq!(
            TLS_KINDS,
            &[
                TLS_EOF,
                TLS_RESET,
                TLS_TIMEOUT,
                TLS_PROTOCOL,
                TLS_NEGOTIATION,
                TLS_NO_CERT,
                TLS_ALERT,
                TLS_OTHER,
            ]
        );
        let mut seen = HashSet::new();
        for kind in TLS_KINDS {
            assert!(seen.insert(*kind), "类别 {kind} 重复");
        }
    }

    #[test]
    fn tls_handler_registration() {
        assert!(!tls_enabled());
        report_tls(TLSFail {
            kind: TLS_EOF,
            ..Default::default()
        });

        let got = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&got);
        set_tls_handler(Some(Arc::new(move |fail| {
            sink.lock().unwrap().push(fail);
        })));
        assert!(tls_enabled());

        let fail = TLSFail {
            addr: Some("1.2.3.4".parse().unwrap()),
            listener: "l1".to_owned(),
            kind: TLS_RESET,
            reason: "connection reset by peer".to_owned(),
        };
        report_tls(fail.clone());
        {
            let got = got.lock().unwrap();
            assert_eq!(got.len(), 1);
            assert_eq!(got[0], fail);
        }

        set_tls_handler(None);
        assert!(!tls_enabled());
        report_tls(TLSFail {
            kind: TLS_EOF,
            ..Default::default()
        });
        assert_eq!(got.lock().unwrap().len(), 1);
    }

    #[test]
    fn hit_handler_registration() {
        set_handler(None);
        report(Hit::default());

        let got = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&got);
        set_handler(Some(Arc::new(move |hit| {
            sink.lock().unwrap().push(hit);
        })));

        let hit = Hit {
            addr: Some("::ffff:1.2.3.4".parse().unwrap()),
            listener: "l1".to_owned(),
            site: "s1".to_owned(),
            unknown: true,
            method: "GET".to_owned(),
            host: "scan.test".to_owned(),
            path: "/.env".to_owned(),
            status: 444,
        };
        report(hit.clone());
        assert_eq!(*got.lock().unwrap(), vec![hit.clone()]);

        set_handler(None);
        report(hit);
        assert_eq!(got.lock().unwrap().len(), 1);
    }
}
