//! Go 版 `internal/modules/webservice` 的 TLS 握手失败原因细分。
//!
//! 证书模块报出「没有匹配某域名的证书」时，还要判断该域名是否由当前监听器明确提供：
//! 陌生域名属于访客侧探测，站点已填写的域名缺证书则是服务端配置问题。

use gately_hostname::{capture_pattern, normalize, normalize_pattern};
use gately_iplist::unmap;
use gately_webprobe::{classify_tls, TLSFail, TLS_NO_CERT, TLS_OTHER};
use std::net::{IpAddr, SocketAddr};

const NO_CERT_PREFIX: &str = "没有匹配 ";
const NO_CERT_SUFFIX: &str = " 的证书";

/// 解析证书模块缺少证书的错误句，按同一格式拼回比对以确保整句完全一致。
pub fn parse_no_cert(reason: &str) -> Option<String> {
    let inner = reason
        .strip_prefix(NO_CERT_PREFIX)?
        .strip_suffix(NO_CERT_SUFFIX)?;
    if inner.len() < 2 || !inner.starts_with('"') || !inner.ends_with('"') {
        return None;
    }
    let name = &inner[1..inner.len() - 1];
    if format!("{NO_CERT_PREFIX}{name:?}{NO_CERT_SUFFIX}") != reason {
        return None;
    }
    Some(name.to_owned())
}

/// 判断 TLS 握手中的 SNI 是否属于某个已启用站点明确填写的域名。
///
/// `site_domains` 中每一项是一个站点的域名列表；默认站点与填写 `*` 的站点接收任意域名，
/// 但不能为任意域名准备证书，因此不算。
pub fn serves_sni(name: &str, site_domains: &[Vec<String>]) -> bool {
    let (host, _) = normalize(name, false);
    if host.is_empty() {
        return site_domains.iter().flatten().any(|domain| {
            domain
                .trim_matches(|c| c == '[' || c == ']')
                .parse::<IpAddr>()
                .is_ok()
        });
    }
    site_domains.iter().flatten().any(|domain| {
        let (pattern, _) = normalize_pattern(domain);
        if pattern.is_empty() || pattern == "*" {
            return false;
        }
        pattern == host || capture_pattern(&pattern, &host).1
    })
}

/// 判断握手失败原因是否为访客请求了本监听器不提供的域名而缺少证书。
pub fn is_unserved_cert_error(reason: &str, site_domains: &[Vec<String>]) -> bool {
    parse_no_cert(reason).is_some_and(|name| !serves_sni(&name, site_domains))
}

/// 在 `webprobe` 分类基础上细分缺少证书的原因。
pub fn classify_reason(reason: &str, site_domains: &[Vec<String>]) -> &'static str {
    let kind = classify_tls(reason);
    if parse_no_cert(reason).is_none() {
        return kind;
    }
    if is_unserved_cert_error(reason, site_domains) {
        TLS_NO_CERT
    } else {
        TLS_OTHER
    }
}

/// 从 net/http 握手失败日志构造上报内容；地址无效时返回 `None`。
pub fn build_tls_fail(
    addr: &str,
    listener: &str,
    reason: &str,
    site_domains: &[Vec<String>],
) -> Option<TLSFail> {
    let socket: SocketAddr = addr.parse().ok()?;
    Some(TLSFail {
        addr: Some(unmap(socket.ip())),
        listener: listener.to_owned(),
        kind: classify_reason(reason, site_domains),
        reason: reason.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use gately_webprobe::TLS_EOF;

    fn domains() -> Vec<Vec<String>> {
        vec![
            vec![
                "secure.test".to_owned(),
                "*.example.com".to_owned(),
                "api-*.test".to_owned(),
                "[2001:db8::1]".to_owned(),
            ],
            vec!["*".to_owned()],
        ]
    }

    #[test]
    fn parse_no_cert_requires_exact_format() {
        assert_eq!(
            parse_no_cert("没有匹配 \"scan.example\" 的证书").as_deref(),
            Some("scan.example")
        );
        for reason in [
            "没有匹配 scan.example 的证书",
            "没有匹配 \"scan.example\"的证书",
            "前缀没有匹配 \"scan.example\" 的证书",
            "没有匹配 \"scan.example\" 的证书\n",
            "remote error: tls: bad certificate",
        ] {
            assert_eq!(parse_no_cert(reason), None, "{reason}");
        }
    }

    #[test]
    fn serves_configured_sni_and_ip() {
        let sites = domains();
        for name in [
            "secure.test",
            "SECURE.TEST.",
            "a.example.com",
            "api-v1.test",
            "",
        ] {
            assert!(serves_sni(name, &sites), "{name}");
        }
        for name in ["scan.example", "a.test", "anything"] {
            assert!(!serves_sni(name, &sites), "{name}");
        }
        assert!(!serves_sni("", &[vec!["*".to_owned()]]));
    }

    #[test]
    fn classify_distinguishes_unknown_and_configured_domains() {
        let sites = domains();
        assert_eq!(classify_reason("EOF", &sites), TLS_EOF);
        assert_eq!(
            classify_reason("没有匹配 \"scan.example\" 的证书", &sites),
            TLS_NO_CERT
        );
        assert_eq!(
            classify_reason("没有匹配 \"secure.test\" 的证书", &sites),
            TLS_OTHER
        );
    }

    #[test]
    fn build_fail_unmaps_address() {
        let fail = build_tls_fail("[::ffff:203.0.113.8]:4433", "web1", "EOF", &domains()).unwrap();
        assert_eq!(fail.addr, Some("203.0.113.8".parse().unwrap()));
        assert_eq!(fail.listener, "web1");
        assert_eq!(fail.kind, TLS_EOF);
        assert_eq!(fail.reason, "EOF");
        assert!(build_tls_fail("bad-address", "web1", "EOF", &[]).is_none());
    }
}
