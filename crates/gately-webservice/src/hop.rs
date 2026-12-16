//! 管理后台访问路径的请求头注入，对应 Go `internal/modules/webservice/adminhop.go`
//! 与 `admincookie.go` 的 Cookie 去向判定。
//!
//! 站点把请求发往本实例后台或另一个 Web 监听器时写入带签名的 `X-Gately-Hop`，
//! 管理端据此追溯端口转发、协议分流与外层站点；其余后端只剥离本实例签发的后台 Cookie。

use crate::adminaddr::{is_admin_addr, is_web_listen_addr};
use gately_module::hops::{self, Hop};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

/// 管理后台 Cookie 名称，与 Go `auth.CookieName`、`entryCookie`、`loginNonceCookie` 一致。
pub const ADMIN_COOKIES: [&str; 3] = ["gately_token", "gately_entry", "gately_login_nonce"];

/// 带后台 Cookie 的请求发往哪里。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminDest {
    /// 其他后端（或没有后台 Cookie）：只剥离本实例签发的后台 Cookie。
    Other,
    /// 本实例的管理后台。
    Admin,
    /// 本实例的另一个 Web 监听器：Cookie 原样交给下一跳。
    WebListen,
    /// 站点开启了转发后台 Cookie：链路不可见，不写访问路径。
    Forwarded,
}

/// 当前接入连接与访客地址，对应 Go 监听连接上下文与 `proxyAttempt` 中的地址。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HopContext {
    pub listener_key: String,
    pub site: String,
    pub peer: String,
    pub listen: String,
    pub local_port: u16,
    pub client: String,
    pub client_ap: String,
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        // Go 的 netip.Unmap 只还原 ::ffff:a.b.c.d，不会把 :: 变成 0.0.0.0。
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(v6),
        IpAddr::V6(v6) => v6.to_ipv4().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(_) => ip,
    }
}

fn valid_endpoint(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty() && (value.parse::<SocketAddr>().is_ok() || value.parse::<IpAddr>().is_ok())
}

fn authority(upstream: &str) -> &str {
    let rest = upstream
        .split_once("://")
        .map_or(upstream, |(_, rest)| rest);
    let rest = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    rest.rsplit_once('@').map_or(rest, |(_, host)| host)
}

fn host_of(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split_once(']').map_or(rest, |(host, _)| host);
    }
    authority
        .split_once(':')
        .map_or(authority, |(host, _)| host)
}

/// 返回后端地址的端口；未写端口时按协议取 80/443，无法解析时为 0。
pub fn upstream_port(upstream: &str) -> u16 {
    let scheme = upstream
        .split_once("://")
        .map_or("http", |(scheme, _)| scheme);
    let authority = authority(upstream);
    let port = if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once("]:")
            .and_then(|(_, port)| if port.is_empty() { None } else { Some(port) })
    } else {
        authority
            .rsplit_once(':')
            .and_then(|(_, port)| if port.is_empty() { None } else { Some(port) })
    };
    let Some(port) = port else {
        return if matches!(scheme, "https" | "wss") {
            443
        } else {
            80
        };
    };
    port.parse().unwrap_or(0)
}

fn upstream_ips(upstream: &str) -> Vec<IpAddr> {
    let port = upstream_port(upstream);
    if port == 0 {
        return Vec::new();
    }
    let host = host_of(authority(upstream));
    if host.is_empty() {
        return Vec::new();
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return vec![normalize_ip(ip)];
    }
    (host, port)
        .to_socket_addrs()
        .map(|addresses| {
            addresses
                .map(|address| normalize_ip(address.ip()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
}

fn has_admin_cookie(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("Cookie")
            && ADMIN_COOKIES
                .iter()
                .any(|cookie| value.contains(&format!("{cookie}=")))
    })
}

fn parse_cookies(value: &str) -> Vec<(String, String)> {
    value
        .split(';')
        .filter_map(|part| {
            let (name, value) = part.trim().split_once('=')?;
            Some((name.trim().to_owned(), value.trim().to_owned()))
        })
        .collect()
}

fn strip_own_cookies<F>(headers: &mut Vec<(String, String)>, own: F)
where
    F: Fn(&str, &str) -> bool,
{
    let mut result = Vec::with_capacity(headers.len());
    let mut kept = Vec::new();
    let mut changed = false;
    for (name, value) in headers.iter() {
        if !name.eq_ignore_ascii_case("Cookie") {
            result.push((name.clone(), value.clone()));
            continue;
        }
        let cookies = parse_cookies(value);
        let filtered = cookies
            .iter()
            .filter(|(cookie, value)| {
                !(ADMIN_COOKIES.contains(&cookie.as_str()) && own(cookie, value))
            })
            .cloned()
            .collect::<Vec<_>>();
        changed |= filtered.len() != cookies.len();
        if filtered.len() == cookies.len() {
            result.push((name.clone(), value.clone()));
        }
        if !filtered.is_empty() {
            kept.push(
                filtered
                    .iter()
                    .map(|(name, value)| format!("{name}={value}"))
                    .collect::<Vec<_>>()
                    .join("; "),
            );
        }
    }
    if changed {
        result.retain(|(name, _)| !name.eq_ignore_ascii_case("Cookie"));
        if !kept.is_empty() {
            result.push(("Cookie".to_owned(), kept.join("; ")));
        }
    }
    *headers = result;
}

/// 可注入后端判定与 Cookie 归属判定的底层实现，便于不依赖进程级登记表地测试。
pub fn strip_admin_cookies_with<M, F>(
    headers: &mut Vec<(String, String)>,
    upstream: &str,
    forward: bool,
    classify: M,
    own: F,
) -> AdminDest
where
    M: Fn(IpAddr, u16) -> AdminDest,
    F: Fn(&str, &str) -> bool,
{
    if !has_admin_cookie(headers) {
        return AdminDest::Other;
    }
    if forward {
        return AdminDest::Forwarded;
    }
    let ips = upstream_ips(upstream);
    let port = upstream_port(upstream);
    if !ips.is_empty() {
        let destinations = ips.iter().map(|ip| classify(*ip, port)).collect::<Vec<_>>();
        if destinations.iter().all(|dest| *dest == AdminDest::Admin) {
            return AdminDest::Admin;
        }
        if destinations
            .iter()
            .all(|dest| *dest == AdminDest::WebListen)
        {
            return AdminDest::WebListen;
        }
    }
    strip_own_cookies(headers, own);
    AdminDest::Other
}

/// 判断带后台 Cookie 的请求去向，并在其他后端时剥离本实例签发的后台 Cookie。
/// `own` 未注册时 Go 视作“本实例的 Cookie”，这里由调用方提供同义闭包。
pub fn strip_admin_cookies<F>(
    headers: &mut Vec<(String, String)>,
    upstream: &str,
    forward: bool,
    own: F,
) -> AdminDest
where
    F: Fn(&str, &str) -> bool,
{
    strip_admin_cookies_with(
        headers,
        upstream,
        forward,
        |ip, port| {
            if is_admin_addr(ip, port) {
                AdminDest::Admin
            } else if is_web_listen_addr(ip, port) {
                AdminDest::WebListen
            } else {
                AdminDest::Other
            }
        },
        own,
    )
}

/// 写访问路径头：访客自带的头一律删除；仅发往本实例后台或 Web 监听器时重新签发。
pub fn mark_admin_hop(
    headers: &mut Vec<(String, String)>,
    dest: AdminDest,
    upstream: &str,
    context: &HopContext,
) {
    let outer = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(hops::HEADER))
        .and_then(|(_, value)| hops::decode(value));
    headers.retain(|(name, _)| !name.eq_ignore_ascii_case(hops::HEADER));
    if matches!(dest, AdminDest::Other | AdminDest::Forwarded) {
        return;
    }
    let mut hop = Hop {
        module: "webservice".to_owned(),
        rule: context.listener_key.clone(),
        site: context.site.clone(),
        listen: hops::normalize(&context.listen),
        peer: hops::normalize(&context.peer),
        ..Hop::default()
    };
    if valid_endpoint(&context.client_ap) {
        hop.client = hops::normalize(&context.client_ap);
    } else if valid_endpoint(&context.client) {
        hop.client = hops::normalize(&context.client);
    }
    if let Some(outer) = outer {
        if outer.module == "webservice" && outer.to_port != 0 && outer.to_port == context.local_port
        {
            let mut chain = outer.chain();
            if chain.len() > hops::MAX_CHAIN - 1 {
                chain.truncate(hops::MAX_CHAIN - 1);
            }
            hop.prev = chain;
        }
    }
    if dest == AdminDest::WebListen {
        hop.to_port = upstream_port(upstream);
    }
    if let Some(value) = hops::encode(&hop) {
        headers.push((hops::HEADER.to_owned(), value));
    }
}

#[cfg(test)]
mod tests {
    use super::{
        mark_admin_hop, strip_admin_cookies_with, upstream_port, AdminDest, HopContext,
        ADMIN_COOKIES,
    };
    use gately_module::hops::{self, Hop};

    fn context() -> HopContext {
        HopContext {
            listener_key: "lk".into(),
            site: "sa".into(),
            peer: "203.0.113.9:5000".into(),
            listen: "127.0.0.1:18080".into(),
            local_port: 18080,
            client: "203.0.113.9:5000".into(),
            client_ap: String::new(),
        }
    }

    fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    #[test]
    fn upstream_port_defaults_by_scheme_and_rejects_invalid() {
        assert_eq!(upstream_port("http://127.0.0.1"), 80);
        assert_eq!(upstream_port("https://example.test"), 443);
        assert_eq!(upstream_port("wss://example.test"), 443);
        assert_eq!(upstream_port("http://user:pw@127.0.0.1:8080/path"), 8080);
        assert_eq!(upstream_port("http://[::1]:9000"), 9000);
        assert_eq!(upstream_port("http://127.0.0.1:65536"), 0);
    }

    #[test]
    fn admin_hop_is_signed_and_forged_header_is_removed() {
        let mut headers = vec![(hops::HEADER.to_owned(), "forged".into())];
        mark_admin_hop(
            &mut headers,
            AdminDest::Admin,
            "http://127.0.0.1:16680",
            &context(),
        );
        let value = header(&headers, hops::HEADER).expect("应写入访问路径头");
        assert_ne!(value, "forged");
        let hop = hops::decode(value).expect("访问路径头应可验签");
        assert_eq!(hop.module, "webservice");
        assert_eq!(hop.rule, "lk");
        assert_eq!(hop.site, "sa");
        assert_eq!(hop.peer, "203.0.113.9:5000");
        assert_eq!(hop.listen, "127.0.0.1:18080");
        assert_eq!(hop.client, "203.0.113.9:5000");
        assert_eq!(hop.to_port, 0);
        assert!(hop.prev.is_empty());
    }

    #[test]
    fn other_destinations_drop_header_without_issuing() {
        for dest in [AdminDest::Other, AdminDest::Forwarded] {
            let mut headers = vec![(hops::HEADER.to_owned(), "forged".into())];
            mark_admin_hop(&mut headers, dest, "http://127.0.0.1:16680", &context());
            assert!(header(&headers, hops::HEADER).is_none());
        }
    }

    #[test]
    fn outer_hop_is_chained_only_for_matching_local_port() {
        let outer = Hop {
            module: "webservice".into(),
            rule: "out".into(),
            to_port: 18080,
            ..Hop::default()
        };
        let mut headers = vec![(hops::HEADER.to_owned(), hops::encode(&outer).unwrap())];
        mark_admin_hop(
            &mut headers,
            AdminDest::WebListen,
            "http://127.0.0.1:19000",
            &context(),
        );
        let hop = hops::decode(header(&headers, hops::HEADER).unwrap()).unwrap();
        assert_eq!(hop.to_port, 19000);
        assert_eq!(hop.prev.len(), 1);
        assert_eq!(hop.prev[0].rule, "out");
        assert_eq!(hop.prev[0].to_port, 0);

        let mut wrong_port = context();
        wrong_port.local_port = 18081;
        let mut headers = vec![(hops::HEADER.to_owned(), hops::encode(&outer).unwrap())];
        mark_admin_hop(
            &mut headers,
            AdminDest::WebListen,
            "http://127.0.0.1:19000",
            &wrong_port,
        );
        let hop = hops::decode(header(&headers, hops::HEADER).unwrap()).unwrap();
        assert!(hop.prev.is_empty());
    }

    #[test]
    fn client_from_trusted_proxy_takes_priority() {
        let mut context = context();
        context.client_ap = "198.51.100.7:1234".into();
        let mut headers = Vec::new();
        mark_admin_hop(
            &mut headers,
            AdminDest::Admin,
            "http://127.0.0.1:16680",
            &context,
        );
        let hop = hops::decode(header(&headers, hops::HEADER).unwrap()).unwrap();
        assert_eq!(hop.client, "198.51.100.7:1234");
    }

    #[test]
    fn cookie_destination_and_stripping_match_go() {
        let always_own = |_: &str, _: &str| true;
        let never_own = |_: &str, _: &str| false;
        let admin = |ip: std::net::IpAddr, port: u16| {
            if ip.to_string() == "127.0.0.1" && port == 16680 {
                AdminDest::Admin
            } else {
                AdminDest::Other
            }
        };
        let web = |ip: std::net::IpAddr, port: u16| {
            if ip.to_string() == "127.0.0.1" && port == 19000 {
                AdminDest::WebListen
            } else {
                AdminDest::Other
            }
        };

        let mut no_cookie = vec![("Cookie".into(), "other=1".into())];
        assert_eq!(
            strip_admin_cookies_with(
                &mut no_cookie,
                "http://127.0.0.1:16680",
                false,
                admin,
                always_own
            ),
            AdminDest::Other
        );
        assert_eq!(header(&no_cookie, "Cookie"), Some("other=1"));

        let mut forwarded = vec![("Cookie".into(), "gately_token=own; other=1".into())];
        assert_eq!(
            strip_admin_cookies_with(
                &mut forwarded,
                "http://127.0.0.1:16680",
                true,
                admin,
                always_own
            ),
            AdminDest::Forwarded
        );
        assert_eq!(
            header(&forwarded, "Cookie"),
            Some("gately_token=own; other=1")
        );

        let mut to_admin = vec![("Cookie".into(), "gately_token=own; other=1".into())];
        assert_eq!(
            strip_admin_cookies_with(
                &mut to_admin,
                "http://127.0.0.1:16680",
                false,
                admin,
                always_own
            ),
            AdminDest::Admin
        );
        assert_eq!(
            header(&to_admin, "Cookie"),
            Some("gately_token=own; other=1")
        );

        let mut to_web = vec![("Cookie".into(), "gately_entry=own".into())];
        assert_eq!(
            strip_admin_cookies_with(
                &mut to_web,
                "http://127.0.0.1:19000",
                false,
                web,
                always_own
            ),
            AdminDest::WebListen
        );
        assert_eq!(header(&to_web, "Cookie"), Some("gately_entry=own"));

        let mut other = vec![(
            "Cookie".into(),
            "gately_token=own; gately_entry=own; gately_login_nonce=own; backend=keep".into(),
        )];
        assert_eq!(
            strip_admin_cookies_with(
                &mut other,
                "http://127.0.0.1:18080",
                false,
                admin,
                always_own
            ),
            AdminDest::Other
        );
        assert_eq!(header(&other, "Cookie"), Some("backend=keep"));

        let mut foreign = vec![(
            "Cookie".into(),
            "gately_token=backend; gately_entry=e; other=1".into(),
        )];
        assert_eq!(
            strip_admin_cookies_with(
                &mut foreign,
                "http://127.0.0.1:18080",
                false,
                admin,
                never_own
            ),
            AdminDest::Other
        );
        assert_eq!(
            header(&foreign, "Cookie"),
            Some("gately_token=backend; gately_entry=e; other=1")
        );
        assert_eq!(ADMIN_COOKIES.len(), 3);
    }
}
