//! 反向代理请求规划，对应 Go `internal/modules/webservice/site.go` 的 `target`、
//! `retarget`、`Rewrite` 与 Cookie/来源头处理。只生成请求计划，不执行 socket I/O，
//! 供后续真实 HTTP/1.1 数据面复用。

use crate::config::{Location, Site};
use crate::hop::{mark_admin_hop, AdminDest, HopContext};
use crate::runtime::{apply_header_lines, UpstreamSpec};
use gately_core::crypto::sha256_hex;
use gately_module::{hops, Request};
use std::net::{IpAddr, SocketAddr};

/// 发往后端的一次请求计划。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyPlan {
    pub scheme: String,
    pub authority: String,
    pub host: String,
    pub path: String,
    /// 访客请求的原始查询串，按 Go 的做法原样透传。
    pub query: String,
    pub headers: Vec<(String, String)>,
}

impl ProxyPlan {
    pub fn url(&self) -> String {
        format!("{}://{}{}", self.scheme, self.authority, self.path)
    }
}

const FORWARDED_HEADERS: [&str; 9] = [
    "x-real-ip",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-forwarded-ssl",
    "x-forwarded-scheme",
    "x-forwarded-server",
    "forwarded",
];
const CLIENT_PORT_HEADERS: [&str; 2] = ["x-real-port", "x-forwarded-for-port"];

fn canonical_header(name: &str) -> String {
    name.replace('_', "-").to_ascii_lowercase()
}

fn header_in(name: &str, names: &[&str]) -> bool {
    let canonical = canonical_header(name);
    names.iter().any(|header| *header == canonical)
}

fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: String) {
    if let Some((_, current)) = headers
        .iter_mut()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
    {
        *current = value;
    } else {
        headers.push((name.to_owned(), value));
    }
}

/// `path.Clean("/" + p)` 的等价实现：消除重复斜杠与 `.`/`..`，避免绕过前缀匹配。
fn clean_path(path: &str) -> String {
    if path.is_empty() {
        return "/".to_owned();
    }
    let mut parts = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(segment),
        }
    }
    format!("/{}", parts.join("/"))
}

fn strip_prefix_path(path: &str, prefix: &str) -> String {
    let cleaned = clean_path(path);
    let trimmed = prefix.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return cleaned;
    }
    let boundary = format!("{trimmed}/");
    if cleaned != trimmed && !cleaned.starts_with(&boundary) {
        return cleaned;
    }
    let mut rest = cleaned.strip_prefix(trimmed).unwrap_or(&cleaned).to_owned();
    if rest.is_empty() {
        rest.push('/');
    }
    if path.ends_with('/') && !rest.ends_with('/') {
        rest.push('/');
    }
    rest
}

fn join_path(base: &str, rest: &str) -> String {
    if base.is_empty() {
        return rest.to_owned();
    }
    if base.ends_with('/') {
        return format!("{base}{}", rest.trim_start_matches('/'));
    }
    format!("{base}{rest}")
}

fn split_upstream(url: &str) -> Result<(String, String, String), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "后端地址需要 http:// 或 https:// 前缀".to_owned())?;
    if !matches!(scheme, "http" | "https") {
        return Err(format!("不支持的后端协议 {scheme:?}"));
    }
    let rest = rest.split('#').next().unwrap_or(rest);
    let without_query = rest.split('?').next().unwrap_or(rest);
    let (authority, base) = match without_query.split_once('/') {
        Some((authority, base)) => (authority, format!("/{base}")),
        None => (without_query, String::new()),
    };
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host)
        .to_owned();
    if authority.is_empty() {
        return Err("后端地址缺少主机".to_owned());
    }
    Ok((scheme.to_owned(), authority, base))
}

fn client_ip(address: &str) -> String {
    if let Ok(socket) = address.parse::<SocketAddr>() {
        return socket.ip().to_string();
    }
    address
        .parse::<IpAddr>()
        .map(|ip| ip.to_string())
        .unwrap_or_default()
}

fn site_cookie_name(site: &Site) -> String {
    format!("gately_site_{}", &sha256_hex(site.key.as_bytes())[..12])
}

fn strip_cookie_names(headers: &mut Vec<(String, String)>, names: &[String]) {
    let mut result = Vec::with_capacity(headers.len());
    let mut kept = Vec::new();
    let mut changed = false;
    for (name, value) in headers.iter() {
        if !name.eq_ignore_ascii_case("Cookie") {
            result.push((name.clone(), value.clone()));
            continue;
        }
        let cookies = value
            .split(';')
            .filter_map(|part| {
                let (cookie, value) = part.trim().split_once('=')?;
                Some((cookie.trim().to_owned(), value.trim().to_owned()))
            })
            .collect::<Vec<_>>();
        let filtered = cookies
            .iter()
            .filter(|(cookie, _)| !names.iter().any(|name| name == cookie))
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

/// `plan_proxy` 的输入；`hop` 为 None 时只剥离访客自带的访问路径头。
pub struct ProxyInput<'a> {
    pub site: &'a Site,
    pub upstream: &'a UpstreamSpec,
    pub location: Option<&'a Location>,
    pub request: &'a Request,
    pub visitor_host: &'a str,
    pub visitor_addr: &'a str,
    pub visitor_port: u16,
    pub https: bool,
    pub hop: Option<(AdminDest, &'a HopContext)>,
}

/// 规划一次发往后端的请求。
pub fn plan_proxy(input: &ProxyInput<'_>) -> Result<ProxyPlan, String> {
    let ProxyInput {
        site,
        upstream,
        location,
        request,
        visitor_host,
        visitor_addr,
        visitor_port,
        https,
        hop,
    } = input;
    let (scheme, authority, base_path) = split_upstream(&upstream.url)?;
    let stripped = location
        .filter(|location| location.strip_prefix)
        .map_or_else(
            || clean_path(&request.path),
            |location| strip_prefix_path(&request.path, &location.prefix),
        );
    let path = join_path(&base_path, &stripped);
    let host = if site.use_target_host || visitor_host.is_empty() {
        authority.clone()
    } else {
        (*visitor_host).to_owned()
    };

    let mut headers = request.headers.clone();
    headers.retain(|(name, _)| {
        !header_in(name, &FORWARDED_HEADERS) && !header_in(name, &CLIENT_PORT_HEADERS)
    });
    headers.retain(|(name, _)| !name.eq_ignore_ascii_case(hops::HEADER));

    if site.forwarded_headers {
        let ip = client_ip(visitor_addr);
        if !ip.is_empty() {
            set_header(&mut headers, "X-Real-Ip", ip.clone());
            set_header(&mut headers, "X-Forwarded-For", ip);
        }
        if !visitor_host.is_empty() {
            set_header(&mut headers, "X-Forwarded-Host", (*visitor_host).to_owned());
        }
        set_header(
            &mut headers,
            "X-Forwarded-Proto",
            if *https { "https" } else { "http" }.to_owned(),
        );
        if *visitor_port > 0 {
            let port = visitor_port.to_string();
            set_header(&mut headers, "X-Forwarded-Port", port.clone());
            set_header(&mut headers, "X-Real-Port", port.clone());
            set_header(&mut headers, "X-Forwarded-For-Port", port);
        }
    }

    let client_ip = client_ip(visitor_addr);
    apply_header_lines(
        &mut headers,
        &site.request_headers,
        site,
        visitor_host,
        &request.path,
        &client_ip,
    );
    if let Some(location) = location {
        apply_header_lines(
            &mut headers,
            &location.request_headers,
            site,
            visitor_host,
            &request.path,
            &client_ip,
        );
    }

    if !site.pass_auth_cookies {
        strip_cookie_names(
            &mut headers,
            &[
                site_cookie_name(site),
                "gately_oauth_nonce".to_owned(),
                "gately_sso".to_owned(),
                "gately_admin".to_owned(),
            ],
        );
    }

    if let Some((dest, context)) = hop {
        mark_admin_hop(&mut headers, *dest, &upstream.url, context);
    }

    Ok(ProxyPlan {
        scheme,
        authority,
        host,
        path,
        query: request.query.clone(),
        headers,
    })
}

#[cfg(test)]
mod tests {
    use super::{plan_proxy, site_cookie_name, ProxyInput};
    use crate::config::{Location, Site};
    use crate::hop::{AdminDest, HopContext};
    use crate::runtime::parse_upstream;
    use gately_module::{hops, Request};

    fn site() -> Site {
        Site {
            key: "sa".into(),
            forwarded_headers: true,
            ..Site::default()
        }
    }

    fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    #[test]
    fn plans_path_query_host_headers_and_hop() {
        let mut config = site();
        config.forwarded_headers = true;
        let upstream = parse_upstream("http://127.0.0.1:8080/app weight=2").unwrap();
        let location = Location {
            prefix: "/api".into(),
            strip_prefix: true,
            ..Location::default()
        };
        let mut request = Request::new("GET", "/api/v1/items/../list/");
        request.query = "a=1;b=2".into();
        request.headers = vec![
            ("Host".into(), "admin.test".into()),
            ("X_Forwarded_For".into(), "198.51.100.1".into()),
            (
                "Cookie".into(),
                format!("{}=s; gately_sso=x; keep=1", site_cookie_name(&config)),
            ),
        ];
        let context = HopContext {
            listener_key: "lk".into(),
            site: "sa".into(),
            peer: "127.0.0.1:41000".into(),
            listen: "127.0.0.1:18080".into(),
            local_port: 18080,
            client: "203.0.113.9:5000".into(),
            client_ap: String::new(),
        };
        let plan = plan_proxy(&ProxyInput {
            site: &config,
            upstream: &upstream,
            location: Some(&location),
            request: &request,
            visitor_host: "admin.test",
            visitor_addr: "203.0.113.9:5000",
            visitor_port: 5000,
            https: true,
            hop: Some((AdminDest::Admin, &context)),
        })
        .unwrap();

        assert_eq!(plan.scheme, "http");
        assert_eq!(plan.authority, "127.0.0.1:8080");
        assert_eq!(plan.url(), "http://127.0.0.1:8080/app/v1/list/");
        assert_eq!(plan.query, "a=1;b=2");
        assert_eq!(plan.host, "admin.test");
        assert_eq!(
            header(&plan.headers, "x-forwarded-for"),
            Some("203.0.113.9")
        );
        assert_eq!(header(&plan.headers, "X-Real-Ip"), Some("203.0.113.9"));
        assert_eq!(header(&plan.headers, "X-Forwarded-Proto"), Some("https"));
        assert_eq!(header(&plan.headers, "X-Real-Port"), Some("5000"));
        assert_eq!(header(&plan.headers, "Cookie"), Some("keep=1"));
        let hop = hops::decode(header(&plan.headers, hops::HEADER).unwrap()).unwrap();
        assert_eq!(hop.rule, "lk");
        assert_eq!(hop.client, "203.0.113.9:5000");
    }

    #[test]
    fn target_host_and_header_stripping() {
        let mut config = site();
        config.use_target_host = true;
        config.forwarded_headers = false;
        let upstream = parse_upstream("https://backend.test:8443").unwrap();
        let mut request = Request::new("GET", "/x");
        request.headers = vec![("X-Forwarded-For".into(), "198.51.100.1".into())];
        let plan = plan_proxy(&ProxyInput {
            site: &config,
            upstream: &upstream,
            location: None,
            request: &request,
            visitor_host: "admin.test",
            visitor_addr: "203.0.113.9:5000",
            visitor_port: 5000,
            https: false,
            hop: None,
        })
        .unwrap();
        assert_eq!(plan.host, "backend.test:8443");
        assert_eq!(plan.path, "/x");
        assert!(header(&plan.headers, "X-Forwarded-For").is_none());
        assert!(header(&plan.headers, hops::HEADER).is_none());
    }

    #[test]
    fn location_prefix_is_not_stripped_when_disabled() {
        let config = site();
        let upstream = parse_upstream("http://127.0.0.1:9000/base").unwrap();
        let location = Location {
            prefix: "/api".into(),
            strip_prefix: false,
            ..Location::default()
        };
        let request = Request::new("GET", "/api/v1");
        let plan = plan_proxy(&ProxyInput {
            site: &config,
            upstream: &upstream,
            location: Some(&location),
            request: &request,
            visitor_host: "admin.test",
            visitor_addr: "203.0.113.9:5000",
            visitor_port: 5000,
            https: false,
            hop: None,
        })
        .unwrap();
        assert_eq!(plan.path, "/base/api/v1");
    }

    #[test]
    fn prefix_match_uses_segment_boundary() {
        let config = site();
        let upstream = parse_upstream("http://127.0.0.1:9000").unwrap();
        let location = Location {
            prefix: "/api".into(),
            strip_prefix: true,
            ..Location::default()
        };
        let request = Request::new("GET", "/administrator");
        let plan = plan_proxy(&ProxyInput {
            site: &config,
            upstream: &upstream,
            location: Some(&location),
            request: &request,
            visitor_host: "admin.test",
            visitor_addr: "203.0.113.9:5000",
            visitor_port: 5000,
            https: false,
            hop: None,
        })
        .unwrap();
        assert_eq!(plan.path, "/administrator");
    }
}
