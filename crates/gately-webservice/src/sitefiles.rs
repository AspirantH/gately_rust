//! 站点自带的 robots.txt 与 favicon.ico 直接响应，对应 Go `internal/modules/webservice/sitefiles.go`。
//!
//! 只响应精确路径 `/robots.txt` 与 `/favicon.ico` 的 GET/HEAD，内容由站点配置编译而成，
//! 不经过后端，适合自身不能修改这两个文件的站点。爬虫与浏览器取这些文件时不会带登录凭据，
//! 因此该响应位于访问控制/WAF 之后、认证之前（Rust 数据面在选中站点后立即拦截）。

use crate::config::Site;
use gately_core::crypto::{base64url_decode, sha256_hex};
use gately_module::Response;

pub const ROBOTS_OFF: &str = "";
pub const ROBOTS_DISALLOW: &str = "disallow";
pub const ROBOTS_CUSTOM: &str = "custom";

#[allow(dead_code)]
const MAX_ROBOTS_TEXT: usize = 16 << 10;
const MAX_FAVICON_BYTES: usize = 64 << 10;
const ROBOTS_DISALLOW_ALL: &str = "User-agent: *\nDisallow: /\n";
const TEXT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";
const SVG_CSP: &str = "sandbox; default-src 'none'; style-src 'unsafe-inline'";

/// 编译好的、固定内容的响应，与 Go `siteFile` 对齐。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteFile {
    pub body: Vec<u8>,
    pub content_type: String,
    pub etag: String,
    /// SVG 直接打开时附加沙箱 CSP，避免执行脚本。
    pub sandbox: bool,
}

/// ETag 取 SHA-256 前 8 字节的 hex 并加双引号，与 Go `hex.EncodeToString(sum[:8])` 一致。
fn etag_for(data: &[u8]) -> String {
    let full = sha256_hex(data);
    format!("\"{}\"", &full[..16])
}

fn new_text_file(text: &str) -> SiteFile {
    let body = text.as_bytes().to_vec();
    SiteFile {
        etag: etag_for(&body),
        body,
        content_type: TEXT_CONTENT_TYPE.to_owned(),
        sandbox: false,
    }
}

/// 编译站点的固定响应；站点没有相应设置时返回 `None`。
///
/// Go 在 siteHandler 构造时调用一次；Rust 数据面按请求从配置快照取站点，故按请求编译，
/// 语义一致且能立即反映配置热更新。保存期已校验 favicon，旧版本写入的无效内容在此忽略。
pub fn compile_site_files(site: &Site) -> (Option<SiteFile>, Option<SiteFile>) {
    let robots = match site.robots.as_str() {
        ROBOTS_DISALLOW => Some(new_text_file(ROBOTS_DISALLOW_ALL)),
        ROBOTS_CUSTOM if !site.robots_text.is_empty() => Some(new_text_file(&site.robots_text)),
        ROBOTS_OFF => None,
        _ => None,
    };
    let favicon = if site.favicon.is_empty() {
        None
    } else {
        parse_favicon(site.favicon.trim()).ok()
    };
    (robots, favicon)
}

/// 把标准 base64 的 data URI 负载转成 base64url 后交给 `base64url_decode`。
/// 标准 base64 的 `+`/`/` 对应 base64url 的 `-`/`_`，末尾 padding 需去掉。
fn decode_base64_payload(payload: &str) -> Option<Vec<u8>> {
    let url_safe = payload
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_owned();
    base64url_decode(&url_safe)
}

/// 把 `data:...;base64,` 地址解码为图标；格式由内容嗅探决定，不信任声明的类型。
pub fn parse_favicon(uri: &str) -> Result<SiteFile, String> {
    let rest = uri
        .strip_prefix("data:")
        .ok_or_else(|| "站点图标需为上传的图片".to_owned())?;
    let (meta, payload) = rest
        .split_once(',')
        .ok_or_else(|| "站点图标格式无效".to_owned())?;
    if !meta.ends_with(";base64") {
        return Err("站点图标格式无效".to_owned());
    }
    // 编码后长度先做粗略检查，避免为超大输入分配解码缓冲。
    if payload.len() > MAX_FAVICON_BYTES * 4 / 3 + 8 {
        return Err("站点图标过大（上限 64 KB）".to_owned());
    }
    let data = decode_base64_payload(payload).ok_or_else(|| "站点图标格式无效".to_owned())?;
    if data.is_empty() {
        return Err("站点图标格式无效".to_owned());
    }
    if data.len() > MAX_FAVICON_BYTES {
        return Err("站点图标过大（上限 64 KB）".to_owned());
    }
    let (content_type, sandbox) = sniff_icon(&data);
    if content_type.is_empty() {
        return Err("站点图标需为 PNG、ICO、JPEG、GIF、WebP 或 SVG 图片".to_owned());
    }
    Ok(SiteFile {
        etag: etag_for(&data),
        body: data,
        content_type: content_type.to_owned(),
        sandbox,
    })
}

/// 按文件头识别图标格式，返回内容类型；未知格式返回空串，SVG 需要沙箱 CSP。
pub fn sniff_icon(data: &[u8]) -> (&'static str, bool) {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return ("image/png", false);
    }
    if data.starts_with(&[0, 0, 1, 0]) && data.len() >= 6 {
        return ("image/x-icon", false);
    }
    if data.starts_with(&[0xff, 0xd8, 0xff]) {
        return ("image/jpeg", false);
    }
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        return ("image/gif", false);
    }
    if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return ("image/webp", false);
    }
    // 常见导出工具会在 <svg 前加 XML 声明、DOCTYPE 或注释；前 1KB 内须出现 <svg。
    let head = &data[..data.len().min(1024)];
    if let Ok(text) = std::str::from_utf8(head) {
        if std::str::from_utf8(data).is_ok() {
            // 与 Go `TrimPrefix(TrimSpace(head), BOM)` 同序：先去空白再去 BOM。
            let trimmed = text.trim();
            let without_bom = trimmed.strip_prefix('\u{feff}').unwrap_or(trimmed);
            let lowered = without_bom.to_ascii_lowercase();
            let is_svg = lowered.starts_with("<svg")
                || ((lowered.starts_with("<?xml")
                    || lowered.starts_with("<!doctype svg")
                    || lowered.starts_with("<!--"))
                    && lowered.contains("<svg"));
            if is_svg {
                return ("image/svg+xml", true);
            }
        }
    }
    ("", false)
}

/// 判断 `If-None-Match` 是否命中 tag（弱比较：忽略 `W/` 前缀，支持 `*` 与逗号列表）。
pub fn etag_matches(header: &str, tag: &str) -> bool {
    if header.is_empty() {
        return false;
    }
    let want = tag.strip_prefix("W/").unwrap_or(tag);
    header.split(',').any(|part| {
        let part = part.trim();
        part == "*" || part.strip_prefix("W/").unwrap_or(part) == want
    })
}

/// 命中站点自带文件时构造响应；路径、方法不匹配或没有对应内容时返回 `None`。
///
/// 响应头与 Go `serveSiteFile` 一致：Content-Type、Content-Length、nosniff、ETag、
/// Cache-Control（robots 一小时，图标一天），SVG 额外带沙箱 CSP。
/// `If-None-Match` 命中返回 304；HEAD 不写正文（Content-Length 仍表示 GET 的长度）。
pub fn site_file_response(
    robots: Option<&SiteFile>,
    favicon: Option<&SiteFile>,
    method: &str,
    path: &str,
    if_none_match: Option<&str>,
) -> Option<Response> {
    let file = match path {
        "/robots.txt" => robots,
        "/favicon.ico" => favicon,
        _ => None,
    }?;
    if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") {
        return None;
    }
    let not_modified = etag_matches(if_none_match.unwrap_or(""), &file.etag);
    let mut response = Response::new(if not_modified { 304 } else { 200 }, Vec::new());
    let cache_control = if file.sandbox || file.content_type != TEXT_CONTENT_TYPE {
        "public, max-age=86400"
    } else {
        "public, max-age=3600"
    };
    response.headers.extend([
        ("content-type".to_owned(), file.content_type.clone()),
        ("content-length".to_owned(), file.body.len().to_string()),
        ("x-content-type-options".to_owned(), "nosniff".to_owned()),
        ("etag".to_owned(), file.etag.clone()),
        ("cache-control".to_owned(), cache_control.to_owned()),
    ]);
    if file.sandbox {
        response
            .headers
            .push(("content-security-policy".to_owned(), SVG_CSP.to_owned()));
    }
    if !not_modified && !method.eq_ignore_ascii_case("HEAD") {
        response.body = file.body.clone();
    }
    Some(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header<'a>(response: &'a Response, name: &str) -> Option<&'a str> {
        response
            .headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn data_uri(payload: &str) -> String {
        format!("data:image/png;base64,{payload}")
    }

    #[test]
    fn robots_off_disallow_and_custom() {
        let mut site = Site::default();
        assert_eq!(compile_site_files(&site).0, None);

        site.robots = ROBOTS_DISALLOW.to_owned();
        site.robots_text = "ignored".to_owned();
        let (robots, _) = compile_site_files(&site);
        let robots = robots.unwrap();
        assert_eq!(robots.body, ROBOTS_DISALLOW_ALL.as_bytes());
        assert_eq!(robots.content_type, TEXT_CONTENT_TYPE);
        assert_eq!(
            robots.etag,
            format!("\"{}\"", &sha256_hex(robots.body.as_slice())[..16])
        );
        assert!(!robots.sandbox);

        site.robots = ROBOTS_CUSTOM.to_owned();
        site.robots_text = String::new();
        assert_eq!(compile_site_files(&site).0, None);
        site.robots_text = "User-agent: bot\nDisallow: /private\n".to_owned();
        let (robots, _) = compile_site_files(&site);
        assert_eq!(robots.unwrap().body, site.robots_text.as_bytes());
    }

    #[test]
    fn sniff_icon_recognizes_all_formats() {
        assert_eq!(sniff_icon(b"\x89PNG\r\n\x1a\nrest"), ("image/png", false));
        assert_eq!(sniff_icon(&[0, 0, 1, 0, 0, 1]), ("image/x-icon", false));
        assert_eq!(sniff_icon(&[0, 0, 1, 0]), ("", false));
        assert_eq!(sniff_icon(b"\xff\xd8\xff\xe0"), ("image/jpeg", false));
        assert_eq!(sniff_icon(b"GIF89a123456"), ("image/gif", false));
        assert_eq!(
            sniff_icon(b"RIFF\x00\x00\x00\x00WEBPVP8 "),
            ("image/webp", false)
        );
        assert_eq!(
            sniff_icon(b"<svg xmlns=\"x\"></svg>"),
            ("image/svg+xml", true)
        );
        assert_eq!(
            sniff_icon(b"<?xml version=\"1.0\"?>\n<svg></svg>"),
            ("image/svg+xml", true)
        );
        assert_eq!(
            sniff_icon(b"<!-- c --><svg></svg>"),
            ("image/svg+xml", true)
        );
        assert_eq!(
            sniff_icon(b"<!DOCTYPE svg><svg></svg>"),
            ("image/svg+xml", true)
        );
        assert_eq!(
            sniff_icon(b"\xef\xbb\xbf<svg></svg>"),
            ("image/svg+xml", true)
        );
        assert_eq!(sniff_icon(b"not an image"), ("", false));
    }

    #[test]
    fn parse_favicon_decodes_standard_base64_and_sniffs() {
        // PNG 文件头 8 字节的标准 base64 编码，含 64 结尾 padding。
        let png = data_uri("iVBORw0KGgo=");
        let file = parse_favicon(&png).unwrap();
        assert_eq!(file.body, b"\x89PNG\r\n\x1a\n");
        assert_eq!(file.content_type, "image/png");
        assert!(!file.sandbox);
        assert_eq!(file.etag, format!("\"{}\"", &sha256_hex(&file.body)[..16]));
    }

    #[test]
    fn parse_favicon_handles_svg_csp_and_invalid_input() {
        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>";
        let encoded = gately_core::crypto::base64url_encode(svg)
            .replace('-', "+")
            .replace('_', "/");
        let file = parse_favicon(&format!("data:image/svg+xml;base64,{encoded}")).unwrap();
        assert_eq!(file.body, svg);
        assert_eq!(file.content_type, "image/svg+xml");
        assert!(file.sandbox);

        assert!(parse_favicon("https://example.com/favicon.ico").is_err());
        assert!(parse_favicon("data:image/png,raw").is_err());
        assert!(parse_favicon(&data_uri("not!base64")).is_err());
        assert!(parse_favicon(&data_uri("")).is_err());
        let huge = "A".repeat(MAX_FAVICON_BYTES * 4 / 3 + 9);
        assert!(parse_favicon(&data_uri(&huge)).is_err());
        let text = gately_core::crypto::base64url_encode(b"plain text");
        assert!(parse_favicon(&data_uri(&text)).is_err());
    }

    #[test]
    fn etag_matches_weak_and_wildcard() {
        assert!(!etag_matches("", "\"abc\""));
        assert!(etag_matches("*", "\"abc\""));
        assert!(etag_matches("\"abc\"", "\"abc\""));
        assert!(etag_matches("W/\"abc\"", "\"abc\""));
        assert!(etag_matches("\"x\", W/\"abc\"", "\"abc\""));
        assert!(!etag_matches("\"def\"", "\"abc\""));
    }

    #[test]
    fn site_file_response_sets_headers_and_handles_304_head() {
        let site = Site {
            robots: ROBOTS_DISALLOW.to_owned(),
            favicon: data_uri("iVBORw0KGgo="),
            ..Site::default()
        };
        let (robots, favicon) = compile_site_files(&site);
        let robots = robots.unwrap();
        let favicon = favicon.unwrap();

        let response =
            site_file_response(Some(&robots), Some(&favicon), "GET", "/robots.txt", None).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, ROBOTS_DISALLOW_ALL.as_bytes());
        assert_eq!(header(&response, "content-type"), Some(TEXT_CONTENT_TYPE));
        assert_eq!(
            header(&response, "content-length"),
            Some(ROBOTS_DISALLOW_ALL.len().to_string().as_str())
        );
        assert_eq!(header(&response, "x-content-type-options"), Some("nosniff"));
        assert_eq!(header(&response, "etag"), Some(robots.etag.as_str()));
        assert_eq!(
            header(&response, "cache-control"),
            Some("public, max-age=3600")
        );
        assert_eq!(header(&response, "content-security-policy"), None);

        let response =
            site_file_response(Some(&robots), Some(&favicon), "GET", "/favicon.ico", None).unwrap();
        assert_eq!(
            header(&response, "cache-control"),
            Some("public, max-age=86400")
        );
        assert_eq!(header(&response, "content-type"), Some("image/png"));

        let not_modified = site_file_response(
            Some(&robots),
            Some(&favicon),
            "GET",
            "/robots.txt",
            Some(&robots.etag),
        )
        .unwrap();
        assert_eq!(not_modified.status, 304);
        assert!(not_modified.body.is_empty());
        assert_eq!(
            header(&not_modified, "content-length"),
            Some(ROBOTS_DISALLOW_ALL.len().to_string().as_str())
        );

        let head =
            site_file_response(Some(&robots), Some(&favicon), "HEAD", "/robots.txt", None).unwrap();
        assert_eq!(head.status, 200);
        assert!(head.body.is_empty());
        assert_eq!(
            header(&head, "content-length"),
            Some(ROBOTS_DISALLOW_ALL.len().to_string().as_str())
        );
    }

    #[test]
    fn site_file_response_rejects_other_paths_methods_and_missing_files() {
        let site = Site {
            robots: ROBOTS_DISALLOW.to_owned(),
            ..Site::default()
        };
        let (robots, _favicon) = compile_site_files(&site);
        let robots = robots.unwrap();
        let robots = Some(&robots);
        assert!(site_file_response(robots, None, "GET", "/robots.txt?", None).is_none());
        assert!(site_file_response(robots, None, "POST", "/robots.txt", None).is_none());
        assert!(site_file_response(robots, None, "GET", "/favicon.ico", None).is_none());
        assert!(site_file_response(robots, None, "GET", "/other", None).is_none());
    }

    #[test]
    fn svg_site_file_adds_sandbox_csp() {
        let svg = b"<svg></svg>";
        let encoded = gately_core::crypto::base64url_encode(svg)
            .replace('-', "+")
            .replace('_', "/");
        let site = Site {
            favicon: format!("data:image/svg+xml;base64,{encoded}"),
            ..Site::default()
        };
        let (_, favicon) = compile_site_files(&site);
        let favicon = favicon.unwrap();
        let response =
            site_file_response(None, Some(&favicon), "GET", "/favicon.ico", None).unwrap();
        assert_eq!(header(&response, "content-security-policy"), Some(SVG_CSP));
        assert_eq!(
            header(&response, "cache-control"),
            Some("public, max-age=86400")
        );
    }
}
