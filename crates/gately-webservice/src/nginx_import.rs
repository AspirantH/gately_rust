use crate::config::{
    Listener, Location, PathRule, Rewrite, Site, TYPE_CLOSE, TYPE_PROXY, TYPE_REDIRECT,
    TYPE_STATIC, TYPE_TEXT,
};
use crate::State;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

const MAX_NGINX_CONFIG: usize = 4 << 20;
const MAX_INCLUDE_DEPTH: usize = 16;
const MAX_DIRECTIVES: usize = 200_000;

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NginxImportReport {
    pub listeners: Vec<NginxListenerPlan>,
    pub warnings: Vec<String>,
    pub sites: usize,
    pub skipped: usize,
    pub applied: bool,
    #[serde(skip)]
    pub plans: Vec<NginxListenerPlan>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NginxListenerPlan {
    pub port: i64,
    pub tls: bool,
    pub listen_ip: String,
    pub http3: bool,
    pub proxy_protocol: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub existing: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub existing_key: String,
    pub sites: Vec<NginxSitePlan>,
    #[serde(skip)]
    pub drafts: Vec<NginxSiteDraft>,
    #[serde(skip)]
    pub listener: Option<Listener>,
    #[serde(skip)]
    pub plain_redirect: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NginxSitePlan {
    pub name: String,
    pub domains: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub type_: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub summary: String,
    pub source: String,
    #[serde(skip_serializing_if = "is_false")]
    pub default: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub skipped: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ignored: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cert_missing: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cert_files: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct NginxSiteDraft {
    pub plan: NginxSitePlan,
    pub site: Site,
}

#[derive(Debug, Clone)]
struct NgDirective {
    name: String,
    args: Vec<String>,
    block: Option<Vec<NgDirective>>,
    file: String,
    line: usize,
}

impl NgDirective {
    fn arg(&self, index: usize) -> &str {
        self.args.get(index).map(String::as_str).unwrap_or("")
    }

    fn is_block(&self) -> bool {
        self.block.is_some()
    }

    fn where_(&self) -> String {
        if self.file.is_empty() {
            format!("第 {} 行", self.line)
        } else {
            format!("{}:{}", self.file, self.line)
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum TokenKind {
    Word,
    LBrace,
    RBrace,
    Semi,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    text: String,
    line: usize,
}

struct Segment {
    file: String,
    start: usize,
    body: String,
}

#[derive(Default)]
struct Upstream {
    servers: Vec<String>,
    policy: String,
}

#[derive(Clone)]
struct Listen {
    ip: String,
    port: i64,
    tls: bool,
    quic: bool,
    default: bool,
    proxy_protocol: bool,
}

impl Listen {
    fn key(&self) -> String {
        format!("{}|{}|{}", self.ip, self.port, self.tls)
    }
}

struct Converter<'a> {
    plan: NginxSitePlan,
    site: Site,
    upstreams: &'a HashMap<String, Upstream>,
    tls: bool,
    ignored: Vec<String>,
    seen_warnings: HashSet<String>,
}

impl<'a> Converter<'a> {
    fn new(upstreams: &'a HashMap<String, Upstream>, tls: bool, source: String) -> Self {
        Self {
            plan: NginxSitePlan {
                source,
                ..NginxSitePlan::default()
            },
            site: Site {
                enable: true,
                access_log: true,
                ..Site::default()
            },
            upstreams,
            tls,
            ignored: Vec::new(),
            seen_warnings: HashSet::new(),
        }
    }

    fn warn(&mut self, message: impl Into<String>) {
        let message = message.into();
        if self.seen_warnings.insert(message.clone()) {
            self.plan.warnings.push(message);
        }
    }

    fn ignore(&mut self, name: &str) {
        if !self.ignored.iter().any(|item| item == name) {
            self.ignored.push(name.to_owned());
        }
    }

    fn collect_common(&mut self, list: &[NgDirective]) {
        let mut allows = Vec::new();
        let mut denies = Vec::new();
        let mut deny_all = false;
        for d in list {
            match d.name.as_str() {
                "add_header" => {
                    if let Some(line) = self.header_line(d, "add_header") {
                        push_unique(&mut self.site.response_headers, line);
                    }
                }
                "proxy_set_header" => {
                    self.proxy_header(d);
                }
                "gzip" => self.site.compress = d.arg(0) == "on",
                "access_log" => {
                    if d.arg(0) == "off" {
                        self.site.access_log = false;
                    }
                }
                "auth_basic" => {
                    if d.arg(0) != "off" {
                        self.site.basic_auth = true;
                        self.site.shared_users = true;
                        self.warn("已开启基本认证并使用共享用户，nginx 的用户文件不会被读取，请在全局设置中添加共享用户或在站点中填写用户");
                    }
                }
                "allow" => {
                    if d.arg(0) != "all" {
                        allows.push(d.arg(0).to_owned());
                    }
                }
                "deny" => {
                    if d.arg(0) == "all" {
                        deny_all = true;
                    } else {
                        denies.push(d.arg(0).to_owned());
                    }
                }
                "proxy_connect_timeout" => {
                    if let Some(value) = nginx_seconds(d.arg(0)) {
                        self.site.timeouts.connect = value.min(60);
                    }
                }
                "proxy_read_timeout" => {
                    if let Some(value) = nginx_seconds(d.arg(0)) {
                        self.site.timeouts.response_header = value.min(300);
                    }
                }
                "client_body_timeout" => {
                    if let Some(value) = nginx_seconds(d.arg(0)) {
                        self.site.client_timeouts.read_idle = value.min(300);
                    }
                }
                "send_timeout" => {
                    if let Some(value) = nginx_seconds(d.arg(0)) {
                        self.site.client_timeouts.write_idle = value.min(300);
                    }
                }
                _ => {
                    if !d.is_block() && !ignored_silently(&d.name) {
                        self.ignore(&d.name);
                    }
                }
            }
        }
        if deny_all && !allows.is_empty() {
            self.site.ip_mode = "whitelist".into();
            self.site.ip_list.extend(allows);
        } else if !denies.is_empty() {
            self.site.ip_mode = "blacklist".into();
            self.site.ip_list.extend(denies);
        } else if deny_all {
            self.warn("deny all 拒绝了全部访问，已改为导入白名单为空的站点，请确认");
            self.site.ip_mode = "whitelist".into();
        }
    }

    fn header_line(&mut self, d: &NgDirective, kind: &str) -> Option<String> {
        let key = d.arg(0);
        let value = d.arg(1);
        if key.is_empty() || has_nginx_var(value) {
            if !value.is_empty() && has_nginx_var(value) {
                self.warn(format!("{kind} {key} 使用了 nginx 变量（{value}），未导入"));
            }
            return None;
        }
        Some(format!("{key}: {value}"))
    }

    fn proxy_header(&mut self, d: &NgDirective) {
        let key = d.arg(0).to_ascii_lowercase();
        let value = d.arg(1);
        if matches!(
            key.as_str(),
            "x-forwarded-for"
                | "x-real-ip"
                | "x-forwarded-proto"
                | "x-forwarded-scheme"
                | "x-forwarded-host"
                | "x-forwarded-port"
                | "forwarded"
        ) {
            self.site.forwarded_headers = true;
            return;
        }
        if matches!(key.as_str(), "upgrade" | "connection") {
            return;
        }
        if key == "host" {
            if value == "$proxy_host" || value == "$upstream_addr" {
                self.site.use_target_host = true;
            }
            return;
        }
        if let Some(line) = self.header_line(d, "proxy_set_header") {
            push_unique(&mut self.site.request_headers, line);
        }
    }

    fn apply_redirect(&mut self, list: &[NgDirective]) -> bool {
        for d in list {
            let (code, raw) = match d.name.as_str() {
                "return" => {
                    let Ok(code) = d.arg(0).parse::<i64>() else {
                        continue;
                    };
                    if !(300..=399).contains(&code) || d.args.len() < 2 {
                        continue;
                    }
                    (code, d.arg(1).to_owned())
                }
                "rewrite" => {
                    let flag = d.arg(2);
                    if !matches!(flag, "permanent" | "redirect") {
                        continue;
                    }
                    let pattern = d.arg(0);
                    let mut to = d.arg(1).to_owned();
                    match pattern {
                        "^" => {}
                        "^(.*)$" | "^(.*)" => to = to.replacen("$1", "$request_uri", 1),
                        "^/(.*)$" | "^/(.*)" => to = to.replacen("/$1", "$request_uri", 1),
                        _ => continue,
                    }
                    (if flag == "permanent" { 301 } else { 302 }, to)
                }
                _ => continue,
            };
            if let Some((to, keep)) = self.redirect_target(&raw) {
                self.site.type_ = TYPE_REDIRECT.into();
                self.site.redirect_to = to;
                self.site.redirect_code = code;
                self.site.keep_path = keep;
                return true;
            }
            return false;
        }
        false
    }

    fn redirect_target(&mut self, raw: &str) -> Option<(String, bool)> {
        let mut to = raw.to_owned();
        let mut keep = false;
        for suffix in ["$request_uri", "$uri$is_args$args", "$uri?$args", "$uri"] {
            if to.ends_with(suffix) {
                to.truncate(to.len() - suffix.len());
                keep = true;
                break;
            }
        }
        let scheme = if self.tls { "https" } else { "http" };
        to = to
            .replace("$scheme", scheme)
            .replace("$http_host", "{host}")
            .replace("${host}", "{host}")
            .replace("$host", "{host}");
        if has_nginx_var(&to) {
            self.warn(format!("跳转目标 {raw} 中的变量无法转换"));
            return None;
        }
        if to.is_empty() {
            self.warn("跳转目标为空");
            return None;
        }
        Some((to, keep))
    }

    fn apply_text(&mut self, list: &[NgDirective]) -> bool {
        let content_type = list
            .iter()
            .find(|d| d.name == "default_type")
            .map(|d| d.arg(0).to_owned())
            .unwrap_or_default();
        for d in list {
            if d.name != "return" {
                continue;
            }
            let Ok(code) = d.arg(0).parse::<i64>() else {
                continue;
            };
            if (300..400).contains(&code) {
                continue;
            }
            if code == 444 {
                self.site.type_ = TYPE_CLOSE.into();
                return true;
            }
            self.site.type_ = TYPE_TEXT.into();
            self.site.status_code = if code == 0 { 200 } else { code };
            self.site.text = d.arg(1).to_owned();
            self.site.content_type = if content_type.is_empty() {
                "text/plain; charset=utf-8".into()
            } else {
                content_type
            };
            return true;
        }
        false
    }

    fn apply_proxy(&mut self, list: &[NgDirective]) -> bool {
        let Some(pass) = list.iter().rev().find(|d| d.name == "proxy_pass") else {
            return false;
        };
        let Some((targets, uri, policy)) = self.proxy_targets(pass.arg(0)) else {
            return false;
        };
        let mut targets = targets;
        if !uri.is_empty() && uri != "/" {
            for target in &mut targets {
                let params = target.find(' ').unwrap_or(target.len());
                let (base, tail) = target.split_at(params);
                *target = format!("{}{}/{}", base, uri.trim_end_matches('/'), tail);
            }
        }
        self.site.type_ = TYPE_PROXY.into();
        self.site.targets = targets;
        self.site.lb_policy = policy;
        let verify = list
            .iter()
            .any(|d| d.name == "proxy_ssl_verify" && d.arg(0) == "on");
        let sni = list
            .iter()
            .any(|d| d.name == "proxy_ssl_name" && matches!(d.arg(0), "$host" | "$http_host"));
        if self.site.targets.iter().any(|t| t.starts_with("https://")) {
            self.site.insecure_skip_verify = !verify;
            self.site.upstream_sni_from_host = sni;
        }
        for d in list {
            if d.name == "proxy_set_header" {
                self.proxy_header(d);
            }
        }
        true
    }

    fn proxy_targets(&mut self, pass: &str) -> Option<(Vec<String>, String, String)> {
        let pass = pass.strip_suffix("$request_uri").unwrap_or(pass);
        if has_nginx_var(pass) {
            self.warn(format!("proxy_pass {pass} 使用了变量，无法转换"));
            return None;
        }
        let (scheme, rest) = pass.split_once("://").unwrap_or(("", ""));
        if !matches!(scheme, "http" | "https") || rest.is_empty() {
            self.warn(format!("无法识别的 proxy_pass {pass}"));
            return None;
        }
        let (host, uri) = match rest.split_once('/') {
            Some((host, path)) => (host, format!("/{path}")),
            None => (rest, String::new()),
        };
        if let Some(upstream) = self.upstreams.get(host) {
            if upstream.servers.is_empty() {
                self.warn(format!("upstream {host} 没有可用的后端"));
                return None;
            }
            let targets = upstream
                .servers
                .iter()
                .map(|server| format!("{scheme}://{server}"))
                .collect();
            return Some((targets, uri, upstream.policy.clone()));
        }
        Some((vec![format!("{scheme}://{host}")], uri, String::new()))
    }

    fn apply_static(&mut self, list: &[NgDirective], server: &[NgDirective]) -> bool {
        let root = server
            .iter()
            .chain(list.iter())
            .find(|d| matches!(d.name.as_str(), "root" | "alias"))
            .map(|d| d.arg(0).to_owned())
            .unwrap_or_default();
        if root.is_empty() {
            return false;
        }
        if has_nginx_var(&root) {
            self.warn(format!("静态目录 {root} 使用了变量，无法转换"));
            return false;
        }
        self.site.type_ = TYPE_STATIC.into();
        self.site.root = root.trim_end_matches('/').to_owned();
        if self.site.root.is_empty() {
            self.site.root = "/".into();
        }
        for d in server.iter().chain(list.iter()) {
            match d.name.as_str() {
                "autoindex" => self.site.list_dir = d.arg(0) == "on",
                "try_files" => {
                    let args = d.args.join(" ");
                    if args.contains("$uri.html") {
                        self.site.clean_urls = true;
                    } else if d.args.last().map(String::as_str) == Some("/index.html") {
                        self.site.spa_fallback = true;
                    }
                }
                "error_page" if d.arg(0) == "404" => {
                    self.site.not_found_page = d.arg(1).trim_start_matches('/').to_owned();
                }
                _ => {}
            }
        }
        true
    }

    fn convert_location(&mut self, d: &NgDirective) {
        let (modifier, prefix) = location_match(d);
        if modifier.starts_with('~') {
            self.warn(format!("正则 location {prefix} 不受支持，未导入"));
            return;
        }
        let block = d.block.as_deref().unwrap_or(&[]);
        if let Some((code, raw)) = redirect_directive(block) {
            if let Some((to, _)) = self.redirect_target(&raw) {
                self.site.rewrites.push(Rewrite {
                    pattern: prefix.clone(),
                    to,
                    code,
                    redirect: true,
                });
            }
            return;
        }
        if block
            .iter()
            .any(|x| x.name == "return" && x.arg(0) == "444")
        {
            self.warn(format!("location {prefix} 的 return 444 未导入"));
            return;
        }
        let mut loc_targets = Vec::new();
        if let Some(pass) = block.iter().rev().find(|x| x.name == "proxy_pass") {
            if let Some((targets, uri, _)) = self.proxy_targets(pass.arg(0)) {
                loc_targets = targets;
                if !uri.is_empty() && uri != "/" {
                    for target in &mut loc_targets {
                        let params = target.find(' ').unwrap_or(target.len());
                        let (base, tail) = target.split_at(params);
                        *target = format!("{}{}/{}", base, uri.trim_end_matches('/'), tail);
                    }
                }
            }
        }
        if !loc_targets.is_empty() {
            let mut headers = Vec::new();
            for x in block {
                if x.name == "proxy_set_header" {
                    if let Some(line) = self.header_line(x, "proxy_set_header") {
                        push_unique(&mut headers, line);
                    }
                }
            }
            self.site.locations.push(Location {
                prefix,
                targets: loc_targets,
                strip_prefix: false,
                upstream_h2c: false,
                request_headers: headers,
            });
            return;
        }
        let mut allows = Vec::new();
        let mut denies = Vec::new();
        let mut deny_all = false;
        for x in block {
            match x.name.as_str() {
                "allow" if x.arg(0) != "all" => allows.push(x.arg(0).to_owned()),
                "deny" if x.arg(0) == "all" => deny_all = true,
                "deny" => denies.push(x.arg(0).to_owned()),
                _ => {}
            }
        }
        if !allows.is_empty() || !denies.is_empty() || deny_all {
            if deny_all {
                self.site.rules.push(PathRule {
                    prefix,
                    ip_mode: "whitelist".into(),
                    ip_list: allows,
                    ..PathRule::default()
                });
            } else {
                self.site.rules.push(PathRule {
                    prefix,
                    ip_mode: "blacklist".into(),
                    ip_list: denies,
                    ..PathRule::default()
                });
            }
            return;
        }
        if block
            .iter()
            .any(|x| matches!(x.name.as_str(), "root" | "alias"))
        {
            self.warn(format!(
                "location {prefix} 的静态目录未导入，Gately 的站点只能有一种类型"
            ));
            return;
        }
        self.warn(format!("location {prefix} 没有可转换的内容，未导入"));
    }
}

fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.iter().any(|item| item == &value) {
        list.push(value);
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn has_nginx_var(value: &str) -> bool {
    let bytes = value.as_bytes();
    for index in 0..bytes.len() {
        if bytes[index] != b'$' {
            continue;
        }
        let next = bytes.get(index + 1).copied().unwrap_or_default();
        if next.is_ascii_alphanumeric() || next == b'_' || next == b'{' {
            return true;
        }
    }
    false
}

fn ignored_silently(name: &str) -> bool {
    const NAMES: &[&str] = &[
        "listen",
        "server_name",
        "location",
        "ssl_certificate",
        "ssl_certificate_key",
        "ssl_protocols",
        "ssl_ciphers",
        "ssl",
        "http2",
        "http3",
        "include",
        "error_log",
        "log_not_found",
        "server_tokens",
        "charset",
        "index",
        "client_max_body_size",
        "keepalive_timeout",
        "sendfile",
        "tcp_nopush",
        "tcp_nodelay",
        "proxy_http_version",
        "proxy_buffering",
        "proxy_read_timeout",
        "proxy_send_timeout",
        "proxy_connect_timeout",
        "proxy_redirect",
        "proxy_set_header",
        "proxy_pass",
        "proxy_hide_header",
        "proxy_ignore_headers",
        "proxy_next_upstream",
        "add_header",
        "gzip",
        "gzip_types",
        "root",
        "alias",
        "autoindex",
        "try_files",
        "error_page",
        "return",
        "rewrite",
        "default_type",
        "allow",
        "deny",
        "auth_basic",
        "auth_basic_user_file",
        "resolver",
        "expires",
        "types",
        "limit_req",
        "limit_conn",
        "set",
        "if",
        "map",
        "satisfy",
        "proxy_ssl_verify",
        "proxy_ssl_name",
        "proxy_ssl_server_name",
        "proxy_ssl_protocols",
    ];
    const PREFIXES: &[&str] = &[
        "fastcgi_",
        "uwsgi_",
        "scgi_",
        "client_",
        "proxy_cache",
        "proxy_temp",
        "ssl_",
        "open_file_cache",
        "http2_",
        "quic_",
        "gzip_",
        "brotli",
        "output_buffers",
    ];
    NAMES.contains(&name) || PREFIXES.iter().any(|prefix| name.starts_with(prefix))
}

fn location_match(d: &NgDirective) -> (String, String) {
    if d.args.len() >= 2 {
        return (d.args[0].clone(), d.args[1].clone());
    }
    let arg = d.arg(0);
    for prefix in ["^~", "~*", "~", "="] {
        if let Some(rest) = arg.strip_prefix(prefix) {
            return (prefix.to_owned(), rest.to_owned());
        }
    }
    (String::new(), arg.to_owned())
}

fn redirect_directive(list: &[NgDirective]) -> Option<(i64, String)> {
    for d in list {
        match d.name.as_str() {
            "return" => {
                let Ok(code) = d.arg(0).parse::<i64>() else {
                    continue;
                };
                if (300..=399).contains(&code) && d.args.len() >= 2 {
                    return Some((code, d.arg(1).to_owned()));
                }
            }
            "rewrite" if matches!(d.arg(2), "permanent" | "redirect") => {
                let pattern = d.arg(0);
                let mut to = d.arg(1).to_owned();
                match pattern {
                    "^" => {}
                    "^(.*)$" | "^(.*)" => to = to.replacen("$1", "$request_uri", 1),
                    "^/(.*)$" | "^/(.*)" => to = to.replacen("/$1", "$request_uri", 1),
                    _ => continue,
                }
                return Some((if d.arg(2) == "permanent" { 301 } else { 302 }, to));
            }
            _ => {}
        }
    }
    None
}

fn nginx_seconds(value: &str) -> Option<i64> {
    let multipliers: [(&str, i64); 8] = [
        ("ms", 1),
        ("s", 1000),
        ("m", 60_000),
        ("h", 3_600_000),
        ("d", 86_400_000),
        ("w", 604_800_000),
        ("M", 2_592_000_000),
        ("y", 31_536_000_000),
    ];
    let mut total = 0i64;
    let mut rest = value.trim();
    while !rest.is_empty() {
        let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 || digits > 12 {
            return None;
        }
        let number = rest[..digits].parse::<i64>().ok()?;
        rest = &rest[digits..];
        let unit_len = rest.bytes().take_while(|b| !b.is_ascii_digit()).count();
        let (unit, tail) = if unit_len == 0 {
            ("s", rest)
        } else {
            (&rest[..unit_len], &rest[unit_len..])
        };
        let multiplier = multipliers
            .iter()
            .find(|(name, _)| *name == unit)
            .map(|(_, value)| *value)?;
        total = total.checked_add(number.checked_mul(multiplier)?)?;
        rest = tail;
    }
    if total == 0 {
        None
    } else {
        Some((total + 999) / 1000)
    }
}

fn tokenize(body: &str, start_line: usize) -> Result<Vec<Token>, String> {
    let bytes = body.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0usize;
    let mut line = start_line;
    while index < bytes.len() {
        let byte = bytes[index];
        match byte {
            b'\n' => {
                line += 1;
                index += 1;
            }
            b'#' => {
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
            }
            b if b.is_ascii_whitespace() => index += 1,
            b'{' | b'}' | b';' => {
                let kind = match byte {
                    b'{' => TokenKind::LBrace,
                    b'}' => TokenKind::RBrace,
                    _ => TokenKind::Semi,
                };
                tokens.push(Token {
                    kind,
                    text: String::new(),
                    line,
                });
                index += 1;
            }
            b'"' | b'\'' => {
                let quote = byte;
                let token_line = line;
                index += 1;
                let mut text = String::new();
                let mut closed = false;
                while index < bytes.len() {
                    let current = bytes[index];
                    if current == b'\\' && index + 1 < bytes.len() {
                        let escaped = bytes[index + 1];
                        if escaped == b'n' {
                            text.push('\n');
                        } else if escaped == b'r' {
                            text.push('\r');
                        } else if escaped == b't' {
                            text.push('\t');
                        } else {
                            text.push(escaped as char);
                        }
                        index += 2;
                        continue;
                    }
                    if current == quote {
                        closed = true;
                        index += 1;
                        break;
                    }
                    if current == b'\n' {
                        line += 1;
                    }
                    text.push(current as char);
                    index += 1;
                }
                if !closed {
                    return Err(format!("第 {token_line} 行引号未闭合"));
                }
                tokens.push(Token {
                    kind: TokenKind::Word,
                    text,
                    line: token_line,
                });
            }
            _ => {
                let token_line = line;
                let start = index;
                while index < bytes.len() {
                    let current = bytes[index];
                    if current.is_ascii_whitespace()
                        || matches!(current, b'{' | b'}' | b';' | b'#' | b'"' | b'\'')
                    {
                        break;
                    }
                    index += 1;
                }
                tokens.push(Token {
                    kind: TokenKind::Word,
                    text: body[start..index].to_owned(),
                    line: token_line,
                });
            }
        }
    }
    Ok(tokens)
}

fn parse_block(
    tokens: &[Token],
    position: &mut usize,
    file: &str,
    top: bool,
) -> Result<Vec<NgDirective>, String> {
    let mut out = Vec::new();
    let mut args: Vec<Token> = Vec::new();
    while *position < tokens.len() {
        let token = tokens[*position].clone();
        *position += 1;
        match token.kind {
            TokenKind::Word => args.push(token),
            TokenKind::Semi => {
                if !args.is_empty() {
                    let first = args.remove(0);
                    out.push(NgDirective {
                        name: first.text,
                        args: args.drain(..).map(|item| item.text).collect(),
                        block: None,
                        file: file.to_owned(),
                        line: first.line,
                    });
                }
            }
            TokenKind::LBrace => {
                if args.is_empty() {
                    return Err(format!("第 {} 行缺少指令名", token.line));
                }
                let first = args.remove(0);
                let block = parse_block(tokens, position, file, false)?;
                out.push(NgDirective {
                    name: first.text,
                    args: args.drain(..).map(|item| item.text).collect(),
                    block: Some(block),
                    file: file.to_owned(),
                    line: first.line,
                });
            }
            TokenKind::RBrace => {
                if top {
                    return Err(format!("第 {} 行多余的 }}", token.line));
                }
                if !args.is_empty() {
                    return Err(format!("第 {} 行块开始前缺少分号", token.line));
                }
                return Ok(out);
            }
        }
    }
    if !top {
        return Err("配置块未闭合".into());
    }
    if !args.is_empty() {
        return Err("配置结尾缺少分号".into());
    }
    Ok(out)
}

fn parse_nginx(text: &str) -> Result<(Vec<NgDirective>, Vec<String>), String> {
    if text.len() > MAX_NGINX_CONFIG {
        return Err("nginx 配置过大".into());
    }
    let mut segments = Vec::new();
    let mut current = Segment {
        file: String::new(),
        start: 1,
        body: String::new(),
    };
    for (index, raw) in text.replace("\r\n", "\n").split('\n').enumerate() {
        let trimmed = raw.trim_start();
        if let Some(rest) = trimmed.strip_prefix("# configuration file ") {
            if let Some(name) = rest.strip_suffix(':') {
                if !current.body.trim().is_empty() {
                    segments.push(std::mem::replace(
                        &mut current,
                        Segment {
                            file: name.to_owned(),
                            start: index + 2,
                            body: String::new(),
                        },
                    ));
                } else {
                    current.file = name.to_owned();
                    current.start = index + 2;
                }
                continue;
            }
        }
        let line = if raw.starts_with("nginx: ") { "" } else { raw };
        current.body.push_str(line);
        current.body.push('\n');
    }
    segments.push(current);

    let mut parsed: HashMap<String, Vec<NgDirective>> = HashMap::new();
    let mut files = Vec::new();
    let mut warnings = Vec::new();
    for segment in &segments {
        let tokens = tokenize(&segment.body, segment.start)?;
        let mut position = 0usize;
        match parse_block(&tokens, &mut position, &segment.file, true) {
            Ok(block) => {
                if !files.contains(&segment.file) {
                    files.push(segment.file.clone());
                }
                parsed.insert(segment.file.clone(), block);
            }
            Err(error) if segments.len() == 1 => return Err(error),
            Err(error) => {
                let name = if segment.file.is_empty() {
                    "开头部分"
                } else {
                    &segment.file
                };
                warnings.push(format!("{name} 解析失败，已跳过：{error}"));
            }
        }
    }
    let prefix = files
        .first()
        .map(|file| file.rsplit_once('/').map(|(dir, _)| dir).unwrap_or(""))
        .unwrap_or("")
        .to_owned();
    let mut active = HashSet::new();
    let mut cycles = HashSet::new();
    let mut included = HashSet::new();
    let mut total = 0usize;
    let mut roots = Vec::new();
    for file in &files {
        if included.contains(file) {
            continue;
        }
        if let Some(block) = parsed.get(file) {
            roots.extend(expand_includes(
                block,
                0,
                &files,
                &parsed,
                &prefix,
                &mut active,
                &mut cycles,
                &mut included,
                &mut total,
                &mut warnings,
            ));
        }
    }
    Ok((roots, warnings))
}

#[allow(clippy::too_many_arguments)]
fn expand_includes(
    list: &[NgDirective],
    depth: usize,
    files: &[String],
    parsed: &HashMap<String, Vec<NgDirective>>,
    prefix: &str,
    active: &mut HashSet<String>,
    cycles: &mut HashSet<String>,
    included: &mut HashSet<String>,
    total: &mut usize,
    warnings: &mut Vec<String>,
) -> Vec<NgDirective> {
    let mut result = Vec::new();
    for d in list {
        if *total > MAX_DIRECTIVES {
            break;
        }
        *total += 1;
        if d.name == "include" && !d.is_block() && depth < MAX_INCLUDE_DEPTH {
            let mut pattern = d.arg(0).to_owned();
            if !pattern.starts_with('/') && !prefix.is_empty() {
                pattern = format!("{prefix}/{pattern}");
            }
            let mut matched: Vec<String> = files
                .iter()
                .filter(|file| !file.is_empty() && glob_match(&pattern, file))
                .cloned()
                .collect();
            if matched.is_empty() && !d.arg(0).starts_with('/') {
                matched = files
                    .iter()
                    .filter(|file| suffix_match(d.arg(0), file))
                    .cloned()
                    .collect();
            }
            matched.sort();
            for name in matched {
                if active.contains(&name) {
                    if cycles.insert(name.clone()) {
                        warnings.push(format!(
                            "{} 的 include 形成循环（{} 包含了自己），已忽略",
                            d.where_(),
                            name
                        ));
                    }
                    continue;
                }
                if let Some(body) = parsed.get(&name) {
                    included.insert(name.clone());
                    active.insert(name.clone());
                    result.extend(expand_includes(
                        body,
                        depth + 1,
                        files,
                        parsed,
                        prefix,
                        active,
                        cycles,
                        included,
                        total,
                        warnings,
                    ));
                    active.remove(&name);
                }
            }
            continue;
        }
        let mut clone = d.clone();
        if let Some(block) = &d.block {
            clone.block = Some(expand_includes(
                block,
                depth + 1,
                files,
                parsed,
                prefix,
                active,
                cycles,
                included,
                total,
                warnings,
            ));
        }
        result.push(clone);
    }
    result
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    fn go(pattern: &[char], text: &[char]) -> bool {
        if pattern.is_empty() {
            return text.is_empty();
        }
        if pattern[0] == '*' {
            return (0..=text.len()).any(|skip| go(&pattern[1..], &text[skip..]));
        }
        !text.is_empty() && pattern[0] == text[0] && go(&pattern[1..], &text[1..])
    }
    go(&pattern, &text)
}

fn suffix_match(pattern: &str, file: &str) -> bool {
    let parts: Vec<&str> = pattern.split('/').filter(|part| !part.is_empty()).collect();
    if parts.is_empty() {
        return false;
    }
    let file_parts: Vec<&str> = file.split('/').filter(|part| !part.is_empty()).collect();
    if file_parts.len() < parts.len() {
        return false;
    }
    let start = file_parts.len() - parts.len();
    parts
        .iter()
        .zip(&file_parts[start..])
        .all(|(pattern, value)| glob_match(pattern, value))
}

fn parse_upstream(d: &NgDirective) -> Upstream {
    let mut upstream = Upstream {
        policy: if d.args.first().map(String::as_str) == Some("ip_hash") {
            "ip_hash".into()
        } else {
            String::new()
        },
        ..Upstream::default()
    };
    for child in d.block.as_deref().unwrap_or(&[]) {
        if child.name == "server" {
            let args: Vec<&str> = child.args.iter().map(String::as_str).collect();
            if !args.is_empty() && !args.contains(&"down") {
                upstream.servers.push(args.join(" "));
            }
        } else if matches!(child.name.as_str(), "least_conn" | "ip_hash" | "random") {
            upstream.policy = child.name.clone();
        }
    }
    upstream
}

fn parse_listens(srv: &NgDirective, warnings: &mut Vec<String>) -> Vec<Listen> {
    let mut listens = Vec::new();
    for d in srv.block.as_deref().unwrap_or(&[]) {
        if d.name != "listen" {
            continue;
        }
        let Some(first) = d.args.first() else {
            continue;
        };
        let (ip, port_text) = if let Some(rest) = first.strip_prefix('[') {
            let end = rest.find(']').unwrap_or(rest.len());
            let addr = &rest[..end];
            let port = rest[end + 1..].strip_prefix(':').unwrap_or("80");
            (
                if addr.is_empty() || addr == "::" {
                    ""
                } else {
                    addr
                },
                port,
            )
        } else if let Some((addr, port)) = first.rsplit_once(':') {
            (
                if addr.is_empty() || addr == "0.0.0.0" {
                    ""
                } else {
                    addr
                },
                port,
            )
        } else {
            ("", first.as_str())
        };
        let Ok(port) = port_text.parse::<i64>() else {
            warnings.push(format!("{} 的 listen {} 无法识别", srv.where_(), first));
            continue;
        };
        let flags = &d.args[1..];
        listens.push(Listen {
            ip: ip.to_owned(),
            port,
            tls: flags.iter().any(|flag| flag == "ssl"),
            quic: flags.iter().any(|flag| flag == "quic"),
            default: flags.iter().any(|flag| flag == "default_server"),
            proxy_protocol: flags.iter().any(|flag| flag == "proxy_protocol"),
        });
    }
    if listens.is_empty() {
        listens.push(Listen {
            ip: String::new(),
            port: 80,
            tls: false,
            quic: false,
            default: false,
            proxy_protocol: false,
        });
    }
    listens
}

fn is_npm_config(text: &str) -> bool {
    text.contains("$forward_scheme") || text.contains("/data/nginx/")
}

fn is_npm_builtin(srv: &NgDirective) -> bool {
    if matches!(
        srv.file.as_str(),
        "/etc/nginx/conf.d/default.conf" | "/etc/nginx/conf.d/production.conf"
    ) {
        return true;
    }
    srv.block.as_deref().unwrap_or(&[]).iter().any(|d| {
        d.name == "server_name"
            && d.args.iter().any(|name| {
                matches!(
                    name.as_str(),
                    "localhost-nginx-proxy-manager" | "nginxproxymanager"
                )
            })
    })
}

fn has_plain_redirect(srv: &NgDirective) -> bool {
    srv.block.as_deref().unwrap_or(&[]).iter().any(|d| {
        d.name == "error_page"
            && d.args
                .iter()
                .any(|arg| arg == "497" || arg.starts_with("=497"))
    })
}

fn convert_server(
    srv: &NgDirective,
    listen: &Listen,
    upstreams: &HashMap<String, Upstream>,
    http_gzip: bool,
    npm: bool,
) -> (NginxSiteDraft, bool) {
    let mut conv = Converter::new(upstreams, listen.tls, srv.where_());
    let mut names = Vec::new();
    for d in srv.block.as_deref().unwrap_or(&[]) {
        if d.name == "server_name" {
            names.extend(d.args.iter().map(|name| name.to_ascii_lowercase()));
        }
    }
    for name in &names {
        match name.as_str() {
            "_" | "" | "localhost" => {}
            regex if regex.starts_with('~') => {
                conv.warn(format!("正则域名 {regex} 不受支持"));
            }
            dot if dot.starts_with('.') => {
                conv.site.domains.push(dot[1..].to_owned());
                conv.site.domains.push(format!("*{dot}"));
            }
            suffix if suffix.ends_with(".*") => {
                conv.warn(format!("后缀通配域名 {suffix} 不受支持"));
            }
            domain => conv.site.domains.push(domain.to_owned()),
        }
    }
    let default = listen.default || conv.site.domains.is_empty();
    if let Some(name) = conv.site.domains.first().cloned() {
        conv.plan.name = name;
    }
    if default {
        if conv.plan.name.is_empty() {
            conv.plan.name = "默认站点".into();
        }
        conv.plan.default = true;
    }
    if npm {
        conv.site.cache.enable = true;
    }
    conv.site.compress = http_gzip;

    let mut root_location = None;
    let mut locations = Vec::new();
    for d in srv.block.as_deref().unwrap_or(&[]) {
        if d.name != "location" || !d.is_block() {
            continue;
        }
        let (modifier, prefix) = location_match(d);
        if prefix == "/" && matches!(modifier.as_str(), "" | "^~") {
            root_location = Some(d);
        } else {
            locations.push(d);
        }
    }

    conv.collect_common(srv.block.as_deref().unwrap_or(&[]));
    if conv.apply_redirect(srv.block.as_deref().unwrap_or(&[])) {
        for location in &locations {
            let (_, prefix) = location_match(location);
            conv.warn(format!("站点整体跳转，location {prefix} 未导入"));
        }
    } else if conv.apply_text(srv.block.as_deref().unwrap_or(&[])) {
        for location in &locations {
            let (_, prefix) = location_match(location);
            conv.warn(format!("站点直接返回内容，location {prefix} 未导入"));
        }
    } else {
        let main = root_location
            .map(|d| d.block.as_deref().unwrap_or(&[]))
            .unwrap_or_else(|| srv.block.as_deref().unwrap_or(&[]));
        if let Some(root) = root_location {
            conv.collect_common(root.block.as_deref().unwrap_or(&[]));
        }
        if !conv.apply_redirect(main)
            && !conv.apply_text(main)
            && !conv.apply_proxy(main)
            && !conv.apply_static(main, srv.block.as_deref().unwrap_or(&[]))
        {
            for location in &locations {
                let (modifier, prefix) = location_match(location);
                if matches!(modifier.as_str(), "" | "^~")
                    && conv.apply_proxy(location.block.as_deref().unwrap_or(&[]))
                {
                    conv.warn(format!(
                        "没有 location /，以 location {prefix} 的后端作为站点后端，其他路径也会转发到这里"
                    ));
                    break;
                }
            }
        }
        for location in &locations {
            conv.convert_location(location);
        }
    }

    if conv.plan.skipped.is_empty() && conv.site.type_.is_empty() {
        conv.plan.skipped = "没有可转换的反向代理、静态目录、跳转或固定内容".into();
    }
    conv.plan.domains = conv.site.domains.clone();
    conv.plan.type_ = conv.site.type_.clone();
    conv.plan.summary = summary(&conv.site);
    for d in srv.block.as_deref().unwrap_or(&[]) {
        if d.name == "ssl_certificate" {
            conv.plan.cert_files.push(d.arg(0).to_owned());
        }
    }
    conv.ignored.sort();
    conv.plan.ignored = conv.ignored;
    (
        NginxSiteDraft {
            plan: conv.plan,
            site: conv.site,
        },
        has_plain_redirect(srv),
    )
}

fn summary(site: &Site) -> String {
    match site.type_.as_str() {
        TYPE_PROXY => site.targets.join(", "),
        TYPE_STATIC => site.root.clone(),
        TYPE_REDIRECT => {
            if site.keep_path {
                format!("{} → {}（保留路径）", site.redirect_code, site.redirect_to)
            } else {
                format!("{} → {}", site.redirect_code, site.redirect_to)
            }
        }
        TYPE_TEXT => {
            let text: String = site.text.chars().take(40).collect();
            format!("{} {}", site.status_code, text)
        }
        TYPE_CLOSE => "444 断开连接".into(),
        _ => String::new(),
    }
}

fn collect_nginx<'a>(
    list: &'a [NgDirective],
    ctx: &str,
    npm: bool,
    upstreams: &mut HashMap<String, Upstream>,
    servers: &mut Vec<&'a NgDirective>,
    http_gzip: &mut bool,
    warnings: &mut Vec<String>,
) {
    for d in list {
        match d.name.as_str() {
            "stream" if d.is_block() => {
                warnings.push(format!(
                    "{}：stream 块是 TCP/UDP 转发，请在端口转发中配置（SNI 分流对应 ssl_preread）",
                    d.where_()
                ));
            }
            "upstream" if d.is_block() => {
                upstreams.insert(d.arg(0).to_owned(), parse_upstream(d));
            }
            "server" if d.is_block() => {
                if ctx == "stream" || is_stream_server(d) {
                    warnings.push(format!(
                        "{}：TCP/UDP 转发的 server 块请在端口转发中配置",
                        d.where_()
                    ));
                    continue;
                }
                if npm && is_npm_builtin(d) {
                    continue;
                }
                servers.push(d);
            }
            "gzip" if d.arg(0) == "on" && ctx == "http" => *http_gzip = true,
            "http" | "events" if d.is_block() => collect_nginx(
                d.block.as_deref().unwrap_or(&[]),
                &d.name,
                npm,
                upstreams,
                servers,
                http_gzip,
                warnings,
            ),
            _ => {}
        }
    }
}

pub(crate) fn import_nginx(text: &str, existing: &[Listener]) -> Result<NginxImportReport, String> {
    let npm = is_npm_config(text);
    let (root, mut warnings) = parse_nginx(text)?;
    let mut upstreams = HashMap::new();
    let mut servers = Vec::new();
    let mut http_gzip = false;
    collect_nginx(
        &root,
        "",
        npm,
        &mut upstreams,
        &mut servers,
        &mut http_gzip,
        &mut warnings,
    );
    if servers.is_empty() {
        return Err(if npm {
            "没有找到 Nginx Proxy Manager 的站点。请在 NPM 容器中执行 nginx -T 后粘贴完整输出"
                .into()
        } else {
            "没有找到 server 块。请粘贴站点配置，或在 nginx 所在主机执行 nginx -T 后粘贴完整输出"
                .into()
        });
    }

    let mut groups: Vec<(String, NginxListenerPlan)> = Vec::new();
    for srv in servers {
        let mut listen_warnings = Vec::new();
        for listen in parse_listens(srv, &mut listen_warnings) {
            let key = listen.key();
            let group =
                if let Some(index) = groups.iter().position(|(candidate, _)| *candidate == key) {
                    &mut groups[index].1
                } else {
                    groups.push((
                        key.clone(),
                        NginxListenerPlan {
                            port: listen.port,
                            tls: listen.tls,
                            listen_ip: listen.ip.clone(),
                            ..NginxListenerPlan::default()
                        },
                    ));
                    &mut groups.last_mut().unwrap().1
                };
            group.http3 |= listen.quic;
            group.proxy_protocol |= listen.proxy_protocol;
            let (mut draft, plain_redirect) =
                convert_server(srv, &listen, &upstreams, http_gzip, npm);
            draft.plan.warnings = listen_warnings
                .iter()
                .cloned()
                .chain(draft.plan.warnings)
                .collect();
            if listen.tls && plain_redirect {
                group.plain_redirect = true;
            }
            group.drafts.push(draft);
        }
    }

    let mut report = NginxImportReport {
        warnings,
        ..NginxImportReport::default()
    };
    let mut used_domains = HashSet::new();
    for (_, mut group) in groups {
        let target = existing.iter().find(|listener| {
            listener.port == group.port
                && listener.tls == group.tls
                && (listener.listen_ip == group.listen_ip
                    || listener.listen_ip.is_empty()
                    || group.listen_ip.is_empty())
        });
        let mut taken = HashSet::new();
        let mut has_default = false;
        if let Some(listener) = target {
            group.existing = if listener.name.is_empty() {
                format!(":{}", listener.port)
            } else {
                listener.name.clone()
            };
            group.existing_key = listener.key.clone();
            for site in &listener.sites {
                for domain in &site.domains {
                    taken.insert(domain.to_ascii_lowercase());
                }
            }
            has_default = listener.default.enable || configured(&listener.default);
        } else {
            let mut listener = Listener {
                name: format!("nginx :{}", group.port),
                port: group.port,
                tls: group.tls,
                listen_ip: group.listen_ip.clone(),
                http3: group.http3 && group.tls,
                accept_proxy_protocol: group.proxy_protocol,
                plain_http: if group.plain_redirect {
                    "redirect".into()
                } else {
                    String::new()
                },
                remark: "从 nginx 配置导入".into(),
                default: Site {
                    type_: TYPE_PROXY.into(),
                    forwarded_headers: true,
                    ..Site::default()
                },
                ..Listener::default()
            };
            if group.tls {
                listener.min_tls = "1.2".into();
            }
            group.listener = Some(listener);
        }
        for draft in &mut group.drafts {
            let plan = &mut draft.plan;
            if !plan.skipped.is_empty() {
                report.skipped += 1;
                group.sites.push(plan.clone());
                continue;
            }
            if plan.default && has_default {
                plan.skipped = "该监听已有默认站点".into();
            } else if !plan.default {
                let duplicates: Vec<String> = plan
                    .domains
                    .iter()
                    .filter(|domain| {
                        let key = domain.to_ascii_lowercase();
                        taken.contains(&key)
                            || used_domains.contains(&format!("{key}|{}", group.port))
                    })
                    .cloned()
                    .collect();
                if !duplicates.is_empty() && duplicates.len() == plan.domains.len() {
                    plan.skipped = format!("域名已存在：{}", duplicates.join(", "));
                } else if !duplicates.is_empty() {
                    plan.warnings
                        .push(format!("已存在的域名不再导入：{}", duplicates.join(", ")));
                    draft
                        .site
                        .domains
                        .retain(|domain| !duplicates.contains(domain));
                    plan.domains = draft.site.domains.clone();
                }
            }
            if plan.skipped.is_empty() {
                let mut probe = if plan.default {
                    Listener {
                        port: group.port,
                        tls: group.tls,
                        default: draft.site.clone(),
                        ..Listener::default()
                    }
                } else {
                    Listener {
                        port: group.port,
                        tls: group.tls,
                        sites: vec![draft.site.clone()],
                        ..Listener::default()
                    }
                };
                if let Err(error) = probe.validate() {
                    plan.skipped = format!("转换结果无效：{error}");
                }
            }
            if !plan.skipped.is_empty() {
                report.skipped += 1;
            } else {
                if plan.default {
                    has_default = true;
                }
                for domain in &plan.domains {
                    used_domains.insert(format!("{}|{}", domain.to_ascii_lowercase(), group.port));
                }
                report.sites += 1;
            }
            group.sites.push(plan.clone());
        }
        report.listeners.push(group.clone());
        report.plans.push(group);
    }
    if npm {
        report.warnings.push("Nginx Proxy Manager 的「Block Common Exploits」未导入：需要类似防护时，在站点「安全」页选择 WAF 实例".into());
    }
    Ok(report)
}

fn configured(site: &Site) -> bool {
    !site.targets.is_empty()
        || !site.redirect_to.is_empty()
        || !site.root.is_empty()
        || !site.text.is_empty()
}

fn is_stream_server(srv: &NgDirective) -> bool {
    let mut proxy = false;
    for d in srv.block.as_deref().unwrap_or(&[]) {
        match d.name.as_str() {
            "location" | "server_name" | "root" | "return" | "rewrite" => return false,
            "proxy_pass" => proxy = !d.arg(0).contains("://"),
            "listen" if d.args.iter().any(|arg| arg == "udp") => return true,
            _ => {}
        }
    }
    proxy
}

pub(crate) fn apply_report(
    state: &mut State,
    report: &mut NginxImportReport,
    enable: bool,
) -> Result<Vec<String>, String> {
    let original = state.cfg.listeners.clone();
    let mut changed = Vec::new();
    let result = (|| {
        for plan in &report.plans {
            let index = if plan.existing_key.is_empty() {
                None
            } else {
                state
                    .cfg
                    .listeners
                    .iter()
                    .position(|listener| listener.key == plan.existing_key)
            };
            let mut created = false;
            if index.is_none() {
                let mut listener = plan
                    .listener
                    .clone()
                    .ok_or_else(|| format!("监听 :{} 缺少新建计划", plan.port))?;
                listener.enable = enable;
                state.cfg.listeners.push(listener);
                created = true;
            }
            let target = if let Some(index) = index {
                &mut state.cfg.listeners[index]
            } else {
                state.cfg.listeners.last_mut().unwrap()
            };
            let mut added = false;
            for draft in &plan.drafts {
                if !draft.plan.skipped.is_empty() {
                    continue;
                }
                let mut site = draft.site.clone();
                site.enable = enable;
                site.remark = format!("从 nginx 导入（{}）", draft.plan.source);
                if draft.plan.default {
                    target.default = site;
                } else {
                    target.sites.push(site);
                }
                added = true;
            }
            if !added {
                if created {
                    state.cfg.listeners.pop();
                }
                continue;
            }
            target.validate()?;
            changed.push(target.key.clone());
        }
        Ok(())
    })();
    if let Err(error) = result {
        state.cfg.listeners = original;
        return Err(error);
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
server {
    listen 8081;
    server_name a.example.com;
    location / { proxy_pass http://127.0.0.1:9000; }
}
"#;

    #[test]
    fn preview_does_not_change_report_applied() {
        let report = import_nginx(SAMPLE, &[]).unwrap();
        assert!(!report.applied);
        assert_eq!(report.sites, 1);
        assert_eq!(report.listeners[0].port, 8081);
        assert_eq!(report.listeners[0].sites[0].domains, vec!["a.example.com"]);
        assert_eq!(report.listeners[0].sites[0].type_, TYPE_PROXY);
    }

    #[test]
    fn parses_nginx_t_multi_file_and_stream_warning() {
        let text = r#"# configuration file /etc/nginx/nginx.conf:
http { include /etc/nginx/conf.d/*.conf; }
stream { server { listen 3306; proxy_pass 10.0.0.5:3306; } }
# configuration file /etc/nginx/conf.d/site.conf:
server { listen 443 ssl; server_name app.example.com; return 301 https://$host$request_uri; }
"#;
        let report = import_nginx(text, &[]).unwrap();
        assert!(report
            .warnings
            .iter()
            .any(|item| item.contains("stream 块")));
        assert_eq!(report.listeners.len(), 1);
        assert!(report.listeners[0].tls);
    }

    const RICH: &str = r#"
http {
    gzip on;
    upstream app_pool {
        least_conn;
        server 10.0.0.11:8080 weight=3;
        server 10.0.0.12:8080 backup;
        server 10.0.0.13:8080 down;
    }
    server {
        listen 80 default_server;
        server_name _;
        return 301 https://$host$request_uri;
    }
    server {
        listen 443 ssl;
        server_name app.example.com www.app.example.com;
        ssl_certificate /etc/ssl/app.pem;
        add_header Strict-Transport-Security "max-age=100";
        location / { proxy_pass http://app_pool; proxy_set_header X-App gately; }
        location /api/ { proxy_pass http://127.0.0.1:9000; }
        location ^~ /admin { allow 10.0.0.0/8; deny all; }
        location /legacy { return 301 https://new.example.com/; }
    }
    server {
        listen 8080;
        server_name health.example.com;
        location / { default_type application/json; return 200 '{"ok":true}'; }
    }
}
"#;

    fn draft<'a>(report: &'a NginxImportReport, name: &str) -> &'a NginxSiteDraft {
        report
            .plans
            .iter()
            .flat_map(|plan| plan.drafts.iter())
            .find(|item| item.plan.name == name)
            .unwrap_or_else(|| panic!("找不到站点 {name}"))
    }

    #[test]
    fn converts_upstream_locations_rules_and_content() {
        let report = import_nginx(RICH, &[]).unwrap();
        assert_eq!(
            report
                .listeners
                .iter()
                .map(|plan| plan.port)
                .collect::<Vec<_>>(),
            vec![80, 443, 8080]
        );
        assert_eq!(report.sites, 3);

        let default = draft(&report, "默认站点");
        assert_eq!(default.site.type_, TYPE_REDIRECT);
        assert_eq!(default.site.redirect_to, "https://{host}");
        assert!(default.site.keep_path);

        let app = draft(&report, "app.example.com");
        assert_eq!(app.site.type_, TYPE_PROXY);
        assert_eq!(
            app.site.targets,
            vec![
                "http://10.0.0.11:8080 weight=3",
                "http://10.0.0.12:8080 backup"
            ]
        );
        assert_eq!(app.site.lb_policy, "least_conn");
        assert!(app.site.compress);
        assert!(app
            .site
            .request_headers
            .contains(&"X-App: gately".to_owned()));
        assert!(app
            .site
            .response_headers
            .iter()
            .any(|item| item.starts_with("Strict-Transport-Security: max-age=100")));
        assert_eq!(app.site.locations[0].prefix, "/api/");
        assert_eq!(app.site.locations[0].targets, vec!["http://127.0.0.1:9000"]);
        assert_eq!(app.site.rules[0].prefix, "/admin");
        assert_eq!(app.site.rules[0].ip_mode, "whitelist");
        assert_eq!(app.site.rewrites[0].to, "https://new.example.com/");

        let health = draft(&report, "health.example.com");
        assert_eq!(health.site.type_, TYPE_TEXT);
        assert_eq!(health.site.text, r#"{"ok":true}"#);
        assert_eq!(health.site.content_type, "application/json");
    }

    #[test]
    fn merges_existing_listener_deduplicates_and_applies_disabled() {
        let mut state = State::default();
        state.cfg.listeners.push(Listener {
            key: "web".into(),
            name: "已有 HTTPS".into(),
            port: 443,
            tls: true,
            sites: vec![Site {
                type_: TYPE_TEXT.into(),
                domains: vec!["www.app.example.com".into()],
                text: "existing".into(),
                ..Site::default()
            }],
            ..Listener::default()
        });
        let mut report = import_nginx(RICH, &state.cfg.listeners).unwrap();
        assert!(report
            .listeners
            .iter()
            .any(|plan| plan.existing_key == "web"));
        let app = draft(&report, "app.example.com");
        assert_eq!(app.plan.domains, vec!["app.example.com"]);
        assert!(app
            .plan
            .warnings
            .iter()
            .any(|item| item.contains("已存在的域名")));

        apply_report(&mut state, &mut report, false).unwrap();
        let web = state
            .cfg
            .listeners
            .iter()
            .find(|listener| listener.key == "web")
            .unwrap();
        assert_eq!(web.sites.len(), 2);
        assert!(web.sites.iter().skip(1).all(|site| !site.enable));
        assert!(web
            .sites
            .iter()
            .skip(1)
            .all(|site| site.remark.contains("nginx")));

        let again = import_nginx(RICH, &state.cfg.listeners).unwrap();
        assert_eq!(again.sites, 0);
    }

    #[test]
    fn upstream_root_location_converts_to_proxy() {
        let text = "http { upstream pool { server 10.0.0.1:80; } server { listen 443 ssl; server_name a.example.com; location / { proxy_pass http://pool; } } }";
        let report = import_nginx(text, &[]).unwrap();
        let app = draft(&report, "a.example.com");
        assert_eq!(app.site.type_, TYPE_PROXY);
        assert_eq!(app.site.targets, vec!["http://10.0.0.1:80"]);
    }

    #[test]
    fn rejects_empty_config_and_missing_server() {
        assert!(import_nginx("   ", &[]).is_err());
        assert!(import_nginx("events {}", &[]).is_err());
    }
}
