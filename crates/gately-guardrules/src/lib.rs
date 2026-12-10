//! Go 版 `internal/modules/guard` 的封禁规则编译与匹配。
//!
//! 这里只编译与匹配规则，不访问封禁表；模块生命周期与 handler 注册留给 guard 网络层。

use gately_iplist::unmap;
use gately_webprobe::{Hit, TLSFail, TLS_KINDS};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;

pub const SOURCE_FILE: &str = "file";
pub const SOURCE_JOURNAL: &str = "journal";
pub const SOURCE_COMMAND: &str = "command";
pub const SOURCE_DOCKER: &str = "docker";
pub const SOURCE_EVENT: &str = "event";
pub const SOURCE_WEB: &str = "web";
pub const SOURCE_TLS: &str = "tls";
pub const DEFAULT_MAX_RETRY: i32 = 5;
pub const DEFAULT_FIND_TIME: i32 = 600;

const STATUS_NOT_FOUND: i32 = 404;
const STATUS_CLOSED: i32 = 444;
const MAX_MATCH_PATH: usize = 4096;
const MAX_BAN_SECONDS: i32 = 365 * 24 * 3600;
const HOST_PATTERN: &str =
    r"\[?(?P<host>[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:.]*[0-9A-Fa-f])\]?";
const EVENT_SOURCES: &[&str] = &[
    "auth.failed",
    "waf.blocked",
    "knock.failed",
    "fileauth.failed",
];

const DECOY_PATHS: &str = "*/.env
*/.env.*
*/.git
*/.git/*
*/.svn/*
*/.aws/*
*/.ssh/*
*/wp-login.php
*/xmlrpc.php
*/phpinfo.php
*/phpmyadmin*
*/vendor/phpunit/*
*/boaform/*
*/HNAP1*";

const SSHD_FILTER: &str = r"Failed (?:password|publickey) for (?:invalid user )?.* from <HOST> port \d+(?: ssh\d?)?\s*$
Invalid user .* from <HOST> port \d+\s*$
(?:Connection closed|Disconnected) by (?:invalid |authenticating )?user .* <HOST> port \d+ \[preauth\]\s*$
maximum authentication attempts exceeded for .* from <HOST> port \d+(?: ssh\d?)?(?: \[preauth\])?\s*$
Did not receive identification string from <HOST>(?: port \d+)?\s*$
banner exchange: Connection from <HOST> port \d+: invalid format\s*$";
const DROPBEAR_FILTER: &str = r"Bad password attempt for '.*' from <HOST>:\d+\s*$
Login attempt for nonexistent user from <HOST>:\d+\s*$";
const NGINX_AUTH_FILTER: &str = r#"user ".*":? (?:password mismatch|was not found in "[^"]*"), client: <HOST>, server: \S*, request: "\S+ \S+ HTTP/[\d.]+"(?:, host: "\S+")?(?:, referrer: "\S+")?\s*$"#;
const NGINX_BOTSEARCH_FILTER: &str = r#"^<HOST> \S+ \S+ \[[^\]]+\] "(?:GET|POST|HEAD) [^"]*(?:wp-login\.php|xmlrpc\.php|/wp-admin|phpmyadmin|/pma/|/\.env|/\.git/|/cgi-bin/|/boaform/|/HNAP1|/vendor/phpunit|/actuator/)[^"]*" (?:400|401|403|404|405) "#;
const VAULTWARDEN_FILTER: &str = r"Username or password is incorrect\. Try again\. IP: <HOST>\. Username:
Invalid TOTP code! Server time: .* IP: <HOST>\s*$";
const HOMEASSISTANT_FILTER: &str =
    r"Login attempt or request with invalid authentication from \S+ \(<HOST>\)";
const PROXMOX_FILTER: &str = r"authentication (?:failure|error); rhost=(?:::ffff:)?<HOST> user=";

/// 一条检测规则的相关字段。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Jail {
    pub key: String,
    pub name: String,
    pub group: String,
    pub enable: bool,
    pub source: String,
    pub target: String,
    pub filter: String,
    pub ignore: String,
    pub max_retry: i32,
    pub find_time: i32,
    pub ban_time: i32,
    pub any_status: bool,
    pub unknown_host: bool,
    pub preset: String,
    pub remark: String,
}

pub fn split_lines(s: &str) -> Vec<String> {
    s.split('\n')
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

impl Jail {
    fn validate_listeners(&mut self) -> Result<(), String> {
        self.target = split_lines(&self.target).join("\n");
        for line in split_lines(&self.target) {
            if line.chars().any(|c| c == ' ' || c == '\t') {
                return Err(format!("监听 {line:?} 无效"));
            }
        }
        Ok(())
    }

    /// 为留空的失败次数与统计窗口补默认值，不做校验。
    pub fn fill_defaults(&mut self) {
        if self.max_retry == 0 {
            self.max_retry = DEFAULT_MAX_RETRY;
        }
        if self.find_time == 0 {
            self.find_time = DEFAULT_FIND_TIME;
        }
    }

    fn validate_count(&mut self) -> Result<(), String> {
        self.fill_defaults();
        if !(1..=1000).contains(&self.max_retry) {
            return Err("失败次数应为 1~1000".to_owned());
        }
        if !(10..=7 * 24 * 3600).contains(&self.find_time) {
            return Err("统计窗口应为 10 秒到 7 天".to_owned());
        }
        if self.ban_time != 0
            && self.ban_time != -1
            && !(60..=MAX_BAN_SECONDS).contains(&self.ban_time)
        {
            return Err("封禁时长应在 1 分钟到 365 天之间".to_owned());
        }
        Ok(())
    }

    fn validate_web(&mut self) -> Result<(), String> {
        self.validate_listeners()?;
        compile_paths(&self.filter)?;
        self.filter = split_lines(&self.filter).join("\n");
        compile_paths(&self.ignore)?;
        self.ignore = split_lines(&self.ignore).join("\n");
        if self.any_status && self.filter.is_empty() && !self.unknown_host {
            return Err(
                "统计任意状态码时需要填写路径规则或只统计未知域名，否则正常访问也会被封禁"
                    .to_owned(),
            );
        }
        self.validate_count()
    }

    fn validate_tls(&mut self) -> Result<(), String> {
        self.validate_listeners()?;
        let kinds = parse_tls_kinds(&self.filter)?;
        if kinds.is_empty() {
            return Err("请至少选择一种握手失败类型".to_owned());
        }
        self.filter = sorted_kinds(&kinds).join("\n");
        self.ignore.clear();
        self.any_status = false;
        self.unknown_host = false;
        self.validate_count()
    }

    /// 校验并规范化规则，补全默认值。
    pub fn validate(&mut self) -> Result<(), String> {
        self.name = self.name.trim().to_owned();
        if self.name.is_empty() {
            return Err("名称不能为空".to_owned());
        }
        self.target = self.target.trim().to_owned();
        match self.source.as_str() {
            SOURCE_FILE | SOURCE_JOURNAL => {
                self.target = split_lines(&self.target).join("\n");
                if self.target.is_empty() {
                    return Err(if self.source == SOURCE_FILE {
                        "请填写日志文件路径".to_owned()
                    } else {
                        "请填写服务单元名".to_owned()
                    });
                }
                if self.source == SOURCE_JOURNAL {
                    for unit in split_lines(&self.target) {
                        if unit.starts_with('-') || unit.chars().any(|c| c == ' ' || c == '\t') {
                            return Err(format!("服务单元名 {unit:?} 无效"));
                        }
                    }
                }
            }
            SOURCE_COMMAND => {
                if self.target.is_empty() {
                    return Err("请填写命令".to_owned());
                }
                if cfg!(windows) {
                    return Err("Windows 不支持命令来源".to_owned());
                }
            }
            SOURCE_DOCKER => {
                if self.target.is_empty()
                    || self
                        .target
                        .chars()
                        .any(|c| c == ' ' || c == '\t' || c == '\n' || c == '/')
                {
                    return Err("请填写容器名".to_owned());
                }
            }
            SOURCE_EVENT => {
                if !EVENT_SOURCES.contains(&self.target.as_str()) {
                    return Err(format!("不支持的事件类型 {:?}", self.target));
                }
            }
            SOURCE_WEB => return self.validate_web(),
            SOURCE_TLS => return self.validate_tls(),
            other => return Err(format!("未知的日志来源 {other:?}")),
        }

        let filters = compile_filters(&self.filter, true)?;
        if filters.is_empty() && self.source != SOURCE_EVENT {
            return Err("至少填写一条过滤规则".to_owned());
        }
        self.filter = split_lines(&self.filter).join("\n");
        compile_filters(&self.ignore, false)?;
        self.ignore = split_lines(&self.ignore).join("\n");
        if self.any_status && self.filter.is_empty() && !self.unknown_host {
            return Err(
                "统计任意状态码时需要填写路径规则或只统计未知域名，否则正常访问也会被封禁"
                    .to_owned(),
            );
        }
        self.validate_count()
    }
}

#[derive(Debug, Clone)]
enum PathRule {
    Regex(Regex),
    Glob(Vec<String>),
}

impl PathRule {
    fn matches(&self, path: &str, lower: &str) -> bool {
        match self {
            Self::Regex(re) => re.is_match(path),
            Self::Glob(parts) => glob_match(parts, lower),
        }
    }
}

/// 按 `*` 切开的片段整体匹配：首段为前缀、末段为后缀，中间各段依次出现。
fn glob_match(parts: &[String], s: &str) -> bool {
    if parts.len() == 1 {
        return s == parts[0];
    }
    let first = &parts[0];
    let last = parts[parts.len() - 1].as_str();
    if s.len() < first.len() + last.len() || !s.starts_with(first) || !s.ends_with(last) {
        return false;
    }
    let mut mid = &s[first.len()..s.len() - last.len()];
    for part in &parts[1..parts.len() - 1] {
        let Some(index) = mid.find(part.as_str()) else {
            return false;
        };
        mid = &mid[index + part.len()..];
    }
    true
}

/// 编译路径规则：每行一条，`~` 开头为正则（不自动锚定），其余为不区分大小写的通配。
pub(crate) fn compile_paths(text: &str) -> Result<Vec<PathRule>, String> {
    let mut out = Vec::new();
    for line in split_lines(text) {
        if let Some(expr) = line.strip_prefix('~') {
            let expr = expr.trim();
            if expr.is_empty() {
                return Err(format!("路径规则 {line:?} 缺少正则"));
            }
            let re = Regex::new(expr).map_err(|err| format!("路径规则 {line:?} 无效: {err}"))?;
            out.push(PathRule::Regex(re));
            continue;
        }
        if !line.starts_with('/') && !line.starts_with('*') {
            return Err(format!("路径规则 {line:?} 应以 / 或 * 开头"));
        }
        out.push(PathRule::Glob(
            line.to_lowercase().split('*').map(str::to_owned).collect(),
        ));
    }
    Ok(out)
}

/// POSIX `path.Clean` 的等价实现，用于识别 `//.env`、`/a/../.env` 等绕过写法。
fn path_clean(p: &str) -> String {
    if p.is_empty() {
        return ".".to_owned();
    }
    let rooted = p.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if rooted || parts.last().is_some_and(|last| *last != "..") {
                    parts.pop();
                } else {
                    parts.push("..");
                }
            }
            _ => parts.push(part),
        }
    }
    let joined = parts.join("/");
    if rooted {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".to_owned()
    } else {
        joined
    }
}

fn truncate_path(p: &str) -> String {
    if p.len() <= MAX_MATCH_PATH {
        return p.to_owned();
    }
    let half = MAX_MATCH_PATH / 2;
    let mut head = half;
    while head > 0 && !p.is_char_boundary(head) {
        head -= 1;
    }
    let mut tail = half;
    while tail > 0 && !p.is_char_boundary(p.len() - tail) {
        tail -= 1;
    }
    let mut out = String::with_capacity(head + tail);
    out.push_str(&p[..head]);
    out.push_str(&p[p.len() - tail..]);
    out
}

/// 判断路径是否命中任一规则；同时比较原始路径与规范化后的路径。
pub(crate) fn match_path(rules: &[PathRule], p: &str) -> bool {
    if rules.is_empty() {
        return false;
    }
    let p = if p.is_empty() {
        "/".to_owned()
    } else {
        truncate_path(p)
    };
    let clean = if p.starts_with('/') {
        path_clean(&p)
    } else {
        p.clone()
    };
    let lower = p.to_lowercase();
    let clean_lower = clean.to_lowercase();
    rules
        .iter()
        .any(|rule| rule.matches(&p, &lower) || (clean != p && rule.matches(&clean, &clean_lower)))
}

/// 编译后的 Web 路径探测规则。
pub struct WebMatcher {
    listeners: Option<HashSet<String>>,
    paths: Vec<PathRule>,
    ignores: Vec<PathRule>,
    any_status: bool,
    unknown_host: bool,
}

impl WebMatcher {
    pub fn new(j: &Jail) -> Result<Self, String> {
        let lines = split_lines(&j.target);
        let listeners = if lines.is_empty() {
            None
        } else {
            Some(lines.into_iter().collect())
        };
        Ok(Self {
            listeners,
            paths: compile_paths(&j.filter)?,
            ignores: compile_paths(&j.ignore)?,
            any_status: j.any_status,
            unknown_host: j.unknown_host,
        })
    }

    fn path_matched(&self, p: &str) -> bool {
        if !self.paths.is_empty() && !match_path(&self.paths, p) {
            return false;
        }
        !match_path(&self.ignores, p)
    }

    /// 只按路径规则判断，不检查监听、状态码与域名条件。
    pub fn path_matches(&self, path: &str) -> bool {
        self.path_matched(path)
    }

    /// 判断一次请求是否计入规则。
    pub fn matches(&self, hit: &Hit) -> bool {
        if self
            .listeners
            .as_ref()
            .is_some_and(|listeners| !listeners.contains(&hit.listener))
        {
            return false;
        }
        if self.unknown_host && !hit.unknown {
            return false;
        }
        if !self.any_status && hit.status != STATUS_NOT_FOUND && hit.status != STATUS_CLOSED {
            return false;
        }
        self.path_matched(&hit.path)
    }
}

/// 解析每行一个的原因类别，未知类别报错，重复类别去重。
pub fn parse_tls_kinds(text: &str) -> Result<HashSet<&'static str>, String> {
    let mut out = HashSet::new();
    for line in split_lines(text) {
        let Some(kind) = TLS_KINDS.iter().find(|kind| **kind == line) else {
            return Err(format!("未知的握手失败类型 {line:?}"));
        };
        out.insert(*kind);
    }
    Ok(out)
}

/// 按 `TLS_KINDS` 顺序返回已选类别，保证保存结果稳定。
pub fn sorted_kinds(kinds: &HashSet<&'static str>) -> Vec<&'static str> {
    TLS_KINDS
        .iter()
        .copied()
        .filter(|kind| kinds.contains(kind))
        .collect()
}

/// 编译后的 TLS 握手失败规则。
pub struct TLSMatcher {
    listeners: Option<HashSet<String>>,
    kinds: HashSet<&'static str>,
}

impl TLSMatcher {
    pub fn new(j: &Jail) -> Result<Self, String> {
        let lines = split_lines(&j.target);
        let listeners = if lines.is_empty() {
            None
        } else {
            Some(lines.into_iter().collect())
        };
        Ok(Self {
            listeners,
            kinds: parse_tls_kinds(&j.filter)?,
        })
    }

    pub fn matches(&self, fail: &TLSFail) -> bool {
        if self
            .listeners
            .as_ref()
            .is_some_and(|listeners| !listeners.contains(&fail.listener))
        {
            return false;
        }
        self.matches_kind(fail.kind)
    }

    /// 只按原因类别判断，不检查监听条件。
    pub fn matches_kind(&self, kind: &'static str) -> bool {
        self.kinds.contains(kind)
    }
}

/// 编译日志规则，把 `<HOST>` 替换为地址匹配式；需要来源的规则必须包含该捕获组。
pub fn compile_filters(text: &str, need_host: bool) -> Result<Vec<Regex>, String> {
    let mut out = Vec::new();
    for line in split_lines(text) {
        let expr = line.replace("<HOST>", HOST_PATTERN);
        let re = Regex::new(&expr).map_err(|err| format!("正则 {line:?} 无效: {err}"))?;
        if need_host && !re.capture_names().flatten().any(|name| name == "host") {
            return Err(format!("正则 {line:?} 中缺少 <HOST>"));
        }
        out.push(re);
    }
    Ok(out)
}

/// 编译后的通用日志规则。
pub struct LogMatcher {
    filters: Vec<Regex>,
    ignores: Vec<Regex>,
}

impl LogMatcher {
    pub fn new(j: &Jail) -> Result<Self, String> {
        Ok(Self {
            filters: compile_filters(&j.filter, true)?,
            ignores: compile_filters(&j.ignore, false)?,
        })
    }

    /// 返回过滤规则条数。
    pub fn filter_count(&self) -> usize {
        self.filters.len()
    }

    /// 返回日志行中的来源地址；不匹配、被排除或地址无效时返回 `None`。
    pub fn match_line(&self, line: &str) -> Option<IpAddr> {
        for re in &self.filters {
            let Some(captures) = re.captures(line) else {
                continue;
            };
            let host = captures.name("host")?.as_str();
            let host = host.trim_matches(|c| c == '[' || c == ']');
            let Ok(addr) = host.parse::<IpAddr>() else {
                continue;
            };
            if self.ignores.iter().any(|ignore| ignore.is_match(line)) {
                return None;
            }
            return Some(unmap(addr));
        }
        None
    }
}

/// 一条编译后的规则，按来源区分日志、Web 路径与 TLS 握手失败。
pub enum Matcher {
    Log(LogMatcher),
    Web(WebMatcher),
    Tls(TLSMatcher),
}

pub fn new_matcher(j: &Jail) -> Result<Matcher, String> {
    match j.source.as_str() {
        SOURCE_WEB => Ok(Matcher::Web(WebMatcher::new(j)?)),
        SOURCE_TLS => Ok(Matcher::Tls(TLSMatcher::new(j)?)),
        _ => Ok(Matcher::Log(LogMatcher::new(j)?)),
    }
}

fn preset(
    id: &str,
    name: &str,
    source: &str,
    filter: &str,
    ignore: &str,
    (any_status, unknown_host): (bool, bool),
    (max_retry, find_time, ban_time): (i32, i32, i32),
) -> Jail {
    Jail {
        preset: id.to_owned(),
        name: name.to_owned(),
        source: source.to_owned(),
        filter: filter.to_owned(),
        ignore: ignore.to_owned(),
        any_status,
        unknown_host,
        max_retry,
        find_time,
        ban_time,
        ..Default::default()
    }
}

/// 常见服务的规则预设，顺序与 Go 版一致。
pub fn presets() -> Vec<Jail> {
    let mut out = vec![
        preset(
            "sshd",
            "SSH",
            SOURCE_FILE,
            SSHD_FILTER,
            "",
            (false, false),
            (5, 600, 0),
        ),
        preset(
            "sshd-journal",
            "SSH (journald)",
            SOURCE_JOURNAL,
            SSHD_FILTER,
            "",
            (false, false),
            (5, 600, 0),
        ),
        preset(
            "dropbear",
            "Dropbear",
            SOURCE_COMMAND,
            DROPBEAR_FILTER,
            "",
            (false, false),
            (5, 600, 0),
        ),
        preset(
            "nginx-http-auth",
            "Nginx Basic Auth",
            SOURCE_FILE,
            NGINX_AUTH_FILTER,
            "",
            (false, false),
            (5, 600, 0),
        ),
        preset(
            "nginx-botsearch",
            "Nginx Bot Search",
            SOURCE_FILE,
            NGINX_BOTSEARCH_FILTER,
            "",
            (false, false),
            (3, 600, 86400),
        ),
        preset(
            "vaultwarden",
            "Vaultwarden",
            SOURCE_DOCKER,
            VAULTWARDEN_FILTER,
            "",
            (false, false),
            (5, 600, 0),
        ),
        preset(
            "homeassistant",
            "Home Assistant",
            SOURCE_DOCKER,
            HOMEASSISTANT_FILTER,
            "",
            (false, false),
            (5, 600, 0),
        ),
        preset(
            "proxmox",
            "Proxmox VE",
            SOURCE_JOURNAL,
            PROXMOX_FILTER,
            "",
            (false, false),
            (5, 600, 0),
        ),
        preset(
            "gately-admin",
            "Gately 管理后台",
            SOURCE_EVENT,
            "",
            "",
            (false, false),
            (5, 600, 0),
        ),
        preset(
            "gately-waf",
            "WAF 拦截",
            SOURCE_EVENT,
            "",
            "",
            (false, false),
            (5, 300, 86400),
        ),
        preset(
            "gately-knock",
            "端口敲门失败",
            SOURCE_EVENT,
            "",
            "",
            (false, false),
            (5, 600, 86400),
        ),
        preset(
            "gately-files",
            "文件服务登录失败",
            SOURCE_EVENT,
            "",
            "",
            (false, false),
            (10, 600, 0),
        ),
    ];
    for p in &mut out {
        match p.preset.as_str() {
            "sshd" => p.target = "/var/log/auth.log".to_owned(),
            "sshd-journal" => p.target = "ssh.service\nsshd.service".to_owned(),
            "dropbear" => p.target = "logread -f".to_owned(),
            "nginx-http-auth" => p.target = "/var/log/nginx/error.log".to_owned(),
            "nginx-botsearch" => p.target = "/var/log/nginx/access.log".to_owned(),
            "vaultwarden" => p.target = "vaultwarden".to_owned(),
            "homeassistant" => p.target = "homeassistant".to_owned(),
            "proxmox" => p.target = "pvedaemon.service".to_owned(),
            "gately-admin" => p.target = "auth.failed".to_owned(),
            "gately-waf" => p.target = "waf.blocked".to_owned(),
            "gately-knock" => p.target = "knock.failed".to_owned(),
            "gately-files" => p.target = "fileauth.failed".to_owned(),
            _ => {}
        }
    }
    out.extend([
        preset(
            "web-decoy",
            "Web 诱饵路径",
            SOURCE_WEB,
            DECOY_PATHS,
            "",
            (true, false),
            (1, 600, 86400),
        ),
        preset(
            "web-unknown-host",
            "未知域名扫描",
            SOURCE_WEB,
            "",
            "",
            (false, true),
            (5, 60, 86400),
        ),
        preset(
            "web-404",
            "Web 404 探测",
            SOURCE_WEB,
            "",
            "/favicon.ico\n/apple-touch-icon*\n/robots.txt\n*.map",
            (false, false),
            (10, 60, 0),
        ),
        preset(
            "tls-probe",
            "TLS 异常握手",
            SOURCE_TLS,
            "protocol\nnegotiation",
            "",
            (false, false),
            (5, 60, 86400),
        ),
        preset(
            "tls-abort",
            "TLS 握手中断",
            SOURCE_TLS,
            "eof\nreset\ntimeout",
            "",
            (false, false),
            (20, 60, 0),
        ),
    ]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use gately_webprobe::classify_tls;

    fn get_preset(id: &str) -> Jail {
        presets()
            .into_iter()
            .find(|preset| preset.preset == id)
            .unwrap_or_else(|| panic!("缺少预设 {id}"))
    }

    #[test]
    fn compile_paths_and_match() {
        let rules = compile_paths("*/.env\n/admin/*\n~^/wp-.*\\.php$").expect("规则应编译成功");
        for (path, want) in [
            ("/.env", true),
            ("/api/.env", true),
            ("/.ENV", true),
            ("/.env.bak", false),
            ("//.env", true),
            ("/a/../.env", true),
            ("/admin/x", true),
            ("/admin", false),
            ("/wp-login.php", true),
            ("/index.html", false),
            ("/x/wp-login.php", false),
        ] {
            assert_eq!(match_path(&rules, path), want, "{path}");
        }

        let multi = compile_paths("/a*b*c\n/.git*\n*.php").unwrap();
        let long = format!("/{}", "x".repeat(100_000));
        for (path, want) in [
            ("/abc", true),
            ("/aXbYc", true),
            ("/acb", false),
            ("/a/b/c", true),
            ("/ab", false),
            ("/.git/config", true),
            (format!("{long}.php").as_str(), true),
            (format!("/.git{long}").as_str(), true),
            (long.as_str(), false),
        ] {
            assert_eq!(match_path(&multi, path), want, "{:.20}", path);
        }

        for bad in ["env", "~", "~(", "/a\n.git"] {
            assert!(compile_paths(bad).is_err(), "{bad} 应校验失败");
        }
    }

    #[test]
    fn web_jail_validate() {
        let mut j = Jail {
            name: "probe".to_owned(),
            source: SOURCE_WEB.to_owned(),
            target: " l1 \n\nl2 ".to_owned(),
            filter: "*/.env\n".to_owned(),
            ..Default::default()
        };
        j.validate().unwrap();
        assert_eq!(j.target, "l1\nl2");
        assert_eq!(j.filter, "*/.env");
        assert_eq!(j.max_retry, DEFAULT_MAX_RETRY);
        assert_eq!(j.find_time, DEFAULT_FIND_TIME);

        assert!(Jail {
            name: "all".to_owned(),
            source: SOURCE_WEB.to_owned(),
            ..Default::default()
        }
        .validate()
        .is_ok());
        assert!(Jail {
            name: "bad".to_owned(),
            source: SOURCE_WEB.to_owned(),
            filter: "env".to_owned(),
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(Jail {
            name: "all".to_owned(),
            source: SOURCE_WEB.to_owned(),
            any_status: true,
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(Jail {
            name: "host".to_owned(),
            source: SOURCE_WEB.to_owned(),
            any_status: true,
            unknown_host: true,
            ..Default::default()
        }
        .validate()
        .is_ok());
        assert!(Jail {
            name: "bad".to_owned(),
            source: SOURCE_WEB.to_owned(),
            target: "a b".to_owned(),
            ..Default::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn web_presets_match_conditions() {
        let decoy = WebMatcher::new(&get_preset("web-decoy")).unwrap();
        for path in [
            "/.env",
            "/backend/.env.local",
            "/.git/config",
            "/wp-login.php",
            "/phpMyAdmin/index.php",
            "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
        ] {
            let hit = Hit {
                path: path.to_owned(),
                status: 200,
                ..Default::default()
            };
            assert!(decoy.matches(&hit), "{path}");
        }
        for path in [
            "/",
            "/index.html",
            "/.well-known/acme-challenge/x",
            "/environment",
        ] {
            let hit = Hit {
                path: path.to_owned(),
                status: 404,
                ..Default::default()
            };
            assert!(!decoy.matches(&hit), "{path}");
        }

        let unknown = WebMatcher::new(&get_preset("web-unknown-host")).unwrap();
        assert!(unknown.matches(&Hit {
            path: "/".to_owned(),
            status: 444,
            unknown: true,
            ..Default::default()
        }));
        assert!(!unknown.matches(&Hit {
            path: "/x".to_owned(),
            status: 404,
            ..Default::default()
        }));

        let generic = WebMatcher::new(&get_preset("web-404")).unwrap();
        for path in ["/favicon.ico", "/app.js.map"] {
            assert!(!generic.matches(&Hit {
                path: path.to_owned(),
                status: 404,
                ..Default::default()
            }));
        }
        assert!(generic.matches(&Hit {
            path: "/admin.php".to_owned(),
            status: 404,
            ..Default::default()
        }));
        assert!(!generic.matches(&Hit {
            path: "/admin.php".to_owned(),
            status: 200,
            ..Default::default()
        }));
    }

    #[test]
    fn tls_kinds_and_matcher() {
        let mut j = Jail {
            name: "tls".to_owned(),
            source: SOURCE_TLS.to_owned(),
            target: " l1 \n".to_owned(),
            filter: "reset\neof\nreset".to_owned(),
            ignore: "x".to_owned(),
            any_status: true,
            ..Default::default()
        };
        j.validate().unwrap();
        assert_eq!(j.filter, "eof\nreset");
        assert_eq!(j.target, "l1");
        assert!(j.ignore.is_empty());
        assert!(!j.any_status);
        assert!(!j.unknown_host);

        assert!(Jail {
            name: "none".to_owned(),
            source: SOURCE_TLS.to_owned(),
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(Jail {
            name: "bad".to_owned(),
            source: SOURCE_TLS.to_owned(),
            filter: "nope".to_owned(),
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(Jail {
            name: "bad".to_owned(),
            source: SOURCE_TLS.to_owned(),
            target: "a b".to_owned(),
            filter: "eof".to_owned(),
            ..Default::default()
        }
        .validate()
        .is_err());

        for (id, matched, unmatched) in [
            (
                "tls-probe",
                vec![
                    "client sent an HTTP request to an HTTPS server",
                    "tls: no cipher suite supported by both client and server",
                ],
                vec!["EOF", "remote error: tls: bad certificate"],
            ),
            (
                "tls-abort",
                vec![
                    "EOF",
                    "read tcp 1.1.1.1:443->2.2.2.2:5: read: connection reset by peer",
                ],
                vec!["client sent an HTTP request to an HTTPS server"],
            ),
        ] {
            let preset = get_preset(id);
            preset.clone().validate().unwrap();
            let matcher = TLSMatcher::new(&preset).unwrap();
            let hit = |reason: &str| {
                matcher.matches(&TLSFail {
                    kind: classify_tls(reason),
                    reason: reason.to_owned(),
                    ..Default::default()
                })
            };
            for reason in matched {
                assert!(hit(reason), "{id} 应命中 {reason}");
            }
            for reason in unmatched {
                assert!(!hit(reason), "{id} 不应命中 {reason}");
            }
        }
    }

    #[test]
    fn log_presets_match_and_resist_injection() {
        let samples = [
            (
                "sshd",
                "Oct 22 10:01:02 nas sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 52811 ssh2",
                "203.0.113.5",
            ),
            (
                "sshd-journal",
                "Connection closed by authenticating user root 2001:db8::7 port 40122 [preauth]",
                "2001:db8::7",
            ),
            (
                "dropbear",
                "Thu Oct 22 10:01:02 2026 authpriv.warn dropbear[2345]: Bad password attempt for 'root' from 198.51.100.9:61234",
                "198.51.100.9",
            ),
            (
                "nginx-http-auth",
                r#"2026/10/22 10:01:02 [error] 31#31: *5 user "bob": password mismatch, client: 203.0.113.10, server: nas.example.com, request: "GET / HTTP/1.1", host: "nas.example.com""#,
                "203.0.113.10",
            ),
            (
                "nginx-botsearch",
                r#"203.0.113.11 - - [22/Oct/2026:10:01:02 +0800] "GET /wp-login.php HTTP/1.1" 404 153 "-" "Mozilla/5.0""#,
                "203.0.113.11",
            ),
            (
                "vaultwarden",
                "[2026-10-22 10:01:02.123][vaultwarden::api::identity][ERROR] Username or password is incorrect. Try again. IP: 203.0.113.12. Username: a@b.c.",
                "203.0.113.12",
            ),
            (
                "homeassistant",
                "2026-10-22 10:01:02.123 WARNING (MainThread) [homeassistant.components.http.ban] Login attempt or request with invalid authentication from 203.0.113.13 (203.0.113.13). Requested URL: '/auth/login_flow'.",
                "203.0.113.13",
            ),
            (
                "proxmox",
                "pvedaemon[1234]: authentication failure; rhost=::ffff:203.0.113.14 user=root@pam msg=Authentication failure",
                "203.0.113.14",
            ),
        ];
        for (id, line, host) in samples {
            if id == "dropbear" && cfg!(windows) {
                continue;
            }
            let mut jail = get_preset(id);
            jail.validate().unwrap();
            let Matcher::Log(matcher) = new_matcher(&jail).unwrap() else {
                panic!("预设 {id} 应为日志规则");
            };
            let addr = matcher
                .match_line(line)
                .unwrap_or_else(|| panic!("预设 {id} 未命中"));
            assert_eq!(addr.to_string(), host, "预设 {id}");
            assert!(matcher
                .match_line("Accepted publickey for root from 203.0.113.99 port 1 ssh2")
                .is_none());
        }

        let injections = [
            (
                "sshd",
                "sshd[1]: Invalid user x from 8.8.8.8 port 1 from 203.0.113.5 port 22",
                "203.0.113.5",
            ),
            (
                "sshd-journal",
                "Failed password for invalid user a from 8.8.8.8 port 22 ssh2 from 203.0.113.6 port 4000 ssh2",
                "203.0.113.6",
            ),
            (
                "dropbear",
                "Bad password attempt for 'x' from 8.8.8.8:1' from 203.0.113.7:5555",
                "203.0.113.7",
            ),
            (
                "nginx-http-auth",
                r#"user "a": password mismatch, client: 8.8.8.8, server: x, request: "GET / HTTP/1.1", host: "h"": password mismatch, client: 203.0.113.8, server: s, request: "GET / HTTP/1.1", host: "h""#,
                "203.0.113.8",
            ),
            (
                "homeassistant",
                "Login attempt or request with invalid authentication from 8.8.8.8 (203.0.113.9). Requested URL: '/auth/token'.",
                "203.0.113.9",
            ),
        ];
        for (id, line, host) in injections {
            if id == "dropbear" && cfg!(windows) {
                continue;
            }
            let matcher = LogMatcher::new(&get_preset(id)).unwrap();
            let addr = matcher
                .match_line(line)
                .unwrap_or_else(|| panic!("预设 {id} 被注入"));
            assert_eq!(addr.to_string(), host, "预设 {id}");
        }
    }

    #[test]
    fn generic_jail_validate_and_match() {
        let bad = [
            Jail {
                name: String::new(),
                source: SOURCE_FILE.to_owned(),
                target: "/var/log/x".to_owned(),
                filter: "from <HOST>".to_owned(),
                ..Default::default()
            },
            Jail {
                name: "a".to_owned(),
                source: SOURCE_FILE.to_owned(),
                filter: "from <HOST>".to_owned(),
                ..Default::default()
            },
            Jail {
                name: "a".to_owned(),
                source: SOURCE_FILE.to_owned(),
                target: "/x".to_owned(),
                filter: "no host here".to_owned(),
                ..Default::default()
            },
            Jail {
                name: "a".to_owned(),
                source: SOURCE_FILE.to_owned(),
                target: "/x".to_owned(),
                filter: "from <HOST>(".to_owned(),
                ..Default::default()
            },
            Jail {
                name: "a".to_owned(),
                source: SOURCE_JOURNAL.to_owned(),
                target: "--all".to_owned(),
                filter: "from <HOST>".to_owned(),
                ..Default::default()
            },
            Jail {
                name: "a".to_owned(),
                source: SOURCE_DOCKER.to_owned(),
                target: "a b".to_owned(),
                filter: "from <HOST>".to_owned(),
                ..Default::default()
            },
            Jail {
                name: "a".to_owned(),
                source: SOURCE_EVENT.to_owned(),
                target: "ddns.changed".to_owned(),
                ..Default::default()
            },
            Jail {
                name: "a".to_owned(),
                source: "x".to_owned(),
                target: "y".to_owned(),
                filter: "from <HOST>".to_owned(),
                ..Default::default()
            },
            Jail {
                name: "a".to_owned(),
                source: SOURCE_FILE.to_owned(),
                target: "/x".to_owned(),
                filter: "from <HOST>".to_owned(),
                ban_time: 5,
                ..Default::default()
            },
        ];
        for (i, mut jail) in bad.into_iter().enumerate() {
            assert!(jail.validate().is_err(), "第 {i} 条应校验失败");
        }

        let mut jail = Jail {
            name: " ok ".to_owned(),
            source: SOURCE_FILE.to_owned(),
            target: " /a \n\n /b ".to_owned(),
            filter: "from <HOST>\n\n".to_owned(),
            ignore: r"127\.0\.0\.1".to_owned(),
            ..Default::default()
        };
        jail.validate().unwrap();
        assert_eq!(jail.name, "ok");
        assert_eq!(jail.target, "/a\n/b");
        assert_eq!(jail.max_retry, DEFAULT_MAX_RETRY);
        assert_eq!(jail.find_time, DEFAULT_FIND_TIME);

        let matcher = LogMatcher::new(&Jail {
            filter: "from <HOST>".to_owned(),
            ignore: "trusted".to_owned(),
            ..Default::default()
        })
        .unwrap();
        assert!(matcher.match_line("fail from 1.2.3.4 trusted").is_none());
        let addr = matcher.match_line("fail from [2001:db8::1]:22").unwrap();
        assert_eq!(addr.to_string(), "2001:db8::1");
    }
}
