//! Go 版 `internal/modules/guard` 的 Web 路径探测与 TLS 握手失败规则。
//!
//! 这里只编译与匹配规则，不访问封禁表；模块生命周期与 handler 注册留给 guard 网络层。

use gately_webprobe::{Hit, TLSFail, TLS_KINDS};
use regex::Regex;
use std::collections::HashSet;

pub const SOURCE_WEB: &str = "web";
pub const SOURCE_TLS: &str = "tls";
pub const DEFAULT_MAX_RETRY: i32 = 5;
pub const DEFAULT_FIND_TIME: i32 = 600;

const STATUS_NOT_FOUND: i32 = 404;
const STATUS_CLOSED: i32 = 444;
const MAX_MATCH_PATH: usize = 4096;
const MAX_BAN_SECONDS: i32 = 365 * 24 * 3600;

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

/// 一条检测规则中与 Web/TLS 规则相关的字段。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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

    fn validate_count(&mut self) -> Result<(), String> {
        if self.max_retry == 0 {
            self.max_retry = DEFAULT_MAX_RETRY;
        }
        if self.find_time == 0 {
            self.find_time = DEFAULT_FIND_TIME;
        }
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

    /// 校验并规范化 Web/TLS 规则；其他来源留给后续日志规则实现。
    pub fn validate(&mut self) -> Result<(), String> {
        self.name = self.name.trim().to_owned();
        if self.name.is_empty() {
            return Err("名称不能为空".to_owned());
        }
        self.target = self.target.trim().to_owned();
        match self.source.as_str() {
            SOURCE_WEB => self.validate_web(),
            SOURCE_TLS => self.validate_tls(),
            other => Err(format!("暂不支持的来源 {other:?}")),
        }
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
        self.kinds.contains(fail.kind)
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

/// Web/TLS 来源的预设，顺序与 Go 版一致。
pub fn presets() -> Vec<Jail> {
    vec![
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
    ]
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
}
