//! Go `internal/modules/stun/config.go` 的 Rust 对应实现：字段、默认值、规范化与校验。

use gately_iplist::Access;
use serde::{Deserialize, Serialize};

pub const PROTO_TCP4: &str = "tcp4";
pub const PROTO_UDP4: &str = "udp4";
pub const BIND_IP: &str = "ip";
pub const BIND_INTERFACE: &str = "interface";
const MAX_GROUP_LEN: usize = 64;

pub const DEFAULT_STUN_SERVERS: &[&str] = &[
    "stun.nextcloud.com:3478",
    "stun.hot-chilli.net:3478",
    "stun.voip.blackberry.com:3478",
    "stun.radiojar.com:3478",
    "stun.freeswitch.org:3478",
];
pub const DEFAULT_KEEP_ALIVE_SERVERS: &[&str] = &["www.baidu.com:80", "www.qq.com:80"];

/// 来源 IP 访问控制的 camelCase 镜像，保存/读取后再转换为 `gately_iplist::Access`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AccessConfig {
    pub ip_mode: String,
    pub ip_list: Vec<String>,
    pub ip_sets: Vec<String>,
    pub ip_deny_list: Vec<String>,
    pub ip_deny_sets: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub knock: String,
}

impl AccessConfig {
    pub fn from_access(value: &Access) -> Self {
        Self {
            ip_mode: value.ip_mode.clone(),
            ip_list: value.ip_list.clone(),
            ip_sets: value.ip_sets.clone(),
            ip_deny_list: value.ip_deny_list.clone(),
            ip_deny_sets: value.ip_deny_sets.clone(),
            knock: value.knock.clone(),
        }
    }

    pub fn to_access(&self) -> Access {
        Access {
            ip_mode: self.ip_mode.clone(),
            ip_list: self.ip_list.clone(),
            ip_sets: self.ip_sets.clone(),
            ip_deny_list: self.ip_deny_list.clone(),
            ip_deny_sets: self.ip_deny_sets.clone(),
            knock: self.knock.clone(),
        }
    }

    pub fn normalize(&mut self) -> Result<(), String> {
        let mut access = self.to_access();
        access.normalize().map_err(|error| error.0)?;
        *self = Self::from_access(&access);
        Ok(())
    }

    pub fn check_sets(&self) -> Result<(), String> {
        self.to_access().check_sets().map_err(|error| error.0)
    }
}

/// Webhook 配置，与 Go `webhook.Config` 字段一致。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WebhookConfig {
    pub enable: bool,
    pub url: String,
    pub method: String,
    pub headers: Vec<String>,
    pub body: String,
    pub success_content: Vec<String>,
    pub timeout: i32,
    pub insecure_skip_verify: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub proxy: String,
}

impl WebhookConfig {
    pub fn validate(&mut self) -> Result<(), String> {
        if !self.enable {
            return Ok(());
        }
        self.url = self.url.trim().to_owned();
        let valid_url = ["http://", "https://"]
            .iter()
            .find_map(|prefix| self.url.strip_prefix(*prefix))
            .is_some_and(|rest| {
                let host = rest.split(['/', '?', '#']).next().unwrap_or("");
                !host.is_empty()
            });
        if !valid_url {
            return Err("Webhook 地址无效".into());
        }
        let method = self.method.to_ascii_uppercase();
        if !matches!(
            method.as_str(),
            "" | "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
        ) {
            return Err(format!("不支持的 Webhook 方法 {:?}", self.method));
        }
        for header in &self.headers {
            let header = header.trim();
            if header.is_empty() {
                continue;
            }
            let (key, _) = header
                .split_once(':')
                .ok_or_else(|| format!("请求头格式应为 Key: Value，实际 {:?}", header))?;
            if key.trim().is_empty() {
                return Err(format!("请求头格式应为 Key: Value，实际 {:?}", header));
            }
        }
        self.proxy = self.proxy.trim().to_owned();
        if !matches!(self.proxy.as_str(), "" | "direct" | "update")
            && !["http://", "https://", "socks5://"]
                .iter()
                .any(|prefix| self.proxy.starts_with(prefix))
        {
            return Err(format!("无效的代理地址 {:?}", self.proxy));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Bind {
    pub mode: String,
    pub ip: String,
    pub interface: String,
    pub regex: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Rule {
    pub key: String,
    pub name: String,
    pub group: String,
    pub enable: bool,
    pub protocol: String,
    pub bind: Bind,
    pub local_port: i32,
    pub use_global_servers: bool,
    pub stun_servers: Vec<String>,
    pub keep_alive_servers: Vec<String>,
    pub disable_forward: bool,
    pub target_addresses: Vec<String>,
    pub target_port: i32,
    pub upnp: bool,
    pub upnp_gateway: String,
    pub upnp_local_host: String,
    pub upnp_control_url: String,
    pub upnp_internal_port: i32,
    pub natpmp: bool,
    pub natpmp_gateway: String,
    pub auto_firewall: bool,
    pub heartbeat_interval: i32,
    pub stun_timeout: i32,
    pub retry_interval: i32,
    pub auto_retry: bool,
    pub disable_check: bool,
    pub use_global_webhook: bool,
    pub webhook: WebhookConfig,
    pub webhook_only_on_change: bool,
    pub script_enable: bool,
    pub script: String,
    pub max_connections: i32,
    pub udp_session_timeout: i32,
    #[serde(flatten)]
    pub access: AccessConfig,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub remark: String,
    /// 从文件加载时校验失败的原因，不落盘；非空规则不启动。
    #[serde(skip)]
    pub load_err: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub enable: bool,
    pub stun_servers: Vec<String>,
    pub keep_alive_servers: Vec<String>,
    pub webhook: WebhookConfig,
    pub addr_check_interval: i32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable: true,
            stun_servers: DEFAULT_STUN_SERVERS.iter().map(|s| s.to_string()).collect(),
            keep_alive_servers: DEFAULT_KEEP_ALIVE_SERVERS
                .iter()
                .map(|s| s.to_string())
                .collect(),
            webhook: WebhookConfig::default(),
            addr_check_interval: 60,
        }
    }
}

impl Settings {
    pub fn normalize(&mut self) {
        self.stun_servers = clean_list(&self.stun_servers);
        self.keep_alive_servers = clean_list(&self.keep_alive_servers);
        if self.stun_servers.is_empty() {
            self.stun_servers = DEFAULT_STUN_SERVERS.iter().map(|s| s.to_string()).collect();
        }
        if self.keep_alive_servers.is_empty() {
            self.keep_alive_servers = DEFAULT_KEEP_ALIVE_SERVERS
                .iter()
                .map(|s| s.to_string())
                .collect();
        }
        if self.addr_check_interval < 10 {
            self.addr_check_interval = 60;
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FileConfig {
    pub settings: Settings,
    pub rules: Vec<Rule>,
    pub webhook_both: bool,
}

impl FileConfig {
    /// 缺 `webhookBoth` 标记时关闭「使用全局」规则残留的自有 Webhook。
    pub fn migrate_webhook_both(&mut self) {
        if self.webhook_both {
            return;
        }
        for rule in &mut self.rules {
            if rule.use_global_webhook {
                rule.webhook.enable = false;
            }
        }
        self.webhook_both = true;
    }
}

pub fn clean_list(input: &[String]) -> Vec<String> {
    input
        .iter()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .collect()
}

pub fn with_default_port(addr: &str, port: &str) -> String {
    if addr.parse::<std::net::SocketAddr>().is_ok() {
        return addr.to_owned();
    }
    format!("{}:{}", addr.trim_matches(['[', ']']), port)
}

pub fn normalize_group(group: &mut String) -> Result<(), String> {
    *group = group.trim().to_owned();
    if group.chars().count() > MAX_GROUP_LEN {
        return Err(format!("分组名称不能超过 {MAX_GROUP_LEN} 个字符"));
    }
    Ok(())
}

impl Rule {
    pub fn validate(&mut self) -> Result<(), String> {
        self.load_err.clear();
        normalize_group(&mut self.group)?;
        self.name = self.name.trim().to_owned();
        if self.name.is_empty() {
            return Err("规则名称不能为空".into());
        }
        match self.protocol.as_str() {
            PROTO_TCP4 | PROTO_UDP4 => {}
            "" => self.protocol = PROTO_TCP4.to_owned(),
            other => return Err(format!("不支持的协议 {other:?}")),
        }
        match self.bind.mode.as_str() {
            "" | BIND_IP => {
                self.bind.mode = BIND_IP.to_owned();
                self.bind.ip = self.bind.ip.trim().to_owned();
                if !self.bind.ip.is_empty() && self.bind.ip.parse::<std::net::Ipv4Addr>().is_err() {
                    return Err(format!("通道 IP {:?} 不是有效的 IPv4 地址", self.bind.ip));
                }
            }
            BIND_INTERFACE => {
                if self.bind.interface.trim().is_empty() {
                    return Err("请选择通道网卡".into());
                }
            }
            other => return Err(format!("未知的绑定方式 {other:?}")),
        }
        if ![self.local_port, self.target_port, self.upnp_internal_port]
            .iter()
            .all(|port| (0..=65535).contains(port))
        {
            return Err("端口超出范围".into());
        }
        self.stun_servers = clean_list(&self.stun_servers);
        self.keep_alive_servers = clean_list(&self.keep_alive_servers);
        if !self.use_global_servers && self.stun_servers.is_empty() {
            return Err("请填写 STUN 服务器或使用全局列表".into());
        }
        for server in &mut self.stun_servers {
            *server = with_default_port(server, "3478");
        }
        for server in &mut self.keep_alive_servers {
            *server = with_default_port(server, "80");
        }
        if self.disable_forward {
            if self.local_port == 0 {
                return Err("不使用内置转发时通道本地端口不能为 0".into());
            }
        } else {
            let (targets, port) = gately_l4proxy::split_targets(&self.target_addresses)?;
            self.target_port =
                gately_l4proxy::merge_target_port(self.target_port as u16, port)? as i32;
            self.target_addresses = targets;
            if self.target_addresses.is_empty() || self.target_port == 0 {
                return Err("请填写转发目标地址和端口".into());
            }
        }
        if self.heartbeat_interval == 0 {
            self.heartbeat_interval = 3000;
        }
        if self.stun_timeout == 0 {
            self.stun_timeout = 3000;
        }
        if self.retry_interval == 0 {
            self.retry_interval = 3000;
        }
        if self.heartbeat_interval < 500 || self.stun_timeout < 500 || self.retry_interval < 500 {
            return Err("心跳、超时与重试间隔不能小于 500 毫秒".into());
        }
        if self.max_connections < 0 || self.udp_session_timeout < 0 {
            return Err("连接数与超时不能为负数".into());
        }
        if self.script_enable && self.script.trim().is_empty() {
            return Err("已启用脚本但脚本内容为空".into());
        }
        self.access.normalize()?;
        self.webhook.validate()?;
        Ok(())
    }

    /// 比较两条规则是否只有访问控制不同；运行实例可原地替换过滤器。
    pub fn only_access_changed(&self, other: &Self) -> bool {
        let mut a = self.clone();
        let mut b = other.clone();
        a.access = AccessConfig::default();
        b.access = AccessConfig::default();
        a.load_err.clear();
        b.load_err.clear();
        a == b
    }
}

/// 加载后逐条补全默认值并校验；坏规则保持原样并记录 `loadErr`。
pub fn normalize_loaded(rules: &mut [Rule]) -> Vec<String> {
    let mut bad = Vec::new();
    for rule in rules.iter_mut() {
        let mut candidate = rule.clone();
        match candidate.validate() {
            Ok(()) => *rule = candidate,
            Err(error) => {
                rule.load_err = error.clone();
                let name = if rule.name.is_empty() {
                    rule.key.clone()
                } else {
                    rule.name.clone()
                };
                bad.push(format!("{name}: {error}"));
            }
        }
    }
    bad
}

/// 按网卡地址选择规则：空取第一个、数字取第 n 个、`前缀*`/`*后缀`，其余按简化正则。
pub fn select_ip(addrs: &[String], rule: &str) -> Result<String, String> {
    if addrs.is_empty() {
        return Err("网卡上没有可用的 IPv4 地址".into());
    }
    let rule = rule.trim();
    if rule.is_empty() {
        return Ok(addrs[0].clone());
    }
    if let Ok(n) = rule.parse::<usize>() {
        if n == 0 || n > addrs.len() {
            return Err(format!(
                "网卡只有 {} 个地址，无法选择第 {n} 个",
                addrs.len()
            ));
        }
        return Ok(addrs[n - 1].clone());
    }
    if let Some(prefix) = rule.strip_suffix('*') {
        if !prefix.contains([
            '*', '[', ']', '(', ')', '{', '}', '^', '$', '|', '+', '?', '\\',
        ]) {
            return addrs
                .iter()
                .find(|addr| addr.starts_with(prefix))
                .cloned()
                .ok_or_else(|| format!("没有以 {prefix} 开头的地址"));
        }
    }
    if let Some(suffix) = rule.strip_prefix('*') {
        if !suffix.contains([
            '*', '[', ']', '(', ')', '{', '}', '^', '$', '|', '+', '?', '\\',
        ]) {
            return addrs
                .iter()
                .find(|addr| addr.ends_with(suffix))
                .cloned()
                .ok_or_else(|| format!("没有以 {suffix} 结尾的地址"));
        }
    }
    for addr in addrs {
        if simple_regex(rule, addr) {
            return Ok(addr.clone());
        }
    }
    Err(format!("没有匹配 {rule:?} 的地址"))
}

/// 支持 `^`/`$` 锚点、`.` 通配、`\*` 字面量与 `.*` 的轻量正则，覆盖配置界面常用写法。
fn simple_regex(pattern: &str, text: &str) -> bool {
    let mut pattern = pattern;
    let anchored_start = pattern.starts_with('^');
    if anchored_start {
        pattern = &pattern[1..];
    }
    let anchored_end = pattern.ends_with('$') && !pattern.ends_with("\\$");
    if anchored_end {
        pattern = &pattern[..pattern.len() - 1];
    }
    let tokens = regex_tokens(pattern);
    if anchored_start && anchored_end {
        return match_tokens(&tokens, text.as_bytes(), 0, &mut vec![0; tokens.len() + 1]);
    }
    for offset in 0..=text.len() {
        let end = if anchored_end {
            text.len()
        } else {
            offset
                + text[offset..]
                    .char_indices()
                    .next_back()
                    .map(|(index, ch)| index + ch.len_utf8())
                    .unwrap_or(0)
        };
        for stop in offset..=end {
            if !text.is_char_boundary(stop) {
                continue;
            }
            if match_tokens(
                &tokens,
                &text.as_bytes()[offset..stop],
                0,
                &mut vec![0; tokens.len() + 1],
            ) {
                return true;
            }
        }
    }
    false
}

#[derive(Clone, Copy)]
enum Token {
    Literal(u8),
    Any,
    Star,
}

fn regex_tokens(pattern: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let mut bytes = pattern.bytes().peekable();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\\' => {
                if let Some(next) = bytes.next() {
                    out.push(Token::Literal(next));
                }
            }
            b'.' if bytes.peek() == Some(&b'*') => {
                bytes.next();
                out.push(Token::Star);
            }
            b'.' => out.push(Token::Any),
            other => out.push(Token::Literal(other)),
        }
    }
    out
}

fn match_tokens(tokens: &[Token], text: &[u8], pos: usize, memo: &mut [usize]) -> bool {
    if pos == tokens.len() {
        return text.is_empty();
    }
    if memo[pos] == 2 {
        return false;
    }
    memo[pos] = 2;
    let matched = match tokens[pos] {
        Token::Star => {
            (0..=text.len()).any(|skip| match_tokens(tokens, &text[skip..], pos + 1, memo))
        }
        Token::Any => !text.is_empty() && match_tokens(tokens, &text[1..], pos + 1, memo),
        Token::Literal(byte) => {
            !text.is_empty() && text[0] == byte && match_tokens(tokens, &text[1..], pos + 1, memo)
        }
    };
    if matched {
        memo[pos] = 1;
    }
    matched
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_normalizes_rule() {
        let mut rule = Rule {
            name: "  a  ".into(),
            use_global_servers: true,
            target_addresses: vec!["127.0.0.1:8080".into()],
            stun_servers: vec![" stun.example.com ".into(), "".into()],
            ..Rule::default()
        };
        rule.validate().unwrap();
        assert_eq!(rule.name, "a");
        assert_eq!(rule.protocol, PROTO_TCP4);
        assert_eq!(rule.bind.mode, BIND_IP);
        assert_eq!(rule.target_addresses, ["127.0.0.1"]);
        assert_eq!(rule.target_port, 8080);
        assert_eq!(rule.stun_servers, ["stun.example.com:3478"]);
        assert_eq!(rule.heartbeat_interval, 3000);
        assert_eq!(rule.stun_timeout, 3000);
        assert_eq!(rule.retry_interval, 3000);

        let bad = [
            Rule {
                use_global_servers: true,
                target_addresses: vec!["x".into()],
                target_port: 1,
                ..Rule::default()
            },
            Rule {
                name: "a".into(),
                protocol: "tcp6".into(),
                use_global_servers: true,
                target_addresses: vec!["x".into()],
                target_port: 1,
                ..Rule::default()
            },
            Rule {
                name: "a".into(),
                use_global_servers: true,
                ..Rule::default()
            },
            Rule {
                name: "a".into(),
                use_global_servers: true,
                disable_forward: true,
                ..Rule::default()
            },
            Rule {
                name: "a".into(),
                target_addresses: vec!["x".into()],
                target_port: 1,
                ..Rule::default()
            },
            Rule {
                name: "a".into(),
                use_global_servers: true,
                target_addresses: vec!["x".into()],
                target_port: 1,
                script_enable: true,
                ..Rule::default()
            },
            Rule {
                name: "a".into(),
                use_global_servers: true,
                target_addresses: vec!["x".into()],
                target_port: 1,
                bind: Bind {
                    mode: BIND_IP.into(),
                    ip: "::1".into(),
                    ..Bind::default()
                },
                ..Rule::default()
            },
        ];
        for (index, rule) in bad.iter().enumerate() {
            let mut rule = rule.clone();
            assert!(rule.validate().is_err(), "第 {index} 个非法规则应报错");
        }
    }

    #[test]
    fn loads_defaults_for_incomplete_rules() {
        let mut rules = vec![Rule {
            key: "r1".into(),
            name: "r1".into(),
            enable: true,
            use_global_servers: true,
            target_addresses: vec![" 127.0.0.1:9 ".into()],
            ..Rule::default()
        }];
        let bad = normalize_loaded(&mut rules);
        assert!(bad.is_empty(), "{bad:?}");
        assert_eq!(rules[0].heartbeat_interval, 3000);
        assert_eq!(rules[0].target_addresses, ["127.0.0.1"]);
        assert_eq!(rules[0].target_port, 9);

        let mut rules = vec![Rule {
            key: "bad".into(),
            name: "bad".into(),
            heartbeat_interval: 100,
            stun_servers: vec!["stun.example.com".into()],
            target_addresses: vec![" 127.0.0.1:9 ".into()],
            target_port: 9,
            ..Rule::default()
        }];
        let bad = normalize_loaded(&mut rules);
        assert_eq!(bad.len(), 1);
        assert_eq!(rules[0].heartbeat_interval, 100);
        assert_eq!(rules[0].target_addresses, [" 127.0.0.1:9 "]);
        assert!(!rules[0].load_err.is_empty());
    }

    #[test]
    fn selects_interface_ip() {
        let addrs = ["192.168.1.5", "10.0.0.24", "100.64.3.1"].map(str::to_owned);
        for (rule, want) in [
            ("", "192.168.1.5"),
            ("2", "10.0.0.24"),
            ("100*", "100.64.3.1"),
            ("*24", "10.0.0.24"),
            (r"^10\.0\.", "10.0.0.24"),
        ] {
            assert_eq!(select_ip(&addrs, rule).unwrap(), want, "select_ip({rule})");
        }
        for rule in ["4", "0", "172*", "*99", "("] {
            assert!(select_ip(&addrs, rule).is_err(), "select_ip({rule})");
        }
    }

    #[test]
    fn migrates_webhook_both_once() {
        let own = WebhookConfig {
            enable: true,
            url: "http://own.invalid/".into(),
            ..WebhookConfig::default()
        };
        let mut cfg = FileConfig {
            rules: vec![
                Rule {
                    use_global_webhook: true,
                    webhook: own.clone(),
                    ..Rule::default()
                },
                Rule {
                    webhook: own,
                    ..Rule::default()
                },
            ],
            ..FileConfig::default()
        };
        cfg.migrate_webhook_both();
        assert!(!cfg.rules[0].webhook.enable);
        assert!(cfg.rules[1].webhook.enable);
        cfg.rules[0].webhook.enable = true;
        cfg.migrate_webhook_both();
        assert!(cfg.rules[0].webhook.enable);
    }

    #[test]
    fn access_mirror_converts_to_iplist_access() {
        let mut access = AccessConfig {
            ip_mode: gately_iplist::MODE_WHITELIST.into(),
            ip_list: vec![" 10.0.0.0/8 ".into(), "".into()],
            ip_sets: vec!["a".into(), " a ".into()],
            ..AccessConfig::default()
        };
        access.normalize().unwrap();
        assert_eq!(access.ip_list, ["10.0.0.0/8"]);
        assert_eq!(access.ip_sets, ["a"]);
        let converted = access.to_access();
        assert!(converted.compile().is_some());
        let value = serde_json::to_string(&access).unwrap();
        assert!(value.contains("\"ipMode\""));
        assert!(value.contains("\"ipDenyList\""));
    }
}
