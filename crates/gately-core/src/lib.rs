//! 全局设置与 Go 版 `internal/app/settings.go` 的语义。

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

const DEFAULT_LISTEN: &str = ":16680";
const DEFAULT_LOG_LINES: i32 = 2000;
const DEFAULT_LOG_FILE_MB: i32 = 2;
const DEFAULT_ACCESS_LOG_DAYS: i32 = 7;
const DEFAULT_ACCESS_LOG_MB: i32 = 32;
const DEFAULT_NET_TRAFFIC_DAYS: i32 = 90;
const DEFAULT_LOGIN_GLOBAL_LIMIT: i32 = 20;
const DEFAULT_CONFIRM_TIMEOUT: i32 = 90;
const DEFAULT_DENY_STATUS: i32 = 200;

/// Go `internal/app.Settings` 的 1:1 字段集合；JSON 名与 Go tag 一致。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    pub listen: String,
    #[serde(rename = "httpsListen")]
    pub https_listen: String,
    #[serde(rename = "forceHTTPS")]
    pub force_https: bool,
    pub safe_path: String,
    pub lan_only: bool,
    pub deny_mode: String,
    pub deny_status: i32,
    pub deny_page: String,
    #[serde(rename = "gatewaySSO")]
    pub gateway_sso: bool,
    pub disable_proxy_headers: bool,
    pub trusted_proxies: Vec<String>,
    #[serde(rename = "assumeProxyHttps")]
    pub assume_proxy_https: bool,
    pub max_login_failures: i32,
    pub lock_minutes: i32,
    pub login_global_limit: i32,
    pub confirm_timeout: i32,
    #[serde(rename = "apiToken", skip_serializing_if = "String::is_empty")]
    pub legacy_api_token: String,
    pub language: String,
    #[serde(rename = "uiLanguage", skip_serializing_if = "String::is_empty")]
    pub ui_language: String,
    pub server_name: String,
    #[serde(rename = "securityAck", skip_serializing_if = "String::is_empty")]
    pub security_ack: String,
    pub time_zone: String,
    pub dns_servers: Vec<String>,
    pub update_proxy: String,
    #[serde(rename = "githubToken", skip_serializing_if = "String::is_empty")]
    pub github_token: String,
    pub restrict_outbound: bool,
    pub disable_update_check: bool,
    pub log_level: String,
    pub log_lines: i32,
    pub disable_log_persist: bool,
    #[serde(rename = "logFileMB")]
    pub log_file_mb: i32,
    #[serde(rename = "accessLogDays")]
    pub access_log_days: i32,
    #[serde(rename = "accessLogMB")]
    pub access_log_mb: i32,
    pub disable_net_traffic: bool,
    pub net_traffic_days: i32,
    pub log_dir: String,
    pub gc_percent: i32,
    pub max_procs: i32,
    #[serde(default = "empty_third_login")]
    pub third_login: Value,
    pub disabled_modules: Vec<String>,
}

fn empty_third_login() -> Value {
    serde_json::json!({})
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            listen: DEFAULT_LISTEN.into(),
            https_listen: String::new(),
            force_https: false,
            safe_path: String::new(),
            lan_only: false,
            deny_mode: String::new(),
            deny_status: DEFAULT_DENY_STATUS,
            deny_page: String::new(),
            gateway_sso: false,
            disable_proxy_headers: false,
            trusted_proxies: Vec::new(),
            assume_proxy_https: false,
            max_login_failures: 0,
            lock_minutes: 0,
            login_global_limit: DEFAULT_LOGIN_GLOBAL_LIMIT,
            confirm_timeout: DEFAULT_CONFIRM_TIMEOUT,
            legacy_api_token: String::new(),
            language: "zh-CN".into(),
            ui_language: String::new(),
            server_name: String::new(),
            security_ack: String::new(),
            time_zone: String::new(),
            dns_servers: Vec::new(),
            update_proxy: String::new(),
            github_token: String::new(),
            restrict_outbound: false,
            disable_update_check: false,
            log_level: String::new(),
            log_lines: DEFAULT_LOG_LINES,
            disable_log_persist: false,
            log_file_mb: DEFAULT_LOG_FILE_MB,
            access_log_days: DEFAULT_ACCESS_LOG_DAYS,
            access_log_mb: DEFAULT_ACCESS_LOG_MB,
            disable_net_traffic: false,
            net_traffic_days: DEFAULT_NET_TRAFFIC_DAYS,
            log_dir: String::new(),
            gc_percent: 0,
            max_procs: 0,
            third_login: empty_third_login(),
            disabled_modules: Vec::new(),
        }
    }
}

impl Settings {
    /// 与 Go 的 `normalize()` 对齐：默认值、去空白、去重排序。
    pub fn normalize(&mut self) {
        if self.listen.trim().is_empty() {
            self.listen = DEFAULT_LISTEN.into();
        } else {
            self.listen = self.listen.trim().to_string();
        }
        self.https_listen = self.https_listen.trim().to_string();
        if self.log_lines <= 0 {
            self.log_lines = DEFAULT_LOG_LINES;
        }
        self.safe_path = self.safe_path.trim().to_string();
        if !self.safe_path.is_empty() && !self.safe_path.starts_with('/') {
            self.safe_path.insert(0, '/');
        }
        while self.safe_path.ends_with('/') {
            self.safe_path.pop();
        }
        self.deny_mode = self.deny_mode.trim().to_lowercase();
        if self.deny_status == 0
            || (self.deny_mode != "custom" && !valid_deny_status(self.deny_status))
        {
            self.deny_status = DEFAULT_DENY_STATUS;
        }
        trim_nonempty(&mut self.trusted_proxies);
        trim_nonempty(&mut self.dns_servers);
        self.update_proxy = self.update_proxy.trim().to_string();
        self.log_level = self.log_level.trim().to_lowercase();
        self.log_dir = self.log_dir.trim().to_string();
        self.language = self.language.trim().to_string();
        if self.language.is_empty() {
            self.language = "zh-CN".into();
        }
        normalize_simple_lang(&mut self.ui_language);
        self.server_name = self.server_name.trim().to_string();
        self.github_token = self.github_token.trim().to_string();
        normalize_list(&mut self.disabled_modules);
        if self.confirm_timeout < 0 {
            self.confirm_timeout = -1;
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if !valid_server_name(&self.server_name) {
            return Err(ConfigError("服务器名称无效".into()));
        }
        if !valid_listen(&self.listen) {
            return Err(ConfigError(format!("无效监听地址: {}", self.listen)));
        }
        if !self.https_listen.is_empty() {
            if !valid_listen(&self.https_listen) {
                return Err(ConfigError(format!(
                    "无效 HTTPS 监听地址: {}",
                    self.https_listen
                )));
            }
            if self.https_listen == self.listen {
                return Err(ConfigError("HTTPS 与 HTTP 监听地址不能相同".into()));
            }
        }
        if !self.trusted_proxies.iter().all(|value| valid_prefix(value)) {
            return Err(ConfigError("可信代理地址无效".into()));
        }
        if self.force_https && self.https_listen.is_empty() {
            return Err(ConfigError("强制 HTTPS 需要先设置 HTTPS 监听地址".into()));
        }
        if !self.safe_path.is_empty() && normalize_safe_path(&self.safe_path).is_none() {
            return Err(ConfigError(format!("无效安全入口路径: {}", self.safe_path)));
        }
        if !matches!(
            self.deny_mode.as_str(),
            "" | "notfound" | "blank" | "close" | "drop" | "custom"
        ) {
            return Err(ConfigError(format!(
                "未授权访问的响应方式 {} 无效",
                self.deny_mode
            )));
        }
        if !valid_deny_status(self.deny_status) {
            return Err(ConfigError(format!(
                "自定义页面的状态码 {} 无效",
                self.deny_status
            )));
        }
        if self.deny_page.len() > 64 * 1024 {
            return Err(ConfigError("自定义页面不能超过 64 KB".into()));
        }
        if !(0..=100).contains(&self.max_login_failures) {
            return Err(ConfigError("连续登录失败上限应在 1~100 之间".into()));
        }
        if !(0..=7 * 24 * 60).contains(&self.lock_minutes) {
            return Err(ConfigError("锁定时长应在 1 分钟到 7 天之间".into()));
        }
        if self.login_global_limit > 10_000 {
            return Err(ConfigError("陌生来源的失败预算不能超过 10000".into()));
        }
        if self.confirm_timeout > 0 && !(30..=600).contains(&self.confirm_timeout) {
            return Err(ConfigError("配置变更的确认时限应在 30~600 秒之间".into()));
        }
        if !self.dns_servers.iter().all(|value| valid_dns_server(value)) {
            return Err(ConfigError("自定义 DNS 服务器无效".into()));
        }
        if !self.update_proxy.is_empty() && !valid_proxy_url(&self.update_proxy) {
            return Err(ConfigError("更新代理地址无效".into()));
        }
        if !self.log_level.is_empty()
            && !matches!(self.log_level.as_str(), "debug" | "info" | "warn" | "error")
        {
            return Err(ConfigError(
                "日志级别无效，可选 debug、info、warn、error".into(),
            ));
        }
        if self.log_lines > 20_000 {
            return Err(ConfigError("日志条数不能超过 20000".into()));
        }
        if !(0..=100).contains(&self.log_file_mb) {
            return Err(ConfigError("日志文件上限应在 1~100 MB 之间".into()));
        }
        if !(0..=3650).contains(&self.access_log_days) {
            return Err(ConfigError("访问日志保留天数应在 1~3650 之间".into()));
        }
        if self.access_log_mb != 0 && !(4..=(100 << 10)).contains(&self.access_log_mb) {
            return Err(ConfigError("访问日志总大小应在 4~102400 MB 之间".into()));
        }
        if !(0..=365).contains(&self.net_traffic_days) {
            return Err(ConfigError("网卡流量统计保留天数应在 1~365 之间".into()));
        }
        if self.log_dir.len() > 1024
            || (!self.log_dir.is_empty() && !Path::new(&self.log_dir).is_absolute())
        {
            return Err(ConfigError(
                "日志目录必须是绝对路径且不能超过 1024 字符".into(),
            ));
        }
        if !(0..=1000).contains(&self.gc_percent) || !(0..=1024).contains(&self.max_procs) {
            return Err(ConfigError("运行时参数超出范围".into()));
        }
        Ok(())
    }

    /// 对应 Go 的 `restartRequired(old, cur)`。
    pub fn restart_required(&self, other: &Self) -> bool {
        self.listen != other.listen
            || self.https_listen != other.https_listen
            || self.disabled_modules != other.disabled_modules
    }

    /// 管理界面 HTTPS 是否依赖 ssl 模块，对应 Go 的 `requiredBy("ssl")`。
    pub fn https_requires_ssl(&self) -> bool {
        !self.https_listen.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
pub struct GitHubTokenProvider {
    value: Arc<Mutex<String>>,
}

impl GitHubTokenProvider {
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            value: Arc::new(Mutex::new(value.into())),
        }
    }

    pub fn current(&self) -> String {
        self.value
            .lock()
            .map_or_else(|_| String::new(), |value| value.clone())
    }

    pub fn set(&self, value: impl Into<String>) {
        if let Ok(mut current) = self.value.lock() {
            *current = value.into();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// 与 Go 版一致的 safePath 覆盖规则：无效值忽略，前导/尾部斜杠统一去掉。
pub fn normalize_safe_path(value: &str) -> Option<String> {
    let mut v = value.trim().to_string();
    if v.len() < 4
        || v.starts_with("/api")
        || v.starts_with("/assets")
        || v.contains(char::is_whitespace)
        || v.contains('?')
        || v.contains('#')
    {
        return None;
    }
    while v.starts_with('/') {
        v.remove(0);
    }
    while v.ends_with('/') {
        v.pop();
    }
    if v.is_empty() {
        None
    } else {
        Some(format!("/{v}"))
    }
}

fn normalize_list(values: &mut Vec<String>) {
    let mut seen = HashSet::new();
    let normalized: Vec<String> = values
        .iter()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty() && seen.insert(value.clone()))
        .collect();
    *values = normalized;
    values.sort();
}

fn valid_listen(value: &str) -> bool {
    let Some((_, port)) = value.rsplit_once(':') else {
        return false;
    };
    port.parse::<u16>().is_ok_and(|port| port > 0)
}

fn trim_nonempty(values: &mut Vec<String>) {
    values.retain(|value| !value.trim().is_empty());
    for value in values.iter_mut() {
        *value = value.trim().to_string();
    }
}

fn normalize_simple_lang(value: &mut String) {
    *value = value.trim().to_string();
}

fn valid_server_name(value: &str) -> bool {
    value.chars().count() <= 64 && !value.chars().any(char::is_control)
}

fn valid_deny_status(status: i32) -> bool {
    matches!(status, 200 | 403 | 404 | 410 | 500 | 502 | 503)
}

fn valid_prefix(value: &str) -> bool {
    let value = value.trim();
    if value.parse::<IpAddr>().is_ok() {
        return true;
    }
    let Some((address, bits)) = value.split_once('/') else {
        return false;
    };
    let max = match address.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => 32,
        Ok(IpAddr::V6(_)) => 128,
        Err(_) => return false,
    };
    bits.parse::<u8>().is_ok_and(|bits| bits as u32 <= max)
}

fn valid_dns_server(value: &str) -> bool {
    let value = value.trim();
    if value.is_empty() {
        return false;
    }
    if value.starts_with("https://") {
        return value.len() > "https://".len();
    }
    if let Some(host) = value.strip_prefix("doh@") {
        return !host.is_empty();
    }
    if value.parse::<IpAddr>().is_ok() {
        return true;
    }
    let Some((host, port)) = value.rsplit_once(':') else {
        return false;
    };
    host.parse::<IpAddr>().is_ok() && port.parse::<u16>().is_ok_and(|port| port > 0)
}

fn valid_proxy_url(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    matches!(scheme, "http" | "https" | "socks5") && !rest.is_empty()
}

/// 与 Go `crypto/sha256`、`crypto/hmac` 和 `base64.RawURLEncoding` 对齐的共享实现。
pub mod crypto {
    const H0: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    #[inline]
    fn ch(x: u32, y: u32, z: u32) -> u32 {
        (x & y) ^ ((!x) & z)
    }

    #[inline]
    fn maj(x: u32, y: u32, z: u32) -> u32 {
        (x & y) ^ (x & z) ^ (y & z)
    }

    #[inline]
    fn big_sigma0(x: u32) -> u32 {
        x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
    }

    #[inline]
    fn big_sigma1(x: u32) -> u32 {
        x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
    }

    #[inline]
    fn small_sigma0(x: u32) -> u32 {
        x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
    }

    #[inline]
    fn small_sigma1(x: u32) -> u32 {
        x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
    }

    pub fn sha256(data: &[u8]) -> [u8; 32] {
        let mut message = data.to_vec();
        let bit_len = (data.len() as u64).wrapping_mul(8);
        message.push(0x80);
        while message.len() % 64 != 56 {
            message.push(0);
        }
        message.extend_from_slice(&bit_len.to_be_bytes());

        let mut state = H0;
        for chunk in message.as_chunks::<64>().0 {
            let mut words = [0u32; 64];
            for (i, word) in words[..16].iter_mut().enumerate() {
                *word = u32::from_be_bytes([
                    chunk[i * 4],
                    chunk[i * 4 + 1],
                    chunk[i * 4 + 2],
                    chunk[i * 4 + 3],
                ]);
            }
            for i in 16..64 {
                words[i] = words[i - 16]
                    .wrapping_add(small_sigma0(words[i - 15]))
                    .wrapping_add(words[i - 7])
                    .wrapping_add(small_sigma1(words[i - 2]));
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
            for i in 0..64 {
                let t1 = h
                    .wrapping_add(big_sigma1(e))
                    .wrapping_add(ch(e, f, g))
                    .wrapping_add(K[i])
                    .wrapping_add(words[i]);
                let t2 = big_sigma0(a).wrapping_add(maj(a, b, c));
                h = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            state[0] = state[0].wrapping_add(a);
            state[1] = state[1].wrapping_add(b);
            state[2] = state[2].wrapping_add(c);
            state[3] = state[3].wrapping_add(d);
            state[4] = state[4].wrapping_add(e);
            state[5] = state[5].wrapping_add(f);
            state[6] = state[6].wrapping_add(g);
            state[7] = state[7].wrapping_add(h);
        }

        let mut out = [0u8; 32];
        for (i, word) in state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn sha256_hex(data: &[u8]) -> String {
        let sum = sha256(data);
        let mut out = String::with_capacity(64);
        for byte in sum {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        let mut key = if key.len() > 64 {
            sha256(key).to_vec()
        } else {
            key.to_vec()
        };
        key.resize(64, 0);
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for (i, byte) in key.iter().enumerate() {
            ipad[i] ^= byte;
            opad[i] ^= byte;
        }
        let mut inner = Vec::with_capacity(64 + data.len());
        inner.extend_from_slice(&ipad);
        inner.extend_from_slice(data);
        let inner_hash = sha256(&inner);
        let mut outer = Vec::with_capacity(96);
        outer.extend_from_slice(&opad);
        outer.extend_from_slice(&inner_hash);
        sha256(&outer)
    }

    const SHA1_H0: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];

    pub fn sha1(data: &[u8]) -> [u8; 20] {
        let mut message = data.to_vec();
        let bit_len = (data.len() as u64).wrapping_mul(8);
        message.push(0x80);
        while message.len() % 64 != 56 {
            message.push(0);
        }
        message.extend_from_slice(&bit_len.to_be_bytes());

        let mut state = SHA1_H0;
        for chunk in message.as_chunks::<64>().0 {
            let mut words = [0u32; 80];
            for (i, word) in words[..16].iter_mut().enumerate() {
                *word = u32::from_be_bytes([
                    chunk[i * 4],
                    chunk[i * 4 + 1],
                    chunk[i * 4 + 2],
                    chunk[i * 4 + 3],
                ]);
            }
            for i in 16..80 {
                words[i] =
                    (words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = state;
            for (i, word) in words.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5a827999),
                    20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                    _ => (b ^ c ^ d, 0xca62c1d6),
                };
                let next = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(*word);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = next;
            }
            state[0] = state[0].wrapping_add(a);
            state[1] = state[1].wrapping_add(b);
            state[2] = state[2].wrapping_add(c);
            state[3] = state[3].wrapping_add(d);
            state[4] = state[4].wrapping_add(e);
        }

        let mut out = [0u8; 20];
        for (i, word) in state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
        let mut key = if key.len() > 64 {
            sha1(key).to_vec()
        } else {
            key.to_vec()
        };
        key.resize(64, 0);
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for (i, byte) in key.iter().enumerate() {
            ipad[i] ^= byte;
            opad[i] ^= byte;
        }
        let mut inner = Vec::with_capacity(64 + data.len());
        inner.extend_from_slice(&ipad);
        inner.extend_from_slice(data);
        let inner_hash = sha1(&inner);
        let mut outer = Vec::with_capacity(84);
        outer.extend_from_slice(&opad);
        outer.extend_from_slice(&inner_hash);
        sha1(&outer)
    }

    const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    pub fn base32_encode(data: &[u8]) -> String {
        let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
        let mut bits = 0u32;
        let mut count = 0u32;
        for byte in data {
            bits = (bits << 8) | *byte as u32;
            count += 8;
            while count >= 5 {
                count -= 5;
                out.push(B32[((bits >> count) & 31) as usize] as char);
            }
            bits &= (1u32 << count) - 1;
        }
        if count > 0 {
            out.push(B32[((bits << (5 - count)) & 31) as usize] as char);
        }
        out
    }

    pub fn base32_decode(value: &str) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(value.len() * 5 / 8);
        let mut bits = 0u32;
        let mut count = 0u32;
        for byte in value.bytes() {
            let digit = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'2'..=b'7' => byte - b'2' + 26,
                _ => return None,
            } as u32;
            bits = (bits << 5) | digit;
            count += 5;
            if count >= 8 {
                count -= 8;
                out.push((bits >> count) as u8);
                bits &= (1u32 << count) - 1;
            }
        }
        (bits == 0).then_some(out)
    }

    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    pub fn base64url_encode(data: &[u8]) -> String {
        let mut out = String::with_capacity((data.len() * 4).div_ceil(3));
        for chunk in data.chunks(3) {
            let a = chunk[0] as u32;
            let b = chunk.get(1).copied().unwrap_or(0) as u32;
            let c = chunk.get(2).copied().unwrap_or(0) as u32;
            let bits = (a << 16) | (b << 8) | c;
            out.push(B64[((bits >> 18) & 63) as usize] as char);
            out.push(B64[((bits >> 12) & 63) as usize] as char);
            if chunk.len() > 1 {
                out.push(B64[((bits >> 6) & 63) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(B64[(bits & 63) as usize] as char);
            }
        }
        out
    }

    pub fn base64url_decode(value: &str) -> Option<Vec<u8>> {
        let bytes = value.as_bytes();
        if bytes.len() % 4 == 1 {
            return None;
        }
        let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
        let mut bits = 0u32;
        let mut count = 0u32;
        for byte in bytes {
            let digit = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'-' => 62,
                b'_' => 63,
                _ => return None,
            } as u32;
            bits = (bits << 6) | digit;
            count += 6;
            if count >= 8 {
                count -= 8;
                out.push((bits >> count) as u8);
                bits &= (1u32 << count) - 1;
            }
        }
        Some(out)
    }

    pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (x, y) in a.iter().zip(b) {
            diff |= x ^ y;
        }
        diff == 0
    }

    #[cfg(test)]
    mod tests {
        use super::{
            base32_decode, base32_encode, base64url_decode, base64url_encode, hmac_sha1,
            hmac_sha256, sha1, sha256_hex,
        };

        #[test]
        fn sha256_known_vectors() {
            assert_eq!(
                sha256_hex(b"abc"),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            );
            assert_eq!(
                sha256_hex(b""),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            );
        }

        #[test]
        fn hmac_known_vector() {
            let mac = hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog");
            assert_eq!(
                mac.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
            );
        }

        #[test]
        fn raw_url_base64_round_trip() {
            for bytes in [
                b"".as_slice(),
                b"f".as_slice(),
                b"fo".as_slice(),
                b"foo".as_slice(),
                &[0xff, 0x00, 0x80, 0x7f, 0x01],
            ] {
                let encoded = base64url_encode(bytes);
                assert!(!encoded.contains('='));
                assert_eq!(base64url_decode(&encoded).as_deref(), Some(bytes));
            }
            assert_eq!(base64url_decode("a"), None);
            assert_eq!(base64url_decode("a+b"), None);
        }

        #[test]
        fn sha1_and_hmac_sha1_known_vectors() {
            let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
            assert_eq!(
                hex(&sha1(b"abc")),
                "a9993e364706816aba3e25717850c26c9cd0d89d"
            );
            assert_eq!(
                hex(&hmac_sha1(
                    b"key",
                    b"The quick brown fox jumps over the lazy dog"
                )),
                "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9"
            );
        }

        #[test]
        fn base32_round_trip() {
            for bytes in [
                b"".as_slice(),
                b"f".as_slice(),
                b"fo".as_slice(),
                b"foo".as_slice(),
                b"12345678901234567890".as_slice(),
            ] {
                let encoded = base32_encode(bytes);
                assert!(!encoded.contains('='));
                assert_eq!(base32_decode(&encoded).as_deref(), Some(bytes));
            }
            assert_eq!(base32_decode("MZXW6==="), None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{normalize_safe_path, valid_listen, GitHubTokenProvider, Settings};

    #[test]
    fn safe_path_rules_match_fork() {
        assert_eq!(
            normalize_safe_path("  /secret/path/ "),
            Some("/secret/path".into())
        );
        assert_eq!(normalize_safe_path("/api/admin"), None);
        assert_eq!(normalize_safe_path("abc"), None);
        assert_eq!(normalize_safe_path("/has space"), None);
    }

    #[test]
    fn settings_normalize_and_validate() {
        let mut settings = Settings {
            listen: String::new(),
            https_listen: ":16443".into(),
            safe_path: "/secret//".into(),
            disabled_modules: vec!["ftp".into(), "ftp".into(), " ".into()],
            ..Settings::default()
        };
        settings.normalize();
        assert_eq!(settings.listen, ":16680");
        assert_eq!(settings.safe_path, "/secret");
        assert_eq!(settings.disabled_modules, vec!["ftp"]);
        assert!(settings.validate().is_ok());
        assert!(settings.https_requires_ssl());

        settings.https_listen = ":16680".into();
        assert!(settings.validate().is_err());
    }

    #[test]
    fn restart_required_only_tracks_runtime_fields() {
        let old = Settings::default();
        let mut next = old.clone();
        next.github_token = "token".into();
        assert!(!old.restart_required(&next));
        next.listen = ":8080".into();
        assert!(old.restart_required(&next));
    }

    #[test]
    fn token_provider_reads_live_value() {
        let provider = GitHubTokenProvider::new("old");
        assert_eq!(provider.current(), "old");
        provider.set("new");
        assert_eq!(provider.current(), "new");
        assert!(valid_listen(":16680"));
    }

    #[test]
    fn settings_json_matches_go_field_names() {
        let json = r#"{
            "listen": ":18080",
            "httpsListen": ":18443",
            "forceHTTPS": true,
            "safePath": "/entry",
            "gatewaySSO": true,
            "assumeProxyHttps": true,
            "maxLoginFailures": 7,
            "lockMinutes": 15,
            "loginGlobalLimit": -1,
            "confirmTimeout": 120,
            "apiToken": "legacy",
            "uiLanguage": "en-US",
            "serverName": "nas",
            "securityAck": "entry,https",
            "logFileMB": 4,
            "accessLogMB": 64,
            "githubToken": "ghp_x",
            "thirdLogin": {"providers": []},
            "disabledModules": ["ftp"]
        }"#;
        let settings: Settings = serde_json::from_str(json).unwrap();
        assert_eq!(settings.https_listen, ":18443");
        assert!(settings.force_https);
        assert!(settings.gateway_sso);
        assert!(settings.assume_proxy_https);
        assert_eq!(settings.login_global_limit, -1);
        assert_eq!(settings.server_name, "nas");
        assert_eq!(
            settings.third_login["providers"].as_array().unwrap().len(),
            0
        );

        let encoded = serde_json::to_string(&settings).unwrap();
        for key in [
            "httpsListen",
            "forceHTTPS",
            "gatewaySSO",
            "assumeProxyHttps",
            "loginGlobalLimit",
            "uiLanguage",
            "serverName",
            "securityAck",
            "logFileMB",
            "accessLogMB",
            "githubToken",
            "thirdLogin",
        ] {
            assert!(
                encoded.contains(&format!("\"{key}\"")),
                "缺少 JSON 字段 {key}"
            );
        }
        let decoded: Settings = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, settings);
    }

    #[test]
    fn settings_normalize_matches_go_defaults() {
        let mut settings = Settings {
            confirm_timeout: -5,
            deny_mode: " CUSTOM ".into(),
            deny_status: 0,
            trusted_proxies: vec![" 10.0.0.1 ".into(), " ".into()],
            dns_servers: vec![" 1.1.1.1 ".into(), " ".into()],
            update_proxy: " socks5://127.0.0.1:1080 ".into(),
            log_level: " INFO ".into(),
            ui_language: " en ".into(),
            server_name: " nas ".into(),
            disabled_modules: vec!["ftp".into(), "ftp".into(), " ".into()],
            ..Settings::default()
        };
        settings.normalize();
        assert_eq!(settings.confirm_timeout, -1);
        assert_eq!(settings.deny_mode, "custom");
        assert_eq!(settings.deny_status, 200);
        assert_eq!(settings.trusted_proxies, vec!["10.0.0.1"]);
        assert_eq!(settings.dns_servers, vec!["1.1.1.1"]);
        assert_eq!(settings.update_proxy, "socks5://127.0.0.1:1080");
        assert_eq!(settings.log_level, "info");
        assert_eq!(settings.ui_language, "en");
        assert_eq!(settings.server_name, "nas");
        assert_eq!(settings.disabled_modules, vec!["ftp"]);
        assert_eq!(settings.login_global_limit, 20);
        assert_eq!(settings.log_lines, 2000);
        assert!(settings.validate().is_ok());
    }

    #[test]
    fn settings_validate_covers_go_bounds() {
        assert!(Settings {
            force_https: true,
            ..Settings::default()
        }
        .validate()
        .is_err());
        assert!(Settings {
            force_https: true,
            https_listen: ":18443".into(),
            ..Settings::default()
        }
        .validate()
        .is_ok());
        assert!(Settings {
            max_login_failures: 101,
            ..Settings::default()
        }
        .validate()
        .is_err());
        assert!(Settings {
            login_global_limit: 10_001,
            ..Settings::default()
        }
        .validate()
        .is_err());
        assert!(Settings {
            confirm_timeout: 29,
            ..Settings::default()
        }
        .validate()
        .is_err());
        assert!(Settings {
            log_level: "trace".into(),
            ..Settings::default()
        }
        .validate()
        .is_err());
        assert!(Settings {
            trusted_proxies: vec!["not-an-ip".into()],
            ..Settings::default()
        }
        .validate()
        .is_err());
        assert!(Settings {
            update_proxy: "ftp://proxy".into(),
            ..Settings::default()
        }
        .validate()
        .is_err());
    }
}
