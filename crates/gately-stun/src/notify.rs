//! 地址变化通知：已通知记录、Webhook 调用、脚本执行与 test-hook 返回结构。

use crate::config::{Rule, Settings, WebhookConfig};
use gately_events::{publish_notice, Notice};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const SAMPLE_ADDR: &str = "203.0.113.10:34567";
const SECRET_MASK: &str = "********";

/// 按规则 key 记录最近一次全部通知成功的「地址|通知目标指纹」。
pub struct NotifiedStore {
    path: PathBuf,
    inner: Mutex<HashMap<String, String>>,
}

impl NotifiedStore {
    pub fn load(dir: impl AsRef<Path>) -> Self {
        let path = dir.as_ref().join("stun-notified.json");
        let map = fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<HashMap<String, String>>(&bytes).ok())
            .unwrap_or_default();
        Self {
            path,
            inner: Mutex::new(map),
        }
    }

    pub fn get(&self, key: &str) -> String {
        self.inner
            .lock()
            .map(|map| map.get(key).cloned().unwrap_or_default())
            .unwrap_or_default()
    }

    pub fn set(&self, key: &str, mark: String) {
        let changed = {
            let mut map = match self.inner.lock() {
                Ok(map) => map,
                Err(_) => return,
            };
            if map.get(key) == Some(&mark) {
                return;
            }
            map.insert(key.to_owned(), mark);
            true
        };
        if changed {
            self.save();
        }
    }

    pub fn prune(&self, keys: &[String]) {
        let changed = {
            let mut map = match self.inner.lock() {
                Ok(map) => map,
                Err(_) => return,
            };
            let before = map.len();
            map.retain(|key, _| keys.iter().any(|live| live == key));
            map.len() != before
        };
        if changed {
            self.save();
        }
    }

    fn save(&self) {
        let map = match self.inner.lock() {
            Ok(map) => map,
            Err(_) => return,
        };
        let Ok(bytes) = serde_json::to_vec(&*map) else {
            return;
        };
        let tmp = self.path.with_extension("json.tmp");
        if fs::write(&tmp, bytes).is_ok() {
            let _ = fs::rename(&tmp, &self.path);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedHook {
    pub global: bool,
    pub config: WebhookConfig,
}

/// 全局与自有 Webhook 互不排斥：两个都开时先调用全局。
pub fn webhooks(rule: &Rule, settings: &Settings) -> Vec<NamedHook> {
    let mut out = Vec::new();
    if rule.use_global_webhook && settings.webhook.enable {
        out.push(NamedHook {
            global: true,
            config: settings.webhook.clone(),
        });
    }
    if rule.webhook.enable {
        out.push(NamedHook {
            global: false,
            config: rule.webhook.clone(),
        });
    }
    out
}

/// 通知目标指纹：新增或修改 Webhook / 脚本后即使地址未变也通知一次。
pub fn notify_fingerprint(hooks: &[NamedHook], script_enable: bool, script: &str) -> String {
    let value = serde_json::json!({
        "hooks": hooks.iter().map(|hook| serde_json::json!({
            "global": hook.global,
            "url": hook.config.url,
            "method": hook.config.method,
            "headers": hook.config.headers,
            "body": hook.config.body,
            "successContent": hook.config.success_content,
        })).collect::<Vec<_>>(),
        "script": script_enable,
        "body": script,
    });
    let text = value.to_string();
    // FNV-1a 64 位短指纹：只用于判断通知目标是否变化，与 Go 的 SHA-256 前 8 字节用途一致。
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in text.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

pub fn notify_vars(rule_name: &str, addr: SocketAddr) -> HashMap<String, String> {
    let mut vars = HashMap::new();
    vars.insert("ruleName".into(), rule_name.to_owned());
    vars.insert("time".into(), time_text());
    vars.insert("ip".into(), addr.ip().to_string());
    vars.insert("port".into(), addr.port().to_string());
    vars.insert("ipAddr".into(), addr.to_string());
    vars
}

/// 发布 `stun.changed` 通知事件。
pub fn publish_changed(rule_name: &str, rule_key: &str, addr: SocketAddr) {
    let mut fields = HashMap::new();
    fields.insert("ipAddr".into(), addr.to_string());
    fields.insert("ip".into(), addr.ip().to_string());
    fields.insert("ruleKey".into(), rule_key.to_owned());
    publish_notice(Notice {
        typ: "stun.changed".into(),
        source: rule_name.to_owned(),
        level: "info".into(),
        title: format!("STUN 公网地址变化：{rule_name}"),
        message: format!("当前公网地址 {addr}"),
        fields,
        time: rfc3339_now(),
    });
}

/// 替换 `{name}` 与 `#{name}` 变量；`escape` 用于 URL 查询串。
pub fn render(template: &str, vars: &HashMap<String, String>, escape: bool) -> String {
    let bytes = template.as_bytes();
    let mut out = String::with_capacity(template.len());
    let mut index = 0;
    while index < bytes.len() {
        let hash = bytes[index] == b'#' && bytes.get(index + 1) == Some(&b'{');
        let brace = bytes[index] == b'{';
        if hash || brace {
            let start = if hash { index + 2 } else { index + 1 };
            if let Some(relative) = template[start..].find('}') {
                let end = start + relative;
                let name = &template[start..end];
                if let Some(value) = vars.get(name) {
                    if escape {
                        out.push_str(&percent_encode(value));
                    } else {
                        out.push_str(value);
                    }
                    index = end + 1;
                    continue;
                }
            }
        }
        let ch = template[index..].chars().next().unwrap();
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// 实际发送一次 Webhook；HTTPS 需要 TLS，当前实现返回明确错误。
pub fn send_webhook(
    config: &WebhookConfig,
    vars: &HashMap<String, String>,
) -> Result<String, String> {
    let method = {
        let trimmed = config.method.trim();
        if trimmed.is_empty() {
            "GET".to_owned()
        } else {
            trimmed.to_ascii_uppercase()
        }
    };
    let url = render(config.url.trim(), vars, true);
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| "暂不支持 HTTPS Webhook（需要 TLS 客户端）".to_string())?;
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let address = authority
        .to_socket_addrs()
        .map_err(|error| error.to_string())?
        .next()
        .ok_or_else(|| format!("无法解析 Webhook 主机 {authority}"))?;
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(5))
        .map_err(|error| error.to_string())?;
    let timeout = if config.timeout > 0 {
        Duration::from_millis(config.timeout as u64)
    } else {
        Duration::from_secs(60)
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let body = if method == "GET" || config.body.is_empty() {
        String::new()
    } else {
        render(&config.body, vars, false)
    };
    let mut request = format!(
        "{method} {} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n",
        if path.is_empty() { "/" } else { path }
    );
    for header in &config.headers {
        let Some((key, value)) = header.split_once(':') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() {
            continue;
        }
        request.push_str(&format!(
            "{}: {}\r\n",
            key,
            render(value.trim(), vars, false)
        ));
    }
    if !body.is_empty()
        && !config.headers.iter().any(|h| {
            h.split_once(':')
                .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case("content-type"))
        })
    {
        request.push_str("Content-Type: application/json\r\n");
    }
    request.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    request.push_str(&body);
    stream
        .write_all(request.as_bytes())
        .map_err(|error| error.to_string())?;

    let mut reader = BufReader::new(stream);
    let mut headers = String::new();
    loop {
        let mut line = String::new();
        if reader
            .read_line(&mut line)
            .map_err(|error| error.to_string())?
            == 0
        {
            return Err("Webhook 未返回响应".into());
        }
        headers.push_str(&line);
        if line == "\r\n" || line == "\n" {
            break;
        }
    }
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status) {
        return Err(format!("Webhook 返回状态码 {status}"));
    }
    let mut response = Vec::new();
    reader
        .read_to_end(&mut response)
        .map_err(|error| error.to_string())?;
    let text = String::from_utf8_lossy(&response).into_owned();
    if !config.success_content.is_empty()
        && !config
            .success_content
            .iter()
            .any(|needle| text.contains(needle))
    {
        return Err("Webhook 响应内容不符合成功条件".into());
    }
    Ok(text)
}

/// 执行用户脚本，变量通过环境变量传入。
pub fn run_script(script: &str, vars: &HashMap<String, String>) -> Result<String, String> {
    let mut command = if cfg!(windows) {
        let mut command = Command::new("cmd");
        command.args(["/C", script]);
        command
    } else {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        command
    };
    command.envs(vars);
    let output = command.output().map_err(|error| error.to_string())?;
    let text = String::from_utf8_lossy(&output.stdout)
        .chars()
        .take(2000)
        .collect::<String>();
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr)
            .chars()
            .take(500)
            .collect::<String>();
        return Err(format!(
            "脚本退出码 {:?} {text}{stderr}",
            output.status.code()
        ));
    }
    Ok(text)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HookVar {
    pub name: String,
    pub value: String,
    #[serde(skip_serializing_if = "is_false")]
    pub sample: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct WebhookTrial {
    pub ok: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    pub method: String,
    pub url: String,
    pub headers: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub body: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub status: u16,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub response: String,
    pub duration_ms: i64,
}

fn is_zero(value: &u16) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ScriptTrial {
    pub ok: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    pub exit_code: i32,
    pub output: String,
    #[serde(skip_serializing_if = "is_false")]
    pub truncated: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub timed_out: bool,
    pub duration_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct HookResult {
    pub vars: Vec<HookVar>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_stun_rules: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook: Option<WebhookTrial>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script: Option<ScriptTrial>,
}

pub const HOOK_VAR_ORDER: &[&str] = &["ruleName", "ipAddr", "ip", "port", "time"];

pub fn hook_vars(vars: &HashMap<String, String>, samples: &[&str]) -> Vec<HookVar> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for name in HOOK_VAR_ORDER {
        if let Some(value) = vars.get(*name) {
            out.push(HookVar {
                name: (*name).to_owned(),
                value: value.clone(),
                sample: samples.contains(name),
            });
            seen.insert(*name);
        }
    }
    let mut rest: Vec<&String> = vars
        .keys()
        .filter(|key| !seen.contains(key.as_str()))
        .collect();
    rest.sort_unstable();
    for name in rest {
        out.push(HookVar {
            name: name.clone(),
            value: vars[name].clone(),
            sample: samples.contains(&name.as_str()),
        });
    }
    out
}

pub fn try_webhook(config: &WebhookConfig, vars: &HashMap<String, String>) -> WebhookTrial {
    let start = Instant::now();
    let rendered_url = render(config.url.trim(), vars, true);
    let rendered_body = render(&config.body, vars, false);
    let result = send_webhook(config, vars);
    WebhookTrial {
        ok: result.is_ok(),
        error: result.as_ref().err().cloned().unwrap_or_default(),
        method: if config.method.trim().is_empty() {
            "GET".into()
        } else {
            config.method.to_ascii_uppercase()
        },
        url: rendered_url,
        headers: config
            .headers
            .iter()
            .map(|header| render(header, vars, false))
            .collect(),
        body: rendered_body,
        status: 0,
        response: result.unwrap_or_default(),
        duration_ms: start.elapsed().as_millis() as i64,
    }
}

pub fn try_script(script: &str, vars: &HashMap<String, String>) -> ScriptTrial {
    let start = Instant::now();
    let output = run_script(script, vars);
    ScriptTrial {
        ok: output.is_ok(),
        error: output.as_ref().err().cloned().unwrap_or_default(),
        exit_code: output.as_ref().err().map(|_| -1).unwrap_or(0),
        output: output.unwrap_or_default(),
        truncated: false,
        timed_out: false,
        duration_ms: start.elapsed().as_millis() as i64,
    }
}

/// Webhook/脚本变量 `time` 的本地展示格式，与 Go `2006-01-02 15:04:05` 一致。
pub fn time_text() -> String {
    let stamp = rfc3339_now();
    format!("{} {}", &stamp[..10], stamp[11..19].replace('T', " "))
}

pub fn rfc3339_now() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0);
    rfc3339(millis)
}

fn rfc3339(millis: i64) -> String {
    let seconds = millis.div_euclid(1000);
    let fraction = millis.rem_euclid(1000);
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{fraction:03}Z",
        day_seconds / 3600,
        (day_seconds % 3600) / 60,
        day_seconds % 60
    )
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}

/// URL 或代理中携带的用户名密码不回显给前端。
pub fn mask_secret(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let Some((scheme, rest)) = text.split_once("://") else {
        return text.to_owned();
    };
    let Some((userinfo, host)) = rest.split_once('@') else {
        return text.to_owned();
    };
    let user = userinfo.split(':').next().unwrap_or("");
    format!("{scheme}://{user}:{SECRET_MASK}@{host}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn notified_store_persists_and_prunes() {
        let dir = std::env::temp_dir().join(format!("gately-stun-notified-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = NotifiedStore::load(&dir);
        assert!(store.get("k").is_empty());
        store.set("k", "mark".into());
        assert_eq!(NotifiedStore::load(&dir).get("k"), "mark");
        store.prune(&[]);
        assert!(NotifiedStore::load(&dir).get("k").is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn renders_variables_and_masks_secrets() {
        let mut vars = HashMap::new();
        vars.insert("ipAddr".into(), "203.0.113.10:34567".into());
        assert_eq!(render("{ipAddr}", &vars, true), "203.0.113.10%3A34567");
        assert_eq!(render("#{ipAddr}", &vars, false), "203.0.113.10:34567");
        assert_eq!(render("{missing}", &vars, false), "{missing}");
        assert_eq!(
            mask_secret("http://user:pass@example.com/hook"),
            "http://user:********@example.com/hook"
        );
        assert_eq!(
            mask_secret("http://example.com/hook"),
            "http://example.com/hook"
        );
    }

    #[test]
    fn fingerprint_follows_targets() {
        let hook = NamedHook {
            global: false,
            config: WebhookConfig {
                enable: true,
                url: "http://a.invalid/".into(),
                ..WebhookConfig::default()
            },
        };
        let first = notify_fingerprint(&[hook], false, "");
        let mut changed = vec![NamedHook {
            global: false,
            config: WebhookConfig {
                enable: true,
                url: "http://b.invalid/".into(),
                ..WebhookConfig::default()
            },
        }];
        assert_ne!(first, notify_fingerprint(&changed, false, ""));
        changed.clear();
        assert_ne!(first, notify_fingerprint(&changed, true, "echo hi"));
    }

    #[test]
    fn sends_local_webhook() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let hits = Arc::new(AtomicUsize::new(0));
        let sink = Arc::clone(&hits);
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = server.accept().unwrap();
            let mut buf = [0u8; 2048];
            let size = stream.read(&mut buf).unwrap();
            sink.fetch_add(1, Ordering::Relaxed);
            let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            stream.write_all(response).unwrap();
            assert!(String::from_utf8_lossy(&buf[..size]).contains("/?a=1"));
        });
        let config = WebhookConfig {
            enable: true,
            url: format!("http://{addr}/?a={{value}}"),
            method: "GET".into(),
            ..WebhookConfig::default()
        };
        let mut vars = HashMap::new();
        vars.insert("value".into(), "1".into());
        assert_eq!(send_webhook(&config, &vars).unwrap(), "ok");
        handle.join().unwrap();
        assert_eq!(hits.load(Ordering::Relaxed), 1);
    }
}
