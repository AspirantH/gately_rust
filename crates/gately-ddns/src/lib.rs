//! Go 版 `internal/modules/ddns` 的配置模型、任务 CRUD 与设置路由。
//!
//! 本阶段只实现配置持久化、校验、脱敏视图与任务增删改查，不启动真实同步线程，
//! 也不接入服务商注册、IP 探测或 Webhook 执行。

use gately_config::Store;
use gately_logbuf::LogBuffer;
use gately_module::{
    Env, Module as ModuleTrait, ModuleError, Request as HttpRequest, Response, Route, Runtime,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod netinterfaces;
mod providers;

use netinterfaces::list as list_net_interfaces;
use providers::{list as list_providers, supports_delete, DEFAULT_IPV4_URLS, DEFAULT_IPV6_URLS};

pub const ID: &str = "ddns";
pub const TITLE: &str = "动态域名";

/// API 输出中替代真实密钥的占位符，回传时沿用旧值。
pub const SECRET_MASK: &str = "********";

const MIN_INTERVAL: i32 = 30;
const DEFAULT_INTERVAL: i32 = 300;
const DEFAULT_HTTP_TIMEOUT: i32 = 20;
const MAX_GROUP_LEN: usize = 64;
const MAX_BATCH: usize = 500;

/// Go 版 `dnsprovider` 注册的全部服务商名称；静态列表避免引入 registry 依赖。
pub const PROVIDERS: &[&str] = &[
    "alidns",
    "aliesa",
    "baiducloud",
    "bunny",
    "callback",
    "cloudflare",
    "cloudns",
    "desec",
    "dnsla",
    "dnspod",
    "dnspodcom",
    "duckdns",
    "dynadot",
    "dyndns2",
    "dynv6",
    "edgeone",
    "eranet",
    "gandi",
    "gcore",
    "godaddy",
    "hipmdnsmgr",
    "huaweicloud",
    "namecheap",
    "namecom",
    "namesilo",
    "nowcn",
    "ns1",
    "ovh",
    "porkbun",
    "rainyun",
    "route53",
    "spaceship",
    "tencentcloud",
    "tnethk",
    "trafficroute",
    "vercel",
];

const VAR_IPV4: &str = "{ipv4Addr}";
const VAR_IPV6: &str = "{ipv6Addr}";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DdnsError(pub String);

impl DdnsError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for DdnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DdnsError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    pub enable: bool,
    /// 删除记录或任务时同时从服务商删除解析的默认值。
    pub delete_remote: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable: true,
            delete_remote: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Source {
    pub enable: bool,
    #[serde(rename = "type")]
    pub r#type: String,
    pub urls: Vec<String>,
    pub interface: String,
    pub regex: String,
    pub command: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Credentials {
    pub id: String,
    pub secret: String,
    pub extra: HashMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WebhookConfig {
    pub enable: bool,
    pub url: String,
    pub method: String,
    pub headers: Vec<String>,
    pub body: String,
    pub success_content: Vec<String>,
    pub timeout: i32,
    pub insecure_skip_verify: bool,
    pub proxy: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Record {
    pub key: String,
    pub enable: bool,
    pub zone: String,
    pub sub: String,
    #[serde(rename = "type")]
    pub r#type: String,
    pub value: String,
    pub ttl: i32,
    pub line: String,
    pub remark: String,
    pub group: String,
}

impl Default for Record {
    fn default() -> Self {
        Self {
            key: String::new(),
            enable: true,
            zone: String::new(),
            sub: String::new(),
            r#type: String::new(),
            value: String::new(),
            ttl: 600,
            line: String::new(),
            remark: String::new(),
            group: String::new(),
        }
    }
}

impl Record {
    fn validate_mut(&mut self) -> Result<(), DdnsError> {
        self.group = normalize_group(&self.group)?;
        self.zone = self.zone.trim().trim_matches('.').trim().to_lowercase();
        self.sub = self.sub.trim().to_lowercase();
        self.r#type = self.r#type.trim().to_uppercase();
        self.value = self.value.trim().to_string();
        if self.sub.is_empty() {
            self.sub = "@".into();
        }
        if !valid_zone(&self.zone) {
            return Err(DdnsError::new(format!("主域名 {:?} 无效", self.zone)));
        }
        if !valid_sub(&self.sub) {
            return Err(DdnsError::new(format!("主机记录 {:?} 无效", self.sub)));
        }
        if !matches!(self.r#type.as_str(), "A" | "AAAA" | "CNAME" | "TXT") {
            return Err(DdnsError::new(format!(
                "不支持的记录类型 {:?}",
                self.r#type
            )));
        }
        if self.value.is_empty() {
            self.value = match self.r#type.as_str() {
                "A" => VAR_IPV4.into(),
                "AAAA" => VAR_IPV6.into(),
                _ => return Err(DdnsError::new("记录值不能为空")),
            };
        }
        if self.ttl < 0 {
            return Err(DdnsError::new("TTL 不能为负数"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Task {
    pub key: String,
    pub name: String,
    pub enable: bool,
    pub group: String,
    pub ipv4: Source,
    pub ipv6: Source,
    pub provider: String,
    pub credentials: Credentials,
    pub records: Vec<Record>,
    pub interval: i32,
    pub force_interval: i32,
    pub http_timeout: i32,
    pub webhook: WebhookConfig,
    pub remark: String,
}

impl Default for Task {
    fn default() -> Self {
        Self {
            key: String::new(),
            name: String::new(),
            enable: true,
            group: String::new(),
            ipv4: Source::default(),
            ipv6: Source::default(),
            provider: String::new(),
            credentials: Credentials::default(),
            records: Vec::new(),
            interval: DEFAULT_INTERVAL,
            force_interval: 0,
            http_timeout: DEFAULT_HTTP_TIMEOUT,
            webhook: WebhookConfig::default(),
            remark: String::new(),
        }
    }
}

impl Task {
    /// 校验并补全默认值；与 Go `Task.Validate` 的本阶段等价部分一致。
    pub fn validate_mut(&mut self) -> Result<(), DdnsError> {
        self.name = self.name.trim().to_string();
        self.group = normalize_group(&self.group)?;
        if !PROVIDERS.contains(&self.provider.as_str()) {
            return Err(DdnsError::new(format!(
                "不支持的 DNS 服务商 {:?}",
                self.provider
            )));
        }
        if self.interval == 0 {
            self.interval = DEFAULT_INTERVAL;
        }
        if self.interval < MIN_INTERVAL {
            return Err(DdnsError::new(format!(
                "检查周期不能小于 {MIN_INTERVAL} 秒"
            )));
        }
        if self.force_interval < 0 || self.http_timeout < 0 {
            return Err(DdnsError::new("周期与超时不能为负数"));
        }
        if self.http_timeout == 0 {
            self.http_timeout = DEFAULT_HTTP_TIMEOUT;
        }
        if self.records.is_empty() {
            return Err(DdnsError::new("至少添加一条记录"));
        }
        for record in &mut self.records {
            record.validate_mut()?;
        }
        assign_record_keys(&mut self.records);
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct FileConfig {
    pub settings: Settings,
    pub tasks: Vec<Task>,
}

/// 对应 Go `TaskState`，无 runner 时各项为空或零值。
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskState {
    pub ipv4: String,
    pub ipv6: String,
    pub ip_error: String,
    pub last_run: String,
    pub next_run: String,
    pub running: bool,
    pub records: BTreeMap<String, Value>,
    pub webhook_at: String,
    pub webhook_ok: bool,
}

/// 把任务序列化为 JSON 对象，脱敏凭据并插入缺省 `state`。
pub fn task_view(task: &Task) -> Value {
    task_view_with_state(task, None)
}

fn task_view_with_state(task: &Task, state: Option<&TaskState>) -> Value {
    let mut value = serde_json::to_value(task).unwrap_or(Value::Null);
    if let Some(object) = value.as_object_mut() {
        if let Some(credentials) = object.get_mut("credentials").and_then(Value::as_object_mut) {
            if let Some(secret) = credentials.get("secret").and_then(Value::as_str) {
                if !secret.trim().is_empty() {
                    credentials.insert("secret".into(), Value::String(SECRET_MASK.into()));
                }
            }
        }
        let state = state.cloned().unwrap_or_default();
        object.insert(
            "state".into(),
            serde_json::to_value(state).unwrap_or(Value::Null),
        );
    }
    value
}

fn normalize_group(group: &str) -> Result<String, DdnsError> {
    let group = group.trim();
    if group.chars().count() > MAX_GROUP_LEN {
        return Err(DdnsError::new(format!(
            "分组名称不能超过 {MAX_GROUP_LEN} 个字符"
        )));
    }
    Ok(group.to_string())
}

fn valid_zone(zone: &str) -> bool {
    let mut parts = zone.split('.');
    let first = match parts.next() {
        Some(part) if !part.is_empty() => part,
        _ => return false,
    };
    let mut count = 1;
    let valid_label = |label: &str| {
        !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    if !valid_label(first) {
        return false;
    }
    for part in parts {
        count += 1;
        if !valid_label(part) {
            return false;
        }
    }
    count >= 2
}

fn valid_sub(sub: &str) -> bool {
    if sub == "@" || sub == "*" {
        return true;
    }
    let chars: Vec<char> = sub.chars().collect();
    if chars.is_empty() {
        return false;
    }
    let valid_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '*' | '-');
    let first = chars[0];
    if !(first.is_ascii_alphanumeric() || matches!(first, '_' | '*')) {
        return false;
    }
    if chars.len() == 1 {
        return true;
    }
    let last = chars[chars.len() - 1];
    (last.is_ascii_alphanumeric() || last == '_') && chars.iter().all(|c| valid_char(*c))
}

fn assign_record_keys(records: &mut [Record]) {
    let mut used: HashSet<String> = records
        .iter()
        .filter(|record| !record.key.is_empty())
        .map(|record| record.key.clone())
        .collect();
    let mut seen: HashSet<String> = HashSet::new();
    for (index, record) in records.iter_mut().enumerate() {
        if !record.key.is_empty() && seen.insert(record.key.clone()) {
            continue;
        }
        let mut key = format!("r{}", index + 1);
        while used.contains(&key) {
            key.push('_');
        }
        used.insert(key.clone());
        seen.insert(key.clone());
        record.key = key;
    }
}

fn keep_secret(old: &str, updated: &mut String) {
    if updated == SECRET_MASK {
        *updated = old.to_string();
    }
}

fn format_rfc3339(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |value| value.as_secs());
    let days = (seconds / 86_400) as i64;
    let (year, month, day) = civil_from_days(days);
    let second_of_day = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        second_of_day / 3600,
        (second_of_day % 3600) / 60,
        second_of_day % 60,
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    (year, month as u32, day as u32)
}

#[derive(Default)]
struct ModuleState {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    settings: Settings,
    tasks: Vec<Task>,
    task_states: HashMap<String, TaskState>,
    seq: u64,
    cancel: Arc<AtomicBool>,
    started: bool,
    stopped: bool,
}

pub struct Module {
    state: Arc<Mutex<ModuleState>>,
}

impl Default for Module {
    fn default() -> Self {
        Self::new()
    }
}

impl Module {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(ModuleState::default())),
        }
    }

    /// 供宿主查询本阶段维护的生命周期状态。
    pub fn is_started(&self) -> bool {
        Self::lock(&self.state).started
    }

    /// 供宿主查询本阶段维护的生命周期状态。
    pub fn is_stopped(&self) -> bool {
        Self::lock(&self.state).stopped
    }

    /// 返回 `init` 保存的日志缓冲。
    pub fn logs(&self) -> Option<Arc<LogBuffer>> {
        Self::lock(&self.state).logs.clone()
    }

    fn lock(state: &Arc<Mutex<ModuleState>>) -> std::sync::MutexGuard<'_, ModuleState> {
        state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn save_locked(state: &ModuleState) -> Result<(), String> {
        let store = state
            .store
            .as_ref()
            .ok_or_else(|| "配置存储未初始化".to_string())?;
        let config = FileConfig {
            settings: state.settings.clone(),
            tasks: state.tasks.clone(),
        };
        let value = serde_json::to_value(&config).map_err(|error| error.to_string())?;
        let text = format!(
            "{}\n",
            serde_json::to_string_pretty(&value).map_err(|error| error.to_string())?
        );
        store
            .save_raw(ID, text.as_bytes())
            .map_err(|error| error.to_string())
    }

    fn new_key(state: &mut ModuleState) -> String {
        state.seq = state.seq.wrapping_add(1);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        format!("{:012x}", stamp ^ state.seq)
    }

    fn batch_keys(keys: &[String]) -> Result<Vec<String>, String> {
        if keys.len() > MAX_BATCH * 2 {
            return Err(format!("一次最多操作 {MAX_BATCH} 个条目"));
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for key in keys {
            if !key.is_empty() && seen.insert(key.clone()) {
                out.push(key.clone());
            }
        }
        if out.is_empty() {
            return Err("请选择要操作的条目".into());
        }
        if out.len() > MAX_BATCH {
            return Err(format!("一次最多操作 {MAX_BATCH} 个条目"));
        }
        Ok(out)
    }

    fn view_locked(state: &ModuleState, task: &Task) -> Value {
        task_view_with_state(task, state.task_states.get(&task.key))
    }

    fn view_for_key(state: &ModuleState, key: &str) -> Value {
        state
            .tasks
            .iter()
            .find(|task| task.key == key)
            .map(|task| Self::view_locked(state, task))
            .unwrap_or(Value::Null)
    }

    fn handle_providers(&self) -> Response {
        json_response(json!(list_providers()))
    }

    fn handle_defaults(&self) -> Response {
        json_response(json!({
            "ipv4URLs": DEFAULT_IPV4_URLS,
            "ipv6URLs": DEFAULT_IPV6_URLS,
        }))
    }

    fn handle_netinterfaces(&self) -> Response {
        match list_net_interfaces() {
            Ok(interfaces) => json_response(json!(interfaces)),
            Err(error) => json_error(500, format!("读取网卡失败: {error}")),
        }
    }

    fn handle_list(&self) -> Response {
        let state = Self::lock(&self.state);
        let views = state
            .tasks
            .iter()
            .map(|task| Self::view_locked(&state, task))
            .collect::<Vec<_>>();
        json_response(Value::Array(views))
    }

    fn handle_create(&self, request: &HttpRequest) -> Response {
        let mut task: Task = match parse_body(request) {
            Ok(task) => task,
            Err(response) => return response,
        };
        task.key.clear();
        if let Err(error) = task.validate_mut() {
            return json_error(400, error.0);
        }
        let mut state = Self::lock(&self.state);
        let key = Self::new_key(&mut state);
        task.key = key.clone();
        let at = state.tasks.len();
        state.tasks.push(task);
        if let Err(error) = Self::save_locked(&state) {
            state.tasks.remove(at);
            return json_error(500, format!("保存失败: {error}"));
        }
        let view = Self::view_for_key(&state, &key);
        json_response(view)
    }

    fn handle_copy(&self, request: &HttpRequest, source_key: &str) -> Response {
        let mut task: Task = match parse_body(request) {
            Ok(task) => task,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = state.tasks.iter().position(|item| item.key == source_key) else {
            return json_error(404, "条目不存在");
        };
        let source = state.tasks[position].clone();
        keep_secret(&source.credentials.secret, &mut task.credentials.secret);
        task.key.clear();
        if let Err(error) = task.validate_mut() {
            return json_error(400, error.0);
        }
        let key = Self::new_key(&mut state);
        task.key = key.clone();
        state.tasks.insert(position + 1, task);
        if let Err(error) = Self::save_locked(&state) {
            state.tasks.remove(position + 1);
            return json_error(500, format!("保存失败: {error}"));
        }
        let view = Self::view_for_key(&state, &key);
        json_response(view)
    }

    fn handle_update(&self, request: &HttpRequest, key: &str) -> Response {
        let mut task: Task = match parse_body(request) {
            Ok(task) => task,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = state.tasks.iter().position(|item| item.key == key) else {
            return json_error(404, "条目不存在");
        };
        let old = state.tasks[position].clone();
        keep_secret(&old.credentials.secret, &mut task.credentials.secret);
        task.key = key.to_string();
        if let Err(error) = task.validate_mut() {
            return json_error(400, error.0);
        }
        state.tasks[position] = task;
        if let Err(error) = Self::save_locked(&state) {
            state.tasks[position] = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(Self::view_locked(&state, &state.tasks[position]))
    }

    fn handle_records_layout(&self, request: &HttpRequest, key: &str) -> Response {
        #[derive(Deserialize)]
        struct Layout {
            key: String,
            group: String,
        }
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            records: Vec<Layout>,
        }
        let mut body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        for layout in &mut body.records {
            let group = match normalize_group(&layout.group) {
                Ok(group) => group,
                Err(error) => return json_error(400, error.0),
            };
            layout.group = group;
        }

        let mut state = Self::lock(&self.state);
        let Some(position) = state.tasks.iter().position(|task| task.key == key) else {
            return json_error(404, "条目不存在");
        };
        let old = state.tasks[position].clone();
        if body.records.len() != old.records.len() {
            return json_error(400, "排序列表与条目数量不一致");
        }
        let mut by_key: HashMap<String, Record> = old
            .records
            .iter()
            .cloned()
            .map(|record| (record.key.clone(), record))
            .collect();
        let mut records = Vec::with_capacity(body.records.len());
        for layout in body.records {
            let Some(mut record) = by_key.remove(&layout.key) else {
                return json_error(400, format!("排序列表包含未知或重复条目 {}", layout.key));
            };
            record.group = layout.group;
            records.push(record);
        }
        state.tasks[position].records = records;
        if let Err(error) = Self::save_locked(&state) {
            state.tasks[position] = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        // 记录顺序与分组只影响展示，不重启任务，也不触发服务商同步。
        json_response(Self::view_locked(&state, &state.tasks[position]))
    }

    fn handle_delete_record(&self, rec: &str, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let Some(position) = state.tasks.iter().position(|task| task.key == key) else {
            return json_error(404, "条目不存在");
        };
        let old = state.tasks[position].clone();
        let mut updated = old.clone();
        updated.records.retain(|record| record.key != rec);
        if updated.records.len() == old.records.len() {
            return json_error(404, "记录不存在");
        }
        if updated.records.is_empty() {
            return json_error(400, "任务至少保留一条记录，如需全部删除请删除任务");
        }
        if let Err(error) = updated.validate_mut() {
            return json_error(400, error.0);
        }
        state.tasks[position] = updated;
        if let Err(error) = Self::save_locked(&state) {
            state.tasks[position] = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(Self::view_locked(&state, &state.tasks[position]))
    }

    fn handle_sync(&self, request: &HttpRequest, key: &str) -> Response {
        let force = query_flag(request, "force");
        let mut state = Self::lock(&self.state);
        let Some(task) = state.tasks.iter().find(|task| task.key == key) else {
            return json_error(404, "条目不存在");
        };
        if !state.settings.enable || !task.enable {
            return json_error(400, "任务未运行");
        }
        let interval = task.interval;
        let label = if task.name.trim().is_empty() {
            task.provider.clone()
        } else {
            task.name.clone()
        };
        let now = SystemTime::now();
        let next = now
            .checked_add(Duration::from_secs(u64::try_from(interval).unwrap_or(0)))
            .unwrap_or(now);
        state.task_states.insert(
            key.to_string(),
            TaskState {
                last_run: format_rfc3339(now),
                next_run: format_rfc3339(next),
                running: false,
                records: BTreeMap::new(),
                ..TaskState::default()
            },
        );
        let logs = state.logs.clone();
        if let Some(logs) = logs {
            logs.push(
                "info",
                ID,
                format!(
                    "任务 {label} 请求同步（本地降级，force={}）",
                    u8::from(force)
                ),
            );
        }
        // 本地降级：不调用任何服务商网络；真实 provider 同步协议待后续任务实现。
        json_response(json!({"ok": true}))
    }

    fn handle_remote_delete(&self, request: &HttpRequest, key: &str) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            records: Vec<String>,
            task: Option<Task>,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let state = Self::lock(&self.state);
        let Some(task) = state.tasks.iter().find(|task| task.key == key) else {
            return json_error(404, "条目不存在");
        };
        let stored = task.clone();
        if let Some(mut candidate) = body.task {
            candidate.key = key.to_string();
            keep_secret(
                &stored.credentials.secret,
                &mut candidate.credentials.secret,
            );
            if let Err(error) = candidate.validate_mut() {
                return json_error(400, error.0);
            }
        }
        if !supports_delete(&stored.provider) {
            return json_error(400, "该 DNS 服务商不支持删除解析记录");
        }
        let known: HashSet<&str> = stored
            .records
            .iter()
            .map(|record| record.key.as_str())
            .collect();
        for record in &body.records {
            if !known.contains(record.as_str()) {
                return json_error(400, format!("记录 {record} 不存在"));
            }
        }
        // Rust 尚无 provider 删除协议：此处不调用网络、不修改配置或运行状态，也不伪造删除结果。
        // 真实删除协议待后续任务实现。
        json_error(502, "DNS 服务商删除协议尚未实现")
    }

    fn handle_remove(&self, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let Some(position) = state.tasks.iter().position(|item| item.key == key) else {
            return json_error(404, "条目不存在");
        };
        let old = state.tasks.clone();
        state.tasks.remove(position);
        if let Err(error) = Self::save_locked(&state) {
            state.tasks = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        state.task_states.remove(key);
        json_response(json!({"ok": true}))
    }

    fn handle_enable(&self, request: &HttpRequest, key: &str) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            enable: bool,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(task) = state.tasks.iter_mut().find(|task| task.key == key) else {
            return json_error(404, "条目不存在");
        };
        let previous = task.enable;
        task.enable = body.enable;
        if let Err(error) = Self::save_locked(&state) {
            if let Some(task) = state.tasks.iter_mut().find(|task| task.key == key) {
                task.enable = previous;
            }
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_order(&self, request: &HttpRequest) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            keys: Vec<String>,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        if body.keys.len() != state.tasks.len() {
            return json_error(400, "排序列表与条目数量不一致");
        }
        let mut seen = HashSet::new();
        let mut reordered = Vec::with_capacity(body.keys.len());
        for key in &body.keys {
            let Some(task) = state.tasks.iter().find(|task| &task.key == key) else {
                return json_error(400, format!("排序列表包含未知或重复条目 {key}"));
            };
            if !seen.insert(key) {
                return json_error(400, format!("排序列表包含未知或重复条目 {key}"));
            }
            reordered.push(task.clone());
        }
        let old = state.tasks.clone();
        state.tasks = reordered;
        if let Err(error) = Self::save_locked(&state) {
            state.tasks = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_batch_enable(&self, request: &HttpRequest) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            keys: Vec<String>,
            #[serde(default)]
            enable: bool,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let keys = match Self::batch_keys(&body.keys) {
            Ok(keys) => keys,
            Err(error) => return json_error(400, error),
        };
        let mut state = Self::lock(&self.state);
        for key in &keys {
            if !state.tasks.iter().any(|task| &task.key == key) {
                return json_error(404, format!("条目 {key} 不存在"));
            }
        }
        let mut changed = 0usize;
        for task in &mut state.tasks {
            if keys.contains(&task.key) && task.enable != body.enable {
                task.enable = body.enable;
                changed += 1;
            }
        }
        let old = state.tasks.clone();
        if changed > 0 {
            if let Err(error) = Self::save_locked(&state) {
                state.tasks = old;
                return json_error(500, format!("保存失败: {error}"));
            }
        }
        json_response(json!({"changed": changed}))
    }

    fn handle_batch_delete(&self, request: &HttpRequest) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            keys: Vec<String>,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let keys = match Self::batch_keys(&body.keys) {
            Ok(keys) => keys,
            Err(error) => return json_error(400, error),
        };
        let mut state = Self::lock(&self.state);
        for key in &keys {
            if !state.tasks.iter().any(|task| &task.key == key) {
                return json_error(404, format!("条目 {key} 不存在"));
            }
        }
        let drop: HashSet<&String> = keys.iter().collect();
        let old = state.tasks.clone();
        state.tasks.retain(|task| !drop.contains(&task.key));
        if let Err(error) = Self::save_locked(&state) {
            state.tasks = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        for key in &keys {
            state.task_states.remove(key);
        }
        json_response(json!({"deleted": keys.len()}))
    }

    fn handle_group(&self, request: &HttpRequest) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            keys: Vec<String>,
            #[serde(default)]
            group: String,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let keys = match Self::batch_keys(&body.keys) {
            Ok(keys) => keys,
            Err(error) => return json_error(400, error),
        };
        let group = match normalize_group(&body.group) {
            Ok(group) => group,
            Err(error) => return json_error(400, error.0),
        };
        let mut state = Self::lock(&self.state);
        for key in &keys {
            if !state.tasks.iter().any(|task| &task.key == key) {
                return json_error(404, format!("条目 {key} 不存在"));
            }
        }
        let old = state.tasks.clone();
        for task in &mut state.tasks {
            if keys.contains(&task.key) {
                task.group = group.clone();
            }
        }
        if let Err(error) = Self::save_locked(&state) {
            state.tasks = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_secrets(&self, key: &str) -> Response {
        let state = Self::lock(&self.state);
        let Some(task) = state.tasks.iter().find(|task| task.key == key) else {
            return json_error(404, "条目不存在");
        };
        json_response(json!({"secret": task.credentials.secret}))
    }

    fn handle_settings(&self, request: &HttpRequest) -> Response {
        if request.method.eq_ignore_ascii_case("GET") {
            let state = Self::lock(&self.state);
            return json_response(serde_json::to_value(&state.settings).unwrap_or(Value::Null));
        }
        let settings: Settings = match parse_body(request) {
            Ok(settings) => settings,
            Err(response) => return response,
        };
        // `deleteRemote` 只是默认值开关；`enable` 变化本阶段也只更新状态，不启动线程。
        let mut state = Self::lock(&self.state);
        let old = state.settings.clone();
        state.settings = settings.clone();
        if let Err(error) = Self::save_locked(&state) {
            state.settings = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(serde_json::to_value(&settings).unwrap_or(Value::Null))
    }
}

impl ModuleTrait for Module {
    fn id(&self) -> &'static str {
        ID
    }

    fn title(&self) -> &'static str {
        TITLE
    }

    fn init(&mut self, env: &Env) -> Result<(), ModuleError> {
        let store = Store::open(&env.config_dir)
            .map_err(|error| ModuleError(error.to_string()))?
            .with_history(30);
        let bytes = store
            .load_or_empty(ID)
            .map_err(|error| ModuleError(error.to_string()))?;
        let mut config = serde_json::from_slice::<FileConfig>(&bytes).unwrap_or_default();
        for task in &mut config.tasks {
            let _ = task.validate_mut();
        }
        let mut state = Self::lock(&self.state);
        state.store = Some(store);
        state.logs = Some(Arc::clone(&env.logs));
        state.settings = config.settings;
        state.tasks = config.tasks;
        Ok(())
    }

    fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError> {
        if runtime.is_cancelled() {
            return Err(ModuleError("runtime cancelled".into()));
        }
        let mut state = Self::lock(&self.state);
        state.cancel.store(false, Ordering::Relaxed);
        state.started = true;
        state.stopped = false;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let mut state = Self::lock(&self.state);
        state.cancel.store(true, Ordering::Relaxed);
        state.started = false;
        state.stopped = true;
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        vec![
            Route::new("GET", "tasks"),
            Route::new("POST", "tasks"),
            Route::new("PUT", "tasks/{key}"),
            Route::new("DELETE", "tasks/{key}"),
            Route::new("POST", "tasks/{key}/copy"),
            Route::new("PUT", "tasks/{key}/enable"),
            Route::new("PUT", "tasks-order"),
            Route::new("PUT", "tasks-enable"),
            Route::new("POST", "tasks-delete"),
            Route::new("PUT", "tasks-group"),
            Route::new("GET", "tasks/{key}/secrets"),
            Route::new("POST", "tasks/{key}/sync"),
            Route::new("DELETE", "tasks/{key}/records/{rec}"),
            Route::new("POST", "tasks/{key}/remote-delete"),
            Route::new("PUT", "tasks/{key}/records-layout"),
            Route::new("GET", "providers"),
            Route::new("GET", "defaults"),
            Route::new("GET", "netinterfaces"),
            Route::new("GET", "settings"),
            Route::new("PUT", "settings"),
        ]
    }

    fn handle(&self, request: &HttpRequest) -> Option<Response> {
        let path = request.path.strip_prefix("/api/ddns")?;
        let method = request.method.to_ascii_uppercase();
        let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (method.as_str(), segments.as_slice()) {
            ("GET", ["providers"]) => Some(self.handle_providers()),
            ("GET", ["defaults"]) => Some(self.handle_defaults()),
            ("GET", ["netinterfaces"]) => Some(self.handle_netinterfaces()),
            ("GET", ["tasks"]) => Some(self.handle_list()),
            ("POST", ["tasks"]) => Some(self.handle_create(request)),
            ("PUT", ["tasks-order"]) => Some(self.handle_order(request)),
            ("PUT", ["tasks-enable"]) => Some(self.handle_batch_enable(request)),
            ("POST", ["tasks-delete"]) => Some(self.handle_batch_delete(request)),
            ("PUT", ["tasks-group"]) => Some(self.handle_group(request)),
            ("GET", ["settings"]) => Some(self.handle_settings(request)),
            ("PUT", ["settings"]) => Some(self.handle_settings(request)),
            ("POST", ["tasks", key, "copy"]) => {
                Some(self.handle_copy(request, key_or_param(request, key)))
            }
            ("GET", ["tasks", key, "secrets"]) => {
                Some(self.handle_secrets(key_or_param(request, key)))
            }
            ("PUT", ["tasks", key, "enable"]) => {
                Some(self.handle_enable(request, key_or_param(request, key)))
            }
            ("PUT", ["tasks", "records-layout"]) if request.param("key").is_some() => {
                Some(self.handle_records_layout(request, request.param("key").unwrap_or_default()))
            }
            ("PUT", ["tasks", key]) => {
                Some(self.handle_update(request, key_or_param(request, key)))
            }
            ("DELETE", ["tasks", key]) => Some(self.handle_remove(key_or_param(request, key))),
            ("POST", ["tasks", key, "sync"]) => {
                Some(self.handle_sync(request, key_or_param(request, key)))
            }
            ("DELETE", ["tasks", key, "records", rec]) => {
                Some(self.handle_delete_record(rec, key_or_param(request, key)))
            }
            ("POST", ["tasks", key, "remote-delete"]) => {
                Some(self.handle_remote_delete(request, key_or_param(request, key)))
            }
            ("PUT", ["tasks", key, "records-layout"]) => {
                Some(self.handle_records_layout(request, key_or_param(request, key)))
            }
            // 兼容传输层把 key 放进 params、路径中只保留动作名的调用方式。
            ("POST", ["tasks", "sync"]) if request.param("key").is_some() => {
                Some(self.handle_sync(request, request.param("key").unwrap_or_default()))
            }
            ("DELETE", ["tasks", "records", rec]) if request.param("key").is_some() => {
                Some(self.handle_delete_record(rec, request.param("key").unwrap_or_default()))
            }
            ("POST", ["tasks", "remote-delete"]) if request.param("key").is_some() => {
                Some(self.handle_remote_delete(request, request.param("key").unwrap_or_default()))
            }
            ("POST", ["tasks", "copy"]) if request.param("key").is_some() => {
                Some(self.handle_copy(request, request.param("key").unwrap_or_default()))
            }
            ("GET", ["tasks", "secrets"]) if request.param("key").is_some() => {
                Some(self.handle_secrets(request.param("key").unwrap_or_default()))
            }
            _ => None,
        }
    }
}

fn key_or_param<'a>(request: &'a HttpRequest, key: &'a str) -> &'a str {
    request
        .param("key")
        .filter(|value| !value.is_empty())
        .unwrap_or(key)
}

fn query_flag(request: &HttpRequest, name: &str) -> bool {
    request.query.split('&').any(|pair| {
        let mut parts = pair.splitn(2, '=');
        parts.next() == Some(name) && parts.next() == Some("1")
    })
}

fn json_response(value: Value) -> Response {
    Response::json(200, value.to_string())
}

fn json_error(status: u16, message: impl Into<String>) -> Response {
    Response::json(status, json!({"error": message.into()}).to_string())
}

fn parse_body<T: DeserializeOwned>(request: &HttpRequest) -> Result<T, Response> {
    if request.body.is_empty() {
        return Err(json_error(400, "请求体不能为空"));
    }
    serde_json::from_slice(&request.body).map_err(|error| json_error(400, error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn temp_dir() -> std::path::PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gately-ddns-{}-{stamp}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn request(method: &str, path: &str, body: Value, params: Vec<(&str, &str)>) -> HttpRequest {
        let mut request = HttpRequest::new(method, path);
        request.body = serde_json::to_vec(&body).unwrap();
        request.params = params
            .into_iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        request
    }

    fn body(response: &Response) -> Value {
        serde_json::from_slice(&response.body).unwrap()
    }

    fn init_module(dir: &Path) -> Module {
        let env = Env::new(dir, Arc::new(LogBuffer::new(200)));
        let mut module = Module::new();
        module.init(&env).unwrap();
        module
    }

    fn task_body(name: &str) -> Value {
        json!({
            "name": name,
            "enable": false,
            "provider": "cloudflare",
            "credentials": {"id": "key-id", "secret": "s3cr3t"},
            "records": [{"zone": "Example.COM.", "sub": "", "type": "a", "value": ""}],
            "interval": 0,
            "forceInterval": 0,
            "httpTimeout": 0
        })
    }

    fn create_task(module: &Module, name: &str) -> String {
        create_task_with_body(module, task_body(name))
    }

    fn create_task_with_body(module: &Module, task: Value) -> String {
        let response = module
            .handle(&request("POST", "/api/ddns/tasks", task, Vec::new()))
            .unwrap();
        assert_eq!(response.status, 200);
        body(&response)["key"].as_str().unwrap().to_string()
    }

    fn task_record_keys(module: &Module, key: &str) -> Vec<String> {
        let list = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        let task = body(&list)
            .as_array()
            .unwrap()
            .iter()
            .find(|task| task["key"] == key)
            .unwrap()
            .clone();
        task["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|record| record["key"].as_str().unwrap().to_string())
            .collect()
    }

    fn rfc3339_unix(value: &str) -> i64 {
        let value = value.strip_suffix('Z').expect("时间应为 UTC");
        let (date, time) = value.split_once('T').expect("时间格式无效");
        let mut date = date.split('-');
        let year = date.next().unwrap().parse::<i64>().unwrap();
        let month = date.next().unwrap().parse::<i64>().unwrap();
        let day = date.next().unwrap().parse::<i64>().unwrap();
        let mut time = time.split(':');
        let hour = time.next().unwrap().parse::<i64>().unwrap();
        let minute = time.next().unwrap().parse::<i64>().unwrap();
        let second = time.next().unwrap().parse::<i64>().unwrap();
        let adjusted_year = year - i64::from(month <= 2);
        let era = if adjusted_year >= 0 {
            adjusted_year
        } else {
            adjusted_year - 399
        } / 400;
        let yoe = adjusted_year - era * 400;
        let adjusted_month = month + if month > 2 { -3 } else { 9 };
        let doy = (153 * adjusted_month + 2) / 5 + day - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        days * 86_400 + hour * 3600 + minute * 60 + second
    }

    #[test]
    fn validate_mut_normalizes_records_and_defaults() {
        let mut task = Task {
            provider: "cloudflare".into(),
            records: vec![
                Record {
                    zone: "Example.COM.".into(),
                    r#type: "a".into(),
                    ..Record::default()
                },
                Record {
                    key: "r1".into(),
                    zone: "example.net".into(),
                    sub: "WWW".into(),
                    r#type: "txt".into(),
                    value: "hello".into(),
                    ..Record::default()
                },
            ],
            interval: 0,
            http_timeout: 0,
            ..Task::default()
        };
        task.validate_mut().unwrap();
        assert_eq!(task.interval, DEFAULT_INTERVAL);
        assert_eq!(task.http_timeout, DEFAULT_HTTP_TIMEOUT);
        assert_eq!(task.records[0].key, "r1_");
        assert_eq!(task.records[0].zone, "example.com");
        assert_eq!(task.records[0].sub, "@");
        assert_eq!(task.records[0].r#type, "A");
        assert_eq!(task.records[0].value, VAR_IPV4);
        assert_eq!(task.records[1].key, "r1");
        assert_eq!(task.records[1].sub, "www");

        let mut bad: Task = serde_json::from_value(json!({
            "provider": "cloudflare",
            "interval": 10,
            "records": [{"zone": "example.com", "type": "A"}]
        }))
        .unwrap();
        assert!(bad.validate_mut().is_err());
        let mut bad_provider: Task = serde_json::from_value(task_body("bad")).unwrap();
        bad_provider.provider = "unknown".into();
        assert!(bad_provider.validate_mut().is_err());
    }

    #[test]
    fn init_starts_stops_and_persists_config() {
        let dir = temp_dir();
        let mut module = init_module(&dir);
        assert_eq!(module.id(), ID);
        assert_eq!(module.title(), TITLE);
        let routes = module.routes();
        assert_eq!(routes.len(), 20);
        for path in ["providers", "defaults", "netinterfaces"] {
            assert!(routes
                .iter()
                .any(|route| route.method == "GET" && route.path == path));
        }
        assert!(!module.is_started());
        assert!(!module.is_stopped());
        assert!(module.logs().is_some());

        let list = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(body(&list), json!([]));

        let key = create_task(&module, "first");
        let text = std::fs::read_to_string(dir.join("ddns.json")).unwrap();
        let persisted: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(persisted["tasks"][0]["key"], key);
        assert_eq!(persisted["tasks"][0]["interval"], DEFAULT_INTERVAL);
        assert_eq!(persisted["tasks"][0]["records"][0]["key"], "r1");

        module.start(&Runtime::new()).unwrap();
        assert!(module.is_started());
        module.stop().unwrap();
        assert!(module.is_stopped());
        assert!(!module.is_started());

        let cancelled = Runtime::new();
        cancelled.cancel();
        assert!(module.start(&cancelled).is_err());

        let reloaded = init_module(&dir);
        let list = reloaded
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(body(&list).as_array().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn task_crud_flow() {
        let dir = temp_dir();
        let module = init_module(&dir);
        let first = create_task(&module, "first");

        let list = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(body(&list)[0]["name"], "first");
        assert_eq!(body(&list)[0]["credentials"]["secret"], SECRET_MASK);
        assert_eq!(
            body(&list)[0]["state"],
            json!({
                "ipv4": "",
                "ipv6": "",
                "ipError": "",
                "lastRun": "",
                "nextRun": "",
                "running": false,
                "records": {},
                "webhookAt": "",
                "webhookOk": false
            })
        );

        let mut update = task_body("renamed");
        update["credentials"]["secret"] = json!(SECRET_MASK);
        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{first}"),
                update,
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(body(&response)["name"], "renamed");
        assert_eq!(body(&response)["key"], first);

        let mut copy = task_body("copied");
        copy["credentials"]["secret"] = json!(SECRET_MASK);
        let response = module
            .handle(&request(
                "POST",
                &format!("/api/ddns/tasks/{first}/copy"),
                copy,
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let copied = body(&response)["key"].as_str().unwrap().to_string();
        assert_ne!(copied, first);
        assert_eq!(body(&response)["credentials"]["secret"], SECRET_MASK);

        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{first}/enable"),
                json!({"enable": true}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let list = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(body(&list)[0]["enable"], true);
        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{first}/enable"),
                json!({"enable": false}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);

        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/tasks-order",
                json!({"keys": [&copied, &first]}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let list = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(body(&list)[0]["key"], copied);
        assert_eq!(body(&list)[1]["key"], first);

        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/tasks-enable",
                json!({"keys": [&first, &copied, &first], "enable": true}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(body(&response)["changed"], 2);

        let response = module
            .handle(&request(
                "POST",
                "/api/ddns/tasks-delete",
                json!({"keys": [&copied]}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(body(&response)["deleted"], 1);

        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/tasks-group",
                json!({"keys": [&first], "group": "生产"}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let list = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(body(&list)[0]["group"], "生产");

        let response = module
            .handle(&request(
                "DELETE",
                &format!("/api/ddns/tasks/{first}"),
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let list = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(body(&list), json!([]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn secrets_are_masked_in_views_and_plain_in_secrets_route() {
        let dir = temp_dir();
        let mut module = init_module(&dir);
        let key = create_task(&module, "secret");

        let secrets = module
            .handle(&request(
                "GET",
                &format!("/api/ddns/tasks/{key}/secrets"),
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(body(&secrets), json!({"secret": "s3cr3t"}));

        let mut blank = task_body("blank");
        blank["credentials"]["secret"] = json!("   ");
        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{key}"),
                blank,
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(body(&response)["credentials"]["secret"], "   ");
        let secrets = module
            .handle(&request(
                "GET",
                &format!("/api/ddns/tasks/{key}/secrets"),
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(body(&secrets), json!({"secret": "   "}));

        // 传输层把 key 放入 params 时也能找到条目。
        let secrets = module
            .handle(&request(
                "GET",
                "/api/ddns/tasks/secrets",
                json!({}),
                vec![("key", key.as_str())],
            ))
            .unwrap();
        assert_eq!(body(&secrets), json!({"secret": "   "}));

        let runtime = Runtime::new();
        module.start(&runtime).unwrap();
        module.stop().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_put_get_persists() {
        let dir = temp_dir();
        let module = init_module(&dir);
        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/settings",
                json!({"enable": false, "deleteRemote": true}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(
            body(&response),
            json!({"enable": false, "deleteRemote": true})
        );

        let response = module
            .handle(&request("GET", "/api/ddns/settings", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(
            body(&response),
            json!({"enable": false, "deleteRemote": true})
        );

        let text = std::fs::read_to_string(dir.join("ddns.json")).unwrap();
        let persisted: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(persisted["settings"]["deleteRemote"], true);

        let reloaded = init_module(&dir);
        let response = reloaded
            .handle(&request("GET", "/api/ddns/settings", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(
            body(&response),
            json!({"enable": false, "deleteRemote": true})
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn errors_return_400_or_404() {
        let dir = temp_dir();
        let module = init_module(&dir);
        let key = create_task(&module, "first");

        let response = module
            .handle(&request(
                "GET",
                "/api/ddns/tasks/missing/secrets",
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 404);

        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/tasks/missing",
                task_body("x"),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 404);

        let mut empty = request("POST", "/api/ddns/tasks", json!({}), Vec::new());
        empty.body.clear();
        assert_eq!(module.handle(&empty).unwrap().status, 400);

        let mut bad_interval = task_body("bad");
        bad_interval["interval"] = json!(10);
        let response = module
            .handle(&request(
                "POST",
                "/api/ddns/tasks",
                bad_interval,
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let many: Vec<String> = (0..MAX_BATCH + 1)
            .map(|index| format!("k{index}"))
            .collect();
        let response = module
            .handle(&request(
                "POST",
                "/api/ddns/tasks-delete",
                json!({"keys": many}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let response = module
            .handle(&request(
                "POST",
                "/api/ddns/tasks-delete",
                json!({"keys": []}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/tasks-order",
                json!({"keys": ["missing"]}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/tasks-order",
                json!({"keys": [&key, &key]}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);
        assert!(module
            .handle(&request("GET", "/api/unknown", json!({}), Vec::new()))
            .is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn providers_route_matches_go_registration_metadata() {
        let module = Module::new();
        let response = module
            .handle(&request(
                "GET",
                "/api/ddns/providers",
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let providers = body(&response).as_array().unwrap().clone();
        assert_eq!(providers.len(), 36);

        let names = providers
            .iter()
            .map(|provider| provider["name"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(names, PROVIDERS);
        assert!(names.windows(2).all(|pair| pair[0] < pair[1]));

        let by_name = providers
            .iter()
            .map(|provider| (provider["name"].as_str().unwrap(), provider))
            .collect::<HashMap<_, _>>();
        assert_eq!(
            by_name["alidns"],
            &json!({
                "name": "alidns",
                "title": "阿里云 DNS",
                "idLabel": "AccessKey ID",
                "secretLabel": "AccessKey Secret",
                "supportsLine": true,
                "docUrl": "https://ram.console.aliyun.com/manage/ak",
                "supportsAcme": true,
                "supportsRemark": true,
                "supportsDelete": true,
            })
        );
        // 空字符串、false 与空数组都按 Go 的 omitempty 省略。
        assert_eq!(
            by_name["duckdns"],
            &json!({
                "name": "duckdns",
                "title": "DuckDNS",
                "secretLabel": "Token",
                "docUrl": "https://www.duckdns.org/",
            })
        );
        assert_eq!(
            by_name["callback"]["extra"][0],
            json!({
                "key": "url",
                "label": "回调地址",
                "placeholder": "https://example.com/ddns?domain={domain}&ip={ip}",
                "required": true,
            })
        );
        assert_eq!(
            by_name["callback"]["extra"][2],
            json!({
                "key": "headers",
                "label": "请求头",
                "placeholder": "每行一个，格式 Key: Value",
                "multiline": true,
            })
        );
        assert_eq!(by_name["callback"]["extra"].as_array().unwrap().len(), 5);
        assert_eq!(
            by_name["ovh"]["extra"][0],
            json!({"key": "consumerKey", "label": "Consumer Key", "required": true})
        );

        // SupportsTXT 名单以及 Meta 中声明 ACME 的服务商都应为 true。
        for name in [
            "alidns",
            "cloudflare",
            "tencentcloud",
            "dnspod",
            "dnspodcom",
            "huaweicloud",
            "godaddy",
            "porkbun",
            "dynv6",
            "cloudns",
            "desec",
            "namecom",
            "ovh",
            "vercel",
        ] {
            assert_eq!(by_name[name]["supportsAcme"], true, "{name}");
        }
        for name in [
            "alidns",
            "cloudflare",
            "porkbun",
            "bunny",
            "gandi",
            "ns1",
            "ovh",
            "edgeone",
        ] {
            assert_eq!(by_name[name]["supportsDelete"], true, "{name}");
        }
        assert!(by_name["duckdns"].get("supportsAcme").is_none());
        assert!(by_name["duckdns"].get("supportsDelete").is_none());
    }

    #[test]
    fn defaults_route_returns_go_default_urls() {
        let module = Module::new();
        let response = module
            .handle(&request("GET", "/api/ddns/defaults", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(
            body(&response),
            json!({
                "ipv4URLs": [
                    "https://ipv4.ddnspod.com",
                    "https://api.ipify.org",
                    "https://ipv4.icanhazip.com",
                    "https://myip.ipip.net",
                ],
                "ipv6URLs": [
                    "https://ipv6.ddnspod.com",
                    "https://api6.ipify.org",
                    "https://ipv6.icanhazip.com",
                    "https://v6.ident.me",
                ],
            })
        );
    }

    #[test]
    fn netinterfaces_route_returns_array() {
        let module = Module::new();
        let response = module
            .handle(&request(
                "GET",
                "/api/ddns/netinterfaces",
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let interfaces = body(&response);
        let interfaces = interfaces.as_array().expect("响应应为数组");
        for interface in interfaces {
            assert!(interface["name"].as_str().is_some());
            let addrs = interface["addrs"].as_array().expect("addrs 应为数组");
            assert!(addrs
                .iter()
                .all(|addr| addr.as_str().is_some_and(|addr| !addr.is_empty())));
        }
    }

    #[test]
    fn records_layout_reorders_groups_without_syncing() {
        let dir = temp_dir();
        let module = init_module(&dir);
        let mut task = task_body("layout");
        task["records"] = json!([
            {"zone": "a.example.com", "type": "A", "value": "192.0.2.1"},
            {"zone": "b.example.com", "type": "A", "value": "192.0.2.2"},
            {"zone": "c.example.com", "type": "A", "value": "192.0.2.3"},
        ]);
        let key = create_task_with_body(&module, task);
        let keys = task_record_keys(&module, &key);
        assert_eq!(keys.len(), 3);

        let valid = json!({
            "records": [
                {"key": keys[2], "group": "第三组"},
                {"key": keys[0], "group": "第一组"},
                {"key": keys[1], "group": ""},
            ]
        });
        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{key}/records-layout"),
                valid.clone(),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let view = body(&response);
        let records = view["records"].as_array().unwrap();
        assert_eq!(records[0]["key"], keys[2]);
        assert_eq!(records[0]["group"], "第三组");
        assert_eq!(records[1]["key"], keys[0]);
        assert_eq!(records[1]["group"], "第一组");
        assert_eq!(records[2]["key"], keys[1]);
        assert_eq!(records[2]["group"], "");
        assert_eq!(view["credentials"]["secret"], SECRET_MASK);
        assert_eq!(
            view["state"],
            body(
                &module
                    .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
                    .unwrap()
            )[0]["state"]
        );
        assert!(module.logs().unwrap().lines(10).is_empty());

        let persisted: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("ddns.json")).unwrap()).unwrap();
        assert_eq!(persisted["tasks"][0]["records"][0]["key"], keys[2]);
        assert_eq!(persisted["tasks"][0]["records"][0]["group"], "第三组");

        let mut too_long = valid.clone();
        too_long["records"][0]["group"] = json!("x".repeat(MAX_GROUP_LEN + 1));
        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{key}/records-layout"),
                too_long,
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let mut unknown = valid.clone();
        unknown["records"][0]["key"] = json!("missing");
        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{key}/records-layout"),
                unknown,
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let mut duplicate = valid.clone();
        duplicate["records"][1]["key"] = duplicate["records"][0]["key"].clone();
        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{key}/records-layout"),
                duplicate,
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{key}/records-layout"),
                json!({"records": [{"key": keys[0], "group": ""}]}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/tasks/missing/records-layout",
                valid,
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 404);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn delete_record_validates_and_returns_task_view() {
        let dir = temp_dir();
        let module = init_module(&dir);
        let mut task = task_body("delete-record");
        task["records"] = json!([
            {"zone": "a.example.com", "type": "A", "value": "192.0.2.1"},
            {"zone": "b.example.com", "type": "A", "value": "192.0.2.2"},
        ]);
        let key = create_task_with_body(&module, task);
        let keys = task_record_keys(&module, &key);

        let response = module
            .handle(&request(
                "DELETE",
                &format!("/api/ddns/tasks/{key}/records/missing"),
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 404);

        let response = module
            .handle(&request(
                "DELETE",
                &format!("/api/ddns/tasks/{key}/records/{}", keys[1]),
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let view = body(&response);
        assert_eq!(view["key"], key);
        assert_eq!(view["credentials"]["secret"], SECRET_MASK);
        assert_eq!(view["records"].as_array().unwrap().len(), 1);
        assert_eq!(view["records"][0]["key"], keys[0]);

        let response = module
            .handle(&request(
                "DELETE",
                &format!("/api/ddns/tasks/{key}/records/{}", keys[0]),
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let response = module
            .handle(&request(
                "DELETE",
                "/api/ddns/tasks/missing/records/r1",
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 404);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_updates_local_state_and_logs_without_provider_network() {
        let dir = temp_dir();
        let module = init_module(&dir);
        let mut task = task_body("sync-task");
        task["enable"] = json!(true);
        task["interval"] = json!(60);
        let key = create_task_with_body(&module, task);

        let response = module
            .handle(&request(
                "POST",
                "/api/ddns/tasks/missing/sync",
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 404);

        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/settings",
                json!({"enable": false, "deleteRemote": false}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let response = module
            .handle(&request(
                "POST",
                &format!("/api/ddns/tasks/{key}/sync"),
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);
        assert_eq!(body(&response)["error"], "任务未运行");

        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/settings",
                json!({"enable": true, "deleteRemote": false}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{key}/enable"),
                json!({"enable": false}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let response = module
            .handle(&request(
                "POST",
                &format!("/api/ddns/tasks/{key}/sync"),
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);
        assert_eq!(body(&response)["error"], "任务未运行");

        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{key}/enable"),
                json!({"enable": true}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let mut sync = request(
            "POST",
            &format!("/api/ddns/tasks/{key}/sync"),
            json!({}),
            Vec::new(),
        );
        sync.query = "force=1".into();
        let response = module.handle(&sync).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(body(&response), json!({"ok": true}));

        let list = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        let state = &body(&list)[0]["state"];
        let last_run = state["lastRun"].as_str().unwrap();
        let next_run = state["nextRun"].as_str().unwrap();
        assert!(last_run.ends_with('Z'));
        assert!(next_run.ends_with('Z'));
        assert_eq!(rfc3339_unix(next_run) - rfc3339_unix(last_run), 60);
        assert_eq!(state["running"], false);
        assert_eq!(state["records"], json!({}));
        assert_eq!(state["ipv4"], "");
        assert_eq!(state["ipv6"], "");
        assert_eq!(state["webhookAt"], "");

        let logs = module.logs().unwrap().module_lines(ID, 10);
        assert!(logs.iter().any(|entry| {
            entry.level == "info"
                && entry.source == ID
                && entry.message.contains("force=1")
                && entry.message.contains("sync-task")
        }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_delete_validates_then_returns_unimplemented_error() {
        let dir = temp_dir();
        let module = init_module(&dir);
        let mut task = task_body("remote-delete");
        task["records"] = json!([
            {"zone": "a.example.com", "type": "A", "value": "192.0.2.1"},
            {"zone": "b.example.com", "type": "A", "value": "192.0.2.2"},
        ]);
        let key = create_task_with_body(&module, task);
        let keys = task_record_keys(&module, &key);
        let path = format!("/api/ddns/tasks/{key}/remote-delete");

        let response = module
            .handle(&request(
                "POST",
                "/api/ddns/tasks/missing/remote-delete",
                json!({"records": []}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 404);

        let response = module
            .handle(&request(
                "POST",
                &path,
                json!({"records": ["missing"]}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let mut invalid_task = task_body("invalid");
        invalid_task["interval"] = json!(10);
        invalid_task["credentials"]["secret"] = json!(SECRET_MASK);
        let response = module
            .handle(&request(
                "POST",
                &path,
                json!({"records": [], "task": invalid_task}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let mut unsupported = task_body("unsupported");
        unsupported["provider"] = json!("duckdns");
        let unsupported_key = create_task_with_body(&module, unsupported);
        let response = module
            .handle(&request(
                "POST",
                &format!("/api/ddns/tasks/{unsupported_key}/remote-delete"),
                json!({"records": []}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);
        assert_eq!(body(&response)["error"], "该 DNS 服务商不支持删除解析记录");

        let mut candidate = task_body("remote-delete");
        candidate["credentials"]["secret"] = json!(SECRET_MASK);
        let before = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        let before_body = body(&before);
        let before_file = std::fs::read_to_string(dir.join("ddns.json")).unwrap();
        let response = module
            .handle(&request(
                "POST",
                &path,
                json!({"records": [], "task": candidate}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 502);
        assert_eq!(body(&response)["error"], "DNS 服务商删除协议尚未实现");
        let after = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(body(&after), before_body);
        assert_eq!(
            std::fs::read_to_string(dir.join("ddns.json")).unwrap(),
            before_file
        );
        assert_eq!(keys.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
