//! DDNS 任务运行态：定时/手动同步、记录状态与实际 provider 调用。

use crate::{
    dns_credentials, format_rfc3339, render_template, EscapeMode, Family, IpFetcher, LogBuffer,
    Record, Task, WebhookRunner, VAR_IPV4, VAR_IPV6,
};
use gately_dnsprovider as dns;
use serde::{Serialize, Serializer};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static NEXT_RUNNER_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordState {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub value: String,
    #[serde(skip_serializing_if = "is_zero", serialize_with = "serialize_ms")]
    pub last_sync: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_action: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    #[serde(skip_serializing_if = "is_zero", serialize_with = "serialize_ms")]
    pub last_check: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub remark: String,
    #[serde(skip_serializing_if = "is_zero_i32")]
    pub fail_count: i32,
    #[serde(skip_serializing_if = "is_zero", serialize_with = "serialize_ms")]
    pub first_fail: i64,
    #[serde(skip_serializing_if = "is_false")]
    pub alerted: bool,
}

fn is_zero(value: &i64) -> bool {
    *value == 0
}

fn is_zero_i32(value: &i32) -> bool {
    *value == 0
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn serialize_ms<S>(value: &i64, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    if *value == 0 {
        return serializer.serialize_str("");
    }
    let time = UNIX_EPOCH + Duration::from_millis(u64::try_from(*value).unwrap_or(0));
    serializer.serialize_str(&format_rfc3339(time))
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskState {
    pub ipv4: String,
    pub ipv6: String,
    pub ip_error: String,
    #[serde(serialize_with = "serialize_ms")]
    pub last_run: i64,
    #[serde(serialize_with = "serialize_ms")]
    pub next_run: i64,
    pub running: bool,
    pub records: BTreeMap<String, RecordState>,
    #[serde(serialize_with = "serialize_ms")]
    pub webhook_at: i64,
    pub webhook_ok: bool,
}

struct RunnerState {
    state: TaskState,
    trigger: Option<bool>,
}

pub struct Runner {
    id: u64,
    task: Task,
    logs: Option<Arc<LogBuffer>>,
    ip_fetcher: Arc<dyn IpFetcher>,
    webhook_runner: Arc<dyn WebhookRunner>,
    provider: Option<Arc<dyn dns::Provider>>,
    state: Arc<Mutex<RunnerState>>,
    cancel: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Runner {
    pub fn new(
        task: Task,
        logs: Option<Arc<LogBuffer>>,
        ip_fetcher: Arc<dyn IpFetcher>,
        webhook_runner: Arc<dyn WebhookRunner>,
        provider: Option<Arc<dyn dns::Provider>>,
    ) -> Self {
        Self {
            id: NEXT_RUNNER_ID.fetch_add(1, Ordering::Relaxed),
            task,
            logs,
            ip_fetcher,
            webhook_runner,
            provider,
            state: Arc::new(Mutex::new(RunnerState {
                state: TaskState::default(),
                trigger: None,
            })),
            cancel: Arc::new(AtomicBool::new(false)),
            done: Arc::new(AtomicBool::new(true)),
            thread: None,
        }
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn task(&self) -> &Task {
        &self.task
    }

    /// 按 Go `newRunner` 的规则沿用仍然有效的记录状态，避免改配置后无谓地重复同步。
    pub fn inherit_state(&self, previous: &TaskState, previous_task: &Task) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.state.ipv4 = previous.ipv4.clone();
        guard.state.ipv6 = previous.ipv6.clone();
        guard.state.records.clear();
        if previous_task.provider != self.task.provider {
            return;
        }
        let old: BTreeMap<String, Record> = previous_task
            .records
            .iter()
            .map(|record| (record.key.clone(), record.clone()))
            .collect();
        for record in &self.task.records {
            let Some(state) = previous.records.get(&record.key) else {
                continue;
            };
            let Some(old_record) = old.get(&record.key) else {
                continue;
            };
            if !same_target(old_record, record)
                || effective_remark(previous_task, old_record)
                    != effective_remark(&self.task, record)
            {
                continue;
            }
            guard
                .state
                .records
                .insert(record.key.clone(), state.clone());
        }
    }

    pub fn start(&mut self, mut first_delay: Duration) {
        self.stop();
        self.cancel.store(false, Ordering::SeqCst);
        self.done.store(false, Ordering::SeqCst);
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.state.running = true;
            state.state.next_run =
                now_ms().saturating_add(i64::try_from(first_delay.as_millis()).unwrap_or(0));
        }
        let task = self.task.clone();
        let logs = self.logs.clone();
        let ip_fetcher = Arc::clone(&self.ip_fetcher);
        let webhook_runner = Arc::clone(&self.webhook_runner);
        let provider = self.provider.clone();
        let state = Arc::clone(&self.state);
        let cancel = Arc::clone(&self.cancel);
        let done = Arc::clone(&self.done);
        self.thread = Some(thread::spawn(move || {
            loop {
                let trigger = {
                    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                    guard.trigger.take()
                };
                if cancel.load(Ordering::SeqCst) {
                    break;
                }
                if trigger.is_some() || wait_tick(&cancel, first_delay) {
                    let force = trigger.unwrap_or(false);
                    sync_once(
                        &task,
                        logs.as_deref(),
                        &*ip_fetcher,
                        &*webhook_runner,
                        provider.as_deref(),
                        &state,
                        force,
                    );
                    first_delay =
                        Duration::from_secs(u64::try_from(task.interval.max(1)).unwrap_or(60));
                    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                    guard.state.next_run = now_ms()
                        .saturating_add(i64::try_from(first_delay.as_millis()).unwrap_or(0));
                }
            }
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            guard.state.running = false;
            guard.state.next_run = 0;
            done.store(true, Ordering::SeqCst);
        }));
    }

    pub fn stop(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.state.running = false;
        state.state.next_run = 0;
    }

    pub fn request_sync(&self, force: bool) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.trigger = Some(state.trigger.unwrap_or(false) || force);
    }

    pub fn snapshot(&self) -> TaskState {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .state
            .clone()
    }

    pub fn clear_records(&self, keys: &[String]) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for key in keys {
            state.state.records.remove(key);
        }
    }
}

fn wait_tick(cancel: &AtomicBool, delay: Duration) -> bool {
    let deadline = Instant::now() + delay;
    loop {
        if cancel.load(Ordering::SeqCst) {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        thread::sleep(Duration::from_millis(50).min(deadline - now));
    }
}

fn sync_once(
    task: &Task,
    logs: Option<&LogBuffer>,
    ip_fetcher: &dyn IpFetcher,
    webhook_runner: &dyn WebhookRunner,
    provider_override: Option<&dyn dns::Provider>,
    shared: &Arc<Mutex<RunnerState>>,
    force: bool,
) {
    let timeout = Duration::from_secs(u64::try_from(task.http_timeout.max(1)).unwrap_or(10));
    let need_v4 = task
        .records
        .iter()
        .any(|record| record.enable && record.value.contains(VAR_IPV4));
    let need_v6 = task
        .records
        .iter()
        .any(|record| record.enable && record.value.contains(VAR_IPV6));
    let mut vars = BTreeMap::new();
    let mut ip_errors = Vec::new();
    let mut fetch = |need: bool, source: &crate::Source, family: Family, name: &str| -> String {
        if !need {
            return String::new();
        }
        let deadline = Instant::now() + timeout.saturating_mul(2);
        match ip_fetcher.fetch(source, family, deadline) {
            Ok(address) => address.to_string(),
            Err(error) => {
                ip_errors.push(format!("获取 {name} 失败: {error}"));
                String::new()
            }
        }
    };
    let v4 = fetch(need_v4, &task.ipv4, Family::V4, "IPv4");
    let v6 = fetch(need_v6, &task.ipv6, Family::V6, "IPv6");
    if !v4.is_empty() {
        vars.insert("ipv4Addr".to_owned(), v4.clone());
    }
    if !v6.is_empty() {
        vars.insert("ipv6Addr".to_owned(), v6.clone());
    }
    for error in &ip_errors {
        push_log(logs, "error", error);
    }
    {
        let mut state = shared.lock().unwrap_or_else(|e| e.into_inner());
        state.state.last_run = now_ms();
        state.state.ip_error = ip_errors.join("; ");
        if !v4.is_empty() {
            state.state.ipv4 = v4.clone();
        }
        if !v6.is_empty() {
            state.state.ipv6 = v6.clone();
        }
    }

    let client = match dns::Http::new(Some(&task.webhook.proxy), timeout) {
        Ok(client) => client,
        Err(error) => {
            push_log(logs, "error", &format!("创建 HTTP 客户端失败: {error}"));
            return;
        }
    };
    let provider_owned;
    let credentials = dns_credentials(&task.credentials);
    let provider = match provider_override {
        Some(provider) => provider,
        None => match dns::create(&task.provider, &credentials, None) {
            Ok(provider) => {
                provider_owned = provider;
                provider_owned.as_ref()
            }
            Err(error) => {
                push_log(logs, "error", &format!("创建服务商客户端失败: {error}"));
                return;
            }
        },
    };

    let mut success = Vec::new();
    let mut failed = Vec::new();
    let force_after = Duration::from_secs(u64::try_from(task.force_interval.max(0)).unwrap_or(0));
    for record in &task.records {
        if !record.enable {
            continue;
        }
        let fqdn = dns::Record {
            zone: record.zone.clone(),
            sub: record.sub.clone(),
            ..dns::Record::default()
        }
        .fqdn();
        let (stun_values, missing) = gately_stunaddr::vars([record.value.as_str()]);
        if !missing.is_empty() {
            let message = format!("STUN 规则“{}”暂无公网地址", missing.join("”“"));
            set_record(shared, &record.key, |state| {
                state.last_error = message.clone();
                state.last_check = now_ms();
            });
            push_log(
                logs,
                "warn",
                &format!("{} {} 跳过：{}", record.r#type, fqdn, message),
            );
            continue;
        }
        for (key, value) in stun_values {
            vars.insert(key, value);
        }
        let value = render_template(&record.value, &vars, EscapeMode::Plain);
        if value.contains(VAR_IPV4) || value.contains(VAR_IPV6) {
            continue;
        }
        if matches!(record.r#type.as_str(), "A" | "AAAA") && value.parse::<IpAddr>().is_err() {
            set_record(shared, &record.key, |state| {
                state.last_error = format!("记录值不是有效地址: {value}");
                state.last_check = now_ms();
            });
            push_log(
                logs,
                "error",
                &format!("{} {} 记录值 {value:?} 不是有效地址", record.r#type, fqdn),
            );
            continue;
        }
        let state = {
            let guard = shared.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .state
                .records
                .get(&record.key)
                .cloned()
                .unwrap_or_default()
        };
        let remark = task.remark.clone();
        let due = force
            || state.value != value
            || !state.last_error.is_empty()
            || state.last_sync == 0
            || state.remark != remark
            || (!force_after.is_zero()
                && now_ms().saturating_sub(state.last_sync)
                    >= i64::try_from(force_after.as_millis()).unwrap_or(i64::MAX));
        if !due {
            set_record(shared, &record.key, |state| state.last_check = now_ms());
            continue;
        }
        let provider_record = dns::Record {
            zone: record.zone.clone(),
            sub: record.sub.to_lowercase(),
            r#type: record.r#type.clone(),
            value: value.clone(),
            ttl: record.ttl,
            line: record.line.clone(),
            remark: remark.clone(),
        };
        match dns::upsert_with_retry(&client, provider, &provider_record) {
            Ok(action) => {
                set_record(shared, &record.key, |state| {
                    state.value = value.clone();
                    state.last_sync = now_ms();
                    state.last_action = action.clone();
                    state.last_error.clear();
                    state.last_check = now_ms();
                    state.remark = remark.clone();
                    state.fail_count = 0;
                    state.first_fail = 0;
                    state.alerted = false;
                });
                if action != dns::ACTION_UNCHANGED {
                    success.push(fqdn.clone());
                }
                push_log(
                    logs,
                    "info",
                    &format!("{} {} 已同步 -> {value}", record.r#type, fqdn),
                );
            }
            Err(error) => {
                failed.push(fqdn.clone());
                set_record(shared, &record.key, |state| {
                    state.last_error = error.to_string();
                    state.last_check = now_ms();
                    if state.fail_count == 0 {
                        state.first_fail = now_ms();
                    }
                    state.fail_count += 1;
                });
                push_log(
                    logs,
                    "error",
                    &format!("{} {} 同步失败: {error}", record.r#type, fqdn),
                );
            }
        }
    }

    if task.webhook.enable && (!success.is_empty() || !failed.is_empty()) {
        let mut hook_vars = vars;
        hook_vars.insert("taskName".to_owned(), task.name.clone());
        hook_vars.insert("successDomains".to_owned(), success.join(","));
        hook_vars.insert("failedDomains".to_owned(), failed.join(","));
        hook_vars.insert("successDomainsLine".to_owned(), success.join("\n"));
        hook_vars.insert("failedDomainsLine".to_owned(), failed.join("\n"));
        let trial = webhook_runner.try_call(&task.webhook, &hook_vars);
        let mut state = shared.lock().unwrap_or_else(|e| e.into_inner());
        state.state.webhook_at = now_ms();
        state.state.webhook_ok = trial.ok;
        if !trial.ok {
            push_log(
                logs,
                "error",
                &format!(
                    "Webhook 调用失败: {}",
                    trial.error.as_deref().unwrap_or("未知错误")
                ),
            );
        }
    }
}

fn same_target(left: &Record, right: &Record) -> bool {
    left.zone.eq_ignore_ascii_case(&right.zone)
        && left.sub.eq_ignore_ascii_case(&right.sub)
        && left.r#type == right.r#type
        && left.line == right.line
        && left.ttl == right.ttl
}

fn effective_remark(task: &Task, record: &Record) -> String {
    let value = record.remark.trim();
    if value.is_empty() {
        task.remark.trim().to_owned()
    } else {
        value.to_owned()
    }
}

fn set_record<F>(shared: &Arc<Mutex<RunnerState>>, key: &str, update: F)
where
    F: FnOnce(&mut RecordState),
{
    let mut state = shared.lock().unwrap_or_else(|e| e.into_inner());
    let record = state.state.records.entry(key.to_owned()).or_default();
    update(record);
}

fn push_log(logs: Option<&LogBuffer>, level: &str, message: &str) {
    if let Some(logs) = logs {
        logs.push(level, "ddns", message.to_owned());
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_state_serializes_times_as_rfc3339() {
        let state = RecordState {
            value: "203.0.113.7".into(),
            last_sync: 1_765_758_612_500,
            last_action: dns::ACTION_CREATED.into(),
            ..RecordState::default()
        };
        let value = serde_json::to_value(&state).unwrap();
        assert_eq!(value["lastSync"], "2025-12-15T00:30:12Z");
        assert_eq!(value["lastAction"], "created");
        assert!(value.get("lastCheck").is_none());
    }

    struct FixedWebhookRunner {
        ok: bool,
    }

    impl WebhookRunner for FixedWebhookRunner {
        fn try_call(
            &self,
            _config: &crate::WebhookConfig,
            _vars: &BTreeMap<String, String>,
        ) -> crate::WebhookTrial {
            crate::WebhookTrial {
                ok: self.ok,
                error: if self.ok {
                    None
                } else {
                    Some("webhook failed".to_owned())
                },
                method: "POST".to_owned(),
                url: "https://example.com/hook".to_owned(),
                headers: Vec::new(),
                body: None,
                status: None,
                response: None,
                duration_ms: 1,
            }
        }
    }

    struct NoopIpFetcher;

    impl IpFetcher for NoopIpFetcher {
        fn fetch(
            &self,
            _source: &crate::Source,
            _family: Family,
            _deadline: Instant,
        ) -> Result<IpAddr, String> {
            unreachable!("测试记录使用固定地址，不应获取 IP")
        }
    }

    struct AlwaysCreatedProvider;

    impl dns::Provider for AlwaysCreatedProvider {
        fn upsert(
            &self,
            _client: &dyn dns::Client,
            _record: &dns::Record,
        ) -> Result<String, dns::ProviderError> {
            Ok(dns::ACTION_CREATED.to_owned())
        }
    }

    #[test]
    fn webhook_state_reflects_call_result() {
        let mut task = Task::default();
        task.records.push(Record {
            key: "r1".into(),
            zone: "example.com".into(),
            sub: "www".into(),
            r#type: "A".into(),
            value: "203.0.113.7".into(),
            ..Record::default()
        });
        task.webhook.enable = true;
        let provider = AlwaysCreatedProvider;
        for (webhook_ok, expected) in [(true, true), (false, false)] {
            let state = Arc::new(Mutex::new(RunnerState {
                state: TaskState::default(),
                trigger: None,
            }));
            sync_once(
                &task,
                None,
                &NoopIpFetcher,
                &FixedWebhookRunner { ok: webhook_ok },
                Some(&provider),
                &state,
                true,
            );
            let state = state.lock().unwrap_or_else(|error| error.into_inner());
            assert_eq!(state.state.webhook_ok, expected);
            assert!(state.state.webhook_at > 0);
        }
    }
}
