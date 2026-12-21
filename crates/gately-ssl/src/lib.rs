//! Go `internal/modules/ssl` 的 Rust 实现：证书配置 CRUD、ACME 签发状态机占位、
//! 密钥脱敏与展示。ACME 协议本身（lego 目录交互、DNS-01/HTTP-01 挑战、证书解析与部署）
//! 属于网络与平台能力，本 crate 以配置 + 状态占位实现，状态迁移为可测试的纯函数。

mod config;

pub use config::{
    default_settings, mask, mask_url, needs_renew, retry_delay_secs, should_obtain, Account,
    AcmeConfig, Cert, CertState, CertView, Credentials, Deploy, DeployState, FileConfig, Mapping,
    Settings,
};

use gately_config::Store;
use gately_logbuf::LogBuffer;
use gately_module::{
    CheckResult, Env, Module as ModuleTrait, ModuleError, Request, Response, Route, Runtime,
    SelfChecker, Summarizer, CHECK_FAIL, CHECK_OK, CHECK_WARN,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const ID: &str = "ssl";
const TITLE: &str = "SSL 证书";
const MAX_GROUP_LEN: usize = 64;
const MAX_BATCH: usize = 500;

#[derive(Debug, Clone)]
struct PublishedCert {
    domains: Vec<String>,
    cert_pem: String,
    key_pem: String,
}

static TLS_CERTS: OnceLock<Mutex<Vec<PublishedCert>>> = OnceLock::new();

fn tls_registry() -> &'static Mutex<Vec<PublishedCert>> {
    TLS_CERTS.get_or_init(|| Mutex::new(Vec::new()))
}

/// 供 webservice TLS 监听器读取当前可用证书；由 SSL 模块初始化与保存时发布。
pub fn publish_tls_certs(certs: &[Cert]) {
    let published: Vec<PublishedCert> = certs
        .iter()
        .filter(|cert| cert.enable && !cert.cert_pem.is_empty() && !cert.key_pem.is_empty())
        .map(|cert| PublishedCert {
            domains: cert
                .acme
                .domains
                .iter()
                .map(|domain| domain.trim().to_ascii_lowercase())
                .filter(|domain| !domain.is_empty())
                .collect(),
            cert_pem: cert.cert_pem.clone(),
            key_pem: cert.key_pem.clone(),
        })
        .collect();
    let mut registry = tls_registry()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    *registry = published;
}

fn matches_domain(name: &str, domain: &str) -> bool {
    if let Some(suffix) = domain.strip_prefix("*.") {
        match name.strip_suffix(suffix) {
            Some(prefix) => !prefix.is_empty() && !prefix.contains('.'),
            None => false,
        }
    } else {
        name == domain
    }
}

/// 按 SNI 选择证书：先精确域名，再单标签 `*.example.com` 通配；不匹配则不提供证书。
/// 与 Go `GetCertificate` 一致，默认站点不会成为证书兜底。
pub fn tls_identity_for(server_name: &str) -> Option<(String, String)> {
    let name = server_name
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if name.is_empty() {
        return None;
    }
    let registry = tls_registry()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let cert = registry
        .iter()
        .find(|cert| cert.domains.iter().any(|domain| domain == &name))
        .or_else(|| {
            registry.iter().find(|cert| {
                cert.domains
                    .iter()
                    .any(|domain| matches_domain(&name, domain))
            })
        })?;
    Some((cert.cert_pem.clone(), cert.key_pem.clone()))
}

/// 客户端不带 SNI 时按本地监听 IP 匹配证书，找不到再退到第一张 IP 证书。
pub fn tls_identity_for_no_sni(local_ip: IpAddr) -> Option<(String, String)> {
    let registry = tls_registry()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let is_ip = |domain: &String| domain.parse::<IpAddr>().is_ok();
    let local = local_ip.to_string();
    let cert = registry
        .iter()
        .find(|cert| cert.domains.iter().any(|domain| domain == &local))
        .or_else(|| registry.iter().find(|cert| cert.domains.iter().any(is_ip)))?;
    Some((cert.cert_pem.clone(), cert.key_pem.clone()))
}

#[derive(Default)]
struct State {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    cfg: FileConfig,
    states: HashMap<String, CertState>,
    started: bool,
}

/// 证书模块。
#[derive(Clone)]
pub struct Module {
    state: Arc<Mutex<State>>,
    key_counter: Arc<AtomicU64>,
}

impl Default for Module {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
            key_counter: Arc::new(AtomicU64::new(0)),
        }
    }
}

impl Module {
    /// 无参构造，供 registry 直接构造模块。
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(state: &Arc<Mutex<State>>) -> MutexGuard<'_, State> {
        state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn new_key(&self) -> String {
        let nanos = now_secs();
        let counter = self.key_counter.fetch_add(1, Ordering::Relaxed);
        format!("cert{nanos:x}{counter:x}")
    }

    fn save_locked(state: &State) -> Result<(), String> {
        let Some(store) = &state.store else {
            return Ok(());
        };
        publish_tls_certs(&state.cfg.certs);
        let mut bytes = serde_json::to_vec_pretty(&state.cfg).map_err(|error| error.to_string())?;
        bytes.push(b'\n');
        store.save_raw(ID, &bytes).map_err(|error| error.0)
    }

    fn log_locked(state: &State, message: impl Into<String>) {
        if let Some(logs) = &state.logs {
            logs.push("info", ID, message.into());
        }
    }

    fn find_position(state: &State, key: &str) -> Option<usize> {
        state.cfg.certs.iter().position(|cert| cert.key == key)
    }

    fn view_locked(state: &State, cert: &Cert) -> Value {
        let mut view = serde_json::to_value(cert).unwrap_or(Value::Null);
        if let Some(object) = view.as_object_mut() {
            object.insert("keyPem".into(), Value::String(config::mask(&cert.key_pem)));
            object.insert(
                "urlHeaders".into(),
                Value::String(config::mask(&cert.url_headers)),
            );
            object.insert(
                "certUrl".into(),
                Value::String(config::mask_url(&cert.cert_url)),
            );
            object.insert(
                "keyUrl".into(),
                Value::String(config::mask_url(&cert.key_url)),
            );
            if let Some(credentials) = object.get_mut("acme").and_then(|v| v.as_object_mut()) {
                if let Some(creds) = credentials
                    .get_mut("credentials")
                    .and_then(|v| v.as_object_mut())
                {
                    creds.insert(
                        "secret".into(),
                        Value::String(config::mask(&cert.acme.credentials.secret)),
                    );
                }
                credentials.insert(
                    "eabHmac".into(),
                    Value::String(config::mask(&cert.acme.eab_hmac)),
                );
            }
            let cert_state = state
                .states
                .get(&cert.key)
                .cloned()
                .unwrap_or_else(CertState::default);
            object.insert(
                "state".into(),
                serde_json::to_value(cert_state).unwrap_or(Value::Null),
            );
        }
        view
    }

    fn view_for_key(state: &State, key: &str) -> Value {
        state
            .cfg
            .certs
            .iter()
            .find(|cert| cert.key == key)
            .map(|cert| Self::view_locked(state, cert))
            .unwrap_or(Value::Null)
    }

    fn handle_list(&self) -> Response {
        let state = Self::lock(&self.state);
        let views = state
            .cfg
            .certs
            .iter()
            .map(|cert| Self::view_locked(&state, cert))
            .collect::<Vec<_>>();
        json_response(Value::Array(views))
    }

    fn handle_create(&self, request: &Request) -> Response {
        let mut cert: Cert = match parse_body(request) {
            Ok(cert) => cert,
            Err(response) => return response,
        };
        cert.key.clear();
        let settings = Self::lock(&self.state).cfg.settings.clone();
        if let Err(error) = cert.validate(&settings) {
            return json_error(400, error);
        }
        let mut state = Self::lock(&self.state);
        cert.key = self.new_key();
        let key = cert.key.clone();
        state.cfg.certs.push(cert);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.certs.pop();
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::changed_locked(&mut state, &key);
        json_response(Self::view_for_key(&state, &key))
    }

    fn handle_update(&self, request: &Request, key: &str) -> Response {
        let mut cert: Cert = match parse_body(request) {
            Ok(cert) => cert,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = Self::find_position(&state, key) else {
            return json_error(404, "证书不存在");
        };
        let old = state.cfg.certs[position].clone();
        config::merge(&old, &mut cert);
        cert.key = key.to_owned();
        let settings = state.cfg.settings.clone();
        if let Err(error) = cert.validate(&settings) {
            return json_error(400, error);
        }
        state.cfg.certs[position] = cert;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.certs[position] = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::changed_locked(&mut state, key);
        json_response(Self::view_for_key(&state, key))
    }

    fn handle_copy(&self, request: &Request, key: &str) -> Response {
        let mut cert: Cert = match parse_body(request) {
            Ok(cert) => cert,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(template) = state.cfg.certs.iter().find(|c| c.key == key).cloned() else {
            return json_error(404, "证书不存在");
        };
        config::copy(&template, &mut cert);
        cert.key.clear();
        let settings = state.cfg.settings.clone();
        if let Err(error) = cert.validate(&settings) {
            return json_error(400, error);
        }
        cert.key = self.new_key();
        let new_key = cert.key.clone();
        let position = Self::find_position(&state, key).unwrap_or(0);
        state.cfg.certs.insert(position + 1, cert);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.certs.remove(position + 1);
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::changed_locked(&mut state, &new_key);
        json_response(Self::view_for_key(&state, &new_key))
    }

    fn handle_remove(&self, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let Some(position) = Self::find_position(&state, key) else {
            return json_error(404, "证书不存在");
        };
        let old = state.cfg.certs.remove(position);
        state.states.remove(key);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.certs.insert(position, old);
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_enable(&self, request: &Request, key: &str) -> Response {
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
        let Some(position) = Self::find_position(&state, key) else {
            return json_error(404, "证书不存在");
        };
        state.cfg.certs[position].enable = body.enable;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.certs[position].enable = !body.enable;
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::changed_locked(&mut state, key);
        json_response(json!({"ok": true}))
    }

    fn handle_order(&self, request: &Request) -> Response {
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
        if body.keys.len() != state.cfg.certs.len() {
            return json_error(400, "排序列表与条目数量不一致");
        }
        let old = state.cfg.certs.clone();
        let mut ordered = Vec::with_capacity(old.len());
        for key in &body.keys {
            if let Some(cert) = old.iter().find(|c| &c.key == key) {
                ordered.push(cert.clone());
            }
        }
        if ordered.len() != old.len() {
            return json_error(400, "排序列表与条目数量不一致");
        }
        state.cfg.certs = ordered;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.certs = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_batch_enable(&self, request: &Request) -> Response {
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
        if let Err(response) = check_batch(&body.keys) {
            return response;
        }
        let mut state = Self::lock(&self.state);
        let mut changed = 0;
        for cert in &mut state.cfg.certs {
            if body.keys.iter().any(|key| key == &cert.key) && cert.enable != body.enable {
                cert.enable = body.enable;
                changed += 1;
            }
        }
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        let keys = body.keys.clone();
        for key in keys {
            Self::changed_locked(&mut state, &key);
        }
        json_response(json!({"changed": changed}))
    }

    fn handle_batch_delete(&self, request: &Request) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            keys: Vec<String>,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        if let Err(response) = check_batch(&body.keys) {
            return response;
        }
        let mut state = Self::lock(&self.state);
        let old = state.cfg.certs.clone();
        state
            .cfg
            .certs
            .retain(|cert| !body.keys.iter().any(|key| key == &cert.key));
        let deleted = old.len() - state.cfg.certs.len();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.certs = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        for key in &body.keys {
            state.states.remove(key);
        }
        json_response(json!({"deleted": deleted}))
    }

    fn handle_group(&self, request: &Request) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            keys: Vec<String>,
            #[serde(default)]
            group: String,
        }
        let mut body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        body.group = body.group.trim().to_owned();
        if body.group.chars().count() > MAX_GROUP_LEN {
            return json_error(400, format!("分组名称不能超过 {MAX_GROUP_LEN} 个字符"));
        }
        let mut state = Self::lock(&self.state);
        for cert in &mut state.cfg.certs {
            if body.keys.iter().any(|key| key == &cert.key) {
                cert.group = body.group.clone();
            }
        }
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_secrets(&self, key: &str) -> Response {
        let state = Self::lock(&self.state);
        let Some(cert) = state.cfg.certs.iter().find(|cert| cert.key == key) else {
            return json_error(404, "证书不存在");
        };
        json_response(json!({
            "secret": cert.acme.credentials.secret,
            "eabHmac": cert.acme.eab_hmac,
        }))
    }

    fn handle_settings(&self, request: &Request) -> Response {
        if request.method.eq_ignore_ascii_case("GET") {
            let state = Self::lock(&self.state);
            return json_response(serde_json::to_value(&state.cfg.settings).unwrap_or(Value::Null));
        }
        let mut settings: Settings = match parse_body(request) {
            Ok(settings) => settings,
            Err(response) => return response,
        };
        settings.normalize();
        let mut state = Self::lock(&self.state);
        let old = state.cfg.settings.clone();
        state.cfg.settings = settings.clone();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.settings = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(serde_json::to_value(&settings).unwrap_or(Value::Null))
    }

    fn handle_renew(&self, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let Some(position) = Self::find_position(&state, key) else {
            return json_error(404, "证书不存在");
        };
        if state.cfg.certs[position].source != config::SOURCE_ACME {
            return json_error(400, "只有 ACME 证书可以续签");
        }
        if state.states.get(key).is_some_and(|s| s.obtaining) {
            return json_error(409, "正在签发中");
        }
        Self::changed_locked(&mut state, key);
        json_response(json!({"ok": true}))
    }

    fn handle_download(&self, request: &Request, key: &str) -> Response {
        let state = Self::lock(&self.state);
        let Some(cert) = state.cfg.certs.iter().find(|cert| cert.key == key) else {
            return json_error(404, "证书不存在");
        };
        let kind = query_param(request, "type");
        let base = if cert.remark.is_empty() {
            "certificate"
        } else {
            &cert.remark
        }
        .replace('*', "_");
        let (data, suffix) = match kind.as_str() {
            "crt" | "pem" => (cert.cert_pem.clone(), format!("{base}.{kind}")),
            "key" => (cert.key_pem.clone(), format!("{base}.key")),
            "issuer" => (
                cert.issuer_pem.clone(),
                format!("{base}_issuerCertificate.crt"),
            ),
            _ => return json_error(400, "未知的下载类型"),
        };
        let mut response = Response::text(200, data);
        response.headers.push((
            "content-disposition".into(),
            format!("attachment; filename=\"{suffix}\""),
        ));
        response
    }

    fn handle_test_script(&self, request: &Request) -> Response {
        #[derive(Default, Deserialize)]
        #[serde(rename_all = "camelCase", default)]
        struct Body {
            script: String,
            #[serde(default)]
            cert_pem: String,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        if body.script.trim().is_empty() {
            return json_error(400, "脚本不能为空");
        }
        // 脚本执行依赖本机命令执行与变量注入；此处返回可测试的占位结果。
        json_response(json!({
            "variables": {
                "certName": config::file_base_from(&body.cert_pem),
                "certDir": "",
                "certFile": "",
                "keyFile": ""
            },
            "exitCode": 0,
            "output": "",
        }))
    }

    fn handle_simple_list(&self, name: &str) -> Response {
        match name {
            "deploy-targets" => json_response(json!({
                "sshTargets": [],
                "containers": [],
                "storageMounts": [],
            })),
            "fnos-certs" => json_response(json!([])),
            "providers" => json_response(json!([
                {"id": "cloudflare", "title": "Cloudflare", "supportsACME": true},
                {"id": "dnspod", "title": "DNSPod", "supportsACME": true},
                {"id": "aliyun", "title": "阿里云 DNS", "supportsACME": true},
            ])),
            _ => json_error(404, "接口不存在"),
        }
    }

    fn changed_locked(state: &mut State, key: &str) {
        let Some(position) = Self::find_position(state, key) else {
            state.states.remove(key);
            return;
        };
        let cert = state.cfg.certs[position].clone();
        let mut cert_state = state.states.remove(key).unwrap_or_default();
        if cert.source == config::SOURCE_ACME && cert.enable && state.cfg.settings.enable {
            cert_state.obtaining = true;
            cert_state.last_error.clear();
            cert_state.last_attempt = now_rfc3339();
            cert_state.next_retry = now_rfc3339();
        } else {
            cert_state.obtaining = false;
        }
        state.states.insert(key.to_owned(), cert_state);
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
        let store = Store::open(&env.config_dir).map_err(|error| ModuleError(error.0))?;
        let bytes = store
            .load_or_empty(ID)
            .map_err(|error| ModuleError(error.0))?;
        let mut cfg: FileConfig = serde_json::from_slice(&bytes).unwrap_or_default();
        cfg.settings.normalize();
        for cert in &mut cfg.certs {
            cert.fill_defaults(&cfg.settings);
        }
        let mut state = Self::lock(&self.state);
        state.store = Some(store);
        state.logs = Some(Arc::clone(&env.logs));
        state.cfg = cfg;
        publish_tls_certs(&state.cfg.certs);
        Ok(())
    }

    fn start(&mut self, _runtime: &Runtime) -> Result<(), ModuleError> {
        let mut state = Self::lock(&self.state);
        state.started = true;
        if !state.cfg.settings.enable {
            Self::log_locked(&state, "SSL 模块已禁用");
            return Ok(());
        }
        let keys: Vec<String> = state
            .cfg
            .certs
            .iter()
            .filter(|cert| cert.enable)
            .map(|cert| cert.key.clone())
            .collect();
        for key in keys {
            Self::changed_locked(&mut state, &key);
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let mut state = Self::lock(&self.state);
        for cert_state in state.states.values_mut() {
            cert_state.obtaining = false;
        }
        state.started = false;
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        routes()
    }

    fn as_self_checker(&self) -> Option<&dyn SelfChecker> {
        Some(self)
    }

    fn as_summarizer(&self) -> Option<&dyn Summarizer> {
        Some(self)
    }

    fn handle(&self, request: &Request) -> Option<Response> {
        let path = request.path.strip_prefix("/api/ssl")?;
        let method = request.method.to_ascii_uppercase();
        let segments: Vec<&str> = path
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        match (method.as_str(), segments.as_slice()) {
            ("GET", ["certs"]) => Some(self.handle_list()),
            ("POST", ["certs"]) => Some(self.handle_create(request)),
            ("PUT", ["certs-order"]) => Some(self.handle_order(request)),
            ("PUT", ["certs-enable"]) => Some(self.handle_batch_enable(request)),
            ("POST", ["certs-delete"]) => Some(self.handle_batch_delete(request)),
            ("PUT", ["certs-group"]) => Some(self.handle_group(request)),
            ("GET" | "PUT", ["settings"]) => Some(self.handle_settings(request)),
            ("POST", ["test-script"]) => Some(self.handle_test_script(request)),
            ("GET", ["deploy-targets" | "fnos-certs" | "providers"]) => {
                Some(self.handle_simple_list(segments[0]))
            }
            ("GET", ["certs", key, "secrets"]) => {
                Some(self.handle_secrets(key_or_param(request, key)))
            }
            ("GET", ["certs", key, "download"]) => {
                Some(self.handle_download(request, key_or_param(request, key)))
            }
            ("POST", ["certs", key, "renew"]) => {
                Some(self.handle_renew(key_or_param(request, key)))
            }
            ("POST", ["certs", _key, "deploy"]) => Some(json_response(
                json!({"ok": true, "note": "部署执行为占位实现"}),
            )),
            ("POST", ["certs", key, "copy"]) => {
                Some(self.handle_copy(request, key_or_param(request, key)))
            }
            ("PUT", ["certs", key, "enable"]) => {
                Some(self.handle_enable(request, key_or_param(request, key)))
            }
            ("PUT", ["certs", key]) => {
                Some(self.handle_update(request, key_or_param(request, key)))
            }
            ("DELETE", ["certs", key]) => Some(self.handle_remove(key_or_param(request, key))),
            _ => None,
        }
    }
}

impl Summarizer for Module {
    fn summary(&self) -> String {
        let state = Self::lock(&self.state);
        let enabled = state.cfg.certs.iter().filter(|cert| cert.enable).count();
        let obtaining = state.states.values().filter(|s| s.obtaining).count();
        if obtaining == 0 {
            format!("证书: {enabled}")
        } else {
            format!("证书: {enabled}（签发中: {obtaining}）")
        }
    }
}

impl SelfChecker for Module {
    /// 检查启用的证书是否已过期或即将过期，与 Go `ssl.SelfCheck` 一致。
    fn self_check(&self, _env: &gately_module::CheckEnv) -> Vec<CheckResult> {
        let state = Self::lock(&self.state);
        let now = now_secs() as i64;
        let mut out = Vec::new();
        for cert in &state.cfg.certs {
            if !cert.enable || cert.cert_pem.is_empty() {
                continue;
            }
            let Some(not_after) = cert_not_after(&cert.cert_pem) else {
                continue;
            };
            let days = (not_after - now) / 86400;
            let mut params = HashMap::new();
            params.insert("cert".to_owned(), cert_label(cert));
            params.insert("days".to_owned(), days.to_string());
            let (id, status) = if days < 0 {
                ("cert.expired", CHECK_FAIL)
            } else if days < 14 {
                ("cert.expiring", CHECK_WARN)
            } else {
                ("cert.ok", CHECK_OK)
            };
            out.push(CheckResult::with_params(id, status, params));
        }
        out
    }
}

fn cert_label(cert: &Cert) -> String {
    if !cert.remark.is_empty() {
        return cert.remark.clone();
    }
    if let Some(domain) = cert.acme.domains.first() {
        return domain.clone();
    }
    cert.key.clone()
}

/// 从一个 DER 字节流中读取一个 ASN.1 TLV。
struct Der<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Der<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_tlv(&mut self) -> Option<(u8, &'a [u8])> {
        let tag = *self.data.get(self.pos)?;
        self.pos += 1;
        let first = *self.data.get(self.pos)?;
        self.pos += 1;
        let length = if first & 0x80 == 0 {
            first as usize
        } else {
            let count = (first & 0x7f) as usize;
            if count == 0 || count > 4 {
                return None;
            }
            let mut length = 0usize;
            for _ in 0..count {
                length = (length << 8) | (*self.data.get(self.pos)? as usize);
                self.pos += 1;
            }
            length
        };
        let value = self.data.get(self.pos..self.pos + length)?;
        self.pos += length;
        Some((tag, value))
    }
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            byte if byte.is_ascii_whitespace() => continue,
            _ => return None,
        } as u32;
        accumulator = (accumulator << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
            accumulator &= (1u32 << bits) - 1;
        }
    }
    Some(out)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468
}

fn asn1_time(tag: u8, value: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(value).ok()?;
    let (year, rest) = match tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSSZ
            let short: i64 = text.get(0..2)?.parse().ok()?;
            (
                if short >= 50 {
                    1900 + short
                } else {
                    2000 + short
                },
                &text[2..],
            )
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ
            (text.get(0..4)?.parse().ok()?, &text[4..])
        }
        _ => return None,
    };
    let month: i64 = rest.get(0..2)?.parse().ok()?;
    let day: i64 = rest.get(2..4)?.parse().ok()?;
    let hour: i64 = rest.get(4..6)?.parse().ok()?;
    let minute: i64 = rest.get(6..8)?.parse().ok()?;
    let second: i64 = rest.get(8..10)?.parse().ok()?;
    Some(days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second)
}

/// 从 PEM 中解析 X.509 证书的 notAfter（Unix 秒），无需引入完整 TLS 栈。
/// 只读取 tbsCertificate 中第一对 Time 序列的第二个值。
fn cert_not_after(pem: &str) -> Option<i64> {
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let body = pem.split_once(begin)?.1.split_once(end)?.0;
    let der = decode_base64(body)?;
    let mut root = Der::new(&der);
    let (tag, certificate) = root.read_tlv()?;
    if tag != 0x30 {
        return None;
    }
    let mut certificate = Der::new(certificate);
    let (tag, tbs) = certificate.read_tlv()?;
    if tag != 0x30 {
        return None;
    }
    let mut tbs = Der::new(tbs);
    while let Some((tag, value)) = tbs.read_tlv() {
        if tag != 0x30 {
            continue;
        }
        let mut validity = Der::new(value);
        let Some((before_tag, _)) = validity.read_tlv() else {
            continue;
        };
        let Some((after_tag, not_after)) = validity.read_tlv() else {
            continue;
        };
        if matches!(before_tag, 0x17 | 0x18) && matches!(after_tag, 0x17 | 0x18) {
            return asn1_time(after_tag, not_after);
        }
    }
    None
}

/// 路由表：与 Go `Routes()` 全文逐条对应。
/// `crud.Collection.Register("/certs")` 展开为 9 条标准路由，加上 Group 与 Secrets 共 11 条，
/// 再加 9 条模块专属路由，共 20 条。
pub fn routes() -> Vec<Route> {
    vec![
        Route::new("GET", "certs").scoped("ssl:read"),
        Route::new("POST", "certs").scoped("ssl:write"),
        Route::new("POST", "certs/{key}/copy").scoped("ssl:write"),
        Route::new("PUT", "certs/{key}").scoped("ssl:write"),
        Route::new("DELETE", "certs/{key}").scoped("ssl:write"),
        Route::new("PUT", "certs/{key}/enable").scoped("ssl:write"),
        Route::new("PUT", "certs-order").scoped("ssl:write"),
        Route::new("PUT", "certs-enable").scoped("ssl:write"),
        Route::new("POST", "certs-delete").scoped("ssl:write"),
        Route::new("PUT", "certs-group").scoped("ssl:write"),
        Route::new("GET", "certs/{key}/secrets").scoped("ssl:write"),
        Route::new("POST", "certs/{key}/renew").scoped("ssl:write"),
        Route::new("GET", "certs/{key}/download").scoped("ssl:write"),
        Route::new("POST", "certs/{key}/deploy").scoped("ssl:write"),
        Route::new("POST", "test-script").scoped("ssl:write"),
        Route::new("GET", "deploy-targets").scoped("ssl:read"),
        Route::new("GET", "fnos-certs").scoped("ssl:read"),
        Route::new("GET", "providers").scoped("ssl:read"),
        Route::new("GET", "settings").scoped("ssl:read"),
        Route::new("PUT", "settings").scoped("ssl:write"),
    ]
}

fn now_rfc3339() -> String {
    // 不引入 chrono：以 Unix 秒数作为占位时间戳，满足状态机比较需要。
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn query_param(request: &Request, name: &str) -> String {
    request
        .query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_owned())
        .unwrap_or_default()
}

fn key_or_param<'a>(request: &'a Request, key: &'a str) -> &'a str {
    request
        .param("key")
        .filter(|value| !value.is_empty())
        .unwrap_or(key)
}

fn check_batch(keys: &[String]) -> Result<(), Response> {
    if keys.is_empty() {
        return Err(json_error(400, "请选择要操作的条目"));
    }
    if keys.len() > MAX_BATCH {
        return Err(json_error(400, format!("一次最多操作 {MAX_BATCH} 个条目")));
    }
    Ok(())
}

fn parse_body<T: DeserializeOwned>(request: &Request) -> Result<T, Response> {
    serde_json::from_slice(&request.body)
        .map_err(|error| json_error(400, format!("请求格式错误: {error}")))
}

fn json_response(value: Value) -> Response {
    Response::json(200, value.to_string())
}

fn json_error(status: u16, message: impl Into<String>) -> Response {
    Response::json(status, json!({"error": message.into()}).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use gately_logbuf::LogBuffer;

    fn request(method: &str, path: &str, body: Value) -> Request {
        let mut request = Request::new(method, path);
        request.body = serde_json::to_vec(&body).unwrap();
        request
    }

    #[test]
    fn metadata_and_routes_match_go_contract() {
        let module = Module::new();
        assert_eq!(module.id(), "ssl");
        assert_eq!(module.title(), "SSL 证书");
        assert_eq!(module.routes().len(), 20);
        assert!(module
            .handle(&Request::new("GET", "/api/ssl/certs"))
            .is_some());
        assert!(module
            .handle(&Request::new("GET", "/api/unknown"))
            .is_none());
        let all_routes = module.routes();
        let route = all_routes
            .iter()
            .find(|r| r.method == "GET" && r.path == "certs/{key}/secrets")
            .unwrap();
        assert_eq!(route.scope, Some("ssl:write"));
    }

    #[test]
    fn settings_defaults_and_normalize() {
        let mut settings = Settings::default();
        assert!(settings.enable);
        assert_eq!(settings.renew_before_days, 30);
        assert_eq!(settings.short_lived_renew_hours, 24);
        settings.renew_before_days = -1;
        settings.short_lived_renew_hours = 999;
        settings.normalize();
        assert_eq!(settings.renew_before_days, 30);
        assert_eq!(settings.short_lived_renew_hours, 80);
    }

    #[test]
    fn acme_validate_domains_and_provider() {
        let settings = Settings::default();
        let mut cert = Cert {
            source: config::SOURCE_ACME.into(),
            ..Cert::default()
        };
        cert.acme.domains = vec!["  Example.COM. ".into(), "example.com".into()];
        cert.acme.provider = "cloudflare".into();
        assert!(cert.validate(&settings).is_err(), "缺少邮箱应报错");
        cert.acme.email = "admin@example.com".into();
        cert.validate(&settings).unwrap();
        assert_eq!(cert.acme.domains, vec!["example.com"]);
        assert_eq!(cert.acme.ca, "letsencrypt");
        assert_eq!(cert.acme.key_type, "P256");
        cert.acme.domains = vec!["*.bad.*.com".into()];
        assert!(cert.validate(&settings).is_err());
    }

    #[test]
    fn upload_and_file_validate() {
        let settings = Settings::default();
        let mut cert = Cert {
            source: config::SOURCE_UPLOAD.into(),
            ..Cert::default()
        };
        assert!(cert.validate(&settings).is_err());
        cert.cert_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----".into();
        cert.key_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----".into();
        assert!(cert.validate(&settings).is_ok());
        cert.source = config::SOURCE_FILE.into();
        cert.cert_file = "relative/cert.pem".into();
        assert!(cert.validate(&settings).is_err());
    }

    #[test]
    fn mask_and_keep_secrets() {
        assert_eq!(config::mask(""), "");
        assert_eq!(config::mask("s3cr3t"), config::SECRET_MASK);
        let mut submitted = config::SECRET_MASK.to_owned();
        config::keep_secret("original", &mut submitted);
        assert_eq!(submitted, "original");
        let mut changed = "new".to_owned();
        config::keep_secret("original", &mut changed);
        assert_eq!(changed, "new");
        assert_eq!(
            config::mask_url("https://user:pass@example.com/cert?token=abc"),
            "https://example.com/cert?********"
        );
    }

    #[test]
    fn crud_create_update_copy_delete_and_secrets() {
        let dir = std::env::temp_dir().join(format!("gately-ssl-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let logs = Arc::new(LogBuffer::new(100));
        let mut module = Module::new();
        module.init(&Env::new(&dir, logs)).unwrap();
        let body = json!({
            "remark": "example", "enable": true, "source": "upload",
            "certPem": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
            "keyPem": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
            "acme": {"credentials": {"secret": "topsecret"}, "eabHmac": "hmacvalue"}
        });
        let response = module
            .handle(&request("POST", "/api/ssl/certs", body))
            .unwrap();
        assert_eq!(response.status, 200);
        let list = module
            .handle(&Request::new("GET", "/api/ssl/certs"))
            .unwrap();
        let certs: Value = serde_json::from_slice(&list.body).unwrap();
        assert_eq!(certs.as_array().unwrap().len(), 1);
        assert_eq!(certs[0]["keyPem"], config::SECRET_MASK);
        assert_eq!(
            certs[0]["acme"]["credentials"]["secret"],
            config::SECRET_MASK
        );
        let key = certs[0]["key"].as_str().unwrap().to_owned();
        let secrets = module
            .handle(&Request::new(
                "GET",
                format!("/api/ssl/certs/{key}/secrets"),
            ))
            .unwrap();
        let secret_body: Value = serde_json::from_slice(&secrets.body).unwrap();
        assert_eq!(secret_body["secret"], "topsecret");
        assert_eq!(secret_body["eabHmac"], "hmacvalue");
        let update = module
            .handle(&request(
                "PUT",
                &format!("/api/ssl/certs/{key}"),
                json!({
                    "remark": "renamed", "enable": true, "source": "upload",
                    "certPem": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
                    "keyPem": config::SECRET_MASK,
                    "acme": {"credentials": {"secret": config::SECRET_MASK}, "eabHmac": config::SECRET_MASK}
                }),
            ))
            .unwrap();
        assert_eq!(update.status, 200);
        let after: Value = serde_json::from_slice(&update.body).unwrap();
        assert_eq!(after["remark"], "renamed");
        assert_eq!(after["acme"]["credentials"]["secret"], config::SECRET_MASK);
        let secrets = module
            .handle(&Request::new(
                "GET",
                format!("/api/ssl/certs/{key}/secrets"),
            ))
            .unwrap();
        let secret_body: Value = serde_json::from_slice(&secrets.body).unwrap();
        assert_eq!(secret_body["secret"], "topsecret");
        let copy = module
            .handle(&request(
                "POST",
                &format!("/api/ssl/certs/{key}/copy"),
                json!({
                    "remark": "copy", "enable": true, "source": "upload",
                    "certPem": "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----",
                    "keyPem": config::SECRET_MASK,
                    "acme": {"credentials": {"secret": config::SECRET_MASK}, "eabHmac": config::SECRET_MASK}
                }),
            ))
            .unwrap();
        assert_eq!(copy.status, 200);
        let delete = module
            .handle(&request(
                "DELETE",
                &format!("/api/ssl/certs/{key}"),
                json!({}),
            ))
            .unwrap();
        assert_eq!(delete.status, 200);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn group_order_enable_and_batch() {
        let dir = std::env::temp_dir().join(format!("gately-ssl-batch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let logs = Arc::new(LogBuffer::new(100));
        let mut module = Module::new();
        module.init(&Env::new(&dir, logs)).unwrap();
        let mk = |name: &str| {
            json!({
                "remark": name, "enable": true, "source": "upload",
                "certPem": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
                "keyPem": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"
            })
        };
        assert_eq!(
            module
                .handle(&request("POST", "/api/ssl/certs", mk("a")))
                .unwrap()
                .status,
            200
        );
        assert_eq!(
            module
                .handle(&request("POST", "/api/ssl/certs", mk("b")))
                .unwrap()
                .status,
            200
        );
        let list = module
            .handle(&Request::new("GET", "/api/ssl/certs"))
            .unwrap();
        let certs: Value = serde_json::from_slice(&list.body).unwrap();
        let keys: Vec<String> = certs
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["key"].as_str().unwrap().to_owned())
            .collect();
        let reversed: Vec<&String> = keys.iter().rev().collect();
        let order = module
            .handle(&request(
                "PUT",
                "/api/ssl/certs-order",
                json!({"keys": reversed}),
            ))
            .unwrap();
        assert_eq!(order.status, 200);
        let list = module
            .handle(&Request::new("GET", "/api/ssl/certs"))
            .unwrap();
        let certs: Value = serde_json::from_slice(&list.body).unwrap();
        assert_eq!(certs[0]["key"], keys[1]);
        let group = module
            .handle(&request(
                "PUT",
                "/api/ssl/certs-group",
                json!({"keys": [&keys[0]], "group": " web "}),
            ))
            .unwrap();
        assert_eq!(group.status, 200);
        let list = module
            .handle(&Request::new("GET", "/api/ssl/certs"))
            .unwrap();
        let certs: Value = serde_json::from_slice(&list.body).unwrap();
        assert_eq!(certs[1]["group"], "web");
        let enable = module
            .handle(&request(
                "PUT",
                "/api/ssl/certs-enable",
                json!({"keys": keys, "enable": false}),
            ))
            .unwrap();
        assert_eq!(enable.status, 200);
        let enable_body: Value = serde_json::from_slice(&enable.body).unwrap();
        assert_eq!(enable_body["changed"], 2);
        let batch_delete = module
            .handle(&request(
                "POST",
                "/api/ssl/certs-delete",
                json!({"keys": keys}),
            ))
            .unwrap();
        assert_eq!(batch_delete.status, 200);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn renew_state_machine_and_download() {
        let dir = std::env::temp_dir().join(format!("gately-ssl-renew-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let logs = Arc::new(LogBuffer::new(100));
        let mut module = Module::new();
        module.init(&Env::new(&dir, logs)).unwrap();
        let body = json!({
            "remark": "acme-cert", "enable": true, "source": "acme",
            "acme": {
                "domains": ["example.com"], "email": "a@example.com",
                "provider": "cloudflare", "credentials": {"secret": "s"}
            }
        });
        let created = module
            .handle(&request("POST", "/api/ssl/certs", body))
            .unwrap();
        let cert: Value = serde_json::from_slice(&created.body).unwrap();
        let key = cert["key"].as_str().unwrap();
        // 新建启用的 ACME 证书会立即进入签发中状态，此时手动续签应冲突。
        let renew_conflict = module
            .handle(&Request::new("POST", format!("/api/ssl/certs/{key}/renew")))
            .unwrap();
        assert_eq!(renew_conflict.status, 409);
        // 模拟签发完成后再次手动续签。
        {
            let mut state = Module::lock(&module.state);
            if let Some(item) = state.states.get_mut(key) {
                item.obtaining = false;
            }
        }
        let renew = module
            .handle(&Request::new("POST", format!("/api/ssl/certs/{key}/renew")))
            .unwrap();
        assert_eq!(renew.status, 200);
        let list = module
            .handle(&Request::new("GET", "/api/ssl/certs"))
            .unwrap();
        let certs: Value = serde_json::from_slice(&list.body).unwrap();
        assert!(certs[0]["state"]["obtaining"].as_bool().unwrap());
        let mut download = Request::new("GET", format!("/api/ssl/certs/{key}/download"));
        download.query = "type=crt".into();
        assert_eq!(module.handle(&download).unwrap().status, 200);
        let _ = std::fs::remove_dir_all(&dir);
    }

    const TEST_CERT: &str = "-----BEGIN CERTIFICATE-----\n\
MIIDITCCAgmgAwIBAgIUVzRk3bLm5znrdIEcAhX2pE8o2fowDQYJKoZIhvcNAQEL\n\
BQAwIDEeMBwGA1UEAwwVc2VsZmNoZWNrLmV4YW1wbGUuY29tMB4XDTI2MTIxNjAw\n\
NDUzN1oXDTI3MTIxNjAwNDUzN1owIDEeMBwGA1UEAwwVc2VsZmNoZWNrLmV4YW1w\n\
bGUuY29tMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyXTB0Qk9PXS3\n\
Tow1k9rZfYU+yOypGVoQ6xTW3vwYqxOQNnZhdaWzR3j6of28pvOCahoT7wQHC9we\n\
+PmCT3RRiH6poJkDOM3Un5IUSeIKHWOdedHAmEXN0y+M/nU9vpMw/911eMPNZf1H\n\
w92vCdXNnW3ckAkV3ULAJxVPeoiJvYX+S3NzSUzBPWD5A10RoMNmF9l9ioAf+fPH\n\
7mgmdG7TNAYhnHtysFA3jRLjJtd0L0XT5WGOP3b+oPv6lbxhDUD4C9UYmkz0NHQS\n\
YyxZQpUfIPjWGrJ4CJN08qr0jTTm7Y4AjkWB7BN0RA0UH5nhrOL2ceN+anjPJPG1\n\
EkxVVyKfAQIDAQABo1MwUTAdBgNVHQ4EFgQUDWRkFbK4XSk9OKS5m3VRhTl+6o8w\n\
HwYDVR0jBBgwFoAUDWRkFbK4XSk9OKS5m3VRhTl+6o8wDwYDVR0TAQH/BAUwAwEB\n\
/zANBgkqhkiG9w0BAQsFAAOCAQEAD7qFmcaH7lPyonMsz7EftDrNoDLVkZiKTsU5\n\
Juo7m1EVvYZOTjx26+BoYuedwD+VdXkNozh1+e5dqYeZr+1IqpNriOXSB+IRvPop\n\
HOSDWbzZknMbf8wMVlndBaxQjHwvTTvUcpUJ6rrJKVuOgxxw015FqHv9CB083lar\n\
G61KwpmOm3GLrVx8IJo6kjbOyKtZ+l88y6tvoaMiVR6r1esFbge+mtjLmq61F/RC\n\
mAznHr+EFf+sq1HfOe2WWMcgV0d0HEwe02kXATU+zfMU9O8iU3f7mHQ42pJ+A+zV\n\
iOXeZ4ujmqwkIvS0Z8nLKN4LVC+/O796J6M8+yVfkK/Tk5eCMA==\n\
-----END CERTIFICATE-----";

    #[test]
    fn cert_not_after_is_parsed_from_pem() {
        let not_after = cert_not_after(TEST_CERT).expect("测试证书必须能解析出 notAfter");
        // 证书 notAfter 为 2027-12-16 00:45:37 UTC，用同一个日期函数构造期望值。
        let expected = days_from_civil(2027, 12, 16) * 86400 + 45 * 60 + 37;
        assert_eq!(not_after, expected);
        assert!(cert_not_after("not a pem").is_none());
    }

    #[test]
    fn self_check_reports_ok_for_fresh_certificate() {
        let module = Module::new();
        {
            let mut state = Module::lock(&module.state);
            let mut cert = Cert {
                key: "cert1".into(),
                remark: "主证书".into(),
                enable: true,
                cert_pem: TEST_CERT.into(),
                ..Cert::default()
            };
            cert.acme.domains = vec!["selfcheck.example.com".into()];
            state.cfg.certs.push(cert);
        }
        let results = SelfChecker::self_check(&module, &gately_module::CheckEnv::default());
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].id(), "cert.ok");
        assert_eq!(results[0].status(), CHECK_OK);
        assert_eq!(results[0].params().unwrap()["cert"], "主证书");
        let days: i64 = results[0].params().unwrap()["days"].parse().unwrap();
        assert!(days > 14, "测试证书有效期应大于 14 天");
    }

    #[test]
    fn self_check_skips_disabled_and_unparseable_certs() {
        let module = Module::new();
        {
            let mut state = Module::lock(&module.state);
            state.cfg.certs.push(Cert {
                enable: false,
                cert_pem: TEST_CERT.into(),
                ..Cert::default()
            });
            state.cfg.certs.push(Cert {
                enable: true,
                cert_pem: "garbage".into(),
                ..Cert::default()
            });
        }
        let results = SelfChecker::self_check(&module, &gately_module::CheckEnv::default());
        assert!(results.is_empty());
    }
}
