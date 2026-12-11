//! webterminal 的配置持久化与 HTTP 处理器。
//!
//! 本阶段打通 settings、security/2FA、connections/credentials CRUD、secrets、
//! globalshortcuts 与 splitlayout；会话/WebSocket/SFTP 在下一阶段接入执行器。

use crate::session::{parse_query_size, rejected, Hub, OpenOptions};
use crate::*;
use gately_auth::{new_totp_secret, totp_url, validate_totp};
use gately_config::Store;
use gately_module::{
    Env, Module as ModuleTrait, ModuleError, Request as HttpRequest, Response, Runtime,
    WebSocketConnection,
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_KEY: Mutex<u64> = Mutex::new(1);

#[derive(Debug)]
struct State {
    store: Option<Store>,
    config: FileConfig,
    twofa: TwoFactorState,
    hub: Arc<Hub>,
    initialized: bool,
    started: bool,
    stopped: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            store: None,
            config: FileConfig::default(),
            twofa: TwoFactorState::new(),
            hub: Arc::new(Hub::new(&Settings::default())),
            initialized: false,
            started: false,
            stopped: false,
        }
    }
}

/// Go `Module` 的 Rust 运行时对应物。
#[derive(Debug)]
pub struct Module {
    state: Arc<Mutex<State>>,
}

impl Default for Module {
    fn default() -> Self {
        Self::new()
    }
}

impl Module {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
        }
    }

    fn lock(state: &Arc<Mutex<State>>) -> MutexGuard<'_, State> {
        state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn persist(state: &mut State) -> Result<(), Response> {
        let Some(store) = state.store.clone() else {
            return Err(json_error(500, "配置存储未初始化"));
        };
        let mut bytes = serde_json::to_vec_pretty(&state.config)
            .map_err(|error| json_error(500, &error.to_string()))?;
        bytes.push(b'\n');
        store
            .save_raw(ID, &bytes)
            .map_err(|error| json_error(500, &error.to_string()))
    }

    fn handle(&self, request: &HttpRequest) -> Response {
        let Some(path) = request.path.strip_prefix("/api/webterminal") else {
            return Response::not_found();
        };
        let method = request.method.to_ascii_uppercase();
        let result = match (method.as_str(), path) {
            ("GET", "/settings") => Ok(self.settings_view()),
            ("PUT", "/settings") => self.put_settings(request),
            ("GET", "/shells") => Ok(shells_view()),
            ("GET", "/globalshortcuts") => Ok(self.shortcuts_view()),
            ("PUT", "/globalshortcuts") => self.put_shortcuts(request),
            ("GET", "/splitlayout") => Ok(self.layout_view()),
            ("PUT", "/splitlayout") => self.put_layout(request),
            ("DELETE", "/splitlayout") => self.delete_layout(),
            ("GET", "/security") => Ok(self.security_view(request)),
            ("POST", "/security/agreement") => self.put_agreement(request),
            ("POST", "/security/2fa/setup") => self.setup_two_factor(request),
            ("POST", "/security/2fa/enable") => self.enable_two_factor(request),
            ("POST", "/security/2fa/disable") => self.disable_two_factor(request),
            ("POST", "/security/verify2fa") => self.verify_two_factor(request),
            ("GET", "/security/check2fa") => Ok(self.check_two_factor(request)),
            ("GET", "/connections") => Ok(self.list_connections()),
            ("POST", "/connections") => self.create_connection(request),
            ("PUT", "/connections-order") => self.order_connections(request),
            ("PUT", "/connections-enable") => self.enable_connections(request),
            ("POST", "/connections-delete") => self.delete_connections(request),
            ("PUT", "/connections-group") => self.group_connections(request),
            ("POST", "/connections/test") => self.test_draft_connection(request),
            ("GET", "/credentials") => Ok(self.list_credentials()),
            ("POST", "/credentials") => self.create_credential(request),
            ("PUT", "/credentials-order") => self.order_credentials(request),
            ("PUT", "/credentials-enable") => self.enable_credentials(request),
            ("POST", "/credentials-delete") => self.delete_credentials(request),
            ("GET", p) if p.starts_with("/connections/") && p.ends_with("/secrets") => {
                self.connection_secrets_view(request)
            }
            ("DELETE", p) if p.starts_with("/connections/") && p.ends_with("/hostkey") => {
                self.clear_host_key(request)
            }
            ("POST", p) if p.starts_with("/connections/") && p.ends_with("/test") => {
                self.test_connection(request)
            }
            ("PUT", p) if p.starts_with("/connections/") && p.ends_with("/quickaccess") => {
                self.put_quick_access(request)
            }
            ("POST", p) if p.starts_with("/connections/") && p.ends_with("/copy") => {
                self.copy_connection(request)
            }
            ("PUT", p) if p.starts_with("/connections/") && p.ends_with("/enable") => {
                self.enable_connection(request)
            }
            ("PUT", p) if p.starts_with("/connections/") => self.put_connection(request),
            ("DELETE", p) if p.starts_with("/connections/") => self.delete_connection(request),
            ("GET", p) if p.starts_with("/credentials/") && p.ends_with("/secrets") => {
                self.credential_secrets_view(request)
            }
            ("POST", p) if p.starts_with("/credentials/") && p.ends_with("/copy") => {
                self.copy_credential(request)
            }
            ("PUT", p) if p.starts_with("/credentials/") && p.ends_with("/enable") => {
                self.enable_credential(request)
            }
            ("PUT", p) if p.starts_with("/credentials/") => self.put_credential(request),
            ("DELETE", p) if p.starts_with("/credentials/") => self.delete_credential(request),
            ("GET", "/sessions") => Ok(self.list_sessions()),
            ("GET", p) if p.starts_with("/sessions/") && p.ends_with("/stats") => {
                Ok(self.session_stats(request))
            }
            ("PUT", p) if p.starts_with("/sessions/") && p.ends_with("/remark") => {
                self.remark_session(request)
            }
            ("GET", p) if p.starts_with("/sessions/") && p.split('/').count() == 3 => {
                Ok(self.session_detail(request))
            }
            ("DELETE", p) if p.starts_with("/sessions/") && p.split('/').count() == 3 => {
                Ok(self.end_session(request))
            }
            ("GET", p) if p.starts_with("/sftp/") => Ok(not_implemented()),
            ("POST", p) if p.starts_with("/sftp/") => Ok(not_implemented()),
            ("DELETE", p) if p.starts_with("/sftp/") => Ok(not_implemented()),
            _ => Ok(Response::not_found()),
        };
        result.unwrap_or_else(|response| response)
    }

    fn settings_view(&self) -> Response {
        let state = Self::lock(&self.state);
        json_response(json!({
            "settings": to_value(&state.config.settings),
            "activeSessions": state.hub.active_count(),
        }))
    }

    fn list_sessions(&self) -> Response {
        let state = Self::lock(&self.state);
        json_response(Value::Array(state.hub.list()))
    }

    fn session_detail(&self, request: &HttpRequest) -> Response {
        let id = request.param("id").unwrap_or_default();
        let state = Self::lock(&self.state);
        state
            .hub
            .detail(id)
            .map(json_response)
            .unwrap_or_else(|| json_error(404, "会话不存在"))
    }

    fn session_stats(&self, request: &HttpRequest) -> Response {
        let id = request.param("id").unwrap_or_default();
        let state = Self::lock(&self.state);
        state
            .hub
            .stats(id)
            .map(json_response)
            .unwrap_or_else(|| json_error(404, "会话不存在"))
    }

    fn remark_session(&self, request: &HttpRequest) -> Result<Response, Response> {
        let id = request.param("id").unwrap_or_default().to_string();
        let value = parse_body::<Value>(request)?;
        let remark = value
            .get("remark")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let state = Self::lock(&self.state);
        state
            .hub
            .set_remark(&id, remark)
            .map(json_response)
            .ok_or_else(|| json_error(404, "会话不存在"))
    }

    fn end_session(&self, request: &HttpRequest) -> Response {
        let id = request.param("id").unwrap_or_default();
        let state = Self::lock(&self.state);
        if state.hub.end(id, "会话已手动结束") {
            json_response(json!({"ok": true}))
        } else {
            json_error(404, "会话不存在")
        }
    }

    fn put_settings(&self, request: &HttpRequest) -> Result<Response, Response> {
        let mut settings = parse_body::<Settings>(request)?;
        settings.normalize();
        let mut state = Self::lock(&self.state);
        if settings.allow_local_shell && !state.config.settings.allow_local_shell {
            require_access(&mut state, request)?;
        }
        state.config.settings = settings;
        state.hub.update_policy(&state.config.settings);
        Self::persist(&mut state)?;
        Ok(json_response(to_value(&state.config.settings)))
    }

    fn shortcuts_view(&self) -> Response {
        let state = Self::lock(&self.state);
        json_response(to_value(&state.config.shortcuts))
    }

    fn put_shortcuts(&self, request: &HttpRequest) -> Result<Response, Response> {
        let shortcuts = parse_body::<Vec<Shortcut>>(request)?;
        let shortcuts =
            normalize_shortcuts(&shortcuts).map_err(|error| json_error(400, &error.0))?;
        let mut state = Self::lock(&self.state);
        state.config.shortcuts = shortcuts.clone();
        Self::persist(&mut state)?;
        Ok(json_response(to_value(&shortcuts)))
    }

    fn layout_view(&self) -> Response {
        let state = Self::lock(&self.state);
        let value: Value = serde_json::from_str(&state.config.split_layout).unwrap_or(Value::Null);
        json_response(value)
    }

    fn put_layout(&self, request: &HttpRequest) -> Result<Response, Response> {
        let value = parse_body::<Value>(request)?;
        let raw = value.to_string();
        let mut state = Self::lock(&self.state);
        state.config.split_layout = raw;
        Self::persist(&mut state)?;
        Ok(json_response(value))
    }

    fn delete_layout(&self) -> Result<Response, Response> {
        let mut state = Self::lock(&self.state);
        state.config.split_layout = "null".to_string();
        Self::persist(&mut state)?;
        Ok(json_response(Value::Null))
    }

    fn security_view(&self, request: &HttpRequest) -> Response {
        let mut state = Self::lock(&self.state);
        let verified = verified(&mut state, request);
        json_response(to_value(&security_view(&state.config.security, verified)))
    }

    fn put_agreement(&self, request: &HttpRequest) -> Result<Response, Response> {
        let value = parse_body::<Value>(request)?;
        let accepted = value
            .get("agreementAccepted")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut state = Self::lock(&self.state);
        state.config.security.agreement_accepted = accepted;
        Self::persist(&mut state)?;
        let verified = verified(&mut state, request);
        Ok(json_response(to_value(&security_view(
            &state.config.security,
            verified,
        ))))
    }

    fn setup_two_factor(&self, request: &HttpRequest) -> Result<Response, Response> {
        let mut state = Self::lock(&self.state);
        require_access(&mut state, request)?;
        let secret = new_totp_secret();
        state.config.security.two_fa_key = secret.clone();
        Self::persist(&mut state)?;
        let account = request
            .identity
            .as_ref()
            .map(|identity| identity.user.as_str())
            .unwrap_or("admin");
        Ok(json_response(json!({
            "secret": secret,
            "url": totp_url(&secret, account),
        })))
    }

    fn enable_two_factor(&self, request: &HttpRequest) -> Result<Response, Response> {
        let code = parse_code(request)?;
        let mut state = Self::lock(&self.state);
        require_access(&mut state, request)?;
        let secret = state.config.security.two_fa_key.clone();
        if secret.is_empty() || !validate_totp(&secret, &code, unix_seconds()) {
            return Err(json_error(400, "验证码无效"));
        }
        state.config.security.two_fa_enable = true;
        Self::persist(&mut state)?;
        verified(&mut state, request);
        Ok(json_response(json!({"enabled": true})))
    }

    fn disable_two_factor(&self, request: &HttpRequest) -> Result<Response, Response> {
        let mut state = Self::lock(&self.state);
        require_access(&mut state, request)?;
        state.config.security.two_fa_enable = false;
        state.config.security.two_fa_key.clear();
        state.twofa.clear();
        Self::persist(&mut state)?;
        Ok(json_response(json!({"enabled": false})))
    }

    fn verify_two_factor(&self, request: &HttpRequest) -> Result<Response, Response> {
        let code = parse_code(request)?;
        let mut state = Self::lock(&self.state);
        let key = access_key(request);
        if state.twofa.is_locked(&key, SystemTime::now()) {
            return Err(json_error(403, "验证失败次数过多，请稍后再试"));
        }
        let secret = state.config.security.two_fa_key.clone();
        if !validate_totp(&secret, &code, unix_seconds()) {
            state.twofa.fail(&key, SystemTime::now());
            return Err(json_error(400, "验证码无效"));
        }
        state.twofa.mark(&key, SystemTime::now());
        Ok(json_response(json!({"verified": true})))
    }

    fn check_two_factor(&self, request: &HttpRequest) -> Response {
        let mut state = Self::lock(&self.state);
        let key = access_key(request);
        let now = SystemTime::now();
        let verified = state.twofa.is_verified(&key, now);
        let locked = state.twofa.is_locked(&key, now);
        let need_two_factor = matches!(
            access_decision(&state.config.security, verified),
            AccessDecision::NeedTwoFactor
        );
        json_response(json!({
            "verified": verified,
            "locked": locked,
            "need2fa": need_two_factor,
        }))
    }

    fn list_connections(&self) -> Response {
        let state = Self::lock(&self.state);
        let views: Vec<Connection> = state
            .config
            .connections
            .iter()
            .map(view_connection)
            .collect();
        json_response(to_value(&views))
    }

    fn create_connection(&self, request: &HttpRequest) -> Result<Response, Response> {
        let mut connection = parse_body::<Connection>(request)?;
        connection.key = new_key();
        connection.fill_defaults();
        connection
            .validate()
            .map_err(|error| json_error(400, &error.0))?;
        let mut state = Self::lock(&self.state);
        state.config.connections.push(connection.clone());
        Self::persist(&mut state)?;
        Ok(json_response(to_value(&view_connection(&connection))))
    }

    fn put_connection(&self, request: &HttpRequest) -> Result<Response, Response> {
        let key = request.param("key").unwrap_or_default().to_string();
        let mut updated = parse_body::<Connection>(request)?;
        updated.key = key.clone();
        updated.fill_defaults();
        let mut state = Self::lock(&self.state);
        let Some(old) = state
            .config
            .connections
            .iter()
            .find(|item| item.key == key)
            .cloned()
        else {
            return Err(json_error(404, "连接不存在"));
        };
        merge_secrets(&old, &mut updated);
        updated
            .validate()
            .map_err(|error| json_error(400, &error.0))?;
        let saved = view_connection(&updated);
        if let Some(item) = state
            .config
            .connections
            .iter_mut()
            .find(|item| item.key == key)
        {
            *item = updated;
        }
        Self::persist(&mut state)?;
        Ok(json_response(to_value(&saved)))
    }

    fn delete_connection(&self, request: &HttpRequest) -> Result<Response, Response> {
        let key = request.param("key").unwrap_or_default();
        let mut state = Self::lock(&self.state);
        let before = state.config.connections.len();
        state.config.connections.retain(|item| item.key != key);
        if state.config.connections.len() == before {
            return Err(json_error(404, "连接不存在"));
        }
        Self::persist(&mut state)?;
        Ok(json_response(json!({"ok": true})))
    }

    fn enable_connection(&self, request: &HttpRequest) -> Result<Response, Response> {
        let key = request.param("key").unwrap_or_default();
        let enabled = parse_bool(request, "enable")?;
        let mut state = Self::lock(&self.state);
        let Some(item) = state
            .config
            .connections
            .iter_mut()
            .find(|item| item.key == key)
        else {
            return Err(json_error(404, "连接不存在"));
        };
        item.enable = enabled;
        let view = view_connection(item);
        Self::persist(&mut state)?;
        Ok(json_response(to_value(&view)))
    }

    fn copy_connection(&self, request: &HttpRequest) -> Result<Response, Response> {
        let key = request.param("key").unwrap_or_default();
        let mut state = Self::lock(&self.state);
        require_access(&mut state, request)?;
        let Some(source) = state
            .config
            .connections
            .iter()
            .find(|item| item.key == key)
            .cloned()
        else {
            return Err(json_error(404, "连接不存在"));
        };
        let mut copied = source.clone();
        copied.key = new_key();
        copied.name = format!("{} 副本", source.name);
        copy_connection(&source, &mut copied);
        state.config.connections.push(copied.clone());
        Self::persist(&mut state)?;
        Ok(json_response(to_value(&view_connection(&copied))))
    }

    fn connection_secrets_view(&self, request: &HttpRequest) -> Result<Response, Response> {
        let key = request.param("key").unwrap_or_default();
        let mut state = Self::lock(&self.state);
        require_access(&mut state, request)?;
        let Some(connection) = state.config.connections.iter().find(|item| item.key == key) else {
            return Err(json_error(404, "连接不存在"));
        };
        Ok(json_response(to_value(&connection_secrets(connection))))
    }

    fn clear_host_key(&self, request: &HttpRequest) -> Result<Response, Response> {
        let key = request.param("key").unwrap_or_default();
        let mut state = Self::lock(&self.state);
        let Some(connection) = state
            .config
            .connections
            .iter_mut()
            .find(|item| item.key == key)
        else {
            return Err(json_error(404, "连接不存在"));
        };
        connection.ssh.host_key.clear();
        connection.ssh.host_key_type.clear();
        Self::persist(&mut state)?;
        Ok(json_response(json!({"ok": true})))
    }

    fn test_connection(&self, request: &HttpRequest) -> Result<Response, Response> {
        let key = request.param("key").unwrap_or_default();
        let mut state = Self::lock(&self.state);
        require_access(&mut state, request)?;
        let Some(mut connection) = state
            .config
            .connections
            .iter()
            .find(|item| item.key == key)
            .cloned()
        else {
            return Err(json_error(404, "连接不存在"));
        };
        connection
            .validate()
            .map_err(|error| json_error(400, &error.0))?;
        Ok(json_response(json!({"ok": true})))
    }

    fn test_draft_connection(&self, request: &HttpRequest) -> Result<Response, Response> {
        let mut connection = parse_body::<Connection>(request)?;
        let mut state = Self::lock(&self.state);
        require_access(&mut state, request)?;
        if !connection.key.is_empty() {
            if let Some(old) = state
                .config
                .connections
                .iter()
                .find(|item| item.key == connection.key)
            {
                merge_secrets(old, &mut connection);
            }
        }
        connection.fill_defaults();
        connection
            .validate()
            .map_err(|error| json_error(400, &error.0))?;
        Ok(json_response(json!({"ok": true})))
    }

    fn put_quick_access(&self, request: &HttpRequest) -> Result<Response, Response> {
        let key = request.param("key").unwrap_or_default();
        let dirs = parse_string_list(request, "dirs")?;
        let dirs = clean_dirs(&dirs);
        let mut state = Self::lock(&self.state);
        let Some(connection) = state
            .config
            .connections
            .iter_mut()
            .find(|item| item.key == key)
        else {
            return Err(json_error(404, "连接不存在"));
        };
        connection.quick_access_dirs = Some(dirs.clone());
        Self::persist(&mut state)?;
        Ok(json_response(to_value(&dirs)))
    }

    fn order_connections(&self, request: &HttpRequest) -> Result<Response, Response> {
        let keys = parse_keys(request)?;
        let mut state = Self::lock(&self.state);
        reorder(&mut state.config.connections, &keys);
        Self::persist(&mut state)?;
        Ok(self.list_connections())
    }

    fn enable_connections(&self, request: &HttpRequest) -> Result<Response, Response> {
        let keys = parse_keys(request)?;
        let enabled = parse_bool(request, "enable")?;
        let mut state = Self::lock(&self.state);
        set_enabled(&mut state.config.connections, &keys, enabled);
        Self::persist(&mut state)?;
        Ok(self.list_connections())
    }

    fn delete_connections(&self, request: &HttpRequest) -> Result<Response, Response> {
        let keys = parse_keys(request)?;
        let mut state = Self::lock(&self.state);
        state
            .config
            .connections
            .retain(|item| !keys.contains(&item.key));
        Self::persist(&mut state)?;
        Ok(self.list_connections())
    }

    fn group_connections(&self, request: &HttpRequest) -> Result<Response, Response> {
        let keys = parse_keys(request)?;
        let value = parse_body::<Value>(request)?;
        let mut group = value
            .get("group")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        normalize_group(&mut group).map_err(|error| json_error(400, &error.0))?;
        let mut state = Self::lock(&self.state);
        for connection in &mut state.config.connections {
            if keys.contains(&connection.key) {
                connection.group = group.clone();
            }
        }
        Self::persist(&mut state)?;
        Ok(self.list_connections())
    }

    fn list_credentials(&self) -> Response {
        let state = Self::lock(&self.state);
        let views: Vec<Credential> = state
            .config
            .credentials
            .iter()
            .map(view_credential)
            .collect();
        json_response(to_value(&views))
    }

    fn create_credential(&self, request: &HttpRequest) -> Result<Response, Response> {
        let mut credential = parse_body::<Credential>(request)?;
        credential.key = new_key();
        credential
            .validate()
            .map_err(|error| json_error(400, &error.0))?;
        let mut state = Self::lock(&self.state);
        state.config.credentials.push(credential.clone());
        Self::persist(&mut state)?;
        Ok(json_response(to_value(&view_credential(&credential))))
    }

    fn put_credential(&self, request: &HttpRequest) -> Result<Response, Response> {
        let key = request.param("key").unwrap_or_default().to_string();
        let mut updated = parse_body::<Credential>(request)?;
        updated.key = key.clone();
        let mut state = Self::lock(&self.state);
        let Some(old) = state
            .config
            .credentials
            .iter()
            .find(|item| item.key == key)
            .cloned()
        else {
            return Err(json_error(404, "认证预设不存在"));
        };
        merge_credential_secrets(&old, &mut updated);
        updated
            .validate()
            .map_err(|error| json_error(400, &error.0))?;
        let saved = view_credential(&updated);
        if let Some(item) = state
            .config
            .credentials
            .iter_mut()
            .find(|item| item.key == key)
        {
            *item = updated;
        }
        Self::persist(&mut state)?;
        Ok(json_response(to_value(&saved)))
    }

    fn delete_credential(&self, request: &HttpRequest) -> Result<Response, Response> {
        let key = request.param("key").unwrap_or_default();
        let mut state = Self::lock(&self.state);
        validate_credential_removal(&state.config.connections, key)
            .map_err(|error| json_error(400, &error.0))?;
        let before = state.config.credentials.len();
        state.config.credentials.retain(|item| item.key != key);
        if state.config.credentials.len() == before {
            return Err(json_error(404, "认证预设不存在"));
        }
        Self::persist(&mut state)?;
        Ok(json_response(json!({"ok": true})))
    }

    fn enable_credential(&self, request: &HttpRequest) -> Result<Response, Response> {
        let key = request.param("key").unwrap_or_default();
        let enabled = parse_bool(request, "enable")?;
        let mut state = Self::lock(&self.state);
        let Some(item) = state
            .config
            .credentials
            .iter_mut()
            .find(|item| item.key == key)
        else {
            return Err(json_error(404, "认证预设不存在"));
        };
        item.enable = enabled;
        let view = view_credential(item);
        Self::persist(&mut state)?;
        Ok(json_response(to_value(&view)))
    }

    fn copy_credential(&self, request: &HttpRequest) -> Result<Response, Response> {
        let key = request.param("key").unwrap_or_default();
        let mut state = Self::lock(&self.state);
        require_access(&mut state, request)?;
        let Some(source) = state
            .config
            .credentials
            .iter()
            .find(|item| item.key == key)
            .cloned()
        else {
            return Err(json_error(404, "认证预设不存在"));
        };
        let mut copied = source.clone();
        copied.key = new_key();
        copied.name = format!("{} 副本", source.name);
        state.config.credentials.push(copied.clone());
        Self::persist(&mut state)?;
        Ok(json_response(to_value(&view_credential(&copied))))
    }

    fn credential_secrets_view(&self, request: &HttpRequest) -> Result<Response, Response> {
        let key = request.param("key").unwrap_or_default();
        let mut state = Self::lock(&self.state);
        require_access(&mut state, request)?;
        let Some(credential) = state.config.credentials.iter().find(|item| item.key == key) else {
            return Err(json_error(404, "认证预设不存在"));
        };
        Ok(json_response(to_value(&credential_secrets(credential))))
    }

    fn order_credentials(&self, request: &HttpRequest) -> Result<Response, Response> {
        let keys = parse_keys(request)?;
        let mut state = Self::lock(&self.state);
        reorder(&mut state.config.credentials, &keys);
        Self::persist(&mut state)?;
        Ok(self.list_credentials())
    }

    fn enable_credentials(&self, request: &HttpRequest) -> Result<Response, Response> {
        let keys = parse_keys(request)?;
        let enabled = parse_bool(request, "enable")?;
        let mut state = Self::lock(&self.state);
        set_enabled(&mut state.config.credentials, &keys, enabled);
        Self::persist(&mut state)?;
        Ok(self.list_credentials())
    }

    fn delete_credentials(&self, request: &HttpRequest) -> Result<Response, Response> {
        let keys = parse_keys(request)?;
        let mut state = Self::lock(&self.state);
        for key in &keys {
            validate_credential_removal(&state.config.connections, key)
                .map_err(|error| json_error(400, &error.0))?;
        }
        state
            .config
            .credentials
            .retain(|item| !keys.contains(&item.key));
        Self::persist(&mut state)?;
        Ok(self.list_credentials())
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
        config.normalize_loaded();
        let mut state = Self::lock(&self.state);
        state.store = Some(store);
        state.config = config;
        state.hub.update_policy(&state.config.settings);
        state.initialized = true;
        Ok(())
    }

    fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError> {
        if runtime.is_cancelled() {
            return Err(ModuleError("runtime cancelled".into()));
        }
        let state = Self::lock(&self.state);
        state.hub.start_janitor();
        drop(state);
        let mut state = Self::lock(&self.state);
        state.started = true;
        state.stopped = false;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let mut state = Self::lock(&self.state);
        state.hub.stop_janitor();
        state.hub.close_all();
        state.started = false;
        state.stopped = true;
        Ok(())
    }

    fn routes(&self) -> Vec<crate::Route> {
        routes()
    }

    fn handle(&self, request: &HttpRequest) -> Option<Response> {
        Some(self.handle(request))
    }

    fn websocket(&self, request: &HttpRequest) -> Option<Arc<dyn WebSocketConnection>> {
        let path = request.path.strip_prefix("/api/webterminal")?;
        let (cols, rows) = parse_query_size(&request.query);
        let mut state = Self::lock(&self.state);
        require_access(&mut state, request).ok()?;
        let hub = Arc::clone(&state.hub);
        if path.starts_with("/connections/") && path.ends_with("/ws") {
            let key = request.param("key").unwrap_or_default();
            let connection = state
                .config
                .connections
                .iter()
                .find(|item| item.key == key)
                .cloned();
            let allow_local_shell = state.config.settings.allow_local_shell;
            drop(state);
            let connection = connection?;
            if connection.typ == TYPE_LOCAL && !allow_local_shell {
                return Some(rejected("本机 Shell 未开启", 1008, "local shell disabled"));
            }
            if connection.typ != TYPE_LOCAL {
                return Some(rejected(
                    format!("{} 终端执行器尚未实现", connection.typ),
                    1000,
                    "",
                ));
            }
            return hub
                .open(OpenOptions {
                    connection,
                    cols,
                    rows,
                    notice: local_shell_notice(),
                })
                .ok();
        }
        if path.starts_with("/sessions/") && path.ends_with("/ws") {
            let id = request.param("id").unwrap_or_default();
            drop(state);
            return hub.attach_id(id, cols, rows).ok();
        }
        None
    }
}

fn local_shell_notice() -> Option<String> {
    if Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() {
        Some("当前运行环境为容器，部分系统命令可能不可用".to_string())
    } else {
        None
    }
}

fn to_value<T: Serialize>(value: &T) -> Value {
    serde_json::to_value(value).unwrap_or(Value::Null)
}

fn json_response(value: Value) -> Response {
    Response::json(200, value.to_string())
}

fn json_error(status: u16, message: &str) -> Response {
    Response::json(status, json!({"error": message}).to_string())
}

fn not_implemented() -> Response {
    Response::json(
        501,
        json!({"error": "该接口将在执行器阶段实现"}).to_string(),
    )
}

fn parse_body<T: DeserializeOwned>(request: &HttpRequest) -> Result<T, Response> {
    serde_json::from_slice(&request.body).map_err(|error| json_error(400, &error.to_string()))
}

fn parse_code(request: &HttpRequest) -> Result<String, Response> {
    let value = parse_body::<Value>(request)?;
    let code = value
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_string();
    if code.is_empty() {
        return Err(json_error(400, "验证码不能为空"));
    }
    Ok(code)
}

fn parse_bool(request: &HttpRequest, field: &str) -> Result<bool, Response> {
    let value = parse_body::<Value>(request)?;
    Ok(value
        .get(field)
        .and_then(Value::as_bool)
        .or_else(|| value.get("enabled").and_then(Value::as_bool))
        .or_else(|| value.get("value").and_then(Value::as_bool))
        .unwrap_or(false))
}

fn parse_keys(request: &HttpRequest) -> Result<Vec<String>, Response> {
    let value = parse_body::<Value>(request)?;
    let entries = value
        .get("keys")
        .and_then(Value::as_array)
        .or_else(|| value.as_array())
        .cloned()
        .unwrap_or_default();
    Ok(entries
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect())
}

fn parse_string_list(request: &HttpRequest, field: &str) -> Result<Vec<String>, Response> {
    let value = parse_body::<Value>(request)?;
    let entries = value
        .get(field)
        .and_then(Value::as_array)
        .or_else(|| value.as_array())
        .cloned()
        .unwrap_or_default();
    Ok(entries
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect())
}

fn new_key() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let sequence = {
        let mut next_key = NEXT_KEY.lock().unwrap_or_else(|error| error.into_inner());
        let sequence = *next_key;
        *next_key = sequence.wrapping_add(1);
        sequence
    };
    format!("{nanos:x}{sequence:04x}")
}

fn unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn access_key(request: &HttpRequest) -> String {
    if let Some(identity) = request.identity.as_ref() {
        return format!("u:{}", identity.user);
    }
    if let Some(token) = request.header("authorization") {
        return format!("t:{token}");
    }
    format!(
        "ip:{}",
        request.header("x-forwarded-for").unwrap_or("unknown")
    )
}

fn verified(state: &mut State, request: &HttpRequest) -> bool {
    state
        .twofa
        .is_verified(&access_key(request), SystemTime::now())
}

fn require_access(state: &mut State, request: &HttpRequest) -> Result<(), Response> {
    let key = access_key(request);
    let now = SystemTime::now();
    if state.twofa.is_locked(&key, now) {
        return Err(json_error(403, "验证失败次数过多，请稍后再试"));
    }
    match access_decision(&state.config.security, state.twofa.is_verified(&key, now)) {
        AccessDecision::Allow => Ok(()),
        AccessDecision::NeedAgreement => Err(json_error(403, "请先同意安全协议")),
        AccessDecision::NeedTwoFactor => Err(json_error(403, "需要二次验证")),
    }
}

fn shells_view() -> Response {
    let mut shells: Vec<String> = fs::read_to_string("/etc/shells")
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with('/') && !line.is_empty())
        .map(str::to_string)
        .collect();
    shells.sort();
    shells.dedup();
    if shells.is_empty() {
        shells = vec!["/bin/sh".to_string(), "/bin/bash".to_string()];
    }
    json_response(to_value(&shells))
}

trait Keyed {
    fn item_key(&self) -> &str;
    fn set_item_enabled(&mut self, enabled: bool);
}

impl Keyed for Connection {
    fn item_key(&self) -> &str {
        &self.key
    }

    fn set_item_enabled(&mut self, enabled: bool) {
        self.enable = enabled;
    }
}

impl Keyed for Credential {
    fn item_key(&self) -> &str {
        &self.key
    }

    fn set_item_enabled(&mut self, enabled: bool) {
        self.enable = enabled;
    }
}

fn reorder<T: Keyed>(items: &mut Vec<T>, keys: &[String]) {
    let mut ordered = Vec::with_capacity(items.len());
    for key in keys {
        if let Some(pos) = items
            .iter()
            .position(|item| item.item_key() == key.as_str())
        {
            ordered.push(items.remove(pos));
        }
    }
    ordered.append(items);
    *items = ordered;
}

fn set_enabled<T: Keyed>(items: &mut [T], keys: &[String], enabled: bool) {
    for item in items {
        if keys.iter().any(|key| key == item.item_key()) {
            item.set_item_enabled(enabled);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn temp_dir(name: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gately-webterminal-{name}-{unique}"));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn module(dir: &Path) -> Module {
        let mut module = Module::new();
        let env = Env::new(
            dir.to_path_buf(),
            Arc::new(gately_logbuf::LogBuffer::new(100)),
        );
        module.init(&env).expect("init");
        module
    }

    fn json_body(response: &Response) -> Value {
        serde_json::from_slice(&response.body).expect("json body")
    }

    #[test]
    fn settings_round_trip_persists_to_webterminal_json() {
        let dir = temp_dir("settings");
        let module = module(&dir);
        let mut request = HttpRequest::new("PUT", "/api/webterminal/settings");
        request.body = br#"{"maxSessions":7,"bufferSize":999999}"#.to_vec();
        let response = module.handle(&request);
        assert_eq!(response.status, 200);
        assert_eq!(json_body(&response)["maxSessions"], 7);

        let response = module.handle(&HttpRequest::new("GET", "/api/webterminal/settings"));
        assert_eq!(json_body(&response)["settings"]["maxSessions"], 7);
        assert_eq!(json_body(&response)["activeSessions"], 0);
        let saved = fs::read_to_string(dir.join("webterminal.json")).expect("config");
        assert!(saved.contains("\"maxSessions\": 7"));
        assert!(saved.contains("\"bufferSize\": 16384"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_routes_report_empty_hub() {
        let dir = temp_dir("sessions");
        let module = module(&dir);
        let list = module.handle(&HttpRequest::new("GET", "/api/webterminal/sessions"));
        assert_eq!(json_body(&list).as_array().map(Vec::len), Some(0));

        let mut request = HttpRequest::new("GET", "/api/webterminal/sessions/{id}/stats");
        request
            .params
            .push(("id".to_string(), "missing".to_string()));
        assert_eq!(module.handle(&request).status, 404);

        let mut request = HttpRequest::new("DELETE", "/api/webterminal/sessions/{id}");
        request
            .params
            .push(("id".to_string(), "missing".to_string()));
        assert_eq!(module.handle(&request).status, 404);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn websocket_gate_closes_local_shell_when_disabled() {
        struct NoopSink;
        impl gately_module::WebSocketSink for NoopSink {
            fn send(&self, _frame: gately_module::WebSocketFrame) -> std::io::Result<()> {
                Ok(())
            }
            fn is_closed(&self) -> bool {
                false
            }
        }

        let dir = temp_dir("ws-gate");
        let module = module(&dir);
        let mut agreement = HttpRequest::new("POST", "/api/webterminal/security/agreement");
        agreement.body = br#"{"agreementAccepted":true}"#.to_vec();
        assert_eq!(module.handle(&agreement).status, 200);

        let mut create = HttpRequest::new("POST", "/api/webterminal/connections");
        create.body = br#"{"name":"local","type":"local"}"#.to_vec();
        let response = module.handle(&create);
        let key = json_body(&response)["key"]
            .as_str()
            .expect("key")
            .to_string();

        let mut ws = HttpRequest::new("GET", "/api/webterminal/connections/{key}/ws");
        ws.params.push(("key".to_string(), key));
        let connection = module.websocket(&ws).expect("websocket connection");
        let frames = connection.start(Arc::new(NoopSink));
        assert!(frames.iter().any(|frame| match frame {
            gately_module::WebSocketFrame::Text(text) =>
                String::from_utf8_lossy(text).contains("本机 Shell 未开启"),
            _ => false,
        }));
        assert!(frames.iter().any(|frame| matches!(
            frame,
            gately_module::WebSocketFrame::Close { code: 1008, .. }
        )));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn connection_crud_masks_secrets_and_gates_secrets_access() {
        let dir = temp_dir("connections");
        let module = module(&dir);
        let mut request = HttpRequest::new("POST", "/api/webterminal/connections");
        request.body = br#"{"name":"server","type":"ssh","ssh":{"host":"example.com","username":"root","password":"pw"}}"#.to_vec();
        let response = module.handle(&request);
        assert_eq!(response.status, 200);
        let key = json_body(&response)["key"]
            .as_str()
            .expect("key")
            .to_string();
        assert_eq!(json_body(&response)["ssh"]["password"], SECRET_MASK);

        let mut request = HttpRequest::new("GET", "/api/webterminal/connections/{key}/secrets");
        request.params.push(("key".to_string(), key.clone()));
        assert_eq!(module.handle(&request).status, 403);

        let mut agreement = HttpRequest::new("POST", "/api/webterminal/security/agreement");
        agreement.body = br#"{"agreementAccepted":true}"#.to_vec();
        assert_eq!(module.handle(&agreement).status, 200);
        assert_eq!(module.handle(&request).status, 200);
        assert_eq!(json_body(&module.handle(&request))["ssh.password"], "pw");

        let mut update = HttpRequest::new("PUT", "/api/webterminal/connections/{key}");
        update.params.push(("key".to_string(), key.clone()));
        update.body = br#"{"name":"server","type":"ssh","ssh":{"host":"example.com","username":"root","password":"********"}}"#.to_vec();
        assert_eq!(module.handle(&update).status, 200);
        assert_eq!(json_body(&module.handle(&request))["ssh.password"], "pw");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn shortcuts_and_split_layout_round_trip() {
        let dir = temp_dir("layout");
        let module = module(&dir);
        let mut shortcuts = HttpRequest::new("PUT", "/api/webterminal/globalshortcuts");
        shortcuts.body = br#"[{"name":"ls","command":"ls -la","sendEnter":true}]"#.to_vec();
        assert_eq!(module.handle(&shortcuts).status, 200);
        let saved = fs::read_to_string(dir.join("webterminal.json")).expect("config");
        assert!(saved.contains("\"sendEnter\": true"));

        let mut layout = HttpRequest::new("PUT", "/api/webterminal/splitlayout");
        layout.body = br#"{"left":1,"right":2}"#.to_vec();
        let response = module.handle(&layout);
        assert_eq!(response.status, 200);
        let response = module.handle(&HttpRequest::new("GET", "/api/webterminal/splitlayout"));
        assert_eq!(json_body(&response)["left"], 1);
        let _ = fs::remove_dir_all(&dir);
    }
}
