//! docker 的配置持久化、settings/secrets、任务管理与 Engine 只读接口。
//!
//! 容器写操作、镜像拉取、Compose、exec/SFTP 与自身升级仍在后续执行器阶段实现。

use crate::*;
use gately_config::Store;
use gately_module::{
    Env, Module as ModuleTrait, ModuleError, Request as HttpRequest, Response, Runtime,
};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Default)]
struct State {
    store: Option<Store>,
    settings: Settings,
    tasks: BTreeMap<String, Task>,
    sequence: u64,
    client: Option<Client>,
    initialized: bool,
    started: bool,
    stopped: bool,
}

/// Go docker `Module` 的 Rust 运行时对应物。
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

    /// 供后续容器/镜像执行器登记任务；任务只保存在内存，与 Go 行为一致。
    pub fn start_task(&self, kind: &str, title: &str) -> Task {
        let mut state = Self::lock(&self.state);
        state.sequence += 1;
        let id = format!("{}-{:04x}", base36(unix_seconds() as u64), state.sequence);
        let task = Task::new(id, kind, title);
        state.tasks.insert(task.id.clone(), task.clone());
        prune_tasks(&mut state.tasks);
        task
    }

    fn lock(state: &Arc<Mutex<State>>) -> MutexGuard<'_, State> {
        state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn persist(state: &mut State) -> Result<(), Response> {
        let Some(store) = state.store.clone() else {
            return Err(json_error(500, "配置存储未初始化"));
        };
        let mut bytes = serde_json::to_vec_pretty(&state.settings)
            .map_err(|error| json_error(500, &error.to_string()))?;
        bytes.push(b'\n');
        store
            .save_raw(ID, &bytes)
            .map_err(|error| json_error(500, &error.to_string()))
    }

    fn handle(&self, request: &HttpRequest) -> Response {
        let Some(path) = request.path.strip_prefix("/api/docker") else {
            return Response::not_found();
        };
        let method = request.method.to_ascii_uppercase();
        let result = match (method.as_str(), path) {
            ("GET", "/settings") => Ok(self.settings_view()),
            ("PUT", "/settings") => self.put_settings(request),
            ("GET", "/settings/secrets") => Ok(self.settings_secrets()),
            ("GET", "/tasks") => Ok(self.list_tasks()),
            ("DELETE", "/tasks") => Ok(self.delete_tasks()),
            ("GET", p) if p.starts_with("/tasks/") => Ok(self.task_detail(request)),
            ("POST", p) if p.starts_with("/tasks/") && p.ends_with("/cancel") => {
                self.cancel_task(request)
            }
            ("GET", "/containers") => self.daemon_json("/containers/json?all=1"),
            ("GET", "/images") => self.daemon_json("/images/json"),
            ("GET", "/networks") => self.daemon_json("/networks"),
            ("GET", "/volumes") => self.daemon_json("/volumes"),
            ("GET", "/info") => self.daemon_json("/info"),
            ("GET", "/disk-usage") => self.daemon_json("/system/df"),
            ("POST", "/prune") => self.prune(request),
            ("POST", "/images/search") => self.search_images(request),
            ("POST", "/networks") => self.create_network(request),
            ("POST", "/volumes") => self.create_volume(request),
            ("POST", p) if p.starts_with("/containers/") && p.ends_with("/rename") => {
                self.rename_container(request)
            }
            ("POST", p) if p.starts_with("/containers/") && p.ends_with("/commit") => {
                self.commit_container(request)
            }
            ("POST", p) if p.starts_with("/containers/") && p.split('/').count() == 4 => {
                self.container_action(request)
            }
            ("DELETE", p) if p.starts_with("/containers/") && p.split('/').count() == 3 => {
                self.delete_container(request)
            }
            ("GET", p) if p.starts_with("/images/") && p.split('/').count() == 3 => {
                self.image_detail(request)
            }
            ("POST", p) if p.starts_with("/images/") && p.ends_with("/tag") => {
                self.tag_image(request)
            }
            ("DELETE", p) if p.starts_with("/images/") && p.split('/').count() == 3 => {
                self.delete_image(request)
            }
            ("DELETE", p) if p.starts_with("/networks/") && p.split('/').count() == 3 => {
                self.delete_network(request)
            }
            ("POST", p) if p.starts_with("/networks/") && p.ends_with("/connect") => {
                self.connect_network(request, true)
            }
            ("POST", p) if p.starts_with("/networks/") && p.ends_with("/disconnect") => {
                self.connect_network(request, false)
            }
            ("DELETE", p) if p.starts_with("/volumes/") && p.split('/').count() == 3 => {
                self.delete_volume(request)
            }
            ("GET", p) if p.starts_with("/containers/") && p.ends_with("/logs") => {
                self.daemon_logs(request)
            }
            ("GET", p) if p.starts_with("/containers/") && p.ends_with("/stats") => self
                .daemon_json(&format!(
                    "/containers/{}/stats?stream=false",
                    request.param("id").unwrap_or_default()
                )),
            ("GET", p) if p.starts_with("/containers/") && p.ends_with("/processes") => self
                .daemon_json(&format!(
                    "/containers/{}/top?ps_args=aux",
                    request.param("id").unwrap_or_default()
                )),
            ("GET", p) if p.starts_with("/containers/") && p.split('/').count() == 3 => self
                .daemon_json(&format!(
                    "/containers/{}/json",
                    request.param("id").unwrap_or_default()
                )),
            _ => Ok(not_implemented()),
        };
        result.unwrap_or_else(|response| response)
    }

    fn settings_view(&self) -> Response {
        let state = Self::lock(&self.state);
        json_response(to_value(&mask_settings(&state.settings)))
    }

    fn put_settings(&self, request: &HttpRequest) -> Result<Response, Response> {
        let incoming = parse_body::<Settings>(request)?;
        normalize_docker_host(&incoming.host).map_err(|error| json_error(400, &error.0))?;
        validate_proxy(&incoming.proxy).map_err(|error| json_error(400, &error.0))?;
        let mut merged = merge_settings(&state_settings(&self.state)?, &incoming);
        if merged.auto_check_hours < 0 {
            merged.auto_check_hours = 0;
        }
        let mut state = Self::lock(&self.state);
        state.settings = merged.clone();
        Self::persist(&mut state)?;
        Ok(json_response(to_value(&mask_settings(&merged))))
    }

    fn settings_secrets(&self) -> Response {
        let state = Self::lock(&self.state);
        let mut secrets = Map::new();
        for registry in &state.settings.registries {
            if !registry.password.is_empty() {
                secrets.insert(
                    format!("registry:{}", registry.server),
                    Value::String(registry.password.clone()),
                );
            }
        }
        json_response(Value::Object(secrets))
    }

    fn list_tasks(&self) -> Response {
        let state = Self::lock(&self.state);
        let mut tasks: Vec<Task> = state.tasks.values().cloned().collect();
        tasks.sort_by_key(|task| std::cmp::Reverse(task.started));
        let views: Vec<Value> = tasks.iter().map(|task| task_view(task, false)).collect();
        json_response(Value::Array(views))
    }

    fn task_detail(&self, request: &HttpRequest) -> Response {
        let id = request.param("id").unwrap_or_default();
        let state = Self::lock(&self.state);
        match state.tasks.get(id) {
            Some(task) => json_response(task_view(task, true)),
            None => json_error(404, "任务不存在"),
        }
    }

    fn cancel_task(&self, request: &HttpRequest) -> Result<Response, Response> {
        let id = request.param("id").unwrap_or_default();
        let mut state = Self::lock(&self.state);
        let task = cancel_task(&mut state.tasks, id).map_err(|error| json_error(409, &error.0))?;
        Ok(json_response(task_view(&task, true)))
    }

    fn delete_tasks(&self) -> Response {
        let mut state = Self::lock(&self.state);
        state.tasks.retain(|_, task| task.status == TASK_RUNNING);
        json_response(json!({"ok": true}))
    }

    fn daemon_json(&self, path: &str) -> Result<Response, Response> {
        Ok(json_response(self.daemon_value("GET", path, None)?))
    }

    fn daemon_value(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<Value, Response> {
        let bytes = self.daemon_request(method, path, body)?;
        Ok(serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    fn daemon_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<Vec<u8>, Response> {
        let mut state = Self::lock(&self.state);
        let client = daemon(&mut state)?;
        client
            .request(method, path, body)
            .map_err(api_error_response)
    }

    fn daemon_logs(&self, request: &HttpRequest) -> Result<Response, Response> {
        let id = request.param("id").unwrap_or_default();
        let path = format!("/containers/{id}/logs?stdout=1&stderr=1&tail=100");
        let body = self.daemon_request("GET", &path, None)?;
        Ok(Response::text(200, demux(&body)))
    }

    fn daemon_ok(&self, method: &str, path: &str) -> Result<Response, Response> {
        self.daemon_request(method, path, Some(b"{}"))?;
        Ok(json_response(json!({"ok": true})))
    }

    fn prune(&self, request: &HttpRequest) -> Result<Response, Response> {
        let body = parse_body::<Value>(request)?;
        let target = body
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let all = body.get("all").and_then(Value::as_bool).unwrap_or(false);
        let endpoint =
            prune_endpoint(target, all).ok_or_else(|| json_error(400, "不支持的清理目标"))?;
        let value = self.daemon_value("POST", &endpoint, Some(b"{}"))?;
        let (deleted, space_reclaimed) = parse_prune_result(&value);
        Ok(json_response(json!({
            "deleted": deleted,
            "spaceReclaimed": space_reclaimed,
        })))
    }

    fn search_images(&self, request: &HttpRequest) -> Result<Response, Response> {
        let body = parse_body::<Value>(request)?;
        let term = required_string(&body, "term", "搜索关键词不能为空")?;
        let limit = body.get("limit").and_then(Value::as_i64).unwrap_or(25);
        let limit = if limit <= 0 || limit > 100 { 25 } else { limit };
        let path = format!("/images/search?term={}&limit={limit}", query_escape(&term));
        let value = self.daemon_value("GET", &path, None)?;
        let views: Vec<Value> = value
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|item| {
                json!({
                    "name": item.get("name").and_then(Value::as_str).unwrap_or_default(),
                    "description": item.get("description").and_then(Value::as_str).unwrap_or_default(),
                    "stars": item.get("star_count").and_then(Value::as_i64).unwrap_or(0),
                    "official": item.get("is_official").and_then(Value::as_bool).unwrap_or(false),
                })
            })
            .collect();
        Ok(json_response(Value::Array(views)))
    }

    fn create_network(&self, request: &HttpRequest) -> Result<Response, Response> {
        let body = parse_body::<Value>(request)?;
        let name = required_string(&body, "name", "网络名称不能为空")?;
        let driver = optional_string(&body, "driver", "bridge");
        let subnet = optional_string(&body, "subnet", "");
        let gateway = optional_string(&body, "gateway", "");
        if !gateway.is_empty() && subnet.is_empty() {
            return Err(json_error(400, "指定网关时必须同时指定子网"));
        }
        let mut payload = json!({
            "Name": name,
            "Driver": driver,
            "Internal": body.get("internal").and_then(Value::as_bool).unwrap_or(false),
            "Attachable": body.get("attachable").and_then(Value::as_bool).unwrap_or(false),
            "EnableIPv6": body.get("ipv6").and_then(Value::as_bool).unwrap_or(false),
        });
        if !subnet.is_empty() {
            let mut config = json!({"Subnet": subnet});
            if !gateway.is_empty() {
                config["Gateway"] = json!(gateway);
            }
            payload["IPAM"] = json!({"Driver": "default", "Config": [config]});
        }
        let value = self.daemon_value(
            "POST",
            "/networks/create",
            Some(payload.to_string().as_bytes()),
        )?;
        Ok(json_response(json!({
            "id": value.get("Id").and_then(Value::as_str).unwrap_or_default(),
        })))
    }

    fn delete_network(&self, request: &HttpRequest) -> Result<Response, Response> {
        let id = request.param("id").unwrap_or_default();
        let inspect = self.daemon_value("GET", &format!("/networks/{id}"), None)?;
        let name = inspect
            .get("Name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if matches!(name, "bridge" | "host" | "none") {
            return Err(json_error(400, "内置网络不能删除"));
        }
        let real_id = inspect.get("Id").and_then(Value::as_str).unwrap_or(id);
        self.daemon_ok("DELETE", &format!("/networks/{real_id}"))
    }

    fn connect_network(&self, request: &HttpRequest, connect: bool) -> Result<Response, Response> {
        let id = request.param("id").unwrap_or_default();
        let body = parse_body::<Value>(request)?;
        let container = required_string(&body, "container", "容器不能为空")?;
        let mut endpoint = json!({"Container": container});
        if connect {
            let mut config = Map::new();
            if let Some(aliases) = body.get("aliases").and_then(Value::as_array) {
                if !aliases.is_empty() {
                    config.insert("Aliases".to_string(), Value::Array(aliases.clone()));
                }
            }
            if let Some(ip) = body
                .get("ip")
                .and_then(Value::as_str)
                .filter(|ip| !ip.is_empty())
            {
                let key = if ip.contains(':') {
                    "IPv6Address"
                } else {
                    "IPv4Address"
                };
                config.insert("IPAMConfig".to_string(), json!({key: ip}));
            }
            if !config.is_empty() {
                endpoint["EndpointConfig"] = Value::Object(config);
            }
        } else {
            endpoint["Force"] = json!(body.get("force").and_then(Value::as_bool).unwrap_or(false));
        }
        let action = if connect { "connect" } else { "disconnect" };
        let path = format!("/networks/{id}/{action}");
        self.daemon_request("POST", &path, Some(endpoint.to_string().as_bytes()))?;
        Ok(json_response(json!({"ok": true})))
    }

    fn create_volume(&self, request: &HttpRequest) -> Result<Response, Response> {
        let body = parse_body::<Value>(request)?;
        let name = required_string(&body, "name", "卷名称不能为空")?;
        let driver = optional_string(&body, "driver", "local");
        let payload = json!({"Name": name, "Driver": driver});
        self.daemon_request(
            "POST",
            "/volumes/create",
            Some(payload.to_string().as_bytes()),
        )?;
        Ok(json_response(json!({"ok": true})))
    }

    fn delete_volume(&self, request: &HttpRequest) -> Result<Response, Response> {
        let name = request.param("name").unwrap_or_default();
        let suffix = if query_value(request, "force").as_deref() == Some("1") {
            "?force=1"
        } else {
            ""
        };
        self.daemon_ok("DELETE", &format!("/volumes/{name}{suffix}"))
    }

    fn rename_container(&self, request: &HttpRequest) -> Result<Response, Response> {
        let id = request.param("id").unwrap_or_default();
        let body = parse_body::<Value>(request)?;
        let name = required_string(&body, "name", "容器名称不能为空")?;
        if !valid_container_name(&name) {
            return Err(json_error(400, "容器名称无效"));
        }
        let path = format!("/containers/{id}/rename?name={}", query_escape(&name));
        self.daemon_ok("POST", &path)
    }

    fn commit_container(&self, request: &HttpRequest) -> Result<Response, Response> {
        let id = request.param("id").unwrap_or_default();
        let body = parse_body::<Value>(request)?;
        let repo = required_string(&body, "repo", "仓库名不能为空")?;
        let mut query = format!("repo={}", query_escape(&repo));
        if let Some(tag) = body
            .get("tag")
            .and_then(Value::as_str)
            .filter(|tag| !tag.is_empty())
        {
            query.push_str(&format!("&tag={}", query_escape(tag)));
        }
        if let Some(comment) = body
            .get("comment")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            query.push_str(&format!("&comment={}", query_escape(comment)));
        }
        if body.get("pause").and_then(Value::as_bool).unwrap_or(true) {
            query.push_str("&pause=1");
        }
        let value = self.daemon_value(
            "POST",
            &format!("/containers/{id}/commit?{query}"),
            Some(b"{}"),
        )?;
        Ok(json_response(json!({
            "id": value.get("Id").and_then(Value::as_str).unwrap_or_default(),
        })))
    }

    fn container_action(&self, request: &HttpRequest) -> Result<Response, Response> {
        let id = request.param("id").unwrap_or_default();
        let action = request.param("action").unwrap_or_default();
        if !matches!(
            action,
            "start" | "stop" | "restart" | "pause" | "unpause" | "kill"
        ) {
            return Err(json_error(400, "不支持的操作"));
        }
        self.daemon_ok("POST", &format!("/containers/{id}/{action}"))
    }

    fn delete_container(&self, request: &HttpRequest) -> Result<Response, Response> {
        let id = request.param("id").unwrap_or_default();
        let suffix = if query_value(request, "volumes").as_deref() == Some("1") {
            "?v=1"
        } else {
            ""
        };
        self.daemon_ok("DELETE", &format!("/containers/{id}{suffix}"))
    }

    fn image_detail(&self, request: &HttpRequest) -> Result<Response, Response> {
        let id = request.param("id").unwrap_or_default();
        let image = esc_path(id);
        let inspect = self.daemon_value("GET", &format!("/images/{image}/json"), None)?;
        let history = self.daemon_value("GET", &format!("/images/{image}/history"), None)?;
        let config = inspect.get("Config");
        let layers: Vec<Value> = history
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|item| {
                json!({
                    "createdBy": item.get("CreatedBy").and_then(Value::as_str).unwrap_or_default(),
                    "size": item.get("Size").and_then(Value::as_i64).unwrap_or(0),
                    "created": item.get("Created").and_then(Value::as_str).unwrap_or_default(),
                })
            })
            .collect();
        Ok(json_response(json!({
            "id": inspect.get("Id").and_then(Value::as_str).unwrap_or_default(),
            "tags": inspect.get("RepoTags").cloned().unwrap_or(Value::Null),
            "size": inspect.get("Size").and_then(Value::as_i64).unwrap_or(0),
            "created": inspect.get("Created").and_then(Value::as_str).unwrap_or_default(),
            "os": inspect.get("Os").and_then(Value::as_str).unwrap_or_default(),
            "arch": inspect.get("Architecture").and_then(Value::as_str).unwrap_or_default(),
            "author": inspect.get("Author").and_then(Value::as_str).unwrap_or_default(),
            "cmd": config.and_then(|value| value.get("Cmd")).cloned().unwrap_or(Value::Null),
            "entrypoint": config.and_then(|value| value.get("Entrypoint")).cloned().unwrap_or(Value::Null),
            "env": config.and_then(|value| value.get("Env")).cloned().unwrap_or(Value::Null),
            "exposedPorts": config.and_then(|value| value.get("ExposedPorts")).cloned().unwrap_or(Value::Null),
            "workdir": config.and_then(|value| value.get("WorkingDir")).and_then(Value::as_str).unwrap_or_default(),
            "user": config.and_then(|value| value.get("User")).and_then(Value::as_str).unwrap_or_default(),
            "labels": config.and_then(|value| value.get("Labels")).cloned().unwrap_or(Value::Null),
            "layers": layers,
        })))
    }

    fn tag_image(&self, request: &HttpRequest) -> Result<Response, Response> {
        let id = request.param("id").unwrap_or_default();
        let body = parse_body::<Value>(request)?;
        let repo = required_string(&body, "repo", "仓库名不能为空")?;
        let tag = optional_string(&body, "tag", "latest");
        let path = format!(
            "/images/{}/tag?repo={}&tag={}",
            esc_path(id),
            query_escape(&repo),
            query_escape(&tag)
        );
        self.daemon_ok("POST", &path)
    }

    fn delete_image(&self, request: &HttpRequest) -> Result<Response, Response> {
        let id = request.param("id").unwrap_or_default();
        let suffix = if query_value(request, "force").as_deref() == Some("1") {
            "?force=1"
        } else {
            ""
        };
        let value =
            self.daemon_value("DELETE", &format!("/images/{}{suffix}", esc_path(id)), None)?;
        Ok(json_response(json!({"ok": true, "items": value})))
    }
}

fn api_error_response(error: ApiError) -> Response {
    match error.status {
        Some(status @ (400 | 404 | 409)) => json_error(status, &error.message),
        _ => json_error(502, &error.message),
    }
}

fn query_value(request: &HttpRequest, name: &str) -> Option<String> {
    request.query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (key == name).then(|| value.to_string())
    })
}

fn query_escape(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn required_string(value: &Value, field: &str, message: &str) -> Result<String, Response> {
    value
        .get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
        .ok_or_else(|| json_error(400, message))
}

fn optional_string(value: &Value, field: &str, default: &str) -> String {
    value
        .get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .unwrap_or(default)
        .to_string()
}

fn daemon(state: &mut State) -> Result<&Client, Response> {
    let host =
        normalize_docker_host(&state.settings.host).map_err(|error| json_error(400, &error.0))?;
    let needs_new = match state.client.as_ref() {
        Some(client) => client.host() != host.as_str(),
        None => true,
    };
    if needs_new {
        state.client = Some(Client::new(&host).map_err(|error| json_error(400, &error.0))?);
    }
    Ok(state.client.as_ref().expect("client initialized"))
}

fn state_settings(state: &Arc<Mutex<State>>) -> Result<Settings, Response> {
    Ok(Module::lock(state).settings.clone())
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
        let settings = serde_json::from_slice::<Settings>(&bytes).unwrap_or_default();
        let mut state = Self::lock(&self.state);
        state.store = Some(store);
        state.settings = settings;
        state.initialized = true;
        Ok(())
    }

    fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError> {
        if runtime.is_cancelled() {
            return Err(ModuleError("runtime cancelled".into()));
        }
        let mut state = Self::lock(&self.state);
        state.started = true;
        state.stopped = false;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let mut state = Self::lock(&self.state);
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

fn parse_body<T: serde::de::DeserializeOwned>(request: &HttpRequest) -> Result<T, Response> {
    serde_json::from_slice(&request.body).map_err(|error| json_error(400, &error.to_string()))
}

fn validate_proxy(setting: &str) -> Result<(), DockerError> {
    let value = normalize_proxy(setting);
    if matches!(value.as_str(), "" | DIRECT_PROXY | UPDATE_PROXY) {
        return Ok(());
    }
    let (scheme, rest) = value
        .split_once("://")
        .ok_or_else(|| DockerError::new(format!("代理地址无效: {value}")))?;
    if !matches!(scheme, "http" | "https" | "socks5" | "socks5h") || rest.is_empty() {
        return Err(DockerError::new(format!("代理地址无效: {value}")));
    }
    let authority = rest.split('/').next().unwrap_or(rest);
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| DockerError::new(format!("代理端口无效: {value}")))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| DockerError::new(format!("代理端口无效: {value}")))?;
    if host.is_empty() || port == 0 {
        return Err(DockerError::new(format!("代理地址无效: {value}")));
    }
    Ok(())
}

fn task_view(task: &Task, full: bool) -> Value {
    let mut view = Map::new();
    view.insert("id".into(), Value::String(task.id.clone()));
    view.insert("kind".into(), Value::String(task.kind.clone()));
    view.insert("title".into(), Value::String(task.title.clone()));
    view.insert("status".into(), Value::String(task.status.clone()));
    view.insert("error".into(), Value::String(task.error.clone()));
    view.insert("started".into(), Value::String(rfc3339(task.started)));
    view.insert(
        "finished".into(),
        task.finished
            .map(rfc3339)
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    view.insert("cancelling".into(), Value::Bool(task.cancelling));
    if full {
        view.insert(
            "lines".into(),
            Value::Array(task.lines.iter().cloned().map(Value::String).collect()),
        );
        view.insert("items".into(), to_value(&task.items));
    }
    Value::Object(view)
}

fn unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn base36(mut value: u64) -> String {
    if value == 0 {
        return "0".to_string();
    }
    let mut out = Vec::new();
    while value > 0 {
        let digit = (value % 36) as u8;
        out.push(if digit < 10 {
            b'0' + digit
        } else {
            b'a' + digit - 10
        });
        value /= 36;
    }
    out.reverse();
    String::from_utf8(out).unwrap_or_default()
}

fn rfc3339(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        day_seconds / 3600,
        (day_seconds % 3600) / 60,
        day_seconds % 60
    )
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    (year + if month <= 2 { 1 } else { 0 }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::{Path, PathBuf};
    use std::thread;

    fn temp_dir(name: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gately-docker-{name}-{unique}"));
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
    fn settings_round_trip_masks_registry_passwords() {
        let dir = temp_dir("settings");
        let module = module(&dir);
        let mut request = HttpRequest::new("PUT", "/api/docker/settings");
        request.body = br#"{"host":"unix:///var/run/docker.sock","mirrors":["https://m.example","https://m.example"],"registries":[{"server":"ghcr.io","username":"u","password":"secret"}],"proxy":"direct","autoCheckHours":6}"#.to_vec();
        let response = module.handle(&request);
        assert_eq!(response.status, 200);
        assert_eq!(
            json_body(&response)["registries"][0]["password"],
            SECRET_MASK
        );
        assert_eq!(
            json_body(&response)["mirrors"].as_array().map(Vec::len),
            Some(1)
        );

        let view = module.handle(&HttpRequest::new("GET", "/api/docker/settings"));
        assert_eq!(json_body(&view)["registries"][0]["password"], SECRET_MASK);
        let secrets = module.handle(&HttpRequest::new("GET", "/api/docker/settings/secrets"));
        assert_eq!(json_body(&secrets)["registry:ghcr.io"], "secret");
        let saved = fs::read_to_string(dir.join("docker.json")).expect("config");
        assert!(saved.contains("\"autoCheckHours\": 6"));
        assert!(saved.contains("\"secret\""));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_reject_invalid_host_and_proxy() {
        let dir = temp_dir("invalid");
        let module = module(&dir);
        let mut request = HttpRequest::new("PUT", "/api/docker/settings");
        request.body = br#"{"host":"ftp://bad"}"#.to_vec();
        assert_eq!(module.handle(&request).status, 400);
        request.body = br#"{"proxy":"socks5://"}"#.to_vec();
        assert_eq!(module.handle(&request).status, 400);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn task_routes_expose_summary_detail_cancel_and_delete() {
        let dir = temp_dir("tasks");
        let module = module(&dir);
        let task = module.start_task("pull", "拉取镜像");
        let list = module.handle(&HttpRequest::new("GET", "/api/docker/tasks"));
        let list = json_body(&list).as_array().expect("list").clone();
        assert_eq!(list.len(), 1);
        assert!(list[0].get("lines").is_none());
        assert_eq!(list[0]["id"], task.id);

        let mut detail_request = HttpRequest::new("GET", "/api/docker/tasks/{id}");
        detail_request
            .params
            .push(("id".to_string(), task.id.clone()));
        let detail = module.handle(&detail_request);
        assert_eq!(
            json_body(&detail)["lines"].as_array().map(Vec::len),
            Some(0)
        );
        assert!(json_body(&detail)["started"]
            .as_str()
            .is_some_and(|value| value.ends_with('Z')));

        let mut cancel_request = HttpRequest::new("POST", "/api/docker/tasks/{id}/cancel");
        cancel_request
            .params
            .push(("id".to_string(), task.id.clone()));
        assert_eq!(module.handle(&cancel_request).status, 200);
        assert_eq!(module.handle(&cancel_request).status, 200);

        let mut state = Module::lock(&module.state);
        if let Some(item) = state.tasks.get_mut(&task.id) {
            item.finish(None, true, SystemTime::now());
        }
        drop(state);
        assert_eq!(
            module
                .handle(&HttpRequest::new("DELETE", "/api/docker/tasks"))
                .status,
            200
        );
        let list = module.handle(&HttpRequest::new("GET", "/api/docker/tasks"));
        assert_eq!(json_body(&list).as_array().map(Vec::len), Some(0));
        let _ = fs::remove_dir_all(&dir);
    }

    fn http_response(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn engine_read_endpoints_negotiate_version_and_decode_json() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let Ok(mut stream) = stream else { continue };
                let mut raw = Vec::new();
                let mut byte = [0u8; 1];
                while !raw.ends_with(b"\r\n\r\n") {
                    if stream.read_exact(&mut byte).is_err() {
                        break;
                    }
                    raw.push(byte[0]);
                }
                let request = String::from_utf8_lossy(&raw);
                let body = if request.contains("/version ") {
                    r#"{"ApiVersion":"1.43","MinAPIVersion":"1.24"}"#
                } else {
                    r#"[{"Id":"c1","Names":["/demo"]}]"#
                };
                let _ = stream.write_all(http_response(body).as_bytes());
                let _ = stream.flush();
            }
        });

        let dir = temp_dir("engine");
        let module = module(&dir);
        let mut settings = HttpRequest::new("PUT", "/api/docker/settings");
        settings.body = format!(r#"{{"host":"tcp://{addr}"}}"#).into_bytes();
        assert_eq!(module.handle(&settings).status, 200);

        let response = module.handle(&HttpRequest::new("GET", "/api/docker/containers"));
        assert_eq!(response.status, 200);
        assert_eq!(json_body(&response)[0]["Id"], "c1");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn synchronous_write_endpoints_map_daemon_responses() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        thread::spawn(move || {
            for stream in listener.incoming().take(16) {
                let Ok(mut stream) = stream else { continue };
                let mut raw = Vec::new();
                let mut byte = [0u8; 1];
                while !raw.ends_with(b"\r\n\r\n") {
                    if stream.read_exact(&mut byte).is_err() {
                        break;
                    }
                    raw.push(byte[0]);
                }
                let request = String::from_utf8_lossy(&raw).into_owned();
                let content_length = request
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                let mut discarded = vec![0u8; content_length];
                let _ = stream.read_exact(&mut discarded);
                let body = if request.contains("/version ") {
                    r#"{"ApiVersion":"1.43","MinAPIVersion":"1.24"}"#
                } else if request.contains("/images/search?") {
                    r#"[{"name":"nginx","description":"web","star_count":12,"is_official":true}]"#
                } else if request.contains("/networks/create ") {
                    r#"{"Id":"n1"}"#
                } else if request.contains("/networks/bridge ") {
                    r#"{"Id":"bridge","Name":"bridge"}"#
                } else if request.contains("/networks/n1 ") {
                    r#"{"Id":"n1","Name":"custom"}"#
                } else if request.contains("/containers/prune ") {
                    r#"{"ContainersDeleted":["a","b"],"SpaceReclaimed":123}"#
                } else {
                    "{}"
                };
                let _ = stream.write_all(http_response(body).as_bytes());
                let _ = stream.flush();
            }
        });

        let dir = temp_dir("writes");
        let module = module(&dir);
        let mut settings = HttpRequest::new("PUT", "/api/docker/settings");
        settings.body = format!(r#"{{"host":"tcp://{addr}"}}"#).into_bytes();
        assert_eq!(module.handle(&settings).status, 200);

        let mut prune = HttpRequest::new("POST", "/api/docker/prune");
        prune.body = br#"{"target":"containers"}"#.to_vec();
        let response = module.handle(&prune);
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        assert_eq!(json_body(&response)["deleted"], 2);
        assert_eq!(json_body(&response)["spaceReclaimed"], 123);

        let mut search = HttpRequest::new("POST", "/api/docker/images/search");
        search.body = br#"{"term":"nginx"}"#.to_vec();
        let response = module.handle(&search);
        assert_eq!(json_body(&response)[0]["name"], "nginx");
        assert_eq!(json_body(&response)[0]["stars"], 12);

        let mut create = HttpRequest::new("POST", "/api/docker/networks");
        create.body = br#"{"name":"custom"}"#.to_vec();
        assert_eq!(json_body(&module.handle(&create))["id"], "n1");

        let mut action = HttpRequest::new("POST", "/api/docker/containers/c1/start");
        action.params.push(("id".into(), "c1".into()));
        action.params.push(("action".into(), "start".into()));
        assert_eq!(module.handle(&action).status, 200);

        let mut delete = HttpRequest::new("DELETE", "/api/docker/networks/{id}");
        delete.params.push(("id".into(), "bridge".into()));
        assert_eq!(module.handle(&delete).status, 400);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unimplemented_container_subroutes_are_not_proxied() {
        let dir = temp_dir("subroute");
        let module = module(&dir);
        let mut request = HttpRequest::new("GET", "/api/docker/containers/c1/secrets");
        request.params.push(("id".to_string(), "c1".to_string()));
        assert_eq!(module.handle(&request).status, 501);
        let _ = fs::remove_dir_all(&dir);
    }
}
