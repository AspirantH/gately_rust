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
            ("POST", "/prune") => self.daemon_json_post("/containers/prune"),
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
        let mut state = Self::lock(&self.state);
        let client = daemon(&mut state)?;
        let value = client
            .get_json(path)
            .map_err(|error| json_error(502, &error.0))?;
        Ok(json_response(value))
    }

    fn daemon_json_post(&self, path: &str) -> Result<Response, Response> {
        let mut state = Self::lock(&self.state);
        let client = daemon(&mut state)?;
        let body = client
            .request("POST", path, Some(b"{}"))
            .map_err(|error| json_error(502, &error.0))?;
        let value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        Ok(json_response(value))
    }

    fn daemon_logs(&self, request: &HttpRequest) -> Result<Response, Response> {
        let id = request.param("id").unwrap_or_default();
        let path = format!("/containers/{id}/logs?stdout=1&stderr=1&tail=100");
        let mut state = Self::lock(&self.state);
        let client = daemon(&mut state)?;
        let body = client
            .get_bytes(&path)
            .map_err(|error| json_error(502, &error.0))?;
        Ok(Response::text(200, demux(&body)))
    }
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
    fn unimplemented_container_subroutes_are_not_proxied() {
        let dir = temp_dir("subroute");
        let module = module(&dir);
        let mut request = HttpRequest::new("GET", "/api/docker/containers/c1/secrets");
        request.params.push(("id".to_string(), "c1".to_string()));
        assert_eq!(module.handle(&request).status, 501);
        let _ = fs::remove_dir_all(&dir);
    }
}
