//! docker 的配置持久化、settings/secrets、任务管理与 Engine 只读接口。
//!
//! 容器写操作、镜像拉取、Compose、exec/SFTP 与自身升级仍在后续执行器阶段实现。

use crate::*;
use gately_config::Store;
use gately_logbuf::LogBuffer;
use gately_module::{
    Env, Module as ModuleTrait, ModuleError, Request as HttpRequest, Response, Runtime,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
#[cfg(unix)]
use std::time::Instant;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(test)]
static TEST_SELF_PREFIXES: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct BuildRequest {
    tag: String,
    dockerfile: String,
    git_url: String,
    build_args: BTreeMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct UpgradeBatchRequest {
    ids: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct ComposeCreateRequest {
    name: String,
    content: String,
    dir: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct ComposeConfigRequest {
    content: String,
    path: String,
}

#[derive(Debug, Clone)]
struct ComposeProject {
    name: String,
    working_dir: String,
    config_files: Vec<String>,
    containers: Vec<Value>,
    managed: bool,
}

struct ContainerGuard {
    state: Arc<Mutex<State>>,
    id: String,
}

impl Drop for ContainerGuard {
    fn drop(&mut self) {
        let mut state = Module::lock(&self.state);
        state.busy.remove(&self.id);
    }
}

#[derive(Debug, Default)]
struct CheckOutcome {
    id: String,
    has_update: bool,
    latest: String,
    skipped: String,
    error: String,
}

#[derive(Debug, Default)]
struct SelfUpgradeResult {
    up_to_date: bool,
    #[allow(dead_code)]
    helper: String,
}

#[derive(Debug, Default)]
struct State {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    settings: Settings,
    tasks: BTreeMap<String, Task>,
    cancels: BTreeMap<String, Arc<AtomicBool>>,
    sequence: u64,
    updates: BTreeMap<String, UpdateInfo>,
    busy: BTreeSet<String>,
    compose_cache: Option<(bool, String, SystemTime)>,
    compose_cli_override: Option<ComposeCli>,
    compose_cli_forced_missing: bool,
    self_executable_override: Option<String>,
    collect_cancel: Arc<AtomicBool>,
    collect_started: bool,
    client: Option<Client>,
    event_watcher: Option<EventWatcher>,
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

    /// 登记一个仅用于状态展示的任务；任务只保存在内存，与 Go 行为一致。
    pub fn start_task(&self, kind: &str, title: &str) -> Task {
        let mut state = Self::lock(&self.state);
        state.sequence += 1;
        let id = format!("{}-{}", base36(unix_seconds() as u64), state.sequence);
        let task = Task::new(id, kind, title);
        state.tasks.insert(task.id.clone(), task.clone());
        prune_tasks(&mut state.tasks);
        task
    }

    /// 登记并后台执行真实任务；进度行写入任务详情，取消标记会传递给执行器。
    pub fn start_task_with<F>(&self, kind: &str, title: impl Into<String>, job: F) -> String
    where
        F: FnOnce(Arc<AtomicBool>, Arc<dyn Fn(String) + Send + Sync>) -> Result<(), DockerError>
            + Send
            + 'static,
    {
        self.start_task_with_id(kind, title, move |_, cancel, progress| {
            job(cancel, progress)
        })
    }

    /// 与 `start_task_with` 相同，但把任务 ID 交给执行器，便于更新任务项。
    pub fn start_task_with_id<F>(&self, kind: &str, title: impl Into<String>, job: F) -> String
    where
        F: FnOnce(
                String,
                Arc<AtomicBool>,
                Arc<dyn Fn(String) + Send + Sync>,
            ) -> Result<(), DockerError>
            + Send
            + 'static,
    {
        let (id, cancel) = {
            let mut state = Self::lock(&self.state);
            state.sequence += 1;
            let id = format!("{}-{}", base36(unix_seconds() as u64), state.sequence);
            let task = Task::new(id.clone(), kind, title);
            state.tasks.insert(id.clone(), task);
            prune_tasks(&mut state.tasks);
            let cancel = Arc::new(AtomicBool::new(false));
            state.cancels.insert(id.clone(), Arc::clone(&cancel));
            (id, cancel)
        };
        let state = Arc::clone(&self.state);
        let task_id = id.clone();
        let progress: Arc<dyn Fn(String) + Send + Sync> = Arc::new(move |line| {
            let mut state = Self::lock(&state);
            if let Some(task) = state.tasks.get_mut(&task_id) {
                task.append_line(line);
            }
        });

        let state = Arc::clone(&self.state);
        let task_id = id.clone();
        let job_id = id.clone();
        let finish_cancel = Arc::clone(&cancel);
        thread::spawn(move || {
            let error = job(job_id, cancel, progress).err().map(|error| error.0);
            let cancelled = finish_cancel.load(Ordering::SeqCst);
            let mut state = Self::lock(&state);
            if let Some(task) = state.tasks.get_mut(&task_id) {
                task.finish(error.as_deref(), cancelled, SystemTime::now());
            }
            state.cancels.remove(&task_id);
        });
        id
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
            ("GET", "/containers") => self.container_list(),
            ("GET", "/compose/projects") => self.compose_list(),
            ("POST", "/compose/projects") => self.compose_create(request),
            ("POST", p) if p.starts_with("/compose/") && p.ends_with("/up") => {
                self.compose_up(request)
            }
            ("POST", p) if p.starts_with("/compose/") && p.ends_with("/pull") => {
                self.compose_pull(request)
            }
            ("GET", p) if p.starts_with("/compose/") && p.ends_with("/config") => {
                self.compose_config_get(request)
            }
            ("PUT", p) if p.starts_with("/compose/") && p.ends_with("/config") => {
                self.compose_config_put(request)
            }
            ("GET", p) if p.starts_with("/compose/") && p.ends_with("/logs") => {
                self.compose_logs(request)
            }
            ("POST", p) if p.starts_with("/compose/") && p.split('/').count() == 4 => {
                self.compose_action(request)
            }
            ("DELETE", p) if p.starts_with("/compose/") && p.split('/').count() == 3 => {
                self.compose_delete(request)
            }
            ("GET", p) if p.ends_with("/files/list") => self.file_list(request),
            ("GET", p) if p.ends_with("/files/read") => self.file_read(request),
            ("GET", p) if p.ends_with("/files/download") => self.file_download(request),
            ("POST", p) if p.ends_with("/files/write") => self.file_write(request),
            ("POST", p) if p.ends_with("/files/mkdir") => self.file_mkdir(request),
            ("POST", p) if p.ends_with("/files/rename") => self.file_rename(request),
            ("POST", p) if p.ends_with("/files/upload") => self.file_upload(request),
            ("DELETE", p) if p.starts_with("/containers/") && p.ends_with("/files") => {
                self.file_delete(request)
            }
            ("GET", "/images") => self.image_list(),
            ("GET", "/networks") => self.network_list(),
            ("GET", "/volumes") => self.volume_list(),
            ("GET", "/info") => self.info(),
            ("GET", "/disk-usage") => self.disk_usage(),
            ("POST", "/prune") => self.prune(request),
            ("POST", "/containers/check-all") => self.check_all(),
            ("POST", "/containers/upgrade-batch") => self.upgrade_batch(request),
            ("POST", "/images/upgrade-check") => self.check_all(),
            ("POST", "/images/pull") => self.image_pull(request),
            ("POST", "/images/push") => self.image_push(request),
            ("POST", "/images/load") => self.image_load(request),
            ("POST", "/images/build") => self.image_build(request),
            ("POST", "/images/search") => self.search_images(request),
            ("POST", "/networks") => self.create_network(request),
            ("POST", "/volumes") => self.create_volume(request),
            ("POST", p) if p.starts_with("/containers/") && p.ends_with("/rename") => {
                self.rename_container(request)
            }
            ("POST", p) if p.starts_with("/containers/") && p.ends_with("/commit") => {
                self.commit_container(request)
            }
            ("POST", p) if p.starts_with("/containers/") && p.ends_with("/check") => {
                self.container_check(request)
            }
            ("POST", p) if p.starts_with("/containers/") && p.ends_with("/upgrade") => {
                self.upgrade_container(request)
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
            ("GET", p) if p.starts_with("/containers/") && p.ends_with("/secrets") => {
                self.container_secrets(request)
            }
            ("GET", p) if p.starts_with("/containers/") && p.ends_with("/logs") => {
                self.container_logs(request)
            }
            ("GET", p) if p.starts_with("/containers/") && p.ends_with("/stats") => {
                self.container_stats(request)
            }
            ("GET", p) if p.starts_with("/containers/") && p.ends_with("/processes") => {
                self.container_processes(request)
            }
            ("GET", p) if p.starts_with("/containers/") && p.split('/').count() == 3 => {
                self.container_detail(request)
            }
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
        if !state.tasks.contains_key(id) {
            return Err(json_error(404, "任务不存在"));
        }
        let task = cancel_task(&mut state.tasks, id).map_err(|_| json_error(409, "任务已结束"))?;
        if let Some(cancel) = state.cancels.get(id) {
            cancel.store(true, Ordering::SeqCst);
        }
        Ok(json_response(task_view(&task, true)))
    }

    fn delete_tasks(&self) -> Response {
        let mut state = Self::lock(&self.state);
        state.tasks.retain(|_, task| task.status == TASK_RUNNING);
        let running: BTreeSet<String> = state.tasks.keys().cloned().collect();
        state.cancels.retain(|id, _| running.contains(id));
        json_response(json!({"ok": true}))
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

    fn client_from_settings(settings: &Settings) -> Result<Client, Response> {
        let host =
            normalize_docker_host(&settings.host).map_err(|error| json_error(400, &error.0))?;
        Client::new(&host).map_err(|error| json_error(400, &error.0))
    }

    fn image_pull(&self, request: &HttpRequest) -> Result<Response, Response> {
        let settings = state_settings(&self.state)?;
        let body: Value = parse_body(request)?;
        let reference = required_string(&body, "ref", "镜像名称不能为空")?;
        let client = Self::client_from_settings(&settings)?;
        let task_settings = settings.clone();
        let task_reference = reference.clone();
        let id = self.start_task_with(
            "pull",
            format!("拉取镜像 {reference}"),
            move |cancel, progress| {
                pull_image_with_mirrors(
                    &client,
                    &task_settings,
                    &task_reference,
                    cancel.as_ref(),
                    progress.as_ref(),
                )
            },
        );
        Ok(json_response(json!({"task": id})))
    }

    fn image_push(&self, request: &HttpRequest) -> Result<Response, Response> {
        let settings = state_settings(&self.state)?;
        let body: Value = parse_body(request)?;
        let reference = required_string(&body, "ref", "镜像名称不能为空")?;
        let client = Self::client_from_settings(&settings)?;
        let task_settings = settings.clone();
        let task_reference = reference.clone();
        let id = self.start_task_with(
            "push",
            format!("推送镜像 {reference}"),
            move |cancel, progress| {
                if cancel.load(Ordering::SeqCst) {
                    return Err(DockerError::new("任务已中断"));
                }
                let mut throttle =
                    ProgressThrottle::new(|line| progress(line), Duration::from_secs(1));
                let auth = {
                    let value = registry_auth(&task_settings, &task_reference);
                    if value.is_empty() {
                        EMPTY_REGISTRY_AUTH.to_string()
                    } else {
                        value
                    }
                };
                let (image, tag) = split_ref(&task_reference);
                let mut path = format!("/images/{}/push", esc_path(&image));
                if !tag.is_empty() {
                    path.push_str(&format!("?tag={}", query_escape(&tag)));
                }
                let headers = [("X-Registry-Auth", auth.as_str())];
                let result = client.request_stream("POST", &path, &headers, None, |message| {
                    if cancel.load(Ordering::SeqCst) {
                        return Err(ApiError::new("任务已中断"));
                    }
                    throttle.add(&message);
                    Ok(())
                });
                throttle.flush();
                result.map_err(|error| DockerError::new(error.message))
            },
        );
        Ok(json_response(json!({"task": id})))
    }

    fn image_load(&self, request: &HttpRequest) -> Result<Response, Response> {
        let settings = state_settings(&self.state)?;
        let client = Self::client_from_settings(&settings)?;
        let mut output = String::new();
        client
            .request_stream(
                "POST",
                "/images/load?quiet=0",
                &[("Content-Type", "application/x-tar")],
                Some(&request.body),
                |message| {
                    let text = message.stream.trim();
                    let text = if text.is_empty() {
                        message.status.trim()
                    } else {
                        text
                    };
                    if !text.is_empty() {
                        output.push_str(text);
                        output.push('\n');
                    }
                    Ok(())
                },
            )
            .map_err(api_error_response)?;
        Ok(json_response(json!({"output": output.trim().to_string()})))
    }

    fn image_build(&self, request: &HttpRequest) -> Result<Response, Response> {
        let settings = state_settings(&self.state)?;
        let body: BuildRequest = parse_body(request)?;
        let tag = body.tag.trim().to_string();
        if tag.is_empty() {
            return Err(json_error(400, "镜像标签不能为空"));
        }
        let git_url = body.git_url.trim().to_string();
        let dockerfile_empty = body.dockerfile.trim().is_empty();
        if dockerfile_empty == git_url.is_empty() {
            return Err(json_error(400, "dockerfile 与 gitUrl 必须二选一"));
        }
        let context = if dockerfile_empty {
            Vec::new()
        } else {
            build_inline_context(&body.dockerfile)
        };
        let client = Self::client_from_settings(&settings)?;
        let auth = registry_config(&settings);
        let mut query = BTreeMap::new();
        query.insert("rm", "1".to_string());
        query.insert("t", tag.clone());
        if !git_url.is_empty() {
            query.insert("remote", git_url);
        }
        if !body.build_args.is_empty() {
            query.insert("buildargs", json!(&body.build_args).to_string());
        }
        let path = format!(
            "/build?{}",
            query
                .iter()
                .map(|(key, value)| format!("{key}={}", query_escape(value)))
                .collect::<Vec<_>>()
                .join("&")
        );
        let id = self.start_task_with(
            "build",
            format!("构建镜像 {tag}"),
            move |cancel, progress| {
                if cancel.load(Ordering::SeqCst) {
                    return Err(DockerError::new("任务已中断"));
                }
                let throttle_progress = Arc::clone(&progress);
                let mut throttle = ProgressThrottle::new(
                    move |line| throttle_progress(line),
                    Duration::from_secs(1),
                );
                let line_progress = Arc::clone(&progress);
                let mut headers: Vec<(&str, &str)> = Vec::new();
                if !auth.is_empty() {
                    headers.push(("X-Registry-Config", auth.as_str()));
                }
                if !context.is_empty() {
                    headers.push(("Content-Type", "application/x-tar"));
                }
                let payload = if context.is_empty() {
                    None
                } else {
                    Some(context.as_slice())
                };
                let result = client.request_stream("POST", &path, &headers, payload, |message| {
                    if cancel.load(Ordering::SeqCst) {
                        return Err(ApiError::new("任务已中断"));
                    }
                    for line in message.stream_lines() {
                        line_progress(line);
                    }
                    throttle.add(&message);
                    Ok(())
                });
                throttle.flush();
                result.map_err(|error| DockerError::new(error.message))
            },
        );
        Ok(json_response(json!({"task": id})))
    }

    fn upgrade_container(&self, request: &HttpRequest) -> Result<Response, Response> {
        let raw = request
            .param("id")
            .filter(|id| !id.trim().is_empty())
            .ok_or_else(|| json_error(400, "容器 ID 不能为空"))?;
        let settings = state_settings(&self.state)?;
        let client = Self::client_from_settings(&settings)?;
        let info = client
            .get_json(&format!("/containers/{}/json", esc_path(raw)))
            .map_err(api_error_response)?;
        let id = {
            let full = field_string(&info, "Id");
            if full.is_empty() {
                raw.to_string()
            } else {
                full
            }
        };
        let guard =
            acquire_container(&self.state, &id).ok_or_else(|| json_error(409, "正在升级"))?;
        if is_self_id(&id) {
            let outcome = self
                .start_self_upgrade(&client, &settings, &id)
                .map_err(|error| json_error(502, &error.0))?;
            drop(guard);
            if outcome.up_to_date {
                let mut state = Self::lock(&self.state);
                state.updates.insert(
                    id.clone(),
                    UpdateInfo {
                        checked: Some(SystemTime::now()),
                        ..UpdateInfo::default()
                    },
                );
            }
            return Ok(json_response(
                json!({"id": id, "self": true, "upToDate": outcome.up_to_date}),
            ));
        }
        let cancel = AtomicBool::new(false);
        let noop: &dyn Fn(String) = &|_| {};
        let new_id = upgrade_container_inner(&client, &settings, &id, &cancel, noop)
            .map_err(|error| json_error(502, &error.0))?;
        drop(guard);
        {
            let mut state = Self::lock(&self.state);
            state.updates.remove(&id);
        }
        Ok(json_response(json!({"id": new_id})))
    }

    fn upgrade_batch(&self, request: &HttpRequest) -> Result<Response, Response> {
        let body = parse_body::<UpgradeBatchRequest>(request)?;
        let ids = dedupe_ids(&body.ids);
        if ids.is_empty() {
            return Err(json_error(400, "请选择要升级的容器"));
        }
        if ids.len() > MAX_BATCH_UPGRADE {
            return Err(json_error(
                400,
                &format!("一次最多升级 {MAX_BATCH_UPGRADE} 个容器"),
            ));
        }
        let settings = state_settings(&self.state)?;
        let client = Self::client_from_settings(&settings)?;
        let resolved = resolve_container_ids(&client, &ids);
        let task_settings = settings.clone();
        let state = Arc::clone(&self.state);
        let task_id = self.start_task_with_id(
            "upgrade",
            format!("批量升级 {} 个容器", resolved.len()),
            move |task_id, cancel, progress| {
                task_set_items(&state, &task_id, &resolved);
                let result = (|| -> Result<(), DockerError> {
                    let mut failed = 0usize;
                    let mut self_target: Option<(usize, String, String)> = None;
                    for (index, cid) in resolved.iter().enumerate() {
                        if cancel.load(Ordering::SeqCst) {
                            return Err(DockerError::new("任务已中断"));
                        }
                        let info = client
                            .get_json(&format!("/containers/{}/json", esc_path(cid)))
                            .ok();
                        let label = info
                            .as_ref()
                            .map(|value| {
                                field_string(value, "Name")
                                    .trim_start_matches('/')
                                    .to_string()
                            })
                            .filter(|name| !name.is_empty())
                            .unwrap_or_else(|| short_id(cid));
                        if is_self_id(cid) {
                            self_target = Some((index, label, cid.clone()));
                            continue;
                        }
                        let Some(guard) = acquire_container(&state, cid) else {
                            failed += 1;
                            progress(format!("{label}: 正在被其它操作占用，已跳过"));
                            task_set_item(
                                &state,
                                &task_id,
                                index,
                                ITEM_SKIPPED,
                                Some("正在被其它操作占用"),
                            );
                            continue;
                        };
                        progress(format!("{label}: 开始升级"));
                        task_set_item(&state, &task_id, index, ITEM_RUNNING, None);
                        let upgraded = upgrade_container_inner(
                            &client,
                            &task_settings,
                            cid,
                            cancel.as_ref(),
                            progress.as_ref(),
                        );
                        drop(guard);
                        match upgraded {
                            Ok(new_id) => {
                                task_set_item(&state, &task_id, index, ITEM_DONE, None);
                                {
                                    let mut state = Module::lock(&state);
                                    state.updates.remove(cid);
                                }
                                progress(format!(
                                    "{label}: 升级完成，新容器 {}",
                                    short_id(&new_id)
                                ));
                            }
                            Err(error) => {
                                failed += 1;
                                progress(format!("{label}: 升级失败 {}", error.0));
                                task_set_item(&state, &task_id, index, ITEM_FAILED, Some(&error.0));
                            }
                        }
                    }
                    if let Some((index, label, cid)) = self_target {
                        if cancel.load(Ordering::SeqCst) {
                            return Err(DockerError::new("任务已中断"));
                        }
                        if failed > 0 {
                            progress(format!(
                                "{label}: 其它容器升级失败，Gately 自身暂不升级，请处理后单独升级"
                            ));
                            task_set_item(
                                &state,
                                &task_id,
                                index,
                                ITEM_SKIPPED,
                                Some("其它容器升级失败，Gately 自身暂不升级"),
                            );
                        } else {
                            if let Some(guard) = acquire_container(&state, &cid) {
                                progress(format!("{label}: 开始升级 Gately 自身"));
                                task_set_item(&state, &task_id, index, ITEM_RUNNING, None);
                                let module = Self {
                                    state: Arc::clone(&state),
                                };
                                let outcome =
                                    module.start_self_upgrade(&client, &task_settings, &cid);
                                drop(guard);
                                match outcome {
                                    Ok(result) if result.up_to_date => {
                                        progress(format!("{label}: 已是最新"));
                                        task_set_item(&state, &task_id, index, ITEM_DONE, None);
                                    }
                                    Ok(_) => {
                                        progress(format!(
                                            "{label}: 已交由辅助容器重建，Gately 即将重启"
                                        ));
                                        task_set_item(&state, &task_id, index, ITEM_DONE, None);
                                    }
                                    Err(error) => {
                                        failed += 1;
                                        progress(format!("{label}: 升级失败 {}", error.0));
                                        task_set_item(
                                            &state,
                                            &task_id,
                                            index,
                                            ITEM_FAILED,
                                            Some(&error.0),
                                        );
                                    }
                                }
                            } else {
                                failed += 1;
                                progress(format!("{label}: 正在被其它操作占用，已跳过"));
                                task_set_item(
                                    &state,
                                    &task_id,
                                    index,
                                    ITEM_SKIPPED,
                                    Some("正在被其它操作占用"),
                                );
                            }
                        }
                    }
                    if failed > 0 {
                        Err(DockerError::new(format!("{failed} 个容器升级失败")))
                    } else {
                        Ok(())
                    }
                })();
                task_mark_pending_skipped(&state, &task_id, "任务已中断，未升级");
                result
            },
        );
        Ok(json_response(json!({"task": task_id})))
    }

    fn log_message(&self, source: &str, level: &str, message: impl Into<String>) {
        let logs = {
            let state = Self::lock(&self.state);
            state.logs.clone()
        };
        if let Some(logs) = logs {
            logs.push(level, source, message);
        }
    }

    fn self_executable(&self) -> Result<String, DockerError> {
        let override_path = {
            let state = Self::lock(&self.state);
            state.self_executable_override.clone()
        };
        if let Some(path) = override_path {
            return Ok(path);
        }
        std::env::current_exe()
            .map(|path| path.to_string_lossy().into_owned())
            .map_err(|error| DockerError::new(format!("无法确定程序路径: {error}")))
    }

    fn helper_docker_access(
        &self,
        host: &str,
        info: &Value,
    ) -> Result<(String, Vec<String>), DockerError> {
        let Some(sock) = host.strip_prefix("unix://") else {
            return Ok((host.to_string(), Vec::new()));
        };
        let mounts = array_items(info.get("Mounts"))
            .iter()
            .map(|item| MountBinding {
                source: field_string(item, "Source"),
                destination: field_string(item, "Destination"),
            })
            .collect::<Vec<_>>();
        let binds = helper_docker_access(&mounts, sock)?;
        Ok((host.to_string(), binds))
    }

    fn self_upgrade_running(&self, client: &Client, name: &str) -> Result<bool, DockerError> {
        let list = client
            .get_json("/containers/json?all=1")
            .map_err(|error| DockerError::new(error.message))?;
        Ok(array_items(Some(&list)).iter().any(|item| {
            field_string_map(item.get("Labels"))
                .get(SELF_UPGRADE_LABEL)
                .is_some_and(|target| target == name)
                && helper_pending_state(&field_string(item, "State"))
        }))
    }

    fn start_self_upgrade(
        &self,
        client: &Client,
        settings: &Settings,
        id: &str,
    ) -> Result<SelfUpgradeResult, DockerError> {
        let info = client
            .get_json(&format!("/containers/{}/json", esc_path(id)))
            .map_err(|error| DockerError::new(error.message))?;
        let (reference, current, name) = container_image(&info)?;
        let name = name.trim_start_matches('/').to_string();
        let (host, binds) = self.helper_docker_access(&settings.host, &info)?;
        let executable = self.self_executable()?;
        if self.self_upgrade_running(client, &name)? {
            return Err(DockerError::new(
                "已有升级正在进行，Gately 即将重启，请稍后刷新页面".to_string(),
            ));
        }
        self.log_message(
            &name,
            "info",
            format!("开始升级 Gately 自身，拉取 {reference}"),
        );
        let logs = {
            let state = Self::lock(&self.state);
            state.logs.clone()
        };
        let cancel = AtomicBool::new(false);
        let progress: &dyn Fn(String) = &|line| {
            if let Some(logs) = &logs {
                logs.push("info", &name, line);
            }
        };
        pull_image_with_mirrors(client, settings, &reference, &cancel, progress)
            .map_err(|error| DockerError::new(format!("拉取镜像失败: {}", error.0)))?;
        let latest =
            image_id(client, &reference).map_err(|error| DockerError::new(error.message))?;
        if latest.is_empty() || latest == current {
            self.log_message(
                &name,
                "info",
                format!("镜像 {reference} 已是最新，无需升级"),
            );
            return Ok(SelfUpgradeResult {
                up_to_date: true,
                helper: String::new(),
            });
        }
        let network_mode = field_string(
            info.get("HostConfig").unwrap_or(&Value::Null),
            "NetworkMode",
        );
        let body = json!({
            "Image": current,
            "Entrypoint": [executable],
            "Cmd": [SELF_UPGRADE_COMMAND, "-host", &host, "-container", id],
            "Labels": {SELF_UPGRADE_LABEL: &name},
            "HostConfig": {
                "Binds": strings_value(binds),
                "NetworkMode": network_mode,
            },
        });
        let helper_name = format!("{name}-upgrade-{}", compact_timestamp(SystemTime::now()));
        let path = format!("/containers/create?name={}", query_escape(&helper_name));
        let payload = body.to_string();
        let created = client
            .request("POST", &path, Some(payload.as_bytes()))
            .map_err(|error| {
                DockerError::new(format!("创建升级辅助容器失败: {}", error.message))
            })?;
        let helper_id = serde_json::from_slice::<Value>(&created)
            .ok()
            .and_then(|value| value.get("Id").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_default();
        if helper_id.is_empty() {
            return Err(DockerError::new("创建升级辅助容器失败: 未返回容器 ID"));
        }
        if let Err(error) = client.request(
            "POST",
            &format!("/containers/{}/start", esc_path(&helper_id)),
            None,
        ) {
            let _ = client.request(
                "DELETE",
                &format!("/containers/{}?force=1", esc_path(&helper_id)),
                None,
            );
            return Err(DockerError::new(format!(
                "启动升级辅助容器失败: {}",
                error.message
            )));
        }
        self.log_message(
            &name,
            "info",
            format!("已拉取新镜像，由辅助容器 {helper_name} 重建容器，Gately 即将重启"),
        );
        Ok(SelfUpgradeResult {
            up_to_date: false,
            helper: helper_id,
        })
    }

    fn file_req(&self, raw: &str) -> Result<(Client, String), Response> {
        let path = clean_container_path(raw).map_err(|error| json_error(400, &error.0))?;
        let settings = state_settings(&self.state)?;
        Ok((Self::client_from_settings(&settings)?, path))
    }

    fn file_list(&self, request: &HttpRequest) -> Result<Response, Response> {
        let raw = query_value_decoded(request, "path").unwrap_or_else(|| "/".to_string());
        let (client, dir) = self.file_req(&raw)?;
        let id = request.param("id").unwrap_or_default();
        if container_is_running(&client, id)? {
            let script = list_script();
            if let Ok((stdout, _, code)) = exec_run(
                &client,
                id,
                &["sh".into(), "-c".into(), script, "sh".into(), dir.clone()],
            ) {
                if code == 3 {
                    return Err(json_error(404, &format!("目录不存在或无权访问: {dir}")));
                }
                if code == 0 || !stdout.is_empty() {
                    return Ok(json_response(to_value(&parse_list_output(&dir, &stdout))));
                }
            }
        }
        let (resolved, stat) = file_resolve(&client, id, &dir)?;
        if !path_stat_is_dir(&stat) {
            return Err(json_error(400, &format!("{dir} 不是目录")));
        }
        let archive = file_archive_get(&client, id, &resolved)?;
        Ok(json_response(to_value(&entries_from_tar(
            &archive, &resolved, &dir,
        ))))
    }

    fn file_read(&self, request: &HttpRequest) -> Result<Response, Response> {
        let raw = query_value_decoded(request, "path").unwrap_or_default();
        let (client, path) = self.file_req(&raw)?;
        let id = request.param("id").unwrap_or_default();
        let (resolved, stat) = file_resolve(&client, id, &path)?;
        if stat.mode & (MODE_DIR | MODE_SYMLINK | MODE_DEVICE | MODE_NAMED_PIPE | MODE_SOCKET) != 0
        {
            return Err(json_error(400, &format!("{path} 不是普通文件")));
        }
        let archive = file_archive_get(&client, id, &resolved)?;
        let entry = parse_tar_entries(&archive, 1, READ_FILE_LIMIT + 1)
            .into_iter()
            .next()
            .ok_or_else(|| json_error(502, "读取归档失败"))?;
        let mut data = entry
            .data
            .get(..READ_FILE_LIMIT + 1)
            .unwrap_or(entry.data)
            .to_vec();
        let truncated = data.len() > READ_FILE_LIMIT;
        if truncated {
            data = trim_partial_rune(data[..READ_FILE_LIMIT].to_vec());
        }
        if data.contains(&0) || std::str::from_utf8(&data).is_err() {
            return Err(json_error(
                400,
                "该文件是二进制文件，不支持文本查看，请下载",
            ));
        }
        Ok(json_response(json!({
            "content": String::from_utf8_lossy(&data),
            "size": entry.size,
            "truncated": truncated,
        })))
    }

    fn file_download(&self, request: &HttpRequest) -> Result<Response, Response> {
        let raw = query_value_decoded(request, "path").unwrap_or_default();
        let (client, path) = self.file_req(&raw)?;
        let id = request.param("id").unwrap_or_default();
        let (resolved, stat) = file_resolve(&client, id, &path)?;
        let archive = file_archive_get(&client, id, &resolved)?;
        let name = if path_stat_is_dir(&stat) {
            if path == "/" {
                "root.tar.gz".to_string()
            } else {
                format!("{}.tar.gz", posix_base(&path))
            }
        } else {
            let entry = parse_tar_entries(&archive, 1, ARCHIVE_LIST_MAX_BYTES)
                .into_iter()
                .next()
                .ok_or_else(|| json_error(502, "读取归档失败"))?;
            if entry.typeflag != b'0' {
                return Err(json_error(400, &format!("{path} 不是普通文件")));
            }
            return Ok(binary_response(
                200,
                entry.data.to_vec(),
                "application/octet-stream",
                &content_disposition(&posix_base(&path)),
                Some(entry.data.len()),
            ));
        };
        Ok(binary_response(
            200,
            gzip_store(&archive),
            "application/gzip",
            &content_disposition(&name),
            None,
        ))
    }

    fn file_write(&self, request: &HttpRequest) -> Result<Response, Response> {
        let body = parse_body::<Value>(request)?;
        let path = required_string(&body, "path", "路径不能为空")?;
        let content = body
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let (client, path) = self.file_req(&path)?;
        if path == "/" {
            return Err(json_error(400, "不能写入根目录"));
        }
        let id = request.param("id").unwrap_or_default();
        put_file(
            &client,
            id,
            &posix_clean(&format!("{}/..", path)),
            &posix_base(&path),
            content.as_bytes(),
        )?;
        Ok(json_response(json!({"ok": true})))
    }

    fn file_mkdir(&self, request: &HttpRequest) -> Result<Response, Response> {
        let body = parse_body::<Value>(request)?;
        let raw = required_string(&body, "path", "路径不能为空")?;
        let (client, path) = self.file_req(&raw)?;
        if path == "/" {
            return Err(json_error(400, "根目录已存在"));
        }
        let id = request.param("id").unwrap_or_default();
        if file_stat(&client, id, &path).is_ok() {
            return Err(json_error(409, &format!("{path} 已存在")));
        }
        let name = format!("{}/", posix_base(&path));
        let archive = build_file_tar(&name, &[], 0o755, 0, 0, b'5');
        file_archive_put(&client, id, &posix_clean(&format!("{}/..", path)), &archive)?;
        Ok(json_response(json!({"ok": true})))
    }

    fn file_upload(&self, request: &HttpRequest) -> Result<Response, Response> {
        if request.body.len() > UPLOAD_MAX_BYTES {
            return Err(json_error(400, "上传内容过大"));
        }
        let boundary = request
            .header("content-type")
            .and_then(multipart_boundary)
            .ok_or_else(|| json_error(400, "缺少 multipart 边界"))?;
        let parts = parse_multipart(&request.body, &boundary);
        if parts.is_empty() {
            return Err(json_error(400, "解析上传内容失败"));
        }
        let raw = parts
            .iter()
            .find(|part| part.name == "path")
            .map(|part| String::from_utf8_lossy(&part.body).into_owned())
            .unwrap_or_default();
        let (client, dir) = self.file_req(&raw)?;
        let id = request.param("id").unwrap_or_default();
        let files = parts
            .iter()
            .filter(|part| part.name == "file" && part.filename.is_some())
            .collect::<Vec<_>>();
        if files.is_empty() {
            return Err(json_error(400, "没有上传文件"));
        }
        let names = files
            .iter()
            .map(|part| {
                upload_file_name(part.filename.as_deref().unwrap_or_default())
                    .map_err(|error| json_error(400, &error.0))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let (resolved, stat) = file_resolve(&client, id, &dir)?;
        if !path_stat_is_dir(&stat) {
            return Err(json_error(400, &format!("{dir} 不是目录")));
        }
        for (part, name) in files.iter().zip(names) {
            put_file(&client, id, &resolved, &name, &part.body)?;
        }
        Ok(json_response(json!({"ok": true, "count": files.len()})))
    }

    fn file_rename(&self, request: &HttpRequest) -> Result<Response, Response> {
        let body = parse_body::<Value>(request)?;
        let from_raw = required_string(&body, "from", "源路径不能为空")?;
        let to_raw = required_string(&body, "to", "目标路径不能为空")?;
        let (client, _) = self.file_req(&from_raw)?;
        let from = clean_container_path(&from_raw).map_err(|error| json_error(400, &error.0))?;
        let to = clean_container_path(&to_raw).map_err(|error| json_error(400, &error.0))?;
        if from == "/" || to == "/" {
            return Err(json_error(400, "不能重命名根目录"));
        }
        let id = request.param("id").unwrap_or_default();
        file_exec(
            &client,
            id,
            &["mv".into(), from.clone(), to.clone()],
            "重命名",
        )?;
        Ok(json_response(json!({"ok": true})))
    }

    fn file_delete(&self, request: &HttpRequest) -> Result<Response, Response> {
        let raw = query_value_decoded(request, "path").unwrap_or_default();
        let (client, path) = self.file_req(&raw)?;
        if path == "/" {
            return Err(json_error(400, "不能删除根目录"));
        }
        let id = request.param("id").unwrap_or_default();
        file_exec(
            &client,
            id,
            &["rm".into(), "-rf".into(), path.clone()],
            "删除",
        )?;
        Ok(json_response(json!({"ok": true})))
    }

    fn check_all(&self) -> Result<Response, Response> {
        let settings = state_settings(&self.state)?;
        let client = Self::client_from_settings(&settings)?;
        let state = Arc::clone(&self.state);
        let task_settings = settings.clone();
        let id = self.start_task_with(
            "check",
            "检查容器镜像更新",
            move |cancel, progress| {
                let list = client
                    .get_json("/containers/json?all=1")
                    .map_err(|error| DockerError::new(error.message))?;
                let mut memo = BTreeMap::new();
                let (mut total, mut updates, mut skipped) = (0usize, 0usize, 0usize);
                for item in array_items(Some(&list)) {
                    if field_string(item, "State") != "running" {
                        continue;
                    }
                    if cancel.load(Ordering::SeqCst) {
                        return Err(DockerError::new("任务已中断"));
                    }
                    total += 1;
                    let container_id = field_string(item, "Id");
                    let name = container_name(item);
                    let image = field_string(item, "Image");
                    let outcome =
                        check_update_once(&client, &task_settings, &container_id, &mut memo);
                    let info = UpdateInfo {
                        checked: Some(SystemTime::now()),
                        has_update: outcome.has_update,
                        error: outcome.error.clone(),
                        skipped: outcome.skipped.clone(),
                    };
                    {
                        let mut state = Self::lock(&state);
                        state.updates.insert(outcome.id, info);
                    }
                    if outcome.skipped == "pinned" {
                        skipped += 1;
                        progress(format!("{name}: 镜像固定了摘要，无法检查更新 ({image})"));
                    } else if outcome.skipped == "local" {
                        skipped += 1;
                        progress(format!("{name}: 本地镜像，无法检查更新 ({image})"));
                    } else if !outcome.error.is_empty() {
                        progress(format!("{name}: 检查失败 {}", outcome.error));
                    } else if outcome.has_update {
                        updates += 1;
                        progress(format!("{name}: 有新版本 ({image})"));
                    } else {
                        progress(format!("{name}: 已是最新"));
                    }
                }
                progress(format!(
                    "检查完成：共 {total} 个运行中容器，{updates} 个有更新"
                ));
                if skipped > 0 {
                    progress(format!(
                        "其中 {skipped} 个容器使用本地镜像或固定摘要的镜像，无法检查更新"
                    ));
                }
                Ok(())
            },
        );
        Ok(json_response(json!({"task": id})))
    }

    fn container_check(&self, request: &HttpRequest) -> Result<Response, Response> {
        let id = request
            .param("id")
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| json_error(400, "容器 ID 不能为空"))?;
        let settings = state_settings(&self.state)?;
        let client = Self::client_from_settings(&settings)?;
        let mut memo = BTreeMap::new();
        let outcome = check_update_once(&client, &settings, id, &mut memo);
        let info = UpdateInfo {
            checked: Some(SystemTime::now()),
            has_update: outcome.has_update,
            error: outcome.error,
            skipped: outcome.skipped,
        };
        let mut state = Self::lock(&self.state);
        state.updates.insert(outcome.id, info.clone());
        Ok(json_response(update_view(&info)))
    }

    fn container_list(&self) -> Result<Response, Response> {
        let list = self.daemon_value("GET", "/containers/json?all=1", None)?;
        let mut started = BTreeMap::new();
        for item in array_items(Some(&list)) {
            let id = item.get("Id").and_then(Value::as_str).unwrap_or_default();
            let state = item
                .get("State")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if id.is_empty() || !matches!(state, "running" | "paused" | "restarting") {
                continue;
            }
            if let Ok(info) =
                self.daemon_value("GET", &format!("/containers/{}/json", esc_path(id)), None)
            {
                let value = info
                    .get("State")
                    .and_then(|state| state.get("StartedAt"))
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                started.insert(id.to_string(), clean_time(value));
            }
        }
        let (busy, updates) = {
            let state = Self::lock(&self.state);
            (state.busy.clone(), state.updates.clone())
        };
        let self_prefixes = detect_self_prefixes();
        Ok(json_response(Value::Array(build_container_views(
            &list,
            &started,
            &busy,
            &self_prefixes,
            &updates,
        ))))
    }

    fn image_list(&self) -> Result<Response, Response> {
        let images = self.daemon_value("GET", "/images/json", None)?;
        let containers = self.daemon_value("GET", "/containers/json?all=1", None)?;
        Ok(json_response(Value::Array(build_image_views(
            &images,
            &containers,
        ))))
    }

    fn network_list(&self) -> Result<Response, Response> {
        let networks = self.daemon_value("GET", "/networks", None)?;
        let containers = self.daemon_value("GET", "/containers/json?all=1", None)?;
        Ok(json_response(Value::Array(build_network_views(
            &networks,
            &containers,
        ))))
    }

    fn volume_list(&self) -> Result<Response, Response> {
        let volumes = self.daemon_value("GET", "/volumes", None)?;
        let containers = self.daemon_value("GET", "/containers/json?all=1", None)?;
        let usage = self
            .daemon_value("GET", "/system/df", None)
            .map(|value| parse_volume_usage(&value))
            .unwrap_or_default();
        Ok(json_response(Value::Array(build_volume_views(
            &volumes,
            &usage,
            &containers,
        ))))
    }

    fn info(&self) -> Result<Response, Response> {
        let info = self.daemon_value("GET", "/info", None)?;
        let version = self
            .daemon_value("GET", "/version", None)
            .unwrap_or(Value::Null);
        Ok(json_response(build_info_view(
            &info,
            &version,
            self.compose_cli(),
        )))
    }

    fn disk_usage(&self) -> Result<Response, Response> {
        let value = self.daemon_value("GET", "/system/df", None)?;
        let usage = disk_usage_from(&parse_disk_usage_input(&value));
        let disk = self.docker_root_disk();
        Ok(json_response(disk_usage_view(&usage, disk.as_ref())))
    }

    fn docker_root_disk(&self) -> Option<Value> {
        let host = {
            let state = Self::lock(&self.state);
            normalize_docker_host(&state.settings.host).ok()?
        };
        if !host.starts_with("unix://") {
            return None;
        }
        let info = self.daemon_value("GET", "/info", None).ok()?;
        let root = info.get("DockerRootDir")?.as_str()?;
        let path = std::path::Path::new(root);
        if !path.is_absolute() || !path.is_dir() {
            return None;
        }
        local_disk_value(root)
    }

    fn compose_cli(&self) -> (bool, String) {
        {
            let state = Self::lock(&self.state);
            if let Some((ok, version, at)) = &state.compose_cache {
                if at.elapsed().unwrap_or(std::time::Duration::from_secs(60))
                    < std::time::Duration::from_secs(60)
                {
                    return (*ok, version.clone());
                }
            }
        }
        let result = probe_compose_cli();
        let mut state = Self::lock(&self.state);
        state.compose_cache = Some((result.0, result.1.clone(), SystemTime::now()));
        result
    }

    fn compose_root(&self) -> Option<PathBuf> {
        let state = Self::lock(&self.state);
        state
            .store
            .as_ref()
            .map(|store| store.dir().join("compose"))
    }

    fn compose_dir(&self, name: &str) -> Option<PathBuf> {
        if !valid_compose_name(name) {
            return None;
        }
        self.compose_root().map(|root| root.join(name))
    }

    fn find_project_file(dir: &Path) -> Option<PathBuf> {
        for name in COMPOSE_FILE_NAMES {
            let path = dir.join(name);
            if path.is_file() {
                return Some(path);
            }
        }
        None
    }

    fn check_project_files(project: &ComposeProject) -> Result<(), Response> {
        if project.config_files.is_empty() {
            return Err(json_error(400, "项目没有记录配置文件，无法执行该操作"));
        }
        if !project.working_dir.is_empty() {
            let dir = Path::new(&project.working_dir);
            if !dir.is_dir() {
                return Err(json_error(
                    400,
                    &format!(
                        "项目目录 {} 不存在或无法访问（容器可能在其他主机创建，或该路径未挂载进 Gately）",
                        project.working_dir
                    ),
                ));
            }
        }
        for file in &project.config_files {
            if !Path::new(file).exists() {
                return Err(json_error(
                    400,
                    &format!("配置文件 {file} 不存在或无法访问"),
                ));
            }
        }
        Ok(())
    }

    fn project_has_self(project: &ComposeProject) -> bool {
        project
            .containers
            .iter()
            .any(|item| is_self_id(&field_string(item, "Id")))
    }

    fn project_containers_value(name: &str) -> String {
        json!({"label": [format!("{LABEL_COMPOSE_PROJECT}={name}")]}).to_string()
    }

    fn load_project(&self, name: &str) -> Result<ComposeProject, Response> {
        let filters = Self::project_containers_value(name);
        let list = self.daemon_value(
            "GET",
            &format!("/containers/json?all=1&filters={}", query_escape(&filters)),
            None,
        )?;
        let mut project = ComposeProject {
            name: name.to_string(),
            working_dir: String::new(),
            config_files: Vec::new(),
            containers: Vec::new(),
            managed: false,
        };
        for item in array_items(Some(&list)) {
            let labels = field_string_map(item.get("Labels"));
            let Some(found) = labels.get(LABEL_COMPOSE_PROJECT) else {
                continue;
            };
            if found != name
                || labels
                    .get(LABEL_COMPOSE_ONEOFF)
                    .is_some_and(|value| value.eq_ignore_ascii_case("true"))
            {
                continue;
            }
            if project.working_dir.is_empty() {
                project.working_dir = labels
                    .get(LABEL_COMPOSE_WORKING_DIR)
                    .cloned()
                    .unwrap_or_default();
            }
            if project.config_files.is_empty() {
                project.config_files = labels
                    .get(LABEL_COMPOSE_CONFIG)
                    .map(|value| split_compose_config_files(value))
                    .unwrap_or_default();
            }
            project.containers.push(item.clone());
        }
        if project.containers.is_empty() {
            let dir = self
                .compose_dir(name)
                .ok_or_else(|| json_error(404, "Compose 项目不存在"))?;
            let file = Self::find_project_file(&dir)
                .ok_or_else(|| json_error(404, "Compose 项目不存在"))?;
            project.working_dir = dir.to_string_lossy().into_owned();
            project.config_files = vec![file.to_string_lossy().into_owned()];
        }
        let root = self
            .compose_root()
            .map(|root| root.to_string_lossy().into_owned())
            .unwrap_or_default();
        project.managed = is_managed_compose_project(name, &project.config_files, &root);
        Ok(project)
    }

    fn compose_list(&self) -> Result<Response, Response> {
        let list = self.daemon_value("GET", "/containers/json?all=1", None)?;
        let mut projects =
            aggregate_compose_projects(array_items(Some(&list)), &|id| is_self_id(id));
        let root = self
            .compose_root()
            .map(|root| root.to_string_lossy().into_owned())
            .unwrap_or_default();
        for project in &mut projects {
            let name = project["name"].as_str().unwrap_or_default().to_string();
            let files: Vec<String> = project["configFiles"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            project["managed"] = Value::Bool(is_managed_compose_project(&name, &files, &root));
        }
        if let Some(root) = self.compose_root() {
            if let Ok(entries) = fs::read_dir(&root) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_dir() {
                        continue;
                    }
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !valid_compose_name(&name)
                        || projects
                            .iter()
                            .any(|item| item["name"].as_str() == Some(name.as_str()))
                    {
                        continue;
                    }
                    let Some(file) = Self::find_project_file(&path) else {
                        continue;
                    };
                    projects.push(json!({
                        "name": name,
                        "workingDir": path.to_string_lossy(),
                        "configFiles": [file.to_string_lossy()],
                        "status": "stopped",
                        "total": 0,
                        "running": 0,
                        "services": [],
                        "managed": true,
                    }));
                }
            }
        }
        projects.sort_by(|left, right| {
            left["name"]
                .as_str()
                .unwrap_or_default()
                .cmp(right["name"].as_str().unwrap_or_default())
        });
        Ok(json_response(Value::Array(projects)))
    }

    fn compose_container_op(&self, id: &str, op: &str) -> Result<(), Response> {
        self.daemon_request(
            "POST",
            &format!("/containers/{}/{}", esc_path(id), op),
            None,
        )
        .map(|_| ())
    }

    fn compose_remove_container(&self, id: &str) -> Result<(), Response> {
        self.daemon_request("DELETE", &format!("/containers/{}", esc_path(id)), None)
            .map(|_| ())
    }

    fn compose_apply_to_containers(&self, containers: &[Value], op: &str) -> Result<(), Response> {
        let mut errors = Vec::new();
        for item in containers {
            let id = field_string(item, "Id");
            if let Err(error) = self.compose_container_op(&id, op) {
                errors.push(format!(
                    "{}: {}",
                    container_name(item),
                    error_message(&error)
                ));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(json_error(502, &errors.join("；")))
        }
    }

    fn compose_down(&self, project: &ComposeProject, remove_volumes: bool) -> Result<(), Response> {
        let mut errors = Vec::new();
        for item in sort_compose_containers(&project.containers, true) {
            let id = field_string(&item, "Id");
            let state = field_string(&item, "State");
            if matches!(state.as_str(), "running" | "paused" | "restarting") {
                if state == "paused" {
                    let _ = self.compose_container_op(&id, "unpause");
                }
                if let Err(error) = self.compose_container_op(&id, "stop") {
                    errors.push(format!(
                        "{}: {}",
                        container_name(&item),
                        error_message(&error)
                    ));
                    continue;
                }
            }
            if let Err(error) = self.compose_remove_container(&id) {
                errors.push(format!(
                    "{}: {}",
                    container_name(&item),
                    error_message(&error)
                ));
            }
        }
        let filters = Self::project_containers_value(&project.name);
        let encoded = query_escape(&filters);
        if let Ok(value) = self.daemon_value("GET", &format!("/networks?filters={encoded}"), None) {
            for network in array_items(Some(&value)) {
                let name = field_string(network, "Name");
                if matches!(name.as_str(), "bridge" | "host" | "none") {
                    continue;
                }
                if let Err(error) = self.daemon_request(
                    "DELETE",
                    &format!("/networks/{}", esc_path(&field_string(network, "Id"))),
                    None,
                ) {
                    errors.push(format!("网络 {name}: {}", error_message(&error)));
                }
            }
        }
        if remove_volumes {
            if let Ok(value) =
                self.daemon_value("GET", &format!("/volumes?filters={encoded}"), None)
            {
                for volume in array_items(value.get("Volumes")) {
                    let name = field_string(volume, "Name");
                    if let Err(error) = self.daemon_request(
                        "DELETE",
                        &format!("/volumes/{}", esc_path(&name)),
                        None,
                    ) {
                        errors.push(format!("卷 {name}: {}", error_message(&error)));
                    }
                }
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(json_error(502, &errors.join("；")))
        }
    }

    fn compose_action(&self, request: &HttpRequest) -> Result<Response, Response> {
        let name = request.param("project").unwrap_or_default();
        let action = request.param("action").unwrap_or_default();
        if !matches!(
            action,
            "start" | "stop" | "restart" | "down" | "pause" | "unpause"
        ) {
            return Err(json_error(400, &format!("不支持的操作 {action:?}")));
        }
        let project = self.load_project(name)?;
        if matches!(action, "stop" | "pause" | "down") && Self::project_has_self(&project) {
            return Err(json_error(
                400,
                &format!("项目 {name} 包含 Gately 自身所在的容器，不能执行 {action}"),
            ));
        }
        if project.containers.is_empty() {
            return Err(json_error(400, "项目还没有容器，请先执行 up"));
        }
        let result = match action {
            "down" => self.compose_down(
                &project,
                query_value(request, "volumes").as_deref() == Some("1"),
            ),
            "stop" | "pause" => self.compose_apply_to_containers(
                &sort_compose_containers(&project.containers, true),
                action,
            ),
            "restart" => {
                let mut items = sort_compose_containers(&project.containers, false);
                let mut rest = Vec::new();
                let mut own = Vec::new();
                for item in items.drain(..) {
                    if is_self_id(&field_string(&item, "Id")) {
                        own.push(item);
                    } else {
                        rest.push(item);
                    }
                }
                rest.extend(own);
                self.compose_apply_to_containers(&rest, action)
            }
            _ => self.compose_apply_to_containers(
                &sort_compose_containers(&project.containers, false),
                action,
            ),
        };
        result?;
        Ok(json_response(json!({"ok": true})))
    }

    fn require_cli(&self) -> Result<ComposeCli, Response> {
        {
            let state = Self::lock(&self.state);
            if state.compose_cli_forced_missing {
                return Err(json_error(501, COMPOSE_CLI_ERROR));
            }
            if let Some(cli) = state.compose_cli_override.clone() {
                return Ok(cli);
            }
        }
        find_compose_cli().ok_or_else(|| json_error(501, COMPOSE_CLI_ERROR))
    }

    fn start_compose_task(
        &self,
        title: impl Into<String>,
        cli: &ComposeCli,
        project: &ComposeProject,
        extra: &[String],
    ) -> String {
        let cli = cli.clone();
        let dir = PathBuf::from(&project.working_dir);
        let args = compose_args(&project.name, &project.config_files, extra);
        let host = {
            let state = Self::lock(&self.state);
            compose_docker_host(&state.settings.host)
        };
        self.start_task_with("compose", title, move |cancel, progress| {
            run_compose(&cli, &dir, &args, &host, cancel.as_ref(), progress.as_ref())
        })
    }

    fn compose_up(&self, request: &HttpRequest) -> Result<Response, Response> {
        let project = self.load_project(request.param("project").unwrap_or_default())?;
        let cli = self.require_cli()?;
        Self::check_project_files(&project)?;
        if Self::project_has_self(&project) {
            return Err(json_error(
                400,
                &format!(
                    "项目 {} 包含 Gately 自身所在的容器，不能在 Gately 内执行 up，请在宿主机上执行 docker compose up -d",
                    project.name
                ),
            ));
        }
        let mut extra = vec!["up".to_string(), "-d".to_string()];
        if query_value(request, "build").as_deref() == Some("1") {
            extra.push("--build".to_string());
        }
        if query_value(request, "pull").as_deref() == Some("1") && !cli.prefix.is_empty() {
            extra.extend(["--pull".to_string(), "always".to_string()]);
        }
        let id = self.start_compose_task(
            format!("Compose up {}", project.name),
            &cli,
            &project,
            &extra,
        );
        Ok(json_response(json!({"task": id})))
    }

    fn compose_pull(&self, request: &HttpRequest) -> Result<Response, Response> {
        let project = self.load_project(request.param("project").unwrap_or_default())?;
        let cli = self.require_cli()?;
        Self::check_project_files(&project)?;
        let id = self.start_compose_task(
            format!("Compose pull {}", project.name),
            &cli,
            &project,
            &["pull".to_string()],
        );
        Ok(json_response(json!({"task": id})))
    }

    fn compose_config_get(&self, request: &HttpRequest) -> Result<Response, Response> {
        let project = self.load_project(request.param("project").unwrap_or_default())?;
        let wanted = query_value_decoded(request, "path").unwrap_or_default();
        let path = pick_compose_config_file(&project.config_files, &wanted)
            .map_err(|error| json_error(400, &error.0))?;
        let meta = fs::metadata(&path).map_err(|_| {
            json_error(
                400,
                &format!(
                    "配置文件 {path} 不存在或无法访问（该路径可能在其他主机上，或未挂载进 Gately）"
                ),
            )
        })?;
        if meta.is_dir() {
            return Err(json_error(400, &format!("配置文件 {path} 不是文件")));
        }
        if meta.len() > MAX_COMPOSE_FILE as u64 {
            return Err(json_error(400, "配置文件过大"));
        }
        let bytes =
            fs::read(&path).map_err(|error| json_error(400, &format!("读取失败: {error}")))?;
        let writable = std::fs::OpenOptions::new().write(true).open(&path).is_ok();
        Ok(json_response(json!({
            "path": path,
            "content": String::from_utf8_lossy(&bytes).into_owned(),
            "writable": writable,
        })))
    }

    fn compose_config_put(&self, request: &HttpRequest) -> Result<Response, Response> {
        let body = parse_body::<ComposeConfigRequest>(request)?;
        if body.content.trim().is_empty() {
            return Err(json_error(400, "配置内容不能为空"));
        }
        if body.content.len() > MAX_COMPOSE_FILE {
            return Err(json_error(400, "配置内容过大"));
        }
        let project = self.load_project(request.param("project").unwrap_or_default())?;
        let path = pick_compose_config_file(&project.config_files, &body.path)
            .map_err(|error| json_error(400, &error.0))?;
        let apply = query_value(request, "apply").as_deref() == Some("1");
        let cli = if apply {
            Some(self.require_cli()?)
        } else {
            None
        };
        if let Ok(old) = fs::read(&path) {
            fs::write(format!("{path}.bak"), old)
                .map_err(|error| json_error(400, &format!("保存备份失败: {error}")))?;
        }
        fs::write(&path, body.content.as_bytes())
            .map_err(|error| json_error(400, &format!("写入配置失败: {error}")))?;
        let Some(cli) = cli else {
            return Ok(json_response(json!({"ok": true})));
        };
        Self::check_project_files(&project)?;
        let id = self.start_compose_task(
            format!("Compose up {}", project.name),
            &cli,
            &project,
            &["up".to_string(), "-d".to_string()],
        );
        Ok(json_response(json!({"task": id})))
    }

    fn compose_logs(&self, request: &HttpRequest) -> Result<Response, Response> {
        let project = self.load_project(request.param("project").unwrap_or_default())?;
        let mut tail = query_value(request, "tail")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(300);
        if tail == 0 || tail > 5000 {
            tail = 300;
        }
        let mut per_service: BTreeMap<String, usize> = BTreeMap::new();
        for item in &project.containers {
            let service = field_string_map(item.get("Labels"))
                .get(LABEL_COMPOSE_SERVICE)
                .cloned()
                .unwrap_or_default();
            *per_service.entry(service).or_default() += 1;
        }
        let mut parts = Vec::new();
        for item in sort_compose_containers(&project.containers, false) {
            let id = field_string(&item, "Id");
            let labels = field_string_map(item.get("Labels"));
            let service = labels
                .get(LABEL_COMPOSE_SERVICE)
                .cloned()
                .unwrap_or_default();
            let label = if service.is_empty() || per_service.get(&service).copied().unwrap_or(0) > 1
            {
                container_name(&item)
            } else {
                service
            };
            let path = format!(
                "/containers/{}/logs?stdout=1&stderr=1&tail={tail}&timestamps=1",
                esc_path(&id)
            );
            let text = match self.daemon_request("GET", &path, None) {
                Ok(bytes) => demux(&bytes),
                Err(error) => format!(
                    "{} 读取日志失败: {}",
                    rfc3339(SystemTime::now()),
                    error_message(&error)
                ),
            };
            parts.push(ComposeLogPart { label, text });
        }
        Ok(json_response(
            json!({"logs": merge_compose_logs(&parts, tail)}),
        ))
    }

    fn compose_create(&self, request: &HttpRequest) -> Result<Response, Response> {
        let body = parse_body::<ComposeCreateRequest>(request)?;
        let name = body.name.trim().to_string();
        let custom = !body.dir.trim().is_empty();
        if !valid_compose_name(&name) {
            return Err(json_error(
                400,
                "项目名只能包含小写字母、数字、下划线和连字符，且以字母或数字开头",
            ));
        }
        if body.content.trim().is_empty() {
            return Err(json_error(400, "配置内容不能为空"));
        }
        let dir = if custom {
            PathBuf::from(
                clean_compose_project_dir(body.dir.trim())
                    .map_err(|error| json_error(400, &error.0))?,
            )
        } else {
            self.compose_dir(&name)
                .ok_or_else(|| json_error(500, "配置目录不可用"))?
        };
        let cli = self.require_cli()?;
        let mut dir_existed = false;
        if let Ok(meta) = fs::metadata(&dir) {
            if !custom {
                return Err(json_error(409, &format!("项目 {name} 已存在")));
            }
            if !meta.is_dir() {
                return Err(json_error(
                    400,
                    &format!("项目目录 {} 不是目录", dir.to_string_lossy()),
                ));
            }
            if let Some(file) = Self::find_project_file(&dir) {
                return Err(json_error(
                    409,
                    &format!(
                        "项目目录 {} 已有 compose 文件 {}",
                        dir.to_string_lossy(),
                        file.file_name().unwrap_or_default().to_string_lossy()
                    ),
                ));
            }
            dir_existed = true;
        }
        let filters = Self::project_containers_value(&name);
        let list = self.daemon_value(
            "GET",
            &format!("/containers/json?all=1&filters={}", query_escape(&filters)),
            None,
        )?;
        if array_items(Some(&list)).iter().any(|item| {
            field_string_map(item.get("Labels"))
                .get(LABEL_COMPOSE_PROJECT)
                .is_some_and(|project| project == &name)
        }) {
            return Err(json_error(409, &format!("已有同名 Compose 项目 {name}")));
        }
        fs::create_dir_all(&dir)
            .map_err(|error| json_error(500, &format!("创建项目目录失败: {error}")))?;
        let file = dir.join("compose.yaml");
        if let Err(error) = fs::write(&file, body.content.as_bytes()) {
            if !dir_existed {
                let _ = fs::remove_dir_all(&dir);
            }
            return Err(json_error(500, &format!("写入配置失败: {error}")));
        }
        let project = ComposeProject {
            name: name.clone(),
            working_dir: dir.to_string_lossy().into_owned(),
            config_files: vec![file.to_string_lossy().into_owned()],
            containers: Vec::new(),
            managed: !custom,
        };
        if !custom {
            let id = self.start_compose_task(
                format!("Compose up {name}"),
                &cli,
                &project,
                &["up".to_string(), "-d".to_string()],
            );
            return Ok(json_response(json!({"task": id})));
        }
        let title = format!("Compose up {name}");
        let cli = cli.clone();
        let task_dir = project.working_dir.clone();
        let task_files = project.config_files.clone();
        let task_extra = vec!["up".to_string(), "-d".to_string()];
        let host = {
            let state = Self::lock(&self.state);
            compose_docker_host(&state.settings.host)
        };
        let id = self.start_task_with("compose", title.clone(), move |cancel, progress| {
            let result = run_compose(
                &cli,
                Path::new(&task_dir),
                &compose_args(&name, &task_files, &task_extra),
                &host,
                cancel.as_ref(),
                progress.as_ref(),
            );
            if result.is_err() {
                for file in &task_files {
                    let _ = fs::remove_file(file);
                }
                if !dir_existed {
                    let _ = fs::remove_dir(&task_dir);
                }
            }
            result
        });
        Ok(json_response(json!({"task": id})))
    }

    fn compose_delete(&self, request: &HttpRequest) -> Result<Response, Response> {
        let name = request.param("project").unwrap_or_default();
        let project = self.load_project(name)?;
        let dir = self.compose_dir(name);
        if !project.managed || dir.is_none() {
            return Err(json_error(400, "只能删除由 Gately 创建的项目"));
        }
        if Self::project_has_self(&project) {
            return Err(json_error(
                400,
                &format!("项目 {name} 包含 Gately 自身所在的容器，不能执行 delete"),
            ));
        }
        self.compose_down(
            &project,
            query_value(request, "volumes").as_deref() == Some("1"),
        )?;
        fs::remove_dir_all(dir.expect("checked"))
            .map_err(|error| json_error(500, &format!("删除项目目录失败: {error}")))?;
        Ok(json_response(json!({"ok": true})))
    }

    fn load_container_detail(&self, id: &str) -> Result<Value, Response> {
        let info = self.daemon_value("GET", &format!("/containers/{}/json", esc_path(id)), None)?;
        let image_id = field_string(&info, "Image");
        let defaults = if image_id.is_empty() {
            ImageDefaults::default()
        } else {
            self.daemon_value(
                "GET",
                &format!("/images/{}/json", esc_path(&image_id)),
                None,
            )
            .map(|value| image_defaults_from_inspect(&value))
            .unwrap_or_default()
        };
        let full = field_string(&info, "Id");
        let status = if full.is_empty() {
            String::new()
        } else {
            let filter = json!({"id": [full]}).to_string();
            self.daemon_value(
                "GET",
                &format!("/containers/json?all=1&filters={}", query_escape(&filter)),
                None,
            )
            .ok()
            .and_then(|value| {
                value
                    .as_array()
                    .and_then(|items| items.first())
                    .map(|item| field_string(item, "Status"))
            })
            .unwrap_or_default()
        };
        Ok(container_detail_from_inspect(&info, &defaults, &status))
    }

    fn container_detail(&self, request: &HttpRequest) -> Result<Response, Response> {
        let mut detail = self.load_container_detail(request.param("id").unwrap_or_default())?;
        if !can_view_secrets(request) {
            mask_detail_view(&mut detail);
        }
        Ok(json_response(detail))
    }

    fn container_secrets(&self, request: &HttpRequest) -> Result<Response, Response> {
        let detail = self.load_container_detail(request.param("id").unwrap_or_default())?;
        Ok(json_response(container_secrets_view(&detail)))
    }

    fn container_logs(&self, request: &HttpRequest) -> Result<Response, Response> {
        let id = request.param("id").unwrap_or_default();
        let mut tail = query_value(request, "tail")
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(300);
        if tail <= 0 || tail > 5000 {
            tail = 300;
        }
        let timestamps = !matches!(
            query_value(request, "timestamps")
                .unwrap_or_default()
                .to_ascii_lowercase()
                .as_str(),
            "0" | "false" | "no"
        );
        let path = format!(
            "/containers/{id}/logs?stdout=1&stderr=1&tail={tail}&timestamps={}",
            if timestamps { 1 } else { 0 }
        );
        let body = self.daemon_request("GET", &path, None)?;
        Ok(json_response(json!({"logs": demux(&body)})))
    }

    fn container_stats(&self, request: &HttpRequest) -> Result<Response, Response> {
        let id = request.param("id").unwrap_or_default();
        let value = self.daemon_value(
            "GET",
            &format!("/containers/{}/stats?stream=false", esc_path(id)),
            None,
        )?;
        let stats = compute_stats(&parse_raw_stats(&value));
        Ok(json_response(stats_view_value(&stats)))
    }

    fn container_processes(&self, request: &HttpRequest) -> Result<Response, Response> {
        let id = request.param("id").unwrap_or_default();
        let value = self.daemon_value("GET", &format!("/containers/{}/top", esc_path(id)), None)?;
        Ok(json_response(parse_process_view(
            &value,
            !can_view_secrets(request),
        )))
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
        let history = self
            .daemon_value("GET", &format!("/images/{image}/history"), None)
            .unwrap_or(Value::Null);
        let mut view = build_image_detail(&inspect, &history);
        if !can_view_secrets(request) {
            mask_image_view(&mut view);
        }
        Ok(json_response(view))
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

fn container_image(info: &Value) -> Result<(String, String, String), DockerError> {
    let reference = info
        .get("Config")
        .and_then(|config| config.get("Image"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if reference.is_empty() || (reference.len() == 71 && reference.starts_with("sha256:")) {
        return Err(DockerError::new(
            "容器使用镜像 ID 创建，无法检查更新".to_string(),
        ));
    }
    Ok((
        reference,
        field_string(info, "Image"),
        field_string(info, "Name"),
    ))
}

fn image_id(client: &Client, reference: &str) -> Result<String, ApiError> {
    match client.get_json(&format!("/images/{}/json", esc_path(reference))) {
        Ok(value) => Ok(field_string(&value, "Id")),
        Err(error) if error.status == Some(404) => Ok(String::new()),
        Err(error) => Err(error),
    }
}

fn repo_digests(client: &Client, reference: &str) -> Result<(Vec<String>, bool), ApiError> {
    match client.get_json(&format!("/images/{}/json", esc_path(reference))) {
        Ok(value) => Ok((field_strings(value.get("RepoDigests")), true)),
        Err(error) if error.status == Some(404) => Ok((Vec::new(), false)),
        Err(error) => Err(error),
    }
}

fn query_value_decoded(request: &HttpRequest, name: &str) -> Option<String> {
    query_value(request, name).map(|value| percent_decode(&value))
}

fn binary_response(
    status: u16,
    body: Vec<u8>,
    content_type: &str,
    disposition: &str,
    length: Option<usize>,
) -> Response {
    let mut response = Response::new(status, body);
    response
        .headers
        .push(("content-type".into(), content_type.to_string()));
    response
        .headers
        .push(("content-disposition".into(), disposition.to_string()));
    if let Some(length) = length {
        response
            .headers
            .push(("content-length".into(), length.to_string()));
    }
    response
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn file_api_error(error: ApiError) -> Response {
    if error.status == Some(404) {
        json_error(404, &format!("路径不存在: {}", error.message))
    } else {
        api_error_response(error)
    }
}

fn file_stat(client: &Client, id: &str, path: &str) -> Result<PathStat, Response> {
    let target = format!(
        "/containers/{}/archive?path={}",
        esc_path(id),
        query_escape(path)
    );
    let (_, headers) = client
        .request_with_headers("HEAD", &target, &[], None)
        .map_err(file_api_error)?;
    let raw = header_value(&headers, "X-Docker-Container-Path-Stat")
        .ok_or_else(|| json_error(502, "Docker 未返回路径信息"))?;
    parse_path_stat(raw).map_err(|error| json_error(502, &error.0))
}

fn file_resolve(client: &Client, id: &str, path: &str) -> Result<(String, PathStat), Response> {
    let mut current = path.to_string();
    for _ in 0..8 {
        let stat = file_stat(client, id, &current)?;
        if !path_stat_is_symlink(&stat) || stat.link_target.is_empty() {
            return Ok((current, stat));
        }
        current = if stat.link_target.starts_with('/') {
            posix_clean(&stat.link_target)
        } else {
            posix_join(&posix_clean(&format!("{current}/..")), &stat.link_target)
        };
    }
    Err(json_error(502, "符号链接层级过深"))
}

fn file_archive_get(client: &Client, id: &str, path: &str) -> Result<Vec<u8>, Response> {
    let target = format!(
        "/containers/{}/archive?path={}",
        esc_path(id),
        query_escape(path)
    );
    client.get_bytes(&target).map_err(file_api_error)
}

fn file_archive_put(client: &Client, id: &str, dir: &str, archive: &[u8]) -> Result<(), Response> {
    let target = format!(
        "/containers/{}/archive?path={}&noOverwriteDirNonDir=1",
        esc_path(id),
        query_escape(dir)
    );
    client
        .request_with_headers(
            "PUT",
            &target,
            &[("Content-Type", "application/x-tar")],
            Some(archive),
        )
        .map_err(file_api_error)?;
    Ok(())
}

fn put_file(client: &Client, id: &str, dir: &str, name: &str, data: &[u8]) -> Result<(), Response> {
    let full = posix_join(dir, name);
    let (target_dir, target_name, mode, uid, gid) =
        if let Ok((resolved, stat)) = file_resolve(client, id, &full) {
            if path_stat_is_dir(&stat) {
                return Err(json_error(400, &format!("{full} 是目录")));
            }
            let archive = file_archive_get(client, id, &resolved).unwrap_or_default();
            let entry = parse_tar_entries(&archive, 1, READ_FILE_LIMIT + 1)
                .into_iter()
                .next();
            (
                posix_clean(&format!("{resolved}/..")),
                posix_base(&resolved),
                stat.mode & 0o777,
                entry.as_ref().map(|value| value.uid).unwrap_or(0),
                entry.as_ref().map(|value| value.gid).unwrap_or(0),
            )
        } else {
            (dir.to_string(), name.to_string(), 0o644, 0, 0)
        };
    let archive = build_file_tar(&target_name, data, mode, uid, gid, b'0');
    file_archive_put(client, id, &target_dir, &archive)
}

fn container_is_running(client: &Client, id: &str) -> Result<bool, Response> {
    let info = client
        .get_json(&format!("/containers/{}/json", esc_path(id)))
        .map_err(api_error_response)?;
    let state = info.get("State");
    Ok(state
        .and_then(|value| value.get("Running"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && !state
            .and_then(|value| value.get("Paused"))
            .and_then(Value::as_bool)
            .unwrap_or(false))
}

fn list_script() -> String {
    concat!(
        "cd \"$1\" 2>/dev/null || exit 3\n",
        "find . -mindepth 1 -maxdepth 1 -exec stat -c 'F|%F|%s|%a|%Y|%n' {} +\n",
        "find . -mindepth 1 -maxdepth 1 -type l -exec sh -c 'for f; do printf \"L|%s|%s\\n\" \"$f\" \"$(readlink \"$f\")\"; if [ -d \"$f\" ]; then printf \"D|%s\\n\" \"$f\"; fi; done' sh {} +\n",
        "exit 0"
    )
    .to_string()
}

fn exec_run(
    client: &Client,
    id: &str,
    cmd: &[String],
) -> Result<(Vec<u8>, Vec<u8>, i64), Response> {
    let create = json!({
        "AttachStdout": true,
        "AttachStderr": true,
        "Tty": false,
        "Cmd": cmd,
    })
    .to_string();
    let created = client
        .request(
            "POST",
            &format!("/containers/{}/exec", esc_path(id)),
            Some(create.as_bytes()),
        )
        .map_err(api_error_response)?;
    let created = serde_json::from_slice::<Value>(&created).unwrap_or(Value::Null);
    let exec_id = field_string(&created, "Id");
    if exec_id.is_empty() {
        return Err(json_error(502, "创建 exec 未返回 ID"));
    }
    let start = br#"{"Detach":false,"Tty":false}"#;
    let output = client
        .request(
            "POST",
            &format!("/exec/{}/start", esc_path(&exec_id)),
            Some(start),
        )
        .map_err(api_error_response)?;
    let (stdout, stderr) = demux_split(&output);
    for _ in 0..20 {
        let info = client
            .get_json(&format!("/exec/{}/json", esc_path(&exec_id)))
            .map_err(api_error_response)?;
        if !info
            .get("Running")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Ok((stdout, stderr, field_i64(&info, "ExitCode")));
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(json_error(502, "命令未在预期时间内结束"))
}

fn file_exec(client: &Client, id: &str, cmd: &[String], desc: &str) -> Result<Vec<u8>, Response> {
    if !container_is_running(client, id)? {
        return Err(json_error(
            409,
            &format!("容器未运行，无法{desc}（该操作需要在容器内执行命令，请先启动容器）"),
        ));
    }
    let (stdout, stderr, code) = exec_run(client, id, cmd)?;
    if code != 0 {
        let message = String::from_utf8_lossy(&stderr).trim().to_string();
        let message = if message.is_empty() {
            String::from_utf8_lossy(&stdout).trim().to_string()
        } else {
            message
        };
        let message = if message.is_empty() {
            format!("退出码 {code}")
        } else {
            message
        };
        return Err(json_error(502, &format!("{desc}失败: {message}")));
    }
    Ok(stdout)
}

fn acquire_container(state: &Arc<Mutex<State>>, id: &str) -> Option<ContainerGuard> {
    let mut locked = Module::lock(state);
    if locked.busy.contains(id) {
        return None;
    }
    locked.busy.insert(id.to_string());
    drop(locked);
    Some(ContainerGuard {
        state: Arc::clone(state),
        id: id.to_string(),
    })
}

fn is_self_id(id: &str) -> bool {
    detect_self_prefixes()
        .iter()
        .any(|prefix| !prefix.is_empty() && id.starts_with(prefix))
}

fn task_set_items(state: &Arc<Mutex<State>>, task_id: &str, ids: &[String]) {
    let mut state = Module::lock(state);
    if let Some(task) = state.tasks.get_mut(task_id) {
        task.set_items(ids);
    }
}

fn task_set_item(
    state: &Arc<Mutex<State>>,
    task_id: &str,
    index: usize,
    item_state: &str,
    error: Option<&str>,
) {
    let mut state = Module::lock(state);
    if let Some(task) = state.tasks.get_mut(task_id) {
        task.set_item(index, item_state, error);
    }
}

fn task_mark_pending_skipped(state: &Arc<Mutex<State>>, task_id: &str, reason: &str) {
    let mut state = Module::lock(state);
    if let Some(task) = state.tasks.get_mut(task_id) {
        task.mark_pending_skipped(reason);
    }
}

fn resolve_container_ids(client: &Client, ids: &[String]) -> Vec<String> {
    let resolved = ids
        .iter()
        .map(
            |id| match client.get_json(&format!("/containers/{}/json", esc_path(id))) {
                Ok(info) => {
                    let full = field_string(&info, "Id");
                    if full.is_empty() {
                        id.clone()
                    } else {
                        full
                    }
                }
                Err(_) => id.clone(),
            },
        )
        .collect::<Vec<_>>();
    dedupe_ids(&resolved)
}

fn upgrade_container_inner(
    client: &Client,
    settings: &Settings,
    id: &str,
    cancel: &AtomicBool,
    progress: &dyn Fn(String),
) -> Result<String, DockerError> {
    let info = client
        .get_json(&format!("/containers/{}/json", esc_path(id)))
        .map_err(|error| DockerError::new(error.message))?;
    let (reference, _, name) = container_image(&info)?;
    progress(format!("开始升级，拉取 {reference}"));
    pull_image_with_mirrors(client, settings, &reference, cancel, progress)
        .map_err(|error| DockerError::new(format!("拉取镜像失败: {}", error.0)))?;
    let (body, extra) = recreate_body(&info)?;
    rebuild_container(
        client,
        &info,
        name.trim_start_matches('/'),
        name.trim_start_matches('/'),
        body,
        extra,
        progress,
    )
}

fn rebuild_container(
    client: &Client,
    info: &Value,
    name: &str,
    new_name: &str,
    body: Value,
    extra: Vec<NetworkAttach>,
    progress: &dyn Fn(String),
) -> Result<String, DockerError> {
    let id = field_string(info, "Id");
    if id.is_empty() {
        return Err(DockerError::new("容器 ID 缺失，无法重建"));
    }
    let running = info
        .get("State")
        .and_then(|state| state.get("Running"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let backup = format!(
        "{}_gately_old_{}",
        name,
        compact_timestamp(SystemTime::now())
    );
    if running {
        let path = format!("/containers/{}/stop", esc_path(&id));
        if let Err(error) = client.request("POST", &path, None) {
            return Err(DockerError::new(format!(
                "停止旧容器失败: {}",
                error.message
            )));
        }
    }
    let rename_old = |target: &str| {
        let path = format!(
            "/containers/{}/rename?name={}",
            esc_path(&id),
            query_escape(target)
        );
        client.request("POST", &path, None)
    };
    if let Err(error) = rename_old(&backup) {
        if running {
            let _ = client.request(
                "POST",
                &format!("/containers/{}/start", esc_path(&id)),
                None,
            );
        }
        return Err(DockerError::new(format!(
            "重命名旧容器失败: {}",
            error.message
        )));
    }
    let restore = |cause: DockerError| -> DockerError {
        progress(format!("重建失败，恢复旧容器: {}", cause.0));
        if let Err(error) = rename_old(name) {
            progress(format!(
                "恢复旧容器名称失败，请手动处理 {backup}: {}",
                error.message
            ));
        }
        if running {
            if let Err(error) = client.request(
                "POST",
                &format!("/containers/{}/start", esc_path(&id)),
                None,
            ) {
                progress(format!("重新启动旧容器失败: {}", error.message));
            }
        }
        cause
    };

    let payload = body.to_string();
    let create_path = format!("/containers/create?name={}", query_escape(new_name));
    let created = client
        .request("POST", &create_path, Some(payload.as_bytes()))
        .map_err(|error| {
            restore(DockerError::new(format!(
                "创建新容器失败: {}",
                error.message
            )))
        })?;
    let created = serde_json::from_slice::<Value>(&created).unwrap_or(Value::Null);
    let new_id = field_string(&created, "Id");
    if new_id.is_empty() {
        return Err(restore(DockerError::new("创建新容器失败: 未返回容器 ID")));
    }
    let discard = |cause: DockerError| -> DockerError {
        let _ = client.request(
            "DELETE",
            &format!("/containers/{}", esc_path(&new_id)),
            None,
        );
        restore(cause)
    };
    for attach in &extra {
        let endpoint = json!({
            "Container": new_id,
            "EndpointConfig": attach.endpoint,
        })
        .to_string();
        let path = format!("/networks/{}/connect", esc_path(&attach.name));
        if let Err(error) = client.request("POST", &path, Some(endpoint.as_bytes())) {
            return Err(discard(DockerError::new(format!(
                "连接网络 {} 失败: {}",
                attach.name, error.message
            ))));
        }
    }
    if running {
        let path = format!("/containers/{}/start", esc_path(&new_id));
        if let Err(error) = client.request("POST", &path, None) {
            return Err(discard(DockerError::new(format!(
                "启动新容器失败: {}",
                error.message
            ))));
        }
    }
    let path = format!("/containers/{}", esc_path(&id));
    if let Err(error) = client.request("DELETE", &path, None) {
        progress(format!(
            "删除旧容器 {backup} 失败，请手动清理: {}",
            error.message
        ));
    }
    progress(format!("重建完成，新容器 {}", short_id(&new_id)));
    Ok(new_id)
}

fn compact_timestamp(time: SystemTime) -> String {
    rfc3339(time)
        .chars()
        .filter(|character| character.is_ascii_digit())
        .collect()
}

fn check_update_once(
    client: &Client,
    settings: &Settings,
    id: &str,
    memo: &mut BTreeMap<String, String>,
) -> CheckOutcome {
    let mut outcome = CheckOutcome {
        id: id.to_string(),
        ..CheckOutcome::default()
    };
    let info = match client.get_json(&format!("/containers/{}/json", esc_path(id))) {
        Ok(value) => value,
        Err(error) => {
            outcome.error = error.message;
            return outcome;
        }
    };
    let full_id = field_string(&info, "Id");
    if !full_id.is_empty() {
        outcome.id = full_id;
    }
    let (reference, current, _) = match container_image(&info) {
        Ok(value) => value,
        Err(error) => {
            outcome.error = error.0;
            return outcome;
        }
    };
    if reference.contains("@sha256:") {
        outcome.skipped = "pinned".to_string();
        return outcome;
    }
    let latest = if let Some(cached) = memo.get(&reference) {
        cached.clone()
    } else {
        let cancel = AtomicBool::new(false);
        let noop: &dyn Fn(String) = &|_| {};
        if let Err(error) = pull_image_with_mirrors(client, settings, &reference, &cancel, noop) {
            if is_repo_missing(&error.0) {
                if let Ok((digests, true)) = repo_digests(client, &reference) {
                    if digests.is_empty() {
                        outcome.skipped = "local".to_string();
                        return outcome;
                    }
                }
            }
            outcome.error = format!("拉取 {reference} 失败: {}", error.0);
            return outcome;
        }
        let latest = match image_id(client, &reference) {
            Ok(value) => value,
            Err(error) => {
                outcome.error = error.message;
                return outcome;
            }
        };
        memo.insert(reference, latest.clone());
        latest
    };
    outcome.latest = latest.clone();
    outcome.has_update = !latest.is_empty() && latest != current;
    outcome
}

fn pull_image_with_mirrors(
    client: &Client,
    settings: &Settings,
    reference: &str,
    cancel: &AtomicBool,
    progress: &dyn Fn(String),
) -> Result<(), DockerError> {
    if cancel.load(Ordering::SeqCst) {
        return Err(DockerError::new("任务已中断"));
    }
    let mut errors = Vec::new();
    match pull_once(client, settings, reference, cancel, progress) {
        Ok(()) => return Ok(()),
        Err(error) => errors.push(error.0.clone()),
    }
    if cancel.load(Ordering::SeqCst) || settings.mirrors.is_empty() {
        return Err(DockerError::new(errors[0].clone()));
    }
    for mirror in &settings.mirrors {
        let (mirrored, ok) = mirror_image_ref(mirror, reference);
        if !ok {
            continue;
        }
        progress(format!(
            "直接拉取失败（{}），尝试镜像加速 {}",
            errors[0], mirror
        ));
        match pull_once(client, settings, &mirrored, cancel, progress) {
            Ok(()) => {
                let (repo, mut tag) = original_name(reference);
                if tag.is_empty() {
                    tag = "latest".to_string();
                }
                let tag_path = format!(
                    "/images/{}/tag?repo={}&tag={}",
                    esc_path(&mirrored),
                    query_escape(&repo),
                    query_escape(&tag)
                );
                client
                    .request("POST", &tag_path, None)
                    .map_err(|error| DockerError::new(error.message))?;
                let _ = client.request("DELETE", &format!("/images/{}", esc_path(&mirrored)), None);
                progress(format!("已通过镜像加速 {mirror} 获取 {reference}"));
                return Ok(());
            }
            Err(error) => {
                errors.push(format!("{mirror}: {}", error.0));
                if cancel.load(Ordering::SeqCst) {
                    break;
                }
            }
        }
    }
    Err(DockerError::new(format!("拉取失败: {}", errors.join("；"))))
}

fn pull_once(
    client: &Client,
    settings: &Settings,
    reference: &str,
    cancel: &AtomicBool,
    progress: &dyn Fn(String),
) -> Result<(), DockerError> {
    if cancel.load(Ordering::SeqCst) {
        return Err(DockerError::new("任务已中断"));
    }
    let mut throttle = ProgressThrottle::new(progress, Duration::from_secs(1));
    let auth = registry_auth(settings, reference);
    let headers = if auth.is_empty() {
        Vec::new()
    } else {
        vec![("X-Registry-Auth", auth.as_str())]
    };
    let (image, tag) = split_ref(reference);
    let mut path = format!("/images/create?fromImage={}", query_escape(&image));
    if !tag.is_empty() {
        path.push_str(&format!("&tag={}", query_escape(&tag)));
    }
    let result = client.request_stream("POST", &path, &headers, None, |message| {
        if cancel.load(Ordering::SeqCst) {
            return Err(ApiError::new("任务已中断"));
        }
        throttle.add(&message);
        Ok(())
    });
    throttle.flush();
    result.map_err(|error| DockerError::new(error.message))
}

fn api_error_response(error: ApiError) -> Response {
    match error.status {
        Some(status @ (400 | 404 | 409)) => json_error(status, &error.message),
        _ => json_error(502, &error.message),
    }
}

fn can_view_secrets(request: &HttpRequest) -> bool {
    match &request.identity {
        Some(identity) => {
            identity.role == ROLE_ADMIN
                || identity
                    .scopes
                    .iter()
                    .any(|scope| matches!(scope.as_str(), "*" | "*:write" | "docker:write"))
        }
        None => false,
    }
}

pub fn run_self_upgrade_cli(args: &[String]) -> i32 {
    let mut stdout = std::io::stdout().lock();
    run_self_upgrade_cli_to(args, &mut stdout)
}

fn run_self_upgrade_cli_to<W: Write>(args: &[String], out: &mut W) -> i32 {
    run_self_upgrade_cli_to_with_delay(args, out, SELF_UPGRADE_DELAY)
}

fn run_self_upgrade_cli_to_with_delay<W: Write>(
    args: &[String],
    out: &mut W,
    delay: Duration,
) -> i32 {
    let mut host = String::new();
    let mut container = String::new();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "-host" => {
                if let Some(value) = args.get(index + 1) {
                    host = value.clone();
                    index += 1;
                }
            }
            "-container" => {
                if let Some(value) = args.get(index + 1) {
                    container = value.clone();
                    index += 1;
                }
            }
            _ => {}
        }
        index += 1;
    }
    if container.is_empty() {
        let _ = writeln!(out, "[error] 缺少要升级的容器");
        return 2;
    }
    let lines = Arc::new(Mutex::new(Vec::new()));
    let progress = {
        let lines = Arc::clone(&lines);
        move |line: String| {
            if let Ok(mut lines) = lines.lock() {
                lines.push(format!("[info] {line}"));
            }
        }
    };
    let result = run_self_upgrade_with_delay(&host, &container, delay, &progress);
    let lines = lines
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    for line in lines {
        let _ = writeln!(out, "{line}");
    }
    match result {
        Ok(()) => 0,
        Err(error) => {
            let _ = writeln!(out, "[error] 升级失败: {}", error.0);
            1
        }
    }
}

fn run_self_upgrade_with_delay(
    host: &str,
    id: &str,
    delay: Duration,
    progress: &dyn Fn(String),
) -> Result<(), DockerError> {
    if !delay.is_zero() {
        thread::sleep(delay);
    }
    let client = Client::new(host)
        .map_err(|error| DockerError::new(format!("连接 Docker 失败: {}", error.0)))?;
    let info = client
        .get_json(&format!("/containers/{}/json", esc_path(id)))
        .map_err(|error| DockerError::new(error.message))?;
    let name = field_string(&info, "Name")
        .trim_start_matches('/')
        .to_string();
    let (body, extra) = recreate_body(&info)?;
    progress(format!("开始按新镜像重建容器 {name}"));
    rebuild_container(&client, &info, &name, &name, body, extra, progress).map(|_| ())
}

fn collect_self_upgrades(state: &Arc<Mutex<State>>, cancel: &AtomicBool) {
    collect_self_upgrades_with(
        state,
        cancel,
        HELPER_COLLECT_INTERVAL,
        HELPER_COLLECT_ROUNDS,
    );
}

fn collect_self_upgrades_with(
    state: &Arc<Mutex<State>>,
    cancel: &AtomicBool,
    interval: Duration,
    rounds: usize,
) {
    for _ in 0..rounds {
        if cancel.load(Ordering::SeqCst) {
            return;
        }
        let client = {
            let locked = Module::lock(state);
            let settings = locked.settings.clone();
            match Module::client_from_settings(&settings) {
                Ok(client) => client,
                Err(_) => return,
            }
        };
        let pending = match collect_self_upgrades_once(state, &client) {
            Ok(pending) => pending,
            Err(_) => return,
        };
        if !pending {
            return;
        }
        thread::sleep(interval);
    }
}

fn collect_self_upgrades_once(
    state: &Arc<Mutex<State>>,
    client: &Client,
) -> Result<bool, DockerError> {
    let list = client
        .get_json("/containers/json?all=1")
        .map_err(|error| DockerError::new(error.message))?;
    let items = array_items(Some(&list));
    let Some(self_item) = items
        .iter()
        .find(|item| is_self_id(&field_string(item, "Id")))
    else {
        return Ok(false);
    };
    let target = container_name(self_item);
    let module = Module {
        state: Arc::clone(state),
    };
    let logs = {
        let locked = Module::lock(state);
        locked.logs.clone()
    };
    let mut pending = false;
    for item in items {
        let label = field_string_map(item.get("Labels"))
            .get(SELF_UPGRADE_LABEL)
            .cloned()
            .unwrap_or_default();
        if label != target {
            continue;
        }
        let id = field_string(item, "Id");
        if helper_pending_state(&field_string(item, "State")) {
            pending = true;
            continue;
        }
        let path = format!(
            "/containers/{}/logs?stdout=1&stderr=1&tail=500&timestamps=0",
            esc_path(&id)
        );
        let Ok(bytes) = client.request("GET", &path, None) else {
            continue;
        };
        if let Some(logs) = &logs {
            for line in demux(&bytes).lines() {
                let line = line.trim_end_matches('\r');
                if line.is_empty() {
                    continue;
                }
                let (level, message) = helper_log_line(line).unwrap_or(("info", line));
                logs.push(level, &target, message);
            }
        }
        if let Err(error) = client.request(
            "DELETE",
            &format!("/containers/{}?force=1&v=1", esc_path(&id)),
            None,
        ) {
            module.log_message(
                &target,
                "warn",
                format!(
                    "删除升级辅助容器 {} 失败: {}",
                    container_name(item),
                    error.message
                ),
            );
        }
    }
    Ok(pending)
}

fn detect_self_prefixes() -> BTreeSet<String> {
    #[cfg(test)]
    {
        let injected = TEST_SELF_PREFIXES
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        if !injected.is_empty() {
            return injected;
        }
    }
    let mut prefixes = BTreeSet::new();
    for path in ["/proc/self/mountinfo", "/proc/self/cgroup"] {
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Some(id) = extract_container_id(&text) {
                prefixes.insert(id);
                return prefixes;
            }
        }
    }
    if std::path::Path::new("/.dockerenv").exists() {
        let host = std::env::var("HOSTNAME").unwrap_or_default();
        if host.len() >= 12 {
            prefixes.insert(host);
        }
    }
    prefixes
}

fn probe_compose_cli() -> (bool, String) {
    match find_compose_cli() {
        Some(cli) => (true, cli.version),
        None => (false, String::new()),
    }
}

fn find_compose_cli() -> Option<ComposeCli> {
    let candidates: [(&str, &[&str]); 2] = [
        ("docker", &["compose", "version", "--short"]),
        ("docker-compose", &["version", "--short"]),
    ];
    for (program, args) in candidates {
        if let Ok(output) = Command::new(program).args(args).output() {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                if !text.trim().is_empty() {
                    return Some(ComposeCli {
                        bin: program.to_string(),
                        prefix: if program == "docker" {
                            vec!["compose".to_string()]
                        } else {
                            Vec::new()
                        },
                        version: compose_version_from_output(&text),
                    });
                }
            }
        }
    }
    None
}

fn run_compose(
    cli: &ComposeCli,
    dir: &Path,
    args: &[String],
    host: &str,
    cancel: &AtomicBool,
    progress: &dyn Fn(String),
) -> Result<(), DockerError> {
    let full: Vec<String> = cli
        .prefix
        .iter()
        .cloned()
        .chain(args.iter().cloned())
        .collect();
    let mut command = Command::new(&cli.bin);
    command.args(&full).current_dir(dir);
    if !host.is_empty() {
        command.env("DOCKER_HOST", host);
    }
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let program = Path::new(&cli.bin)
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    progress(format!("$ {program} {}", full.join(" ")));
    let mut child = command
        .spawn()
        .map_err(|error| DockerError::new(format!("启动 compose 失败: {error}")))?;
    let stdout = child.stdout.take().expect("stdout pipe");
    let stderr = child.stderr.take().expect("stderr pipe");
    let (sender, receiver) = mpsc::channel::<String>();
    for pipe in [
        Box::new(stdout) as Box<dyn std::io::Read + Send>,
        Box::new(stderr),
    ] {
        let sender = sender.clone();
        thread::spawn(move || {
            let mut reader = BufReader::new(pipe);
            let mut buffer = Vec::new();
            loop {
                buffer.clear();
                let Ok(size) = reader.read_until(b'\n', &mut buffer) else {
                    break;
                };
                if size == 0 {
                    break;
                }
                for segment in buffer.split(|byte| matches!(byte, b'\r' | b'\n')) {
                    let line = String::from_utf8_lossy(segment).trim_end().to_string();
                    if !line.trim().is_empty() {
                        let _ = sender.send(line);
                    }
                }
            }
        });
    }
    drop(sender);
    let mut last = String::new();
    loop {
        while let Ok(line) = receiver.try_recv() {
            last = line.clone();
            progress(line);
        }
        if cancel.load(Ordering::SeqCst) {
            #[cfg(unix)]
            {
                let pid = child.id();
                let _ = Command::new("kill")
                    .arg("-INT")
                    .arg(pid.to_string())
                    .status();
                let deadline = Instant::now() + COMPOSE_STOP_GRACE;
                while Instant::now() < deadline {
                    while let Ok(line) = receiver.try_recv() {
                        last = line.clone();
                        progress(line);
                    }
                    match child.try_wait() {
                        Ok(Some(_)) | Err(_) => break,
                        Ok(None) => thread::sleep(Duration::from_millis(20)),
                    }
                }
            }
            let _ = child.kill();
            break;
        }
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(error) => {
                return Err(DockerError::new(format!("等待 compose 失败: {error}")));
            }
        }
    }
    while let Ok(line) = receiver.recv() {
        last = line.clone();
        progress(line);
    }
    let status = child
        .wait()
        .map_err(|error| DockerError::new(format!("等待 compose 失败: {error}")))?;
    if cancel.load(Ordering::SeqCst) {
        return Err(DockerError::new("任务已中断"));
    }
    if status.success() {
        Ok(())
    } else if last.is_empty() {
        Err(DockerError::new(format!("compose 执行失败: {}", status)))
    } else {
        Err(DockerError::new(format!("compose 执行失败: {last}")))
    }
}

#[cfg(unix)]
fn local_disk_value(path: &str) -> Option<Value> {
    let output = std::process::Command::new("df")
        .arg("-PB1")
        .arg(path)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let columns: Vec<&str> = text.lines().nth(1)?.split_whitespace().collect();
    let total: u64 = columns.get(1)?.parse().ok()?;
    let used: u64 = columns.get(2)?.parse().ok()?;
    let free: u64 = columns.get(3)?.parse().ok()?;
    Some(json!({
        "path": path,
        "total": total,
        "used": used,
        "free": free,
    }))
}

#[cfg(not(unix))]
fn local_disk_value(_path: &str) -> Option<Value> {
    None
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
        state.logs = Some(Arc::clone(&env.logs));
        state.settings = settings;
        state.initialized = true;
        Ok(())
    }

    fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError> {
        if runtime.is_cancelled() {
            return Err(ModuleError("runtime cancelled".into()));
        }
        let host = {
            let mut state = Self::lock(&self.state);
            state.started = true;
            state.stopped = false;
            normalize_docker_host(&state.settings.host).unwrap_or_else(|_| DEFAULT_HOST.to_string())
        };
        {
            let mut state = Self::lock(&self.state);
            if !state.collect_started {
                state.collect_started = true;
                state.collect_cancel.store(false, Ordering::SeqCst);
                let cancel = Arc::clone(&state.collect_cancel);
                let state = Arc::clone(&self.state);
                thread::spawn(move || collect_self_upgrades(&state, &cancel));
            }
        }
        // 事件订阅在后台线程中进行：无配置或 Engine 不可达时不影响模块启动。
        let needs_watcher = Self::lock(&self.state).event_watcher.is_none();
        if needs_watcher {
            let watcher = EventWatcher::start(&host);
            Self::lock(&self.state).event_watcher = Some(watcher);
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let watcher = {
            let mut state = Self::lock(&self.state);
            state.started = false;
            state.stopped = true;
            state.collect_cancel.store(true, Ordering::SeqCst);
            state.event_watcher.take()
        };
        if let Some(mut watcher) = watcher {
            watcher.stop();
        }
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

fn error_message(response: &Response) -> String {
    serde_json::from_slice::<Value>(&response.body)
        .ok()
        .and_then(|value| {
            value["error"]
                .as_str()
                .map(str::to_string)
                .filter(|message| !message.is_empty())
        })
        .unwrap_or_else(|| String::from_utf8_lossy(&response.body).into_owned())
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
    if !task.error.is_empty() {
        view.insert("error".into(), Value::String(task.error.clone()));
    }
    view.insert("started".into(), Value::String(rfc3339(task.started)));
    if let Some(finished) = task.finished {
        view.insert("finished".into(), Value::String(rfc3339(finished)));
    }
    if task.cancelling {
        view.insert("cancelling".into(), Value::Bool(true));
    }
    if full {
        view.insert(
            "lines".into(),
            Value::Array(task.lines.iter().cloned().map(Value::String).collect()),
        );
        if !task.items.is_empty() {
            let items = task
                .items
                .iter()
                .map(|item| {
                    let mut view = Map::new();
                    view.insert("id".into(), Value::String(item.id.clone()));
                    view.insert("state".into(), Value::String(item.state.clone()));
                    if !item.error.is_empty() {
                        view.insert("error".into(), Value::String(item.error.clone()));
                    }
                    Value::Object(view)
                })
                .collect::<Vec<_>>();
            view.insert("items".into(), Value::Array(items));
        }
    } else {
        view.insert("lines".into(), Value::Null);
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

    fn task_response(module: &Module, id: &str) -> Response {
        let mut request = HttpRequest::new("GET", "/api/docker/tasks/{id}");
        request.params.push(("id".to_string(), id.to_string()));
        module.handle(&request)
    }

    fn wait_task(module: &Module, id: &str) -> Value {
        for _ in 0..500 {
            let value = json_body(&task_response(module, id));
            if value["status"] != TASK_RUNNING {
                return value;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("task {id} did not finish");
    }

    #[test]
    fn module_start_stop_wires_event_watcher_without_blocking() {
        let dir = temp_dir("watcher-lifecycle");
        let mut module = module(&dir);
        let runtime = Runtime::new();
        // 缺省 unix socket 在 Windows 上不可达，但启动不能被阻塞或失败。
        module.start(&runtime).expect("start");
        assert!(Module::lock(&module.state).event_watcher.is_some());
        module.stop().expect("stop");
        assert!(Module::lock(&module.state).event_watcher.is_none());
        let _ = fs::remove_dir_all(&dir);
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
        assert!(list[0]["lines"].is_null());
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

        let finished = module.start_task("pull", "已完成");
        {
            let mut state = Module::lock(&module.state);
            if let Some(item) = state.tasks.get_mut(&finished.id) {
                item.finish(None, false, SystemTime::now());
            }
        }
        let mut finished_cancel = HttpRequest::new("POST", "/api/docker/tasks/{id}/cancel");
        finished_cancel.params.push(("id".to_string(), finished.id));
        assert_eq!(module.handle(&finished_cancel).status, 409);
        let mut missing_cancel = HttpRequest::new("POST", "/api/docker/tasks/{id}/cancel");
        missing_cancel
            .params
            .push(("id".to_string(), "missing".into()));
        assert_eq!(module.handle(&missing_cancel).status, 404);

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

    fn stat_header(name: &str, size: i64, mode: u32, link: &str) -> String {
        let value = json!({
            "name": name,
            "size": size,
            "mode": mode,
            "mtime": "2026-01-01T00:00:00Z",
            "linkTarget": link,
        })
        .to_string();
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, value.as_bytes())
    }

    fn http_stat_response(header: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Docker-Container-Path-Stat: {header}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    }

    fn tar_without_end(archive: Vec<u8>) -> Vec<u8> {
        if archive.len() >= 1024 {
            archive[..archive.len() - 1024].to_vec()
        } else {
            archive
        }
    }

    fn configure_daemon(module: &Module, addr: std::net::SocketAddr, extra: &str) {
        let mut request = HttpRequest::new("PUT", "/api/docker/settings");
        request.body = format!(r#"{{"host":"tcp://{addr}"{extra}}}"#).into_bytes();
        assert_eq!(module.handle(&request).status, 200);
    }

    fn record_request(stream: &mut impl Read) -> Option<String> {
        let mut raw = Vec::new();
        let mut byte = [0u8; 1];
        while !raw.ends_with(b"\r\n\r\n") {
            if stream.read_exact(&mut byte).is_err() {
                return None;
            }
            raw.push(byte[0]);
        }
        Some(String::from_utf8_lossy(&raw).into_owned())
    }

    fn record_request_with_body(stream: &mut impl Read) -> Option<(String, Vec<u8>)> {
        let header = record_request(stream)?;
        let length = header
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        let mut body = vec![0u8; length];
        stream.read_exact(&mut body).ok()?;
        Some((header, body))
    }

    #[test]
    fn image_pull_and_push_run_as_background_json_stream_tasks() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        thread::spawn(move || {
            for mut stream in listener.incoming().take(6).flatten() {
                let Some(request) = record_request(&mut stream) else {
                    continue;
                };
                recorder
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(request.clone());
                let response = if request.contains("/version ") {
                    http_response(r#"{"ApiVersion":"1.43","MinAPIVersion":"1.24"}"#)
                } else if request.contains("/images/create?") {
                    let body = concat!(
                        "{\"status\":\"Pulling from library/nginx\",\"id\":\"latest\"}\n",
                        "{\"status\":\"Downloading\",\"id\":\"l1\",\"progressDetail\":{\"current\":1000,\"total\":2000}}\n"
                    );
                    http_response(body)
                } else if request.contains("/images/x/y/push") {
                    http_response("{\"status\":\"Pushing\"}\n")
                } else {
                    http_response("{}")
                };
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });

        let dir = temp_dir("stream-tasks");
        let module = module(&dir);
        configure_daemon(&module, addr, "");

        let mut pull = HttpRequest::new("POST", "/api/docker/images/pull");
        pull.body = br#"{"ref":"nginx:latest"}"#.to_vec();
        let response = module.handle(&pull);
        assert_eq!(response.status, 200);
        let id = json_body(&response)["task"]
            .as_str()
            .expect("task id")
            .to_string();
        let task = wait_task(&module, &id);
        assert_eq!(task["status"], TASK_DONE);
        let lines = task["lines"].as_array().expect("lines");
        let joined = lines
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("Pulling from library/nginx:latest"));
        assert!(joined.contains("layer l1: Downloading 1kB/2kB"));

        let mut push = HttpRequest::new("POST", "/api/docker/images/push");
        push.body = br#"{"ref":"x/y:1"}"#.to_vec();
        let response = module.handle(&push);
        assert_eq!(response.status, 200);
        let id = json_body(&response)["task"]
            .as_str()
            .expect("task id")
            .to_string();
        assert_eq!(wait_task(&module, &id)["status"], TASK_DONE);

        let requests = seen.lock().unwrap_or_else(|error| error.into_inner());
        assert!(requests.iter().any(|request| request
            .contains("POST /v1.41/images/create?fromImage=nginx&tag=latest HTTP/1.1")));
        assert!(requests
            .iter()
            .any(|request| request.contains("POST /v1.41/images/x/y/push?tag=1 HTTP/1.1")));
        assert!(requests
            .iter()
            .any(|request| request.contains("X-Registry-Auth: e30=")));
        drop(requests);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_pull_reports_stream_errors_and_validates_reference() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        thread::spawn(move || {
            for mut stream in listener.incoming().take(4).flatten() {
                let Some(request) = record_request(&mut stream) else {
                    continue;
                };
                let response = if request.contains("/version ") {
                    http_response(r#"{"ApiVersion":"1.41","MinAPIVersion":"1.24"}"#)
                } else {
                    http_response("{\"error\":\"denied\"}\n")
                };
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });

        let dir = temp_dir("stream-error");
        let module = module(&dir);
        configure_daemon(&module, addr, "");
        let mut pull = HttpRequest::new("POST", "/api/docker/images/pull");
        pull.body = br#"{"ref":"x/y:1"}"#.to_vec();
        let response = module.handle(&pull);
        let id = json_body(&response)["task"]
            .as_str()
            .expect("task id")
            .to_string();
        let task = wait_task(&module, &id);
        assert_eq!(task["status"], TASK_ERROR);
        assert_eq!(task["error"], "denied");

        let mut empty = HttpRequest::new("POST", "/api/docker/images/pull");
        empty.body = br#"{"ref":" "}"#.to_vec();
        assert_eq!(module.handle(&empty).status, 400);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_pull_falls_back_to_mirror_and_retags() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        thread::spawn(move || {
            for mut stream in listener.incoming().take(8).flatten() {
                let Some(request) = record_request(&mut stream) else {
                    continue;
                };
                recorder
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(request.clone());
                let response = if request.contains("/version ") {
                    http_response(r#"{"ApiVersion":"1.41","MinAPIVersion":"1.24"}"#)
                } else if request.contains("fromImage=nginx&tag=latest") {
                    http_response("{\"error\":\"blocked\"}\n")
                } else if request.contains("fromImage=mirror.local%2Flibrary%2Fnginx") {
                    http_response("{\"status\":\"Pull complete\",\"id\":\"l1\"}\n")
                } else {
                    http_response("{}")
                };
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });

        let dir = temp_dir("mirror-pull");
        let module = module(&dir);
        configure_daemon(&module, addr, r#","mirrors":["mirror.local"]"#);
        let mut pull = HttpRequest::new("POST", "/api/docker/images/pull");
        pull.body = br#"{"ref":"nginx"}"#.to_vec();
        let response = module.handle(&pull);
        let id = json_body(&response)["task"]
            .as_str()
            .expect("task id")
            .to_string();
        let task = wait_task(&module, &id);
        assert_eq!(task["status"], TASK_DONE);
        let lines = task["lines"].as_array().expect("lines");
        let joined = lines
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("尝试镜像加速 mirror.local"));
        assert!(joined.contains("已通过镜像加速 mirror.local 获取 nginx"));

        let requests = seen.lock().unwrap_or_else(|error| error.into_inner());
        assert!(requests.iter().any(|request| {
            request.contains("/images/mirror.local/library/nginx:latest/tag?repo=nginx&tag=latest")
        }));
        assert!(requests
            .iter()
            .any(|request| request
                .contains("DELETE /v1.41/images/mirror.local/library/nginx:latest")));
        drop(requests);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_load_streams_daemon_output() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        thread::spawn(move || {
            for mut stream in listener.incoming().take(4).flatten() {
                let Some(record) = record_request_with_body(&mut stream) else {
                    continue;
                };
                recorder
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(record.clone());
                let response = if record.0.contains("/version ") {
                    http_response(r#"{"ApiVersion":"1.41","MinAPIVersion":"1.24"}"#)
                } else {
                    http_response(
                        "{\"stream\":\"Loaded image: nginx\\n\"}\n{\"status\":\"Done\"}\n",
                    )
                };
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });

        let dir = temp_dir("image-load");
        let module = module(&dir);
        configure_daemon(&module, addr, "");
        let mut request = HttpRequest::new("POST", "/api/docker/images/load");
        request.body = b"tar-bytes".to_vec();
        let response = module.handle(&request);
        assert_eq!(response.status, 200);
        assert_eq!(json_body(&response)["output"], "Loaded image: nginx\nDone");
        let requests = seen.lock().unwrap_or_else(|error| error.into_inner());
        let load = requests
            .iter()
            .find(|record| record.0.contains("/images/load?quiet=0"))
            .expect("load request");
        assert!(load.0.contains("Content-Type: application/x-tar"));
        assert_eq!(load.1, b"tar-bytes");
        drop(requests);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_build_inline_and_remote_tasks_follow_go_contract() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        thread::spawn(move || {
            for mut stream in listener.incoming().take(8).flatten() {
                let Some(record) = record_request_with_body(&mut stream) else {
                    continue;
                };
                recorder
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(record.clone());
                let response = if record.0.contains("/version ") {
                    http_response(r#"{"ApiVersion":"1.41","MinAPIVersion":"1.24"}"#)
                } else {
                    http_response("{\"stream\":\"Step 1/1 : FROM scratch\\n\"}\n")
                };
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });

        let dir = temp_dir("image-build");
        let module = module(&dir);
        configure_daemon(
            &module,
            addr,
            r#","registries":[{"server":"ghcr.io","username":"gh","password":"token"}]"#,
        );

        let mut invalid_tag = HttpRequest::new("POST", "/api/docker/images/build");
        invalid_tag.body = br#"{"tag":" ","dockerfile":"FROM scratch"}"#.to_vec();
        assert_eq!(module.handle(&invalid_tag).status, 400);
        let mut invalid_source = HttpRequest::new("POST", "/api/docker/images/build");
        invalid_source.body = br#"{"tag":"demo:1"}"#.to_vec();
        assert_eq!(module.handle(&invalid_source).status, 400);

        let mut inline = HttpRequest::new("POST", "/api/docker/images/build");
        inline.body =
            br#"{"tag":"demo:1","dockerfile":"FROM scratch\n","buildArgs":{"A":"B"}}"#.to_vec();
        let response = module.handle(&inline);
        assert_eq!(response.status, 200);
        let id = json_body(&response)["task"]
            .as_str()
            .expect("task id")
            .to_string();
        let task = wait_task(&module, &id);
        assert_eq!(task["status"], TASK_DONE);
        assert!(task["lines"]
            .as_array()
            .expect("lines")
            .iter()
            .any(|line| line == "Step 1/1 : FROM scratch"));

        let mut remote = HttpRequest::new("POST", "/api/docker/images/build");
        remote.body = br#"{"tag":"demo:2","gitUrl":"https://example.com/repo.git"}"#.to_vec();
        let response = module.handle(&remote);
        let id = json_body(&response)["task"]
            .as_str()
            .expect("task id")
            .to_string();
        assert_eq!(wait_task(&module, &id)["status"], TASK_DONE);

        let requests = seen.lock().unwrap_or_else(|error| error.into_inner());
        let inline = requests
            .iter()
            .find(|record| record.0.contains("t=demo%3A1"))
            .expect("inline build request");
        assert!(inline.0.contains("rm=1"));
        assert!(inline.0.contains("buildargs=%7B%22A%22%3A%22B%22%7D"));
        assert!(inline.0.contains("Content-Type: application/x-tar"));
        assert!(inline.0.contains("X-Registry-Config:"));
        assert!(inline.1.windows(10).any(|window| window == b"Dockerfile"));
        assert!(inline.1.windows(12).any(|window| window == b"FROM scratch"));

        let remote = requests
            .iter()
            .find(|record| record.0.contains("t=demo%3A2"))
            .expect("remote build request");
        assert!(remote
            .0
            .contains("remote=https%3A%2F%2Fexample.com%2Frepo.git"));
        assert!(remote.1.is_empty());
        drop(requests);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_update_checks_deduplicate_refs_and_store_results() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        thread::spawn(move || {
            for mut stream in listener.incoming().take(24).flatten() {
                let Some(request) = record_request(&mut stream) else {
                    continue;
                };
                recorder
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(request.clone());
                let response = if request.contains("/version ") {
                    http_response(r#"{"ApiVersion":"1.41","MinAPIVersion":"1.24"}"#)
                } else if request.contains("/containers/json?") {
                    http_response(
                        r#"[{"Id":"c1","Names":["/web"],"Image":"nginx:1.27","State":"running"},{"Id":"c2","Names":["/db"],"Image":"nginx:1.27","State":"running"},{"Id":"c3","Names":["/pinned"],"Image":"nginx@sha256:abc","State":"running"},{"Id":"c4","Names":["/local"],"Image":"local-only:1","State":"running"}]"#,
                    )
                } else if request.contains("/containers/c1/json") {
                    http_response(
                        r#"{"Id":"c1full","Name":"/web","Image":"sha256:old","Config":{"Image":"nginx:1.27"}}"#,
                    )
                } else if request.contains("/containers/c2/json") {
                    http_response(
                        r#"{"Id":"c2full","Name":"/db","Image":"sha256:old","Config":{"Image":"nginx:1.27"}}"#,
                    )
                } else if request.contains("/containers/c3/json") {
                    http_response(
                        r#"{"Id":"c3full","Name":"/pinned","Image":"sha256:old","Config":{"Image":"nginx@sha256:abc"}}"#,
                    )
                } else if request.contains("/containers/c4/json") {
                    http_response(
                        r#"{"Id":"c4full","Name":"/local","Image":"sha256:local","Config":{"Image":"local-only:1"}}"#,
                    )
                } else if request.contains("fromImage=nginx&tag=1.27") {
                    http_response("{\"status\":\"Pull complete\"}\n")
                } else if request.contains("fromImage=local-only&tag=1") {
                    http_response("{\"error\":\"repository does not exist\"}\n")
                } else if request.contains("/images/nginx:1.27/json") {
                    http_response(r#"{"Id":"sha256:new","RepoDigests":["nginx@sha256:new"]}"#)
                } else if request.contains("/images/local-only:1/json") {
                    http_response(r#"{"Id":"sha256:local","RepoDigests":[]}"#)
                } else {
                    http_response("{}")
                };
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });

        let dir = temp_dir("update-check");
        let module = module(&dir);
        configure_daemon(&module, addr, "");
        let response = module.handle(&HttpRequest::new(
            "POST",
            "/api/docker/containers/check-all",
        ));
        assert_eq!(response.status, 200);
        let id = json_body(&response)["task"]
            .as_str()
            .expect("task id")
            .to_string();
        let task = wait_task(&module, &id);
        assert_eq!(task["status"], TASK_DONE);
        let joined = task["lines"]
            .as_array()
            .expect("lines")
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("web: 有新版本 (nginx:1.27)"));
        assert!(joined.contains("db: 有新版本 (nginx:1.27)"));
        assert!(joined.contains("pinned: 镜像固定了摘要，无法检查更新"));
        assert!(joined.contains("local: 本地镜像，无法检查更新"));
        assert!(joined.contains("检查完成：共 4 个运行中容器，2 个有更新"));

        {
            let state = Module::lock(&module.state);
            assert!(state.updates["c1full"].has_update);
            assert!(state.updates["c2full"].has_update);
            assert_eq!(state.updates["c3full"].skipped, "pinned");
            assert_eq!(state.updates["c4full"].skipped, "local");
        }

        let mut single = HttpRequest::new("POST", "/api/docker/containers/{id}/check");
        single.params.push(("id".to_string(), "c1".to_string()));
        let response = module.handle(&single);
        assert_eq!(response.status, 200);
        assert_eq!(json_body(&response)["hasUpdate"], true);
        assert!(json_body(&response)["checked"]
            .as_str()
            .is_some_and(|value| value.ends_with('Z')));

        let requests = seen.lock().unwrap_or_else(|error| error.into_inner());
        let pulls = requests
            .iter()
            .filter(|request| request.contains("/images/create?"))
            .count();
        assert_eq!(pulls, 3);
        drop(requests);
        let _ = fs::remove_dir_all(&dir);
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
        assert_eq!(json_body(&response)[0]["id"], "c1");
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
        let mut request = HttpRequest::new("GET", "/api/docker/containers/c1/files/unknown");
        request.params.push(("id".to_string(), "c1".to_string()));
        assert_eq!(module.handle(&request).status, 501);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_views_mask_secrets_and_preserve_go_shapes() {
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
                let request = String::from_utf8_lossy(&raw);
                let body = if request.contains("/version ") {
                    r#"{"ApiVersion":"1.43","MinAPIVersion":"1.24"}"#
                } else if request.contains("/containers/cccccccccccc1/json ") {
                    r#"{"Id":"cccccccccccc1","Name":"/web","Image":"sha256:img1","Created":"2026-01-02T03:04:05Z","Path":"/entry.sh","Args":["--password=s3cret"],"State":{"Status":"running","StartedAt":"2026-01-02T03:04:05Z","Running":true,"Health":{"Status":"healthy"}},"Config":{"Image":"nginx","Env":["TOKEN=secret","FLAG"],"Cmd":["sh","-c","secret"],"Entrypoint":["/entry.sh"],"Labels":{"com.docker.compose.project":"demo","com.docker.compose.service":"web"}},"HostConfig":{"NetworkMode":"bridge"},"Mounts":[],"NetworkSettings":{"Networks":{"bridge":{"IPAddress":"172.17.0.2","Gateway":"172.17.0.1","MacAddress":"02:42:ac:11:00:02","Aliases":[]}}}}"#
                } else if request.contains("/images/sha256:img1/json ") {
                    r#"{"Config":{}}"#
                } else if request.contains("/containers/json?all=1&filters=") {
                    r#"[{"Status":"Up 2 hours"}]"#
                } else if request.contains("/containers/c1/logs?") {
                    "tty log"
                } else if request.contains("/containers/c1/stats?") {
                    r#"{"cpu_stats":{"cpu_usage":{"total_usage":12,"percpu_usage":[1,2]},"system_cpu_usage":22,"online_cpus":2},"precpu_stats":{"cpu_usage":{"total_usage":2},"system_cpu_usage":2},"memory_stats":{"usage":100,"limit":200,"stats":{"inactive_file":20}},"pids_stats":{"current":3}}"#
                } else if request.contains("/containers/c1/top ") {
                    r#"{"Titles":["PID","CMD"],"Processes":[["1","postgres --password=s3cret"]]}"#
                } else {
                    "{}"
                };
                let _ = stream.write_all(http_response(body).as_bytes());
                let _ = stream.flush();
            }
        });

        let dir = temp_dir("views");
        let module = module(&dir);
        let mut settings = HttpRequest::new("PUT", "/api/docker/settings");
        settings.body = format!(r#"{{"host":"tcp://{addr}"}}"#).into_bytes();
        assert_eq!(module.handle(&settings).status, 200);

        let mut detail_request = HttpRequest::new("GET", "/api/docker/containers/{id}");
        detail_request
            .params
            .push(("id".into(), "cccccccccccc1".into()));
        detail_request = detail_request.with_identity(gately_module::Identity {
            user: "readonly".into(),
            role: "readonly".into(),
            scopes: Vec::new(),
        });
        let detail = module.handle(&detail_request);
        assert_eq!(
            detail.status,
            200,
            "{}",
            String::from_utf8_lossy(&detail.body)
        );
        let detail = json_body(&detail);
        assert_eq!(detail["env"][0], "TOKEN=********");
        assert_eq!(detail["command"], "********");
        assert_eq!(detail["entrypoint"], "********");
        assert_eq!(detail["args"][0], "********");
        assert_eq!(detail["path"], "/entry.sh");
        assert_eq!(detail["status"], "Up 2 hours");
        assert_eq!(detail["healthStatus"], "healthy");
        assert_eq!(detail["composeProject"], "demo");

        let mut admin_request = HttpRequest::new("GET", "/api/docker/containers/{id}");
        admin_request
            .params
            .push(("id".into(), "cccccccccccc1".into()));
        admin_request = admin_request.with_identity(gately_module::Identity {
            user: "admin".into(),
            role: ROLE_ADMIN.into(),
            scopes: vec!["*".into()],
        });
        let admin_detail = json_body(&module.handle(&admin_request));
        assert_eq!(admin_detail["env"][0], "TOKEN=secret");
        assert_eq!(admin_detail["command"], "sh -c secret");

        let mut secrets_request = HttpRequest::new("GET", "/api/docker/containers/{id}/secrets");
        secrets_request
            .params
            .push(("id".into(), "cccccccccccc1".into()));
        let secrets = json_body(&module.handle(&secrets_request));
        assert_eq!(secrets["env"][0], "TOKEN=secret");
        assert_eq!(secrets["command"], "sh -c secret");

        let mut logs = HttpRequest::new("GET", "/api/docker/containers/{id}/logs");
        logs.params.push(("id".into(), "c1".into()));
        logs.query = "tail=5&timestamps=0".into();
        assert_eq!(json_body(&module.handle(&logs))["logs"], "tty log");

        let mut stats = HttpRequest::new("GET", "/api/docker/containers/{id}/stats");
        stats.params.push(("id".into(), "c1".into()));
        let stats = json_body(&module.handle(&stats));
        assert_eq!(stats["cpuPercent"], 100.0);
        assert_eq!(stats["memUsage"], 80);

        let mut processes = HttpRequest::new("GET", "/api/docker/containers/{id}/processes");
        processes.params.push(("id".into(), "c1".into()));
        let processes = json_body(&module.handle(&processes));
        assert_eq!(processes["titles"][1], "CMD");
        assert_eq!(processes["processes"][0][1], "postgres ********");

        let _ = fs::remove_dir_all(&dir);
    }

    fn http_error_response(body: &str) -> String {
        format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn container_upgrade_recreates_from_inspect_and_clears_update() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        thread::spawn(move || {
            for mut stream in listener.incoming().take(64).flatten() {
                let Some(record) = record_request_with_body(&mut stream) else {
                    continue;
                };
                recorder
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(record.clone());
                let request = &record.0;
                let response = if request.contains("/version ") {
                    http_response(r#"{"ApiVersion":"1.43","MinAPIVersion":"1.24"}"#)
                } else if request.contains("/containers/c1/json ")
                    || request.contains("/containers/c1full0000000001/json ")
                {
                    http_response(
                        r#"{"Id":"c1full0000000001","Name":"/web","Image":"sha256:old","State":{"Running":true},"Config":{"Image":"nginx:1.27","Hostname":"c1ful","Env":["A=B"]},"HostConfig":{"NetworkMode":"bridge","Binds":[]},"Mounts":[],"NetworkSettings":{"Networks":{"bridge":{"Aliases":["web"],"IPAMConfig":{"IPv4Address":"172.17.0.2"}}}}}"#,
                    )
                } else if request.contains("/images/create?fromImage=nginx&tag=1.27") {
                    http_response("{\"status\":\"Pull complete\"}\n")
                } else if request.contains("/containers/c1full0000000001 ") {
                    http_response("{}")
                } else {
                    http_response(r#"{"Id":"newc1full0002"}"#)
                };
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });

        let dir = temp_dir("upgrade");
        let module = module(&dir);
        configure_daemon(&module, addr, "");
        {
            let mut state = Module::lock(&module.state);
            state.updates.insert(
                "c1full0000000001".into(),
                UpdateInfo {
                    checked: Some(SystemTime::now()),
                    has_update: true,
                    error: String::new(),
                    skipped: String::new(),
                },
            );
        }

        let mut request = HttpRequest::new("POST", "/api/docker/containers/{id}/upgrade");
        request.params.push(("id".into(), "c1".into()));
        let response = module.handle(&request);
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        assert_eq!(json_body(&response)["id"], "newc1full0002");
        {
            let state = Module::lock(&module.state);
            assert!(state.busy.is_empty());
            assert!(!state.updates.contains_key("c1full0000000001"));
        }

        let requests = seen.lock().unwrap_or_else(|error| error.into_inner());
        assert!(requests
            .iter()
            .any(|request| request.0.contains("/containers/c1full0000000001/stop ")));
        let renamed = requests
            .iter()
            .find(|request| request.0.contains("/rename?name=web_gately_old_"))
            .expect("backup rename");
        assert!(renamed.0.contains("/containers/c1full0000000001/rename"));
        let created = requests
            .iter()
            .find(|request| request.0.contains("/containers/create?name=web "))
            .expect("create request");
        let create_body = String::from_utf8_lossy(&created.1);
        assert!(create_body.contains("\"HostConfig\""));
        assert!(create_body.contains("\"NetworkingConfig\""));
        assert!(create_body.contains("\"web\""));
        assert!(!create_body.contains("\"Hostname\""));
        assert!(requests
            .iter()
            .any(|request| request.0.contains("/containers/newc1full0002/start ")));
        assert!(requests
            .iter()
            .any(|request| request.0.contains("/containers/c1full0000000001 ")));
        drop(requests);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn container_upgrade_restores_old_container_when_start_fails() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        thread::spawn(move || {
            for mut stream in listener.incoming().take(64).flatten() {
                let Some(record) = record_request_with_body(&mut stream) else {
                    continue;
                };
                recorder
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(record.clone());
                let request = &record.0;
                let response = if request.contains("/version ") {
                    http_response(r#"{"ApiVersion":"1.43","MinAPIVersion":"1.24"}"#)
                } else if request.contains("/containers/c1/json ")
                    || request.contains("/containers/c1full/json ")
                {
                    http_response(
                        r#"{"Id":"c1full","Name":"/web","Image":"sha256:old","State":{"Running":true},"Config":{"Image":"nginx:1"},"HostConfig":{},"NetworkSettings":{"Networks":{}}}"#,
                    )
                } else if request.contains("/images/create?fromImage=nginx&tag=1") {
                    http_response("{\"status\":\"Pull complete\"}\n")
                } else if request.contains("/containers/badnew/start ") {
                    http_error_response(r#"{"message":"port is already allocated"}"#)
                } else {
                    http_response(r#"{"Id":"badnew"}"#)
                };
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });

        let dir = temp_dir("upgrade-rollback");
        let module = module(&dir);
        configure_daemon(&module, addr, "");
        let mut request = HttpRequest::new("POST", "/api/docker/containers/{id}/upgrade");
        request.params.push(("id".into(), "c1".into()));
        let response = module.handle(&request);
        assert_eq!(response.status, 502);
        assert!(String::from_utf8_lossy(&response.body).contains("启动新容器失败"));
        assert!(Module::lock(&module.state).busy.is_empty());

        let requests = seen.lock().unwrap_or_else(|error| error.into_inner());
        assert!(requests
            .iter()
            .any(|request| request.0.contains("/containers/badnew ")));
        assert!(requests
            .iter()
            .any(|request| request.0.contains("/rename?name=web ")));
        assert!(requests
            .iter()
            .any(|request| request.0.contains("/containers/c1full/start ")));
        drop(requests);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch_upgrade_deduplicates_ids_and_reports_task_items() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        thread::spawn(move || {
            for mut stream in listener.incoming().take(64).flatten() {
                let Some(record) = record_request_with_body(&mut stream) else {
                    continue;
                };
                recorder
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(record.clone());
                let request = &record.0;
                let response = if request.contains("/version ") {
                    http_response(r#"{"ApiVersion":"1.43","MinAPIVersion":"1.24"}"#)
                } else if request.contains("/containers/c1/json ")
                    || request.contains("/containers/c1full/json ")
                {
                    http_response(
                        r#"{"Id":"c1full","Name":"/web","Image":"sha256:old","State":{"Running":true},"Config":{"Image":"nginx:1"},"HostConfig":{},"NetworkSettings":{"Networks":{}}}"#,
                    )
                } else if request.contains("/containers/c2/json ")
                    || request.contains("/containers/c2full/json ")
                {
                    http_response(
                        r#"{"Id":"c2full","Name":"/db","Image":"sha256:old","State":{"Running":true},"Config":{"Image":"blocked:1"},"HostConfig":{},"NetworkSettings":{"Networks":{}}}"#,
                    )
                } else if request.contains("/images/create?fromImage=nginx&tag=1") {
                    http_response("{\"status\":\"Pull complete\"}\n")
                } else if request.contains("/images/create?fromImage=blocked&tag=1") {
                    http_response("{\"error\":\"denied\"}\n")
                } else {
                    http_response(r#"{"Id":"newc1"}"#)
                };
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });

        let dir = temp_dir("upgrade-batch");
        let module = module(&dir);
        configure_daemon(&module, addr, "");

        let mut empty = HttpRequest::new("POST", "/api/docker/containers/upgrade-batch");
        empty.body = br#"{"ids":[]}"#.to_vec();
        assert_eq!(module.handle(&empty).status, 400);
        let mut too_many = HttpRequest::new("POST", "/api/docker/containers/upgrade-batch");
        too_many.body = format!(
            r#"{{"ids":[{}]}}"#,
            (0..MAX_BATCH_UPGRADE + 1)
                .map(|index| format!("\"c{index}\""))
                .collect::<Vec<_>>()
                .join(",")
        )
        .into_bytes();
        assert_eq!(module.handle(&too_many).status, 400);

        let mut request = HttpRequest::new("POST", "/api/docker/containers/upgrade-batch");
        request.body = br#"{"ids":["c1","c1full","c2",""]}"#.to_vec();
        let response = module.handle(&request);
        assert_eq!(response.status, 200);
        let task_id = json_body(&response)["task"]
            .as_str()
            .expect("task id")
            .to_string();
        let task = wait_task(&module, &task_id);
        assert_eq!(task["status"], TASK_ERROR);
        assert_eq!(task["error"], "1 个容器升级失败");
        let items = task["items"].as_array().expect("items");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["id"], "c1full");
        assert_eq!(items[0]["state"], ITEM_DONE);
        assert_eq!(items[1]["state"], ITEM_FAILED);
        let lines = task["lines"]
            .as_array()
            .expect("lines")
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(lines.contains("web: 升级完成，新容器 newc1"));
        assert!(lines.contains("db: 升级失败"));

        let requests = seen.lock().unwrap_or_else(|error| error.into_inner());
        let creates = requests
            .iter()
            .filter(|request| request.0.contains("/containers/create?"))
            .count();
        assert_eq!(creates, 1);
        drop(requests);
        assert!(Module::lock(&module.state).busy.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    fn file_request(method: &str, suffix: &str, query: &str, body: Vec<u8>) -> HttpRequest {
        let path = if suffix.is_empty() {
            "/api/docker/containers/c1/files".to_string()
        } else {
            format!("/api/docker/containers/c1/files/{suffix}")
        };
        let mut request = HttpRequest::new(method, path);
        request.params.push(("id".into(), "c1".into()));
        request.query = query.to_string();
        request.body = body;
        request
    }

    #[test]
    fn container_file_archive_routes_follow_go_contract() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let puts = Arc::new(Mutex::new(Vec::<(String, Vec<u8>)>::new()));
        let recorder = Arc::clone(&puts);
        let hosts = "127.0.0.1 localhost\n";
        thread::spawn(move || {
            for mut stream in listener.incoming().take(128).flatten() {
                let Some((header, body)) = record_request_with_body(&mut stream) else {
                    continue;
                };
                let response = if header.contains("/version ") {
                    http_response(r#"{"ApiVersion":"1.43","MinAPIVersion":"1.24"}"#)
                } else if header.contains("GET /v") && header.contains("/containers/c1/json ") {
                    http_response(r#"{"Id":"c1","State":{"Running":false}}"#)
                } else if header.contains("HEAD ") && header.contains("path=%2Fetc ") {
                    http_stat_response(&stat_header("etc", 4096, MODE_DIR | 0o755, ""))
                } else if header.contains("HEAD ") && header.contains("path=%2Fetc%2Fhosts ") {
                    http_stat_response(&stat_header("hosts", hosts.len() as i64, 0o640, ""))
                } else if header.contains("HEAD ") && header.contains("path=%2Fetc%2Falias ") {
                    http_stat_response(&stat_header("alias", 5, MODE_SYMLINK | 0o777, "hosts"))
                } else if header.contains("HEAD ") && header.contains("path=%2Fbin.dat ") {
                    http_stat_response(&stat_header("bin.dat", 3, 0o644, ""))
                } else if header.contains("GET ") && header.contains("path=%2Fetc ") {
                    let mut tar = Vec::new();
                    tar.extend_from_slice(&tar_without_end(build_file_tar(
                        "etc/",
                        &[],
                        0o755,
                        0,
                        0,
                        b'5',
                    )));
                    tar.extend_from_slice(&tar_without_end(build_file_tar(
                        "etc/hosts",
                        hosts.as_bytes(),
                        0o644,
                        0,
                        0,
                        b'0',
                    )));
                    tar.extend_from_slice(&tar_without_end(build_file_tar(
                        "etc/sub/",
                        &[],
                        0o755,
                        0,
                        0,
                        b'5',
                    )));
                    tar.extend_from_slice(&build_file_tar("etc/sub/x", b"x", 0o644, 0, 0, b'0'));
                    let text = String::from_utf8_lossy(&tar);
                    http_response(&text)
                } else if header.contains("GET ")
                    && (header.contains("path=%2Fetc%2Fhosts ")
                        || header.contains("path=%2Fetc%2Falias "))
                {
                    let tar = build_file_tar("hosts", hosts.as_bytes(), 0o640, 1000, 1001, b'0');
                    http_response(&String::from_utf8_lossy(&tar))
                } else if header.contains("GET ") && header.contains("path=%2Fbin.dat ") {
                    let tar = build_file_tar("bin.dat", b"a\0b", 0o644, 0, 0, b'0');
                    http_response(&String::from_utf8_lossy(&tar))
                } else if header.contains("PUT ") && header.contains("/archive?") {
                    recorder
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .push((header.clone(), body.clone()));
                    http_response("")
                } else {
                    let body = r#"{"message":"no such path"}"#;
                    format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });

        let dir = temp_dir("container-files");
        let module = module(&dir);
        configure_daemon(&module, addr, "");

        let list = module.handle(&file_request("GET", "list", "path=%2Fetc", Vec::new()));
        assert_eq!(list.status, 200, "{}", String::from_utf8_lossy(&list.body));
        let entries = json_body(&list).as_array().expect("entries").clone();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["name"], "sub");
        assert_eq!(entries[0]["dir"], true);
        assert_eq!(entries[1]["path"], "/etc/hosts");
        assert_eq!(
            module
                .handle(&file_request("GET", "list", "path=relative", Vec::new()))
                .status,
            400
        );
        assert_eq!(
            module
                .handle(&file_request("GET", "list", "path=%2Fnope", Vec::new()))
                .status,
            404
        );

        let read = module.handle(&file_request(
            "GET",
            "read",
            "path=%2Fetc%2Falias",
            Vec::new(),
        ));
        assert_eq!(read.status, 200);
        assert_eq!(json_body(&read)["content"], hosts);
        assert_eq!(json_body(&read)["truncated"], false);
        assert_eq!(
            module
                .handle(&file_request("GET", "read", "path=%2Fbin.dat", Vec::new()))
                .status,
            400
        );
        assert_eq!(
            module
                .handle(&file_request("GET", "read", "path=%2Fetc", Vec::new()))
                .status,
            400
        );

        let download = module.handle(&file_request(
            "GET",
            "download",
            "path=%2Fetc%2Fhosts",
            Vec::new(),
        ));
        assert_eq!(download.status, 200);
        assert_eq!(download.body, hosts.as_bytes());
        assert!(header_value(&download.headers, "content-disposition")
            .is_some_and(|value| value.contains("hosts")));
        let archive = module.handle(&file_request("GET", "download", "path=%2Fetc", Vec::new()));
        assert_eq!(archive.status, 200);
        assert_eq!(&archive.body[..3], &[0x1f, 0x8b, 8]);
        assert!(header_value(&archive.headers, "content-disposition")
            .is_some_and(|value| value.contains("etc.tar.gz")));

        let write = module.handle(&file_request(
            "POST",
            "write",
            "",
            json!({"path":"/etc/hosts","content":"new content"})
                .to_string()
                .into_bytes(),
        ));
        assert_eq!(write.status, 200);
        let writes = puts.lock().unwrap_or_else(|error| error.into_inner());
        let existing = writes
            .iter()
            .rev()
            .find_map(|(header, body)| {
                parse_tar_entries(body, 1, 4096)
                    .into_iter()
                    .next()
                    .filter(|_| header.contains("path=%2Fetc&"))
            })
            .expect("existing file tar");
        assert_eq!(existing.name, "hosts");
        assert_eq!(existing.data, b"new content");
        assert_eq!(existing.mode & 0o777, 0o640);
        assert_eq!(existing.uid, 1000);
        assert_eq!(existing.gid, 1001);
        drop(writes);

        assert_eq!(
            module
                .handle(&file_request(
                    "POST",
                    "mkdir",
                    "",
                    json!({"path":"/etc/hosts"}).to_string().into_bytes()
                ))
                .status,
            409
        );
        let mkdir = module.handle(&file_request(
            "POST",
            "mkdir",
            "",
            json!({"path":"/etc/newdir"}).to_string().into_bytes(),
        ));
        assert_eq!(mkdir.status, 200);
        let guard = puts.lock().unwrap_or_else(|error| error.into_inner());
        let dir_entry = guard
            .iter()
            .rev()
            .find_map(|(_, body)| parse_tar_entries(body, 1, 4096).into_iter().next())
            .expect("mkdir tar");
        assert_eq!(dir_entry.typeflag, b'5');
        assert_eq!(dir_entry.name, "newdir/");
        drop(guard);

        let boundary = "gately-boundary";
        let body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"path\"\r\n\r\n/etc\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"../../evil.txt\"\r\n\r\nuploaded\r\n--{boundary}--\r\n"
        )
        .into_bytes();
        let mut upload = file_request("POST", "upload", "", body);
        upload.headers.push((
            "content-type".into(),
            format!("multipart/form-data; boundary={boundary}"),
        ));
        let response = module.handle(&upload);
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        assert_eq!(json_body(&response)["count"], 1);
        let guard = puts.lock().unwrap_or_else(|error| error.into_inner());
        let uploaded = guard
            .iter()
            .rev()
            .find_map(|(_, body)| parse_tar_entries(body, 1, 4096).into_iter().next())
            .expect("upload tar");
        assert_eq!(uploaded.name, "evil.txt");
        assert_eq!(uploaded.data, b"uploaded");
        drop(guard);

        let rename = module.handle(&file_request(
            "POST",
            "rename",
            "",
            json!({"from":"/a","to":"/b"}).to_string().into_bytes(),
        ));
        assert_eq!(rename.status, 409);
        assert!(String::from_utf8_lossy(&rename.body).contains("未运行"));
        assert_eq!(
            module
                .handle(&file_request(
                    "DELETE",
                    "",
                    "path=%2Fetc%2Fhosts",
                    Vec::new()
                ))
                .status,
            409
        );
        assert_eq!(
            module
                .handle(&file_request("DELETE", "", "path=%2F", Vec::new()))
                .status,
            400
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn container_file_rename_and_delete_use_running_exec() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        thread::spawn(move || {
            for mut stream in listener.incoming().take(32).flatten() {
                let Some((request, _)) = record_request_with_body(&mut stream) else {
                    continue;
                };
                recorder
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(request.clone());
                let response = if request.contains("/version ") {
                    http_response(r#"{"ApiVersion":"1.43","MinAPIVersion":"1.24"}"#)
                } else if request.contains("/containers/c1/json ") {
                    http_response(r#"{"Id":"c1","State":{"Running":true}}"#)
                } else if request.contains("/containers/c1/exec ") {
                    http_response(r#"{"Id":"e1"}"#)
                } else if request.contains("/exec/e1/start ") {
                    http_response("ok")
                } else if request.contains("/exec/e1/json ") {
                    http_response(r#"{"Running":false,"ExitCode":0}"#)
                } else {
                    http_response("{}")
                };
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });

        let dir = temp_dir("container-file-exec");
        let module = module(&dir);
        configure_daemon(&module, addr, "");
        let rename = module.handle(&file_request(
            "POST",
            "rename",
            "",
            json!({"from":"/a","to":"/b"}).to_string().into_bytes(),
        ));
        assert_eq!(
            rename.status,
            200,
            "{}",
            String::from_utf8_lossy(&rename.body)
        );
        let delete = module.handle(&file_request(
            "DELETE",
            "",
            "path=%2Fetc%2Fhosts",
            Vec::new(),
        ));
        assert_eq!(delete.status, 200);
        assert_eq!(
            module
                .handle(&file_request("DELETE", "", "path=%2F", Vec::new()))
                .status,
            400
        );

        let requests = seen.lock().unwrap_or_else(|error| error.into_inner());
        let creates = requests
            .iter()
            .filter(|request| request.contains("/containers/c1/exec "))
            .count();
        assert_eq!(creates, 2);
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.contains("/exec/e1/start "))
                .count(),
            2
        );
        drop(requests);
        let _ = fs::remove_dir_all(&dir);
    }

    fn compose_req(method: &str, path: &str, params: &[(&str, &str)]) -> HttpRequest {
        let mut request = HttpRequest::new(method, path);
        for (key, value) in params {
            request
                .params
                .push(((*key).to_string(), (*value).to_string()));
        }
        request
    }

    fn compose_containers_json(dir: &Path) -> Value {
        let file = dir.join("compose.yaml").to_string_lossy().into_owned();
        let labels = |service: &str, number: i64| {
            json!({
                LABEL_COMPOSE_PROJECT: "web",
                LABEL_COMPOSE_SERVICE: service,
                LABEL_COMPOSE_NUMBER: number.to_string(),
                LABEL_COMPOSE_WORKING_DIR: dir.to_string_lossy(),
                LABEL_COMPOSE_CONFIG: file,
            })
        };
        json!([
            {
                "Id": "app1",
                "Names": ["/web-app-1"],
                "Image": "app",
                "State": "running",
                "Labels": labels("app", 1),
                "Ports": [{"PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"}],
            },
            {
                "Id": "db1",
                "Names": ["/web-db-1"],
                "Image": "db",
                "State": "exited",
                "Labels": labels("db", 1),
            },
        ])
    }

    fn log_frame(text: &str) -> String {
        let mut bytes = vec![1u8, 0, 0, 0];
        bytes.extend_from_slice(&(text.len() as u32).to_be_bytes());
        bytes.extend_from_slice(text.as_bytes());
        String::from_utf8(bytes).expect("frame")
    }

    fn spawn_compose_daemon(containers: Value) -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let Some(request) = record_request(&mut stream) else {
                    continue;
                };
                recorder
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(request.clone());
                let response = if request.contains("/version ") {
                    http_response(r#"{"ApiVersion":"1.43","MinAPIVersion":"1.24"}"#)
                } else if request.starts_with("GET /v1.41/containers/json") {
                    http_response(&containers.to_string())
                } else if request.starts_with("GET /v1.41/networks") {
                    http_response(r#"[{"Id":"net1","Name":"web_default"}]"#)
                } else if request.starts_with("GET /v1.41/volumes") {
                    http_response(r#"{"Volumes":[{"Name":"web_data"}]}"#)
                } else if request.contains("/containers/app1/logs?") {
                    http_response(&log_frame("2024-01-01T00:00:02Z app log\n"))
                } else if request.contains("/containers/db1/logs?") {
                    http_response(&log_frame("2024-01-01T00:00:01Z db log\n"))
                } else {
                    http_response("{}")
                };
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        (addr, seen)
    }

    fn install_fake_compose_cli(dir: &Path, fail: bool) -> ComposeCli {
        let (program, script) = if cfg!(windows) {
            (
                dir.join("docker.bat"),
                if fail {
                    "@echo off\r\nif \"%1\"==\"compose\" if \"%2\"==\"version\" (echo 2.30.0 & exit /b 0)\r\necho boom 1>&2\r\nexit /b 3\r\n".to_string()
                } else {
                    "@echo off\r\nif \"%1\"==\"compose\" if \"%2\"==\"version\" (echo 2.30.0 & exit /b 0)\r\necho ARGS: %*\r\necho PWD: %CD%\r\necho HOST: %DOCKER_HOST%\r\nexit /b 0\r\n".to_string()
                },
            )
        } else {
            (
                dir.join("docker"),
                if fail {
                    "#!/bin/sh\nif [ \"$1\" = compose ] && [ \"$2\" = version ]; then echo 2.30.0; exit 0; fi\necho boom >&2\nexit 3\n".to_string()
                } else {
                    "#!/bin/sh\nif [ \"$1\" = compose ] && [ \"$2\" = version ]; then echo 2.30.0; exit 0; fi\necho \"ARGS: $@\"\necho \"PWD: $(pwd)\"\necho \"HOST: $DOCKER_HOST\"\nexit 0\n".to_string()
                },
            )
        };
        fs::write(&program, script).expect("fake cli");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        ComposeCli {
            bin: program.to_string_lossy().into_owned(),
            prefix: vec!["compose".to_string()],
            version: "2.30.0".to_string(),
        }
    }

    fn set_compose_cli(module: &Module, cli: ComposeCli) {
        let mut state = Module::lock(&module.state);
        state.compose_cli_forced_missing = false;
        state.compose_cli_override = Some(cli);
    }

    fn force_missing_compose_cli(module: &Module) {
        let mut state = Module::lock(&module.state);
        state.compose_cli_override = None;
        state.compose_cli_forced_missing = true;
    }

    fn task_lines(task: &Value) -> String {
        task["lines"]
            .as_array()
            .map(|lines| {
                lines
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default()
    }

    #[test]
    fn compose_project_routes_follow_go_contract() {
        let dir = temp_dir("compose-engine");
        fs::create_dir_all(&dir).expect("module dir");
        let file = dir.join("compose.yaml");
        fs::write(&file, "old\n").expect("compose file");
        let (addr, seen) = spawn_compose_daemon(compose_containers_json(&dir));
        let module = module(&dir);
        configure_daemon(&module, addr, "");
        let idle = dir.join("compose").join("idle");
        fs::create_dir_all(&idle).expect("idle dir");
        fs::write(idle.join("compose.yaml"), "services: {}\n").expect("idle file");

        let list = module.handle(&compose_req("GET", "/api/docker/compose/projects", &[]));
        assert_eq!(list.status, 200);
        let projects = json_body(&list).as_array().expect("list").clone();
        assert_eq!(projects.len(), 2);
        assert_eq!(projects[0]["name"], "idle");
        assert_eq!(projects[0]["managed"], true);
        assert_eq!(projects[0]["status"], "stopped");
        assert_eq!(projects[1]["name"], "web");
        assert_eq!(projects[1]["status"], "partial");
        assert_eq!(projects[1]["services"][0]["ports"][0], "8080→80/tcp");
        assert_eq!(projects[1]["managed"], false);

        let stop = module.handle(&compose_req(
            "POST",
            "/api/docker/compose/web/stop",
            &[("project", "web"), ("action", "stop")],
        ));
        assert_eq!(stop.status, 200);
        let requests = seen
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let db_stop = requests
            .iter()
            .position(|request| request.contains("POST /v1.41/containers/db1/stop "))
            .expect("db stop");
        let app_stop = requests
            .iter()
            .position(|request| request.contains("POST /v1.41/containers/app1/stop "))
            .expect("app stop");
        assert!(db_stop < app_stop);

        assert_eq!(
            module
                .handle(&compose_req(
                    "POST",
                    "/api/docker/compose/web/bogus",
                    &[("project", "web"), ("action", "bogus")]
                ))
                .status,
            400
        );
        assert_eq!(
            module
                .handle(&compose_req(
                    "POST",
                    "/api/docker/compose/nope/start",
                    &[("project", "nope"), ("action", "start")]
                ))
                .status,
            404
        );

        let mut down_request = compose_req(
            "POST",
            "/api/docker/compose/web/down",
            &[("project", "web"), ("action", "down")],
        );
        down_request.query = "volumes=1".to_string();
        let down = module.handle(&down_request);
        assert_eq!(down.status, 200);
        let requests = seen
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        for expected in [
            "DELETE /v1.41/containers/app1 ",
            "DELETE /v1.41/containers/db1 ",
            "DELETE /v1.41/networks/net1 ",
            "DELETE /v1.41/volumes/web_data ",
            "GET /v1.41/networks?filters=",
        ] {
            assert!(
                requests.iter().any(|request| request.contains(expected)),
                "missing {expected}: {requests:#?}"
            );
        }

        let mut logs_request =
            compose_req("GET", "/api/docker/compose/web/logs", &[("project", "web")]);
        logs_request.query = "tail=50".to_string();
        let logs = module.handle(&logs_request);
        assert_eq!(logs.status, 200);
        assert_eq!(
            json_body(&logs)["logs"],
            "db | 2024-01-01T00:00:01Z db log\napp | 2024-01-01T00:00:02Z app log\n"
        );

        let config = module.handle(&compose_req(
            "GET",
            "/api/docker/compose/web/config",
            &[("project", "web")],
        ));
        assert_eq!(config.status, 200);
        assert_eq!(json_body(&config)["content"], "old\n");
        assert_eq!(
            json_body(&config)["path"].as_str(),
            Some(file.to_string_lossy().as_ref())
        );
        assert_eq!(json_body(&config)["writable"], true);
        let mut rejected = compose_req(
            "GET",
            "/api/docker/compose/web/config",
            &[("project", "web")],
        );
        rejected.query = format!("path={}", query_escape("/etc/passwd"));
        assert_eq!(module.handle(&rejected).status, 400);

        let mut put = compose_req(
            "PUT",
            "/api/docker/compose/web/config",
            &[("project", "web")],
        );
        put.body = json!({"content": "new\n"}).to_string().into_bytes();
        assert_eq!(module.handle(&put).status, 200);
        assert_eq!(fs::read_to_string(&file).expect("config"), "new\n");
        assert_eq!(
            fs::read_to_string(format!("{}.bak", file.to_string_lossy())).expect("backup"),
            "old\n"
        );
        put.body = json!({"content": "x", "path": "/tmp/evil"})
            .to_string()
            .into_bytes();
        assert_eq!(module.handle(&put).status, 400);

        assert_eq!(
            module
                .handle(&compose_req(
                    "DELETE",
                    "/api/docker/compose/web",
                    &[("project", "web")]
                ))
                .status,
            400
        );
        assert_eq!(
            module
                .handle(&compose_req(
                    "DELETE",
                    "/api/docker/compose/idle",
                    &[("project", "idle")]
                ))
                .status,
            200
        );
        assert!(!idle.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compose_cli_tasks_up_pull_create_and_missing_cli() {
        let cli_dir = temp_dir("compose-cli");
        fs::create_dir_all(&cli_dir).expect("cli dir");
        let cli = install_fake_compose_cli(&cli_dir, false);
        let dir = temp_dir("compose-tasks");
        fs::create_dir_all(&dir).expect("module dir");
        let file = dir.join("compose.yaml");
        fs::write(&file, "services: {}\n").expect("compose file");
        let (addr, _) = spawn_compose_daemon(compose_containers_json(&dir));
        let module = module(&dir);
        configure_daemon(&module, addr, "");
        set_compose_cli(&module, cli);

        let mut up_request =
            compose_req("POST", "/api/docker/compose/web/up", &[("project", "web")]);
        up_request.query = "build=1&pull=1".to_string();
        let up = module.handle(&up_request);
        assert_eq!(up.status, 200, "{}", String::from_utf8_lossy(&up.body));
        let id = json_body(&up)["task"]
            .as_str()
            .expect("task id")
            .to_string();
        let task = wait_task(&module, &id);
        assert_eq!(task["status"], TASK_DONE);
        let lines = task_lines(&task);
        let compose_file = file.to_string_lossy();
        assert!(
            lines.contains(&format!(
                "ARGS: compose -p web -f {compose_file} up -d --build --pull always"
            )) || lines.contains(&format!(
                "ARGS: compose -p web -f \"{compose_file}\" up -d --build --pull always"
            )),
            "lines: {lines}"
        );
        assert!(lines.contains(&format!("HOST: tcp://{addr}")));

        let pull = module.handle(&compose_req(
            "POST",
            "/api/docker/compose/web/pull",
            &[("project", "web")],
        ));
        assert_eq!(pull.status, 200);
        let id = json_body(&pull)["task"]
            .as_str()
            .expect("task id")
            .to_string();
        let task = wait_task(&module, &id);
        assert_eq!(task["status"], TASK_DONE);
        assert!(task_lines(&task).contains(" pull"));

        let mut invalid = compose_req("POST", "/api/docker/compose/projects", &[]);
        invalid.body = json!({"name": "My App", "content": "x"})
            .to_string()
            .into_bytes();
        assert_eq!(module.handle(&invalid).status, 400);

        let mut create = compose_req("POST", "/api/docker/compose/projects", &[]);
        create.body = json!({"name": "blog", "content": "services: {}\n"})
            .to_string()
            .into_bytes();
        let response = module.handle(&create);
        assert_eq!(response.status, 200);
        let id = json_body(&response)["task"]
            .as_str()
            .expect("task id")
            .to_string();
        let task = wait_task(&module, &id);
        assert_eq!(task["status"], TASK_DONE);
        let created = dir.join("compose").join("blog").join("compose.yaml");
        assert!(
            task_lines(&task).contains(&format!("-p blog -f {} up -d", created.to_string_lossy()))
        );
        assert_eq!(
            fs::read_to_string(&created).expect("created file"),
            "services: {}\n"
        );
        assert_eq!(module.handle(&create).status, 409);

        let custom = temp_dir("compose-custom").join("redis");
        let mut custom_create = compose_req("POST", "/api/docker/compose/projects", &[]);
        custom_create.body = json!({
            "name": "cache",
            "content": "services: {}\n",
            "dir": custom.to_string_lossy(),
        })
        .to_string()
        .into_bytes();
        let response = module.handle(&custom_create);
        assert_eq!(response.status, 200);
        let id = json_body(&response)["task"]
            .as_str()
            .expect("task id")
            .to_string();
        let task = wait_task(&module, &id);
        assert_eq!(task["status"], TASK_DONE);
        assert!(task_lines(&task).contains(&format!(
            "-p cache -f {} up -d",
            custom.join("compose.yaml").to_string_lossy()
        )));
        assert!(!dir.join("compose").join("cache").exists());
        assert_eq!(module.handle(&custom_create).status, 409);

        force_missing_compose_cli(&module);
        assert_eq!(
            module
                .handle(&compose_req(
                    "POST",
                    "/api/docker/compose/web/up",
                    &[("project", "web")]
                ))
                .status,
            501
        );
        assert_eq!(module.handle(&create).status, 501);
        let mut apply = compose_req(
            "PUT",
            "/api/docker/compose/web/config",
            &[("project", "web")],
        );
        apply.query = "apply=1".to_string();
        apply.body = json!({"content": "x"}).to_string().into_bytes();
        assert_eq!(module.handle(&apply).status, 501);

        let _ = fs::remove_dir_all(&cli_dir);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compose_custom_project_cleans_up_when_cli_fails() {
        let cli_dir = temp_dir("compose-fail-cli");
        fs::create_dir_all(&cli_dir).expect("cli dir");
        let cli = install_fake_compose_cli(&cli_dir, true);
        let dir = temp_dir("compose-fail");
        fs::create_dir_all(&dir).expect("module dir");
        let file = dir.join("compose.yaml");
        fs::write(&file, "services: {}\n").expect("compose file");
        let (addr, _) = spawn_compose_daemon(compose_containers_json(&dir));
        let module = module(&dir);
        configure_daemon(&module, addr, "");
        set_compose_cli(&module, cli);

        let fresh = temp_dir("compose-fresh").join("fresh");
        let existing_root = temp_dir("compose-existing");
        let existing = existing_root.join("existing");
        fs::create_dir_all(&existing).expect("existing dir");
        for (name, target) in [("bad1", &fresh), ("bad2", &existing)] {
            let mut request = compose_req("POST", "/api/docker/compose/projects", &[]);
            request.body = json!({
                "name": name,
                "content": "services: {}\n",
                "dir": target.to_string_lossy(),
            })
            .to_string()
            .into_bytes();
            let response = module.handle(&request);
            assert_eq!(response.status, 200);
            let id = json_body(&response)["task"]
                .as_str()
                .expect("task id")
                .to_string();
            let task = wait_task(&module, &id);
            assert_eq!(task["status"], TASK_ERROR);
            assert!(task_lines(&task).contains("boom"));
        }
        assert!(!fresh.exists());
        assert!(existing.is_dir());
        assert!(!existing.join("compose.yaml").exists());

        let _ = fs::remove_dir_all(&cli_dir);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&existing_root);
    }

    #[cfg(unix)]
    fn install_signal_compose_cli(dir: &Path) -> ComposeCli {
        use std::os::unix::fs::PermissionsExt;
        let program = dir.join("docker");
        let script = "#!/bin/sh\n\
if [ \"$1\" = compose ] && [ \"$2\" = version ]; then echo 2.30.0; exit 0; fi\n\
trap 'echo got-int; kill $p 2>/dev/null; exit 130' INT\n\
echo started\n\
sleep 5 &\n\
p=$!\n\
wait $p\n\
echo finished\n";
        fs::write(&program, script).expect("signal cli");
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).expect("chmod");
        ComposeCli {
            bin: program.to_string_lossy().into_owned(),
            prefix: vec!["compose".to_string()],
            version: "2.30.0".into(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn compose_cancel_interrupts_cli() {
        let cli_dir = temp_dir("compose-signal-cli");
        fs::create_dir_all(&cli_dir).expect("cli dir");
        let dir = temp_dir("compose-signal");
        fs::create_dir_all(&dir).expect("module dir");
        fs::write(dir.join("compose.yaml"), "services: {}\n").expect("compose file");
        let (addr, _) = spawn_compose_daemon(compose_containers_json(&dir));
        let module = module(&dir);
        configure_daemon(&module, addr, "");
        set_compose_cli(&module, install_signal_compose_cli(&cli_dir));

        let up = module.handle(&compose_req(
            "POST",
            "/api/docker/compose/web/up",
            &[("project", "web")],
        ));
        assert_eq!(up.status, 200);
        let id = json_body(&up)["task"]
            .as_str()
            .expect("task id")
            .to_string();
        for _ in 0..500 {
            if task_lines(&json_body(&task_response(&module, &id))).contains("started") {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(task_lines(&json_body(&task_response(&module, &id))).contains("started"));
        let cancel = module.handle(&compose_req(
            "POST",
            &format!("/api/docker/tasks/{id}/cancel"),
            &[("id", &id)],
        ));
        assert_eq!(cancel.status, 200);
        let task = wait_task(&module, &id);
        assert_eq!(task["status"], TASK_CANCELLED);
        assert!(task_lines(&task).contains("got-int"));
        assert!(!task_lines(&task).contains("finished"));
        let _ = fs::remove_dir_all(&cli_dir);
        let _ = fs::remove_dir_all(&dir);
    }

    static SELF_TEST_LOCK: Mutex<()> = Mutex::new(());
    const SELF_TEST_ID: &str = "self000000000000000000000000000000000000000000000000000000000001";

    type Seen = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

    struct SelfDaemon {
        addr: std::net::SocketAddr,
        seen: Seen,
        list: Arc<Mutex<String>>,
    }

    impl SelfDaemon {
        fn host(&self) -> String {
            format!("tcp://{}", self.addr)
        }

        fn configure(&self, module: &Module) {
            configure_daemon(module, self.addr, "");
        }
    }

    fn self_container_json(mount_sock: bool) -> String {
        let data_mount =
            r#"{"Type":"bind","Source":"/opt/gately/data","Destination":"/etc/gately"}"#;
        let mounts = if mount_sock {
            format!(
                "[{data_mount},{{\"Type\":\"bind\",\"Source\":\"/run/docker.sock\",\"Destination\":\"/var/run/docker.sock\"}}]"
            )
        } else {
            format!("[{data_mount}]")
        };
        format!(
            r#"{{"Id":"{SELF_TEST_ID}","Name":"/gately","Image":"sha256:gold","Config":{{"Image":"ghcr.io/wangwanjie/gately:latest"}},"HostConfig":{{"NetworkMode":"host"}},"Mounts":{mounts},"State":{{"Running":true}}}}"#
        )
    }

    fn containers_list(extra: &str) -> String {
        format!(
            r#"[{{"Id":"{SELF_TEST_ID}","Names":["/gately"],"State":"running","Labels":{{}}}}{extra}]"#
        )
    }

    fn self_http_error_response(body: &str) -> String {
        format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn spawn_self_daemon(
        inspect: String,
        list: String,
        latest_image: String,
        log_text: String,
        fail_start: Option<String>,
    ) -> SelfDaemon {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        let list = Arc::new(Mutex::new(list));
        let daemon_list = Arc::clone(&list);
        thread::spawn(move || {
            for mut stream in listener.incoming().take(64).flatten() {
                let Some(record) = record_request_with_body(&mut stream) else {
                    continue;
                };
                recorder
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(record.clone());
                let request = &record.0;
                let response = if request.contains("/version ") {
                    http_response(r#"{"ApiVersion":"1.43","MinAPIVersion":"1.24"}"#)
                } else if request.contains("/containers/json?all=1 ") {
                    let list = daemon_list
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .clone();
                    http_response(&list)
                } else if request.contains(&format!("/containers/{SELF_TEST_ID}/json ")) {
                    http_response(&inspect)
                } else if request.contains("/containers/c1full/json ") {
                    http_response(
                        r#"{"Id":"c1full","Name":"/nginx","Image":"sha256:old","State":{"Running":true},"Config":{"Image":"nginx:1"},"HostConfig":{},"NetworkSettings":{"Networks":{}}}"#,
                    )
                } else if request.contains("/images/create?") {
                    http_response("{\"status\":\"Pull complete\"}\n")
                } else if request.contains("/images/") && request.contains("/json ") {
                    http_response(&format!("{{\"Id\":\"{latest_image}\"}}"))
                } else if request.contains("/containers/create?") {
                    let body = String::from_utf8_lossy(&record.1);
                    let id = if body.contains(SELF_UPGRADE_LABEL) {
                        "helper1"
                    } else {
                        "newc1"
                    };
                    http_response(&format!("{{\"Id\":\"{id}\"}}"))
                } else if request.contains("/logs?stdout=1") {
                    http_response(&log_text)
                } else if fail_start
                    .as_ref()
                    .is_some_and(|id| request.contains(&format!("/containers/{id}/start ")))
                {
                    self_http_error_response(r#"{"message":"port is already allocated"}"#)
                } else {
                    http_response("{}")
                };
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        SelfDaemon { addr, seen, list }
    }

    fn prime_self(module: &Module) -> MutexGuard<'static, ()> {
        let guard = SELF_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        {
            let mut prefixes = TEST_SELF_PREFIXES
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            prefixes.clear();
            prefixes.insert(SELF_TEST_ID.to_string());
        }
        Module::lock(&module.state).self_executable_override =
            Some("/usr/local/bin/gately".to_string());
        guard
    }

    fn seen_has(seen: &Seen, needle: &str) -> bool {
        seen.lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .any(|(request, body)| {
                request.contains(needle) || String::from_utf8_lossy(body).contains(needle)
            })
    }

    fn seen_find(seen: &Seen, needle: &str) -> Option<(String, String)> {
        seen.lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .find_map(|(request, body)| {
                request
                    .contains(needle)
                    .then(|| (request.clone(), String::from_utf8_lossy(body).into_owned()))
            })
    }

    #[test]
    fn self_upgrade_starts_helper_with_current_image_and_config() {
        let daemon = spawn_self_daemon(
            self_container_json(true),
            containers_list(""),
            "sha256:new".to_string(),
            String::new(),
            None,
        );
        let dir = temp_dir("self-helper");
        let module = module(&dir);
        let _guard = prime_self(&module);
        daemon.configure(&module);

        let mut request = HttpRequest::new("POST", "/api/docker/containers/{id}/upgrade");
        request.params.push(("id".into(), SELF_TEST_ID.into()));
        let response = module.handle(&request);
        assert_eq!(response.status, 200);
        let body = json_body(&response);
        assert_eq!(body["id"].as_str(), Some(SELF_TEST_ID));
        assert_eq!(body["self"].as_bool(), Some(true));
        assert_eq!(body["upToDate"].as_bool(), Some(false));

        let (_, payload) = seen_find(&daemon.seen, "/containers/create?").expect("helper create");
        let payload: Value = serde_json::from_str(&payload).expect("create payload");
        assert_eq!(payload["Image"].as_str(), Some("sha256:gold"));
        assert_eq!(
            payload["Entrypoint"][0].as_str(),
            Some("/usr/local/bin/gately")
        );
        assert_eq!(payload["Cmd"][0].as_str(), Some(SELF_UPGRADE_COMMAND));
        assert_eq!(payload["Cmd"][1].as_str(), Some("-host"));
        assert_eq!(payload["Cmd"][2].as_str(), Some(daemon.host().as_str()));
        assert_eq!(payload["Cmd"][3].as_str(), Some("-container"));
        assert_eq!(payload["Cmd"][4].as_str(), Some(SELF_TEST_ID));
        assert_eq!(
            payload["Labels"][SELF_UPGRADE_LABEL].as_str(),
            Some("gately")
        );
        assert_eq!(payload["HostConfig"]["NetworkMode"].as_str(), Some("host"));
        assert_eq!(
            payload["HostConfig"]["Binds"].as_array().map(Vec::len),
            Some(0)
        );
        assert!(seen_has(&daemon.seen, "/containers/helper1/start "));
        assert!(!seen_has(
            &daemon.seen,
            &format!("/containers/{SELF_TEST_ID}/stop ")
        ));
        assert!(!seen_has(
            &daemon.seen,
            &format!("/containers/{SELF_TEST_ID}/rename?")
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn self_upgrade_rejects_concurrent_helper_before_pull() {
        let extra = format!(
            r#",{{"Id":"h1","Names":["/gately-upgrade-1"],"State":"running","Labels":{{"{SELF_UPGRADE_LABEL}":"gately"}}}}"#
        );
        let daemon = spawn_self_daemon(
            self_container_json(true),
            containers_list(&extra),
            "sha256:new".to_string(),
            String::new(),
            None,
        );
        let dir = temp_dir("self-concurrent");
        let module = module(&dir);
        let _guard = prime_self(&module);
        daemon.configure(&module);

        let mut request = HttpRequest::new("POST", "/api/docker/containers/{id}/upgrade");
        request.params.push(("id".into(), SELF_TEST_ID.into()));
        let response = module.handle(&request);
        assert_eq!(response.status, 502);
        let body = String::from_utf8_lossy(&response.body);
        assert!(body.contains("已有升级正在进行"));
        assert!(!seen_has(&daemon.seen, "/images/create?"));
        assert!(!seen_has(&daemon.seen, "/containers/create?"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn self_upgrade_up_to_date_skips_helper() {
        let daemon = spawn_self_daemon(
            self_container_json(true),
            containers_list(""),
            "sha256:gold".to_string(),
            String::new(),
            None,
        );
        let dir = temp_dir("self-current");
        let module = module(&dir);
        let _guard = prime_self(&module);
        daemon.configure(&module);

        let mut request = HttpRequest::new("POST", "/api/docker/containers/{id}/upgrade");
        request.params.push(("id".into(), SELF_TEST_ID.into()));
        let response = module.handle(&request);
        assert_eq!(response.status, 200);
        assert_eq!(json_body(&response)["upToDate"].as_bool(), Some(true));
        assert!(!seen_has(&daemon.seen, "/containers/create?"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn self_upgrade_requires_socket_mount_before_pull() {
        let daemon = spawn_self_daemon(
            self_container_json(false),
            containers_list(""),
            "sha256:new".to_string(),
            String::new(),
            None,
        );
        let dir = temp_dir("self-no-socket");
        let module = module(&dir);
        let _guard = prime_self(&module);
        daemon.configure(&module);
        let settings = state_settings(&module.state).expect("settings");
        let client = Module::client_from_settings(&settings).expect("client");
        let mut unix_settings = settings;
        unix_settings.host = "unix:///var/run/docker.sock".to_string();

        let error = module
            .start_self_upgrade(&client, &unix_settings, SELF_TEST_ID)
            .expect_err("socket mount");
        assert!(error.0.contains("套接字"));
        assert!(!seen_has(&daemon.seen, "/images/create?"));
        assert!(!seen_has(&daemon.seen, "/containers/create?"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn helper_docker_access_mounts_socket_directory() {
        let dir = temp_dir("helper-access");
        let module = module(&dir);
        let info = json!({"Mounts": [{"Source": "/run", "Destination": "/var/run"}]});
        let (host, binds) = module
            .helper_docker_access("unix:///var/run/docker.sock", &info)
            .expect("socket directory");
        assert_eq!(host, "unix:///var/run/docker.sock");
        assert_eq!(binds, vec!["/run:/var/run"]);

        let bad = json!({"Mounts": [{"Source": "/x", "Destination": "/var/run/docker"}]});
        assert!(module
            .helper_docker_access("unix:///var/run/docker.sock", &bad)
            .is_err());

        let (tcp_host, tcp_binds) = module
            .helper_docker_access("tcp://10.0.0.2:2375", &json!({}))
            .expect("tcp host");
        assert_eq!(tcp_host, "tcp://10.0.0.2:2375");
        assert!(tcp_binds.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch_upgrade_defers_self_until_others_finish() {
        let extra = r#",{"Id":"c1full","Names":["/nginx"],"State":"running","Labels":{}}"#;
        let daemon = spawn_self_daemon(
            self_container_json(true),
            containers_list(extra),
            "sha256:new".to_string(),
            String::new(),
            None,
        );
        let dir = temp_dir("self-batch");
        let module = module(&dir);
        let _guard = prime_self(&module);
        daemon.configure(&module);

        let mut request = HttpRequest::new("POST", "/api/docker/containers/upgrade-batch");
        request.body = format!(r#"{{"ids":["{SELF_TEST_ID}","c1full"]}}"#).into_bytes();
        let response = module.handle(&request);
        assert_eq!(response.status, 200);
        let id = json_body(&response)["task"]
            .as_str()
            .expect("task id")
            .to_string();
        let task = wait_task(&module, &id);
        assert_eq!(task["status"].as_str(), Some(TASK_DONE));
        let lines = task_lines(&task);
        let other = lines.find("nginx: 升级完成").expect("other container done");
        let self_start = lines
            .find("gately: 开始升级 Gately 自身")
            .expect("self upgrade last");
        assert!(other < self_start);
        assert!(lines.contains("辅助容器"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn self_upgrade_helper_rebuilds_container() {
        let daemon = spawn_self_daemon(
            self_container_json(true),
            containers_list(""),
            "sha256:new".to_string(),
            String::new(),
            None,
        );
        let args = vec![
            "-host".to_string(),
            daemon.host(),
            "-container".to_string(),
            SELF_TEST_ID.to_string(),
        ];
        let mut out = Vec::new();
        let code = run_self_upgrade_cli_to_with_delay(&args, &mut out, Duration::ZERO);
        assert_eq!(code, 0);
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("[info] 开始按新镜像重建容器 gately"));
        assert!(text.contains("[info] 重建完成"));
        assert!(seen_has(
            &daemon.seen,
            &format!("/containers/{SELF_TEST_ID}/stop ")
        ));
        assert!(seen_has(&daemon.seen, "/containers/create?name=gately "));
        assert!(seen_has(&daemon.seen, "/containers/newc1/start "));
        assert!(seen_has(
            &daemon.seen,
            &format!("/containers/{SELF_TEST_ID} ")
        ));
    }

    #[test]
    fn self_upgrade_helper_restores_old_container_on_failure() {
        let daemon = spawn_self_daemon(
            self_container_json(true),
            containers_list(""),
            "sha256:new".to_string(),
            String::new(),
            Some("newc1".to_string()),
        );
        let args = vec![
            "-host".to_string(),
            daemon.host(),
            "-container".to_string(),
            SELF_TEST_ID.to_string(),
        ];
        let mut out = Vec::new();
        let code = run_self_upgrade_cli_to_with_delay(&args, &mut out, Duration::ZERO);
        assert_eq!(code, 1);
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("[error] 升级失败"));
        assert!(text.contains("port is already allocated"));
        assert!(seen_has(&daemon.seen, "/containers/newc1 "));
        assert!(seen_has(
            &daemon.seen,
            &format!("/containers/{SELF_TEST_ID}/rename?name=gately ")
        ));
        assert!(seen_has(
            &daemon.seen,
            &format!("/containers/{SELF_TEST_ID}/start ")
        ));
    }

    #[test]
    fn collect_self_upgrades_ingests_finished_helpers() {
        let extra = format!(
            r#",{{"Id":"h1","Names":["/gately-upgrade-1"],"State":"exited","Labels":{{"{SELF_UPGRADE_LABEL}":"gately"}}}},{{"Id":"h2","Names":["/gately-upgrade-2"],"State":"running","Labels":{{"{SELF_UPGRADE_LABEL}":"gately"}}}},{{"Id":"h3","Names":["/other-upgrade-1"],"State":"exited","Labels":{{"{SELF_UPGRADE_LABEL}":"other"}}}}"#
        );
        let daemon = spawn_self_daemon(
            self_container_json(true),
            containers_list(&extra),
            "sha256:new".to_string(),
            "[info] 开始按新镜像重建容器 gately\n[warn] 删除旧容器 x 失败，请手动清理: busy\n[error] 升级失败: boom\n"
                .to_string(),
            None,
        );
        let dir = temp_dir("self-collect");
        let module = module(&dir);
        let _guard = prime_self(&module);
        daemon.configure(&module);
        let settings = state_settings(&module.state).expect("settings");
        let client = Module::client_from_settings(&settings).expect("client");

        let pending = collect_self_upgrades_once(&module.state, &client).expect("collect");
        assert!(pending);
        let logs = Module::lock(&module.state)
            .logs
            .as_ref()
            .expect("logs")
            .lines(100);
        let mut entries = logs
            .iter()
            .map(|entry| format!("{} {} {}", entry.level, entry.source, entry.message))
            .collect::<Vec<_>>();
        entries.reverse();
        assert_eq!(
            entries,
            vec![
                "info gately 开始按新镜像重建容器 gately",
                "warn gately 删除旧容器 x 失败，请手动清理: busy",
                "error gately 升级失败: boom",
            ]
        );
        assert!(seen_has(&daemon.seen, "/containers/h1?force=1&v=1 "));
        assert!(!seen_has(&daemon.seen, "/containers/h2/logs?"));
        assert!(!seen_has(&daemon.seen, "/containers/h2?force=1"));
        assert!(!seen_has(&daemon.seen, "/containers/h3"));

        let extra = format!(
            r#",{{"Id":"h1","Names":["/gately-upgrade-1"],"State":"exited","Labels":{{"{SELF_UPGRADE_LABEL}":"gately"}}}},{{"Id":"h2","Names":["/gately-upgrade-2"],"State":"exited","Labels":{{"{SELF_UPGRADE_LABEL}":"gately"}}}},{{"Id":"h3","Names":["/other-upgrade-1"],"State":"exited","Labels":{{"{SELF_UPGRADE_LABEL}":"other"}}}}"#
        );
        *daemon
            .list
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = containers_list(&extra);
        let cancel = AtomicBool::new(false);
        collect_self_upgrades_with(
            &module.state,
            &cancel,
            Duration::from_millis(10),
            HELPER_COLLECT_ROUNDS,
        );
        assert!(seen_has(&daemon.seen, "/containers/h2?force=1&v=1 "));
        assert!(!seen_has(&daemon.seen, "/containers/h3"));
        let _ = fs::remove_dir_all(&dir);
    }
}
