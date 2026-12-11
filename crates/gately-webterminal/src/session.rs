//! Webterminal 会话 Hub：新建、附着、回放、广播、过期与 WebSocket 连接适配。

use crate::executor::{self, Executor};
use crate::{
    can_reserve, expire_reason, parse_size, replay_snapshot, ring_buffer_append, terminal_size,
    text_frame, Connection, ExpiryState, Frame, Settings, CLIENT_QUEUE_SIZE, REPLAY_FRAME_CHUNK,
    TYPE_LOCAL,
};
use gately_module::{WebSocketConnection, WebSocketFrame, WebSocketMessage, WebSocketSink};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const JANITOR_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub(crate) struct Policy {
    pub max_sessions: i32,
    pub ring_capacity: i32,
    pub idle_minutes: i32,
    pub keep_minutes: i32,
    pub heartbeat_secs: i32,
}

impl From<&Settings> for Policy {
    fn from(settings: &Settings) -> Self {
        Self {
            max_sessions: settings.max_sessions,
            ring_capacity: settings.buffer_size * 1024,
            idle_minutes: settings.idle_timeout,
            keep_minutes: settings.session_keep_alive,
            heartbeat_secs: settings.heartbeat_interval,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct OpenOptions {
    pub connection: Connection,
    pub cols: i32,
    pub rows: i32,
    pub notice: Option<String>,
}

#[derive(Debug)]
struct ClientQueue {
    frames: Mutex<VecDeque<WebSocketFrame>>,
    ready: Condvar,
    closed: AtomicBool,
}

impl ClientQueue {
    fn new() -> Self {
        Self {
            frames: Mutex::new(VecDeque::new()),
            ready: Condvar::new(),
            closed: AtomicBool::new(false),
        }
    }

    fn enqueue(&self, frame: WebSocketFrame) -> bool {
        let mut frames = self.frames.lock().unwrap_or_else(|e| e.into_inner());
        if self.closed.load(Ordering::Acquire) || frames.len() >= CLIENT_QUEUE_SIZE {
            self.closed.store(true, Ordering::Release);
            self.ready.notify_all();
            return false;
        }
        frames.push_back(frame);
        self.ready.notify_one();
        true
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.ready.notify_all();
    }

    fn pop(&self, timeout: Duration) -> Option<WebSocketFrame> {
        let mut frames = self.frames.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(frame) = frames.pop_front() {
                return Some(frame);
            }
            if self.closed.load(Ordering::Acquire) {
                return None;
            }
            let (guard, _) = self
                .ready
                .wait_timeout(frames, timeout)
                .unwrap_or_else(|e| e.into_inner());
            frames = guard;
            if self.closed.load(Ordering::Acquire) {
                return None;
            }
        }
    }
}

struct Inner {
    remark: String,
    clients: BTreeMap<u64, Arc<ClientQueue>>,
    ring: Vec<u8>,
    cols: i32,
    rows: i32,
    detached_at: Option<SystemTime>,
    ended: bool,
    last_active: SystemTime,
    bytes_in: u64,
    bytes_out: u64,
}

struct Session {
    id: String,
    conn_key: String,
    conn_name: String,
    typ: String,
    created_at: SystemTime,
    inner: Mutex<Inner>,
    executor: Mutex<Option<Mutex<Box<dyn Executor>>>>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("connKey", &self.conn_key)
            .field("type", &self.typ)
            .finish()
    }
}

impl Session {
    fn view(&self) -> Value {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        json!({
            "id": self.id,
            "connKey": self.conn_key,
            "connName": self.conn_name,
            "type": self.typ,
            "remark": inner.remark,
            "createdAt": rfc3339(self.created_at),
            "lastActive": rfc3339(inner.last_active),
            "attached": inner.clients.len(),
            "cols": inner.cols,
            "rows": inner.rows,
            "bytesIn": inner.bytes_in,
            "bytesOut": inner.bytes_out,
        })
    }

    fn stats(&self) -> Value {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = SystemTime::now();
        json!({
            "bytesIn": inner.bytes_in,
            "bytesOut": inner.bytes_out,
            "durationSec": now.duration_since(self.created_at).map(|d| d.as_secs()).unwrap_or(0),
            "idleSec": now.duration_since(inner.last_active).map(|d| d.as_secs()).unwrap_or(0),
            "attached": inner.clients.len(),
            "cols": inner.cols,
            "rows": inner.rows,
        })
    }

    fn touch(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.last_active = SystemTime::now();
    }

    fn input(&self, data: &str) -> Result<(), io::Error> {
        self.touch();
        if data.is_empty() {
            return Ok(());
        }
        let executor = self.executor.lock().unwrap_or_else(|e| e.into_inner());
        let Some(executor) = executor.as_ref() else {
            return Err(io::Error::new(ErrorKind::BrokenPipe, "会话已结束"));
        };
        let mut executor = executor.lock().unwrap_or_else(|e| e.into_inner());
        executor.write_all(data.as_bytes())?;
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.bytes_in += data.len() as u64;
        Ok(())
    }

    fn resize(&self, cols: i32, rows: i32) {
        if cols <= 0 || rows <= 0 {
            return;
        }
        let executor = self.executor.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(executor) = executor.as_ref() {
            let mut executor = executor.lock().unwrap_or_else(|e| e.into_inner());
            let _ = executor.resize(cols as u16, rows as u16);
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.cols = cols;
        inner.rows = rows;
        inner.last_active = SystemTime::now();
    }

    fn broadcast(&self, frame: WebSocketFrame) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut slow = Vec::new();
        for (id, client) in &inner.clients {
            if !client.enqueue(frame.clone()) {
                slow.push(*id);
            }
        }
        for id in slow {
            inner.clients.remove(&id);
        }
    }

    fn append_output(&self, data: &[u8], ring_capacity: i32) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        ring_buffer_append(&mut inner.ring, data, ring_capacity);
        inner.bytes_out += data.len() as u64;
        inner.last_active = SystemTime::now();
    }

    fn attach(&self, client_id: u64, cols: i32, rows: i32) -> Vec<WebSocketFrame> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut frames = vec![frame(text_frame("s", &self.id))];
        let snapshot = replay_snapshot(&inner.ring);
        for chunk in snapshot.chunks(REPLAY_FRAME_CHUNK) {
            frames.push(WebSocketFrame::Binary(chunk.to_vec()));
        }
        inner
            .clients
            .insert(client_id, Arc::new(ClientQueue::new()));
        inner.detached_at = None;
        inner.last_active = SystemTime::now();
        inner.cols = cols;
        inner.rows = rows;
        frames
    }

    fn client(&self, client_id: u64) -> Option<Arc<ClientQueue>> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.clients.get(&client_id).cloned()
    }

    fn detach(&self, client_id: u64) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.clients.remove(&client_id);
        inner.clients.is_empty()
    }

    fn mark_detached(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.clients.is_empty() && inner.detached_at.is_none() {
            inner.detached_at = Some(SystemTime::now());
        }
    }

    fn expiry_state(&self) -> ExpiryState {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        ExpiryState {
            ended: inner.ended,
            attached: inner.clients.len(),
            last_active: inner.last_active,
            detached_at: inner.detached_at,
        }
    }

    fn finish(&self, reason: &str) {
        let (clients, executor) = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.ended {
                return;
            }
            inner.ended = true;
            let clients: Vec<Arc<ClientQueue>> = inner.clients.values().cloned().collect();
            inner.clients.clear();
            (
                clients,
                self.executor
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take(),
            )
        };
        let frame = frame(text_frame("x", reason));
        for client in clients {
            client.enqueue(frame.clone());
            client.close();
        }
        if let Some(executor) = executor {
            let mut executor = executor.lock().unwrap_or_else(|e| e.into_inner());
            executor.close();
        }
    }

    fn set_remark(&self, remark: String) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.remark = remark;
    }
}

#[derive(Debug, Default)]
struct HubState {
    sessions: BTreeMap<String, Arc<Session>>,
    reserved: usize,
}

#[derive(Debug)]
pub(crate) struct Hub {
    state: Mutex<HubState>,
    policy: Mutex<Policy>,
    next_client: Mutex<u64>,
    next_sequence: Mutex<u64>,
    stop: Arc<AtomicBool>,
}

impl Hub {
    pub(crate) fn new(settings: &Settings) -> Self {
        Self {
            state: Mutex::new(HubState::default()),
            policy: Mutex::new(Policy::from(settings)),
            next_client: Mutex::new(1),
            next_sequence: Mutex::new(0),
            stop: Arc::new(AtomicBool::new(false)),
        }
    }

    pub(crate) fn update_policy(&self, settings: &Settings) {
        *self.policy.lock().unwrap_or_else(|e| e.into_inner()) = Policy::from(settings);
    }

    pub(crate) fn active_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .len()
    }

    pub(crate) fn start_janitor(self: &Arc<Self>) {
        self.stop.store(false, Ordering::Release);
        let hub = Arc::clone(self);
        let stop = Arc::clone(&self.stop);
        thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                thread::sleep(JANITOR_INTERVAL);
                if stop.load(Ordering::Acquire) {
                    break;
                }
                hub.sweep();
            }
        });
    }

    pub(crate) fn stop_janitor(&self) {
        self.stop.store(true, Ordering::Release);
    }

    fn sweep(&self) {
        let (policy, sessions) = {
            let policy = self
                .policy
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let sessions: Vec<Arc<Session>> = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sessions
                .values()
                .cloned()
                .collect();
            (policy, sessions)
        };
        for session in sessions {
            if let Some(reason) = expire_reason(
                &session.expiry_state(),
                SystemTime::now(),
                policy.idle_minutes,
                policy.keep_minutes,
            ) {
                self.end(&session.id, reason);
            }
        }
    }

    pub(crate) fn list(&self) -> Vec<Value> {
        let sessions: Vec<Arc<Session>> = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .values()
            .cloned()
            .collect();
        let mut views: Vec<Value> = sessions.iter().map(|session| session.view()).collect();
        views.sort_by_key(|value| value["createdAt"].as_str().unwrap_or("").to_string());
        views
    }

    pub(crate) fn detail(&self, id: &str) -> Option<Value> {
        let session = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .get(id)
            .cloned()?;
        Some(session.view())
    }

    pub(crate) fn stats(&self, id: &str) -> Option<Value> {
        let session = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .get(id)
            .cloned()?;
        Some(session.stats())
    }

    pub(crate) fn set_remark(&self, id: &str, remark: String) -> Option<Value> {
        let session = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .get(id)
            .cloned()?;
        session.set_remark(remark);
        Some(session.view())
    }

    pub(crate) fn end(&self, id: &str, reason: &str) -> bool {
        let session = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .remove(id);
        let Some(session) = session else {
            return false;
        };
        session.finish(reason);
        true
    }

    pub(crate) fn close_all(&self) {
        let sessions: Vec<String> = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .keys()
            .cloned()
            .collect();
        for id in sessions {
            self.end(&id, "服务已停止");
        }
    }

    pub(crate) fn open(
        self: &Arc<Self>,
        options: OpenOptions,
    ) -> Result<Arc<dyn WebSocketConnection>, io::Error> {
        let policy = self
            .policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !can_reserve(state.sessions.len(), state.reserved, policy.max_sessions) {
                return Err(io::Error::new(
                    ErrorKind::WouldBlock,
                    "终端会话数量已达上限",
                ));
            }
            state.reserved += 1;
        }
        let (cols, rows) = terminal_size(options.cols, options.rows);
        let executor = executor::start(
            &options.connection.typ,
            &options.connection.local,
            cols as u16,
            rows as u16,
        );
        let executor = match executor {
            Ok(executor) => executor,
            Err(error) => {
                self.release_reservation();
                return Err(error);
            }
        };
        let now = SystemTime::now();
        let session = Arc::new(Session {
            id: new_session_id(&self.next_sequence),
            conn_key: options.connection.key.clone(),
            conn_name: options.connection.name.clone(),
            typ: options.connection.typ.clone(),
            created_at: now,
            inner: Mutex::new(Inner {
                remark: String::new(),
                clients: BTreeMap::new(),
                ring: Vec::new(),
                cols,
                rows,
                detached_at: None,
                ended: false,
                last_active: now,
                bytes_in: 0,
                bytes_out: 0,
            }),
            executor: Mutex::new(Some(Mutex::new(executor))),
        });
        self.start_pump(Arc::clone(&session), policy.ring_capacity);
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state
                .sessions
                .insert(session.id.clone(), Arc::clone(&session));
            state.reserved -= 1;
        }
        self.attach(session, cols, rows, options.notice)
    }

    pub(crate) fn attach_id(
        self: &Arc<Self>,
        id: &str,
        cols: i32,
        rows: i32,
    ) -> Result<Arc<dyn WebSocketConnection>, io::Error> {
        let session = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.sessions.get(id).cloned()
        };
        let Some(session) = session else {
            return Err(io::Error::new(ErrorKind::NotFound, "会话不存在"));
        };
        let (cols, rows) = terminal_size(cols, rows);
        self.attach(session, cols, rows, None)
    }

    fn attach(
        self: &Arc<Self>,
        session: Arc<Session>,
        cols: i32,
        rows: i32,
        notice: Option<String>,
    ) -> Result<Arc<dyn WebSocketConnection>, io::Error> {
        let client_id = {
            let mut next = self.next_client.lock().unwrap_or_else(|e| e.into_inner());
            let id = *next;
            *next = id.wrapping_add(1);
            id
        };
        let policy = self
            .policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut initial = session.attach(client_id, cols, rows);
        if session.typ == TYPE_LOCAL {
            if let Some(notice) = notice {
                initial.push(frame(text_frame("n", &notice)));
            }
        }
        let queue = session
            .client(client_id)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "session client disappeared"))?;
        Ok(Arc::new(TerminalConnection {
            hub: Arc::clone(self),
            session,
            client_id,
            queue,
            initial,
            shutdown: Arc::new(AtomicBool::new(false)),
            heartbeat: Duration::from_secs(policy.heartbeat_secs.max(1) as u64),
        }))
    }

    fn release_reservation(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.reserved = state.reserved.saturating_sub(1);
    }

    fn start_pump(self: &Arc<Self>, session: Arc<Session>, ring_capacity: i32) {
        let hub = Arc::clone(self);
        thread::spawn(move || {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                let read = {
                    let executor = session.executor.lock().unwrap_or_else(|e| e.into_inner());
                    let Some(executor) = executor.as_ref() else {
                        break;
                    };
                    let mut executor = executor.lock().unwrap_or_else(|e| e.into_inner());
                    executor.read(&mut buf)
                };
                match read {
                    Ok(0) => break,
                    Ok(size) => {
                        let data = buf[..size].to_vec();
                        session.append_output(&data, ring_capacity);
                        session.broadcast(WebSocketFrame::Binary(data));
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            session.mark_detached();
            let idle = hub
                .policy
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .keep_minutes;
            if idle <= 0 {
                hub.end(&session.id, "会话已退出");
            }
        });
    }

    fn detach(&self, session: &Session, client_id: u64, keep_minutes: i32) {
        if session.detach(client_id) {
            session.mark_detached();
            if keep_minutes <= 0 {
                self.end(&session.id, "浏览器已断开");
            }
        }
    }
}

struct TerminalConnection {
    hub: Arc<Hub>,
    session: Arc<Session>,
    client_id: u64,
    queue: Arc<ClientQueue>,
    initial: Vec<WebSocketFrame>,
    shutdown: Arc<AtomicBool>,
    heartbeat: Duration,
}

#[derive(Debug, Deserialize)]
struct ClientMessage {
    #[serde(rename = "t")]
    typ: String,
    #[serde(rename = "d", default)]
    data: String,
    #[serde(rename = "c", default)]
    cols: i32,
    #[serde(rename = "r", default)]
    rows: i32,
}

impl WebSocketConnection for TerminalConnection {
    fn start(&self, sink: Arc<dyn WebSocketSink>) -> Vec<WebSocketFrame> {
        let queue = Arc::clone(&self.queue);
        let shutdown = Arc::clone(&self.shutdown);
        let writer_sink = Arc::clone(&sink);
        thread::spawn(move || {
            while !shutdown.load(Ordering::Acquire) && !writer_sink.is_closed() {
                let Some(frame) = queue.pop(Duration::from_millis(200)) else {
                    break;
                };
                if writer_sink.send(frame).is_err() {
                    queue.close();
                    break;
                }
            }
        });
        let ping_sink = Arc::clone(&sink);
        let ping_shutdown = Arc::clone(&self.shutdown);
        let interval = self.heartbeat;
        thread::spawn(move || {
            while !ping_shutdown.load(Ordering::Acquire) && !ping_sink.is_closed() {
                thread::sleep(interval);
                if ping_shutdown.load(Ordering::Acquire) || ping_sink.is_closed() {
                    break;
                }
                if ping_sink.send(WebSocketFrame::Ping(Vec::new())).is_err() {
                    break;
                }
            }
        });
        self.initial.clone()
    }

    fn on_message(&self, message: WebSocketMessage) -> Vec<WebSocketFrame> {
        let bytes = match message {
            WebSocketMessage::Text(bytes) => bytes,
            WebSocketMessage::Binary(bytes) => bytes,
        };
        let Ok(msg) = serde_json::from_slice::<ClientMessage>(&bytes) else {
            return Vec::new();
        };
        match msg.typ.as_str() {
            "i" => {
                if let Err(error) = self.session.input(&msg.data) {
                    self.hub().end(&self.session.id, "会话已退出");
                    let _ = error;
                }
            }
            "r" => self.session.resize(msg.cols, msg.rows),
            "p" => return vec![frame(text_frame("p", ""))],
            _ => {}
        }
        Vec::new()
    }

    fn on_close(&self) -> Vec<WebSocketFrame> {
        self.shutdown.store(true, Ordering::Release);
        self.queue.close();
        let keep = self
            .hub()
            .policy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keep_minutes;
        self.hub().detach(&self.session, self.client_id, keep);
        Vec::new()
    }
}

impl TerminalConnection {
    fn hub(&self) -> &Hub {
        &self.hub
    }
}

struct RejectedConnection {
    notice: String,
    code: u16,
    reason: String,
}

impl WebSocketConnection for RejectedConnection {
    fn start(&self, _sink: Arc<dyn WebSocketSink>) -> Vec<WebSocketFrame> {
        vec![
            frame(text_frame("n", &self.notice)),
            WebSocketFrame::Close {
                code: self.code,
                reason: self.reason.clone(),
            },
        ]
    }

    fn on_message(&self, _message: WebSocketMessage) -> Vec<WebSocketFrame> {
        Vec::new()
    }

    fn on_close(&self) -> Vec<WebSocketFrame> {
        Vec::new()
    }
}

pub(crate) fn rejected(
    notice: impl Into<String>,
    code: u16,
    reason: impl Into<String>,
) -> Arc<dyn WebSocketConnection> {
    Arc::new(RejectedConnection {
        notice: notice.into(),
        code,
        reason: reason.into(),
    })
}

fn frame(frame: Frame) -> WebSocketFrame {
    if frame.binary {
        WebSocketFrame::Binary(frame.data)
    } else {
        WebSocketFrame::Text(frame.data)
    }
}

fn new_session_id(sequence: &Mutex<u64>) -> String {
    let mut bytes = [0u8; 8];
    let from_urandom = File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .is_ok();
    if !from_urandom {
        let increment = {
            let mut next = sequence.lock().unwrap_or_else(|e| e.into_inner());
            let value = *next;
            *next = value.wrapping_add(1);
            value.rotate_left(17)
        };
        let value = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64
            ^ increment;
        bytes = value.to_be_bytes();
    }
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn rfc3339(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = seconds.div_euclid(86_400);
    let remainder = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        remainder / 3600,
        remainder % 3600 / 60,
        remainder % 60
    )
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    (year, month, day)
}

pub(crate) fn parse_query_size(query: &str) -> (i32, i32) {
    let mut cols = None;
    let mut rows = None;
    for pair in query.split('&') {
        let mut parts = pair.splitn(2, '=');
        let key = parts.next().unwrap_or_default();
        let value = parts.next();
        match key {
            "cols" => cols = value,
            "rows" => rows = value,
            _ => {}
        }
    }
    parse_size(cols, rows)
}
