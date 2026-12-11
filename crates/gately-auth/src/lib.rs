#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    Readonly,
}

impl Role {
    pub fn as_code(self) -> &'static str {
        match self {
            Self::Admin => "a",
            Self::Readonly => "r",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionPayload {
    pub username: String,
    pub expires: u64,
    pub role: Role,
    pub password_version: String,
    pub epoch: u64,
    pub session_id: String,
}

impl SessionPayload {
    /// 校验顺序与 Go 版一致：签名/过期/纪元/吊销由调用方完成，这里只做结构检查。
    pub fn validate_structure(&self) -> Result<(), String> {
        if self.username.is_empty() {
            return Err("empty username".into());
        }
        if self.session_id.is_empty() {
            return Err("empty session id".into());
        }
        if self.expires == 0 {
            return Err("missing expiry".into());
        }
        Ok(())
    }
}

pub const DEFAULT_PASSWORD: &str = "gately.cn";

pub fn password_strength(password: &str) -> u8 {
    if password.len() < 8 {
        return 0;
    }
    let mut score = 0;
    if password.chars().any(|c| c.is_ascii_lowercase()) {
        score += 1;
    }
    if password.chars().any(|c| c.is_ascii_uppercase()) {
        score += 1;
    }
    if password.chars().any(|c| c.is_ascii_digit()) {
        score += 1;
    }
    if password.chars().any(|c| !c.is_ascii_alphanumeric()) {
        score += 1;
    }
    score
}

pub fn is_default_or_weak(password: &str) -> bool {
    password == DEFAULT_PASSWORD || password_strength(password) < 2
}

use std::collections::HashSet;

use gately_core::crypto::{
    base64url_decode, base64url_encode, constant_time_eq, hmac_sha256, sha256,
};

pub const COOKIE_NAME: &str = "gately_token";
pub const ROLE_ADMIN: &str = "admin";
pub const ROLE_READONLY: &str = "readonly";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenUser {
    pub username: String,
    pub password_hash: String,
    pub role: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenAccount {
    pub username: String,
    pub password_hash: String,
    pub session_secret: String,
    pub session_epoch: i64,
    pub users: Vec<TokenUser>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub user: String,
    pub role: Role,
}

/// 签发参数与 Go `Manager.sign` 一致；`session_id` 由调用方提供随机串。
pub struct SignInput<'a> {
    pub username: &'a str,
    pub role: &'a str,
    pub password_hash: &'a str,
    pub session_secret: &'a str,
    pub epoch: i64,
    pub expires_unix: i64,
    pub session_id: &'a str,
}

/// 密码哈希的短摘要，用来把会话绑定到当前密码。
pub fn hash_version(hash: &str) -> String {
    let sum = sha256(hash.as_bytes());
    base64url_encode(&sum[..6])
}

/// 生成与 Go `base64.RawURLEncoding(json.Marshal(payload))` 完全一致的令牌。
pub fn sign_token(input: &SignInput<'_>) -> String {
    let mut body = String::new();
    body.push_str("{\"u\":");
    push_json_string(&mut body, input.username);
    body.push_str(",\"e\":");
    body.push_str(&input.expires_unix.to_string());
    if input.role != ROLE_ADMIN && !input.role.is_empty() {
        body.push_str(",\"r\":");
        push_json_string(&mut body, input.role);
    }
    body.push_str(",\"v\":");
    push_json_string(&mut body, &hash_version(input.password_hash));
    if input.epoch != 0 {
        body.push_str(",\"n\":");
        body.push_str(&input.epoch.to_string());
    }
    if !input.session_id.is_empty() {
        body.push_str(",\"j\":");
        push_json_string(&mut body, input.session_id);
    }
    body.push('}');

    let payload = base64url_encode(body.as_bytes());
    let mac = hmac_sha256(input.session_secret.as_bytes(), payload.as_bytes());
    format!("{payload}.{}", base64url_encode(&mac))
}

/// 校验令牌并返回身份；校验顺序与 Go `Manager.Identify` 一致。
pub fn identify_token(
    token: &str,
    account: &TokenAccount,
    now_unix: i64,
    revoked_ids: &HashSet<String>,
) -> Option<Identity> {
    let (payload, signature) = token.split_once('.')?;
    let got = base64url_decode(signature)?;
    if got.len() != 32 {
        return None;
    }
    let expected = hmac_sha256(account.session_secret.as_bytes(), payload.as_bytes());
    if !constant_time_eq(&got, &expected) {
        return None;
    }
    let raw = base64url_decode(payload)?;
    let parsed = parse_payload(&raw)?;
    if now_unix > parsed.expires || parsed.epoch != account.session_epoch {
        return None;
    }
    if revoked_ids.contains(&token_id(signature)) {
        return None;
    }
    if parsed.role.is_empty() {
        if parsed.user != account.username
            || (!parsed.version.is_empty()
                && parsed.version != hash_version(&account.password_hash))
        {
            return None;
        }
        return Some(Identity {
            user: parsed.user,
            role: Role::Admin,
        });
    }
    for user in &account.users {
        if user.username == parsed.user
            && user.role == parsed.role
            && parsed.version == hash_version(&user.password_hash)
        {
            return Some(Identity {
                user: user.username.clone(),
                role: Role::Readonly,
            });
        }
    }
    None
}

/// 吊销编号取签名前 22 个字符，与 Go `tokenID` 一致。
pub fn token_id(signature: &str) -> String {
    signature.chars().take(22).collect()
}

#[derive(Default)]
struct ParsedPayload {
    user: String,
    expires: i64,
    role: String,
    version: String,
    epoch: i64,
    session_id: String,
}

fn parse_payload(raw: &[u8]) -> Option<ParsedPayload> {
    let data = std::str::from_utf8(raw).ok()?;
    let bytes = data.as_bytes();
    let mut i = 0;
    skip_json_ws(bytes, &mut i);
    if byte_at(bytes, i) != Some(b'{') {
        return None;
    }
    i += 1;
    let mut out = ParsedPayload::default();
    loop {
        skip_json_ws(bytes, &mut i);
        if byte_at(bytes, i) == Some(b'}') {
            i += 1;
            break;
        }
        let key = parse_json_string(data, &mut i)?;
        skip_json_ws(bytes, &mut i);
        if byte_at(bytes, i) != Some(b':') {
            return None;
        }
        i += 1;
        skip_json_ws(bytes, &mut i);
        match key.as_str() {
            "u" => out.user = parse_json_string(data, &mut i)?,
            "e" => out.expires = parse_json_i64(data, &mut i)?,
            "r" => out.role = parse_json_string(data, &mut i)?,
            "v" => out.version = parse_json_string(data, &mut i)?,
            "n" => out.epoch = parse_json_i64(data, &mut i)?,
            "j" => out.session_id = parse_json_string(data, &mut i)?,
            _ => skip_json_value(data, &mut i)?,
        }
        skip_json_ws(bytes, &mut i);
        match byte_at(bytes, i) {
            Some(b',') => i += 1,
            Some(b'}') => {
                i += 1;
                break;
            }
            _ => return None,
        }
    }
    skip_json_ws(bytes, &mut i);
    (i == bytes.len()).then_some(out)
}

fn byte_at(bytes: &[u8], i: usize) -> Option<u8> {
    bytes.get(i).copied()
}

fn skip_json_ws(bytes: &[u8], i: &mut usize) {
    while byte_at(bytes, *i).is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r')) {
        *i += 1;
    }
}

fn parse_json_string(data: &str, i: &mut usize) -> Option<String> {
    let bytes = data.as_bytes();
    if byte_at(bytes, *i) != Some(b'"') {
        return None;
    }
    *i += 1;
    let mut out = String::new();
    loop {
        let b = byte_at(bytes, *i)?;
        match b {
            b'"' => {
                *i += 1;
                return Some(out);
            }
            b'\\' => {
                *i += 1;
                match byte_at(bytes, *i)? {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{8}'),
                    b'f' => out.push('\u{c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let first = parse_hex4(bytes, i)?;
                        let code = if (0xd800..=0xdbff).contains(&first) {
                            if byte_at(bytes, *i + 1) != Some(b'\\')
                                || byte_at(bytes, *i + 2) != Some(b'u')
                            {
                                return None;
                            }
                            *i += 2;
                            let second = parse_hex4(bytes, i)?;
                            if (0xdc00..=0xdfff).contains(&second) {
                                0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)
                            } else {
                                0xfffd
                            }
                        } else if (0xdc00..=0xdfff).contains(&first) {
                            0xfffd
                        } else {
                            first
                        };
                        out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                    }
                    _ => return None,
                }
                *i += 1;
            }
            c if c < 0x20 => return None,
            _ => {
                let ch = data[*i..].chars().next()?;
                out.push(ch);
                *i += ch.len_utf8();
            }
        }
    }
}

fn parse_hex4(bytes: &[u8], i: &mut usize) -> Option<u32> {
    let mut value = 0u32;
    for _ in 0..4 {
        let digit = (byte_at(bytes, *i + 1)? as char).to_digit(16)?;
        value = value * 16 + digit;
        *i += 1;
    }
    Some(value)
}

fn parse_json_i64(data: &str, i: &mut usize) -> Option<i64> {
    let bytes = data.as_bytes();
    skip_json_ws(bytes, i);
    let start = *i;
    if byte_at(bytes, *i) == Some(b'-') {
        *i += 1;
    }
    if !byte_at(bytes, *i).is_some_and(|b| b.is_ascii_digit()) {
        return None;
    }
    while byte_at(bytes, *i).is_some_and(|b| b.is_ascii_digit()) {
        *i += 1;
    }
    data[start..*i].parse().ok()
}

fn skip_json_value(data: &str, i: &mut usize) -> Option<()> {
    let bytes = data.as_bytes();
    skip_json_ws(bytes, i);
    match byte_at(bytes, *i)? {
        b'"' => parse_json_string(data, i).map(|_| ()),
        b'{' => {
            *i += 1;
            loop {
                skip_json_ws(bytes, i);
                match byte_at(bytes, *i)? {
                    b'}' => {
                        *i += 1;
                        return Some(());
                    }
                    b'"' => {
                        parse_json_string(data, i)?;
                        skip_json_ws(bytes, i);
                        if byte_at(bytes, *i) != Some(b':') {
                            return None;
                        }
                        *i += 1;
                        skip_json_value(data, i)?;
                        skip_json_ws(bytes, i);
                        if byte_at(bytes, *i) == Some(b',') {
                            *i += 1;
                        }
                    }
                    _ => return None,
                }
            }
        }
        b'[' => {
            *i += 1;
            loop {
                skip_json_ws(bytes, i);
                if byte_at(bytes, *i) == Some(b']') {
                    *i += 1;
                    return Some(());
                }
                skip_json_value(data, i)?;
                skip_json_ws(bytes, i);
                if byte_at(bytes, *i) == Some(b',') {
                    *i += 1;
                }
            }
        }
        b't' if data[*i..].starts_with("true") => {
            *i += 4;
            Some(())
        }
        b'f' if data[*i..].starts_with("false") => {
            *i += 5;
            Some(())
        }
        b'n' if data[*i..].starts_with("null") => {
            *i += 4;
            Some(())
        }
        b'-' | b'0'..=b'9' => parse_json_i64(data, i).map(|_| ()),
        _ => None,
    }
}

fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", ch as u32));
            }
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

// ---- 登录限流状态机 ----

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_FAILURES: usize = 5;
pub const FAIL_WINDOW_SECS: i64 = 15 * 60;
pub const LOCK_DURATION_SECS: i64 = 15 * 60;
pub const MAX_LOCK_DURATION_SECS: i64 = 24 * 60 * 60;
pub const STRIKE_MEMORY_SECS: i64 = 24 * 60 * 60;
pub const MAX_TRACKED: usize = 20_000;
pub const GLOBAL_WINDOW_SECS: i64 = 10 * 60;
pub const DEFAULT_GLOBAL_LIMIT: usize = 20;
pub const ACCOUNT_KEY: &str = "__account__";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginError {
    InvalidCredentials,
    Locked,
    TotpRequired,
    Busy,
}

impl std::fmt::Display for LoginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCredentials => f.write_str("用户名或密码错误"),
            Self::Locked => f.write_str("登录失败次数过多，请稍后再试"),
            Self::TotpRequired => f.write_str("请输入两步验证码"),
            Self::Busy => f.write_str("检测到大量登录失败，来自陌生地址的登录暂时受限"),
        }
    }
}

impl std::error::Error for LoginError {}

#[derive(Debug, Clone)]
struct FailState {
    count: usize,
    inflight: usize,
    first: i64,
    locked_until: i64,
    strikes: usize,
    last_strike: i64,
}

impl FailState {
    fn new(now: i64) -> Self {
        Self {
            count: 0,
            inflight: 0,
            first: now,
            locked_until: 0,
            strikes: 0,
            last_strike: 0,
        }
    }
}

type NowFn = Box<dyn Fn() -> i64 + Send + Sync>;
type KnownFn = Box<dyn Fn(&str) -> bool + Send + Sync>;
type TripFn = Box<dyn Fn(usize) + Send + Sync>;

/// Go `auth.Manager` 中登录失败限流部分的等价实现。
pub struct LoginGuard {
    fails: HashMap<String, FailState>,
    now: NowFn,
    known: Option<KnownFn>,
    on_trip: Option<TripFn>,
    max_fail: usize,
    lock_secs: i64,
    global_limit: usize,
    g_start: i64,
    g_fails: usize,
    g_inflight: usize,
    g_tripped: bool,
    last_sweep: i64,
}

impl LoginGuard {
    pub fn new() -> Self {
        Self::with_clock(default_unix_time)
    }

    pub fn with_clock(now: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        Self {
            fails: HashMap::new(),
            now: Box::new(now),
            known: None,
            on_trip: None,
            max_fail: MAX_FAILURES,
            lock_secs: LOCK_DURATION_SECS,
            global_limit: 0,
            g_start: 0,
            g_fails: 0,
            g_inflight: 0,
            g_tripped: false,
            last_sweep: 0,
        }
    }

    pub fn set_limits(&mut self, max_fail: usize, lock_secs: i64) {
        self.max_fail = max_fail.max(1);
        self.lock_secs = lock_secs.max(1);
    }

    pub fn set_global_limit(&mut self, limit: usize) {
        self.global_limit = limit;
    }

    pub fn set_known<F>(&mut self, known: F)
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        self.known = Some(Box::new(known));
    }

    pub fn set_on_trip<F>(&mut self, on_trip: F)
    where
        F: Fn(usize) + Send + Sync + 'static,
    {
        self.on_trip = Some(Box::new(on_trip));
    }

    /// 预占一次登录尝试；返回 `Err` 时调用方不应执行密码校验。
    pub fn reserve(&mut self, ip: &str) -> Result<(), LoginError> {
        let key = limit_key(ip);
        let global = self.is_unknown(ip);
        self.reserve_key(&key, global)
    }

    pub fn reserve_account(&mut self) -> Result<(), LoginError> {
        self.reserve_key(ACCOUNT_KEY, false)
    }

    /// 密码正确但缺少第二步验证，或只读账号登录成功：释放预占但不清除失败计数。
    pub fn cancel(&mut self, ip: &str) {
        let key = limit_key(ip);
        let global = self.is_unknown(ip);
        self.cancel_key(&key, global);
    }

    pub fn cancel_account(&mut self) {
        self.cancel_key(ACCOUNT_KEY, false);
    }

    pub fn release(&mut self, ip: &str, success: bool) {
        let key = limit_key(ip);
        let global = self.is_unknown(ip);
        self.release_key(&key, success, global);
    }

    pub fn release_account(&mut self, success: bool) {
        self.release_key(ACCOUNT_KEY, success, false);
    }

    /// 包装一次完整尝试，保证任何路径都释放预占名额。
    pub fn attempt<T, F>(&mut self, ip: &str, operation: F) -> Result<T, LoginError>
    where
        F: FnOnce() -> Result<T, LoginError>,
    {
        self.reserve(ip)?;
        match operation() {
            Ok(value) => {
                self.release(ip, true);
                Ok(value)
            }
            Err(LoginError::TotpRequired) => {
                self.cancel(ip);
                Err(LoginError::TotpRequired)
            }
            Err(err) => {
                self.release(ip, false);
                Err(err)
            }
        }
    }

    pub fn reserve_key(&mut self, key: &str, global: bool) -> Result<(), LoginError> {
        let now = (self.now)();
        if global {
            if now - self.g_start > GLOBAL_WINDOW_SECS && self.g_inflight == 0 {
                self.g_start = now;
                self.g_fails = 0;
                self.g_tripped = false;
            }
            if self.g_fails + self.g_inflight >= self.global_limit {
                if !self.g_tripped {
                    self.g_tripped = true;
                    if let Some(on_trip) = &self.on_trip {
                        on_trip(self.g_fails);
                    }
                }
                return Err(LoginError::Busy);
            }
        }

        let expired = match self.fails.get(key) {
            Some(state) => now - state.first > FAIL_WINDOW_SECS && state.inflight == 0,
            None => true,
        };
        if expired {
            if let Some(state) = self.fails.get(key) {
                if now < state.locked_until {
                    return Err(LoginError::Locked);
                }
            }
            if !self.fails.contains_key(key) && self.fails.len() >= MAX_TRACKED {
                self.sweep(now, true);
                if self.fails.len() >= MAX_TRACKED && global {
                    return Err(LoginError::Busy);
                }
            }
            let carried = self
                .fails
                .get(key)
                .map(|state| (state.strikes, state.last_strike));
            let mut next = FailState::new(now);
            if let Some((strikes, last_strike)) = carried {
                next.strikes = strikes;
                next.last_strike = last_strike;
            }
            self.fails.insert(key.to_owned(), next);
        }

        let state = self.fails.get_mut(key).expect("fail state inserted above");
        if now < state.locked_until || state.count + state.inflight >= self.max_fail {
            return Err(LoginError::Locked);
        }
        if global {
            self.g_inflight += 1;
        }
        state.inflight += 1;
        Ok(())
    }

    pub fn cancel_key(&mut self, key: &str, global: bool) {
        if let Some(state) = self.fails.get_mut(key) {
            state.inflight = state.inflight.saturating_sub(1);
        }
        if global {
            self.g_inflight = self.g_inflight.saturating_sub(1);
        }
    }

    pub fn release_key(&mut self, key: &str, success: bool, global: bool) {
        if global {
            self.g_inflight = self.g_inflight.saturating_sub(1);
            if !success {
                self.g_fails += 1;
            }
        }
        let now = (self.now)();
        let Some(state) = self.fails.get_mut(key) else {
            return;
        };
        state.inflight = state.inflight.saturating_sub(1);
        if success {
            state.count = 0;
            if state.inflight == 0 && state.strikes == 0 {
                self.fails.remove(key);
            }
            return;
        }
        state.count += 1;
        if state.count >= self.max_fail {
            if now - state.last_strike > STRIKE_MEMORY_SECS {
                state.strikes = 0;
            }
            state.strikes += 1;
            state.last_strike = now;
            let limit = self.lock_secs.max(MAX_LOCK_DURATION_SECS);
            let mut duration = self.lock_secs;
            for _ in 1..state.strikes {
                if duration >= limit {
                    break;
                }
                duration = duration.saturating_mul(2).min(limit);
            }
            state.locked_until = now.saturating_add(duration);
            state.count = 0;
            state.first = now;
        }
        self.sweep(now, false);
    }

    fn is_unknown(&self, ip: &str) -> bool {
        if self.global_limit == 0 {
            return false;
        }
        self.known.as_ref().is_some_and(|known| !known(ip))
    }

    fn sweep(&mut self, now: i64, force: bool) {
        if !force && now - self.last_sweep < 60 {
            return;
        }
        self.last_sweep = now;
        self.fails.retain(|_, state| {
            state.inflight > 0
                || now - state.first <= FAIL_WINDOW_SECS
                || now <= state.locked_until
                || (state.strikes > 0 && now - state.last_strike <= STRIKE_MEMORY_SECS)
        });
    }
}

impl Default for LoginGuard {
    fn default() -> Self {
        Self::new()
    }
}

fn default_unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Go `auth.limitKey`：IPv6 按 /64 聚合，IPv4-mapped 地址先还原为 IPv4。
pub fn limit_key(ip: &str) -> String {
    let Ok(addr) = ip.parse::<IpAddr>() else {
        return ip.to_owned();
    };
    match addr {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => match v6.to_ipv4() {
            Some(v4) => v4.to_string(),
            None => {
                let segments = v6.segments();
                Ipv6Addr::new(
                    segments[0],
                    segments[1],
                    segments[2],
                    segments[3],
                    0,
                    0,
                    0,
                    0,
                )
                .to_string()
                    + "/64"
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{
        hash_version, identify_token, is_default_or_weak, password_strength, sign_token, token_id,
        SignInput, TokenAccount, TokenUser, ROLE_ADMIN, ROLE_READONLY,
    };
    use super::{Role, SessionPayload};
    use std::collections::HashSet;

    #[test]
    fn password_rules() {
        assert!(is_default_or_weak("gately.cn"));
        assert!(is_default_or_weak("1234567"));
        assert_eq!(password_strength("Str0ng!pass"), 4);
        assert!(!is_default_or_weak("Str0ng!pass"));
    }

    #[test]
    fn validates_session_structure() {
        let payload = SessionPayload {
            username: "admin".into(),
            expires: 1,
            role: Role::Admin,
            password_version: "v1".into(),
            epoch: 1,
            session_id: "abc".into(),
        };
        assert!(payload.validate_structure().is_ok());
        assert_eq!(payload.role.as_code(), "a");
    }

    fn account() -> TokenAccount {
        TokenAccount {
            username: "admin".into(),
            password_hash: "bcrypt-admin-hash".into(),
            session_secret: "session-secret".into(),
            session_epoch: 3,
            users: vec![TokenUser {
                username: "viewer".into(),
                password_hash: "bcrypt-viewer-hash".into(),
                role: ROLE_READONLY.into(),
            }],
        }
    }

    #[test]
    fn signs_and_identifies_admin_token() {
        let account = account();
        let token = sign_token(&SignInput {
            username: &account.username,
            role: ROLE_ADMIN,
            password_hash: &account.password_hash,
            session_secret: &account.session_secret,
            epoch: account.session_epoch,
            expires_unix: 2000,
            session_id: "abcdefghijkl",
        });
        let revoked = HashSet::new();
        let identity = identify_token(&token, &account, 1000, &revoked).expect("令牌应有效");
        assert_eq!(identity.user, "admin");
        assert_eq!(identity.role, Role::Admin);

        assert!(identify_token(&format!("{token}x"), &account, 1000, &revoked).is_none());
        assert!(identify_token(&token, &account, 3000, &revoked).is_none());

        let wrong_secret = TokenAccount {
            session_secret: "other".into(),
            ..account.clone()
        };
        assert!(identify_token(&token, &wrong_secret, 1000, &revoked).is_none());

        let wrong_epoch = TokenAccount {
            session_epoch: 4,
            ..account.clone()
        };
        assert!(identify_token(&token, &wrong_epoch, 1000, &revoked).is_none());

        let wrong_password = TokenAccount {
            password_hash: "changed".into(),
            ..account.clone()
        };
        assert!(identify_token(&token, &wrong_password, 1000, &revoked).is_none());

        let mut revoked = HashSet::new();
        revoked.insert(token_id(token.split_once('.').unwrap().1));
        assert!(identify_token(&token, &account, 1000, &revoked).is_none());
    }

    #[test]
    fn signs_and_identifies_readonly_token() {
        let account = account();
        let user = &account.users[0];
        let token = sign_token(&SignInput {
            username: &user.username,
            role: ROLE_READONLY,
            password_hash: &user.password_hash,
            session_secret: &account.session_secret,
            epoch: account.session_epoch,
            expires_unix: 2000,
            session_id: "viewer-session",
        });
        let revoked = HashSet::new();
        let identity = identify_token(&token, &account, 1000, &revoked).expect("只读令牌应有效");
        assert_eq!(identity.user, "viewer");
        assert_eq!(identity.role, Role::Readonly);
        assert_eq!(hash_version(&user.password_hash).len(), 8);
    }
}

#[cfg(test)]
mod login_guard_tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
    use std::sync::Arc;

    fn clock_at(secs: i64) -> Arc<AtomicI64> {
        Arc::new(AtomicI64::new(secs))
    }

    fn guard_at(clock: Arc<AtomicI64>) -> LoginGuard {
        LoginGuard::with_clock(move || clock.load(Ordering::Relaxed))
    }

    fn fail(guard: &mut LoginGuard, ip: &str) {
        guard.reserve(ip).expect("应允许本次尝试");
        guard.release(ip, false);
    }

    #[test]
    fn limit_key_groups_ipv6_prefixes() {
        assert_eq!(limit_key("192.0.2.1"), "192.0.2.1");
        assert_eq!(limit_key("::ffff:192.0.2.1"), "192.0.2.1");
        assert_eq!(limit_key("2001:db8:1:2::1"), limit_key("2001:db8:1:2::9"));
        assert_ne!(limit_key("2001:db8:1:2::1"), limit_key("2001:db8:1:3::1"));
        assert_eq!(limit_key("not-an-ip"), "not-an-ip");
    }

    #[test]
    fn lockout_after_failures_and_expiry() {
        let clock = clock_at(1000);
        let mut guard = guard_at(Arc::clone(&clock));
        for _ in 0..MAX_FAILURES {
            fail(&mut guard, "1.2.3.4");
        }
        assert_eq!(guard.reserve("1.2.3.4"), Err(LoginError::Locked));

        clock.store(1000 + FAIL_WINDOW_SECS + 1, Ordering::Relaxed);
        assert!(guard.reserve("1.2.3.4").is_ok());
        guard.cancel("1.2.3.4");
    }

    #[test]
    fn cancel_keeps_failure_count() {
        let clock = clock_at(1000);
        let mut guard = guard_at(clock);
        for _ in 0..4 {
            fail(&mut guard, "1.2.3.4");
        }
        guard.reserve("1.2.3.4").unwrap();
        guard.cancel("1.2.3.4");
        fail(&mut guard, "1.2.3.4");
        assert_eq!(guard.reserve("1.2.3.4"), Err(LoginError::Locked));
    }

    #[test]
    fn success_clears_count_but_strikes_survive() {
        let clock = clock_at(1000);
        let mut guard = guard_at(Arc::clone(&clock));
        for _ in 0..MAX_FAILURES {
            fail(&mut guard, "1.2.3.4");
        }
        let first_lock = guard.fails["1.2.3.4"].locked_until - 1000;
        assert_eq!(first_lock, LOCK_DURATION_SECS);

        clock.store(1000 + FAIL_WINDOW_SECS + 1, Ordering::Relaxed);
        guard.reserve("1.2.3.4").unwrap();
        guard.release("1.2.3.4", true);

        for _ in 0..MAX_FAILURES {
            fail(&mut guard, "1.2.3.4");
        }
        let second_lock = guard.fails["1.2.3.4"].locked_until - (1000 + FAIL_WINDOW_SECS + 1);
        assert_eq!(second_lock, LOCK_DURATION_SECS * 2);
    }

    #[test]
    fn global_budget_rejects_unknown_sources() {
        let clock = clock_at(1000);
        let mut guard = guard_at(clock);
        guard.set_global_limit(3);
        guard.set_known(|ip| ip == "10.0.0.1");
        let trips = Arc::new(AtomicUsize::new(0));
        let trip_counter = Arc::clone(&trips);
        guard.set_on_trip(move |_| {
            trip_counter.fetch_add(1, Ordering::Relaxed);
        });

        for index in 0..3 {
            let ip = format!("198.51.100.{index}");
            fail(&mut guard, &ip);
        }
        assert_eq!(guard.reserve("198.51.100.9"), Err(LoginError::Busy));
        assert_eq!(trips.load(Ordering::Relaxed), 1);

        assert!(guard.reserve("10.0.0.1").is_ok());
        guard.cancel("10.0.0.1");
    }

    #[test]
    fn attempt_cancels_totp_pending_without_reset() {
        let clock = clock_at(1000);
        let mut guard = guard_at(clock);
        for _ in 0..3 {
            fail(&mut guard, "1.2.3.4");
        }
        let pending: Result<(), LoginError> =
            guard.attempt("1.2.3.4", || Err(LoginError::TotpRequired));
        assert_eq!(pending, Err(LoginError::TotpRequired));
        fail(&mut guard, "1.2.3.4");
        fail(&mut guard, "1.2.3.4");
        assert_eq!(guard.reserve("1.2.3.4"), Err(LoginError::Locked));
    }
}
