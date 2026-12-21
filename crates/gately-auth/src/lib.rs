pub mod webauthn;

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
    base32_decode, base32_encode, base64url_decode, base64url_encode, constant_time_eq, hmac_sha1,
    hmac_sha256, sha256,
};
use gately_module::Request;

pub const WEAK_TOO_SHORT: &str = "tooShort";
pub const WEAK_TOO_LONG: &str = "tooLong";
pub const WEAK_COMMON: &str = "common";
pub const WEAK_USERNAME: &str = "username";
pub const WEAK_PRODUCT: &str = "product";
pub const WEAK_SEQUENCE: &str = "sequence";
pub const WEAK_REPEAT: &str = "repeat";
pub const WEAK_SIMPLE: &str = "simple";
pub const WEAK_CONTROL: &str = "control";

const MIN_PASSWORD_LEN: usize = 10;
const MAX_PASSWORD_LEN: usize = 72;
const KEYBOARD_ROWS: [&str; 5] = [
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "!@#$%^&*()",
];
const COMMON_WORDS: [&str; 37] = [
    "password",
    "passwd",
    "admin",
    "administrator",
    "qwerty",
    "qwertyuiop",
    "letmein",
    "welcome",
    "iloveyou",
    "monkey",
    "dragon",
    "master",
    "sunshine",
    "princess",
    "football",
    "baseball",
    "superman",
    "trustno",
    "shadow",
    "michael",
    "jennifer",
    "secret",
    "changeme",
    "woaini",
    "wodemima",
    "zhongguo",
    "synology",
    "openwrt",
    "docker",
    "linux",
    "ubuntu",
    "server",
    "router",
    "computer",
    "internet",
    "freedom",
    "hello123",
];
const COMMON_PASSWORD_LIST: &str = r#"
password passw0rd passwd p@ssword p@ssw0rd pass1234 password1 password12 password123 password1234 password12345
admin admin123 admin1234 admin12345 admin123456 administrator root root123 toor user guest test test123 test1234 testing
qwerty qwerty123 qwerty1234 qwerty12345 qwertyuiop qwertyuiop123 qwerasdf qwer1234 qwer12345 qwe123456 qazwsx qazwsxedc qazwsx123
1qaz2wsx 1qaz2wsx3edc 1q2w3e4r 1q2w3e4r5t 1q2w3e 1q2w3e4r5t6y zaq12wsx zaq1xsw2 q1w2e3r4 q1w2e3r4t5 asdf1234 asdfghjkl asdfgh asdf123 asdfasdf
zxcvbnm zxcv1234 zxcvbnm123 abcd1234 abcd123456 abcdefg abcdefgh abc123 abc12345 abc123456 abcabc123 a123456 a1234567 a12345678 a123456789 aa123456 aaa111 aa123456789
letmein welcome welcome1 welcome123 iloveyou iloveyou123 love1234 monkey dragon master sunshine princess football baseball superman trustno1 shadow michael jennifer
login login123 secret secret123 default changeme changeit changeme123 temp temp123 demo demo123 1234 12345 123456 1234567 12345678 123456789 1234567890 12345678910
0987654321 987654321 9876543210 11111111 111111111 1111111111 00000000 000000000 0000000000 88888888 888888888 66666666 666666666 123123 123123123 123321 123321123 112233 112233445566
147258369 147258 159357 159753 1357924680 13579 24680 123654 654321 6543210 12341234 1234abcd 123abc 123abc123 12345qwert 12345abc 1234qwer 1234qwerty
5201314 520520 5201314520 1314520 13145200 woaini woaini1314 woaini520 woaini123 woainima woainima123 aini1314 iloveyou1314 wodemima wodemima123 mima123 mima1234 mima123456
wangwang nihao nihao123 nihao1234 zhongguo zhongguo123 china china123 china1234 beijing shanghai guangzhou shenzhen
qq123456 qq1234567 qq12345678 qq123456789 qqqqqq qqqqqqqq q123456 q1234567 q12345678 wechat weixin weixin123 taobao taobao123 baidu baidu123
000000 0000 111111 222222 333333 444444 555555 666666 777777 888888 999999 121212 131313 123456a 123456q 123456aa 123456abc a123123 a1b2c3 a1b2c3d4 a1b2c3d4e5
football1 baseball1 superman1 batman batman123 starwars pokemon pokemon123 minecraft minecraft123 fuckyou fuckyou123 whatever whatever1 freedom hello hello123 hello1234
internet internet123 computer computer123 server server123 server1234 router router123 openwrt openwrt123 synology synology123 docker docker123 linux linux123 ubuntu ubuntu123 debian debian123
nas nas123 fnos fnos123 feiniu feiniu123 unraid unraid123 truenas truenas123 proxmox proxmox123 pve123 homelab homelab123 mikrotik mikrotik123 ikuai ikuai123 lucky lucky123 lucky666 luckyadmin
google google123 apple apple123 microsoft microsoft123 amazon amazon123 github github123 gitlab gitlab123
january february march april june july august september october november december summer winter spring autumn
2020 2021 2022 2023 2024 2025 2026 2027 20202020 20212021 20222022 20232023 20242024 20252025 20262026
"#;

fn weak_password(code: &'static str, message: &str) -> AuthError {
    AuthError::WeakPassword {
        code,
        message: message.to_owned(),
    }
}

/// 与 Go `CheckPasswordStrength` 一致：通过返回 `Ok(())`，否则返回带原因码的 `AuthError`。
pub fn check_password_strength(username: &str, password: &str) -> Result<(), AuthError> {
    if password.chars().any(|c| matches!(c, '\0' | '\r' | '\n')) {
        return Err(weak_password(WEAK_CONTROL, "密码不能包含换行或控制字符"));
    }
    let runes: Vec<char> = password.chars().collect();
    if runes.len() < MIN_PASSWORD_LEN {
        return Err(weak_password(WEAK_TOO_SHORT, "密码至少 10 位"));
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(weak_password(WEAK_TOO_LONG, "密码最长 72 字节"));
    }
    let lower = password.to_lowercase();
    if lower.contains("gately") {
        return Err(weak_password(
            WEAK_PRODUCT,
            "密码不能包含 gately 等产品名称",
        ));
    }
    let user: String = username.trim().to_lowercase();
    if user.len() >= 3 && lower.contains(&user) {
        return Err(weak_password(WEAK_USERNAME, "密码不能包含用户名"));
    }
    if is_common_password(&lower) {
        return Err(weak_password(
            WEAK_COMMON,
            "这是常见的弱口令，请换一个更难猜的密码",
        ));
    }
    if distinct_runes(&runes) < 5 {
        return Err(weak_password(WEAK_REPEAT, "密码中重复的字符太多"));
    }
    if is_repeated_pattern(&runes) {
        return Err(weak_password(
            WEAK_REPEAT,
            "密码由重复的片段组成，请换一个更难猜的密码",
        ));
    }
    if sequential_ratio(&runes) >= 0.7 {
        return Err(weak_password(
            WEAK_SEQUENCE,
            "密码是连续的字符（如 123456、abcdef、qwerty），请换一个更难猜的密码",
        ));
    }
    if runes.len() < 16 && char_classes(&runes) < 2 {
        return Err(weak_password(
            WEAK_SIMPLE,
            "密码只含一种字符，请混合字母、数字或符号，或使用 16 位以上的口令短语",
        ));
    }
    Ok(())
}

fn distinct_runes(runes: &[char]) -> usize {
    runes
        .iter()
        .map(|c| c.to_lowercase().next().unwrap_or(*c))
        .collect::<HashSet<_>>()
        .len()
}

fn char_classes(runes: &[char]) -> usize {
    let lower = runes.iter().any(|c| c.is_lowercase());
    let upper = runes.iter().any(|c| c.is_uppercase());
    let digit = runes.iter().any(|c| c.is_numeric());
    let other = runes
        .iter()
        .any(|c| !c.is_lowercase() && !c.is_uppercase() && !c.is_numeric());
    [lower, upper, digit, other]
        .iter()
        .filter(|&&present| present)
        .count()
}

fn is_repeated_pattern(runes: &[char]) -> bool {
    let n = runes.len();
    for size in 1..=n / 2 {
        if !n.is_multiple_of(size) {
            continue;
        }
        if (size..n).all(|i| runes[i] == runes[i - size]) {
            return true;
        }
    }
    false
}

fn is_ascii_alnum(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

fn mark_runs<F>(low: &[char], covered: &mut [bool], step: F)
where
    F: Fn(char, char) -> bool,
{
    let mut start = 0;
    for i in 1..=low.len() {
        if i < low.len() && step(low[i - 1], low[i]) {
            continue;
        }
        if i - start >= 3 {
            for item in covered.iter_mut().take(i).skip(start) {
                *item = true;
            }
        }
        start = i;
    }
}

fn sequential_ratio(runes: &[char]) -> f64 {
    if runes.len() < 2 {
        return 0.0;
    }
    let low: Vec<char> = runes.iter().flat_map(|c| c.to_lowercase()).collect();
    let mut covered = vec![false; low.len()];
    mark_runs(&low, &mut covered, |a, b| {
        b as i32 - a as i32 == 1 && is_ascii_alnum(a) && is_ascii_alnum(b)
    });
    mark_runs(&low, &mut covered, |a, b| {
        a as i32 - b as i32 == 1 && is_ascii_alnum(a) && is_ascii_alnum(b)
    });
    for row in KEYBOARD_ROWS {
        let mut pos = HashMap::new();
        for (index, c) in row.chars().enumerate() {
            pos.insert(c, index as i32);
        }
        for dir in [1, -1] {
            let mut start = 0;
            for i in 1..=low.len() {
                let adjacent = if i < low.len() {
                    match (pos.get(&low[i - 1]), pos.get(&low[i])) {
                        (Some(a), Some(b)) => *b - *a == dir,
                        _ => false,
                    }
                } else {
                    false
                };
                if adjacent {
                    continue;
                }
                if i - start >= 3 && pos.contains_key(&low[start]) {
                    for item in covered.iter_mut().take(i).skip(start) {
                        *item = true;
                    }
                }
                start = i;
            }
        }
    }
    covered.iter().filter(|&&marked| marked).count() as f64 / low.len() as f64
}

fn leet_char(c: char) -> char {
    match c {
        '0' => 'o',
        '1' => 'l',
        '3' => 'e',
        '4' => 'a',
        '5' => 's',
        '7' => 't',
        '8' => 'b',
        '@' => 'a',
        '$' => 's',
        '!' => 'i',
        '|' => 'l',
        '+' => 't',
        other => other,
    }
}

fn trivial_rest(text: &str) -> bool {
    text.len() <= 8 && !text.chars().any(|c| c.is_alphabetic())
}

fn is_common_password(lower: &str) -> bool {
    let common: HashSet<&str> = COMMON_PASSWORD_LIST.split_whitespace().collect();
    if common.contains(lower) {
        return true;
    }
    let core = lower.trim_matches(|c: char| !c.is_alphabetic());
    if core.chars().count() >= 4 && common.contains(core) {
        return true;
    }
    let leeted: String = lower.chars().map(leet_char).collect();
    if common.contains(leeted.as_str()) {
        return true;
    }
    let leeted_core = leeted.trim_matches(|c: char| !c.is_alphabetic());
    if leeted_core.chars().count() >= 4 && common.contains(leeted_core) {
        return true;
    }
    for text in [lower, leeted.as_str()] {
        for word in COMMON_WORDS.iter().copied().filter(|word| !word.is_empty()) {
            if text.len() <= word.len() {
                continue;
            }
            if text.starts_with(word) && trivial_rest(&lower[word.len()..]) {
                return true;
            }
            if text.ends_with(word) && trivial_rest(&lower[..lower.len() - word.len()]) {
                return true;
            }
        }
    }
    false
}

pub const TOTP_PERIOD: i64 = 30;
pub const TOTP_DIGITS: usize = 6;
pub const TOTP_SKEW: i64 = 1;

fn normalized_totp_secret(secret: &str) -> String {
    secret.to_uppercase().replace(' ', "")
}

/// 生成 160 位随机密钥，编码方式与 Go `base32.StdEncoding.WithPadding(NoPadding)` 一致。
pub fn new_totp_secret() -> String {
    base32_encode(&secure_random(20))
}

pub fn new_session_secret() -> String {
    base64url_encode(&secure_random(32))
        .chars()
        .take(32)
        .collect()
}

pub fn valid_totp_secret(secret: &str) -> bool {
    base32_decode(&normalized_totp_secret(secret)).is_some_and(|key| key.len() >= 10)
}

pub fn totp_code(secret: &str, step: i64) -> Result<String, AuthError> {
    let key = base32_decode(&normalized_totp_secret(secret))
        .ok_or_else(|| AuthError::InvalidInput("invalid TOTP secret".into()))?;
    let message = (step as u64).to_be_bytes();
    let sum = hmac_sha1(&key, &message);
    let offset = (sum[sum.len() - 1] & 0x0f) as usize;
    let value = u32::from_be_bytes([
        sum[offset],
        sum[offset + 1],
        sum[offset + 2],
        sum[offset + 3],
    ]) & 0x7fff_ffff;
    Ok(format!(
        "{:0width$}",
        value % 1_000_000,
        width = TOTP_DIGITS
    ))
}

/// 校验验证码并返回匹配的时间步；允许前后各一个时间窗口。
pub fn match_totp(secret: &str, code: &str, now_unix: i64) -> Option<i64> {
    let code = code.trim();
    if code.len() != TOTP_DIGITS {
        return None;
    }
    let step = now_unix / TOTP_PERIOD;
    for delta in -TOTP_SKEW..=TOTP_SKEW {
        let candidate = step + delta;
        let want = totp_code(secret, candidate).ok()?;
        if constant_time_eq(want.as_bytes(), code.as_bytes()) {
            return Some(candidate);
        }
    }
    None
}

pub fn validate_totp(secret: &str, code: &str, now_unix: i64) -> bool {
    match_totp(secret, code, now_unix).is_some()
}

fn percent_encode(value: &str, space_as_plus: bool) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            b':' if !space_as_plus => out.push(':'),
            b' ' if space_as_plus => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

pub fn totp_url(secret: &str, account: &str) -> String {
    format!(
        "otpauth://totp/{}?digits=6&issuer=Gately&period=30&secret={}",
        percent_encode(&format!("Gately:{account}"), false),
        percent_encode(secret, true)
    )
}

pub fn cookie_value<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    let header = request.header("cookie")?;
    for part in header.split(';') {
        let (key, value) = part.trim().split_once('=')?;
        if key == name {
            return Some(value.trim());
        }
    }
    None
}

/// 与 Go `auth.TokenFromRequest` 一致：先取 `Bearer `，再取会话 Cookie。
pub fn token_from_request(request: &Request) -> &str {
    if let Some(header) = request.header("authorization") {
        if let Some(token) = header.strip_prefix("Bearer ") {
            return token;
        }
    }
    cookie_value(request, COOKIE_NAME).unwrap_or("")
}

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
    token: String,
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
            "t" => out.token = parse_json_string(data, &mut i)?,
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

fn json_string(value: &serde_json::Value, key: &str) -> String {
    value
        .get(key)
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// 将 Unix 秒格式化为 Go `time.Time` 的 UTC RFC3339 表示。
fn rfc3339_from_unix(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let seconds = unix.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

/// Howard Hinnant 的公历日期换算，避免为本模块引入时间格式依赖。
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

// ---- 账号持久化与会话 Manager ----

use gately_config::{ConfigError, Store};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::path::Path;

pub const ACCOUNT_STORE_NAME: &str = "account";
pub const MAX_REVOKED: usize = 1024;
pub const MAX_USERS: usize = 20;
pub const MAX_PASSKEYS: usize = 10;
pub const RESET_FILE: &str = "account.reset";
const DEFAULT_TOKEN_TTL_HOURS: i64 = 72;
const DEFAULT_BCRYPT_COST: u32 = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    InvalidCredentials,
    Locked,
    Busy,
    TotpRequired,
    InvalidInput(String),
    WeakPassword { code: &'static str, message: String },
    Config(String),
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCredentials => f.write_str("用户名或密码错误"),
            Self::Locked => f.write_str("登录失败次数过多，请稍后再试"),
            Self::Busy => f.write_str("来自陌生地址的登录暂时受限"),
            Self::TotpRequired => f.write_str("请输入两步验证码"),
            Self::InvalidInput(text)
            | Self::WeakPassword { message: text, .. }
            | Self::Config(text) => f.write_str(text),
        }
    }
}

impl std::error::Error for AuthError {}

impl From<ConfigError> for AuthError {
    fn from(error: ConfigError) -> Self {
        Self::Config(error.0)
    }
}

impl From<LoginError> for AuthError {
    fn from(error: LoginError) -> Self {
        match error {
            LoginError::InvalidCredentials => Self::InvalidCredentials,
            LoginError::Locked => Self::Locked,
            LoginError::Busy => Self::Busy,
            LoginError::TotpRequired => Self::TotpRequired,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub username: String,
    #[serde(rename = "passwordHash")]
    pub password_hash: String,
    pub role: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedToken {
    pub id: String,
    #[serde(rename = "e")]
    pub expires: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserView {
    pub username: String,
    pub role: String,
}

/// Go `auth.Snapshot` 的只读安全状态，供管理端安全评分使用。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub username: String,
    pub password_issue: String,
    pub totp: bool,
    pub passkeys: usize,
    pub password_login_off: bool,
    pub max_fail: usize,
    pub lock_duration_secs: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyView {
    pub id: String,
    pub name: String,
    #[serde(rename = "createdAt")]
    pub created_at: String,
    #[serde(rename = "lastUsed", default, skip_serializing_if = "String::is_empty")]
    pub last_used: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetRequest {
    #[serde(
        rename = "passwordHash",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub password_hash: String,
    #[serde(rename = "defaultPassword", default, skip_serializing_if = "is_false")]
    pub default_password: bool,
    #[serde(rename = "disableTOTP", default, skip_serializing_if = "is_false")]
    pub disable_totp: bool,
    #[serde(rename = "createdAt", default)]
    pub created_at: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Account {
    pub username: String,
    #[serde(rename = "passwordHash")]
    pub password_hash: String,
    pub session_secret: String,
    #[serde(rename = "tokenTTLHours")]
    pub token_ttl_hours: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub totp_secret: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<User>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passkeys: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub onboarding_pending: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub using_default_password: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub weak_password: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub password_login_off: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub session_epoch: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked: Vec<RevokedToken>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero(value: &i64) -> bool {
    *value == 0
}

fn io_auth(error: std::io::Error) -> AuthError {
    AuthError::Config(error.to_string())
}

/// 纯 bcrypt 哈希入口，供其他模块按指定成本保存口令，不附带账号密码强度策略。
pub fn hash_bcrypt_with_cost(password: &str, cost: u32) -> Result<String, String> {
    bcrypt::hash(password, cost).map_err(|error| error.to_string())
}

/// 判断字符串是否是结构合法的 bcrypt 哈希，不检查口令内容。
pub fn is_valid_bcrypt_hash(hash: &str) -> bool {
    use std::str::FromStr;
    bcrypt::HashParts::from_str(hash).is_ok()
}

/// 生成命令行密码重置请求；空密码表示恢复默认密码。
pub fn new_password_reset(password: &str) -> Result<ResetRequest, AuthError> {
    new_password_reset_with_cost(password, DEFAULT_BCRYPT_COST)
}

pub fn new_password_reset_with_cost(password: &str, cost: u32) -> Result<ResetRequest, AuthError> {
    let password = if password.is_empty() {
        DEFAULT_PASSWORD
    } else {
        password
    };
    // 默认值是明确的恢复手段；自定义密码仍须满足强度要求。
    if password != DEFAULT_PASSWORD {
        check_password_strength("", password)?;
    }
    let password_hash = bcrypt::hash(password, cost.clamp(4, 31))
        .map_err(|error| AuthError::Config(error.to_string()))?;
    Ok(ResetRequest {
        password_hash,
        default_password: password == DEFAULT_PASSWORD,
        disable_totp: false,
        created_at: rfc3339_from_unix(default_unix_time()),
    })
}

/// 写入重置请求；已有请求会被合并，避免连续执行重置密码与关闭两步验证时互相覆盖。
pub fn write_reset_request(dir: &Path, request: ResetRequest) -> Result<(), AuthError> {
    let path = dir.join(RESET_FILE);
    let mut request = request;
    if let Ok(previous) = read_reset_request(&path) {
        if request.password_hash.is_empty() {
            request.password_hash = previous.password_hash;
            request.default_password = previous.default_password;
        }
        request.disable_totp = request.disable_totp || previous.disable_totp;
    }
    let data =
        serde_json::to_vec(&request).map_err(|error| AuthError::Config(error.to_string()))?;
    let tmp = dir.join(format!("{RESET_FILE}.tmp"));
    write_reset_file(&tmp, &data)?;
    if let Err(error) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(io_auth(error));
    }
    Ok(())
}

pub fn reset_pending(dir: &Path) -> bool {
    fs::metadata(dir.join(RESET_FILE)).is_ok()
}

/// 读取并删除重置请求；请求文件损坏时也会删除，避免每次启动都重复失败。
pub fn take_reset_request(dir: &Path) -> Result<Option<ResetRequest>, AuthError> {
    let path = dir.join(RESET_FILE);
    let data = match fs::read(&path) {
        Ok(data) => data,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_auth(error)),
    };
    let parsed = serde_json::from_slice(&data)
        .map_err(|error| AuthError::Config(format!("解析重置请求失败: {error}")));
    if let Err(error) = fs::remove_file(&path) {
        if error.kind() != std::io::ErrorKind::NotFound && parsed.is_ok() {
            return Err(io_auth(error));
        }
    }
    parsed.map(Some)
}

fn read_reset_request(path: &Path) -> Result<ResetRequest, AuthError> {
    let data = fs::read(path).map_err(io_auth)?;
    serde_json::from_slice(&data)
        .map_err(|error| AuthError::Config(format!("解析重置请求失败: {error}")))
}

fn write_reset_file(path: &Path, data: &[u8]) -> Result<(), AuthError> {
    use std::io::Write;

    let mut file = open_reset_tmp(path)?;
    file.write_all(data).map_err(io_auth)
}

#[cfg(unix)]
fn open_reset_tmp(path: &Path) -> Result<fs::File, AuthError> {
    use std::os::unix::fs::OpenOptionsExt;

    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(io_auth)
}

#[cfg(not(unix))]
fn open_reset_tmp(path: &Path) -> Result<fs::File, AuthError> {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(io_auth)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub token: String,
    pub expires: i64,
}

type AuthNowFn = std::sync::Arc<dyn Fn() -> i64 + Send + Sync>;
type AuthRngFn = std::sync::Arc<dyn Fn(usize) -> Vec<u8> + Send + Sync>;

/// Go `auth.Manager` 的账号、会话、TOTP、Passkey 与桥接凭据部分。
pub struct AccountManager {
    store: Store,
    account: Account,
    revoked: HashSet<String>,
    now: AuthNowFn,
    rng: AuthRngFn,
    password_cost: u32,
    guard: LoginGuard,
    last_totp_step: i64,
}

impl AccountManager {
    pub fn open(store: Store) -> Result<Self, AuthError> {
        Self::open_with(store, default_unix_time, secure_random)
    }

    pub fn open_with(
        store: Store,
        now: impl Fn() -> i64 + Send + Sync + 'static,
        rng: impl Fn(usize) -> Vec<u8> + Send + Sync + 'static,
    ) -> Result<Self, AuthError> {
        let bytes = store.load_or_empty(ACCOUNT_STORE_NAME)?;
        let account: Account =
            serde_json::from_slice(&bytes).map_err(|error| AuthError::Config(error.to_string()))?;
        let now: AuthNowFn = std::sync::Arc::new(now);
        let rng: AuthRngFn = std::sync::Arc::new(rng);
        let guard_clock = std::sync::Arc::clone(&now);
        let mut manager = Self {
            store,
            revoked: HashSet::new(),
            now,
            rng,
            password_cost: DEFAULT_BCRYPT_COST,
            guard: LoginGuard::with_clock(move || guard_clock()),
            last_totp_step: 0,
            account,
        };
        manager.rebuild_revoked();
        Ok(manager)
    }

    pub fn set_password_cost(&mut self, cost: u32) {
        self.password_cost = cost.clamp(4, 31);
    }

    pub fn guard_mut(&mut self) -> &mut LoginGuard {
        &mut self.guard
    }

    pub fn account(&self) -> &Account {
        &self.account
    }

    pub fn username(&self) -> &str {
        &self.account.username
    }

    pub fn entry_secret(&self) -> &str {
        &self.account.session_secret
    }

    /// 首次启动时创建管理员；返回 `Some(DEFAULT_PASSWORD)` 表示使用了默认密码。
    pub fn ensure_initialized(
        &mut self,
        bootstrap: Option<String>,
    ) -> Result<Option<String>, AuthError> {
        let mut changed = false;
        if self.account.session_secret.is_empty() {
            self.account.session_secret = self.random_string(32);
            changed = true;
        }
        if self.account.token_ttl_hours <= 0 {
            self.account.token_ttl_hours = DEFAULT_TOKEN_TTL_HOURS;
            changed = true;
        }
        if self.account.username.is_empty() || self.account.password_hash.is_empty() {
            let password = match bootstrap {
                Some(value) if !value.is_empty() => value,
                _ => DEFAULT_PASSWORD.to_owned(),
            };
            let used_default = password == DEFAULT_PASSWORD;
            self.account.username = "admin".into();
            self.account.password_hash = self.hash_password(&password)?;
            self.account.onboarding_pending = true;
            self.account.using_default_password = used_default;
            self.account.weak_password = !used_default
                && check_password_strength(&self.account.username, &password).is_err();
            changed = true;
            if used_default {
                self.save()?;
                return Ok(Some(DEFAULT_PASSWORD.to_owned()));
            }
        }
        if changed {
            self.save()?;
        }
        Ok(None)
    }

    pub fn login(
        &mut self,
        ip: &str,
        username: &str,
        password: &str,
    ) -> Result<Session, AuthError> {
        self.login_with_code(ip, username, password, None)
    }

    pub fn login_with_code(
        &mut self,
        ip: &str,
        username: &str,
        password: &str,
        code: Option<&str>,
    ) -> Result<Session, AuthError> {
        self.guard.reserve(ip)?;
        let (hash, role, user_found) = self.credentials(username);
        let password_ok = bcrypt::verify(password, &hash).unwrap_or(false);
        if !user_found || !password_ok {
            self.guard.release(ip, false);
            return Err(AuthError::InvalidCredentials);
        }
        if role != ROLE_ADMIN {
            // 附加账号登录不计成功，避免用只读登录穿插猜测管理员密码来清零失败计数。
            self.guard.cancel(ip);
            return Ok(self.issue(username, &role, &hash));
        }

        let totp_secret = self.account.totp_secret.clone();
        if !totp_secret.is_empty() {
            let Some(code) = code.filter(|value| !value.is_empty()) else {
                self.guard.cancel(ip);
                return Err(AuthError::TotpRequired);
            };
            if !self.consume_totp(&totp_secret, code) {
                self.guard.release(ip, false);
                return Err(AuthError::InvalidInput("两步验证码错误".into()));
            }
        }

        let weak = check_password_strength(&self.account.username, password).is_err();
        if self.account.weak_password != weak {
            self.account.weak_password = weak;
            let _ = self.save();
        }
        self.guard.release(ip, true);
        Ok(self.issue(
            &self.account.username.clone(),
            ROLE_ADMIN,
            &self.account.password_hash.clone(),
        ))
    }

    pub fn identify(&self, token: &str) -> Option<Identity> {
        identify_token(token, &self.token_account(), (self.now)(), &self.revoked)
    }

    pub fn revoke(&mut self, token: &str) -> Result<(), AuthError> {
        let identity = self.identify(token);
        let Some(identity) = identity else {
            return Ok(());
        };
        let (payload, signature) = token
            .split_once('.')
            .ok_or(AuthError::InvalidInput("invalid session token".into()))?;
        let raw = base64url_decode(payload)
            .ok_or_else(|| AuthError::InvalidInput("invalid session payload".into()))?;
        let parsed = parse_payload(&raw)
            .ok_or_else(|| AuthError::InvalidInput("invalid session payload".into()))?;
        let now = (self.now)();
        let mut kept: Vec<RevokedToken> = self
            .account
            .revoked
            .iter()
            .filter(|item| item.expires >= now)
            .cloned()
            .collect();
        if identity.role == Role::Readonly && kept.len() >= MAX_REVOKED / 2 {
            return Ok(());
        }
        if kept.len() >= MAX_REVOKED {
            self.account.session_epoch += 1;
            kept.clear();
        } else {
            kept.push(RevokedToken {
                id: token_id(signature),
                expires: parsed.expires,
            });
        }
        self.account.revoked = kept;
        self.save()?;
        self.rebuild_revoked();
        Ok(())
    }

    pub fn revoke_all(&mut self) -> Result<(), AuthError> {
        self.account.session_epoch += 1;
        self.account.revoked.clear();
        self.save()?;
        self.rebuild_revoked();
        Ok(())
    }

    pub fn change_credentials(
        &mut self,
        old_password: &str,
        new_username: &str,
        new_password: &str,
    ) -> Result<(), AuthError> {
        let new_username = new_username.trim();
        if new_username.is_empty() {
            return Err(AuthError::InvalidInput("用户名不能为空".into()));
        }
        if new_password == DEFAULT_PASSWORD {
            return Err(AuthError::InvalidInput("新密码不能使用默认密码".into()));
        }
        check_password_strength(new_username, new_password)?;
        if !bcrypt::verify(old_password, &self.account.password_hash).unwrap_or(false) {
            return Err(AuthError::InvalidCredentials);
        }
        if new_password == old_password {
            return Err(AuthError::InvalidInput("新密码不能与原密码相同".into()));
        }
        if self
            .account
            .users
            .iter()
            .any(|user| user.username == new_username)
        {
            return Err(AuthError::InvalidInput("用户名与附加账号重复".into()));
        }
        self.account.username = new_username.to_owned();
        self.account.password_hash = self.hash_password(new_password)?;
        self.account.session_secret = self.random_string(32);
        self.account.using_default_password = false;
        self.account.weak_password = false;
        self.save()
    }

    pub fn set_token_ttl(&mut self, hours: i64) -> Result<(), AuthError> {
        if !(1..=24 * 365).contains(&hours) {
            return Err(AuthError::InvalidInput(
                "会话有效期应在 1 小时到 365 天之间".into(),
            ));
        }
        if self.account.token_ttl_hours == hours {
            return Ok(());
        }
        self.account.token_ttl_hours = hours;
        self.save()
    }

    pub fn totp_enabled(&self) -> bool {
        !self.account.totp_secret.is_empty()
    }

    pub fn totp_url(&self, account: &str) -> String {
        totp_url(&self.account.totp_secret, account)
    }

    fn consume_totp(&mut self, secret: &str, code: &str) -> bool {
        let Some(step) = match_totp(secret, code, (self.now)()) else {
            return false;
        };
        if step <= self.last_totp_step {
            return false;
        }
        self.last_totp_step = step;
        true
    }

    fn verify_account_password(&mut self, password: &str) -> Result<(), AuthError> {
        self.guard.reserve_account()?;
        let ok = bcrypt::verify(password, &self.account.password_hash).unwrap_or(false);
        self.guard.release_account(ok);
        if ok {
            Ok(())
        } else {
            Err(AuthError::InvalidInput("原密码错误".into()))
        }
    }

    /// 启用或关闭两步验证；关闭时必须提供当前验证码，成功后旧会话全部失效。
    pub fn set_totp(&mut self, password: &str, code: &str, secret: &str) -> Result<(), AuthError> {
        self.verify_account_password(password)?;
        let current = self.account.totp_secret.clone();
        if secret.is_empty() && !current.is_empty() && !self.consume_totp(&current, code) {
            return Err(AuthError::InvalidInput("两步验证码错误".into()));
        }
        self.account.totp_secret = secret.to_owned();
        self.account.session_secret = self.random_string(32);
        self.save()
    }

    pub fn using_default_password(&self) -> bool {
        self.account.using_default_password
    }

    pub fn onboarding_pending(&self) -> bool {
        self.account.onboarding_pending
    }

    pub fn dismiss_onboarding(&mut self) -> Result<(), AuthError> {
        if !self.account.onboarding_pending {
            return Ok(());
        }
        self.account.onboarding_pending = false;
        self.save()
    }

    pub fn password_issue(&self) -> &'static str {
        if self.account.password_login_off {
            return "";
        }
        if self.account.using_default_password {
            return "default";
        }
        if self.account.weak_password {
            return "weak";
        }
        ""
    }

    pub fn password_login_off(&self) -> bool {
        self.account.password_login_off
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            username: self.account.username.clone(),
            password_issue: self.password_issue().to_owned(),
            totp: self.totp_enabled(),
            passkeys: self.account.passkeys.len(),
            password_login_off: self.account.password_login_off,
            max_fail: self.guard.max_fail,
            lock_duration_secs: self.guard.lock_secs,
        }
    }

    /// 为已通过第三方验证的管理员直接签发会话。
    pub fn issue_admin(&self) -> Session {
        self.issue(
            &self.account.username.clone(),
            ROLE_ADMIN,
            &self.account.password_hash.clone(),
        )
    }

    pub fn passkeys(&self) -> Vec<PasskeyView> {
        self.account
            .passkeys
            .iter()
            .map(|credential| PasskeyView {
                id: json_string(credential, "id"),
                name: json_string(credential, "name"),
                created_at: json_string(credential, "createdAt"),
                last_used: json_string(credential, "lastUsed"),
            })
            .collect()
    }

    pub fn passkey_ids(&self) -> Vec<String> {
        self.account
            .passkeys
            .iter()
            .map(|credential| json_string(credential, "id"))
            .collect()
    }

    pub fn add_passkey(
        &mut self,
        password: &str,
        credential: serde_json::Value,
    ) -> Result<(), AuthError> {
        self.verify_account_password(password)?;
        if self.account.passkeys.len() >= MAX_PASSKEYS {
            return Err(AuthError::InvalidInput("Passkey 数量已达上限".into()));
        }
        let id = json_string(&credential, "id");
        if self
            .account
            .passkeys
            .iter()
            .any(|item| json_string(item, "id") == id)
        {
            return Err(AuthError::InvalidInput("该 Passkey 已注册".into()));
        }
        self.account.passkeys.push(credential);
        self.save()
    }

    pub fn remove_passkey(&mut self, password: &str, id: &str) -> Result<(), AuthError> {
        self.verify_account_password(password)?;
        let before = self.account.passkeys.len();
        let remaining: Vec<serde_json::Value> = self
            .account
            .passkeys
            .iter()
            .filter(|item| json_string(item, "id") != id)
            .cloned()
            .collect();
        if remaining.len() == before {
            return Err(AuthError::InvalidInput("Passkey 不存在".into()));
        }
        if self.account.password_login_off && remaining.is_empty() {
            return Err(AuthError::InvalidInput(
                "已关闭密码登录，不能删除最后一个 Passkey，请先重新开启密码登录".into(),
            ));
        }
        self.account.passkeys = remaining;
        self.save()
    }

    pub fn set_password_login_off(&mut self, password: &str, off: bool) -> Result<(), AuthError> {
        self.verify_account_password(password)?;
        if self.account.password_login_off == off {
            return Ok(());
        }
        if off && self.account.passkeys.is_empty() {
            return Err(AuthError::InvalidInput(
                "请先注册 Passkey，再关闭密码登录".into(),
            ));
        }
        self.account.password_login_off = off;
        self.save()
    }

    /// WebAuthn 断言验证由调用方完成，这里负责限流、签名计数更新与会话签发。
    pub fn login_passkey<F>(
        &mut self,
        ip: &str,
        cred_id: &str,
        verify: F,
    ) -> Result<Session, AuthError>
    where
        F: FnOnce(&serde_json::Value) -> Result<u64, AuthError>,
    {
        let key = format!("pk|{}", limit_key(ip));
        self.guard.reserve_key(&key, false)?;
        let Some(credential) = self
            .account
            .passkeys
            .iter()
            .find(|item| json_string(item, "id") == cred_id)
            .cloned()
        else {
            self.guard.release_key(&key, false, false);
            return Err(AuthError::InvalidCredentials);
        };
        let count = match verify(&credential) {
            Ok(count) => count,
            Err(error) => {
                self.guard.release_key(&key, false, false);
                return Err(error);
            }
        };
        for item in &mut self.account.passkeys {
            if json_string(item, "id") == cred_id {
                item["signCount"] = json!(count);
                item["lastUsed"] = json!(rfc3339_from_unix((self.now)()));
            }
        }
        if let Err(error) = self.save() {
            self.guard.release_key(&key, false, false);
            return Err(error);
        }
        self.guard.release_key(&key, true, false);
        Ok(self.issue_admin())
    }

    /// 为有效管理员会话签出单点登录桥接凭据。
    pub fn issue_bridge(&self, token: &str) -> Option<(String, i64)> {
        let identity = self.identify(token)?;
        if identity.role != Role::Admin {
            return None;
        }
        let (payload, signature) = token.split_once('.')?;
        let raw = base64url_decode(payload)?;
        let parsed = parse_payload(&raw)?;
        if parsed.version.is_empty() {
            return None;
        }
        let mut body = String::new();
        body.push_str("{\"u\":");
        push_json_string(&mut body, &parsed.user);
        body.push_str(",\"e\":");
        body.push_str(&parsed.expires.to_string());
        body.push_str(",\"v\":");
        push_json_string(&mut body, &parsed.version);
        if parsed.epoch != 0 {
            body.push_str(",\"n\":");
            body.push_str(&parsed.epoch.to_string());
        }
        body.push_str(",\"t\":");
        push_json_string(&mut body, &token_id(signature));
        body.push('}');
        let encoded = base64url_encode(body.as_bytes());
        let mac = hmac_sha256(
            self.account.session_secret.as_bytes(),
            format!("bridge|{encoded}").as_bytes(),
        );
        Some((
            format!("{encoded}.{}", base64url_encode(&mac)),
            parsed.expires,
        ))
    }

    pub fn verify_bridge(&self, value: &str) -> Option<String> {
        let (payload, signature) = value.split_once('.')?;
        let got = base64url_decode(signature)?;
        if got.len() != 32 {
            return None;
        }
        let expected = hmac_sha256(
            self.account.session_secret.as_bytes(),
            format!("bridge|{payload}").as_bytes(),
        );
        if !constant_time_eq(&got, &expected) {
            return None;
        }
        let raw = base64url_decode(payload)?;
        let parsed = parse_payload(&raw)?;
        if (self.now)() > parsed.expires
            || parsed.epoch != self.account.session_epoch
            || parsed.user != self.account.username
            || parsed.version != hash_version(&self.account.password_hash)
            || self.revoked.contains(&parsed.token)
        {
            return None;
        }
        Some(parsed.user)
    }

    /// 应用命令行重置请求；轮换会话密钥并清除该来源的失败记录。
    pub fn apply_reset(&mut self, request: ResetRequest) -> Result<(), AuthError> {
        if request.password_hash.is_empty() && !request.disable_totp {
            return Err(AuthError::InvalidInput("重置请求为空".into()));
        }
        if !request.password_hash.is_empty()
            && request.password_hash.parse::<bcrypt::HashParts>().is_err()
        {
            return Err(AuthError::InvalidInput("重置请求中的密码哈希无效".into()));
        }
        if self.account.username.is_empty() {
            self.account.username = "admin".into();
        }
        if !request.password_hash.is_empty() {
            self.account.password_hash = request.password_hash;
            self.account.using_default_password = request.default_password;
            self.account.weak_password = false;
            self.account.password_login_off = false;
        }
        if request.disable_totp {
            self.account.totp_secret.clear();
        }
        self.account.session_secret = self.random_string(32);
        self.save()?;
        self.guard.clear_fails();
        Ok(())
    }

    pub fn users(&self) -> Vec<UserView> {
        self.account
            .users
            .iter()
            .map(|user| UserView {
                username: user.username.clone(),
                role: user.role.clone(),
            })
            .collect()
    }

    pub fn add_user(&mut self, username: &str, password: &str) -> Result<(), AuthError> {
        let username = username.trim();
        if username.is_empty() || username.len() > 64 || username.contains(['\r', '\n', '\t']) {
            return Err(AuthError::InvalidInput("用户名无效".into()));
        }
        check_password_strength(username, password)?;
        if username == self.account.username
            || self
                .account
                .users
                .iter()
                .any(|user| user.username == username)
        {
            return Err(AuthError::InvalidInput("用户名已存在".into()));
        }
        if self.account.users.len() >= MAX_USERS {
            return Err(AuthError::InvalidInput("附加账号数量已达上限".into()));
        }
        let password_hash = self.hash_password(password)?;
        self.account.users.push(User {
            username: username.to_owned(),
            password_hash,
            role: ROLE_READONLY.to_owned(),
        });
        self.save()
    }

    pub fn set_user_password(&mut self, username: &str, password: &str) -> Result<(), AuthError> {
        check_password_strength(username, password)?;
        let password_hash = self.hash_password(password)?;
        let Some(user) = self
            .account
            .users
            .iter_mut()
            .find(|user| user.username == username)
        else {
            return Err(AuthError::InvalidInput("账号不存在".into()));
        };
        user.password_hash = password_hash;
        self.save()
    }

    pub fn delete_user(&mut self, username: &str) -> Result<(), AuthError> {
        let before = self.account.users.len();
        self.account.users.retain(|user| user.username != username);
        if self.account.users.len() == before {
            return Err(AuthError::InvalidInput("账号不存在".into()));
        }
        self.save()
    }

    pub fn flush(&self) -> Result<(), AuthError> {
        self.save()
    }

    fn credentials(&self, username: &str) -> (String, String, bool) {
        let admin_hash = self.account.password_hash.clone();
        if username == self.account.username && !self.account.password_login_off {
            return (admin_hash, ROLE_ADMIN.to_owned(), true);
        }
        if let Some(user) = self
            .account
            .users
            .iter()
            .find(|user| user.username == username)
        {
            return (user.password_hash.clone(), user.role.clone(), true);
        }
        // 未知用户名仍用主账号哈希执行一次校验，避免通过耗时区分用户是否存在。
        (admin_hash, ROLE_ADMIN.to_owned(), false)
    }

    fn issue(&self, username: &str, role: &str, hash: &str) -> Session {
        let session_id = self.random_string(12);
        let expires = (self.now)() + self.account.token_ttl_hours * 3600;
        let token = sign_token(&SignInput {
            username,
            role,
            password_hash: hash,
            session_secret: &self.account.session_secret,
            epoch: self.account.session_epoch,
            expires_unix: expires,
            session_id: &session_id,
        });
        Session { token, expires }
    }

    fn token_account(&self) -> TokenAccount {
        TokenAccount {
            username: self.account.username.clone(),
            password_hash: self.account.password_hash.clone(),
            session_secret: self.account.session_secret.clone(),
            session_epoch: self.account.session_epoch,
            users: self
                .account
                .users
                .iter()
                .map(|user| TokenUser {
                    username: user.username.clone(),
                    password_hash: user.password_hash.clone(),
                    role: user.role.clone(),
                })
                .collect(),
        }
    }

    fn rebuild_revoked(&mut self) {
        self.revoked = self
            .account
            .revoked
            .iter()
            .map(|item| item.id.clone())
            .collect();
    }

    fn hash_password(&self, password: &str) -> Result<String, AuthError> {
        bcrypt::hash(password, self.password_cost)
            .map_err(|error| AuthError::Config(error.to_string()))
    }

    fn random_string(&self, len: usize) -> String {
        let bytes = (self.rng)(len);
        let encoded = base64url_encode(&bytes);
        encoded.chars().take(len).collect()
    }

    fn save(&self) -> Result<(), AuthError> {
        let bytes = serde_json::to_vec_pretty(&self.account)
            .map_err(|error| AuthError::Config(error.to_string()))?;
        self.store
            .save_raw(ACCOUNT_STORE_NAME, &bytes)
            .map_err(AuthError::from)
    }
}

fn secure_random(len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    getrandom::getrandom(&mut bytes).expect("system random source unavailable");
    bytes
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

    /// 清除逐来源失败记录；全局失败预算沿用 Go `ApplyReset` 的行为，不在此重置。
    fn clear_fails(&mut self) {
        self.fails.clear();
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

#[cfg(test)]
mod account_manager_tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn clock_at(secs: i64) -> Arc<AtomicI64> {
        Arc::new(AtomicI64::new(secs))
    }

    fn temp_store() -> Store {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        Store::open(
            std::env::temp_dir().join(format!("gately-auth-{}-{nanos}", std::process::id())),
        )
        .unwrap()
    }

    fn random_bytes(seed_start: u64) -> impl Fn(usize) -> Vec<u8> + Send + Sync + 'static {
        let counter = Arc::new(AtomicU64::new(seed_start));
        move |len| {
            let seed = counter.fetch_add(1, Ordering::Relaxed);
            (0..len)
                .map(|index| {
                    (seed.wrapping_shr((index % 8) as u32 * 8) ^ (index as u64 * 17)) as u8
                })
                .collect()
        }
    }

    fn manager_at(store: Store, clock: Arc<AtomicI64>) -> AccountManager {
        let now = Arc::clone(&clock);
        let mut manager =
            AccountManager::open_with(store, move || now.load(Ordering::Relaxed), random_bytes(31))
                .unwrap();
        manager.set_password_cost(4);
        manager
    }

    #[test]
    fn initializes_admin_with_default_password() {
        let store = temp_store();
        let mut manager = manager_at(store.clone(), clock_at(1000));
        assert_eq!(
            manager.ensure_initialized(None).unwrap(),
            Some(DEFAULT_PASSWORD.to_owned())
        );
        assert_eq!(manager.username(), "admin");
        assert_eq!(manager.account().token_ttl_hours, 72);
        assert!(bcrypt::verify(DEFAULT_PASSWORD, &manager.account().password_hash).unwrap());

        let saved = fs::read_to_string(store.path(ACCOUNT_STORE_NAME).unwrap()).unwrap();
        assert!(saved.contains("\"passwordHash\""));
        assert!(saved.contains("\"tokenTTLHours\": 72"));
        assert!(!saved.contains(DEFAULT_PASSWORD));
    }

    #[test]
    fn login_revoke_and_restart_keep_session_state() {
        let store = temp_store();
        let clock = clock_at(1000);
        let mut manager = manager_at(store.clone(), Arc::clone(&clock));
        manager.ensure_initialized(None).unwrap();
        let session = manager.login("1.2.3.4", "admin", DEFAULT_PASSWORD).unwrap();
        assert_eq!(session.expires, 1000 + 72 * 3600);
        assert_eq!(
            manager
                .identify(&session.token)
                .map(|identity| identity.role),
            Some(Role::Admin)
        );

        manager.revoke(&session.token).unwrap();
        assert!(manager.identify(&session.token).is_none());

        let reopened = manager_at(store, clock);
        assert!(reopened.identify(&session.token).is_none());
    }

    #[test]
    fn revoke_all_invalidates_previous_sessions() {
        let store = temp_store();
        let clock = clock_at(1000);
        let mut manager = manager_at(store, clock);
        manager.ensure_initialized(None).unwrap();
        let first = manager.login("1.2.3.4", "admin", DEFAULT_PASSWORD).unwrap();
        let second = manager.login("1.2.3.4", "admin", DEFAULT_PASSWORD).unwrap();
        assert_ne!(first.token, second.token);

        manager.revoke_all().unwrap();
        assert!(manager.identify(&first.token).is_none());
        assert!(manager.identify(&second.token).is_none());
        assert!(manager.login("1.2.3.4", "admin", DEFAULT_PASSWORD).is_ok());
    }

    #[test]
    fn change_credentials_rotates_session_secret() {
        let store = temp_store();
        let clock = clock_at(1000);
        let mut manager = manager_at(store, clock);
        manager.ensure_initialized(None).unwrap();
        let old = manager.login("1.2.3.4", "admin", DEFAULT_PASSWORD).unwrap();
        let secret = manager.entry_secret().to_owned();

        manager
            .change_credentials(DEFAULT_PASSWORD, "admin", "NewStrongPass1")
            .unwrap();
        assert_ne!(manager.entry_secret(), secret);
        assert!(manager.identify(&old.token).is_none());
        assert!(manager.login("1.2.3.4", "admin", DEFAULT_PASSWORD).is_err());
        assert!(manager.login("1.2.3.4", "admin", "NewStrongPass1").is_ok());
    }

    #[test]
    fn readonly_login_does_not_clear_admin_failures() {
        let clock = clock_at(1000);
        let mut manager = manager_at(temp_store(), clock);
        manager.ensure_initialized(None).unwrap();
        manager.add_user("viewer", "RiverBlue42!").unwrap();
        for _ in 0..(MAX_FAILURES - 1) {
            assert_eq!(
                manager.login("1.2.3.4", "admin", "wrong-password"),
                Err(AuthError::InvalidCredentials)
            );
        }
        let viewer = manager.login("1.2.3.4", "viewer", "RiverBlue42!").unwrap();
        assert_eq!(
            manager
                .identify(&viewer.token)
                .map(|identity| identity.role),
            Some(Role::Readonly)
        );
        // 只读登录没有清零已有的 4 次失败：再来一次错误密码就会触发锁定。
        assert_eq!(
            manager.login("1.2.3.4", "admin", "wrong-password"),
            Err(AuthError::InvalidCredentials)
        );
        assert_eq!(
            manager.login("1.2.3.4", "admin", "wrong-password"),
            Err(AuthError::Locked)
        );
    }

    fn weak_code(result: Result<(), AuthError>) -> &'static str {
        match result {
            Err(AuthError::WeakPassword { code, .. }) => code,
            _ => panic!("expected weak password error"),
        }
    }

    #[test]
    fn password_strength_reports_go_codes() {
        assert_eq!(
            weak_code(check_password_strength("admin", "short")),
            WEAK_TOO_SHORT
        );
        assert_eq!(
            weak_code(check_password_strength("admin", "Password123!")),
            WEAK_COMMON
        );
        assert_eq!(
            weak_code(check_password_strength("viewer", "ViewerBlue42!")),
            WEAK_USERNAME
        );
        assert!(check_password_strength("admin", "RiverBlue42!").is_ok());
    }

    #[test]
    fn change_credentials_changes_username_and_rejects_weak_password() {
        let mut manager = manager_at(temp_store(), clock_at(1000));
        manager.ensure_initialized(None).unwrap();
        assert!(manager
            .change_credentials(DEFAULT_PASSWORD, "admin", DEFAULT_PASSWORD)
            .is_err());
        assert!(manager
            .change_credentials(DEFAULT_PASSWORD, "admin", "Password123!")
            .is_err());

        manager
            .change_credentials(DEFAULT_PASSWORD, "rootadmin", "RiverBlue42!")
            .unwrap();
        assert_eq!(manager.username(), "rootadmin");
        assert!(manager.login("1.2.3.4", "admin", DEFAULT_PASSWORD).is_err());
        assert!(manager
            .login("1.2.3.4", "rootadmin", "RiverBlue42!")
            .is_ok());
    }

    #[test]
    fn manages_additional_users() {
        let mut manager = manager_at(temp_store(), clock_at(1000));
        manager.ensure_initialized(None).unwrap();
        manager.add_user("viewer", "RiverBlue42!").unwrap();
        assert_eq!(
            manager.users(),
            vec![UserView {
                username: "viewer".into(),
                role: ROLE_READONLY.into(),
            }]
        );

        let first = manager.login("1.2.3.4", "viewer", "RiverBlue42!").unwrap();
        assert_eq!(
            manager.identify(&first.token).map(|identity| identity.role),
            Some(Role::Readonly)
        );

        manager.set_user_password("viewer", "OceanWave73!").unwrap();
        assert!(manager.identify(&first.token).is_none());
        let second = manager.login("1.2.3.4", "viewer", "OceanWave73!").unwrap();

        manager.delete_user("viewer").unwrap();
        assert!(manager.users().is_empty());
        assert!(manager.identify(&second.token).is_none());
        assert_eq!(
            manager.set_user_password("viewer", "OceanWave73!"),
            Err(AuthError::InvalidInput("账号不存在".into()))
        );
    }

    #[test]
    fn totp_matches_rfc_vectors() {
        let secret = base32_encode(b"12345678901234567890");
        assert!(valid_totp_secret(&secret));
        for (unix, want) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
        ] {
            assert_eq!(totp_code(&secret, unix / TOTP_PERIOD).unwrap(), want);
            assert!(validate_totp(&secret, want, unix));
        }
        assert!(!validate_totp(&secret, "000000", 59));
        assert!(totp_url(&secret, "admin").starts_with("otpauth://totp/Gately:admin?"));
        assert_eq!(base32_decode("MZXW6==="), None);
    }

    #[test]
    fn totp_login_requires_code_and_prevents_replay() {
        let clock = clock_at(1000);
        let mut manager = manager_at(temp_store(), Arc::clone(&clock));
        manager.ensure_initialized(None).unwrap();
        let secret = new_totp_secret();
        assert!(manager.set_totp(DEFAULT_PASSWORD, "", &secret).is_ok());
        assert!(manager.totp_enabled());
        assert!(manager.totp_url("admin").contains("secret="));
        assert_eq!(
            manager.login_with_code("1.2.3.4", "admin", DEFAULT_PASSWORD, None),
            Err(AuthError::TotpRequired)
        );

        let code = totp_code(&secret, 1000 / TOTP_PERIOD).unwrap();
        let wrong = if code == "000000" { "111111" } else { "000000" };
        assert!(manager
            .login_with_code("1.2.3.4", "admin", DEFAULT_PASSWORD, Some(wrong))
            .is_err());
        let session = manager
            .login_with_code("1.2.3.4", "admin", DEFAULT_PASSWORD, Some(&code))
            .unwrap();
        assert_eq!(
            manager
                .identify(&session.token)
                .map(|identity| identity.role),
            Some(Role::Admin)
        );
        assert!(manager
            .login_with_code("5.6.7.8", "admin", DEFAULT_PASSWORD, Some(&code))
            .is_err());

        assert!(manager.set_totp(DEFAULT_PASSWORD, "", "").is_err());
        clock.store(1030, Ordering::Relaxed);
        let next = totp_code(&secret, 1030 / TOTP_PERIOD).unwrap();
        manager.set_totp(DEFAULT_PASSWORD, &next, "").unwrap();
        assert!(!manager.totp_enabled());
        assert!(manager.identify(&session.token).is_none());
        assert!(manager.login("1.2.3.4", "admin", DEFAULT_PASSWORD).is_ok());
    }

    #[test]
    fn codeless_totp_attempt_keeps_admin_failures() {
        let mut manager = manager_at(temp_store(), clock_at(1000));
        manager.ensure_initialized(None).unwrap();
        manager
            .set_totp(DEFAULT_PASSWORD, "", &new_totp_secret())
            .unwrap();
        for _ in 0..(MAX_FAILURES - 1) {
            assert_eq!(
                manager.login("9.9.9.9", "admin", "wrong-password"),
                Err(AuthError::InvalidCredentials)
            );
        }
        assert_eq!(
            manager.login_with_code("9.9.9.9", "admin", DEFAULT_PASSWORD, None),
            Err(AuthError::TotpRequired)
        );
        assert_eq!(
            manager.login("9.9.9.9", "admin", "wrong-password"),
            Err(AuthError::InvalidCredentials)
        );
        assert_eq!(
            manager.login("9.9.9.9", "admin", "wrong-password"),
            Err(AuthError::Locked)
        );
    }

    #[test]
    fn formats_utc_timestamps() {
        assert_eq!(rfc3339_from_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_from_unix(1_600_000_000), "2020-09-13T12:26:40Z");
        assert_eq!(rfc3339_from_unix(-1), "1969-12-31T23:59:59Z");
    }

    #[test]
    fn tracks_onboarding_and_password_issue() {
        let mut manager = manager_at(temp_store(), clock_at(1000));
        assert_eq!(manager.password_issue(), "");
        manager.ensure_initialized(None).unwrap();
        assert!(manager.onboarding_pending());
        assert_eq!(manager.password_issue(), "default");
        manager.dismiss_onboarding().unwrap();
        assert!(!manager.onboarding_pending());

        manager
            .change_credentials(DEFAULT_PASSWORD, "admin", "RiverBlue42!")
            .unwrap();
        assert_eq!(manager.password_issue(), "");

        let mut weak = manager_at(temp_store(), clock_at(1000));
        weak.ensure_initialized(Some("weakpass".into())).unwrap();
        assert_eq!(weak.password_issue(), "weak");
    }

    #[test]
    fn snapshot_reports_security_state() {
        let mut manager = manager_at(temp_store(), clock_at(1000));
        manager.ensure_initialized(None).unwrap();
        assert_eq!(
            manager.snapshot(),
            Snapshot {
                username: "admin".into(),
                password_issue: "default".into(),
                totp: false,
                passkeys: 0,
                password_login_off: false,
                max_fail: MAX_FAILURES,
                lock_duration_secs: LOCK_DURATION_SECS,
            }
        );

        manager
            .add_passkey(
                DEFAULT_PASSWORD,
                serde_json::json!({"id": "credential", "name": "Key"}),
            )
            .unwrap();
        manager
            .set_totp(DEFAULT_PASSWORD, "", &new_totp_secret())
            .unwrap();
        let snapshot = manager.snapshot();
        assert!(snapshot.totp);
        assert_eq!(snapshot.passkeys, 1);
        assert_eq!(snapshot.password_issue, "default");
    }

    fn passkey_credential(id: &str, name: &str, count: u64) -> serde_json::Value {
        serde_json::json!({
            "id": id,
            "name": name,
            "createdAt": "2026-01-01T00:00:00Z",
            "signCount": count,
        })
    }

    #[test]
    fn passkey_registration_lists_and_removes_credentials() {
        let mut manager = manager_at(temp_store(), clock_at(1000));
        manager.ensure_initialized(None).unwrap();
        for index in 0..MAX_PASSKEYS {
            manager
                .add_passkey(
                    DEFAULT_PASSWORD,
                    passkey_credential(&format!("passkey-{index}"), &format!("Key {index}"), 0),
                )
                .unwrap();
        }
        assert_eq!(manager.passkey_ids().len(), MAX_PASSKEYS);
        let view = manager.passkeys()[0].clone();
        assert_eq!(view.id, "passkey-0");
        assert_eq!(view.name, "Key 0");
        assert_eq!(view.created_at, "2026-01-01T00:00:00Z");
        assert!(view.last_used.is_empty());

        assert!(manager
            .add_passkey(DEFAULT_PASSWORD, passkey_credential("passkey-0", "dup", 0))
            .is_err());
        assert!(manager
            .add_passkey(
                DEFAULT_PASSWORD,
                passkey_credential("passkey-overflow", "Key", 0)
            )
            .is_err());
        assert_eq!(
            manager.remove_passkey("wrong", "passkey-0"),
            Err(AuthError::InvalidInput("原密码错误".into()))
        );
        manager
            .remove_passkey(DEFAULT_PASSWORD, "passkey-0")
            .unwrap();
        assert_eq!(manager.passkey_ids().len(), MAX_PASSKEYS - 1);
        assert!(manager
            .remove_passkey(DEFAULT_PASSWORD, "passkey-0")
            .is_err());
    }

    #[test]
    fn passkey_login_updates_credential_and_password_login_guard() {
        let mut manager = manager_at(temp_store(), clock_at(1000));
        manager.ensure_initialized(None).unwrap();
        assert!(manager
            .set_password_login_off(DEFAULT_PASSWORD, true)
            .is_err());
        manager
            .add_passkey(DEFAULT_PASSWORD, passkey_credential("passkey-1", "Key", 3))
            .unwrap();
        manager
            .set_password_login_off(DEFAULT_PASSWORD, true)
            .unwrap();
        assert!(manager.password_login_off());
        assert_eq!(manager.password_issue(), "");
        assert_eq!(
            manager.login("1.2.3.4", "admin", DEFAULT_PASSWORD),
            Err(AuthError::InvalidCredentials)
        );
        assert!(manager
            .remove_passkey(DEFAULT_PASSWORD, "passkey-1")
            .is_err());
        assert_eq!(manager.passkey_ids(), vec!["passkey-1".to_owned()]);

        let session = manager
            .login_passkey("1.2.3.4", "passkey-1", |credential| {
                assert_eq!(json_string(credential, "id"), "passkey-1");
                Ok(9)
            })
            .unwrap();
        assert_eq!(
            manager
                .identify(&session.token)
                .map(|identity| identity.role),
            Some(Role::Admin)
        );
        assert_eq!(
            manager.account().passkeys[0]["signCount"],
            serde_json::json!(9)
        );
        assert_eq!(manager.passkeys()[0].last_used, "1970-01-01T00:16:40Z");

        manager
            .set_password_login_off(DEFAULT_PASSWORD, false)
            .unwrap();
        manager
            .remove_passkey(DEFAULT_PASSWORD, "passkey-1")
            .unwrap();
        assert!(manager.login("5.6.7.8", "admin", DEFAULT_PASSWORD).is_ok());
    }

    #[test]
    fn passkey_failures_use_separate_rate_limit() {
        let mut manager = manager_at(temp_store(), clock_at(1000));
        manager.ensure_initialized(None).unwrap();
        manager
            .add_passkey(DEFAULT_PASSWORD, passkey_credential("passkey-1", "Key", 0))
            .unwrap();
        for _ in 0..MAX_FAILURES {
            assert_eq!(
                manager.login_passkey("1.2.3.4", "passkey-1", |_| {
                    Err(AuthError::InvalidCredentials)
                }),
                Err(AuthError::InvalidCredentials)
            );
        }
        assert_eq!(
            manager.login_passkey("1.2.3.4", "passkey-1", |_| Ok(1)),
            Err(AuthError::Locked)
        );
        assert!(manager.login("5.6.7.8", "admin", DEFAULT_PASSWORD).is_ok());
        assert!(manager
            .login_passkey("9.9.9.9", "missing", |_| Ok(1))
            .is_err());
    }

    #[test]
    fn bridge_credentials_follow_session_lifecycle() {
        let mut manager = manager_at(temp_store(), clock_at(1000));
        manager.ensure_initialized(None).unwrap();
        let admin = manager.login("1.2.3.4", "admin", DEFAULT_PASSWORD).unwrap();
        let (bridge, expires) = manager.issue_bridge(&admin.token).unwrap();
        assert_eq!(expires, admin.expires);
        assert_eq!(manager.verify_bridge(&bridge), Some("admin".to_owned()));
        assert!(manager.issue_bridge("not-a-token").is_none());

        manager.add_user("viewer", "RiverBlue42!").unwrap();
        let viewer = manager.login("1.2.3.4", "viewer", "RiverBlue42!").unwrap();
        assert!(manager.issue_bridge(&viewer.token).is_none());

        manager.revoke(&admin.token).unwrap();
        assert!(manager.verify_bridge(&bridge).is_none());
        let admin = manager.login("1.2.3.4", "admin", DEFAULT_PASSWORD).unwrap();
        let (bridge, _) = manager.issue_bridge(&admin.token).unwrap();
        manager.revoke_all().unwrap();
        assert!(manager.verify_bridge(&bridge).is_none());

        let admin = manager.login("1.2.3.4", "admin", DEFAULT_PASSWORD).unwrap();
        let (bridge, _) = manager.issue_bridge(&admin.token).unwrap();
        manager
            .change_credentials(DEFAULT_PASSWORD, "admin", "RiverBlue42!")
            .unwrap();
        assert!(manager.verify_bridge(&bridge).is_none());

        let admin = manager.login("1.2.3.4", "admin", "RiverBlue42!").unwrap();
        let (bridge, _) = manager.issue_bridge(&admin.token).unwrap();
        manager
            .apply_reset(new_password_reset_with_cost("OceanWave73!", 4).unwrap())
            .unwrap();
        assert!(manager.verify_bridge(&bridge).is_none());
        assert!(manager.login("1.2.3.4", "admin", "OceanWave73!").is_ok());
    }

    #[test]
    fn bridge_credentials_expire_with_session() {
        let clock = clock_at(1000);
        let mut manager = manager_at(temp_store(), Arc::clone(&clock));
        manager.ensure_initialized(None).unwrap();
        let admin = manager.login("1.2.3.4", "admin", DEFAULT_PASSWORD).unwrap();
        let (bridge, expires) = manager.issue_bridge(&admin.token).unwrap();
        assert_eq!(manager.verify_bridge(&bridge), Some("admin".to_owned()));
        clock.store(expires + 1, Ordering::Relaxed);
        assert!(manager.verify_bridge(&bridge).is_none());
    }

    #[test]
    fn reset_request_file_merges_and_is_consumed() {
        let dir = std::env::temp_dir().join(format!(
            "gately-reset-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();

        let first = new_password_reset_with_cost("", 4).unwrap();
        assert!(first.default_password);
        assert!(!first.created_at.is_empty());
        write_reset_request(&dir, first.clone()).unwrap();
        assert!(reset_pending(&dir));

        write_reset_request(
            &dir,
            ResetRequest {
                password_hash: String::new(),
                default_password: false,
                disable_totp: true,
                created_at: rfc3339_from_unix(1000),
            },
        )
        .unwrap();
        let taken = take_reset_request(&dir).unwrap().unwrap();
        assert_eq!(taken.password_hash, first.password_hash);
        assert!(taken.default_password);
        assert!(taken.disable_totp);
        assert!(!reset_pending(&dir));
        assert!(take_reset_request(&dir).unwrap().is_none());

        fs::write(dir.join(RESET_FILE), b"not-json").unwrap();
        assert!(take_reset_request(&dir).is_err());
        assert!(!reset_pending(&dir));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn apply_reset_updates_password_totp_and_clears_lockout() {
        let mut manager = manager_at(temp_store(), clock_at(1000));
        manager.ensure_initialized(None).unwrap();
        assert!(manager
            .apply_reset(ResetRequest {
                password_hash: String::new(),
                default_password: false,
                disable_totp: false,
                created_at: String::new(),
            })
            .is_err());
        assert!(manager
            .apply_reset(ResetRequest {
                password_hash: "not-a-hash".into(),
                default_password: false,
                disable_totp: false,
                created_at: String::new(),
            })
            .is_err());

        manager
            .set_totp(DEFAULT_PASSWORD, "", &new_totp_secret())
            .unwrap();
        for _ in 0..MAX_FAILURES {
            assert_eq!(
                manager.login("1.2.3.4", "admin", "wrong-password"),
                Err(AuthError::InvalidCredentials)
            );
        }
        assert_eq!(
            manager.login("1.2.3.4", "admin", "wrong-password"),
            Err(AuthError::Locked)
        );

        let mut request = new_password_reset_with_cost("OceanWave73!", 4).unwrap();
        request.disable_totp = true;
        manager.apply_reset(request).unwrap();
        assert!(!manager.totp_enabled());
        assert!(!manager.using_default_password());
        assert!(!manager.password_login_off());
        assert!(manager.login("1.2.3.4", "admin", "OceanWave73!").is_ok());
    }
}
