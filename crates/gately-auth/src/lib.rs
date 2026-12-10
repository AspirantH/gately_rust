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
