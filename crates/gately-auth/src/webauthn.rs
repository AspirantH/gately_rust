//! WebAuthn 最小协议实现：ES256 注册与断言校验。
//!
//! 与 Go 版一样只支持 P-256 + SHA-256，attestation 固定为 none；
//! 二进制字段使用带或不带 padding 的 base64url。

use gately_core::crypto::{base64url_decode, base64url_encode, sha256};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

pub const FLAG_USER_PRESENT: u8 = 0x01;
pub const FLAG_USER_VERIFIED: u8 = 0x04;
pub const FLAG_ATTESTED: u8 = 0x40;
const COSE_ES256: i64 = -7;
const CBOR_MAX_DEPTH: usize = 8;
const CBOR_MAX_ITEMS: u64 = 1024;

/// 生成 32 字节随机挑战（base64url，无 padding）。
pub fn new_challenge() -> String {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).expect("system random source unavailable");
    base64url_encode(&bytes)
}

/// 从请求 Host 提取 RP ID：去端口、去 IPv6 方括号、转小写。
pub fn rp_id(host: &str) -> String {
    let host = host.trim();
    let authority = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if host.matches(':').count() == 1 {
        host.split(':').next().unwrap_or(host)
    } else {
        host
    };
    authority.to_ascii_lowercase()
}

/// 校验注册响应并提取凭据公钥。`host` 为含端口的请求 Host。
pub fn parse_registration(
    response: &Value,
    challenge: &str,
    host: &str,
    name: &str,
) -> Result<Value, String> {
    let id = rp_id(host);
    parse_registration_rp(response, challenge, host, &id, name)
}

/// 与 [`parse_registration`] 相同，但 RP ID 由调用方指定。
pub fn parse_registration_rp(
    response: &Value,
    challenge: &str,
    host: &str,
    id: &str,
    name: &str,
) -> Result<Value, String> {
    if required_str(response, "type", "凭据类型无效")? != "public-key" {
        return Err("凭据类型无效".into());
    }
    let inner = response.get("response").ok_or("凭据响应无效")?;
    let client_data = b64(&required_str(
        inner,
        "clientDataJSON",
        "clientData 编码无效",
    )?)?;
    check_client_data(&client_data, "webauthn.create", challenge, host)?;

    let attestation = b64(&required_str(
        inner,
        "attestationObject",
        "attestationObject 编码无效",
    )?)?;
    let (object, consumed) =
        cbor_decode(&attestation).map_err(|_| "attestationObject 无法解析".to_owned())?;
    if consumed != attestation.len() {
        return Err("attestationObject 无法解析".into());
    }
    let Some(auth_data) = object.get_text("authData") else {
        return Err("缺少 authData".into());
    };
    let Some(auth_bytes) = auth_data.as_bytes() else {
        return Err("缺少 authData".into());
    };
    let auth = parse_auth_data(auth_bytes)?;
    auth.check(id, true)?;
    if auth.flags & FLAG_ATTESTED == 0 || auth.rest.len() < 18 {
        return Err("缺少凭据数据".into());
    }
    let id_len = u16::from_be_bytes([auth.rest[16], auth.rest[17]]) as usize;
    if auth.rest.len() < 18 + id_len {
        return Err("凭据 ID 长度无效".into());
    }
    let credential_id = &auth.rest[18..18 + id_len];
    let (key, _) = cbor_decode(&auth.rest[18 + id_len..]).map_err(|_| "公钥无法解析".to_owned())?;
    let (x, y) = cose_es256_key(&key)?;
    if id_len == 0 || id_len > 1023 {
        return Err("凭据 ID 长度无效".into());
    }
    Ok(json!({
        "id": base64url_encode(credential_id),
        "name": name,
        "rpId": id,
        "x": base64url_encode(&x),
        "y": base64url_encode(&y),
        "signCount": auth.sign_count,
        "createdAt": now_rfc3339(),
    }))
}

/// 校验登录断言，返回验证器报告的新签名计数。
pub fn verify_assertion(
    stored: &Value,
    response: &Value,
    challenge: &str,
    host: &str,
) -> Result<u64, String> {
    let id = rp_id(host);
    verify_assertion_rp(stored, response, challenge, host, &id)
}

/// 与 [`verify_assertion`] 相同，但 RP ID 由调用方指定。
pub fn verify_assertion_rp(
    stored: &Value,
    response: &Value,
    challenge: &str,
    host: &str,
    id: &str,
) -> Result<u64, String> {
    if required_str(response, "type", "凭据类型无效")? != "public-key" {
        return Err("凭据类型无效".into());
    }
    if required_str(response, "id", "凭据 ID 无效")? != json_string(stored, "id") {
        return Err("凭据 ID 不匹配".into());
    }
    let inner = response.get("response").ok_or("凭据响应无效")?;
    let client_data = b64(&required_str(
        inner,
        "clientDataJSON",
        "clientData 编码无效",
    )?)?;
    let client_hash = check_client_data(&client_data, "webauthn.get", challenge, host)?;
    let auth_bytes = b64(&required_str(
        inner,
        "authenticatorData",
        "认证器数据编码无效",
    )?)?;
    let auth = parse_auth_data(&auth_bytes)?;
    auth.check(id, true)?;
    let signature = b64(&required_str(inner, "signature", "签名编码无效")?)?;
    let x = b64(&required_str(stored, "x", "已保存的公钥损坏")?)?;
    let y = b64(&required_str(stored, "y", "已保存的公钥损坏")?)?;
    let key = public_key(&x, &y)?;

    let mut signed = Vec::with_capacity(auth_bytes.len() + client_hash.len());
    signed.extend_from_slice(&auth_bytes);
    signed.extend_from_slice(&client_hash);
    let digest = sha256(&signed);
    let parsed = Signature::from_der(&signature).map_err(|_| "签名校验失败".to_owned())?;
    if key.verify_prehash(&digest, &parsed).is_err() {
        return Err("签名校验失败".into());
    }
    let previous = stored.get("signCount").and_then(Value::as_u64).unwrap_or(0);
    let current = auth.sign_count as u64;
    if (current != 0 || previous != 0) && current <= previous {
        return Err("签名计数未递增，凭据可能被克隆".into());
    }
    Ok(current)
}

fn required_str(value: &Value, key: &str, error: &str) -> Result<String, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| error.to_owned())
}

fn json_string(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn b64(value: &str) -> Result<Vec<u8>, String> {
    base64url_decode(value.trim_end_matches('=')).ok_or_else(|| "编码无效".to_owned())
}

fn check_client_data(
    raw: &[u8],
    expected_type: &str,
    challenge: &str,
    host: &str,
) -> Result<[u8; 32], String> {
    let data: Value = serde_json::from_slice(raw).map_err(|_| "clientData 无法解析".to_owned())?;
    if json_string(&data, "type") != expected_type {
        return Err("clientData 类型不符".into());
    }
    if json_string(&data, "challenge") != challenge {
        return Err("挑战不匹配或已过期".into());
    }
    let origin = json_string(&data, "origin");
    let Some((scheme, rest)) = origin.split_once("://") else {
        return Err("来源与当前访问地址不一致".into());
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err("来源与当前访问地址不一致".into());
    }
    let authority = rest
        .split('/')
        .next()
        .unwrap_or_default()
        .rsplit('@')
        .next()
        .unwrap_or_default();
    if !authority.eq_ignore_ascii_case(host) {
        return Err("来源与当前访问地址不一致".into());
    }
    Ok(sha256(raw))
}

struct AuthData<'a> {
    rp_hash: [u8; 32],
    flags: u8,
    sign_count: u32,
    rest: &'a [u8],
}

impl AuthData<'_> {
    fn check(&self, id: &str, need_uv: bool) -> Result<(), String> {
        let expected = sha256(id.as_bytes());
        if self.rp_hash != expected {
            return Err("RP ID 不匹配".into());
        }
        if self.flags & FLAG_USER_PRESENT == 0 {
            return Err("缺少用户在场确认".into());
        }
        if need_uv && self.flags & FLAG_USER_VERIFIED == 0 {
            return Err("缺少用户验证（指纹、面容或 PIN）".into());
        }
        Ok(())
    }
}

fn parse_auth_data(bytes: &[u8]) -> Result<AuthData<'_>, String> {
    if bytes.len() < 37 {
        return Err("认证器数据过短".into());
    }
    let mut rp_hash = [0u8; 32];
    rp_hash.copy_from_slice(&bytes[..32]);
    Ok(AuthData {
        rp_hash,
        flags: bytes[32],
        sign_count: u32::from_be_bytes([bytes[33], bytes[34], bytes[35], bytes[36]]),
        rest: &bytes[37..],
    })
}

fn cose_es256_key(value: &Cbor) -> Result<(Vec<u8>, Vec<u8>), String> {
    if value.get_int(1).and_then(Cbor::as_i64) != Some(2) {
        return Err("仅支持 EC2 公钥".into());
    }
    let algorithm = value.get_int(3).and_then(Cbor::as_i64).unwrap_or(0);
    if algorithm != COSE_ES256 {
        return Err(format!("仅支持 ES256 算法，实际为 {algorithm}"));
    }
    if value.get_int(-1).and_then(Cbor::as_i64) != Some(1) {
        return Err("仅支持 P-256 曲线".into());
    }
    let Some(x) = value.get_int(-2).and_then(Cbor::as_bytes) else {
        return Err("公钥坐标长度无效".into());
    };
    let Some(y) = value.get_int(-3).and_then(Cbor::as_bytes) else {
        return Err("公钥坐标长度无效".into());
    };
    public_key(x, y)?;
    Ok((x.to_vec(), y.to_vec()))
}

fn public_key(x: &[u8], y: &[u8]) -> Result<VerifyingKey, String> {
    if x.len() != 32 || y.len() != 32 {
        return Err("公钥坐标长度无效".into());
    }
    let mut encoded = Vec::with_capacity(65);
    encoded.push(0x04);
    encoded.extend_from_slice(x);
    encoded.extend_from_slice(y);
    VerifyingKey::from_sec1_bytes(&encoded).map_err(|_| "公钥不在曲线上".to_owned())
}

fn now_rfc3339() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    super::rfc3339_from_unix(seconds)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CborKey {
    Int(i64),
    Text(String),
}

#[derive(Debug, Clone)]
enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array,
    Map(Vec<(CborKey, Cbor)>),
    Bool,
    Null,
}

impl Cbor {
    fn get_int(&self, key: i64) -> Option<&Cbor> {
        self.get(&CborKey::Int(key))
    }

    fn get_text(&self, key: &str) -> Option<&Cbor> {
        self.get(&CborKey::Text(key.to_owned()))
    }

    fn get(&self, key: &CborKey) -> Option<&Cbor> {
        match self {
            Cbor::Map(entries) => entries
                .iter()
                .rev()
                .find(|(candidate, _)| candidate == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Cbor::Int(value) => Some(*value),
            _ => None,
        }
    }

    fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Cbor::Bytes(value) => Some(value),
            _ => None,
        }
    }
}

fn cbor_decode(data: &[u8]) -> Result<(Cbor, usize), String> {
    cbor_item(data, 0, 0)
}

fn cbor_item(data: &[u8], pos: usize, depth: usize) -> Result<(Cbor, usize), String> {
    if depth > CBOR_MAX_DEPTH || pos >= data.len() {
        return Err("CBOR 数据无效".into());
    }
    let header = data[pos];
    let major = header >> 5;
    let info = header & 0x1f;
    let (argument, extra) = cbor_argument(data, pos + 1, info)?;
    let mut next = pos + 1 + extra;
    match major {
        0 => {
            if argument > 1 << 62 {
                return Err("CBOR 数据无效".into());
            }
            Ok((Cbor::Int(argument as i64), next))
        }
        1 => {
            if argument > 1 << 62 {
                return Err("CBOR 数据无效".into());
            }
            Ok((Cbor::Int(-1 - argument as i64), next))
        }
        2 | 3 => {
            let length = usize::try_from(argument).map_err(|_| "CBOR 数据无效".to_owned())?;
            if length > data.len() - next {
                return Err("CBOR 数据无效".into());
            }
            let bytes = data[next..next + length].to_vec();
            next += length;
            if major == 2 {
                Ok((Cbor::Bytes(bytes), next))
            } else {
                Ok((
                    Cbor::Text(String::from_utf8(bytes).map_err(|_| "CBOR 数据无效".to_owned())?),
                    next,
                ))
            }
        }
        4 => {
            if argument > CBOR_MAX_ITEMS {
                return Err("CBOR 数据无效".into());
            }
            for _ in 0..argument {
                let (_, consumed) = cbor_item(data, next, depth + 1)?;
                next = consumed;
            }
            Ok((Cbor::Array, next))
        }
        5 => {
            if argument > CBOR_MAX_ITEMS {
                return Err("CBOR 数据无效".into());
            }
            let mut entries: Vec<(CborKey, Cbor)> = Vec::with_capacity(argument as usize);
            for _ in 0..argument {
                let (key, consumed) = cbor_item(data, next, depth + 1)?;
                let key = match key {
                    Cbor::Int(value) => CborKey::Int(value),
                    Cbor::Text(value) => CborKey::Text(value),
                    _ => return Err("CBOR 数据无效".into()),
                };
                let (value, consumed_value) = cbor_item(data, consumed, depth + 1)?;
                entries.retain(|(existing, _)| *existing != key);
                entries.push((key, value));
                next = consumed_value;
            }
            Ok((Cbor::Map(entries), next))
        }
        7 => match info {
            20 | 21 => Ok((Cbor::Bool, next)),
            22 => Ok((Cbor::Null, next)),
            _ => Err("CBOR 数据无效".into()),
        },
        _ => Err("CBOR 数据无效".into()),
    }
}

fn cbor_argument(data: &[u8], pos: usize, info: u8) -> Result<(u64, usize), String> {
    match info {
        0..=23 => Ok((info as u64, 0)),
        24 => Ok((read_be(data, pos, 1)?, 1)),
        25 => Ok((read_be(data, pos, 2)?, 2)),
        26 => Ok((read_be(data, pos, 4)?, 4)),
        27 => Ok((read_be(data, pos, 8)?, 8)),
        _ => Err("CBOR 数据无效".into()),
    }
}

fn read_be(data: &[u8], pos: usize, length: usize) -> Result<u64, String> {
    let slice = data
        .get(pos..pos + length)
        .ok_or_else(|| "CBOR 数据无效".to_owned())?;
    Ok(slice
        .iter()
        .fold(0u64, |value, byte| (value << 8) | *byte as u64))
}

#[cfg(feature = "test-support")]
pub mod test_support {
    use super::{rp_id, FLAG_ATTESTED, FLAG_USER_PRESENT, FLAG_USER_VERIFIED};
    use gately_core::crypto::{base64url_encode, sha256};
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{Signature, SigningKey};
    use serde_json::{json, Value};

    pub struct SoftKey {
        signing: SigningKey,
        pub credential_id: Vec<u8>,
        pub x: Vec<u8>,
        pub y: Vec<u8>,
    }

    impl SoftKey {
        pub fn new() -> Self {
            let signing = SigningKey::random(&mut rand_core::OsRng);
            let point = signing.verifying_key().to_encoded_point(false);
            let mut credential_id = vec![0u8; 16];
            getrandom::getrandom(&mut credential_id).expect("system random source unavailable");
            Self {
                signing,
                credential_id,
                x: point.x().unwrap().to_vec(),
                y: point.y().unwrap().to_vec(),
            }
        }

        pub fn stored(&self, id: &str, name: &str, sign_count: u64) -> Value {
            json!({
                "id": base64url_encode(&self.credential_id),
                "name": name,
                "rpId": id,
                "x": base64url_encode(&self.x),
                "y": base64url_encode(&self.y),
                "signCount": sign_count,
            })
        }

        pub fn registration(&self, challenge: &str, origin: &str, host: &str) -> Value {
            let client = client_data("webauthn.create", challenge, origin);
            let auth = auth_data(
                &rp_id(host),
                FLAG_USER_PRESENT | FLAG_USER_VERIFIED | FLAG_ATTESTED,
                0,
                Some((&self.credential_id, &self.x, &self.y)),
            );
            let cose = cbor_map(vec![
                (cbor_int(1), cbor_int(2)),
                (cbor_int(3), cbor_int(-7)),
                (cbor_int(-1), cbor_int(1)),
                (cbor_int(-2), cbor_bytes(&self.x)),
                (cbor_int(-3), cbor_bytes(&self.y)),
            ]);
            registration_with_id(
                &base64url_encode(&self.credential_id),
                &client,
                &cbor_map(vec![
                    (cbor_text("fmt"), cbor_text("none")),
                    (cbor_text("attStmt"), cbor_map(vec![])),
                    (cbor_text("authData"), cbor_bytes(&auth)),
                    (cbor_text("coseKey"), cose),
                ]),
            )
        }

        pub fn assertion(
            &self,
            challenge: &str,
            origin: &str,
            host: &str,
            sign_count: u32,
        ) -> Value {
            let client = client_data("webauthn.get", challenge, origin);
            let auth = auth_data(
                &rp_id(host),
                FLAG_USER_PRESENT | FLAG_USER_VERIFIED,
                sign_count,
                None,
            );
            let signature = self.sign_assertion(&auth, &client);
            assertion_from_parts(
                &base64url_encode(&self.credential_id),
                &client,
                &auth,
                &signature,
            )
        }

        pub fn sign_assertion(&self, auth: &[u8], client: &[u8]) -> Vec<u8> {
            let mut signed = auth.to_vec();
            signed.extend_from_slice(&sha256(client));
            let signature: Signature = self.signing.sign(&signed);
            signature.to_der().as_bytes().to_vec()
        }
    }

    impl Default for SoftKey {
        fn default() -> Self {
            Self::new()
        }
    }

    pub fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
        json!({"type": kind, "challenge": challenge, "origin": origin})
            .to_string()
            .into_bytes()
    }

    pub fn auth_data(
        id: &str,
        flags: u8,
        sign_count: u32,
        credential: Option<(&[u8], &[u8], &[u8])>,
    ) -> Vec<u8> {
        let mut out = sha256(id.as_bytes()).to_vec();
        out.push(flags);
        out.extend_from_slice(&sign_count.to_be_bytes());
        if let Some((credential_id, x, y)) = credential {
            out.extend_from_slice(&[0u8; 16]);
            out.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
            out.extend_from_slice(credential_id);
            out.extend_from_slice(&cbor_map(vec![
                (cbor_int(1), cbor_int(2)),
                (cbor_int(3), cbor_int(-7)),
                (cbor_int(-1), cbor_int(1)),
                (cbor_int(-2), cbor_bytes(x)),
                (cbor_int(-3), cbor_bytes(y)),
            ]));
        }
        out
    }

    pub fn registration_from_parts(client: &[u8], attestation: &[u8]) -> Value {
        registration_with_id("test-credential", client, attestation)
    }

    pub fn registration_with_id(id: &str, client: &[u8], attestation: &[u8]) -> Value {
        json!({
            "id": id,
            "type": "public-key",
            "response": {
                "clientDataJSON": base64url_encode(client),
                "attestationObject": base64url_encode(attestation),
            },
        })
    }

    pub fn assertion_from_parts(id: &str, client: &[u8], auth: &[u8], signature: &[u8]) -> Value {
        json!({
            "id": id,
            "type": "public-key",
            "response": {
                "clientDataJSON": base64url_encode(client),
                "authenticatorData": base64url_encode(auth),
                "signature": base64url_encode(signature),
            },
        })
    }

    pub fn cbor_map(entries: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<u8> {
        let mut out = cbor_head(5, entries.len() as u64);
        for (key, value) in entries {
            out.extend_from_slice(&key);
            out.extend_from_slice(&value);
        }
        out
    }

    pub fn cbor_int(value: i64) -> Vec<u8> {
        if value >= 0 {
            cbor_head(0, value as u64)
        } else {
            cbor_head(1, (-1 - value) as u64)
        }
    }

    pub fn cbor_bytes(value: &[u8]) -> Vec<u8> {
        let mut out = cbor_head(2, value.len() as u64);
        out.extend_from_slice(value);
        out
    }

    pub fn cbor_text(value: &str) -> Vec<u8> {
        let bytes = value.as_bytes();
        let mut out = cbor_head(3, bytes.len() as u64);
        out.extend_from_slice(bytes);
        out
    }

    fn cbor_head(major: u8, argument: u64) -> Vec<u8> {
        let prefix = major << 5;
        if argument < 24 {
            vec![prefix | argument as u8]
        } else if argument <= u8::MAX as u64 {
            vec![prefix | 24, argument as u8]
        } else if argument <= u16::MAX as u64 {
            vec![prefix | 25, (argument >> 8) as u8, argument as u8]
        } else if argument <= u32::MAX as u64 {
            vec![
                prefix | 26,
                (argument >> 24) as u8,
                (argument >> 16) as u8,
                (argument >> 8) as u8,
                argument as u8,
            ]
        } else {
            let mut out = vec![prefix | 27];
            out.extend_from_slice(&argument.to_be_bytes());
            out
        }
    }
}

#[cfg(all(test, feature = "test-support"))]
mod tests {
    use super::test_support::{
        assertion_from_parts, auth_data, cbor_bytes, cbor_int, cbor_map, cbor_text, client_data,
        registration_from_parts, SoftKey,
    };
    use super::{
        cbor_decode, new_challenge, parse_registration, rp_id, verify_assertion, FLAG_ATTESTED,
        FLAG_USER_PRESENT, FLAG_USER_VERIFIED,
    };
    use gately_core::crypto::{base64url_decode, base64url_encode};
    use serde_json::json;

    const HOST: &str = "example.com:8443";
    const ORIGIN: &str = "https://example.com:8443";

    #[test]
    fn challenge_and_rp_id_match_go_boundaries() {
        let first = new_challenge();
        assert_ne!(first, new_challenge());
        assert_eq!(base64url_decode(&first).unwrap().len(), 32);
        assert_eq!(rp_id("A.com:8080"), "a.com");
        assert_eq!(rp_id("[::1]:16680"), "::1");
        assert_eq!(rp_id("example.com"), "example.com");
    }

    #[test]
    fn registration_and_assertion_round_trip() {
        let key = SoftKey::new();
        let challenge = new_challenge();
        let mut registration = key.registration(&challenge, ORIGIN, HOST);
        let encoded = registration["response"]["clientDataJSON"]
            .as_str()
            .unwrap()
            .to_owned();
        registration["response"]["clientDataJSON"] = json!(format!("{encoded}="));

        let credential = parse_registration(&registration, &challenge, HOST, "通勤钥匙").unwrap();
        assert_eq!(credential["name"], "通勤钥匙");
        assert_eq!(credential["rpId"], "example.com");
        assert_eq!(credential["signCount"], 0);
        assert!(!credential["createdAt"].as_str().unwrap().is_empty());

        let challenge = new_challenge();
        let assertion = key.assertion(&challenge, ORIGIN, HOST, 1);
        assert_eq!(
            verify_assertion(&credential, &assertion, &challenge, HOST).unwrap(),
            1
        );

        let advanced = key.assertion(&challenge, ORIGIN, HOST, 2);
        assert_eq!(
            verify_assertion(&credential, &advanced, &challenge, HOST).unwrap(),
            2
        );
    }

    #[test]
    fn assertion_rejects_wrong_challenge_origin_rp_id_and_replay() {
        let key = SoftKey::new();
        let challenge = new_challenge();
        let credential = parse_registration(
            &key.registration(&challenge, ORIGIN, HOST),
            &challenge,
            HOST,
            "k",
        )
        .unwrap();
        let login_challenge = new_challenge();
        let assertion = key.assertion(&login_challenge, ORIGIN, HOST, 1);

        let wrong = key.assertion("other", ORIGIN, HOST, 1);
        assert_eq!(
            verify_assertion(&credential, &wrong, &login_challenge, HOST).unwrap_err(),
            "挑战不匹配或已过期"
        );
        let wrong_origin = key.assertion(&login_challenge, "https://evil.example:8443", HOST, 1);
        assert_eq!(
            verify_assertion(&credential, &wrong_origin, &login_challenge, HOST).unwrap_err(),
            "来源与当前访问地址不一致"
        );
        let other_client = client_data("webauthn.get", &login_challenge, "https://other.com:8443");
        let other_auth = auth_data(
            "example.com",
            FLAG_USER_PRESENT | FLAG_USER_VERIFIED,
            1,
            None,
        );
        let other_signature = key.sign_assertion(&other_auth, &other_client);
        let other_assertion = assertion_from_parts(
            &base64url_encode(&key.credential_id),
            &other_client,
            &other_auth,
            &other_signature,
        );
        assert_eq!(
            verify_assertion(
                &credential,
                &other_assertion,
                &login_challenge,
                "other.com:8443"
            )
            .unwrap_err(),
            "RP ID 不匹配"
        );

        let replayed = json!({
            "id": assertion["id"],
            "type": "public-key",
            "response": assertion["response"],
        });
        let stored_replayed = json!({
            "id": credential["id"],
            "x": credential["x"],
            "y": credential["y"],
            "signCount": 4,
        });
        assert_eq!(
            verify_assertion(&stored_replayed, &replayed, &login_challenge, HOST).unwrap_err(),
            "签名计数未递增，凭据可能被克隆"
        );
    }

    #[test]
    fn assertion_requires_user_verification_and_valid_signature() {
        let key = SoftKey::new();
        let challenge = new_challenge();
        let credential = parse_registration(
            &key.registration(&challenge, ORIGIN, HOST),
            &challenge,
            HOST,
            "k",
        )
        .unwrap();
        let login_challenge = new_challenge();
        let client = client_data("webauthn.get", &login_challenge, ORIGIN);
        let auth = auth_data("example.com", FLAG_USER_PRESENT, 1, None);
        let signature = key.sign_assertion(&auth, &client);
        let no_uv = assertion_from_parts(
            &base64url_encode(&key.credential_id),
            &client,
            &auth,
            &signature,
        );
        assert_eq!(
            verify_assertion(&credential, &no_uv, &login_challenge, HOST).unwrap_err(),
            "缺少用户验证（指纹、面容或 PIN）"
        );

        let auth = auth_data(
            "example.com",
            FLAG_USER_PRESENT | FLAG_USER_VERIFIED,
            1,
            None,
        );
        let mut signature = key.sign_assertion(&auth, &client);
        let last = signature.last_mut().unwrap();
        *last ^= 0x01;
        let tampered = assertion_from_parts(
            &base64url_encode(&key.credential_id),
            &client,
            &auth,
            &signature,
        );
        assert_eq!(
            verify_assertion(&credential, &tampered, &login_challenge, HOST).unwrap_err(),
            "签名校验失败"
        );
    }

    #[test]
    fn malformed_cbor_and_cose_keys_are_rejected() {
        assert!(cbor_decode(&[0x5f]).is_err());
        assert!(cbor_decode(&[0xc0, 0x01]).is_err());

        let key = SoftKey::new();
        let challenge = new_challenge();
        let client = client_data("webauthn.create", &challenge, ORIGIN);
        let broken = registration_from_parts(&client, &[0xa1]);
        assert_eq!(
            parse_registration(&broken, &challenge, HOST, "k").unwrap_err(),
            "attestationObject 无法解析"
        );

        let mut registration = key.registration(&challenge, ORIGIN, HOST);
        registration["type"] = json!("other");
        assert_eq!(
            parse_registration(&registration, &challenge, HOST, "k").unwrap_err(),
            "凭据类型无效"
        );

        let empty_cose = cbor_map(vec![]);
        let valid_cose = cbor_map(vec![
            (cbor_int(1), cbor_int(2)),
            (cbor_int(3), cbor_int(-7)),
            (cbor_int(-1), cbor_int(1)),
            (cbor_int(-2), cbor_bytes(&key.x)),
            (cbor_int(-3), cbor_bytes(&key.y)),
        ]);
        let mut broken_key = auth_data(
            "example.com",
            FLAG_ATTESTED | FLAG_USER_PRESENT | FLAG_USER_VERIFIED,
            0,
            Some((&key.credential_id, &key.x, &key.y)),
        );
        assert!(broken_key.ends_with(&valid_cose));
        broken_key.truncate(broken_key.len() - valid_cose.len());
        broken_key.extend_from_slice(&empty_cose);
        let broken_registration = registration_from_parts(
            &client,
            &cbor_map(vec![(cbor_text("authData"), cbor_bytes(&broken_key))]),
        );
        assert_eq!(
            parse_registration(&broken_registration, &challenge, HOST, "k").unwrap_err(),
            "仅支持 EC2 公钥"
        );
    }
}
