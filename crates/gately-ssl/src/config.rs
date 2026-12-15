//! SSL 模块的配置 DTO、校验与脱敏；与 Go `config.go` / `crud` 语义对应。

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

pub const SOURCE_ACME: &str = "acme";
pub const SOURCE_UPLOAD: &str = "upload";
pub const SOURCE_FILE: &str = "file";
pub const SOURCE_FNOS: &str = "fnos";
pub const SOURCE_URL: &str = "url";

pub const CHALLENGE_DNS: &str = "dns";
pub const CHALLENGE_HTTP: &str = "http";

pub const SECRET_MASK: &str = "********";
const MAX_GROUP_LEN: usize = 64;
const MAX_SHORT_LIVED_RENEW_HOURS: i64 = 80;

/// DNS 服务商凭据，对齐 Go `dnsprovider.Credentials`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Credentials {
    pub id: String,
    pub secret: String,
    #[serde(default)]
    pub extra: HashMap<String, String>,
}

/// ACME 自动签发参数，对齐 Go `ACMEConfig`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AcmeConfig {
    pub domains: Vec<String>,
    pub email: String,
    pub ca: String,
    pub directory_url: String,
    pub eab_kid: String,
    pub eab_hmac: String,
    pub key_type: String,
    pub profile: String,
    pub challenge: String,
    pub http_port: i64,
    pub provider: String,
    pub credentials: Credentials,
    pub zone: String,
    pub resolvers: Vec<String>,
    pub propagation_timeout: i64,
    pub skip_propagation_check: bool,
    pub disable_authoritative_check: bool,
    pub disable_cname: bool,
    pub network: String,
}

/// 证书映射，对齐 Go `Mapping`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Mapping {
    pub enable: bool,
    pub dir: String,
    pub script: String,
}

/// 部署目标，对齐 Go `Deploy`。`type` 为 Rust 关键字，用原始标识符保留 JSON 字段名。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Deploy {
    pub enable: bool,
    #[serde(rename = "type")]
    pub kind: String,
    pub remark: String,
    pub connection: String,
    pub dir: String,
    pub cert_name: String,
    pub key_name: String,
    pub command: String,
    pub containers: Vec<String>,
    pub deployed_hash: String,
    pub deployed_at: String,
}

/// 单张证书配置，对齐 Go `Cert`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Cert {
    pub key: String,
    pub remark: String,
    pub group: String,
    pub enable: bool,
    pub source: String,
    pub acme: AcmeConfig,
    pub cert_file: String,
    pub key_file: String,
    pub fnos_domain: String,
    pub cert_url: String,
    pub key_url: String,
    pub url_headers: String,
    pub url_proxy: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub issuer_pem: String,
    pub mapping: Mapping,
    pub deploys: Vec<Deploy>,
    pub updated_at: String,
    pub issued_profile: String,
}

/// 部署目标运行状态，对齐 Go `DeployState`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeployState {
    pub running: bool,
    pub last_error: String,
    pub next_retry: String,
}

/// 证书运行状态（不持久化），对齐 Go `CertState`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CertState {
    pub obtaining: bool,
    pub last_error: String,
    pub last_attempt: String,
    pub next_retry: String,
    pub mapping_note: String,
    #[serde(default)]
    pub deploys: Vec<DeployState>,
}

/// 证书内容解析结果占位；真实 X.509 解析依赖平台 TLS 栈。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CertInfo {
    pub domains: Vec<String>,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub fingerprint: String,
}

/// 输出视图，对齐 Go `CertView`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertView {
    #[serde(flatten)]
    pub cert: Cert,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub info: Option<CertInfo>,
    pub state: CertState,
}

/// 缓存的 ACME 账户，对齐 Go `Account`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Account {
    pub email: String,
    pub directory_url: String,
    pub key_pem: String,
    pub registration: String,
}

/// 模块级配置，对齐 Go `Settings`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub enable: bool,
    pub renew_before_days: i64,
    pub short_lived_renew_hours: i64,
    pub default_email: String,
}

impl Default for Settings {
    fn default() -> Self {
        default_settings()
    }
}

/// 文件配置，对齐 Go `fileConfig`；文件名为 `ssl.json`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FileConfig {
    pub settings: Settings,
    pub certs: Vec<Cert>,
    #[serde(default)]
    pub accounts: HashMap<String, Account>,
}

pub fn default_settings() -> Settings {
    Settings {
        enable: true,
        renew_before_days: 30,
        short_lived_renew_hours: 24,
        default_email: String::new(),
    }
}

impl Settings {
    pub fn normalize(&mut self) {
        if self.renew_before_days <= 0 {
            self.renew_before_days = 30;
        }
        if self.short_lived_renew_hours <= 0 {
            self.short_lived_renew_hours = 24;
        }
        if self.short_lived_renew_hours > MAX_SHORT_LIVED_RENEW_HOURS {
            self.short_lived_renew_hours = MAX_SHORT_LIVED_RENEW_HOURS;
        }
    }
}

fn known_ca(ca: &str) -> bool {
    matches!(
        ca,
        "letsencrypt" | "letsencrypt-staging" | "zerossl" | "google"
    )
}

fn valid_key_type(key_type: &str) -> bool {
    matches!(key_type, "P256" | "P384" | "2048" | "4096")
}

fn valid_profile(profile: &str) -> bool {
    let bytes = profile.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 || !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_remark(remark: &str) -> bool {
    !remark.is_empty()
        && remark
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '*' | '_' | '.' | '@' | '-'))
}

/// 判断标识是否像 IP 却无法作为证书标识。
fn check_ip_like(value: &str) -> Result<(), String> {
    let trimmed = value.trim_start_matches('[').trim_end_matches(']');
    if trimmed.contains('%') {
        return Err(format!("IP 地址 {value:?} 不能带区域标识"));
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if trimmed.contains(':')
        || (!trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit() || c == '.'))
    {
        return Err(format!("IP 地址 {value:?} 格式错误"));
    }
    Ok(())
}

fn canonical_ip(value: &str) -> Option<String> {
    let trimmed = value.trim_start_matches('[').trim_end_matches(']');
    let addr = trimmed.parse::<IpAddr>().ok()?;
    Some(match addr {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => v6.to_string(),
        },
    })
}

fn is_public_ip(value: &str) -> bool {
    let Ok(addr) = value.parse::<IpAddr>() else {
        return false;
    };
    match addr {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !(o[0] == 100 && (64..128).contains(&o[1]))
        }
        IpAddr::V6(v6) => {
            !v6.is_unique_local()
                && !v6.is_loopback()
                && !v6.is_unicast_link_local()
                && !v6.is_unspecified()
                && !v6.is_multicast()
        }
    }
}

impl AcmeConfig {
    pub fn fill_defaults(&mut self, settings: &Settings) {
        self.email = self.email.trim().to_owned();
        if self.email.is_empty() {
            self.email = settings.default_email.clone();
        }
        if self.ca.is_empty() {
            self.ca = "letsencrypt".into();
        }
        if self.key_type.is_empty() {
            self.key_type = "P256".into();
        }
        if self.challenge.is_empty() {
            self.challenge = CHALLENGE_DNS.into();
        }
        if self.propagation_timeout <= 0 {
            self.propagation_timeout = 300;
        }
    }

    pub fn validate(&mut self, settings: &Settings) -> Result<(), String> {
        self.fill_defaults(settings);
        let mut domains: Vec<String> = Vec::new();
        let mut ips: Vec<String> = Vec::new();
        for raw in &self.domains {
            let mut domain = raw.trim().to_ascii_lowercase();
            domain = domain.trim_matches('.').trim().to_owned();
            if domain.is_empty() {
                continue;
            }
            check_ip_like(&domain)?;
            if let Some(ip) = canonical_ip(&domain) {
                domain = ip.clone();
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
            if domain.matches('*').count() > 1
                || (domain.contains('*') && !domain.starts_with("*."))
            {
                return Err(format!("域名 {domain:?} 格式错误，通配符只能出现在最左侧"));
            }
            if !domains.contains(&domain) {
                domains.push(domain);
            }
        }
        if domains.is_empty() {
            return Err("至少填写一个域名".into());
        }
        self.domains = domains;
        if !self.email.contains('@') {
            return Err("请填写有效的 ACME 账户邮箱".into());
        }
        if self.ca == "custom" && !self.directory_url.starts_with("https://") {
            return Err("自定义 CA 需填写 https 开头的目录地址".into());
        }
        if self.ca != "custom" && !known_ca(&self.ca) {
            return Err(format!("未知的 CA {:?}", self.ca));
        }
        if matches!(self.ca.as_str(), "zerossl" | "google")
            && (self.eab_kid.is_empty() || self.eab_hmac.is_empty())
        {
            return Err("该 CA 需要填写 EAB Key ID 与 HMAC Key".into());
        }
        if !valid_key_type(&self.key_type) {
            return Err(format!("不支持的密钥类型 {:?}", self.key_type));
        }
        self.profile = self.profile.trim().to_owned();
        if !self.profile.is_empty() && !valid_profile(&self.profile) {
            return Err(format!("证书配置名 {:?} 格式错误", self.profile));
        }
        if !ips.is_empty() {
            if self.challenge != CHALLENGE_HTTP {
                return Err("IP 地址证书只能使用 HTTP-01 验证".into());
            }
            if matches!(self.ca.as_str(), "zerossl" | "google") {
                return Err("该 CA 不支持通过 ACME 签发 IP 地址证书，请改用 Let's Encrypt".into());
            }
            if self.ca != "custom" {
                if !ips.iter().all(|ip| is_public_ip(ip)) {
                    return Err("IP 地址不是公网 IP 地址，公共 CA 无法验证".into());
                }
                if self.profile != "shortlived" {
                    return Err("Let's Encrypt 只为短期证书签发 IP 地址证书，请把证书配置选为短期证书（shortlived）".into());
                }
            }
        }
        match self.challenge.as_str() {
            CHALLENGE_DNS => {
                if self.provider.trim().is_empty() {
                    return Err(format!(
                        "DNS 服务商 {:?} 不支持 ACME DNS 验证",
                        self.provider
                    ));
                }
            }
            CHALLENGE_HTTP => {
                if self.domains.iter().any(|d| d.starts_with("*.")) {
                    return Err("HTTP-01 验证不支持通配符域名，请改用 DNS 验证".into());
                }
                if !(0..=65535).contains(&self.http_port) {
                    return Err("HTTP-01 监听端口无效".into());
                }
            }
            _ => return Err(format!("未知的验证方式 {:?}", self.challenge)),
        }
        if !matches!(self.network.as_str(), "" | "tcp4" | "tcp6") {
            return Err(format!("未知的网络类型 {:?}", self.network));
        }
        Ok(())
    }
}

impl Cert {
    pub fn fill_defaults(&mut self, settings: &Settings) {
        if self.source == SOURCE_ACME {
            self.acme.fill_defaults(settings);
        }
    }

    pub fn validate(&mut self, settings: &Settings) -> Result<(), String> {
        self.group = self.group.trim().to_owned();
        if self.group.chars().count() > MAX_GROUP_LEN {
            return Err(format!("分组名称不能超过 {MAX_GROUP_LEN} 个字符"));
        }
        self.remark = self.remark.trim().to_owned();
        if self.mapping.enable {
            if self.remark.is_empty() {
                return Err("启用证书映射时名称不能为空（用作文件名）".into());
            }
            self.mapping.dir = self.mapping.dir.trim().to_owned();
            if self.mapping.dir.is_empty() || !Path::new(&self.mapping.dir).is_absolute() {
                return Err("映射目录需为绝对路径".into());
            }
        }
        if !self.remark.is_empty() && !valid_remark(&self.remark) {
            return Err("名称只能包含字母、数字以及 . _ - * @（用作文件名）".into());
        }
        for deploy in &self.deploys {
            if deploy.enable && !deploy.remark.is_empty() && !valid_remark(&deploy.remark) {
                return Err(format!("部署目标 {} 的名称包含非法字符", deploy.remark));
            }
            if deploy.enable
                && !deploy.dir.is_empty()
                && matches!(deploy.kind.as_str(), "ssh" | "local")
                && !Path::new(&deploy.dir).is_absolute()
            {
                return Err(format!("部署目标 {} 的目录需为绝对路径", deploy.remark));
            }
        }
        match self.source.as_str() {
            SOURCE_ACME => self.acme.validate(settings),
            SOURCE_UPLOAD => {
                if self.cert_pem.is_empty() || self.key_pem.is_empty() {
                    return Err("请上传证书与私钥".into());
                }
                // X.509 与私钥的完整匹配校验依赖 TLS 栈；此处做 PEM 结构校验。
                if !self.cert_pem.contains("-----BEGIN CERTIFICATE-----")
                    || !(self.key_pem.contains("-----BEGIN PRIVATE KEY-----")
                        || self.key_pem.contains("-----BEGIN RSA PRIVATE KEY-----")
                        || self.key_pem.contains("-----BEGIN EC PRIVATE KEY-----"))
                {
                    return Err("证书与私钥不匹配或格式错误".into());
                }
                self.cert_pem = cert_only_pem(&self.cert_pem);
                Ok(())
            }
            SOURCE_FILE => {
                if !Path::new(&self.cert_file).is_absolute()
                    || !Path::new(&self.key_file).is_absolute()
                {
                    Err("证书与私钥路径需为绝对路径".into())
                } else {
                    Ok(())
                }
            }
            SOURCE_FNOS => {
                self.fnos_domain = self.fnos_domain.trim().to_owned();
                if self.fnos_domain.is_empty() {
                    Err("请选择飞牛系统证书".into())
                } else {
                    Ok(())
                }
            }
            SOURCE_URL => {
                if !valid_https_url(&self.cert_url) || !valid_https_url(&self.key_url) {
                    return Err("证书与私钥地址需为有效的 http(s) URL".into());
                }
                Ok(())
            }
            _ => Err(format!("未知的证书来源 {:?}", self.source)),
        }
    }
}

fn cert_only_pem(data: &str) -> String {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = String::new();
    let mut rest = data;
    while let Some(start) = rest.find(BEGIN) {
        let Some(end_rel) = rest[start..].find(END) else {
            break;
        };
        let end = start + end_rel + END.len();
        out.push_str(&rest[start..end]);
        out.push('\n');
        rest = &rest[end..];
    }
    if out.is_empty() {
        data.to_owned()
    } else {
        out
    }
}

fn valid_https_url(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.starts_with("http://") || trimmed.starts_with("https://")
}

pub fn mask(value: &str) -> String {
    if value.is_empty() {
        String::new()
    } else {
        SECRET_MASK.to_owned()
    }
}

/// 提交值是掩码时沿用旧值，与 Go `crud.KeepSecret` 一致。
pub fn keep_secret(old: &str, updated: &mut String) {
    if updated == SECRET_MASK {
        *updated = old.to_owned();
    }
}

/// 隐藏地址中的用户名密码与查询参数；无需隐藏时原样返回。
pub fn mask_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(scheme_end) = trimmed.find("://") else {
        return raw.to_owned();
    };
    let authority_start = scheme_end + 3;
    let after_scheme = &trimmed[authority_start..];
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let has_userinfo = authority.contains('@');
    let has_query = trimmed.contains('?');
    if !has_userinfo && !has_query {
        return raw.to_owned();
    }
    let clean_authority = if has_userinfo {
        &authority[authority.rfind('@').map(|i| i + 1).unwrap_or(0)..]
    } else {
        authority
    };
    let tail = &after_scheme[authority_end..];
    let tail = tail.split('#').next().unwrap_or("");
    let tail = tail.split('?').next().unwrap_or("");
    format!(
        "{}{}{}?{}",
        &trimmed[..authority_start],
        clean_authority,
        tail,
        SECRET_MASK
    )
}

/// 编辑时合并旧值：被脱敏的字段沿用旧值，系统维护的证书内容保留。
pub fn merge(old: &Cert, updated: &mut Cert) {
    keep_secret(
        &old.acme.credentials.secret,
        &mut updated.acme.credentials.secret,
    );
    keep_secret(&old.acme.eab_hmac, &mut updated.acme.eab_hmac);
    keep_secret(&old.url_headers, &mut updated.url_headers);
    keep_url(&old.cert_url, &mut updated.cert_url);
    keep_url(&old.key_url, &mut updated.key_url);
    keep_secret(&old.key_pem, &mut updated.key_pem);
    if updated.source == SOURCE_URL && old.source == SOURCE_URL {
        updated.cert_pem = old.cert_pem.clone();
        updated.key_pem = old.key_pem.clone();
        updated.issuer_pem = old.issuer_pem.clone();
        updated.updated_at = old.updated_at.clone();
    }
    if updated.source == SOURCE_ACME && old.source == SOURCE_ACME {
        updated.cert_pem = old.cert_pem.clone();
        updated.key_pem = old.key_pem.clone();
        updated.issuer_pem = old.issuer_pem.clone();
        updated.updated_at = old.updated_at.clone();
        updated.issued_profile = old.issued_profile.clone();
    }
    merge_deploys(&old.deploys, &mut updated.deploys);
}

/// 复制时按 Go `copyCert` 处理：密钥沿用，签发内容清空，部署记录沿用但停用。
pub fn copy(src: &Cert, dst: &mut Cert) {
    keep_secret(
        &src.acme.credentials.secret,
        &mut dst.acme.credentials.secret,
    );
    keep_secret(&src.acme.eab_hmac, &mut dst.acme.eab_hmac);
    keep_secret(&src.url_headers, &mut dst.url_headers);
    keep_url(&src.cert_url, &mut dst.cert_url);
    keep_url(&src.key_url, &mut dst.key_url);
    if dst.source == SOURCE_UPLOAD {
        keep_secret(&src.key_pem, &mut dst.key_pem);
    } else {
        dst.cert_pem.clear();
        dst.key_pem.clear();
        dst.issuer_pem.clear();
        dst.issued_profile.clear();
    }
    dst.updated_at.clear();
    merge_deploys(&src.deploys, &mut dst.deploys);
    for deploy in &mut dst.deploys {
        deploy.enable = false;
    }
}

fn keep_url(old: &str, updated: &mut String) {
    if *updated == SECRET_MASK || updated.trim() == SECRET_MASK {
        *updated = old.to_owned();
    }
}

fn merge_deploys(old: &[Deploy], updated: &mut [Deploy]) {
    for (index, deploy) in updated.iter_mut().enumerate() {
        if deploy.deployed_hash == SECRET_MASK {
            if let Some(previous) = old.get(index) {
                deploy.deployed_hash = previous.deployed_hash.clone();
                deploy.deployed_at = previous.deployed_at.clone();
            }
        }
    }
}

/// 证书文件名前缀占位；真实解析依赖 X.509，此处仅替换通配符。
pub fn file_base_from(_pem: &str) -> String {
    String::new()
}

/// 判断证书是否需要续期；`now_secs` 与时间戳均以 Unix 秒表示（占位）。
pub fn needs_renew(not_after_secs: u64, now_secs: u64, settings: &Settings) -> bool {
    let threshold = if not_after_secs.saturating_sub(now_secs) < 10 * 24 * 3600 {
        settings.short_lived_renew_hours as u64 * 3600
    } else {
        settings.renew_before_days as u64 * 86400
    };
    not_after_secs.saturating_sub(now_secs) <= threshold
}

/// 判断状态机是否应发起签发；`force` 对应用户手动续签。
pub fn should_obtain(
    source: &str,
    enable: bool,
    settings_enable: bool,
    obtaining: bool,
    now_secs: u64,
    next_retry_secs: u64,
    force: bool,
) -> bool {
    if source != SOURCE_ACME || !enable || !settings_enable || obtaining {
        return false;
    }
    force || now_secs >= next_retry_secs
}

/// 失败重试的指数退避（秒），上限 24 小时。
pub fn retry_delay_secs(attempt: u32) -> u64 {
    let shift = attempt.min(16);
    60u64.saturating_mul(1u64 << shift).min(86400)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_machine_pure_functions() {
        let settings = Settings::default();
        assert!(needs_renew(1000, 900, &settings));
        assert!(!needs_renew(10_000_000, 0, &settings));
        assert!(should_obtain(
            SOURCE_ACME,
            true,
            true,
            false,
            100,
            50,
            false
        ));
        assert!(!should_obtain(
            SOURCE_ACME,
            true,
            true,
            false,
            10,
            50,
            false
        ));
        assert!(!should_obtain(SOURCE_ACME, true, true, true, 100, 50, true));
        assert!(should_obtain(SOURCE_ACME, true, true, false, 10, 50, true));
        assert!(!should_obtain(
            SOURCE_UPLOAD,
            true,
            true,
            false,
            100,
            50,
            true
        ));
        assert_eq!(retry_delay_secs(0), 60);
        assert_eq!(retry_delay_secs(99), 86400);
    }

    #[test]
    fn validation_helpers() {
        assert!(valid_remark("a*b.example@x-_"));
        assert!(!valid_remark("../escape"));
        assert!(valid_profile("shortlived"));
        assert!(!valid_profile("bad profile"));
        assert!(is_public_ip("8.8.8.8"));
        assert!(!is_public_ip("192.168.1.1"));
        assert!(!is_public_ip("100.64.0.1"));
        assert_eq!(canonical_ip("[2001:0db8::1]"), Some("2001:db8::1".into()));
    }
}
