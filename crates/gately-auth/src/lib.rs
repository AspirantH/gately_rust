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

#[cfg(test)]
mod tests {
    use super::{is_default_or_weak, password_strength, Role, SessionPayload};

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
}
