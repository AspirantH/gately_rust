use regex::Regex;
use std::sync::OnceLock;
use url::Url;

const DENIED_FLAGS: &[&str] = &[
    "--token",
    "--token-file",
    "--url",
    "--config",
    "--credentials-file",
    "--cred-file",
    "--credentials-contents",
    "--hello-world",
    "--protocol",
    "--p",
    "--edge-ip-version",
    "--loglevel",
    "--autoupdate-freq",
];

fn http_status_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^http_status:[1-5][0-9]{2}$").expect("固定的正则应能编译"))
}

fn quick_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"https://[a-z0-9-]+\.trycloudflare\.com").expect("固定的正则应能编译")
    })
}

/// 按 shell 风格拆分参数，支持单双引号与反斜杠转义。
pub fn split_args(input: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut started = false;
    for ch in input.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            started = true;
            continue;
        }
        match ch {
            '\\' => {
                escaped = true;
                started = true;
            }
            '\'' | '"' => match quote {
                Some(active) if active == ch => quote = None,
                None => quote = Some(ch),
                _ => current.push(ch),
            },
            ch if ch.is_whitespace() && quote.is_none() => {
                if started {
                    args.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            ch => {
                current.push(ch);
                started = true;
            }
        }
    }
    if escaped {
        return Err("额外参数末尾有未完成的转义".into());
    }
    if quote.is_some() {
        return Err("额外参数中的引号未闭合".into());
    }
    if started {
        args.push(current);
    }
    Ok(args)
}

fn go_flag_name(argument: &str) -> String {
    if argument.len() > 1 && argument.starts_with('-') && argument != "--" {
        format!("--{}", argument.trim_start_matches('-'))
    } else {
        argument.to_owned()
    }
}

/// 返回第一个被 Gately 管理、不允许手写的参数名。
pub fn denied_flag(args: &[String]) -> Option<String> {
    args.iter()
        .map(|argument| go_flag_name(argument))
        .find(|name| DENIED_FLAGS.contains(&name.as_str()))
}

/// 校验快速隧道的本地服务地址。
pub fn parse_local_service(value: &str) -> Option<Url> {
    let url = Url::parse(value.trim()).ok()?;
    if url.host_str().unwrap_or_default().is_empty() {
        return None;
    }
    match url.scheme() {
        "http" | "https" | "tcp" | "ssh" | "rdp" => Some(url),
        _ => None,
    }
}

/// HTTP 类服务末尾单独的 `/` 会被 cloudflared 拒绝，写回前去掉。
pub fn normalize_service(value: &str) -> String {
    let trimmed = value.trim();
    let Ok(url) = Url::parse(trimmed) else {
        return trimmed.to_owned();
    };
    if url.host_str().unwrap_or_default().is_empty()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.scheme(), "http" | "https" | "ws" | "wss")
    {
        return trimmed.to_owned();
    }
    trimmed.strip_suffix('/').unwrap_or(trimmed).to_owned()
}

pub fn validate_service(value: &str) -> Result<(), String> {
    if value == "hello_world" || value == "bastion" || http_status_re().is_match(value) {
        return Ok(());
    }
    if let Some(rest) = value
        .strip_prefix("unix+tls:")
        .or_else(|| value.strip_prefix("unix:"))
    {
        if rest.trim().is_empty() {
            return Err(format!("服务 {value} 缺少套接字路径"));
        }
        return Ok(());
    }
    let Ok(url) = Url::parse(value) else {
        return Err(format!("服务 {value} 格式不正确，示例：http://localhost:8080、ssh://localhost:22、http_status:404"));
    };
    if url.host_str().unwrap_or_default().is_empty() {
        return Err(format!("服务 {value} 格式不正确，示例：http://localhost:8080、ssh://localhost:22、http_status:404"));
    }
    match url.scheme() {
        "http" | "https" | "ws" | "wss" => {
            if !url.path().is_empty() && url.path() != "/" {
                return Err(format!(
                    "服务 {value} 不能带路径，路由规则只按路径匹配，不改写回源路径"
                ));
            }
        }
        "tcp" | "ssh" | "rdp" | "smb" => {
            if url.port().is_none() {
                return Err(format!("服务 {value} 需要填写端口"));
            }
        }
        _ => {
            return Err(format!(
                "服务 {value} 的协议不受支持，可用 http、https、tcp、ssh、rdp、smb、unix"
            ));
        }
    }
    Ok(())
}

/// 从 quick 隧道输出中提取临时公网地址。
pub fn quick_url(line: &str) -> Option<String> {
    quick_url_re()
        .find(line)
        .map(|value| value.as_str().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_quoted_arguments() {
        assert_eq!(
            split_args("--retries 10 --desc \"main tunnel\"").unwrap(),
            vec!["--retries", "10", "--desc", "main tunnel"]
        );
        assert!(split_args("--desc \"unclosed").is_err());
        assert!(split_args("abc\\").is_err());
    }

    #[test]
    fn detects_denied_flags_in_both_flag_styles() {
        assert_eq!(denied_flag(&["-token".into()]), Some("--token".into()));
        assert_eq!(denied_flag(&["--p".into()]), Some("--p".into()));
        assert_eq!(denied_flag(&["--retries".into()]), None);
    }

    #[test]
    fn validates_services_and_extracts_quick_url() {
        assert_eq!(
            normalize_service("http://localhost:8080/"),
            "http://localhost:8080"
        );
        assert!(validate_service("http_status:404").is_ok());
        assert!(validate_service("ssh://localhost").is_err());
        assert!(validate_service("ssh://localhost:22").is_ok());
        assert!(validate_service("http://localhost:8080/path").is_err());
        assert_eq!(
            quick_url("visit https://abc123.trycloudflare.com now"),
            Some("https://abc123.trycloudflare.com".into())
        );
    }
}
