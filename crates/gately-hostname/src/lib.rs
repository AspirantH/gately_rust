//! Go 版 `internal/hostname` 的域名规范化、通配规则与捕获。
//!
//! 配置中的 Host/SNI 写法统一成浏览器形式：小写、去首尾点、IPv6 标准写法、
//! 国际化域名转 punycode。通配模式支持一段内通配与整段通配。

use std::net::IpAddr;

const MAX_LEN: usize = 253;

fn parse_ip(value: &str) -> Option<IpAddr> {
    value.parse().ok()
}

fn valid_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 || bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    bytes.iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-' || *byte == b'_'
    })
}

fn encode_digit(digit: u32) -> char {
    if digit < 26 {
        (b'a' + digit as u8) as char
    } else {
        (b'0' + (digit - 26) as u8) as char
    }
}

fn adapt(mut delta: u64, num_points: u64, first_time: bool) -> u64 {
    delta = if first_time { delta / 700 } else { delta / 2 };
    delta += delta / num_points;
    let mut k = 0;
    while delta > ((36 - 1) * 26) / 2 {
        delta /= 36 - 1;
        k += 36;
    }
    k + (36 * delta) / (delta + 38)
}

/// RFC 3492 punycode 编码，不含 `xn--` 前缀。
fn punycode_encode(label: &str) -> Option<String> {
    let input: Vec<u32> = label.chars().map(|ch| ch as u32).collect();
    let basic_count = input.iter().filter(|&&cp| cp < 128).count();
    let mut out = String::new();
    for &cp in input.iter().filter(|&&cp| cp < 128) {
        out.push(char::from_u32(cp)?);
    }
    if basic_count > 0 {
        out.push('-');
    }

    let mut n = 128u64;
    let mut delta = 0u64;
    let mut bias = 72u64;
    let mut handled = basic_count;

    while handled < input.len() {
        let min = input
            .iter()
            .copied()
            .filter(|&cp| cp as u64 >= n)
            .map(|cp| cp as u64)
            .min()?;
        delta = delta.checked_add((min - n).checked_mul((handled + 1) as u64)?)?;
        n = min;
        for &cp in &input {
            let cp = cp as u64;
            if cp < n {
                delta = delta.checked_add(1)?;
            }
            if cp == n {
                let mut q = delta;
                let mut k = 36u64;
                loop {
                    let threshold = if k <= bias {
                        1
                    } else if k >= bias + 26 {
                        26
                    } else {
                        k - bias
                    };
                    if q < threshold {
                        break;
                    }
                    let digit = threshold + (q - threshold) % (36 - threshold);
                    out.push(encode_digit(digit as u32));
                    q = (q - threshold) / (36 - threshold);
                    k += 36;
                }
                out.push(encode_digit(q as u32));
                bias = adapt(delta, (handled + 1) as u64, handled == basic_count);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
    }
    Some(out)
}

fn to_ascii(domain: &str) -> Option<String> {
    let mut labels = Vec::new();
    for label in domain.split('.') {
        if label.is_ascii() {
            labels.push(label.to_string());
        } else {
            labels.push(format!("xn--{}", punycode_encode(label)?));
        }
    }
    Some(labels.join("."))
}

fn normalize_name(domain: &str) -> (String, bool) {
    let ascii = if domain.is_ascii() {
        domain.to_string()
    } else {
        let Some(ascii) = to_ascii(domain) else {
            return (String::new(), false);
        };
        ascii
    };
    if ascii.len() > MAX_LEN {
        return (String::new(), false);
    }
    if ascii.split('.').all(valid_label) {
        (ascii, true)
    } else {
        (String::new(), false)
    }
}

/// 规范化 Host/SNI 域名；`wildcard` 为 true 时允许 `*` 与 `*.example.com`。
pub fn normalize(domain: &str, wildcard: bool) -> (String, bool) {
    let lowered = domain.trim().trim_matches('.').to_lowercase();
    let d = lowered.as_str();
    if d.is_empty() {
        return (String::new(), true);
    }
    if d == "*" {
        return (d.to_string(), wildcard);
    }
    if let Some(rest) = d.strip_prefix("*.") {
        if !wildcard || parse_ip(rest).is_some() {
            return (String::new(), false);
        }
        let (name, ok) = normalize_name(rest);
        return if ok {
            (format!("*.{name}"), true)
        } else {
            (String::new(), false)
        };
    }

    let bracketed = d.starts_with('[') && d.ends_with(']');
    let inner = if bracketed { &d[1..d.len() - 1] } else { d };
    if let Some(ip) = parse_ip(inner) {
        if bracketed && !matches!(ip, IpAddr::V6(_)) {
            return (String::new(), false);
        }
        return (ip.to_string(), true);
    }
    if bracketed || inner.contains(':') || inner.contains('[') || inner.contains(']') {
        return (String::new(), false);
    }
    normalize_name(inner)
}

fn all_digits(labels: &[&str]) -> bool {
    !labels.is_empty()
        && labels
            .iter()
            .all(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()))
}

/// Web 站点域名模式：在 [`normalize`] 的语法之外允许任意一段包含一个 `*`。
pub fn normalize_pattern(domain: &str) -> (String, bool) {
    if let (name, true) = normalize(domain, true) {
        return (name, true);
    }
    let lowered = domain.trim().trim_matches('.').to_lowercase();
    if lowered.matches('*').count() != 1 || lowered.len() > MAX_LEN {
        return (String::new(), false);
    }
    let mut labels: Vec<String> = lowered.split('.').map(str::to_string).collect();
    if labels.len() < 2 {
        return (String::new(), false);
    }
    let Some(index) = labels.iter().position(|label| label.contains('*')) else {
        return (String::new(), false);
    };
    for (i, label) in labels.iter_mut().enumerate() {
        if i == index {
            continue;
        }
        let (normalized, ok) = normalize_name(label);
        if !ok {
            return (String::new(), false);
        }
        *label = normalized;
    }
    let wildcard = labels[index].clone();
    if wildcard != "*" && !valid_label(&wildcard.replacen('*', "x", 1)) {
        return (String::new(), false);
    }
    let suffix = labels[index + 1..].join(".");
    if parse_ip(&suffix).is_some() {
        return (String::new(), false);
    }
    let replaced_ip = labels.join(".").replacen('*', "0", 1);
    if parse_ip(&replaced_ip).is_some() {
        return (String::new(), false);
    }
    let prefixes: Vec<&str> = labels[..index].iter().map(String::as_str).collect();
    if index == labels.len() - 1 && wildcard == "*" && all_digits(&prefixes) {
        return (String::new(), false);
    }
    let out = labels.join(".");
    if out.len() > MAX_LEN {
        return (String::new(), false);
    }
    (out, true)
}

/// 匹配已规范化的域名模式，返回 `*` 捕获的内容。
pub fn capture_pattern(pattern: &str, host: &str) -> (String, bool) {
    if pattern == host {
        return (String::new(), true);
    }
    if pattern == "*" {
        return (host.to_string(), true);
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        if let Some(capture) = host.strip_suffix(suffix) {
            return (capture.to_string(), true);
        }
        return (String::new(), false);
    }
    let Some((before, after)) = pattern.split_once('*') else {
        return (String::new(), false);
    };
    if after.contains('*') {
        return (String::new(), false);
    }
    if host.len() < before.len() + after.len()
        || !host.starts_with(before)
        || !host.ends_with(after)
    {
        return (String::new(), false);
    }
    let capture = &host[before.len()..host.len() - after.len()];
    if after.is_empty() && before.ends_with('.') {
        if capture.split('.').all(valid_label) {
            return (capture.to_string(), true);
        }
        return (String::new(), false);
    }
    if capture.contains('.') {
        return (String::new(), false);
    }
    let start = before.rfind('.').map_or(0, |index| index + 1);
    let end = after.find('.').unwrap_or(after.len());
    if valid_label(&format!("{}{}{}", &before[start..], capture, &after[..end])) {
        (capture.to_string(), true)
    } else {
        (String::new(), false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_valid_cases() {
        for (input, want) in [
            ("", ""),
            ("  A.Example.COM. ", "a.example.com"),
            (".example.com", "example.com"),
            ("my_host.lan", "my_host.lan"),
            ("localhost", "localhost"),
            ("192.168.1.10", "192.168.1.10"),
            ("::1", "::1"),
            ("[::1]", "::1"),
            ("2001:DB8:0:0::1", "2001:db8::1"),
            ("中文.com", "xn--fiq228c.com"),
            ("Bücher.example", "xn--bcher-kva.example"),
            ("xn--fiq228c.com", "xn--fiq228c.com"),
            ("*", "*"),
            ("*.", "*"),
            ("*.Example.com", "*.example.com"),
            ("*.中文.com", "*.xn--fiq228c.com"),
            ("a-b.c1", "a-b.c1"),
        ] {
            let (got, ok) = normalize(input, true);
            assert!(ok, "Normalize({input}) 应有效");
            assert_eq!(got, want, "Normalize({input})");
        }
    }

    #[test]
    fn normalize_invalid_cases() {
        for input in [
            "a.com:8080",
            "a.com/x",
            "a.com?x",
            "a.com#x",
            "user@a.com",
            "evil.com/@x",
            "javascript:alert(1)",
            "a com",
            "a..com",
            "-a.com",
            "a-.com",
            "a.*.com",
            "**",
            "*a.com",
            "*.1.2.3.4",
            "[1.2.3.4]",
            "[::1]:8443",
            "fe80::1%eth0",
            "[a.com]",
            "a.com\\b",
            "%61.com",
            "a\u{0000}.com",
            "a\t.com",
            &format!("{}.com", "a".repeat(64)),
            &format!("{}com", "a.".repeat(127)),
        ] {
            let (_, ok) = normalize(input, true);
            assert!(!ok, "Normalize({input}) 应非法");
        }
        for input in ["*", "*.a.com"] {
            let (_, ok) = normalize(input, false);
            assert!(!ok, "wildcard=false 时 {input} 应非法");
        }
    }

    #[test]
    fn normalize_pattern_cases() {
        for (raw, want) in [
            (" API-*.Example.COM. ", "api-*.example.com"),
            ("app-*-dev.example.com", "app-*-dev.example.com"),
            ("*api.example.com", "*api.example.com"),
            ("app-*.中文.com", "app-*.xn--fiq228c.com"),
            ("Audiobook.*", "audiobook.*"),
            ("audiobook.*.example.com", "audiobook.*.example.com"),
            ("a.api-*.example.com", "a.api-*.example.com"),
            ("audiobook.*.中文.com", "audiobook.*.xn--fiq228c.com"),
            ("中文.*", "xn--fiq228c.*"),
            ("api.ex*", "api.ex*"),
            ("*.example.com", "*.example.com"),
            ("*", "*"),
            ("[::1]", "::1"),
            ("", ""),
        ] {
            let (got, ok) = normalize_pattern(raw);
            assert!(ok, "NormalizePattern({raw}) 应有效");
            assert_eq!(got, want, "NormalizePattern({raw})");
        }
        for raw in [
            "api-*",
            "api-**.example.com",
            "api-*.x*.com",
            "*.*",
            "a.*.*",
            "-api*.example.com",
            "a.-*.com",
            "api*-.example.com",
            "api-*.1.2.3.4",
            "192.168.1.*",
            "192.168.*",
            "10.*",
            "1.*",
            "10.*.0.1",
            "a.*.example.com:443",
            "a..*",
            "api-*.example.com:443",
            "api-*.example.com/path",
            "api-*.example.com?x",
            "api-*.example..com",
            "中*.example.com",
            &format!("{}*.example.com", "x".repeat(63)),
            &format!("api-*.{}com", "a.".repeat(125)),
        ] {
            let (_, ok) = normalize_pattern(raw);
            assert!(!ok, "NormalizePattern({raw}) 应非法");
        }
        for raw in [
            "api-*.example.com",
            "audiobook.*",
            "audiobook.*.example.com",
        ] {
            let (_, ok) = normalize(raw, true);
            assert!(!ok, "Normalize({raw}) 应保留原有通配语法");
        }
    }

    #[test]
    fn capture_pattern_cases() {
        for (pattern, host, want, match_ok) in [
            ("api-*.example.com", "api-one.example.com", "one", true),
            (
                "app-*-dev.example.com",
                "app-one-dev.example.com",
                "one",
                true,
            ),
            ("app-*-dev.example.com", "app--dev.example.com", "", true),
            ("*api.example.com", "myapi.example.com", "my", true),
            ("api-*.example.com", "api-one.other.example.com", "", false),
            (
                "api-*.example.com",
                "api-one.example.com.evil.test",
                "",
                false,
            ),
            ("api-*.example.com", "other-one.example.com", "", false),
            ("api-*.example.com", "example.com", "", false),
            ("ab*bc.example.com", "abc.example.com", "", false),
            ("api-*.example.com", "api-.example.com", "", false),
            ("*.example.com", "a.b.example.com", "a.b", true),
            ("*.example.com", "example.com", "", false),
            ("*", "any.example.com", "any.example.com", true),
            ("exact.example.com", "exact.example.com", "", true),
            ("exact.example.com", "other.example.com", "", false),
            ("audiobook.*", "audiobook.example.com", "example.com", true),
            ("audiobook.*", "audiobook.home.lan", "home.lan", true),
            ("audiobook.*", "audiobook.com", "com", true),
            ("audiobook.*", "audiobook", "", false),
            ("audiobook.*", "xaudiobook.example.com", "", false),
            ("audiobook.*", "api.audiobook.example.com", "", false),
            ("audiobook.*", "audiobook..com", "", false),
            (
                "audiobook.*.example.com",
                "audiobook.home.example.com",
                "home",
                true,
            ),
            (
                "audiobook.*.example.com",
                "audiobook.a.b.example.com",
                "",
                false,
            ),
            (
                "audiobook.*.example.com",
                "audiobook.example.com",
                "",
                false,
            ),
            (
                "audiobook.*.example.com",
                "audiobook..example.com",
                "",
                false,
            ),
            (
                "audiobook.*.example.com",
                "audiobook.-x.example.com",
                "",
                false,
            ),
            (
                "audiobook.*.example.com",
                "audiobook.home.example.com.evil.test",
                "",
                false,
            ),
            (
                "audiobook.*.example.com",
                "x.audiobook.home.example.com",
                "",
                false,
            ),
            ("a.api-*.example.com", "a.api-one.example.com", "one", true),
            ("a.api-*.example.com", "a.api-one.x.example.com", "", false),
            ("a.api-*.example.com", "a.api-.example.com", "", false),
            ("api.ex*", "api.example", "ample", true),
            ("api.ex*", "api.example.com", "", false),
        ] {
            let (got, ok) = capture_pattern(pattern, host);
            assert_eq!(ok, match_ok, "CapturePattern({pattern}, {host})");
            if ok {
                assert_eq!(got, want, "CapturePattern({pattern}, {host})");
            }
        }
    }
}
