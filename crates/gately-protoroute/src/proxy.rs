//! 出站代理拨号。配置校验与密码掩码在 `config.rs`，这里只处理连接建立。

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Debug, Clone)]
struct Proxy {
    scheme: String,
    user: Option<String>,
    password: Option<String>,
    host: String,
    port: u16,
}

fn invalid_proxy() -> String {
    "代理地址需为 http://、https://、socks5:// 或 socks5h:// 开头的地址".into()
}

fn parse_port(value: &str) -> Result<u16, String> {
    let port: u32 = value.parse().map_err(|_| invalid_proxy())?;
    if port == 0 || port > u16::MAX as u32 {
        return Err(invalid_proxy());
    }
    Ok(port as u16)
}

fn parse(value: &str) -> Result<Proxy, String> {
    let (scheme, rest) = value.split_once("://").ok_or_else(invalid_proxy)?;
    if !matches!(scheme, "http" | "https" | "socks5" | "socks5h") {
        return Err(invalid_proxy());
    }
    if rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return Err(invalid_proxy());
    }
    let (userinfo, hostport) = match rest.rsplit_once('@') {
        Some((userinfo, hostport)) => (Some(userinfo), hostport),
        None => (None, rest),
    };
    if hostport.is_empty() {
        return Err(invalid_proxy());
    }
    let (host, port) = if hostport.starts_with('[') {
        let (host, tail) = hostport.split_once("]:").ok_or_else(invalid_proxy)?;
        (host.trim_start_matches('[').to_owned(), parse_port(tail)?)
    } else if let Some((host, tail)) = hostport.rsplit_once(':') {
        if tail.bytes().all(|byte| byte.is_ascii_digit()) {
            (host.to_owned(), parse_port(tail)?)
        } else {
            (
                hostport.to_owned(),
                if scheme.starts_with("socks5") {
                    1080
                } else {
                    80
                },
            )
        }
    } else {
        (
            hostport.to_owned(),
            if scheme.starts_with("socks5") {
                1080
            } else {
                80
            },
        )
    };
    if host.is_empty() {
        return Err(invalid_proxy());
    }
    let (user, password) = match userinfo {
        Some(value) => match value.split_once(':') {
            Some((user, password)) => (Some(user.to_owned()), Some(password.to_owned())),
            None => (Some(value.to_owned()), None),
        },
        None => (None, None),
    };
    Ok(Proxy {
        scheme: scheme.to_owned(),
        user,
        password,
        host,
        port,
    })
}

fn base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = *chunk.get(1).unwrap_or(&0);
        let third = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(first >> 2) as usize] as char);
        out.push(TABLE[(((first & 3) << 4) | (second >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((second & 15) << 2) | (third >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(third & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn connect_proxy(proxy: &Proxy, timeout: Duration) -> io::Result<TcpStream> {
    let address = (proxy.host.as_str(), proxy.port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "代理地址无法解析"))?;
    let stream = TcpStream::connect_timeout(&address, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(stream)
}

fn http_connect(proxy: &Proxy, target: &str, timeout: Duration) -> io::Result<TcpStream> {
    let mut stream = connect_proxy(proxy, timeout)?;
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let (Some(user), Some(password)) = (&proxy.user, &proxy.password) {
        request.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            base64(format!("{user}:{password}").as_bytes())
        ));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes())?;
    let mut response = Vec::new();
    let mut byte = [0_u8; 1];
    while !response.ends_with(b"\r\n\r\n") && response.len() < 16 * 1024 {
        if stream.read(&mut byte)? == 0 {
            break;
        }
        response.push(byte[0]);
    }
    let status = String::from_utf8_lossy(&response);
    if !status.starts_with("HTTP/1.") || !status.contains(" 200") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("代理 CONNECT 失败: {}", status.lines().next().unwrap_or("")),
        ));
    }
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    Ok(stream)
}

fn socks5_connect(proxy: &Proxy, target: &str, timeout: Duration) -> io::Result<TcpStream> {
    let mut stream = connect_proxy(proxy, timeout)?;
    let use_auth = proxy.user.is_some();
    let methods = if use_auth { [5_u8, 2, 0] } else { [5_u8, 1, 0] };
    stream.write_all(&methods)?;
    let mut reply = [0_u8; 2];
    stream.read_exact(&mut reply)?;
    if reply[0] != 5 || reply[1] == 0xff {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "代理不支持 SOCKS5",
        ));
    }
    if reply[1] == 2 {
        let user = proxy.user.as_deref().unwrap_or("");
        let password = proxy.password.as_deref().unwrap_or("");
        let mut auth = vec![1_u8, user.len() as u8];
        auth.extend_from_slice(user.as_bytes());
        auth.push(password.len().min(u8::MAX as usize) as u8);
        auth.extend_from_slice(&password.as_bytes()[..password.len().min(u8::MAX as usize)]);
        stream.write_all(&auth)?;
        let mut auth_reply = [0_u8; 2];
        stream.read_exact(&mut auth_reply)?;
        if auth_reply != [1, 0] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 认证失败",
            ));
        }
    }
    let (host, port) = target.rsplit_once(':').ok_or_else(invalid_io)?;
    let port: u16 = port.parse().map_err(|_| invalid_io())?;
    let mut request = vec![5_u8, 1, 0];
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(ip) => {
                request.push(1);
                request.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                request.push(4);
                request.extend_from_slice(&ip.octets());
            }
        }
    } else {
        request.push(3);
        request.push(host.len() as u8);
        request.extend_from_slice(host.as_bytes());
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request)?;
    let mut head = [0_u8; 4];
    stream.read_exact(&mut head)?;
    if head[1] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS5 连接目标失败",
        ));
    }
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0_u8; 1];
            stream.read_exact(&mut len)?;
            len[0] as usize
        }
        _ => return Err(invalid_io()),
    };
    let mut tail = vec![0_u8; skip + 2];
    stream.read_exact(&mut tail)?;
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    Ok(stream)
}

fn invalid_io() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "目标地址无效")
}

fn resolve_target(host: &str, port: u16) -> io::Result<SocketAddr> {
    (host, port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "目标地址无法解析"))
}

/// 按规则配置连接目标；空代理与 `update`（未绑定全局更新代理）使用直连。
pub fn dial_tcp(proxy: &str, host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let host = host.trim_matches(['[', ']']);
    let target = format!("{host}:{port}");
    if proxy.is_empty() || proxy.eq_ignore_ascii_case("update") {
        return TcpStream::connect_timeout(&resolve_target(host, port)?, timeout);
    }
    let proxy = parse(proxy).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    match proxy.scheme.as_str() {
        "http" | "https" => http_connect(&proxy, &target, timeout),
        "socks5" | "socks5h" => socks5_connect(&proxy, &target, timeout),
        _ => Err(invalid_io()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_basic_auth() {
        assert_eq!(base64(b"admin:secret"), "YWRtaW46c2VjcmV0");
    }

    #[test]
    fn parses_socks_proxy_with_default_port() {
        let proxy = parse("socks5h://user:pass@127.0.0.1").unwrap();
        assert_eq!(proxy.port, 1080);
        assert_eq!(proxy.user.as_deref(), Some("user"));
        assert_eq!(proxy.password.as_deref(), Some("pass"));
        assert!(parse("ftp://127.0.0.1:21").is_err());
    }
}
