//! 协议探测、TLS ClientHello 与 HTTP/Minecraft 特征提取。只读取客户端最先发送的数据，
//! 不解密也不终止任何协议；所有读出的字节都会原样转交给后端。

use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::time::Duration;

pub const PROTO_TLS: &str = "tls";
pub const PROTO_HTTP: &str = "http";
pub const PROTO_SSH: &str = "ssh";
pub const PROTO_RDP: &str = "rdp";
pub const PROTO_SOCKS: &str = "socks";
pub const PROTO_OPENVPN: &str = "openvpn";
pub const PROTO_XMPP: &str = "xmpp";
pub const PROTO_MQTT: &str = "mqtt";
pub const PROTO_POSTGRES: &str = "postgresql";
pub const PROTO_RTSP: &str = "rtsp";
pub const PROTO_SIP: &str = "sip";
pub const PROTO_MINECRAFT: &str = "minecraft";
pub const PROTO_REDIS: &str = "redis";
pub const PROTO_AMQP: &str = "amqp";
pub const PROTO_SMB: &str = "smb";
pub const PROTO_GIT: &str = "git";
pub const PROTO_BITTORRENT: &str = "bittorrent";
pub const PROTO_ADB: &str = "adb";
pub const PROTO_IRC: &str = "irc";
pub const PROTO_SPA: &str = "spa";
pub const PROTO_TIMEOUT: &str = "timeout";

pub const DEFAULT_SNIFF_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SNIFF_SIZE: usize = 16 * 1024;
const MAX_HTTP_HEADER_SIZE: usize = 32 * 1024;
const SNIFF_READ_CHUNK: usize = 4096;
const MAX_HELLO_SIZE: usize = 64 * 1024;
const TLS_MAX_RECORD_LEN: usize = 16384 + 256;
const MAX_REQUEST_LINE: usize = 8192;
const MAX_METHOD_LEN: usize = 20;
const MAX_HEADER_VALUE_KEPT: usize = 256;
const MAX_HEADER_VALUES_PER_NAME: usize = 4;
const MAX_WANT_HEADER_NAME: usize = 64;
const MINECRAFT_MAX_PACKET: usize = 2048;
const MINECRAFT_MIN_PACKET: usize = 7;
const SPA_PREFIX: usize = 64;

const HTTP_METHODS: &[&str] = &[
    "GET",
    "POST",
    "HEAD",
    "PUT",
    "DELETE",
    "OPTIONS",
    "PATCH",
    "CONNECT",
    "TRACE",
    "PRI",
    "PROPFIND",
    "PROPPATCH",
    "MKCOL",
    "COPY",
    "MOVE",
    "LOCK",
    "UNLOCK",
    "REPORT",
    "SEARCH",
    "MKCALENDAR",
    "ACL",
    "BIND",
    "UNBIND",
    "REBIND",
    "MKACTIVITY",
    "CHECKOUT",
    "CHECKIN",
    "UNCHECKOUT",
    "MERGE",
    "UPDATE",
    "LABEL",
    "VERSION-CONTROL",
    "MKWORKSPACE",
    "BASELINE-CONTROL",
    "ORDERPATCH",
    "LINK",
    "UNLINK",
    "PURGE",
];
const RTSP_METHODS: &[&str] = &[
    "OPTIONS",
    "DESCRIBE",
    "ANNOUNCE",
    "SETUP",
    "PLAY",
    "PAUSE",
    "TEARDOWN",
    "GET_PARAMETER",
    "SET_PARAMETER",
    "REDIRECT",
    "RECORD",
    "PLAY_NOTIFY",
];
const SIP_METHODS: &[&str] = &[
    "REGISTER",
    "INVITE",
    "ACK",
    "BYE",
    "CANCEL",
    "OPTIONS",
    "SUBSCRIBE",
    "NOTIFY",
    "PUBLISH",
    "INFO",
    "REFER",
    "MESSAGE",
    "UPDATE",
    "PRACK",
];

/// 路由支持的协议集合。
pub fn is_route_protocol(protocol: &str) -> bool {
    matches!(
        protocol,
        PROTO_TLS
            | PROTO_HTTP
            | PROTO_SSH
            | PROTO_RDP
            | PROTO_SOCKS
            | PROTO_OPENVPN
            | PROTO_XMPP
            | PROTO_MQTT
            | PROTO_POSTGRES
            | PROTO_RTSP
            | PROTO_SIP
            | PROTO_MINECRAFT
            | PROTO_REDIS
            | PROTO_AMQP
            | PROTO_SMB
            | PROTO_GIT
            | PROTO_BITTORRENT
            | PROTO_ADB
            | PROTO_IRC
            | PROTO_SPA
            | PROTO_TIMEOUT
    )
}

pub fn protocol_uses_domains(protocol: &str) -> bool {
    matches!(protocol, PROTO_TLS | PROTO_HTTP | PROTO_MINECRAFT)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    No,
    More,
    Yes,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SniffResult {
    pub proto: &'static str,
    pub host: String,
    pub alpn: Vec<String>,
    pub headers: HashMap<String, Vec<String>>,
}

#[derive(Debug)]
pub enum SniffError {
    ClientGone,
    Io(io::Error),
}

impl std::fmt::Display for SniffError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ClientGone => formatter.write_str("客户端在识别完成前断开"),
            Self::Io(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for SniffError {}

#[derive(Debug, Clone, Copy)]
struct ProbeFn {
    proto: &'static str,
    check: fn(&[u8]) -> Probe,
}

const PROBES: &[ProbeFn] = &[
    ProbeFn {
        proto: PROTO_TLS,
        check: probe_tls,
    },
    ProbeFn {
        proto: PROTO_HTTP,
        check: probe_http,
    },
    ProbeFn {
        proto: PROTO_SSH,
        check: probe_ssh,
    },
    ProbeFn {
        proto: PROTO_RDP,
        check: probe_rdp,
    },
    ProbeFn {
        proto: PROTO_SOCKS,
        check: probe_socks,
    },
    ProbeFn {
        proto: PROTO_OPENVPN,
        check: probe_openvpn,
    },
    ProbeFn {
        proto: PROTO_XMPP,
        check: probe_xmpp,
    },
    ProbeFn {
        proto: PROTO_MQTT,
        check: probe_mqtt,
    },
    ProbeFn {
        proto: PROTO_POSTGRES,
        check: probe_postgres,
    },
    ProbeFn {
        proto: PROTO_RTSP,
        check: probe_rtsp,
    },
    ProbeFn {
        proto: PROTO_SIP,
        check: probe_sip,
    },
    ProbeFn {
        proto: PROTO_MINECRAFT,
        check: probe_minecraft,
    },
    ProbeFn {
        proto: PROTO_REDIS,
        check: probe_redis,
    },
    ProbeFn {
        proto: PROTO_AMQP,
        check: probe_amqp,
    },
    ProbeFn {
        proto: PROTO_SMB,
        check: probe_smb,
    },
    ProbeFn {
        proto: PROTO_GIT,
        check: probe_git,
    },
    ProbeFn {
        proto: PROTO_BITTORRENT,
        check: probe_bittorrent,
    },
    ProbeFn {
        proto: PROTO_ADB,
        check: probe_adb,
    },
    ProbeFn {
        proto: PROTO_IRC,
        check: probe_irc,
    },
];

/// 根据已收到的数据识别协议；`done=false` 表示还需继续读取。
pub fn detect_protocol(bytes: &[u8]) -> (&'static str, bool) {
    detect(bytes, false)
}

pub fn detect(bytes: &[u8], spa: bool) -> (&'static str, bool) {
    if bytes.is_empty() {
        return ("", false);
    }
    let mut more = false;
    let mut partial = "";
    for probe in PROBES {
        match (probe.check)(bytes) {
            Probe::Yes => return (probe.proto, true),
            Probe::More => {
                more = true;
                if partial.is_empty() {
                    partial = probe.proto;
                }
            }
            Probe::No => {}
        }
    }
    if spa {
        match probe_spa(bytes) {
            Probe::Yes => return (PROTO_SPA, true),
            Probe::More => {
                more = true;
                if partial.is_empty() {
                    partial = PROTO_SPA;
                }
            }
            Probe::No => {}
        }
    }
    (partial, !more)
}

fn has_prefix_partial(bytes: &[u8], prefix: &[u8]) -> Probe {
    let count = bytes.len().min(prefix.len());
    if bytes[..count] != prefix[..count] {
        return Probe::No;
    }
    if count == prefix.len() {
        Probe::Yes
    } else {
        Probe::More
    }
}

fn probe_spa(bytes: &[u8]) -> Probe {
    let count = bytes.len().min(SPA_PREFIX);
    for byte in &bytes[..count] {
        if !byte.is_ascii_alphanumeric() && *byte != b'+' && *byte != b'/' {
            return Probe::No;
        }
    }
    if count < SPA_PREFIX {
        Probe::More
    } else {
        Probe::Yes
    }
}

fn probe_tls(bytes: &[u8]) -> Probe {
    if bytes[0] != 0x16 {
        return Probe::No;
    }
    if bytes.len() < 3 {
        if bytes.len() == 2 && bytes[1] != 3 {
            return Probe::No;
        }
        return Probe::More;
    }
    if bytes[1] == 3 && bytes[2] <= 4 {
        Probe::Yes
    } else {
        Probe::No
    }
}

fn probe_ssh(bytes: &[u8]) -> Probe {
    has_prefix_partial(bytes, b"SSH-")
}

fn probe_rdp(bytes: &[u8]) -> Probe {
    if bytes[0] != 0x03 {
        return Probe::No;
    }
    if bytes.len() >= 2 && bytes[1] != 0x00 {
        return Probe::No;
    }
    if bytes.len() >= 4 {
        let length = u16::from_be_bytes([bytes[2], bytes[3]]);
        if !(11..=1024).contains(&length) {
            return Probe::No;
        }
    }
    if bytes.len() < 6 {
        return Probe::More;
    }
    if bytes[5] & 0xf0 == 0xe0 {
        Probe::Yes
    } else {
        Probe::No
    }
}

fn probe_socks(bytes: &[u8]) -> Probe {
    match bytes[0] {
        0x05 => {
            if bytes.len() < 2 {
                return Probe::More;
            }
            let count = bytes[1] as usize;
            if count == 0 {
                return Probe::No;
            }
            for method in bytes.iter().skip(2).take(count) {
                if *method > 0x09 && (*method < 0x80 || *method == 0xff) {
                    return Probe::No;
                }
            }
            if bytes.len() < 2 + count {
                Probe::More
            } else {
                Probe::Yes
            }
        }
        0x04 => {
            if bytes.len() >= 2 && bytes[1] != 0x01 && bytes[1] != 0x02 {
                return Probe::No;
            }
            if bytes.len() < 9 {
                return Probe::More;
            }
            let id = &bytes[8..bytes.len().min(8 + 256)];
            if id.contains(&0) {
                return Probe::Yes;
            }
            if id.len() == 256 {
                Probe::No
            } else {
                Probe::More
            }
        }
        _ => Probe::No,
    }
}

fn probe_openvpn(bytes: &[u8]) -> Probe {
    if bytes.len() >= 2 && bytes[0] == 0x04 && (bytes[1] == 0x01 || bytes[1] == 0x02) {
        return Probe::No;
    }
    if bytes.len() >= 2 {
        let length = u16::from_be_bytes([bytes[0], bytes[1]]);
        if !(14..=2048).contains(&length) {
            return Probe::No;
        }
        if bytes[1] == 0x00 && bytes[0] >= 0x07 {
            return Probe::No;
        }
    } else if bytes[0] > 0x08 {
        return Probe::No;
    }
    if bytes.len() < 3 {
        return Probe::More;
    }
    if bytes[2] == 7 << 3 || bytes[2] == 10 << 3 {
        Probe::Yes
    } else {
        Probe::No
    }
}

fn probe_xmpp(bytes: &[u8]) -> Probe {
    if bytes[0] != b'<' {
        return Probe::No;
    }
    let mut result = Probe::No;
    for prefix in [b"<?xml".as_slice(), b"<stream:stream".as_slice()] {
        match has_prefix_partial(bytes, prefix) {
            Probe::Yes => return Probe::Yes,
            Probe::More => result = Probe::More,
            Probe::No => {}
        }
    }
    result
}

fn read_varint(bytes: &[u8], max_bytes: usize) -> (usize, usize, Probe) {
    let mut value = 0usize;
    for index in 0..max_bytes {
        if index >= bytes.len() {
            return (0, 0, Probe::More);
        }
        value |= ((bytes[index] & 0x7f) as usize) << (7 * index);
        if bytes[index] & 0x80 == 0 {
            return (value, index + 1, Probe::Yes);
        }
    }
    (0, 0, Probe::No)
}

fn probe_mqtt(bytes: &[u8]) -> Probe {
    if bytes[0] != 0x10 {
        return Probe::No;
    }
    let (remaining, used, state) = read_varint(&bytes[1..], 4);
    if state != Probe::Yes {
        return state;
    }
    if remaining < 12 {
        return Probe::No;
    }
    let rest = &bytes[1 + used..];
    let mut result = Probe::No;
    for prefix in [b"\x00\x04MQTT".as_slice(), b"\x00\x06MQIsdp".as_slice()] {
        match has_prefix_partial(rest, prefix) {
            Probe::Yes => return Probe::Yes,
            Probe::More => result = Probe::More,
            Probe::No => {}
        }
    }
    result
}

const PG_PROTOCOL_3: u32 = 196608;
const PG_SSL_REQUEST: u32 = 80877103;
const PG_GSSENC_REQUEST: u32 = 80877104;
const PG_CANCEL_REQUEST: u32 = 80877102;

fn probe_postgres(bytes: &[u8]) -> Probe {
    for byte in bytes.iter().take(2) {
        if *byte != 0 {
            return Probe::No;
        }
    }
    if bytes.len() < 8 {
        return Probe::More;
    }
    let length = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if !(8..=10000).contains(&length) {
        return Probe::No;
    }
    let code = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if matches!(
        code,
        PG_PROTOCOL_3 | PG_SSL_REQUEST | PG_GSSENC_REQUEST | PG_CANCEL_REQUEST
    ) {
        Probe::Yes
    } else {
        Probe::No
    }
}

fn probe_redis(bytes: &[u8]) -> Probe {
    if bytes[0] != b'*' {
        return Probe::No;
    }
    let mut index = 1;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        if index > 7 {
            return Probe::No;
        }
        index += 1;
    }
    if index == 1 && index < bytes.len() {
        return Probe::No;
    }
    has_prefix_partial(&bytes[index..], b"\r\n$")
}

fn probe_amqp(bytes: &[u8]) -> Probe {
    if has_prefix_partial(bytes, b"AMQP") != Probe::Yes {
        return has_prefix_partial(bytes, b"AMQP");
    }
    if bytes.len() < 5 {
        return Probe::More;
    }
    if matches!(bytes[4], 0x00 | 0x02 | 0x03) {
        Probe::Yes
    } else {
        Probe::No
    }
}

fn probe_smb(bytes: &[u8]) -> Probe {
    for (index, want) in [0u8, 0u8].iter().enumerate() {
        if index < bytes.len() && bytes[index] != *want {
            return Probe::No;
        }
    }
    if bytes.len() > 4 && !(0xfd..=0xff).contains(&bytes[4]) {
        return Probe::No;
    }
    if bytes.len() <= 5 {
        return Probe::More;
    }
    has_prefix_partial(&bytes[5..], b"SMB")
}

fn probe_git(bytes: &[u8]) -> Probe {
    for byte in bytes.iter().take(4) {
        if !byte.is_ascii_hexdigit() || byte.is_ascii_uppercase() {
            return Probe::No;
        }
    }
    if bytes.len() <= 4 {
        return Probe::More;
    }
    let mut result = Probe::No;
    for service in [
        b"git-upload-pack ".as_slice(),
        b"git-receive-pack ".as_slice(),
        b"git-upload-archive ".as_slice(),
    ] {
        match has_prefix_partial(&bytes[4..], service) {
            Probe::Yes => return Probe::Yes,
            Probe::More => result = Probe::More,
            Probe::No => {}
        }
    }
    result
}

fn probe_bittorrent(bytes: &[u8]) -> Probe {
    has_prefix_partial(bytes, b"\x13BitTorrent protocol")
}

fn probe_adb(bytes: &[u8]) -> Probe {
    has_prefix_partial(bytes, b"CNXN")
}

fn is_method_char(byte: u8) -> bool {
    byte.is_ascii_uppercase() || byte == b'_' || byte == b'-'
}

fn method_prefix(prefix: &[u8], methods: &[&str]) -> bool {
    let text = String::from_utf8_lossy(prefix);
    methods
        .iter()
        .any(|method| method.starts_with(text.as_ref()))
}

fn contains(list: &[&str], value: &str) -> bool {
    list.contains(&value)
}

/// 解析「方法 目标 版本」形式的请求行。
fn request_line(bytes: &[u8], methods: &[&str]) -> (String, String, bool, Probe) {
    let mut index = 0;
    while index < bytes.len() && index < MAX_METHOD_LEN && is_method_char(bytes[index]) {
        index += 1;
    }
    if !method_prefix(&bytes[..index], methods) {
        return (String::new(), String::new(), false, Probe::No);
    }
    if index == bytes.len() {
        return (String::new(), String::new(), false, Probe::More);
    }
    if index == 0 || bytes[index] != b' ' {
        return (String::new(), String::new(), false, Probe::No);
    }
    let method = String::from_utf8_lossy(&bytes[..index]).into_owned();
    if !contains(methods, &method) {
        return (String::new(), String::new(), false, Probe::No);
    }
    let Some(newline) = bytes.iter().position(|byte| *byte == b'\n') else {
        if bytes.len() >= MAX_REQUEST_LINE {
            return (method, String::new(), true, Probe::Yes);
        }
        return (String::new(), String::new(), false, Probe::More);
    };
    let mut line = &bytes[index + 1..newline];
    while line.last() == Some(&b'\r') {
        line = &line[..line.len() - 1];
    }
    let text = String::from_utf8_lossy(line);
    let version = text
        .rfind(' ')
        .map(|position| text[position + 1..].to_owned())
        .unwrap_or_default();
    (method, version, false, Probe::Yes)
}

fn probe_http(bytes: &[u8]) -> Probe {
    let (_, version, too_long, state) = request_line(bytes, HTTP_METHODS);
    if state != Probe::Yes {
        return state;
    }
    if too_long || version.is_empty() || version.starts_with("HTTP/") {
        Probe::Yes
    } else {
        Probe::No
    }
}

fn probe_rtsp(bytes: &[u8]) -> Probe {
    let (_, version, too_long, state) = request_line(bytes, RTSP_METHODS);
    if state != Probe::Yes {
        return state;
    }
    if !too_long && version.starts_with("RTSP/") {
        Probe::Yes
    } else {
        Probe::No
    }
}

fn probe_sip(bytes: &[u8]) -> Probe {
    let (_, version, too_long, state) = request_line(bytes, SIP_METHODS);
    if state != Probe::Yes {
        return state;
    }
    if !too_long && version == "SIP/2.0" {
        Probe::Yes
    } else {
        Probe::No
    }
}

fn probe_irc(bytes: &[u8]) -> Probe {
    let mut result = Probe::No;
    for command in [
        b"CAP ".as_slice(),
        b"PASS ".as_slice(),
        b"NICK ".as_slice(),
        b"USER ".as_slice(),
    ] {
        match has_prefix_partial(bytes, command) {
            Probe::Yes => return Probe::Yes,
            Probe::More => result = Probe::More,
            Probe::No => {}
        }
    }
    result
}

/// 解析 Minecraft 握手包，返回服务器地址与探测状态。
pub fn parse_minecraft_handshake(bytes: &[u8]) -> (String, Probe) {
    if bytes.is_empty() {
        return (String::new(), Probe::More);
    }
    if bytes[0] == 0xfe {
        if bytes.len() < 2 {
            return (String::new(), Probe::More);
        }
        return (
            String::new(),
            if bytes[1] == 0x01 {
                Probe::Yes
            } else {
                Probe::No
            },
        );
    }
    let (length, mut position, state) = read_varint(bytes, 2);
    if state != Probe::Yes {
        return (String::new(), state);
    }
    if !(MINECRAFT_MIN_PACKET..=MINECRAFT_MAX_PACKET).contains(&length) {
        return (String::new(), Probe::No);
    }
    if bytes.len() <= position {
        return (String::new(), Probe::More);
    }
    if bytes[position] != 0x00 {
        return (String::new(), Probe::No);
    }
    let end = position + length;
    position += 1;
    let (_, used, state) = read_varint(bytes.get(position..).unwrap_or_default(), 5);
    if state != Probe::Yes {
        return (String::new(), state);
    }
    position += used;
    let (host_length, used, state) = read_varint(bytes.get(position..).unwrap_or_default(), 2);
    if state != Probe::Yes {
        return (String::new(), state);
    }
    position += used;
    if host_length == 0 || position + host_length + 3 > end {
        return (String::new(), Probe::No);
    }
    for byte in bytes.iter().skip(position).take(host_length) {
        if (*byte != 0 && *byte < 0x20) || *byte == 0x7f {
            return (String::new(), Probe::No);
        }
    }
    if bytes.len() < end {
        return (String::new(), Probe::More);
    }
    let host = String::from_utf8_lossy(&bytes[position..position + host_length]).into_owned();
    position += host_length + 2;
    let (next, used, state) = read_varint(&bytes[position..end], 1);
    if state != Probe::Yes || !(1..=3).contains(&next) || position + used != end {
        return (String::new(), Probe::No);
    }
    (normalize_minecraft_host(&host), Probe::Yes)
}

fn probe_minecraft(bytes: &[u8]) -> Probe {
    parse_minecraft_handshake(bytes).1
}

pub fn normalize_minecraft_host(host: &str) -> String {
    let mut host = host.split('\0').next().unwrap_or("");
    if let Some(index) = host.find("///") {
        host = &host[..index];
    }
    let normalized = if host.is_ascii() {
        host.to_owned()
    } else {
        gately_hostname::normalize(host, false).0
    };
    normalize_sni(&normalized)
}

fn normalize_sni(value: &str) -> String {
    value.trim().to_lowercase().trim_end_matches('.').to_owned()
}

/// 从已收到的 HTTP 请求头中解析 Host。
pub fn http_host(bytes: &[u8]) -> (String, bool) {
    let mut parser = HeadParser::default();
    parser.feed(bytes, None, true);
    (parser.host, parser.done)
}

/// 从已收到的 HTTP 请求头中解析 Host 与指定请求头。
pub fn http_head(
    bytes: &[u8],
    want: Option<&HashSet<String>>,
) -> (String, HashMap<String, Vec<String>>, bool) {
    let mut parser = HeadParser::default();
    parser.feed(bytes, want, false);
    (parser.host, parser.headers, parser.done)
}

#[derive(Default)]
struct HeadParser {
    offset: usize,
    line_seen: bool,
    host_seen: bool,
    done: bool,
    host: String,
    headers: HashMap<String, Vec<String>>,
}

impl HeadParser {
    fn feed(&mut self, bytes: &[u8], want: Option<&HashSet<String>>, host_only: bool) {
        if self.done {
            return;
        }
        if self.offset == 0 && bytes.starts_with(b"PRI ") {
            self.done = true;
            return;
        }
        while let Some(found) = bytes[self.offset..].iter().position(|byte| *byte == b'\n') {
            let end = self.offset + found;
            let mut line = &bytes[self.offset..end];
            self.offset = end + 1;
            if !self.line_seen {
                self.line_seen = true;
                continue;
            }
            while line.last() == Some(&b'\r') {
                line = &line[..line.len() - 1];
            }
            if line.is_empty() {
                self.done = true;
                return;
            }
            if matches!(line.first(), Some(b' ') | Some(b'\t')) {
                continue;
            }
            let Some(colon) = line.iter().position(|byte| *byte == b':') else {
                continue;
            };
            let name = trim_ascii(&line[..colon]);
            if name.eq_ignore_ascii_case(b"host") {
                if !self.host_seen {
                    self.host = normalize_host(&String::from_utf8_lossy(&line[colon + 1..]));
                    self.host_seen = true;
                }
                if host_only {
                    self.done = true;
                    return;
                }
                continue;
            }
            if host_only || want.is_none() || name.len() > MAX_WANT_HEADER_NAME {
                continue;
            }
            let key = String::from_utf8_lossy(name).to_ascii_lowercase();
            if !want.is_some_and(|want| want.contains(&key)) {
                continue;
            }
            let values = self.headers.entry(key).or_default();
            if values.len() >= MAX_HEADER_VALUES_PER_NAME {
                continue;
            }
            let mut value = trim_ascii(&line[colon + 1..]);
            if value.len() > MAX_HEADER_VALUE_KEPT {
                value = &value[..MAX_HEADER_VALUE_KEPT];
            }
            values.push(String::from_utf8_lossy(value).into_owned());
        }
    }
}

fn trim_ascii(mut value: &[u8]) -> &[u8] {
    while matches!(value.first(), Some(b' ') | Some(b'\t')) {
        value = &value[1..];
    }
    while matches!(value.last(), Some(b' ') | Some(b'\t')) {
        value = &value[..value.len() - 1];
    }
    value
}

fn normalize_host(value: &str) -> String {
    let value = value.trim();
    let host = if value.starts_with('[') {
        value
            .strip_prefix('[')
            .and_then(|rest| rest.split_once(']'))
            .map(|(host, _)| host)
            .unwrap_or(value)
    } else if let Some((host, port)) = value.rsplit_once(':') {
        if !host.contains(':') && port.bytes().all(|byte| byte.is_ascii_digit()) {
            host
        } else {
            value
        }
    } else {
        value
    };
    normalize_sni(host)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientHello {
    pub server_name: String,
    pub alpn: Vec<String>,
}

/// 解析 TLS 记录中的 ClientHello；`raw` 只包含实际读到的字节。
pub fn peek_client_hello(bytes: &[u8]) -> (Vec<u8>, ClientHello, Result<(), io::Error>) {
    let mut reader = bytes;
    read_client_hello(&mut reader)
}

fn read_some<R: Read>(reader: &mut R, count: usize, raw: &mut Vec<u8>) -> Result<(), io::Error> {
    let mut buffer = vec![0u8; count];
    let mut filled = 0;
    while filled < count {
        let read = reader.read(&mut buffer[filled..])?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF",
            ));
        }
        filled += read;
    }
    raw.extend_from_slice(&buffer);
    Ok(())
}

fn read_client_hello<R: Read>(reader: &mut R) -> (Vec<u8>, ClientHello, Result<(), io::Error>) {
    let mut raw = Vec::new();
    let mut message = Vec::new();
    let mut need: Option<usize> = None;
    loop {
        if let Err(error) = read_some(reader, 1, &mut raw) {
            return (raw, ClientHello::default(), Err(error));
        }
        let record_type = *raw.last().expect("刚读入一个字节");
        if record_type != 0x16 {
            return (
                raw,
                ClientHello::default(),
                Err(io::Error::new(io::ErrorKind::InvalidData, "不是 TLS 握手")),
            );
        }
        let header_start = raw.len();
        if let Err(error) = read_some(reader, 4, &mut raw) {
            return (raw, ClientHello::default(), Err(error));
        }
        let header = &raw[header_start..];
        if header[0] != 3 {
            return (
                raw,
                ClientHello::default(),
                Err(io::Error::new(io::ErrorKind::InvalidData, "不是 TLS 握手")),
            );
        }
        let length = u16::from_be_bytes([header[2], header[3]]) as usize;
        if length == 0 || length > TLS_MAX_RECORD_LEN {
            return (
                raw,
                ClientHello::default(),
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS 记录长度无效",
                )),
            );
        }
        let payload_start = raw.len();
        if let Err(error) = read_some(reader, length, &mut raw) {
            return (raw, ClientHello::default(), Err(error));
        }
        message.extend_from_slice(&raw[payload_start..]);
        if need.is_none() && message.len() >= 4 {
            if message[0] != 1 {
                return (
                    raw,
                    ClientHello::default(),
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "首个握手消息不是 ClientHello",
                    )),
                );
            }
            let body =
                ((message[1] as usize) << 16) | ((message[2] as usize) << 8) | message[3] as usize;
            let total = 4 + body;
            if total > MAX_HELLO_SIZE {
                return (
                    raw,
                    ClientHello::default(),
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ClientHello 过大",
                    )),
                );
            }
            need = Some(total);
        }
        if need.is_some_and(|total| message.len() >= total) {
            break;
        }
    }
    let total = need.unwrap_or(message.len());
    let hello = parse_client_hello(&message[4..total]).unwrap_or_else(|_| ClientHello::default());
    (raw, hello, Ok(()))
}

/// 解析 ClientHello 消息体（不含 4 字节握手头）。
pub fn parse_client_hello(body: &[u8]) -> Result<ClientHello, String> {
    let bad = || "ClientHello 格式错误".to_owned();
    if body.len() < 34 {
        return Err(bad());
    }
    let mut rest = &body[34..];
    rest = skip_vector(rest, 1).ok_or_else(bad)?;
    rest = skip_vector(rest, 2).ok_or_else(bad)?;
    rest = skip_vector(rest, 1).ok_or_else(bad)?;
    let mut hello = ClientHello::default();
    if rest.is_empty() {
        return Ok(hello);
    }
    if rest.len() < 2 {
        return Err(bad());
    }
    let extension_length = u16::from_be_bytes([rest[0], rest[1]]) as usize;
    rest = &rest[2..];
    if extension_length > rest.len() {
        return Err(bad());
    }
    rest = &rest[..extension_length];
    while rest.len() >= 4 {
        let kind = u16::from_be_bytes([rest[0], rest[1]]);
        let length = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        rest = &rest[4..];
        if length > rest.len() {
            return Err(bad());
        }
        let data = &rest[..length];
        rest = &rest[length..];
        match kind {
            0 => {
                hello.server_name =
                    parse_server_name(data).map_err(|_| "SNI 扩展格式错误".to_owned())?
            }
            16 => hello.alpn = parse_alpn(data),
            _ => {}
        }
    }
    Ok(hello)
}

fn skip_vector(mut bytes: &[u8], prefix: usize) -> Option<&[u8]> {
    if bytes.len() < prefix {
        return None;
    }
    let mut length = 0usize;
    for byte in bytes.iter().take(prefix) {
        length = (length << 8) | *byte as usize;
    }
    bytes = &bytes[prefix..];
    if length > bytes.len() {
        return None;
    }
    Some(&bytes[length..])
}

fn parse_server_name(mut bytes: &[u8]) -> Result<String, String> {
    let bad = || "SNI 扩展格式错误".to_owned();
    if bytes.len() < 2 {
        return Err(bad());
    }
    let length = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    bytes = &bytes[2..];
    if length > bytes.len() {
        return Err(bad());
    }
    bytes = &bytes[..length];
    while bytes.len() >= 3 {
        let name_type = bytes[0];
        let name_length = u16::from_be_bytes([bytes[1], bytes[2]]) as usize;
        bytes = &bytes[3..];
        if name_length > bytes.len() {
            return Err(bad());
        }
        if name_type == 0 {
            return Ok(normalize_sni(&String::from_utf8_lossy(
                &bytes[..name_length],
            )));
        }
        bytes = &bytes[name_length..];
    }
    Ok(String::new())
}

fn parse_alpn(mut bytes: &[u8]) -> Vec<String> {
    if bytes.len() < 2 {
        return Vec::new();
    }
    let length = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    bytes = &bytes[2..];
    if length < bytes.len() {
        bytes = &bytes[..length];
    }
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let length = bytes[0] as usize;
        if length == 0 || length + 1 > bytes.len() {
            break;
        }
        out.push(String::from_utf8_lossy(&bytes[1..1 + length]).into_owned());
        bytes = &bytes[1 + length..];
    }
    out
}

struct PrefixedReader<'a, R> {
    prefix: &'a [u8],
    position: usize,
    inner: &'a mut R,
}

impl<R: Read> Read for PrefixedReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.position < self.prefix.len() {
            let remaining = self.prefix.len() - self.position;
            let count = remaining.min(buffer.len());
            buffer[..count].copy_from_slice(&self.prefix[self.position..self.position + count]);
            self.position += count;
            return Ok(count);
        }
        self.inner.read(buffer)
    }
}

/// 从连接预读可识别数据并提取分流依据。调用方应提前设置读超时。
pub fn sniff_conn_headers<R: Read>(
    connection: &mut R,
    spa: bool,
    want: Option<&HashSet<String>>,
) -> Result<(Vec<u8>, SniffResult), SniffError> {
    let mut buffer = Vec::new();
    let mut temporary = [0u8; SNIFF_READ_CHUNK];
    let mut result = SniffResult::default();
    loop {
        let (proto, done) = detect(&buffer, spa);
        if done {
            result.proto = proto;
            break;
        }
        if buffer.len() >= MAX_SNIFF_SIZE {
            return Ok((buffer, result));
        }
        match connection.read(&mut temporary) {
            Ok(count) if count > 0 => buffer.extend_from_slice(&temporary[..count]),
            Ok(_) => return Err(SniffError::ClientGone),
            Err(error)
                if error.kind() == io::ErrorKind::TimedOut
                    || error.kind() == io::ErrorKind::WouldBlock =>
            {
                if buffer.is_empty() {
                    result.proto = PROTO_TIMEOUT;
                }
                return Ok((buffer, result));
            }
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset && !buffer.is_empty() => {
                return Ok((buffer, result));
            }
            Err(error) => return Err(SniffError::Io(error)),
        }
    }

    match result.proto {
        PROTO_TLS => {
            let mut reader = PrefixedReader {
                prefix: &buffer,
                position: 0,
                inner: connection,
            };
            let (consumed, hello, status) = read_client_hello(&mut reader);
            let prefix_used = reader.position.min(buffer.len());
            let remainder = buffer[prefix_used..].to_vec();
            let mut combined = consumed;
            combined.extend_from_slice(&remainder);
            buffer = combined;
            match status {
                Ok(()) => {
                    result.host = hello.server_name;
                    result.alpn = hello.alpn;
                }
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    return Err(SniffError::ClientGone);
                }
                Err(_) => {}
            }
        }
        PROTO_HTTP => {
            let mut parser = HeadParser::default();
            loop {
                parser.feed(&buffer, want, want.is_none());
                result.host = parser.host.clone();
                result.headers = parser.headers.clone();
                if parser.done || buffer.len() >= MAX_HTTP_HEADER_SIZE {
                    break;
                }
                match connection.read(&mut temporary) {
                    Ok(count) if count > 0 => buffer.extend_from_slice(&temporary[..count]),
                    _ => break,
                }
            }
        }
        PROTO_MINECRAFT => {
            result.host = parse_minecraft_handshake(&buffer).0;
        }
        _ => {}
    }
    Ok((buffer, result))
}

pub fn describe_sniff(result: &SniffResult) -> String {
    let proto = if result.proto.is_empty() {
        "unknown"
    } else {
        result.proto
    };
    match result.proto {
        PROTO_TLS => format!("{proto} SNI {:?} ALPN {:?}", result.host, result.alpn),
        PROTO_HTTP => {
            if let Some(user_agent) = result
                .headers
                .get("user-agent")
                .and_then(|values| values.first())
            {
                format!("{proto} Host {:?} User-Agent {user_agent:?}", result.host)
            } else {
                format!("{proto} Host {:?}", result.host)
            }
        }
        PROTO_MINECRAFT => format!("{proto} Host {:?}", result.host),
        _ => proto.to_owned(),
    }
}

pub fn sniff_timeout(rule_timeout: f64) -> Duration {
    if rule_timeout > 0.0 {
        Duration::from_secs_f64(rule_timeout)
    } else {
        DEFAULT_SNIFF_TIMEOUT
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn handshake(host: &str, port: u16, next: u8) -> Vec<u8> {
        let varint = |value: usize| -> Vec<u8> {
            let mut out = Vec::new();
            let mut value = value;
            loop {
                let mut byte = (value & 0x7f) as u8;
                value >>= 7;
                if value != 0 {
                    byte |= 0x80;
                }
                out.push(byte);
                if value == 0 {
                    return out;
                }
            }
        };
        let mut body = vec![0x00]; // 握手包 ID
        body.extend(varint(77)); // 协议版本
        body.extend(varint(host.len()));
        body.extend_from_slice(host.as_bytes());
        body.extend_from_slice(&port.to_be_bytes());
        body.push(next);
        let mut out = varint(body.len());
        out.extend(body);
        out
    }

    fn client_hello(host: &str, alpn: &[&str]) -> Vec<u8> {
        let mut extensions = Vec::new();
        let mut sni = Vec::new();
        sni.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni.extend_from_slice(host.as_bytes());
        extensions.extend_from_slice(&0u16.to_be_bytes());
        extensions.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni);
        if !alpn.is_empty() {
            let mut protocols = Vec::new();
            for protocol in alpn {
                protocols.push(protocol.len() as u8);
                protocols.extend_from_slice(protocol.as_bytes());
            }
            extensions.extend_from_slice(&16u16.to_be_bytes());
            extensions.extend_from_slice(&((protocols.len() + 2) as u16).to_be_bytes());
            extensions.extend_from_slice(&(protocols.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&protocols);
        }
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.push(0); // session id 长度
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites 长度
        body.extend_from_slice(&0u16.to_be_bytes()); // 一个占位 cipher
        body.push(1); // compression methods 长度
        body.push(0); // null compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut message = vec![1];
        message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x03];
        record.extend_from_slice(&(message.len() as u16).to_be_bytes());
        record.extend_from_slice(&message);
        record
    }

    #[test]
    fn detects_text_and_binary_protocols() {
        for (sample, want) in [
            (&b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"[..], PROTO_HTTP),
            (&b"SSH-2.0-OpenSSH\r\n"[..], PROTO_SSH),
            (&b"OPTIONS rtsp://cam RTSP/1.0\r\n"[..], PROTO_RTSP),
            (&b"REGISTER sip:a SIP/2.0\r\n"[..], PROTO_SIP),
            (&b"*1\r\n$4\r\nPING\r\n"[..], PROTO_REDIS),
            (&b"ping"[..], ""),
            (&b"get / HTTP/1.1\r\n"[..], ""),
        ] {
            let (got, done) = detect_protocol(sample);
            assert_eq!(got, want);
            assert!(done);
        }
        assert_eq!(detect_protocol(&b"SS"[..]), (PROTO_SSH, false));
    }

    #[test]
    fn parses_http_host_and_headers() {
        let bytes = b"GET / HTTP/1.1\r\nHost: A.Example.COM:8080\r\nUser-Agent: curl/8\r\nX-A: 1\r\nx-a: 2\r\n\r\n";
        let want: HashSet<String> = ["user-agent", "x-a"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let (host, headers, done) = http_head(bytes, Some(&want));
        assert!(done);
        assert_eq!(host, "a.example.com");
        assert_eq!(headers["user-agent"], ["curl/8"]);
        assert_eq!(headers["x-a"], ["1", "2"]);
        assert!(!headers.contains_key("x-b"));
        assert_eq!(
            http_host(b"GET / HTTP/1.1\r\nHost: [::1]:8080\r\n"),
            ("::1".into(), true)
        );
    }

    #[test]
    fn parses_sni_alpn_and_minecraft() {
        let hello = client_hello("VPN.Example.COM", &["h2", "http/1.1"]);
        let (raw, parsed, result) = peek_client_hello(&hello);
        result.unwrap();
        assert_eq!(raw, hello);
        assert_eq!(parsed.server_name, "vpn.example.com");
        assert_eq!(parsed.alpn, ["h2", "http/1.1"]);
        let (host, state) = parse_minecraft_handshake(&handshake("Play.Example.COM.", 25565, 2));
        assert_eq!(state, Probe::Yes);
        assert_eq!(host, "play.example.com");
    }

    #[test]
    fn sniffs_prefixes_incrementally() {
        let full = client_hello("a.example.com", &[]);
        let mut connection = Cursor::new(full.clone());
        let (raw, result) = sniff_conn_headers(&mut connection, false, None).unwrap();
        assert_eq!(result.proto, PROTO_TLS);
        assert_eq!(result.host, "a.example.com");
        assert_eq!(raw, full);
    }
}
