//! `GET /api/geoip/lookup` 的批量归属地查询。
//!
//! 对应 Go `internal/app/geoip_lookup.go`。本版复用 `gately-geoip` 的纯函数边界：
//! 真实 mmdb 加载与查询为后续缺口，契约内仅做合法性降级——未加载数据库时
//! 只返回本机/内网地址的 `LAN`，不输出 `city` 键。

use super::{json_error, url_decode, App, AppHandler, Response};
use gately_geoip::{db_lang, is_local, Location};
use gately_module::Request;
use serde_json::{json, Map};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

const MAX_GEO_LOOKUP: usize = 200;

/// 取出 query 中所有同名参数（保留顺序，值按查询串语义解码）。
pub(crate) fn query_values(query: &str, key: &str) -> Vec<String> {
    query
        .split('&')
        .filter_map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (url_decode(name) == key).then(|| url_decode(value))
        })
        .collect()
}

/// 从 IP、IP:端口、[IPv6]:端口 或 CIDR 中取地址；IPv6 区域标识忽略。
pub(crate) fn parse_lookup_addr(raw: &str) -> Option<IpAddr> {
    let value = raw.trim();
    if value.is_empty() {
        return None;
    }
    // CIDR：按前缀中的网络地址查询。
    if let Some((address, _prefix)) = value.split_once('/') {
        return strip_zone(address.trim()).and_then(|addr| IpAddr::from_str(&addr).ok());
    }
    // IP:port 与 [IPv6]:port；先尝试标准解析，再处理带 zone 的 IPv6 字面量。
    if let Ok(addr) = SocketAddr::from_str(value) {
        return Some(addr.ip());
    }
    if value.starts_with('[') {
        if let Some(end) = value.find(']') {
            let inside = &value[1..end];
            let tail = &value[end + 1..];
            if tail.starts_with(':') && tail[1..].parse::<u16>().is_ok() {
                return strip_zone(inside).and_then(|addr| IpAddr::from_str(&addr).ok());
            }
        }
    }
    strip_zone(value).and_then(|addr| IpAddr::from_str(&addr).ok())
}

/// 去掉 IPv6 的 `%zone` 后缀；其余地址原样返回。
fn strip_zone(value: &str) -> Option<String> {
    if value.is_empty() {
        return None;
    }
    if value.starts_with('[') && value.ends_with(']') {
        return strip_zone(&value[1..value.len() - 1]);
    }
    Some(
        value
            .split_once('%')
            .map_or(value, |(addr, _)| addr)
            .to_owned(),
    )
}

impl AppHandler {
    /// 批量查询 IP 归属地；数据库未加载时仅返回 LAN 地址。
    pub(crate) fn handle_geo_lookup(&self, _app: &App, request: &Request) -> Response {
        let mut addresses = Vec::new();
        for value in query_values(&request.query, "ip") {
            for entry in value.split(',') {
                let trimmed = entry.trim();
                if !trimmed.is_empty() {
                    addresses.push(trimmed.to_owned());
                }
            }
        }
        if addresses.len() > MAX_GEO_LOOKUP {
            return json_error(400, "一次最多查询 200 个地址");
        }

        let lang = query_values(&request.query, "lang")
            .into_iter()
            .next()
            .unwrap_or_default();
        // lang 目前只用于确定数据库语言；无 DB 查询可用，保留映射以固定后续接入点。
        let _database_lang = db_lang(&lang);

        let mut items = Map::new();
        for original in addresses {
            let Some(addr) = parse_lookup_addr(&original) else {
                continue;
            };
            if !is_local(addr) {
                // loaded=false：无数据库可查，非本网地址不出现在结果中。
                continue;
            }
            let location = Location {
                country: "LAN".to_owned(),
                ..Location::default()
            };
            items.insert(original, json!({"country": location.country}));
        }
        // 契约要求 city 为 omitempty，LAN 结果不输出该键；loaded 恒为 false。
        let mut response =
            Response::json(200, json!({"loaded": false, "items": items}).to_string());
        response
            .headers
            .push(("cache-control".to_owned(), "no-store".to_owned()));
        response
    }
}
