//! 通用日志接口的查询参数、过滤条件与导出编码。
//!
//! 这里是纯数据处理，不依赖 HTTP 传输层；路由分发在 `lib.rs` 中完成。

use gately_i18n::Lang;
use gately_logbuf::{LogEntry, FIELD_LISTENER};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::IpAddr;

pub(crate) const FIELD_IP: &str = "ip";
pub(crate) const FIELD_HOST: &str = "host";
pub(crate) const FIELD_SITE: &str = "site";
pub(crate) const FIELD_STATUS: &str = "status";
pub(crate) const FIELD_METHOD: &str = "method";
pub(crate) const FIELD_PATH: &str = "path";
pub(crate) const FIELD_RULE: &str = "rule";
pub(crate) const FIELD_USER: &str = "user";
pub(crate) const FIELD_DENY: &str = "deny";
const FIELD_ADMIN: &str = "admin";
const DENY_BAN: &str = "ban";

const EXPORT_FIELD_KEYS: &[&str] = &[
    FIELD_IP,
    FIELD_HOST,
    FIELD_SITE,
    FIELD_STATUS,
    FIELD_METHOD,
    FIELD_PATH,
    FIELD_RULE,
    FIELD_USER,
    FIELD_DENY,
];

/// 已解析的 `GET /logs` 参数。
pub(crate) struct LogQuery {
    pub since: u64,
    pub before: u64,
    pub limit: usize,
    pub filter: LogFilter,
}

impl LogQuery {
    #[allow(dead_code)]
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        Self::parse_with_lang(raw, Lang::ZhCN)
    }

    pub(crate) fn parse_with_lang(raw: &str, lang: Lang) -> Result<Self, String> {
        let query = parse_query(raw);
        Ok(Self {
            since: parse_seq(get(&query, "since"), "since")?,
            before: parse_seq(get(&query, "before"), "before")?,
            limit: parse_limit(get(&query, "limit"))?,
            filter: LogFilter::parse_with_lang(&query, lang)?,
        })
    }
}

/// 日志接口共用的过滤条件，各条件之间为“且”的关系。
pub(crate) struct LogFilter {
    min_level: Option<u8>,
    source: String,
    terms: Vec<String>,
    excludes: Vec<String>,
    ip: Option<IpMatcher>,
    host: String,
    site: String,
    listener: String,
    statuses: Vec<(i32, i32)>,
    hide_banned: bool,
    hide_admin: bool,
    from: Option<i64>,
    to: Option<i64>,
    lang: Lang,
}

impl Default for LogFilter {
    fn default() -> Self {
        Self {
            min_level: None,
            source: String::new(),
            terms: Vec::new(),
            excludes: Vec::new(),
            ip: None,
            host: String::new(),
            site: String::new(),
            listener: String::new(),
            statuses: Vec::new(),
            hide_banned: false,
            hide_admin: false,
            from: None,
            to: None,
            lang: Lang::ZhCN,
        }
    }
}

/// 解析导出接口使用的过滤参数（不解析 `since`/`before`/`limit`）。
#[allow(dead_code)]
pub(crate) fn parse_filter(raw: &str) -> Result<LogFilter, String> {
    parse_filter_with_lang(raw, Lang::ZhCN)
}

pub(crate) fn parse_filter_with_lang(raw: &str, lang: Lang) -> Result<LogFilter, String> {
    LogFilter::parse_with_lang(&parse_query(raw), lang)
}

/// 读取一个查询参数；重复参数取第一个，和 Go 版 `url.Values.Get` 一致。
pub(crate) fn query_value(raw: &str, key: &str) -> String {
    get(&parse_query(raw), key).to_owned()
}

impl LogFilter {
    #[allow(dead_code)]
    fn parse(query: &HashMap<String, String>) -> Result<Self, String> {
        Self::parse_with_lang(query, Lang::ZhCN)
    }

    fn parse_with_lang(query: &HashMap<String, String>, lang: Lang) -> Result<Self, String> {
        let level = get(query, "level");
        let min_level = match level {
            "" | "all" => None,
            value if level_rank(value).is_some() => level_rank(value),
            _ => return Err("level 参数无效".to_owned()),
        };
        let (terms, mut excludes) = parse_keywords(get(query, "q"));
        // exclude 中的词全部视为排除词，写不写前缀 - 都一样。
        let (exclude_terms, exclude_excludes) = parse_keywords(get(query, "exclude"));
        excludes.extend(exclude_terms);
        excludes.extend(exclude_excludes);

        let from = parse_time_param(get(query, "from"), "from")?;
        let to = parse_time_param(get(query, "to"), "to")?;
        if let (Some(from), Some(to)) = (from, to) {
            if from > to {
                return Err("from 不能晚于 to".to_owned());
            }
        }

        let status = get(query, "status");
        let statuses = if status.is_empty() {
            Vec::new()
        } else {
            parse_status(status)
                .ok_or_else(|| "状态码格式无效，可填写 404、4xx 或 500-599".to_owned())?
        };

        Ok(Self {
            min_level,
            source: get(query, "source").trim().to_owned(),
            terms,
            excludes,
            ip: IpMatcher::parse(get(query, "ip")),
            host: get(query, "host").trim().to_lowercase(),
            site: get(query, "site").trim().to_owned(),
            listener: get(query, "listener").trim().to_owned(),
            statuses,
            hide_banned: parse_bool(get(query, "hideBanned")),
            hide_admin: parse_bool(get(query, "hideAdmin")),
            from,
            to,
            lang,
        })
    }

    /// 与 Go 的 `HideIP` 一致：`hideBanned` 时按传入的实时封禁判定隐藏日志。
    pub(crate) fn matches_with(&self, entry: &LogEntry, banned: &dyn Fn(IpAddr) -> bool) -> bool {
        if let Some(min) = self.min_level {
            if level_rank(&entry.level).unwrap_or(0) < min {
                return false;
            }
        }
        if !self.source.is_empty()
            && !entry.source.eq_ignore_ascii_case(&self.source)
            && !(self.lang != Lang::ZhCN
                && gately_i18n::tr(self.lang, &entry.source).eq_ignore_ascii_case(&self.source))
        {
            return false;
        }
        if let Some(from) = self.from {
            if entry.time < from {
                return false;
            }
        }
        if let Some(to) = self.to {
            if entry.time > to {
                return false;
            }
        }
        if self.hide_banned {
            if entry
                .fields
                .get(FIELD_DENY)
                .is_some_and(|value| value == DENY_BAN)
            {
                return false;
            }
            if let Some(ip) = entry
                .fields
                .get(FIELD_IP)
                .and_then(|value| value.parse::<IpAddr>().ok())
            {
                if banned(ip) {
                    return false;
                }
            }
        }
        if self.hide_admin
            && entry
                .fields
                .get(FIELD_ADMIN)
                .is_some_and(|value| !value.is_empty())
        {
            return false;
        }
        if !self.statuses.is_empty() {
            let Ok(code) = entry
                .fields
                .get(FIELD_STATUS)
                .map(String::as_str)
                .unwrap_or("")
                .parse::<i32>()
            else {
                return false;
            };
            if !self
                .statuses
                .iter()
                .any(|&(min, max)| code >= min && code <= max)
            {
                return false;
            }
        }
        if !self.host.is_empty() && !self.match_host(entry) {
            return false;
        }
        if !self.site.is_empty()
            && !entry
                .fields
                .get(FIELD_SITE)
                .is_some_and(|value| value.eq_ignore_ascii_case(&self.site))
        {
            return false;
        }
        if !self.listener.is_empty() && entry.fields.get(FIELD_LISTENER) != Some(&self.listener) {
            return false;
        }
        if let Some(ip) = &self.ip {
            if !ip.matches_entry(entry) {
                return false;
            }
        }
        if self.terms.is_empty() && self.excludes.is_empty() {
            return true;
        }
        let text = self.search_text(entry);
        self.terms.iter().all(|term| text.contains(term))
            && !self.excludes.iter().any(|term| text.contains(term))
    }

    fn match_host(&self, entry: &LogEntry) -> bool {
        let host = entry.fields.get(FIELD_HOST);
        let site = entry.fields.get(FIELD_SITE);
        if host.is_none() && site.is_none() {
            return entry.message.to_lowercase().contains(&self.host);
        }
        host.is_some_and(|value| value.to_lowercase().contains(&self.host))
            || site.is_some_and(|value| value.to_lowercase().contains(&self.host))
    }

    fn search_text(&self, entry: &LogEntry) -> String {
        let mut text = String::with_capacity(entry.source.len() + entry.message.len() + 32);
        text.push_str(&entry.source);
        text.push('\n');
        text.push_str(&entry.message);
        if self.lang != Lang::ZhCN {
            // 用户在界面上看到的是译文；关键词既要能命中原文，也要能命中译文。
            let source = gately_i18n::tr(self.lang, &entry.source);
            if source != entry.source {
                text.push('\n');
                text.push_str(&source);
            }
            let message = gately_i18n::tr_lines(self.lang, &entry.message);
            if message != entry.message {
                text.push('\n');
                text.push_str(&message);
            }
        }
        for (key, value) in &entry.fields {
            // 监听器 key 是内部随机串，界面上看不到，不参与关键词匹配。
            if key == FIELD_LISTENER {
                continue;
            }
            text.push('\n');
            text.push_str(value);
        }
        text.to_lowercase()
    }
}

/// 将一条日志转换为接口 JSON：时间用 RFC 3339 字符串，与 Go 版字段一致。
pub(crate) fn log_to_json(entry: &LogEntry) -> Value {
    let mut out = Map::new();
    out.insert("seq".to_owned(), json!(entry.seq));
    out.insert("time".to_owned(), json!(format_rfc3339(entry.time, true)));
    out.insert("level".to_owned(), json!(entry.level));
    if !entry.source.is_empty() {
        out.insert("source".to_owned(), json!(entry.source));
    }
    out.insert("message".to_owned(), json!(entry.message));
    if !entry.fields.is_empty() {
        out.insert(
            "fields".to_owned(),
            serde_json::to_value(&entry.fields).unwrap_or_else(|_| json!({})),
        );
    }
    Value::Object(out)
}

pub(crate) fn encode_jsonl(entries: &[LogEntry]) -> Vec<u8> {
    let mut out = String::new();
    for entry in entries {
        out.push_str(&log_to_json(entry).to_string());
        out.push('\n');
    }
    out.into_bytes()
}

/// CSV 导出：带 UTF-8 BOM，并对公式注入风险单元格加单引号。
pub(crate) fn encode_csv(entries: &[LogEntry]) -> Vec<u8> {
    let mut row = vec![
        "time".to_owned(),
        "level".to_owned(),
        "source".to_owned(),
        "message".to_owned(),
    ];
    row.extend(EXPORT_FIELD_KEYS.iter().map(|key| (*key).to_owned()));
    let mut out = String::from('\u{feff}');
    out.push_str(&csv_row(&row));
    for entry in entries {
        row[0] = format_rfc3339(entry.time, false);
        row[1] = entry.level.clone();
        row[2] = entry.source.clone();
        row[3] = entry.message.clone();
        for (index, key) in EXPORT_FIELD_KEYS.iter().enumerate() {
            row[4 + index] = entry.fields.get(*key).cloned().unwrap_or_default();
        }
        out.push_str(&csv_row(&row));
    }
    out.into_bytes()
}

pub(crate) fn export_filename(name: &str, extension: &str, now_ms: i64) -> String {
    format!("gately-{name}-logs-{}.{extension}", file_stamp(now_ms))
}

fn parse_query(raw: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        out.entry(percent_decode(key))
            .or_insert_with(|| percent_decode(value));
    }
    out
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = &value[index + 1..index + 3];
                if let Ok(byte) = u8::from_str_radix(hex, 16) {
                    out.push(byte);
                    index += 3;
                } else {
                    out.push(bytes[index]);
                    index += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn get<'a>(query: &'a HashMap<String, String>, key: &str) -> &'a str {
    query.get(key).map(String::as_str).unwrap_or("")
}

fn parse_seq(value: &str, name: &str) -> Result<u64, String> {
    if value.is_empty() {
        return Ok(0);
    }
    value.parse::<u64>().map_err(|_| format!("{name} 参数无效"))
}

fn parse_limit(value: &str) -> Result<usize, String> {
    if value.is_empty() {
        return Ok(0);
    }
    let parsed = value
        .parse::<u64>()
        .map_err(|_| "limit 参数无效".to_owned())?;
    Ok(usize::try_from(parsed).unwrap_or(usize::MAX))
}

fn parse_bool(value: &str) -> bool {
    let value = value.trim();
    value == "1" || value.eq_ignore_ascii_case("true")
}

fn level_rank(level: &str) -> Option<u8> {
    match level {
        "debug" => Some(0),
        "info" => Some(1),
        "warn" => Some(2),
        "error" => Some(3),
        _ => None,
    }
}

fn parse_keywords(raw: &str) -> (Vec<String>, Vec<String>) {
    let mut terms = Vec::new();
    let mut excludes = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut negated = false;
    let mut has = false;
    let mut emit = |current: &mut String, quoted: &mut bool, negated: &mut bool, has: &mut bool| {
        if *has && !current.is_empty() {
            let word = current.to_lowercase();
            if *negated {
                excludes.push(word);
            } else {
                terms.push(word);
            }
        }
        current.clear();
        *quoted = false;
        *negated = false;
        *has = false;
    };
    for ch in raw.chars() {
        match ch {
            '"' => {
                if quoted {
                    emit(&mut current, &mut quoted, &mut negated, &mut has);
                } else {
                    quoted = true;
                    has = true;
                }
            }
            c if !quoted && matches!(c, ' ' | '\t' | '\u{3000}') => {
                emit(&mut current, &mut quoted, &mut negated, &mut has);
            }
            '-' if !quoted && !has => {
                negated = true;
                has = true;
            }
            c => {
                current.push(c);
                has = true;
            }
        }
    }
    emit(&mut current, &mut quoted, &mut negated, &mut has);
    (terms, excludes)
}

fn split_list(value: &str) -> impl Iterator<Item = &str> {
    value
        .split([',', '，', ' ', '\t', ';'])
        .filter(|item| !item.is_empty())
}

fn parse_status(value: &str) -> Option<Vec<(i32, i32)>> {
    let mut out = Vec::new();
    for item in split_list(value) {
        let item = item.trim().to_lowercase();
        let range = if item.len() == 3 && item.ends_with("xx") {
            let digit = item.as_bytes()[0];
            if !(b'1'..=b'5').contains(&digit) {
                return None;
            }
            let min = i32::from(digit - b'0') * 100;
            (min, min + 99)
        } else if let Some((min, max)) = item.split_once('-') {
            (min.parse().ok()?, max.parse().ok()?)
        } else {
            let code = item.parse().ok()?;
            (code, code)
        };
        if range.0 < 100 || range.1 > 599 || range.0 > range.1 {
            return None;
        }
        out.push(range);
    }
    (!out.is_empty()).then_some(out)
}

/// 解析 RFC 3339 时间或至少 12 位的毫秒时间戳。
fn parse_time_param(value: &str, name: &str) -> Result<Option<i64>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let digits = value.trim_start_matches(['+', '-']);
    if digits.bytes().all(|byte| byte.is_ascii_digit()) {
        if digits.len() < 12 {
            return Err(format!("{name} 参数无效"));
        }
        return value
            .parse::<i64>()
            .map(Some)
            .map_err(|_| format!("{name} 参数无效"));
    }
    parse_rfc3339(value)
        .map(Some)
        .ok_or_else(|| format!("{name} 参数无效"))
}

fn parse_rfc3339(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year = read_digits(bytes, 0, 4)?;
    let month = read_digits(bytes, 5, 2)?;
    let day = read_digits(bytes, 8, 2)?;
    let hour = read_digits(bytes, 11, 2)?;
    let minute = read_digits(bytes, 14, 2)?;
    let second = read_digits(bytes, 17, 2)?;
    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    let mut index = 19;
    let mut millis = 0_i64;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            if index - start < 3 {
                millis = millis * 10 + i64::from(bytes[index] - b'0');
            }
            index += 1;
        }
        if index == start {
            return None;
        }
        for _ in 0..(3_usize.saturating_sub(index - start)) {
            millis *= 10;
        }
    }

    let offset_seconds = match bytes.get(index) {
        Some(b'Z') | Some(b'z') if index + 1 == bytes.len() => 0,
        Some(sign @ (b'+' | b'-')) => {
            if index + 6 != bytes.len() || bytes[index + 3] != b':' {
                return None;
            }
            let hours = read_digits(bytes, index + 1, 2)?;
            let minutes = read_digits(bytes, index + 4, 2)?;
            if hours > 23 || minutes > 59 {
                return None;
            }
            let offset = hours * 3600 + minutes * 60;
            if *sign == b'-' {
                -offset
            } else {
                offset
            }
        }
        _ => return None,
    };

    let days = days_from_civil(year, month, day);
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second - offset_seconds;
    seconds
        .checked_mul(1000)
        .and_then(|value| value.checked_add(millis))
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 400 == 0 || (year % 4 == 0 && year % 100 != 0) => 29,
        2 => 28,
        _ => 0,
    }
}

fn read_digits(bytes: &[u8], start: usize, len: usize) -> Option<i64> {
    let slice = bytes.get(start..start + len)?;
    if !slice.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut value = 0_i64;
    for byte in slice {
        value = value * 10 + i64::from(byte - b'0');
    }
    Some(value)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let shifted_month = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    year += i64::from(month <= 2);
    (year, month, day)
}

/// `with_millis` 为 true 时输出类似 Go 的 RFC3339Nano（去掉末尾的 0），否则输出秒精度。
fn format_rfc3339(time: i64, with_millis: bool) -> String {
    let seconds = time.div_euclid(1000);
    let millis = time.rem_euclid(1000);
    let days = seconds.div_euclid(86_400);
    let second_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = second_of_day / 3600;
    let minute = second_of_day % 3600 / 60;
    let second = second_of_day % 60;
    if with_millis && millis > 0 {
        let fraction = format!("{millis:03}").trim_end_matches('0').to_owned();
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{fraction}Z")
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    }
}

fn file_stamp(time: i64) -> String {
    let seconds = time.div_euclid(1000);
    let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
    let second_of_day = seconds.rem_euclid(86_400);
    format!(
        "{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}",
        hour = second_of_day / 3600,
        minute = second_of_day % 3600 / 60,
        second = second_of_day % 60,
    )
}

fn csv_row(fields: &[String]) -> String {
    fields
        .iter()
        .map(|field| csv_escape(field))
        .collect::<Vec<_>>()
        .join(",")
        + "\n"
}

fn csv_escape(field: &str) -> String {
    let safe = match field.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => {
            format!("'{field}")
        }
        _ => field.to_owned(),
    };
    if safe.chars().any(|ch| matches!(ch, ',' | '"' | '\n' | '\r')) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

#[derive(Default)]
struct IpMatcher {
    include: IpSet,
    exclude: IpSet,
}

impl IpMatcher {
    fn parse(value: &str) -> Option<Self> {
        let mut matcher = Self::default();
        for item in split_list(value) {
            let (item, negated) = match item.as_bytes().first() {
                Some(b'!') => (&item[1..], true),
                Some(b'-') => (&item[1..], true),
                _ => (item, false),
            };
            if item.is_empty() {
                continue;
            }
            let set = if negated {
                &mut matcher.exclude
            } else {
                &mut matcher.include
            };
            set.add(item);
        }
        (matcher.include.has_any() || matcher.exclude.has_any()).then_some(matcher)
    }

    fn matches_entry(&self, entry: &LogEntry) -> bool {
        let addresses: Vec<&str> = if let Some(ip) = entry.fields.get(FIELD_IP) {
            vec![ip]
        } else {
            address_tokens(&entry.message)
        };
        if self.exclude.matches_any(&addresses) {
            return false;
        }
        self.include.is_empty() || self.include.matches_any(&addresses)
    }
}

#[derive(Default)]
struct IpSet {
    prefixes: Vec<(IpAddr, u8)>,
    texts: Vec<String>,
}

impl IpSet {
    fn add(&mut self, item: &str) {
        if let Some(prefix) = parse_prefix(item) {
            self.prefixes.push(prefix);
        } else if let Some(address) = parse_address(item) {
            let bits = if address.is_ipv4() { 32 } else { 128 };
            self.prefixes.push((address, bits));
        } else {
            self.texts.push(item.to_lowercase());
        }
    }

    fn has_any(&self) -> bool {
        !self.prefixes.is_empty() || !self.texts.is_empty()
    }

    fn is_empty(&self) -> bool {
        !self.has_any()
    }

    fn matches_any(&self, addresses: &[&str]) -> bool {
        addresses.iter().any(|address| {
            if let Some(parsed) = parse_address(address) {
                if self
                    .prefixes
                    .iter()
                    .any(|&(base, bits)| cidr_contains(base, bits, parsed))
                {
                    return true;
                }
            }
            let lower = address.to_lowercase();
            self.texts.iter().any(|text| lower.contains(text))
        })
    }
}

fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4().map_or(address, IpAddr::V4),
        other => other,
    }
}

fn parse_address(value: &str) -> Option<IpAddr> {
    let value = value.trim();
    if let Ok(address) = value.parse::<IpAddr>() {
        return Some(canonical(address));
    }
    if let Some(inner) = value
        .strip_prefix('[')
        .and_then(|rest| rest.split(']').next())
    {
        if let Ok(address) = inner.parse::<IpAddr>() {
            return Some(canonical(address));
        }
    }
    if let Some((host, _)) = value.rsplit_once(':') {
        if let Ok(address) = host.parse::<IpAddr>() {
            return Some(canonical(address));
        }
    }
    None
}

fn parse_prefix(value: &str) -> Option<(IpAddr, u8)> {
    let (address, bits) = value.split_once('/')?;
    let raw: IpAddr = address.parse().ok()?;
    let bits = bits.parse::<u8>().ok()?;
    // ::ffff:1.2.3.0/120 等价于 IPv4 的 1.2.3.0/24。
    if let IpAddr::V6(v6) = raw {
        if let Some(v4) = v6.to_ipv4() {
            if (96..=128).contains(&bits) {
                return Some((IpAddr::V4(v4), bits - 96));
            }
        }
    }
    let address = canonical(raw);
    let max = if address.is_ipv4() { 32 } else { 128 };
    (bits <= max).then_some((address, bits))
}

fn cidr_contains(base: IpAddr, bits: u8, address: IpAddr) -> bool {
    match (base, address) {
        (IpAddr::V4(base), IpAddr::V4(address)) if bits <= 32 => {
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            u32::from(base) & mask == u32::from(address) & mask
        }
        (IpAddr::V6(base), IpAddr::V6(address)) if bits <= 128 => {
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            u128::from(base) & mask == u128::from(address) & mask
        }
        _ => false,
    }
}

/// 从消息中切出可能是地址的片段：十六进制字符、点、冒号与方括号，且至少含一个点或冒号。
fn address_tokens(message: &str) -> Vec<&str> {
    message
        .split(|ch: char| !(ch.is_ascii_hexdigit() || matches!(ch, '.' | ':' | '[' | ']')))
        .filter_map(|token| {
            let token = token.trim_matches(|ch| matches!(ch, '.' | ':'));
            let token = token
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
                .unwrap_or(token);
            (token.contains('.') || token.contains(':')).then_some(token)
        })
        .collect()
}

/// 只读身份看到的凭据掩码，和 Go 版 `crud.SecretMask` 一致。
pub(crate) const SECRET_MASK: &str = "********";

const SECRET_KEYS: &[&str] = &[
    "password",
    "passwordhash",
    "secret",
    "token",
    "authsecret",
    "privatekey",
    "passphrase",
    "clientsecret",
    "apitoken",
    "secretkey",
    "adminpassword",
    "totpsecret",
    "psk",
    "sessionsecret",
    "agenttoken",
    "authkey",
    "setupkey",
    "networksecret",
    "enckey",
    "hmackey",
    "eabhmac",
    "dashboardpwd",
    "consumerkey",
    "twofakey",
    "signingkey",
    "keypem",
    "authmarkerkey",
    "cipherkey",
];
const OPAQUE_KEYS: &[&str] = &["command", "script", "shutdowncommand", "extraconfig"];
const HEADER_KEYS: &[&str] = &["headers", "requestheaders", "responseheaders"];

fn is_secret_key(key: &str) -> bool {
    SECRET_KEYS.contains(&key)
        || (key.contains("password") && !key.starts_with("has") && !key.ends_with("enabled"))
}

fn token_like(segment: &str) -> bool {
    if segment.len() < 16 {
        return false;
    }
    let letter = segment.bytes().any(|byte| byte.is_ascii_alphabetic());
    let digit = segment.bytes().any(|byte| byte.is_ascii_digit());
    letter && digit
}

fn redact_url(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return raw.to_string();
    };
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..split];
    let suffix = &rest[split..];
    let authority = if let Some((userinfo, host)) = authority.rsplit_once('@') {
        if let Some((user, _)) = userinfo.split_once(':') {
            format!("{user}:{SECRET_MASK}@{host}")
        } else {
            authority.to_string()
        }
    } else {
        authority.to_string()
    };
    let (before_fragment, fragment) = suffix.split_once('#').unwrap_or((suffix, ""));
    let (path, query) = before_fragment
        .split_once('?')
        .unwrap_or((before_fragment, ""));
    let path = path
        .split('/')
        .map(|segment| {
            if token_like(segment) {
                SECRET_MASK
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    let query = if query.is_empty() {
        String::new()
    } else {
        query
            .split('&')
            .map(|pair| {
                let key = pair.split('=').next().unwrap_or(pair);
                format!("{key}={SECRET_MASK}")
            })
            .collect::<Vec<_>>()
            .join("&")
    };
    let mut out = format!("{scheme}://{authority}{path}");
    if !query.is_empty() {
        out.push('?');
        out.push_str(&query);
    }
    if !fragment.is_empty() {
        out.push('#');
        out.push_str(fragment);
    }
    out
}

fn redact_text(text: &str) -> String {
    if !text.contains("://") {
        return text.to_string();
    }
    let Ok(pattern) = Regex::new(r#"[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>]+"#) else {
        return text.to_string();
    };
    pattern
        .replace_all(text, |captures: &regex::Captures| redact_url(&captures[0]))
        .into_owned()
}

fn redact_labelled_lines(
    text: &str,
    separator: char,
    space_after: bool,
    empty_prefix_kept: bool,
) -> String {
    let mut out = String::new();
    for line in text.split_inclusive('\n') {
        let body = line.trim_end_matches(['\r', '\n']);
        let ending = &line[body.len()..];
        let masked = match body.split_once(separator) {
            Some((name, value)) if !value.trim().is_empty() => {
                if space_after {
                    format!("{name}{separator} {SECRET_MASK}")
                } else {
                    format!("{name}{separator}{SECRET_MASK}")
                }
            }
            Some(_) => body.to_string(),
            None if !body.trim().is_empty() && !empty_prefix_kept => SECRET_MASK.to_string(),
            None => body.to_string(),
        };
        out.push_str(&masked);
        out.push_str(ending);
    }
    out
}

/// 只读身份的日志条目脱敏；不修改缓冲区中的原始记录。
pub(crate) fn redact_log_entry(entry: &LogEntry) -> LogEntry {
    let mut out = entry.clone();
    out.source = redact_text(&out.source);
    out.message = redact_text(&out.message);
    for (key, value) in out.fields.iter_mut() {
        let lower = key.to_ascii_lowercase();
        if is_secret_key(&lower) || OPAQUE_KEYS.contains(&lower.as_str()) || lower.contains("args")
        {
            if !value.is_empty() {
                *value = SECRET_MASK.to_string();
            }
            continue;
        }
        if HEADER_KEYS.contains(&lower.as_str()) {
            *value = redact_labelled_lines(value, ':', true, false);
            continue;
        }
        if lower.ends_with("env") {
            *value = redact_labelled_lines(value, '=', false, false);
            continue;
        }
        if lower == "users" {
            *value = redact_labelled_lines(value, ':', false, true);
            continue;
        }
        *value = redact_text(value);
    }
    out
}

/// 按请求语言翻译日志的输出字段；源语言直接返回原记录。
pub(crate) fn translate_log_entry(lang: Lang, entry: &LogEntry) -> LogEntry {
    if lang == Lang::ZhCN {
        return entry.clone();
    }
    let mut out = entry.clone();
    out.message = gately_i18n::tr_lines(lang, &out.message);
    out.source = gately_i18n::tr(lang, &out.source);
    for value in out.fields.values_mut() {
        *value = gately_i18n::tr(lang, value);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_query_and_keywords() {
        let query = parse_query("level=warn&q=%22hello+world%22+-noise&limit=2");
        assert_eq!(get(&query, "level"), "warn");
        assert_eq!(get(&query, "limit"), "2");
        let (terms, excludes) = parse_keywords(get(&query, "q"));
        assert_eq!(terms, vec!["hello world"]);
        assert_eq!(excludes, vec!["noise"]);
    }

    #[test]
    fn parses_time_and_formats_back() {
        let ms = parse_rfc3339("2026-12-15T08:30:12.5+08:00").unwrap();
        assert_eq!(format_rfc3339(ms, true), "2026-12-15T00:30:12.5Z");
        assert_eq!(format_rfc3339(ms, false), "2026-12-15T00:30:12Z");
        assert_eq!(
            parse_time_param("1765758612500", "from").unwrap(),
            Some(1_765_758_612_500)
        );
        assert!(parse_time_param("2026", "from").is_err());
        assert!(parse_rfc3339("2026-02-30T00:00:00Z").is_none());
        assert!(parse_rfc3339("2024-02-29T00:00:00Z").is_some());
        assert_eq!(parse_limit("18446744073709551615").unwrap(), usize::MAX);
    }

    #[test]
    fn exclude_parameter_treats_terms_as_exclusions() {
        let mut query = HashMap::new();
        query.insert("q".to_owned(), "hello -bad".to_owned());
        query.insert("exclude".to_owned(), "\"skip me\" other".to_owned());
        let filter = LogFilter::parse(&query).unwrap();
        assert_eq!(filter.terms, vec!["hello"]);
        assert_eq!(filter.excludes, vec!["bad", "skip me", "other"]);
    }

    #[test]
    fn csv_quotes_and_escapes_formula_cells() {
        assert_eq!(csv_escape(""), "");
        assert_eq!(csv_escape("abc"), "abc");
        assert_eq!(csv_escape("=1+1"), "'=1+1");
        assert_eq!(csv_escape("+1"), "'+1");
        assert_eq!(csv_escape("-1"), "'-1");
        assert_eq!(csv_escape("@x"), "'@x");
        assert_eq!(csv_escape("\tx"), "'\tx");
        assert_eq!(csv_escape("\rx"), "\"'\rx\"");
        assert_eq!(csv_escape("a=b"), "a=b");
        assert_eq!(csv_escape(" 1"), " 1");
        assert_eq!(csv_escape("\nx"), "\"\nx\"");
        assert_eq!(csv_escape("=a,b"), "\"'=a,b\"");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("a\"b"), "\"a\"\"b\"");
    }

    #[test]
    fn redacts_secrets_for_read_only_views() {
        let mut fields = HashMap::new();
        fields.insert("password".to_owned(), "hunter2".to_owned());
        fields.insert(
            "command".to_owned(),
            "curl -H 'Authorization: Bearer x'".to_owned(),
        );
        fields.insert(
            "headers".to_owned(),
            "Authorization: Bearer x\nAccept: */*".to_owned(),
        );
        fields.insert(
            "url".to_owned(),
            "https://user:pass@example.test/Abc1234567890123?token=abc#frag".to_owned(),
        );
        fields.insert("users".to_owned(), "admin:hunter2".to_owned());
        let entry = LogEntry {
            seq: 1,
            time: 1,
            level: "info".to_owned(),
            source: "动态域名".to_owned(),
            message: "visit https://user:pass@example.test/a?token=abc".to_owned(),
            fields,
        };
        let redacted = redact_log_entry(&entry);
        assert_eq!(redacted.fields["password"], SECRET_MASK);
        assert_eq!(redacted.fields["command"], SECRET_MASK);
        assert_eq!(
            redacted.fields["headers"],
            format!("Authorization: {SECRET_MASK}\nAccept: {SECRET_MASK}")
        );
        assert_eq!(
            redacted.fields["url"],
            format!(
                "https://user:{SECRET_MASK}@example.test/{SECRET_MASK}?token={SECRET_MASK}#frag"
            )
        );
        assert_eq!(redacted.fields["users"], format!("admin:{SECRET_MASK}"));
        assert!(redacted.message.contains("user:********@example.test"));
        assert!(redacted.message.contains("token=********"));
        assert_eq!(entry.fields["password"], "hunter2");
    }

    #[test]
    fn translates_log_fields_without_mutating_source() {
        let mut fields = HashMap::new();
        fields.insert("site".to_owned(), "动态域名".to_owned());
        let entry = LogEntry {
            seq: 1,
            time: 1,
            level: "info".to_owned(),
            source: "动态域名".to_owned(),
            message: "动态域名".to_owned(),
            fields,
        };
        let translated = translate_log_entry(Lang::En, &entry);
        assert_eq!(translated.source, "Dynamic DNS");
        assert_eq!(translated.message, "Dynamic DNS");
        assert_eq!(translated.fields["site"], "Dynamic DNS");
        assert_eq!(entry.source, "动态域名");
        assert_eq!(translate_log_entry(Lang::ZhCN, &entry).source, "动态域名");
    }

    #[test]
    fn translation_aware_filter_matches_original_and_translated_text() {
        let entry = |seq: u64, source: &str, message: &str| LogEntry {
            seq,
            time: 1,
            level: "info".to_owned(),
            source: source.to_owned(),
            message: message.to_owned(),
            fields: HashMap::new(),
        };
        let entries = [
            entry(1, "动态域名", "动态域名"),
            entry(2, "request", "动态域名"),
            entry(3, "request", "404 not found"),
        ];
        let count = |filter: LogFilter| {
            entries
                .iter()
                .filter(|entry| filter.matches_with(entry, &|_| false))
                .count()
        };
        let en = |raw: &str| parse_filter_with_lang(raw, Lang::En).unwrap();

        assert_eq!(count(en("q=dynamic")), 2);
        assert_eq!(count(en("q=404")), 1);
        assert_eq!(count(en("source=Dynamic+DNS")), 1);
        assert_eq!(count(en("source=%E5%8A%A8%E6%80%81%E5%9F%9F%E5%90%8D")), 1);
        assert_eq!(count(parse_filter("q=dynamic").unwrap()), 0);
        assert_eq!(count(parse_filter("source=Dynamic+DNS").unwrap()), 0);
    }

    #[test]
    fn hide_banned_uses_live_ip_predicate() {
        let filter =
            LogFilter::parse(&parse_query("hideBanned=1")).expect("hideBanned 参数应可解析");
        let mut fields = HashMap::new();
        fields.insert(FIELD_IP.to_owned(), "203.0.113.7".to_owned());
        let entry = LogEntry {
            seq: 1,
            time: 1,
            level: "info".to_owned(),
            source: "test".to_owned(),
            message: "request".to_owned(),
            fields,
        };
        assert!(filter.matches_with(&entry, &|_| false));
        assert!(!filter.matches_with(&entry, &|ip| ip.to_string() == "203.0.113.7"));

        let mut bad_fields = HashMap::new();
        bad_fields.insert(FIELD_IP.to_owned(), "bad-ip".to_owned());
        let bad_entry = LogEntry {
            fields: bad_fields,
            ..entry.clone()
        };
        assert!(filter.matches_with(&bad_entry, &|_| true));

        let mut denied = HashMap::new();
        denied.insert(FIELD_DENY.to_owned(), DENY_BAN.to_owned());
        let denied_entry = LogEntry {
            fields: denied,
            ..entry
        };
        assert!(!filter.matches_with(&denied_entry, &|_| false));
    }
}
