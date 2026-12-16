//! `GET /api/metrics` 的 Prometheus 文本输出。
//!
//! 格式与分组规则复刻 Go `internal/module/metrics.go`：同名 family 只输出一次
//! HELP / TYPE，标签键排序并转义，数值用最短十进制表示。
//! 跨模块指标（portforward/stun/ddns/ssl/webservice）暂未聚合，属于明确缺口；
//! goroutine 数与内存分配量在 Rust 侧暂无等价真实来源，按 0 输出。

use super::{unix_now, App, AppHandler, Response};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Sample {
    pub name: String,
    pub help: String,
    /// Go 的 `Family`；为空时按 name 分组。
    pub family: String,
    /// Prometheus TYPE；为空时按 gauge 输出。
    pub kind: String,
    pub labels: BTreeMap<String, String>,
    pub value: f64,
}

impl Sample {
    pub(crate) fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            help: String::new(),
            family: String::new(),
            kind: String::new(),
            labels: BTreeMap::new(),
            value: 0.0,
        }
    }

    pub(crate) fn help(mut self, value: impl Into<String>) -> Self {
        self.help = value.into();
        self
    }

    pub(crate) fn kind(mut self, value: impl Into<String>) -> Self {
        self.kind = value.into();
        self
    }

    pub(crate) fn label(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.labels.insert(key.into(), value.into());
        self
    }

    pub(crate) fn value(mut self, value: f64) -> Self {
        self.value = value;
        self
    }

    fn group(&self) -> &str {
        if self.family.is_empty() {
            &self.name
        } else {
            &self.family
        }
    }
}

fn escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// 对应 Go `strconv.FormatFloat(value, 'g', -1, 64)`：最短十进制，
/// 指数小于 -4 或不小于有效位数时改用科学计数法。
fn format_value(value: f64) -> String {
    if value.is_nan() {
        return "NaN".to_owned();
    }
    if value.is_infinite() {
        return if value.is_sign_negative() {
            "-Inf"
        } else {
            "+Inf"
        }
        .to_owned();
    }
    if value == 0.0 {
        return "0".to_owned();
    }

    // Rust Debug 给出最短可往返表示；据此还原有效数字与十进制指数。
    let text = format!("{value:?}");
    let (mantissa, exponent) = text.split_once('e').map_or((text.as_str(), 0), |(m, e)| {
        (m, e.parse::<i32>().unwrap_or(0))
    });
    let negative = mantissa.starts_with('-');
    let unsigned = mantissa.trim_start_matches('-');
    let (integer, fraction) = unsigned.split_once('.').unwrap_or((unsigned, ""));
    let mut digits = format!("{integer}{fraction}");
    let mut point = integer.len() as i32 + exponent;

    let leading = digits.bytes().take_while(|byte| *byte == b'0').count();
    if leading > 0 {
        digits.drain(..leading);
        point -= leading as i32;
    }
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }
    if digits.is_empty() {
        digits.push('0');
        point = 1;
    }

    // Go 对 shortest 模式的 'g' 使用至少 6 的有效位阈值：100 保持定点，1e6 起转指数。
    let precision = (digits.len() as i32).max(6);
    let exponent10 = point - 1;
    let body = if exponent10 < -4 || exponent10 >= precision {
        let mut sci = digits[..1].to_owned();
        if digits.len() > 1 {
            sci.push('.');
            sci.push_str(&digits[1..]);
        }
        format!(
            "{sci}e{}{:02}",
            if exponent10 >= 0 { '+' } else { '-' },
            exponent10.unsigned_abs()
        )
    } else if point <= 0 {
        format!("0.{}{digits}", "0".repeat(point.unsigned_abs() as usize))
    } else if point as usize >= digits.len() {
        format!("{}{}", digits, "0".repeat(point as usize - digits.len()))
    } else {
        format!(
            "{}.{}",
            &digits[..point as usize],
            &digits[point as usize..]
        )
    };
    if negative {
        format!("-{body}")
    } else {
        body
    }
}

fn format_labels(labels: &BTreeMap<String, String>) -> String {
    if labels.is_empty() {
        return String::new();
    }
    let parts: Vec<String> = labels
        .iter()
        .map(|(key, value)| format!("{}=\"{}\"", key, escape_label(value)))
        .collect();
    format!("{{{}}}", parts.join(","))
}

/// 按 family 分组写出 Prometheus 文本；组顺序为首次出现顺序。
pub(crate) fn write_samples(out: &mut String, samples: &[Sample]) {
    let mut groups: Vec<(String, Vec<&Sample>)> = Vec::new();
    for sample in samples {
        let key = sample.group();
        if let Some((_, members)) = groups.iter_mut().find(|(name, _)| name == key) {
            members.push(sample);
        } else {
            groups.push((key.to_owned(), vec![sample]));
        }
    }
    for (family, members) in groups {
        let first = members[0];
        if !first.help.is_empty() {
            out.push_str(&format!("# HELP {family} {}\n", first.help));
        }
        let kind = if first.kind.is_empty() {
            "gauge"
        } else {
            &first.kind
        };
        out.push_str(&format!("# TYPE {family} {kind}\n"));
        for sample in members {
            out.push_str(&format!(
                "{}{} {}\n",
                sample.name,
                format_labels(&sample.labels),
                format_value(sample.value)
            ));
        }
    }
}

impl AppHandler {
    /// 导出全局指标；抓取需在 bearer_token 中使用 metrics:read 权限。
    pub(crate) fn handle_metrics(&self, app: &App) -> Response {
        let samples = vec![
            Sample::new("gately_build_info")
                .help("Build information; the value is always 1")
                .kind("gauge")
                .label("version", env!("CARGO_PKG_VERSION"))
                .label("commit", option_env!("GATELY_COMMIT").unwrap_or(""))
                // Rust 无 runtime.Version() 等价物，保留空标签维持契约形状。
                .label("goversion", "")
                .value(1.0),
            Sample::new("gately_uptime_seconds")
                .help("Seconds since the process started")
                .kind("gauge")
                .value(unix_now().saturating_sub(app.started_at()) as f64),
            // 暂无 goroutine 概念的等价运行时来源。
            Sample::new("gately_goroutines")
                .help("Number of goroutines")
                .kind("gauge")
                .value(0.0),
            // 暂无对应的进程堆分配读取来源，不使用 gately-perf 做跨模块聚合。
            Sample::new("gately_memory_alloc_bytes")
                .help("Bytes of allocated heap objects")
                .kind("gauge")
                .value(0.0),
        ];
        let mut text = String::new();
        write_samples(&mut text, &samples);
        let mut response = Response::new(200, text);
        response.headers.push((
            "content-type".to_owned(),
            "text/plain; version=0.0.4; charset=utf-8".to_owned(),
        ));
        response
            .headers
            .push(("cache-control".to_owned(), "no-store".to_owned()));
        response
    }
}
