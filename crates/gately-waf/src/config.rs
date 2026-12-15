//! WAF 模块的配置 DTO、校验与规则决策纯函数；与 Go `waf.go` / `safeline.go` 语义对应。
//!
//! Coraza 引擎与 OWASP CRS 的运行时执行属于网络与平台能力，本 crate 以规则生成文本 +
//! 判定纯函数实现，规则编译/请求送检以状态占位表达，重点保证配置与判定语义可测。

use serde::{Deserialize, Serialize};

pub const RULE_CRS: &str = "crs";
pub const RULE_CUSTOM: &str = "custom";
pub const MODE_BLOCK: &str = "block";
pub const MODE_DETECT: &str = "detect";
pub const BODY_LIMIT_REJECT: &str = "reject";
pub const BODY_LIMIT_PARTIAL: &str = "partial";

const MAX_BODY_LIMIT_MB: i64 = 1024;
const MAX_SAFELINE_TIMEOUT_MS: i64 = 30000;
const MAX_SAFELINE_BODY_KB: i64 = 64 * 1024;
const MAX_GROUP_LEN: usize = 64;
const DEFAULT_BODY_LIMIT_BYTES: i64 = 13_107_200;
const SKIP_BODY_RULE_BASE_ID: i64 = 8_810_000;
const WEBDAV_RULE_BASE_ID: i64 = 8_811_000;

/// 内置 CRS 规则文件（OWASP CRS 4 常用集合）；用于校验与 `/crs` 列表。
pub const CRS_FILES: &[&str] = &[
    "REQUEST-901-INITIALIZATION.conf",
    "REQUEST-905-COMMON-EXCEPTIONS.conf",
    "REQUEST-910-IP-REPUTATION.conf",
    "REQUEST-911-METHOD-ENFORCEMENT.conf",
    "REQUEST-913-SCANNER-DETECTION.conf",
    "REQUEST-920-PROTOCOL-ENFORCEMENT.conf",
    "REQUEST-921-PROTOCOL-ATTACK.conf",
    "REQUEST-930-APPLICATION-ATTACK-LFI.conf",
    "REQUEST-931-APPLICATION-ATTACK-RFI.conf",
    "REQUEST-932-APPLICATION-ATTACK-RCE.conf",
    "REQUEST-933-APPLICATION-ATTACK-PHP.conf",
    "REQUEST-941-APPLICATION-ATTACK-XSS.conf",
    "REQUEST-942-APPLICATION-ATTACK-SQLI.conf",
    "REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf",
    "REQUEST-944-APPLICATION-ATTACK-JAVA.conf",
    "REQUEST-949-BLOCKING-EVALUATION.conf",
    "RESPONSE-950-DATA-LEAKAGES.conf",
    "RESPONSE-951-DATA-LEAKAGES-SQL.conf",
    "RESPONSE-952-DATA-LEAKAGES-JAVA.conf",
    "RESPONSE-953-DATA-LEAKAGES-PHP.conf",
    "RESPONSE-954-DATA-LEAKAGES-IIS.conf",
    "RESPONSE-959-BLOCKING-EVALUATION.conf",
    "RESPONSE-980-CORRELATION.conf",
];

/// 一组规则，对齐 Go `RuleSet`。`type` 为 Rust 关键字，用原始标识符保留 JSON 字段名。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RuleSet {
    pub enable: bool,
    pub remark: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub param: String,
}

/// 雷池检测引擎设置，对齐 Go `SafeLine`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SafeLine {
    pub enable: bool,
    pub addr: String,
    pub timeout_ms: i64,
    pub body_limit_kb: i64,
    pub fail_closed: bool,
}

/// 单个 WAF 实例，对齐 Go `Instance`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Instance {
    pub key: String,
    pub name: String,
    pub group: String,
    pub enable: bool,
    pub mode: String,
    pub paranoia: i64,
    pub inbound_threshold: i64,
    pub outbound_threshold: i64,
    pub rule_sets: Vec<RuleSet>,
    #[serde(rename = "bodyLimitMB")]
    pub body_limit_mb: i64,
    pub body_limit_action: String,
    pub skip_body_paths: String,
    pub webdav: bool,
    pub regex_prefilter: Option<bool>,
    #[serde(rename = "safeline")]
    pub safe_line: SafeLine,
    pub remark: String,
}

/// 文件配置，对齐 Go `fileConfig`；文件名为 `waf.json`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FileConfig {
    pub instances: Vec<Instance>,
}

/// 带统计的输出视图，对齐 Go `InstanceView`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceView {
    #[serde(flatten)]
    pub instance: Instance,
    pub error: String,
    pub blocked: u64,
    pub matched: u64,
    pub safeline_error: String,
    pub safeline_errors: u64,
}

/// 雷池测试接口结果，对齐 Go `SafeLineTestResult`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SafeLineTestResult {
    pub code: i64,
    pub blocked: bool,
    pub message: String,
    pub body: String,
}

fn split_lines(s: &str) -> Vec<String> {
    s.split('\n')
        .map(|line| line.trim().to_owned())
        .filter(|line| !line.is_empty())
        .collect()
}

fn known_crs_file(name: &str) -> bool {
    CRS_FILES.contains(&name)
}

impl SafeLine {
    pub fn fill_defaults(&mut self) {
        if self.timeout_ms == 0 {
            self.timeout_ms = 1000;
        }
        if self.body_limit_kb == 0 {
            self.body_limit_kb = 1024;
        }
    }

    pub fn validate(&mut self) -> Result<(), String> {
        self.addr = self.addr.trim().to_owned();
        self.fill_defaults();
        if !(10..=MAX_SAFELINE_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err("雷池检测超时应为 10~30000 毫秒".into());
        }
        if !(0..=MAX_SAFELINE_BODY_KB).contains(&self.body_limit_kb) {
            return Err("雷池送检请求体上限应为 0~65536 KB".into());
        }
        if !self.enable && self.addr.is_empty() {
            return Ok(());
        }
        validate_safeline_addr(&self.addr)
    }
}

/// 校验雷池检测引擎地址格式（host:port 或 unix:/abs/path）。
pub fn validate_safeline_addr(addr: &str) -> Result<(), String> {
    if addr.is_empty() {
        return Err("请填写雷池检测引擎地址".into());
    }
    if let Some(path) = addr.strip_prefix("unix:") {
        if !path.starts_with('/') {
            return Err("雷池检测引擎的 Unix 套接字应为绝对路径".into());
        }
        return Ok(());
    }
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| format!("雷池检测引擎地址 {addr:?} 无效，应为主机:端口"))?;
    if host.is_empty() {
        return Err(format!("雷池检测引擎地址 {addr:?} 无效，应为主机:端口"));
    }
    let port_num: u16 = port
        .parse()
        .map_err(|_| format!("雷池检测引擎地址 {addr:?} 的端口无效"))?;
    if port_num == 0 {
        return Err(format!("雷池检测引擎地址 {addr:?} 的端口无效"));
    }
    Ok(())
}

impl Instance {
    pub fn fill_defaults(&mut self) {
        if self.mode.is_empty() {
            self.mode = MODE_BLOCK.into();
        }
        if self.paranoia == 0 {
            self.paranoia = 1;
        }
        if self.inbound_threshold <= 0 {
            self.inbound_threshold = 5;
        }
        if self.outbound_threshold <= 0 {
            self.outbound_threshold = 4;
        }
        if self.regex_prefilter.is_none() {
            self.regex_prefilter = Some(true);
        }
        if self.body_limit_action.is_empty() {
            self.body_limit_action = BODY_LIMIT_REJECT.into();
        }
        for rule_set in &mut self.rule_sets {
            if rule_set.kind.is_empty() {
                rule_set.kind = RULE_CRS.into();
            }
        }
        self.safe_line.fill_defaults();
    }

    pub fn validate(&mut self) -> Result<(), String> {
        self.fill_defaults();
        self.group = self.group.trim().to_owned();
        if self.group.chars().count() > MAX_GROUP_LEN {
            return Err(format!("分组名称不能超过 {MAX_GROUP_LEN} 个字符"));
        }
        self.name = self.name.trim().to_owned();
        if self.name.is_empty() {
            return Err("名称不能为空".into());
        }
        if !matches!(self.mode.as_str(), "block" | "detect") {
            return Err(format!("未知模式 {:?}", self.mode));
        }
        if !(1..=4).contains(&self.paranoia) {
            return Err("偏执等级应为 1~4".into());
        }
        if !(0..=MAX_BODY_LIMIT_MB).contains(&self.body_limit_mb) {
            return Err("请求体检查上限应为 0~1024 MB".into());
        }
        if !matches!(self.body_limit_action.as_str(), "reject" | "partial") {
            return Err(format!(
                "未知的请求体超限处理方式 {:?}",
                self.body_limit_action
            ));
        }
        let paths = split_lines(&self.skip_body_paths);
        for path in &paths {
            if !path.starts_with('/')
                || path
                    .chars()
                    .any(|c| c.is_whitespace() || matches!(c, '"' | '\\' | '\''))
            {
                return Err(format!(
                    "跳过请求体检查的路径 {path:?} 无效，应以 / 开头且不含空格、引号或反斜杠"
                ));
            }
        }
        self.skip_body_paths = paths.join("\n");
        for rule_set in &self.rule_sets {
            match rule_set.kind.as_str() {
                "crs" => {
                    for file in split_lines(&rule_set.param) {
                        if !known_crs_file(&file) {
                            return Err(format!("未知的 CRS 规则文件 {file:?}"));
                        }
                    }
                }
                "custom" => {}
                other => return Err(format!("未知的规则类型 {other:?}")),
            }
        }
        self.safe_line.validate()?;
        directives(self)?;
        Ok(())
    }

    pub fn has_rule_sets(&self) -> bool {
        self.rule_sets.iter().any(|rs| rs.enable)
    }

    pub fn prefilter_on(&self) -> bool {
        self.regex_prefilter.unwrap_or(true)
    }
}

/// 判断雷池检测结果是否拦截（Go `t1kResult.blocked()`：非 2xx 且标记拦截）。
pub fn safeline_blocked(http_code: i64, body: &str) -> bool {
    if (200..300).contains(&http_code) {
        return false;
    }
    body.contains("blocked") || http_code == 403
}

/// 生成实例的 SecLang 指令；纯函数，便于单测与尽早发现配置错误。
pub fn directives(inst: &Instance) -> Result<String, String> {
    let mut out = String::new();
    if inst.prefilter_on() {
        out.push_str("SecRxPreFilter On\n");
    }
    out.push_str("Include @coraza.conf-recommended\n");
    if inst.mode == "detect" {
        out.push_str("SecRuleEngine DetectionOnly\n");
    } else {
        out.push_str("SecRuleEngine On\n");
    }
    out.push_str("SecResponseBodyAccess Off\n");
    let body_limit = if inst.body_limit_mb == 0 {
        DEFAULT_BODY_LIMIT_BYTES
    } else {
        inst.body_limit_mb.saturating_mul(1024 * 1024)
    };
    out.push_str(&format!("SecRequestBodyLimit {body_limit}\n"));
    out.push_str(&format!(
        "SecRequestBodyLimitAction {}\n",
        if inst.body_limit_action == "partial" {
            "ProcessPartial"
        } else {
            "Reject"
        }
    ));
    for (index, path) in split_lines(&inst.skip_body_paths).iter().enumerate() {
        out.push_str(&format!(
            "SecRule REQUEST_URI \"@beginsWith {}\" \"id:{},phase:1,nolog,pass,ctl:requestBodyAccess=Off\"\n",
            path,
            SKIP_BODY_RULE_BASE_ID + index as i64
        ));
    }
    if inst.webdav {
        out.push_str("# WebDAV compatibility: allow extended methods and headers\n");
        out.push_str("SecRule REQUEST_METHOD \"!@rx ^(GET|HEAD|POST|OPTIONS|PUT|PATCH|DELETE|PROPFIND|PROPPATCH|MKCOL|COPY|MOVE|LOCK|UNLOCK)$\" \"id:8811000,phase:1,nolog,pass\"\n");
        out.push_str(&format!(
            "SecAction \"id:{},phase:1,nolog,pass,t:none\"\n",
            WEBDAV_RULE_BASE_ID
        ));
    }
    for rule_set in inst.rule_sets.iter().filter(|rs| rs.enable) {
        match rule_set.kind.as_str() {
            "crs" => {
                let files = split_lines(&rule_set.param);
                if files.is_empty() {
                    out.push_str("Include @owasp_crs/*.conf\n");
                } else {
                    for file in files {
                        if !known_crs_file(&file) {
                            return Err(format!("未知的 CRS 规则文件 {file:?}"));
                        }
                        out.push_str(&format!("Include @owasp_crs/{file}\n"));
                    }
                }
            }
            "custom" => {
                if rule_set.param.trim().is_empty() {
                    return Err("自定义规则组不能为空".into());
                }
                out.push_str(rule_set.param.trim());
                out.push('\n');
            }
            other => return Err(format!("未知的规则类型 {other:?}")),
        }
    }
    Ok(out)
}

/// 规则匹配 / 封禁决策纯函数：返回是否应拦截请求。
/// 探测模式永远放行；拦截模式下入站或出站异常分达到阈值即拦截。
pub fn decide_block(
    mode: &str,
    inbound_score: i64,
    inbound_threshold: i64,
    outbound_score: i64,
    outbound_threshold: i64,
) -> bool {
    if mode == "detect" {
        return false;
    }
    inbound_score >= inbound_threshold || outbound_score >= outbound_threshold
}

/// 从 `Host` 头提取主机名，去掉端口与方括号（对齐 Go reqinfo 的主机名处理）。
pub fn host_only(authority: &str) -> String {
    let trimmed = authority.trim();
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            return trimmed[1..end].to_owned();
        }
    }
    match trimmed.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => host.to_owned(),
        _ => trimmed.to_owned(),
    }
}

/// 内置 CRS 规则文件内容占位；真实内容由 coraza-coreruleset 嵌入。
pub fn crs_file_content(name: &str) -> Option<String> {
    if !known_crs_file(name) {
        return None;
    }
    Some(format!(
        "# {name}\n# OWASP CRS 4 placeholder; real rules are embedded in the Go build.\nSecRuleEngine DetectionOnly\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_validation() {
        let mut inst = Instance {
            name: " site ".into(),
            ..Instance::default()
        };
        inst.validate().unwrap();
        assert_eq!(inst.name, "site");
        assert_eq!(inst.mode, "block");
        assert_eq!(inst.paranoia, 1);
        assert_eq!(inst.inbound_threshold, 5);
        assert_eq!(inst.outbound_threshold, 4);
        assert_eq!(inst.body_limit_action, "reject");
        assert_eq!(inst.regex_prefilter, Some(true));
        inst.mode = "bad".into();
        assert!(inst.validate().is_err());
    }

    #[test]
    fn validate_rule_sets_and_paths() {
        let mut inst = Instance {
            name: "waf".into(),
            skip_body_paths: " /api/upload \n\n".into(),
            rule_sets: vec![
                RuleSet {
                    enable: true,
                    param: "REQUEST-942-APPLICATION-ATTACK-SQLI.conf".into(),
                    ..RuleSet::default()
                },
                RuleSet {
                    enable: false,
                    kind: "custom".into(),
                    param: "SecRule ARGS \"@rx attack\" \"id:1\"".into(),
                    ..RuleSet::default()
                },
            ],
            ..Instance::default()
        };
        inst.validate().unwrap();
        assert_eq!(inst.skip_body_paths, "/api/upload");
        inst.rule_sets[0].param = "UNKNOWN.conf".into();
        assert!(inst.validate().is_err());
    }

    #[test]
    fn decide_block_and_host_only() {
        assert!(decide_block("block", 5, 5, 0, 4));
        assert!(decide_block("block", 0, 5, 4, 4));
        assert!(!decide_block("block", 4, 5, 3, 4));
        assert!(!decide_block("detect", 100, 5, 100, 4));
        assert_eq!(host_only("example.com:8080"), "example.com");
        assert_eq!(host_only("[::1]:443"), "::1");
        assert_eq!(host_only("example.com"), "example.com");
    }

    #[test]
    fn directives_cover_modes_and_body_limit() {
        let mut inst = Instance {
            name: "waf".into(),
            ..Instance::default()
        };
        inst.fill_defaults();
        let text = directives(&inst).unwrap();
        assert!(text.contains("SecRuleEngine On"));
        assert!(text.contains("SecRequestBodyLimit 13107200"));
        inst.mode = "detect".into();
        inst.body_limit_mb = 2;
        inst.webdav = true;
        let text = directives(&inst).unwrap();
        assert!(text.contains("SecRuleEngine DetectionOnly"));
        assert!(text.contains("SecRequestBodyLimit 2097152"));
        assert!(text.contains("WebDAV"));
    }

    #[test]
    fn safeline_addr_and_blocked() {
        assert!(validate_safeline_addr("127.0.0.1:8000").is_ok());
        assert!(validate_safeline_addr("unix:/data/snserver.sock").is_ok());
        assert!(validate_safeline_addr("unix:relative.sock").is_err());
        assert!(validate_safeline_addr("127.0.0.1:0").is_err());
        assert!(safeline_blocked(403, "blocked by WAF"));
        assert!(!safeline_blocked(200, "ok"));
    }
}
