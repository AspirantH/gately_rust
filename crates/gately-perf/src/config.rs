//! 性能监控配置模型、指标定义、采样换算与采样源抽象。

use serde::{Deserialize, Serialize};

pub const MAX_RULES: usize = 200;
pub const MAX_RULE_SITES: usize = 200;
pub const MAX_DURATION_MINUTES: i32 = 1440;
pub const DEFAULT_MIN_REQUESTS: i32 = 20;
pub const MAX_MIN_REQUESTS: i32 = 1_000_000;
pub const UNKNOWN: f64 = -1.0;

pub const SCOPE_HOST: &str = "host";
pub const SCOPE_PROCESS: &str = "process";
pub const SCOPE_SITE: &str = "site";
pub const SCOPE_UPSTREAM: &str = "upstream";

pub const METRIC_HOST_CPU: &str = "host.cpu";
pub const METRIC_HOST_MEM: &str = "host.mem";
pub const METRIC_HOST_DISK: &str = "host.disk";
pub const METRIC_PROC_CPU: &str = "proc.cpu";
pub const METRIC_PROC_RSS: &str = "proc.rss";
pub const METRIC_SITE_ACTIVE: &str = "site.active";
pub const METRIC_SITE_QPS: &str = "site.qps";
pub const METRIC_SITE_5XX: &str = "site.err5xx";
pub const METRIC_SITE_P95: &str = "site.p95";
pub const METRIC_UPSTREAM_CONNS: &str = "upstream.conns";

pub const OP_GT: &str = ">";
pub const OP_GE: &str = ">=";
pub const OP_LT: &str = "<";
pub const OP_LE: &str = "<=";
pub const LEVEL_WARN: &str = "warn";
pub const LEVEL_ERROR: &str = "error";

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricDef {
    pub id: &'static str,
    pub label: &'static str,
    pub scope: &'static str,
    pub unit: &'static str,
    pub window: bool,
    pub max: f64,
}

/// Go `Metrics` 的完整指标定义，顺序一致。
pub const METRICS: &[MetricDef] = &[
    MetricDef {
        id: METRIC_HOST_CPU,
        label: "主机 CPU 使用率",
        scope: SCOPE_HOST,
        unit: "%",
        window: false,
        max: 100.0,
    },
    MetricDef {
        id: METRIC_HOST_MEM,
        label: "主机内存使用率",
        scope: SCOPE_HOST,
        unit: "%",
        window: false,
        max: 100.0,
    },
    MetricDef {
        id: METRIC_HOST_DISK,
        label: "主机磁盘使用率（配置目录所在分区）",
        scope: SCOPE_HOST,
        unit: "%",
        window: false,
        max: 100.0,
    },
    MetricDef {
        id: METRIC_PROC_CPU,
        label: "Gately 进程 CPU 使用率",
        scope: SCOPE_PROCESS,
        unit: "%",
        window: false,
        max: 100.0,
    },
    MetricDef {
        id: METRIC_PROC_RSS,
        label: "Gately 进程常驻内存",
        scope: SCOPE_PROCESS,
        unit: "MB",
        window: false,
        max: 1_048_576.0,
    },
    MetricDef {
        id: METRIC_SITE_ACTIVE,
        label: "站点进行中的请求数",
        scope: SCOPE_SITE,
        unit: "",
        window: false,
        max: 10_000_000.0,
    },
    MetricDef {
        id: METRIC_SITE_QPS,
        label: "站点每秒请求数",
        scope: SCOPE_SITE,
        unit: "req/s",
        window: true,
        max: 10_000_000.0,
    },
    MetricDef {
        id: METRIC_SITE_5XX,
        label: "站点 5xx 响应比例",
        scope: SCOPE_SITE,
        unit: "%",
        window: true,
        max: 100.0,
    },
    MetricDef {
        id: METRIC_SITE_P95,
        label: "站点首字节延迟 P95",
        scope: SCOPE_SITE,
        unit: "ms",
        window: true,
        max: 3_600_000.0,
    },
    MetricDef {
        id: METRIC_UPSTREAM_CONNS,
        label: "后端节点当前连接数",
        scope: SCOPE_UPSTREAM,
        unit: "",
        window: false,
        max: 10_000_000.0,
    },
];

pub fn metric_by_id(id: &str) -> Option<MetricDef> {
    METRICS.iter().copied().find(|metric| metric.id == id)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Rule {
    pub key: String,
    pub name: String,
    pub group: String,
    pub enable: bool,
    pub metric: String,
    pub op: String,
    pub threshold: f64,
    pub duration: i32,
    pub sites: Vec<String>,
    pub min_requests: i32,
    pub level: String,
    pub remark: String,
}

impl Rule {
    pub fn fill_defaults(&mut self) {
        if self.level.is_empty() {
            self.level = LEVEL_WARN.to_string();
        }
        if metric_by_id(&self.metric)
            .is_some_and(|def| def.window && self.metric != METRIC_SITE_QPS)
            && self.min_requests == 0
        {
            self.min_requests = DEFAULT_MIN_REQUESTS;
        }
    }

    pub fn validate(&mut self) -> Result<(), String> {
        self.fill_defaults();
        self.name = self.name.trim().to_string();
        if self.name.is_empty() {
            return Err("规则名称不能为空".into());
        }
        if self.name.chars().count() > 64 {
            return Err("规则名称不能超过 64 个字符".into());
        }
        self.group = self.group.trim().to_string();
        if self.group.chars().count() > 64 {
            return Err("分组名称不能超过 64 个字符".into());
        }
        self.remark = self.remark.trim().to_string();
        if self.remark.chars().count() > 200 {
            return Err("备注不能超过 200 个字符".into());
        }
        let Some(def) = metric_by_id(&self.metric) else {
            return Err(format!("不支持的指标 {}", self.metric));
        };
        if ![OP_GT, OP_GE, OP_LT, OP_LE].contains(&self.op.as_str()) {
            return Err(format!("不支持的比较符 {}", self.op));
        }
        if !self.threshold.is_finite() || self.threshold < 0.0 || self.threshold > def.max {
            return Err(format!("阈值必须在 0 到 {} 之间", def.max));
        }
        if !(1..=MAX_DURATION_MINUTES).contains(&self.duration) {
            return Err(format!(
                "持续时长必须在 1 到 {MAX_DURATION_MINUTES} 分钟之间"
            ));
        }
        if ![LEVEL_WARN, LEVEL_ERROR].contains(&self.level.as_str()) {
            return Err(format!("不支持的告警级别 {}", self.level));
        }
        if def.scope == SCOPE_SITE || def.scope == SCOPE_UPSTREAM {
            if self.sites.len() > MAX_RULE_SITES {
                return Err(format!("最多指定 {MAX_RULE_SITES} 个站点"));
            }
            let mut seen = Vec::new();
            for site in &self.sites {
                let site = site.trim();
                if site.is_empty() {
                    continue;
                }
                if site.len() > 200 {
                    return Err("站点标识过长".into());
                }
                if !seen.contains(&site.to_string()) {
                    seen.push(site.to_string());
                }
            }
            self.sites = seen;
        } else {
            self.sites.clear();
        }
        if def.window && self.metric != METRIC_SITE_QPS {
            if !(1..=MAX_MIN_REQUESTS).contains(&self.min_requests) {
                return Err(format!("最小请求数必须在 1 到 {MAX_MIN_REQUESTS} 之间"));
            }
        } else {
            self.min_requests = 0;
        }
        Ok(())
    }

    /// 规则签名：这些字段不变时修改名称或级别不重置运行中的计时。
    pub fn signature(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.metric,
            self.op,
            self.threshold,
            self.duration,
            self.min_requests,
            self.sites.join(",")
        )
    }

    /// 判断采样值是否满足条件。
    pub fn compare(&self, value: f64) -> bool {
        match self.op.as_str() {
            OP_GT => value > self.threshold,
            OP_GE => value >= self.threshold,
            OP_LT => value < self.threshold,
            OP_LE => value <= self.threshold,
            _ => false,
        }
    }

    pub fn matches_site(&self, site: &str) -> bool {
        self.sites.is_empty() || self.sites.iter().any(|item| item == site)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FileConfig {
    pub rules: Vec<Rule>,
}

/// 一次主机采样；未知字段为 None。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HostSample {
    pub at: u64,
    pub name: String,
    pub cpu: Option<f64>,
    pub cpu_max: Option<f64>,
    pub mem: Option<f64>,
    pub disk: Option<f64>,
    pub load1: Option<f64>,
    pub proc_cpu: Option<f64>,
    pub proc_cpu_max: Option<f64>,
    pub proc_rss: Option<f64>,
    pub proc_fds: Option<f64>,
    pub goroutines: Option<f64>,
    pub child_cpu: Option<f64>,
    pub child_cpu_max: Option<f64>,
    pub child_rss: Option<f64>,
    pub network_bytes: Option<u64>,
}

/// 采样源输入；真实实现读取 /proc 或执行系统命令，测试用假数据。
#[derive(Debug, Clone, Default)]
pub struct HostSnapshot {
    pub hostname: String,
    pub cpu_usage: Option<f64>,
    pub cpu_load1: Option<f64>,
    pub memory_used: u64,
    pub memory_total: u64,
    pub disk_used: u64,
    pub disk_total: u64,
    pub process_cpu: Option<f64>,
    pub process_rss_bytes: u64,
    pub process_fds: u64,
    pub goroutines: u64,
    pub network_bytes: Option<u64>,
    pub managed_cpu: Vec<f64>,
    pub managed_rss_bytes: Vec<u64>,
}

/// 把采样源快照换算为展示用采样。
pub fn to_host_sample(snapshot: &HostSnapshot, at: u64) -> HostSample {
    let cpu = snapshot.cpu_usage.filter(|value| value.is_finite());
    let mem = percent(snapshot.memory_used, snapshot.memory_total);
    let disk = percent(snapshot.disk_used, snapshot.disk_total);
    let proc_rss = (snapshot.process_rss_bytes > 0)
        .then(|| snapshot.process_rss_bytes as f64 / (1 << 20) as f64);
    let child_cpu = snapshot
        .managed_cpu
        .iter()
        .copied()
        .filter(|value| *value >= 0.0)
        .sum::<f64>();
    let child_rss = snapshot
        .managed_rss_bytes
        .iter()
        .copied()
        .filter(|value| *value > 0)
        .map(|value| value as f64 / (1 << 20) as f64)
        .sum::<f64>();
    HostSample {
        at,
        name: snapshot.hostname.clone(),
        cpu,
        cpu_max: cpu,
        mem,
        disk,
        load1: snapshot.cpu_load1,
        proc_cpu: snapshot.process_cpu,
        proc_cpu_max: snapshot.process_cpu,
        proc_rss,
        proc_fds: (snapshot.process_fds > 0).then_some(snapshot.process_fds as f64),
        goroutines: Some(snapshot.goroutines as f64),
        child_cpu: (!snapshot.managed_cpu.is_empty()).then_some(child_cpu),
        child_cpu_max: (!snapshot.managed_cpu.is_empty()).then_some(child_cpu),
        child_rss: (!snapshot.managed_rss_bytes.is_empty()).then_some(child_rss),
        network_bytes: snapshot.network_bytes,
    }
}

/// 使用率百分比；总量为 0 时返回 None。
pub fn percent(used: u64, total: u64) -> Option<f64> {
    if total == 0 {
        None
    } else {
        Some(used as f64 / total as f64 * 100.0)
    }
}

/// 网络吞吐量（字节/秒）。
pub fn throughput(bytes_delta: u64, seconds: f64) -> Option<f64> {
    if seconds <= 0.0 {
        None
    } else {
        Some(bytes_delta as f64 / seconds)
    }
}

/// P95 等分位数；输入无需排序，空输入返回 None。
pub fn percentile(values: &[f64], fraction: f64) -> Option<f64> {
    if values.is_empty() || !(0.0..=1.0).contains(&fraction) {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let index = ((sorted.len() - 1) as f64 * fraction).round() as usize;
    Some(sorted[index.min(sorted.len() - 1)])
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SiteSample {
    pub key: String,
    pub active: f64,
    pub qps: f64,
    pub err5xx: f64,
    pub p95: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ProcessSample {
    pub module: String,
    pub name: String,
    pub cpu: Option<f64>,
    pub rss: Option<f64>,
}
