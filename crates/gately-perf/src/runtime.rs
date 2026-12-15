//! 环形历史缓冲与告警状态机（纯逻辑，不读取宿主机指标）。

use crate::config::{
    HostSample, Rule, METRIC_HOST_CPU, METRIC_HOST_DISK, METRIC_HOST_MEM, METRIC_PROC_CPU,
    METRIC_PROC_RSS,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

/// 固定容量环形缓冲；超过容量时丢弃最旧的点。
#[derive(Debug, Clone)]
pub struct Ring<T> {
    capacity: usize,
    items: VecDeque<T>,
}

impl<T> Ring<T> {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            items: VecDeque::with_capacity(capacity.max(1)),
        }
    }

    pub fn push(&mut self, item: T) {
        if self.items.len() == self.capacity {
            self.items.pop_front();
        }
        self.items.push_back(item);
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn recent(&self) -> Vec<T>
    where
        T: Clone,
    {
        self.items.iter().cloned().collect()
    }

    pub fn latest(&self) -> Option<&T> {
        self.items.back()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AlertState {
    pub rule: String,
    pub name: String,
    pub metric: String,
    pub state: String,
    pub level: String,
    pub since: u64,
    pub last: u64,
    pub value: f64,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
struct Tracker {
    signature: String,
    since: u64,
    firing: bool,
}

/// 告警引擎：条件持续满足 `duration` 分钟后触发，条件解除后发恢复事件。
#[derive(Debug, Default)]
pub struct Engine {
    trackers: HashMap<String, Tracker>,
}

impl Engine {
    pub fn new() -> Self {
        Self::default()
    }

    /// 采样一次并评估全部启用规则，返回本次产生的告警状态变化。
    pub fn tick(&mut self, now: u64, sample: &HostSample, rules: &[Rule]) -> Vec<AlertState> {
        let mut out = Vec::new();
        for rule in rules {
            if !rule.enable {
                continue;
            }
            let tracker = self.trackers.entry(rule.key.clone()).or_default();
            if tracker.signature != rule.signature() {
                tracker.signature = rule.signature();
                tracker.since = 0;
                tracker.firing = false;
            }
            let Some(value) = metric_value(&rule.metric, sample) else {
                if tracker.firing {
                    out.push(alert(rule, "recovered", now, 0.0, "指标无数据，告警恢复"));
                }
                tracker.reset(now);
                continue;
            };
            if rule.compare(value) {
                if tracker.since == 0 {
                    tracker.since = now;
                }
                let duration = (rule.duration.max(1) as u64) * 60;
                if now.saturating_sub(tracker.since) >= duration {
                    if !tracker.firing {
                        out.push(alert(rule, "firing", now, value, ""));
                    }
                    tracker.firing = true;
                }
            } else {
                if tracker.firing {
                    out.push(alert(rule, "recovered", now, value, "指标已恢复正常"));
                }
                tracker.reset(now);
            }
        }
        out
    }

    /// 当前触发中的告警数量，按规则 key 索引。
    pub fn firing_counts(&self) -> HashMap<String, usize> {
        self.trackers
            .iter()
            .filter(|(_, tracker)| tracker.firing)
            .map(|(key, _)| (key.clone(), 1))
            .collect()
    }

    /// 保留已触发和计时中的规则状态。
    pub fn alerts(&self, rules: &[Rule]) -> Vec<AlertState> {
        rules
            .iter()
            .filter_map(|rule| {
                let tracker = self.trackers.get(&rule.key)?;
                if !tracker.firing && tracker.since == 0 {
                    return None;
                }
                Some(AlertState {
                    rule: rule.key.clone(),
                    name: rule.name.clone(),
                    metric: rule.metric.clone(),
                    state: if tracker.firing { "firing" } else { "pending" }.into(),
                    level: rule.level.clone(),
                    since: tracker.since,
                    last: tracker.since,
                    value: 0.0,
                    message: String::new(),
                })
            })
            .collect()
    }
}

impl Tracker {
    fn reset(&mut self, now: u64) {
        self.firing = false;
        self.since = 0;
        let _ = now;
    }
}

fn alert(rule: &Rule, state: &str, now: u64, value: f64, message: &str) -> AlertState {
    let title = if state == "firing" {
        format!("性能告警：{}", rule.name)
    } else {
        format!("性能告警恢复：{}", rule.name)
    };
    AlertState {
        rule: rule.key.clone(),
        name: rule.name.clone(),
        metric: rule.metric.clone(),
        state: state.into(),
        level: if state == "firing" {
            rule.level.clone()
        } else {
            "info".into()
        },
        since: now,
        last: now,
        value,
        message: if message.is_empty() {
            title
        } else {
            format!("{title}：{message}")
        },
    }
}

/// 从主机采样中读取指标值；站点与后端类指标由站点视图单独评估。
pub fn metric_value(metric: &str, sample: &HostSample) -> Option<f64> {
    match metric {
        METRIC_HOST_CPU => sample.cpu,
        METRIC_HOST_MEM => sample.mem,
        METRIC_HOST_DISK => sample.disk,
        METRIC_PROC_CPU => sample.proc_cpu,
        METRIC_PROC_RSS => sample.proc_rss,
        _ => None,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Point {
    pub t: u64,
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
}

impl From<&HostSample> for Point {
    fn from(sample: &HostSample) -> Self {
        Self {
            t: sample.at,
            cpu: sample.cpu,
            cpu_max: sample.cpu_max,
            mem: sample.mem,
            disk: sample.disk,
            load1: sample.load1,
            proc_cpu: sample.proc_cpu,
            proc_cpu_max: sample.proc_cpu_max,
            proc_rss: sample.proc_rss,
            proc_fds: sample.proc_fds,
            goroutines: sample.goroutines,
            child_cpu: sample.child_cpu,
            child_cpu_max: sample.child_cpu_max,
            child_rss: sample.child_rss,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Overview {
    pub range: String,
    pub step: u64,
    pub series: Vec<Point>,
    pub latest: Option<Point>,
}

/// 按时间档生成总览；当前实现复用环形缓冲中的原始点，分钟/小时档不做二次聚合。
pub fn overview(range: &str, history: &Ring<HostSample>) -> Result<Overview, String> {
    let (range, step) = match range {
        "" | "60s" => ("60s", 5),
        "1h" => ("1h", 60),
        "24h" => ("24h", 300),
        _ => return Err("range 只支持 60s、1h、24h".into()),
    };
    let series = history.recent().iter().map(Point::from).collect();
    let latest = history.latest().map(Point::from);
    Ok(Overview {
        range: range.into(),
        step,
        series,
        latest,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sample {
    pub name: String,
    pub help: String,
    pub value: f64,
}

/// 导出最近一次采样的 Prometheus 指标与触发中的告警数。
pub fn prometheus_samples(
    latest: Option<&HostSample>,
    rules: &[Rule],
    firing: &HashMap<String, usize>,
) -> Vec<Sample> {
    let mut out = Vec::new();
    let mut add = |name: &str, help: &str, value: Option<f64>| {
        if let Some(value) = value {
            out.push(Sample {
                name: name.into(),
                help: help.into(),
                value,
            });
        }
    };
    if let Some(sample) = latest {
        add(
            "gately_host_cpu_usage_percent",
            "Host CPU usage in percent",
            sample.cpu,
        );
        add(
            "gately_host_memory_used_percent",
            "Host memory used in percent",
            sample.mem,
        );
        add(
            "gately_host_disk_used_percent",
            "Used percent of the disk holding the config directory",
            sample.disk,
        );
        add(
            "gately_host_load1",
            "Host 1 minute load average",
            sample.load1,
        );
        add(
            "gately_process_cpu_usage_percent",
            "Gately process CPU usage in percent of all cores",
            sample.proc_cpu,
        );
        add(
            "gately_process_resident_memory_bytes",
            "Gately process resident memory in bytes",
            sample.proc_rss.map(|value| value * (1 << 20) as f64),
        );
        add(
            "gately_process_open_fds",
            "Gately process open file descriptors",
            sample.proc_fds,
        );
    }
    for rule in rules {
        if rule.enable {
            add(
                "gately_perf_alerts_firing",
                "Alert instances currently firing for each enabled performance alert rule",
                Some(firing.get(&rule.key).copied().unwrap_or(0) as f64),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(threshold: f64) -> Rule {
        Rule {
            key: "r1".into(),
            name: "cpu".into(),
            enable: true,
            metric: METRIC_HOST_CPU.into(),
            op: crate::config::OP_GT.into(),
            threshold,
            duration: 1,
            level: crate::config::LEVEL_WARN.into(),
            ..Rule::default()
        }
    }

    fn sample(cpu: f64) -> HostSample {
        HostSample {
            at: 1_000,
            cpu: Some(cpu),
            ..HostSample::default()
        }
    }

    #[test]
    fn ring_buffer_drops_oldest() {
        let mut ring = Ring::new(2);
        ring.push(1);
        ring.push(2);
        ring.push(3);
        assert_eq!(ring.recent(), vec![2, 3]);
        assert_eq!(ring.latest(), Some(&3));
    }

    #[test]
    fn alert_waits_for_duration_then_recovers() {
        let mut engine = Engine::new();
        let rule = rule(80.0);
        assert!(engine
            .tick(1_000, &sample(90.0), std::slice::from_ref(&rule))
            .is_empty());
        let fired = engine.tick(1_061, &sample(90.0), std::slice::from_ref(&rule));
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].state, "firing");
        let recovered = engine.tick(1_062, &sample(10.0), std::slice::from_ref(&rule));
        assert_eq!(recovered[0].state, "recovered");
        assert!(engine.firing_counts().is_empty());
    }

    #[test]
    fn alert_signature_change_resets_timer() {
        let mut engine = Engine::new();
        let rule = rule(80.0);
        engine.tick(1_000, &sample(90.0), std::slice::from_ref(&rule));
        let mut changed = rule.clone();
        changed.threshold = 85.0;
        engine.tick(1_061, &sample(90.0), &[changed]);
        assert!(engine.firing_counts().is_empty());
    }

    #[test]
    fn overview_supports_three_ranges() {
        let mut ring = Ring::new(10);
        ring.push(sample(10.0));
        assert_eq!(overview("", &ring).unwrap().step, 5);
        assert_eq!(overview("1h", &ring).unwrap().range, "1h");
        assert_eq!(overview("24h", &ring).unwrap().step, 300);
        assert!(overview("7d", &ring).is_err());
    }
}
