use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub level: String,
    pub source: String,
    pub message: String,
}

#[derive(Debug)]
pub struct LogBuffer {
    capacity: usize,
    entries: Mutex<VecDeque<LogEntry>>,
    modules: Mutex<HashMap<String, VecDeque<LogEntry>>>,
}

impl LogBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Mutex::new(VecDeque::with_capacity(capacity)),
            modules: Mutex::new(HashMap::new()),
        }
    }

    pub fn push(&self, level: &str, source: &str, message: impl Into<String>) {
        let entry = LogEntry {
            level: level.to_string(),
            source: source.to_string(),
            message: message.into(),
        };
        if let Ok(mut all) = self.entries.lock() {
            push_bounded(&mut all, entry.clone(), self.capacity);
        }
        if !source.is_empty() {
            if let Ok(mut modules) = self.modules.lock() {
                let lines = modules.entry(source.to_string()).or_default();
                push_bounded(lines, entry, self.capacity);
            }
        }
    }

    pub fn lines(&self, limit: usize) -> Vec<LogEntry> {
        match self.entries.lock() {
            Ok(all) => all.iter().rev().take(limit).cloned().collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn module_lines(&self, source: &str, limit: usize) -> Vec<LogEntry> {
        match self.modules.lock() {
            Ok(modules) => modules
                .get(source)
                .map(|lines| lines.iter().rev().take(limit).cloned().collect())
                .unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    pub fn clear_module(&self, source: &str) {
        if let Ok(mut modules) = self.modules.lock() {
            modules.remove(source);
        }
    }

    pub fn set_capacity(&self, capacity: usize) {
        if let Ok(mut all) = self.entries.lock() {
            while all.len() > capacity {
                all.pop_front();
            }
        }
        if let Ok(mut modules) = self.modules.lock() {
            for lines in modules.values_mut() {
                while lines.len() > capacity {
                    lines.pop_front();
                }
            }
        }
    }
}

fn push_bounded(lines: &mut VecDeque<LogEntry>, entry: LogEntry, capacity: usize) {
    if capacity == 0 {
        return;
    }
    lines.push_back(entry);
    while lines.len() > capacity {
        lines.pop_front();
    }
}

#[cfg(test)]
mod tests {
    use super::LogBuffer;

    #[test]
    fn keeps_global_and_module_logs() {
        let buf = LogBuffer::new(2);
        buf.push("info", "frp", "one");
        buf.push("warn", "frp", "two");
        buf.push("error", "ssl", "three");
        assert_eq!(buf.lines(10).len(), 2);
        assert_eq!(buf.module_lines("frp", 10)[0].message, "two");
        assert_eq!(buf.module_lines("ssl", 10)[0].message, "three");
        buf.clear_module("ssl");
        assert!(buf.module_lines("ssl", 10).is_empty());
    }
}
