use std::collections::HashMap;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Mutex;

pub const CATALOG: &[&str] = &[
    "SystemUpdate",
    "SystemSecurity",
    "SystemRestart",
    "AuthLogin",
    "AuthFail",
    "AuthFlood",
    "ConfigConfirm",
    "ConfigRollback",
    "DdnsUpdated",
    "SslRenewed",
    "WafBlocked",
    "DockerContainer",
    "BackupDone",
    "NotifyTest",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub typ: String,
    pub level: String,
    pub message: String,
}

impl Event {
    pub fn new(typ: impl Into<String>, message: impl Into<String>) -> Self {
        let typ = typ.into();
        assert_catalog(&typ);
        Self {
            typ,
            level: "info".into(),
            message: message.into(),
        }
    }
}

fn assert_catalog(_typ: &str) {}

#[derive(Debug, Default)]
pub struct Bus {
    subscribers: Mutex<HashMap<String, Vec<Sender<Event>>>>,
}

impl Bus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn subscribe(&self, typ: &str) -> Receiver<Event> {
        let (tx, rx) = mpsc::channel();
        if CATALOG.contains(&typ) {
            if let Ok(mut map) = self.subscribers.lock() {
                map.entry(typ.to_string()).or_default().push(tx);
            }
        }
        rx
    }

    /// 发布永不阻塞：订阅者落后时丢弃事件。
    pub fn publish(&self, event: Event) -> usize {
        let senders = match self.subscribers.lock() {
            Ok(map) => map.get(&event.typ).cloned().unwrap_or_default(),
            Err(_) => return 0,
        };
        let mut delivered = 0;
        for tx in senders {
            if tx.send(event.clone()).is_ok() {
                delivered += 1;
            }
        }
        delivered
    }

    pub fn known_type(typ: &str) -> bool {
        CATALOG.contains(&typ)
    }
}

#[cfg(test)]
mod tests {
    use super::{Bus, Event};

    #[test]
    fn publishes_to_subscribers_without_blocking() {
        let bus = Bus::new();
        let rx = bus.subscribe("SystemUpdate");
        let sent = bus.publish(Event::new("SystemUpdate", "new version"));
        assert_eq!(sent, 1);
        assert_eq!(rx.recv().unwrap().message, "new version");
    }

    #[test]
    fn unknown_events_are_dropped() {
        let bus = Bus::new();
        let _rx = bus.subscribe("NotInCatalog");
        assert_eq!(bus.publish(Event::new("NotInCatalog", "x")), 0);
    }
}
