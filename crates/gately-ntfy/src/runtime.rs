//! ntfy 消息发布/订阅状态机与消息格式（复用通知中心的类型定义）。

use gately_notify::{Event, KIND_NTFY};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

const TOPIC_CAPACITY: usize = 1_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Message {
    pub id: u64,
    pub topic: String,
    pub body: String,
    pub title: String,
    pub priority: u32,
    pub tags: String,
    pub time: u64,
}

impl Default for Message {
    fn default() -> Self {
        Self {
            id: 0,
            topic: String::new(),
            body: String::new(),
            title: String::new(),
            priority: 3,
            tags: String::new(),
            time: 0,
        }
    }
}

/// 进程内主题注册表：保存最近消息与订阅者计数，不建立真实网络连接。
#[derive(Debug, Default)]
pub struct TopicStore {
    messages: HashMap<String, VecDeque<Message>>,
    subscribers: HashMap<String, usize>,
    next_id: u64,
}

impl TopicStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// 发布一条消息，返回带唯一 ID 的消息。
    pub fn publish(
        &mut self,
        topic: &str,
        body: impl Into<String>,
        title: impl Into<String>,
        priority: u32,
        tags: impl Into<String>,
        now: u64,
    ) -> Message {
        self.next_id += 1;
        let message = Message {
            id: self.next_id,
            topic: topic.to_string(),
            body: body.into(),
            title: title.into(),
            priority,
            tags: tags.into(),
            time: now,
        };
        let queue = self.messages.entry(topic.to_string()).or_default();
        queue.push_back(message.clone());
        while queue.len() > TOPIC_CAPACITY {
            queue.pop_front();
        }
        message
    }

    /// 订阅：返回 ID 大于 `since` 的消息，订阅者计数加一。
    pub fn subscribe(&mut self, topic: &str, since: Option<u64>) -> Vec<Message> {
        *self.subscribers.entry(topic.to_string()).or_default() += 1;
        let since = since.unwrap_or(0);
        self.messages
            .get(topic)
            .map(|queue| {
                queue
                    .iter()
                    .filter(|message| message.id > since)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn unsubscribe(&mut self, topic: &str) {
        if let Some(count) = self.subscribers.get_mut(topic) {
            *count = count.saturating_sub(1);
        }
    }

    pub fn subscriber_count(&self, topic: &str) -> usize {
        self.subscribers.get(topic).copied().unwrap_or(0)
    }

    pub fn clear(&mut self) {
        self.messages.clear();
        self.subscribers.clear();
    }
}

/// 把通知中心事件映射为 ntfy 消息；渠道类型常量来自 `gately-notify`。
pub fn message_from_event(event: &Event, now: u64) -> Message {
    let priority = match event.level.as_str() {
        gately_notify::LEVEL_ERROR => 5,
        gately_notify::LEVEL_WARN => 4,
        _ => 3,
    };
    let tags = if event.typ == KIND_NTFY {
        KIND_NTFY.to_string()
    } else {
        event.typ.clone()
    };
    Message {
        id: 0,
        topic: event.source.clone(),
        body: if event.message.is_empty() {
            event.title.clone()
        } else {
            event.message.clone()
        },
        title: event.title.clone(),
        priority,
        tags,
        time: now,
    }
}

/// ntfy 发布请求体（JSON 是 ntfy 支持的格式之一）。
pub fn publish_request(topic: &str, message: &Message) -> String {
    serde_json::json!({
        "topic": topic,
        "message": message.body,
        "title": message.title,
        "priority": message.priority,
        "tags": message.tags,
    })
    .to_string()
}

/// ntfy SSE 订阅事件格式。
pub fn subscribe_event(message: &Message) -> String {
    format!(
        "event: message\ndata: {}\n\n",
        serde_json::to_string(message).unwrap_or_else(|_| "{}".into())
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publish_and_subscribe_use_monotonic_ids() {
        let mut store = TopicStore::new();
        let first = store.publish("alerts", "cpu high", "告警", 5, "warning", 100);
        let second = store.publish("alerts", "disk full", "告警", 5, "warning", 101);
        assert!(second.id > first.id);
        let messages = store.subscribe("alerts", Some(first.id));
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].body, "disk full");
        assert_eq!(store.subscriber_count("alerts"), 1);
        store.unsubscribe("alerts");
        assert_eq!(store.subscriber_count("alerts"), 0);
    }

    #[test]
    fn messages_are_scoped_per_topic_and_bounded() {
        let mut store = TopicStore::new();
        for index in 0..(TOPIC_CAPACITY + 5) {
            store.publish("topic", format!("m{index}"), "", 3, "", index as u64);
        }
        store.publish("other", "x", "", 3, "", 1);
        assert_eq!(store.subscribe("topic", None).len(), TOPIC_CAPACITY);
        assert_eq!(store.subscribe("other", None).len(), 1);
    }

    #[test]
    fn notify_event_becomes_ntfy_message() {
        let mut event = Event {
            typ: KIND_NTFY.to_string(),
            message: "cpu high".into(),
            ..Event::default()
        };
        event.source = "alerts".into();
        event.title = "告警".into();
        event.level = gately_notify::LEVEL_ERROR.into();
        let message = message_from_event(&event, 123);
        assert_eq!(message.topic, "alerts");
        assert_eq!(message.body, "cpu high");
        assert_eq!(message.priority, 5);
        assert_eq!(message.tags, KIND_NTFY);
    }

    #[test]
    fn publish_request_and_sse_format() {
        let message = Message {
            id: 7,
            topic: "alerts".into(),
            body: "cpu high".into(),
            title: "告警".into(),
            priority: 5,
            tags: "warning".into(),
            time: 100,
        };
        let request = publish_request("alerts", &message);
        assert!(request.contains("\"message\":\"cpu high\""));
        let sse = subscribe_event(&message);
        assert!(sse.starts_with("event: message\ndata: {"));
        assert!(sse.contains("\"id\":7"));
    }
}
