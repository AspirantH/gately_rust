//! 批量修改期间的“暂缓生效”队列：暂缓期间照常保存配置，结束时按登记顺序一次性生效。

use std::sync::{Mutex, OnceLock};

type Action = Box<dyn FnOnce() + Send>;

struct Item {
    module: String,
    key: String,
    action: Action,
}

#[derive(Default)]
struct State {
    active: bool,
    queue: Vec<Item>,
}

static STATE: OnceLock<Mutex<State>> = OnceLock::new();

fn state() -> &'static Mutex<State> {
    STATE.get_or_init(|| Mutex::new(State::default()))
}

/// 是否处于暂缓生效期间。
pub fn active() -> bool {
    state().lock().map(|s| s.active).unwrap_or(false)
}

/// 开始暂缓生效。
pub fn begin() {
    if let Ok(mut state) = state().lock() {
        state.active = true;
    }
}

/// 暂缓期间登记一个生效动作；同一 module + key 只保留一次。
pub fn defer<F>(module: &str, key: &str, action: F) -> bool
where
    F: FnOnce() + Send + 'static,
{
    let Ok(mut state) = state().lock() else {
        return false;
    };
    if !state.active {
        return false;
    }
    if state
        .queue
        .iter()
        .any(|item| item.module == module && item.key == key)
    {
        return true;
    }
    state.queue.push(Item {
        module: module.to_owned(),
        key: key.to_owned(),
        action: Box::new(action),
    });
    true
}

/// 已登记但尚未生效的项目。
pub fn pending() -> Vec<(String, String)> {
    state()
        .lock()
        .map(|state| {
            state
                .queue
                .iter()
                .map(|item| (item.module.clone(), item.key.clone()))
                .collect()
        })
        .unwrap_or_default()
}

/// 结束暂缓并按登记顺序执行全部动作，返回执行数量。动作执行时不持锁。
pub fn release() -> usize {
    let queue = {
        let Ok(mut state) = state().lock() else {
            return 0;
        };
        state.active = false;
        std::mem::take(&mut state.queue)
    };
    let count = queue.len();
    for item in queue {
        (item.action)();
    }
    count
}

/// 结束暂缓并丢弃登记的动作。
pub fn drop() {
    if let Ok(mut state) = state().lock() {
        state.active = false;
        state.queue.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::{active, begin, defer, drop, pending, release};
    use std::sync::{Arc, Mutex};

    #[test]
    fn queue_deduplicates_releases_in_order_and_drops() {
        drop();
        assert!(!active());
        assert!(!defer("a", "1", || {}));

        let order = Arc::new(Mutex::new(Vec::new()));
        begin();
        assert!(active());
        for key in ["first", "second"] {
            let order = Arc::clone(&order);
            assert!(defer("module", key, move || order
                .lock()
                .unwrap()
                .push(key)));
        }
        let order2 = Arc::clone(&order);
        assert!(defer("module", "first", move || order2
            .lock()
            .unwrap()
            .push("duplicate")));
        assert_eq!(
            pending(),
            vec![
                ("module".to_owned(), "first".to_owned()),
                ("module".to_owned(), "second".to_owned()),
            ]
        );
        assert_eq!(release(), 2);
        assert!(!active());
        assert!(pending().is_empty());
        assert_eq!(*order.lock().unwrap(), vec!["first", "second"]);

        begin();
        assert!(defer("module", "third", || {}));
        drop();
        assert!(!active());
        assert!(pending().is_empty());
    }
}
