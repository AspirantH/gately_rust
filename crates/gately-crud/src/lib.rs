use std::sync::Mutex;

pub trait CrudRecord: Clone {
    fn key(&self) -> &str;
    fn set_key(&mut self, key: String);
    fn enabled(&self) -> bool;
    fn set_enabled(&mut self, enabled: bool);
    fn order(&self) -> u64;
    fn set_order(&mut self, order: u64);
}

#[derive(Debug)]
pub struct Collection<T: CrudRecord> {
    items: Mutex<Vec<T>>,
}

impl<T: CrudRecord> Default for Collection<T> {
    fn default() -> Self {
        Self {
            items: Mutex::new(Vec::new()),
        }
    }
}

impl<T: CrudRecord> Collection<T> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn list(&self) -> Vec<T> {
        let mut items = match self.items.lock() {
            Ok(items) => items.clone(),
            Err(_) => return Vec::new(),
        };
        items.sort_by_key(|item| (item.order(), item.key().to_string()));
        items
    }

    pub fn get(&self, key: &str) -> Option<T> {
        self.items
            .lock()
            .ok()?
            .iter()
            .find(|item| item.key() == key)
            .cloned()
    }

    pub fn upsert(&self, mut item: T) -> T {
        if let Ok(mut items) = self.items.lock() {
            if let Some(old) = items.iter_mut().find(|old| old.key() == item.key()) {
                item.set_order(old.order());
                *old = item.clone();
            } else {
                let next = items.iter().map(|x| x.order()).max().unwrap_or(0) + 1;
                item.set_order(next);
                items.push(item.clone());
            }
        }
        item
    }

    pub fn remove(&self, key: &str) -> Option<T> {
        let mut removed = None;
        if let Ok(mut items) = self.items.lock() {
            if let Some(pos) = items.iter().position(|item| item.key() == key) {
                removed = Some(items.remove(pos));
            }
        }
        removed
    }

    pub fn set_enabled(&self, key: &str, enabled: bool) -> bool {
        if let Ok(mut items) = self.items.lock() {
            if let Some(item) = items.iter_mut().find(|item| item.key() == key) {
                item.set_enabled(enabled);
                return true;
            }
        }
        false
    }

    pub fn set_all_enabled(&self, enabled: bool) {
        if let Ok(mut items) = self.items.lock() {
            for item in items.iter_mut() {
                item.set_enabled(enabled);
            }
        }
    }

    pub fn move_to(&self, key: &str, to: usize) -> bool {
        if let Ok(mut items) = self.items.lock() {
            let from = match items.iter().position(|item| item.key() == key) {
                Some(pos) => pos,
                None => return false,
            };
            let item = items.remove(from);
            let to = to.min(items.len());
            items.insert(to, item);
            for (i, item) in items.iter_mut().enumerate() {
                item.set_order(i as u64);
            }
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::{Collection, CrudRecord};

    #[derive(Clone, Debug)]
    struct Rule {
        key: String,
        enabled: bool,
        order: u64,
    }

    impl CrudRecord for Rule {
        fn key(&self) -> &str {
            &self.key
        }
        fn set_key(&mut self, key: String) {
            self.key = key;
        }
        fn enabled(&self) -> bool {
            self.enabled
        }
        fn set_enabled(&mut self, enabled: bool) {
            self.enabled = enabled;
        }
        fn order(&self) -> u64 {
            self.order
        }
        fn set_order(&mut self, order: u64) {
            self.order = order;
        }
    }

    #[test]
    fn crud_operations() {
        let coll = Collection::new();
        coll.upsert(Rule {
            key: "b".into(),
            enabled: false,
            order: 0,
        });
        coll.upsert(Rule {
            key: "a".into(),
            enabled: true,
            order: 0,
        });
        assert_eq!(coll.list()[0].key, "b");
        assert!(coll.set_enabled("a", false));
        coll.move_to("a", 0);
        assert_eq!(coll.list()[0].key, "a");
        assert!(coll.remove("b").is_some());
        assert_eq!(coll.list().len(), 1);
    }
}
