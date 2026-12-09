use std::sync::Mutex;

#[derive(Debug, Default)]
pub struct ApplyHold {
    depth: Mutex<usize>,
}

impl ApplyHold {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn defer(&self) -> ApplyGuard<'_> {
        if let Ok(mut depth) = self.depth.lock() {
            *depth += 1;
        }
        ApplyGuard { hold: self }
    }

    pub fn held(&self) -> bool {
        self.depth.lock().map(|d| *d > 0).unwrap_or(false)
    }
}

#[derive(Debug)]
pub struct ApplyGuard<'a> {
    hold: &'a ApplyHold,
}

impl Drop for ApplyGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut depth) = self.hold.depth.lock() {
            *depth = depth.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ApplyHold;

    #[test]
    fn guard_defers_until_all_dropped() {
        let hold = ApplyHold::new();
        {
            let _a = hold.defer();
            let _b = hold.defer();
            assert!(hold.held());
        }
        assert!(!hold.held());
    }
}
