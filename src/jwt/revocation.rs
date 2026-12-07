//! Thread-safe in-memory revocation list / one-time-use (replay) guard.
//! Direct port of `sinha/jwt/revocation.py`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_secs() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64()
}

struct Inner {
    items: HashMap<String, Option<f64>>,
    ops: u64,
}

/// Revoked ids (`jti` or family ids) with optional automatic expiry.
pub struct RevocationList {
    inner: Mutex<Inner>,
    max_entries: usize,
}

impl RevocationList {
    pub fn new(max_entries: usize) -> Self {
        RevocationList {
            inner: Mutex::new(Inner {
                items: HashMap::new(),
                ops: 0,
            }),
            max_entries,
        }
    }

    fn purge_locked(inner: &mut Inner, now: f64) {
        inner.items.retain(|_, until| !matches!(until, Some(u) if *u <= now));
    }

    /// Revoke `ident`; `until` (epoch secs, e.g. the token's `exp`) lets it be forgotten.
    pub fn revoke(&self, ident: &str, until: Option<f64>) -> Result<(), &'static str> {
        let now = now_secs();
        let mut inner = self.inner.lock().unwrap();
        inner.ops += 1;
        if inner.ops % 256 == 0 || inner.items.len() >= self.max_entries {
            Self::purge_locked(&mut inner, now);
        }
        if let Some(cur) = inner.items.get(ident).copied() {
            let new_val = match (cur, until) {
                (None, _) | (_, None) => None,
                (Some(c), Some(u)) => Some(c.max(u)),
            };
            inner.items.insert(ident.to_string(), new_val);
            return Ok(());
        }
        if inner.items.len() >= self.max_entries {
            return Err("revocation list is full");
        }
        inner.items.insert(ident.to_string(), until);
        Ok(())
    }

    /// Atomically mark `ident` used. `true` the first time, `false` on replay.
    pub fn consume(&self, ident: &str, until: Option<f64>) -> Result<bool, &'static str> {
        let now = now_secs();
        let mut inner = self.inner.lock().unwrap();
        inner.ops += 1;
        if inner.ops % 256 == 0 {
            Self::purge_locked(&mut inner, now);
        }
        if let Some(cur) = inner.items.get(ident).copied() {
            if cur.is_none() || cur.unwrap() > now {
                return Ok(false);
            }
        } else if inner.items.len() >= self.max_entries {
            Self::purge_locked(&mut inner, now);
            if inner.items.len() >= self.max_entries {
                return Err("revocation list is full");
            }
        }
        inner.items.insert(ident.to_string(), until);
        Ok(true)
    }

    pub fn is_revoked(&self, ident: &str) -> bool {
        let now = now_secs();
        let mut inner = self.inner.lock().unwrap();
        match inner.items.get(ident).copied() {
            None => false,
            Some(Some(until)) if until <= now => {
                inner.items.remove(ident);
                false
            }
            Some(_) => true,
        }
    }

    pub fn purge(&self) -> usize {
        let now = now_secs();
        let mut inner = self.inner.lock().unwrap();
        let before = inner.items.len();
        Self::purge_locked(&mut inner, now);
        before - inner.items.len()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for RevocationList {
    fn default() -> Self {
        Self::new(1_000_000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revoke_and_check() {
        let list = RevocationList::default();
        assert!(!list.is_revoked("a"));
        list.revoke("a", None).unwrap();
        assert!(list.is_revoked("a"));
    }

    #[test]
    fn consume_detects_replay() {
        let list = RevocationList::default();
        assert!(list.consume("t1", None).unwrap());
        assert!(!list.consume("t1", None).unwrap());
    }
}
