use std::collections::HashSet;
use std::sync::RwLock;

/// Tracks revoked token IDs (`jti`s) so a logged-out or rotated-away token can be
/// rejected even though it has not yet expired.
///
/// This is deliberately a trait: the in-memory implementation below is a dev/
/// bootstrap store that loses all state on restart. It gets swapped for a
/// persistent, ledger- or database-backed store once that work lands, without
/// touching any caller of this trait.
pub trait RevocationStore: Send + Sync {
    /// Marks a token ID as revoked. Idempotent: revoking an already-revoked
    /// `jti` has no additional effect.
    fn revoke(&self, jti: &str);

    /// Returns true if this token ID has been revoked.
    fn is_revoked(&self, jti: &str) -> bool;
}

/// An in-memory, process-lifetime-only revocation store.
///
/// Not persisted and not shared across gateway instances. Suitable for
/// standalone dev use and for the current single-process deployment; must be
/// replaced before any multi-instance or restart-sensitive deployment.
#[derive(Default)]
pub struct InMemoryRevocationStore {
    revoked: RwLock<HashSet<String>>,
}

impl InMemoryRevocationStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl RevocationStore for InMemoryRevocationStore {
    fn revoke(&self, jti: &str) {
        // A write-lock holder that panics mid-write would poison the lock for
        // everyone after it; since revocation is a security control, fail
        // loudly (panic) rather than silently treat every future check as
        // "not revoked".
        let mut revoked = self
            .revoked
            .write()
            .expect("revocation store lock poisoned");
        revoked.insert(jti.to_owned());
    }

    fn is_revoked(&self, jti: &str) -> bool {
        let revoked = self.revoked.read().expect("revocation store lock poisoned");
        revoked.contains(jti)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrevoked_token_is_not_revoked() {
        let store = InMemoryRevocationStore::new();
        assert!(!store.is_revoked("some-jti"));
    }

    #[test]
    fn revoked_token_is_reported_as_revoked() {
        let store = InMemoryRevocationStore::new();
        store.revoke("some-jti");
        assert!(store.is_revoked("some-jti"));
    }

    #[test]
    fn revoking_is_idempotent() {
        let store = InMemoryRevocationStore::new();
        store.revoke("some-jti");
        store.revoke("some-jti");
        assert!(store.is_revoked("some-jti"));
    }

    #[test]
    fn revoking_one_jti_does_not_affect_another() {
        let store = InMemoryRevocationStore::new();
        store.revoke("jti-a");
        assert!(store.is_revoked("jti-a"));
        assert!(!store.is_revoked("jti-b"));
    }

    #[test]
    fn store_is_shared_correctly_across_threads() {
        use std::sync::Arc;
        use std::thread;

        let store: Arc<dyn RevocationStore> = Arc::new(InMemoryRevocationStore::new());

        let mut handles = Vec::new();
        for i in 0..8 {
            let store = Arc::clone(&store);
            handles.push(thread::spawn(move || {
                store.revoke(&format!("jti-{i}"));
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }

        for i in 0..8 {
            assert!(store.is_revoked(&format!("jti-{i}")));
        }
    }
}
