use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

/// Result of checking a presented refresh token against its family's history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReuseCheck {
    /// This is the current, most-recently-issued token for its family.
    Valid,
    /// This family exists and has a different current token (or has been
    /// revoked outright) — this token is stale. Treat as a signal of theft:
    /// the caller must revoke the whole family.
    Reused,
    /// This family has no record at all. Distinct from `Reused` so callers can
    /// tell "replay of a known, rotated-away token" from "token referencing a
    /// family we never issued," though both should be rejected.
    Unknown,
}

/// Tracks refresh token rotation chains ("families") so that a token which has
/// already been rotated away can be recognized if it is ever presented again —
/// the signature of a stolen refresh token being used alongside the legitimate
/// one — and the entire chain can be killed in response.
///
/// This is a distinct concern from `RevocationStore`: that trait answers
/// "has this exact jti been revoked?"; this one answers "is this jti the
/// current, legitimate member of its rotation chain, or evidence of replay?"
pub trait RefreshTokenStore: Send + Sync {
    /// Records `jti` as the new current token for `family_id`, superseding
    /// whatever was previously current for that family (if anything).
    fn record(&self, family_id: &str, jti: &str);

    /// Checks whether `jti` is the current token for `family_id`.
    fn check(&self, family_id: &str, jti: &str) -> ReuseCheck;

    /// Revokes every token in this family. After this call, `check` must never
    /// return `Valid` for this family again, regardless of which jti is
    /// presented.
    fn revoke_family(&self, family_id: &str);
}

#[derive(Default)]
struct State {
    current_jti_by_family: HashMap<String, String>,
    revoked_families: HashSet<String>,
}

/// An in-memory, process-lifetime-only refresh token store.
///
/// Not persisted and not shared across gateway instances. As with
/// `InMemoryRevocationStore`, this must be replaced by a persistent store
/// before any multi-instance or restart-sensitive deployment — a restart
/// forgets every family, which would let a previously-rotated-away token be
/// treated as `Unknown` instead of `Reused`.
#[derive(Default)]
pub struct InMemoryRefreshTokenStore {
    state: RwLock<State>,
}

impl InMemoryRefreshTokenStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl RefreshTokenStore for InMemoryRefreshTokenStore {
    fn record(&self, family_id: &str, jti: &str) {
        let mut state = self
            .state
            .write()
            .expect("refresh token store lock poisoned");
        state
            .current_jti_by_family
            .insert(family_id.to_owned(), jti.to_owned());
    }

    fn check(&self, family_id: &str, jti: &str) -> ReuseCheck {
        let state = self
            .state
            .read()
            .expect("refresh token store lock poisoned");

        if state.revoked_families.contains(family_id) {
            return ReuseCheck::Reused;
        }

        match state.current_jti_by_family.get(family_id) {
            Some(current) if current == jti => ReuseCheck::Valid,
            Some(_) => ReuseCheck::Reused,
            None => ReuseCheck::Unknown,
        }
    }

    fn revoke_family(&self, family_id: &str) {
        let mut state = self
            .state
            .write()
            .expect("refresh token store lock poisoned");
        state.revoked_families.insert(family_id.to_owned());
        state.current_jti_by_family.remove(family_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_family_is_reported_as_unknown() {
        let store = InMemoryRefreshTokenStore::new();
        assert_eq!(store.check("family-a", "jti-1"), ReuseCheck::Unknown);
    }

    #[test]
    fn recorded_current_jti_is_valid() {
        let store = InMemoryRefreshTokenStore::new();
        store.record("family-a", "jti-1");
        assert_eq!(store.check("family-a", "jti-1"), ReuseCheck::Valid);
    }

    #[test]
    fn stale_jti_after_rotation_is_reused() {
        let store = InMemoryRefreshTokenStore::new();
        store.record("family-a", "jti-1");
        store.record("family-a", "jti-2"); // rotation: jti-2 supersedes jti-1

        assert_eq!(store.check("family-a", "jti-1"), ReuseCheck::Reused);
        assert_eq!(store.check("family-a", "jti-2"), ReuseCheck::Valid);
    }

    #[test]
    fn revoked_family_is_always_reused_regardless_of_jti() {
        let store = InMemoryRefreshTokenStore::new();
        store.record("family-a", "jti-1");
        store.revoke_family("family-a");

        assert_eq!(store.check("family-a", "jti-1"), ReuseCheck::Reused);
        assert_eq!(
            store.check("family-a", "jti-never-issued"),
            ReuseCheck::Reused
        );
    }

    #[test]
    fn families_are_independent() {
        let store = InMemoryRefreshTokenStore::new();
        store.record("family-a", "jti-1");
        store.revoke_family("family-a");
        store.record("family-b", "jti-2");

        assert_eq!(store.check("family-b", "jti-2"), ReuseCheck::Valid);
    }

    #[test]
    fn recording_again_for_a_revoked_family_does_not_resurrect_it() {
        let store = InMemoryRefreshTokenStore::new();
        store.record("family-a", "jti-1");
        store.revoke_family("family-a");
        store.record("family-a", "jti-2");

        assert_eq!(store.check("family-a", "jti-2"), ReuseCheck::Reused);
    }
}
