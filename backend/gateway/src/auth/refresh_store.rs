use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

use async_trait::async_trait;
use sqlx::PgPool;

use super::store_error::AuthStoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReuseCheck {
    Valid,
    Reused,
    Unknown,
}

#[async_trait]
pub trait RefreshTokenStore: Send + Sync {
    async fn record(&self, family_id: &str, jti: &str) -> Result<(), AuthStoreError>;

    /// Atomically validates the presented JTI and replaces it with new_jti.
    async fn rotate(
        &self,
        family_id: &str,
        presented_jti: &str,
        new_jti: &str,
    ) -> Result<ReuseCheck, AuthStoreError>;

    async fn revoke_family(&self, family_id: &str) -> Result<(), AuthStoreError>;
}

#[derive(Default)]
struct State {
    current_jti_by_family: HashMap<String, String>,
    revoked_families: HashSet<String>,
}

#[derive(Default)]
pub struct InMemoryRefreshTokenStore {
    state: RwLock<State>,
}

impl InMemoryRefreshTokenStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl RefreshTokenStore for InMemoryRefreshTokenStore {
    async fn record(&self, family_id: &str, jti: &str) -> Result<(), AuthStoreError> {
        let mut state = self
            .state
            .write()
            .expect("refresh token store lock poisoned");

        if !state.revoked_families.contains(family_id) {
            state
                .current_jti_by_family
                .insert(family_id.to_owned(), jti.to_owned());
        }

        Ok(())
    }

    async fn rotate(
        &self,
        family_id: &str,
        presented_jti: &str,
        new_jti: &str,
    ) -> Result<ReuseCheck, AuthStoreError> {
        let mut state = self
            .state
            .write()
            .expect("refresh token store lock poisoned");

        if state.revoked_families.contains(family_id) {
            return Ok(ReuseCheck::Reused);
        }

        match state.current_jti_by_family.get(family_id) {
            Some(current) if current == presented_jti => {
                state
                    .current_jti_by_family
                    .insert(family_id.to_owned(), new_jti.to_owned());
                Ok(ReuseCheck::Valid)
            }
            Some(_) => Ok(ReuseCheck::Reused),
            None => Ok(ReuseCheck::Unknown),
        }
    }

    async fn revoke_family(&self, family_id: &str) -> Result<(), AuthStoreError> {
        let mut state = self
            .state
            .write()
            .expect("refresh token store lock poisoned");
        state.revoked_families.insert(family_id.to_owned());
        state.current_jti_by_family.remove(family_id);
        Ok(())
    }
}

/// PostgreSQL-backed refresh-token family store.
///
/// Expected table contract:
/// - family_id TEXT PRIMARY KEY
/// - current_jti TEXT NULL
/// - revoked BOOLEAN NOT NULL DEFAULT FALSE
/// - updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
pub struct PgRefreshTokenStore {
    pool: PgPool,
}

impl PgRefreshTokenStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl RefreshTokenStore for PgRefreshTokenStore {
    async fn record(&self, family_id: &str, jti: &str) -> Result<(), AuthStoreError> {
        // Deliberately do not upsert: an existing or revoked family must
        // never be overwritten or resurrected.
        sqlx::query(
            r#"
            INSERT INTO refresh_token_families
                (family_id, current_jti, revoked, updated_at)
            VALUES ($1, $2, FALSE, NOW())
            "#,
        )
        .bind(family_id)
        .bind(jti)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    async fn rotate(
        &self,
        family_id: &str,
        presented_jti: &str,
        new_jti: &str,
    ) -> Result<ReuseCheck, AuthStoreError> {
        // The conditional UPDATE is the atomic compare-and-swap:
        // only the request presenting the current JTI can rotate it.
        let updated = sqlx::query(
            r#"
            UPDATE refresh_token_families
            SET current_jti = $3,
                updated_at = NOW()
            WHERE family_id = $1
              AND current_jti = $2
              AND revoked = FALSE
            RETURNING family_id
            "#,
        )
        .bind(family_id)
        .bind(presented_jti)
        .bind(new_jti)
        .fetch_optional(&self.pool)
        .await?;

        if updated.is_some() {
            return Ok(ReuseCheck::Valid);
        }

        // A known family with a different JTI, or a revoked family,
        // indicates replay. A missing family is unknown.
        let exists: bool = sqlx::query_scalar(
            r#"
            SELECT EXISTS (
                SELECT 1
                FROM refresh_token_families
                WHERE family_id = $1
            )
            "#,
        )
        .bind(family_id)
        .fetch_one(&self.pool)
        .await?;

        if exists {
            Ok(ReuseCheck::Reused)
        } else {
            Ok(ReuseCheck::Unknown)
        }
    }

    async fn revoke_family(&self, family_id: &str) -> Result<(), AuthStoreError> {
        // Insert a tombstone if the family does not exist yet.
        // This matches the in-memory store's no-resurrection behavior.
        sqlx::query(
            r#"
            INSERT INTO refresh_token_families
                (family_id, current_jti, revoked, updated_at)
            VALUES ($1, NULL, TRUE, NOW())
            ON CONFLICT (family_id)
            DO UPDATE SET
                current_jti = NULL,
                revoked = TRUE,
                updated_at = NOW()
            "#,
        )
        .bind(family_id)
        .execute(&self.pool)
        .await?;

        Ok(())
    }
}

#[cfg(test)]
mod pg_tests {
    use super::*;

    #[sqlx::test(migrations = "../migrations")]
    async fn rotation_catches_a_token_used_twice(pool: PgPool) {
        let store = PgRefreshTokenStore::new(pool);
        let unknown = store.rotate("family-a", "jti-1", "jti-2").await.unwrap();
        assert_eq!(unknown, ReuseCheck::Unknown);

        store.record("family-a", "jti-1").await.unwrap();
        let first = store.rotate("family-a", "jti-1", "jti-2").await.unwrap();
        let replayed = store.rotate("family-a", "jti-1", "jti-3").await.unwrap();
        let next = store.rotate("family-a", "jti-2", "jti-3").await.unwrap();
        assert_eq!(
            [first, replayed, next],
            [ReuseCheck::Valid, ReuseCheck::Reused, ReuseCheck::Valid]
        );
    }

    #[sqlx::test(migrations = "../migrations")]
    async fn a_revoked_family_stays_revoked(pool: PgPool) {
        let store = PgRefreshTokenStore::new(pool);
        store.record("family-a", "jti-1").await.unwrap();
        store.record("family-b", "jti-1").await.unwrap();
        store.revoke_family("family-a").await.unwrap();
        // Signing out before the first refresh leaves a tombstone too.
        store.revoke_family("family-c").await.unwrap();

        assert!(store.record("family-a", "jti-2").await.is_err());
        for family in ["family-a", "family-c"] {
            let check = store.rotate(family, "jti-1", "jti-3").await.unwrap();
            assert_eq!(check, ReuseCheck::Reused, "{family}");
        }
        let other = store.rotate("family-b", "jti-1", "jti-2").await.unwrap();
        assert_eq!(other, ReuseCheck::Valid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unknown_family_is_unknown() {
        let store = InMemoryRefreshTokenStore::new();
        assert_eq!(
            store.rotate("family-a", "jti-1", "jti-2").await.unwrap(),
            ReuseCheck::Unknown
        );
    }

    #[tokio::test]
    async fn recorded_current_jti_rotates_atomically() {
        let store = InMemoryRefreshTokenStore::new();
        store.record("family-a", "jti-1").await.unwrap();

        assert_eq!(
            store.rotate("family-a", "jti-1", "jti-2").await.unwrap(),
            ReuseCheck::Valid
        );
        assert_eq!(
            store.rotate("family-a", "jti-1", "jti-3").await.unwrap(),
            ReuseCheck::Reused
        );
        assert_eq!(
            store.rotate("family-a", "jti-2", "jti-3").await.unwrap(),
            ReuseCheck::Valid
        );
    }

    #[tokio::test]
    async fn revoked_family_cannot_be_resurrected() {
        let store = InMemoryRefreshTokenStore::new();
        store.record("family-a", "jti-1").await.unwrap();
        store.revoke_family("family-a").await.unwrap();
        store.record("family-a", "jti-2").await.unwrap();

        assert_eq!(
            store.rotate("family-a", "jti-2", "jti-3").await.unwrap(),
            ReuseCheck::Reused
        );
    }

    #[tokio::test]
    async fn families_are_independent() {
        let store = InMemoryRefreshTokenStore::new();
        store.record("family-a", "jti-1").await.unwrap();
        store.revoke_family("family-a").await.unwrap();
        store.record("family-b", "jti-2").await.unwrap();

        assert_eq!(
            store.rotate("family-b", "jti-2", "jti-3").await.unwrap(),
            ReuseCheck::Valid
        );
    }
}
