use std::collections::HashSet;
use std::sync::RwLock;

use async_trait::async_trait;
use sqlx::PgPool;

use super::store_error::AuthStoreError;

/// Persistent or in-memory access-token revocation storage.
#[async_trait]
pub trait RevocationStore: Send + Sync {
    async fn revoke(&self, jti: &str) -> Result<(), AuthStoreError>;
    async fn is_revoked(&self, jti: &str) -> Result<bool, AuthStoreError>;
}

/// Process-local implementation for tests and explicitly enabled development.
#[derive(Default)]
pub struct InMemoryRevocationStore {
    revoked: RwLock<HashSet<String>>,
}

impl InMemoryRevocationStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl RevocationStore for InMemoryRevocationStore {
    async fn revoke(&self, jti: &str) -> Result<(), AuthStoreError> {
        self.revoked
            .write()
            .expect("revocation store lock poisoned")
            .insert(jti.to_owned());

        Ok(())
    }

    async fn is_revoked(&self, jti: &str) -> Result<bool, AuthStoreError> {
        Ok(self
            .revoked
            .read()
            .expect("revocation store lock poisoned")
            .contains(jti))
    }
}

/// PostgreSQL-backed access-token revocation storage.
pub struct PgRevocationStore {
    pool: PgPool,
}

impl PgRevocationStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl RevocationStore for PgRevocationStore {
    async fn revoke(&self, jti: &str) -> Result<(), AuthStoreError> {
        sqlx::query(
            "INSERT INTO revoked_tokens (jti, revoked_at)
             VALUES ($1, NOW())
             ON CONFLICT (jti) DO NOTHING",
        )
        .bind(jti)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    async fn is_revoked(&self, jti: &str) -> Result<bool, AuthStoreError> {
        let revoked = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (
                SELECT 1
                FROM revoked_tokens
                WHERE jti = $1
            )",
        )
        .bind(jti)
        .fetch_one(&self.pool)
        .await?;

        Ok(revoked)
    }
}

#[cfg(test)]
mod pg_tests {
    use super::*;

    #[sqlx::test(migrations = "../migrations")]
    async fn a_revoked_token_stays_revoked(pool: PgPool) {
        let store = PgRevocationStore::new(pool);
        assert!(!store.is_revoked("jti-a").await.unwrap());
        store.revoke("jti-a").await.unwrap();
        store.revoke("jti-a").await.unwrap();
        assert!(store.is_revoked("jti-a").await.unwrap());
        assert!(!store.is_revoked("jti-b").await.unwrap());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unrevoked_token_is_not_revoked() {
        let store = InMemoryRevocationStore::new();
        assert!(!store.is_revoked("some-jti").await.unwrap());
    }

    #[tokio::test]
    async fn revoked_token_is_detected() {
        let store = InMemoryRevocationStore::new();
        store.revoke("some-jti").await.unwrap();
        assert!(store.is_revoked("some-jti").await.unwrap());
    }

    #[tokio::test]
    async fn revocation_is_idempotent() {
        let store = InMemoryRevocationStore::new();
        store.revoke("some-jti").await.unwrap();
        store.revoke("some-jti").await.unwrap();
        assert!(store.is_revoked("some-jti").await.unwrap());
    }

    #[tokio::test]
    async fn different_tokens_are_independent() {
        let store = InMemoryRevocationStore::new();
        store.revoke("jti-a").await.unwrap();
        assert!(store.is_revoked("jti-a").await.unwrap());
        assert!(!store.is_revoked("jti-b").await.unwrap());
    }

    #[tokio::test]
    async fn concurrent_revocations_are_safe() {
        let store = std::sync::Arc::new(InMemoryRevocationStore::new());
        let mut tasks = Vec::new();

        for i in 0..10 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                store.revoke(&format!("jti-{i}")).await.unwrap();
            }));
        }

        for task in tasks {
            task.await.unwrap();
        }

        for i in 0..10 {
            assert!(store.is_revoked(&format!("jti-{i}")).await.unwrap());
        }
    }
}
