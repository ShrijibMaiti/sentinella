use std::sync::OnceLock;

use async_trait::async_trait;
use sqlx::PgPool;
use subtle::ConstantTimeEq;

use super::password::{hash_password, verify_password};
use super::{roles::Role, store_error::AuthStoreError};

/// Checks credentials without exposing whether a username exists.
#[async_trait]
pub trait CredentialStore: Send + Sync {
    async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<(String, Role)>, AuthStoreError>;
}

struct DevUser {
    username: &'static str,
    password: &'static str,
    role: Role,
}

/// Hardcoded development/test credentials only.
pub struct StaticCredentialStore {
    users: Vec<DevUser>,
}

impl Default for StaticCredentialStore {
    fn default() -> Self {
        Self {
            users: vec![
                DevUser {
                    username: "viewer",
                    password: "viewer-dev-pw",
                    role: Role::Viewer,
                },
                DevUser {
                    username: "operator",
                    password: "operator-dev-pw",
                    role: Role::Operator,
                },
                DevUser {
                    username: "admin",
                    password: "admin-dev-pw",
                    role: Role::Admin,
                },
            ],
        }
    }
}

impl StaticCredentialStore {
    pub fn new() -> Self {
        Self::default()
    }
}

fn passwords_match(candidate: &str, expected: &str) -> bool {
    if candidate.len() != expected.len() {
        let dummy = vec![0u8; expected.len()];
        let _ = dummy.as_slice().ct_eq(expected.as_bytes());
        return false;
    }

    candidate.as_bytes().ct_eq(expected.as_bytes()).into()
}

#[async_trait]
impl CredentialStore for StaticCredentialStore {
    async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<(String, Role)>, AuthStoreError> {
        let mut result = None;

        for user in &self.users {
            let username_matches: bool = user.username.as_bytes().ct_eq(username.as_bytes()).into();
            let password_matches = passwords_match(password, user.password);

            if username_matches && password_matches {
                result = Some((user.username.to_owned(), user.role.clone()));
            }
        }

        Ok(result)
    }
}

/// The operators in Postgres, with Argon2id hashes. `sentinella-operator` adds them.
pub struct PgCredentialStore {
    pool: PgPool,
}

impl PgCredentialStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// Checked when no one has the name, so that an unknown name takes as long as a wrong password.
fn hash_of_no_one() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| hash_password("no one has this name").expect("argon2 can hash"))
}

#[async_trait]
impl CredentialStore for PgCredentialStore {
    async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<(String, Role)>, AuthStoreError> {
        let row: Option<(String, String)> =
            sqlx::query_as("SELECT password_hash, role FROM operators WHERE username = $1")
                .bind(username)
                .fetch_optional(&self.pool)
                .await?;

        let (hash, password) = (
            row.as_ref().map(|(hash, _)| hash.clone()),
            password.to_owned(),
        );
        // Argon2 takes tens of milliseconds of CPU, which must not stall other requests.
        let matches = tokio::task::spawn_blocking(move || {
            verify_password(
                &password,
                hash.as_deref().unwrap_or_else(|| hash_of_no_one()),
            )
        })
        .await
        .unwrap_or(false);

        match row {
            Some((_, role)) if matches => match Role::parse(&role) {
                Some(role) => Ok(Some((username.to_owned(), role))),
                None => Err(AuthStoreError::InvalidStoredRole(role)),
            },
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod pg_tests {
    use super::*;

    async fn add(pool: &PgPool, username: &str, password: &str, role: &str) {
        sqlx::query("INSERT INTO operators (username, password_hash, role) VALUES ($1, $2, $3)")
            .bind(username)
            .bind(hash_password(password).unwrap())
            .bind(role)
            .execute(pool)
            .await
            .unwrap();
    }

    #[sqlx::test(migrations = "../migrations")]
    async fn an_operator_signs_in_with_their_role(pool: PgPool) {
        add(&pool, "sneha", "a long enough password", "operator").await;
        let store = PgCredentialStore::new(pool);

        let signed_in = store
            .authenticate("sneha", "a long enough password")
            .await
            .unwrap();
        assert_eq!(signed_in, Some(("sneha".to_owned(), Role::Operator)));
    }

    #[sqlx::test(migrations = "../migrations")]
    async fn a_wrong_password_or_name_is_refused_alike(pool: PgPool) {
        add(&pool, "sneha", "a long enough password", "viewer").await;
        let store = PgCredentialStore::new(pool);

        for (username, password) in [
            ("sneha", "the wrong password"),
            ("sneha", ""),
            ("nobody", "a long enough password"),
            ("", ""),
        ] {
            let result = store.authenticate(username, password).await.unwrap();
            assert_eq!(result, None, "{username}");
        }
    }

    #[sqlx::test(migrations = "../migrations")]
    async fn the_table_takes_only_known_roles_and_plain_names(pool: PgPool) {
        for (username, role) in [("sneha", "root"), ("two words", "viewer"), ("", "viewer")] {
            let insert = sqlx::query(
                "INSERT INTO operators (username, password_hash, role) VALUES ($1, 'x', $2)",
            )
            .bind(username)
            .bind(role)
            .execute(&pool)
            .await;
            assert!(insert.is_err(), "{username:?} as {role}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> StaticCredentialStore {
        StaticCredentialStore::new()
    }

    #[tokio::test]
    async fn viewer_credentials_succeed() {
        let result = store()
            .authenticate("viewer", "viewer-dev-pw")
            .await
            .unwrap();

        assert_eq!(result, Some(("viewer".to_string(), Role::Viewer)));
    }

    #[tokio::test]
    async fn operator_credentials_succeed() {
        let result = store()
            .authenticate("operator", "operator-dev-pw")
            .await
            .unwrap();

        assert_eq!(result, Some(("operator".to_string(), Role::Operator)));
    }

    #[tokio::test]
    async fn admin_credentials_succeed() {
        let result = store().authenticate("admin", "admin-dev-pw").await.unwrap();

        assert_eq!(result, Some(("admin".to_string(), Role::Admin)));
    }

    #[tokio::test]
    async fn wrong_password_is_rejected() {
        assert_eq!(
            store()
                .authenticate("viewer", "wrong-password")
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn unknown_username_is_rejected() {
        assert_eq!(
            store().authenticate("nobody", "anything").await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn empty_password_is_rejected() {
        assert_eq!(store().authenticate("viewer", "").await.unwrap(), None);
    }

    #[tokio::test]
    async fn empty_username_is_rejected() {
        assert_eq!(
            store().authenticate("", "viewer-dev-pw").await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn password_for_wrong_user_is_rejected() {
        assert_eq!(
            store()
                .authenticate("viewer", "operator-dev-pw")
                .await
                .unwrap(),
            None
        );
    }
}
