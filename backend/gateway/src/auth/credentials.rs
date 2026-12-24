use async_trait::async_trait;
use subtle::ConstantTimeEq;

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
