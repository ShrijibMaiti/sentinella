use subtle::ConstantTimeEq;

use super::roles::Role;

/// Checks a username and password and, on success, returns the subject (used
/// as the token's `sub`) and role to issue tokens for.
///
/// Implementations must not let callers distinguish "no such user" from
/// "wrong password" — both are `None`. That distinction is a
/// username-enumeration vulnerability if it ever reaches an HTTP response or
/// even a log line at a different verbosity, so it is kept out of the return
/// type entirely rather than relied on handler code to suppress.
pub trait CredentialStore: Send + Sync {
    fn authenticate(&self, username: &str, password: &str) -> Option<(String, Role)>;
}

struct DevUser {
    username: &'static str,
    password: &'static str,
    role: Role,
}

/// A fixed, hardcoded set of dev/test users.
///
/// For local development and tests only. Must be replaced by a real
/// credential source (the one Shrijib confirms) before this gateway is used
/// against anything but a developer's own machine or the test suite.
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

/// Constant-time equality check for passwords: a timing side-channel would
/// otherwise let an attacker recover a password one byte at a time by
/// measuring how long the comparison takes to fail.
fn passwords_match(candidate: &str, expected: &str) -> bool {
    // Differing lengths are compared constant-time against a dummy of the
    // expected length rather than short-circuiting, so the *existence* of a
    // length mismatch does not leak through timing either; the two
    // ct_eq calls below always run the same shape of work regardless of
    // which branch is taken.
    if candidate.len() != expected.len() {
        let dummy = vec![0u8; expected.len()];
        let _ = dummy.as_slice().ct_eq(expected.as_bytes());
        return false;
    }

    candidate.as_bytes().ct_eq(expected.as_bytes()).into()
}

impl CredentialStore for StaticCredentialStore {
    fn authenticate(&self, username: &str, password: &str) -> Option<(String, Role)> {
        // Walk every entry rather than stopping at the first username match,
        // so that authenticating against a known-wrong username and an
        // unknown username take roughly the same amount of time.
        let mut result = None;

        for user in &self.users {
            let username_matches = user.username.as_bytes().ct_eq(username.as_bytes()).into();
            let password_matches = passwords_match(password, user.password);

            if username_matches && password_matches {
                result = Some((user.username.to_owned(), user.role.clone()));
            }
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> StaticCredentialStore {
        StaticCredentialStore::new()
    }

    #[test]
    fn viewer_credentials_succeed() {
        let result = store().authenticate("viewer", "viewer-dev-pw");
        assert_eq!(result, Some(("viewer".to_string(), Role::Viewer)));
    }

    #[test]
    fn operator_credentials_succeed() {
        let result = store().authenticate("operator", "operator-dev-pw");
        assert_eq!(result, Some(("operator".to_string(), Role::Operator)));
    }

    #[test]
    fn admin_credentials_succeed() {
        let result = store().authenticate("admin", "admin-dev-pw");
        assert_eq!(result, Some(("admin".to_string(), Role::Admin)));
    }

    #[test]
    fn wrong_password_is_rejected() {
        assert_eq!(store().authenticate("viewer", "wrong-password"), None);
    }

    #[test]
    fn unknown_username_is_rejected() {
        assert_eq!(store().authenticate("nobody", "anything"), None);
    }

    #[test]
    fn empty_password_is_rejected() {
        assert_eq!(store().authenticate("viewer", ""), None);
    }

    #[test]
    fn empty_username_is_rejected() {
        assert_eq!(store().authenticate("", "viewer-dev-pw"), None);
    }

    #[test]
    fn password_for_wrong_user_is_rejected() {
        // operator's password against viewer's username must not succeed.
        assert_eq!(store().authenticate("viewer", "operator-dev-pw"), None);
    }
}
