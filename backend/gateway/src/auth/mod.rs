pub mod credentials;
pub mod password;
pub mod prune;
pub mod refresh_store;
pub mod revocation;
pub mod roles;
pub mod service;
pub mod store_error;
pub mod token;

use axum::{http::StatusCode, Json};

use crate::auth::roles::Role;
use crate::auth::token::AuthClaims;
use crate::errors::ApiError;

/// Only admins read scan requests, which hold the names and emails of the people who sent them.
pub fn require_admin(claims: &AuthClaims) -> Result<(), (StatusCode, Json<ApiError>)> {
    match claims.role {
        Role::Admin => Ok(()),
        _ => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "admin role required",
        )),
    }
}

/// Only operators and admins may perform remediation actions.
pub fn require_operator(claims: &AuthClaims) -> Result<(), (StatusCode, Json<ApiError>)> {
    match claims.role {
        Role::Operator | Role::Admin => Ok(()),
        Role::Viewer => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "operator role required",
        )),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    fn claims(role: Role) -> AuthClaims {
        AuthClaims {
            sub: "test-operator".to_string(),
            role,
            jti: "test-token".to_string(),
            exp: 0, // These tests only check role gating, not expiry.
        }
    }

    #[test]
    fn operator_is_allowed() {
        assert!(require_operator(&claims(Role::Operator)).is_ok());
    }

    #[test]
    fn admin_is_allowed() {
        assert!(require_operator(&claims(Role::Admin)).is_ok());
    }

    #[test]
    fn viewer_is_forbidden() {
        let (status, Json(error)) = require_operator(&claims(Role::Viewer)).unwrap_err();

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(error.error.code, "forbidden");
        assert_eq!(error.error.message, "operator role required");
    }
}
