use axum::{
    extract::FromRequestParts,
    http::{request::Parts, StatusCode},
    Json,
};

use crate::auth::roles::Role;
use crate::errors::ApiError;

/// Decoded from a verified access token. `sub` is the operator ID — this is the *only*
/// legitimate source for `Policy.set_by`; never take it from a request body.
#[derive(Debug, Clone, PartialEq)]
pub struct AuthClaims {
    pub sub: String,
    pub role: Role,
}

/// Extracts and verifies the bearer token on any route that needs `AuthClaims`.
/// Usage: add `claims: AuthClaims` as a handler argument.
impl<S> FromRequestParts<S> for AuthClaims
where
    S: Send + Sync,
{
    type Rejection = (StatusCode, Json<ApiError>);

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());

        match header {
            None => Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "missing_token",
                "Authorization: Bearer <token> header is required",
            )),
            // TODO(Day 2): real verification — short-lived JWT (or PASETO), signature check,
            // expiry check. Until then every *present* token is rejected explicitly rather
            // than accepted, so nothing downstream can be driven by a fake identity.
            Some(_bearer) => Err(ApiError::new(
                StatusCode::NOT_IMPLEMENTED,
                "auth_not_implemented",
                "token verification lands on Day 2",
            )),
        }
    }
}

pub async fn validate_access_token() -> StatusCode {
    StatusCode::UNAUTHORIZED
}
