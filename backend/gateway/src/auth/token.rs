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
    /// Unix timestamp (seconds) the access token expires at — the `exp` PASETO claim.
    /// `/api/stream` uses this to close the connection when the token's 5-minute
    /// lifetime runs out, forcing the client to reconnect with a fresh token.
    pub exp: i64,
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
            // TODO(Day 2): verify the PASETO v4.local signature and claims, including expiry.
            // Until verification is implemented, reject every present token rather than
            // accepting an unverified identity.
            Some(_bearer) => Err(ApiError::new(
                StatusCode::NOT_IMPLEMENTED,
                "auth_not_implemented",
                "token verification lands on Day 2",
            )),
        }
    }
}
