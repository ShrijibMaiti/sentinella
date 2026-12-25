use std::sync::Arc;

use axum::{
    extract::FromRequestParts,
    http::{request::Parts, StatusCode},
    Json,
};

use crate::{
    auth::{
        revocation::RevocationStore,
        roles::Role,
        service::{TokenError, TokenService},
    },
    errors::ApiError,
};

/// Claims decoded only after successful PASETO authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthClaims {
    /// Operator ID — the only legitimate source for Policy.set_by.
    pub sub: String,
    pub role: Role,
    /// Unix timestamp when this access token expires.
    pub exp: i64,
    /// Unique token ID.
    pub jti: String,
}

impl<S> FromRequestParts<S> for AuthClaims
where
    S: Send + Sync,
{
    type Rejection = (StatusCode, Json<ApiError>);

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "missing_token",
                    "Authorization: Bearer <token> header is required",
                )
            })?;

        let header = header.to_str().map_err(|_| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "Authorization header is invalid",
            )
        })?;

        let token = header
            .strip_prefix("Bearer ")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "invalid_token",
                    "A valid Bearer token is required",
                )
            })?;

        let service = parts.extensions.get::<Arc<TokenService>>().ok_or_else(|| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "auth_configuration_error",
                "Token verification service is not configured",
            )
        })?;

        let verified = service.verify(token).map_err(|error| {
            let (code, message) = match error {
                TokenError::Expired => ("token_expired", "Access token has expired"),
                _ => ("invalid_token", "Access token is invalid"),
            };

            ApiError::new(StatusCode::UNAUTHORIZED, code, message)
        })?;

        let revocation_store = parts
            .extensions
            .get::<Arc<dyn RevocationStore>>()
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "auth_configuration_error",
                    "Revocation store is not configured",
                )
            })?;

        match revocation_store.is_revoked(&verified.jti).await {
            Ok(false) => {}
            Ok(true) => {
                return Err(ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "token_revoked",
                    "Access token has been revoked",
                ));
            }
            Err(_) => {
                return Err(ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "auth_store_unavailable",
                    "Authentication service is temporarily unavailable",
                ));
            }
        }

        Ok(AuthClaims {
            sub: verified.sub,
            role: verified.role,
            exp: verified.exp,
            jti: verified.jti,
        })
    }
}
