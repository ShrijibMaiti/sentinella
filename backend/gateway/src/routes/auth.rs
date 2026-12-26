use axum::{
    extract::Extension,
    http::{header::ORIGIN, HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::auth::credentials::CredentialStore;
use crate::auth::refresh_store::{RefreshTokenStore, ReuseCheck};
use crate::auth::revocation::RevocationStore;
use crate::auth::roles::Role;
use crate::auth::service::TokenService;
use crate::errors::{ApiError, ApiJson};
use crate::limits::{ClientAddr, Limits};
use crate::AllowedOrigin;

const REFRESH_COOKIE_NAME: &str = "sentinella_refresh";
const REFRESH_TOKEN_LIFETIME_SECONDS: i64 = 7 * 24 * 60 * 60;

#[derive(Debug, Serialize)]
pub struct AuthResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_at: DateTime<Utc>,
    pub role: String,
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

fn role_to_string(role: &Role) -> &'static str {
    match role {
        Role::Viewer => "viewer",
        Role::Operator => "operator",
        Role::Admin => "admin",
    }
}

fn refresh_cookie(value: String, max_age_seconds: i64) -> Cookie<'static> {
    Cookie::build((REFRESH_COOKIE_NAME, value))
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Strict)
        .path("/api/auth")
        .max_age(time::Duration::seconds(max_age_seconds))
        .build()
}

pub(crate) fn check_origin(
    headers: &HeaderMap,
    allowed_origin: &AllowedOrigin,
) -> Result<(), (StatusCode, Json<ApiError>)> {
    let origin = headers.get(ORIGIN).and_then(|value| value.to_str().ok());

    match origin {
        Some(origin) if origin == allowed_origin.0 => Ok(()),
        _ => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "invalid_origin",
            "Origin header missing or not allowed",
        )),
    }
}

fn store_unavailable() -> (StatusCode, Json<ApiError>) {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "auth_store_unavailable",
        "Authentication service is temporarily unavailable",
    )
}

pub async fn login(
    client: ClientAddr,
    Extension(limits): Extension<Arc<Limits>>,
    Extension(credential_store): Extension<Arc<dyn CredentialStore>>,
    Extension(token_service): Extension<Arc<TokenService>>,
    Extension(refresh_token_store): Extension<Arc<dyn RefreshTokenStore>>,
    jar: CookieJar,
    ApiJson(body): ApiJson<LoginRequest>,
) -> Result<impl IntoResponse, axum::response::Response> {
    // Counted before the password is checked, so guessing costs the same whether it is right.
    limits
        .login_by_client
        .check(&client.key())
        .map_err(IntoResponse::into_response)?;
    limits
        .login_by_user
        .check(&body.username.trim().to_lowercase())
        .map_err(IntoResponse::into_response)?;
    login_checked(
        credential_store,
        token_service,
        refresh_token_store,
        jar,
        body,
    )
    .await
    .map_err(IntoResponse::into_response)
}

async fn login_checked(
    credential_store: Arc<dyn CredentialStore>,
    token_service: Arc<TokenService>,
    refresh_token_store: Arc<dyn RefreshTokenStore>,
    jar: CookieJar,
    body: LoginRequest,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    let credentials = credential_store
        .authenticate(&body.username, &body.password)
        .await
        .map_err(|_| store_unavailable())?;

    let (sub, role) = credentials.ok_or_else(|| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "Invalid username or password",
        )
    })?;

    let (access_token, expires_at_ts) = token_service.issue(&sub, &role).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "token_issuance_failed",
            "Failed to issue access token",
        )
    })?;

    let (refresh_token, _refresh_exp, refresh_jti, family_id) =
        token_service.issue_refresh(&sub, &role).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "token_issuance_failed",
                "Failed to issue refresh token",
            )
        })?;

    refresh_token_store
        .record(&family_id, &refresh_jti)
        .await
        .map_err(|_| store_unavailable())?;

    let expires_at = DateTime::from_timestamp(expires_at_ts, 0).unwrap_or_else(Utc::now);

    let body = Json(AuthResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_at,
        role: role_to_string(&role).to_string(),
    });

    let jar = jar.add(refresh_cookie(
        refresh_token,
        REFRESH_TOKEN_LIFETIME_SECONDS,
    ));

    Ok((jar, body))
}

pub async fn refresh(
    headers: HeaderMap,
    Extension(allowed_origin): Extension<AllowedOrigin>,
    Extension(token_service): Extension<Arc<TokenService>>,
    Extension(refresh_token_store): Extension<Arc<dyn RefreshTokenStore>>,
    jar: CookieJar,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    check_origin(&headers, &allowed_origin)?;

    let cookie = jar.get(REFRESH_COOKIE_NAME).ok_or_else(|| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "missing_refresh_token",
            "No refresh token cookie present",
        )
    })?;

    let verified = token_service.verify_refresh(cookie.value()).map_err(|_| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_refresh_token",
            "Refresh token is invalid or expired",
        )
    })?;

    let family_id = verified.family_id.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_refresh_token",
            "Refresh token is missing its rotation family",
        )
    })?;

    // Issue both tokens before rotating the stored JTI. If issuance fails,
    // the currently valid refresh token remains usable.
    let (access_token, expires_at_ts) = token_service
        .issue(&verified.sub, &verified.role)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "token_issuance_failed",
                "Failed to issue access token",
            )
        })?;

    let (new_refresh_token, _exp, new_jti) = token_service
        .issue_refresh_with_family(&verified.sub, &verified.role, &family_id)
        .map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "token_issuance_failed",
                "Failed to issue refresh token",
            )
        })?;

    match refresh_token_store
        .rotate(&family_id, &verified.jti, &new_jti)
        .await
        .map_err(|_| store_unavailable())?
    {
        ReuseCheck::Valid => {}
        ReuseCheck::Reused | ReuseCheck::Unknown => {
            refresh_token_store
                .revoke_family(&family_id)
                .await
                .map_err(|_| store_unavailable())?;

            let jar = jar.add(refresh_cookie(String::new(), 0));
            let error = ApiError::new(
                StatusCode::UNAUTHORIZED,
                "refresh_token_reused",
                "Refresh token reuse detected; session has been terminated",
            );
            return Ok((jar, error).into_response());
        }
    }

    let expires_at = DateTime::from_timestamp(expires_at_ts, 0).unwrap_or_else(Utc::now);

    let body = Json(AuthResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_at,
        role: role_to_string(&verified.role).to_string(),
    });

    let jar = jar.add(refresh_cookie(
        new_refresh_token,
        REFRESH_TOKEN_LIFETIME_SECONDS,
    ));

    Ok((jar, body).into_response())
}

pub async fn logout(
    headers: HeaderMap,
    Extension(allowed_origin): Extension<AllowedOrigin>,
    Extension(token_service): Extension<Arc<TokenService>>,
    Extension(refresh_token_store): Extension<Arc<dyn RefreshTokenStore>>,
    Extension(revocation_store): Extension<Arc<dyn RevocationStore>>,
    jar: CookieJar,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    check_origin(&headers, &allowed_origin)?;

    // The access token sent along stops working now, rather than when it expires.
    let bearer = headers.get(axum::http::header::AUTHORIZATION);
    let bearer = bearer.and_then(|value| value.to_str().ok()?.strip_prefix("Bearer "));
    if let Some(verified) = bearer.and_then(|token| token_service.verify(token).ok()) {
        revocation_store
            .revoke(&verified.jti)
            .await
            .map_err(|_| store_unavailable())?;
    }

    if let Some(cookie) = jar.get(REFRESH_COOKIE_NAME) {
        if let Ok(verified) = token_service.verify_refresh(cookie.value()) {
            revocation_store
                .revoke(&verified.jti)
                .await
                .map_err(|_| store_unavailable())?;

            if let Some(family_id) = verified.family_id {
                refresh_token_store
                    .revoke_family(&family_id)
                    .await
                    .map_err(|_| store_unavailable())?;
            }
        }
    }

    let jar = jar.add(refresh_cookie(String::new(), 0));

    Ok((jar, StatusCode::NO_CONTENT))
}
