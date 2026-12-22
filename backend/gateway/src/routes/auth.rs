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
use crate::AllowedOrigin;

const REFRESH_COOKIE_NAME: &str = "sentinella_refresh";
const REFRESH_TOKEN_LIFETIME_SECONDS: i64 = 7 * 24 * 60 * 60;

// --- Gateway-local types (no shared type) ---
//
// Confirmed design, per Shrijib: the access token comes back in the JSON body
// (short-lived); the refresh token travels only as an httpOnly cookie —
// HttpOnly; Secure; SameSite=Strict; Path=/api/auth — and never appears in any
// JSON body or request body. There are no non-browser clients (agents use
// mTLS gRPC to the control plane, never this gateway), so the cookie is the
// only transport and refresh/logout take no request body at all.

#[derive(Debug, Serialize)]
pub struct AuthResponse {
    pub access_token: String,
    pub token_type: String, // "Bearer"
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

/// Builds the httpOnly refresh-token cookie, scoped to exactly the auth
/// routes that need it. `max_age_seconds` is `REFRESH_TOKEN_LIFETIME_SECONDS`
/// for login/refresh, and `0` to clear it on logout or on detected reuse.
fn refresh_cookie(value: String, max_age_seconds: i64) -> Cookie<'static> {
    Cookie::build((REFRESH_COOKIE_NAME, value))
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Strict)
        .path("/api/auth")
        .max_age(time::Duration::seconds(max_age_seconds))
        .build()
}

/// Checks the `Origin` header on state-changing auth requests (`refresh`,
/// `logout`) against the gateway's configured allowed origin. Missing or
/// mismatched Origin is rejected with `403`: a different failure mode than
/// bad credentials, since this is about where the request came from, not who
/// it claims to be.
fn check_origin(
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

/// `POST /api/auth/login` — issues a short-lived access token in the response
/// body and sets a brand-new refresh token (starting a new rotation family)
/// as an httpOnly cookie.
pub async fn login(
    Extension(credential_store): Extension<Arc<dyn CredentialStore>>,
    Extension(token_service): Extension<Arc<TokenService>>,
    Extension(refresh_token_store): Extension<Arc<dyn RefreshTokenStore>>,
    jar: CookieJar,
    ApiJson(body): ApiJson<LoginRequest>,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    let (sub, role) = credential_store
        .authenticate(&body.username, &body.password)
        .ok_or_else(|| {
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

    refresh_token_store.record(&family_id, &refresh_jti);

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

/// `POST /api/auth/refresh` — reads the httpOnly refresh cookie, rotates it
/// (issuing a new refresh token in the same rotation family), and returns a
/// new `AuthResponse`. No request body is expected or read. Checks `Origin`
/// first, since this mutates auth state. If the presented refresh token has
/// already been rotated away (reuse), the entire family is revoked and the
/// request is rejected — a sign the token may have been stolen.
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

    match refresh_token_store.check(&family_id, &verified.jti) {
        ReuseCheck::Valid => {}
        ReuseCheck::Reused | ReuseCheck::Unknown => {
            // Whether this is a confirmed replay (Reused) or a family we have
            // no record of (Unknown), treat both as potential compromise and
            // kill the whole chain rather than risk leaving a stolen token
            // usable.
            refresh_token_store.revoke_family(&family_id);
            let jar = jar.add(refresh_cookie(String::new(), 0));
            let error = ApiError::new(
                StatusCode::UNAUTHORIZED,
                "refresh_token_reused",
                "Refresh token reuse detected; session has been terminated",
            );
            return Ok((jar, error).into_response());
        }
    }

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

    refresh_token_store.record(&family_id, &new_jti);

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

/// `POST /api/auth/logout` — revokes the refresh token's entire rotation
/// family server-side and clears the cookie (`Max-Age=0`). Checks `Origin`
/// first, since this mutates auth state. Succeeds even if no refresh cookie
/// is present: "already logged out" is not a failure.
pub async fn logout(
    headers: HeaderMap,
    Extension(allowed_origin): Extension<AllowedOrigin>,
    Extension(token_service): Extension<Arc<TokenService>>,
    Extension(refresh_token_store): Extension<Arc<dyn RefreshTokenStore>>,
    Extension(revocation_store): Extension<Arc<dyn RevocationStore>>,
    jar: CookieJar,
) -> Result<impl IntoResponse, (StatusCode, Json<ApiError>)> {
    check_origin(&headers, &allowed_origin)?;

    if let Some(cookie) = jar.get(REFRESH_COOKIE_NAME) {
        if let Ok(verified) = token_service.verify_refresh(cookie.value()) {
            revocation_store.revoke(&verified.jti);
            if let Some(family_id) = verified.family_id {
                refresh_token_store.revoke_family(&family_id);
            }
        }
        // An invalid/expired/undecryptable cookie is not an error for
        // logout's purposes: there is nothing more to revoke, and the
        // client's intent (end this session) is already satisfied by
        // clearing the cookie below.
    }

    let jar = jar.add(refresh_cookie(String::new(), 0));

    Ok((jar, StatusCode::NO_CONTENT))
}
