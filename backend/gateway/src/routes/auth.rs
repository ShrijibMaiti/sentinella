use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::errors::{ApiError, ApiJson};

// --- Gateway-local types (no shared type; sent to Shrijib for sign-off) ---
//
// ASSUMPTION, pending Shrijib's confirmation: access token comes back in the JSON body
// (short-lived); the refresh token is an httpOnly cookie, never JSON — this matches the
// original scope doc ("short-lived access tokens, httpOnly refresh cookie"). If the
// intent was actually a refresh token in the response/request body instead, this needs
// to change before Day 2 auth work goes further — don't build on this silently.

#[derive(Debug, Serialize)]
pub struct AuthResponse {
    pub access_token: String,
    pub token_type: String, // "Bearer"
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

/// `POST /api/auth/login` — issues a short-lived access token; sets the refresh token
/// as an httpOnly cookie. Still 501: no credential store or signing key wired up yet.
pub async fn login(ApiJson(_body): ApiJson<LoginRequest>) -> impl IntoResponse {
    ApiError::not_implemented("login lands with Day 2 auth work")
}

/// `POST /api/auth/refresh` — reads the httpOnly refresh cookie, rotates it, returns a
/// new `AuthResponse`. No body expected from the caller.
pub async fn refresh() -> impl IntoResponse {
    ApiError::not_implemented("refresh lands with Day 2 auth work")
}

/// `POST /api/auth/logout` — clears the refresh cookie. `204` on success once implemented.
pub async fn logout() -> impl IntoResponse {
    ApiError::not_implemented("logout lands with Day 2 auth work")
}
