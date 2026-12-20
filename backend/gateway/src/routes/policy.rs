use axum::{http::StatusCode, Json};
use serde::Deserialize;
use uuid::Uuid;

use sentinella_types::remediation::Policy;

use crate::auth::token::AuthClaims;
use crate::errors::{ApiError, ApiJson, ApiPath};
use crate::fixtures;

/// Request body intentionally has no `set_by` field — it must never be settable by the
/// caller. If a client sends one, it's silently ignored (serde just drops unknown fields
/// by default; add `#[serde(deny_unknown_fields)]` here if we want to reject it loudly
/// instead — worth deciding deliberately rather than by accident).
#[derive(Debug, Deserialize)]
pub struct SetPolicyRequest {
    pub non_downgradable: bool,
}

/// `POST /api/policy/:service/non-downgradable` — role-gated. `set_by` comes from the
/// verified token's `sub`, never from the request body.
pub async fn set_non_downgradable(
    ApiPath(service): ApiPath<Uuid>,
    claims: AuthClaims,
    ApiJson(body): ApiJson<SetPolicyRequest>,
) -> Result<Json<Policy>, (StatusCode, Json<ApiError>)> {
    // TODO(Day 2): check claims.role permits this (roles::Role::Operator/Admin) before
    // proceeding — right now AuthClaims extraction itself always 501s, so this is
    // unreachable until auth lands, which is intentional.
    Ok(Json(fixtures::policy_for(
        service,
        body.non_downgradable,
        claims.sub,
    )))
}
