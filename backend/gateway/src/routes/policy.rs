use axum::{http::StatusCode, Json};
use serde::Deserialize;
use uuid::Uuid;

use sentinella_types::remediation::Policy;

use crate::auth::require_operator;
use crate::auth::token::AuthClaims;
use crate::errors::{ApiError, ApiJson, ApiPath};
use crate::routes::remediations::not_wired;

/// Request body intentionally has no `set_by` field — it must never be settable by the
/// caller. If a client sends one, it's silently ignored (serde just drops unknown fields
/// by default; add `#[serde(deny_unknown_fields)]` here if we want to reject it loudly
/// instead — worth deciding deliberately rather than by accident).
#[derive(Debug, Deserialize)]
pub struct SetPolicyRequest {
    pub non_downgradable: bool,
}

/// `POST /api/policy/{service}/non-downgradable` — role-gated. `set_by` will come from the
/// verified token's `sub`, never from the request body. Refused until commands reach agents,
/// because the agent is what refuses classical handshakes.
pub async fn set_non_downgradable(
    ApiPath(service): ApiPath<Uuid>,
    claims: AuthClaims,
    ApiJson(_body): ApiJson<SetPolicyRequest>,
) -> Result<Json<Policy>, (StatusCode, Json<ApiError>)> {
    require_operator(&claims)?;
    Err(not_wired(format!("the policy of service {service}")))
}
