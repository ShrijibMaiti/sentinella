use axum::{http::StatusCode, Json};
use serde::Serialize;
use uuid::Uuid;

use sentinella_types::remediation::{Remediation, State};

use crate::auth::require_operator;
use crate::auth::token::AuthClaims;
use crate::errors::{ApiError, ApiPath};
use crate::fixtures;

#[derive(Serialize)]
pub struct RemediationsPage {
    items: Vec<Remediation>,
    next_cursor: Option<String>,
}

/// `GET /api/remediations` — `{items, next_cursor}`.
pub async fn get_remediations() -> Json<RemediationsPage> {
    Json(RemediationsPage {
        items: fixtures::remediations(),
        next_cursor: None,
    })
}

// TODO(Day 3+): replace `fixtures::advance_remediation` with a real call into Mainak's
// orchestrator; right now this computes the "as if" result without persisting anything.

/// `POST /api/remediations/:id/stage` — returns the updated `Remediation`.
pub async fn stage_remediation(
    ApiPath(id): ApiPath<Uuid>,
    claims: AuthClaims,
) -> Result<Json<Remediation>, (StatusCode, Json<ApiError>)> {
    require_operator(&claims)?;
    advance(id, State::Staged)
}

/// `POST /api/remediations/:id/promote` — returns the updated `Remediation`.
pub async fn promote_remediation(
    ApiPath(id): ApiPath<Uuid>,
    claims: AuthClaims,
) -> Result<Json<Remediation>, (StatusCode, Json<ApiError>)> {
    require_operator(&claims)?;
    fixtures::promote_remediation(id).map(Json).ok_or_else(|| {
        ApiError::not_found(format!("no valid promotion available for remediation {id}"))
    })
}

/// `POST /api/remediations/:id/rollback` — returns the updated `Remediation`.
/// Rollback is an action, not a state of its own; it returns to the prior state.
pub async fn rollback_remediation(
    ApiPath(id): ApiPath<Uuid>,
    claims: AuthClaims,
) -> Result<Json<Remediation>, (StatusCode, Json<ApiError>)> {
    require_operator(&claims)?;
    fixtures::rollback_remediation(id).map(Json).ok_or_else(|| {
        ApiError::not_found(format!("no valid rollback available for remediation {id}"))
    })
}

fn advance(id: Uuid, to: State) -> Result<Json<Remediation>, (StatusCode, Json<ApiError>)> {
    fixtures::advance_remediation(id, to)
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("no remediation with id {id}")))
}
