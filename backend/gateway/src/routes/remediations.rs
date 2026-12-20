use axum::{http::StatusCode, Json};
use serde::Serialize;
use uuid::Uuid;

use sentinella_types::remediation::{Remediation, State};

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

// TODO(Day 2): gate all three of these behind `auth::roles` — they're destructive actions.
// TODO(Day 3+): replace `fixtures::advance_remediation` with a real call into Mainak's
// orchestrator; right now this computes the "as if" result without persisting anything.

/// `POST /api/remediations/:id/stage` — returns the updated `Remediation`.
pub async fn stage_remediation(
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<Remediation>, (StatusCode, Json<ApiError>)> {
    advance(id, State::Staged)
}

/// `POST /api/remediations/:id/promote` — returns the updated `Remediation`.
pub async fn promote_remediation(
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<Remediation>, (StatusCode, Json<ApiError>)> {
    advance(id, State::Hybrid)
}

/// `POST /api/remediations/:id/rollback` — returns the updated `Remediation`.
/// Rollback is an action, not a state of its own; it returns to the prior state.
pub async fn rollback_remediation(
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<Remediation>, (StatusCode, Json<ApiError>)> {
    advance(id, State::Discovered)
}

fn advance(id: Uuid, to: State) -> Result<Json<Remediation>, (StatusCode, Json<ApiError>)> {
    fixtures::advance_remediation(id, to)
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("no remediation with id {id}")))
}
