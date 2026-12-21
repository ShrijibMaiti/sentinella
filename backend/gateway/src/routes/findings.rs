use axum::{http::StatusCode, Json};
use serde::Serialize;
use uuid::Uuid;

use sentinella_types::finding::Finding;

use crate::errors::{ApiError, ApiPath};
use crate::fixtures;

#[derive(Serialize)]
pub struct FindingsPage {
    items: Vec<Finding>,
    next_cursor: Option<String>,
}

/// `GET /api/findings` — `{items, next_cursor}`, filterable/paginated.
/// TODO(Day 3): real cursor-based pagination over Postgres; this always returns page 1.
pub async fn get_findings() -> Json<FindingsPage> {
    Json(FindingsPage {
        items: fixtures::findings(),
        next_cursor: None,
    })
}

/// `GET /api/findings/:id` — the `Finding` plus a risk rationale.
pub async fn get_finding_by_id(
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<fixtures::FindingDetail>, (StatusCode, Json<ApiError>)> {
    fixtures::finding_detail(id)
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("no finding with id {id}")))
}
