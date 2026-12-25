use std::sync::Arc;

use axum::{http::StatusCode, Extension, Json};
use serde::Serialize;
use uuid::Uuid;

use sentinella_types::finding::Finding;

use crate::auth::token::AuthClaims;
use crate::errors::{ApiError, ApiPath};
use crate::store::EstateStore;

#[derive(Serialize)]
pub struct FindingsPage {
    items: Vec<Finding>,
    next_cursor: Option<String>,
}

/// `GET /api/findings` — `{items, next_cursor}`, filterable/paginated.
/// TODO(Day 3): real cursor-based pagination over Postgres; this always returns page 1.
pub async fn get_findings(
    _claims: AuthClaims,
    Extension(store): Extension<Arc<dyn EstateStore>>,
) -> Json<FindingsPage> {
    Json(FindingsPage {
        items: store.findings(),
        next_cursor: None,
    })
}

/// `GET /api/findings/:id` — the `Finding` plus a risk rationale.
pub async fn get_finding_by_id(
    ApiPath(id): ApiPath<Uuid>,
    _claims: AuthClaims,
    Extension(store): Extension<Arc<dyn EstateStore>>,
) -> Result<Json<crate::fixtures::FindingDetail>, (StatusCode, Json<ApiError>)> {
    store
        .finding_detail(id)
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("no finding with id {id}")))
}
