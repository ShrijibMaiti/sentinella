use std::sync::Arc;

use axum::{http::StatusCode, Extension, Json};
use serde::Serialize;
use uuid::Uuid;

use sentinella_types::remediation::Remediation;

use crate::auth::require_operator;
use crate::auth::token::AuthClaims;
use crate::errors::{ApiError, ApiPath};
use crate::store::EstateStore;

#[derive(Serialize)]
pub struct RemediationsPage {
    items: Vec<Remediation>,
    next_cursor: Option<String>,
}

/// `GET /api/remediations` — `{items, next_cursor}`.
pub async fn get_remediations(
    _claims: AuthClaims,
    Extension(store): Extension<Arc<dyn EstateStore>>,
) -> Json<RemediationsPage> {
    Json(RemediationsPage {
        items: store.remediations(),
        next_cursor: None,
    })
}

/// Commands are refused until they reach agents, so the console never shows a migration that did
/// not happen. Once wired, the agent enforces the lifecycle: forward one step at a time, back to
/// any earlier state, and never back once the service is non-downgradable.
pub(crate) fn not_wired(what: String) -> (StatusCode, Json<ApiError>) {
    ApiError::not_implemented(format!("{what}: commands do not reach agents yet"))
}

/// `POST /api/remediations/{id}/stage` — will return the updated `Remediation`.
pub async fn stage_remediation(
    ApiPath(id): ApiPath<Uuid>,
    claims: AuthClaims,
) -> Result<Json<Remediation>, (StatusCode, Json<ApiError>)> {
    require_operator(&claims)?;
    Err(not_wired(format!("staging remediation {id}")))
}

/// `POST /api/remediations/{id}/promote` — will return the updated `Remediation`.
pub async fn promote_remediation(
    ApiPath(id): ApiPath<Uuid>,
    claims: AuthClaims,
) -> Result<Json<Remediation>, (StatusCode, Json<ApiError>)> {
    require_operator(&claims)?;
    Err(not_wired(format!("promoting remediation {id}")))
}

/// `POST /api/remediations/{id}/rollback` — will return the updated `Remediation`.
pub async fn rollback_remediation(
    ApiPath(id): ApiPath<Uuid>,
    claims: AuthClaims,
) -> Result<Json<Remediation>, (StatusCode, Json<ApiError>)> {
    require_operator(&claims)?;
    Err(not_wired(format!("rolling back remediation {id}")))
}
