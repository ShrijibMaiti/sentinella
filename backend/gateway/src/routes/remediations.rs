use std::sync::Arc;

use axum::{http::StatusCode, Extension, Json};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use sentinella_types::remediation::{Remediation, State};

use crate::auth::require_operator;
use crate::auth::token::AuthClaims;
use crate::errors::{ApiError, ApiJson, ApiPath};
use crate::remediator::Remediator;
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
) -> Result<Json<RemediationsPage>, (StatusCode, Json<ApiError>)> {
    Ok(Json(RemediationsPage {
        items: store.remediations().await?,
        next_cursor: None,
    }))
}

type Answer = Result<Json<Remediation>, (StatusCode, Json<ApiError>)>;

/// `POST /api/remediations/{id}/stage`. Each command answers once the agent has, with the state
/// it left the service in, so the console never shows a migration that did not happen.
pub async fn stage_remediation(
    ApiPath(id): ApiPath<Uuid>,
    claims: AuthClaims,
    Extension(remediator): Extension<Arc<dyn Remediator>>,
) -> Answer {
    require_operator(&claims)?;
    let done = remediator.stage(id, &claims.sub).await;
    done.map(Json).map_err(|e| e.into_response())
}

/// `POST /api/remediations/{id}/promote`: one step forward.
pub async fn promote_remediation(
    ApiPath(id): ApiPath<Uuid>,
    claims: AuthClaims,
    Extension(remediator): Extension<Arc<dyn Remediator>>,
) -> Answer {
    require_operator(&claims)?;
    let done = remediator.promote(id, &claims.sub).await;
    done.map(Json).map_err(|e| e.into_response())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackRequest {
    /// Any state earlier than the current one.
    pub to: State,
}

/// `POST /api/remediations/{id}/rollback` with `{"to": "<state>"}`.
pub async fn rollback_remediation(
    ApiPath(id): ApiPath<Uuid>,
    claims: AuthClaims,
    Extension(remediator): Extension<Arc<dyn Remediator>>,
    ApiJson(body): ApiJson<RollbackRequest>,
) -> Answer {
    require_operator(&claims)?;
    let done = remediator.rollback(id, body.to, &claims.sub).await;
    done.map(Json).map_err(|e| e.into_response())
}
