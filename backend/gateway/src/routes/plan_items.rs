use std::sync::Arc;

use axum::{http::StatusCode, Extension, Json};

use sentinella_types::remediation::PlanItem;

use crate::auth::token::AuthClaims;
use crate::errors::ApiError;
use crate::store::EstateStore;

#[derive(Debug, serde::Serialize)]
pub struct PlanItemsResponse {
    pub items: Vec<PlanItem>,
    pub next_cursor: Option<String>,
}

/// `GET /api/plan-items` — returns a paginated response.
pub async fn get_plan_items(
    _claims: AuthClaims,
    Extension(store): Extension<Arc<dyn EstateStore>>,
) -> Result<Json<PlanItemsResponse>, (StatusCode, Json<ApiError>)> {
    Ok(Json(PlanItemsResponse {
        items: store.plan_items().await?,
        next_cursor: None,
    }))
}
