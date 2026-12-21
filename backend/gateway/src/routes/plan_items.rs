use axum::Json;

use sentinella_types::remediation::PlanItem;

use crate::fixtures;

#[derive(Debug, serde::Serialize)]
pub struct PlanItemsResponse {
    pub items: Vec<PlanItem>,
    pub next_cursor: Option<String>,
}

/// `GET /api/plan-items` — returns a paginated response.
pub async fn get_plan_items() -> Json<PlanItemsResponse> {
    Json(PlanItemsResponse {
        items: fixtures::plan_items(),
        next_cursor: None,
    })
}
