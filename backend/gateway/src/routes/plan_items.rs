use axum::Json;

use sentinella_types::remediation::PlanItem;

use crate::fixtures;

/// `GET /api/plan-items` — the frontend needs this; `PlanItem` already exists in
/// shared/types (`remediation.rs`), so no new type was needed here.
pub async fn get_plan_items() -> Json<Vec<PlanItem>> {
    Json(fixtures::plan_items())
}
