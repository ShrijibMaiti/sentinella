use axum::Json;
use chrono::{DateTime, Utc};
use serde::Serialize;

use sentinella_types::finding::HowFound;

use crate::auth::token::AuthClaims;

// Gateway-local; no shared type (sent to Shrijib for sign-off before finalizing).
// NOT in Shrijib's route list from his latest message — worth confirming this route is
// still in scope for this PR before investing further here.

#[derive(Debug, Serialize)]
pub struct CoverageByMethod {
    pub method: HowFound,
    pub covered_assets: u64,
}

#[derive(Debug, Serialize)]
pub struct CoverageGap {
    pub host_id: uuid::Uuid,
    pub reason: String, // e.g. "no_agent", "stale_scan"
}

#[derive(Debug, Serialize)]
pub struct CoverageResponse {
    pub total_assets: u64,
    pub covered_assets: u64,
    pub coverage_pct: f64,
    pub by_method: Vec<CoverageByMethod>,
    pub blind_spots: Vec<CoverageGap>,
    pub generated_at: DateTime<Utc>,
}

pub async fn get_coverage(_claims: AuthClaims) -> Json<CoverageResponse> {
    Json(CoverageResponse {
        total_assets: 2,
        covered_assets: 2,
        coverage_pct: 100.0,
        by_method: vec![
            CoverageByMethod {
                method: HowFound::Ebpf,
                covered_assets: 1,
            },
            CoverageByMethod {
                method: HowFound::ActiveProbe,
                covered_assets: 2,
            },
        ],
        blind_spots: vec![],
        generated_at: Utc::now(),
    })
}
