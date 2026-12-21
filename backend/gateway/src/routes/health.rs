use axum::Json;
use chrono::{DateTime, Utc};
use serde::Serialize;

// Gateway-local; no shared type (sent to Shrijib for sign-off before finalizing).
// Day 7 will add real handshake success rate + latency SLO (`monitor.rs`); this is a
// correctly-shaped placeholder, not the static `"status": "ok"` blob from before.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Ok,
    Degraded,
    Down,
}

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: HealthStatus,
    pub version: String,
    pub uptime_seconds: u64,
    pub checked_at: DateTime<Utc>,
}

pub async fn health_check() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: HealthStatus::Ok,
        version: env!("CARGO_PKG_VERSION").to_string(),
        // TODO(Day 7): real uptime, tracked from process start.
        uptime_seconds: 0,
        checked_at: Utc::now(),
    })
}
