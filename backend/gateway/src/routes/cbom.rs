use axum::Json;
use serde_json::{json, Value};

// Provisional fixture — replace with shared/types when available.
pub async fn export_cbom() -> Json<Value> {
    Json(json!({
        "provisional": true,
        "components": []
    }))
}

