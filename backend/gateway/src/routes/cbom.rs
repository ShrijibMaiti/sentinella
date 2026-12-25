use axum::Json;
use serde_json::{json, Value};

use crate::auth::token::AuthClaims;

// Provisional fixture — replace with shared/types when available.
pub async fn export_cbom(_claims: AuthClaims) -> Json<Value> {
    Json(json!({
        "provisional": true,
        "components": []
    }))
}
