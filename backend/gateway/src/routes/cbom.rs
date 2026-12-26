use std::sync::Arc;

use axum::{Extension, Json};
use sentinella_types::cbom::{self, Bom};

use crate::store::EstateStore;

/// `GET /api/cbom/export` — the current estate as a CycloneDX 1.6 CBOM.
pub async fn export_cbom(Extension(store): Extension<Arc<dyn EstateStore>>) -> Json<Bom> {
    Json(cbom::generate(
        &store.hosts(),
        &store.services(),
        &store.findings(),
    ))
}
