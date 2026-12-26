use std::sync::Arc;

use axum::{Extension, Json};
use sentinella_types::cbom::{self, Bom};
use uuid::Uuid;

use crate::auth::token::AuthClaims;
use crate::errors::ApiError;
use crate::store::EstateStore;

const FINDINGS_PAGE_SIZE: usize = 500;

/// `GET /api/cbom/export` — the current estate as a CycloneDX 1.6 CBOM.
pub async fn export_cbom(
    _claims: AuthClaims,
    Extension(store): Extension<Arc<dyn EstateStore>>,
) -> Result<Json<Bom>, (axum::http::StatusCode, Json<ApiError>)> {
    let hosts = store
        .estate()
        .await?
        .into_iter()
        .map(|e| e.host)
        .collect::<Vec<_>>();
    let services = store.services().await?;

    let mut all_findings = Vec::new();
    let mut after: Option<Uuid> = None;
    loop {
        let page = store.findings(after, FINDINGS_PAGE_SIZE).await?;
        if page.is_empty() {
            break;
        }
        after = page.last().map(|f| f.id);
        let got_full_page = page.len() == FINDINGS_PAGE_SIZE;
        all_findings.extend(page);
        if !got_full_page {
            break;
        }
    }

    Ok(Json(cbom::generate(&hosts, &services, &all_findings)))
}
