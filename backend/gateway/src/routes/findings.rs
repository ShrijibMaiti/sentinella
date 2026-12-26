use std::sync::Arc;

use axum::extract::Query;
use axum::{http::StatusCode, Extension, Json};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use sentinella_types::finding::Finding;

use crate::auth::token::AuthClaims;
use crate::errors::{ApiError, ApiPath};
use crate::store::{EstateStore, FindingSummary};

#[derive(Debug, Serialize)]
pub struct FindingsPage {
    items: Vec<Finding>,
    next_cursor: Option<String>,
    /// All findings, not just this page's.
    total: u64,
}

const PAGE: usize = 100;

#[derive(Deserialize)]
pub struct FindingsQuery {
    cursor: Option<String>,
}

/// `GET /api/findings?cursor=` — `{items, next_cursor}`, a page at a time in id order. The cursor
/// is the last id of the page before; `next_cursor` is `null` on the last page, and `total` counts
/// every finding.
pub async fn get_findings(
    _claims: AuthClaims,
    Query(query): Query<FindingsQuery>,
    Extension(store): Extension<Arc<dyn EstateStore>>,
) -> Result<Json<FindingsPage>, (StatusCode, Json<ApiError>)> {
    let cursor = query.cursor.as_deref().map(Uuid::parse_str).transpose();
    let after = cursor.map_err(|_| ApiError::bad_request("cursor must be a next_cursor value"))?;
    // One more than a page says whether there is another.
    let mut items = store.findings(after, PAGE + 1).await?;
    let more = items.len() > PAGE;
    items.truncate(PAGE);
    let next_cursor = more
        .then(|| items.last().map(|f| f.id.to_string()))
        .flatten();
    let total = store.finding_count().await?;
    Ok(Json(FindingsPage {
        items,
        next_cursor,
        total,
    }))
}

/// `GET /api/findings/summary` — findings counted per service and per risk level.
pub async fn get_finding_summary(
    _claims: AuthClaims,
    Extension(store): Extension<Arc<dyn EstateStore>>,
) -> Result<Json<FindingSummary>, (StatusCode, Json<ApiError>)> {
    Ok(Json(store.finding_summary().await?))
}

/// `GET /api/findings/:id` — the `Finding` plus a risk rationale.
pub async fn get_finding_by_id(
    ApiPath(id): ApiPath<Uuid>,
    _claims: AuthClaims,
    Extension(store): Extension<Arc<dyn EstateStore>>,
) -> Result<Json<crate::fixtures::FindingDetail>, (StatusCode, Json<ApiError>)> {
    store
        .finding_detail(id)
        .await?
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("no finding with id {id}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::roles::Role;
    use crate::store::InMemoryEstateStore;

    async fn page(
        cursor: Option<&str>,
    ) -> Result<Json<FindingsPage>, (StatusCode, Json<ApiError>)> {
        let claims = AuthClaims {
            sub: "test-viewer".into(),
            role: Role::Viewer,
            jti: "test".into(),
            exp: 0,
        };
        let query = Query(FindingsQuery {
            cursor: cursor.map(str::to_owned),
        });
        get_findings(
            claims,
            query,
            Extension(Arc::new(InMemoryEstateStore::new())),
        )
        .await
    }

    #[tokio::test]
    async fn a_cursor_that_is_not_a_finding_id_is_refused() {
        let (status, _) = page(Some("page-2")).await.unwrap_err();
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn the_last_page_has_no_next_cursor() {
        let Json(first) = page(None).await.unwrap();
        assert_eq!(first.items.len(), crate::fixtures::findings().len());
        assert_eq!(first.next_cursor, None);
        assert_eq!(first.total, crate::fixtures::findings().len() as u64);
        let last = first.items.last().unwrap().id.to_string();
        let Json(after) = page(Some(&last)).await.unwrap();
        assert!(after.items.is_empty());
    }
}
