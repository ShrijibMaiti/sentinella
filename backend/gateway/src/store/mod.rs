use async_trait::async_trait;
use axum::{http::StatusCode, Json};
use uuid::Uuid;

use sentinella_types::{
    finding::Finding,
    remediation::{PlanItem, Policy, Remediation},
    service::{GraphEdge, Service},
};

use crate::errors::ApiError;
use crate::fixtures::{EstateHost, FindingDetail};

mod pg;

pub use pg::PgEstateStore;

/// Why a read failed. The detail is logged, never sent to the browser.
#[derive(Debug)]
pub struct StoreError(pub String);

impl From<sqlx::Error> for StoreError {
    fn from(error: sqlx::Error) -> Self {
        Self(error.to_string())
    }
}

impl From<StoreError> for (StatusCode, Json<ApiError>) {
    fn from(StoreError(detail): StoreError) -> Self {
        tracing::error!(%detail, "cannot read the estate");
        let message = "cannot read the estate, try again";
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            message,
        )
    }
}

/// Read-only access to the estate's discovered state: hosts, services, findings, plan items and
/// remediations. Commands that change a remediation go to the `Remediator`, not through here.
///
/// `PgEstateStore` reads what the control plane stores; `InMemoryEstateStore` serves the
/// fixtures, for the gateway on its own and for tests.
#[async_trait]
pub trait EstateStore: Send + Sync {
    async fn services(&self) -> Result<Vec<Service>, StoreError>;
    /// Every host with its services and the discovery methods that found something on it.
    async fn estate(&self) -> Result<Vec<EstateHost>, StoreError>;
    async fn graph_edges(&self) -> Result<Vec<GraphEdge>, StoreError>;
    /// Up to `limit` findings in id order, after the one with id `after`.
    async fn findings(&self, after: Option<Uuid>, limit: usize)
        -> Result<Vec<Finding>, StoreError>;
    async fn finding_count(&self) -> Result<u64, StoreError>;
    async fn finding_detail(&self, id: Uuid) -> Result<Option<FindingDetail>, StoreError>;
    async fn plan_items(&self) -> Result<Vec<PlanItem>, StoreError>;
    /// The open ones.
    async fn remediations(&self) -> Result<Vec<Remediation>, StoreError>;
    /// The `policy` row of a service, `None` if no one has set one.
    async fn policy(&self, service_id: Uuid) -> Result<Option<Policy>, StoreError>;
}

/// Serves the fixtures. No persistence.
#[derive(Default)]
pub struct InMemoryEstateStore;

impl InMemoryEstateStore {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl EstateStore for InMemoryEstateStore {
    async fn services(&self) -> Result<Vec<Service>, StoreError> {
        Ok(crate::fixtures::services())
    }

    async fn estate(&self) -> Result<Vec<EstateHost>, StoreError> {
        Ok(crate::fixtures::estate())
    }

    async fn graph_edges(&self) -> Result<Vec<GraphEdge>, StoreError> {
        Ok(crate::fixtures::graph_edges())
    }

    async fn findings(
        &self,
        after: Option<Uuid>,
        limit: usize,
    ) -> Result<Vec<Finding>, StoreError> {
        let mut findings = crate::fixtures::findings();
        findings.sort_by_key(|f| f.id);
        let after = |f: &Finding| after.is_none_or(|after| f.id > after);
        Ok(findings.into_iter().filter(after).take(limit).collect())
    }

    async fn finding_count(&self) -> Result<u64, StoreError> {
        Ok(crate::fixtures::findings().len() as u64)
    }

    async fn finding_detail(&self, id: Uuid) -> Result<Option<FindingDetail>, StoreError> {
        Ok(crate::fixtures::finding_detail(id))
    }

    async fn plan_items(&self) -> Result<Vec<PlanItem>, StoreError> {
        Ok(crate::fixtures::plan_items())
    }

    async fn remediations(&self) -> Result<Vec<Remediation>, StoreError> {
        Ok(crate::fixtures::remediations())
    }

    /// Nothing can set one.
    async fn policy(&self, _service_id: Uuid) -> Result<Option<Policy>, StoreError> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn findings_come_in_pages_in_id_order() {
        let store = InMemoryEstateStore::new();
        let mut all = crate::fixtures::findings();
        all.sort_by_key(|f| f.id);
        assert!(
            all.len() >= 2,
            "the fixtures need two findings for this test"
        );

        let first = store.findings(None, 1).await.unwrap();
        assert_eq!(first, all[..1]);
        let rest = store.findings(Some(first[0].id), 100).await.unwrap();
        assert_eq!(rest, all[1..]);
        let none = store
            .findings(Some(all.last().unwrap().id), 100)
            .await
            .unwrap();
        assert!(none.is_empty());
    }

    #[tokio::test]
    async fn finding_detail_is_none_for_unknown_id() {
        let store = InMemoryEstateStore::new();
        assert_eq!(store.finding_detail(Uuid::nil()).await.unwrap(), None);
    }
}
