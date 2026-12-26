use std::collections::BTreeMap;

use async_trait::async_trait;
use axum::{http::StatusCode, Json};
use serde::Serialize;
use uuid::Uuid;

use sentinella_types::{
    finding::{Finding, RiskLevel},
    remediation::{PlanItem, Policy, Remediation, RemediationClass},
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
    /// Findings counted per service and per risk level, so the console never loads them all.
    async fn finding_summary(&self) -> Result<FindingSummary, StoreError>;
    async fn finding_detail(&self, id: Uuid) -> Result<Option<FindingDetail>, StoreError>;
    async fn plan_items(&self) -> Result<Vec<PlanItem>, StoreError>;
    /// The open ones.
    async fn remediations(&self) -> Result<Vec<Remediation>, StoreError>;
    /// The `policy` row of a service, `None` if no one has set one.
    async fn policy(&self, service_id: Uuid) -> Result<Option<Policy>, StoreError>;
}

/// `GET /api/findings/summary`.
#[derive(Debug, Default, PartialEq, Serialize)]
pub struct FindingSummary {
    pub total: u64,
    /// Each risk level, and `unscored` for findings the scorer has not reached.
    pub by_risk: BTreeMap<&'static str, u64>,
    /// Services with findings, in id order.
    pub services: Vec<ServiceFindings>,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct ServiceFindings {
    pub service_id: Uuid,
    pub findings: u64,
    /// The worst level among its scored findings.
    pub risk: Option<RiskLevel>,
    pub classes: Vec<RemediationClass>,
}

impl FindingSummary {
    /// From counts of findings that share a service, a risk level and a class.
    pub fn from_groups(
        groups: impl IntoIterator<
            Item = (
                Option<Uuid>,
                Option<RiskLevel>,
                Option<RemediationClass>,
                u64,
            ),
        >,
    ) -> Self {
        let mut summary = FindingSummary {
            by_risk: RiskLevel::ALL
                .iter()
                .map(|r| r.as_str())
                .chain(["unscored"])
                .map(|r| (r, 0))
                .collect(),
            ..Default::default()
        };
        let mut services: BTreeMap<Uuid, ServiceFindings> = BTreeMap::new();
        for (service_id, risk, class, count) in groups {
            summary.total += count;
            *summary
                .by_risk
                .entry(risk.map_or("unscored", RiskLevel::as_str))
                .or_default() += count;
            let Some(service_id) = service_id else {
                continue;
            };
            let service = services.entry(service_id).or_insert(ServiceFindings {
                service_id,
                findings: 0,
                risk: None,
                classes: Vec::new(),
            });
            service.findings += count;
            service.risk = service.risk.max(risk);
            if let Some(class) = class.filter(|c| !service.classes.contains(c)) {
                service.classes.push(class);
                service.classes.sort();
            }
        }
        summary.services = services.into_values().collect();
        summary
    }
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

    async fn finding_summary(&self) -> Result<FindingSummary, StoreError> {
        Ok(FindingSummary::from_groups(
            crate::fixtures::findings()
                .into_iter()
                .map(|f| (f.service_id, f.risk_level, f.remediation_class, 1)),
        ))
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

    #[test]
    fn a_service_takes_its_worst_risk_and_every_class() {
        use RemediationClass::{Interposer, Proxy};
        use RiskLevel::{High, Low};
        let (a, b) = (Uuid::from_u128(2), Uuid::from_u128(1));
        let summary = FindingSummary::from_groups([
            (Some(a), Some(Low), Some(Proxy), 2),
            (Some(a), Some(High), Some(Interposer), 1),
            (Some(a), None, None, 4),
            (Some(b), Some(Low), Some(Proxy), 1),
            (None, Some(High), None, 3),
        ]);
        assert_eq!(summary.total, 11);
        assert_eq!(summary.by_risk["high"], 4);
        assert_eq!(summary.by_risk["unscored"], 4);
        assert_eq!(summary.by_risk["critical"], 0);
        let ids: Vec<_> = summary.services.iter().map(|s| s.service_id).collect();
        assert_eq!(ids, [b, a]);
        let a = &summary.services[1];
        assert_eq!((a.findings, a.risk), (7, Some(High)));
        assert_eq!(a.classes, [Interposer, Proxy]);
    }

    #[tokio::test]
    async fn finding_detail_is_none_for_unknown_id() {
        let store = InMemoryEstateStore::new();
        assert_eq!(store.finding_detail(Uuid::nil()).await.unwrap(), None);
    }
}
