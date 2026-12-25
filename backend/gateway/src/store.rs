use uuid::Uuid;

use sentinella_types::{
    finding::Finding,
    remediation::{PlanItem, Policy, Remediation},
    service::{GraphEdge, Host, Service},
};

use crate::fixtures::{EstateHost, FindingDetail};

/// Read-only access to the estate's discovered state: hosts, services,
/// findings, plan items, and remediation lookups.
///
/// This is deliberately read-only and deliberately separate from
/// `RemediationLifecycle` (not yet defined): advancing/promoting/rolling back
/// a remediation is not a plain data write here, it calls into Mainak's
/// orchestrator, not a database update through this trait.
///
/// Backed today by `InMemoryEstateStore`, which simply wraps the existing
/// `fixtures::*` functions — no behavior change from calling fixtures
/// directly. The real implementation will be a `PgStore` using sqlx against
/// Mainak's schema (`hosts`, `services`, `findings`, `plan_items`,
/// `remediations`, and the still-provisional `graph_edges`).
pub trait EstateStore: Send + Sync {
    fn hosts(&self) -> Vec<Host>;
    fn services(&self) -> Vec<Service>;
    fn estate(&self) -> Vec<EstateHost>;
    /// Reads from the `graph_edges` table, whose shape (specifically its
    /// dedup rule when `from_service_id` is null) is still unconfirmed with
    /// Shrijib per Mainak's handoff. Treat results as provisional.
    fn graph_edges(&self) -> Vec<GraphEdge>;
    fn findings(&self) -> Vec<Finding>;
    fn finding_detail(&self, id: Uuid) -> Option<FindingDetail>;
    fn plan_items(&self) -> Vec<PlanItem>;
    fn remediations(&self) -> Vec<Remediation>;
    /// Read-only lookup. Does not advance or mutate state — see
    /// `RemediationLifecycle` for that.
    fn remediation_by_id(&self, id: Uuid) -> Option<Remediation>;
    /// The `policy` row of a service, `None` if no one has set one.
    fn policy(&self, service_id: Uuid) -> Option<Policy>;
}

/// Wraps the existing fixture functions. No persistence, no behavior change
/// from calling `fixtures::*` directly — this exists purely so route
/// handlers depend on `Arc<dyn EstateStore>` instead of the `fixtures`
/// module, making the eventual swap to a real `PgStore` a drop-in rather
/// than a rewrite of every route.
#[derive(Default)]
pub struct InMemoryEstateStore;

impl InMemoryEstateStore {
    pub fn new() -> Self {
        Self
    }
}

impl EstateStore for InMemoryEstateStore {
    fn hosts(&self) -> Vec<Host> {
        crate::fixtures::hosts()
    }

    fn services(&self) -> Vec<Service> {
        crate::fixtures::services()
    }

    fn estate(&self) -> Vec<EstateHost> {
        crate::fixtures::estate()
    }

    fn graph_edges(&self) -> Vec<GraphEdge> {
        crate::fixtures::graph_edges()
    }

    fn findings(&self) -> Vec<Finding> {
        crate::fixtures::findings()
    }

    fn finding_detail(&self, id: Uuid) -> Option<FindingDetail> {
        crate::fixtures::finding_detail(id)
    }

    fn plan_items(&self) -> Vec<PlanItem> {
        crate::fixtures::plan_items()
    }

    fn remediations(&self) -> Vec<Remediation> {
        crate::fixtures::remediations()
    }

    fn remediation_by_id(&self, id: Uuid) -> Option<Remediation> {
        crate::fixtures::remediation_by_id(id)
    }

    /// Nothing can set one yet.
    fn policy(&self, _service_id: Uuid) -> Option<Policy> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_matches_fixtures_directly() {
        // `last_seen` is `Utc::now()`-relative in the fixtures, so it differs
        // by nanoseconds between the two separate calls below; compare the
        // stable identifying fields instead of full struct equality.
        let store = InMemoryEstateStore::new();
        let from_store = store.hosts();
        let from_fixtures = crate::fixtures::hosts();

        assert_eq!(from_store.len(), from_fixtures.len());
        for (a, b) in from_store.iter().zip(from_fixtures.iter()) {
            assert_eq!(a.id, b.id);
            assert_eq!(a.fqdn, b.fqdn);
            assert_eq!(a.subnet, b.subnet);
            assert_eq!(a.in_scope, b.in_scope);
        }
    }

    #[test]
    fn services_matches_fixtures_directly() {
        let store = InMemoryEstateStore::new();
        assert_eq!(store.services(), crate::fixtures::services());
    }

    #[test]
    fn findings_matches_fixtures_directly() {
        let store = InMemoryEstateStore::new();
        assert_eq!(store.findings(), crate::fixtures::findings());
    }

    #[test]
    fn plan_items_matches_fixtures_directly() {
        // `due` is `Utc::now()`-relative in the fixtures; compare stable
        // identifying fields instead of full struct equality, same reasoning
        // as hosts_matches_fixtures_directly above.
        let store = InMemoryEstateStore::new();
        let from_store = store.plan_items();
        let from_fixtures = crate::fixtures::plan_items();

        assert_eq!(from_store.len(), from_fixtures.len());
        for (a, b) in from_store.iter().zip(from_fixtures.iter()) {
            assert_eq!(a.id, b.id);
            assert_eq!(a.finding_id, b.finding_id);
            assert_eq!(a.owner, b.owner);
            assert_eq!(a.status, b.status);
        }
    }

    #[test]
    fn finding_detail_matches_fixtures_directly_for_known_id() {
        let store = InMemoryEstateStore::new();
        let known_id = crate::fixtures::findings()[0].id;
        assert_eq!(
            store.finding_detail(known_id),
            crate::fixtures::finding_detail(known_id)
        );
    }

    #[test]
    fn finding_detail_is_none_for_unknown_id() {
        let store = InMemoryEstateStore::new();
        assert_eq!(store.finding_detail(Uuid::nil()), None);
    }

    #[test]
    fn remediation_by_id_matches_fixtures_directly_for_known_id() {
        // `updated_at` is `Utc::now()`-relative in the fixtures; compare
        // stable identifying fields instead of full struct equality, same
        // reasoning as the tests above.
        let store = InMemoryEstateStore::new();
        let known_id = crate::fixtures::remediations()[0].id;

        let from_store = store
            .remediation_by_id(known_id)
            .expect("expected a remediation");
        let from_fixtures =
            crate::fixtures::remediation_by_id(known_id).expect("expected a remediation");

        assert_eq!(from_store.id, from_fixtures.id);
        assert_eq!(from_store.service_id, from_fixtures.service_id);
        assert_eq!(from_store.class, from_fixtures.class);
        assert_eq!(from_store.state, from_fixtures.state);
    }

    #[test]
    fn remediations_matches_fixtures_directly() {
        let store = InMemoryEstateStore::new();
        let from_store = store.remediations();
        let from_fixtures = crate::fixtures::remediations();

        assert_eq!(from_store.len(), from_fixtures.len());
        for (a, b) in from_store.iter().zip(from_fixtures.iter()) {
            assert_eq!(a.id, b.id);
            assert_eq!(a.service_id, b.service_id);
            assert_eq!(a.class, b.class);
            assert_eq!(a.state, b.state);
        }
    }

    #[test]
    fn remediation_by_id_is_none_for_unknown_id() {
        let store = InMemoryEstateStore::new();
        assert_eq!(store.remediation_by_id(Uuid::nil()), None);
    }
}
