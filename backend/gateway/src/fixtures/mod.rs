//! Fixture data shaped exactly like the real `sentinella_types`, so the frontend can build
//! against the true JSON shape before Postgres-backed routes exist. Replace call sites in
//! `routes/*` with real queries incrementally; keep these functions around for tests.

use chrono::{Duration, Utc};
use uuid::{uuid, Uuid};

use sentinella_types::{
    event::{HandshakeEvent, MigrationEvent},
    finding::{Finding, HowFound, Primitive, RiskLevel, Usage},
    remediation::{PlanItem, PlanStatus, Policy, Remediation, RemediationClass, State},
    service::{GraphEdge, Host, LinkType, Proto, Service},
};

// Fixed, not random: deterministic fixtures make assertions in tests stable across runs.
const HOST_A: Uuid = uuid!("11111111-1111-1111-1111-111111111111");
const HOST_B: Uuid = uuid!("22222222-2222-2222-2222-222222222222");
const SVC_A_443: Uuid = uuid!("33333333-3333-3333-3333-333333333333");
const SVC_B_8443: Uuid = uuid!("44444444-4444-4444-4444-444444444444");
const FINDING_1: Uuid = uuid!("55555555-5555-5555-5555-555555555555");
const FINDING_2: Uuid = uuid!("66666666-6666-6666-6666-666666666666");
const REMEDIATION_1: Uuid = uuid!("77777777-7777-7777-7777-777777777777");

pub fn hosts() -> Vec<Host> {
    vec![
        Host {
            id: HOST_A,
            fqdn: "edge-01.internal.sentinella.test".into(),
            subnet: Some("10.20.0.0/24".into()),
            in_scope: true,
            last_seen: Some(Utc::now() - Duration::minutes(2)),
        },
        Host {
            id: HOST_B,
            fqdn: "db-01.internal.sentinella.test".into(),
            subnet: Some("10.20.1.0/24".into()),
            in_scope: true,
            last_seen: Some(Utc::now() - Duration::minutes(45)),
        },
    ]
}

pub fn services() -> Vec<Service> {
    vec![
        Service {
            id: SVC_A_443,
            host_id: HOST_A,
            port: 443,
            proto: Proto::Tcp,
            link_type: LinkType::Dynamic,
            tls_library: Some("openssl".into()),
            tls_library_version: Some("3.0.13".into()),
            key_in_hardware: false,
        },
        Service {
            id: SVC_B_8443,
            host_id: HOST_B,
            port: 8443,
            proto: Proto::Tcp,
            link_type: LinkType::Static,
            tls_library: Some("boringssl".into()),
            tls_library_version: None,
            key_in_hardware: false,
        },
    ]
}

/// Host + its services + the discovery methods that found them, as `/api/estate` returns.
#[derive(Debug, Clone, serde::Serialize)]
pub struct EstateHost {
    #[serde(flatten)]
    pub host: Host,
    pub services: Vec<Service>,
    pub how_found: Vec<HowFound>,
}

pub fn estate() -> Vec<EstateHost> {
    let svcs = services();
    hosts()
        .into_iter()
        .map(|host| {
            let services: Vec<Service> = svcs
                .iter()
                .filter(|s| s.host_id == host.id)
                .cloned()
                .collect();
            EstateHost {
                host,
                services,
                how_found: vec![HowFound::Ebpf, HowFound::ActiveProbe],
            }
        })
        .collect()
}

pub fn graph_edges() -> Vec<GraphEdge> {
    vec![GraphEdge {
        from_host_id: HOST_A,
        from_service_id: Some(SVC_A_443),
        to_addr: "10.20.1.5:8443".into(),
        to_service_id: Some(SVC_B_8443),
        group: Some("X25519".into()),
        sigalg: Some("rsa_pkcs1_sha256".into()),
        last_seen: Utc::now() - Duration::minutes(2),
    }]
}

pub fn findings() -> Vec<Finding> {
    vec![
        Finding {
            id: FINDING_1,
            host_id: HOST_A,
            service_id: Some(SVC_A_443),
            primitive: Primitive::Rsa,
            parameter: Some("2048".into()),
            usage: Usage::KeyExchange,
            location: "edge-01.internal.sentinella.test:443".into(),
            how_found: HowFound::ActiveProbe,
            // Null until Mainak's scorer runs — never invent a value here.
            risk_level: None,
            remediation_class: None,
        },
        Finding {
            id: FINDING_2,
            host_id: HOST_B,
            service_id: Some(SVC_B_8443),
            primitive: Primitive::Ecdsa,
            parameter: Some("P-256".into()),
            usage: Usage::Signature,
            location: "db-01.internal.sentinella.test:8443".into(),
            how_found: HowFound::StaticScan,
            risk_level: Some(RiskLevel::Medium),
            remediation_class: Some(RemediationClass::Proxy),
        },
    ]
}

/// `/api/findings/:id` adds a free-text rationale alongside the `Finding`.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct FindingDetail {
    #[serde(flatten)]
    pub finding: Finding,
    pub risk_rationale: Option<String>,
}

pub fn finding_detail(id: Uuid) -> Option<FindingDetail> {
    findings().into_iter().find(|f| f.id == id).map(|finding| {
        let risk_rationale = finding.risk_level.map(|_| {
            "ECDSA P-256 signature algorithm observed; no post-quantum signature fallback negotiated.".into()
        });
        FindingDetail { finding, risk_rationale }
    })
}

pub fn remediations() -> Vec<Remediation> {
    vec![Remediation {
        id: REMEDIATION_1,
        service_id: SVC_A_443,
        class: RemediationClass::Proxy,
        state: State::Staged,
        updated_at: Utc::now() - Duration::minutes(10),
        closed_at: None,
    }]
}

pub fn remediation_by_id(id: Uuid) -> Option<Remediation> {
    remediations().into_iter().find(|r| r.id == id)
}

fn can_stage(state: State) -> bool {
    matches!(state, State::Discovered | State::Staged)
}

/// Staging is valid only for discovered remediations; repeating it is idempotent.
pub fn stage_remediation(id: Uuid) -> Option<Remediation> {
    let remediation = remediation_by_id(id)?;
    if !can_stage(remediation.state) {
        return None;
    }

    match remediation.state {
        State::Discovered => advance_remediation(id, State::Staged),
        State::Staged => Some(remediation),
        _ => None,
    }
}

/// Returns the remediation after a valid transition.
/// This fixture does not persist changes between requests.
pub fn advance_remediation(id: Uuid, to: State) -> Option<Remediation> {
    remediation_by_id(id).and_then(|mut r| {
        let current_index = State::ALL.iter().position(|state| *state == r.state)?;
        let target_index = State::ALL.iter().position(|state| *state == to)?;

        // Allow an unchanged state or one adjacent transition.
        if current_index != target_index && current_index.abs_diff(target_index) != 1 {
            return None;
        }

        r.state = to;
        r.updated_at = Utc::now();
        Some(r)
    })
}

fn next_state(state: State) -> Option<State> {
    let index = State::ALL
        .iter()
        .position(|candidate| *candidate == state)?;
    State::ALL.get(index.checked_add(1)?).copied()
}

fn previous_state(state: State) -> Option<State> {
    let index = State::ALL
        .iter()
        .position(|candidate| *candidate == state)?;
    State::ALL.get(index.checked_sub(1)?).copied()
}

/// Moves the remediation one step forward in its lifecycle.
pub fn promote_remediation(id: Uuid) -> Option<Remediation> {
    let remediation = remediation_by_id(id)?;
    advance_remediation(id, next_state(remediation.state)?)
}

/// Moves the remediation one step backward in its lifecycle.
pub fn rollback_remediation(id: Uuid) -> Option<Remediation> {
    let remediation = remediation_by_id(id)?;
    advance_remediation(id, previous_state(remediation.state)?)
}

pub fn plan_items() -> Vec<PlanItem> {
    vec![PlanItem {
        id: uuid!("88888888-8888-8888-8888-888888888888"),
        finding_id: FINDING_1,
        owner: None,
        status: PlanStatus::Open,
        due: Some(Utc::now() + Duration::days(14)),
    }]
}

/// `set_by` must come from the verified token's subject, never the request body —
/// callers pass it in rather than this module inventing one.
pub fn policy_for(service_id: Uuid, non_downgradable: bool, set_by: String) -> Policy {
    Policy {
        service_id,
        non_downgradable,
        set_by,
        set_at: Utc::now(),
    }
}

pub fn handshake_event() -> HandshakeEvent {
    HandshakeEvent {
        service_id: SVC_A_443,
        at: Utc::now(),
        success: true,
        group: Some("X25519MLKEM768".into()),
        sigalg: Some("ecdsa_secp256r1_sha256".into()),
        latency_us: 4_200,
        failure: None,
    }
}

pub fn migration_event() -> MigrationEvent {
    MigrationEvent {
        remediation_id: REMEDIATION_1,
        service_id: SVC_A_443,
        from: State::Discovered,
        to: State::Staged,
        at: Utc::now(),
    }
}

#[cfg(test)]
mod remediation_transition_tests {
    use super::{can_stage, next_state, previous_state, State};

    #[test]
    fn staging_only_accepts_discovered_or_staged() {
        assert!(can_stage(State::Discovered));
        assert!(can_stage(State::Staged));
        assert!(!can_stage(State::Hybrid));
        assert!(!can_stage(State::PqcPreferred));
        assert!(!can_stage(State::ClassicalDeprecated));
    }

    #[test]
    fn promotion_moves_forward_one_state_and_stops_at_the_end() {
        assert_eq!(next_state(State::Discovered), Some(State::Staged));
        assert_eq!(next_state(State::Staged), Some(State::Hybrid));
        assert_eq!(next_state(State::Hybrid), Some(State::PqcPreferred));
        assert_eq!(
            next_state(State::PqcPreferred),
            Some(State::ClassicalDeprecated)
        );
        assert_eq!(next_state(State::ClassicalDeprecated), None);
    }

    #[test]
    fn rollback_moves_backward_one_state_and_stops_at_the_start() {
        assert_eq!(previous_state(State::Discovered), None);
        assert_eq!(previous_state(State::Staged), Some(State::Discovered));
        assert_eq!(previous_state(State::Hybrid), Some(State::Staged));
        assert_eq!(previous_state(State::PqcPreferred), Some(State::Hybrid));
        assert_eq!(
            previous_state(State::ClassicalDeprecated),
            Some(State::PqcPreferred)
        );
    }
}
