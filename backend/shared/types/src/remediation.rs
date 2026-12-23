use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::finding::{Finding, Primitive, Usage};
use crate::service::{openssl_has_hybrid, LinkType, Proto, Service};

wire_enum! {
    RemediationClass {
        Interposer = "interposer",
        Proxy = "proxy",
        Plan = "plan",
    }
}

impl RemediationClass {
    /// What can fix `finding`, given its `service` as agents last reported it; `None` if it is
    /// already post-quantum. Claims only what the fix really does: the interposer makes key
    /// exchange hybrid but cannot touch a certificate, while the proxy does both, offering an
    /// ML-DSA certificate to clients that can check one. Everything else is planned by people.
    pub fn for_finding(finding: &Finding, service: Option<&Service>) -> Option<Self> {
        use Primitive::{MlDsa, MlKem, X25519Mlkem768};
        if matches!(finding.primitive, MlKem | MlDsa | X25519Mlkem768) {
            return None;
        }
        let Some(service) = service.filter(|s| finding.service_id == Some(s.id)) else {
            // Keys at rest, binaries and firmware: nothing listens that could be fronted.
            return Some(Self::Plan);
        };
        let interposable = service.link_type == LinkType::Dynamic
            && service.tls_library.as_deref() == Some("openssl")
            && service
                .tls_library_version
                .as_deref()
                .is_some_and(openssl_has_hybrid);
        Some(match service {
            // A proxy would swap the hardware-held identity for a software key.
            s if s.key_in_hardware => Self::Plan,
            // Both fixes speak TLS over TCP, on a host where an agent runs.
            s if s.proto == Proto::Udp || s.link_type == LinkType::Appliance => Self::Plan,
            _ if finding.usage == Usage::KeyExchange && interposable => Self::Interposer,
            _ => Self::Proxy,
        })
    }
}

wire_enum! {
    /// Migration lifecycle, in order. Rollback is an action that returns to the
    /// previous state, not a state of its own.
    State {
        Discovered = "discovered",
        Staged = "staged",
        Hybrid = "hybrid",
        PqcPreferred = "pqc_preferred",
        ClassicalDeprecated = "classical_deprecated",
    }
}

wire_enum! {
    PlanStatus {
        Open = "open",
        InProgress = "in_progress",
        Done = "done",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remediation {
    pub id: Uuid,
    pub service_id: Uuid,
    pub class: RemediationClass,
    pub state: State,
    pub updated_at: DateTime<Utc>,
    /// Set when another remediation replaces this one. At most one per service is open.
    pub closed_at: Option<DateTime<Utc>>,
}

/// Whether a service that is `staged` or further has what its state promises, as its own agent last
/// found. There is one per service. Also the payload of the SSE event
/// `migration.protection_changed`, for when `state` or `problem` is not what it was.
///
/// Agents report every minute. If `checked_at` is more than three minutes old, or a service in
/// `hybrid` or further has none at all, nobody knows whether it is protected: show that as a
/// problem too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Protection {
    pub service_id: Uuid,
    /// As the agent has it. Ignore the report if this is not the service's open remediation.
    pub remediation_id: Uuid,
    /// The state the agent holds the service to. [`Remediation::state`] should be the same.
    pub state: State,
    /// Why clients may not get what `state` promises, for people to read. `None` if they do.
    pub problem: Option<String>,
    /// When the control plane heard it.
    pub checked_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanItem {
    pub id: Uuid,
    pub finding_id: Uuid,
    /// A person or a team. `None` until assigned.
    pub owner: Option<String>,
    pub status: PlanStatus,
    pub due: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub service_id: Uuid,
    pub non_downgradable: bool,
    /// Operator ID from the verified access token, never from a request body.
    pub set_by: String,
    pub set_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::RemediationClass::{self, Interposer, Plan, Proxy};
    use crate::finding::{Finding, HowFound, Primitive, Usage};
    use crate::service::{openssl_has_hybrid, LinkType, Proto, Service};
    use uuid::Uuid;

    fn service(link_type: LinkType, openssl: Option<&str>) -> Service {
        Service {
            id: Uuid::from_u128(1),
            host_id: Uuid::from_u128(2),
            port: 8443,
            proto: Proto::Tcp,
            link_type,
            tls_library: openssl.map(|_| "openssl".to_owned()),
            tls_library_version: openssl.map(str::to_owned),
            key_in_hardware: false,
        }
    }

    fn finding(primitive: Primitive, usage: Usage, service: Option<&Service>) -> Finding {
        Finding {
            id: Uuid::from_u128(3),
            host_id: Uuid::from_u128(2),
            service_id: service.map(|s| s.id),
            primitive,
            parameter: None,
            usage,
            location: "testbed:8443".into(),
            how_found: HowFound::ActiveProbe,
            risk_level: None,
            remediation_class: None,
        }
    }

    /// Key exchange, then the certificate's signature.
    fn classes(service: &Service) -> [Option<RemediationClass>; 2] {
        let class = |primitive, usage| {
            RemediationClass::for_finding(&finding(primitive, usage, Some(service)), Some(service))
        };
        [
            class(Primitive::X25519, Usage::KeyExchange),
            class(Primitive::Rsa, Usage::Signature),
        ]
    }

    #[test]
    fn sorts_the_testbed_as_its_readme_expects() {
        let nginx = service(LinkType::Dynamic, Some("3.5.5"));
        let static_go = service(LinkType::Static, None);
        let java = service(LinkType::Unknown, None);
        let hsm = Service {
            key_in_hardware: true,
            ..nginx.clone()
        };
        // The interposer cannot change nginx's RSA certificate; the proxy can.
        assert_eq!(classes(&nginx), [Some(Interposer), Some(Proxy)]);
        assert_eq!(classes(&static_go), [Some(Proxy), Some(Proxy)]);
        assert_eq!(classes(&java), [Some(Proxy), Some(Proxy)]);
        assert_eq!(classes(&hsm), [Some(Plan), Some(Plan)]);
    }

    #[test]
    fn interposes_only_an_openssl_with_x25519mlkem768() {
        assert_eq!(
            classes(&service(LinkType::Dynamic, Some("3.0.13")))[0],
            Some(Proxy)
        );
        assert_eq!(classes(&service(LinkType::Dynamic, None))[0], Some(Proxy));
        let boring = Service {
            tls_library: Some("boringssl".into()),
            ..service(LinkType::Dynamic, Some("3.5.0"))
        };
        assert_eq!(classes(&boring)[0], Some(Proxy));
    }

    #[test]
    fn plans_what_no_fix_can_front() {
        let udp = Service {
            proto: Proto::Udp,
            ..service(LinkType::Dynamic, Some("3.5.0"))
        };
        assert_eq!(classes(&udp), [Some(Plan), Some(Plan)]);
        assert_eq!(
            classes(&service(LinkType::Appliance, None)),
            [Some(Plan), Some(Plan)]
        );
        let at_rest = finding(Primitive::Ec, Usage::Unknown, None);
        assert_eq!(RemediationClass::for_finding(&at_rest, None), Some(Plan));
        // The service given must be the finding's own.
        let other = service(LinkType::Dynamic, Some("3.5.0"));
        let elsewhere = Finding {
            service_id: Some(Uuid::from_u128(99)),
            ..finding(Primitive::X25519, Usage::KeyExchange, None)
        };
        assert_eq!(
            RemediationClass::for_finding(&elsewhere, Some(&other)),
            Some(Plan)
        );
    }

    #[test]
    fn leaves_post_quantum_crypto_alone() {
        let nginx = service(LinkType::Dynamic, Some("3.5.5"));
        for primitive in [
            Primitive::X25519Mlkem768,
            Primitive::MlKem,
            Primitive::MlDsa,
        ] {
            let found = finding(primitive, Usage::KeyExchange, Some(&nginx));
            assert_eq!(RemediationClass::for_finding(&found, Some(&nginx)), None);
        }
    }

    #[test]
    fn reads_openssl_versions() {
        for version in ["3.5.0", "3.5.5", "3.6.1", "4.0.0", "3.10.0"] {
            assert!(openssl_has_hybrid(version), "{version}");
        }
        for version in [
            "3.4.1", "3.4.9", "3.0.13", "3.0.18", "1.1.1w", "", "unknown",
        ] {
            assert!(!openssl_has_hybrid(version), "{version}");
        }
    }
}
