//! The service dependency graph, and the crypto on each edge, built from observed connections.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;

use sentinella_proto::v1::observation::Kind;
use sentinella_proto::v1::{Observation, ObservedConnection, ServiceKey};
use sentinella_types::finding::{HowFound, Primitive, Usage};
use sentinella_types::scope::ScopeEntry;
use sentinella_types::service::Proto;

use super::ebpf::loader::Event;
use super::processes::{executable, Snapshot};
use super::{finding, service_key, Crypto};

/// Far above a real service's dependencies, so only something like a crawler gets cut off.
const MAX_EDGES: usize = 10_000;

/// By the port of each of this host's services, whether the last handshake seen to use the
/// service's own key found it in a PKCS#11 module.
pub type ServedKeys = BTreeMap<u16, bool>;

/// By the port of each of this host's services, the curves of the ECDSA keys in the certificates
/// it presented to the active probe. A port is missing until it has been probed.
pub type Curves = HashMap<u16, BTreeSet<String>>;

/// The curves an ECDSA signature of this size may be made with, named first as eBPF names it.
fn same_size(nist: &str) -> &'static [&'static str] {
    match nist {
        "P-256" => &["P-256", "secp256k1", "brainpoolP256r1"],
        "P-384" => &["P-384", "brainpoolP384r1"],
        "P-521" => &["P-521", "brainpoolP512r1"],
        _ => &[],
    }
}

/// eBPF sees only the size of an ECDSA signature, so the curve comes from the certificate the
/// probe saw on the same service. `None` while that service has not been probed: the finding
/// waits rather than be reported with a curve that may be wrong.
fn settle(port: Option<u16>, crypto: &Crypto, curves: &Curves) -> Option<Crypto> {
    let alike = match (crypto.primitive, crypto.usage, crypto.parameter.as_deref()) {
        (Primitive::Ecdsa, Usage::Signature, Some(size)) => same_size(size),
        _ => &[],
    };
    let (Some(port), false) = (port, alike.is_empty()) else {
        return Some(crypto.clone());
    };
    let mut seen = curves.get(&port)?.iter();
    let mut matching = seen
        .by_ref()
        .filter(|curve| alike.contains(&curve.as_str()));
    // With two certificates of that size, or none the probe could see, the size is all there is.
    let curve = match (matching.next(), matching.next()) {
        (Some(curve), None) => curve.clone(),
        _ => alike[0].to_owned(),
    };
    Some(Crypto {
        parameter: Some(curve),
        ..crypto.clone()
    })
}

/// What was seen since the last report.
#[derive(Debug, Default)]
pub struct Traffic {
    /// By the port of the client if it is itself a service, and where it connected to.
    edges: BTreeMap<(Option<u16>, SocketAddr), Edge>,
    /// By service and location.
    findings: BTreeSet<(Option<u16>, String, Crypto)>,
    /// Kept from one report to the next.
    pub keys: ServedKeys,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Edge {
    group: Option<String>,
    sigalg: Option<String>,
    seen_at: std::time::SystemTime,
}

impl Traffic {
    /// Keeps only what concerns `host`'s authorized services and its own outgoing connections.
    pub fn record(&mut self, event: &Event, snapshot: &Snapshot, host: &ScopeEntry) {
        let executable = executable(event.pid);
        let program = executable.as_deref().and_then(|path| path.file_name());
        // Docker's forwarder only repeats a connection its real client has already made.
        if event.pid == std::process::id() || program.is_some_and(|name| name == "docker-proxy") {
            return;
        }
        let in_scope = |port: &u16| {
            let mut services = host.services.iter();
            services.any(|service| service.port == *port && service.proto == Proto::Tcp)
        };
        let negotiated = event.handshake.as_ref().map(|h| h.negotiated());

        if let Some(served) = event.handshake.as_ref().filter(|h| h.is_server) {
            let port = snapshot.host_port(event.netns, event.local.port());
            let (Some(port), Some(negotiated)) = (port.filter(in_scope), negotiated) else {
                return;
            };
            // A resumed session uses no key, so it says nothing about where the key is.
            if served.key_used {
                self.keys.insert(port, served.key_in_module);
            }
            let location = format!("{}:{port}", host.fqdn);
            for crypto in [negotiated.key_exchange, negotiated.signature] {
                let found = crypto.map(|crypto| (Some(port), location.clone(), crypto));
                self.findings.extend(found);
            }
            return;
        }

        let own = host.addresses.first().copied();
        let Some(to) = snapshot.public_address(event.netns, event.remote, own) else {
            return;
        };
        let from = snapshot.ports_of(event.pid).find(in_scope);
        let negotiated = negotiated.unwrap_or_default();
        // The client chose to accept this key exchange. The signature is the server's affair.
        if let (Some(crypto), Some(path)) = (negotiated.key_exchange, executable) {
            let location = path.to_string_lossy().into_owned();
            self.findings.insert((from, location, crypto));
        }
        if self.edges.len() >= MAX_EDGES && !self.edges.contains_key(&(from, to)) {
            return;
        }
        let edge = self.edges.entry((from, to)).or_insert(Edge {
            group: None,
            sigalg: None,
            seen_at: std::time::SystemTime::now(),
        });
        edge.seen_at = std::time::SystemTime::now();
        // Opening the connection says nothing about TLS, and a resumed session has no signature.
        edge.group = negotiated.group.or(edge.group.take());
        edge.sigalg = negotiated.sigalg.or(edge.sigalg.take());
    }

    /// Forgets what was reported, keeping the findings that wait for a probe.
    pub fn clear(&mut self, curves: &Curves) {
        self.edges.clear();
        self.findings
            .retain(|(port, _, crypto)| settle(*port, crypto, curves).is_none());
    }

    pub fn observations(&self, host: &ScopeEntry, curves: &Curves) -> Vec<Observation> {
        let key = |port: &Option<u16>| -> Option<ServiceKey> {
            port.map(|port| service_key(host.host_id, port, Proto::Tcp))
        };
        let edges = self.edges.iter().map(|((from, to), edge)| Observation {
            kind: Some(Kind::Connection(ObservedConnection {
                from_host_id: host.host_id.to_string(),
                from_service: key(from),
                to_addr: to.to_string(),
                group: edge.group.clone(),
                sigalg: edge.sigalg.clone(),
                seen_at: Some(edge.seen_at.into()),
            })),
        });
        let findings = self.findings.iter().filter_map(|(port, location, crypto)| {
            let crypto = settle(*port, crypto, curves)?;
            Some(finding(
                host.host_id,
                key(port),
                crypto,
                location,
                HowFound::Ebpf,
            ))
        });
        edges.chain(findings).collect()
    }
}

#[cfg(test)]
mod tests {
    use sentinella_types::scope::ScopeService;
    use uuid::Uuid;

    use sentinella_proto::v1;

    use super::super::ebpf::{loader::Handshake, tests::handshake};
    use super::*;

    /// No such process, so nothing is read from the machine running the test.
    const CLIENT: u32 = u32::MAX;
    /// Serves port 8447 in the example snapshot.
    const SERVER: u32 = 70;

    fn host() -> ScopeEntry {
        ScopeEntry {
            host_id: Uuid::from_u128(1),
            fqdn: "app.test".to_owned(),
            subnet: None,
            addresses: vec![[10, 0, 0, 1].into()],
            services: vec![ScopeService {
                port: 8447,
                proto: Proto::Tcp,
            }],
            scan_paths: vec![],
        }
    }

    fn event(pid: u32, remote: ([u8; 4], u16), handshake: Option<Handshake>) -> Event {
        Event {
            pid,
            netns: 2,
            local: ([172, 18, 0, 2], 8443).into(),
            remote: remote.into(),
            handshake,
        }
    }

    #[test]
    fn builds_edges_and_findings_from_traffic() {
        let (snapshot, host) = (Snapshot::example(), host());
        let mut traffic = Traffic::default();
        let mut see = |event: Event| traffic.record(&event, &snapshot, &host);

        // The service itself calls out: TCP first, then TLS, then a resumed session.
        let database = ([192, 0, 2, 7], 5432);
        let resumed = Handshake {
            signature_length: 0,
            ..handshake(0x1302, Some(0x1d))
        };
        see(event(SERVER, database, None));
        see(event(SERVER, database, Some(handshake(0x1302, Some(0x1d)))));
        see(event(SERVER, database, Some(resumed)));
        // A neighbour reaches the service by its container address, without TLS.
        see(event(CLIENT, ([172, 18, 0, 2], 8443), None));
        // Stays inside the container.
        see(event(CLIENT, ([127, 0, 0, 1], 9000), None));
        // The service is called, once on its own port and once on one that is not in scope.
        let served = Handshake {
            is_server: true,
            ..handshake(0xc02f, None)
        };
        see(event(
            SERVER,
            ([172, 18, 0, 1], 50000),
            Some(served.clone()),
        ));
        let mut other = event(SERVER, ([172, 18, 0, 1], 50000), Some(served));
        other.local.set_port(9000);
        see(other);

        let edges: Vec<_> = traffic
            .edges
            .iter()
            .map(|((from, to), edge)| {
                let (group, sigalg) = (edge.group.as_deref(), edge.sigalg.as_deref());
                (*from, to.to_string(), group, sigalg)
            })
            .collect();
        assert_eq!(
            edges,
            [
                (None, "10.0.0.1:8447".to_owned(), None, None),
                (
                    Some(8447),
                    "192.0.2.7:5432".to_owned(),
                    Some("X25519"),
                    Some("rsa_pss_rsae_sha256")
                ),
            ]
        );
        let findings: Vec<_> = traffic
            .findings
            .iter()
            .map(|(port, location, c)| format!("{port:?} {location} {} {}", c.usage, c.primitive))
            .collect();
        assert_eq!(
            findings,
            [
                "Some(8447) app.test:8447 signature rsa",
                "Some(8447) app.test:8447 key_exchange ecdh",
            ]
        );
        assert_eq!(traffic.observations(&host, &Curves::new()).len(), 4);
    }

    #[test]
    fn an_ecdsa_signature_takes_its_curve_from_the_probed_certificate() {
        let (snapshot, host) = (Snapshot::example(), host());
        let mut traffic = Traffic::default();
        let served = Handshake {
            is_server: true,
            signature_length: 71,
            ..handshake(0xc02b, None)
        };
        traffic.record(
            &event(SERVER, ([172, 18, 0, 1], 50000), Some(served)),
            &snapshot,
            &host,
        );
        let curves = |seen: &[&str]| -> Curves {
            [(8447, seen.iter().map(|c| (*c).to_owned()).collect())].into()
        };
        let signature = |curves: &Curves| {
            let observations = traffic.observations(&host, curves);
            observations.into_iter().find_map(|o| match o.kind {
                Some(Kind::Finding(f)) if f.usage == v1::Usage::Signature as i32 => f.parameter,
                _ => None,
            })
        };
        // Not probed yet: nothing, rather than a curve that may be wrong.
        assert_eq!(signature(&Curves::new()), None);
        assert_eq!(
            signature(&curves(&["secp256k1"])).as_deref(),
            Some("secp256k1")
        );
        let brainpool = curves(&["brainpoolP256r1", "P-384"]);
        assert_eq!(signature(&brainpool).as_deref(), Some("brainpoolP256r1"));
        assert_eq!(signature(&curves(&[])).as_deref(), Some("P-256"));
        assert_eq!(
            signature(&curves(&["P-256", "secp256k1"])).as_deref(),
            Some("P-256")
        );

        // A finding that waits is kept for the next report; the rest goes.
        traffic.clear(&Curves::new());
        assert_eq!(traffic.findings.len(), 1);
        traffic.clear(&curves(&["secp256k1"]));
        assert!(traffic.findings.is_empty());
    }

    #[test]
    fn learns_where_a_service_keeps_its_key() {
        let (snapshot, host) = (Snapshot::example(), host());
        let mut traffic = Traffic::default();
        let mut serve = |key_used, key_in_module| {
            let served = Handshake {
                is_server: true,
                key_used,
                key_in_module,
                ..handshake(0x1302, Some(0x1d))
            };
            let event = event(SERVER, ([172, 18, 0, 1], 50000), Some(served));
            traffic.record(&event, &snapshot, &host);
            traffic.clear(&Curves::new());
            traffic.keys.get(&8447).copied()
        };
        assert_eq!(serve(false, false), None);
        assert_eq!(serve(true, true), Some(true));
        // A resumed session leaves what was learned, and a key from a file replaces it.
        assert_eq!(serve(false, false), Some(true));
        assert_eq!(serve(true, false), Some(false));
    }
}
