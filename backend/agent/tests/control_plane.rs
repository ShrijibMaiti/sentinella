//! A real agent client against a real control plane, over mTLS on localhost.

mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use chrono::Utc;
use common::{entry, scope_key, sign_hosts, verify, Ca, HOST};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
use sentinella_agent::control::{connect, heartbeat, push_findings, report_protection};
use sentinella_agent::discovery;
use sentinella_agent::remediation::Remediator;
use sentinella_agent::scope::{OfferError, ScopeStore};
use sentinella_control_plane::findings::{Discovery, Store};
use sentinella_control_plane::{agents::Agents, authorizer::Authorizer, grpc};
use sentinella_crypto::scope::{Denied, ScopeError};
use sentinella_crypto::signing::SigningKey;
use sentinella_proto::v1::observation::Kind;
use sentinella_proto::v1::{
    self, Observation, ObservedConnection, ObservedFinding, ObservedProtection, ObservedService,
    ServiceKey,
};
use sentinella_types::finding::{HowFound, Primitive};
use sentinella_types::id::service_id;
use sentinella_types::remediation::State;
use sentinella_types::scope::{ScopeEntry, SignedScope};
use sentinella_types::service::Proto;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tonic::transport::Endpoint;
use tonic::Code;
use uuid::Uuid;

fn sign(key: &SigningKey, version: u64, port: u16) -> SignedScope {
    sign_hosts(key, version, vec![entry(port)])
}

#[derive(Default)]
struct MemoryStore(Mutex<Vec<Discovery>>);

#[tonic::async_trait]
impl Store for MemoryStore {
    async fn record(
        &self,
        discovery: Discovery,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.0.lock().unwrap().push(discovery);
        Ok(())
    }
}

async fn start(ca: &Ca, signed: SignedScope) -> (SocketAddr, Arc<MemoryStore>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (addr, serve(ca, signed, listener))
}

fn serve(ca: &Ca, signed: SignedScope, listener: TcpListener) -> Arc<MemoryStore> {
    let scope = verify(signed);
    let authorizer = Arc::new(Authorizer::new(scope));
    let store = Arc::new(MemoryStore::default());

    let certificate = ca.certificate();
    let identity = ca.issue("localhost");
    let server_store = store.clone();

    let (shutdown, shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        let _shutdown = shutdown;

        let _ = grpc::serve(
            listener,
            certificate,
            identity,
            authorizer,
            server_store,
            shutdown_rx,
        )
        .await;
    });

    store
}

fn endpoint(addr: SocketAddr) -> Endpoint {
    Endpoint::from_shared(format!("https://localhost:{}", addr.port())).unwrap()
}

fn open(dir: &Path) -> ScopeStore {
    ScopeStore::open(dir.join("scope.signed"), scope_key().public_key()).unwrap()
}

#[tokio::test]
async fn agent_fetches_stores_and_enforces_the_scope() {
    let (ca, dir) = (Ca::new(), tempfile::tempdir().unwrap());
    let (addr, _) = start(&ca, sign(&scope_key(), 5, 443)).await;
    let mut client = connect(endpoint(addr), ca.certificate(), ca.issue("agent.test")).unwrap();
    let mut store = open(dir.path());
    assert!(store.current().is_none());

    let assigned = watch::Sender::default();
    assert!(heartbeat(&mut client, &mut store, &assigned).await.unwrap());
    assert!(!heartbeat(&mut client, &mut store, &assigned).await.unwrap());
    // The only agent in scope probes its own host, and the others, which run none.
    assert!(assigned.borrow().as_ref().unwrap().contains(&HOST));

    // As after a restart.
    let store = open(dir.path());
    let scope = store.current().unwrap();
    assert!(scope
        .authorize_service(HOST, 443, Proto::Tcp, Utc::now())
        .is_ok());
    let other = Uuid::from_u128(2);
    let denied = scope
        .authorize_service(other, 443, Proto::Tcp, Utc::now())
        .unwrap_err();
    assert_eq!(denied, Denied::HostNotInScope);
}

#[tokio::test]
async fn control_plane_refuses_certificates_from_another_ca() {
    let (ca, dir) = (Ca::new(), tempfile::tempdir().unwrap());
    let (addr, _) = start(&ca, sign(&scope_key(), 1, 443)).await;
    let stranger = Ca::new().issue("agent.test");
    let mut client = connect(endpoint(addr), ca.certificate(), stranger).unwrap();
    let mut store = open(dir.path());
    assert!(
        heartbeat(&mut client, &mut store, &watch::Sender::default())
            .await
            .is_err()
    );
    assert!(store.current().is_none());
}

#[test]
fn store_rejects_old_conflicting_and_forged_scopes() {
    let dir = tempfile::tempdir().unwrap();
    open(dir.path()).offer(sign(&scope_key(), 5, 443)).unwrap();

    let mut store = open(dir.path());
    for version in [4, 5] {
        let error = store.offer(sign(&scope_key(), version, 8443)).unwrap_err();
        assert!(
            matches!(error, OfferError::NotNewer { held: 5, .. }),
            "{error}"
        );
    }
    let forger = SigningKey::from_seed(&[2; 64]).unwrap();
    let error = store.offer(sign(&forger, 6, 8443)).unwrap_err();
    assert!(
        matches!(error, OfferError::Scope(ScopeError::BadSignature)),
        "{error}"
    );

    assert!(store.offer(sign(&scope_key(), 6, 8443)).unwrap());
    std::fs::write(dir.path().join("scope.signed"), b"corrupt").unwrap();
    let key = scope_key().public_key();
    assert!(ScopeStore::open(dir.path().join("scope.signed"), key).is_err());
}

/// The service discovered is the control plane itself, which is a post-quantum TLS server.
#[tokio::test]
async fn agent_discovers_and_reports_once_it_has_a_scope() {
    let (ca, dir) = (Ca::new(), tempfile::tempdir().unwrap());
    let key_file = dir.path().join("server.key");
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    std::fs::write(&key_file, key.serialize_pem()).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = ScopeEntry {
        addresses: vec![addr.ip()],
        scan_paths: vec![dir.path().to_str().unwrap().to_owned()],
        ..entry(addr.port())
    };
    let signed = sign_hosts(&scope_key(), 1, vec![host]);
    let store = serve(&ca, signed.clone(), listener);
    let (identity, certificate) = ca.issue_with_der("agent.test");
    let client = connect(endpoint(addr), ca.certificate(), identity).unwrap();

    let (scopes, receiver) = watch::channel(None);
    let agent = tokio::spawn(discovery::run(
        receiver,
        certificate,
        client,
        Default::default(),
        watch::channel(None).1,
    ));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(store.0.lock().unwrap().is_empty());

    scopes.send_replace(Some(verify(signed)));
    let deadline = Instant::now() + Duration::from_secs(20);
    while store.0.lock().unwrap().len() < 4 {
        assert!(Instant::now() < deadline, "{:?}", store.0.lock().unwrap());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    drop(scopes);
    agent.await.unwrap();

    let found = store.0.lock().unwrap();
    let service = service_id(HOST, addr.port(), Proto::Tcp);
    assert!(matches!(&found[0], Discovery::Service(s) if s.id == service));
    let findings: Vec<_> = found[1..]
        .iter()
        .map(|discovery| match discovery {
            Discovery::Finding(f) => (
                f.primitive,
                f.parameter.as_deref(),
                f.service_id,
                f.location.clone(),
                f.how_found,
            ),
            other => panic!("{other:?}"),
        })
        .collect();
    let network = format!("agent.test:{}", addr.port());
    let file = key_file.to_str().unwrap().to_owned();
    let (probe, scan) = (HowFound::ActiveProbe, HowFound::StaticScan);
    let expected = [
        (
            Primitive::MlDsa,
            Some("ML-DSA-65"),
            Some(service),
            network.clone(),
            probe,
        ),
        (
            Primitive::X25519Mlkem768,
            None,
            Some(service),
            network,
            probe,
        ),
        (Primitive::Ec, Some("P-256"), None, file, scan),
    ];
    assert_eq!(findings, expected);
}

/// Something else may be on the agent's port, or the agent may hang.
#[tokio::test]
async fn control_plane_gives_up_on_a_silent_agent() {
    let ca = Ca::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut host = entry(443);
    host.addresses = vec![[127, 0, 0, 1].into()];
    let scope = verify(sign_hosts(&scope_key(), 1, vec![host]));
    let authorizer = Arc::new(Authorizer::new(scope));
    let agents = Agents::new(authorizer, ca.certificate(), ca.issue("control-plane.test"))
        .with_port(listener.local_addr().unwrap().port());
    let waiting = tokio::time::timeout(Duration::from_secs(20), agents.handshakes(HOST));
    let error = waiting.await.expect("still waiting").err().unwrap();
    assert_eq!(error.code(), Code::Unavailable);
}

/// After a restart without the certificates that the proxy needs.
#[tokio::test(flavor = "multi_thread")]
async fn control_plane_hears_about_lost_protection() {
    let (ca, dir) = (Ca::new(), tempfile::tempdir().unwrap());
    // Not a port in use, because as root this changes firewall rules.
    let signed = sign(&scope_key(), 1, 1);
    let (addr, store) = start(&ca, signed.clone()).await;
    let remediations = format!(
        r#"[{{"remediation_id": "{HOST}", "state": "hybrid", "non_downgradable": false,
             "service": "127.0.0.1:1", "keys": []}}]"#
    );
    std::fs::write(dir.path().join("remediations.json"), remediations).unwrap();

    let (identity, certificate) = ca.issue_with_der("agent.test");
    let client = connect(endpoint(addr), ca.certificate(), identity).unwrap();
    let (scopes, receiver) = watch::channel(Some(verify(signed)));
    let remediator = Arc::new(Remediator::new(dir.path().into(), certificate, receiver));
    let reporting = tokio::spawn(report_protection(client, remediator.reports()));
    let running = tokio::spawn(async move { remediator.run().await });

    let deadline = Instant::now() + Duration::from_secs(20);
    while store.0.lock().unwrap().is_empty() {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let Discovery::Protection(lost) = store.0.lock().unwrap()[0].clone() else {
        panic!("not about protection");
    };
    let expected = (service_id(HOST, 1, Proto::Tcp), HOST, State::Hybrid);
    assert_eq!((lost.service_id, lost.remediation_id, lost.state), expected);
    assert!(!lost.problem.unwrap().is_empty());
    drop(scopes);
    running.await.unwrap().unwrap();
    reporting.await.unwrap();
}

#[tokio::test]
async fn control_plane_rejects_reports_outside_the_scope() {
    let ca = Ca::new();
    let other = ScopeEntry {
        host_id: Uuid::from_u128(2),
        fqdn: "other.test".to_owned(),
        addresses: vec![[10, 0, 0, 2].into()],
        ..entry(443)
    };
    let agent = ScopeEntry {
        scan_paths: vec!["/srv/app".to_owned()],
        ..entry(443)
    };
    let (addr, store) = start(&ca, sign_hosts(&scope_key(), 1, vec![agent, other])).await;
    let connect_as = |name| connect(endpoint(addr), ca.certificate(), ca.issue(name)).unwrap();
    let key = |host: u128, port| ServiceKey {
        host_id: Uuid::from_u128(host).to_string(),
        port,
        proto: v1::Proto::Tcp.into(),
    };
    let finding = |host: u128, port: Option<u32>, how: v1::HowFound, location: &str| {
        let finding = ObservedFinding {
            host_id: Uuid::from_u128(host).to_string(),
            service: port.map(|port| key(host, port)),
            primitive: v1::Primitive::Rsa.into(),
            parameter: Some("2048".to_owned()),
            usage: v1::Usage::Signature.into(),
            location: location.to_owned(),
            how_found: how.into(),
        };
        Observation {
            kind: Some(Kind::Finding(finding)),
        }
    };
    let service = |host, link: v1::LinkType| Observation {
        kind: Some(Kind::Service(ObservedService {
            key: Some(key(host, 443)),
            link_type: link.into(),
            tls_library: None,
            tls_library_version: None,
            key_in_hardware: false,
        })),
    };
    let connection = |host: u128, from: Option<ServiceKey>, to: &str| ObservedConnection {
        from_host_id: Uuid::from_u128(host).to_string(),
        from_service: from,
        to_addr: to.to_owned(),
        group: Some("X25519".to_owned()),
        sigalg: None,
        seen_at: Some((SystemTime::now() + Duration::from_secs(3600)).into()),
    };
    let connected = |connection| Observation {
        kind: Some(Kind::Connection(connection)),
    };
    let protection = |host, port, state: v1::State, id: &str| Observation {
        kind: Some(Kind::Protection(ObservedProtection {
            service: Some(key(host, port)),
            remediation_id: id.to_owned(),
            state: state.into(),
            problem: Some("é".repeat(5000)),
        })),
    };
    // Only a host's own agent can see the PKCS#11 module, and it decides that a service is planned.
    let in_hardware = |host| {
        let mut observed = service(host, v1::LinkType::Unknown);
        if let Some(Kind::Service(s)) = &mut observed.kind {
            s.key_in_hardware = true;
        }
        observed
    };
    let id = HOST.to_string();
    use v1::HowFound::{ActiveProbe, Ebpf, StaticScan, Unspecified};

    let good = [
        finding(1, Some(443), ActiveProbe, "agent.test:443"),
        finding(2, Some(443), ActiveProbe, "other.test:443"),
        finding(1, None, StaticScan, "/srv/app/bin"),
        service(1, v1::LinkType::Dynamic),
        service(2, v1::LinkType::Unknown),
        connected(connection(1, Some(key(1, 443)), "10.0.0.2:443")),
        connected(connection(1, None, "127.0.0.1:443")),
        connected(connection(1, None, "[2001:db8::1]:443")),
        protection(1, 443, v1::State::Hybrid, &id),
        in_hardware(1),
    ];
    let mut mismatched = finding(1, Some(443), ActiveProbe, "x");
    if let Some(Kind::Finding(f)) = &mut mismatched.kind {
        f.service = Some(key(2, 443));
    }
    let bad = [
        finding(1, Some(444), ActiveProbe, "port not in scope"),
        finding(3, Some(443), ActiveProbe, "host not in scope"),
        finding(1, Some(70_000), ActiveProbe, "no such port"),
        finding(1, None, ActiveProbe, "no service"),
        finding(2, Some(443), Ebpf, "inside another host"),
        finding(2, None, StaticScan, "/srv/app/bin"),
        finding(1, None, StaticScan, "/srv/application/bin"),
        finding(1, Some(443), Unspecified, "x"),
        finding(1, Some(443), ActiveProbe, ""),
        finding(1, Some(443), ActiveProbe, &"x".repeat(5000)),
        mismatched,
        service(2, v1::LinkType::Dynamic),
        connected(connection(2, None, "10.0.0.2:443")),
        connected(connection(1, Some(key(2, 443)), "10.0.0.2:443")),
        connected(connection(1, Some(key(1, 444)), "10.0.0.2:443")),
        connected(connection(1, None, "other.test:443")),
        connected(ObservedConnection {
            seen_at: None,
            ..connection(1, None, "10.0.0.2:443")
        }),
        protection(2, 443, v1::State::Hybrid, &id),
        protection(1, 444, v1::State::Hybrid, &id),
        protection(1, 443, v1::State::Unspecified, &id),
        protection(1, 443, v1::State::Hybrid, "x"),
        in_hardware(2),
        Observation { kind: None },
    ];
    let all: Vec<_> = good.iter().chain(&bad).cloned().collect();
    let ack = push_findings(&mut connect_as("agent.test"), &all)
        .await
        .unwrap();
    assert_eq!((ack.accepted, ack.rejected), (10, 23));
    assert!(matches!(
        &store.0.lock().unwrap()[8],
        Discovery::Protection(p) if p.problem == Some("é".repeat(1000))
    ));
    assert!(matches!(
        &store.0.lock().unwrap()[9],
        Discovery::Service(s) if s.key_in_hardware && s.host_id == HOST
    ));
    let edges: Vec<_> = store.0.lock().unwrap()[5..8]
        .iter()
        .map(|discovery| match discovery {
            Discovery::Connection(edge) => {
                assert!(
                    edge.last_seen <= Utc::now(),
                    "an agent's clock may run ahead"
                );
                (edge.from_service_id, edge.to_service_id)
            }
            other => panic!("{other:?}"),
        })
        .collect();
    let service = |host| Some(service_id(Uuid::from_u128(host), 443, Proto::Tcp));
    assert_eq!(
        edges,
        [(service(1), service(2)), (None, service(1)), (None, None)]
    );

    let error = push_findings(&mut connect_as("stranger.test"), &good)
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::PermissionDenied);
    assert_eq!(store.0.lock().unwrap().len(), 10);
}

/// The agent checks every command against its own copy of the scope, whatever the control plane
/// let through. All of these are refused before anything on the host is looked at.
#[tokio::test(flavor = "multi_thread")]
async fn agent_refuses_commands_outside_its_scope() {
    let (ca, dir) = (Ca::new(), tempfile::tempdir().unwrap());
    let signed = sign(&scope_key(), 1, 1);
    let (_, own) = ca.issue_with_der("agent.test");
    let (_, stranger) = ca.issue_with_der("stranger.test");
    let command = |host: u128, port: u32, proto: v1::Proto| v1::RemediationCmd {
        remediation_id: Uuid::from_u128(9).to_string(),
        service: Some(ServiceKey {
            host_id: Uuid::from_u128(host).to_string(),
            port,
            proto: proto.into(),
        }),
        class: v1::RemediationClass::Proxy.into(),
        from: v1::State::Discovered.into(),
        to: v1::State::Staged.into(),
        non_downgradable: false,
    };
    let refusals = [
        (
            own.clone(),
            Some(&signed),
            command(1, 22, v1::Proto::Tcp),
            "service is not in scope",
        ),
        (
            own.clone(),
            Some(&signed),
            command(2, 1, v1::Proto::Tcp),
            "another host",
        ),
        (
            own.clone(),
            Some(&signed),
            command(1, 1, v1::Proto::Udp),
            "only TCP",
        ),
        (
            own.clone(),
            Some(&signed),
            command(1, 70_000, v1::Proto::Tcp),
            "no such port",
        ),
        (
            own.clone(),
            None,
            command(1, 1, v1::Proto::Tcp),
            "no scope yet",
        ),
        (
            stranger,
            Some(&signed),
            command(1, 1, v1::Proto::Tcp),
            "not in scope",
        ),
    ];
    for (certificate, scope, command, why) in refusals {
        let (_scopes, receiver) = watch::channel(scope.cloned().map(verify));
        let remediator = Remediator::new(dir.path().into(), certificate, receiver);
        let refused = remediator.execute(command.clone()).await.unwrap_err();
        assert_eq!(refused.code(), Code::PermissionDenied, "{command:?}");
        assert!(refused.message().contains(why), "{}", refused.message());
    }
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        0,
        "nothing was written"
    );
}
