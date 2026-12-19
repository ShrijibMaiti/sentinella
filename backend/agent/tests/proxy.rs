//! Migrates a real TLS service with a real agent and control plane.
//!
//! Runs itself again in a network namespace of its own, where it may change the firewall without
//! being root. Needs `unshare` and `nft`, and a kernel that lets users create namespaces.

mod common;

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use common::{entry, scope_key, sign_hosts, verify, Ca, HOST};
use rcgen::{CertificateParams, KeyPair, SignatureAlgorithm, PKCS_ECDSA_P256_SHA256};
use rcgen::{PKCS_ECDSA_P384_SHA384, PKCS_ML_DSA_65};
use rustls::crypto::{aws_lc_rs::kx_group, CryptoProvider};
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, NamedGroup, RootCertStore, ServerConfig};
use sentinella_agent::discovery::active_probe::Target;
use sentinella_agent::remediation::Remediator;
use sentinella_agent::server;
use sentinella_control_plane::{agents::Agents, authorizer::Authorizer};
use sentinella_crypto::hybrid_provider;
use sentinella_crypto::scope::VerifiedScope;
use sentinella_proto::v1::{self, RemediationCmd, RemediationResult, ServiceKey};
use sentinella_types::finding::{Primitive, Usage};
use sentinella_types::id::service_id;
use sentinella_types::remediation::State::{self, *};
use sentinella_types::service::Proto;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::client::TlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_stream::StreamExt;
use tonic::Code;
use uuid::Uuid;

const PORT: u16 = 8443;
const NAME: &str = "legacy.test";

#[test]
fn proxy_migrates_a_service_and_back() {
    let itself = std::env::current_exe().unwrap();
    let output = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "sh", "-c"])
        .arg("ip link set lo up && exec \"$0\" --ignored --exact in_a_namespace --nocapture")
        .arg(itself)
        .output()
        .expect("unshare is part of util-linux");
    let (out, err) = (&output.stdout, &output.stderr);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(out),
        String::from_utf8_lossy(err)
    );
    assert!(
        output.status.success() && text.contains("1 passed"),
        "{text}"
    );
}

/// What a client got: the group, which certificate and the application protocol.
type Seen = (NamedGroup, &'static str, Option<Vec<u8>>);

struct Identity {
    certificate: CertificateDer<'static>,
    pem: String,
    key: KeyPair,
}

impl Identity {
    fn new(algorithm: &'static SignatureAlgorithm) -> Self {
        let key = KeyPair::generate_for(algorithm).unwrap();
        let parameters = CertificateParams::new([NAME.to_owned()]).unwrap();
        let signed = parameters.self_signed(&key).unwrap();
        Self {
            certificate: signed.der().clone(),
            pem: signed.pem(),
            key,
        }
    }

    fn write(&self, directory: &Path, name: &str) {
        std::fs::create_dir_all(directory).unwrap();
        std::fs::write(directory.join(format!("{name}.crt")), &self.pem).unwrap();
        let key = self.key.serialize_pem();
        std::fs::write(directory.join(format!("{name}.key")), key).unwrap();
    }
}

/// Classical only. Echoes, and speaks h2 or http/1.1.
async fn legacy_service(identity: &Identity) -> JoinHandle<()> {
    let provider = classical();
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.certificate.clone()],
            identity.key.serialize_der().try_into().unwrap(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind(("0.0.0.0", PORT)).await.unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(stream).await else {
                    return;
                };
                let (mut read, mut write) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    })
}

fn classical() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![kx_group::X25519, kx_group::SECP256R1],
        ..hybrid_provider()
    }
}

/// Can do hybrid, but would rather not.
fn reluctant() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![kx_group::X25519, kx_group::X25519MLKEM768],
        ..hybrid_provider()
    }
}

struct Clients {
    roots: RootCertStore,
    names: Vec<(CertificateDer<'static>, &'static str)>,
}

impl Clients {
    async fn connect(&self, provider: CryptoProvider) -> Option<TlsStream<TcpStream>> {
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let stream = TcpStream::connect(("127.0.0.1", PORT)).await.ok()?;
        let connector = TlsConnector::from(Arc::new(config));
        connector
            .connect(NAME.try_into().unwrap(), stream)
            .await
            .ok()
    }

    async fn see(&self, provider: CryptoProvider) -> Option<Seen> {
        let mut stream = self.connect(provider).await?;
        echo(&mut stream).await;
        // The other side says goodbye only after it has seen ours.
        stream.shutdown().await.unwrap();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        let tls = stream.get_ref().1;
        let certificate = &tls.peer_certificates().unwrap()[0];
        let name = self.names.iter().find(|(c, _)| c == certificate);
        Some((
            tls.negotiated_key_exchange_group().unwrap().name(),
            name.unwrap().1,
            tls.alpn_protocol().map(<[u8]>::to_vec),
        ))
    }
}

/// Large enough to fill every buffer on the way.
async fn echo(stream: &mut TlsStream<TcpStream>) {
    let sent: Vec<u8> = (0..1_000_000u32).map(|i| i as u8).collect();
    let mut received = vec![0; sent.len()];
    let (mut read, mut write) = tokio::io::split(stream);
    let (sending, receiving) = tokio::join!(
        async {
            write.write_all(&sent).await?;
            write.flush().await
        },
        read.read_exact(&mut received)
    );
    sending.unwrap();
    receiving.unwrap();
    assert!(sent == received);
}

/// One run of the agent. Dropping it is a crash: nothing is cleaned up.
struct Agent {
    tasks: Vec<JoinHandle<()>>,
    port: u16,
}

impl Agent {
    async fn start(
        ca: &Ca,
        directory: &Path,
        scope: watch::Receiver<Option<VerifiedScope>>,
    ) -> Self {
        let (identity, certificate) = ca.issue_with_der("agent.test");
        let remediator = Remediator::new(directory.to_owned(), certificate, scope);
        let remediator = Arc::new(remediator);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let serving = server::serve(
            listener,
            ca.certificate(),
            identity,
            "control-plane.test".to_owned(),
            remediator.clone(),
        );
        let tasks = vec![
            tokio::spawn(async move { remediator.run().await.unwrap() }),
            tokio::spawn(async move { serving.await.unwrap() }),
        ];
        Self { tasks, port }
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        self.tasks.iter().for_each(JoinHandle::abort);
    }
}

struct Operator<'a> {
    ca: &'a Ca,
    scope: VerifiedScope,
}

impl Operator<'_> {
    fn agents(&self, agent: &Agent, name: &str) -> Agents {
        let authorizer = Arc::new(Authorizer::new(self.scope.clone()));
        Agents::new(authorizer, self.ca.certificate(), self.ca.issue(name)).with_port(agent.port)
    }

    async fn order(
        &self,
        agent: &Agent,
        from: State,
        to: State,
        non_downgradable: bool,
    ) -> RemediationResult {
        let agents = self.agents(agent, "control-plane.test");
        let command = command(PORT, from, to, non_downgradable);
        agents.execute("operator", command).await.unwrap()
    }

    async fn step(&self, agent: &Agent, from: State, to: State) {
        let result = self.order(agent, from, to, false).await;
        assert_eq!((result.success, state(&result)), (true, to), "{result:?}");
    }

    async fn fail(&self, agent: &Agent, from: State, to: State, stays: State, why: &str) {
        let result = self.order(agent, from, to, false).await;
        assert_eq!((result.success, state(&result)), (false, stays));
        assert!(result.detail.contains(why), "{}", result.detail);
    }
}

fn state(result: &RemediationResult) -> State {
    result.state().try_into().unwrap()
}

fn command(port: u16, from: State, to: State, non_downgradable: bool) -> RemediationCmd {
    RemediationCmd {
        remediation_id: Uuid::from_u128(9).to_string(),
        service: Some(ServiceKey {
            host_id: HOST.to_string(),
            port: port.into(),
            proto: v1::Proto::Tcp.into(),
        }),
        class: v1::RemediationClass::Proxy.into(),
        from: v1::State::from(from).into(),
        to: v1::State::from(to).into(),
        non_downgradable,
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by proxy_migrates_a_service_and_back"]
async fn in_a_namespace() {
    let (ca, directory) = (Ca::new(), tempfile::tempdir().unwrap());
    let legacy = Identity::new(&PKCS_ECDSA_P384_SHA384);
    let (classic, modern) = (
        Identity::new(&PKCS_ECDSA_P256_SHA256),
        Identity::new(&PKCS_ML_DSA_65),
    );
    let mut clients = Clients {
        roots: RootCertStore::empty(),
        names: vec![],
    };
    for (identity, name) in [
        (&legacy, "legacy"),
        (&classic, "classic"),
        (&modern, "modern"),
    ] {
        clients.roots.add(identity.certificate.clone()).unwrap();
        clients.names.push((identity.certificate.clone(), name));
    }
    let seen = |group, name| Some((group, name, Some(b"http/1.1".to_vec())));
    use NamedGroup::{X25519, X25519MLKEM768};

    let mut host = entry(PORT);
    host.addresses = vec![[127, 0, 0, 1].into()];
    let mut other = host.clone();
    (other.host_id, other.fqdn) = (Uuid::from_u128(2), "other.test".to_owned());
    let scope = verify(sign_hosts(&scope_key(), 1, vec![host.clone(), other]));
    let (scopes, receiver) = watch::channel(Some(scope.clone()));
    let operator = Operator { ca: &ca, scope };
    let agent = Agent::start(&ca, directory.path(), receiver.clone()).await;

    // Nothing to put in front of, nothing to show to clients, then everything in place.
    let o = &operator;
    o.fail(&agent, Discovered, Staged, Discovered, "nothing to proxy")
        .await;
    let service = legacy_service(&legacy).await;
    o.fail(&agent, Discovered, Staged, Discovered, "no <name>.crt")
        .await;
    let certificates = directory.path().join("proxy/8443");
    classic.write(&certificates, "a");
    modern.write(&certificates, "b");
    o.step(&agent, Discovered, Staged).await;
    assert_eq!(clients.see(hybrid_provider()).await, seen(X25519, "legacy"));
    o.fail(&agent, Staged, PqcPreferred, Staged, "cannot skip")
        .await;
    o.fail(
        &agent,
        Hybrid,
        PqcPreferred,
        Staged,
        "is staged, not hybrid",
    )
    .await;

    // Clients switch over. An open connection is left alone, and no one is forced.
    let mut open = clients.connect(classical()).await.unwrap();
    o.step(&agent, Staged, Hybrid).await;
    o.step(&agent, Staged, Hybrid).await;
    echo(&mut open).await;
    let hybrid = seen(X25519MLKEM768, "modern");
    assert_eq!(clients.see(hybrid_provider()).await, hybrid);
    assert_eq!(clients.see(reluctant()).await, seen(X25519, "modern"));
    assert_eq!(clients.see(classical()).await, seen(X25519, "modern"));
    let mut old = classical();
    old.signature_verification_algorithms = ring_like(old.signature_verification_algorithms);
    assert_eq!(clients.see(old).await, seen(X25519, "classic"));

    o.step(&agent, Hybrid, PqcPreferred).await;
    assert_eq!(clients.see(reluctant()).await, hybrid);
    assert_eq!(clients.see(classical()).await, seen(X25519, "modern"));

    // The agent crashes. Clients are better off with the service than with nothing.
    drop(agent);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(clients.see(hybrid_provider()).await, seen(X25519, "legacy"));
    let agent = Agent::start(&ca, directory.path(), receiver.clone()).await;
    o.step(&agent, PqcPreferred, PqcPreferred).await;
    assert_eq!(clients.see(hybrid_provider()).await, hybrid);

    // Nothing classical any more, and the control plane hears about it.
    let agents = o.agents(&agent, "control-plane.test");
    let mut events = Box::pin(agents.handshakes(HOST).await.unwrap());
    o.step(&agent, PqcPreferred, ClassicalDeprecated).await;
    // Not about the agent's own probes, though, most of which the proxy refuses.
    let probe = tokio::task::spawn_blocking(|| {
        let target = Target {
            address: ([127, 0, 0, 1], PORT).into(),
            name: NAME,
            allowed: &|| true,
        };
        target.probe()
    });
    let (found, result) = probe.await.unwrap();
    result.unwrap();
    let mut groups = found.iter().filter(|c| c.usage == Usage::KeyExchange);
    let only = groups.next().map(|crypto| crypto.primitive);
    assert_eq!(
        (only, groups.next()),
        (Some(Primitive::X25519Mlkem768), None)
    );
    assert_eq!(clients.see(classical()).await, None);
    assert_eq!(clients.see(reluctant()).await, hybrid);
    let refused = loop {
        let event = events.next().await.unwrap().unwrap();
        assert_eq!(event.service_id, service_id(HOST, PORT, Proto::Tcp));
        assert!(event.at <= Utc::now() && event.latency_us > 0);
        if !event.success {
            break event;
        }
        assert_eq!(event.group.as_deref(), Some("X25519MLKEM768"));
    };
    assert_eq!((refused.refused, refused.group), (true, None));
    let next = events.next().await.unwrap().unwrap();
    assert_eq!(
        (next.success, next.sigalg.as_deref()),
        (true, Some("mldsa65"))
    );

    // Others cannot give orders, even with a certificate from the same CA.
    let command = |port| command(port, ClassicalDeprecated, Discovered, false);
    let agents = o.agents(&agent, "other.test");
    let denied = agents.execute("intruder", command(PORT)).await.unwrap_err();
    assert_eq!(denied.code(), Code::PermissionDenied);
    assert!(agents.handshakes(HOST).await.is_err());
    let agents = o.agents(&agent, "control-plane.test");
    let denied = agents.execute("operator", command(22)).await.unwrap_err();
    assert_eq!(denied.code(), Code::PermissionDenied);

    // It crashes again. No one gets a downgrade out of that, and a restart repairs it.
    drop((agent, events));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(clients.see(hybrid_provider()).await, None);
    let agent = Agent::start(&ca, directory.path(), receiver).await;
    // Answered once the agent has resumed.
    o.step(&agent, ClassicalDeprecated, ClassicalDeprecated)
        .await;
    assert_eq!(clients.see(hybrid_provider()).await, hybrid);
    assert_eq!(clients.see(classical()).await, None);

    // An impostor on the service's port is not vouched for.
    service.abort();
    let _ = service.await;
    let impostor = legacy_service(&Identity::new(&PKCS_ECDSA_P384_SHA384)).await;
    assert_eq!(clients.see(hybrid_provider()).await, None);
    impostor.abort();
    let _ = impostor.await;
    // Going back does not depend on the service, but going forward does.
    o.step(&agent, ClassicalDeprecated, Hybrid).await;
    o.fail(&agent, Hybrid, PqcPreferred, Hybrid, "").await;
    let _service = legacy_service(&legacy).await;
    assert_eq!(clients.see(hybrid_provider()).await, hybrid);
    o.step(&agent, Hybrid, PqcPreferred).await;
    o.step(&agent, PqcPreferred, ClassicalDeprecated).await;

    // All the way back in one step, then up again with a policy that forbids it to be stripped.
    o.step(&agent, ClassicalDeprecated, Discovered).await;
    assert_eq!(clients.see(hybrid_provider()).await, seen(X25519, "legacy"));
    o.step(&agent, Discovered, Staged).await;
    let result = o.order(&agent, Staged, Hybrid, true).await;
    assert!(result.success, "{result:?}");
    assert_eq!(clients.see(classical()).await, None);

    // Taken out of scope.
    host.services.clear();
    let newer = verify(sign_hosts(&scope_key(), 2, vec![host]));
    scopes.send_replace(Some(newer));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(clients.see(classical()).await, seen(X25519, "legacy"));
    let file = std::fs::read_to_string(directory.path().join("remediations.json"));
    assert_eq!(file.unwrap(), "[]");
    drop(agent);
}

/// Without ML-DSA, like any client today.
fn ring_like(
    all: rustls::crypto::WebPkiSupportedAlgorithms,
) -> rustls::crypto::WebPkiSupportedAlgorithms {
    let mapping = all
        .mapping
        .iter()
        .filter(|(scheme, _)| !format!("{scheme:?}").starts_with("ML_DSA"));
    rustls::crypto::WebPkiSupportedAlgorithms {
        all: all.all,
        mapping: Vec::leak(mapping.copied().collect()),
    }
}
