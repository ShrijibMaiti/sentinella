//! Migrates a real TLS service with a real agent and control plane.
//!
//! Runs itself again in a network namespace of its own, where it may change the firewall without
//! being root. Needs `unshare` and `nft`, and a kernel that lets users create namespaces.

mod common;

use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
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
use sentinella_types::event::HandshakeFailure;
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
    run_in_a_namespace("ip link set lo up", "in_a_namespace");
}

#[test]
fn service_sees_its_clients() {
    run_in_a_namespace(NETWORK, "in_a_network");
}

/// A host at 192.0.2.1 with a client outside, and a bridge with two containers as Docker does it.
/// Each has a namespace of its own, which `$outside`, `$container` and `$neighbour` lead to.
const NETWORK: &str = r#"
    set -e
    ip link set lo up
    echo 1 > /proc/sys/net/ipv4/ip_forward
    ip link add br0 type bridge
    ip addr add 172.31.0.1/24 dev br0
    ip link set br0 up
    attach() {
        unshare --net sleep 120 < /dev/null > /dev/null 2>&1 &
        while [ "$(readlink /proc/$!/ns/net)" = "$(readlink /proc/self/ns/net)" ]; do sleep 0.01; done
        ip link add "$1" type veth peer name eth0 netns $!
        ip link set "$1" up
        nsenter -t $! -n sh -ec "ip link set lo up; ip addr add $2/24 dev eth0
            ip link set eth0 up; ip route add default via $3"
        export "$1=/proc/$!/ns/net"
        children="$children $!"
    }
    attach outside 192.0.2.7 192.0.2.1
    ip addr add 192.0.2.1/24 dev outside
    attach container 172.31.0.2 172.31.0.1
    attach neighbour 172.31.0.3 172.31.0.1
    ip link set container master br0
    ip link set neighbour master br0
    trap 'kill $children' EXIT"#;

fn run_in_a_namespace(setup: &str, test: &str) {
    let itself = std::env::current_exe().unwrap();
    let output = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "sh", "-c"])
        .arg(format!(
            "{setup}\n\"$0\" --ignored --exact {test} --nocapture"
        ))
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

/// Whom the service saw, in order.
static PEERS: Mutex<Vec<IpAddr>> = Mutex::new(vec![]);

/// Classical only. Echoes, and speaks h2 or http/1.1.
async fn legacy_service(identity: &Identity) -> JoinHandle<()> {
    let listener = TcpListener::bind(("0.0.0.0", PORT)).await.unwrap();
    legacy_service_on(listener, identity)
}

fn legacy_service_on(listener: TcpListener, identity: &Identity) -> JoinHandle<()> {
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
    tokio::spawn(async move {
        loop {
            let (stream, peer) = listener.accept().await.unwrap();
            PEERS.lock().unwrap().push(peer.ip());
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

/// Sockets belong to the namespace they were made in, wherever they are used.
fn inside<T: Send + 'static>(
    namespace: &str,
    make: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> T {
    let namespace = std::fs::File::open(std::env::var(namespace).unwrap()).unwrap();
    let thread = std::thread::spawn(move || {
        // SAFETY: takes a valid descriptor and affects only this thread, which ends right after.
        let entered = unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) };
        assert_eq!(entered, 0, "{}", std::io::Error::last_os_error());
        make().unwrap()
    });
    thread.join().unwrap()
}

fn connect_from(namespace: &str, to: &str) -> TcpStream {
    let to = SocketAddr::new(to.parse().unwrap(), PORT);
    let stream = inside(namespace, move || {
        std::net::TcpStream::connect_timeout(&to, Duration::from_secs(5))
    });
    stream.set_nonblocking(true).unwrap();
    TcpStream::from_std(stream).unwrap()
}

async fn until(mut done: impl FnMut() -> bool) {
    let waiting = async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let waited = tokio::time::timeout(Duration::from_secs(20), waiting).await;
    waited.expect("it never happened");
}

fn sh(script: &str) {
    let status = Command::new("sh").args(["-ec", script]).status().unwrap();
    assert!(status.success(), "{script}");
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
        let stream = TcpStream::connect(("127.0.0.1", PORT)).await.ok()?;
        self.connect_over(stream, provider).await
    }

    async fn connect_over(
        &self,
        stream: TcpStream,
        provider: CryptoProvider,
    ) -> Option<TlsStream<TcpStream>> {
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(config));
        connector
            .connect(NAME.try_into().unwrap(), stream)
            .await
            .ok()
    }

    /// Connects from another namespace. Returns the group, and whom the service saw.
    async fn seen_from(&self, namespace: &str, to: &str) -> (NamedGroup, String) {
        let stream = connect_from(namespace, to);
        let mut stream = self.connect_over(stream, hybrid_provider()).await.unwrap();
        echo(&mut stream).await;
        let group = stream.get_ref().1.negotiated_key_exchange_group();
        let peer = *PEERS.lock().unwrap().last().unwrap();
        (group.unwrap().name(), peer.to_string())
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
    assert_eq!(
        (refused.failure, refused.group),
        (Some(HandshakeFailure::Refused), None)
    );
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
    // Nor does it get lost on the way forward.
    for to in [Hybrid, PqcPreferred] {
        o.fail(&agent, Hybrid, to, Hybrid, "non-downgradable").await;
        assert_eq!(clients.see(classical()).await, None);
    }
    let result = o.order(&agent, Hybrid, PqcPreferred, true).await;
    assert!(result.success, "{result:?}");
    assert_eq!(clients.see(classical()).await, None);

    // Taken out of scope.
    host.services.clear();
    let newer = verify(sign_hosts(&scope_key(), 2, vec![host]));
    scopes.send_replace(Some(newer));
    let file = directory.path().join("remediations.json");
    until(|| std::fs::read_to_string(&file).unwrap() == "[]").await;
    assert_eq!(clients.see(classical()).await, seen(X25519, "legacy"));
    drop(agent);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by service_sees_its_clients"]
async fn in_a_network() {
    let (ca, directory) = (Ca::new(), tempfile::tempdir().unwrap());
    let identity = Identity::new(&PKCS_ECDSA_P256_SHA256);
    let mut clients = Clients {
        roots: RootCertStore::empty(),
        names: vec![(identity.certificate.clone(), "legacy")],
    };
    clients.roots.add(identity.certificate.clone()).unwrap();
    identity.write(&directory.path().join("proxy/8443"), "a");
    let mut host = entry(PORT);
    host.addresses = vec![[127, 0, 0, 1].into()];
    let scope = verify(sign_hosts(&scope_key(), 1, vec![host.clone()]));
    let (scopes, receiver) = watch::channel(Some(scope.clone()));
    let o = &Operator { ca: &ca, scope };
    let agent = Agent::start(&ca, directory.path(), receiver).await;
    let service = legacy_service(&identity).await;
    use NamedGroup::{X25519, X25519MLKEM768};
    let sees = |group, address: &str| (group, address.to_owned());

    // The service sees the same client with the proxy as without.
    o.step(&agent, Discovered, Staged).await;
    let direct = clients.seen_from("outside", "192.0.2.1").await;
    assert_eq!(direct, sees(X25519, "192.0.2.7"));
    o.step(&agent, Staged, Hybrid).await;
    let outside = sees(X25519MLKEM768, "192.0.2.7");
    assert_eq!(clients.seen_from("outside", "192.0.2.1").await, outside);
    assert!(clients.see(hybrid_provider()).await.is_some());
    assert_eq!(
        PEERS.lock().unwrap().last().unwrap().to_string(),
        "127.0.0.1"
    );

    // Other software flushes the rules. Renewed every minute, or with a new scope.
    sh("nft flush ruleset; ip rule del pref 2583; ip route flush table 2583");
    let newer = verify(sign_hosts(&scope_key(), 2, vec![host]));
    scopes.send_replace(Some(newer));
    let mut list = Command::new("nft");
    list.args(["list", "table", "inet", "sentinella_8443"]);
    until(|| list.output().unwrap().status.success()).await;
    assert_eq!(clients.seen_from("outside", "192.0.2.1").await, outside);

    // With br_netfilter, the proxy cannot have what comes over a bridge. The service must not either.
    let result = o.order(&agent, Hybrid, Hybrid, true).await;
    assert!(result.success, "{result:?}");
    let bridged = Path::new("/proc/sys/net/bridge/bridge-nf-call-iptables");
    if bridged.exists() {
        std::fs::write(bridged, "1").unwrap();
        let connected = inside("neighbour", || {
            let to = SocketAddr::from(([172, 31, 0, 1], PORT));
            Ok(std::net::TcpStream::connect_timeout(&to, Duration::from_secs(1)).is_ok())
        });
        assert!(!connected, "reached the service past the proxy");
        std::fs::write(bridged, "0").unwrap();
    }
    let neighbour = sees(X25519MLKEM768, "172.31.0.3");
    assert_eq!(
        clients.seen_from("neighbour", "172.31.0.1").await,
        neighbour
    );

    // A client that hangs up halfway, or wants what the service lacks, cannot pass for a broken
    // service.
    let agents = o.agents(&agent, "control-plane.test");
    let mut events = Box::pin(agents.handshakes(HOST).await.unwrap());
    let mut config = ClientConfig::builder_with_provider(Arc::new(hybrid_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(clients.roots.clone())
        .with_no_client_auth();
    for protocol in ["http/1.1", "unheard-of"] {
        config.alpn_protocols = vec![protocol.into()];
        let mut hello = vec![];
        let config = Arc::new(config.clone());
        let client = rustls::ClientConnection::new(config, NAME.try_into().unwrap());
        client.unwrap().write_tls(&mut hello).unwrap();
        let mut stream = connect_from("outside", "192.0.2.1");
        stream.write_all(&hello).await.unwrap();
        drop(stream);
        let event = events.next().await.unwrap().unwrap();
        let client = Some(HandshakeFailure::Client);
        assert_eq!(
            (event.success, event.failure),
            (false, client),
            "{protocol}"
        );
    }
    service.abort();
    let _ = service.await;
    assert_eq!(clients.see(hybrid_provider()).await, None);
    let event = events.next().await.unwrap().unwrap();
    let broken = Some(HandshakeFailure::Service);
    assert_eq!((event.success, event.failure), (false, broken));

    // The service moves into a container whose port is published on the host.
    sh("nft 'table ip docker {
        chain in { type nat hook prerouting priority dstnat; iifname != br0 tcp dport 8443 fib daddr type local dnat to 172.31.0.2; }
        chain out { type nat hook output priority dstnat; tcp dport 8443 fib daddr type local dnat to 172.31.0.2; }
        chain post { type nat hook postrouting priority srcnat; ip saddr 172.31.0.0/24 oifname != br0 masquerade; }
    }'");
    let listener = inside("container", || {
        let listener = std::net::TcpListener::bind(("0.0.0.0", PORT))?;
        listener.set_nonblocking(true)?;
        Ok(listener)
    });
    let _service = legacy_service_on(TcpListener::from_std(listener).unwrap(), &identity);
    assert_eq!(clients.seen_from("outside", "192.0.2.1").await, outside);
    // One on the same bridge would get the service's replies past the proxy.
    let bridge = sees(X25519MLKEM768, "172.31.0.1");
    for host in ["172.31.0.1", "192.0.2.1"] {
        assert_eq!(clients.seen_from("neighbour", host).await, bridge);
    }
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
