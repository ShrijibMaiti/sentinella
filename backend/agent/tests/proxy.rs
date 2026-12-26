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
use common::{entry, scope_key, sign_hosts, verify, Agent, Ca, Identity, Operator, HOST};
use rcgen::{PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ML_DSA_65};
use rustls::crypto::{aws_lc_rs::kx_group, CryptoProvider};
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, NamedGroup, RootCertStore, ServerConfig};
use sentinella_agent::discovery::active_probe::Target;
use sentinella_crypto::hybrid_provider;
use sentinella_crypto::scope::VerifiedScope;
use sentinella_proto::v1::RemediationClass;
use sentinella_types::event::{HandshakeEvent, HandshakeFailure};
use sentinella_types::finding::{Primitive, Usage};
use sentinella_types::id::service_id;
use sentinella_types::remediation::State::*;
use sentinella_types::service::Proto;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast::{self, Receiver};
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
    let engine = std::env::temp_dir().join(format!("sentinella-engine-{}", std::process::id()));
    let output = Command::new("unshare")
        // Never the host's own container engine.
        .env("DOCKER_HOST", format!("unix://{}", engine.display()))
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

fn proxy_operator(ca: &Ca, scope: VerifiedScope) -> Operator<'_> {
    Operator {
        ca,
        scope,
        class: RemediationClass::Proxy,
        port: PORT,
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
    let operator = proxy_operator(&ca, scope);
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
    // Nor can it carry on right away, and says so until it can.
    let away = directory.path().join("away");
    std::fs::rename(&certificates, &away).unwrap();
    let agent = Agent::start(&ca, directory.path(), receiver.clone()).await;
    agent
        .reports(PORT, Some("reach the service as it is"))
        .await;
    assert_eq!(clients.see(hybrid_provider()).await, seen(X25519, "legacy"));
    std::fs::rename(&away, &certificates).unwrap();
    scopes.send_modify(|_| {}); // has it look again
    agent.reports(PORT, None).await;
    assert_eq!(clients.see(hybrid_provider()).await, hybrid);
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
    let command = |port| o.command(port, ClassicalDeprecated, Discovered, false);
    let agents = o.agents(&agent, "other.test");
    let denied = agents.execute("intruder", command(PORT)).await.unwrap_err();
    assert_eq!(denied.code(), Code::PermissionDenied);
    assert!(agents.handshakes(HOST).await.is_err());
    let agents = o.agents(&agent, "control-plane.test");
    let denied = agents.execute("operator", command(22)).await.unwrap_err();
    assert_eq!(denied.code(), Code::PermissionDenied);

    // The control plane watches too. That "other" has no agent does not keep it from this one.
    let handshakes = broadcast::Sender::new(4096);
    let mut watched = handshakes.subscribe();
    let (watcher_shutdown_tx, watcher_shutdown_rx) = watch::channel(false);
    let watcher = tokio::spawn(Arc::new(agents).watch(handshakes, watcher_shutdown_rx));
    hears_of_a_handshake(&mut watched, &clients).await;

    // It crashes again. No one gets a downgrade out of that, and a restart repairs it.
    let port = agent.port;
    drop((agent, events));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(clients.see(hybrid_provider()).await, None);
    std::fs::rename(&certificates, &away).unwrap();
    let agent = Agent::start_on(port, &ca, directory.path(), receiver).await;
    agent.reports(PORT, Some("all clients are refused")).await;
    assert_eq!(clients.see(hybrid_provider()).await, None);
    assert_eq!(clients.see(classical()).await, None);
    std::fs::rename(&away, &certificates).unwrap();
    // Answered once the agent has resumed.
    o.step(&agent, ClassicalDeprecated, ClassicalDeprecated)
        .await;
    assert_eq!(clients.see(hybrid_provider()).await, hybrid);
    assert_eq!(clients.see(classical()).await, None);
    watched = watched.resubscribe(); // only what comes from the new run
    hears_of_a_handshake(&mut watched, &clients).await;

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
    // Exactly as before the attempt: hybrid's policy, not the one it tried, which would have
    // asked the reluctant client for post-quantum key exchange.
    assert_eq!(clients.see(hybrid_provider()).await, hybrid);
    assert_eq!(clients.see(reluctant()).await, seen(X25519, "modern"));
    assert_eq!(clients.see(classical()).await, seen(X25519, "modern"));
    o.step(&agent, Hybrid, PqcPreferred).await;
    o.step(&agent, PqcPreferred, ClassicalDeprecated).await;

    // All the way back in one step, then up again with a policy that forbids it to be stripped.
    o.step(&agent, ClassicalDeprecated, Discovered).await;
    assert_eq!(clients.see(hybrid_provider()).await, seen(X25519, "legacy"));
    o.step(&agent, Discovered, Staged).await;
    let result = o.order(&agent, Staged, Hybrid, true).await;
    assert!(result.success, "{result:?}");
    assert_eq!(clients.see(classical()).await, None);
    // Nor does it get lost on the way forward, nor go back before classical is allowed again.
    for to in [PqcPreferred, Staged, Discovered] {
        o.fail(&agent, Hybrid, to, Hybrid, "non-downgradable").await;
        assert_eq!(clients.see(classical()).await, None);
    }
    let result = o.order(&agent, Hybrid, Hybrid, false).await;
    assert!(result.success, "{result:?}");
    assert_eq!(clients.see(classical()).await, seen(X25519, "modern"));
    let result = o.order(&agent, Hybrid, Hybrid, true).await;
    assert!(result.success, "{result:?}");
    assert_eq!(clients.see(classical()).await, None);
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

    // Stop the control-plane watcher gracefully.
    let _ = watcher_shutdown_tx.send(true);
    watcher.await.unwrap();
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
    let o = &proxy_operator(&ca, scope);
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
    let newer = verify(sign_hosts(&scope_key(), 2, vec![host.clone()]));
    scopes.send_replace(Some(newer));
    let mut list = Command::new("nft");
    list.args(["list", "table", "inet", "sentinella_8443"]);
    until(|| list.output().unwrap().status.success()).await;
    assert_eq!(clients.seen_from("outside", "192.0.2.1").await, outside);

    // What comes over a bridge reaches the proxy too, also with br_netfilter.
    let result = o.order(&agent, Hybrid, Hybrid, true).await;
    assert!(result.success, "{result:?}");
    let neighbour = sees(X25519MLKEM768, "172.31.0.3");
    let mut version = 2;
    for bridged in bridging() {
        set_bridging(bridged, &scopes, &host, &mut version).await;
        assert_eq!(
            clients.seen_from("neighbour", "172.31.0.1").await,
            neighbour,
            "br_netfilter {bridged}"
        );
        assert_eq!(clients.seen_from("outside", "192.0.2.1").await, outside);
    }
    // No one reaches the proxy's own port from elsewhere.
    let listen = proxy_port(PORT);
    let direct = inside("outside", move || {
        let to = SocketAddr::from(([192, 0, 2, 1], listen));
        Ok(std::net::TcpStream::connect_timeout(&to, Duration::from_secs(1)).is_ok())
    });
    assert!(!direct, "reached the proxy on its own port");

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
    let _engine = container_engine(PORT, "172.31.0.2");
    // One on the same bridge would get the service's replies past the proxy.
    let bridge = sees(X25519MLKEM768, "172.31.0.1");
    for bridged in bridging() {
        set_bridging(bridged, &scopes, &host, &mut version).await;
        assert_eq!(clients.seen_from("outside", "192.0.2.1").await, outside);
        for host in ["172.31.0.1", "192.0.2.1"] {
            let seen = clients.seen_from("neighbour", host).await;
            assert_eq!(seen, bridge, "br_netfilter {bridged}, to {host}");
        }
        // Straight to the container, the host only sees it with br_netfilter.
        let seen = clients.seen_from("neighbour", "172.31.0.2").await;
        match bridged {
            true => assert_eq!(seen, bridge),
            false => assert_eq!(seen, sees(X25519, "172.31.0.3")),
        }
    }
}

/// Answers as Docker would that `address` serves `port`, published on the same port.
fn container_engine(port: u16, address: &str) -> std::thread::JoinHandle<()> {
    use std::io::{BufRead, Write};
    let socket = std::env::var("DOCKER_HOST").unwrap();
    let socket = socket.strip_prefix("unix://").unwrap().to_owned();
    let _ = std::fs::remove_file(&socket);
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let body = format!(
        r#"[{{"Ports":[{{"IP":"0.0.0.0","PrivatePort":{port},"PublicPort":{port},"Type":"tcp"}}],
        "NetworkSettings":{{"Networks":{{"bridge":{{"IPAddress":"{address}"}}}}}}}}]"#
    );
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut request = std::io::BufReader::new(&stream);
            let mut line = String::new();
            while request.read_line(&mut line).unwrap() > 2 {
                line.clear();
            }
            let head = "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n";
            let _ = stream.write_all(format!("{head}{body}").as_bytes());
        }
    })
}

const BRIDGE_NETFILTER: &str = "/proc/sys/net/bridge/bridge-nf-call-iptables";

/// Without and, if the kernel has it, with br_netfilter.
fn bridging() -> Vec<bool> {
    match Path::new(BRIDGE_NETFILTER).exists() {
        true => vec![false, true],
        false => vec![false],
    }
}

/// Turns br_netfilter on or off, and waits for the agent to renew its rules for that.
async fn set_bridging(
    on: bool,
    scopes: &watch::Sender<Option<VerifiedScope>>,
    host: &sentinella_types::scope::ScopeEntry,
    version: &mut u64,
) {
    if Path::new(BRIDGE_NETFILTER).exists() {
        std::fs::write(BRIDGE_NETFILTER, if on { "1" } else { "0" }).unwrap();
    }
    *version += 1;
    scopes.send_replace(Some(verify(sign_hosts(
        &scope_key(),
        *version,
        vec![host.clone()],
    ))));
    let mut list = Command::new("nft");
    list.args(["list", "chain", "inet", "sentinella_8443", "keep"]);
    until(|| {
        let rules = list.output().unwrap().stdout;
        String::from_utf8_lossy(&rules).contains("dnat ip to ip daddr") == on
    })
    .await;
    // The rules for the container's own address need the engine, which answers by then.
    if on {
        let mut list = Command::new("nft");
        list.args(["list", "chain", "inet", "sentinella_8443", "divert"]);
        let wanted = Path::new(&std::env::var("DOCKER_HOST").unwrap()[7..]).exists();
        until(|| {
            String::from_utf8_lossy(&list.output().unwrap().stdout).contains("172.31.0.2") == wanted
        })
        .await;
    }
}

/// The loopback port the proxy for `port` listens on, from its rules.
fn proxy_port(port: u16) -> u16 {
    let rules = Command::new("nft")
        .args([
            "list",
            "chain",
            "inet",
            &format!("sentinella_{port}"),
            "service",
        ])
        .output()
        .unwrap();
    let rules = String::from_utf8(rules.stdout).unwrap();
    let (_, rest) = rules.split_once("tproxy ip to 127.0.0.1:").unwrap();
    rest.split(|c: char| !c.is_ascii_digit())
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

/// Connects until the control plane hears of it, which it only does once it watches.
async fn hears_of_a_handshake(watched: &mut Receiver<HandshakeEvent>, clients: &Clients) {
    let heard = async {
        loop {
            assert!(clients.see(hybrid_provider()).await.is_some());
            let next = tokio::time::timeout(Duration::from_millis(200), watched.recv());
            if let Ok(event) = next.await {
                break event.unwrap();
            }
        }
    };
    let event = tokio::time::timeout(Duration::from_secs(20), heard).await;
    let event = event.expect("the control plane hears nothing");
    assert_eq!(event.service_id, service_id(HOST, PORT, Proto::Tcp));
    assert_eq!(event.group.as_deref(), Some("X25519MLKEM768"));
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
