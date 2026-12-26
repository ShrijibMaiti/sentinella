//! A proxy in front of a service whose own TLS cannot be changed. Clients get post-quantum TLS,
//! and the service keeps the classical TLS it has, now only within its own host.

pub mod redirect;
mod reoriginate;
pub(super) mod terminator;

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::server::{Acceptor, ClientHello};
use rustls::{ClientConfig, HandshakeKind, NamedGroup, PeerIncompatible, SignatureScheme};
use sentinella_types::event::HandshakeFailure;
use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio::task::AbortHandle;
use tokio::time::{interval, sleep, timeout};
use tokio_rustls::{client, server, LazyConfigAcceptor, StartHandshake};
use tracing::Instrument;
use tracing::{debug, info, warn};

pub use self::reoriginate::Policy;
use self::reoriginate::{offers_hybrid, Certificates, Outer};
pub use self::terminator::Keys;
use crate::discovery::active_probe::PROBE_MARK;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const CERTIFICATE_REFRESH: Duration = Duration::from_secs(60);

/// How one client's handshake with a proxy went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Brokered {
    pub port: u16,
    pub failure: Option<HandshakeFailure>,
    pub group: Option<NamedGroup>,
    /// `None` for a resumed session, which has no signature.
    pub sigalg: Option<SignatureScheme>,
    pub latency: Duration,
}

#[derive(Clone)]
struct Settings {
    policy: Policy,
    certificates: Certificates,
    inner: ClientConfig,
}

struct Shared {
    /// Where the service is. Clients that were diverted say themselves which address they want.
    service: SocketAddr,
    /// Keys the service had when it was staged.
    keys: Keys,
    certificate_directory: PathBuf,
    outer: Outer,
    settings: RwLock<Arc<Settings>>,
    brokered: broadcast::Sender<Brokered>,
}

/// Stops accepting when dropped. Connections it already brokers run on to their end.
pub struct Proxy {
    shared: Arc<Shared>,
    listen: u16,
    tasks: Vec<AbortHandle>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// The first of these addresses where something listens.
pub async fn find(addresses: impl Iterator<Item = SocketAddr>) -> io::Result<SocketAddr> {
    let mut result = Err(io::ErrorKind::AddrNotAvailable.into());
    for address in addresses {
        result = terminator::connect(address, None).await.map(|_| address);
        if result.is_ok() {
            break;
        }
    }
    result
}

/// Connects to the service and notes its keys. Changes nothing.
pub async fn inspect(service: SocketAddr, certificates: PathBuf) -> Result<Keys, Error> {
    let names = load(certificates).await?.names();
    match terminator::learn(service, &names).await? {
        (_, true) => Err("it asks for client certificates, which a proxy cannot pass on".into()),
        (keys, false) => Ok(keys),
    }
}

async fn load(directory: PathBuf) -> Result<Certificates, Error> {
    tokio::task::spawn_blocking(move || Certificates::load(&directory)).await?
}

impl Proxy {
    /// Ready to take connections, but none are sent to it yet.
    pub async fn start(
        service: SocketAddr,
        keys: Keys,
        certificate_directory: PathBuf,
        policy: Policy,
        brokered: broadcast::Sender<Brokered>,
    ) -> Result<Self, Error> {
        let certificates = load(certificate_directory.clone()).await?;
        // On every address, for connections translated to it. The firewall rules turn away any
        // that come straight from elsewhere.
        let v4 = bind((Ipv4Addr::UNSPECIFIED, 0).into())?;
        let listen = v4.local_addr()?.port();
        let mut listeners = vec![v4];
        match bind((Ipv6Addr::UNSPECIFIED, listen).into()) {
            Ok(v6) => listeners.push(v6),
            Err(error) => debug!(%error, "no IPv6 on this host"),
        }
        let shared = Arc::new(Shared {
            service,
            settings: RwLock::new(Arc::new(Settings {
                policy,
                inner: inner(&keys, &certificates)?,
                certificates,
            })),
            keys,
            certificate_directory,
            outer: Outer::new()?,
            brokered,
        });
        let mut tasks = vec![tokio::spawn(refresh(shared.clone())).abort_handle()];
        for listener in listeners {
            tasks.push(tokio::spawn(accept(listener, shared.clone())).abort_handle());
        }
        Ok(Self {
            shared,
            listen,
            tasks,
        })
    }

    /// The loopback port it listens on.
    pub fn listen(&self) -> u16 {
        self.listen
    }

    /// For new connections only.
    pub fn set_policy(&self, policy: Policy) {
        self.shared.update(|settings| settings.policy = policy);
    }

    /// Makes a post-quantum connection as a client would, all the way to the service: through
    /// the service's own address if clients are `diverted`, else to the proxy directly.
    pub async fn check(&self, diverted: bool) -> Result<(), Error> {
        let to = match diverted {
            true => self.shared.service,
            false => (Ipv4Addr::LOCALHOST, self.listen).into(),
        };
        let keys = self.shared.settings().certificates.keys();
        let config = terminator::only(keys, Some(PROBE_MARK))?;
        let stream = timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(to)).await??;
        let stream = terminator::handshake(config, ServerName::from(to.ip()), stream).await?;
        let group = stream.get_ref().1.negotiated_key_exchange_group();
        match group.map(|g| g.name()) {
            Some(NamedGroup::X25519MLKEM768) => Ok(()),
            other => Err(format!("a test connection negotiated {other:?}").into()),
        }
    }
}

impl Shared {
    fn settings(&self) -> Arc<Settings> {
        let settings = self.settings.read().expect("no panics while locked");
        settings.clone()
    }

    fn update(&self, change: impl FnOnce(&mut Settings)) {
        let mut settings = self.settings.write().expect("no panics while locked");
        change(Arc::make_mut(&mut settings));
    }
}

/// Trusts the keys the service had when staged, and any the proxy was given: whoever replaces
/// the service's certificate can give the proxy the same one.
fn inner(keys: &Keys, certificates: &Certificates) -> Result<ClientConfig, rustls::Error> {
    terminator::only(keys.union(&certificates.keys()).cloned().collect(), None)
}

/// Where a connection translated to the proxy was going. A diverted one keeps that as its own
/// address, and others have none.
fn original_destination(stream: &TcpStream) -> Option<SocketAddr> {
    let socket = SockRef::from(stream);
    let original = match stream.local_addr().ok()? {
        SocketAddr::V4(_) => socket.original_dst_v4(),
        SocketAddr::V6(_) => socket.original_dst_v6(),
    };
    original.ok()?.as_socket()
}

/// Transparent, so that it can take connections meant for other addresses. Needs CAP_NET_ADMIN.
fn bind(address: SocketAddr) -> io::Result<TcpListener> {
    let domain = Domain::for_address(address);
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    match address {
        SocketAddr::V4(_) => socket.set_ip_transparent_v4(true)?,
        SocketAddr::V6(_) => {
            socket.set_only_v6(true)?;
            socket.set_ip_transparent_v6(true)?;
        }
    }
    // Diverted connections have the service's own address and inherit this. Without it, they would
    // keep the service from listening again after a restart.
    socket.set_reuse_address(true)?;
    socket.set_mark(redirect::ANSWER_MARK)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(4096)?;
    TcpListener::from_std(socket.into())
}

/// Picks up renewed certificates.
async fn refresh(shared: Arc<Shared>) {
    let port = shared.service.port();
    let mut interval = interval(CERTIFICATE_REFRESH);
    loop {
        interval.tick().await;
        let renewed = async {
            let new = load(shared.certificate_directory.clone()).await?;
            if new == shared.settings().certificates {
                return Ok::<_, Error>(false);
            }
            let inner = inner(&shared.keys, &new)?;
            shared.update(|settings| {
                settings.certificates = new;
                settings.inner = inner;
            });
            Ok(true)
        };
        match renewed.await {
            Ok(true) => info!(port, "using renewed certificates"),
            Ok(false) => {}
            Err(error) => warn!(port, %error, "keeping the current certificates"),
        }
    }
}

async fn accept(listener: TcpListener, shared: Arc<Shared>) {
    loop {
        match listener.accept().await {
            Ok((client, peer)) => {
                tokio::spawn(broker(client, peer, shared.clone()));
            }
            Err(error) => {
                warn!(port = shared.service.port(), %error, "cannot accept a connection");
                // Out of file descriptors, most likely. Give others time to finish.
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn broker(client: TcpStream, peer: SocketAddr, shared: Arc<Shared>) {
    let started = Instant::now();
    let port = shared.service.port();

    // The service sees the client's own address, so that it neither takes a stranger for a local
    // program nor logs the wrong one. Only this host's programs can come undiverted.
    let wanted = client
        .local_addr()
        .ok()
        .filter(|wanted| wanted.port() == port);
    let wanted = wanted.or_else(|| original_destination(&client).filter(|w| w.port() == port));
    let (to, from) = match wanted {
        Some(wanted) => (wanted, Some(peer)),
        None => (shared.service, None),
    };
    let _port = from.map(terminator::ClientPort::hold);

    if let Err(error) = client.set_nodelay(true).and_then(|()| keep_alive(&client)) {
        debug!(port, %peer, %error, "client is gone already");
        return;
    }

    let handshake_span = tracing::info_span!(
        "tls.handshake",
        peer = %peer,
        port,
        handshake.success = tracing::field::Empty,
        handshake.latency_us = tracing::field::Empty,
    );

    let hello = LazyConfigAcceptor::new(Acceptor::default(), client);

    // Port scans and health checks that never start a handshake do not count as failed ones.
    let Ok(Ok(start)) = timeout(HANDSHAKE_TIMEOUT, hello)
        .instrument(handshake_span.clone())
        .await
    else {
        debug!(port, %peer, "not a TLS client");
        return;
    };

    let settings = shared.settings();
    let hello = start.client_hello();
    let schemes = hello.signature_schemes();
    let probe = schemes.contains(&SignatureScheme::Unknown(PROBE_MARK));
    let refused = settings.policy == Policy::Require && !offers_hybrid(&hello);

    let mut brokered = Brokered {
        port,
        failure: None,
        group: None,
        sigalg: None,
        latency: Duration::ZERO,
    };

    // Instrument only the TLS handshake operation, never the forwarded connection.
    let result = async {
        match refused {
            true => {
                let error = refuse(start, &settings, &shared.outer).await;
                Err((HandshakeFailure::Refused, error))
            }
            false => join(start, to, from, &settings, &shared.outer).await,
        }
    }
    .instrument(handshake_span.clone())
    .await;

    brokered.latency = started.elapsed();

    handshake_span.record("handshake.success", result.is_ok());
    handshake_span.record(
        "handshake.latency_us",
        u64::try_from(brokered.latency.as_micros()).unwrap_or(u64::MAX),
    );
    drop(handshake_span);

    let (mut client, mut service, sigalg) = match result {
        Ok(joined) => joined,

        Err((_, error)) if probe => {
            debug!(port, %peer, %error, "refused a probe");
            return;
        }

        Err((failure, error)) => {
            let strict = settings.policy == Policy::Require;

            let failure = match failure {
                // It listed the group but not TLS 1.3, which the group needs.
                HandshakeFailure::Client if strict && nothing_in_common(&error) => {
                    HandshakeFailure::Refused
                }

                // The service may just not have the name or protocol this client asked for.
                HandshakeFailure::Service if works(to, &settings).await => HandshakeFailure::Client,

                failure => failure,
            };

            warn!(port, %peer, %failure, %error, "handshake failed");
            brokered.failure = Some(failure);

            // No one may be listening.
            let _ = shared.brokered.send(brokered);
            return;
        }
    };

    let tls = client.get_ref().1;
    brokered.group = tls.negotiated_key_exchange_group().map(|g| g.name());
    brokered.sigalg = sigalg.filter(|_| tls.handshake_kind() != Some(HandshakeKind::Resumed));

    debug!(?brokered, %peer, "connected");

    if !probe {
        let _ = shared.brokered.send(brokered);
    }

    // A side that breaks off without saying goodbye is not covered up: the other side then sees
    // its connection break off too.
    if let Err(error) = tokio::io::copy_bidirectional(&mut client, &mut service).await {
        debug!(port, %peer, %error, "connection broke off");
    }
}

fn nothing_in_common(error: &Error) -> bool {
    let error = error.downcast_ref::<io::Error>().and_then(|e| e.get_ref());
    let error = error.and_then(|e| e.downcast_ref::<rustls::Error>());
    let expected = rustls::Error::PeerIncompatible(PeerIncompatible::NoKxGroupsInCommon);
    error == Some(&expected)
}

/// Lets a handshake fail that has nothing to agree on, so that the client is told why.
async fn refuse(start: StartHandshake<TcpStream>, settings: &Settings, outer: &Outer) -> Error {
    let hello = start.client_hello();
    let (config, _) = outer.answer(settings.policy, &settings.certificates, &hello, None);
    let _ = timeout(HANDSHAKE_TIMEOUT, start.into_stream(Arc::new(config))).await;
    "the client offered no post-quantum key exchange".into()
}

type Joined = (
    server::TlsStream<TcpStream>,
    client::TlsStream<TcpStream>,
    Option<SignatureScheme>,
);

/// First connects to the service, so that the client is told which protocol the service speaks,
/// and is turned away if there is no service.
async fn join(
    start: StartHandshake<TcpStream>,
    to: SocketAddr,
    from: Option<SocketAddr>,
    settings: &Settings,
    outer: &Outer,
) -> Result<Joined, (HandshakeFailure, Error)> {
    let hello = start.client_hello();
    let service = reach(&hello, to, from, &settings.inner)
        .await
        .map_err(|e| {
            let error = format!("the service at {to}: {e}");
            (HandshakeFailure::Service, error.into())
        })?;
    let protocol = service.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    let (config, sigalg) = outer.answer(settings.policy, &settings.certificates, &hello, protocol);
    let client = timeout(HANDSHAKE_TIMEOUT, start.into_stream(Arc::new(config))).await;
    let client = client.unwrap_or_else(|elapsed| Err(elapsed.into()));
    let client = client.map_err(|e| (HandshakeFailure::Client, e.into()))?;
    Ok((client, service, sigalg))
}

/// Whether the service answers the proxy itself, without anything a client chose.
async fn works(service: SocketAddr, settings: &Settings) -> bool {
    let names = settings.certificates.names().into_iter();
    let names = names.filter_map(|name| ServerName::try_from(name).ok());
    for name in std::iter::once(ServerName::from(service.ip())).chain(names) {
        let Ok(stream) = terminator::connect(service, None).await else {
            return false;
        };
        let inner = settings.inner.clone();
        if terminator::handshake(inner, name, stream).await.is_ok() {
            return true;
        }
    }
    false
}

/// Connects to the service with the name and protocols the client asked for.
async fn reach(
    hello: &ClientHello<'_>,
    to: SocketAddr,
    from: Option<SocketAddr>,
    config: &ClientConfig,
) -> io::Result<client::TlsStream<TcpStream>> {
    let name = hello.server_name().map(str::to_owned);
    let name = name.and_then(|name| ServerName::try_from(name).ok());
    let name = name.unwrap_or_else(|| to.ip().into());
    let mut config = config.clone();
    config.alpn_protocols = hello.alpn().into_iter().flatten().map(Vec::from).collect();
    let stream = terminator::connect(to, from).await?;
    keep_alive(&stream)?;
    terminator::handshake(config, name, stream).await
}

/// Notices peers that vanished, so that idle connections cannot pile up forever.
fn keep_alive(stream: &TcpStream) -> io::Result<()> {
    let keep_alive = TcpKeepalive::new().with_time(Duration::from_secs(120));
    SockRef::from(stream).set_tcp_keepalive(&keep_alive)
}
