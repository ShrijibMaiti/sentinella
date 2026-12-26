//! The inner side: a TLS client that speaks to the legacy service in its own classical TLS.

use std::collections::{BTreeSet, HashMap};
use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, WebPkiServerVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, NamedGroup,
    RootCertStore, SignatureScheme,
};
use sentinella_crypto::hybrid_provider;
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tracing::warn;

use super::redirect::BYPASS_MARK;
use super::Error;

const TIMEOUT: Duration = Duration::from_secs(5);
/// Where Linux distributions keep the certificates of the CAs the host trusts, as Go looks for them.
const TRUST_STORES: [&str; 6] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// Public keys, as DER. A service's certificate is often self-signed or expired, so the key
/// itself is what identifies it.
pub type Keys = BTreeSet<Vec<u8>>;

/// The addresses and ports clients are connected from, while they are, with how many connections
/// use each.
static CLIENT_PORTS: LazyLock<Mutex<HashMap<SocketAddr, usize>>> = LazyLock::new(Mutex::default);

/// Held while a client is connected, so that its port is not taken for the connection to the
/// service made for another client of the same address. Both would look the same to the firewall.
pub struct ClientPort(SocketAddr);

impl ClientPort {
    pub fn hold(client: SocketAddr) -> Self {
        let mut ports = CLIENT_PORTS.lock().expect("no panics while locked");
        *ports.entry(client).or_default() += 1;
        Self(client)
    }
}

impl Drop for ClientPort {
    fn drop(&mut self) {
        let mut ports = CLIENT_PORTS.lock().expect("no panics while locked");
        if let Some(count) = ports.get_mut(&self.0) {
            *count -= 1;
            if *count == 0 {
                ports.remove(&self.0);
            }
        }
    }
}

#[derive(Debug)]
enum Trust {
    /// Accept any key and remember it.
    Learn(Mutex<Keys>),
    Only(Keys),
}

#[derive(Debug)]
struct KeyVerifier {
    trust: Trust,
    /// For a key not among the trusted ones: the CAs that may vouch for it instead.
    issuers: Option<Arc<WebPkiServerVerifier>>,
    provider: Arc<CryptoProvider>,
    schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for KeyVerifier {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let key = public_key(certificate)?;
        match &self.trust {
            Trust::Learn(keys) => {
                keys.lock().expect("no panics while locked").insert(key);
            }
            Trust::Only(keys) if keys.contains(&key) => {}
            // A certificate renewed with a new key, from a CA the host trusts, for the name the
            // client asked for: what the client itself would have accepted.
            Trust::Only(_) => match &self.issuers {
                Some(issuers) => {
                    return issuers.verify_server_cert(certificate, intermediates, name, ocsp, now);
                }
                None => return Err(CertificateError::ApplicationVerificationFailure.into()),
            },
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, certificate, signature, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, certificate, signature, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

pub fn public_key(certificate: &CertificateDer<'_>) -> Result<Vec<u8>, TlsError> {
    let certificate = ParsedCertificate::try_from(certificate)?;
    Ok(certificate.subject_public_key_info().to_vec())
}

/// Never has a certificate, but notes that one was asked for.
#[derive(Debug, Default)]
struct NoCertificate(AtomicBool);

impl ResolvesClientCert for NoCertificate {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.0.store(true, Ordering::Relaxed);
        None
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The CAs this host trusts. Read each time, so that changes to them apply to the next proxy.
fn host_trust_store() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let path = std::env::var_os("SSL_CERT_FILE").map(std::path::PathBuf::from);
    let path = path.or_else(|| {
        let paths = TRUST_STORES.iter().map(std::path::PathBuf::from);
        paths.into_iter().find(|path| path.exists())
    });
    let Some(path) = path else {
        return roots;
    };
    match CertificateDer::pem_file_iter(&path) {
        Ok(certificates) => {
            let (_, unusable) = roots.add_parsable_certificates(certificates.flatten());
            if unusable > 0 {
                tracing::debug!(?path, unusable, "some trusted CAs cannot be used");
            }
        }
        Err(error) => warn!(?path, %error, "cannot read the CAs this host trusts"),
    }
    roots
}

fn issuers(
    roots: RootCertStore,
    provider: &Arc<CryptoProvider>,
) -> Option<Arc<WebPkiServerVerifier>> {
    if roots.is_empty() {
        return None;
    }
    let builder = WebPkiServerVerifier::builder_with_provider(roots.into(), provider.clone());
    builder.build().ok()
}

fn config(
    provider: CryptoProvider,
    trust: Trust,
    mark: Option<u16>,
) -> Result<(ClientConfig, Arc<KeyVerifier>, Arc<NoCertificate>), TlsError> {
    let provider = Arc::new(provider);
    let algorithms = &provider.signature_verification_algorithms;
    let mut schemes = algorithms.supported_schemes();
    schemes.extend(mark.map(SignatureScheme::Unknown));
    let issuers = match trust {
        Trust::Learn(_) => None,
        Trust::Only(_) => issuers(host_trust_store(), &provider),
    };
    let verifier = Arc::new(KeyVerifier {
        trust,
        issuers,
        schemes,
        provider: provider.clone(),
    });
    let asked = Arc::new(NoCertificate::default());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_client_cert_resolver(asked.clone());
    Ok((config, verifier, asked))
}

/// Accepts only servers that prove they hold one of `keys`, or that a CA this host trusts vouches
/// for. `mark` is for connections that are not made for a client.
pub fn only(keys: Keys, mark: Option<u16>) -> Result<ClientConfig, TlsError> {
    Ok(config(hybrid_provider(), Trust::Only(keys), mark)?.0)
}

/// Like `only`, but for a client of yesterday.
pub fn only_classical(keys: Keys, mark: Option<u16>) -> Result<ClientConfig, TlsError> {
    let mut provider = hybrid_provider();
    let groups = &mut provider.kx_groups;
    groups.retain(|group| group.name() != NamedGroup::X25519MLKEM768);
    Ok(config(provider, Trust::Only(keys), mark)?.0)
}

/// Finds out which keys the service uses: by default, and for each of `names`. Also whether it
/// asks for client certificates. A self-signed service that changes its key later has to be
/// staged again, unless the proxy is given the same certificate.
pub async fn learn(to: SocketAddr, names: &BTreeSet<String>) -> Result<(Keys, bool), Error> {
    let trust = Trust::Learn(Mutex::default());
    let (config, verifier, asked) = config(hybrid_provider(), trust, None)?;
    let mut last_error = None;
    let names = names.iter().filter_map(|name| name.clone().try_into().ok());
    for name in std::iter::once(ServerName::from(to.ip())).chain(names) {
        let stream = connect(to, None).await?;
        let failed = handshake(config.clone(), name, stream).await.err();
        last_error = failed.or(last_error);
    }
    let Trust::Learn(keys) = &verifier.trust else {
        unreachable!("set above")
    };
    let keys = std::mem::take(&mut *keys.lock().expect("no panics while locked"));
    match last_error {
        // Some servers refuse names they do not know, or clients that send none.
        Some(error) if keys.is_empty() => Err(error.into()),
        _ => Ok((keys, asked.0.load(Ordering::Relaxed))),
    }
}

/// Reaches the service itself, not the proxy in front of it. Needs CAP_NET_ADMIN. The service sees
/// the address of `client` if there is one, which also needs CAP_NET_BIND_SERVICE.
pub async fn connect(to: SocketAddr, client: Option<SocketAddr>) -> io::Result<TcpStream> {
    let Some(mut from) = client else {
        return timeout(TIMEOUT, socket(to)?.connect(to)).await?;
    };
    for port in free_ports(from.ip()) {
        from.set_port(port);
        let socket = socket(to)?;
        let options = SockRef::from(&socket);
        match to {
            SocketAddr::V4(_) => options.set_ip_transparent_v4(true)?,
            SocketAddr::V6(_) => options.set_ip_transparent_v6(true)?,
        }
        // Without it, no program could start to listen on this port in the meantime.
        options.set_reuse_address(true)?;
        let connected = match socket.bind(from) {
            Ok(()) => timeout(TIMEOUT, socket.connect(to)).await?,
            Err(error) => Err(error),
        };
        match connected {
            Err(e) if matches!(e.kind(), ErrorKind::AddrInUse | ErrorKind::AddrNotAvailable) => {}
            result => return result,
        }
    }
    Err(ErrorKind::AddrNotAvailable.into())
}

fn socket(to: SocketAddr) -> io::Result<TcpSocket> {
    let socket = Socket::new(Domain::for_address(to), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_nonblocking(true)?;
    socket.set_mark(BYPASS_MARK)?;
    socket.set_tcp_nodelay(true)?;
    Ok(TcpSocket::from_std_stream(socket.into()))
}

/// Source ports for a connection on behalf of a client at `address`, skipping those its clients use.
fn free_ports(address: IpAddr) -> impl Iterator<Item = u16> {
    source_ports().filter(move |port| {
        let ports = CLIENT_PORTS.lock().expect("no panics while locked");
        !ports.contains_key(&SocketAddr::new(address, *port))
    })
}

/// A port the client itself uses for a connection to the same service would mix up the two. Clients
/// and address translators do not use those below 1024, and ordinary clients none below 32768.
/// Past 1023 connections at once from one address, a new client of that address behind an address
/// translator may pick a port taken here, and has to try again.
fn source_ports() -> impl Iterator<Item = u16> {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    // Starting elsewhere each time passes over ports that were only just given up.
    let start = NEXT.fetch_add(1, Ordering::Relaxed);
    let rotate =
        move |first: u16, count: u16| (0..count).map(move |i| first + (start % count + i) % count);
    rotate(1, 1023).chain(rotate(1024, 31744))
}

pub async fn handshake(
    config: ClientConfig,
    name: ServerName<'static>,
    stream: TcpStream,
) -> io::Result<TlsStream<TcpStream>> {
    let connector = TlsConnector::from(Arc::new(config));
    timeout(TIMEOUT, connector.connect(name, stream)).await?
}

#[cfg(test)]
mod tests {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

    use super::*;

    #[test]
    fn skips_the_ports_clients_use() {
        let client = IpAddr::from([192, 0, 2, 77]);
        let held: Vec<_> = (1..1100)
            .map(|port| ClientPort::hold((client, port).into()))
            .collect();
        let free: Vec<u16> = free_ports(client).take(2000).collect();
        assert_eq!(free.len(), 2000);
        assert!(free.iter().all(|port| *port >= 1100), "{free:?}");
        // Another address of the same clients is not affected.
        assert!(free_ports([192, 0, 2, 78].into()).next().unwrap() < 1024);
        drop(held);
        assert!(free_ports(client).next().unwrap() < 1024);
    }

    #[test]
    fn a_new_key_needs_a_trusted_ca_and_the_right_name() {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_certificate = ca.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca, &ca_key);
        let issued = |name: &str| {
            let key = KeyPair::generate().unwrap();
            let params = CertificateParams::new(vec![name.to_owned()]).unwrap();
            params.signed_by(&key, &issuer).unwrap().der().clone()
        };
        let (first, renewed) = (issued("service.test"), issued("service.test"));
        let key = KeyPair::generate().unwrap();
        let self_signed = CertificateParams::new(vec!["service.test".to_owned()]).unwrap();
        let self_signed = self_signed.self_signed(&key).unwrap().der().clone();

        let provider = Arc::new(hybrid_provider());
        let mut roots = RootCertStore::empty();
        roots.add(ca_certificate.der().clone()).unwrap();
        let verifier = |roots: Option<RootCertStore>| KeyVerifier {
            trust: Trust::Only([public_key(&first).unwrap()].into()),
            issuers: roots.and_then(|roots| issuers(roots, &provider)),
            provider: provider.clone(),
            schemes: vec![],
        };
        let accepts = |verifier: &KeyVerifier, certificate: &CertificateDer<'_>, name: &str| {
            let name = ServerName::try_from(name.to_owned()).unwrap();
            let now = UnixTime::now();
            verifier
                .verify_server_cert(certificate, &[], &name, &[], now)
                .is_ok()
        };

        let trusting = verifier(Some(roots));
        assert!(
            accepts(&trusting, &first, "other.test"),
            "a learned key needs no CA"
        );
        assert!(accepts(&trusting, &renewed, "service.test"));
        assert!(!accepts(&trusting, &renewed, "other.test"));
        assert!(!accepts(&trusting, &self_signed, "service.test"));
        let pinned = verifier(None);
        assert!(accepts(&pinned, &first, "service.test"));
        assert!(!accepts(&pinned, &renewed, "service.test"));
    }
}
