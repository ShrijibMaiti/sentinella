//! The inner side: a TLS client that speaks to the legacy service in its own classical TLS.

use std::collections::BTreeSet;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::ResolvesClientCert;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, NamedGroup,
    SignatureScheme,
};
use sentinella_crypto::hybrid_provider;
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use super::redirect::BYPASS_MARK;
use super::Error;

const TIMEOUT: Duration = Duration::from_secs(5);

/// Public keys, as DER. A service's certificate is often self-signed or expired, so the key
/// itself is what identifies it.
pub type Keys = BTreeSet<Vec<u8>>;

#[derive(Debug)]
enum Trust {
    /// Accept any key and remember it.
    Learn(Mutex<Keys>),
    Only(Keys),
}

#[derive(Debug)]
struct KeyVerifier {
    trust: Trust,
    provider: Arc<CryptoProvider>,
    schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for KeyVerifier {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let key = public_key(certificate)?;
        match &self.trust {
            Trust::Learn(keys) => {
                keys.lock().expect("no panics while locked").insert(key);
            }
            Trust::Only(keys) if keys.contains(&key) => {}
            Trust::Only(_) => {
                return Err(CertificateError::ApplicationVerificationFailure.into());
            }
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

fn config(
    provider: CryptoProvider,
    trust: Trust,
    mark: Option<u16>,
) -> Result<(ClientConfig, Arc<KeyVerifier>, Arc<NoCertificate>), TlsError> {
    let provider = Arc::new(provider);
    let algorithms = &provider.signature_verification_algorithms;
    let mut schemes = algorithms.supported_schemes();
    schemes.extend(mark.map(SignatureScheme::Unknown));
    let verifier = Arc::new(KeyVerifier {
        trust,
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

/// Accepts only servers that prove they hold one of `keys`. `mark` is for connections that are
/// not made for a client.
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
/// asks for client certificates.
// shortcut: a key that changes later is only accepted if the proxy was given the same one.
// Otherwise the service has to be staged again. Check against a CA once that gets in the way.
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
    for port in source_ports() {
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

/// A port the client itself uses for a connection to the same service would mix up the two. Clients
/// and address translators do not use those below 1024, and ordinary clients none below 32768.
// shortcut: past 1023 connections at once from one address, a client behind an address translator
// may hit a port in use and have to try again. Keep track of the clients' ports if that shows.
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
