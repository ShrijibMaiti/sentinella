//! Fingerprints the TLS a service accepts. Nothing is ever sent beyond a handshake.
//!
//! Key exchange groups come from hand-built ClientHellos: offer everything, note what the server
//! picks, offer the rest, repeat until it refuses. That also reaches what no modern TLS library
//! will negotiate, such as TLS 1.0, finite-field DH and RSA key transport. TLS 1.3 encrypts the
//! certificate, so signatures there need a real handshake, done with rustls.

use std::collections::BTreeSet;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::version::TLS13;
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
use sentinella_types::finding::{Primitive, Usage};
use tracing::{info, warn};
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::public_key::PublicKey;

use super::Crypto;

/// For one whole connection, so a server that trickles bytes cannot hold the probe.
const TIMEOUT: Duration = Duration::from_secs(10);
/// Far above any real certificate chain.
const MAX_FLIGHT: usize = 1 << 20;

const GROUPS: &[(u16, Primitive, Option<&str>)] = &[
    (0x11ec, Primitive::X25519Mlkem768, None),
    (0x11eb, Primitive::MlKem, Some("SecP256r1MLKEM768")),
    (0x11ed, Primitive::MlKem, Some("SecP384r1MLKEM1024")),
    (0x0200, Primitive::MlKem, Some("ML-KEM-512")),
    (0x0201, Primitive::MlKem, Some("ML-KEM-768")),
    (0x0202, Primitive::MlKem, Some("ML-KEM-1024")),
    (0x001d, Primitive::X25519, None),
    (0x0017, Primitive::Ecdh, Some("P-256")),
    (0x0018, Primitive::Ecdh, Some("P-384")),
    (0x0019, Primitive::Ecdh, Some("P-521")),
    (0x001e, Primitive::Ecdh, Some("X448")),
    (0x0015, Primitive::Ecdh, Some("P-224")),
    (0x0013, Primitive::Ecdh, Some("P-192")),
    (0x0016, Primitive::Ecdh, Some("secp256k1")),
    (0x001a, Primitive::Ecdh, Some("brainpoolP256r1")),
    (0x001b, Primitive::Ecdh, Some("brainpoolP384r1")),
    (0x001c, Primitive::Ecdh, Some("brainpoolP512r1")),
    (0x001f, Primitive::Ecdh, Some("brainpoolP256r1")),
    (0x0020, Primitive::Ecdh, Some("brainpoolP384r1")),
    (0x0021, Primitive::Ecdh, Some("brainpoolP512r1")),
    (0x0100, Primitive::Dh, Some("2048")),
    (0x0101, Primitive::Dh, Some("3072")),
    (0x0102, Primitive::Dh, Some("4096")),
    (0x0103, Primitive::Dh, Some("6144")),
    (0x0104, Primitive::Dh, Some("8192")),
];
const FIRST_TLS13_ONLY_GROUP: u16 = 0x001f;

const TLS13_SUITES: &[u16] = &[0x1301, 0x1302, 0x1303, 0x1304, 0x1305];
const ECDHE_ECDSA: &[u16] = &[
    0xc02b, 0xc02c, 0xcca9, 0xc0ac, 0xc0ad, 0xc0ae, 0xc0af, 0xc023, 0xc024, 0xc009, 0xc00a, 0xc008,
    0xc007,
];
const ECDHE_RSA: &[u16] = &[
    0xc02f, 0xc030, 0xcca8, 0xc027, 0xc028, 0xc013, 0xc014, 0xc012, 0xc011,
];
const DHE_RSA: &[u16] = &[
    0x009e, 0x009f, 0xccaa, 0xc09e, 0xc09f, 0x0067, 0x006b, 0x0033, 0x0039, 0x0016,
];
const DHE_DSS: &[u16] = &[0x00a2, 0x00a3, 0x0040, 0x006a, 0x0032, 0x0038, 0x0013];
const RSA: &[u16] = &[
    0x009c, 0x009d, 0xc09c, 0xc09d, 0x003c, 0x003d, 0x002f, 0x0035, 0x000a, 0x0005,
];

/// Listed as a signature scheme in every ClientHello of an agent's own, so that a proxy does not
/// report it as a client that failed. From the range for private use, which servers have to ignore.
pub const PROBE_MARK: u16 = 0xfe5e;

/// Everything, including what nobody should still use. Only offered, never relied on.
const HELLO_SCHEMES: &[u16] = &[
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0809, 0x080a, 0x080b, 0x0807, 0x0808, 0x0904,
    0x0905, 0x0906, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201, 0x0402, 0x0202, PROBE_MARK,
];
/// One entry per certificate type a server could hold side by side.
const CERTIFICATE_KINDS: &[&[SignatureScheme]] = &[
    &[SignatureScheme::ML_DSA_44],
    &[SignatureScheme::ML_DSA_65],
    &[SignatureScheme::ML_DSA_87],
    &[SignatureScheme::ECDSA_NISTP256_SHA256],
    &[SignatureScheme::ECDSA_NISTP384_SHA384],
    &[SignatureScheme::ECDSA_NISTP521_SHA512],
    &[SignatureScheme::ED25519],
    &[SignatureScheme::ED448],
    // The PKCS#1 schemes let a server send a chain signed with them.
    &[
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PSS_SHA512,
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512,
    ],
];

/// Type and body of a handshake message.
type Message = (u8, Vec<u8>);

const SERVER_HELLO: u8 = 2;
const CERTIFICATE: u8 = 11;
const SERVER_KEY_EXCHANGE: u8 = 12;
const SERVER_HELLO_DONE: u8 = 14;

pub struct Target<'a> {
    pub address: SocketAddr,
    /// Sent as SNI, so that a shared front end answers with the right certificate.
    pub name: &'a str,
    /// Asked before every connection. `false` stops the probe.
    pub allowed: &'a (dyn Fn() -> bool + Sync),
}

impl Target<'_> {
    /// Returns what was seen even if the probe could not finish.
    pub fn probe(&self) -> (BTreeSet<Crypto>, io::Result<()>) {
        let mut found = BTreeSet::new();
        // Some old servers hang on a TLS 1.3 hello, which must not hide their legacy crypto.
        let tls13 = self.probe_tls13(&mut found);
        let legacy = self.probe_legacy(&mut found);
        (found, tls13.and(legacy))
    }

    fn probe_tls13(&self, found: &mut BTreeSet<Crypto>) -> io::Result<()> {
        let mut groups: Vec<u16> = GROUPS.iter().map(|(id, ..)| *id).collect();
        let mut supported = false;
        while !groups.is_empty() {
            let hello = self.client_hello(true, TLS13_SUITES, &groups);
            let Some(flight) = self.exchange(&hello, SERVER_HELLO)? else {
                break;
            };
            let picked = flight.last().and_then(|(_, body)| retry_group(body));
            let Some(position) = groups.iter().position(|id| Some(*id) == picked) else {
                break;
            };
            found.extend(key_exchange(groups.remove(position)));
            supported = true;
        }
        if !supported {
            return Ok(());
        }

        let mut kinds = CERTIFICATE_KINDS.to_vec();
        while !kinds.is_empty() {
            let Some((scheme, certificate)) = self.tls13_certificate(kinds.concat())? else {
                break;
            };
            found.extend(certificate_key(&certificate).map(signature));
            let Some(position) = kinds.iter().position(|kind| kind.contains(&scheme)) else {
                break;
            };
            kinds.remove(position);
        }
        if kinds.len() == CERTIFICATE_KINDS.len() {
            warn!(address = %self.address, "TLS 1.3 certificate not seen: no group in common");
        }
        Ok(())
    }

    /// TLS 1.2 and older, where the certificate and the group are sent in the clear.
    fn probe_legacy(&self, found: &mut BTreeSet<Crypto>) -> io::Result<()> {
        for suites in [ECDHE_ECDSA, ECDHE_RSA] {
            let mut seen: Vec<u16> = vec![];
            loop {
                let fresh: Vec<u16> = GROUPS
                    .iter()
                    .map(|(id, ..)| *id)
                    .filter(|id| *id < FIRST_TLS13_ONLY_GROUP && !seen.contains(id))
                    .collect();
                // An ECDSA certificate may only be used if its own curve is offered, so keep the
                // curves already seen at the end of the list before trying without them.
                let mut offers = vec![[fresh.as_slice(), &seen].concat()];
                if !seen.is_empty() {
                    offers.push(fresh.clone());
                }
                let mut picked = None;
                for offer in offers {
                    let Some(answer) = self.legacy_answer(suites, &offer)? else {
                        continue;
                    };
                    found.extend(answer.certificate_key().map(signature));
                    picked = answer.ecdhe_group().filter(|id| fresh.contains(id));
                    if picked.is_some() {
                        break;
                    }
                }
                let Some(group) = picked else { break };
                found.extend(key_exchange(group));
                seen.push(group);
            }
        }
        for suites in [DHE_RSA, DHE_DSS] {
            if let Some(answer) = self.legacy_answer(suites, &[])? {
                found.extend(answer.certificate_key().map(signature));
                found.extend(answer.dhe_bits().map(|bits| Crypto {
                    primitive: Primitive::Dh,
                    parameter: Some(bits.to_string()),
                    usage: Usage::KeyExchange,
                }));
            }
        }
        // Here the certificate key encrypts the session secret: no forward secrecy at all.
        if let Some(answer) = self.legacy_answer(RSA, &[])? {
            found.extend(answer.certificate_key().map(|key| Crypto {
                usage: Usage::KeyExchange,
                ..signature(key)
            }));
        }
        Ok(())
    }

    fn legacy_answer(&self, suites: &[u16], groups: &[u16]) -> io::Result<Option<LegacyAnswer>> {
        let hello = self.client_hello(false, suites, groups);
        let answer = self.exchange(&hello, SERVER_HELLO_DONE)?.map(LegacyAnswer);
        // A server that picks a suite nobody offered tells us nothing about this family.
        Ok(answer.filter(|a| a.suite().is_some_and(|suite| suites.contains(&suite))))
    }

    /// Completes a handshake offering only `schemes`. `None` if the server has no matching
    /// certificate.
    fn tls13_certificate(
        &self,
        mut schemes: Vec<SignatureScheme>,
    ) -> io::Result<Option<(SignatureScheme, CertificateDer<'static>)>> {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = aws_lc_rs::ALL_KX_GROUPS.to_vec();
        schemes.push(SignatureScheme::Unknown(PROBE_MARK));
        let recorder = Arc::new(Recorder {
            schemes,
            certificate: Mutex::new(None),
            scheme: Mutex::new(None),
        });
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&TLS13])
            .map_err(io::Error::other)?
            .dangerous()
            .with_custom_certificate_verifier(recorder.clone())
            .with_no_client_auth();
        let name = ServerName::try_from(self.name.to_owned())
            .unwrap_or_else(|_| ServerName::IpAddress(self.address.ip().into()));
        let mut connection =
            ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;

        let mut stream = self.connect()?;
        let mut result = Ok(());
        while connection.is_handshaking() && result.is_ok() {
            result = connection.complete_io(&mut stream).map(|_| ());
        }
        // A server may still fail the handshake later, for example for want of a client
        // certificate. What it signed before that is what counts.
        let scheme = *recorder.scheme.lock().expect("no panics while locked");
        let certificate = recorder.certificate.lock().expect("no panics while locked");
        match (scheme, certificate.clone(), result) {
            (Some(scheme), Some(certificate), _) => {
                let group = connection.negotiated_key_exchange_group();
                info!(
                    address = %self.address, name = self.name,
                    group = ?group.map(|g| g.name()), sigalg = ?scheme, "negotiated TLS 1.3"
                );
                Ok(Some((scheme, certificate)))
            }
            (_, _, Err(error)) if error.kind() == ErrorKind::TimedOut => Err(error),
            _ => Ok(None),
        }
    }

    fn connect(&self) -> io::Result<Connection> {
        if !(self.allowed)() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "no longer in scope",
            ));
        }
        Ok(Connection {
            deadline: Instant::now() + TIMEOUT,
            socket: TcpStream::connect_timeout(&self.address, TIMEOUT)?,
        })
    }

    /// Sends one ClientHello and reads handshake messages up to and including type `last`.
    /// `None` if the server refused, which some do by closing the connection without an alert.
    fn exchange(&self, hello: &[u8], last: u8) -> io::Result<Option<Vec<Message>>> {
        let mut stream = self.connect()?;
        match stream
            .write_all(hello)
            .and_then(|()| read_flight(&mut stream, last))
        {
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                ) =>
            {
                Ok(None)
            }
            result => result,
        }
    }

    fn client_hello(&self, tls13: bool, suites: &[u16], groups: &[u16]) -> Vec<u8> {
        let mut extensions = vec![];
        let mut extension = |id: u16, body: &[u8]| {
            extensions.extend(id.to_be_bytes());
            extensions.extend(prefixed(body));
        };
        if let Ok(ServerName::DnsName(name)) = ServerName::try_from(self.name) {
            let entry = [&[0], prefixed(name.as_ref().as_bytes()).as_slice()].concat();
            extension(0, &prefixed(&entry));
        }
        if !groups.is_empty() {
            extension(10, &prefixed(&list(groups)));
        }
        extension(13, &prefixed(&list(HELLO_SCHEMES)));
        if tls13 {
            extension(43, &[2, 3, 4]);
            // No key share: the server must then name the group it wants, whether or not this
            // agent could compute it.
            extension(51, &[0, 0]);
        } else {
            extension(11, &[1, 0]);
            extension(23, &[]);
            extension(0xff01, &[0]);
        }

        let mut random = [0; 32];
        aws_lc_rs::default_provider()
            .secure_random
            .fill(&mut random)
            .expect("the system random source works");
        let mut body = vec![3, 3];
        body.extend(random);
        body.push(0);
        body.extend(prefixed(&list(suites)));
        body.extend([1, 0]);
        body.extend(prefixed(&extensions));

        let length = u32::try_from(body.len()).expect("a ClientHello is small");
        let mut handshake = length.to_be_bytes().to_vec();
        handshake[0] = 1;
        handshake.extend(body);
        [&[22, 3, 1], prefixed(&handshake).as_slice()].concat()
    }
}

fn prefixed(body: &[u8]) -> Vec<u8> {
    let length = u16::try_from(body.len()).expect("a ClientHello is small");
    [&length.to_be_bytes(), body].concat()
}

fn list(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

pub(super) fn is_rsa_key_transport(suite: u16) -> bool {
    RSA.contains(&suite)
}

pub(super) fn is_dhe(suite: u16) -> bool {
    DHE_RSA.contains(&suite) || DHE_DSS.contains(&suite)
}

pub(super) fn key_exchange(group: u16) -> Option<Crypto> {
    let (_, primitive, parameter) = GROUPS.iter().find(|(id, ..)| *id == group)?;
    Some(Crypto {
        primitive: *primitive,
        parameter: parameter.map(str::to_owned),
        usage: Usage::KeyExchange,
    })
}

fn signature((primitive, parameter): (Primitive, Option<String>)) -> Crypto {
    Crypto {
        primitive,
        parameter,
        usage: Usage::Signature,
    }
}

fn certificate_key(der: &[u8]) -> Option<(Primitive, Option<String>)> {
    let (_, certificate) = X509Certificate::from_der(der).ok()?;
    let key = certificate.public_key();
    let named = |name: &str| Some(name.to_owned());
    let algorithm = key.algorithm.algorithm.to_id_string();
    Some(match algorithm.as_str() {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
            let bits = match key.parsed() {
                Ok(PublicKey::RSA(rsa)) => Some(rsa.key_size().to_string()),
                _ => None,
            };
            (Primitive::Rsa, bits)
        }
        "1.2.840.10045.2.1" => {
            let curve = key.algorithm.parameters.as_ref()?.as_oid().ok();
            let curve = curve.map(|oid| match oid.to_id_string().as_str() {
                "1.2.840.10045.3.1.7" => "P-256".to_owned(),
                "1.3.132.0.34" => "P-384".to_owned(),
                "1.3.132.0.35" => "P-521".to_owned(),
                "1.3.132.0.10" => "secp256k1".to_owned(),
                "1.3.132.0.33" => "P-224".to_owned(),
                "1.3.36.3.3.2.8.1.1.7" => "brainpoolP256r1".to_owned(),
                "1.3.36.3.3.2.8.1.1.11" => "brainpoolP384r1".to_owned(),
                "1.3.36.3.3.2.8.1.1.13" => "brainpoolP512r1".to_owned(),
                other => other.to_owned(),
            });
            (Primitive::Ecdsa, curve)
        }
        "1.2.840.10040.4.1" => (Primitive::Dsa, None),
        "1.3.101.112" => (Primitive::Ed25519, None),
        "1.3.101.113" => (Primitive::Ec, named("Ed448")),
        "2.16.840.1.101.3.4.3.17" => (Primitive::MlDsa, named("ML-DSA-44")),
        "2.16.840.1.101.3.4.3.18" => (Primitive::MlDsa, named("ML-DSA-65")),
        "2.16.840.1.101.3.4.3.19" => (Primitive::MlDsa, named("ML-DSA-87")),
        _ => {
            warn!(%algorithm, "certificate key type not recognized");
            return None;
        }
    })
}

/// A socket with one deadline for the whole conversation.
struct Connection {
    socket: TcpStream,
    deadline: Instant,
}

impl Connection {
    fn remaining(&self) -> io::Result<Option<Duration>> {
        match self.deadline.saturating_duration_since(Instant::now()) {
            Duration::ZERO => Err(ErrorKind::TimedOut.into()),
            left => Ok(Some(left)),
        }
    }
}

/// Linux reports an expired socket timeout as `WouldBlock`.
fn timed_out(error: io::Error) -> io::Error {
    match error.kind() {
        ErrorKind::WouldBlock => ErrorKind::TimedOut.into(),
        _ => error,
    }
}

impl Read for Connection {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(self.remaining()?)?;
        self.socket.read(buffer).map_err(timed_out)
    }
}

impl Write for Connection {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(self.remaining()?)?;
        self.socket.write(buffer).map_err(timed_out)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

/// `None` on a fatal alert.
fn read_flight(stream: &mut impl Read, last: u8) -> io::Result<Option<Vec<Message>>> {
    let invalid = |reason| io::Error::new(ErrorKind::InvalidData, reason);
    let (mut pending, mut messages, mut total) = (vec![], vec![], 0);
    loop {
        let mut header = [0; 5];
        stream.read_exact(&mut header)?;
        let [kind, 3, _, high, low] = header else {
            return Err(invalid("the service does not speak TLS"));
        };
        let mut body = vec![0; usize::from(u16::from_be_bytes([high, low]))];
        stream.read_exact(&mut body)?;
        total += body.len();
        if total > MAX_FLIGHT {
            return Err(invalid("the server's first flight is too large"));
        }
        match kind {
            20 => {}
            // A warning such as `unrecognized_name`; the handshake goes on.
            21 if matches!(body.as_slice(), [1, 1..=255]) => {}
            21 => return Ok(None),
            22 => pending.extend(body),
            _ => return Err(invalid("the service does not speak TLS")),
        }
        while let Some((kind, message, rest)) = next_message(&pending) {
            messages.push((kind, message.to_vec()));
            pending = rest.to_vec();
            if kind == last {
                return Ok(Some(messages));
            }
        }
    }
}

fn next_message(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let mut reader = Reader(bytes);
    let kind = reader.u8()?;
    let message = reader.vec24()?;
    Some((kind, message, reader.0))
}

/// The group a TLS 1.3 HelloRetryRequest asks for.
fn retry_group(server_hello: &[u8]) -> Option<u16> {
    // SHA-256 of "HelloRetryRequest": how RFC 8446 tells one from a ServerHello.
    const RETRY: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ];
    let mut reader = Reader(server_hello);
    reader.u16()?;
    if reader.take(32)? != RETRY {
        return None;
    }
    reader.vec8()?;
    reader.take(3)?;
    let mut extensions = Reader(reader.vec16()?);
    loop {
        let (id, body) = (extensions.u16()?, extensions.vec16()?);
        if id == 51 {
            return Reader(body).u16();
        }
    }
}

/// A server's first flight in TLS 1.2 or older.
struct LegacyAnswer(Vec<Message>);

impl LegacyAnswer {
    fn message(&self, kind: u8) -> Option<Reader<'_>> {
        let (_, body) = self.0.iter().find(|(k, _)| *k == kind)?;
        Some(Reader(body))
    }

    fn suite(&self) -> Option<u16> {
        let mut hello = self.message(SERVER_HELLO)?;
        hello.take(34)?;
        hello.vec8()?;
        hello.u16()
    }

    fn certificate_key(&self) -> Option<(Primitive, Option<String>)> {
        let mut chain = Reader(self.message(CERTIFICATE)?.vec24()?);
        certificate_key(chain.vec24()?)
    }

    fn ecdhe_group(&self) -> Option<u16> {
        const NAMED_CURVE: u8 = 3;
        let mut exchange = self.message(SERVER_KEY_EXCHANGE)?;
        (exchange.u8()? == NAMED_CURVE).then(|| exchange.u16())?
    }

    fn dhe_bits(&self) -> Option<usize> {
        let prime = self.message(SERVER_KEY_EXCHANGE)?.vec16()?;
        let start = prime.iter().position(|byte| *byte != 0)?;
        Some((prime.len() - start) * 8 - prime[start].leading_zeros() as usize)
    }
}

/// Reads length-prefixed fields. `None` means the server sent something malformed.
pub(super) struct Reader<'a>(pub(super) &'a [u8]);

impl<'a> Reader<'a> {
    pub(super) fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(taken)
    }

    fn number(&mut self, bytes: usize) -> Option<usize> {
        let taken = self.take(bytes)?;
        Some(taken.iter().fold(0, |n, b| n << 8 | usize::from(*b)))
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    pub(super) fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    pub(super) fn vec8(&mut self) -> Option<&'a [u8]> {
        let length = self.number(1)?;
        self.take(length)
    }

    fn vec16(&mut self) -> Option<&'a [u8]> {
        let length = self.number(2)?;
        self.take(length)
    }

    fn vec24(&mut self) -> Option<&'a [u8]> {
        let length = self.number(3)?;
        self.take(length)
    }
}

/// Notes the certificate and signature scheme instead of judging them. Safe only because the
/// probe sends no data over the connection.
#[derive(Debug)]
struct Recorder {
    schemes: Vec<SignatureScheme>,
    certificate: Mutex<Option<CertificateDer<'static>>>,
    scheme: Mutex<Option<SignatureScheme>>,
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.certificate.lock().expect("no panics while locked") =
            Some(certificate.clone().into_owned());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("only TLS 1.3 is offered".to_owned()))
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        *self.scheme.lock().expect("no panics while locked") = Some(signed.scheme);
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u8, body: &[u8]) -> Vec<u8> {
        [&[kind, 3, 3], prefixed(body).as_slice()].concat()
    }

    fn message(kind: u8, body: &[u8]) -> Vec<u8> {
        let length = u32::try_from(body.len()).unwrap().to_be_bytes();
        [&[kind], &length[1..], body].concat()
    }

    /// TLS 1.2: a warning alert, then a flight choosing suite c02f and P-256, split across records.
    fn legacy_flight() -> Vec<u8> {
        let hello = [&[3, 3], [7; 32].as_slice(), &[0, 0xc0, 0x2f, 0]].concat();
        let flight = [
            message(SERVER_HELLO, &hello),
            message(CERTIFICATE, &[0, 0, 4, 0, 0, 1, 0x30]),
            message(SERVER_KEY_EXCHANGE, &[3, 0, 0x17, 1, 4]),
            message(SERVER_HELLO_DONE, &[]),
        ]
        .concat();
        let (first, second) = flight.split_at(20);
        [record(21, &[1, 112]), record(22, first), record(22, second)].concat()
    }

    fn read(mut bytes: &[u8], last: u8) -> io::Result<Option<Vec<Message>>> {
        read_flight(&mut bytes, last)
    }

    #[test]
    fn reads_a_flight_split_across_records() {
        let flight = read(&legacy_flight(), SERVER_HELLO_DONE).unwrap().unwrap();
        let answer = LegacyAnswer(flight);
        assert_eq!(answer.suite(), Some(0xc02f));
        assert_eq!(answer.ecdhe_group(), Some(0x17));
        assert_eq!(answer.certificate_key(), None);

        let dhe = [prefixed(&[0, 0x80, 0, 0]), prefixed(&[2])].concat();
        let answer = LegacyAnswer(vec![(SERVER_KEY_EXCHANGE, dhe)]);
        assert_eq!(answer.dhe_bits(), Some(24));

        assert!(read(&record(21, &[2, 40]), SERVER_HELLO).unwrap().is_none());
        assert!(read(b"HTTP/1.1 400 Bad Request", SERVER_HELLO).is_err());
    }

    #[test]
    fn malformed_replies_never_panic() {
        let flight = legacy_flight();
        let check = |bytes: &[u8]| {
            if let Ok(Some(messages)) = read(bytes, SERVER_HELLO_DONE) {
                for (_, body) in &messages {
                    retry_group(body);
                }
                let answer = LegacyAnswer(messages);
                answer.suite();
                answer.ecdhe_group();
                answer.dhe_bits();
                answer.certificate_key();
            }
        };
        for position in 0..flight.len() {
            check(&flight[..position]);
            for value in [0, 1, 0x7f, 0xff] {
                let mut corrupt = flight.clone();
                corrupt[position] = value;
                check(&corrupt);
            }
        }
    }
}
