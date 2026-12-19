//! The outer side: the post-quantum TLS that clients get instead of the service's own.

use std::cmp::Reverse;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCertUsingSni};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{NamedGroup, ServerConfig, SignatureScheme};
use sentinella_crypto::scope::is_issued_to;
use sentinella_crypto::{hybrid_only_provider, hybrid_provider};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

use super::terminator::{public_key, Keys};
use super::Error;

const ML_DSA: [SignatureScheme; 3] = [
    SignatureScheme::ML_DSA_44,
    SignatureScheme::ML_DSA_65,
    SignatureScheme::ML_DSA_87,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    /// Hybrid is offered, and the client's own order of preference decides.
    Offer,
    /// Hybrid whenever the client can, even if that costs it another round trip.
    Prefer,
    /// Nothing else. There is nothing to downgrade to.
    Require,
}

/// The certificates clients are shown, best first.
#[derive(Debug, Clone)]
pub struct Certificates(Vec<CertifiedKey>);

impl PartialEq for Certificates {
    fn eq(&self, other: &Self) -> bool {
        let chains = |c: &Self| c.0.iter().map(|k| k.cert.clone()).collect::<Vec<_>>();
        chains(self) == chains(other)
    }
}

impl Certificates {
    /// Every `<name>.crt`, a PEM chain, with its `<name>.key`. Several are possible: for other
    /// host names, or an ML-DSA one next to a classical one.
    pub fn load(directory: &Path) -> Result<Self, Error> {
        let read = |path: &PathBuf| -> Result<CertifiedKey, Error> {
            let chain = CertificateDer::pem_file_iter(path)?.collect::<Result<_, _>>()?;
            let key = PrivateKeyDer::from_pem_file(path.with_extension("key"))?;
            Ok(CertifiedKey::from_der(chain, key, &hybrid_provider())?)
        };
        let mut paths: Vec<_> = std::fs::read_dir(directory)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|e| e == "crt"))
            .collect();
        paths.sort();
        let mut certificates = vec![];
        for path in &paths {
            let certificate = read(path);
            let describe = |e| format!("{} or its key: {e}", path.display());
            certificates.push(certificate.map_err(describe)?);
        }
        if certificates.is_empty() {
            let directory = directory.display();
            return Err(format!("no <name>.crt and <name>.key in {directory}").into());
        }
        // Clients that can verify a post-quantum signature get one.
        certificates.sort_by_key(|c| c.key.choose_scheme(&ML_DSA).is_none());
        Ok(Self(certificates))
    }

    fn leaves(&self) -> impl Iterator<Item = &CertificateDer<'static>> {
        self.0.iter().filter_map(|c| c.cert.first())
    }

    pub fn keys(&self) -> Keys {
        self.leaves().filter_map(|c| public_key(c).ok()).collect()
    }

    /// DNS names the certificates are for. A wildcard is represented by one name it covers.
    pub fn names(&self) -> BTreeSet<String> {
        let mut names = BTreeSet::new();
        for leaf in self.leaves() {
            let Ok((_, certificate)) = X509Certificate::from_der(leaf) else {
                continue;
            };
            let Ok(Some(extension)) = certificate.subject_alternative_name() else {
                continue;
            };
            for name in &extension.value.general_names {
                if let GeneralName::DNSName(name) = name {
                    names.insert(name.replacen('*', "sentinella", 1));
                }
            }
        }
        names
    }

    /// The first one that is for the name the client asked for and that it can verify.
    fn choose(&self, hello: &ClientHello<'_>) -> (&CertifiedKey, Option<SignatureScheme>) {
        let usable = self.0.iter().map(|certificate| {
            let signer = certificate.key.choose_scheme(hello.signature_schemes());
            (certificate, signer.map(|s| s.scheme()))
        });
        usable
            .min_by_key(|(certificate, scheme)| {
                let matches = match (hello.server_name(), certificate.cert.first()) {
                    (Some(name), Some(leaf)) => is_issued_to(leaf, name),
                    _ => false,
                };
                Reverse((scheme.is_some(), matches))
            })
            .expect("loading fails without a certificate")
    }
}

/// rustls picks the strongest group both sides have, whatever the order, so what a client should
/// not get is left out. Each configuration keeps its own sessions, so one made under a looser
/// policy cannot be resumed under a stricter one.
pub struct Outer {
    hybrid: ServerConfig,
    classical: ServerConfig,
    hybrid_only: ServerConfig,
}

impl Outer {
    pub fn new() -> Result<Self, rustls::Error> {
        let config = |provider| {
            // The certificate is chosen per connection.
            let none = Arc::new(ResolvesServerCertUsingSni::new());
            let config = ServerConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_cert_resolver(none);
            Ok::<_, rustls::Error>(config)
        };
        let mut classical = hybrid_provider();
        let hybrid = NamedGroup::X25519MLKEM768;
        classical.kx_groups.retain(|group| group.name() != hybrid);
        Ok(Self {
            hybrid: config(hybrid_provider())?,
            classical: config(classical)?,
            hybrid_only: config(hybrid_only_provider())?,
        })
    }

    /// The configuration for one client, and the signature it will see. `protocol` is the
    /// application protocol the service picked.
    pub fn answer(
        &self,
        policy: Policy,
        certificates: &Certificates,
        hello: &ClientHello<'_>,
        protocol: Option<Vec<u8>>,
    ) -> (ServerConfig, Option<SignatureScheme>) {
        let mut config = match policy {
            Policy::Require => &self.hybrid_only,
            Policy::Offer if !self.prefers_hybrid(hello) => &self.classical,
            Policy::Offer | Policy::Prefer => &self.hybrid,
        }
        .clone();
        let (certificate, scheme) = certificates.choose(hello);
        config.cert_resolver = Arc::new(SingleCertAndKey::from(certificate.clone()));
        config.alpn_protocols = protocol.into_iter().collect();
        (config, scheme)
    }

    fn prefers_hybrid(&self, hello: &ClientHello<'_>) -> bool {
        let supported = &self.hybrid.crypto_provider().kx_groups;
        let mut groups = hello.named_groups().unwrap_or_default().iter();
        let first = groups.find(|group| supported.iter().any(|s| s.name() == **group));
        first == Some(&NamedGroup::X25519MLKEM768)
    }
}

pub fn offers_hybrid(hello: &ClientHello<'_>) -> bool {
    let groups = hello.named_groups().unwrap_or_default();
    groups.contains(&NamedGroup::X25519MLKEM768)
}
