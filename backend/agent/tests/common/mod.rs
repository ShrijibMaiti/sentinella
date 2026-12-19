//! A CA and a signed scope to test with.

use chrono::{TimeDelta, Utc};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ML_DSA_65};
use rustls::pki_types::CertificateDer;
use sentinella_crypto::scope::VerifiedScope;
use sentinella_crypto::signing::SigningKey;
use sentinella_types::scope::{ScopeEntry, ScopeManifest, ScopeService, SignedScope};
use sentinella_types::service::Proto;
use tonic::transport::{Certificate, Identity};
use uuid::Uuid;

pub const HOST: Uuid = Uuid::from_u128(1);

pub struct Ca(Issuer<'static, KeyPair>, String);

impl Ca {
    pub fn new() -> Self {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let pem = params.self_signed(&key).unwrap().pem();
        Self(Issuer::new(params, key), pem)
    }

    pub fn certificate(&self) -> Certificate {
        Certificate::from_pem(&self.1)
    }

    pub fn issue(&self, name: &str) -> Identity {
        self.issue_with_der(name).0
    }

    pub fn issue_with_der(&self, name: &str) -> (Identity, CertificateDer<'static>) {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
        let params = CertificateParams::new([name.to_owned()]).unwrap();
        let certificate = params.signed_by(&key, &self.0).unwrap();
        let identity = Identity::from_pem(certificate.pem(), key.serialize_pem());
        (identity, certificate.der().clone())
    }
}

pub fn scope_key() -> SigningKey {
    SigningKey::from_seed(&[1; 64]).unwrap()
}

pub fn entry(port: u16) -> ScopeEntry {
    ScopeEntry {
        host_id: HOST,
        fqdn: "agent.test".to_owned(),
        subnet: None,
        addresses: vec![],
        services: vec![ScopeService {
            port,
            proto: Proto::Tcp,
        }],
        scan_paths: vec![],
    }
}

pub fn sign_hosts(key: &SigningKey, version: u64, hosts: Vec<ScopeEntry>) -> SignedScope {
    let now = Utc::now();
    let manifest = serde_json::to_vec(&ScopeManifest {
        version,
        issued_at: now,
        expires_at: now + TimeDelta::hours(1),
        hosts,
    })
    .unwrap();
    let signature = key.sign(&manifest).unwrap();
    SignedScope {
        manifest,
        signature,
    }
}

pub fn verify(signed: SignedScope) -> VerifiedScope {
    VerifiedScope::verify(signed, &scope_key().public_key()).unwrap()
}
