//! The authorization gate. A [`VerifiedScope`] can only be built from a manifest whose
//! signatures check out, so holding one is proof that it was signed.

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use rustls::client::verify_server_name;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::server::ParsedCertificate;
use sentinella_types::scope::{ScopeEntry, ScopeManifest, SignedScope};
use sentinella_types::service::Proto;
use uuid::Uuid;

use crate::signing::PublicKey;

#[derive(Debug, PartialEq, Eq)]
pub enum ScopeError {
    BadSignature,
    Malformed(String),
    DuplicateHost(Uuid),
    /// Two hosts with one name: a certificate for it would match both, so neither could connect.
    DuplicateName(String),
}

impl std::fmt::Display for ScopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadSignature => f.write_str("scope manifest signature is invalid"),
            Self::Malformed(reason) => write!(f, "scope manifest is malformed: {reason}"),
            Self::DuplicateHost(id) => write!(f, "scope manifest lists host {id} twice"),
            Self::DuplicateName(name) => write!(f, "scope manifest lists two hosts named {name}"),
        }
    }
}

impl std::error::Error for ScopeError {}

/// Why an action was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denied {
    ScopeExpired,
    HostNotInScope,
    ServiceNotInScope,
}

impl std::fmt::Display for Denied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ScopeExpired => "scope manifest has expired",
            Self::HostNotInScope => "host is not in scope",
            Self::ServiceNotInScope => "service is not in scope",
        })
    }
}

impl std::error::Error for Denied {}

#[derive(Debug, Clone)]
pub struct VerifiedScope {
    signed: SignedScope,
    manifest: ScopeManifest,
}

impl VerifiedScope {
    pub fn verify(signed: SignedScope, key: &PublicKey) -> Result<Self, ScopeError> {
        key.verify(&signed.manifest, &signed.signature)
            .map_err(|_| ScopeError::BadSignature)?;
        let manifest: ScopeManifest = serde_json::from_slice(&signed.manifest)
            .map_err(|e| ScopeError::Malformed(e.to_string()))?;
        let (mut ids, mut names) = (HashSet::new(), HashSet::new());
        for host in &manifest.hosts {
            if !ids.insert(host.host_id) {
                return Err(ScopeError::DuplicateHost(host.host_id));
            }
            // Names are matched as DNS does, without regard to case.
            if !names.insert(host.fqdn.to_ascii_lowercase()) {
                return Err(ScopeError::DuplicateName(host.fqdn.clone()));
            }
        }
        Ok(Self { signed, manifest })
    }

    pub fn signed(&self) -> &SignedScope {
        &self.signed
    }

    pub fn manifest(&self) -> &ScopeManifest {
        &self.manifest
    }

    pub fn authorize_host(&self, host_id: Uuid, now: DateTime<Utc>) -> Result<&ScopeEntry, Denied> {
        if now >= self.manifest.expires_at {
            return Err(Denied::ScopeExpired);
        }
        self.manifest
            .hosts
            .iter()
            .find(|h| h.host_id == host_id)
            .ok_or(Denied::HostNotInScope)
    }

    pub fn authorize_service(
        &self,
        host_id: Uuid,
        port: u16,
        proto: Proto,
        now: DateTime<Utc>,
    ) -> Result<&ScopeEntry, Denied> {
        let host = self.authorize_host(host_id, now)?;
        if host
            .services
            .iter()
            .any(|s| s.port == port && s.proto == proto)
        {
            Ok(host)
        } else {
            Err(Denied::ServiceNotInScope)
        }
    }

    /// The scoped host a certificate was issued to, matched on its DNS names. `None` if it
    /// matches no host or, as a wildcard would, more than one. The caller must already have
    /// verified the certificate chain.
    pub fn host_for_certificate(&self, certificate: &CertificateDer<'_>) -> Option<&ScopeEntry> {
        let hosts = self.manifest.hosts.iter();
        let mut matches = hosts.filter(|host| is_issued_to(certificate, &host.fqdn));
        let host = matches.next()?;
        matches.next().is_none().then_some(host)
    }
}

/// Whether a certificate carries this DNS name or IP address. Says nothing about who signed it.
pub fn is_issued_to(certificate: &CertificateDer<'_>, name: &str) -> bool {
    match (
        ParsedCertificate::try_from(certificate),
        ServerName::try_from(name),
    ) {
        (Ok(certificate), Ok(name)) => verify_server_name(&certificate, &name).is_ok(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;
    use sentinella_types::scope::ScopeService;

    use super::*;
    use crate::signing::SigningKey;

    fn host(id: u128, fqdn: &str) -> ScopeEntry {
        ScopeEntry {
            host_id: Uuid::from_u128(id),
            fqdn: fqdn.to_owned(),
            subnet: None,
            addresses: vec![],
            services: vec![ScopeService {
                port: 443,
                proto: Proto::Tcp,
            }],
            scan_paths: vec![],
        }
    }

    fn verify(hosts: Vec<ScopeEntry>) -> Result<VerifiedScope, ScopeError> {
        let key = SigningKey::from_seed(&[7; 64]).unwrap();
        let now = Utc::now();
        let manifest = serde_json::to_vec(&ScopeManifest {
            version: 1,
            issued_at: now,
            expires_at: now + TimeDelta::hours(1),
            hosts,
        })
        .unwrap();
        let signature = key.sign(&manifest).unwrap();
        VerifiedScope::verify(
            SignedScope {
                manifest,
                signature,
            },
            &key.public_key(),
        )
    }

    #[test]
    fn only_listed_hosts_and_services_are_authorized() {
        let scope = verify(vec![host(1, "a.test")]).unwrap();
        let (a, b, now) = (Uuid::from_u128(1), Uuid::from_u128(2), Utc::now());
        assert!(scope.authorize_service(a, 443, Proto::Tcp, now).is_ok());
        let denied =
            |id, port, proto, at| scope.authorize_service(id, port, proto, at).unwrap_err();
        assert_eq!(denied(a, 443, Proto::Udp, now), Denied::ServiceNotInScope);
        assert_eq!(denied(a, 22, Proto::Tcp, now), Denied::ServiceNotInScope);
        assert_eq!(denied(b, 443, Proto::Tcp, now), Denied::HostNotInScope);
        assert_eq!(
            denied(a, 443, Proto::Tcp, now + TimeDelta::hours(2)),
            Denied::ScopeExpired
        );
    }

    #[test]
    fn tampered_and_ambiguous_manifests_are_rejected() {
        let key = SigningKey::from_seed(&[7; 64]).unwrap();
        let mut signed = verify(vec![host(1, "a.test")]).unwrap().signed().clone();
        signed.manifest[0] ^= 1;
        let tampered = VerifiedScope::verify(signed, &key.public_key()).unwrap_err();
        assert_eq!(tampered, ScopeError::BadSignature);
        let duplicate = verify(vec![host(1, "a.test"), host(1, "b.test")]).unwrap_err();
        assert_eq!(duplicate, ScopeError::DuplicateHost(Uuid::from_u128(1)));
        let named_twice = verify(vec![host(1, "a.test"), host(2, "A.test")]).unwrap_err();
        assert_eq!(named_twice, ScopeError::DuplicateName("A.test".into()));
    }

    #[test]
    fn certificates_map_to_exactly_one_host() {
        let scope = verify(vec![host(1, "a.test"), host(2, "b.test")]).unwrap();
        let cert = |name: &str| {
            rcgen::generate_simple_self_signed([name.to_owned()])
                .unwrap()
                .cert
                .der()
                .clone()
        };
        let found = |name| {
            scope
                .host_for_certificate(&cert(name))
                .map(|h| h.host_id.as_u128())
        };
        assert_eq!(found("b.test"), Some(2));
        assert_eq!(found("c.test"), None);
        assert_eq!(found("*.test"), None);
    }
}
