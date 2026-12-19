//! A real agent client against a real control plane, over mTLS on localhost.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use chrono::{TimeDelta, Utc};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ML_DSA_65};
use sentinella_agent::control::{connect, heartbeat};
use sentinella_agent::scope::{OfferError, ScopeStore};
use sentinella_control_plane::{authorizer::Authorizer, grpc};
use sentinella_crypto::scope::{Denied, ScopeError, VerifiedScope};
use sentinella_crypto::signing::SigningKey;
use sentinella_types::scope::{ScopeEntry, ScopeManifest, ScopeService, SignedScope};
use sentinella_types::service::Proto;
use tokio::net::TcpListener;
use tonic::transport::{Certificate, Endpoint, Identity};
use uuid::Uuid;

const HOST: Uuid = Uuid::from_u128(1);

struct Ca(Issuer<'static, KeyPair>, String);

impl Ca {
    fn new() -> Self {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let pem = params.self_signed(&key).unwrap().pem();
        Self(Issuer::new(params, key), pem)
    }

    fn certificate(&self) -> Certificate {
        Certificate::from_pem(&self.1)
    }

    fn issue(&self, name: &str) -> Identity {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
        let params = CertificateParams::new([name.to_owned()]).unwrap();
        Identity::from_pem(
            params.signed_by(&key, &self.0).unwrap().pem(),
            key.serialize_pem(),
        )
    }
}

fn scope_key() -> SigningKey {
    SigningKey::from_seed(&[1; 64]).unwrap()
}

fn sign(key: &SigningKey, version: u64, port: u16) -> SignedScope {
    let now = Utc::now();
    let manifest = serde_json::to_vec(&ScopeManifest {
        version,
        issued_at: now,
        expires_at: now + TimeDelta::hours(1),
        hosts: vec![ScopeEntry {
            host_id: HOST,
            fqdn: "agent.test".to_owned(),
            subnet: None,
            addresses: vec![],
            services: vec![ScopeService {
                port,
                proto: Proto::Tcp,
            }],
            scan_paths: vec![],
        }],
    })
    .unwrap();
    let signature = key.sign(&manifest).unwrap();
    SignedScope {
        manifest,
        signature,
    }
}

async fn start(ca: &Ca, signed: SignedScope) -> SocketAddr {
    let scope = VerifiedScope::verify(signed, &scope_key().public_key()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let authorizer = Arc::new(Authorizer::new(scope));
    tokio::spawn(grpc::serve(
        listener,
        ca.certificate(),
        ca.issue("localhost"),
        authorizer,
    ));
    addr
}

fn endpoint(addr: SocketAddr) -> Endpoint {
    Endpoint::from_shared(format!("https://localhost:{}", addr.port())).unwrap()
}

fn open(dir: &Path) -> ScopeStore {
    ScopeStore::open(dir.join("scope.signed"), scope_key().public_key()).unwrap()
}

#[tokio::test]
async fn agent_fetches_stores_and_enforces_the_scope() {
    let (ca, dir) = (Ca::new(), tempfile::tempdir().unwrap());
    let addr = start(&ca, sign(&scope_key(), 5, 443)).await;
    let mut client = connect(endpoint(addr), ca.certificate(), ca.issue("agent.test")).unwrap();
    let mut store = open(dir.path());
    assert!(store.current().is_none());

    assert!(heartbeat(&mut client, &mut store).await.unwrap());
    assert!(!heartbeat(&mut client, &mut store).await.unwrap());

    // As after a restart.
    let store = open(dir.path());
    let scope = store.current().unwrap();
    assert!(scope
        .authorize_service(HOST, 443, Proto::Tcp, Utc::now())
        .is_ok());
    let other = Uuid::from_u128(2);
    let denied = scope
        .authorize_service(other, 443, Proto::Tcp, Utc::now())
        .unwrap_err();
    assert_eq!(denied, Denied::HostNotInScope);
}

#[tokio::test]
async fn control_plane_refuses_certificates_from_another_ca() {
    let (ca, dir) = (Ca::new(), tempfile::tempdir().unwrap());
    let addr = start(&ca, sign(&scope_key(), 1, 443)).await;
    let stranger = Ca::new().issue("agent.test");
    let mut client = connect(endpoint(addr), ca.certificate(), stranger).unwrap();
    let mut store = open(dir.path());
    assert!(heartbeat(&mut client, &mut store).await.is_err());
    assert!(store.current().is_none());
}

#[test]
fn store_rejects_old_conflicting_and_forged_scopes() {
    let dir = tempfile::tempdir().unwrap();
    open(dir.path()).offer(sign(&scope_key(), 5, 443)).unwrap();

    let mut store = open(dir.path());
    for version in [4, 5] {
        let error = store.offer(sign(&scope_key(), version, 8443)).unwrap_err();
        assert!(
            matches!(error, OfferError::NotNewer { held: 5, .. }),
            "{error}"
        );
    }
    let forger = SigningKey::from_seed(&[2; 64]).unwrap();
    let error = store.offer(sign(&forger, 6, 8443)).unwrap_err();
    assert!(
        matches!(error, OfferError::Scope(ScopeError::BadSignature)),
        "{error}"
    );

    assert!(store.offer(sign(&scope_key(), 6, 8443)).unwrap());
    std::fs::write(dir.path().join("scope.signed"), b"corrupt").unwrap();
    let key = scope_key().public_key();
    assert!(ScopeStore::open(dir.path().join("scope.signed"), key).is_err());
}
