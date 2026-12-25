//! A CA, a signed scope, an agent and its operator to test with.
#![allow(dead_code)] // not every test uses all of them

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use chrono::{TimeDelta, Utc};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rcgen::{SignatureAlgorithm, PKCS_ML_DSA_65};
use rustls::pki_types::CertificateDer;
use sentinella_agent::remediation::proxy::Brokered;
use sentinella_agent::remediation::Remediator;
use sentinella_agent::server;
use sentinella_control_plane::{agents::Agents, authorizer::Authorizer};
use sentinella_crypto::scope::VerifiedScope;
use sentinella_crypto::signing::SigningKey;
use sentinella_proto::v1::observation::Kind;
use sentinella_proto::v1::{self, RemediationClass, RemediationCmd, RemediationResult, ServiceKey};
use sentinella_types::remediation::State;
use sentinella_types::scope::{ScopeEntry, ScopeManifest, ScopeService, SignedScope};
use sentinella_types::service::Proto;
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use tokio::sync::{broadcast, watch};
use tonic::transport::{self, Certificate};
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

    pub fn issue(&self, name: &str) -> transport::Identity {
        self.issue_with_der(name).0
    }

    pub fn issue_with_der(&self, name: &str) -> (transport::Identity, CertificateDer<'static>) {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
        let params = CertificateParams::new([name.to_owned()]).unwrap();
        let certificate = params.signed_by(&key, &self.0).unwrap();
        let identity = transport::Identity::from_pem(certificate.pem(), key.serialize_pem());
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

/// Of a TLS service.
pub struct Identity {
    pub certificate: CertificateDer<'static>,
    pem: String,
    pub key: KeyPair,
}

impl Identity {
    pub fn new(algorithm: &'static SignatureAlgorithm) -> Self {
        let key = KeyPair::generate_for(algorithm).unwrap();
        let parameters = CertificateParams::new(["legacy.test".to_owned()]).unwrap();
        let signed = parameters.self_signed(&key).unwrap();
        Self {
            certificate: signed.der().clone(),
            pem: signed.pem(),
            key,
        }
    }

    pub fn write(&self, directory: &Path, name: &str) {
        std::fs::create_dir_all(directory).unwrap();
        std::fs::write(directory.join(format!("{name}.crt")), &self.pem).unwrap();
        let key = self.key.serialize_pem();
        std::fs::write(directory.join(format!("{name}.key")), key).unwrap();
    }
}

/// One run of the agent. Dropping it is a crash: nothing is cleaned up, and its connections break off.
pub struct Agent {
    remediator: Arc<Remediator>,
    runtime: Option<Runtime>,
    _shutdown: watch::Sender<bool>,
    pub port: u16,
}

impl Agent {
    pub async fn start(
        ca: &Ca,
        directory: &Path,
        scope: watch::Receiver<Option<VerifiedScope>>,
    ) -> Self {
        Self::start_on(0, ca, directory, scope).await
    }

    /// Where the control plane knows it from its last run.
    pub async fn start_on(
        port: u16,
        ca: &Ca,
        directory: &Path,
        scope: watch::Receiver<Option<VerifiedScope>>,
    ) -> Self {
        let (identity, certificate) = ca.issue_with_der("agent.test");
        let remediator = Remediator::new(directory.to_owned(), certificate, scope);
        let remediator = Arc::new(remediator);
        let runtime = Runtime::new().unwrap();
        let listener = runtime.spawn(TcpListener::bind(("127.0.0.1", port)));
        let listener = listener.await.unwrap().unwrap();
        let port = listener.local_addr().unwrap().port();
        let (shutdown, shutdown_rx) = watch::channel(false);
        let serving = server::serve(
            listener,
            ca.certificate(),
            identity,
            "control-plane.test".to_owned(),
            remediator.clone(),
            shutdown_rx,
        );
        let running = remediator.clone();
        runtime.spawn(async move { running.run().await.unwrap() });
        runtime.spawn(async move { serving.await.unwrap() });
        Self {
            remediator,
            runtime: Some(runtime),
            _shutdown: shutdown,
            port,
        }
    }

    /// Every handshake that it passes on from now on.
    pub fn handshakes(&self) -> broadcast::Receiver<Brokered> {
        self.remediator.brokered()
    }

    /// Waits until it reports a problem with the service on `port` that contains `expected`, or
    /// none at all.
    pub async fn reports(&self, port: u16, expected: Option<&str>) {
        let mut reports = self.remediator.reports();
        let matches = |report: &Vec<v1::Observation>| {
            report.iter().any(|observation| {
                let Some(Kind::Protection(found)) = &observation.kind else {
                    return false;
                };
                let same_port = found.service.as_ref().unwrap().port == u32::from(port);
                same_port
                    && match (&found.problem, expected) {
                        (Some(problem), Some(expected)) => problem.contains(expected),
                        (problem, expected) => problem.is_none() && expected.is_none(),
                    }
            })
        };
        let waiting = tokio::time::timeout(Duration::from_secs(20), reports.wait_for(matches));
        let found = waiting.await.map(|found| found.is_ok());
        assert_eq!(
            found,
            Ok(true),
            "{expected:?}: {:?}",
            self.remediator.reports()
        );
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        self.runtime.take().unwrap().shutdown_background();
    }
}

pub struct Operator<'a> {
    pub ca: &'a Ca,
    pub scope: VerifiedScope,
    pub class: RemediationClass,
    pub port: u16,
}

impl Operator<'_> {
    pub fn agents(&self, agent: &Agent, name: &str) -> Agents {
        let authorizer = Arc::new(Authorizer::new(self.scope.clone()));
        Agents::new(authorizer, self.ca.certificate(), self.ca.issue(name)).with_port(agent.port)
    }

    pub async fn order(
        &self,
        agent: &Agent,
        from: State,
        to: State,
        non_downgradable: bool,
    ) -> RemediationResult {
        let agents = self.agents(agent, "control-plane.test");
        let command = self.command(self.port, from, to, non_downgradable);
        agents.execute("operator", command).await.unwrap()
    }

    pub async fn step(&self, agent: &Agent, from: State, to: State) {
        let result = self.order(agent, from, to, false).await;
        assert_eq!((result.success, state(&result)), (true, to), "{result:?}");
    }

    pub async fn fail(&self, agent: &Agent, from: State, to: State, stays: State, why: &str) {
        let result = self.order(agent, from, to, false).await;
        assert_eq!((result.success, state(&result)), (false, stays));
        assert!(result.detail.contains(why), "{}", result.detail);
    }

    pub fn command(
        &self,
        port: u16,
        from: State,
        to: State,
        non_downgradable: bool,
    ) -> RemediationCmd {
        RemediationCmd {
            remediation_id: Uuid::from_u128(9).to_string(),
            service: Some(ServiceKey {
                host_id: HOST.to_string(),
                port: port.into(),
                proto: v1::Proto::Tcp.into(),
            }),
            class: self.class.into(),
            from: v1::State::from(from).into(),
            to: v1::State::from(to).into(),
            non_downgradable,
        }
    }
}

fn state(result: &RemediationResult) -> State {
    result.state().try_into().unwrap()
}
