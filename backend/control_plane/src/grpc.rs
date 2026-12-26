//! The agent-facing gRPC server.

use std::sync::Arc;

use chrono::Utc;
use sentinella_crypto::install_pqc_only;
use sentinella_crypto::scope::VerifiedScope;
use sentinella_proto::v1::control_plane_server::{ControlPlane, ControlPlaneServer};
use sentinella_proto::v1::{Ack, Observation, ScopeRequest, SignedScope};
use sentinella_types::scope::ScopeEntry;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status, Streaming};
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::authorizer::Authorizer;
use crate::findings::{check, Store};
use crate::probing::Agents;

struct Service {
    authorizer: Arc<Authorizer>,
    store: Arc<dyn Store>,
    agents: Agents,
}

/// The host the client certificate was issued to, never what the message claims.
fn caller<'a, T>(scope: &'a VerifiedScope, request: &Request<T>) -> Option<&'a ScopeEntry> {
    let certificates = request.peer_certs()?;
    scope.host_for_certificate(certificates.first()?)
}

#[tonic::async_trait]
impl ControlPlane for Service {
    /// Bad observations are counted and logged, not fatal: one of them must not block the rest.
    async fn push_findings(
        &self,
        request: Request<Streaming<Observation>>,
    ) -> Result<Response<Ack>, Status> {
        let scope = self.authorizer.scope();
        let agent = caller(&scope, &request)
            .ok_or_else(|| Status::permission_denied("this host is not in scope"))?;
        scope
            .authorize_host(agent.host_id, Utc::now())
            .map_err(|denied| Status::permission_denied(denied.to_string()))?;

        let mut observations = request.into_inner();
        let mut ack = Ack::default();
        while let Some(observation) = observations.message().await? {
            match check(&self.authorizer, agent, observation) {
                Ok(discovery) => {
                    self.store.record(discovery).await.map_err(|error| {
                        error!(%error, "cannot store findings");
                        Status::unavailable("cannot store findings")
                    })?;
                    ack.accepted += 1;
                }
                Err(reason) => {
                    warn!(agent = %agent.fqdn, %reason, "observation rejected");
                    ack.rejected += 1;
                }
            }
        }
        info!(agent = %agent.fqdn, ack.accepted, ack.rejected, "findings received");
        Ok(Response::new(ack))
    }

    /// Doubles as the agent heartbeat. Any agent with a valid certificate gets the current
    /// scope, including one whose host was removed: that is how it learns to stop.
    async fn fetch_scope(
        &self,
        request: Request<ScopeRequest>,
    ) -> Result<Response<SignedScope>, Status> {
        let scope = self.authorizer.scope();
        let host = caller(&scope, &request);
        let agent_version = request.get_ref().current_version;
        let peer = request.remote_addr();
        let mut signed: SignedScope = scope.signed().clone().into();
        match host {
            Some(host) => {
                info!(host = %host.fqdn, agent_version, "heartbeat");
                let hosts = self.agents.heartbeat(scope.manifest(), host.host_id);
                signed.probe_host_ids = hosts.iter().map(Uuid::to_string).collect();
            }
            None => warn!(?peer, agent_version, "heartbeat from a host not in scope"),
        }
        Ok(Response::new(signed))
    }
}

/// Serves until the shutdown signal is received.
/// Clients must present a certificate issued by `ca`.
pub async fn serve(
    listener: TcpListener,
    ca: Certificate,
    identity: Identity,
    authorizer: Arc<Authorizer>,
    store: Arc<dyn Store>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), tonic::transport::Error> {
    install_pqc_only();

    Server::builder()
        .tls_config(ServerTlsConfig::new().identity(identity).client_ca_root(ca))?
        .add_service(ControlPlaneServer::new(Service {
            authorizer,
            store,
            agents: Agents::default(),
        }))
        .serve_with_incoming_shutdown(TcpIncoming::from(listener), async move {
            if !*shutdown.borrow() {
                let _ = shutdown.changed().await;
            }
        })
        .await
}
