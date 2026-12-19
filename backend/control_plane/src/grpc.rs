//! The agent-facing gRPC server.

use std::sync::Arc;

use sentinella_crypto::install_pqc_only;
use sentinella_proto::v1::control_plane_server::{ControlPlane, ControlPlaneServer};
use sentinella_proto::v1::{Ack, Observation, ScopeRequest, SignedScope};
use tokio::net::TcpListener;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status, Streaming};
use tracing::{info, warn};

use crate::authorizer::Authorizer;

struct Service {
    authorizer: Arc<Authorizer>,
}

#[tonic::async_trait]
impl ControlPlane for Service {
    async fn push_findings(
        &self,
        _: Request<Streaming<Observation>>,
    ) -> Result<Response<Ack>, Status> {
        Err(Status::unimplemented("findings are not accepted yet"))
    }

    /// Doubles as the agent heartbeat. Any agent with a valid certificate gets the current
    /// scope, including one whose host was removed: that is how it learns to stop.
    async fn fetch_scope(
        &self,
        request: Request<ScopeRequest>,
    ) -> Result<Response<SignedScope>, Status> {
        let scope = self.authorizer.scope();
        let certificates = request.peer_certs();
        let host = certificates
            .as_ref()
            .and_then(|certs| certs.first())
            .and_then(|cert| scope.host_for_certificate(cert));
        let agent_version = request.get_ref().current_version;
        let peer = request.remote_addr();
        match host {
            Some(host) => info!(host = %host.fqdn, agent_version, "heartbeat"),
            None => warn!(?peer, agent_version, "heartbeat from a host not in scope"),
        }
        Ok(Response::new(scope.signed().clone().into()))
    }
}

/// Serves until the process ends. Clients must present a certificate issued by `ca`.
pub async fn serve(
    listener: TcpListener,
    ca: Certificate,
    identity: Identity,
    authorizer: Arc<Authorizer>,
) -> Result<(), tonic::transport::Error> {
    install_pqc_only();
    Server::builder()
        .tls_config(ServerTlsConfig::new().identity(identity).client_ca_root(ca))?
        .add_service(ControlPlaneServer::new(Service { authorizer }))
        .serve_with_incoming(TcpIncoming::from(listener))
        .await
}
