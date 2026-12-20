//! The gRPC server on which an agent takes commands, from its control plane only.

use std::pin::Pin;
use std::sync::Arc;

use sentinella_crypto::install_pqc_only;
use sentinella_crypto::scope::is_issued_to;
use sentinella_proto::v1::agent_server::{Agent, AgentServer};
use sentinella_proto::v1::{
    self, HandshakeEvent, RemediationCmd, RemediationResult, ServiceKey, StreamHandshakesRequest,
};
use tokio::net::TcpListener;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::{Stream, StreamExt};
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status};
use tracing::warn;

use crate::discovery::ebpf::sigalg_name;
use crate::remediation::proxy::Brokered;
use crate::remediation::Remediator;

struct Service {
    /// Name in the control plane's certificate. Other agents have certificates from the same CA.
    control_plane: String,
    remediator: Arc<Remediator>,
}

impl Service {
    fn check_caller<T>(&self, request: &Request<T>) -> Result<(), Status> {
        let certificates = request.peer_certs();
        let certificate = certificates.as_ref().and_then(|c| c.first());
        if certificate.is_some_and(|c| is_issued_to(c, &self.control_plane)) {
            return Ok(());
        }
        warn!(peer = ?request.remote_addr(), "refused a caller that is not the control plane");
        Err(Status::permission_denied("not the control plane"))
    }
}

#[tonic::async_trait]
impl Agent for Service {
    async fn execute_remediation(
        &self,
        request: Request<RemediationCmd>,
    ) -> Result<Response<RemediationResult>, Status> {
        self.check_caller(&request)?;
        let remediator = self.remediator.clone();
        // On its own task, so that a caller who hangs up cannot stop a change halfway.
        let execution = tokio::spawn(async move { remediator.execute(request.into_inner()).await });
        let result = execution.await;
        let result = result.map_err(|_| Status::internal("the remediation crashed"))?;
        result.map(Response::new)
    }

    type StreamHandshakesStream =
        Pin<Box<dyn Stream<Item = Result<HandshakeEvent, Status>> + Send>>;

    async fn stream_handshakes(
        &self,
        request: Request<StreamHandshakesRequest>,
    ) -> Result<Response<Self::StreamHandshakesStream>, Status> {
        self.check_caller(&request)?;
        let remediator = self.remediator.clone();
        let events =
            BroadcastStream::new(remediator.brokered()).filter_map(move |item| match item {
                Ok(brokered) => Some(Ok(event(brokered, remediator.host_id()?))),
                Err(BroadcastStreamRecvError::Lagged(missed)) => {
                    warn!(
                        missed,
                        "the control plane reads too slowly, skipping handshakes"
                    );
                    None
                }
            });
        Ok(Response::new(Box::pin(events)))
    }
}

fn event(brokered: Brokered, host_id: uuid::Uuid) -> HandshakeEvent {
    HandshakeEvent {
        service: Some(ServiceKey {
            host_id: host_id.to_string(),
            port: brokered.port.into(),
            proto: v1::Proto::Tcp.into(),
        }),
        at: Some(std::time::SystemTime::now().into()),
        success: brokered.failure.is_none(),
        group: brokered.group.map(|group| format!("{group:?}")),
        sigalg: brokered.sigalg.map(sigalg_name),
        latency_us: u64::try_from(brokered.latency.as_micros()).unwrap_or(u64::MAX),
        failure: brokered
            .failure
            .map(|f| v1::HandshakeFailure::from(f).into()),
    }
}

/// Serves until the process ends.
pub async fn serve(
    listener: TcpListener,
    ca: Certificate,
    identity: Identity,
    control_plane: String,
    remediator: Arc<Remediator>,
) -> Result<(), tonic::transport::Error> {
    install_pqc_only();
    let service = Service {
        control_plane,
        remediator,
    };
    Server::builder()
        .tls_config(ServerTlsConfig::new().identity(identity).client_ca_root(ca))?
        .add_service(AgentServer::new(service))
        .serve_with_incoming(TcpIncoming::from(listener))
        .await
}
