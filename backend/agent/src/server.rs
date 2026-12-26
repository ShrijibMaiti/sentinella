//! The gRPC server on which an agent takes commands, from its control plane only.

use std::pin::Pin;
use std::sync::Arc;

use futures_util::StreamExt;
use sentinella_crypto::install_pqc_only;
use sentinella_crypto::scope::is_issued_to;
use sentinella_proto::v1::agent_server::{Agent, AgentServer};
use sentinella_proto::v1::handshake_report::Report;
use sentinella_proto::v1::{
    self, HandshakeEvent, HandshakeLoss, HandshakeReport, RemediationCmd, RemediationResult,
    ServiceKey, StreamHandshakesRequest,
};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::Stream;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status};
use tracing::warn;

use crate::discovery::ebpf::sigalg_name;
use crate::remediation::proxy::Brokered;
use crate::remediation::{Lost, Remediator};

struct Service {
    /// Name in the control plane's certificate. Other agents have certificates from the same CA.
    control_plane: String,
    remediator: Arc<Remediator>,
    shutdown: watch::Receiver<bool>,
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
        Pin<Box<dyn Stream<Item = Result<HandshakeReport, Status>> + Send>>;

    async fn stream_handshakes(
        &self,
        request: Request<StreamHandshakesRequest>,
    ) -> Result<Response<Self::StreamHandshakesStream>, Status> {
        self.check_caller(&request)?;
        let remediator = self.remediator.clone();
        let host_id = remediator
            .host_id()
            .ok_or_else(|| Status::internal("agent host ID is unavailable"))?;
        // Whatever is lost on the way is reported in its place, and the stream goes on.
        let brokered = BroadcastStream::new(remediator.brokered()).map(move |item| match item {
            Ok(brokered) => Report::Handshake(event(brokered, host_id)),
            Err(BroadcastStreamRecvError::Lagged(missed)) => {
                warn!(missed, "the control plane reads handshakes too slowly");
                Report::Loss(loss(None, missed, host_id))
            }
        });
        let lost = BroadcastStream::new(remediator.lost()).map(move |item| match item {
            Ok(Lost { port, count }) => Report::Loss(loss(port, count, host_id)),
            // Each report missed stood for one handshake or more.
            Err(BroadcastStreamRecvError::Lagged(missed)) => {
                Report::Loss(loss(None, missed, host_id))
            }
        });
        let events = futures_util::stream::select(brokered, lost).map(|report| {
            Ok(HandshakeReport {
                report: Some(report),
            })
        });

        // Serving stops only once every call has ended, and this one would not otherwise.
        let mut shutdown = self.shutdown.clone();
        let stopping = async move {
            let _ = shutdown.wait_for(|stop| *stop).await;
        };
        Ok(Response::new(Box::pin(events.take_until(stopping))))
    }
}
fn key(port: u16, host_id: uuid::Uuid) -> ServiceKey {
    ServiceKey {
        host_id: host_id.to_string(),
        port: port.into(),
        proto: v1::Proto::Tcp.into(),
    }
}

fn loss(port: Option<u16>, count: u64, host_id: uuid::Uuid) -> HandshakeLoss {
    HandshakeLoss {
        service: port.map(|port| key(port, host_id)),
        at: Some(std::time::SystemTime::now().into()),
        count,
    }
}

fn event(brokered: Brokered, host_id: uuid::Uuid) -> HandshakeEvent {
    HandshakeEvent {
        service: Some(key(brokered.port, host_id)),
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

/// Serves until the shutdown signal is received.
pub async fn serve(
    listener: TcpListener,
    ca: Certificate,
    identity: Identity,
    control_plane: String,
    remediator: Arc<Remediator>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), tonic::transport::Error> {
    install_pqc_only();

    let service = Service {
        control_plane,
        remediator,
        shutdown: shutdown.clone(),
    };

    Server::builder()
        .tls_config(ServerTlsConfig::new().identity(identity).client_ca_root(ca))?
        .add_service(AgentServer::new(service))
        .serve_with_incoming_shutdown(TcpIncoming::from(listener), async move {
            if !*shutdown.borrow() {
                let _ = shutdown.changed().await;
            }
        })
        .await
}
