//! The agent's connection to the control plane.

use std::time::Duration;

use sentinella_crypto::install_pqc_only;
use sentinella_proto::v1::control_plane_client::ControlPlaneClient;
use sentinella_proto::v1::{Ack, Observation, ScopeRequest};
use tokio::sync::watch;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Error, Identity};
use tonic::Status;
use tracing::warn;

use crate::discovery::Assigned;
use crate::scope::ScopeStore;

/// Connects on first use and reconnects by itself after a failure.
pub fn connect(
    endpoint: Endpoint,
    ca: Certificate,
    identity: Identity,
) -> Result<ControlPlaneClient<Channel>, Error> {
    install_pqc_only();
    let channel = endpoint
        .tls_config(ClientTlsConfig::new().ca_certificate(ca).identity(identity))?
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .connect_lazy();
    Ok(ControlPlaneClient::new(channel))
}

/// Reports in and picks up a newer scope if there is one, and the hosts to probe. Returns whether
/// the scope changed.
pub async fn heartbeat(
    client: &mut ControlPlaneClient<Channel>,
    store: &mut ScopeStore,
    assigned: &watch::Sender<Assigned>,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let current_version = store.current().map_or(0, |scope| scope.manifest().version);
    let mut signed = client
        .fetch_scope(ScopeRequest { current_version })
        .await?
        .into_inner();
    let hosts = std::mem::take(&mut signed.probe_host_ids);
    let hosts = (!hosts.is_empty()).then(|| hosts.iter().filter_map(|h| h.parse().ok()).collect());
    assigned.send_if_modified(|current| {
        let changed = *current != hosts;
        *current = hosts;
        changed
    });
    Ok(store.offer(signed.into())?)
}

/// Small enough that storing one batch fits well within the request timeout.
const BATCH: usize = 500;

/// Safe to repeat after a failure: the control plane derives IDs from the content.
pub async fn push_findings(
    client: &mut ControlPlaneClient<Channel>,
    observations: &[Observation],
) -> Result<Ack, Status> {
    let mut total = Ack::default();
    for batch in observations.chunks(BATCH) {
        let stream = tokio_stream::iter(batch.to_vec());
        let ack = client.push_findings(stream).await?.into_inner();
        total.accepted += ack.accepted;
        total.rejected += ack.rejected;
    }
    Ok(total)
}

/// Passes on what the remediator finds about the services it looks after. A report that fails is not
/// repeated, because the next one is at most a minute away and knows better.
pub async fn report_protection(
    mut client: ControlPlaneClient<Channel>,
    mut reports: watch::Receiver<Vec<Observation>>,
) {
    loop {
        let report = reports.borrow_and_update().clone();
        if let Err(error) = push_findings(&mut client, &report).await {
            warn!(?error, "cannot report whether services are protected");
        }
        if reports.changed().await.is_err() {
            return;
        }
    }
}
