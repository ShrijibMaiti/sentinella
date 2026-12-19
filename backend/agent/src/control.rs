//! The agent's connection to the control plane.

use std::time::Duration;

use sentinella_crypto::install_pqc_only;
use sentinella_proto::v1::control_plane_client::ControlPlaneClient;
use sentinella_proto::v1::ScopeRequest;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Error, Identity};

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

/// Reports in and picks up a newer scope if there is one. Returns whether it changed.
pub async fn heartbeat(
    client: &mut ControlPlaneClient<Channel>,
    store: &mut ScopeStore,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let current_version = store.current().map_or(0, |scope| scope.manifest().version);
    let signed = client
        .fetch_scope(ScopeRequest { current_version })
        .await?
        .into_inner();
    Ok(store.offer(signed.into())?)
}
