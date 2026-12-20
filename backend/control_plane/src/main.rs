use std::error::Error;
use std::path::Path;
use std::sync::Arc;

use sentinella_control_plane::{authorizer::Authorizer, config::Config, findings::LogStore, grpc};
use tokio::net::TcpListener;
use tracing::info;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt::init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, listen] = args.as_slice() else {
        return Err(
            "usage: sentinella-control-plane <config-dir> <listen-addr> \
                    (config-dir holds ca.pem, cert.pem, key.pem, scope.pub and scope.signed)"
                .into(),
        );
    };
    let Config {
        scope,
        ca,
        identity,
    } = Config::load(Path::new(dir))?;
    let listener = TcpListener::bind(listen).await?;
    let manifest = scope.manifest();
    info!(
        addr = %listener.local_addr()?, scope_version = manifest.version,
        hosts = manifest.hosts.len(), expires_at = %manifest.expires_at, "control plane ready"
    );
    grpc::serve(
        listener,
        ca,
        identity,
        Arc::new(Authorizer::new(scope)),
        Arc::new(LogStore),
    )
    .await?;
    Ok(())
}
