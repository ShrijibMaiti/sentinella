use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;

use prost::Message;
use sentinella_control_plane::{authorizer::Authorizer, findings::LogStore, grpc};
use sentinella_crypto::{scope::VerifiedScope, signing::PublicKey};
use sentinella_proto::v1;
use tokio::net::TcpListener;
use tonic::transport::{Certificate, Identity};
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
    let dir = PathBuf::from(dir);
    let read = |name: &str| {
        let path = dir.join(name);
        std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))
    };

    let key = PublicKey::from_bytes(read("scope.pub")?).map_err(|_| "scope.pub is not valid")?;
    let signed = v1::SignedScope::decode(read("scope.signed")?.as_slice())?;
    let scope = VerifiedScope::verify(signed.into(), &key)?;
    let ca = Certificate::from_pem(read("ca.pem")?);
    let identity = Identity::from_pem(read("cert.pem")?, read("key.pem")?);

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
