use std::error::Error;
use std::path::PathBuf;
use std::time::Duration;

use chrono::Utc;
use rustls::pki_types::{pem::PemObject, CertificateDer};
use sentinella_agent::control::{connect, heartbeat};
use sentinella_agent::discovery;
use sentinella_agent::scope::ScopeStore;
use sentinella_crypto::signing::PublicKey;
use tokio::sync::watch;
use tonic::transport::{Certificate, Endpoint, Identity};
use tracing::{info, warn};

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt::init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, url] = args.as_slice() else {
        return Err(
            "usage: sentinella-agent <config-dir> <https://control-plane:port> \
                    (config-dir holds ca.pem, cert.pem, key.pem and scope.pub)"
                .into(),
        );
    };
    if !url.starts_with("https://") {
        return Err("the control plane URL must start with https://".into());
    }
    let dir = PathBuf::from(dir);
    let read = |name: &str| {
        let path = dir.join(name);
        std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))
    };

    let key = PublicKey::from_bytes(read("scope.pub")?).map_err(|_| "scope.pub is not valid")?;
    let mut store = ScopeStore::open(dir.join("scope.signed"), key)?;
    let cert_pem = read("cert.pem")?;
    let certificate = CertificateDer::from_pem_slice(&cert_pem)?;
    let client = connect(
        Endpoint::from_shared(url.clone())?,
        Certificate::from_pem(read("ca.pem")?),
        Identity::from_pem(&cert_pem, read("key.pem")?),
    )?;

    log_scope(&store, &certificate);
    let (scopes, receiver) = watch::channel(store.current().cloned());
    let heartbeats = {
        let (mut client, certificate) = (client.clone(), certificate.clone());
        async move {
            let mut interval = tokio::time::interval(HEARTBEAT_INTERVAL);
            loop {
                interval.tick().await;
                match heartbeat(&mut client, &mut store).await {
                    Ok(true) => {
                        log_scope(&store, &certificate);
                        scopes.send_replace(store.current().cloned());
                    }
                    Ok(false) => {}
                    Err(error) => warn!(?error, "heartbeat failed, keeping the current scope"),
                }
            }
        }
    };
    tokio::join!(heartbeats, discovery::run(receiver, certificate, client));
    Ok(())
}

fn log_scope(store: &ScopeStore, certificate: &CertificateDer<'_>) {
    let Some(scope) = store.current() else {
        info!("no scope yet, waiting for the control plane");
        return;
    };
    let version = scope.manifest().version;
    let authorized = scope
        .host_for_certificate(certificate)
        .map(|host| scope.authorize_host(host.host_id, Utc::now()));
    match authorized {
        Some(Ok(host)) => info!(version, host = %host.fqdn, "in scope"),
        Some(Err(reason)) => warn!(version, %reason, "refusing all work"),
        None => warn!(version, "this host is not in scope, refusing all work"),
    }
}
