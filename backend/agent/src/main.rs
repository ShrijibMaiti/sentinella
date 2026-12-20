use std::error::Error;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use rustls::pki_types::{pem::PemObject, CertificateDer};
use sentinella_agent::control::{connect, heartbeat, report_protection};
use sentinella_agent::discovery;
use sentinella_agent::remediation::Remediator;
use sentinella_agent::scope::ScopeStore;
use sentinella_agent::server::serve;
use sentinella_crypto::signing::PublicKey;
use sentinella_proto::AGENT_PORT;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tonic::transport::{Certificate, Endpoint, Identity};
use tracing::{info, warn};

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt::init();
    raise_file_limit();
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
    let ca = Certificate::from_pem(read("ca.pem")?);
    let identity = Identity::from_pem(&cert_pem, read("key.pem")?);
    let endpoint = Endpoint::from_shared(url.clone())?;
    let control_plane = endpoint.uri().host().ok_or("the URL has no host")?;
    let control_plane = control_plane.trim_matches(['[', ']']).to_owned();
    let client = connect(endpoint, ca.clone(), identity.clone())?;
    let listener = match TcpListener::bind((Ipv6Addr::UNSPECIFIED, AGENT_PORT)).await {
        Ok(listener) => listener,
        // No IPv6 on this host.
        Err(_) => TcpListener::bind((Ipv4Addr::UNSPECIFIED, AGENT_PORT)).await?,
    };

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
    let remediator = Remediator::new(dir, certificate.clone(), receiver.clone());
    let remediator = Arc::new(remediator);
    let remediation = async {
        let result = remediator.run().await;
        result.map_err(|e| format!("cannot look after remediations: {e}"))
    };
    let serving = async {
        let serving = serve(listener, ca, identity, control_plane, remediator.clone());
        serving
            .await
            .map_err(|e| format!("cannot take commands: {e}"))
    };
    let discovery = async {
        tokio::join!(
            heartbeats,
            report_protection(client.clone(), remediator.reports()),
            discovery::run(receiver, certificate, client),
        );
        Ok(())
    };
    // In this order: what was in place before a restart is read before any command can come in.
    tokio::try_join!(biased; remediation, serving, discovery)?;
    Ok(())
}

/// A proxied connection takes two descriptors, and the usual limit is 1024.
fn raise_file_limit() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: both calls only access `limit`, which outlives them.
    let result = unsafe {
        libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit);
        limit.rlim_cur = limit.rlim_max;
        libc::setrlimit(libc::RLIMIT_NOFILE, &limit)
    };
    if result != 0 {
        warn!("cannot raise the limit on open files");
    }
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
