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
    sentinella_telemetry::init()?;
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
        Err(_) => TcpListener::bind((Ipv4Addr::UNSPECIFIED, AGENT_PORT)).await?,
    };

    log_scope(&store, &certificate);

    let (scopes, receiver) = watch::channel(store.current().cloned());
    let (assigned, assigned_rx) = watch::channel(None);

    // Shared shutdown signal for all background tasks.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let heartbeats = {
        let (mut client, certificate) = (client.clone(), certificate.clone());
        let mut shutdown_rx = shutdown_rx.clone();

        async move {
            let mut interval = tokio::time::interval(HEARTBEAT_INTERVAL);

            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        break;
                    }
                    _ = interval.tick() => {
                        match heartbeat(&mut client, &mut store, &assigned).await {
                            Ok(true) => {
                                log_scope(&store, &certificate);
                                scopes.send_replace(store.current().cloned());
                            }
                            Ok(false) => {}
                            Err(error) => {
                                warn!(?error, "heartbeat failed, keeping the current scope");
                            }
                        }
                    }
                }
            }
        }
    };

    let remediator = Remediator::new(dir, certificate.clone(), receiver.clone());
    let remediator = Arc::new(remediator);

    let remediation = {
        let remediator = remediator.clone();
        let shutdown_rx = shutdown_rx.clone();

        async move {
            remediator
                .run_until_shutdown(Some(shutdown_rx))
                .await
                .map_err(|e| format!("cannot look after remediations: {e}"))
        }
    };

    let serving = {
        let remediator = remediator.clone();
        let shutdown_rx = shutdown_rx.clone();

        async move {
            serve(
                listener,
                ca,
                identity,
                control_plane,
                remediator,
                shutdown_rx,
            )
            .await
            .map_err(|e| format!("cannot take commands: {e}"))
        }
    };

    // Keep only the report receiver in the background task.
    let reports = remediator.reports();
    let mut report_shutdown_rx = shutdown_rx.clone();
    let report_client = client.clone();
    let mut resumed = remediator.resumed();
    let served_keys = remediator.served_keys();

    let discovery_task = tokio::spawn(async move {
        tokio::join!(
            heartbeats,
            async move {
                tokio::select! {
                        _ = report_shutdown_rx.changed() => {}
                        _ = report_protection(report_client, reports) => {}
                }
            },
            async move {
                // Probing a service before its proxy is back would report it refusing everyone.
                if resumed.wait_for(|done| *done).await.is_ok() {
                    discovery::run(receiver, certificate, client, served_keys, assigned_rx).await;
                }
            },
        );
    });
    tokio::pin!(remediation);
    tokio::pin!(serving);

    let result = tokio::select! {
        result = async {
            tokio::try_join!(
                biased;
                &mut remediation,
                &mut serving
            )
        } => {
            result.map(|_| ())
        }

        signal = stop_requested() => {
            signal?;
            info!("Shutdown signal received.");

            let _ = shutdown_tx.send(true);

            tokio::try_join!(
                biased;
                &mut remediation,
                &mut serving
            )
            .map(|_| ())
        }
    };

    // Stop and drain all remaining background tasks.
    let _ = shutdown_tx.send(true);
    drop(remediator);
    discovery_task.await?;

    // Flush and shut down the telemetry provider.
    sentinella_telemetry::shutdown()?;

    result?;
    Ok(())
}

/// A proxied connection takes two descriptors, and the usual limit is 1024.
/// Ctrl-C, or SIGTERM, which is what systemd, `docker stop` and Kubernetes send.
async fn stop_requested() -> std::io::Result<()> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        signal = tokio::signal::ctrl_c() => signal,
        _ = terminate.recv() => Ok(()),
    }
}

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
