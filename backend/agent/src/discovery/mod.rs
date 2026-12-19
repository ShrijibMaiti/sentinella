//! Read-only discovery. Every connection and file read is checked against the signed scope
//! first, so a newer or expired scope stops a scan that is already running.

pub mod active_probe;
pub mod static_scan;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use rustls::pki_types::CertificateDer;
use sentinella_crypto::scope::VerifiedScope;
use sentinella_proto::v1::control_plane_client::ControlPlaneClient;
use sentinella_proto::v1::observation::Kind;
use sentinella_proto::v1::{self, Observation, ObservedFinding, ObservedService, ServiceKey};
use sentinella_types::finding::{HowFound, Primitive, Usage};
use sentinella_types::service::{LinkType, Proto};
use tokio::sync::watch;
use tonic::transport::Channel;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::control::push_findings;

const SCAN_INTERVAL: Duration = Duration::from_secs(60 * 60);
const RETRY_INTERVAL: Duration = Duration::from_secs(30);
const PROBES_AT_ONCE: usize = 16;

/// One piece of crypto seen somewhere.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Crypto {
    pub primitive: Primitive,
    /// Key size, curve or parameter set.
    pub parameter: Option<String>,
    pub usage: Usage,
}

/// Scans and reports now, every hour, and whenever the scope changes. Returns when the sender
/// of `scopes` is gone.
pub async fn run(
    mut scopes: watch::Receiver<Option<VerifiedScope>>,
    certificate: CertificateDer<'static>,
    client: ControlPlaneClient<Channel>,
) {
    loop {
        let scope = scopes.borrow_and_update().clone();
        let own_host = scope
            .as_ref()
            .and_then(|s| s.host_for_certificate(&certificate))
            .map(|host| host.host_id);
        let watcher = scopes.clone();
        let repeat = async {
            match (scope, own_host) {
                (Some(scope), Some(own_host)) => {
                    scan_repeatedly(Arc::new(scope), own_host, watcher, client.clone()).await
                }
                _ => std::future::pending().await,
            }
        };
        tokio::select! {
            () = repeat => {}
            changed = scopes.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
    }
}

async fn scan_repeatedly(
    scope: Arc<VerifiedScope>,
    own_host: Uuid,
    watcher: watch::Receiver<Option<VerifiedScope>>,
    mut client: ControlPlaneClient<Channel>,
) {
    loop {
        let (scope, watcher) = (scope.clone(), watcher.clone());
        let observations = tokio::task::spawn_blocking(move || {
            scan(&scope, own_host, &|| !watcher.has_changed().unwrap_or(true))
        })
        .await
        .expect("a scan does not panic");
        loop {
            match push_findings(&mut client, &observations).await {
                Ok(ack) => {
                    info!(ack.accepted, ack.rejected, "reported");
                    break;
                }
                Err(error) => warn!(?error, "cannot report yet, keeping the results"),
            }
            tokio::time::sleep(RETRY_INTERVAL).await;
        }
        tokio::time::sleep(SCAN_INTERVAL).await;
    }
}

/// Probes every service in scope and reads this host's scan paths. Blocks until done.
/// `current` turns false once a newer scope has replaced this one.
// shortcut: every agent probes the whole scope, so hosts that cannot run an agent are covered.
// Divide the targets between agents once there are enough of them for the repeats to matter.
pub fn scan(
    scope: &VerifiedScope,
    own_host: Uuid,
    current: &(dyn Fn() -> bool + Sync),
) -> Vec<Observation> {
    let mut observations = probe_services(scope, current);

    let allowed = || current() && scope.authorize_host(own_host, Utc::now()).is_ok();
    if let Ok(host) = scope.authorize_host(own_host, Utc::now()) {
        let files = static_scan::scan(&host.scan_paths, &allowed);
        info!(
            complete = allowed(),
            files = files.files,
            with_crypto = files.found.len(),
            unreadable = files.unreadable,
            "static scan ended"
        );
        for (path, found) in files.found {
            let location = path.to_string_lossy();
            observations.extend(
                found
                    .into_iter()
                    .map(|crypto| finding(own_host, None, crypto, &location, HowFound::StaticScan)),
            );
        }
    }
    observations
}

fn probe_services(scope: &VerifiedScope, current: &(dyn Fn() -> bool + Sync)) -> Vec<Observation> {
    let targets = scope.manifest().hosts.iter().flat_map(|host| {
        host.services.iter().flat_map(move |service| {
            host.addresses
                .iter()
                .map(move |address| (host, *service, SocketAddr::new(*address, service.port)))
        })
    });
    // QUIC carries TLS over UDP, which the probe does not speak.
    let targets = Mutex::new(targets.filter(|(_, service, _)| service.proto == Proto::Tcp));
    let observations = Mutex::new(vec![]);
    let work = || loop {
        let next = targets.lock().expect("no panics while locked").next();
        let Some((host, service, address)) = next else {
            return;
        };
        let allowed = || {
            let authorized =
                scope.authorize_service(host.host_id, service.port, service.proto, Utc::now());
            current() && authorized.is_ok()
        };
        let target = active_probe::Target {
            address,
            name: &host.fqdn,
            allowed: &allowed,
        };
        let (found, result) = target.probe();
        if let Err(error) = &result {
            warn!(host = %host.fqdn, %address, %error, "probe incomplete");
        }
        debug!(host = %host.fqdn, %address, ?found, "probed");
        // Reported even without TLS, since something did answer there.
        if result.is_err() && found.is_empty() {
            continue;
        }
        let key = ServiceKey {
            host_id: host.host_id.to_string(),
            port: service.port.into(),
            proto: v1::Proto::from(service.proto).into(),
        };
        let location = format!("{}:{}", host.fqdn, service.port);
        let mut observations = observations.lock().expect("no panics while locked");
        observations.push(Observation {
            kind: Some(Kind::Service(ObservedService {
                key: Some(key.clone()),
                link_type: v1::LinkType::from(LinkType::Unknown).into(),
                tls_library: None,
                tls_library_version: None,
            })),
        });
        observations.extend(found.into_iter().map(|crypto| {
            let key = Some(key.clone());
            finding(host.host_id, key, crypto, &location, HowFound::ActiveProbe)
        }));
    };
    std::thread::scope(|threads| {
        for _ in 0..PROBES_AT_ONCE {
            threads.spawn(work);
        }
    });
    observations.into_inner().expect("no panics while locked")
}

fn finding(
    host_id: Uuid,
    service: Option<ServiceKey>,
    crypto: Crypto,
    location: &str,
    how_found: HowFound,
) -> Observation {
    Observation {
        kind: Some(Kind::Finding(ObservedFinding {
            host_id: host_id.to_string(),
            service,
            primitive: v1::Primitive::from(crypto.primitive).into(),
            parameter: crypto.parameter,
            usage: v1::Usage::from(crypto.usage).into(),
            location: location.to_owned(),
            how_found: v1::HowFound::from(how_found).into(),
        })),
    }
}
