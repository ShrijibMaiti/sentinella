//! Read-only discovery. Every connection and file read is checked against the signed scope
//! first, so a newer or expired scope stops a scan that is already running.

pub mod active_probe;
pub mod depmap;
pub mod ebpf;
pub mod processes;
pub mod static_scan;

use std::collections::BTreeSet;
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
use sentinella_types::scope::ScopeEntry;
use sentinella_types::service::{LinkType, Proto};
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;
use tonic::transport::Channel;
use tracing::{debug, info, warn};
use uuid::Uuid;

use self::depmap::{Curves, ServedKeys, Traffic};
use self::ebpf::loader::Probe;
use self::processes::Snapshot;
use crate::control::push_findings;

const SCAN_INTERVAL: Duration = Duration::from_secs(60 * 60);
const WATCH_INTERVAL: Duration = Duration::from_secs(60);
const RETRY_INTERVAL: Duration = Duration::from_secs(30);
const PROBES_AT_ONCE: usize = 16;

/// The hosts the control plane gave this agent to probe. `None` for all of them.
pub type Assigned = Option<BTreeSet<Uuid>>;

/// One piece of crypto seen somewhere.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Crypto {
    pub primitive: Primitive,
    /// Key size, curve or parameter set.
    pub parameter: Option<String>,
    pub usage: Usage,
}

/// Watches this host, and scans now, every hour, and whenever the scope changes. Returns when the
/// sender of `scopes` is gone. `keys` gets what the handshakes seen tell of where keys are, and
/// `assigned` says which hosts to probe.
pub async fn run(
    mut scopes: watch::Receiver<Option<VerifiedScope>>,
    certificate: CertificateDer<'static>,
    client: ControlPlaneClient<Channel>,
    keys: watch::Sender<ServedKeys>,
    assigned: watch::Receiver<Assigned>,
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
                    let scope = Arc::new(scope);
                    let (probed, curves) = watch::channel(Curves::new());
                    let assigned = assigned.clone();
                    tokio::join!(
                        scan_repeatedly(
                            scope.clone(),
                            own_host,
                            watcher,
                            assigned,
                            probed,
                            client.clone()
                        ),
                        watch_host(scope, own_host, curves, &keys, client.clone()),
                    );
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
    mut assigned: watch::Receiver<Assigned>,
    probed: watch::Sender<Curves>,
    mut client: ControlPlaneClient<Channel>,
) {
    loop {
        let (scope, watcher, probed) = (scope.clone(), watcher.clone(), probed.clone());
        let hosts = assigned.borrow_and_update().clone();
        let given = hosts.clone();
        let observations = tokio::task::spawn_blocking(move || {
            let current = || !watcher.has_changed().unwrap_or(true);
            scan(&scope, own_host, &given, &current, &|curves| {
                probed.send_replace(curves);
            })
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
        // A host newly given to this agent, say because its own agent is gone, is probed now.
        let gained = async {
            let given = assigned.wait_for(|now| match (&hosts, now) {
                (Some(before), Some(now)) => !now.is_subset(before),
                (before, now) => before.is_some() && now.is_none(),
            });
            if given.await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            () = tokio::time::sleep(SCAN_INTERVAL) => {}
            () = gained => info!("given more hosts to probe"),
        }
    }
}

/// Reports the crypto in live traffic and the connections between services, once a minute.
async fn watch_host(
    scope: Arc<VerifiedScope>,
    own_host: Uuid,
    curves: watch::Receiver<Curves>,
    keys: &watch::Sender<ServedKeys>,
    mut client: ControlPlaneClient<Channel>,
) {
    let mut probe = match Probe::load() {
        Ok(probe) => Some(probe),
        Err(error) => {
            warn!(%error, "eBPF is unavailable, so live traffic and dependencies are not covered");
            None
        }
    };
    let mut snapshot = Snapshot::default();
    let mut traffic = Traffic::default();
    let mut interval = tokio::time::interval(WATCH_INTERVAL);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        let events = async {
            match &mut probe {
                Some(probe) => probe.events().await,
                None => std::future::pending().await,
            }
        };
        let events = tokio::select! {
            _ = interval.tick() => None,
            events = events => Some(events),
        };
        let Ok(host) = scope.authorize_host(own_host, Utc::now()) else {
            warn!("no longer in scope, detaching");
            return;
        };
        match events {
            Some(Ok(events)) => {
                for event in events {
                    let connecting = event.handshake.is_none();
                    if connecting && snapshot.learn(event.pid, event.netns) {
                        if let Some(probe) = &mut probe {
                            probe.watch(&snapshot.libraries, &snapshot.modules);
                        }
                    }
                    traffic.record(&event, &snapshot, host);
                }
                continue;
            }
            Some(Err(error)) => {
                warn!(%error, "lost the eBPF probe");
                probe = None;
                continue;
            }
            None => {}
        }

        let taken = tokio::task::spawn_blocking(move || Snapshot::take(&snapshot)).await;
        snapshot = match taken.expect("reading /proc does not panic") {
            Ok(snapshot) => snapshot,
            Err(error) => {
                warn!(%error, "cannot read /proc");
                Snapshot::default()
            }
        };
        if let Some(probe) = &mut probe {
            probe.watch(&snapshot.libraries, &snapshot.modules);
        }
        keys.send_replace(traffic.keys.clone());
        let curves = curves.borrow().clone();
        let mut observations = traffic.observations(host, &curves);
        observations.extend(served(host, &snapshot, &traffic.keys));
        match push_findings(&mut client, &observations).await {
            Ok(ack) => {
                debug!(ack.accepted, ack.rejected, "reported live traffic");
                traffic.clear(&curves);
            }
            Err(error) => warn!(?error, "cannot report yet, keeping the results"),
        }
    }
}

/// How each authorized service of this host is linked, which decides how it can be fixed.
fn served(host: &ScopeEntry, snapshot: &Snapshot, keys: &ServedKeys) -> Vec<Observation> {
    let services = host.services.iter().filter(|s| s.proto == Proto::Tcp);
    let known = services.filter_map(|service| {
        let server = snapshot.servers.get(&service.port)?;
        let library = (server.link_type == LinkType::Dynamic).then(|| "openssl".to_owned());
        let key_in_hardware = key_in_hardware(server, keys.get(&service.port).copied());
        // Nothing learned, so nothing to report.
        let learned = server.link_type != LinkType::Unknown || key_in_hardware;
        learned.then(|| Observation {
            kind: Some(Kind::Service(ObservedService {
                key: Some(service_key(host.host_id, service.port, service.proto)),
                link_type: v1::LinkType::from(server.link_type).into(),
                tls_library: library,
                tls_library_version: server.openssl_version.clone(),
                key_in_hardware,
            })),
        })
    });
    known.collect()
}

/// A loaded PKCS#11 module only says the key may be there, which errs towards planning. A
/// handshake that used the key says where it is. `seen` is that, if one was seen.
pub fn key_in_hardware(server: &processes::Server, seen: Option<bool>) -> bool {
    seen.unwrap_or(server.key_in_hardware)
}

/// Probes the services in scope of the `assigned` hosts and reads this host's scan paths. Blocks
/// until done.
/// `current` turns false once a newer scope has replaced this one. `probed` gets the curves of
/// this host's services once the probes are done, before the slower read of the files.
pub fn scan(
    scope: &VerifiedScope,
    own_host: Uuid,
    assigned: &Assigned,
    current: &(dyn Fn() -> bool + Sync),
    probed: &dyn Fn(Curves),
) -> Vec<Observation> {
    let (mut observations, curves) = probe_services(scope, own_host, assigned, current);
    probed(curves);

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

fn probe_services(
    scope: &VerifiedScope,
    own_host: Uuid,
    assigned: &Assigned,
    current: &(dyn Fn() -> bool + Sync),
) -> (Vec<Observation>, Curves) {
    let hosts = scope.manifest().hosts.iter();
    let hosts = hosts.filter(|h| {
        assigned
            .as_ref()
            .is_none_or(|given| given.contains(&h.host_id))
    });
    let targets = hosts.flat_map(|host| {
        host.services.iter().flat_map(move |service| {
            host.addresses
                .iter()
                .map(move |address| (host, *service, SocketAddr::new(*address, service.port)))
        })
    });
    // QUIC carries TLS over UDP, which the probe does not speak.
    let targets = Mutex::new(targets.filter(|(_, service, _)| service.proto == Proto::Tcp));
    let observations = Mutex::new(vec![]);
    let curves = Mutex::new(Curves::new());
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
        if host.host_id == own_host {
            let ecdsa = found.iter().filter(|c| c.primitive == Primitive::Ecdsa);
            let ecdsa = ecdsa.filter(|c| c.usage == Usage::Signature);
            let mut curves = curves.lock().expect("no panics while locked");
            let seen = curves.entry(service.port).or_default();
            seen.extend(ecdsa.filter_map(|c| c.parameter.clone()));
        }
        // Reported even without TLS, since something did answer there.
        if result.is_err() && found.is_empty() {
            continue;
        }
        let key = service_key(host.host_id, service.port, service.proto);
        let location = format!("{}:{}", host.fqdn, service.port);
        let mut observations = observations.lock().expect("no panics while locked");
        observations.push(Observation {
            kind: Some(Kind::Service(ObservedService {
                key: Some(key.clone()),
                link_type: v1::LinkType::from(LinkType::Unknown).into(),
                tls_library: None,
                tls_library_version: None,
                key_in_hardware: false,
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
    let observations = observations.into_inner().expect("no panics while locked");
    (
        observations,
        curves.into_inner().expect("no panics while locked"),
    )
}

fn service_key(host_id: Uuid, port: u16, proto: Proto) -> ServiceKey {
    ServiceKey {
        host_id: host_id.to_string(),
        port: port.into(),
        proto: v1::Proto::from(proto).into(),
    }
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
