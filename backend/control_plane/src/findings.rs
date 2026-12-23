//! Checks what agents report before anything else in the control plane sees it.

use std::net::SocketAddr;
use std::path::Path;

use chrono::{DateTime, Utc};
use sentinella_proto::v1::observation::Kind;
use sentinella_proto::v1::{Observation, ServiceKey};
use sentinella_types::finding::{Finding, HowFound};
use sentinella_types::id::{finding_id, service_id};
use sentinella_types::remediation::Protection;
use sentinella_types::scope::{ScopeEntry, ScopeManifest};
use sentinella_types::service::{GraphEdge, LinkType, Proto, Service};
use tonic::async_trait;
use tracing::{info, warn};
use uuid::Uuid;

use crate::authorizer::Authorizer;

type Error = Box<dyn std::error::Error + Send + Sync>;

/// Linux's limit for a path.
const MAX_LOCATION: usize = 4096;
pub(crate) const MAX_NAME: usize = 128;
const MAX_PROBLEM: usize = 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Discovery {
    Service(Service),
    Finding(Finding),
    /// Has no ID: the same host, service and address again is an update, which must not replace a
    /// known `group` or `sigalg` with an unknown one.
    Connection(GraphEdge),
    /// Replaces the one before for the same service.
    Protection(Protection),
}

/// Where accepted discoveries go. Agents rescan, so the same ID arrives again and must update
/// the stored row. A service's link type, library, version and `key_in_hardware` are one
/// observation: replace all four, or none if it was only seen over the network, which leaves the
/// link type unknown and `key_in_hardware` false.
#[async_trait]
pub trait Store: Send + Sync + 'static {
    /// Must return only once the discovery is safely stored: the agent then forgets it.
    async fn record(&self, discovery: Discovery) -> Result<(), Error>;
}

// shortcut: discoveries are only logged. Replace with the Postgres data layer once it lands;
// agents rescan every hour, so it fills up by itself.
pub struct LogStore;

#[async_trait]
impl Store for LogStore {
    async fn record(&self, discovery: Discovery) -> Result<(), Error> {
        match discovery {
            Discovery::Protection(p) if p.problem.is_some() => warn!(?p, "protection lost"),
            discovery => info!(?discovery, "discovered"),
        }
        Ok(())
    }
}

/// Accepts an observation from `agent` only if it is well formed and about something in scope.
/// An agent may report on another host only what can be seen over the network.
pub(crate) fn check(
    authorizer: &Authorizer,
    agent: &ScopeEntry,
    observation: Observation,
) -> Result<Discovery, Error> {
    let authorize = |key: ServiceKey| -> Result<(Uuid, u16, Proto), Error> {
        let host_id = key.host_id.parse()?;
        let port = key.port.try_into()?;
        let proto = key.proto().try_into()?;
        authorizer.authorize(&agent.fqdn, "push_findings", host_id, port, proto)?;
        Ok((host_id, port, proto))
    };
    match observation.kind.ok_or("empty observation")? {
        Kind::Service(observed) => {
            let link_type = observed.link_type().try_into()?;
            let (host_id, port, proto) = authorize(observed.key.ok_or("no service key")?)?;
            let seen_from_inside = link_type != LinkType::Unknown
                || observed.tls_library.is_some()
                || observed.key_in_hardware;
            if seen_from_inside && host_id != agent.host_id {
                return Err("only a host's own agent can see its TLS library".into());
            }
            check_length(&observed.tls_library, MAX_NAME)?;
            check_length(&observed.tls_library_version, MAX_NAME)?;
            Ok(Discovery::Service(Service {
                id: service_id(host_id, port, proto),
                host_id,
                port,
                proto,
                link_type,
                tls_library: observed.tls_library,
                tls_library_version: observed.tls_library_version,
                key_in_hardware: observed.key_in_hardware,
            }))
        }
        Kind::Finding(observed) => {
            let primitive = observed.primitive().try_into()?;
            let usage = observed.usage().try_into()?;
            let how_found = observed.how_found().try_into()?;
            let host_id: Uuid = observed.host_id.parse()?;
            if how_found != HowFound::ActiveProbe && host_id != agent.host_id {
                return Err("only a host's own agent can look inside it".into());
            }
            let service_id = match observed.service {
                Some(key) => {
                    let (service_host, port, proto) = authorize(key)?;
                    if service_host != host_id {
                        return Err("the service is on another host".into());
                    }
                    Some(service_id(host_id, port, proto))
                }
                None if how_found == HowFound::ActiveProbe => {
                    return Err("a probe finding needs a service".into());
                }
                None => None,
            };
            check_length(&observed.parameter, MAX_NAME)?;
            let location = observed.location;
            if location.is_empty() || location.len() > MAX_LOCATION {
                return Err("location is empty or too long".into());
            }
            let in_scan_paths = || {
                let location = Path::new(&location);
                agent
                    .scan_paths
                    .iter()
                    .any(|path| location.starts_with(path))
            };
            if how_found == HowFound::StaticScan && !in_scan_paths() {
                return Err("file is outside the authorized scan paths".into());
            }
            Ok(Discovery::Finding(Finding {
                id: finding_id(
                    host_id,
                    service_id,
                    primitive,
                    observed.parameter.as_deref(),
                    usage,
                    &location,
                    how_found,
                ),
                host_id,
                service_id,
                primitive,
                parameter: observed.parameter,
                usage,
                location,
                how_found,
                risk_level: None,
                remediation_class: None,
            }))
        }
        Kind::Connection(observed) => {
            let from_host_id: Uuid = observed.from_host_id.parse()?;
            if from_host_id != agent.host_id {
                return Err("only a host's own agent can see its connections".into());
            }
            let from_service_id = match observed.from_service {
                Some(key) => {
                    let (service_host, port, proto) = authorize(key)?;
                    if service_host != from_host_id {
                        return Err("the service is on another host".into());
                    }
                    Some(service_id(service_host, port, proto))
                }
                None => None,
            };
            let to: SocketAddr = observed.to_addr.parse()?;
            check_length(&observed.group, MAX_NAME)?;
            check_length(&observed.sigalg, MAX_NAME)?;
            let seen_at = observed.seen_at.ok_or("no time")?;
            let nanoseconds = seen_at.nanos.try_into()?;
            let seen_at = DateTime::from_timestamp(seen_at.seconds, nanoseconds);
            Ok(Discovery::Connection(GraphEdge {
                from_host_id,
                from_service_id,
                to_service_id: service_at(authorizer.scope().manifest(), agent, to),
                to_addr: to.to_string(),
                group: observed.group,
                sigalg: observed.sigalg,
                // An agent's clock may run ahead, which would make the edge look alive for longer.
                last_seen: seen_at.ok_or("no such time")?.min(Utc::now()),
            }))
        }
        Kind::Protection(observed) => {
            let state = observed.state().try_into()?;
            let (host_id, port, proto) = authorize(observed.service.ok_or("no service key")?)?;
            if host_id != agent.host_id {
                return Err("only a host's own agent looks after its services".into());
            }
            // Cut short rather than refused, because someone has to hear about it.
            let problem = observed.problem;
            let problem = problem.map(|text| text.chars().take(MAX_PROBLEM).collect());
            Ok(Discovery::Protection(Protection {
                service_id: service_id(host_id, port, proto),
                remediation_id: observed.remediation_id.parse()?,
                state,
                problem,
                checked_at: Utc::now(),
            }))
        }
    }
}

/// The scoped service at an address `agent` connected to. Loopback always means its own host.
fn service_at(scope: &ScopeManifest, agent: &ScopeEntry, to: SocketAddr) -> Option<Uuid> {
    let host = match to.ip().is_loopback() {
        true => agent,
        false => scope
            .hosts
            .iter()
            .find(|h| h.addresses.contains(&to.ip()))?,
    };
    let mut services = host.services.iter();
    let service = services.find(|s| s.port == to.port() && s.proto == Proto::Tcp)?;
    Some(service_id(host.host_id, service.port, service.proto))
}

pub(crate) fn check_length(value: &Option<String>, limit: usize) -> Result<(), Error> {
    match value {
        Some(value) if value.is_empty() || value.len() > limit => {
            Err("a text field is empty or too long".into())
        }
        _ => Ok(()),
    }
}
