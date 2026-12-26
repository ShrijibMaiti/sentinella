//! Commands to agents, and the handshakes they report back. Both go through the authorizer.

use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sentinella_crypto::install_pqc_only;
use sentinella_proto::v1::agent_client::AgentClient;
use sentinella_proto::v1::{self, RemediationCmd, RemediationResult, StreamHandshakesRequest};
use sentinella_proto::AGENT_PORT;
use sentinella_types::event::{HandshakeEvent, HandshakeFailure};
use sentinella_types::id::service_id;
use sentinella_types::scope::ScopeEntry;
use sentinella_types::service::Proto;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinSet;
use tokio_stream::{Stream, StreamExt};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use tonic::Status;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::authorizer::Authorizer;
use crate::findings::{check_length, MAX_NAME};
use gateway::monitor::HandshakeMonitor;

/// Staging makes several connections to a service that may be slow.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(90);

/// For each address of a host.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long to leave a host alone whose handshakes cannot be watched.
const RETRY: Duration = Duration::from_secs(5);

pub struct Agents {
    authorizer: Arc<Authorizer>,
    tls: ClientTlsConfig,
    port: u16,
}

impl Agents {
    pub fn new(authorizer: Arc<Authorizer>, ca: Certificate, identity: Identity) -> Self {
        install_pqc_only();
        Self {
            authorizer,
            tls: ClientTlsConfig::new().ca_certificate(ca).identity(identity),
            port: AGENT_PORT,
        }
    }

    /// For agents that do not listen on [`AGENT_PORT`].
    pub fn with_port(self, port: u16) -> Self {
        Self { port, ..self }
    }

    /// Has the agent on the service's host move it to another lifecycle state. `actor` is the
    /// operator who asked for it. Repeating a command is safe. The result says which state the
    /// service is in now, also if the command failed.
    pub async fn execute(
        &self,
        actor: &str,
        command: RemediationCmd,
    ) -> Result<RemediationResult, Status> {
        let service = command.service.clone().unwrap_or_default();
        let invalid = |e: String| Status::invalid_argument(e);
        let host_id = service.host_id.parse();
        let host_id: Uuid = host_id.map_err(|e| invalid(format!("host_id: {e}")))?;
        let port = service.port.try_into();
        let port: u16 = port.map_err(|e| invalid(format!("port: {e}")))?;
        let proto = Proto::try_from(service.proto()).map_err(|e| invalid(e.to_string()))?;
        let host = self
            .authorizer
            .authorize(actor, "execute remediation", host_id, port, proto)
            .map_err(|denied| Status::permission_denied(denied.to_string()))?;

        let (id, to) = (command.remediation_id.clone(), command.to());
        info!(actor, host = %host.fqdn, port, id, ?to, "remediation requested");
        let client = self.connect(&host).await;
        let mut client =
            client.inspect_err(|error| warn!(actor, %error, "cannot give the command"))?;
        let result = tokio::time::timeout(COMMAND_TIMEOUT, client.execute_remediation(command));
        let result = result.await.map_err(|_| {
            Status::deadline_exceeded("the agent did not answer in time, so repeat the command")
        })?;
        let result = result?.into_inner();
        let (success, state) = (result.success, result.state());
        info!(actor, host = %host.fqdn, port, id, success, ?state, result.detail, "remediated");
        Ok(result)
    }

    /// Handshakes that the host's proxies broker from now on. Ends when the agent goes away.
    pub async fn handshakes(
        &self,
        host_id: Uuid,
    ) -> Result<impl Stream<Item = Result<HandshakeEvent, Status>>, Status> {
        let scope = self.authorizer.scope();
        let host = scope.authorize_host(host_id, Utc::now());
        let host = host.map_err(|denied| Status::permission_denied(denied.to_string()))?;
        let mut client = self.connect(host).await?;
        let events = client.stream_handshakes(StreamHandshakesRequest {}).await?;
        let host = host.clone();
        Ok(events.into_inner().filter_map(move |event| match event {
            Ok(event) => match check(&host, event) {
                Ok(event) => Some(Ok(event)),
                Err(reason) => {
                    warn!(agent = %host.fqdn, %reason, "handshake rejected");
                    None
                }
            },
            Err(status) => Some(Err(status)),
        }))
    }

    /// Sends the handshakes of all hosts in scope to `events`, until shutdown.
    pub async fn watch(
        self: Arc<Self>,
        events: broadcast::Sender<HandshakeEvent>,
        shutdown: watch::Receiver<bool>,
    ) {
        self.watch_with_monitor(events, Arc::new(HandshakeMonitor::new()), shutdown)
            .await;
    }

    pub async fn watch_with_monitor(
        self: Arc<Self>,
        events: broadcast::Sender<HandshakeEvent>,
        monitor: Arc<HandshakeMonitor>,
        shutdown: watch::Receiver<bool>,
    ) {
        let mut hosts = JoinSet::new();

        for host in &self.authorizer.scope().manifest().hosts {
            hosts.spawn(self.clone().watch_host(
                host.clone(),
                events.clone(),
                monitor.clone(),
                shutdown.clone(),
            ));
        }

        hosts.join_all().await;
    }

    async fn watch_host(
        self: Arc<Self>,
        host: ScopeEntry,
        events: broadcast::Sender<HandshakeEvent>,
        monitor: Arc<HandshakeMonitor>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let agent = &host.fqdn;
        // Not every host in scope has an agent, so this is not worth repeating.
        let mut warned = false;

        loop {
            if *shutdown.borrow() {
                return;
            }

            let result = tokio::select! {
                _ = shutdown.changed() => return,
                result = self.handshakes(host.host_id) => result,
            };

            let error = match result {
                Ok(handshakes) => {
                    info!(agent, "watching handshakes");
                    warned = false;
                    let mut handshakes = pin!(handshakes);

                    loop {
                        let item = tokio::select! {
                            _ = shutdown.changed() => return,
                            item = handshakes.next() => item,
                        };

                        match item {
                            Some(Ok(event)) => {
                                match event.failure {
                                    Some(HandshakeFailure::Service) => {
                                        warn!(agent, ?event, "a service failed its proxy")
                                    }
                                    _ => debug!(agent, ?event, "handshake"),
                                }

                                // No one may be listening.
                                let _ = events.send(event);
                            }
                            Some(Err(error)) => break error,
                            None => break Status::unavailable("the agent ended the stream"),
                        }
                    }
                }
                Err(error) => error,
            };

            // The Agent reports its exact broadcast lag count using DATA_LOSS.
            // Ordinary disconnects must not be counted as dropped handshake events.
            if error.code() == tonic::Code::DataLoss {
                if let Some(count) = reported_dropped_events(&error) {
                    monitor.record_dropped(count);
                    warn!(agent, count, "upstream handshake events were dropped");
                } else {
                    warn!(agent, %error, "agent reported DATA_LOSS with an unrecognized message");
                }
                continue;
            }

            match warned {
                false => warn!(
                    agent,
                    %error,
                    "cannot watch handshakes, will keep trying"
                ),
                true => debug!(
                    agent,
                    %error,
                    "still cannot watch handshakes"
                ),
            }

            warned = true;

            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tokio::time::sleep(RETRY) => {}
            }
        }
    }

    /// At one of the addresses in the signed scope, whatever DNS says.
    async fn connect(&self, host: &ScopeEntry) -> Result<AgentClient<Channel>, Status> {
        let mut last_error = "its scope entry has no address".to_owned();
        for ip in &host.addresses {
            let address = std::net::SocketAddr::new(*ip, self.port);
            let channel = async {
                Endpoint::from_shared(format!("https://{address}"))?
                    .tls_config(self.tls.clone().domain_name(&host.fqdn))?
                    // Notices an agent that vanished while a stream is idle.
                    .http2_keep_alive_interval(Duration::from_secs(30))
                    .connect()
                    .await
            };
            // Around all of it, because tonic's own timeout does not cover the TLS handshake.
            match tokio::time::timeout(CONNECT_TIMEOUT, channel).await {
                Ok(Ok(channel)) => return Ok(AgentClient::new(channel)),
                Ok(Err(error)) => last_error = format!("{address}: {error:?}"),
                Err(_) => last_error = format!("{address}: no answer in time"),
            }
        }
        let reason = format!("cannot reach the agent on {}: {last_error}", host.fqdn);
        Err(Status::unavailable(reason))
    }
}

type Error = Box<dyn std::error::Error + Send + Sync>;

/// An agent may only report on the authorized services of its own host.
fn check(host: &ScopeEntry, event: v1::HandshakeEvent) -> Result<HandshakeEvent, Error> {
    let failure = match event.failure {
        Some(_) => Some(event.failure().try_into()?),
        None => None,
    };
    if event.success == failure.is_some() {
        return Err("it says both that it failed and that it did not".into());
    }
    let service = event.service.ok_or("no service")?;
    let (port, proto) = (service.port, Proto::try_from(service.proto())?);
    let mut services = host.services.iter();
    let service = services
        .find(|s| u32::from(s.port) == port && s.proto == proto)
        .filter(|_| service.host_id.parse() == Ok(host.host_id))
        .ok_or("not an authorized service of this host")?;
    check_length(&event.group, MAX_NAME)?;
    check_length(&event.sigalg, MAX_NAME)?;
    let at = event.at.ok_or("no time")?;
    let at = DateTime::from_timestamp(at.seconds, at.nanos.try_into()?);
    Ok(HandshakeEvent {
        service_id: service_id(host.host_id, service.port, service.proto),
        at: at.ok_or("no such time")?.min(Utc::now()),
        success: event.success,
        group: event.group,
        sigalg: event.sigalg,
        latency_us: event.latency_us,
        failure,
    })
}

/// Extracts the exact event-loss count reported by the Agent stream.
fn reported_dropped_events(status: &Status) -> Option<u64> {
    if status.code() != tonic::Code::DataLoss {
        return None;
    }

    status
        .message()
        .strip_prefix("agent dropped ")
        .and_then(|message| message.strip_suffix(" handshake events"))
        .and_then(|count| count.parse::<u64>().ok())
}

#[cfg(test)]
mod monitor_loss_tests {
    use super::reported_dropped_events;
    use tonic::Status;

    #[test]
    fn extracts_agent_reported_loss_count() {
        let status = Status::data_loss("agent dropped 17 handshake events");
        assert_eq!(reported_dropped_events(&status), Some(17));
    }

    #[test]
    fn rejects_ordinary_disconnects() {
        let status = Status::unavailable("connection closed");
        assert_eq!(reported_dropped_events(&status), None);
    }

    #[test]
    fn rejects_unrecognized_data_loss_messages() {
        let status = Status::data_loss("stream data lost");
        assert_eq!(reported_dropped_events(&status), None);
    }

    #[test]
    fn rejects_malformed_loss_counts() {
        let status = Status::data_loss("agent dropped many handshake events");
        assert_eq!(reported_dropped_events(&status), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinella_types::scope::ScopeService;

    #[test]
    fn passes_on_only_handshakes_of_the_agents_own_services() {
        let host = ScopeEntry {
            host_id: Uuid::from_u128(1),
            fqdn: "agent.test".into(),
            subnet: None,
            addresses: vec![],
            services: vec![ScopeService {
                port: 8443,
                proto: Proto::Tcp,
            }],
            scan_paths: vec![],
        };
        let event = |host: u128, port: u32, proto: v1::Proto| v1::HandshakeEvent {
            service: Some(v1::ServiceKey {
                host_id: Uuid::from_u128(host).to_string(),
                port,
                proto: proto.into(),
            }),
            at: Some(std::time::SystemTime::now().into()),
            success: true,
            group: Some("X25519MLKEM768".into()),
            sigalg: None,
            latency_us: 900,
            failure: None,
        };
        let passed = check(&host, event(1, 8443, v1::Proto::Tcp)).unwrap();
        assert_eq!(
            passed.service_id,
            service_id(host.host_id, 8443, Proto::Tcp)
        );

        let failed_without_reason = v1::HandshakeEvent {
            success: false,
            ..event(1, 8443, v1::Proto::Tcp)
        };
        let succeeded_with_reason = v1::HandshakeEvent {
            failure: Some(v1::HandshakeFailure::Refused.into()),
            ..event(1, 8443, v1::Proto::Tcp)
        };
        let timeless = v1::HandshakeEvent {
            at: None,
            ..event(1, 8443, v1::Proto::Tcp)
        };
        for refused in [
            event(2, 8443, v1::Proto::Tcp),
            event(1, 22, v1::Proto::Tcp),
            event(1, 8443, v1::Proto::Udp),
            failed_without_reason,
            succeeded_with_reason,
            timeless,
        ] {
            assert!(check(&host, refused.clone()).is_err(), "{refused:?}");
        }
    }
}
