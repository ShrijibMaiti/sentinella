//! Moves services of this host through the migration lifecycle, and back.
//!
//! Every step either completes or is undone, and what is in place survives a restart.

pub mod proxy;

use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use chrono::Utc;
use rustls::pki_types::CertificateDer;
use sentinella_crypto::scope::VerifiedScope;
use sentinella_proto::v1::{self, RemediationCmd, RemediationResult};
use sentinella_types::remediation::{RemediationClass, State};
use sentinella_types::scope::ScopeEntry;
use sentinella_types::service::Proto;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch, Mutex};
use tokio::time::timeout;
use tonic::Status;
use tracing::{error, info, warn};
use uuid::Uuid;

use self::proxy::{redirect, Brokered, Error, Keys, Policy, Proxy};
use crate::scope::replace_file;

/// No listener can have this port, so strict rules pointing to it refuse everyone.
const NO_PROXY: u16 = 1;
const RULES_REFRESH: Duration = Duration::from_secs(60);

/// One migrated service, as kept on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    remediation_id: Uuid,
    state: State,
    non_downgradable: bool,
    /// Where the service itself was found, and the keys it identified itself with.
    service: SocketAddr,
    keys: Keys,
}

impl Record {
    fn diverts(&self) -> bool {
        self.state >= State::Hybrid
    }

    fn policy(&self) -> Policy {
        match self.state {
            _ if self.non_downgradable => Policy::Require,
            State::ClassicalDeprecated => Policy::Require,
            State::PqcPreferred => Policy::Prefer,
            State::Discovered | State::Staged | State::Hybrid => Policy::Offer,
        }
    }

    fn port(&self) -> u16 {
        self.service.port()
    }
}

struct Migration {
    record: Record,
    /// `None` if it could not be started again after a restart.
    proxy: Option<Proxy>,
}

pub struct Remediator {
    /// Holds `remediations.json` and, per port, the certificates in `proxy/<port>/`.
    directory: PathBuf,
    /// The agent's own, which tells which host in the scope this is.
    certificate: CertificateDer<'static>,
    scopes: watch::Receiver<Option<VerifiedScope>>,
    migrations: Mutex<BTreeMap<u16, Migration>>,
    brokered: broadcast::Sender<Brokered>,
}

impl Remediator {
    pub fn new(
        directory: PathBuf,
        certificate: CertificateDer<'static>,
        scopes: watch::Receiver<Option<VerifiedScope>>,
    ) -> Self {
        Self {
            directory,
            certificate,
            scopes,
            migrations: Mutex::default(),
            brokered: broadcast::Sender::new(4096),
        }
    }

    /// Every handshake made with any of the proxies from now on.
    pub fn brokered(&self) -> broadcast::Receiver<Brokered> {
        self.brokered.subscribe()
    }

    pub fn host_id(&self) -> Option<Uuid> {
        let scope = self.scopes.borrow();
        let host = scope.as_ref()?.host_for_certificate(&self.certificate)?;
        Some(host.host_id)
    }

    /// Puts back what was in place before a restart, then withdraws from services that a newer
    /// scope no longer lists, and keeps the rules in place. Commands wait until the first part is
    /// done.
    ///
    /// An expired scope allows nothing new, but undoes nothing either: otherwise keeping the
    /// agent from its control plane for long enough would be a way to downgrade a service.
    pub async fn run(&self) -> io::Result<()> {
        let mut scopes = self.scopes.clone();
        let mut migrations = self.migrations.lock().await;
        for record in self.read()? {
            let port = record.port();
            match self.resume(&record).await {
                Ok(proxy) => {
                    info!(port, state = %record.state, "resumed");
                    let proxy = Some(proxy);
                    migrations.insert(port, Migration { record, proxy });
                }
                Err(error) if record.policy() == Policy::Require && record.diverts() => {
                    error!(port, %error, "cannot resume the proxy, so the service is cut off");
                    log_failure(port, redirect::install(port, NO_PROXY, true));
                    let proxy = None;
                    migrations.insert(port, Migration { record, proxy });
                }
                Err(error) => {
                    error!(port, %error, "cannot resume the proxy, clients reach the service");
                    log_failure(port, redirect::remove(port));
                }
            }
        }
        loop {
            self.withdraw(&mut migrations).await;
            drop(migrations);
            if let Ok(Err(_)) = timeout(RULES_REFRESH, scopes.changed()).await {
                return Ok(());
            }
            migrations = self.migrations.lock().await;
            // Other software may have flushed them, which would strip services of their protection.
            for (port, Migration { record, proxy }) in migrations.iter() {
                let restored = match proxy {
                    Some(proxy) if record.diverts() => route(record, proxy),
                    Some(_) => Ok(()),
                    None => redirect::install(*port, NO_PROXY, true),
                };
                if let Err(error) = restored {
                    error!(port, %error, "cannot renew the rules");
                }
            }
        }
    }

    async fn resume(&self, record: &Record) -> Result<Proxy, Error> {
        let proxy = self.start(record).await?;
        route(record, &proxy)?;
        Ok(proxy)
    }

    async fn start(&self, record: &Record) -> Result<Proxy, Error> {
        Proxy::start(
            record.service,
            record.keys.clone(),
            self.certificates(record.port()),
            record.policy(),
            self.brokered.clone(),
        )
        .await
    }

    fn certificates(&self, port: u16) -> PathBuf {
        self.directory.join("proxy").join(port.to_string())
    }

    async fn withdraw(&self, migrations: &mut BTreeMap<u16, Migration>) {
        let listed = |port: u16| {
            let scope = self.scopes.borrow();
            // Without any scope there is no decision to act on.
            let Some(scope) = scope.as_ref() else {
                return true;
            };
            let host = scope.host_for_certificate(&self.certificate);
            host.is_some_and(|host| {
                let mut services = host.services.iter();
                services.any(|s| s.port == port && s.proto == Proto::Tcp)
            })
        };
        let removed: Vec<u16> = migrations.keys().copied().filter(|p| !listed(*p)).collect();
        for port in removed {
            match self.discard(migrations, port).await {
                Ok(()) => warn!(port, "no longer in scope, so the proxy was withdrawn"),
                Err(error) => error!(port, %error, "no longer in scope, but cannot withdraw"),
            }
        }
    }

    /// Carries out a command, if this host's scope allows it. An error means it was not even
    /// attempted.
    pub async fn execute(&self, command: RemediationCmd) -> Result<RemediationResult, Status> {
        let invalid = |e: String| Status::invalid_argument(e);
        let id: Uuid = command
            .remediation_id
            .parse()
            .map_err(|e| invalid(format!("remediation_id: {e}")))?;
        let class = RemediationClass::try_from(command.class());
        let class = class.map_err(|e| invalid(e.to_string()))?;
        let from = State::try_from(command.from()).map_err(|e| invalid(e.to_string()))?;
        let to = State::try_from(command.to()).map_err(|e| invalid(e.to_string()))?;
        let (host, port) = self.authorize(command.service.unwrap_or_default())?;

        let mut migrations = self.migrations.lock().await;
        let result = match class {
            RemediationClass::Proxy => {
                let goal = Goal {
                    id,
                    from,
                    to,
                    non_downgradable: command.non_downgradable,
                };
                self.advance(&mut migrations, &host, port, goal).await
            }
            RemediationClass::Interposer => Err("this agent has no interposer yet".into()),
            RemediationClass::Plan => Err("a plan is carried out by people".into()),
        };
        let state = state(&migrations, port);
        let detail = match &result {
            Ok(()) => {
                info!(port, %id, %from, %state, "remediation done");
                String::new()
            }
            Err(error) => {
                warn!(port, %id, %from, %to, %state, %error, "remediation failed");
                error.to_string()
            }
        };
        Ok(RemediationResult {
            remediation_id: id.to_string(),
            success: result.is_ok(),
            state: v1::State::from(state).into(),
            detail,
        })
    }

    /// The control plane checked already, but the agent trusts only the signed scope.
    fn authorize(&self, service: v1::ServiceKey) -> Result<(ScopeEntry, u16), Status> {
        let refuse = |reason: &str| {
            warn!(?service, reason, "remediation refused");
            Status::permission_denied(reason)
        };
        let scope = self.scopes.borrow();
        let scope = scope.as_ref().ok_or_else(|| refuse("no scope yet"))?;
        let own = scope.host_for_certificate(&self.certificate);
        let own = own.ok_or_else(|| refuse("this host is not in scope"))?;
        if service.host_id.parse() != Ok(own.host_id) {
            return Err(refuse("that is another host"));
        }
        if service.proto() != v1::Proto::Tcp {
            return Err(refuse("only TCP services can be remediated"));
        }
        let port = u16::try_from(service.port).map_err(|_| refuse("no such port"))?;
        let host = scope
            .authorize_service(own.host_id, port, Proto::Tcp, Utc::now())
            .map_err(|denied| refuse(&denied.to_string()))?;
        Ok((host.clone(), port))
    }

    async fn advance(
        &self,
        migrations: &mut BTreeMap<u16, Migration>,
        host: &ScopeEntry,
        port: u16,
        goal: Goal,
    ) -> Result<(), Error> {
        let current = state(migrations, port);
        let existing = migrations.get(&port);
        if let Some(Migration { record, .. }) = existing {
            if record.remediation_id != goal.id {
                let id = record.remediation_id;
                return Err(format!("remediation {id} is open for this service").into());
            }
        }
        let repeated = existing.is_none_or(|m| {
            m.record.non_downgradable == goal.non_downgradable && m.proxy.is_some()
        });
        if current == goal.to && repeated {
            return Ok(());
        }
        if current != goal.from && current != goal.to {
            return Err(format!("the service is {current}, not {}", goal.from).into());
        }
        let strict = existing.is_some_and(|m| m.record.non_downgradable);
        if strict && !goal.non_downgradable && goal.to >= current {
            return Err("the service is non-downgradable, which this command would undo".into());
        }
        if goal.to == State::Discovered {
            return self.discard(migrations, port).await;
        }
        if goal.to as u8 > current as u8 + 1 {
            return Err(format!("cannot skip from {current} to {}", goal.to).into());
        }

        let previous = migrations.remove(&port);
        let (record, proxy) = match &previous {
            Some(Migration { record, proxy }) => (record.clone(), proxy.as_ref()),
            None => (self.stage(host, port, goal.id).await?, None),
        };
        let record = Record {
            state: goal.to,
            non_downgradable: goal.non_downgradable,
            ..record
        };
        let started = match proxy {
            Some(_) => None,
            None => Some(self.start(&record).await),
        };
        let result = match (&started, proxy) {
            (Some(Err(error)), _) => Err(error.to_string().into()),
            (Some(Ok(proxy)), _) | (None, Some(proxy)) => {
                let forward = goal.to >= current;
                self.apply(migrations, &record, proxy, forward).await
            }
            (None, None) => unreachable!("started if there was none"),
        };
        match result {
            Ok(()) => {
                let proxy = started.and_then(Result::ok);
                let proxy = proxy.or(previous.and_then(|p| p.proxy));
                migrations.insert(port, Migration { record, proxy });
                Ok(())
            }
            Err(error) => Err(self.undo(migrations, port, previous, error)),
        }
    }

    /// Looks at the service without changing anything.
    async fn stage(&self, host: &ScopeEntry, port: u16, id: Uuid) -> Result<Record, Error> {
        let loopback = Ipv4Addr::LOCALHOST.into();
        let addresses = std::iter::once(loopback).chain(host.addresses.iter().copied());
        let service = proxy::find(addresses.map(|ip| SocketAddr::new(ip, port))).await;
        let service = service.map_err(|e| format!("nothing to proxy on port {port}: {e}"))?;
        let keys = proxy::inspect(service, self.certificates(port)).await;
        Ok(Record {
            remediation_id: id,
            state: State::Staged,
            non_downgradable: false,
            service,
            keys: keys.map_err(|e| format!("the service cannot be proxied: {e}"))?,
        })
    }

    /// Switches over and makes it last. Going `forward`, also makes sure that clients get through.
    /// Going back must work just when they do not.
    async fn apply(
        &self,
        migrations: &BTreeMap<u16, Migration>,
        record: &Record,
        proxy: &Proxy,
        forward: bool,
    ) -> Result<(), Error> {
        proxy.set_policy(record.policy());
        // Once on its own, so that clients never meet a proxy that does not work.
        if forward {
            proxy.check(false).await?;
        }
        route(record, proxy)?;
        if forward && record.diverts() {
            proxy.check(true).await?;
        }
        let others = migrations.values().map(|m| &m.record);
        self.write(others.chain([record]))?;
        Ok(())
    }

    /// Returns the error that made it necessary, and any met on the way.
    fn undo(
        &self,
        migrations: &mut BTreeMap<u16, Migration>,
        port: u16,
        previous: Option<Migration>,
        error: Error,
    ) -> Error {
        let restored = match &previous {
            Some(Migration { record, proxy }) => match proxy {
                Some(proxy) => {
                    proxy.set_policy(record.policy());
                    route(record, proxy)
                }
                // Cut off, as before.
                None => redirect::install(port, NO_PROXY, true),
            },
            None => redirect::remove(port),
        };
        if let Some(previous) = previous {
            migrations.insert(port, previous);
        }
        match restored {
            Ok(()) => error,
            Err(e) => format!("{error}, and cannot go back to the previous state: {e}").into(),
        }
    }

    /// Back to the service as it was found. Open connections run on to their end.
    async fn discard(
        &self,
        migrations: &mut BTreeMap<u16, Migration>,
        port: u16,
    ) -> Result<(), Error> {
        // In this order, a crash halfway brings the proxy back rather than leaving rules behind
        // that no one knows about.
        redirect::remove(port)?;
        let others = migrations.iter().filter(|(p, _)| **p != port);
        let written = self.write(others.map(|(_, migration)| &migration.record));
        let previous = migrations.remove(&port);
        if let Err(error) = written {
            return Err(self.undo(migrations, port, previous, error.into()));
        }
        Ok(())
    }

    fn read(&self) -> io::Result<Vec<Record>> {
        match std::fs::read(self.directory.join("remediations.json")) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(vec![]),
            Err(error) => Err(error),
        }
    }

    fn write<'a>(&self, records: impl Iterator<Item = &'a Record>) -> io::Result<()> {
        let records: Vec<_> = records.collect();
        let path = self.directory.join("remediations.json");
        replace_file(&path, &serde_json::to_vec_pretty(&records)?)
    }
}

fn log_failure(port: u16, result: io::Result<()>) {
    if let Err(error) = result {
        error!(port, %error, "cannot change the rules either");
    }
}

struct Goal {
    id: Uuid,
    from: State,
    to: State,
    non_downgradable: bool,
}

fn state(migrations: &BTreeMap<u16, Migration>, port: u16) -> State {
    migrations
        .get(&port)
        .map_or(State::Discovered, |m| m.record.state)
}

/// Sends clients to the proxy or the service, as the state demands.
fn route(record: &Record, proxy: &Proxy) -> io::Result<()> {
    let strict = record.policy() == Policy::Require;
    match record.diverts() {
        true => redirect::install(record.port(), proxy.listen(), strict),
        false => redirect::remove(record.port()),
    }
}
