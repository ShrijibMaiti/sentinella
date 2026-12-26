//! Moves services of this host through the migration lifecycle, and back.
//!
//! Every step either completes or is undone, and what is in place survives a restart.

pub mod interposer;
pub mod proxy;

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use chrono::Utc;
use rustls::pki_types::CertificateDer;
use sentinella_crypto::scope::VerifiedScope;
use sentinella_proto::v1::observation::Kind;
use sentinella_proto::v1::{self, Observation, ObservedProtection, ServiceKey};
use sentinella_proto::v1::{RemediationCmd, RemediationResult};
use sentinella_types::remediation::{RemediationClass, State};
use sentinella_types::scope::ScopeEntry;
use sentinella_types::service::Proto;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch, Mutex, Notify};
use tokio::task::block_in_place;
use tokio::time::sleep;
use tonic::Status;
use tracing::{error, info, warn};
use uuid::Uuid;

pub use self::interposer::events::Lost;
use self::interposer::{events::Relay, Target};
use self::proxy::{redirect, terminator, Brokered, Error, Keys, Policy, Proxy};
use crate::discovery::depmap::ServedKeys;
use crate::discovery::key_in_hardware;
use crate::discovery::processes::{published_inside, Snapshot};
use crate::scope::replace_file;

/// No listener can have this port, so strict rules pointing to it refuse everyone.
const NO_PROXY: u16 = 1;
const REFRESH: Duration = Duration::from_secs(60);
/// How often the reports of interposed services are passed on.
const RELAY: Duration = Duration::from_millis(250);

/// One migrated service, as kept on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    remediation_id: Uuid,
    state: State,
    non_downgradable: bool,
    /// Where the service itself was found, and the keys it identified itself with.
    service: SocketAddr,
    keys: Keys,
    /// Set if the interposer migrates it, not the proxy.
    #[serde(default)]
    interposed: Option<Target>,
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

    /// Whether classical clients have to be kept out, even if that means everyone.
    fn strict(&self) -> bool {
        self.diverts() && self.policy() == Policy::Require
    }

    /// What the interposer has to see to. Without one, the service is as it was.
    fn interposer_policy(&self) -> Option<Policy> {
        self.diverts().then(|| self.policy())
    }

    fn port(&self) -> u16 {
        self.service.port()
    }
}

struct Migration {
    record: Record,
    /// `None` if it has not been started again since a restart, or the interposer does the work.
    proxy: Option<Proxy>,
}

impl Migration {
    /// Without a proxy that should be there, clients get the service, or nothing if it is strict.
    fn reinstate(&self) -> io::Result<()> {
        let record = &self.record;
        match (&record.interposed, &self.proxy) {
            (Some(target), _) => block_in_place(|| target.keep(record.interposer_policy())),
            (None, Some(proxy)) => {
                proxy.set_policy(record.policy());
                route(record, proxy)
            }
            (None, None) if record.strict() => {
                let inside = published_inside(record.port());
                redirect::install(record.port(), NO_PROXY, true, &inside)
            }
            (None, None) => redirect::remove(record.port()),
        }
    }
}

pub struct Remediator {
    /// Holds `remediations.json` and, per port, the certificates in `proxy/<port>/`.
    directory: PathBuf,
    /// The agent's own, which tells which host in the scope this is.
    certificate: CertificateDer<'static>,
    scopes: watch::Receiver<Option<VerifiedScope>>,
    migrations: Mutex<BTreeMap<u16, Migration>>,
    brokered: broadcast::Sender<Brokered>,
    lost: broadcast::Sender<Lost>,
    reports: watch::Sender<Vec<Observation>>,
    commanded: Notify,
    resumed: watch::Sender<bool>,
    served_keys: watch::Sender<ServedKeys>,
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
            // Losses are rare, and each stands for one or more handshakes.
            lost: broadcast::Sender::new(256),
            reports: watch::Sender::default(),
            commanded: Notify::new(),
            resumed: watch::Sender::new(false),
            served_keys: watch::Sender::default(),
        }
    }

    /// For discovery to tell, from the handshakes it sees, which services keep their key in a
    /// PKCS#11 module.
    pub fn served_keys(&self) -> watch::Sender<ServedKeys> {
        self.served_keys.clone()
    }

    /// True once every saved migration has been put back, so a probe sees what clients get.
    pub fn resumed(&self) -> watch::Receiver<bool> {
        self.resumed.subscribe()
    }

    /// Every handshake made with any of the proxies, or reported by a shim, from now on.
    pub fn brokered(&self) -> broadcast::Receiver<Brokered> {
        self.brokered.subscribe()
    }

    /// Handshakes of interposed services that their shims could not tell of, from now on.
    pub fn lost(&self) -> broadcast::Receiver<Lost> {
        self.lost.subscribe()
    }

    /// Whether each migrated service has what its state promises, renewed every minute and after
    /// every command.
    pub fn reports(&self) -> watch::Receiver<Vec<Observation>> {
        self.reports.subscribe()
    }

    pub fn host_id(&self) -> Option<Uuid> {
        let scope = self.scopes.borrow();
        let host = scope.as_ref()?.host_for_certificate(&self.certificate)?;
        Some(host.host_id)
    }

    /// Puts back what was in place before a restart, and keeps it in place. Withdraws from services
    /// that a newer scope no longer lists. Commands wait until the first round is done.
    ///
    /// An expired scope allows nothing new, but undoes nothing either: otherwise keeping the
    /// agent from its control plane for long enough would be a way to downgrade a service.
    pub async fn run(&self) -> io::Result<()> {
        self.run_until_shutdown(None).await
    }

    /// Runs until shutdown, finishing the current reconciliation pass first.
    pub async fn run_until_shutdown(
        &self,
        shutdown: Option<watch::Receiver<bool>>,
    ) -> io::Result<()> {
        tokio::select! {
            result = self.reconcile(shutdown) => result,
            () = self.relay() => unreachable!("relays until stopped"),
        }
    }

    /// Passes on the handshakes that the shims of interposed services report, as a proxy does.
    async fn relay(&self) {
        let mut relay = Relay::default();
        loop {
            // A command holds the lock for as long as a restart takes. Reports wait in their files.
            if let Ok(migrations) = self.migrations.try_lock() {
                let interposed = migrations.iter().filter_map(|(port, migration)| {
                    Some((*port, migration.record.interposed.as_ref()?))
                });
                relay.follow(interposed);
            }
            let (brokered, lost) = relay.read();
            // No one may be listening.
            for brokered in brokered {
                let _ = self.brokered.send(brokered);
            }
            for lost in lost {
                let _ = self.lost.send(lost);
            }
            sleep(RELAY).await;
        }
    }

    async fn reconcile(&self, mut shutdown: Option<watch::Receiver<bool>>) -> io::Result<()> {
        let mut scopes = self.scopes.clone();
        let mut migrations = self.migrations.lock().await;

        for record in self.read()? {
            migrations.insert(
                record.port(),
                Migration {
                    record,
                    proxy: None,
                },
            );
        }

        loop {
            self.withdraw(&mut migrations).await;

            let mut reports = vec![];
            for (port, migration) in migrations.iter_mut() {
                let problem = self.look_after(migration).await.err();
                if let Some(error) = &problem {
                    error!(port, %error, "clients may not get what the state promises");
                }
                reports.extend(self.report(&migration.record, problem.map(|e| e.to_string())));
            }

            self.reports.send_replace(reports);
            self.resumed.send_replace(true);
            drop(migrations);

            if shutdown.as_ref().is_some_and(|rx| *rx.borrow()) {
                return Ok(());
            }

            tokio::select! {
                changed = scopes.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                }
                () = self.commanded.notified() => {}
                () = sleep(REFRESH) => {}
                () = async {
                    match shutdown.as_mut() {
                        Some(rx) => {
                            let _ = rx.changed().await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    return Ok(());
                }
            }

            migrations = self.migrations.lock().await;
        }
    }
    /// Puts right what is not as it should be, such as rules that other software has flushed, or a
    /// proxy that is not running since a restart. An error says what clients may get instead.
    async fn look_after(&self, migration: &mut Migration) -> Result<(), Error> {
        let record = &migration.record;
        if record.interposed.is_none() && migration.proxy.is_none() {
            match self.start(record).await {
                Ok(proxy) => {
                    info!(port = record.port(), state = %record.state, "resumed");
                    migration.proxy = Some(proxy);
                }
                Err(error) => {
                    migration.reinstate()?;
                    let instead = match record.strict() {
                        true => "all clients are refused",
                        false => "clients reach the service as it is",
                    };
                    return Err(format!("{instead}: the proxy cannot start: {error}").into());
                }
            }
        }
        Ok(migration.reinstate()?)
    }

    fn report(&self, record: &Record, problem: Option<String>) -> Option<Observation> {
        let protection = ObservedProtection {
            service: Some(ServiceKey {
                host_id: self.host_id()?.to_string(),
                port: record.port().into(),
                proto: v1::Proto::Tcp.into(),
            }),
            remediation_id: record.remediation_id.to_string(),
            state: v1::State::from(record.state).into(),
            problem,
        };
        let kind = Some(Kind::Protection(protection));
        Some(Observation { kind })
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
            RemediationClass::Proxy | RemediationClass::Interposer => {
                let goal = Goal {
                    id,
                    interpose: class == RemediationClass::Interposer,
                    from,
                    to,
                    non_downgradable: command.non_downgradable,
                };
                self.advance(&mut migrations, &host, port, goal).await
            }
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
        self.commanded.notify_one();
        Ok(RemediationResult {
            remediation_id: id.to_string(),
            success: result.is_ok(),
            state: v1::State::from(state).into(),
            detail,
        })
    }

    /// The control plane checked already, but the agent trusts only the signed scope.
    fn authorize(&self, service: ServiceKey) -> Result<(ScopeEntry, u16), Status> {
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
            if record.interposed.is_some() != goal.interpose {
                return Err("it was staged with the other class, so go back first".into());
            }
        }
        let in_place = |m: &Migration| match &m.record.interposed {
            Some(target) => !m.record.diverts() || target.loaded(),
            None => m.proxy.is_some(),
        };
        let repeated = existing
            .is_none_or(|m| m.record.non_downgradable == goal.non_downgradable && in_place(m));
        if current == goal.to && repeated {
            return Ok(());
        }
        if current != goal.from && current != goal.to {
            return Err(format!("the service is {current}, not {}", goal.from).into());
        }
        // Allowing classical clients again is a command of its own, never a side effect.
        let strict = existing.is_some_and(|m| m.record.non_downgradable);
        if strict && goal.to < current {
            return Err(
                "the service is non-downgradable: allow classical clients before going back".into(),
            );
        }
        if strict && !goal.non_downgradable && goal.to > current {
            return Err("the service is non-downgradable, which this command would undo".into());
        }
        if goal.to == State::Discovered {
            return self.discard(migrations, port).await;
        }
        if goal.to as u8 > current as u8 + 1 {
            return Err(format!("cannot skip from {current} to {}", goal.to).into());
        }

        if goal.interpose {
            return self.interpose(migrations, host, port, goal).await;
        }
        let previous = migrations.remove(&port);
        let (record, proxy) = match &previous {
            Some(Migration { record, proxy }) => (record.clone(), proxy.as_ref()),
            None => (self.stage(host, port, &goal).await?, None),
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

    /// A forward step may restart the service, if the shim is not in it yet.
    async fn interpose(
        &self,
        migrations: &mut BTreeMap<u16, Migration>,
        host: &ScopeEntry,
        port: u16,
        goal: Goal,
    ) -> Result<(), Error> {
        let previous = migrations.get(&port).map(|m| m.record.clone());
        let record = match &previous {
            Some(record) => record.clone(),
            None => self.stage(host, port, &goal).await?,
        };
        let forward = previous.as_ref().is_none_or(|p| goal.to >= p.state);
        let record = Record {
            state: goal.to,
            non_downgradable: goal.non_downgradable,
            ..record
        };
        let target = record.interposed.clone().expect("staged for it");
        let mut restarted = false;
        let attempt = async {
            block_in_place(|| target.put(record.interposer_policy()))?;
            if let Some(policy) = record.interposer_policy().filter(|_| forward) {
                if !target.loaded() {
                    restarted = true;
                    info!(port, "restarting the service with the shim");
                    block_in_place(|| target.restart())?;
                }
                let (service, keys) = (record.service, &record.keys);
                interposer::check(service, &host.fqdn, keys, policy, restarted).await?;
                if !target.loaded() {
                    return Err("the service does not load the shim, so use the proxy".into());
                }
            }
            let others = migrations.values().map(|m| &m.record);
            let others = others.filter(|other| other.port() != port);
            Ok::<_, Error>(self.write(others.chain([&record]))?)
        };
        if let Err(error) = attempt.await {
            let before = previous.as_ref().and_then(Record::interposer_policy);
            let restored = block_in_place(|| {
                target.put(before)?;
                match restarted {
                    // So that nothing of the attempt is left in it.
                    true => target.restart(),
                    false => Ok(()),
                }
            });
            return Err(match restored {
                Ok(()) => error,
                Err(e) => format!("{error}, and cannot go back to the previous state: {e}").into(),
            });
        }
        let proxy = None;
        migrations.insert(port, Migration { record, proxy });
        Ok(())
    }

    /// Looks at the service without changing anything.
    async fn stage(&self, host: &ScopeEntry, port: u16, goal: &Goal) -> Result<Record, Error> {
        // Never auto-fixed, whatever the command says: the key could not follow.
        let snapshot = block_in_place(|| Snapshot::take(&Snapshot::default()))?;
        let seen = self.served_keys.borrow().get(&port).copied();
        let server = snapshot.servers.get(&port);
        if server.is_some_and(|server| key_in_hardware(server, seen)) {
            return Err(format!("the key on port {port} is held in hardware: plan only").into());
        }
        let loopback = Ipv4Addr::LOCALHOST.into();
        let addresses = std::iter::once(loopback).chain(host.addresses.iter().copied());
        let service = proxy::find(addresses.map(|ip| SocketAddr::new(ip, port))).await;
        let service = service.map_err(|e| format!("nothing to proxy on port {port}: {e}"))?;
        let (keys, interposed) = match goal.interpose {
            false => (proxy::inspect(service, self.certificates(port)).await, None),
            true => {
                let target = block_in_place(|| Target::find(port));
                let target = target.map_err(|e| format!("the interposer cannot do this: {e}"))?;
                let learned = terminator::learn(service, &[host.fqdn.clone()].into()).await;
                (learned.map(|(keys, _)| keys), Some(target))
            }
        };
        Ok(Record {
            remediation_id: goal.id,
            state: State::Staged,
            non_downgradable: false,
            service,
            keys: keys.map_err(|e| format!("the service cannot be migrated: {e}"))?,
            interposed,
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
            Some(migration) => migration.reinstate(),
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
        match migrations.get(&port).map(|m| &m.record.interposed) {
            Some(Some(target)) => block_in_place(|| target.put(None))?,
            _ => redirect::remove(port)?,
        }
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

struct Goal {
    id: Uuid,
    /// With the interposer, rather than the proxy.
    interpose: bool,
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
        true => {
            let inside = published_inside(record.port());
            redirect::install(record.port(), proxy.listen(), strict, &inside)
        }
        false => redirect::remove(record.port()),
    }
}

/// Runs a program of this host and waits for it.
fn run(program: &str, arguments: &[&str], input: &str) -> io::Result<()> {
    let mut child = Command::new(program)
        .args(arguments)
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("cannot run {program}: {e}")))?;
    let mut stdin = child.stdin.take().expect("stdin is piped");
    // If it stops reading early, its own message says why.
    let _ = stdin.write_all(input.as_bytes());
    drop(stdin);
    let output = child.wait_with_output()?;
    match output.status.success() {
        true => Ok(()),
        false => Err(io::Error::other(format!(
            "{program} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))),
    }
}
