use std::error::Error;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use gateway::auth::credentials::{CredentialStore, PgCredentialStore, StaticCredentialStore};
use gateway::auth::refresh_store::PgRefreshTokenStore;
use gateway::auth::revocation::PgRevocationStore;
use gateway::auth::service::TokenService;
use gateway::monitor::HandshakeMonitor;
use gateway::store::PgEstateStore;
use gateway::AllowedOrigin;
use sentinella_control_plane::orchestrator::remediator::TemporalRemediator;
use sentinella_control_plane::orchestrator::workflow::{MigrationActivities, MigrationWorkflow};
use sentinella_control_plane::orchestrator::TASK_QUEUE;
use sentinella_control_plane::{
    agents::Agents, authorizer::Authorizer, config::Config, grpc, ledger::service::LedgerService,
    store::PgStore,
};
use sentinella_crypto::signing::SigningKey;
use temporalio_client::envconfig::LoadClientConfigProfileOptions;
use temporalio_client::{Client, ClientOptions, Connection};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinSet;
use tower_http::trace::TraceLayer;
use tracing::{info, warn};

const USAGE: &str = "usage: sentinella-control-plane <config-dir> <agent-addr> <console-addr> <console-origin>
  config-dir      holds ca.pem, cert.pem, key.pem, scope.pub, scope.signed, gateway.key and ledger.seed
  agent-addr      where agents connect (gRPC over mTLS), e.g. 127.0.0.1:7443
  console-addr    where the console API listens, e.g. 127.0.0.1:3000
  console-origin  the Origin browsers send from the console, e.g. http://localhost:5173
Operators sign in with the passwords that sentinella-operator gives them. Set SENTINELLA_DEV_LOGINS=1 to
accept the gateway's built-in test accounts instead. Never do so beyond your own machine.
Commands to agents run as Temporal workflows: TEMPORAL_ADDRESS says where Temporal is (localhost:7233
by default), and `temporal server start-dev` runs one.";

/// How long open connections get to finish once the control plane is stopping.
const DRAIN: std::time::Duration = std::time::Duration::from_secs(10);

/// Ctrl-C, or SIGTERM, which is what systemd, `docker stop` and Kubernetes send.
async fn stop_requested() -> std::io::Result<()> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        signal = tokio::signal::ctrl_c() => signal,
        _ = terminate.recv() => Ok(()),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    gateway::dotenv::load()?;
    sentinella_telemetry::init()?;
    gateway::routes::health::initialize_process_start();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, agent_addr, console_addr, origin] = args.as_slice() else {
        return Err(USAGE.into());
    };

    let Config {
        scope,
        ca,
        identity,
    } = Config::load(Path::new(dir))?;

    let key = Path::new(dir).join("gateway.key");
    let tokens = TokenService::load_from_file(&key)
        .map_err(|_| format!("{}: must hold exactly 32 random bytes", key.display()))?;

    let ledger_seed_path = Path::new(dir).join("ledger.seed");
    let ledger_seed = fs::read(&ledger_seed_path).map_err(|_| {
        format!(
            "{}: ledger signing seed is required (backend/scripts/dev-setup.sh makes one)",
            ledger_seed_path.display()
        )
    })?;

    let ledger_key = SigningKey::from_seed(&ledger_seed).map_err(|_| {
        format!(
            "{}: must hold exactly {} bytes",
            ledger_seed_path.display(),
            SigningKey::SEED_LEN
        )
    })?;

    // The console pins this as VITE_LEDGER_KEY_SHA256, so it trusts no other key the gateway serves.
    let ledger_fingerprint = hex::encode(aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        ledger_key.public_key().as_bytes(),
    ));

    let agent_listener = TcpListener::bind(agent_addr).await?;
    let console_listener = TcpListener::bind(console_addr).await?;

    let manifest = scope.manifest();
    info!(
        agents = %agent_listener.local_addr()?,
        console = %console_listener.local_addr()?,
        scope_version = manifest.version,
        hosts = manifest.hosts.len(),
        expires_at = %manifest.expires_at,
        ledger_key = %ledger_fingerprint,
        "control plane ready"
    );

    let database_url = std::env::var("DATABASE_URL")
        .map_err(|_| "DATABASE_URL must be set (e.g. postgres://user:pass@localhost/sentinella)")?;

    let pool = sqlx::PgPool::connect(&database_url).await?;
    sqlx::migrate!("../migrations").run(&pool).await?;

    let ledger = Arc::new(
        LedgerService::open(pool.clone(), ledger_key)
            .await
            .map_err(|e| e.to_string())?,
    );
    let store = Arc::new(PgStore::new(pool.clone()));
    store
        .seed_from_manifest(manifest)
        .await
        .map_err(|e| e.to_string())?;

    let authorizer = Arc::new(Authorizer::new(scope));
    let agents = Arc::new(Agents::new(
        authorizer.clone(),
        ca.clone(),
        identity.clone(),
    ));

    let (temporal_connection, temporal_options) =
        ClientOptions::load_from_config(LoadClientConfigProfileOptions::default())?;
    let temporal = Connection::connect(temporal_connection).await.map_err(|e| {
        format!("cannot reach Temporal: {e}. Start one with `temporal server start-dev`, or set TEMPORAL_ADDRESS")
    })?;
    let temporal = Client::new(temporal, temporal_options)?;

    // The watcher publishes validated handshake events to all interested subscribers.
    let (handshakes, _) = broadcast::channel(4096);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let monitor = Arc::new(HandshakeMonitor::new());

    let watcher = tokio::spawn(agents.clone().watch_with_monitor(
        handshakes.clone(),
        monitor.clone(),
        shutdown_rx.clone(),
    ));

    // A newly signed scope takes effect without a restart; agents fetch it with their heartbeat.
    tokio::spawn({
        let (authorizer, store, directory) = (
            authorizer.clone(),
            store.clone(),
            std::path::PathBuf::from(dir),
        );
        async move {
            let mut every = tokio::time::interval(std::time::Duration::from_secs(15));
            let mut refused = None;
            loop {
                every.tick().await;
                match authorizer.reload(&directory) {
                    Ok(None) => refused = None,
                    Ok(Some(scope)) => {
                        refused = None;
                        let manifest = scope.manifest();
                        match store.seed_from_manifest(manifest).await {
                            Ok(()) => info!(
                                version = manifest.version,
                                hosts = manifest.hosts.len(),
                                "new scope in effect"
                            ),
                            Err(error) => {
                                warn!(%error, "new scope in effect, but its hosts are not stored")
                            }
                        }
                    }
                    // Said once, not every 15 seconds while the file stays as it is.
                    Err(error) if refused.as_ref() != Some(&error) => {
                        warn!(%error, "scope.signed not taken");
                        refused = Some(error);
                    }
                    Err(_) => {}
                }
            }
        }
    });

    // Sign-in rows that can no longer matter go, hourly.
    tokio::spawn({
        let pool = pool.clone();
        async move {
            let mut hourly = tokio::time::interval(std::time::Duration::from_secs(60 * 60));
            loop {
                hourly.tick().await;
                match gateway::auth::prune::prune(&pool).await {
                    Ok((0, 0, 0)) => {}
                    Ok((families, tokens, requests)) => {
                        info!(
                            families,
                            tokens, requests, "deleted rows that no longer matter"
                        )
                    }
                    Err(error) => warn!(%error, "cannot delete expired sign-in rows"),
                }
            }
        }
    });

    // Migration events go out on the console's stream.
    let (migration_events, _migration_rx) = broadcast::channel(4096);

    let runtime = Runtime::from_current_tokio(Default::default())?;
    let activities = MigrationActivities {
        agents,
        ledger: ledger.clone(),
        store: store.clone(),
        events: migration_events.clone(),
    };
    let worker = WorkerOptions::new(TASK_QUEUE)
        .register_workflow::<MigrationWorkflow>()?
        .register_activities(activities)
        .build();
    let mut worker = Worker::new(&runtime, temporal.clone(), worker)?;
    let stop_worker = worker.shutdown_handle();

    let logins: Arc<dyn CredentialStore> = match std::env::var("SENTINELLA_DEV_LOGINS").as_deref() {
        Ok("1") => {
            warn!("SENTINELLA_DEV_LOGINS=1: the console accepts the public test accounts");
            Arc::new(StaticCredentialStore::new())
        }
        _ => {
            let no_one: bool = sqlx::query_scalar("SELECT NOT EXISTS (SELECT 1 FROM operators)")
                .fetch_one(&pool)
                .await?;
            if no_one {
                warn!("no operators yet, so no one can sign in: add one with sentinella-operator");
            }
            Arc::new(PgCredentialStore::new(pool.clone()))
        }
    };

    let console = gateway::router_with_ledger(gateway::RouterConfig {
        handshakes,
        migration_events,
        token_service: Arc::new(tokens),
        revocation_store: Arc::new(PgRevocationStore::new(pool.clone())),
        refresh_token_store: Arc::new(PgRefreshTokenStore::new(pool.clone())),
        allowed_origin: AllowedOrigin(origin.clone()),
        credential_store: logins,
        estate_store: Arc::new(PgEstateStore::new(pool.clone())),
        ledger_store: ledger,
        handshake_monitor: monitor,
        remediator: Arc::new(TemporalRemediator::new(temporal, store.clone())),
        scan_requests: Arc::new(gateway::scan_requests::PgScanRequestStore::new(
            pool.clone(),
        )),
    })
    .layer(TraceLayer::new_for_http());

    let mut servers = JoinSet::new();

    let grpc_shutdown = shutdown_rx.clone();
    servers.spawn(async move {
        grpc::serve(
            agent_listener,
            ca,
            identity,
            authorizer,
            store,
            grpc_shutdown,
        )
        .await
        .map_err(|error| error.to_string())
    });

    servers.spawn(async move {
        let mut shutdown = shutdown_rx;
        // The client's address, for the limits on signing in and on scan requests.
        let console = console.into_make_service_with_connect_info::<std::net::SocketAddr>();
        axum::serve(console_listener, console)
            .with_graceful_shutdown(async move {
                let _ = shutdown.changed().await;
            })
            .await
            .map_err(|error| error.to_string())
    });

    // Either server or the worker stopping stops the process, rather than leaving half a control
    // plane running. The worker runs here because its future cannot move between threads.
    let mut server_error = None;
    let working = worker.run();
    tokio::pin!(working);
    let mut worked = None;

    tokio::select! {
        result = &mut working => {
            server_error = Some(format!("the Temporal worker stopped: {result:?}"));
            worked = Some(());
        }
        signal = stop_requested() => {
            if let Err(error) = signal {
                server_error = Some(error.to_string());
            }
        }
        result = servers.join_next() => {
            match result {
                Some(Ok(Err(error))) => server_error = Some(error),
                Some(Err(error)) => server_error = Some(error.to_string()),
                _ => {}
            }
        }
    }

    let _ = shutdown_tx.send(true);
    stop_worker();
    if worked.is_none() {
        if let Err(error) = working.await {
            server_error.get_or_insert(error.to_string());
        }
    }

    // A console's live stream stays open until its token expires, so connections get a moment to
    // finish and are then cut; browsers reconnect to whichever control plane comes up next.
    let drained = tokio::time::timeout(DRAIN, async {
        while let Some(result) = servers.join_next().await {
            match result {
                Ok(Err(error)) => {
                    server_error.get_or_insert(error);
                }
                Err(error) => {
                    server_error.get_or_insert(error.to_string());
                }
                Ok(Ok(())) => {}
            }
        }
    });
    if drained.await.is_err() {
        warn!(?DRAIN, "connections still open, closing them");
        servers.abort_all();
    }

    watcher.await?;
    sentinella_telemetry::shutdown()?;

    if let Some(error) = server_error {
        return Err(error.into());
    }

    Ok(())
}
