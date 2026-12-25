use std::error::Error;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use gateway::auth::credentials::{CredentialStore, StaticCredentialStore};
use gateway::auth::refresh_store::InMemoryRefreshTokenStore;
use gateway::auth::revocation::InMemoryRevocationStore;
use gateway::auth::roles::Role;
use gateway::auth::service::TokenService;
use gateway::store::InMemoryEstateStore;
use gateway::AllowedOrigin;
use sentinella_control_plane::{
    agents::Agents, authorizer::Authorizer, config::Config, grpc, store::PgStore,
};
use sentinella_crypto::signing::SigningKey;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tracing::{info, warn};

const USAGE: &str = "usage: sentinella-control-plane <config-dir> <agent-addr> <console-addr> <console-origin>
  config-dir      holds ca.pem, cert.pem, key.pem, scope.pub, scope.signed, gateway.key and ledger.seed
  agent-addr      where agents connect (gRPC over mTLS), e.g. 127.0.0.1:7443
  console-addr    where the console API listens, e.g. 127.0.0.1:3000
  console-origin  the Origin browsers send from the console, e.g. http://localhost:5173
Set SENTINELLA_DEV_LOGINS=1 to accept the gateway's built-in test accounts. Never do so beyond your own machine.";

/// Accepts nobody. Stands in until the real operator store exists.
struct NoLogins;

impl CredentialStore for NoLogins {
    fn authenticate(&self, _username: &str, _password: &str) -> Option<(String, Role)> {
        None
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt::init();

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
            "{}: ledger signing seed is required",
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

    let agent_listener = TcpListener::bind(agent_addr).await?;
    let console_listener = TcpListener::bind(console_addr).await?;

    let manifest = scope.manifest();
    info!(
        agents = %agent_listener.local_addr()?,
        console = %console_listener.local_addr()?,
        scope_version = manifest.version,
        hosts = manifest.hosts.len(),
        expires_at = %manifest.expires_at,
        "control plane ready"
    );

    let database_url = std::env::var("DATABASE_URL")
        .map_err(|_| "DATABASE_URL must be set (e.g. postgres://user:pass@localhost/sentinella)")?;

    let pool = sqlx::PgPool::connect(&database_url).await?;
    sqlx::migrate!("../migrations").run(&pool).await?;

    let store = Arc::new(PgStore::new(pool));
    store
        .seed_from_manifest(manifest)
        .await
        .map_err(|e| e.to_string())?;

    let authorizer = Arc::new(Authorizer::new(scope));
    let agents = Agents::new(authorizer.clone(), ca.clone(), identity.clone());

    // The existing watcher publishes validated handshake events.
    let handshakes = broadcast::Sender::new(4096);
    tokio::spawn(Arc::new(agents).watch(handshakes.clone()));

    // Migration events are shared with the gateway's migration SSE endpoint.
    let (migration_events, _migration_rx) = broadcast::channel(4096);

    // The console accepts nobody unless development test accounts are enabled.
    let logins: Arc<dyn CredentialStore> = match std::env::var("SENTINELLA_DEV_LOGINS").as_deref() {
        Ok("1") => {
            warn!("SENTINELLA_DEV_LOGINS=1: the console accepts the public test accounts");
            Arc::new(StaticCredentialStore::new())
        }
        _ => Arc::new(NoLogins),
    };

    // Share one ledger service between the ledger endpoints and public-key endpoint.
    let ledger_service =
        Arc::new(sentinella_control_plane::ledger::service::LedgerService::new(ledger_key));

    let ledger_public_key = Arc::new(hex::encode(ledger_service.public_key().as_bytes()));

    let console = gateway::router_with_ledger(gateway::RouterConfig {
        handshakes,
        migration_events,
        token_service: Arc::new(tokens),
        revocation_store: Arc::new(InMemoryRevocationStore::new()),
        refresh_token_store: Arc::new(InMemoryRefreshTokenStore::new()),
        allowed_origin: AllowedOrigin(origin.clone()),
        credential_store: logins,
        estate_store: Arc::new(InMemoryEstateStore::new()),
        ledger_store: ledger_service,
        ledger_public_key,
    });

    // Either server stopping stops the process, rather than leaving half a control plane running.
    tokio::select! {
        served = grpc::serve(agent_listener, ca, identity, authorizer, store) => served?,
        served = axum::serve(console_listener, console) => served?,
    }

    Ok(())
}
