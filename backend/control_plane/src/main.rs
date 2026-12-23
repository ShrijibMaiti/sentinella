use std::error::Error;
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
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tracing::{info, warn};

const USAGE: &str = "usage: sentinella-control-plane <config-dir> <agent-addr> <console-addr> <console-origin>
  config-dir      holds ca.pem, cert.pem, key.pem, scope.pub, scope.signed and gateway.key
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
    let agent_listener = TcpListener::bind(agent_addr).await?;
    let console_listener = TcpListener::bind(console_addr).await?;
    let manifest = scope.manifest();
    info!(
        agents = %agent_listener.local_addr()?, console = %console_listener.local_addr()?,
        scope_version = manifest.version, hosts = manifest.hosts.len(),
        expires_at = %manifest.expires_at, "control plane ready"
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
    // Whatever needs every handshake, such as the live stream and the health monitor, subscribes here.
    let handshakes = broadcast::Sender::new(4096);
    tokio::spawn(Arc::new(agents).watch(handshakes.clone()));

    // shortcut: no operator store yet (Sneha's auth, waiting on the Postgres schema), so the console
    // accepts nobody unless test accounts are switched on. Replace NoLogins once that store exists.
    let logins: Arc<dyn CredentialStore> = match std::env::var("SENTINELLA_DEV_LOGINS").as_deref() {
        Ok("1") => {
            warn!("SENTINELLA_DEV_LOGINS=1: the console accepts the public test accounts");
            Arc::new(StaticCredentialStore::new())
        }
        _ => Arc::new(NoLogins),
    };
    // shortcut: sessions live in memory, so a restart signs everyone out; and the estate is the
    // gateway's fixtures until the inventory store implements EstateStore.
    let console = gateway::router(
        handshakes,
        Arc::new(tokens),
        Arc::new(InMemoryRevocationStore::new()),
        Arc::new(InMemoryRefreshTokenStore::new()),
        AllowedOrigin(origin.clone()),
        logins,
        Arc::new(InMemoryEstateStore::new()),
    );
    // Either server stopping stops the process, rather than leaving half a control plane running.
    tokio::select! {
        served = grpc::serve(agent_listener, ca, identity, authorizer, store) => served?,
        served = axum::serve(console_listener, console) => served?,
    }
    Ok(())
}
