//! Moves one service through its lifecycle from a terminal. It goes the way the console does:
//! the same checks, the same Temporal workflow run by the control plane's worker, and the same
//! ledger entry, with `cli:<user>` as the actor.

use std::error::Error;
use std::path::Path;
use std::sync::Arc;

use gateway::remediator::Remediator;
use sentinella_control_plane::config::Config;
use sentinella_control_plane::orchestrator::remediator::TemporalRemediator;
use sentinella_control_plane::store::PgStore;
use sentinella_types::id::service_id;
use sentinella_types::remediation::State;
use sentinella_types::service::Proto;
use temporalio_client::envconfig::LoadClientConfigProfileOptions;
use temporalio_client::{Client, ClientOptions, Connection};

const USAGE: &str = "usage: sentinella-remediate <config-dir> <host> <port> <action>
actions: stage, promote, rollback <state>, refuse-classical, allow-classical
states: discovered, staged, hybrid, pqc_preferred, classical_deprecated
The control plane must be running: its worker carries the command out and records it on the
ledger. Needs DATABASE_URL, and TEMPORAL_ADDRESS unless Temporal is on localhost:7233.";

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();
    if let Err(error) = run().await {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    gateway::dotenv::load()?;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (dir, fqdn, port, action) = match &args[..] {
        [dir, fqdn, port, action @ ..] if !action.is_empty() => (*dir, *fqdn, *port, action),
        _ => return Err(USAGE.into()),
    };
    let port: u16 = port.parse()?;
    let config = Config::load(Path::new(dir))?;
    let hosts = &config.scope.manifest().hosts;
    let host = hosts.iter().find(|host| host.fqdn == fqdn);
    let host_id = host.ok_or("that host is not in the scope")?.host_id;
    let service = service_id(host_id, port, Proto::Tcp);

    let database_url = std::env::var("DATABASE_URL").map_err(|_| USAGE)?;
    let store = Arc::new(PgStore::new(sqlx::PgPool::connect(&database_url).await?));
    let (connection, options) =
        ClientOptions::load_from_config(LoadClientConfigProfileOptions::default())?;
    let connection = Connection::connect(connection)
        .await
        .map_err(|e| format!("cannot reach Temporal: {e}"))?;
    let remediator = TemporalRemediator::new(Client::new(connection, options)?, store.clone());
    let remediation = store
        .open_remediation(service)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("no migration is open for that service: has its agent reported it?")?;

    let actor = format!("cli:{}", std::env::var("USER").unwrap_or_default());
    let moved = match action {
        ["stage"] => remediator.stage(remediation, &actor).await,
        ["promote"] => remediator.promote(remediation, &actor).await,
        ["rollback", to] => {
            let to: State = to.parse()?;
            remediator.rollback(remediation, to, &actor).await
        }
        [setting @ ("refuse-classical" | "allow-classical")] => {
            let refuse = *setting == "refuse-classical";
            let policy = remediator
                .set_non_downgradable(service, refuse, &actor)
                .await
                .map_err(|e| format!("{fqdn}:{port}: {e}"))?;
            let now = if policy.non_downgradable {
                "refuses"
            } else {
                "allows"
            };
            println!("{fqdn}:{port} now {now} classical clients");
            return Ok(());
        }
        _ => return Err(USAGE.into()),
    };
    let remediation = moved.map_err(|e| format!("{fqdn}:{port}: {e}"))?;
    println!("{fqdn}:{port} is now {}", remediation.state);
    Ok(())
}
