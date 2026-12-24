use std::error::Error;
use std::path::Path;
use std::sync::Arc;

use sentinella_control_plane::{
    agents::Agents, authorizer::Authorizer, config::Config, findings::LogStore, grpc,
};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tracing::info;

use gateway::auth::credentials::{CredentialStore, StaticCredentialStore};
use gateway::auth::refresh_store::{InMemoryRefreshTokenStore, RefreshTokenStore};
use gateway::auth::revocation::{InMemoryRevocationStore, RevocationStore};
use gateway::auth::service::TokenService;
use gateway::store::{EstateStore, InMemoryEstateStore};
use gateway::AllowedOrigin;
use tower_http::trace::TraceLayer;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    sentinella_telemetry::init()?;
    gateway::routes::health::initialize_process_start();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, listen] = args.as_slice() else {
        return Err(
            "usage: sentinella-control-plane <config-dir> <listen-addr> \
             (config-dir holds ca.pem, cert.pem, key.pem, scope.pub and scope.signed)"
                .into(),
        );
    };

    let Config {
        scope,
        ca,
        identity,
    } = Config::load(Path::new(dir))?;

    // Control Plane gRPC listener.
    let listener = TcpListener::bind(listen).await?;
    let manifest = scope.manifest();

    info!(
        addr = %listener.local_addr()?,
        scope_version = manifest.version,
        hosts = manifest.hosts.len(),
        expires_at = %manifest.expires_at,
        "control plane ready"
    );

    // Gateway HTTP listener.
    let gateway_addr =
        std::env::var("GATEWAY_LISTEN_ADDR").unwrap_or_else(|_| "127.0.0.1:3000".to_string());
    let gateway_listener = TcpListener::bind(&gateway_addr).await?;

    info!(
        addr = %gateway_listener.local_addr()?,
        "gateway ready"
    );

    // Gateway authentication.
    let token_service = Arc::new(
        TokenService::load_from_file(".dev/gateway-v4-local.key")
            .unwrap_or_else(|error| panic!("Gateway token key is missing or invalid: {error:?}")),
    );

    let revocation_store: Arc<dyn RevocationStore> = Arc::new(InMemoryRevocationStore::new());

    let refresh_token_store: Arc<dyn RefreshTokenStore> =
        Arc::new(InMemoryRefreshTokenStore::new());

    let allowed_origin = AllowedOrigin(
        std::env::var("GATEWAY_ALLOWED_ORIGIN")
            .unwrap_or_else(|_| format!("http://{gateway_addr}")),
    );

    let credential_store: Arc<dyn CredentialStore> = Arc::new(StaticCredentialStore::new());

    let estate_store: Arc<dyn EstateStore> = Arc::new(InMemoryEstateStore::new());

    // One channel feeds both the agent watcher and Gateway monitor.
    let (handshakes, _) = broadcast::channel(4096);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let handshake_monitor = Arc::new(gateway::monitor::HandshakeMonitor::new());

    let gateway_app = gateway::router_with_monitor(gateway::RouterConfig {
        handshakes: handshakes.clone(),
        token_service,
        revocation_store,
        refresh_token_store,
        allowed_origin,
        credential_store,
        estate_store,
        handshake_monitor: handshake_monitor.clone(),
    })
    .layer(TraceLayer::new_for_http());

    // Gateway HTTP server shares the Control Plane shutdown signal.
    let mut gateway_shutdown_rx = shutdown_rx.clone();

    let gateway_server =
        axum::serve(gateway_listener, gateway_app).with_graceful_shutdown(async move {
            while !*gateway_shutdown_rx.borrow() {
                if gateway_shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        });

    let gateway_task = tokio::spawn(async move { gateway_server.await });

    // Agent handshake events flow into the same channel used by Gateway.
    let authorizer = Arc::new(Authorizer::new(scope));
    let agents = Agents::new(authorizer.clone(), ca.clone(), identity.clone());

    let watcher = tokio::spawn(Arc::new(agents).watch_with_monitor(
        handshakes,
        handshake_monitor,
        shutdown_rx.clone(),
    ));

    let server = grpc::serve(
        listener,
        ca,
        identity,
        authorizer,
        Arc::new(LogStore),
        shutdown_rx,
    );

    tokio::pin!(server);

    let result: Result<(), Box<dyn Error>> = tokio::select! {
        result = &mut server => {
            result.map_err(Into::into)
        }

        signal = tokio::signal::ctrl_c() => {
            match signal {
                Ok(()) => {
                    info!("Shutdown signal received.");
                    let _ = shutdown_tx.send(true);
                    server.await.map_err(Into::into)
                }
                Err(error) => Err(Box::new(error)),
            }
        }
    };

    // Stop both servers and the reconnecting agent watcher.
    let _ = shutdown_tx.send(true);

    let _ = gateway_task.await;
    let _ = watcher.await;

    sentinella_telemetry::shutdown()?;

    result?;
    Ok(())
}
