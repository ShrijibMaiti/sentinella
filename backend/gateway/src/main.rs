use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};

use gateway::auth::credentials::{CredentialStore, StaticCredentialStore};
use gateway::auth::refresh_store::{InMemoryRefreshTokenStore, RefreshTokenStore};
use gateway::auth::revocation::{InMemoryRevocationStore, RevocationStore};
use gateway::auth::roles::Role;
use gateway::auth::service::TokenService;
use gateway::store::{EstateStore, InMemoryEstateStore};
use gateway::AllowedOrigin;
use tower_http::trace::TraceLayer;

struct NoLogins;

#[async_trait::async_trait]
impl CredentialStore for NoLogins {
    async fn authenticate(
        &self,
        _username: &str,
        _password: &str,
    ) -> Result<Option<(String, Role)>, gateway::auth::store_error::AuthStoreError> {
        Ok(None)
    }
}

#[tokio::main]
async fn main() {
    gateway::dotenv::load().expect("Failed to read .env");
    sentinella_telemetry::init().expect("Failed to initialize telemetry");
    gateway::routes::health::initialize_process_start();

    let token_service = Arc::new(
        TokenService::load_from_file(".dev/gateway-v4-local.key").expect(
            "Gateway PASETO key is missing or invalid; provision .dev/gateway-v4-local.key",
        ),
    );

    let listener = TcpListener::bind("127.0.0.1:3000")
        .await
        .expect("Failed to bind to port 3000");

    println!("Sentinella Gateway running at http://127.0.0.1:3000");
    println!("Standalone dev mode: no real handshake events will arrive.");

    let (handshakes, _rx) = broadcast::channel(16);

    // Shared shutdown signal for the fixture task and HTTP server.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Standalone dev mode: emit a fixture event every five seconds.
    let fixture_task = {
        let handshakes = handshakes.clone();
        let mut shutdown_rx = shutdown_rx.clone();

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(5));

            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let _ = handshakes.send(
                            gateway::fixtures::handshake_event()
                        );
                    }
                    result = shutdown_rx.changed() => {
                        if result.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        })
    };

    let revocation_store: Arc<dyn RevocationStore> = Arc::new(InMemoryRevocationStore::new());

    let refresh_token_store: Arc<dyn RefreshTokenStore> =
        Arc::new(InMemoryRefreshTokenStore::new());

    let allowed_origin = AllowedOrigin(
        std::env::var("GATEWAY_ALLOWED_ORIGIN")
            .unwrap_or_else(|_| "http://127.0.0.1:3000".to_string()),
    );

    let credential_store: Arc<dyn CredentialStore> =
        match std::env::var("SENTINELLA_DEV_LOGINS").as_deref() {
            Ok("1") => {
                eprintln!("WARNING: development test accounts are enabled.");
                Arc::new(StaticCredentialStore::new())
            }
            _ => Arc::new(NoLogins),
        };

    let estate_store: Arc<dyn EstateStore> = Arc::new(InMemoryEstateStore::new());

    let server = axum::serve(
        listener,
        gateway::router(
            handshakes,
            token_service,
            revocation_store,
            refresh_token_store,
            allowed_origin,
            credential_store,
            estate_store,
        )
        .layer(TraceLayer::new_for_http())
        .into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = tokio::signal::ctrl_c().await;
        println!("Shutdown signal received.");
        let _ = shutdown_tx.send(true);
    });

    server.await.expect("Server failed");

    fixture_task.await.expect("Fixture task failed");

    sentinella_telemetry::shutdown().expect("Failed to shut down telemetry");
}
