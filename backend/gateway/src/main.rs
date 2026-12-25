
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::broadcast;

use gateway::auth::credentials::{CredentialStore, StaticCredentialStore};
use gateway::auth::refresh_store::{InMemoryRefreshTokenStore, RefreshTokenStore};
use gateway::auth::revocation::{InMemoryRevocationStore, RevocationStore};
use gateway::auth::roles::Role;
use gateway::auth::service::TokenService;
use gateway::store::{EstateStore, InMemoryEstateStore};
use gateway::AllowedOrigin;

struct NoLogins;

impl CredentialStore for NoLogins {
    fn authenticate(&self, _username: &str, _password: &str) -> Option<(String, Role)> {
        None
    }
}

#[tokio::main]
async fn main() {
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

    // Standalone dev mode: emit a fixture event every five seconds.
    {
        let handshakes = handshakes.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(5));
            loop {
                ticker.tick().await;
                let _ = handshakes.send(gateway::fixtures::handshake_event());
            }
        });
    }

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

    axum::serve(
        listener,
        gateway::router(
            handshakes,
            token_service,
            revocation_store,
            refresh_token_store,
            allowed_origin,
            credential_store,
            estate_store,
        ),
    )
    .await
    .expect("Server failed");
}
