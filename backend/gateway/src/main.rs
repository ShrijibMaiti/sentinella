use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::broadcast;

use gateway::auth::revocation::{InMemoryRevocationStore, RevocationStore};
use gateway::auth::service::TokenService;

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

    // Standalone dev mode: nothing else publishes real handshake events here, so
    // emit the fixture event on a timer purely so the stream is visibly alive.
    {
        let handshakes = handshakes.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(5));
            loop {
                ticker.tick().await;
                // Ignore send errors: they just mean no one is currently
                // subscribed, which is normal and not a problem to log.
                let _ = handshakes.send(gateway::fixtures::handshake_event());
            }
        });
    }

    let revocation_store: Arc<dyn RevocationStore> = Arc::new(InMemoryRevocationStore::new());

    axum::serve(
        listener,
        gateway::router(handshakes, token_service, revocation_store),
    )
    .await
    .expect("Server failed");
}
