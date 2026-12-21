use tokio::net::TcpListener;
use tokio::sync::broadcast;

#[tokio::main]
async fn main() {
    let listener = TcpListener::bind("127.0.0.1:3000")
        .await
        .expect("Failed to bind to port 3000");

    println!("Sentinella Gateway running at http://127.0.0.1:3000");
    println!("Standalone dev mode: no real handshake events will arrive.");

    let (handshakes, _rx) = broadcast::channel(16);

    axum::serve(listener, gateway::router(handshakes))
        .await
        .expect("Server failed");
}
