//! One test per process: `init` sets the global subscriber.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::time::Duration;

use tracing::level_filters::LevelFilter;

#[tokio::test(flavor = "multi_thread")]
async fn spans_reach_the_collector_at_info() {
    let collector = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = collector.local_addr().unwrap().port();
    let (heard, request) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut stream, _) = collector.accept().unwrap();
        let mut buffer = [0; 512];
        let read = stream.read(&mut buffer).unwrap_or(0);
        let line = String::from_utf8_lossy(&buffer[..read]);
        let _ = heard.send(line.lines().next().unwrap_or_default().to_owned());
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");
    });
    // SAFETY: the only test in this process, and nothing else reads the environment yet.
    unsafe {
        std::env::set_var(
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            format!("http://127.0.0.1:{port}"),
        )
    };

    sentinella_telemetry::init().expect("an endpoint must not keep the program from starting");
    assert_eq!(LevelFilter::current(), LevelFilter::INFO);
    tracing::info_span!("tls.handshake").in_scope(|| tracing::info!("handshake"));
    sentinella_telemetry::shutdown().unwrap();

    let request = request
        .recv_timeout(Duration::from_secs(5))
        .expect("no export");
    assert_eq!(request, "POST /v1/traces HTTP/1.1");
}
