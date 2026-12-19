//! Watches real OpenSSL processes. Needs root and the `openssl` command, so build it first and
//! then run it as root: `cargo test -p sentinella-agent --test ebpf --no-run`, then
//! `sudo <the path it prints> --ignored`.

use std::collections::BTreeSet;
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use sentinella_agent::discovery::ebpf::loader::Probe;
use sentinella_agent::discovery::processes::Snapshot;
use sentinella_types::service::LinkType;

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn openssl(arguments: &str) -> Command {
    let mut command = Command::new("openssl");
    command.args(arguments.split(' '));
    command.stdin(Stdio::null()).stdout(Stdio::null());
    command.stderr(Stdio::null());
    command
}

#[tokio::test]
#[ignore = "needs root"]
async fn sees_both_ends_of_a_handshake() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().display();
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);

    let certificate = format!("-keyout {path}/key -out {path}/crt -noenc -subj /CN=x");
    let created = openssl(&format!("req -x509 -newkey rsa:2048 {certificate}")).status();
    assert!(created.unwrap().success());
    // Reads through an SSL BIO, while the client calls SSL_read and SSL_write.
    let server = format!("s_server -accept {port} -key {path}/key -cert {path}/crt -www");
    let _server = Server(openssl(&server).spawn().unwrap());
    tokio::time::sleep(Duration::from_millis(500)).await;

    let snapshot = Snapshot::take(&Snapshot::default()).unwrap();
    assert_eq!(snapshot.servers[&port].link_type, LinkType::Dynamic);
    let mut probe = Probe::load().unwrap();
    probe.watch(&snapshot.libraries);

    std::fs::write(dir.path().join("request"), "GET / HTTP/1.0\r\n\r\n").unwrap();
    for options in ["-tls1_3", "-tls1_2", "-tls1_2 -cipher AES128-GCM-SHA256"] {
        let client = format!("s_client -connect 127.0.0.1:{port} -ign_eof {options}");
        let request = std::fs::File::open(dir.path().join("request")).unwrap();
        assert!(openssl(&client).stdin(request).status().unwrap().success());
    }

    let mut seen = BTreeSet::new();
    while seen.len() < 6 {
        let events = tokio::time::timeout(Duration::from_secs(5), probe.events());
        let events = events.await.unwrap_or_else(|_| panic!("only saw {seen:?}"));
        for event in events.unwrap() {
            let Some(handshake) = event.handshake else {
                continue;
            };
            if ![event.local.port(), event.remote.port()].contains(&port) {
                continue;
            }
            assert_ne!(event.pid, 0);
            let side = match handshake.is_server {
                true => "server",
                false => "client",
            };
            let n = handshake.negotiated();
            let kx = n.key_exchange.unwrap().primitive;
            let sigalg = n.sigalg.unwrap_or_default();
            seen.insert(format!("{side} {kx} {sigalg}"));
        }
    }
    let expected = ["client", "server"].map(|side| {
        [
            format!("{side} rsa "),
            format!("{side} x25519 rsa_pss_rsae_sha256"),
            format!("{side} x25519_mlkem768 rsa_pss_rsae_sha256"),
        ]
    });
    assert_eq!(seen, expected.into_iter().flatten().collect());
}
