//! Watches real OpenSSL processes. Needs root and the `openssl` command, so build it first and
//! then run it as root: `cargo test -p sentinella-agent --test ebpf --no-run`, then
//! `sudo <the path it prints> --ignored`.

use std::collections::BTreeSet;
use std::net::TcpListener;
use std::path::Path;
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
    probe.watch(&snapshot.libraries, &snapshot.modules);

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

/// Two servers load a SoftHSM token through pkcs11-provider, but only one signs with the token's
/// key; the other's is in a file. Also needs `softhsm2` and `pkcs11-provider`.
#[tokio::test]
#[ignore = "needs root, softhsm2 and pkcs11-provider"]
async fn tells_a_key_in_a_module_from_one_in_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().display();
    let modules = [
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
    ];
    let module = modules.into_iter().find(|m| Path::new(m).exists());
    let module = module.expect("softhsm2 is not installed");
    // Loaded early, so the server with the file key has the module too.
    let config = format!(
        "openssl_conf = init\n[init]\nproviders = providers\n[providers]\n\
         default = default_provider\npkcs11 = pkcs11_provider\n[default_provider]\nactivate = 1\n\
         [pkcs11_provider]\npkcs11-module-path = {module}\npkcs11-module-token-pin = 1234\n\
         pkcs11-module-load-behavior = early\nactivate = 1\n"
    );
    std::fs::write(dir.path().join("openssl.cnf"), config).unwrap();
    let tokens = format!("directories.tokendir = {path}/tokens\n");
    std::fs::write(dir.path().join("softhsm2.conf"), tokens).unwrap();
    std::fs::create_dir(dir.path().join("tokens")).unwrap();
    let softhsm = format!("{path}/softhsm2.conf");
    let step = |command: &mut Command| {
        command
            .current_dir(dir.path())
            .env("SOFTHSM2_CONF", &softhsm);
        assert!(command.status().unwrap().success(), "{command:?}");
    };
    for key in ["token", "file"] {
        let generate = "genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out";
        step(&mut openssl(&format!("{generate} {key}.key")));
        step(&mut openssl(&format!(
            "req -x509 -key {key}.key -subj /CN={key} -out {key}.crt"
        )));
    }
    let mut token = Command::new("softhsm2-util");
    step(token.args([
        "--init-token",
        "--free",
        "--label",
        "t",
        "--pin",
        "1234",
        "--so-pin",
        "1234",
    ]));
    let mut import = Command::new("softhsm2-util");
    step(import.args([
        "--import",
        "token.key",
        "--token",
        "t",
        "--label",
        "tls",
        "--id",
        "01",
        "--pin",
        "1234",
    ]));
    let ports = [free_port(), free_port()];
    let keys = ["pkcs11:token=t;object=tls;type=private", "file.key"];
    let _servers: Vec<Server> = (ports.iter().zip(keys).zip(["token.crt", "file.crt"]))
        .map(|((port, key), certificate)| {
            let mut server = openssl(&format!(
                "s_server -accept {port} -www -cert {certificate} -key {key}"
            ));
            server
                .current_dir(dir.path())
                .env("SOFTHSM2_CONF", &softhsm);
            server.env("OPENSSL_CONF", dir.path().join("openssl.cnf"));
            Server(server.spawn().unwrap())
        })
        .collect();
    for port in ports {
        let listening = || std::net::TcpStream::connect(("127.0.0.1", port)).is_ok();
        let started = std::time::Instant::now();
        while !listening() {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "{port} never listened"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    let snapshot = Snapshot::take(&Snapshot::default()).unwrap();
    // The processes alone cannot tell them apart.
    for port in ports {
        assert!(snapshot.servers[&port].key_in_hardware, "{port}");
    }
    let mut probe = Probe::load().unwrap();
    probe.watch(&snapshot.libraries, &snapshot.modules);
    // The probe reports a handshake once data flows, so each client asks for a page.
    std::fs::write(dir.path().join("request"), "GET / HTTP/1.0\r\n\r\n").unwrap();
    for port in ports {
        let request = std::fs::File::open(dir.path().join("request")).unwrap();
        let mut client = openssl(&format!("s_client -connect 127.0.0.1:{port} -ign_eof"));
        assert!(client.stdin(request).status().unwrap().success());
    }

    let mut seen = std::collections::BTreeMap::new();
    while seen.len() < 2 {
        let events = tokio::time::timeout(Duration::from_secs(5), probe.events());
        let events = events.await.unwrap_or_else(|_| panic!("only saw {seen:?}"));
        for event in events.unwrap() {
            let port = event.local.port();
            match event.handshake {
                Some(served) if served.is_server && ports.contains(&port) => {
                    assert!(served.key_used);
                    seen.insert(port, served.key_in_module);
                }
                _ => {}
            }
        }
    }
    assert_eq!(seen, [(ports[0], true), (ports[1], false)].into());
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
