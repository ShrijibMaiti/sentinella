//! Probes the real servers in `docker/testbed`. Start them, then run:
//! `cargo test -p sentinella-agent --test testbed -- --ignored`

use sentinella_agent::discovery::{active_probe::Target, Crypto};

fn probe(port: u16, name: &str) -> Vec<String> {
    let target = Target {
        address: ([127, 0, 0, 1], port).into(),
        name,
        allowed: &|| true,
    };
    let (found, result) = target.probe();
    result.unwrap();
    let describe = |c: &Crypto| {
        format!(
            "{} {} {}",
            c.usage,
            c.primitive,
            c.parameter.as_deref().unwrap_or("-")
        )
    };
    found.iter().map(describe).collect()
}

#[test]
#[ignore = "needs the Docker testbed"]
fn finds_exactly_what_each_server_accepts() {
    assert_eq!(
        probe(8443, "nginx-rsa2048.testbed.test"),
        [
            "key_exchange rsa 2048",
            "signature rsa 2048",
            "key_exchange ecdh P-256",
            "key_exchange x25519 -"
        ]
    );
    assert_eq!(
        probe(8444, "java-jks.testbed.test"),
        [
            "key_exchange dh 2048",
            "key_exchange dh 3072",
            "key_exchange dh 4096",
            "key_exchange dh 6144",
            "key_exchange dh 8192",
            "key_exchange ecdh P-256",
            "key_exchange ecdh P-384",
            "key_exchange ecdh P-521",
            "key_exchange ecdh X448",
            "signature ecdsa P-384",
            "key_exchange x25519 -",
        ]
    );
    assert_eq!(
        probe(8445, "go-static.testbed.test"),
        [
            "key_exchange ecdh P-256",
            "signature ecdsa P-256",
            "key_exchange x25519 -"
        ]
    );
    assert_eq!(
        probe(8446, "mbedtls-iot.testbed.test"),
        ["key_exchange ecdh P-256", "signature ecdsa P-256"]
    );
    assert_eq!(
        probe(8447, "softhsm.testbed.test"),
        [
            "key_exchange rsa 3072",
            "signature rsa 3072",
            "key_exchange dh 3072",
            "key_exchange ecdh P-256",
            "key_exchange x25519 -",
        ]
    );
}
