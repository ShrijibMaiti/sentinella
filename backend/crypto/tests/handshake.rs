use std::sync::Arc;

use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
use rustls::crypto::{aws_lc_rs::kx_group, CryptoProvider};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
};
use sentinella_crypto::hybrid_provider;

/// Runs a full in-memory TLS handshake and returns the group both sides agreed on.
fn negotiate(client: CryptoProvider, server: CryptoProvider) -> NamedGroup {
    let cert = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();

    let client = ClientConfig::builder_with_provider(Arc::new(client))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(Arc::new(server))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            cert.signing_key.serialize_der().try_into().unwrap(),
        )
        .unwrap();

    let mut client =
        ClientConnection::new(Arc::new(client), "localhost".try_into().unwrap()).unwrap();
    let mut server = ServerConnection::new(Arc::new(server)).unwrap();

    while client.is_handshaking() || server.is_handshaking() {
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        server.read_tls(&mut wire.as_slice()).unwrap();
        server.process_new_packets().unwrap();

        let mut wire = Vec::new();
        server.write_tls(&mut wire).unwrap();
        client.read_tls(&mut wire.as_slice()).unwrap();
        client.process_new_packets().unwrap();
    }

    let group = client.negotiated_key_exchange_group().unwrap().name();
    assert_eq!(
        group,
        server.negotiated_key_exchange_group().unwrap().name()
    );
    group
}

#[test]
fn negotiates_hybrid_when_both_sides_support_it() {
    assert_eq!(
        negotiate(hybrid_provider(), hybrid_provider()),
        NamedGroup::X25519MLKEM768
    );
}

#[test]
fn falls_back_when_the_peer_is_classical() {
    let classical = || CryptoProvider {
        kx_groups: vec![kx_group::X25519],
        ..hybrid_provider()
    };
    assert_eq!(
        negotiate(hybrid_provider(), classical()),
        NamedGroup::X25519
    );
    assert_eq!(
        negotiate(classical(), hybrid_provider()),
        NamedGroup::X25519
    );
}

/// `DualSignature` in the shared contracts depends on this algorithm being available.
#[test]
fn ml_dsa_65_signs_and_rejects_tampering() {
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let mut signature = vec![0; ML_DSA_65_SIGNING.signature_len()];
    let len = key.sign(b"scope", &mut signature).unwrap();
    let public = UnparsedPublicKey::new(&ML_DSA_65, key.public_key().as_ref());
    assert!(public.verify(b"scope", &signature[..len]).is_ok());
    assert!(public.verify(b"scopf", &signature[..len]).is_err());
}
