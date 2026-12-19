use std::sync::Arc;

use rcgen::{
    CertificateParams, KeyPair, SignatureAlgorithm, PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_65,
};
use rustls::crypto::{aws_lc_rs::kx_group, CryptoProvider};
use rustls::{
    ClientConfig, ClientConnection, ConnectionCommon, Error, NamedGroup, RootCertStore,
    ServerConfig, ServerConnection,
};
use sentinella_crypto::{hybrid_provider, pqc_only_provider};

/// `read_tls` takes a few KB at a time, less than one ML-DSA certificate flight.
fn receive<D>(connection: &mut ConnectionCommon<D>, mut wire: &[u8]) -> Result<(), Error> {
    while !wire.is_empty() {
        connection.read_tls(&mut wire).unwrap();
        connection.process_new_packets()?;
    }
    Ok(())
}

/// Runs a full in-memory TLS handshake and returns the group both sides agreed on.
fn negotiate(
    client: CryptoProvider,
    server: CryptoProvider,
    certificate: &'static SignatureAlgorithm,
) -> Result<NamedGroup, Error> {
    let key = KeyPair::generate_for(certificate).unwrap();
    let cert = CertificateParams::new(["localhost".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();

    let client = ClientConfig::builder_with_provider(Arc::new(client))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(Arc::new(server))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            key.serialize_der().try_into().unwrap(),
        )?;

    let mut client = ClientConnection::new(Arc::new(client), "localhost".try_into().unwrap())?;
    let mut server = ServerConnection::new(Arc::new(server))?;

    while client.is_handshaking() || server.is_handshaking() {
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        receive(&mut server, &wire)?;

        let mut wire = Vec::new();
        server.write_tls(&mut wire).unwrap();
        receive(&mut client, &wire)?;
    }

    let group = client.negotiated_key_exchange_group().unwrap().name();
    assert_eq!(
        group,
        server.negotiated_key_exchange_group().unwrap().name()
    );
    Ok(group)
}

fn classical() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![kx_group::X25519],
        ..hybrid_provider()
    }
}

#[test]
fn hybrid_is_preferred_with_classical_fallback() {
    let group = |client, server| negotiate(client, server, &PKCS_ECDSA_P256_SHA256).unwrap();
    assert_eq!(
        group(hybrid_provider(), hybrid_provider()),
        NamedGroup::X25519MLKEM768
    );
    assert_eq!(group(hybrid_provider(), classical()), NamedGroup::X25519);
    assert_eq!(group(classical(), hybrid_provider()), NamedGroup::X25519);
}

#[test]
fn pqc_only_refuses_anything_classical() {
    let group = |client, server| negotiate(client, server, &PKCS_ML_DSA_65);
    assert_eq!(
        group(pqc_only_provider(), pqc_only_provider()),
        Ok(NamedGroup::X25519MLKEM768)
    );
    assert!(group(classical(), pqc_only_provider()).is_err());
    assert!(group(pqc_only_provider(), classical()).is_err());
    // Hybrid key exchange, but a classical certificate.
    assert!(negotiate(
        pqc_only_provider(),
        hybrid_provider(),
        &PKCS_ECDSA_P256_SHA256
    )
    .is_err());
}
