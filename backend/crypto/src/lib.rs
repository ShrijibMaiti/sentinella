//! Crypto for Sentinella, backed by `aws-lc-rs`: TLS providers, dual signatures and the
//! signed-scope check.

pub mod scope;
pub mod signing;

use rustls::crypto::{aws_lc_rs, CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::{NamedGroup, SignatureScheme};

/// X25519MLKEM768 first, classical groups as fallback for peers without PQC.
pub fn hybrid_provider() -> CryptoProvider {
    use aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};

    CryptoProvider {
        kx_groups: vec![X25519MLKEM768, X25519, SECP256R1, SECP384R1],
        ..aws_lc_rs::default_provider()
    }
}

/// TLS 1.3 with X25519MLKEM768 only, so a handshake cannot be downgraded to a classical key
/// exchange. Certificates may still be classical.
pub fn hybrid_only_provider() -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    provider
        .cipher_suites
        .retain(|suite| suite.tls13().is_some());
    provider
}

/// For links where Sentinella runs both ends: TLS 1.3 with X25519MLKEM768 and ML-DSA-65
/// certificates only. There is nothing classical to downgrade to.
pub fn pqc_only_provider() -> CryptoProvider {
    let mut provider = hybrid_only_provider();

    let mapping = provider.signature_verification_algorithms.mapping;
    let ml_dsa = mapping
        .iter()
        .position(|(scheme, _)| *scheme == SignatureScheme::ML_DSA_65)
        .expect("aws-lc-rs provider supports ML-DSA-65");
    provider.signature_verification_algorithms = WebPkiSupportedAlgorithms {
        all: mapping[ml_dsa].1,
        mapping: &mapping[ml_dsa..=ml_dsa],
    };
    provider
}

/// Makes [`pqc_only_provider`] the process default, which is the one tonic uses.
///
/// Panics if a weaker default is already installed, rather than letting the agent channel
/// silently run on it. TLS to other peers must pass its provider explicitly.
pub fn install_pqc_only() {
    let _ = pqc_only_provider().install_default();
    let installed = CryptoProvider::get_default().expect("a default was just installed");
    assert!(
        installed
            .kx_groups
            .iter()
            .all(|group| group.name() == NamedGroup::X25519MLKEM768),
        "another TLS provider was installed before the PQC-only one"
    );
}
