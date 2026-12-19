//! TLS crypto for Sentinella, backed by `aws-lc-rs`.

use rustls::crypto::{aws_lc_rs, CryptoProvider};

/// X25519MLKEM768 first, classical groups as fallback for peers without PQC.
pub fn hybrid_provider() -> CryptoProvider {
    use aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};

    CryptoProvider {
        kx_groups: vec![X25519MLKEM768, X25519, SECP256R1, SECP384R1],
        ..aws_lc_rs::default_provider()
    }
}
