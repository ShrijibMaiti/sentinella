//! Ed25519 + ML-DSA-65 signatures. Use a separate key for each purpose (scope, ledger):
//! the signed bytes carry no context, so a shared key would make them interchangeable.

use aws_lc_rs::error::Unspecified;
use aws_lc_rs::signature::{
    Ed25519KeyPair, KeyPair, PqdsaKeyPair, UnparsedPublicKey, ED25519, ML_DSA_65, ML_DSA_65_SIGNING,
};
use sentinella_types::scope::DualSignature;

/// The raw Ed25519 public key comes first in a `PublicKey`; the ML-DSA-65 key follows.
pub const ED25519_LEN: usize = 32;
const ML_DSA_65_LEN: usize = 1952;

pub struct SigningKey {
    ed25519: Ed25519KeyPair,
    ml_dsa_65: PqdsaKeyPair,
}

impl SigningKey {
    /// 32 bytes for Ed25519, then 32 for ML-DSA-65.
    pub const SEED_LEN: usize = 64;

    pub fn generate_seed() -> Result<[u8; Self::SEED_LEN], Unspecified> {
        let mut seed = [0; Self::SEED_LEN];
        aws_lc_rs::rand::fill(&mut seed)?;
        Ok(seed)
    }

    pub fn from_seed(seed: &[u8]) -> Result<Self, Unspecified> {
        if seed.len() != Self::SEED_LEN {
            return Err(Unspecified);
        }
        let (ed25519, ml_dsa_65) = seed.split_at(32);
        Ok(Self {
            ed25519: Ed25519KeyPair::from_seed_unchecked(ed25519)?,
            ml_dsa_65: PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, ml_dsa_65)?,
        })
    }

    pub fn public_key(&self) -> PublicKey {
        let mut bytes = self.ed25519.public_key().as_ref().to_vec();
        bytes.extend_from_slice(self.ml_dsa_65.public_key().as_ref());
        PublicKey(bytes)
    }

    pub fn sign(&self, message: &[u8]) -> Result<DualSignature, Unspecified> {
        let mut ml_dsa_65 = vec![0; ML_DSA_65_SIGNING.signature_len()];
        let len = self.ml_dsa_65.sign(message, &mut ml_dsa_65)?;
        ml_dsa_65.truncate(len);
        Ok(DualSignature {
            ed25519: self.ed25519.sign(message).as_ref().to_vec(),
            ml_dsa_65,
        })
    }
}

/// Raw Ed25519 key followed by the raw ML-DSA-65 key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, Unspecified> {
        if bytes.len() == ED25519_LEN + ML_DSA_65_LEN {
            Ok(Self(bytes))
        } else {
            Err(Unspecified)
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Succeeds only if both signatures are valid.
    pub fn verify(&self, message: &[u8], signature: &DualSignature) -> Result<(), Unspecified> {
        let (ed25519, ml_dsa_65) = self.0.split_at(ED25519_LEN);
        UnparsedPublicKey::new(&ED25519, ed25519).verify(message, &signature.ed25519)?;
        UnparsedPublicKey::new(&ML_DSA_65, ml_dsa_65).verify(message, &signature.ml_dsa_65)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_signatures_are_required() {
        let key = SigningKey::from_seed(&SigningKey::generate_seed().unwrap()).unwrap();
        let other = SigningKey::from_seed(&SigningKey::generate_seed().unwrap()).unwrap();
        let public = PublicKey::from_bytes(key.public_key().as_bytes().to_vec()).unwrap();
        let good = key.sign(b"scope").unwrap();
        let bad = other.sign(b"scope").unwrap();

        assert!(public.verify(b"scope", &good).is_ok());
        assert!(public.verify(b"scopf", &good).is_err());
        let forged_ed25519 = DualSignature {
            ed25519: bad.ed25519,
            ..good.clone()
        };
        assert!(public.verify(b"scope", &forged_ed25519).is_err());
        let forged_ml_dsa = DualSignature {
            ml_dsa_65: bad.ml_dsa_65,
            ..good
        };
        assert!(public.verify(b"scope", &forged_ml_dsa).is_err());
        assert!(PublicKey::from_bytes(vec![0; 32]).is_err());
    }
}
