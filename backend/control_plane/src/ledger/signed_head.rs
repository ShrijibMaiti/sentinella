//! Dual-signed Merkle tree heads.
//!
//! A tree head commits to one immutable prefix of the append-only ledger.
//! Its signature requires both Ed25519 and ML-DSA-65 verification.

use chrono::{DateTime, Utc};
use sentinella_crypto::signing::{PublicKey, SigningKey};
use sentinella_types::scope::DualSignature;

use super::merkle::{Hash, MerkleTree};

const DOMAIN: &[u8] = b"SENTINELLA_LEDGER_TREE_HEAD";
const VERSION: u8 = 1;

/// A Merkle root authenticated by both Ed25519 and ML-DSA-65.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTreeHead {
    pub tree_size: u64,
    pub root_hash: Hash,
    pub timestamp: DateTime<Utc>,
    pub signature: DualSignature,
}

impl SignedTreeHead {
    /// Signs the tree as it is now, empty or not, with the dedicated ledger signing key.
    pub fn sign(
        tree: &MerkleTree,
        timestamp: DateTime<Utc>,
        key: &SigningKey,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let tree_size = u64::try_from(tree.len())?;
        let root_hash = tree.root().ok_or("cannot sign an empty Merkle tree")?;

        let message = Self::message(tree_size, &root_hash, timestamp);
        let signature = key.sign(&message)?;

        Ok(Self {
            tree_size,
            root_hash,
            timestamp,
            signature,
        })
    }

    /// Verifies both signature components against the exact tree-head fields.
    pub fn verify(&self, key: &PublicKey) -> Result<(), aws_lc_rs::error::Unspecified> {
        let message = Self::message(self.tree_size, &self.root_hash, self.timestamp);
        key.verify(&message, &self.signature)
    }

    fn message(tree_size: u64, root_hash: &Hash, timestamp: DateTime<Utc>) -> Vec<u8> {
        let mut message = Vec::with_capacity(DOMAIN.len() + 1 + 8 + 32 + 8 + 4);

        message.extend_from_slice(DOMAIN);
        message.push(VERSION);
        message.extend_from_slice(&tree_size.to_be_bytes());
        message.extend_from_slice(root_hash);
        message.extend_from_slice(&timestamp.timestamp().to_be_bytes());
        message.extend_from_slice(&timestamp.timestamp_subsec_nanos().to_be_bytes());

        message
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn test_key() -> SigningKey {
        SigningKey::from_seed(&[7; SigningKey::SEED_LEN]).unwrap()
    }

    fn public_key(key: &SigningKey) -> PublicKey {
        PublicKey::from_bytes(key.public_key().as_bytes().to_vec()).unwrap()
    }

    fn test_tree() -> MerkleTree {
        let mut tree = MerkleTree::default();
        tree.append(b"first entry");
        tree.append(b"second entry");
        tree
    }

    fn test_timestamp() -> DateTime<Utc> {
        Utc.timestamp_opt(1_797_900_000, 123_456_789)
            .single()
            .unwrap()
    }

    #[test]
    fn signed_tree_head_verifies() {
        let key = test_key();
        let head = SignedTreeHead::sign(&test_tree(), test_timestamp(), &key).unwrap();

        assert_eq!(head.tree_size, 2);
        assert!(head.verify(&public_key(&key)).is_ok());
    }

    #[test]
    fn empty_tree_signs_with_size_zero() {
        let key = test_key();
        let head = SignedTreeHead::sign(&MerkleTree::default(), test_timestamp(), &key).unwrap();

        assert_eq!(head.tree_size, 0);
        assert!(head.verify(&public_key(&key)).is_ok());
    }

    #[test]
    fn wrong_public_key_is_rejected() {
        let key = test_key();
        let other = SigningKey::from_seed(&[8; SigningKey::SEED_LEN]).unwrap();
        let head = SignedTreeHead::sign(&test_tree(), test_timestamp(), &key).unwrap();

        assert!(head.verify(&public_key(&other)).is_err());
    }

    #[test]
    fn changed_tree_size_is_rejected() {
        let key = test_key();
        let mut head = SignedTreeHead::sign(&test_tree(), test_timestamp(), &key).unwrap();

        head.tree_size += 1;

        assert!(head.verify(&public_key(&key)).is_err());
    }

    #[test]
    fn changed_root_is_rejected() {
        let key = test_key();
        let mut head = SignedTreeHead::sign(&test_tree(), test_timestamp(), &key).unwrap();

        head.root_hash[0] ^= 1;

        assert!(head.verify(&public_key(&key)).is_err());
    }

    #[test]
    fn changed_timestamp_is_rejected() {
        let key = test_key();
        let mut head = SignedTreeHead::sign(&test_tree(), test_timestamp(), &key).unwrap();

        head.timestamp += chrono::Duration::seconds(1);

        assert!(head.verify(&public_key(&key)).is_err());
    }

    #[test]
    fn tampered_ed25519_signature_is_rejected() {
        let key = test_key();
        let mut head = SignedTreeHead::sign(&test_tree(), test_timestamp(), &key).unwrap();

        head.signature.ed25519[0] ^= 1;

        assert!(head.verify(&public_key(&key)).is_err());
    }

    #[test]
    fn tampered_ml_dsa_signature_is_rejected() {
        let key = test_key();
        let mut head = SignedTreeHead::sign(&test_tree(), test_timestamp(), &key).unwrap();

        head.signature.ml_dsa_65[0] ^= 1;

        assert!(head.verify(&public_key(&key)).is_err());
    }
}
