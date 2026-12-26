//! Append-only Merkle tree over opaque leaf bytes, built the way RFC 6962 (Certificate
//! Transparency) does it: a leaf hash is `SHA256(0x00 || data)`, an internal node hash is
//! `SHA256(0x01 || left || right)`. This prefix distinguishes leaf hashes from node hashes,
//! which is what stops a second-preimage attack where an internal node is presented as a leaf.
//!
//! The tree only ever grows. Earlier leaves' hashes never change when a new leaf is appended,
//! so a tree head signed at size N stays valid forever — an audit does not need the tree's
//! current size to check a proof made against an older one. `proof.rs` builds on this.

use aws_lc_rs::digest::{digest, SHA256};

pub const HASH_LEN: usize = 32;
pub type Hash = [u8; HASH_LEN];

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

pub(crate) fn leaf_hash(data: &[u8]) -> Hash {
    let mut input = Vec::with_capacity(1 + data.len());
    input.push(LEAF_PREFIX);
    input.extend_from_slice(data);
    hash_bytes(&input)
}

pub(crate) fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut input = Vec::with_capacity(1 + HASH_LEN * 2);
    input.push(NODE_PREFIX);
    input.extend_from_slice(left);
    input.extend_from_slice(right);
    hash_bytes(&input)
}

fn hash_bytes(input: &[u8]) -> Hash {
    let digest = digest(&SHA256, input);
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(digest.as_ref());
    out
}

/// An append-only Merkle tree. Stores each leaf's hash (not the raw data — callers keep the
/// data itself elsewhere, e.g. in Postgres, and only need this tree for hashes and proofs), and
/// the hash of every complete subtree, so that a root or a proof costs a few dozen hashes at any
/// size rather than one per leaf.
#[derive(Debug, Clone, Default)]
pub struct MerkleTree {
    /// `levels[k][i]` is the hash of leaves `i * 2^k .. (i + 1) * 2^k`; level 0 is the leaves.
    levels: Vec<Vec<Hash>>,
}

impl MerkleTree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Hashes and appends one leaf. Returns its index (0-based, in insertion order) —
    /// this is the `id` that `/api/ledger/:id/proof` will take.
    pub fn append(&mut self, data: &[u8]) -> usize {
        if self.levels.is_empty() {
            self.levels.push(Vec::new());
        }
        self.levels[0].push(leaf_hash(data));
        let mut level = 0;
        while self.levels[level].len().is_multiple_of(2) {
            let nodes = &self.levels[level];
            let parent = node_hash(&nodes[nodes.len() - 2], &nodes[nodes.len() - 1]);
            if self.levels.len() == level + 1 {
                self.levels.push(Vec::new());
            }
            self.levels[level + 1].push(parent);
            level += 1;
        }
        self.len() - 1
    }

    /// Drops every leaf from `size` on, as if they had never been appended.
    pub fn truncate(&mut self, size: usize) {
        for (level, nodes) in self.levels.iter_mut().enumerate() {
            nodes.truncate(size >> level);
        }
    }

    pub fn len(&self) -> usize {
        self.levels.first().map_or(0, Vec::len)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// RFC 6962's `MTH` over leaves `start .. start + len`, from the stored subtrees. In the
    /// ranges `MTH` and `PATH` split a tree into, the left part is always a stored subtree.
    pub(crate) fn range_hash(&self, start: usize, len: usize) -> Hash {
        debug_assert!(len > 0 && start + len <= self.len());
        if len.is_power_of_two() && start.is_multiple_of(len) {
            return self.levels[len.trailing_zeros() as usize][start / len];
        }
        let split = largest_power_of_two_less_than(len);
        node_hash(
            &self.range_hash(start, split),
            &self.range_hash(start + split, len - split),
        )
    }

    /// The root hash over the first `size` leaves, `None` if `size` exceeds the tree's length.
    /// The empty tree's root is `SHA256()` of no input, as RFC 6962 defines it, so an empty
    /// ledger still has a head to sign.
    pub fn root_at(&self, size: usize) -> Option<Hash> {
        match size {
            0 => Some(hash_bytes(&[])),
            size if size <= self.len() => Some(self.range_hash(0, size)),
            _ => None,
        }
    }

    /// The root hash over every leaf appended so far.
    pub fn root(&self) -> Option<Hash> {
        self.root_at(self.len())
    }
}

/// RFC 6962's `MTH` function: splits the leaves at the largest power of two strictly less
/// than the count, hashes each half recursively, and combines them. A single leaf's subtree
/// hash is just its own (already-prefixed) leaf hash, not re-hashed again. The reference
/// `MerkleTree::range_hash` is checked against.
#[cfg(test)]
pub(crate) fn subtree_hash(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => unreachable!("subtree_hash is never called on an empty slice"),
        1 => leaves[0],
        n => {
            let split = largest_power_of_two_less_than(n);
            let left = subtree_hash(&leaves[..split]);
            let right = subtree_hash(&leaves[split..]);
            node_hash(&left, &right)
        }
    }
}

pub(crate) fn largest_power_of_two_less_than(n: usize) -> usize {
    let mut power = 1;
    while power * 2 < n {
        power *= 2;
    }
    power
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_tree_root_is_the_hash_of_nothing() {
        let tree = MerkleTree::new();
        assert_eq!(
            tree.root().map(hex::encode).as_deref(),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
    }

    #[test]
    fn single_leaf_root_is_its_leaf_hash() {
        let mut tree = MerkleTree::new();
        tree.append(b"first entry");
        assert_eq!(tree.root(), Some(leaf_hash(b"first entry")));
    }

    #[test]
    fn appending_changes_the_root() {
        let mut tree = MerkleTree::new();
        tree.append(b"a");
        let root_after_one = tree.root().unwrap();
        tree.append(b"b");
        let root_after_two = tree.root().unwrap();
        assert_ne!(root_after_one, root_after_two);
    }

    #[test]
    fn append_is_deterministic_for_the_same_data() {
        let mut tree_a = MerkleTree::new();
        let mut tree_b = MerkleTree::new();
        for entry in [b"x".as_slice(), b"y".as_slice(), b"z".as_slice()] {
            tree_a.append(entry);
            tree_b.append(entry);
        }
        assert_eq!(tree_a.root(), tree_b.root());
    }

    #[test]
    fn earlier_roots_stay_valid_after_appending_more() {
        // This is the property the whole ledger depends on: a tree head signed at size 3
        // must still verify later, even once the tree has grown to size 5.
        let mut tree = MerkleTree::new();
        for entry in [b"a".as_slice(), b"b".as_slice(), b"c".as_slice()] {
            tree.append(entry);
        }
        let root_at_three = tree.root_at(3).unwrap();

        tree.append(b"d");
        tree.append(b"e");

        assert_eq!(tree.root_at(3), Some(root_at_three));
        assert_ne!(tree.root_at(5), Some(root_at_three));
    }

    #[test]
    fn root_at_rejects_out_of_range_sizes() {
        let mut tree = MerkleTree::new();
        tree.append(b"a");
        assert_eq!(tree.root_at(2), None);
    }

    #[test]
    fn a_leaf_cannot_be_mistaken_for_an_internal_node() {
        // If leaf and node hashes used the same prefix (or none), an attacker could craft
        // data whose leaf hash collides with some internal node's hash. The prefix byte is
        // what prevents that — check it's actually different for the "same length" case.
        let two_leaves_combined = node_hash(&leaf_hash(b"a"), &leaf_hash(b"b"));
        let crafted_as_one_leaf = leaf_hash(&two_leaves_combined);
        assert_ne!(two_leaves_combined, crafted_as_one_leaf);
    }

    #[test]
    fn stored_subtrees_give_the_roots_of_every_size() {
        let mut tree = MerkleTree::new();
        let mut leaves = Vec::new();
        for i in 0..70u32 {
            tree.append(&i.to_be_bytes());
            leaves.push(leaf_hash(&i.to_be_bytes()));
            for size in 1..=leaves.len() {
                assert_eq!(tree.root_at(size), Some(subtree_hash(&leaves[..size])));
            }
        }
    }

    #[test]
    fn truncating_undoes_appends() {
        let mut tree = MerkleTree::new();
        for i in 0..13u32 {
            tree.append(&i.to_be_bytes());
        }
        let (root, len) = (tree.root(), tree.len());
        for i in 13..40u32 {
            tree.append(&i.to_be_bytes());
        }
        tree.truncate(len);
        assert_eq!((tree.root(), tree.len()), (root, len));
        tree.append(&13u32.to_be_bytes());
        let mut fresh = MerkleTree::new();
        for i in 0..14u32 {
            fresh.append(&i.to_be_bytes());
        }
        assert_eq!(tree.root(), fresh.root());
    }

    #[test]
    fn tree_order_matters() {
        let mut tree_ab = MerkleTree::new();
        tree_ab.append(b"a");
        tree_ab.append(b"b");

        let mut tree_ba = MerkleTree::new();
        tree_ba.append(b"b");
        tree_ba.append(b"a");

        assert_ne!(tree_ab.root(), tree_ba.root());
    }
}
