//! Inclusion proofs: given a leaf index and the tree size a head was signed at, produce the
//! audit path RFC 6962 defines — the minimal set of sibling hashes needed to recompute that
//! tree head's root starting only from the leaf's own hash. `verify_inclusion` is the
//! independent check: it takes a proof and recomputes the root itself, trusting nothing the
//! prover claims beyond the raw leaf data and the expected root.
//!
//! This format is load-bearing: the frontend's `verifyInclusion.js` must recompute the same
//! root byte-for-byte from the same inputs. Audit-path order matches RFC 6962's `PATH`
//! algorithm exactly — do not reorder it to "look cleaner" without updating the frontend too.

use crate::ledger::merkle::{
    largest_power_of_two_less_than, leaf_hash, node_hash, subtree_hash, Hash, MerkleTree,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InclusionProof {
    /// 0-based index of the leaf this proof is about.
    pub leaf_index: usize,
    /// The tree size the proof (and the root it reconstructs) is valid against.
    /// A signed tree head at this size is what a verifier checks the recomputed root against.
    pub tree_size: usize,
    /// Sibling hashes, in the order `verify_inclusion` must combine them in.
    pub audit_path: Vec<Hash>,
}

impl MerkleTree {
    /// Builds the proof that leaf `leaf_index` is included in the tree as it was at
    /// `tree_size`. `None` if the index or size is out of range, or the index falls at or
    /// beyond `tree_size` (a leaf cannot be proven against a tree head signed before it existed).
    pub fn prove(&self, leaf_index: usize, tree_size: usize) -> Option<InclusionProof> {
        if tree_size == 0 || tree_size > self.leaves().len() || leaf_index >= tree_size {
            return None;
        }
        let audit_path = audit_path(self.leaves(), leaf_index, tree_size);
        Some(InclusionProof {
            leaf_index,
            tree_size,
            audit_path,
        })
    }
}

/// RFC 6962's `PATH(m, D[n])` algorithm: recursively splits the leaf range at the same power-
/// of-two boundary `subtree_hash` uses, and collects the sibling subtree's hash at each level
/// the target leaf's side does not cover alone.
fn audit_path(leaves: &[Hash], leaf_index: usize, tree_size: usize) -> Vec<Hash> {
    let range = &leaves[..tree_size];
    path_within(range, leaf_index)
}

fn path_within(range: &[Hash], leaf_index: usize) -> Vec<Hash> {
    if range.len() == 1 {
        return Vec::new();
    }
    let split = largest_power_of_two_less_than(range.len());
    if leaf_index < split {
        let mut path = path_within(&range[..split], leaf_index);
        path.push(subtree_hash(&range[split..]));
        path
    } else {
        let mut path = path_within(&range[split..], leaf_index - split);
        path.push(subtree_hash(&range[..split]));
        path
    }
}

/// Recomputes the root from `leaf_data` and `proof.audit_path`, and checks it equals
/// `expected_root`. This is the whole trust boundary: it does not consult the tree at all —
/// only the leaf's own bytes, the proof's claimed path, and the root the verifier already
/// trusts (from a signed tree head). This is what `verifyInclusion.js` mirrors client-side.
pub fn verify_inclusion(leaf_data: &[u8], proof: &InclusionProof, expected_root: &Hash) -> bool {
    if proof.leaf_index >= proof.tree_size {
        return false;
    }
    let computed = recompute_root(
        leaf_hash(leaf_data),
        proof.leaf_index,
        proof.tree_size,
        &proof.audit_path,
    );
    computed == Some(*expected_root)
}

/// Walks the same split structure `path_within` used to build the path, but in reverse:
/// combines the leaf hash with each sibling in the path, inner-to-outer, until one hash
/// remains. Returns `None` if the path has the wrong number of entries for this leaf/size —
/// a malformed or truncated proof must not silently "verify" against a wrong root.
fn recompute_root(
    leaf: Hash,
    leaf_index: usize,
    tree_size: usize,
    audit_path: &[Hash],
) -> Option<Hash> {
    fn go(size: usize, index: usize, leaf: Hash, path: &[Hash]) -> Option<(Hash, usize)> {
        if size == 1 {
            return Some((leaf, 0));
        }
        let split = largest_power_of_two_less_than(size);
        if index < split {
            let (left, consumed) = go(split, index, leaf, path)?;
            let sibling = *path.get(consumed)?;
            Some((node_hash(&left, &sibling), consumed + 1))
        } else {
            let (right, consumed) = go(size - split, index - split, leaf, path)?;
            let sibling = *path.get(consumed)?;
            Some((node_hash(&sibling, &right), consumed + 1))
        }
    }

    let (root, consumed) = go(tree_size, leaf_index, leaf, audit_path)?;
    (consumed == audit_path.len()).then_some(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree_of(entries: &[&[u8]]) -> MerkleTree {
        let mut tree = MerkleTree::new();
        for entry in entries {
            tree.append(entry);
        }
        tree
    }

    #[test]
    fn single_leaf_tree_has_an_empty_path() {
        let tree = tree_of(&[b"only"]);
        let proof = tree.prove(0, 1).unwrap();
        assert!(proof.audit_path.is_empty());
        assert!(verify_inclusion(b"only", &proof, &tree.root().unwrap()));
    }

    #[test]
    fn every_leaf_in_a_non_power_of_two_tree_verifies() {
        let entries: Vec<&[u8]> = vec![b"a", b"b", b"c", b"d", b"e"];
        let tree = tree_of(&entries);
        let root = tree.root().unwrap();

        for (i, entry) in entries.iter().enumerate() {
            let proof = tree.prove(i, entries.len()).unwrap();
            assert!(
                verify_inclusion(entry, &proof, &root),
                "leaf {i} failed to verify"
            );
        }
    }

    #[test]
    fn proof_against_an_earlier_tree_size_still_verifies() {
        let tree = tree_of(&[b"a", b"b", b"c"]);
        let root_at_three = tree.root_at(3).unwrap();
        let mut tree = tree;
        tree.append(b"d");
        tree.append(b"e");

        let proof = tree.prove(1, 3).unwrap();
        assert!(verify_inclusion(b"b", &proof, &root_at_three));
    }

    #[test]
    fn tampered_leaf_data_fails_verification() {
        let tree = tree_of(&[b"a", b"b", b"c"]);
        let root = tree.root().unwrap();
        let proof = tree.prove(1, 3).unwrap();
        assert!(!verify_inclusion(b"not-b", &proof, &root));
    }

    #[test]
    fn tampered_audit_path_fails_verification() {
        let tree = tree_of(&[b"a", b"b", b"c"]);
        let root = tree.root().unwrap();
        let mut proof = tree.prove(1, 3).unwrap();
        proof.audit_path[0][0] ^= 1;
        assert!(!verify_inclusion(b"b", &proof, &root));
    }

    #[test]
    fn truncated_audit_path_fails_verification() {
        let tree = tree_of(&[b"a", b"b", b"c", b"d", b"e"]);
        let root = tree.root().unwrap();
        let mut proof = tree.prove(1, 5).unwrap();
        proof.audit_path.pop();
        assert!(!verify_inclusion(b"b", &proof, &root));
    }

    #[test]
    fn wrong_expected_root_fails_verification() {
        let tree_a = tree_of(&[b"a", b"b", b"c"]);
        let tree_b = tree_of(&[b"x", b"y", b"z"]);
        let proof = tree_a.prove(1, 3).unwrap();
        assert!(!verify_inclusion(b"b", &proof, &tree_b.root().unwrap()));
    }

    #[test]
    fn prove_rejects_out_of_range_requests() {
        let tree = tree_of(&[b"a", b"b"]);
        assert!(tree.prove(0, 0).is_none());
        assert!(tree.prove(5, 2).is_none());
        assert!(tree.prove(1, 0).is_none());
        assert!(tree.prove(1, 1).is_none());
    }
}
