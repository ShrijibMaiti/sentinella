use std::collections::HashMap;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use gateway::ledger_store::{LedgerPageData, LedgerStore};
use gateway::routes::ledger::{
    InclusionProof as ApiInclusionProof, LedgerEntry, TreeHead, WireDualSignature,
};
use sentinella_crypto::signing::{PublicKey, SigningKey};
use uuid::Uuid;

use crate::ledger::{merkle::MerkleTree, proof::InclusionProof, signed_head::SignedTreeHead};

const PAGE_SIZE: usize = 50;

struct StoredEntry {
    id: Uuid,
    remediation_id: Uuid,
    recorded_at: DateTime<Utc>,
}

struct LedgerState {
    tree: MerkleTree,
    entries: Vec<StoredEntry>,
    indices: HashMap<Uuid, usize>,
}

/// In-memory transparency ledger.
///
/// Callers supply canonical leaf bytes. The service does not define
/// remediation-event serialization or alter the shared cryptographic format.
pub struct LedgerService {
    key: SigningKey,
    public_key: PublicKey,
    state: Mutex<LedgerState>,
}

impl LedgerService {
    pub fn new(key: SigningKey) -> Self {
        let public_key = key.public_key();

        Self {
            key,
            public_key,
            state: Mutex::new(LedgerState {
                tree: MerkleTree::new(),
                entries: Vec::new(),
                indices: HashMap::new(),
            }),
        }
    }

    pub fn public_key(&self) -> PublicKey {
        self.public_key.clone()
    }

    /// Appends an already-canonicalized leaf.
    /// Duplicate entry IDs are rejected.
    pub fn append(
        &self,
        id: Uuid,
        remediation_id: Uuid,
        recorded_at: DateTime<Utc>,
        leaf_data: &[u8],
    ) -> Result<u64, &'static str> {
        let mut state = self.state.lock().map_err(|_| "ledger lock poisoned")?;

        if state.indices.contains_key(&id) {
            return Err("duplicate ledger entry ID");
        }

        let index = state.tree.append(leaf_data);
        let index_u64 = u64::try_from(index).map_err(|_| "ledger index overflow")?;

        state.entries.push(StoredEntry {
            id,
            remediation_id,
            recorded_at,
        });
        state.indices.insert(id, index);

        Ok(index_u64)
    }

    fn api_proof(proof: InclusionProof) -> Option<ApiInclusionProof> {
        Some(ApiInclusionProof {
            leaf_index: u64::try_from(proof.leaf_index).ok()?,
            tree_size: u64::try_from(proof.tree_size).ok()?,
            audit_path: proof.audit_path.iter().map(hex::encode).collect(),
        })
    }
}

impl LedgerStore for LedgerService {
    fn page(&self, cursor: Option<&str>) -> Option<LedgerPageData> {
        let state = self.state.lock().ok()?;
        let total = state.entries.len();

        if total == 0 {
            return None;
        }

        // The cursor is an opaque decimal offset. Invalid cursors are rejected.
        let start = match cursor {
            Some(value) => value.parse::<usize>().ok()?,
            None => 0,
        };

        if start >= total {
            return None;
        }

        let end = start.saturating_add(PAGE_SIZE).min(total);

        let timestamp = Utc::now();
        let signed_head = SignedTreeHead::sign(&state.tree, timestamp, &self.key).ok()?;

        let tree_head = TreeHead {
            tree_size: signed_head.tree_size,
            root_hash: hex::encode(signed_head.root_hash),
            timestamp: signed_head.timestamp,
            signature: WireDualSignature::from(&signed_head.signature),
        };

        let items = state.entries[start..end]
            .iter()
            .enumerate()
            .map(|(offset, entry)| {
                let index = start + offset;
                LedgerEntry {
                    id: entry.id,
                    leaf_index: index as u64,
                    remediation_id: entry.remediation_id,
                    recorded_at: entry.recorded_at,
                    leaf_hash: hex::encode(state.tree.leaves()[index]),
                }
            })
            .collect();

        Some(LedgerPageData {
            items,
            tree_head,
            next_cursor: (end < total).then(|| end.to_string()),
        })
    }

    fn proof(&self, id: Uuid) -> Option<ApiInclusionProof> {
        let state = self.state.lock().ok()?;
        let index = *state.indices.get(&id)?;
        let proof = state.tree.prove(index, state.tree.len())?;

        Self::api_proof(proof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service() -> LedgerService {
        let key = SigningKey::from_seed(&[7; SigningKey::SEED_LEN])
            .expect("test signing seed should be valid");
        LedgerService::new(key)
    }

    #[test]
    fn append_assigns_sequential_indices() {
        let ledger = service();

        let first = ledger
            .append(Uuid::new_v4(), Uuid::new_v4(), Utc::now(), b"leaf-1")
            .unwrap();
        let second = ledger
            .append(Uuid::new_v4(), Uuid::new_v4(), Utc::now(), b"leaf-2")
            .unwrap();

        assert_eq!(first, 0);
        assert_eq!(second, 1);

        let page = ledger.page(None).unwrap();
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.tree_head.tree_size, 2);
        assert_eq!(page.items[0].leaf_index, 0);
        assert_eq!(page.items[1].leaf_index, 1);
    }

    #[test]
    fn duplicate_entry_id_is_rejected_without_mutating_ledger() {
        let ledger = service();
        let id = Uuid::new_v4();

        ledger
            .append(id, Uuid::new_v4(), Utc::now(), b"original")
            .unwrap();

        let result = ledger.append(id, Uuid::new_v4(), Utc::now(), b"duplicate");

        assert_eq!(result, Err("duplicate ledger entry ID"));

        let page = ledger.page(None).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.tree_head.tree_size, 1);
    }

    #[test]
    fn pagination_returns_next_cursor_and_remaining_entries() {
        let ledger = service();

        for _ in 0..51 {
            ledger
                .append(Uuid::new_v4(), Uuid::new_v4(), Utc::now(), b"leaf")
                .unwrap();
        }

        let first_page = ledger.page(None).unwrap();
        assert_eq!(first_page.items.len(), PAGE_SIZE);
        assert_eq!(first_page.next_cursor.as_deref(), Some("50"));
        assert_eq!(first_page.tree_head.tree_size, 51);

        let second_page = ledger.page(Some("50")).unwrap();
        assert_eq!(second_page.items.len(), 1);
        assert!(second_page.next_cursor.is_none());
        assert_eq!(second_page.items[0].leaf_index, 50);
    }

    #[test]
    fn invalid_and_out_of_range_cursors_are_rejected() {
        let ledger = service();
        ledger
            .append(Uuid::new_v4(), Uuid::new_v4(), Utc::now(), b"leaf")
            .unwrap();

        assert!(ledger.page(Some("invalid")).is_none());
        assert!(ledger.page(Some("1")).is_none());
    }

    #[test]
    fn empty_ledger_and_missing_proof_return_none() {
        let ledger = service();

        assert!(ledger.page(None).is_none());
        assert!(ledger.proof(Uuid::new_v4()).is_none());
    }

    #[test]
    fn inclusion_proof_contains_expected_index_and_tree_size() {
        let ledger = service();
        let ids = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];

        for (index, id) in ids.iter().enumerate() {
            ledger
                .append(
                    *id,
                    Uuid::new_v4(),
                    Utc::now(),
                    format!("leaf-{index}").as_bytes(),
                )
                .unwrap();
        }

        let proof = ledger.proof(ids[1]).unwrap();

        assert_eq!(proof.leaf_index, 1);
        assert_eq!(proof.tree_size, 3);
        assert!(!proof.audit_path.is_empty());
    }
}
