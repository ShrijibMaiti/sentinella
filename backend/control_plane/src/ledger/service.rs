//! The transparency ledger: an append-only Merkle tree whose leaves live in Postgres
//! (`ledger_entries`), with a tree head signed by both Ed25519 and ML-DSA-65 after every append.
//! Each leaf is the exact JSON bytes of one `MigrationEvent`.

use std::collections::HashMap;
use std::error::Error;
use std::sync::{Mutex, MutexGuard, PoisonError};

use chrono::{DateTime, SubsecRound, Utc};
use gateway::ledger_store::{LedgerError, LedgerStore};
use gateway::routes::ledger::{InclusionProof, LedgerEntry, LedgerPage, LedgerPublicKey, TreeHead};
use sentinella_crypto::signing::{SigningKey, ED25519_LEN};
use sentinella_types::event::MigrationEvent;
use sqlx::PgPool;
use uuid::Uuid;

use super::{merkle::MerkleTree, signed_head::SignedTreeHead};

type BoxError = Box<dyn Error + Send + Sync>;

const PAGE_SIZE: usize = 50;

struct Ledger {
    tree: MerkleTree,
    entries: Vec<LedgerEntry>,
    by_id: HashMap<Uuid, usize>,
    /// Always signed over `tree` as it is now.
    head: TreeHead,
}

pub struct LedgerService {
    key: SigningKey,
    pool: PgPool,
    /// Held across a whole append, so indices are dense and in order.
    appending: tokio::sync::Mutex<()>,
    ledger: Mutex<Ledger>,
}

fn sign(tree: &MerkleTree, key: &SigningKey) -> Result<TreeHead, BoxError> {
    let head = SignedTreeHead::sign(tree, Utc::now(), key).map_err(|error| error.to_string())?;
    Ok(TreeHead {
        tree_size: head.tree_size,
        root_hash: hex::encode(head.root_hash),
        timestamp_unix: head.timestamp.timestamp(),
        timestamp_nanos: head.timestamp.timestamp_subsec_nanos(),
        signature: (&head.signature).into(),
    })
}

impl LedgerService {
    /// Rebuilds the tree from every stored entry and signs a head over it.
    pub async fn open(pool: PgPool, key: SigningKey) -> Result<Self, BoxError> {
        let rows: Vec<(i64, Uuid, Vec<u8>, DateTime<Utc>)> =
            sqlx::query_as("SELECT idx, id, leaf, recorded_at FROM ledger_entries ORDER BY idx")
                .fetch_all(&pool)
                .await?;

        let mut tree = MerkleTree::new();
        let mut entries = Vec::with_capacity(rows.len());
        let mut by_id = HashMap::with_capacity(rows.len());
        for (idx, id, leaf, recorded_at) in rows {
            // A gap means rows went missing behind the ledger's back: refuse to serve a tree
            // that hides it.
            if usize::try_from(idx).ok() != Some(entries.len()) {
                return Err(format!("ledger_entries: entry {} is missing", entries.len()).into());
            }
            let event = serde_json::from_slice(&leaf)
                .map_err(|error| format!("ledger_entries: entry {idx} is not an event: {error}"))?;
            tree.append(&leaf);
            by_id.insert(id, entries.len());
            entries.push(LedgerEntry {
                id,
                index: entries.len() as u64,
                leaf: hex::encode(&leaf),
                event,
                recorded_at,
            });
        }

        let head = sign(&tree, &key)?;
        Ok(Self {
            key,
            pool,
            appending: tokio::sync::Mutex::new(()),
            ledger: Mutex::new(Ledger {
                tree,
                entries,
                by_id,
                head,
            }),
        })
    }

    fn ledger(&self) -> MutexGuard<'_, Ledger> {
        // Every change under this lock is a few assignments that cannot panic halfway.
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records one event as entry `id` and returns its index, once it is stored and covered by a
    /// new signed tree head. If storing fails, nothing changes. An `id` already recorded is not
    /// recorded again.
    pub async fn append(&self, id: Uuid, event: &MigrationEvent) -> Result<u64, BoxError> {
        let _appending = self.appending.lock().await;
        if let Some(&index) = self.ledger().by_id.get(&id) {
            return Ok(index as u64);
        }
        let leaf = serde_json::to_vec(event)?;

        // The leaf joins the tree now, so the new head can be signed without copying the tree.
        // Proofs are made at the served head's size, so no reader sees it until it is stored.
        let (index, head) = {
            let mut ledger = self.ledger();
            let index = ledger.entries.len();
            ledger.tree.append(&leaf);
            match sign(&ledger.tree, &self.key) {
                Ok(head) => (index, head),
                Err(error) => {
                    ledger.tree.truncate(index);
                    return Err(error);
                }
            }
        };

        // Postgres keeps microseconds; trim now so the time served matches the time stored.
        let recorded_at = Utc::now().trunc_subsecs(6);
        let stored = sqlx::query(
            "INSERT INTO ledger_entries (idx, id, leaf, recorded_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(i64::try_from(index)?)
        .bind(id)
        .bind(&leaf)
        .bind(recorded_at)
        .execute(&self.pool)
        .await;
        if let Err(error) = stored {
            self.ledger().tree.truncate(index);
            return Err(error.into());
        }

        let mut ledger = self.ledger();
        ledger.by_id.insert(id, index);
        ledger.entries.push(LedgerEntry {
            id,
            index: index as u64,
            leaf: hex::encode(&leaf),
            event: event.clone(),
            recorded_at,
        });
        ledger.head = head;
        Ok(index as u64)
    }
}

impl LedgerStore for LedgerService {
    fn page(&self, cursor: Option<u64>) -> Result<LedgerPage, LedgerError> {
        let ledger = self.ledger();
        let total = ledger.entries.len();
        let start = match cursor {
            None => 0,
            Some(cursor) => usize::try_from(cursor)
                .ok()
                .filter(|&cursor| cursor < total)
                .ok_or(LedgerError::BadCursor)?,
        };
        let end = (start + PAGE_SIZE).min(total);
        Ok(LedgerPage {
            items: ledger.entries[start..end].to_vec(),
            tree_head: ledger.head.clone(),
            next_cursor: (end < total).then(|| end.to_string()),
        })
    }

    fn proof(&self, id: Uuid) -> Result<InclusionProof, LedgerError> {
        let ledger = self.ledger();
        let &index = ledger.by_id.get(&id).ok_or(LedgerError::NotFound)?;
        let proof = ledger
            .tree
            .prove(
                index,
                usize::try_from(ledger.head.tree_size).unwrap_or(usize::MAX),
            )
            .ok_or(LedgerError::NotFound)?;
        Ok(InclusionProof {
            leaf_index: index as u64,
            tree_size: proof.tree_size as u64,
            leaf: ledger.entries[index].leaf.clone(),
            audit_path: proof.audit_path.iter().map(hex::encode).collect(),
            tree_head: ledger.head.clone(),
        })
    }

    fn public_key(&self) -> Result<LedgerPublicKey, LedgerError> {
        let key = self.key.public_key();
        let (ed25519, ml_dsa_65) = key.as_bytes().split_at(ED25519_LEN);
        Ok(LedgerPublicKey {
            ed25519: hex::encode(ed25519),
            ml_dsa_65: hex::encode(ml_dsa_65),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::merkle::Hash;
    use crate::ledger::proof::{self, verify_inclusion};
    use chrono::TimeZone;
    use sentinella_crypto::signing::PublicKey;
    use sentinella_types::remediation::State;
    use sentinella_types::scope::DualSignature;

    fn key() -> SigningKey {
        SigningKey::from_seed(&[7; SigningKey::SEED_LEN]).unwrap()
    }

    fn event(to: State) -> MigrationEvent {
        MigrationEvent {
            remediation_id: Uuid::new_v4(),
            service_id: Uuid::new_v4(),
            from: State::Discovered,
            to,
            non_downgradable: false,
            actor: "sneha".into(),
            success: true,
            at: Utc::now(),
        }
    }

    fn hash(hex_text: &str) -> Hash {
        hex::decode(hex_text).unwrap().try_into().unwrap()
    }

    /// Checks a served tree head exactly as a client would: from its JSON fields and the served
    /// public key alone.
    fn assert_head_verifies(head: &TreeHead, key: &LedgerPublicKey) {
        let mut public = hex::decode(&key.ed25519).unwrap();
        public.extend(hex::decode(&key.ml_dsa_65).unwrap());
        let signed = SignedTreeHead {
            tree_size: head.tree_size,
            root_hash: hash(&head.root_hash),
            timestamp: Utc
                .timestamp_opt(head.timestamp_unix, head.timestamp_nanos)
                .unwrap(),
            signature: DualSignature {
                ed25519: hex::decode(&head.signature.ed25519).unwrap(),
                ml_dsa_65: hex::decode(&head.signature.ml_dsa_65).unwrap(),
            },
        };
        signed
            .verify(&PublicKey::from_bytes(public).unwrap())
            .expect("the served tree head must verify");
    }

    #[sqlx::test(migrations = "../migrations")]
    async fn an_empty_ledger_has_a_signed_head_of_size_zero(pool: PgPool) {
        let ledger = LedgerService::open(pool, key()).await.unwrap();

        let page = ledger.page(None).unwrap();
        assert!(page.items.is_empty());
        assert_eq!(page.tree_head.tree_size, 0);
        assert_head_verifies(&page.tree_head, &ledger.public_key().unwrap());

        assert_eq!(ledger.page(Some(0)).unwrap_err(), LedgerError::BadCursor);
        assert_eq!(
            ledger.proof(Uuid::new_v4()).unwrap_err(),
            LedgerError::NotFound
        );
    }

    #[sqlx::test(migrations = "../migrations")]
    async fn every_entry_has_a_proof_a_client_can_check(pool: PgPool) {
        let ledger = LedgerService::open(pool, key()).await.unwrap();
        let events = [
            event(State::Staged),
            event(State::Hybrid),
            event(State::PqcPreferred),
        ];
        for (i, event) in events.iter().enumerate() {
            assert_eq!(
                ledger.append(Uuid::new_v4(), event).await.unwrap(),
                i as u64
            );
        }

        let again = ledger.page(None).unwrap().items[1].clone();
        assert_eq!(
            ledger.append(again.id, &events[1]).await.unwrap(),
            1,
            "recorded once"
        );

        let page = ledger.page(None).unwrap();
        assert_eq!(page.tree_head.tree_size, 3);
        assert_head_verifies(&page.tree_head, &ledger.public_key().unwrap());

        for (entry, event) in page.items.iter().zip(&events) {
            assert_eq!(&entry.event, event);
            let leaf = hex::decode(&entry.leaf).unwrap();
            assert_eq!(
                serde_json::from_slice::<MigrationEvent>(&leaf).unwrap(),
                *event
            );

            let served = ledger.proof(entry.id).unwrap();
            assert_eq!(served.leaf, entry.leaf);
            assert_eq!(served.tree_head, page.tree_head);
            let path = proof::InclusionProof {
                leaf_index: served.leaf_index as usize,
                tree_size: served.tree_size as usize,
                audit_path: served.audit_path.iter().map(|h| hash(h)).collect(),
            };
            assert!(verify_inclusion(
                &leaf,
                &path,
                &hash(&served.tree_head.root_hash)
            ));
        }
    }

    #[sqlx::test(migrations = "../migrations")]
    async fn the_ledger_survives_a_restart(pool: PgPool) {
        let before = LedgerService::open(pool.clone(), key()).await.unwrap();
        before
            .append(Uuid::new_v4(), &event(State::Staged))
            .await
            .unwrap();
        before
            .append(Uuid::new_v4(), &event(State::Hybrid))
            .await
            .unwrap();
        let page_before = before.page(None).unwrap();

        let after = LedgerService::open(pool, key()).await.unwrap();
        let page_after = after.page(None).unwrap();

        assert_eq!(page_after.items, page_before.items);
        assert_eq!(page_after.tree_head.tree_size, 2);
        assert_eq!(
            page_after.tree_head.root_hash,
            page_before.tree_head.root_hash
        );
    }

    #[sqlx::test(migrations = "../migrations")]
    async fn pages_hold_fifty_entries_and_point_at_the_next(pool: PgPool) {
        let ledger = LedgerService::open(pool, key()).await.unwrap();
        for _ in 0..51 {
            ledger
                .append(Uuid::new_v4(), &event(State::Staged))
                .await
                .unwrap();
        }

        let first = ledger.page(None).unwrap();
        assert_eq!(first.items.len(), 50);
        assert_eq!(first.next_cursor.as_deref(), Some("50"));

        let second = ledger.page(Some(50)).unwrap();
        assert_eq!(second.items.len(), 1);
        assert_eq!(second.items[0].index, 50);
        assert!(second.next_cursor.is_none());
        assert_eq!(ledger.page(Some(51)).unwrap_err(), LedgerError::BadCursor);
    }

    #[sqlx::test(migrations = "../migrations")]
    async fn stored_entries_cannot_be_changed_or_removed(pool: PgPool) {
        let ledger = LedgerService::open(pool.clone(), key()).await.unwrap();
        ledger
            .append(Uuid::new_v4(), &event(State::Staged))
            .await
            .unwrap();

        for statement in [
            "UPDATE ledger_entries SET leaf = '\\x00'",
            "DELETE FROM ledger_entries",
            "TRUNCATE ledger_entries",
        ] {
            assert!(
                sqlx::query(statement).execute(&pool).await.is_err(),
                "{statement} was allowed"
            );
        }
    }

    #[sqlx::test(migrations = "../migrations")]
    async fn a_missing_entry_stops_the_ledger_from_opening(pool: PgPool) {
        // Written straight to the table, as if entry 0 had been removed.
        sqlx::query(
            "INSERT INTO ledger_entries (idx, id, leaf, recorded_at) VALUES (1, $1, $2, now())",
        )
        .bind(Uuid::new_v4())
        .bind(serde_json::to_vec(&event(State::Staged)).unwrap())
        .execute(&pool)
        .await
        .unwrap();

        assert!(LedgerService::open(pool, key()).await.is_err());
    }
}
