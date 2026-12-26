//! The transparency ledger. Every byte string here is lowercase hex.
//!
//! How a client checks an entry, as the console does:
//! 1. `leaf` is the exact bytes that were hashed, and `event` is those bytes parsed. Hash the
//!    bytes, never `event` re-serialized.
//! 2. Rebuild the root from `SHA256(0x00 || leaf)` and `audit_path` (RFC 9162 §2.1.3.2, with
//!    nodes `SHA256(0x01 || left || right)`), and compare it with `tree_head.root_hash`.
//! 3. Check both signatures against the ledger's public key. Each covers the bytes
//!    `SENTINELLA_LEDGER_TREE_HEAD`, then `0x01`, then `tree_size` as a big-endian u64, then the
//!    32-byte root, then `timestamp_unix` as a big-endian i64, then `timestamp_nanos` as a
//!    big-endian u32. Both must verify.

use std::sync::Arc;

use axum::{
    extract::{Extension, Query},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use sentinella_types::event::MigrationEvent;
use sentinella_types::scope::DualSignature;

use crate::auth::token::AuthClaims;
use crate::errors::{ApiError, ApiPath};
use crate::ledger_store::{LedgerError, LedgerStore};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WireDualSignature {
    pub ed25519: String,
    pub ml_dsa_65: String,
}

impl From<&DualSignature> for WireDualSignature {
    fn from(sig: &DualSignature) -> Self {
        Self {
            ed25519: hex::encode(&sig.ed25519),
            ml_dsa_65: hex::encode(&sig.ml_dsa_65),
        }
    }
}

/// A signed commitment to the first `tree_size` entries. The time is two integers because the
/// signature covers its nanoseconds, which a date string would lose in JavaScript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TreeHead {
    pub tree_size: u64,
    pub root_hash: String,
    pub timestamp_unix: i64,
    pub timestamp_nanos: u32,
    pub signature: WireDualSignature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LedgerEntry {
    pub id: Uuid,
    pub index: u64,
    pub leaf: String,
    pub event: MigrationEvent,
    pub recorded_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct LedgerPage {
    pub items: Vec<LedgerEntry>,
    pub tree_head: TreeHead,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct InclusionProof {
    pub leaf_index: u64,
    pub tree_size: u64,
    pub leaf: String,
    /// Sibling hashes, leaf to root.
    pub audit_path: Vec<String>,
    pub tree_head: TreeHead,
}

/// The raw Ed25519 key (32 bytes) and the raw ML-DSA-65 key (1952 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LedgerPublicKey {
    pub ed25519: String,
    pub ml_dsa_65: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct LedgerQuery {
    pub cursor: Option<String>,
}

fn refuse(error: LedgerError) -> (StatusCode, Json<ApiError>) {
    match error {
        LedgerError::Unavailable => ApiError::not_implemented("no ledger runs in this build"),
        LedgerError::BadCursor => ApiError::bad_request("no such ledger cursor"),
        LedgerError::NotFound => ApiError::not_found("no ledger entry with that id"),
    }
}

/// `GET /api/ledger?cursor=` — entries and the signed tree head that covers them.
pub async fn get_ledger(
    _claims: AuthClaims,
    Extension(store): Extension<Arc<dyn LedgerStore>>,
    Query(query): Query<LedgerQuery>,
) -> Result<Json<LedgerPage>, (StatusCode, Json<ApiError>)> {
    let cursor = query
        .cursor
        .map(|cursor| cursor.parse::<u64>())
        .transpose()
        .map_err(|_| refuse(LedgerError::BadCursor))?;
    store.page(cursor).map(Json).map_err(refuse)
}

/// `GET /api/ledger/{id}/proof` — the inclusion proof, with the head it was computed against.
pub async fn get_ledger_proof(
    ApiPath(id): ApiPath<Uuid>,
    _claims: AuthClaims,
    Extension(store): Extension<Arc<dyn LedgerStore>>,
) -> Result<Json<InclusionProof>, (StatusCode, Json<ApiError>)> {
    store.proof(id).map(Json).map_err(refuse)
}

/// `GET /api/ledger/public-key` — the key both tree-head signatures verify against.
pub async fn get_ledger_public_key(
    _claims: AuthClaims,
    Extension(store): Extension<Arc<dyn LedgerStore>>,
) -> Result<Json<LedgerPublicKey>, (StatusCode, Json<ApiError>)> {
    store.public_key().map(Json).map_err(refuse)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::roles::Role;
    use std::sync::Mutex;

    fn claims() -> AuthClaims {
        AuthClaims {
            sub: "test-user".into(),
            role: Role::Viewer,
            jti: "test-token".into(),
            exp: Utc::now().timestamp() + 3600,
        }
    }

    fn head(tree_size: u64) -> TreeHead {
        TreeHead {
            tree_size,
            root_hash: "ab".into(),
            timestamp_unix: 1_798_000_000,
            timestamp_nanos: 123_456_789,
            signature: WireDualSignature {
                ed25519: "cd".into(),
                ml_dsa_65: "ef".into(),
            },
        }
    }

    /// Answers `page` with one entry from cursor 0, and `BadCursor` past it.
    #[derive(Default)]
    struct OneEntry {
        asked: Mutex<Vec<Option<u64>>>,
    }

    impl LedgerStore for OneEntry {
        fn page(&self, cursor: Option<u64>) -> Result<LedgerPage, LedgerError> {
            self.asked.lock().unwrap().push(cursor);
            if cursor.unwrap_or(0) > 0 {
                return Err(LedgerError::BadCursor);
            }
            Ok(LedgerPage {
                items: vec![LedgerEntry {
                    id: Uuid::nil(),
                    index: 0,
                    leaf: "7b7d".into(),
                    event: crate::fixtures::migration_event(),
                    recorded_at: Utc::now(),
                }],
                tree_head: head(1),
                next_cursor: None,
            })
        }

        fn proof(&self, _id: Uuid) -> Result<InclusionProof, LedgerError> {
            Err(LedgerError::NotFound)
        }

        fn public_key(&self) -> Result<LedgerPublicKey, LedgerError> {
            Ok(LedgerPublicKey {
                ed25519: "01".into(),
                ml_dsa_65: "02".into(),
            })
        }
    }

    fn ext(store: &Arc<OneEntry>) -> Extension<Arc<dyn LedgerStore>> {
        Extension(store.clone())
    }

    fn query(cursor: Option<&str>) -> Query<LedgerQuery> {
        Query(LedgerQuery {
            cursor: cursor.map(str::to_owned),
        })
    }

    #[tokio::test]
    async fn serves_a_page_with_its_signed_head_and_forwards_the_cursor() {
        let store = Arc::new(OneEntry::default());
        let page = get_ledger(claims(), ext(&store), query(Some("0")))
            .await
            .unwrap();

        assert_eq!(page.0.items.len(), 1);
        assert_eq!(page.0.tree_head, head(1));
        assert_eq!(*store.asked.lock().unwrap(), [Some(0)]);
    }

    #[tokio::test]
    async fn a_cursor_that_is_not_an_index_is_refused_before_the_store_is_asked() {
        let store = Arc::new(OneEntry::default());
        let (status, body) = get_ledger(claims(), ext(&store), query(Some("abc")))
            .await
            .unwrap_err();

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body.0.error.code, "invalid_request");
        assert!(store.asked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_cursor_past_the_end_is_a_bad_request() {
        let store = Arc::new(OneEntry::default());
        let (status, _) = get_ledger(claims(), ext(&store), query(Some("7")))
            .await
            .unwrap_err();

        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn an_unknown_entry_has_no_proof() {
        let (status, body) =
            get_ledger_proof(ApiPath(Uuid::new_v4()), claims(), ext(&Arc::default()))
                .await
                .unwrap_err();

        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body.0.error.code, "not_found");
    }

    #[tokio::test]
    async fn the_public_key_has_both_halves() {
        let key = get_ledger_public_key(claims(), ext(&Arc::default()))
            .await
            .unwrap();

        assert_eq!(key.0.ed25519, "01");
        assert_eq!(key.0.ml_dsa_65, "02");
    }

    #[tokio::test]
    async fn without_a_ledger_every_read_is_not_implemented() {
        let none = || Extension(Arc::new(crate::ledger_store::NoLedger) as Arc<dyn LedgerStore>);

        let page = get_ledger(claims(), none(), query(None)).await.unwrap_err();
        let proof = get_ledger_proof(ApiPath(Uuid::nil()), claims(), none())
            .await
            .unwrap_err();
        let key = get_ledger_public_key(claims(), none()).await.unwrap_err();

        for (status, _) in [page, proof, key] {
            assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        }
    }
}
