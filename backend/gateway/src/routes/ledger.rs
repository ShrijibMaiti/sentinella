use crate::ledger_store::LedgerStore;
use axum::{
    extract::{Extension, Query},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use sentinella_types::scope::DualSignature;

use crate::errors::{ApiError, ApiPath};
use std::sync::Arc;

// --- Gateway-local types (no shared type yet; flagged to Shrijib) ---
//
// `DualSignature` in shared/types doesn't derive `Serialize` and, even if it did, a raw
// `Vec<u8>` serializes as a JSON array of numbers rather than a compact string. Until
// Shrijib decides the wire encoding (hex vs base64) and whether that belongs on the
// shared type itself, this module owns the re-encoding at the boundary — it never
// constructs or mutates a `DualSignature`, only reads one and hex-encodes its bytes.

#[derive(Debug, Serialize)]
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

#[derive(Debug, Serialize)]
pub struct TreeHead {
    pub tree_size: u64,
    pub root_hash: String, // hex-encoded RFC 6962 root
    pub timestamp: DateTime<Utc>,
    pub signature: WireDualSignature,
}

#[derive(Debug, Serialize)]
pub struct LedgerEntry {
    pub id: Uuid,
    pub leaf_index: u64,
    pub remediation_id: Uuid,
    pub recorded_at: DateTime<Utc>,
    pub leaf_hash: String, // hex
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
    pub audit_path: Vec<String>, // hex hashes, leaf-to-root
}

#[derive(Debug, Serialize)]
pub struct LedgerPublicKey {
    pub public_key: String,
}

/// Optional pagination cursor for `GET /api/ledger`.
#[derive(Debug, Default, Deserialize)]
pub struct LedgerQuery {
    pub cursor: Option<String>,
}

/// `GET /api/ledger/public-key` — returns the ledger verification public key.
pub async fn get_ledger_public_key(
    Extension(public_key): Extension<Arc<String>>,
) -> Json<LedgerPublicKey> {
    Json(LedgerPublicKey {
        public_key: public_key.as_ref().clone(),
    })
}

/// `GET /api/ledger` — entries and signed tree head.
pub async fn get_ledger(
    Extension(store): Extension<std::sync::Arc<dyn LedgerStore>>,
    Query(query): Query<LedgerQuery>,
) -> Result<Json<LedgerPage>, (StatusCode, Json<ApiError>)> {
    let page = store
        .page(query.cursor.as_deref())
        .ok_or_else(|| ApiError::not_found("ledger page not found"))?;

    Ok(Json(LedgerPage {
        items: page.items,
        tree_head: page.tree_head,
        next_cursor: page.next_cursor,
    }))
}

/// `GET /api/ledger/:id/proof` — Merkle inclusion proof.
pub async fn get_ledger_proof(
    Extension(store): Extension<std::sync::Arc<dyn LedgerStore>>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Json<InclusionProof>, (StatusCode, Json<ApiError>)> {
    let proof = store
        .proof(id)
        .ok_or_else(|| ApiError::not_found("ledger entry or inclusion proof not found"))?;

    Ok(Json(proof))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger_store::LedgerPageData;
    use std::sync::{Arc, Mutex};

    struct MockLedgerStore {
        page_result: Option<LedgerPageData>,
        proof_result: Option<InclusionProof>,
        requested_cursor: Mutex<Option<Option<String>>>,
    }

    impl LedgerStore for MockLedgerStore {
        fn page(&self, cursor: Option<&str>) -> Option<LedgerPageData> {
            *self.requested_cursor.lock().unwrap() = Some(cursor.map(str::to_owned));
            self.page_result.as_ref().map(|page| LedgerPageData {
                items: page
                    .items
                    .iter()
                    .map(|entry| LedgerEntry {
                        id: entry.id,
                        leaf_index: entry.leaf_index,
                        remediation_id: entry.remediation_id,
                        recorded_at: entry.recorded_at,
                        leaf_hash: entry.leaf_hash.clone(),
                    })
                    .collect(),
                tree_head: TreeHead {
                    tree_size: page.tree_head.tree_size,
                    root_hash: page.tree_head.root_hash.clone(),
                    timestamp: page.tree_head.timestamp,
                    signature: WireDualSignature {
                        ed25519: page.tree_head.signature.ed25519.clone(),
                        ml_dsa_65: page.tree_head.signature.ml_dsa_65.clone(),
                    },
                },
                next_cursor: page.next_cursor.clone(),
            })
        }

        fn proof(&self, _id: Uuid) -> Option<InclusionProof> {
            self.proof_result.as_ref().map(|proof| InclusionProof {
                leaf_index: proof.leaf_index,
                tree_size: proof.tree_size,
                audit_path: proof.audit_path.clone(),
            })
        }
    }

    fn mock_store(
        page_result: Option<LedgerPageData>,
        proof_result: Option<InclusionProof>,
    ) -> Arc<MockLedgerStore> {
        Arc::new(MockLedgerStore {
            page_result,
            proof_result,
            requested_cursor: Mutex::new(None),
        })
    }

    fn sample_page() -> LedgerPageData {
        LedgerPageData {
            items: vec![LedgerEntry {
                id: Uuid::new_v4(),
                leaf_index: 0,
                remediation_id: Uuid::new_v4(),
                recorded_at: Utc::now(),
                leaf_hash: "abcd".to_string(),
            }],
            tree_head: TreeHead {
                tree_size: 1,
                root_hash: "1234".to_string(),
                timestamp: Utc::now(),
                signature: WireDualSignature {
                    ed25519: "ed25519".to_string(),
                    ml_dsa_65: "ml-dsa".to_string(),
                },
            },
            next_cursor: Some("1".to_string()),
        }
    }

    #[tokio::test]
    async fn get_ledger_public_key_returns_configured_key() {
        let expected_key = "abcdef0123456789".to_string();

        let result = get_ledger_public_key(Extension(Arc::new(expected_key.clone()))).await;

        assert_eq!(result.0.public_key, expected_key);
    }

    #[tokio::test]
    async fn get_ledger_returns_page_and_forwards_cursor() {
        let store = mock_store(Some(sample_page()), None);
        let extension = Extension(store.clone() as Arc<dyn LedgerStore>);

        let result = get_ledger(
            extension,
            Query(LedgerQuery {
                cursor: Some("25".to_string()),
            }),
        )
        .await;

        let response = result.expect("ledger page should be returned");
        assert_eq!(response.0.items.len(), 1);
        assert_eq!(response.0.tree_head.tree_size, 1);
        assert_eq!(response.0.next_cursor.as_deref(), Some("1"));
        assert_eq!(
            *store.requested_cursor.lock().unwrap(),
            Some(Some("25".to_string()))
        );
    }

    #[tokio::test]
    async fn get_ledger_returns_not_found_when_page_is_missing() {
        let store = mock_store(None, None);

        let result = get_ledger(
            Extension(store as Arc<dyn LedgerStore>),
            Query(LedgerQuery::default()),
        )
        .await;

        let (status, body) = result.expect_err("missing page should return an error");
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body.0.error.code, "not_found");
    }

    #[tokio::test]
    async fn get_ledger_proof_returns_inclusion_proof() {
        let expected_id = Uuid::new_v4();
        let store = mock_store(
            None,
            Some(InclusionProof {
                leaf_index: 2,
                tree_size: 5,
                audit_path: vec!["abcd".to_string()],
            }),
        );

        let result = get_ledger_proof(
            Extension(store as Arc<dyn LedgerStore>),
            ApiPath(expected_id),
        )
        .await;

        let response = result.expect("proof should be returned");
        assert_eq!(response.0.leaf_index, 2);
        assert_eq!(response.0.tree_size, 5);
        assert_eq!(response.0.audit_path, vec!["abcd".to_string()]);
    }

    #[tokio::test]
    async fn get_ledger_proof_returns_not_found_for_missing_entry() {
        let store = mock_store(None, None);

        let result = get_ledger_proof(
            Extension(store as Arc<dyn LedgerStore>),
            ApiPath(Uuid::new_v4()),
        )
        .await;

        let (status, body) = result.expect_err("missing proof should return an error");
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body.0.error.code, "not_found");
    }
}
