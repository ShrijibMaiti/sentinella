use axum::{http::StatusCode, Json};
use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use sentinella_types::scope::DualSignature;

use crate::errors::{ApiError, ApiPath};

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

/// `GET /api/ledger` — signed entries + tree head.
/// TODO(Day 5): back this with `control_plane::ledger::merkle` once it exists; this is
/// a fixture shaped like the eventual response, not a real Merkle tree.
pub async fn get_ledger() -> Json<LedgerPage> {
    Json(LedgerPage {
        items: vec![],
        tree_head: TreeHead {
            tree_size: 0,
            root_hash: String::new(),
            timestamp: Utc::now(),
            signature: WireDualSignature {
                ed25519: String::new(),
                ml_dsa_65: String::new(),
            },
        },
        next_cursor: None,
    })
}

/// `GET /api/ledger/:id/proof` — inclusion proof, load-bearing for the frontend's
/// client-side `verifyInclusion.js`. Still 501: don't ship a fixture proof here, since a
/// fixture that doesn't actually verify against a real tree head would be worse than an
/// honest 501 while the frontend is being built against this contract.
pub async fn get_ledger_proof(ApiPath(id): ApiPath<Uuid>) -> (StatusCode, Json<ApiError>) {
    let (status, body) = ApiError::not_implemented(format!(
        "inclusion proofs land on Day 6 (requested id: {id})"
    ));
    (status, body)
}
