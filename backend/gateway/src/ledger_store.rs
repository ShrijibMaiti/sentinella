use uuid::Uuid;

use crate::routes::ledger::{InclusionProof, LedgerEntry, TreeHead};

/// Read-only access to the transparency ledger.
///
/// The concrete implementation belongs to the Control Plane, which owns
/// the Merkle tree and dedicated ledger signing key. Gateway only exposes
/// the resulting entries, signed tree head, and inclusion proofs.
pub trait LedgerStore: Send + Sync {
    /// Returns a page of ledger entries and the corresponding signed tree head.
    ///
    /// `cursor` is an opaque pagination cursor. `None` starts at the first page.
    fn page(&self, cursor: Option<&str>) -> Option<LedgerPageData>;

    /// Returns an inclusion proof for the requested ledger entry.
    fn proof(&self, id: Uuid) -> Option<InclusionProof>;
}

/// Temporary store used by the default router and tests until a real
/// ledger implementation is connected.
#[derive(Debug, Default)]
pub struct EmptyLedgerStore;

impl LedgerStore for EmptyLedgerStore {
    fn page(&self, _cursor: Option<&str>) -> Option<LedgerPageData> {
        None
    }

    fn proof(&self, _id: Uuid) -> Option<InclusionProof> {
        None
    }
}

/// Internal page data returned by the ledger store.
pub struct LedgerPageData {
    pub items: Vec<LedgerEntry>,
    pub tree_head: TreeHead,
    pub next_cursor: Option<String>,
}
