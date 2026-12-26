use uuid::Uuid;

use crate::routes::ledger::{InclusionProof, LedgerPage, LedgerPublicKey};

/// Read access to the transparency ledger. The control plane owns it: it appends entries and signs
/// a tree head after each one. The gateway only serves what it is given.
pub trait LedgerStore: Send + Sync {
    /// Up to one page of entries starting at `cursor` (an entry index; `None` is the start), with
    /// the signed tree head that covers them. An empty ledger still has a signed head, of size 0.
    fn page(&self, cursor: Option<u64>) -> Result<LedgerPage, LedgerError>;

    /// The proof that entry `id` is in the tree, with the signed head it was computed against.
    fn proof(&self, id: Uuid) -> Result<InclusionProof, LedgerError>;

    fn public_key(&self) -> Result<LedgerPublicKey, LedgerError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerError {
    /// No ledger runs here, as in the tests.
    Unavailable,
    /// The cursor names no entry.
    BadCursor,
    /// No entry has that id.
    NotFound,
}

/// Stands in where no ledger runs, in tests: every read answers 501, so nothing looks like an empty
/// ledger.
#[derive(Debug, Default)]
pub struct NoLedger;

impl LedgerStore for NoLedger {
    fn page(&self, _cursor: Option<u64>) -> Result<LedgerPage, LedgerError> {
        Err(LedgerError::Unavailable)
    }

    fn proof(&self, _id: Uuid) -> Result<InclusionProof, LedgerError> {
        Err(LedgerError::Unavailable)
    }

    fn public_key(&self) -> Result<LedgerPublicKey, LedgerError> {
        Err(LedgerError::Unavailable)
    }
}
