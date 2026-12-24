//! Temporal workflows driving the migration lifecycle
//! (`shared/types::remediation::State`), with compensating rollback per transition.

pub mod rollback;
pub mod workflow;
