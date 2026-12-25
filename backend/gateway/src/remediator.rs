use async_trait::async_trait;
use uuid::Uuid;

use sentinella_types::remediation::{Policy, Remediation};

#[derive(Debug, thiserror::Error)]
pub enum RemediatorError {
    #[error("remediation not found")]
    NotFound,

    #[error("invalid migration transition: {0}")]
    InvalidTransition(String),

    #[error("migration is non-downgradable")]
    NonDowngradable,

    #[error("migration execution failed: {0}")]
    Execution(String),

    #[error("remediator is unavailable: {0}")]
    Unavailable(String),
}

#[async_trait]
pub trait Remediator: Send + Sync {
    async fn stage(
        &self,
        remediation_id: Uuid,
        actor: &str,
    ) -> Result<Remediation, RemediatorError>;

    async fn promote(
        &self,
        remediation_id: Uuid,
        actor: &str,
    ) -> Result<Remediation, RemediatorError>;

    async fn rollback(
        &self,
        remediation_id: Uuid,
        actor: &str,
    ) -> Result<Remediation, RemediatorError>;

    async fn set_non_downgradable(
        &self,
        service_id: Uuid,
        non_downgradable: bool,
        actor: &str,
    ) -> Result<Policy, RemediatorError>;
}
