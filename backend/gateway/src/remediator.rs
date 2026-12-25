use async_trait::async_trait;
use axum::{http::StatusCode, Json};
use uuid::Uuid;

use sentinella_types::remediation::{Policy, Remediation, State};

use crate::errors::ApiError;

#[derive(Debug)]
pub enum RemediatorError {
    NotFound,
    InvalidTransition(String),
    NonDowngradable,
    /// Another command for the same remediation has not finished.
    Busy,
    /// The agent answered and did not do it. The service is where the agent left it.
    Execution(String),
    Unavailable(String),
}

impl std::fmt::Display for RemediatorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "no open remediation"),
            Self::InvalidTransition(why) => write!(f, "{why}"),
            Self::NonDowngradable => write!(
                f,
                "the service is non-downgradable: allow classical clients before going back"
            ),
            Self::Busy => write!(f, "another command for this remediation is still running"),
            Self::Execution(detail) => write!(f, "the agent did not do it: {detail}"),
            Self::Unavailable(why) => write!(f, "commands cannot reach agents now: {why}"),
        }
    }
}

impl std::error::Error for RemediatorError {}

impl RemediatorError {
    pub fn into_response(self) -> (StatusCode, Json<ApiError>) {
        let (status, code) = match &self {
            Self::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            Self::InvalidTransition(_) => (StatusCode::CONFLICT, "invalid_transition"),
            Self::NonDowngradable => (StatusCode::CONFLICT, "non_downgradable"),
            Self::Busy => (StatusCode::CONFLICT, "busy"),
            Self::Execution(_) => (StatusCode::BAD_GATEWAY, "agent_refused"),
            Self::Unavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, "remediator_unavailable"),
        };
        ApiError::new(status, code, self.to_string())
    }
}

/// Moves services through their lifecycle. `actor` is the operator, from their verified token.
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

    /// To any state earlier than the current one.
    async fn rollback(
        &self,
        remediation_id: Uuid,
        to: State,
        actor: &str,
    ) -> Result<Remediation, RemediatorError>;

    async fn set_non_downgradable(
        &self,
        service_id: Uuid,
        non_downgradable: bool,
        actor: &str,
    ) -> Result<Policy, RemediatorError>;
}

/// For a gateway that runs without a control plane: every command is refused.
pub struct NoRemediator;

fn no_agents<T>() -> Result<T, RemediatorError> {
    Err(RemediatorError::Unavailable(
        "this gateway runs without a control plane, so commands do not reach agents".into(),
    ))
}

#[async_trait]
impl Remediator for NoRemediator {
    async fn stage(&self, _: Uuid, _: &str) -> Result<Remediation, RemediatorError> {
        no_agents()
    }

    async fn promote(&self, _: Uuid, _: &str) -> Result<Remediation, RemediatorError> {
        no_agents()
    }

    async fn rollback(&self, _: Uuid, _: State, _: &str) -> Result<Remediation, RemediatorError> {
        no_agents()
    }

    async fn set_non_downgradable(
        &self,
        _: Uuid,
        _: bool,
        _: &str,
    ) -> Result<Policy, RemediatorError> {
        no_agents()
    }
}
