//! Payloads for `GET /api/stream`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::remediation::State;

wire_enum! {
    /// Why a handshake with a proxy failed. Anyone can cause the first two at will, so only
    /// `Service` may trigger an automatic rollback, and never of a non-downgradable service.
    HandshakeFailure {
        /// By policy: the client offered nothing post-quantum.
        Refused = "refused",
        /// The client gave up, broke off, or asked for something the service does not have.
        Client = "client",
        /// The proxy cannot reach the service, or does not recognize its key.
        Service = "service",
    }
}

/// SSE event `handshake.completed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeEvent {
    pub service_id: Uuid,
    pub at: DateTime<Utc>,
    pub success: bool,
    /// Negotiated group and signature algorithm. `None` if the handshake failed first.
    pub group: Option<String>,
    pub sigalg: Option<String>,
    pub latency_us: u64,
    /// Set exactly when `success` is false.
    pub failure: Option<HandshakeFailure>,
}

/// SSE event `migration.state_changed`, and each entry of the ledger: one command that an agent
/// answered. A rollback has `to` earlier than `from`; a command that failed, or only changed
/// `non_downgradable`, has them the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationEvent {
    pub remediation_id: Uuid,
    pub service_id: Uuid,
    pub from: State,
    /// Where the agent left the service, also if the command failed.
    pub to: State,
    /// The setting after the command.
    pub non_downgradable: bool,
    /// The operator, from their verified access token.
    pub actor: String,
    pub success: bool,
    pub at: DateTime<Utc>,
}
