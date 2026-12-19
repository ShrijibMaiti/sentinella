//! Payloads for `GET /api/stream`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::remediation::State;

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
    /// With `success: false`: refused by policy, because the client offered nothing
    /// post-quantum. Anyone can cause these, so they must never trigger a rollback.
    pub refused: bool,
}

/// SSE event `migration.state_changed`. A rollback has `to` earlier than `from`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationEvent {
    pub remediation_id: Uuid,
    pub service_id: Uuid,
    pub from: State,
    pub to: State,
    pub at: DateTime<Utc>,
}
