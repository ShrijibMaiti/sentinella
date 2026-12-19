use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

wire_enum! {
    RemediationClass {
        Interposer = "interposer",
        Proxy = "proxy",
        Plan = "plan",
    }
}

wire_enum! {
    /// Migration lifecycle, in order. Rollback is an action that returns to the
    /// previous state, not a state of its own.
    State {
        Discovered = "discovered",
        Staged = "staged",
        Hybrid = "hybrid",
        PqcPreferred = "pqc_preferred",
        ClassicalDeprecated = "classical_deprecated",
    }
}

wire_enum! {
    PlanStatus {
        Open = "open",
        InProgress = "in_progress",
        Done = "done",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remediation {
    pub id: Uuid,
    pub service_id: Uuid,
    pub class: RemediationClass,
    pub state: State,
    pub updated_at: DateTime<Utc>,
    /// Set when another remediation replaces this one. At most one per service is open.
    pub closed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanItem {
    pub id: Uuid,
    pub finding_id: Uuid,
    /// A person or a team. `None` until assigned.
    pub owner: Option<String>,
    pub status: PlanStatus,
    pub due: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub service_id: Uuid,
    pub non_downgradable: bool,
    /// Operator ID from the verified access token, never from a request body.
    pub set_by: String,
    pub set_at: DateTime<Utc>,
}
