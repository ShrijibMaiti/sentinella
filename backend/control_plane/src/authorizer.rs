//! Every operator mutation and every agent command goes through here before it runs.

use chrono::Utc;
use sentinella_crypto::scope::{Denied, VerifiedScope};
use sentinella_types::scope::ScopeEntry;
use sentinella_types::service::Proto;
use tracing::warn;
use uuid::Uuid;

// shortcut: the scope is fixed at startup, so a new manifest needs a restart. Add reloading
// if restarts become disruptive.
pub struct Authorizer {
    scope: VerifiedScope,
}

impl Authorizer {
    pub fn new(scope: VerifiedScope) -> Self {
        Self { scope }
    }

    pub fn scope(&self) -> &VerifiedScope {
        &self.scope
    }

    /// Refuses and logs anything out of scope. `actor` is the operator ID or agent host asking.
    pub fn authorize(
        &self,
        actor: &str,
        action: &str,
        host_id: Uuid,
        port: u16,
        proto: Proto,
    ) -> Result<&ScopeEntry, Denied> {
        self.scope
            .authorize_service(host_id, port, proto, Utc::now())
            .inspect_err(|reason| warn!(actor, action, %host_id, port, %proto, %reason, "refused"))
    }
}
