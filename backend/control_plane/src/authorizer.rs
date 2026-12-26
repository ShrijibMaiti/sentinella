//! Every operator mutation and every agent command goes through here before it runs.

use std::path::Path;
use std::sync::{Arc, PoisonError, RwLock};

use chrono::Utc;
use sentinella_crypto::scope::{Denied, VerifiedScope};
use sentinella_types::scope::ScopeEntry;
use sentinella_types::service::Proto;
use tracing::warn;
use uuid::Uuid;

/// Holds the signed scope, which a newer manifest can replace while the control plane runs.
/// Agents fetch it with every heartbeat, so they follow within 30 seconds.
pub struct Authorizer {
    scope: RwLock<Arc<VerifiedScope>>,
}

impl Authorizer {
    pub fn new(scope: VerifiedScope) -> Self {
        Self {
            scope: RwLock::new(Arc::new(scope)),
        }
    }

    /// The scope as it is now. A request keeps the one it started with, even if it is replaced.
    pub fn scope(&self) -> Arc<VerifiedScope> {
        self.scope
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Takes a scope with a higher version than the current one, as agents do: an older one
    /// would bring back hosts that were taken out. Returns whether anything changed.
    pub fn replace(&self, scope: VerifiedScope) -> Result<bool, String> {
        let mut current = self.scope.write().unwrap_or_else(PoisonError::into_inner);
        if current.signed().manifest == scope.signed().manifest {
            return Ok(false);
        }
        let (held, offered) = (current.manifest().version, scope.manifest().version);
        if offered <= held {
            return Err(format!(
                "scope v{offered} is not newer than v{held}, which stays"
            ));
        }
        *current = Arc::new(scope);
        Ok(true)
    }

    /// Reads `scope.signed` in `directory` again, checked against `scope.pub`, and takes it if
    /// it is newer. Returns the new scope if it changed.
    pub fn reload(&self, directory: &Path) -> Result<Option<Arc<VerifiedScope>>, String> {
        let scope = crate::config::load_scope(directory).map_err(|e| e.to_string())?;
        Ok(self.replace(scope)?.then(|| self.scope()))
    }

    /// Refuses and logs anything out of scope. `actor` is the operator ID or agent host asking.
    pub fn authorize(
        &self,
        actor: &str,
        action: &str,
        host_id: Uuid,
        port: u16,
        proto: Proto,
    ) -> Result<ScopeEntry, Denied> {
        self.scope()
            .authorize_service(host_id, port, proto, Utc::now())
            .cloned()
            .inspect_err(|reason| warn!(actor, action, %host_id, port, %proto, %reason, "refused"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;
    use prost::Message;
    use sentinella_crypto::signing::SigningKey;
    use sentinella_proto::v1;
    use sentinella_types::scope::{ScopeManifest, SignedScope};

    fn signed(key: &SigningKey, version: u64, hosts: usize) -> SignedScope {
        let now = Utc::now();
        let manifest = serde_json::to_vec(&ScopeManifest {
            version,
            issued_at: now,
            expires_at: now + TimeDelta::hours(1),
            hosts: (0..hosts)
                .map(|i| ScopeEntry {
                    host_id: Uuid::new_v4(),
                    fqdn: format!("host{i}.test"),
                    subnet: None,
                    addresses: vec![],
                    services: vec![],
                    scan_paths: vec![],
                })
                .collect(),
        })
        .unwrap();
        let signature = key.sign(&manifest).unwrap();
        SignedScope {
            manifest,
            signature,
        }
    }

    #[test]
    fn a_running_control_plane_takes_only_a_newer_correctly_signed_scope() {
        let key = SigningKey::from_seed(&[7; 64]).unwrap();
        let other = SigningKey::from_seed(&[8; 64]).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let write = |scope: SignedScope| {
            std::fs::write(
                directory.path().join("scope.signed"),
                v1::SignedScope::from(scope).encode_to_vec(),
            )
            .unwrap()
        };
        std::fs::write(
            directory.path().join("scope.pub"),
            key.public_key().as_bytes(),
        )
        .unwrap();
        let first = signed(&key, 2, 1);
        let authorizer =
            Authorizer::new(VerifiedScope::verify(first.clone(), &key.public_key()).unwrap());

        write(first);
        assert!(authorizer.reload(directory.path()).unwrap().is_none());

        write(signed(&key, 3, 2));
        let reloaded = authorizer.reload(directory.path()).unwrap().unwrap();
        assert_eq!(reloaded.manifest().hosts.len(), 2);
        assert_eq!(authorizer.scope().manifest().version, 3);

        write(signed(&key, 2, 0));
        assert!(authorizer.reload(directory.path()).is_err());
        write(signed(&other, 9, 0));
        assert!(authorizer.reload(directory.path()).is_err());
        assert_eq!(authorizer.scope().manifest().version, 3);
    }
}
