use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::service::Proto;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeManifest {
    /// Strictly increasing. Agents refuse a version older than the one they hold.
    pub version: u64,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub hosts: Vec<ScopeEntry>,
}

/// One authorized host. Anything not listed is out of scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeEntry {
    pub host_id: Uuid,
    pub fqdn: String,
    pub subnet: Option<String>,
    /// The only addresses that may be probed. Pinned so a DNS change cannot widen scope.
    pub addresses: Vec<IpAddr>,
    pub services: Vec<ScopeService>,
    /// Directories the static scanner may read.
    pub scan_paths: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeService {
    pub port: u16,
    pub proto: Proto,
}

/// A manifest with both signatures. Both must verify over `manifest` before it is parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedScope {
    /// The exact signed bytes: a JSON [`ScopeManifest`]. Never re-serialize before verifying.
    pub manifest: Vec<u8>,
    pub signature: DualSignature,
}

/// Ed25519 and ML-DSA-65 over the same bytes. Valid only if both verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DualSignature {
    pub ed25519: Vec<u8>,
    pub ml_dsa_65: Vec<u8>,
}
