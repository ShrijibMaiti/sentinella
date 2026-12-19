use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

wire_enum! {
    LinkType {
        Dynamic = "dynamic",
        Static = "static",
        Appliance = "appliance",
        /// Only seen over the network, which cannot reveal linkage.
        Unknown = "unknown",
    }
}

wire_enum! {
    Proto {
        Tcp = "tcp",
        Udp = "udp",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Host {
    /// Assigned in the signed scope manifest.
    pub id: Uuid,
    pub fqdn: String,
    pub subnet: Option<String>,
    pub in_scope: bool,
    pub last_seen: Option<DateTime<Utc>>,
}

/// A listening endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    /// Derived with [`crate::id::service_id`].
    pub id: Uuid,
    pub host_id: Uuid,
    pub port: u16,
    pub proto: Proto,
    pub link_type: LinkType,
    /// `openssl`, `boringssl`, `gnutls`... when known.
    pub tls_library: Option<String>,
    /// Version of `tls_library`. The interposer needs a library that implements
    /// X25519MLKEM768, so the scorer must check this before choosing it.
    pub tls_library_version: Option<String>,
}

/// One observed connection in the dependency graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from_host_id: Uuid,
    /// `None` when the client process is not itself a listening service.
    pub from_service_id: Option<Uuid>,
    /// `ip:port` as observed.
    pub to_addr: String,
    /// `None` when `to_addr` is not a known in-scope service.
    pub to_service_id: Option<Uuid>,
    pub group: Option<String>,
    pub sigalg: Option<String>,
    pub last_seen: DateTime<Utc>,
}
