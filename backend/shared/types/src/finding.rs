use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::remediation::RemediationClass;

wire_enum! {
    Primitive {
        Rsa = "rsa",
        Dsa = "dsa",
        Dh = "dh",
        Ecdh = "ecdh",
        Ecdsa = "ecdsa",
        /// A curve was found but not how it is used, typically by the static scanner.
        Ec = "ec",
        X25519 = "x25519",
        Ed25519 = "ed25519",
        MlKem = "ml_kem",
        MlDsa = "ml_dsa",
        X25519Mlkem768 = "x25519_mlkem768",
    }
}

wire_enum! {
    Usage {
        KeyExchange = "key_exchange",
        Signature = "signature",
        Unknown = "unknown",
    }
}

wire_enum! {
    HowFound {
        Ebpf = "ebpf",
        ActiveProbe = "active_probe",
        StaticScan = "static_scan",
        BuildTime = "build_time",
    }
}

wire_enum! {
    RiskLevel {
        Low = "low",
        Medium = "medium",
        High = "high",
        Critical = "critical",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Derived with [`crate::id::finding_id`], so a rescan updates the row instead of adding one.
    pub id: Uuid,
    pub host_id: Uuid,
    /// `None` for crypto with no listening service: keys at rest, binaries, firmware.
    pub service_id: Option<Uuid>,
    pub primitive: Primitive,
    /// Key size, curve or parameter set: `2048`, `P-256`, `ML-DSA-65`.
    pub parameter: Option<String>,
    pub usage: Usage,
    /// `host:port` for network findings, absolute path for on-disk ones.
    pub location: String,
    pub how_found: HowFound,
    /// `None` until the risk scorer has run. Agents never set it.
    pub risk_level: Option<RiskLevel>,
    /// `None` until the risk scorer has run. Agents never set it.
    pub remediation_class: Option<RemediationClass>,
}
