//! CycloneDX 1.6 CBOM export. A `Bom` is a pure, rebuildable view over findings: one
//! cryptographic-asset component per [`Finding`]. Nothing here is persisted — see
//! `migrations/0018_drop_cbom_entries.sql`, which drops the table that used to cache this.
//!
//! Field shape and mapping frozen by Shrijib; approving the PR that adds this file is the
//! freeze, tagged `contracts-v4` after merge. Don't change a field name here without him.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::finding::{Finding, Primitive, Usage};
use crate::service::{Host, Service};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bom {
    #[serde(rename = "bomFormat")]
    pub bom_format: String,
    #[serde(rename = "specVersion")]
    pub spec_version: String,
    #[serde(rename = "serialNumber")]
    pub serial_number: String,
    pub version: u32,
    pub metadata: Metadata,
    pub components: Vec<Component>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Metadata {
    pub timestamp: String,
    pub tools: ToolsChoice,
}

/// CycloneDX 1.6 moved `metadata.tools` from a bare array to `{ components: [...] }`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolsChoice {
    pub components: Vec<ToolComponent>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Component {
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    #[serde(rename = "type")]
    pub component_type: String,
    pub name: String,
    #[serde(rename = "cryptoProperties")]
    pub crypto_properties: CryptoProperties,
    pub evidence: Evidence,
    pub properties: Vec<Property>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CryptoProperties {
    #[serde(rename = "assetType")]
    pub asset_type: String,
    #[serde(rename = "algorithmProperties")]
    pub algorithm_properties: AlgorithmProperties,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlgorithmProperties {
    pub primitive: String,
    #[serde(
        rename = "parameterSetIdentifier",
        skip_serializing_if = "Option::is_none"
    )]
    pub parameter_set_identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub curve: Option<String>,
    #[serde(
        rename = "nistQuantumSecurityLevel",
        skip_serializing_if = "Option::is_none"
    )]
    pub nist_quantum_security_level: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub occurrences: Vec<Occurrence>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Occurrence {
    pub location: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Property {
    pub name: String,
    pub value: String,
}

/// `RSA-2048`, `ECDSA-P-256`, `X25519`... the human-readable primitive plus parameter.
/// Primitives with no parameter (`X25519`, `Ed25519`, the hybrid) stand alone. `ML-KEM`/`ML-DSA`
/// parameters already arrive as the full label (`ML-KEM-512`), so they're used as-is rather than
/// being doubled onto the label.
fn component_name(primitive: Primitive, parameter: Option<&str>) -> String {
    let label = match primitive {
        Primitive::Rsa => "RSA",
        Primitive::Dsa => "DSA",
        Primitive::Dh => "DH",
        Primitive::Ecdh => "ECDH",
        Primitive::Ecdsa => "ECDSA",
        Primitive::Ec => "EC",
        Primitive::X25519 => "X25519",
        Primitive::Ed25519 => "Ed25519",
        Primitive::MlKem => "ML-KEM",
        Primitive::MlDsa => "ML-DSA",
        Primitive::X25519Mlkem768 => "X25519MLKEM768",
    };
    match primitive {
        Primitive::MlKem | Primitive::MlDsa => match parameter {
            Some(p) if !p.is_empty() => p.to_string(),
            _ => label.to_string(),
        },
        _ => match parameter {
            Some(p) if !p.is_empty() => format!("{label}-{p}"),
            _ => label.to_string(),
        },
    }
}

/// CycloneDX's `algorithmProperties.primitive` vocabulary: `signature`, `key-agree`, `kem`,
/// `pke`, or `unknown`.
fn algorithm_primitive(primitive: Primitive, usage: Usage) -> &'static str {
    match primitive {
        Primitive::Dsa | Primitive::Ecdsa | Primitive::Ed25519 | Primitive::MlDsa => "signature",
        Primitive::Dh | Primitive::Ecdh | Primitive::X25519 => "key-agree",
        Primitive::MlKem | Primitive::X25519Mlkem768 => "kem",
        Primitive::Rsa => match usage {
            Usage::Signature => "signature",
            Usage::Unknown => "unknown",
            Usage::KeyExchange => "pke",
        },
        Primitive::Ec => match usage {
            Usage::KeyExchange => "key-agree",
            Usage::Signature => "signature",
            Usage::Unknown => "unknown",
        },
    }
}

/// NIST PQC security level, derived from the parameter set actually reported — not a flat
/// per-primitive constant. `None` means "not assessed" (an unrecognised parameter set), not
/// zero security; CycloneDX's `0` means "offers no quantum security", which would be a false
/// statement to put on an ML-KEM/ML-DSA finding we don't recognise. The field is optional in
/// the 1.6 schema, so omitting it is valid.
fn nist_quantum_security_level(primitive: Primitive, parameter: Option<&str>) -> Option<u8> {
    let set = |prefix: &str| parameter.and_then(|p| p.strip_prefix(prefix));
    match primitive {
        // The agent also reports the hybrids SecP256r1MLKEM768 and SecP384r1MLKEM1024 as ML-KEM,
        // which are as strong as their ML-KEM half.
        Primitive::MlKem => match set("ML-KEM-")
            .or_else(|| parameter?.rsplit_once("MLKEM").map(|(_, size)| size))?
        {
            "512" => Some(1),
            "768" => Some(3),
            "1024" => Some(5),
            _ => None,
        },
        Primitive::MlDsa => match set("ML-DSA-")? {
            "44" => Some(2),
            "65" => Some(3),
            "87" => Some(5),
            _ => None,
        },
        Primitive::X25519Mlkem768 => Some(3),
        _ => Some(0), // classical: genuinely no quantum security
    }
}

/// A numeric parameter (`2048`) is a `parameterSetIdentifier`; anything else (`P-256`) is a
/// `curve`. `ML-KEM-*`/`ML-DSA-*` are a special case: the label is already in the component
/// name, so just the trailing number goes in `parameterSetIdentifier`, never `curve`.
fn parameter_set_identifier_and_curve(
    primitive: Primitive,
    parameter: Option<&str>,
) -> (Option<String>, Option<String>) {
    match primitive {
        Primitive::MlKem => (
            parameter
                .and_then(|p| p.strip_prefix("ML-KEM-"))
                .map(str::to_string),
            None,
        ),
        Primitive::MlDsa => (
            parameter
                .and_then(|p| p.strip_prefix("ML-DSA-"))
                .map(str::to_string),
            None,
        ),
        _ => match parameter {
            Some(p) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
                (Some(p.to_string()), None)
            }
            Some(p) if !p.is_empty() => (None, Some(p.to_string())),
            _ => (None, None),
        },
    }
}

fn component_from_finding(
    finding: &Finding,
    hosts_by_id: &std::collections::HashMap<Uuid, &Host>,
    services_by_id: &std::collections::HashMap<Uuid, &Service>,
) -> Component {
    let parameter = finding.parameter.as_deref();
    let (parameter_set_identifier, curve) =
        parameter_set_identifier_and_curve(finding.primitive, parameter);

    let mut properties = vec![Property {
        name: "sentinella:how_found".to_string(),
        value: finding.how_found.as_str().to_string(),
    }];
    if let Some(risk_level) = finding.risk_level {
        properties.push(Property {
            name: "sentinella:risk_level".to_string(),
            value: risk_level.as_str().to_string(),
        });
    }
    if let Some(remediation_class) = finding.remediation_class {
        properties.push(Property {
            name: "sentinella:remediation_class".to_string(),
            value: remediation_class.as_str().to_string(),
        });
    }
    if let Some(host) = hosts_by_id.get(&finding.host_id) {
        properties.push(Property {
            name: "sentinella:host".to_string(),
            value: host.fqdn.clone(),
        });
    }
    if let Some(service) = finding.service_id.and_then(|id| services_by_id.get(&id)) {
        properties.push(Property {
            name: "sentinella:service".to_string(),
            value: format!("{}/{}", service.proto.as_str(), service.port),
        });
    }

    Component {
        bom_ref: finding.id.to_string(),
        component_type: "cryptographic-asset".to_string(),
        name: component_name(finding.primitive, parameter),
        crypto_properties: CryptoProperties {
            asset_type: "algorithm".to_string(),
            algorithm_properties: AlgorithmProperties {
                primitive: algorithm_primitive(finding.primitive, finding.usage).to_string(),
                parameter_set_identifier,
                curve,
                nist_quantum_security_level: nist_quantum_security_level(
                    finding.primitive,
                    parameter,
                ),
            },
        },
        evidence: Evidence {
            occurrences: vec![Occurrence {
                location: finding.location.clone(),
            }],
        },
        properties,
    }
}

/// Builds the CBOM. Pure: no I/O, no DB, no clock, no randomness — callers (the gateway's
/// `export_cbom` route) supply the current estate, findings, serial number, timestamp, and the
/// product's own tool version, and this just maps them onto CycloneDX 1.6. Pure because two
/// calls on the same estate (and the same serial/timestamp/version) must produce identical
/// output, so a whole BOM can be compared in a test.
pub fn generate(
    hosts: &[Host],
    services: &[Service],
    findings: &[Finding],
    serial: Uuid,
    at: DateTime<Utc>,
    tool_version: &str,
) -> Bom {
    let hosts_by_id: std::collections::HashMap<Uuid, &Host> =
        hosts.iter().map(|h| (h.id, h)).collect();
    let services_by_id: std::collections::HashMap<Uuid, &Service> =
        services.iter().map(|s| (s.id, s)).collect();

    let components = findings
        .iter()
        .map(|f| component_from_finding(f, &hosts_by_id, &services_by_id))
        .collect();

    Bom {
        bom_format: "CycloneDX".to_string(),
        spec_version: "1.6".to_string(),
        serial_number: format!("urn:uuid:{serial}"),
        version: 1,
        metadata: Metadata {
            timestamp: at.to_rfc3339(),
            tools: ToolsChoice {
                components: vec![ToolComponent {
                    component_type: "application".to_string(),
                    name: "sentinella".to_string(),
                    version: tool_version.to_string(),
                }],
            },
        },
        components,
    }
}
