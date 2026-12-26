//! CycloneDX 1.6 CBOM export. A `Bom` is a pure, rebuildable view over findings: one
//! cryptographic-asset component per [`Finding`]. Nothing here is persisted — see
//! `migrations/0013_drop_cbom_entries.sql`, which drops the table that used to cache this.
//!
//! Field shape and mapping frozen by Shrijib; approving the PR that adds this file is the
//! freeze, tagged `contracts-v4` after merge. Don't change a field name here without him.

use chrono::Utc;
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
    #[serde(rename = "nistQuantumSecurityLevel")]
    pub nist_quantum_security_level: u8,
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

/// `RSA-2048`, `ECDSA-P-256`, `X25519`, `ML-KEM-768`... the human-readable primitive plus
/// parameter. Primitives with no parameter (`X25519`, `Ed25519`, the hybrid) stand alone.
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
    match parameter {
        Some(p) if !p.is_empty() => format!("{label}-{p}"),
        _ => label.to_string(),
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
            _ => "pke",
        },
        Primitive::Ec => match usage {
            Usage::KeyExchange => "key-agree",
            Usage::Signature => "signature",
            Usage::Unknown => "unknown",
        },
    }
}

fn nist_quantum_security_level(primitive: Primitive) -> u8 {
    match primitive {
        Primitive::MlKem | Primitive::MlDsa | Primitive::X25519Mlkem768 => 3,
        _ => 0,
    }
}

/// A numeric parameter (`2048`) is a `parameterSetIdentifier`; anything else (`P-256`) is a
/// `curve`. `None` parameter gives both fields as `None`.
fn parameter_set_identifier_and_curve(parameter: Option<&str>) -> (Option<String>, Option<String>) {
    match parameter {
        Some(p) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
            (Some(p.to_string()), None)
        }
        Some(p) => (None, Some(p.to_string())),
        None => (None, None),
    }
}

fn component_from_finding(
    finding: &Finding,
    hosts_by_id: &std::collections::HashMap<Uuid, &Host>,
) -> Component {
    let parameter = finding.parameter.as_deref();
    let (parameter_set_identifier, curve) = parameter_set_identifier_and_curve(parameter);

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
                nist_quantum_security_level: nist_quantum_security_level(finding.primitive),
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

/// Builds the CBOM. Pure: no I/O, no DB — callers (the gateway's `export_cbom` route) supply
/// the current estate and findings, and this just maps them onto CycloneDX 1.6.
pub fn generate(hosts: &[Host], _services: &[Service], findings: &[Finding]) -> Bom {
    let hosts_by_id: std::collections::HashMap<Uuid, &Host> =
        hosts.iter().map(|h| (h.id, h)).collect();

    let components = findings
        .iter()
        .map(|f| component_from_finding(f, &hosts_by_id))
        .collect();

    Bom {
        bom_format: "CycloneDX".to_string(),
        spec_version: "1.6".to_string(),
        serial_number: format!("urn:uuid:{}", Uuid::new_v4()),
        version: 1,
        metadata: Metadata {
            timestamp: Utc::now().to_rfc3339(),
            tools: ToolsChoice {
                components: vec![ToolComponent {
                    component_type: "application".to_string(),
                    name: "sentinella".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                }],
            },
        },
        components,
    }
}
