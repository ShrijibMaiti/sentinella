//! Table test of the CBOM mapping: one representative finding per primitive/usage case in
//! Shrijib's spec, checked field by field against the CycloneDX component it should produce.

use chrono::{TimeZone, Utc};
use sentinella_types::cbom::generate;
use sentinella_types::finding::RiskLevel;
use sentinella_types::finding::{Finding, HowFound, Primitive, Usage};
use sentinella_types::remediation::RemediationClass;
use sentinella_types::service::Host;
use uuid::Uuid;

fn host(fqdn: &str) -> Host {
    Host {
        id: Uuid::new_v4(),
        fqdn: fqdn.to_string(),
        subnet: None,
        in_scope: true,
        last_seen: None,
    }
}

fn finding(
    host_id: Uuid,
    primitive: Primitive,
    parameter: Option<&str>,
    usage: Usage,
    location: &str,
) -> Finding {
    Finding {
        id: Uuid::new_v4(),
        host_id,
        service_id: None,
        primitive,
        parameter: parameter.map(str::to_string),
        usage,
        location: location.to_string(),
        how_found: HowFound::Ebpf,
        risk_level: Some(RiskLevel::High),
        remediation_class: Some(RemediationClass::ALL[0]),
    }
}

struct Case {
    primitive: Primitive,
    parameter: Option<&'static str>,
    usage: Usage,
    expected_name: &'static str,
    expected_algo_primitive: &'static str,
    expected_param_id: Option<&'static str>,
    expected_curve: Option<&'static str>,
    expected_pq_level: Option<u8>,
}

#[test]
fn table_test_of_the_mapping() {
    let cases = [
        Case {
            primitive: Primitive::Rsa,
            parameter: Some("2048"),
            usage: Usage::KeyExchange,
            expected_name: "RSA-2048",
            expected_algo_primitive: "pke",
            expected_param_id: Some("2048"),
            expected_curve: None,
            expected_pq_level: Some(0),
        },
        Case {
            primitive: Primitive::Rsa,
            parameter: Some("2048"),
            usage: Usage::Signature,
            expected_name: "RSA-2048",
            expected_algo_primitive: "signature",
            expected_param_id: Some("2048"),
            expected_curve: None,
            expected_pq_level: Some(0),
        },
        Case {
            primitive: Primitive::Rsa,
            parameter: Some("2048"),
            usage: Usage::Unknown,
            expected_name: "RSA-2048",
            expected_algo_primitive: "unknown",
            expected_param_id: Some("2048"),
            expected_curve: None,
            expected_pq_level: Some(0),
        },
        Case {
            primitive: Primitive::Ecdsa,
            parameter: Some("P-256"),
            usage: Usage::Signature,
            expected_name: "ECDSA-P-256",
            expected_algo_primitive: "signature",
            expected_param_id: None,
            expected_curve: Some("P-256"),
            expected_pq_level: Some(0),
        },
        Case {
            primitive: Primitive::X25519,
            parameter: None,
            usage: Usage::KeyExchange,
            expected_name: "X25519",
            expected_algo_primitive: "key-agree",
            expected_param_id: None,
            expected_curve: None,
            expected_pq_level: Some(0),
        },
        Case {
            primitive: Primitive::Ed25519,
            parameter: None,
            usage: Usage::Signature,
            expected_name: "Ed25519",
            expected_algo_primitive: "signature",
            expected_param_id: None,
            expected_curve: None,
            expected_pq_level: Some(0),
        },
        // Real agent-emitted strings from here (active_probe.rs / static_scan.rs), not bare
        // numbers — this is the bug Shrijib flagged: these used to be doubled onto the
        // "ML-KEM"/"ML-DSA" label and land in the wrong field.
        Case {
            primitive: Primitive::MlKem,
            parameter: Some("ML-KEM-512"),
            usage: Usage::KeyExchange,
            expected_name: "ML-KEM-512",
            expected_algo_primitive: "kem",
            expected_param_id: Some("512"),
            expected_curve: None,
            expected_pq_level: Some(1),
        },
        Case {
            primitive: Primitive::MlKem,
            parameter: Some("ML-KEM-768"),
            usage: Usage::KeyExchange,
            expected_name: "ML-KEM-768",
            expected_algo_primitive: "kem",
            expected_param_id: Some("768"),
            expected_curve: None,
            expected_pq_level: Some(3),
        },
        // Unrecognised parameter set: must not panic, must not claim level 0 (false — it
        // would assert "no quantum security" on a PQC algorithm we simply lack a level-table
        // entry for), so the field is omitted (`None`).
        Case {
            primitive: Primitive::MlKem,
            parameter: Some("ML-KEM-999"),
            usage: Usage::KeyExchange,
            expected_name: "ML-KEM-999",
            expected_algo_primitive: "kem",
            expected_param_id: Some("999"),
            expected_curve: None,
            expected_pq_level: None,
        },
        Case {
            primitive: Primitive::MlDsa,
            parameter: Some("ML-DSA-65"),
            usage: Usage::Signature,
            expected_name: "ML-DSA-65",
            expected_algo_primitive: "signature",
            expected_param_id: Some("65"),
            expected_curve: None,
            expected_pq_level: Some(3),
        },
        Case {
            primitive: Primitive::MlDsa,
            parameter: Some("ML-DSA-87"),
            usage: Usage::Signature,
            expected_name: "ML-DSA-87",
            expected_algo_primitive: "signature",
            expected_param_id: Some("87"),
            expected_curve: None,
            expected_pq_level: Some(5),
        },
        Case {
            primitive: Primitive::X25519Mlkem768,
            parameter: None,
            usage: Usage::KeyExchange,
            expected_name: "X25519MLKEM768",
            expected_algo_primitive: "kem",
            expected_param_id: None,
            expected_curve: None,
            expected_pq_level: Some(3),
        },
        Case {
            primitive: Primitive::MlKem,
            parameter: Some("SecP256r1MLKEM768"),
            usage: Usage::KeyExchange,
            expected_name: "SecP256r1MLKEM768",
            expected_algo_primitive: "kem",
            expected_param_id: None,
            expected_curve: None,
            expected_pq_level: Some(3),
        },
        Case {
            primitive: Primitive::MlKem,
            parameter: Some("SecP384r1MLKEM1024"),
            usage: Usage::KeyExchange,
            expected_name: "SecP384r1MLKEM1024",
            expected_algo_primitive: "kem",
            expected_param_id: None,
            expected_curve: None,
            expected_pq_level: Some(5),
        },
        Case {
            primitive: Primitive::Ec,
            parameter: Some("P-384"),
            usage: Usage::Unknown,
            expected_name: "EC-P-384",
            expected_algo_primitive: "unknown",
            expected_param_id: None,
            expected_curve: Some("P-384"),
            expected_pq_level: Some(0),
        },
    ];

    let h = host("db01.internal.example.com");
    let serial = Uuid::new_v4();
    let at = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();

    for case in cases {
        let f = finding(
            h.id,
            case.primitive,
            case.parameter,
            case.usage,
            "10.0.0.5:443",
        );
        let bom = generate(
            std::slice::from_ref(&h),
            &[],
            std::slice::from_ref(&f),
            serial,
            at,
            "test",
        );
        let component = &bom.components[0];

        assert_eq!(
            component.name, case.expected_name,
            "name for {:?}",
            case.primitive
        );
        assert_eq!(component.bom_ref, f.id.to_string());
        assert_eq!(component.crypto_properties.asset_type, "algorithm");
        assert_eq!(
            component.crypto_properties.algorithm_properties.primitive,
            case.expected_algo_primitive,
            "algorithm primitive for {:?}/{:?}",
            case.primitive,
            case.usage
        );
        assert_eq!(
            component
                .crypto_properties
                .algorithm_properties
                .parameter_set_identifier
                .as_deref(),
            case.expected_param_id,
            "param id for {:?}",
            case.primitive
        );
        assert_eq!(
            component
                .crypto_properties
                .algorithm_properties
                .curve
                .as_deref(),
            case.expected_curve,
            "curve for {:?}",
            case.primitive
        );
        assert_eq!(
            component
                .crypto_properties
                .algorithm_properties
                .nist_quantum_security_level,
            case.expected_pq_level,
            "pq level for {:?}/{:?}",
            case.primitive,
            case.parameter
        );
        assert_eq!(component.evidence.occurrences[0].location, "10.0.0.5:443");

        let host_prop = component
            .properties
            .iter()
            .find(|p| p.name == "sentinella:host");
        assert_eq!(
            host_prop.map(|p| p.value.as_str()),
            Some("db01.internal.example.com")
        );

        let how_found_prop = component
            .properties
            .iter()
            .find(|p| p.name == "sentinella:how_found");
        assert_eq!(how_found_prop.map(|p| p.value.as_str()), Some("ebpf"));
    }
}

#[test]
fn top_level_fields_are_well_formed() {
    let serial = Uuid::new_v4();
    let at = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
    let bom = generate(&[], &[], &[], serial, at, "test-version");
    assert_eq!(bom.bom_format, "CycloneDX");
    assert_eq!(bom.spec_version, "1.6");
    assert_eq!(bom.serial_number, format!("urn:uuid:{serial}"));
    assert_eq!(bom.version, 1);
    assert_eq!(bom.metadata.tools.components[0].name, "sentinella");
    assert_eq!(bom.metadata.tools.components[0].version, "test-version");
    assert!(bom.components.is_empty());
}
