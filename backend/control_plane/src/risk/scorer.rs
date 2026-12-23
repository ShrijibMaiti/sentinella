//! Risk scoring for findings.
//!
//! Remediation classification lives in
//! [`sentinella_types::remediation::RemediationClass::for_finding`] — call that directly.
//! This module used to reimplement it as `remediation_class()`, before PR #17 landed the
//! canonical version; Shrijib's review on PR #9 flagged it as dead code to remove rather
//! than keep in sync by hand, since the console's "why this fix" text mirrors the real one.

use sentinella_types::finding::{Finding, Primitive, RiskLevel, Usage};

/// Assigns a NIST-aligned risk level and a one-line reason, per Shrijib's table
/// (2026-12-23). The gateway's finding detail surfaces the reason as `risk_rationale`.
///
/// The axis that matters, besides primitive and usage, is whether the finding is on a
/// service (`service_id` is `Some`) or at rest (`None`).
pub fn risk_level(finding: &Finding) -> (RiskLevel, String) {
    use Primitive::{Dh, Dsa, Ec, Ecdh, Ecdsa, Ed25519, MlDsa, MlKem, Rsa, X25519Mlkem768, X25519};

    let on_service = finding.service_id.is_some();

    let (level, reason) = match finding.primitive {
        MlKem | MlDsa | X25519Mlkem768 => (RiskLevel::Low, "already post-quantum"),

        // An unknown usage can't rule out key exchange, so it's treated as if it were one.
        // Also the safe default for a primitive/usage pairing the table doesn't name.
        _ if finding.usage == Usage::Unknown => {
            (RiskLevel::High, "key exchange can't be ruled out")
        }

        Rsa | Dh | Ecdh | X25519 | Ec if finding.usage == Usage::KeyExchange && on_service => (
            RiskLevel::Critical,
            "harvest now, decrypt later: traffic recorded today can be decrypted once a \
             quantum computer exists",
        ),
        Rsa | Dh | Ecdh | X25519 | Ec if finding.usage == Usage::KeyExchange => (
            RiskLevel::High,
            "whatever this key protected can be decrypted later",
        ),

        Rsa | Ecdsa | Ed25519 | Dsa if finding.usage == Usage::Signature && !on_service => (
            RiskLevel::High,
            "long-lived keys whose signatures must stay trustworthy for years",
        ),
        Rsa | Ecdsa | Ed25519 | Dsa if finding.usage == Usage::Signature => (
            RiskLevel::Medium,
            "forging needs a working quantum computer at the moment of the handshake; \
             nothing recorded today breaks later, and certificates rotate",
        ),

        _ => (RiskLevel::High, "key exchange can't be ruled out"),
    };

    // RSA or DH under 2048 bits, and any DSA, are weak today whatever the usage,
    // quantum computers aside. A parameter that doesn't parse is left alone.
    let bit_length = finding
        .parameter
        .as_deref()
        .and_then(|p| p.parse::<u32>().ok());
    let weak_classical = (matches!(finding.primitive, Rsa | Dh)
        && bit_length.is_some_and(|b| b < 2048))
        || finding.primitive == Dsa;

    if weak_classical {
        return (
            RiskLevel::Critical,
            "too short to be safe today, quantum computer or not".to_string(),
        );
    }

    (level, reason.to_string())
}

#[cfg(test)]
mod risk_level_tests {
    use super::*;
    use sentinella_types::finding::HowFound;
    use uuid::Uuid;

    fn finding(
        primitive: Primitive,
        usage: Usage,
        parameter: Option<&str>,
        service_id: Option<Uuid>,
    ) -> Finding {
        Finding {
            id: Uuid::new_v4(),
            host_id: Uuid::new_v4(),
            service_id,
            primitive,
            parameter: parameter.map(String::from),
            usage,
            location: "test:443".into(),
            how_found: HowFound::ActiveProbe,
            risk_level: None,
            remediation_class: None,
        }
    }

    const ON: Option<Uuid> = Some(Uuid::nil());
    const AT_REST: Option<Uuid> = None;

    #[test]
    fn post_quantum_is_always_low() {
        for primitive in [
            Primitive::MlKem,
            Primitive::MlDsa,
            Primitive::X25519Mlkem768,
        ] {
            let f = finding(primitive, Usage::KeyExchange, None, ON);
            assert_eq!(risk_level(&f).0, RiskLevel::Low);
        }
    }

    #[test]
    fn classical_key_exchange_on_a_service_is_critical() {
        let f = finding(Primitive::X25519, Usage::KeyExchange, None, ON);
        assert_eq!(risk_level(&f).0, RiskLevel::Critical);
    }

    #[test]
    fn classical_key_exchange_at_rest_is_high() {
        let f = finding(Primitive::Rsa, Usage::KeyExchange, None, AT_REST);
        assert_eq!(risk_level(&f).0, RiskLevel::High);
    }

    #[test]
    fn classical_signature_at_rest_is_high() {
        let f = finding(Primitive::Ed25519, Usage::Signature, None, AT_REST);
        assert_eq!(risk_level(&f).0, RiskLevel::High);
    }

    #[test]
    fn classical_signature_on_a_service_is_medium() {
        let f = finding(Primitive::Ecdsa, Usage::Signature, None, ON);
        assert_eq!(risk_level(&f).0, RiskLevel::Medium);
    }

    #[test]
    fn unknown_usage_is_high() {
        let f = finding(Primitive::Ec, Usage::Unknown, None, AT_REST);
        assert_eq!(risk_level(&f).0, RiskLevel::High);
    }

    #[test]
    fn short_rsa_is_critical_even_as_a_certificate() {
        // Would otherwise be Medium (signature, on a service).
        let f = finding(Primitive::Rsa, Usage::Signature, Some("1024"), ON);
        assert_eq!(risk_level(&f).0, RiskLevel::Critical);
    }

    #[test]
    fn short_dh_is_critical_even_at_rest() {
        // Would otherwise be High (key exchange, at rest).
        let f = finding(Primitive::Dh, Usage::KeyExchange, Some("512"), AT_REST);
        assert_eq!(risk_level(&f).0, RiskLevel::Critical);
    }

    #[test]
    fn any_dsa_is_critical_regardless_of_parameter() {
        let f = finding(Primitive::Dsa, Usage::Signature, None, ON);
        assert_eq!(risk_level(&f).0, RiskLevel::Critical);
    }

    #[test]
    fn long_rsa_is_not_bumped() {
        let f = finding(Primitive::Rsa, Usage::Signature, Some("4096"), ON);
        assert_eq!(risk_level(&f).0, RiskLevel::Medium);
    }

    #[test]
    fn a_parameter_that_does_not_parse_is_not_bumped() {
        // Malformed data; conservative behavior is to leave the base level alone.
        let f = finding(Primitive::Rsa, Usage::Signature, Some("P-256"), AT_REST);
        assert_eq!(risk_level(&f).0, RiskLevel::High);
    }

    #[test]
    fn reason_is_a_non_empty_sentence() {
        let f = finding(Primitive::Rsa, Usage::KeyExchange, None, ON);
        let (_, reason) = risk_level(&f);
        assert!(!reason.is_empty());
    }
}
