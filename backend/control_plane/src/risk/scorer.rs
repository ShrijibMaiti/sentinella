use sentinella_types::remediation::RemediationClass;
use sentinella_types::service::{LinkType, Service};

/// Assigns a RemediationClass per Shrijib's confirmed rules (2026-12-19).
/// TODO: "speaks TLS" detection is unresolved — see open question to Shrijib.
/// Stubbed conservatively (returns false) so unverified findings fall through
/// to `Plan` rather than being mis-classified as auto-remediable.
pub fn remediation_class(service: Option<&Service>) -> RemediationClass {
    let Some(service) = service else {
        return RemediationClass::Plan;
    };

    if service.key_in_hardware {
        return RemediationClass::Plan;
    }

    let is_dynamic_openssl_35_plus = service.link_type == LinkType::Dynamic
        && service.tls_library.as_deref() == Some("openssl")
        && service
            .tls_library_version
            .as_deref()
            .is_some_and(|v| version_at_least(v, "3.5"));

    if is_dynamic_openssl_35_plus {
        return RemediationClass::Interposer;
    }

    if speaks_tls(service) {
        return RemediationClass::Proxy;
    }

    RemediationClass::Plan
}

// TODO: confirm with Shrijib how "speaks TLS" is detected from the schema —
// a dedicated flag, or inferred from a related `findings` row?
fn speaks_tls(_service: &Service) -> bool {
    false // conservative stub until resolved
}

fn version_at_least(v: &str, min: &str) -> bool {
    v.split('.')
        .zip(min.split('.'))
        .all(|(a, b)| a.parse::<u32>().unwrap_or(0) >= b.parse::<u32>().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinella_types::service::Proto;
    use uuid::Uuid;

    fn service(
        link_type: LinkType,
        tls_library: Option<&str>,
        tls_library_version: Option<&str>,
    ) -> Service {
        Service {
            id: Uuid::new_v4(),
            host_id: Uuid::new_v4(),
            port: 443,
            proto: Proto::Tcp,
            link_type,
            tls_library: tls_library.map(String::from),
            tls_library_version: tls_library_version.map(String::from),
            key_in_hardware: false,
        }
    }

    #[test]
    fn no_service_is_plan() {
        assert_eq!(remediation_class(None), RemediationClass::Plan);
    }

    #[test]
    fn dynamic_openssl_35_is_interposer() {
        let s = service(LinkType::Dynamic, Some("openssl"), Some("3.5.0"));
        assert_eq!(remediation_class(Some(&s)), RemediationClass::Interposer);
    }

    #[test]
    fn dynamic_openssl_below_35_is_not_interposer() {
        let s = service(LinkType::Dynamic, Some("openssl"), Some("3.4.9"));
        assert_ne!(remediation_class(Some(&s)), RemediationClass::Interposer);
    }

    #[test]
    fn dynamic_non_openssl_is_not_interposer() {
        let s = service(LinkType::Dynamic, Some("boringssl"), Some("3.5.0"));
        assert_ne!(remediation_class(Some(&s)), RemediationClass::Interposer);
    }

    #[test]
    fn no_tls_library_falls_to_plan_until_tls_detection_lands() {
        let s = service(LinkType::Unknown, None, None);
        assert_eq!(remediation_class(Some(&s)), RemediationClass::Plan);
    }
}

#[cfg(test)]
mod key_in_hardware_tests {
    use super::*;
    use sentinella_types::service::Proto;
    use uuid::Uuid;

    #[test]
    fn key_in_hardware_is_always_plan() {
        let s = Service {
            id: Uuid::new_v4(),
            host_id: Uuid::new_v4(),
            port: 443,
            proto: Proto::Tcp,
            link_type: LinkType::Dynamic,
            tls_library: Some("openssl".into()),
            tls_library_version: Some("3.5.0".into()),
            key_in_hardware: true,
        };
        assert_eq!(remediation_class(Some(&s)), RemediationClass::Plan);
    }
}
