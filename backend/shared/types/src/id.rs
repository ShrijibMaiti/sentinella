//! Deterministic IDs, so rescans and retries upsert instead of duplicating.
//! Only the control plane calls these; agents never send IDs for services or findings.

use uuid::{uuid, Uuid};

use crate::finding::{HowFound, Primitive, Usage};
use crate::service::Proto;

/// Changing this, or the fields hashed below, orphans every stored ID.
const NAMESPACE: Uuid = uuid!("c4d5ae1f-5b0e-4c8a-9b57-3f1c6a1c2e70");

pub fn service_id(host_id: Uuid, port: u16, proto: Proto) -> Uuid {
    derive(&("service", host_id, port, proto))
}

pub fn finding_id(
    host_id: Uuid,
    service_id: Option<Uuid>,
    primitive: Primitive,
    parameter: Option<&str>,
    usage: Usage,
    location: &str,
    how_found: HowFound,
) -> Uuid {
    derive(&(
        "finding", host_id, service_id, primitive, parameter, usage, location, how_found,
    ))
}

/// JSON keeps field boundaries unambiguous, unlike joining strings.
fn derive(key: &impl serde::Serialize) -> Uuid {
    let bytes = serde_json::to_vec(key).expect("ID keys are plain strings, numbers and UUIDs");
    Uuid::new_v5(&NAMESPACE, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_stable_and_distinct() {
        let host = Uuid::nil();
        let tcp = service_id(host, 443, Proto::Tcp);
        // Pinned: if this fails, existing databases no longer match.
        assert_eq!(tcp.to_string(), "4544aea3-dafd-5fd9-bf29-ef79c6798bbe");
        assert_ne!(tcp, service_id(host, 443, Proto::Udp));

        let finding = |parameter, location| {
            finding_id(
                host,
                Some(tcp),
                Primitive::Rsa,
                parameter,
                Usage::Signature,
                location,
                HowFound::ActiveProbe,
            )
        };
        assert_eq!(
            finding(Some("2048"), "a:443"),
            finding(Some("2048"), "a:443")
        );
        assert_ne!(finding(Some("2048"), "a:443"), finding(None, "a:443"));
        assert_ne!(
            finding(Some("2048"), "a:443"),
            finding(Some("2048"), "b:443")
        );
    }
}
