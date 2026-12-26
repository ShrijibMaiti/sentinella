//! Validates generated output against the official CycloneDX 1.6 JSON schema, so a mapping
//! bug that happens to satisfy our own table test but not the real spec still fails CI.
//!
//! Schema file: vendor the official `bom-1.6.schema.json` (plus its `jsf-0.82.schema.json` and
//! `spdx.schema.json` dependencies) under `shared/types/tests/fixtures/` — do not fetch it at
//! test time, since tests must stay offline/reproducible in CI.

use chrono::{TimeZone, Utc};
use jsonschema::{Retrieve, Uri, Validator};
use sentinella_types::cbom::generate;
use sentinella_types::finding::{Finding, HowFound, Primitive, Usage};
use sentinella_types::service::Host;
use uuid::Uuid;

/// Resolves `$ref`s in `bom-1.6.schema.json` (`jsf-0.82.schema.json`, `spdx.schema.json`) from
/// the vendored fixtures instead of the network, so this test stays offline and reproducible.
struct LocalFixtureRetrieve;

impl Retrieve for LocalFixtureRetrieve {
    fn retrieve(
        &self,
        uri: &Uri<String>,
    ) -> Result<serde_json::Value, Box<dyn std::error::Error + Send + Sync>> {
        let file_name = uri
            .path()
            .as_str()
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("could not extract a file name from schema $ref uri: {uri}"))?;
        let path = format!(
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/{}"),
            file_name
        );
        let text = std::fs::read_to_string(&path).map_err(|e| {
            format!(
                "schema $ref {uri} resolved to local fixture {path}, but it could not be read: {e} \
                 (vendor it under shared/types/tests/fixtures/ alongside bom-1.6.schema.json)"
            )
        })?;
        Ok(serde_json::from_str(&text)?)
    }
}

fn sample_bom() -> serde_json::Value {
    let host = Host {
        id: Uuid::new_v4(),
        fqdn: "api.internal.example.com".to_string(),
        subnet: None,
        in_scope: true,
        last_seen: None,
    };
    let finding = Finding {
        id: Uuid::new_v4(),
        host_id: host.id,
        service_id: None,
        primitive: Primitive::Rsa,
        parameter: Some("2048".to_string()),
        usage: Usage::KeyExchange,
        location: "10.0.0.9:443".to_string(),
        how_found: HowFound::ActiveProbe,
        risk_level: None,
        remediation_class: None,
    };
    let serial = Uuid::new_v4();
    let at = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
    let bom = generate(&[host], &[], &[finding], serial, at, "test-version");
    serde_json::to_value(bom).expect("Bom serializes to JSON")
}

#[test]
fn output_matches_official_cyclonedx_1_6_schema() {
    let schema_text = std::fs::read_to_string(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/bom-1.6.schema.json"),
    )
    .expect(
        "vendor the official CycloneDX 1.6 schema to shared/types/tests/fixtures/bom-1.6.schema.json \
         (and its jsf-0.82.schema.json / spdx.schema.json dependencies alongside it) before running this test",
    );
    let schema_json: serde_json::Value =
        serde_json::from_str(&schema_text).expect("schema fixture is valid JSON");
    let validator: Validator = jsonschema::options()
        .with_retriever(LocalFixtureRetrieve)
        .build(&schema_json)
        .expect("schema itself compiles");

    let instance = sample_bom();
    let messages: Vec<String> = validator
        .iter_errors(&instance)
        .map(|e| e.to_string())
        .collect();
    if !messages.is_empty() {
        panic!(
            "generated CBOM does not satisfy the CycloneDX 1.6 schema:\n{}",
            messages.join("\n")
        );
    }
}
