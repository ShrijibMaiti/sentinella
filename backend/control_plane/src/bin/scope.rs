//! Signs scope manifests. Keep the seed off the control plane: whoever holds it decides
//! which hosts Sentinella may touch.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

use chrono::Utc;
use prost::Message;
use sentinella_crypto::{scope::VerifiedScope, signing::SigningKey};
use sentinella_proto::v1;
use sentinella_types::scope::SignedScope;

// The message, not the error's debug form that returning it from main would print.
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["keygen", seed_file, public_file] => {
            let seed = SigningKey::generate_seed()?;
            // create_new: never overwrite a key that existing manifests depend on.
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(seed_file)
                .map_err(|e| format!("{seed_file}: {e}"))?
                .write_all(&seed)?;
            fs::write(
                public_file,
                SigningKey::from_seed(&seed)?.public_key().as_bytes(),
            )?;
        }
        ["sign", seed_file, manifest_file, signed_file] => {
            let key = SigningKey::from_seed(&fs::read(seed_file)?)
                .map_err(|_| format!("{seed_file} is not a valid seed"))?;
            let manifest = fs::read(manifest_file)?;
            let signature = key.sign(&manifest)?;
            // Catches a malformed manifest here instead of on every agent.
            let signed = SignedScope {
                manifest,
                signature,
            };
            let scope = VerifiedScope::verify(signed, &key.public_key())?;
            let manifest = scope.manifest();
            // Every agent would refuse it, so it is better refused here.
            if manifest.expires_at <= manifest.issued_at || manifest.expires_at <= Utc::now() {
                return Err(format!(
                    "{manifest_file} expires at {}, which is already past or before it is issued",
                    manifest.expires_at
                )
                .into());
            }
            fs::write(
                signed_file,
                v1::SignedScope::from(scope.signed().clone()).encode_to_vec(),
            )?;
            println!(
                "signed scope v{}: {} host(s), expires {}",
                manifest.version,
                manifest.hosts.len(),
                manifest.expires_at
            );
        }
        _ => {
            return Err(
                "usage: sentinella-scope keygen <seed-file> <public-key-file> | \
                        sign <seed-file> <manifest.json> <signed-file>"
                    .into(),
            )
        }
    }
    Ok(())
}
