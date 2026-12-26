//! The directory with the control plane's identity and the signed scope.

use std::path::Path;

use prost::Message;
use sentinella_crypto::{scope::VerifiedScope, signing::PublicKey};
use sentinella_proto::v1;
use tonic::transport::{Certificate, Identity};

pub struct Config {
    pub scope: VerifiedScope,
    pub ca: Certificate,
    pub identity: Identity,
}

impl Config {
    /// Reads ca.pem, cert.pem, key.pem, scope.pub and scope.signed.
    pub fn load(directory: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let read = |name: &str| {
            let path = directory.join(name);
            std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))
        };
        Ok(Self {
            scope: load_scope(directory)?,
            ca: Certificate::from_pem(read("ca.pem")?),
            identity: Identity::from_pem(read("cert.pem")?, read("key.pem")?),
        })
    }
}

/// Reads scope.signed and checks it against scope.pub.
pub fn load_scope(directory: &Path) -> Result<VerifiedScope, Box<dyn std::error::Error>> {
    let read = |name: &str| {
        let path = directory.join(name);
        std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))
    };
    let key = PublicKey::from_bytes(read("scope.pub")?);
    let key = key.map_err(|_| "scope.pub is not valid")?;
    let signed = v1::SignedScope::decode(read("scope.signed")?.as_slice())?;
    Ok(VerifiedScope::verify(signed.into(), &key)?)
}
