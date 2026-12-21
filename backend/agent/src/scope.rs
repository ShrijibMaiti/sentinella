//! The agent's copy of the signed scope. It is kept on disk so that a restart can neither
//! lose the scope nor be used to slip in an older one.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use prost::Message;
use sentinella_crypto::scope::{ScopeError, VerifiedScope};
use sentinella_crypto::signing::PublicKey;
use sentinella_proto::v1;
use sentinella_types::scope::SignedScope;

#[derive(Debug)]
pub enum OfferError {
    Scope(ScopeError),
    /// Older than the scope held, or different content under the same version.
    NotNewer {
        held: u64,
        offered: u64,
    },
    Io(io::Error),
}

impl std::fmt::Display for OfferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Scope(e) => e.fmt(f),
            Self::NotNewer { held, offered } => {
                write!(f, "offered scope v{offered} does not supersede v{held}")
            }
            Self::Io(e) => write!(f, "cannot store scope: {e}"),
        }
    }
}

impl std::error::Error for OfferError {}

pub struct ScopeStore {
    key: PublicKey,
    path: PathBuf,
    current: Option<VerifiedScope>,
}

impl ScopeStore {
    /// A stored scope that does not verify is an error, not a fresh start: ignoring it would
    /// drop the protection against older versions.
    pub fn open(path: PathBuf, key: PublicKey) -> io::Result<Self> {
        let invalid = |e: String| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {e}", path.display()),
            )
        };
        let current = match fs::read(&path) {
            Ok(bytes) => {
                let signed = v1::SignedScope::decode(bytes.as_slice())
                    .map_err(|e| invalid(e.to_string()))?;
                let scope = VerifiedScope::verify(signed.into(), &key)
                    .map_err(|e| invalid(e.to_string()))?;
                Some(scope)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        Ok(Self { key, path, current })
    }

    /// `None` until a first scope arrives. Without one, the agent may do nothing.
    pub fn current(&self) -> Option<&VerifiedScope> {
        self.current.as_ref()
    }

    /// Accepts a strictly newer, correctly signed scope. Returns whether it changed.
    pub fn offer(&mut self, signed: SignedScope) -> Result<bool, OfferError> {
        let scope = VerifiedScope::verify(signed, &self.key).map_err(OfferError::Scope)?;
        if let Some(current) = &self.current {
            if current.signed().manifest == scope.signed().manifest {
                return Ok(false);
            }
            let (held, offered) = (current.manifest().version, scope.manifest().version);
            if offered <= held {
                return Err(OfferError::NotNewer { held, offered });
            }
        }
        self.store(&scope).map_err(OfferError::Io)?;
        self.current = Some(scope);
        Ok(true)
    }

    fn store(&self, scope: &VerifiedScope) -> io::Result<()> {
        let signed = v1::SignedScope::from(scope.signed().clone());
        replace_file(&self.path, &signed.encode_to_vec())
    }
}

/// Write then rename, so a crash leaves either the old content or the new one.
pub(crate) fn replace_file(path: &Path, content: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension("tmp");
    let mut file = File::create(&temporary)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::rename(&temporary, path)
}
