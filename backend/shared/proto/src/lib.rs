//! gRPC stubs for `agent.proto`, plus conversions between its enums and `sentinella-types`.

pub mod v1 {
    tonic::include_proto!("sentinella.v1");
}

/// Where every agent serves the `Agent` service, on the addresses its scope entry lists.
pub const AGENT_PORT: u16 = 7444;

use sentinella_types::{event, finding, remediation, scope, service};

/// The sender left an enum field unset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unspecified(pub &'static str);

impl std::fmt::Display for Unspecified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} is unspecified", self.0)
    }
}

impl std::error::Error for Unspecified {}

/// Both matches are exhaustive, so a variant added on one side only does not compile.
macro_rules! convert_enum {
    ($module:ident::$name:ident { $($variant:ident),+ $(,)? }) => {
        impl From<$module::$name> for v1::$name {
            fn from(v: $module::$name) -> Self {
                match v { $($module::$name::$variant => Self::$variant),+ }
            }
        }

        impl TryFrom<v1::$name> for $module::$name {
            type Error = Unspecified;

            fn try_from(v: v1::$name) -> Result<Self, Unspecified> {
                match v {
                    v1::$name::Unspecified => Err(Unspecified(stringify!($name))),
                    $(v1::$name::$variant => Ok(Self::$variant)),+
                }
            }
        }
    };
}

convert_enum!(event::HandshakeFailure {
    Refused,
    Client,
    Service
});
convert_enum!(finding::Primitive {
    Rsa,
    Dsa,
    Dh,
    Ecdh,
    Ecdsa,
    Ec,
    X25519,
    Ed25519,
    MlKem,
    MlDsa,
    X25519Mlkem768,
});
convert_enum!(finding::Usage {
    KeyExchange,
    Signature,
    Unknown
});
convert_enum!(finding::HowFound {
    Ebpf,
    ActiveProbe,
    StaticScan,
    BuildTime
});
convert_enum!(service::LinkType {
    Dynamic,
    Static,
    Appliance,
    Unknown
});
convert_enum!(service::Proto { Tcp, Udp });
convert_enum!(remediation::RemediationClass {
    Interposer,
    Proxy,
    Plan
});
convert_enum!(remediation::State {
    Discovered,
    Staged,
    Hybrid,
    PqcPreferred,
    ClassicalDeprecated
});

impl From<scope::SignedScope> for v1::SignedScope {
    fn from(s: scope::SignedScope) -> Self {
        Self {
            manifest: s.manifest,
            ed25519_signature: s.signature.ed25519,
            ml_dsa_65_signature: s.signature.ml_dsa_65,
            probe_host_ids: vec![],
        }
    }
}

impl From<v1::SignedScope> for scope::SignedScope {
    fn from(s: v1::SignedScope) -> Self {
        Self {
            manifest: s.manifest,
            signature: scope::DualSignature {
                ed25519: s.ed25519_signature,
                ml_dsa_65: s.ml_dsa_65_signature,
            },
        }
    }
}
