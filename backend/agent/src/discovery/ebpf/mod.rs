//! Reads the crypto of real handshakes inside running programs, without touching them.

pub mod loader;

use rustls::SignatureScheme;
use sentinella_types::finding::{Primitive, Usage};

use self::loader::Handshake;
use super::active_probe::{is_dhe, is_rsa_key_transport, key_exchange, Reader};
use super::Crypto;

const SUPPORTED_VERSIONS: u16 = 43;
const KEY_SHARE: u16 = 51;
const TLS13: u16 = 0x0304;

/// What one handshake settled on.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Negotiated {
    pub key_exchange: Option<Crypto>,
    /// The server's signature. `None` for a resumed session, which has none.
    pub signature: Option<Crypto>,
    /// TLS names, such as `X25519MLKEM768` and `rsa_pss_rsae_sha256`.
    pub group: Option<String>,
    pub sigalg: Option<String>,
}

struct ServerHello {
    suite: u16,
    tls13: bool,
    group: Option<u16>,
}

impl ServerHello {
    /// `message` may be cut short, so every field after the suite is optional.
    fn parse(message: &[u8]) -> Option<Self> {
        let mut reader = Reader(message);
        reader.take(4 + 2 + 32)?;
        reader.vec8()?;
        let mut hello = Self {
            suite: reader.u16()?,
            tls13: false,
            group: None,
        };
        hello.parse_extensions(&mut reader);
        Some(hello)
    }

    fn parse_extensions(&mut self, reader: &mut Reader<'_>) -> Option<()> {
        reader.take(1 + 2)?;
        loop {
            let (id, length) = (reader.u16()?, reader.u16()?);
            match id {
                // Read in place: a post-quantum key share is longer than what was captured.
                KEY_SHARE => {
                    self.group = Some(reader.u16()?);
                    reader.take(usize::from(length).checked_sub(2)?)?;
                }
                SUPPORTED_VERSIONS => self.tls13 = reader.u16()? == TLS13,
                _ => {
                    reader.take(length.into())?;
                }
            }
        }
    }
}

impl Handshake {
    pub fn negotiated(&self) -> Negotiated {
        let Some(hello) = ServerHello::parse(&self.hello) else {
            return Negotiated::default();
        };
        // A key share only exists in TLS 1.3, whose version field may have been cut off.
        let tls13 = hello.tls13 || hello.group.is_some();
        let plain = |primitive| Crypto {
            primitive,
            parameter: None,
            usage: Usage::KeyExchange,
        };
        if !tls13 && is_rsa_key_transport(hello.suite) {
            return Negotiated {
                key_exchange: Some(plain(Primitive::Rsa)),
                ..Negotiated::default()
            };
        }
        let group = match hello.group {
            None if !tls13 => group_id(&self.group),
            group => group,
        };
        let (signature, sigalg) = self.signature(tls13).unzip();
        Negotiated {
            key_exchange: match group {
                Some(id) => key_exchange(id),
                None => (!tls13 && is_dhe(hello.suite)).then(|| plain(Primitive::Dh)),
            },
            signature,
            group: group.map(|id| format!("{:?}", rustls::NamedGroup::from(id))),
            sigalg,
        }
    }

    /// The key type follows from the length of the signature, which each one fixes. An ECDSA
    /// signature is named for the NIST curve of its size, which `depmap` corrects from the
    /// certificate the service presented to the active probe.
    fn signature(&self, tls13: bool) -> Option<(Crypto, String)> {
        let digest = digest(&self.digest);
        let named = |primitive, parameter: Option<&str>, name: &str| {
            let crypto = Crypto {
                primitive,
                parameter: parameter.map(str::to_owned),
                usage: Usage::Signature,
            };
            Some((crypto, name.to_owned()))
        };
        let Some(digest) = digest else {
            return match self.signature_length {
                64 => named(Primitive::Ed25519, None, "ed25519"),
                114 => named(Primitive::Ec, Some("Ed448"), "ed448"),
                2420 => named(Primitive::MlDsa, Some("ML-DSA-44"), "mldsa44"),
                3309 => named(Primitive::MlDsa, Some("ML-DSA-65"), "mldsa65"),
                4627 => named(Primitive::MlDsa, Some("ML-DSA-87"), "mldsa87"),
                _ => None,
            };
        };
        let curve = match self.signature_length {
            0 => return None,
            1..=72 => "P-256",
            73..=104 => "P-384",
            // 128 is RSA-1024.
            129..=141 => "P-521",
            length => {
                let scheme = match tls13 || self.rsa_pss {
                    true => "rsa_pss_rsae",
                    false => "rsa_pkcs1",
                };
                let bits = (length * 8).to_string();
                return named(Primitive::Rsa, Some(&bits), &format!("{scheme}_{digest}"));
            }
        };
        // TLS names the curve after the digest, which TLS 1.2 does not tie together.
        let scheme = match digest.as_str() {
            "sha256" => "ecdsa_secp256r1",
            "sha384" => "ecdsa_secp384r1",
            "sha512" => "ecdsa_secp521r1",
            _ => "ecdsa",
        };
        named(Primitive::Ecdsa, Some(curve), &format!("{scheme}_{digest}"))
    }
}

/// `sha256` for both `SHA256` and `SHA2-256`. `None` if the algorithm has its own digest.
fn digest(name: &str) -> Option<String> {
    let name = name.to_ascii_lowercase().replace("sha2-", "sha");
    (!name.is_empty() && name != "undef").then_some(name)
}

/// The TLS name, such as `rsa_pss_rsae_sha256`. rustls has names of its own.
pub fn sigalg_name(scheme: SignatureScheme) -> String {
    let name = match scheme {
        SignatureScheme::RSA_PKCS1_SHA256 => "rsa_pkcs1_sha256",
        SignatureScheme::RSA_PKCS1_SHA384 => "rsa_pkcs1_sha384",
        SignatureScheme::RSA_PKCS1_SHA512 => "rsa_pkcs1_sha512",
        SignatureScheme::RSA_PSS_SHA256 => "rsa_pss_rsae_sha256",
        SignatureScheme::RSA_PSS_SHA384 => "rsa_pss_rsae_sha384",
        SignatureScheme::RSA_PSS_SHA512 => "rsa_pss_rsae_sha512",
        SignatureScheme::ECDSA_NISTP256_SHA256 => "ecdsa_secp256r1_sha256",
        SignatureScheme::ECDSA_NISTP384_SHA384 => "ecdsa_secp384r1_sha384",
        SignatureScheme::ECDSA_NISTP521_SHA512 => "ecdsa_secp521r1_sha512",
        SignatureScheme::ED25519 => "ed25519",
        SignatureScheme::ML_DSA_44 => "mldsa44",
        SignatureScheme::ML_DSA_65 => "mldsa65",
        SignatureScheme::ML_DSA_87 => "mldsa87",
        other => return format!("{other:?}"),
    };
    name.to_owned()
}

/// From OpenSSL's names, which are not the TLS ones.
fn group_id(name: &str) -> Option<u16> {
    Some(match name {
        "X25519" => 0x1d,
        "X448" => 0x1e,
        "prime256v1" | "P-256" | "secp256r1" => 0x17,
        "secp384r1" | "P-384" => 0x18,
        "secp521r1" | "P-521" => 0x19,
        "secp224r1" | "P-224" => 0x15,
        "secp256k1" => 0x16,
        "brainpoolP256r1" => 0x1a,
        "brainpoolP384r1" => 0x1b,
        "brainpoolP512r1" => 0x1c,
        _ => return None,
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A ServerHello choosing `suite`, with a TLS 1.3 key share if `group` is given.
    pub fn handshake(suite: u16, group: Option<u16>) -> Handshake {
        let mut hello = vec![2, 0, 0, 0, 3, 3];
        hello.extend([7; 32]);
        hello.push(0);
        hello.extend(suite.to_be_bytes());
        hello.push(0);
        if let Some(group) = group {
            hello.extend([0, 0, 0, 43, 0, 2, 3, 4, 0, 51, 4, 0x64]);
            hello.extend(group.to_be_bytes());
            hello.extend([0; 40]);
        }
        Handshake {
            is_server: false,
            hello,
            group: "prime256v1".to_owned(),
            digest: "SHA2-256".to_owned(),
            rsa_pss: false,
            signature_length: 256,
            key_used: true,
            key_in_module: false,
        }
    }

    fn describe(handshake: &Handshake) -> String {
        let negotiated = handshake.negotiated();
        let show = |crypto: &Option<Crypto>| match crypto {
            Some(c) => format!("{} {}", c.primitive, c.parameter.as_deref().unwrap_or("-")),
            None => "none".to_owned(),
        };
        let name = |name: &Option<String>| name.clone().unwrap_or_default();
        format!(
            "{}|{}|{}|{}",
            show(&negotiated.key_exchange),
            show(&negotiated.signature),
            name(&negotiated.group),
            name(&negotiated.sigalg),
        )
    }

    #[test]
    fn reads_what_was_negotiated() {
        // The key share is cut off, as a real one is. OpenSSL's group name is then stale.
        assert_eq!(
            describe(&handshake(0x1302, Some(0x11ec))),
            "x25519_mlkem768 -|rsa 2048|X25519MLKEM768|rsa_pss_rsae_sha256"
        );
        assert_eq!(
            describe(&handshake(0xc02f, None)),
            "ecdh P-256|rsa 2048|secp256r1|rsa_pkcs1_sha256"
        );
        assert_eq!(describe(&handshake(0x009c, None)), "rsa -|none||");

        let signed = |digest: &str, signature_length| {
            describe(&Handshake {
                digest: digest.to_owned(),
                signature_length,
                ..handshake(0x1302, Some(0x1d))
            })
        };
        for (digest, length, expected) in [
            ("SHA2-256", 70, "ecdsa P-256|X25519|ecdsa_secp256r1_sha256"),
            ("SHA384", 103, "ecdsa P-384|X25519|ecdsa_secp384r1_sha384"),
            ("", 64, "ed25519 -|X25519|ed25519"),
            ("", 3309, "ml_dsa ML-DSA-65|X25519|mldsa65"),
            ("SHA2-256", 0, "none|X25519|"),
        ] {
            assert_eq!(signed(digest, length), format!("x25519 -|{expected}"));
        }
        let truncated = Handshake {
            hello: vec![2, 0, 0],
            ..handshake(0, None)
        };
        assert_eq!(truncated.negotiated(), Negotiated::default());
    }
}
