//! Finds classical and post-quantum crypto in files on disk, by the byte patterns that survive
//! symbol stripping: curve constants, DH primes, algorithm OIDs, and PEM blocks. Read-only.
//!
//! It shows that crypto is present, not that it is used. Code that stores its constants in an
//! unusual form, as many X25519 implementations do, is missed.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use aho_corasick::AhoCorasick;
use rustls::pki_types::pem::{self, SectionKind};
use sentinella_types::finding::{Primitive, Usage};
use tracing::debug;

use super::Crypto;

const CHUNK: usize = 8 << 20;
/// Carried between chunks, so it bounds the longest pattern or PEM block that is always found.
const OVERLAP: usize = 64 << 10;

const UNKNOWN: Usage = Usage::Unknown;
const SIGNATURE: Usage = Usage::Signature;
const KEY_EXCHANGE: Usage = Usage::KeyExchange;

/// Searched in both byte orders, since libraries store them either way.
/// The P-521 prime is left out: a run of `ff` bytes also occurs in padding.
#[rustfmt::skip]
const CONSTANTS: &[(&str, Primitive, Option<&str>, Usage)] = &[
    // For each curve: prime, order, generator x.
    ("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", Primitive::Ec, Some("P-256"), UNKNOWN),
    ("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", Primitive::Ec, Some("P-256"), UNKNOWN),
    ("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", Primitive::Ec, Some("P-256"), UNKNOWN),
    ("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff", Primitive::Ec, Some("P-384"), UNKNOWN),
    ("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", Primitive::Ec, Some("P-384"), UNKNOWN),
    ("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7", Primitive::Ec, Some("P-384"), UNKNOWN),
    ("01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409", Primitive::Ec, Some("P-521"), UNKNOWN),
    ("c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66", Primitive::Ec, Some("P-521"), UNKNOWN),
    ("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", Primitive::Ec, Some("secp256k1"), UNKNOWN),
    ("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", Primitive::Ec, Some("secp256k1"), UNKNOWN),
    ("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", Primitive::Ec, Some("secp256k1"), UNKNOWN),
    // Field prime of Curve25519, then group order of Ed25519.
    ("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed", Primitive::X25519, None, KEY_EXCHANGE),
    ("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed", Primitive::Ed25519, None, SIGNATURE),
    // How every RFC 7919 (ffdhe) and RFC 2409/3526 (Oakley) prime starts, whatever its size.
    ("ffffffffffffffffadf85458a2bb4a9a", Primitive::Dh, None, KEY_EXCHANGE),
    ("ffffffffffffffffc90fdaa22168c234", Primitive::Dh, None, KEY_EXCHANGE),
];

/// Without the DER tag and length where long enough to be unique: libraries often omit them.
#[rustfmt::skip]
const OIDS: &[(&str, Primitive, Option<&str>, Usage)] = &[
    ("2a864886f70d010101", Primitive::Rsa, None, UNKNOWN),       // rsaEncryption
    ("2a864886f70d010105", Primitive::Rsa, None, SIGNATURE),     // sha1WithRSAEncryption
    ("2a864886f70d01010a", Primitive::Rsa, None, SIGNATURE),     // RSASSA-PSS
    ("2a864886f70d01010b", Primitive::Rsa, None, SIGNATURE),     // sha256WithRSAEncryption
    ("2a864886f70d01010c", Primitive::Rsa, None, SIGNATURE),     // sha384WithRSAEncryption
    ("2a864886f70d01010d", Primitive::Rsa, None, SIGNATURE),     // sha512WithRSAEncryption
    ("2a864886f70d010301", Primitive::Dh, None, KEY_EXCHANGE),   // dhKeyAgreement
    ("2a8648ce3e0201", Primitive::Dh, None, KEY_EXCHANGE),       // dhpublicnumber
    ("2a8648ce380401", Primitive::Dsa, None, SIGNATURE),         // id-dsa
    ("2a8648ce3d0401", Primitive::Ecdsa, None, SIGNATURE),       // ecdsa-with-SHA1
    ("2a8648ce3d040302", Primitive::Ecdsa, None, SIGNATURE),     // ecdsa-with-SHA256
    ("2a8648ce3d040303", Primitive::Ecdsa, None, SIGNATURE),     // ecdsa-with-SHA384
    ("2a8648ce3d040304", Primitive::Ecdsa, None, SIGNATURE),     // ecdsa-with-SHA512
    ("2a8648ce3d030107", Primitive::Ec, Some("P-256"), UNKNOWN),
    ("06052b81040022", Primitive::Ec, Some("P-384"), UNKNOWN),
    ("06052b81040023", Primitive::Ec, Some("P-521"), UNKNOWN),
    ("06052b8104000a", Primitive::Ec, Some("secp256k1"), UNKNOWN),
    ("06032b656e", Primitive::X25519, None, KEY_EXCHANGE),
    ("06032b6570", Primitive::Ed25519, None, SIGNATURE),
    ("608648016503040401", Primitive::MlKem, Some("ML-KEM-512"), KEY_EXCHANGE),
    ("608648016503040402", Primitive::MlKem, Some("ML-KEM-768"), KEY_EXCHANGE),
    ("608648016503040403", Primitive::MlKem, Some("ML-KEM-1024"), KEY_EXCHANGE),
    ("608648016503040311", Primitive::MlDsa, Some("ML-DSA-44"), SIGNATURE),
    ("608648016503040312", Primitive::MlDsa, Some("ML-DSA-65"), SIGNATURE),
    ("608648016503040313", Primitive::MlDsa, Some("ML-DSA-87"), SIGNATURE),
];

struct Patterns {
    searcher: AhoCorasick,
    /// By pattern index.
    meaning: Vec<Crypto>,
}

static PATTERNS: LazyLock<Patterns> = LazyLock::new(|| {
    let mut bytes: Vec<Vec<u8>> = vec![];
    let mut meaning = vec![];
    for (table, reversed_too) in [(CONSTANTS, true), (OIDS, false)] {
        for (hex, primitive, parameter, usage) in table {
            let crypto = Crypto {
                primitive: *primitive,
                parameter: parameter.map(str::to_owned),
                usage: *usage,
            };
            let pattern: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("the table is valid hex"))
                .collect();
            if reversed_too {
                bytes.push(pattern.iter().rev().copied().collect());
                meaning.push(crypto.clone());
            }
            bytes.push(pattern);
            meaning.push(crypto);
        }
    }
    Patterns {
        searcher: AhoCorasick::new(bytes).expect("the table is small"),
        meaning,
    }
});

#[derive(Debug, Default)]
pub struct Scan {
    pub found: Vec<(PathBuf, BTreeSet<Crypto>)>,
    pub files: usize,
    /// Files and directories that could not be read, usually for lack of permission.
    pub unreadable: usize,
}

/// Reads every regular file under `roots`. Symbolic links are never followed and other file
/// systems never entered, so nothing outside the authorized directories is read.
/// `allowed` is asked before every file and chunk; `false` ends the scan.
pub fn scan(roots: &[String], allowed: &dyn Fn() -> bool) -> Scan {
    let mut scan = Scan::default();
    for root in roots {
        let root = Path::new(root);
        let device = match fs::symlink_metadata(root) {
            Ok(metadata) if metadata.is_dir() => metadata.dev(),
            Ok(_) => {
                debug!(path = ?root, "scan path is not a real directory");
                scan.unreadable += 1;
                continue;
            }
            Err(error) => {
                debug!(path = ?root, %error, "cannot read");
                scan.unreadable += 1;
                continue;
            }
        };
        let mut pending = vec![root.to_owned()];
        while let Some(path) = pending.pop() {
            if !allowed() {
                return scan;
            }
            if let Err(error) = scan.visit(&path, device, allowed, &mut pending) {
                debug!(?path, %error, "cannot read");
                scan.unreadable += 1;
            }
        }
    }
    scan
}

impl Scan {
    fn visit(
        &mut self,
        path: &Path,
        device: u64,
        allowed: &dyn Fn() -> bool,
        pending: &mut Vec<PathBuf>,
    ) -> io::Result<()> {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.dev() != device {
            return Ok(());
        }
        if metadata.is_dir() {
            for entry in fs::read_dir(path)? {
                pending.push(entry?.path());
            }
        } else if metadata.is_file() {
            // The path may have been swapped since the check above: refuse a link, and do not
            // hang on a FIFO.
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)?;
            if !file.metadata()?.is_file() {
                return Ok(());
            }
            let found = scan_file(file, allowed)?;
            self.files += 1;
            if !found.is_empty() {
                self.found.push((path.to_owned(), found));
            }
        }
        Ok(())
    }
}

fn scan_file(mut file: File, allowed: &dyn Fn() -> bool) -> io::Result<BTreeSet<Crypto>> {
    let mut found = BTreeSet::new();
    let mut buffer = vec![];
    loop {
        if !allowed() {
            return Err(ErrorKind::PermissionDenied.into());
        }
        if (&mut file).take(CHUNK as u64).read_to_end(&mut buffer)? == 0 {
            return Ok(found);
        }
        match_bytes(&buffer, &mut found);
        match_pem(&buffer, &mut found);
        buffer.drain(..buffer.len().saturating_sub(OVERLAP));
    }
}

fn match_bytes(bytes: &[u8], found: &mut BTreeSet<Crypto>) {
    for hit in PATTERNS.searcher.find_overlapping_iter(bytes) {
        let crypto = &PATTERNS.meaning[hit.pattern()];
        if !found.contains(crypto) {
            found.insert(crypto.clone());
        }
    }
}

/// Keys and certificates in PEM form, on their own or embedded in a binary.
fn match_pem(bytes: &[u8], found: &mut BTreeSet<Crypto>) {
    for start in memchr::memmem::find_iter(bytes, b"-----BEGIN ") {
        let end = bytes.len().min(start + OVERLAP);
        let Ok(Some((kind, der))) = pem::from_buf(&mut &bytes[start..end]) else {
            continue;
        };
        match_bytes(&der, found);
        // PKCS#1 keys carry no OID.
        if kind == SectionKind::RsaPrivateKey {
            found.insert(Crypto {
                primitive: Primitive::Rsa,
                parameter: None,
                usage: UNKNOWN,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn p256() -> Crypto {
        Crypto {
            primitive: Primitive::Ec,
            parameter: Some("P-256".to_owned()),
            usage: UNKNOWN,
        }
    }

    /// The P-256 prime, least significant byte first.
    fn prime() -> Vec<u8> {
        let mut prime = vec![0xff; 12];
        prime.extend([0; 12]);
        prime.extend([1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
        prime
    }

    fn roots(path: &Path) -> Vec<String> {
        vec![path.to_str().unwrap().to_owned()]
    }

    #[test]
    fn finds_a_constant_across_a_chunk_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let mut bytes = vec![0; CHUNK - 10];
        bytes.extend(prime());
        fs::write(dir.path().join("binary"), bytes).unwrap();
        fs::write(dir.path().join("plain"), b"nothing here").unwrap();

        let scan = scan(&roots(dir.path()), &|| true);
        assert_eq!((scan.files, scan.unreadable), (2, 0));
        assert_eq!(
            scan.found,
            [(dir.path().join("binary"), BTreeSet::from([p256()]))]
        );
    }

    #[test]
    fn finds_a_pem_key_embedded_in_a_binary() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut found = BTreeSet::new();
        let bytes = [b"\x7fELF\0\0", key.serialize_pem().as_bytes(), b"\0\0"].concat();
        match_pem(&bytes, &mut found);
        assert_eq!(found, BTreeSet::from([p256()]));
    }

    #[test]
    fn reads_nothing_outside_the_authorized_directories() {
        let (inside, outside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        fs::write(outside.path().join("secret"), prime()).unwrap();
        symlink(outside.path(), inside.path().join("dir")).unwrap();
        symlink(outside.path().join("secret"), inside.path().join("file")).unwrap();
        let linked_root = inside.path().join("dir");

        assert!(scan(&roots(inside.path()), &|| true).found.is_empty());
        assert!(scan(&roots(&linked_root), &|| true).found.is_empty());

        fs::write(inside.path().join("binary"), prime()).unwrap();
        assert_eq!(scan(&roots(inside.path()), &|| true).found.len(), 1);
        assert_eq!(scan(&roots(inside.path()), &|| false).files, 0);
    }
}
