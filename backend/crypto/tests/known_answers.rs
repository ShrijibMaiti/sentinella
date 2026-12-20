//! NIST's own test vectors for FIPS 203 and 204, so that a build with a broken or wrong algorithm
//! cannot pass just because it agrees with itself. `known_answers.json` has all of them for our
//! parameter sets that the API can take: not those with a seed for ML-KEM or a context for ML-DSA.

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::signature::{UnparsedPublicKey, ML_DSA_65};
use sentinella_crypto::signing::SigningKey;
use serde_json::Value;

fn cases(algorithm: &str, function: &str) -> Vec<Value> {
    let all: Value = serde_json::from_str(include_str!("known_answers.json")).unwrap();
    let cases = all[algorithm][function].as_array().unwrap().clone();
    assert!(!cases.is_empty());
    cases
}

fn bytes(hex: &Value) -> Vec<u8> {
    let pairs = hex.as_str().unwrap().as_bytes().chunks(2);
    let byte = |pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    pairs.map(byte).collect()
}

/// Half of the ciphertexts were modified. Those give a secret too, but a useless one.
#[test]
fn ml_kem_768_decapsulates() {
    for case in cases("ml_kem_768", "decapsulation") {
        let key = DecapsulationKey::new(&ML_KEM_768, &bytes(&case["private_key"])).unwrap();
        let ciphertext = bytes(&case["ciphertext"]);
        let secret = key.decapsulate(Ciphertext::from(&*ciphertext)).unwrap();
        assert_eq!(
            secret.as_ref(),
            bytes(&case["shared_secret"]),
            "{}",
            case["case"]
        );
    }
}

#[test]
fn ml_kem_768_refuses_bad_keys() {
    let ciphertext = bytes(&cases("ml_kem_768", "decapsulation")[0]["ciphertext"]);
    for case in cases("ml_kem_768", "private_keys") {
        let key = DecapsulationKey::new(&ML_KEM_768, &bytes(&case["key"]));
        let used = key.is_ok_and(|key| key.decapsulate(Ciphertext::from(&*ciphertext)).is_ok());
        assert_eq!(used, case["valid"], "{}", case["case"]);
    }
    for case in cases("ml_kem_768", "public_keys") {
        let key = EncapsulationKey::new(&ML_KEM_768, &bytes(&case["key"]));
        let used = key.is_ok_and(|key| key.encapsulate().is_ok());
        assert_eq!(used, case["valid"], "{}", case["case"]);
    }
}

#[test]
fn ml_dsa_65_derives_keys() {
    for case in cases("ml_dsa_65", "key_generation") {
        let seed = [vec![0; 32], bytes(&case["seed"])].concat();
        let public_key = SigningKey::from_seed(&seed).unwrap().public_key();
        let ml_dsa = &public_key.as_bytes()[32..];
        assert_eq!(ml_dsa, bytes(&case["public_key"]), "{}", case["case"]);
    }
}

#[test]
fn ml_dsa_65_verifies() {
    for case in cases("ml_dsa_65", "verification") {
        let key = UnparsedPublicKey::new(&ML_DSA_65, bytes(&case["public_key"]));
        let verified = key.verify(&bytes(&case["message"]), &bytes(&case["signature"]));
        assert_eq!(verified.is_ok(), case["valid"], "{}", case["case"]);
    }
}
