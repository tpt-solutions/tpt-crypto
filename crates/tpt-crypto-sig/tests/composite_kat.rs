//! Known-answer tests for `id-MLDSA65-Ed25519-SHA512` (RFC 10073, Appendix E).
//!
//! The vector in `tests/kat/composite_mldsa65_ed25519.txt` is the RFC's own
//! `id-MLDSA65-Ed25519-SHA512` test case, extracted from the published JSON. It
//! covers the public key, the private key seeds, the signature over the RFC's
//! message with an empty context, and the signature with the RFC's context.

#![cfg(feature = "alloc")]

use tpt_crypto_sig::composite::{self, Signature, SigningKey, VerifyingKey};

const VECTOR: &str = include_str!("kat/composite_mldsa65_ed25519.txt");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// Look up a `name = hex` field in the vector file.
fn field(name: &str) -> Vec<u8> {
    for line in VECTOR.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(" = ") {
            if k.trim() == name {
                return unhex(v.trim());
            }
        }
    }
    panic!("missing field {name}");
}

#[test]
fn keygen_matches_rfc_public_key() {
    let sk_bytes = field("sk");
    let sk = SigningKey::from_bytes(&sk_bytes).expect("private key parses");
    assert_eq!(sk.verifying_key().to_bytes(), field("pk"));
}

// The RFC's ML-DSA half is hedged (randomized), so its bytes cannot be reproduced
// by a deterministic signer. The Ed25519 half is deterministic and must match exactly.
#[test]
fn ed25519_half_matches_rfc_empty_context() {
    let sk = SigningKey::from_bytes(&field("sk")).unwrap();
    let sig = composite::sign(&sk, b"", &field("m")).unwrap();
    assert_eq!(
        sig.0[composite::ML_SIG_LEN..],
        field("s")[composite::ML_SIG_LEN..]
    );
}

#[test]
fn ed25519_half_matches_rfc_with_context() {
    let sk = SigningKey::from_bytes(&field("sk")).unwrap();
    let sig = composite::sign(&sk, &field("ctx"), &field("m")).unwrap();
    assert_eq!(
        sig.0[composite::ML_SIG_LEN..],
        field("sWithContext")[composite::ML_SIG_LEN..]
    );
}

#[test]
fn hedged_and_deterministic_signatures_both_verify() {
    let sk = SigningKey::from_bytes(&field("sk")).unwrap();
    let vk = sk.verifying_key().clone();
    let m = field("m");
    let det = composite::sign(&sk, b"", &m).unwrap();
    let hedged = composite::sign_hedged(&sk, b"", &m, &[0x42u8; 32]).unwrap();
    assert_ne!(det.0, hedged.0, "hedged ML-DSA half should differ");
    composite::verify(&vk, b"", &m, &det.0).expect("deterministic verifies");
    composite::verify(&vk, b"", &m, &hedged.0).expect("hedged verifies");
}

#[test]
fn private_key_round_trips() {
    let bytes = field("sk");
    let sk = SigningKey::from_bytes(&bytes).unwrap();
    assert_eq!(sk.to_bytes(), bytes);
}

#[test]
fn verify_rfc_signatures() {
    let vk = VerifyingKey::from_bytes(&field("pk")).unwrap();
    let m = field("m");
    composite::verify(&vk, b"", &m, &field("s")).expect("empty-context signature verifies");
    composite::verify(&vk, &field("ctx"), &m, &field("sWithContext"))
        .expect("context signature verifies");
}

#[test]
fn verify_rejects_wrong_context_and_tampering() {
    let vk = VerifyingKey::from_bytes(&field("pk")).unwrap();
    let m = field("m");
    let s = field("s");
    // The empty-context signature must not verify under the RFC's context.
    assert!(composite::verify(&vk, &field("ctx"), &m, &s).is_err());
    // A flipped byte in the ML-DSA half must fail.
    let mut bad = s.clone();
    bad[10] ^= 1;
    assert!(composite::verify(&vk, b"", &m, &bad).is_err());
    // A flipped byte in the Ed25519 half must fail.
    let mut bad = s.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(composite::verify(&vk, b"", &m, &bad).is_err());
    // A different message must fail.
    assert!(composite::verify(&vk, b"", b"other", &s).is_err());
}

#[test]
fn length_checks() {
    assert!(SigningKey::from_bytes(&[0u8; 63]).is_err());
    assert!(VerifyingKey::from_bytes(&[0u8; 1983]).is_err());
    assert!(Signature::from_bytes(&[0u8; 3372]).is_err());
    let vk = VerifyingKey::from_bytes(&field("pk")).unwrap();
    assert!(composite::verify(&vk, b"", b"m", &[0u8; 3372]).is_err());
    let long_ctx = vec![0u8; 256];
    let sk = SigningKey::from_bytes(&field("sk")).unwrap();
    assert!(composite::sign(&sk, &long_ctx, b"m").is_err());
}

#[test]
fn signature_round_trips_through_bytes() {
    let s = Signature::from_bytes(&field("s")).unwrap();
    assert_eq!(s.0.as_slice(), field("s").as_slice());
}

#[test]
fn context_limit_is_inclusive_at_ctx_max() {
    // Mutation-run follow-up (2026-12-23): exactly CTX_MAX bytes is allowed.
    let sk = composite::keygen_from_seeds(&[7u8; 32], &[9u8; 32]);
    let at_max = vec![0u8; composite::CTX_MAX];
    assert!(
        composite::sign(&sk, &at_max, b"m").is_ok(),
        "CTX_MAX bytes is allowed"
    );
    let over = vec![0u8; composite::CTX_MAX + 1];
    assert!(
        composite::sign(&sk, &over, b"m").is_err(),
        "CTX_MAX + 1 is rejected"
    );
}
