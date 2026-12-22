//! Link-time checks that the fixed-size and slice-based decoders cannot panic.
//!
//! Each `#[no_panic]` function fails the release link if any panic path
//! survives in its optimised code or in anything it calls. Run with:
//! `cargo test --release -p tpt-crypto-sig --test no_panic_decoders`.
//!
//! Release builds only: in debug the check does not apply and the link fails.
#![cfg(not(debug_assertions))]

use tpt_crypto_sig::ecdsa::{Signature as EcdsaSignature, P256};
use tpt_crypto_sig::ed25519::{Signature, VerifyingKey};
use tpt_crypto_sig::encoding::{ed25519_public_from_spki, ed25519_seed_from_pkcs8};

/// Parses a 32-byte Ed25519 public key (includes point decompression).
#[no_panic::no_panic]
#[inline(never)]
pub fn parse_ed25519_public_key(bytes: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(bytes).is_ok()
}

/// Builds a signature from 64 bytes (no validation; must be total).
#[no_panic::no_panic]
#[inline(never)]
pub fn parse_ed25519_signature(bytes: [u8; 64]) -> Signature {
    Signature::from_bytes(bytes)
}

/// DER SubjectPublicKeyInfo decoder for Ed25519.
#[no_panic::no_panic]
#[inline(never)]
pub fn parse_ed25519_spki(der: &[u8]) -> bool {
    ed25519_public_from_spki(der).is_ok()
}

/// PKCS#8 decoder for an Ed25519 seed.
#[no_panic::no_panic]
#[inline(never)]
pub fn parse_ed25519_pkcs8(der: &[u8]) -> bool {
    ed25519_seed_from_pkcs8(der).is_ok()
}

/// Strict DER parser for an ECDSA P-256 `(r, s)` signature.
#[no_panic::no_panic]
#[inline(never)]
pub fn parse_ecdsa_p256_der(der: &[u8]) -> bool {
    EcdsaSignature::<P256>::from_der(der).is_ok()
}

#[test]
fn decoders_run() {
    let _ = parse_ecdsa_p256_der(&core::hint::black_box([0x30u8, 0x00]));
    let key = core::hint::black_box([0u8; 32]);
    let sig = core::hint::black_box([0u8; 64]);
    let der = core::hint::black_box([0x30u8, 0x00]);
    let _ = parse_ed25519_public_key(&key);
    let _ = parse_ed25519_signature(sig);
    let _ = parse_ed25519_spki(&der);
    let _ = parse_ed25519_pkcs8(&der);
}
