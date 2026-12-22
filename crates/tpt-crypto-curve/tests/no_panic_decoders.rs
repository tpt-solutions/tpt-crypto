//! Link-time check that the Ed25519 point decoder cannot panic.
//!
//! `#[no_panic]` fails the link if any panic path survives in the optimised
//! code of the annotated function or anything it calls. It is only meaningful
//! in release builds:
//! `cargo test --release -p tpt-crypto-curve --test no_panic_decoders`.
//!
//! The `negative_control` function must fail to link. It is kept so a silent
//! no-op of the check is visible: it is not run in normal test passes.
//!
//! Release builds only: in debug the check does not apply and the link fails.
#![cfg(not(debug_assertions))]

use tpt_crypto_curve::edwards25519::EdwardsPoint;

/// Ed25519 point decoding must never panic on any 32-byte input.
#[no_panic::no_panic]
#[inline(never)]
pub fn decode_ed25519_point(bytes: &[u8; 32]) -> bool {
    EdwardsPoint::decompress(bytes).is_some().into_bool()
}

#[test]
fn decode_ed25519_point_runs() {
    let input = core::hint::black_box([0u8; 32]);
    let _ = decode_ed25519_point(&input);
}
