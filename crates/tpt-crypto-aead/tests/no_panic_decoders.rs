//! Link-time check that the AEAD tag parser cannot panic.
//!
//! `#[no_panic]` fails the release link if a panic path survives in the
//! optimised code. Run with:
//! `cargo test --release -p tpt-crypto-aead --test no_panic_decoders`.
//!
//! Release builds only: in debug the check does not apply and the link fails.
#![cfg(not(debug_assertions))]

use tpt_crypto_aead::Tag;

/// Parses a 16-byte tag from an attacker-controlled slice of any length.
#[no_panic::no_panic]
#[inline(never)]
pub fn parse_tag16(bytes: &[u8]) -> bool {
    Tag::<16>::from_slice(bytes).is_ok()
}

#[test]
fn tag_parse_runs() {
    let b = core::hint::black_box([0u8; 17]);
    let _ = parse_tag16(&b);
}
