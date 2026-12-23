//! `Nonce::from_slice` accepts exactly `N` bytes (mutation-run follow-up, 2026-12-23).

use tpt_crypto_aead::Nonce;

#[test]
fn from_slice_accepts_exactly_n_bytes() {
    let nonce = Nonce::<12>::from_slice(&[7u8; 12]).expect("12 bytes is the nonce length");
    assert_eq!(nonce.0, [7u8; 12]);
    assert!(Nonce::<12>::from_slice(&[0u8; 11]).is_err());
    assert!(Nonce::<12>::from_slice(&[0u8; 13]).is_err());
    assert!(Nonce::<12>::from_slice(&[]).is_err());
}
