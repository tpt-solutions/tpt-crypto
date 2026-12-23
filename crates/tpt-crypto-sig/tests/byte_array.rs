//! `ByteArray::from_slice` returns `Some` only for an exact-length slice
//! (mutation-run follow-up, 2026-12-23).

use tpt_crypto_sig::bytes::ByteArray;

#[test]
fn byte_array_from_slice_is_exact_length() {
    assert_eq!(
        <[u8; 4] as ByteArray>::from_slice(&[1, 2, 3, 4]),
        Some([1, 2, 3, 4])
    );
    assert_eq!(<[u8; 4] as ByteArray>::from_slice(&[1, 2, 3]), None);
    assert_eq!(<[u8; 4] as ByteArray>::from_slice(&[1, 2, 3, 4, 5]), None);
}
