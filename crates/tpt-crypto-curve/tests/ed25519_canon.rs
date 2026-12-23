//! Direct tests for Ed25519 point and scalar encodings. These cover functions that
//! the RFC 8032 vectors reach only indirectly: the sign-bit recovery in
//! `decompress`, scalar canonicality (RFC 8032 §5.1.7), scalar encoding round-trips,
//! and the Edwards-to-Montgomery coordinate map.

use tpt_crypto_curve::edwards25519::scalar::{
    from_le32, is_canonical_le32, reduce_wide_le, to_le32, ORDER_LE,
};
use tpt_crypto_curve::edwards25519::EdwardsPoint;

fn scalar_le(k: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[0] = k;
    s
}

/// `L - 1`, from the little-endian order `L`.
fn order_minus_one() -> [u8; 32] {
    let mut b = ORDER_LE;
    b[0] -= 1;
    b
}

#[test]
fn decompress_recovers_both_signs_for_small_multiples() {
    let b = EdwardsPoint::basepoint();
    let mut signs = [false; 2];
    for k in 1u8..=24 {
        let p = b.mul(&scalar_le(k));
        for q in [p, p.neg()] {
            let c = q.compress();
            signs[usize::from(c[31] >> 7)] = true;
            let dec = EdwardsPoint::decompress(&c);
            assert!(dec.is_some().into_bool(), "decompress failed for k={k}");
            assert_eq!(dec.unwrap().compress(), c, "round-trip for k={k}");
        }
    }
    assert!(signs[0] && signs[1], "both x signs must be exercised");
}

#[test]
fn decompress_rejects_non_point_y() {
    // y = 2 is not the y-coordinate of a point on the curve: x^2 is a non-square.
    let mut c = [0u8; 32];
    c[0] = 2;
    assert!(!EdwardsPoint::decompress(&c).is_some().into_bool());
}

#[test]
fn scalar_canonicality_boundaries() {
    assert!(is_canonical_le32(&[0u8; 32]), "zero is canonical");
    assert!(is_canonical_le32(&order_minus_one()), "L-1 is canonical");
    assert!(!is_canonical_le32(&ORDER_LE), "L itself is not canonical");
    let mut l_plus_one = ORDER_LE;
    l_plus_one[0] += 1;
    assert!(!is_canonical_le32(&l_plus_one), "L+1 is not canonical");
    assert!(!is_canonical_le32(&[0xFF; 32]), "all-ones is not canonical");

    // Decided by the most significant byte alone.
    let mut below = [0u8; 32];
    below[31] = ORDER_LE[31] - 1;
    assert!(is_canonical_le32(&below));
    let mut above = [0u8; 32];
    above[31] = ORDER_LE[31] + 1;
    assert!(!is_canonical_le32(&above));
}

#[test]
fn scalar_encoding_round_trips() {
    for k in [0u8, 1, 7, 255] {
        let b = scalar_le(k);
        assert_eq!(to_le32(from_le32(&b)), b, "round-trip of {k}");
    }
    assert_eq!(to_le32(from_le32(&order_minus_one())), order_minus_one());
}

#[test]
fn reduce_wide_le_reduces_modulo_l() {
    let mut wide = [0u8; 64];
    wide[0] = 1;
    assert_eq!(to_le32(reduce_wide_le(&wide)), scalar_le(1));

    // 64-byte encoding of L reduces to zero.
    let mut wide_l = [0u8; 64];
    wide_l[..32].copy_from_slice(&ORDER_LE);
    assert_eq!(to_le32(reduce_wide_le(&wide_l)), [0u8; 32]);

    // L + 1 reduces to 1.
    let mut wide_l1 = wide_l;
    wide_l1[0] += 1;
    assert_eq!(to_le32(reduce_wide_le(&wide_l1)), scalar_le(1));
}

#[test]
fn basepoint_encoding_and_montgomery_u_match_rfc() {
    // RFC 8032 §5.1: the base point encodes y = 4/5 with sign bit 0.
    let mut want = [0x66u8; 32];
    want[0] = 0x58;
    assert_eq!(EdwardsPoint::basepoint().compress(), want);

    // The base point maps to Montgomery u = 9 (RFC 7748 §4.1). The field encoding is
    // big-endian, so the value 9 is the last byte and every other byte is zero.
    let u = EdwardsPoint::basepoint().to_montgomery_u().to_bytes();
    let last = u.len() - 1;
    assert_eq!(u[last], 9, "to_montgomery_u(B) must be 9");
    assert!(
        u[..last].iter().all(|&x| x == 0),
        "to_montgomery_u(B) must be 9"
    );
}
