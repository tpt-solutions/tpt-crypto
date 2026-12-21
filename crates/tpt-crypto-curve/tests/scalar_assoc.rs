//! Scalar-multiplication associativity: `k·(l·P) == (k·l)·P`.
//!
//! The scalars are kept small (`k, l < 2^32`) so the product `k·l` fits in a
//! `u64` and can be used directly as the reference scalar. The base point `P`
//! is itself a multiple `m·G` with a varying `m`, so the property is checked
//! at many points, not only at the generator.

use tpt_crypto_curve::edwards25519::EdwardsPoint;
use tpt_crypto_curve::weierstrass::{P256Point, P384Point};

/// Deterministic LCG so the test is reproducible without a proptest dependency.
struct Lcg(u64);

impl Lcg {
    fn next_u32(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 32) as u32
    }
}

/// Pairs `(k, l)` of non-zero scalars below 2^32, plus edge cases.
fn scalar_pairs(seed: u64, n: usize) -> Vec<(u64, u64)> {
    let mut rng = Lcg(seed);
    let mut out = vec![(1, 1), (2, 3), (0xffff_ffff, 1), (1, 0xffff_ffff)];
    for _ in 0..n {
        let k = u64::from(rng.next_u32()).max(1);
        let l = u64::from(rng.next_u32()).max(1);
        out.push((k, l));
    }
    out
}

fn be_bytes(x: u64, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    v[len - 8..].copy_from_slice(&x.to_be_bytes());
    v
}

fn le_bytes32(x: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&x.to_le_bytes());
    b
}

fn sec1_p256(p: &P256Point) -> Vec<u8> {
    let mut out = vec![0u8; 33];
    p.to_sec1_compressed(&mut out)
        .expect("point is not identity");
    out
}

fn sec1_p384(p: &P384Point) -> Vec<u8> {
    let mut out = vec![0u8; 49];
    p.to_sec1_compressed(&mut out)
        .expect("point is not identity");
    out
}

#[test]
fn p256_scalar_mul_is_associative() {
    let g = P256Point::generator();
    for (i, (k, l)) in scalar_pairs(0x256, 24).into_iter().enumerate() {
        // Base point P = m·G with m varying per case.
        let p = g.mul(&be_bytes(i as u64 + 2, 32));
        let lhs = p.mul(&be_bytes(l, 32)).mul(&be_bytes(k, 32));
        let rhs = p.mul(&be_bytes(k * l, 32));
        assert_eq!(sec1_p256(&lhs), sec1_p256(&rhs), "k={k} l={l} case={i}");
    }
}

#[test]
fn p384_scalar_mul_is_associative() {
    let g = P384Point::generator();
    for (i, (k, l)) in scalar_pairs(0x384, 12).into_iter().enumerate() {
        let p = g.mul(&be_bytes(i as u64 + 2, 48));
        let lhs = p.mul(&be_bytes(l, 48)).mul(&be_bytes(k, 48));
        let rhs = p.mul(&be_bytes(k * l, 48));
        assert_eq!(sec1_p384(&lhs), sec1_p384(&rhs), "k={k} l={l} case={i}");
    }
}

#[test]
fn ed25519_scalar_mul_is_associative() {
    let b = EdwardsPoint::basepoint();
    for (i, (k, l)) in scalar_pairs(0x25519, 24).into_iter().enumerate() {
        // Ed25519 `mul` takes a little-endian 32-byte scalar.
        let p = b.mul(&le_bytes32(i as u64 + 2));
        let lhs = p.mul(&le_bytes32(l)).mul(&le_bytes32(k));
        let rhs = p.mul(&le_bytes32(k * l));
        assert_eq!(lhs.compress(), rhs.compress(), "k={k} l={l} case={i}");
    }
}
