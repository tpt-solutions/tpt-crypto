//! Pedersen commitments over the BLS12-381 G1 group.
//!
//! `commit(value, blind) = value·G + blind·H`, where `G` and `H` are derived by
//! RFC 9380 hash-to-curve from fixed, distinct labels, so no party knows the
//! discrete log of `H` with respect to `G`. The commitment is perfectly hiding
//! in the blinding factor and computationally binding in the value.
//!
//! Scalars are 32-byte big-endian strings. The commitment depends on each
//! scalar only modulo the group order `r`, because every point of G1 has order
//! `r`; values at or above `r` therefore commit exactly like their reduction.
//! Scalar multiplication is constant-time in the scalar.

use tpt_crypto_curve::bls12_381::G1;
use tpt_crypto_curve::hash_to_curve::hash_to_curve_bls12381_g1;

/// Domain-separation tag for the two generators.
const DST: &[u8] = b"TPT-CRYPTO-ZK-PEDERSEN-BLS12381G1_XMD:SHA-256_SSWU_RO_";

/// Pedersen commitment generators over BLS12-381 G1.
#[derive(Clone, Copy, Debug)]
pub struct BlsPedersenGens {
    /// Generator for the committed value.
    pub g: G1,
    /// Generator for the blinding factor.
    pub h: G1,
}

impl Default for BlsPedersenGens {
    fn default() -> Self {
        BlsPedersenGens {
            g: hash_to_curve_bls12381_g1(b"pedersen.g", DST),
            h: hash_to_curve_bls12381_g1(b"pedersen.h", DST),
        }
    }
}

impl BlsPedersenGens {
    /// `commit(value, blind) = [value]G + [blind]H`.
    #[must_use]
    pub fn commit(&self, value: &[u8; 32], blind: &[u8; 32]) -> G1 {
        self.g.mul(value).add(&self.h.mul(blind))
    }

    /// Commit a `u64` value (encoded big-endian into a scalar) with a scalar blind.
    #[must_use]
    pub fn commit_u64(&self, value: u64, blind: &[u8; 32]) -> G1 {
        self.commit(&scalar_from_u64(value), blind)
    }
}

/// A 32-byte big-endian scalar holding `v`.
#[must_use]
pub fn scalar_from_u64(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&v.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generators_are_valid_distinct_points() {
        let gens = BlsPedersenGens::default();
        for p in [gens.g, gens.h] {
            assert!(p.is_on_curve().into_bool());
            assert!(p.is_torsion_free().into_bool());
            assert!(!p.is_identity().into_bool());
        }
        assert_ne!(gens.g.to_compressed(), gens.h.to_compressed());
    }

    #[test]
    fn commitments_are_additively_homomorphic() {
        let gens = BlsPedersenGens::default();
        let (v1, v2) = (1_000u64, 2_345_678u64);
        let (b1, b2) = (scalar_from_u64(77), scalar_from_u64(9_001));
        let sum_c = gens.commit_u64(v1, &b1).add(&gens.commit_u64(v2, &b2));
        let joined = gens.commit_u64(v1 + v2, &scalar_from_u64(77 + 9_001));
        assert_eq!(sum_c.to_compressed(), joined.to_compressed());
    }

    #[test]
    fn different_blinds_hide_the_same_value() {
        let gens = BlsPedersenGens::default();
        let a = gens.commit_u64(42, &scalar_from_u64(1));
        let b = gens.commit_u64(42, &scalar_from_u64(2));
        assert_ne!(a.to_compressed(), b.to_compressed());
    }

    #[test]
    fn zero_commits_to_identity() {
        let gens = BlsPedersenGens::default();
        let zero = [0u8; 32];
        assert!(gens.commit(&zero, &zero).is_identity().into_bool());
    }

    #[test]
    fn commitment_is_a_subgroup_point_and_round_trips() {
        let gens = BlsPedersenGens::default();
        let c = gens.commit_u64(123_456_789, &scalar_from_u64(31_337));
        assert!(c.is_torsion_free().into_bool());
        let bytes = c.to_compressed();
        let back = G1::from_compressed(&bytes).expect("valid compressed point");
        assert_eq!(back.to_compressed(), bytes);
    }

    /// Regression pin for the generators: any change to the hash-to-curve
    /// suite, the DST, or the labels changes every commitment, so it must be
    /// deliberate. The bytes come from this implementation, not an external
    /// vector.
    #[test]
    fn generator_regression_pin() {
        let gens = BlsPedersenGens::default();
        assert_eq!(gens.g.to_compressed(), PIN_G);
        assert_eq!(gens.h.to_compressed(), PIN_H);
    }

    const PIN_G: [u8; 48] = [
        0xae, 0x1f, 0x4d, 0xed, 0x04, 0xc8, 0x81, 0x42, 0x0f, 0xcb, 0x22, 0xac, 0xe8, 0x30, 0x22,
        0x5e, 0x85, 0x10, 0xe8, 0x18, 0x30, 0xd8, 0xef, 0x8c, 0x6d, 0x88, 0xd0, 0xb9, 0xff, 0xbb,
        0xc2, 0x93, 0x35, 0x10, 0x75, 0x07, 0xb8, 0xa8, 0x72, 0xa6, 0xc9, 0x3e, 0x97, 0xb6, 0x81,
        0xc0, 0xa5, 0xe6,
    ];
    const PIN_H: [u8; 48] = [
        0x89, 0xff, 0x1f, 0xb5, 0xf1, 0x6f, 0x75, 0x60, 0x9f, 0x82, 0x11, 0x41, 0x11, 0x27, 0xf3,
        0x73, 0xf7, 0xed, 0xdf, 0x73, 0xec, 0x7b, 0x74, 0xf5, 0x8e, 0xd0, 0x3a, 0x2d, 0x53, 0xd0,
        0x2f, 0x58, 0x0a, 0x1b, 0x02, 0x5d, 0xae, 0xbd, 0x21, 0x78, 0xaf, 0x8a, 0x45, 0xcc, 0xe6,
        0xb9, 0x4d, 0x20,
    ];
}
