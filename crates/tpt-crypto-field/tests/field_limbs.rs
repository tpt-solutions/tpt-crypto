//! Tests for the raw Montgomery limbs exposed by `FieldElement::to_montgomery_limbs`.
//!
//! A mutant that returns a constant limb array (all zero or all one) passes every
//! value-level test, because the value is read back through `to_integer`, which
//! does not use that accessor. These tests tie the limbs to the element's value.

use tpt_crypto_field::{Bls12381Fp, Field, P256Base, MAX_LIMBS};

#[test]
fn montgomery_limbs_are_not_constant_for_nonzero_elements() {
    for v in [1u64, 2, 7, 0xDEAD_BEEF, u64::MAX] {
        let limbs = Bls12381Fp::from_u64(v).to_montgomery_limbs();
        assert_ne!(limbs, [0u64; MAX_LIMBS], "limbs of {v} are not zero");
        assert_ne!(limbs, [1u64; MAX_LIMBS], "limbs of {v} are not all ones");
    }
}

#[test]
fn montgomery_limbs_follow_the_multiplicative_identity() {
    // Multiplying by one in Montgomery form leaves the representation unchanged.
    // This checks the accessor against the arithmetic that consumes it.
    let one = Bls12381Fp::one();
    let x = Bls12381Fp::from_u64(0x1234_5678_9ABC_DEF0);
    assert_eq!(x.mul(&one).to_montgomery_limbs(), x.to_montgomery_limbs());
    let p = P256Base::from_u64(0xFEED_FACE);
    assert_eq!(
        p.mul(&P256Base::one()).to_montgomery_limbs(),
        p.to_montgomery_limbs()
    );
}

#[test]
fn montgomery_limbs_distinguish_distinct_elements() {
    let a = Bls12381Fp::from_u64(3).to_montgomery_limbs();
    let b = Bls12381Fp::from_u64(4).to_montgomery_limbs();
    assert_ne!(a, b);
}

#[test]
fn integer_round_trip_matches_montgomery_value() {
    for v in [1u64, 99, u64::MAX] {
        let x = Bls12381Fp::from_u64(v);
        let int = x.to_integer();
        assert_eq!(Bls12381Fp::from_limbs(int), x, "round trip for {v}");
        assert_eq!(int[0], v, "small value reads back as the integer");
    }
}
