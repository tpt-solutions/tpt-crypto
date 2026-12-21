//! Tests for the `FieldElement` operator and trait impls that the other suites
//! reach only through inherent methods: the `Neg` operator, the `CtSelect` trait,
//! and the high-byte check in `from_bytes`.

use tpt_crypto_ct::{Choice as CtChoice, CtSelect};
use tpt_crypto_field::{Bls12381Fp, CtEq, Field, P256Base};

#[test]
fn neg_operator_negates() {
    for v in [0u64, 1, 2, 977, u64::MAX] {
        let x = P256Base::from_u64(v);
        let n = -x;
        assert!(x.add(&n).is_zero().into_bool(), "x + (-x) == 0 for {v}");
        assert!(n.ct_eq(&x.neg()).into_bool(), "operator agrees with method for {v}");
        assert!((-n).ct_eq(&x).into_bool(), "-(-x) == x for {v}");
    }
    let z = -P256Base::zero();
    assert!(z.is_zero().into_bool(), "-0 == 0");
}

#[test]
fn ct_select_trait_convention_is_true_picks_a() {
    // `CtSelect::ct_select(cond, a, b)` returns `a` when `cond` is true. This is
    // the opposite of `Field::ct_select`, which returns `b` when `c` is true.
    let a = Bls12381Fp::from_u64(11);
    let b = Bls12381Fp::from_u64(22);
    let t = <Bls12381Fp as CtSelect>::ct_select(CtChoice::TRUE, a, b);
    let f = <Bls12381Fp as CtSelect>::ct_select(CtChoice::FALSE, a, b);
    assert!(t.ct_eq(&a).into_bool(), "true picks a");
    assert!(f.ct_eq(&b).into_bool(), "false picks b");
}

#[test]
fn from_bytes_rejects_nonzero_bytes_above_the_modulus_window() {
    // P-256 is 4 limbs in a 6-limb container, so bytes 0..16 of the 48-byte
    // encoding lie outside the window and must be zero.
    let x = P256Base::from_u64(5);
    let bytes = x.to_bytes();
    assert!(P256Base::from_bytes(&bytes).is_some().into_bool(), "canonical encoding");

    let mut one_high = bytes;
    one_high[0] = 1;
    assert!(
        P256Base::from_bytes(&one_high).is_none().into_bool(),
        "a single nonzero high byte is rejected"
    );

    // Two high bytes that XOR to zero must still be rejected.
    let mut two_high = bytes;
    two_high[0] = 1;
    two_high[1] = 1;
    assert!(
        P256Base::from_bytes(&two_high).is_none().into_bool(),
        "two cancelling high bytes are rejected"
    );
}
