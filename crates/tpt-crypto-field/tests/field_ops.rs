//! Tests for the `FieldElement` operator and trait impls that the other suites
//! reach only through inherent methods: the `Neg` operator, the `CtSelect` trait,
//! and the high-byte check in `from_bytes`.

use tpt_crypto_ct::{Choice as CtChoice, CtSelect};
use tpt_crypto_field::{Bls12381Fp, CtEq, Field, P256Base, MAX_LIMBS};

#[test]
fn neg_operator_negates() {
    for v in [0u64, 1, 2, 977, u64::MAX] {
        let x = P256Base::from_u64(v);
        let n = -x;
        assert!(x.add(&n).is_zero().into_bool(), "x + (-x) == 0 for {v}");
        assert!(
            n.ct_eq(&x.neg()).into_bool(),
            "operator agrees with method for {v}"
        );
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
    assert!(
        P256Base::from_bytes(&bytes).is_some().into_bool(),
        "canonical encoding"
    );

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

#[test]
fn field_trait_arithmetic_matches_the_values() {
    // `Field::add`, `sub`, `mul` and `zero` are separate impls from the inherent
    // methods. Check each against a known value, not just against the inherent one.
    let a = P256Base::from_u64(1_234_567);
    let b = P256Base::from_u64(7_654_321);
    assert!(
        Field::add(&a, &b) == P256Base::from_u64(8_888_888),
        "Field::add"
    );
    assert!(
        Field::sub(&b, &a) == P256Base::from_u64(6_419_754),
        "Field::sub"
    );
    assert!(
        Field::mul(&a, &b) == a.mul(&b),
        "Field::mul agrees with the method"
    );
    assert!(
        Field::mul(&a, &b) == P256Base::from_u64(1_234_567).mul(&P256Base::from_u64(7_654_321)),
        "Field::mul value"
    );
    assert!(
        <P256Base as Field>::zero().is_zero().into_bool(),
        "Field::zero is zero"
    );
    assert!(!<P256Base as Field>::zero()
        .ct_eq(&P256Base::one())
        .into_bool());
}

#[test]
fn debug_and_display_print_the_integer_in_hex() {
    let x = P256Base::from_u64(0xABCD);
    // One 16-digit group per limb, most significant first.
    let want = format!(
        "FieldElement(0x{}{:016x})",
        "0000000000000000".repeat(MAX_LIMBS - 1),
        0xABCDu64
    );
    assert_eq!(format!("{:?}", x), want, "Debug");
    assert_eq!(format!("{}", x), want, "Display matches Debug");
}
