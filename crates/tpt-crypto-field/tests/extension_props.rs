//! Direct property tests for the BLS12-381 extension tower `Fp2`, `Fp6`, `Fp12`.
//!
//! These exist to pin the tower's identities exactly. The general property suite
//! in `field_tests.rs` checks associativity and distributivity, which zero also
//! satisfies, and guards its sqrt and inverse checks with `if`, so a wrong `one()`
//! or a broken accessor can pass unnoticed. Here every identity is asserted, every
//! square must have a root, and every nonzero element must invert.

use tpt_crypto_field::{Bls12381Fp, Choice, CtEq, Field, Fp12, Fp2, Fp6};

type F = Bls12381Fp;

/// xorshift64 with a fixed seed, so the suite is deterministic.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

/// A full-width field element: `hi * 2^64 + lo`, reduced mod p.
fn fe(r: &mut Rng) -> F {
    let hi = F::from_u64(r.next());
    let lo = F::from_u64(r.next());
    let two64 = F::from_u64(u64::MAX).add(&F::one());
    hi.mul(&two64).add(&lo)
}

fn fp2(r: &mut Rng) -> Fp2 {
    Fp2::new(fe(r), fe(r))
}

fn fp6(r: &mut Rng) -> Fp6 {
    Fp6::new(fp2(r), fp2(r), fp2(r))
}

fn fp12(r: &mut Rng) -> Fp12 {
    Fp12::new(fp6(r), fp6(r))
}

fn eq<T: CtEq>(a: &T, b: &T) -> bool {
    a.ct_eq(b).into_bool()
}

fn choice(b: bool) -> Choice {
    Choice::from_bool(b)
}

// ---------------------------------------------------------------------------
// Fp2 = Fp[u] / (u^2 + 1)
// ---------------------------------------------------------------------------

#[test]
fn fp2_accessors_and_constructors() {
    let mut r = Rng(0x2001);
    for _ in 0..20 {
        let (a, b) = (fe(&mut r), fe(&mut r));
        let x = Fp2::new(a, b);
        assert!(eq(&x.c0(), &a), "c0() returns the constant term");
        assert!(eq(&x.c1(), &b), "c1() returns the u coefficient");
        assert!(eq(&x.c0, &a) && eq(&x.c1, &b), "public fields match");
        let n = r.next();
        assert!(eq(&Fp2::from_u64(n), &Fp2::new(F::from_u64(n), F::zero())));
    }
    assert!(Fp2::zero().is_zero().into_bool());
    assert!(!Fp2::one().is_zero().into_bool());
    assert!(!eq(&Fp2::one(), &Fp2::zero()), "one and zero differ");
    assert!(eq(&Fp2::one(), &Fp2::new(F::one(), F::zero())));
}

#[test]
fn fp2_ring_identities_are_exact() {
    let mut r = Rng(0x2002);
    for _ in 0..50 {
        let x = fp2(&mut r);
        let y = fp2(&mut r);
        assert!(eq(&x.add(&Fp2::zero()), &x), "x + 0 == x");
        assert!(eq(&x.mul(&Fp2::one()), &x), "x * 1 == x");
        assert!(eq(&Fp2::one().mul(&x), &x), "1 * x == x");
        assert!(eq(&Fp2::zero().mul(&x), &Fp2::zero()), "0 * x == 0");
        assert!(eq(&x.add(&x.neg()), &Fp2::zero()), "x + (-x) == 0");
        assert!(eq(&x.sub(&y), &x.add(&y.neg())), "x - y == x + (-y)");
        assert!(eq(&x.square(), &x.mul(&x)), "square == mul(x, x)");
        // (a + bu)(c + du) = (ac - bd) + (ad + bc)u, with u^2 = -1.
        let (a, b, c, d) = (x.c0, x.c1, y.c0, y.c1);
        let prod = x.mul(&y);
        assert!(eq(&prod.c0, &a.mul(&c).sub(&b.mul(&d))), "real part");
        assert!(eq(&prod.c1, &a.mul(&d).add(&b.mul(&c))), "u part");
    }
}

#[test]
fn fp2_u_squares_to_minus_one_and_nonresidue() {
    let u = Fp2::new(F::zero(), F::one());
    assert!(eq(&u.square(), &Fp2::new(F::one().neg(), F::zero())));
    // mul_by_nonresidue multiplies by xi = 1 + u.
    let xi = Fp2::new(F::one(), F::one());
    let mut r = Rng(0x2003);
    for _ in 0..20 {
        let x = fp2(&mut r);
        assert!(eq(&x.mul_by_nonresidue(), &x.mul(&xi)), "x * (1+u)");
    }
}

#[test]
fn fp2_conjugate_is_the_frobenius() {
    let mut r = Rng(0x2004);
    for _ in 0..20 {
        let x = fp2(&mut r);
        let c = x.conjugate();
        assert!(eq(&c.c0, &x.c0), "conjugate keeps the constant term");
        assert!(eq(&c.c1, &x.c1.neg()), "conjugate negates the u term");
        // x * conj(x) = norm(x) lies in Fp, so its u coefficient vanishes.
        assert!(eq(&x.mul(&c).c1, &F::zero()), "norm lies in Fp");
    }
}

#[test]
fn fp2_inverse_is_exact_for_nonzero_elements() {
    let mut r = Rng(0x2005);
    for _ in 0..20 {
        let x = fp2(&mut r);
        let inv = x.invert();
        assert!(inv.is_some().into_bool(), "nonzero element inverts");
        assert!(eq(&x.mul(&inv.unwrap()), &Fp2::one()), "x * x^-1 == 1");
    }
}

#[test]
fn fp2_pow_matches_repeated_multiplication() {
    let mut r = Rng(0x2006);
    let x = fp2(&mut r);
    assert!(eq(&x.pow_vartime(&[0]), &Fp2::one()), "x^0 == 1");
    assert!(eq(&x.pow_vartime(&[1]), &x), "x^1 == x");
    let x5 = x.mul(&x).mul(&x).mul(&x).mul(&x);
    assert!(eq(&x.pow_vartime(&[5]), &x5), "x^5");
    // Two-limb exponent 2^64 + 3 = x^3 * (x^(2^64)).
    let mut x64 = x;
    for _ in 0..64 {
        x64 = x64.square();
    }
    let want = x.mul(&x).mul(&x).mul(&x64);
    assert!(eq(&x.pow_vartime(&[3, 1]), &want), "x^(2^64+3)");
}

#[test]
fn fp2_enumerate_is_injective_and_outside_fp() {
    let mut seen: Vec<Fp2> = Vec::new();
    for n in 2..40u64 {
        let e = <Fp2 as Field>::enumerate(n);
        assert!(
            !e.c1().is_zero().into_bool(),
            "c1 != 0 so the element is outside Fp"
        );
        for s in &seen {
            assert!(!eq(&e, s), "enumerate is injective at n={n}");
        }
        seen.push(e);
    }
}

#[test]
fn fp2_ct_select_chooses_by_condition() {
    let mut r = Rng(0x2007);
    let (a, b) = (fp2(&mut r), fp2(&mut r));
    // Documented convention: choice 1 returns b, choice 0 returns a.
    assert!(eq(&<Fp2 as Field>::ct_select(&a, &b, choice(true)), &b));
    assert!(eq(&<Fp2 as Field>::ct_select(&a, &b, choice(false)), &a));
}

#[test]
fn fp2_sqrt_returns_a_root_for_every_square() {
    let mut r = Rng(0x2008);
    for _ in 0..8 {
        let b = fp2(&mut r);
        let a = b.square();
        let s = a.sqrt();
        assert!(s.is_some().into_bool(), "a square has a root");
        assert!(eq(&s.unwrap().square(), &a), "root squares back to a");
    }
}

// ---------------------------------------------------------------------------
// Fp6 = Fp2[v] / (v^3 - xi)
// ---------------------------------------------------------------------------

#[test]
fn fp6_accessors_and_identities() {
    let mut r = Rng(0x6001);
    let x = fp6(&mut r);
    let y = fp6(&mut r);
    assert!(eq(&Fp6::new(x.c0, x.c1, x.c2), &x));
    assert!(eq(&x.add(&Fp6::zero()), &x), "x + 0 == x");
    assert!(eq(&x.mul(&Fp6::one()), &x), "x * 1 == x");
    assert!(eq(&Fp6::zero().mul(&x), &Fp6::zero()), "0 * x == 0");
    assert!(eq(&x.add(&x.neg()), &Fp6::zero()), "x + (-x) == 0");
    assert!(eq(&x.sub(&y), &x.add(&y.neg())), "x - y == x + (-y)");
    assert!(eq(&x.square(), &x.mul(&x)), "square == mul(x, x)");
    assert!(!Fp6::one().is_zero().into_bool());
    assert!(Fp6::zero().is_zero().into_bool());
    assert!(!eq(&Fp6::one(), &Fp6::zero()));
}

#[test]
fn fp6_mul_by_v_and_v_cubed() {
    let v = Fp6::new(Fp2::zero(), Fp2::one(), Fp2::zero());
    let mut r = Rng(0x6002);
    for _ in 0..10 {
        let x = fp6(&mut r);
        assert!(
            eq(&x.mul_by_v(), &x.mul(&v)),
            "mul_by_v == multiplication by v"
        );
    }
    // v^3 = xi = 1 + u, so v^3 has constant term 1 + u and no other term.
    let v3 = v.mul(&v).mul(&v);
    let xi = Fp2::new(F::one(), F::one());
    assert!(
        eq(&v3, &Fp6::new(xi, Fp2::zero(), Fp2::zero())),
        "v^3 == xi"
    );
}

#[test]
fn fp6_inverse_is_exact() {
    let mut r = Rng(0x6003);
    for _ in 0..5 {
        let x = fp6(&mut r);
        let inv = x.invert();
        assert!(inv.is_some().into_bool());
        assert!(eq(&x.mul(&inv.unwrap()), &Fp6::one()), "x * x^-1 == 1");
    }
}

#[test]
fn fp6_pow_enumerate_and_select() {
    let mut r = Rng(0x6004);
    let x = fp6(&mut r);
    assert!(eq(&x.pow_vartime(&[0]), &Fp6::one()));
    assert!(eq(&x.pow_vartime(&[1]), &x));
    assert!(eq(&x.pow_vartime(&[4]), &x.mul(&x).mul(&x).mul(&x)));
    assert!(eq(
        &Fp6::from_u64(7),
        &Fp6::new(Fp2::from_u64(7), Fp2::zero(), Fp2::zero())
    ));
    let mut seen: Vec<Fp6> = Vec::new();
    for n in 2..25u64 {
        let e = <Fp6 as Field>::enumerate(n);
        assert!(!e.c1.is_zero().into_bool(), "v coordinate nonzero");
        for s in &seen {
            assert!(!eq(&e, s), "enumerate is injective at n={n}");
        }
        seen.push(e);
    }
    let y = fp6(&mut r);
    assert!(eq(&<Fp6 as Field>::ct_select(&x, &y, choice(true)), &y));
    assert!(eq(&<Fp6 as Field>::ct_select(&x, &y, choice(false)), &x));
}

#[test]
fn fp6_sqrt_returns_a_root_for_every_square() {
    let mut r = Rng(0x6005);
    let b = fp6(&mut r);
    let a = b.square();
    let s = a.sqrt();
    assert!(s.is_some().into_bool(), "a square has a root");
    assert!(eq(&s.unwrap().square(), &a));
}

// ---------------------------------------------------------------------------
// Fp12 = Fp6[w] / (w^2 - v)
// ---------------------------------------------------------------------------

#[test]
fn fp12_accessors_and_identities() {
    let mut r = Rng(0x1201);
    let x = fp12(&mut r);
    let y = fp12(&mut r);
    assert!(eq(&Fp12::new(x.c0, x.c1), &x));
    assert!(eq(&x.add(&Fp12::zero()), &x), "x + 0 == x");
    assert!(eq(&x.mul(&Fp12::one()), &x), "x * 1 == x");
    assert!(eq(&Fp12::one().mul(&x), &x), "1 * x == x");
    assert!(eq(&Fp12::zero().mul(&x), &Fp12::zero()), "0 * x == 0");
    assert!(eq(&x.add(&x.neg()), &Fp12::zero()), "x + (-x) == 0");
    assert!(eq(&x.sub(&y), &x.add(&y.neg())), "x - y == x + (-y)");
    assert!(eq(&x.square(), &x.mul(&x)), "square == mul(x, x)");
    assert!(!Fp12::one().is_zero().into_bool());
    assert!(Fp12::zero().is_zero().into_bool());
    assert!(!eq(&Fp12::one(), &Fp12::zero()));
    assert!(eq(
        &Fp12::from_u64(3),
        &Fp12::new(Fp6::from_u64(3), Fp6::zero())
    ));
}

#[test]
fn fp12_w_squared_is_v() {
    // w = (0, 1) and w^2 = v = (0, 1, 0) as an Fp6 element in c0.
    let w = Fp12::new(Fp6::zero(), Fp6::one());
    let v = Fp6::new(Fp2::zero(), Fp2::one(), Fp2::zero());
    assert!(eq(&w.mul(&w), &Fp12::new(v, Fp6::zero())), "w * w == v");
    assert!(eq(&w.square(), &Fp12::new(v, Fp6::zero())), "w^2 == v");
}

#[test]
fn fp12_inverse_is_exact() {
    let mut r = Rng(0x1202);
    for _ in 0..3 {
        let x = fp12(&mut r);
        let inv = x.invert();
        assert!(inv.is_some().into_bool());
        assert!(eq(&x.mul(&inv.unwrap()), &Fp12::one()), "x * x^-1 == 1");
    }
}

#[test]
fn fp12_conjugate_is_an_involution_and_norm_lies_in_fp6() {
    let mut r = Rng(0x1203);
    let x = fp12(&mut r);
    let c = x.conjugate();
    assert!(eq(&c.c0, &x.c0), "conjugate keeps c0");
    assert!(eq(&c.c1, &x.c1.neg()), "conjugate negates c1");
    assert!(eq(&c.conjugate(), &x), "conjugate is an involution");
    // x * conj(x) = c0^2 - v * c1^2 lies in Fp6, so its c1 vanishes.
    assert!(eq(&x.mul(&c).c1, &Fp6::zero()), "norm lies in Fp6");
}

#[test]
fn fp12_pow_enumerate_and_select() {
    let mut r = Rng(0x1204);
    let x = fp12(&mut r);
    assert!(eq(&x.pow_vartime(&[0]), &Fp12::one()));
    assert!(eq(&x.pow_vartime(&[1]), &x));
    assert!(eq(
        &x.pow_vartime(&[6]),
        &x.mul(&x).mul(&x).mul(&x).mul(&x).mul(&x)
    ));
    let mut seen: Vec<Fp12> = Vec::new();
    for n in 2..20u64 {
        let e = <Fp12 as Field>::enumerate(n);
        for s in &seen {
            assert!(!eq(&e, s), "enumerate is injective at n={n}");
        }
        seen.push(e);
    }
    let y = fp12(&mut r);
    assert!(eq(&<Fp12 as Field>::ct_select(&x, &y, choice(true)), &y));
    assert!(eq(&<Fp12 as Field>::ct_select(&x, &y, choice(false)), &x));
}

#[test]
fn fp12_sqrt_returns_a_root_for_every_square() {
    let mut r = Rng(0x1205);
    let b = fp12(&mut r);
    let a = b.square();
    let s = a.sqrt();
    assert!(s.is_some().into_bool(), "a square has a root");
    assert!(eq(&s.unwrap().square(), &a));
}

// ---------------------------------------------------------------------------
// Canonical encodings (`alloc` feature, on by default).
// ---------------------------------------------------------------------------

/// Byte length of one base-field coefficient.
fn coeff_len() -> usize {
    F::zero().to_bytes().len()
}

/// A 48-byte all-ones string exceeds p, so it is a non-canonical coefficient.
fn non_canonical_coeff() -> Vec<u8> {
    vec![0xFF; coeff_len()]
}

#[test]
fn fp2_encoding_round_trips_and_has_fixed_length() {
    let mut r = Rng(0xE201);
    let bl = coeff_len();
    assert_eq!(Fp2::zero().to_bytes().len(), 2 * bl);
    for _ in 0..20 {
        let x = fp2(&mut r);
        let bytes = x.to_bytes();
        assert_eq!(bytes.len(), 2 * bl);
        assert!(eq(&Fp2::from_bytes(&bytes).unwrap(), &x), "round trip");
    }
    let bytes = Fp2::one().to_bytes();
    assert!(
        Fp2::from_bytes(&bytes[..2 * bl - 1]).is_none().into_bool(),
        "short input"
    );
    let mut long = bytes.clone();
    long.push(0);
    assert!(Fp2::from_bytes(&long).is_none().into_bool(), "long input");
}

#[test]
fn fp2_encoding_rejects_non_canonical_coefficients() {
    let bl = coeff_len();
    let x = Fp2::new(F::from_u64(5), F::from_u64(9));
    let mut bad_c0 = x.to_bytes();
    bad_c0[..bl].copy_from_slice(&non_canonical_coeff());
    assert!(
        Fp2::from_bytes(&bad_c0).is_none().into_bool(),
        "non-canonical c0"
    );
    let mut bad_c1 = x.to_bytes();
    bad_c1[bl..].copy_from_slice(&non_canonical_coeff());
    assert!(
        Fp2::from_bytes(&bad_c1).is_none().into_bool(),
        "non-canonical c1"
    );
}

#[test]
fn fp6_encoding_round_trips_and_rejects_bad_input() {
    let mut r = Rng(0xE202);
    let bl = coeff_len() * 2;
    assert_eq!(Fp6::zero().to_bytes().len(), 3 * bl);
    for _ in 0..10 {
        let x = fp6(&mut r);
        let bytes = x.to_bytes();
        assert_eq!(bytes.len(), 3 * bl);
        assert!(eq(&Fp6::from_bytes(&bytes).unwrap(), &x), "round trip");
    }
    let bytes = Fp6::one().to_bytes();
    assert!(Fp6::from_bytes(&bytes[..3 * bl - 1]).is_none().into_bool());
    let mut long = bytes.clone();
    long.push(0);
    assert!(Fp6::from_bytes(&long).is_none().into_bool());
    // Corrupt each of the three Fp2 blocks in turn.
    for block in 0..3 {
        let mut bad = bytes.clone();
        let start = block * bl;
        bad[start..start + coeff_len()].copy_from_slice(&non_canonical_coeff());
        assert!(
            Fp6::from_bytes(&bad).is_none().into_bool(),
            "non-canonical block {block}"
        );
    }
}

#[test]
fn fp12_encoding_round_trips_and_rejects_bad_input() {
    let mut r = Rng(0xE203);
    let bl = 6 * coeff_len();
    assert_eq!(Fp12::zero().to_bytes().len(), 2 * bl);
    for _ in 0..5 {
        let x = fp12(&mut r);
        let bytes = x.to_bytes();
        assert_eq!(bytes.len(), 2 * bl);
        assert!(eq(&Fp12::from_bytes(&bytes).unwrap(), &x), "round trip");
    }
    let bytes = Fp12::one().to_bytes();
    assert!(Fp12::from_bytes(&bytes[..2 * bl - 1]).is_none().into_bool());
    let mut long = bytes.clone();
    long.push(0);
    assert!(Fp12::from_bytes(&long).is_none().into_bool());
    for block in 0..2 {
        let mut bad = bytes.clone();
        let start = block * bl;
        bad[start..start + coeff_len()].copy_from_slice(&non_canonical_coeff());
        assert!(
            Fp12::from_bytes(&bad).is_none().into_bool(),
            "non-canonical half {block}"
        );
    }
}
