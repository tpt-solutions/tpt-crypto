//! Algebraic identities that exercise the Montgomery multiplication for both
//! sub-maximal (`n < MAX_LIMBS`, P-256) and maximal (`n == MAX_LIMBS`, BLS12-381)
//! limb counts, including the overflow-word / final-subtraction path.

use tpt_crypto_field::{Bls12381Fp, P256Base};

macro_rules! identities {
    ($name:ident, $F:ty) => {
        #[test]
        fn $name() {
            let mut x = 0x1234_5678_9abc_def1u64;
            let mut next = || {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x
            };
            let mut rnd = |k: usize| {
                let mut a = <$F>::from_u64(next());
                for _ in 0..k {
                    a = a.mul(&<$F>::from_u64(next()));
                }
                a
            };
            for _ in 0..200 {
                let (a, b, c) = (rnd(3), rnd(2), rnd(5));
                assert_eq!(a.mul(&<$F>::one()), a);
                assert_eq!(a.add(&b).mul(&c), a.mul(&c).add(&b.mul(&c)));
                assert_eq!(a.mul(&b).mul(&c), a.mul(&b.mul(&c)));
                assert_eq!(a.mul(&b), b.mul(&a));
                assert_eq!(a.sub(&b).add(&b), a);
                // (p-1)² = 1, covering values at the top of the range.
                let m1 = <$F>::one().neg();
                assert_eq!(m1.mul(&m1), <$F>::one());
            }
        }
    };
}

identities!(p256_montgomery_identities, P256Base);
identities!(bls12_381_montgomery_identities, Bls12381Fp);
