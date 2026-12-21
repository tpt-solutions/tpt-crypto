//! Minimal little-endian big-integer arithmetic (private).
//!
//! Used only to compute the field order `q = p^k` and the large exponents needed
//! by Fermat inversion and Tonelli–Shanks for the BLS extension towers (`Fp6`,
//! `Fp12`). This is intentionally a small, self-contained implementation — it is
//! not on any secret-dependent path and is only exercised when building tower
//! square roots/inverses.

#![allow(dead_code, unused_mut)]

use core::cmp::Ordering;

use alloc::vec;
use alloc::vec::Vec;

use crate::field::FieldParams;

#[derive(Clone, Debug)]
pub(crate) struct Big(Vec<u64>);

fn trim(v: &mut Vec<u64>) {
    while let Some(&0) = v.last() {
        v.pop();
    }
}

fn bit_length(a: &[u64]) -> u32 {
    let mut i = a.len();
    while i > 0 {
        i -= 1;
        if a[i] != 0 {
            return (i as u32) * 64 + (64 - a[i].leading_zeros());
        }
    }
    0
}

fn big_ge(a: &[u64], b: &[u64]) -> bool {
    let n = a.len().max(b.len());
    let mut i = n;
    while i > 0 {
        i -= 1;
        let av = *a.get(i).unwrap_or(&0);
        let bv = *b.get(i).unwrap_or(&0);
        if av > bv {
            return true;
        }
        if av < bv {
            return false;
        }
    }
    true
}

fn sub_big(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = vec![0u64; a.len().max(b.len())];
    let mut borrow = 0u64;
    for (i, out_i) in out.iter_mut().enumerate() {
        let av = *a.get(i).unwrap_or(&0);
        let bv = *b.get(i).unwrap_or(&0);
        let (d, bo) = av.overflowing_sub(bv.wrapping_add(borrow));
        *out_i = d;
        borrow = bo as u64;
    }
    trim(&mut out);
    out
}

fn shl_bits(a: &[u64], n: u32) -> Vec<u64> {
    let ls = (n / 64) as usize;
    let bs = n % 64;
    let mut out = vec![0u64; a.len() + ls + 1];
    for i in 0..a.len() {
        let v = a[i];
        if bs > 0 {
            out[i + ls + 1] |= v >> (64 - bs);
        }
        out[i + ls] |= v << bs;
    }
    trim(&mut out);
    out
}

fn shr_bits(a: &[u64], n: u32) -> Vec<u64> {
    let ls = (n / 64) as usize;
    let bs = n % 64;
    let mut out = vec![0u64; a.len()];
    for (i, out_i) in out.iter_mut().enumerate() {
        let src = i + ls;
        if src >= a.len() {
            break;
        }
        *out_i = if bs == 0 {
            a[src]
        } else {
            // Bits flow in from the *next higher* limb (little-endian).
            let hi = if src + 1 < a.len() { a[src + 1] } else { 0 };
            (a[src] >> bs) | (hi << (64 - bs))
        };
    }
    trim(&mut out);
    out
}

fn add_pow2(q: &mut Vec<u64>, shift: u32) {
    let ls = (shift / 64) as usize;
    let bs = shift % 64;
    if q.len() <= ls {
        q.resize(ls + 1, 0);
    }
    let mut carry: u128 = (1u128) << bs;
    let mut k = ls;
    loop {
        let s = (q[k] as u128) + carry;
        q[k] = s as u64;
        carry = s >> 64;
        if carry == 0 {
            break;
        }
        k += 1;
        if k >= q.len() {
            q.push(0);
        }
    }
}

impl Big {
    pub fn from_u64(v: u64) -> Self {
        if v == 0 {
            Big(vec![])
        } else {
            Big(vec![v])
        }
    }

    pub fn from_limbs<const L: usize>(a: &[u64; L]) -> Self {
        let mut v = a.to_vec();
        trim(&mut v);
        Big(v)
    }

    pub fn is_zero(&self) -> bool {
        self.0.is_empty()
    }

    pub fn is_one(&self) -> bool {
        self.0.len() == 1 && self.0[0] == 1
    }

    pub fn to_vec(&self) -> Vec<u64> {
        self.0.clone()
    }

    fn add(&self, o: &Big) -> Big {
        let n = self.0.len().max(o.0.len());
        let mut out = vec![0u64; n + 1];
        let mut carry = 0u128;
        for (i, out_i) in out.iter_mut().enumerate().take(n) {
            let av = *self.0.get(i).unwrap_or(&0) as u128;
            let bv = *o.0.get(i).unwrap_or(&0) as u128;
            let s = av + bv + carry;
            *out_i = s as u64;
            carry = s >> 64;
        }
        out[n] = carry as u64;
        trim(&mut out);
        Big(out)
    }

    fn sub(&self, o: &Big) -> (Big, u8) {
        if !big_ge(&self.0, &o.0) {
            // return (0, 1) borrow; caller guards
            return (Big(vec![]), 1);
        }
        (Big(sub_big(&self.0, &o.0)), 0)
    }

    fn dec(&self) -> Big {
        let one = Big::from_u64(1);
        let (d, _) = self.sub(&one);
        d
    }

    fn mul(&self, o: &Big) -> Big {
        if self.is_zero() || o.is_zero() {
            return Big(vec![]);
        }
        let mut t = vec![0u64; self.0.len() + o.0.len()];
        for i in 0..self.0.len() {
            let mut carry: u128 = 0;
            for j in 0..o.0.len() {
                let prod = (self.0[i] as u128) * (o.0[j] as u128) + (t[i + j] as u128) + carry;
                t[i + j] = prod as u64;
                carry = prod >> 64;
            }
            let mut k = i + o.0.len();
            let mut c = carry;
            while c != 0 {
                let s = (t[k] as u128) + c;
                t[k] = s as u64;
                c = s >> 64;
                k += 1;
            }
        }
        trim(&mut t);
        Big(t)
    }

    /// `self mod m` via long division (remainder).
    fn reduce(&self, m: &Big) -> Big {
        if m.is_zero() {
            return Big(vec![]);
        }
        let mbits = bit_length(&m.0);
        let mut r = self.0.clone();
        let mut bit = bit_length(&r);
        while bit as i32 >= mbits as i32 - 1 {
            let shift = bit - (mbits - 1);
            let sm = shl_bits(&m.0, shift);
            if big_ge(&r, &sm) {
                r = sub_big(&r, &sm);
            }
            if bit == 0 {
                break;
            }
            bit -= 1;
        }
        if big_ge(&r, &m.0) {
            r = sub_big(&r, &m.0);
        }
        trim(&mut r);
        Big(r)
    }

    fn mul_mod(&self, o: &Big, m: &Big) -> Big {
        self.mul(o).reduce(m)
    }

    fn pow_mod(&self, exp: &Big, m: &Big) -> Big {
        let mut result = Big::from_u64(1);
        let mut base = self.reduce(m);
        let mut limb = exp.0.len();
        while limb > 0 {
            limb -= 1;
            let mut bit = 63u32;
            loop {
                result = result.mul_mod(&result, m);
                let b = (exp.0[limb] >> bit) & 1;
                if b == 1 {
                    result = result.mul_mod(&base, m);
                }
                if bit == 0 {
                    break;
                }
                bit -= 1;
            }
        }
        result
    }

    fn trailing_zeros(&self) -> u32 {
        let mut z = 0u32;
        for &limb in &self.0 {
            if limb == 0 {
                z += 64;
            } else {
                z += limb.trailing_zeros();
                break;
            }
        }
        z
    }

    fn shr(&self, n: u32) -> Big {
        Big(shr_bits(&self.0, n))
    }

    fn cmp_big(&self, o: &Big) -> Ordering {
        if big_ge(&self.0, &o.0) {
            if big_ge(&o.0, &self.0) {
                Ordering::Equal
            } else {
                Ordering::Greater
            }
        } else {
            Ordering::Less
        }
    }
}

/// Precomputed tower data: `q = p^k`, with `q - 1 = 2^S * T`.
pub(crate) struct TowerInfo {
    pub s: u32,
    pub t_exp: Vec<u64>,
    pub tp1_over_2: Vec<u64>,
    pub q_minus_2: Vec<u64>,
    pub half: Vec<u64>,
}

/// Compute `q = p^k` and the exponents used by Fermat inversion / Tonelli–Shanks.
pub(crate) fn tower_info(k: u32) -> TowerInfo {
    use crate::params::Bls12381FpParams;
    let p = Big::from_limbs(&Bls12381FpParams::MODULUS);
    let mut q = Big::from_u64(1);
    for _ in 0..k {
        q = q.mul(&p);
    }
    let qm1 = q.dec();
    let s = qm1.trailing_zeros();
    let t = qm1.shr(s);
    let tp1 = t.add(&Big::from_u64(1)).shr(1);
    let qm2 = q.dec().dec();
    let half = qm1.shr(1);
    TowerInfo {
        s,
        t_exp: t.to_vec(),
        tp1_over_2: tp1.to_vec(),
        q_minus_2: qm2.to_vec(),
        half: half.to_vec(),
    }
}

impl Big {
    /// Binary long division: returns `(quotient, remainder)` for `self / m`.
    fn divmod(&self, m: &Big) -> (Big, Big) {
        assert!(!m.is_zero(), "division by zero");
        let n = bit_length(&self.0);
        if n == 0 {
            return (Big(vec![]), Big(vec![]));
        }
        let mut q = vec![0u64; (n as usize / 64) + 1];
        let mut r: Vec<u64> = vec![];
        let mut i = n;
        while i > 0 {
            i -= 1;
            r = shl_bits(&r, 1);
            let bit = (self.0[i as usize / 64] >> (i % 64)) & 1;
            if bit == 1 {
                if r.is_empty() {
                    r.push(1);
                } else {
                    r[0] |= 1;
                }
            }
            if big_ge(&r, &m.0) {
                r = sub_big(&r, &m.0);
                q[i as usize / 64] |= 1u64 << (i % 64);
            }
        }
        trim(&mut q);
        trim(&mut r);
        (Big(q), Big(r))
    }
}

/// The BLS12-381 final-exponentiation exponent `(p^12 - 1) / r`, little-endian
/// `u64` words. Used by the pairing in `tpt-crypto-curve`.
#[must_use]
pub fn bls12381_final_exp_exponent() -> Vec<u64> {
    use crate::params::{Bls12381FpParams, Bls12381FrParams};
    let p = Big::from_limbs(&Bls12381FpParams::MODULUS);
    let mut q = Big::from_u64(1);
    for _ in 0..12 {
        q = q.mul(&p);
    }
    let qm1 = q.dec();
    let r = Big::from_limbs(&Bls12381FrParams::MODULUS);
    let (quot, rem) = qm1.divmod(&r);
    debug_assert!(rem.is_zero(), "r must divide p^12 - 1");
    quot.to_vec()
}

/// The BLS12-381 final exponentiation split `(p^12-1)/r = (p^6-1)·(p^2+1)·h`
/// with `h = (p^4 - p^2 + 1)/r`. Returns `(p^2, h)`, little-endian `u64` words.
///
/// The `p^6 - 1` factor is applied as `conj(f)/f` by the caller, `p^2 + 1` as
/// `f^(p^2)·f`, and `h` is the (much shorter) hard-part exponent.
#[must_use]
pub fn bls12381_final_exp_split() -> (Vec<u64>, Vec<u64>) {
    use crate::params::{Bls12381FpParams, Bls12381FrParams};
    let p = Big::from_limbs(&Bls12381FpParams::MODULUS);
    let p2 = p.mul(&p);
    let p4 = p2.mul(&p2);
    let (num, borrow) = p4.sub(&p2);
    debug_assert_eq!(borrow, 0);
    let num = num.add(&Big::from_u64(1));
    let r = Big::from_limbs(&Bls12381FrParams::MODULUS);
    let (h, rem) = num.divmod(&r);
    debug_assert!(rem.is_zero(), "r must divide p^4 - p^2 + 1");
    (p2.to_vec(), h.to_vec())
}

/// `(p - 1) / 6` for the BLS12-381 base field, little-endian `u64` words: the
/// exponent of `ξ` giving the `Fp12` Frobenius constant `γ = ξ^((p-1)/6)`.
#[must_use]
pub fn bls12381_frobenius_exponent() -> Vec<u64> {
    use crate::params::Bls12381FpParams;
    let p = Big::from_limbs(&Bls12381FpParams::MODULUS);
    let (q, rem) = p.dec().divmod(&Big::from_u64(6));
    debug_assert!(rem.is_zero(), "6 must divide p - 1");
    q.to_vec()
}

/// Smallest quadratic non-residue `z >= 2` in a tower field, via Euler's criterion.
pub(crate) fn find_nonresidue_field<F: crate::field::Field + crate::ct::CtEq>(half: &[u64]) -> F {
    let minus_one = F::one().neg();
    let mut zc = 2u64;
    loop {
        let z = F::enumerate(zc);
        if !z.is_zero().into_bool() {
            let e = z.pow_vartime(half);
            if e.ct_eq(&minus_one).into_bool() {
                return z;
            }
        }
        zc += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic LCG; the tests need no external RNG.
    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0
        }

        fn limbs(&mut self, n: usize) -> Vec<u64> {
            (0..n).map(|_| self.next()).collect()
        }
    }

    fn big(limbs: &[u64]) -> Big {
        let mut v = limbs.to_vec();
        trim(&mut v);
        Big(v)
    }

    fn from_u128(v: u128) -> Big {
        big(&[v as u64, (v >> 64) as u64])
    }

    fn to_u128(x: &Big) -> u128 {
        assert!(x.0.len() <= 2, "value does not fit in u128");
        let lo = *x.0.first().unwrap_or(&0) as u128;
        let hi = *x.0.get(1).unwrap_or(&0) as u128;
        lo | (hi << 64)
    }

    fn pow2(n: u32) -> Big {
        big(&shl_bits(&[1], n))
    }

    #[test]
    fn bit_length_counts_bits() {
        assert_eq!(bit_length(&[]), 0);
        assert_eq!(bit_length(&[0, 0]), 0);
        assert_eq!(bit_length(&[1]), 1);
        assert_eq!(bit_length(&[u64::MAX]), 64);
        assert_eq!(bit_length(&[0, 1]), 65);
        assert_eq!(bit_length(&[0, 1u64 << 63]), 128);
    }

    #[test]
    fn cmp_and_ge_order_values() {
        let small = big(&[5]);
        let large = big(&[0, 1]);
        assert_eq!(small.cmp_big(&large), Ordering::Less);
        assert_eq!(large.cmp_big(&small), Ordering::Greater);
        assert_eq!(large.cmp_big(&big(&[0, 1])), Ordering::Equal);
        assert!(big_ge(&large.0, &small.0));
        assert!(!big_ge(&small.0, &large.0));
        assert!(big_ge(&small.0, &small.0));
        // Limbs that differ only in the high word.
        assert!(big_ge(&[0, 2], &[u64::MAX, 1]));
        assert!(!big_ge(&[u64::MAX, 1], &[0, 2]));
    }

    #[test]
    fn add_sub_mul_match_u128() {
        let mut rng = Lcg(1);
        for _ in 0..500 {
            let x = rng.next() as u128;
            let y = rng.next() as u128;
            let (bx, by) = (from_u128(x), from_u128(y));
            assert_eq!(to_u128(&bx.add(&by)), x + y);
            assert_eq!(to_u128(&bx.mul(&by)), x * y);
            let (d, borrow) = if x >= y { bx.sub(&by) } else { by.sub(&bx) };
            let (hi, lo) = if x >= y { (x, y) } else { (y, x) };
            assert_eq!(borrow, 0, "no borrow when the minuend is larger");
            assert_eq!(to_u128(&d), hi - lo);
            if x < y {
                let (z, borrow) = bx.sub(&by);
                assert_eq!(borrow, 1, "borrow flagged when subtracting a larger value");
                assert!(z.is_zero());
            }
        }
    }

    #[test]
    fn multilimb_ring_laws_hold() {
        let mut rng = Lcg(2);
        for _ in 0..40 {
            let a = big(&rng.limbs(3));
            let b = big(&rng.limbs(2));
            let c = big(&rng.limbs(2));
            assert!(a.mul(&b).0 == b.mul(&a).0, "commutativity");
            assert!(a.mul(&b).mul(&c).0 == a.mul(&b.mul(&c)).0, "associativity");
            assert!(
                a.add(&b).mul(&c).0 == a.mul(&c).add(&b.mul(&c)).0,
                "distributivity"
            );
            assert!(a.add(&b).sub(&b).0 .0 == a.0, "add then sub");
        }
    }

    #[test]
    fn shifts_match_powers_of_two() {
        let mut rng = Lcg(3);
        let a = big(&rng.limbs(3));
        for n in 0..200u32 {
            let p = pow2(n);
            assert!(big(&shl_bits(&a.0, n)).0 == a.mul(&p).0, "shl {n}");
            assert!(a.shr(n).0 == a.divmod(&p).0 .0, "shr {n}");
            assert!(
                big(&shr_bits(&shl_bits(&a.0, n), n)).0 == a.0,
                "round trip {n}"
            );
        }
    }

    #[test]
    fn divmod_reconstructs_the_dividend() {
        let mut rng = Lcg(4);
        for _ in 0..60 {
            let a = big(&rng.limbs(4));
            let m = big(&rng.limbs(2));
            if m.is_zero() {
                continue;
            }
            let (q, r) = a.divmod(&m);
            assert_eq!(r.cmp_big(&m), Ordering::Less, "remainder < divisor");
            assert!(q.mul(&m).add(&r).0 == a.0, "q*m + r == a");
            assert!(a.reduce(&m).0 == r.0, "reduce is the remainder");
        }
    }

    #[test]
    fn reduce_fixes_residues_and_wraps_multiples() {
        let mut rng = Lcg(5);
        for _ in 0..40 {
            let m = big(&rng.limbs(2));
            if m.is_zero() {
                continue;
            }
            let (_, r) = big(&rng.limbs(3)).divmod(&m);
            // (k*m + r) mod m == r for any k.
            let k = big(&rng.limbs(2));
            let lifted = k.mul(&m).add(&r);
            assert!(lifted.reduce(&m).0 == r.0);
            assert!(r.reduce(&m).0 == r.0, "residues are fixed points");
        }
    }

    #[test]
    fn pow_mod_matches_u128_reference() {
        fn ref_pow(mut base: u128, mut e: u64, m: u128) -> u128 {
            let mut acc = 1 % m;
            base %= m;
            while e > 0 {
                if e & 1 == 1 {
                    acc = acc * base % m;
                }
                base = base * base % m;
                e >>= 1;
            }
            acc
        }
        let mut rng = Lcg(6);
        for _ in 0..200 {
            let m = (rng.next() | 3) as u128; // > 1
            let base = rng.next() as u128;
            let e = rng.next() >> 40;
            let got = big(&[base as u64, (base >> 64) as u64]).pow_mod(&big(&[e]), &from_u128(m));
            assert_eq!(to_u128(&got), ref_pow(base, e, m));
        }
    }

    #[test]
    fn trailing_zeros_counts_factors_of_two() {
        for k in 0..130u32 {
            let x = big(&shl_bits(&[3], k));
            assert_eq!(x.trailing_zeros(), k, "3 * 2^{k}");
        }
        assert_eq!(Big(vec![]).trailing_zeros(), 0);
    }

    /// `q = p^k`, `q - 1 = 2^s * t`, and the Tonelli–Shanks exponents, checked
    /// against their definitions rather than against values copied from code.
    #[test]
    fn tower_info_matches_its_definitions() {
        use crate::params::Bls12381FpParams;
        let p = big(&Bls12381FpParams::MODULUS);
        for k in [1u32, 2, 6] {
            let info = tower_info(k);
            let mut q = Big::from_u64(1);
            for _ in 0..k {
                q = q.mul(&p);
            }
            let qm1 = q.dec();
            let t = big(&info.t_exp);
            assert_eq!(info.s, qm1.trailing_zeros(), "2-adicity, k={k}");
            assert!(!t.is_zero() && (t.0[0] & 1) == 1, "t is odd, k={k}");
            assert!(t.mul(&pow2(info.s)).0 == qm1.0, "q-1 = 2^s * t, k={k}");
            assert!(
                big(&info.tp1_over_2).mul(&Big::from_u64(2)).0 == t.add(&Big::from_u64(1)).0,
                "(t+1)/2, k={k}"
            );
            assert!(
                big(&info.q_minus_2).add(&Big::from_u64(2)).0 == q.0,
                "q-2, k={k}"
            );
            assert!(
                big(&info.half)
                    .mul(&Big::from_u64(2))
                    .add(&Big::from_u64(1))
                    .0
                    == q.0,
                "(q-1)/2, k={k}"
            );
        }
    }

    #[test]
    fn final_exponent_and_split_satisfy_their_identities() {
        use crate::params::{Bls12381FpParams, Bls12381FrParams};
        let p = big(&Bls12381FpParams::MODULUS);
        let r = big(&Bls12381FrParams::MODULUS);
        let mut p12 = Big::from_u64(1);
        for _ in 0..12 {
            p12 = p12.mul(&p);
        }
        let e = big(&bls12381_final_exp_exponent());
        assert!(e.mul(&r).0 == p12.dec().0, "e * r == p^12 - 1");

        // (p^6 - 1)(p^2 + 1) h == e, with h = (p^4 - p^2 + 1) / r.
        let (p2, h) = bls12381_final_exp_split();
        let p2 = big(&p2);
        assert!(p2.0 == p.mul(&p).0, "split returns p^2");
        let p6 = p2.mul(&p2).mul(&p2);
        let lhs = p6.dec().mul(&p2.add(&Big::from_u64(1))).mul(&big(&h));
        assert!(lhs.0 == e.0, "(p^6-1)(p^2+1)h == e");
    }

    #[test]
    fn frobenius_exponent_is_p_minus_one_over_six() {
        use crate::params::Bls12381FpParams;
        let p = big(&Bls12381FpParams::MODULUS);
        let k = big(&bls12381_frobenius_exponent());
        assert!(k.mul(&Big::from_u64(6)).add(&Big::from_u64(1)).0 == p.0);
    }

    fn rand_u128(rng: &mut Lcg) -> u128 {
        let hi = rng.next() as u128;
        let lo = rng.next() as u128;
        (hi << 64) | lo
    }

    /// Shift-and-add product, independent of the limb carry loop in `mul`.
    fn ref_mul(a: &Big, b: &Big) -> Big {
        let mut acc = Big(vec![]);
        for j in 0..bit_length(&b.0) {
            if (b.0[(j / 64) as usize] >> (j % 64)) & 1 == 1 {
                acc = acc.add(&big(&shl_bits(&a.0, j)));
            }
        }
        acc
    }

    #[test]
    fn mul_matches_shift_and_add_reference() {
        let mut rng = Lcg(0x5eed_0001);
        for _ in 0..200 {
            let na = 1 + (rng.next() % 4) as usize;
            let nb = 1 + (rng.next() % 4) as usize;
            let a = big(&rng.limbs(na));
            let b = big(&rng.limbs(nb));
            assert!(a.mul(&b).0 == ref_mul(&a, &b).0);
        }
    }

    #[test]
    fn mul_propagates_carries_across_limbs() {
        // (2^(64n) - 1)^2 = 1 + (2^(64n) - 2) * 2^(64n): every partial product carries.
        for n in 1..=4usize {
            let ones = vec![u64::MAX; n];
            let sq = big(&ones).mul(&big(&ones));
            let mut want = vec![0u64; 2 * n];
            want[0] = 1;
            for limb in want.iter_mut().skip(n) {
                *limb = u64::MAX;
            }
            want[n] = u64::MAX - 1;
            assert!(sq.0 == big(&want).0, "(2^(64n)-1)^2 for n={n}");
        }
    }

    #[test]
    fn mul_by_zero_is_zero() {
        let x = big(&[3, 9]);
        assert!(x.mul(&Big(vec![])).0.is_empty());
        assert!(Big(vec![]).mul(&x).0.is_empty());
    }

    #[test]
    fn add_pow2_adds_powers_of_two_with_carry() {
        let mut rng = Lcg(0x5eed_0002);
        for shift in [0u32, 1, 63, 64, 65, 127, 128, 200, 255] {
            for _ in 0..8 {
                let n = 1 + (rng.next() % 3) as usize;
                let mut q = rng.limbs(n);
                let want = big(&q).add(&pow2(shift));
                add_pow2(&mut q, shift);
                assert!(big(&q).0 == want.0, "shift {shift}");
            }
        }
        // A carry that runs off the top limb must push a new limb.
        let mut q = vec![u64::MAX, u64::MAX];
        add_pow2(&mut q, 0);
        assert!(q == vec![0, 0, 1]);
        // A shift past the end must grow q with zero limbs first.
        let mut q = vec![7u64];
        add_pow2(&mut q, 130);
        assert!(big(&q).0 == big(&[7]).add(&pow2(130)).0);
    }

    #[test]
    fn is_one_only_for_the_single_limb_one() {
        assert!(Big(vec![1]).is_one());
        assert!(!Big(vec![]).is_one());
        assert!(!Big(vec![0]).is_one());
        assert!(!Big(vec![2]).is_one());
        assert!(!Big(vec![1, 0]).is_one());
        assert!(!Big(vec![1, 1]).is_one());
    }

    #[test]
    fn reduce_matches_u128_remainder() {
        let mut rng = Lcg(0x5eed_0003);
        for _ in 0..300 {
            let a = rand_u128(&mut rng);
            let shift = (rng.next() % 127) as u32;
            let m = (rand_u128(&mut rng) >> shift).max(1);
            let got = from_u128(a).reduce(&from_u128(m));
            assert_eq!(to_u128(&got), a % m, "a={a} m={m}");
        }
    }

    #[test]
    fn find_nonresidue_skips_residues_before_the_first_non_residue() {
        // P-256 base field: p = 7 mod 8, so 2 is a residue and the search must advance.
        use crate::ct::CtEq;
        use crate::field::Field;
        use crate::params::{P256Base, P256BaseParams};
        let half = big(&P256BaseParams::MODULUS)
            .dec()
            .divmod(&Big::from_u64(2))
            .0
            .to_vec();
        let minus_one = P256Base::one().neg();
        let two = P256Base::enumerate(2);
        assert!(
            two.pow_vartime(&half).ct_eq(&P256Base::one()).into_bool(),
            "2 is a residue"
        );
        let z: P256Base = find_nonresidue_field(&half);
        assert!(z.pow_vartime(&half).ct_eq(&minus_one).into_bool());
        assert!(z != two);
        for k in 2u64.. {
            let c = P256Base::enumerate(k);
            if !c.is_zero().into_bool() && c.pow_vartime(&half).ct_eq(&minus_one).into_bool() {
                assert!(c == z, "first non-residue in enumeration order");
                break;
            }
        }
    }

    #[test]
    fn find_nonresidue_returns_the_smallest_nonresidue() {
        use crate::ct::CtEq;
        use crate::field::Field;
        use crate::params::{Bls12381Fp, Bls12381FpParams};
        // Euler's criterion: z is a non-residue iff z^((p-1)/2) == -1.
        let half = big(&Bls12381FpParams::MODULUS)
            .dec()
            .divmod(&Big::from_u64(2))
            .0
            .to_vec();
        let minus_one = Bls12381Fp::one().neg();
        let z: Bls12381Fp = find_nonresidue_field(&half);
        assert!(
            z.pow_vartime(&half).ct_eq(&minus_one).into_bool(),
            "z is a non-residue"
        );
        for k in 2u64.. {
            let c = Bls12381Fp::enumerate(k);
            if !c.is_zero().into_bool() && c.pow_vartime(&half).ct_eq(&minus_one).into_bool() {
                assert!(c == z, "first non-residue in enumeration order");
                break;
            }
        }
    }
}
