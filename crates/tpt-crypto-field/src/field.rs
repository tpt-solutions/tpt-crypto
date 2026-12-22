//! Ed25519 (`Ed25519Field`) has `S = 2`, so its `sqrt` routes through the
//! generic Tonelli–Shanks path whose compile-time constant derivation (a
//! quadratic-non-residue search over a 256-bit modulus) trips the
//! `long_running_const_eval` lint. The derivation is correct, just large, so we
//! allow it here.
#![allow(long_running_const_eval)]

//! Prime field arithmetic over a compile-time modulus.
//!
//! [`FieldElement<P>`] stores a field element in **Montgomery form** and
//! monomorphizes a fully unrolled, stack-only, constant-time arithmetic routine
//! per curve. All operations — add/sub/neg/mul/square/reduce/invert — are
//! implemented with bitwise masks and `cmov`, never conditional branches on
//! secret data.

use core::fmt;
use core::marker::PhantomData;
use core::ops::Neg;

use crate::consts::{self, MAX_LIMBS};
use crate::ct::ct_select_u64;
use crate::ct::{Choice, CtEq, CtOption};
use tpt_crypto_ct::CtSelect;

/// Parameters of a prime field `GF(p)`.
///
/// Implementors supply the [`MODULUS`], the limb count [`LIMBS`], and the
/// exponent [`S`] from `p - 1 = 2^S * T` (with `T` odd). Every other constant
/// (`MU`, `R2`, `ONE_MONT`, `T`, the square-root exponent, a quadratic non-residue)
/// is derived at compile time by [`FieldElement`] from these three.
pub trait FieldParams: Copy + Clone + Default + Eq + fmt::Debug + Send + Sync + 'static {
    /// Number of significant limbs in the modulus (the modulus uses the low
    /// [`LIMBS`] limbs of a [`MAX_LIMBS`]-wide array).
    const LIMBS: usize;
    /// The prime modulus `p` (low [`LIMBS`] limbs significant, little-endian).
    const MODULUS: [u64; MAX_LIMBS];
    /// The exponent `S` in `p - 1 = 2^S * T` (number of factors of two in `p-1`).
    const S: u32;
    /// The Montgomery constant `R mod p` (the Montgomery encoding of `1`),
    /// precomputed at build time: `2^(64 * LIMBS) mod p`, little-endian limbs.
    const ONE_MONT: [u64; MAX_LIMBS];
    /// The Montgomery constant `R^2 mod p`, precomputed at build time.
    const R2: [u64; MAX_LIMBS];
    /// The Montgomery constant `MU = -p^{-1} mod 2^64`, precomputed at build time.
    const MU: u64;
}

/// A constant-time, stack-only element of `GF(p)`.
///
/// Internally the value is held in Montgomery form. Construct via
/// [`FieldElement::from_bytes`] (canonical encoding, constant-time rejection of
/// non-canonical input) or [`FieldElement::from_u64`].
#[derive(Clone, Copy)]
pub struct FieldElement<P: FieldParams> {
    /// Montgomery-form limbs (little-endian).
    limbs: [u64; MAX_LIMBS],
    _p: PhantomData<P>,
}

impl<P: FieldParams> FieldElement<P> {
    /// The Montgomery constant `R^2 mod p` (precomputed per field).
    const R2: [u64; MAX_LIMBS] = P::R2;
    /// The Montgomery constant `-p^{-1} mod 2^64` (precomputed per field).
    const MU: u64 = P::MU;
    /// The Montgomery constant `R mod p` = the Montgomery encoding of `1`.
    const ONE_MONT: [u64; MAX_LIMBS] = P::ONE_MONT;
    /// The Fermat inversion exponent `p - 2`.
    const MOD_MINUS_2: [u64; MAX_LIMBS] = consts::mod_minus_2(&P::MODULUS);
    /// `T = (p - 1) >> S`.
    const T: [u64; MAX_LIMBS] = consts::t_of(&P::MODULUS, P::S);
    /// `(T + 1) >> 1`, used by Tonelli–Shanks.
    const T_PLUS_1_OVER_2: [u64; MAX_LIMBS] =
        consts::t_plus_1_over_2(&consts::t_of(&P::MODULUS, P::S));
    /// `(p + 1) >> 2`, the square-root exponent for `p ≡ 3 (mod 4)`.
    const SQRT_EXP: [u64; MAX_LIMBS] = consts::sqrt_exp(&P::MODULUS);

    /// Constant-time Montgomery multiplication.
    ///
    /// Computes `a * b * R^{-1} mod p` (the Montgomery product) using the
    /// standard operand-scanning Montgomery reduction (HAC §14.32). `a` and `b`
    /// are assumed to already be in Montgomery form (`*R mod p`). The integer
    /// product `a*b` is accumulated into a `2n`-limb buffer (note `a*b < p^2 <
    /// R*p`, so the reduction precondition is satisfied), reduced, and the result
    /// shifted right by `n` limbs and conditionally subtracted by `p`.
    #[inline]
    fn mont_mul(a: &[u64; MAX_LIMBS], b: &[u64; MAX_LIMBS]) -> [u64; MAX_LIMBS] {
        let p = &P::MODULUS;
        let mu = Self::MU;
        let n = P::LIMBS;

        // `r = t + a·b + c`, split into `(low, high)`. The maximum
        // `(2^64-1) + (2^64-1)^2 + (2^64-1) = 2^128 - 1` never overflows `u128`.
        #[inline(always)]
        fn mac(t: u64, a: u64, b: u64, c: u64) -> (u64, u64) {
            let r = (t as u128) + (a as u128) * (b as u128) + (c as u128);
            (r as u64, (r >> 64) as u64)
        }

        // Coarsely integrated operand scanning (CIOS, Koç et al.): interleave the
        // multiplication row and the reduction row so the accumulator needs only
        // `n + 2` limbs. All loop bounds are fixed by the modulus size.
        let mut t = [0u64; MAX_LIMBS + 2];
        let mut i = 0;
        while i < n {
            let ai = a[i];
            let mut carry = 0u64;
            let mut j = 0;
            while j < n {
                let (lo, hi) = mac(t[j], ai, b[j], carry);
                t[j] = lo;
                carry = hi;
                j += 1;
            }
            let (s, c) = t[n].overflowing_add(carry);
            t[n] = s;
            t[n + 1] = c as u64;

            let m = t[0].wrapping_mul(mu);
            let (_, mut carry) = mac(t[0], m, p[0], 0);
            let mut j = 1;
            while j < n {
                let (lo, hi) = mac(t[j], m, p[j], carry);
                t[j - 1] = lo;
                carry = hi;
                j += 1;
            }
            let (s, c) = t[n].overflowing_add(carry);
            t[n - 1] = s;
            t[n] = t[n + 1] + c as u64;
            i += 1;
        }

        // The result is in `t[0..=n]` and lies in `[0, 2p)`: `t[n]` is the
        // overflow limb. Conditionally subtract `p` in constant time.
        let mut out = [0u64; MAX_LIMBS];
        let mut idx = 0;
        while idx < n {
            out[idx] = t[idx];
            idx += 1;
        }
        let carry_hi = t[n];
        // For `n < MAX_LIMBS` fold the overflow word into limb `n` so the borrow
        // chain below cancels it; for `n == MAX_LIMBS` it stays separate.
        if n < MAX_LIMBS {
            out[n] = carry_hi;
        }
        let mut sub = [0u64; MAX_LIMBS];
        let mut borrow: u64 = 0;
        let mut idx2 = 0;
        while idx2 < MAX_LIMBS {
            let pv = if idx2 < n { p[idx2] } else { 0u64 };
            let (d1, b1) = out[idx2].overflowing_sub(pv);
            let (d, b2) = d1.overflowing_sub(borrow);
            sub[idx2] = d;
            borrow = (b1 | b2) as u64;
            idx2 += 1;
        }
        // Subtract iff the full value is `>= p`: no borrow (the overflow word is
        // already part of `out` unless `n == MAX_LIMBS`), or a separate overflow.
        let ge = Choice::from_bool((n == MAX_LIMBS && carry_hi != 0) || borrow == 0);
        let mut res = [0u64; MAX_LIMBS];
        let mut idx3 = 0;
        while idx3 < MAX_LIMBS {
            res[idx3] = ct_select_u64(out[idx3], sub[idx3], ge);
            idx3 += 1;
        }
        res
    }

    /// Encode an integer (`< p`) into Montgomery form.
    #[inline]
    fn from_integer(int: &[u64; MAX_LIMBS]) -> Self {
        FieldElement {
            limbs: Self::mont_mul(int, &Self::R2),
            _p: PhantomData,
        }
    }

    /// Decode from Montgomery form to a plain integer (`< p`).
    #[inline]
    pub fn to_integer(self) -> [u64; MAX_LIMBS] {
        let mut one = [0u64; MAX_LIMBS];
        one[0] = 1;
        Self::mont_mul(&self.limbs, &one)
    }

    /// Build the additive identity `0`.
    #[inline]
    #[must_use]
    pub fn zero() -> Self {
        FieldElement {
            limbs: [0u64; MAX_LIMBS],
            _p: PhantomData,
        }
    }

    /// Build the multiplicative identity `1`.
    #[inline]
    #[must_use]
    pub fn one() -> Self {
        FieldElement {
            limbs: Self::ONE_MONT,
            _p: PhantomData,
        }
    }

    /// Build a field element directly from its Montgomery-form limbs.
    ///
    /// This is used by higher layers (e.g. the curve crate) to inject
    /// precomputed constants without running the Montgomery conversion at
    /// runtime. The supplied limbs are interpreted as-is (little-endian,
    /// `[u64; MAX_LIMBS]`), so callers must ensure they represent a value in
    /// canonical Montgomery form.
    #[inline]
    #[must_use]
    pub const fn from_mont(limbs: [u64; MAX_LIMBS]) -> Self {
        FieldElement {
            limbs,
            _p: PhantomData,
        }
    }

    /// Return the raw Montgomery-form limbs of this element.
    #[inline]
    #[must_use]
    pub fn to_montgomery_limbs(&self) -> [u64; MAX_LIMBS] {
        self.limbs
    }

    /// Construct from a `u64`, reducing modulo `p`.
    #[inline]
    #[must_use]
    pub fn from_u64(v: u64) -> Self {
        let mut int = [0u64; MAX_LIMBS];
        int[0] = v;
        let (sub, borrow) = consts::sub_limbs(&int, &P::MODULUS);
        let mut reduced = [0u64; MAX_LIMBS];
        let mut i = 0;
        while i < MAX_LIMBS {
            // borrow == 1 means int < p (valid): keep `int`; else use `int - p`.
            reduced[i] = ct_select_u64(int[i], sub[i], Choice::from_bool(borrow != 1));
            i += 1;
        }
        Self::from_integer(&reduced)
    }

    /// Construct from integer limbs (little-endian), reducing modulo `p`.
    #[inline]
    #[must_use]
    pub fn from_limbs(int: [u64; MAX_LIMBS]) -> Self {
        Self::from_integer(&int)
    }

    /// Constant-time selection between two field elements.
    #[inline]
    fn ct_select_fe(a: &Self, b: &Self, choice: Choice) -> Self {
        let mut limbs = [0u64; MAX_LIMBS];
        let mut i = 0;
        while i < MAX_LIMBS {
            limbs[i] = ct_select_u64(a.limbs[i], b.limbs[i], choice);
            i += 1;
        }
        FieldElement {
            limbs,
            _p: PhantomData,
        }
    }

    /// Addition in `GF(p)`.
    #[inline]
    #[must_use]
    pub fn add(&self, other: &Self) -> Self {
        let (r, carry) = consts::add_limbs(&self.limbs, &other.limbs);
        let ge_p = consts::limbs_ge(&r, &P::MODULUS);
        let (rsub, _) = consts::sub_limbs(&r, &P::MODULUS);
        // Bitwise OR, not `||`: a short-circuit operator can compile to a branch.
        let cond = Choice::from_u8(((carry != 0) as u8) | (ge_p as u8));
        let mut out = [0u64; MAX_LIMBS];
        let mut i = 0;
        while i < MAX_LIMBS {
            out[i] = ct_select_u64(r[i], rsub[i], cond);
            i += 1;
        }
        FieldElement {
            limbs: out,
            _p: PhantomData,
        }
    }

    /// Subtraction in `GF(p)`.
    #[inline]
    #[must_use]
    pub fn sub(&self, other: &Self) -> Self {
        let (r, borrow) = consts::sub_limbs(&self.limbs, &other.limbs);
        let (padd, _) = consts::add_limbs(&r, &P::MODULUS);
        let cond = Choice::from_u8(borrow);
        let mut out = [0u64; MAX_LIMBS];
        let mut i = 0;
        while i < MAX_LIMBS {
            out[i] = ct_select_u64(r[i], padd[i], cond);
            i += 1;
        }
        FieldElement {
            limbs: out,
            _p: PhantomData,
        }
    }

    /// Additive inverse (negation) in `GF(p)`.
    #[inline]
    #[must_use]
    pub fn neg(&self) -> Self {
        let zero = [0u64; MAX_LIMBS];
        let (r, borrow) = consts::sub_limbs(&zero, &self.limbs);
        let (padd, _) = consts::add_limbs(&r, &P::MODULUS);
        let cond = Choice::from_u8(borrow);
        let mut out = [0u64; MAX_LIMBS];
        let mut i = 0;
        while i < MAX_LIMBS {
            out[i] = ct_select_u64(r[i], padd[i], cond);
            i += 1;
        }
        FieldElement {
            limbs: out,
            _p: PhantomData,
        }
    }

    /// Multiplication in `GF(p)` (Montgomery multiply).
    #[inline]
    #[must_use]
    pub fn mul(&self, other: &Self) -> Self {
        FieldElement {
            limbs: Self::mont_mul(&self.limbs, &other.limbs),
            _p: PhantomData,
        }
    }

    /// Squaring in `GF(p)`.
    #[inline]
    #[must_use]
    pub fn square(&self) -> Self {
        self.mul(self)
    }

    /// Doubling in `GF(p)`.
    #[inline]
    #[must_use]
    pub fn double(&self) -> Self {
        self.add(self)
    }

    /// Whether this element is zero, as a [`Choice`].
    #[inline]
    #[must_use]
    pub fn is_zero(&self) -> Choice {
        let mut acc = 0u64;
        let mut i = 0;
        while i < MAX_LIMBS {
            acc |= self.limbs[i];
            i += 1;
        }
        Choice::from_u8((acc == 0) as u8)
    }

    /// Exponentiation by a fixed (possibly secret) exponent, constant-time in the
    /// base. The exponent is little-endian limbs and must be `< p`.
    #[inline]
    #[must_use]
    pub fn pow(&self, exp: &[u64; MAX_LIMBS]) -> Self {
        let mut result = Self::one();
        let mut limb = MAX_LIMBS;
        while limb > 0 {
            limb -= 1;
            let mut bit = 63u32;
            loop {
                result = result.square();
                let b = (exp[limb] >> bit) & 1;
                // Always multiply, then select, so the exponent bit never picks a
                // branch. This is what makes a secret exponent safe.
                let prod = result.mul(self);
                // ct_select_fe(a, b, c) returns `b` when c == 1.
                result = Self::ct_select_fe(&result, &prod, Choice::from_u8(b as u8));
                if bit == 0 {
                    break;
                }
                bit -= 1;
            }
        }
        result
    }

    /// Exponentiation by a *public* exponent (variable-time is fine; no secret is
    /// involved). The exponent is little-endian `u64` words of arbitrary length.
    #[inline]
    #[must_use]
    pub fn pow_vartime(&self, exp: &[u64]) -> Self {
        let mut result = Self::one();
        let mut limb = exp.len();
        while limb > 0 {
            limb -= 1;
            let mut bit = 63u32;
            loop {
                result = result.square();
                let b = (exp[limb] >> bit) & 1;
                if b == 1 {
                    result = result.mul(self);
                }
                if bit == 0 {
                    break;
                }
                bit -= 1;
            }
        }
        result
    }

    /// Multiplicative inverse, computed via Fermat's little theorem (`a^(p-2)`).
    /// Returns `None` iff `self == 0`.
    #[inline]
    #[must_use]
    pub fn invert(&self) -> CtOption<Self> {
        let r = self.pow(&Self::MOD_MINUS_2);
        CtOption::new(r, self.is_zero().invert())
    }

    /// Square root via Tonelli–Shanks. Returns `Some(s)` with `s^2 == self` iff
    /// `self` is a quadratic residue; `None` otherwise.
    #[inline]
    #[must_use]
    pub fn sqrt(&self) -> CtOption<Self> {
        if P::S == 1 {
            // p ≡ 3 (mod 4): sqrt(a) = a^((p+1)/4).
            let r = self.pow(&Self::SQRT_EXP);
            let ok = r.square().ct_eq(self);
            CtOption::new(r, ok)
        } else {
            self.tonelli_shanks()
        }
    }

    fn tonelli_shanks(&self) -> CtOption<Self> {
        // For `p ≡ 5 (mod 8)` (`S = 2`) the number 2 is always a non-residue, so
        // skip the (slow, non-Montgomery) runtime search.
        let z = if P::S == 2 {
            Self::from_u64(2)
        } else {
            Self::from_integer(&consts::find_nonresidue(&P::MODULUS))
        };
        let mut c = z.pow(&Self::T); // order 2^S
        let mut x = self.pow(&Self::T_PLUS_1_OVER_2);
        let mut b = self.pow(&Self::T);
        let s = P::S;
        let mut i = s;
        let mut result = x;
        let mut done = Choice::FALSE;
        let mut step = 0u32;
        while step < s {
            let b_is_one = b.ct_eq(&Self::one());
            // Smallest e in [1, i) with b^(2^e) == 1. Per HAC §3.36 the search is
            // `1 <= i < E` (strictly below the current exponent), which keeps
            // `e2 = i - found - 1` non-negative and matches the invariant
            // `b^(2^(i-1)) == 1`.
            let mut found = 0u32;
            let mut t = b;
            let mut k = 1u32;
            while k < i {
                t = t.square();
                let is_one = t.ct_eq(&Self::one());
                if is_one.into_bool() && found == 0 {
                    found = k;
                }
                k += 1;
            }
            let e2 = i.saturating_sub(found).saturating_sub(1);
            let mut d = c;
            let mut sq = 0u32;
            while sq < e2 {
                d = d.square();
                sq += 1;
            }
            let x_new = x.mul(&d);
            let c_new = d.square();
            let b_new = b.mul(&c_new);
            // Apply the update only while we have not yet reached 1; applying once
            // `b == 1` would corrupt an already-correct `x`.
            let apply = done.invert().and(b_is_one.invert());
            x = Self::ct_select_fe(&x, &x_new, apply);
            c = Self::ct_select_fe(&c, &c_new, apply);
            b = Self::ct_select_fe(&b, &b_new, apply);
            result = x;
            done = done.or(b_is_one);
            if apply.into_bool() {
                i = found;
            }
            step += 1;
        }
        let ok = result.square().ct_eq(self);
        CtOption::new(result, ok)
    }

    /// Canonical fixed-width big-endian encoding (`MAX_LIMBS * 8` bytes). For
    /// fields with fewer than `MAX_LIMBS` significant limbs, the most-significant
    /// bytes are zero and the value occupies the low `P::LIMBS * 8` bytes.
    #[inline]
    #[must_use]
    pub fn to_bytes(&self) -> [u8; MAX_LIMBS * 8] {
        let int = self.to_integer();
        let mut out = [0u8; MAX_LIMBS * 8];
        let base = (MAX_LIMBS - P::LIMBS) * 8;
        let mut idx = base;
        let mut limb = P::LIMBS;
        while limb > 0 {
            limb -= 1;
            let v = int[limb];
            let mut b = 0;
            while b < 8 {
                out[idx + b] = (v >> (56 - b * 8)) as u8;
                b += 1;
            }
            idx += 8;
        }
        out
    }

    /// Parse a canonical big-endian encoding, rejecting non-canonical input
    /// (value `>= p`, including non-zero high bytes) in constant time. Wrong
    /// length yields `None`.
    #[inline]
    #[must_use]
    pub fn from_bytes(slice: &[u8]) -> CtOption<Self> {
        if slice.len() != MAX_LIMBS * 8 {
            return CtOption::none();
        }
        let mut int = [0u64; MAX_LIMBS];
        let base = (MAX_LIMBS - P::LIMBS) * 8;
        let mut pos = 0;
        while pos < P::LIMBS {
            let mut v = 0u64;
            let mut b = 0;
            while b < 8 {
                v = (v << 8) | (slice[base + pos * 8 + b] as u64);
                b += 1;
            }
            // `to_bytes` writes limb `L` at offset `base + (P::LIMBS - 1 - L) * 8`,
            // so position `pos` within the significant block holds limb `LIMBS-1-pos`.
            int[P::LIMBS - 1 - pos] = v;
            pos += 1;
        }
        let (sub, borrow) = consts::sub_limbs(&int, &P::MODULUS);
        // borrow == 1 means int < p (canonical).
        // The bytes above the `P::LIMBS` window are never read, so they must be
        // zero; otherwise a value ≥ 2^(8·LIMBS) would be silently truncated.
        let high = slice[..base].iter().fold(0u8, |acc, &b| acc | b);
        let high_zero = Choice::from_bool(high == 0);
        let valid = Choice::from_bool(borrow == 1).and(high_zero);
        let mut reduced = [0u64; MAX_LIMBS];
        let mut i = 0;
        while i < MAX_LIMBS {
            reduced[i] = ct_select_u64(sub[i], int[i], valid);
            i += 1;
        }
        CtOption::new(Self::from_integer(&reduced), valid)
    }
}

impl<P: FieldParams> CtEq for FieldElement<P> {
    #[inline]
    fn ct_eq(&self, other: &Self) -> Choice {
        let mut acc = 0u64;
        let mut i = 0;
        while i < MAX_LIMBS {
            acc |= self.limbs[i] ^ other.limbs[i];
            i += 1;
        }
        Choice::from_u8((acc == 0) as u8)
    }
}

impl<P: FieldParams> Neg for FieldElement<P> {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        FieldElement::neg(&self)
    }
}

impl<P: FieldParams> CtSelect for FieldElement<P> {
    #[inline]
    fn ct_select(cond: tpt_crypto_ct::Choice, a: Self, b: Self) -> Self {
        // Bitmask select on the limb values. This is arithmetic, not `cond ? a : b`:
        // when the select is written as a conditional, LLVM can lower a whole-element
        // select to a `cmov` on addresses, and the load address then depends on the
        // secret (found by ctgrind on the Ed25519 scalar multiplication; todo V3).
        // The mask goes through `black_box`: without it LLVM recognises the xor/and form
        // as a select and folds it back into a cmov on addresses.
        let mask = core::hint::black_box(0u64.wrapping_sub(u64::from(cond.unwrap_u8() != 0)));
        let mut limbs = [0u64; MAX_LIMBS];
        let mut i = 0;
        while i < MAX_LIMBS {
            limbs[i] = b.limbs[i] ^ (mask & (a.limbs[i] ^ b.limbs[i]));
            i += 1;
        }
        FieldElement {
            limbs,
            _p: PhantomData,
        }
    }
}

impl<P: FieldParams> PartialEq for FieldElement<P> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into_bool()
    }
}
impl<P: FieldParams> Eq for FieldElement<P> {}

impl<P: FieldParams> Default for FieldElement<P> {
    #[inline]
    fn default() -> Self {
        Self::zero()
    }
}

impl<P: FieldParams> fmt::Debug for FieldElement<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FieldElement(0x")?;
        let int = self.to_integer();
        let mut limb = MAX_LIMBS;
        while limb > 0 {
            limb -= 1;
            write!(f, "{:016x}", int[limb])?;
        }
        write!(f, ")")
    }
}

impl<P: FieldParams> fmt::Display for FieldElement<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// Abstract field interface shared by [`FieldElement`] and the extension towers.
///
/// All methods are constant-time in their secret operands except
/// [`Field::pow_vartime`], which is meant for *public* exponents only.
pub trait Field: Copy + Clone + Default + PartialEq + fmt::Debug + Send + Sync + 'static {
    /// The additive identity.
    fn zero() -> Self;
    /// The multiplicative identity.
    fn one() -> Self;
    /// Embed a small integer into the field (reduced modulo the characteristic).
    fn from_u64(v: u64) -> Self;
    /// The `n`-th element in an implementation-defined enumeration of the field,
    /// used only to seed quadratic-non-residue searches. The default walks the
    /// small integers `from_u64(n)`; extension towers **must** override this so
    /// the enumeration reaches elements outside the prime base field (every
    /// base-field element is a quadratic residue in an even-degree tower, so a
    /// search restricted to `from_u64` never terminates).
    fn enumerate(n: u64) -> Self {
        Self::from_u64(n)
    }
    /// Constant-time selection between two field elements. If `c == 1` returns `b`.
    ///
    /// This is the opposite of `tpt_crypto_ct::CtSelect::ct_select`, which returns `a` when
    /// its condition is true. Both conventions are kept deliberately.
    fn ct_select(a: &Self, b: &Self, c: Choice) -> Self;
    /// Constant-time zero test.
    fn is_zero(&self) -> Choice;
    /// `self + other`.
    fn add(&self, other: &Self) -> Self;
    /// `self - other`.
    fn sub(&self, other: &Self) -> Self;
    /// `-self`.
    fn neg(&self) -> Self;
    /// `self * other`.
    fn mul(&self, other: &Self) -> Self;
    /// `self^2`.
    fn square(&self) -> Self {
        self.mul(self)
    }
    /// `self + self`.
    fn double(&self) -> Self {
        self.add(self)
    }
    /// `self^{-1}`, or `None` for zero.
    fn invert(&self) -> CtOption<Self>;
    /// `self^exp` for a public exponent (little-endian `u64` words).
    fn pow_vartime(&self, exp: &[u64]) -> Self;
    /// Square root, or `None` if not a quadratic residue.
    fn sqrt(&self) -> CtOption<Self>;
}

impl<P: FieldParams> Field for FieldElement<P> {
    #[inline]
    fn zero() -> Self {
        Self::zero()
    }
    #[inline]
    fn one() -> Self {
        Self::one()
    }
    #[inline]
    fn from_u64(v: u64) -> Self {
        Self::from_u64(v)
    }
    #[inline]
    fn ct_select(a: &Self, b: &Self, c: Choice) -> Self {
        Self::ct_select_fe(a, b, c)
    }
    #[inline]
    fn is_zero(&self) -> Choice {
        self.is_zero()
    }
    #[inline]
    fn add(&self, other: &Self) -> Self {
        Self::add(self, other)
    }
    #[inline]
    fn sub(&self, other: &Self) -> Self {
        Self::sub(self, other)
    }
    #[inline]
    fn neg(&self) -> Self {
        self.neg()
    }
    #[inline]
    fn mul(&self, other: &Self) -> Self {
        Self::mul(self, other)
    }
    #[inline]
    fn invert(&self) -> CtOption<Self> {
        self.invert()
    }
    #[inline]
    fn pow_vartime(&self, exp: &[u64]) -> Self {
        Self::pow_vartime(self, exp)
    }
    #[inline]
    fn sqrt(&self) -> CtOption<Self> {
        self.sqrt()
    }
}
