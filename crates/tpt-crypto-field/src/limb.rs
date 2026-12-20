//! Limb type and limb-vector primitives.
//!
//! In the full layout, vectorized limb arithmetic lives in `tpt-math-linalg-fixed`.
//! Until that crate lands, [`Limb`] is a `u64` and the handful of limb-vector
//! helpers required by the Montgomery code are provided here. All operations are
//! implemented with portable wrapping arithmetic and explicit carry/borrow so the
//! code is identical on every target (no secret-dependent branches).

/// A single 64-bit field limb (little-endian digit of the modulus).
pub type Limb = u64;

/// Add with carry: returns `(sum, carry)` where `carry ∈ {0, 1}`.
#[inline]
pub const fn adc(a: Limb, b: Limb, carry: Limb) -> (Limb, Limb) {
    let (s, c1) = a.overflowing_add(b);
    let (s2, c2) = s.overflowing_add(carry);
    (s2, (c1 | c2) as Limb)
}

/// Subtract with borrow: returns `(diff, borrow)` where `borrow ∈ {0, 1}`.
#[inline]
pub const fn sbb(a: Limb, b: Limb, borrow: Limb) -> (Limb, Limb) {
    let (d, b1) = a.overflowing_sub(b);
    let (d2, b2) = d.overflowing_sub(borrow);
    (d2, (b1 | b2) as Limb)
}

/// Multiply two limbs into a 128-bit product, returned as `(lo, hi)`.
#[inline]
pub const fn widening_mul(a: Limb, b: Limb) -> (Limb, Limb) {
    let p = (a as u128) * (b as u128);
    (p as Limb, (p >> 64) as Limb)
}

/// Constant-time selection between two limbs. If `choice == 1` returns `b`,
/// otherwise `a`. Pure bitwise mask — no branch on the secret.
#[inline]
pub const fn select(a: Limb, b: Limb, choice: u8) -> Limb {
    let mask = (choice as Limb).wrapping_neg();
    a ^ (mask & (a ^ b))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Edge values plus a fixed-seed LCG, so every run checks the same inputs.
    fn samples() -> [u64; 7 + 512] {
        let mut v = [0u64; 7 + 512];
        let edges = [
            0u64,
            1,
            2,
            0x7FFF_FFFF_FFFF_FFFF,
            0x8000_0000_0000_0000,
            u64::MAX - 1,
            u64::MAX,
        ];
        v[..7].copy_from_slice(&edges);
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for slot in v[7..].iter_mut() {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *slot = x;
        }
        v
    }

    #[test]
    fn adc_matches_u128_reference() {
        for &a in &samples() {
            for &b in &samples() {
                for carry in [0u64, 1] {
                    let want = u128::from(a) + u128::from(b) + u128::from(carry);
                    assert_eq!(adc(a, b, carry), (want as u64, (want >> 64) as u64));
                }
            }
        }
    }

    #[test]
    fn sbb_matches_signed_reference() {
        for &a in &samples() {
            for &b in &samples() {
                for borrow in [0u64, 1] {
                    let want = i128::from(a) - i128::from(b) - i128::from(borrow);
                    let diff = want.rem_euclid(1 << 64) as u64;
                    let out_borrow = u64::from(want < 0);
                    assert_eq!(sbb(a, b, borrow), (diff, out_borrow));
                }
            }
        }
    }

    #[test]
    fn widening_mul_matches_u128_reference() {
        for &a in &samples() {
            for &b in &samples() {
                let p = u128::from(a) * u128::from(b);
                assert_eq!(widening_mul(a, b), (p as u64, (p >> 64) as u64));
            }
        }
    }

    #[test]
    fn select_picks_a_or_b_by_choice() {
        for &a in &samples() {
            for &b in &samples() {
                assert_eq!(select(a, b, 0), a);
                assert_eq!(select(a, b, 1), b);
            }
        }
    }
}
