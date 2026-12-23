//! Link-time check that the building blocks of ML-KEM decapsulation cannot panic:
//! the NTT, base multiplication, polynomial packing, the sampler, and the message
//! and compression helpers. `no_panic_decaps` covers the whole path; this file
//! localises a failure to one function. Release builds only.
#![cfg(not(debug_assertions))]
// `#[no_panic]` expands to wrapper items that do not inherit the doc comments
// below, so `missing_docs` (denied by CI's `-D warnings`) fires on them.
#![allow(missing_docs)]

use tpt_crypto_kem::encode::{pack_poly, unpack_poly};
use tpt_crypto_kem::poly::{
    basemul_polys, compress, freeze, invntt_p, ntt_p, poly_add, poly_frommsg, poly_tomsg, Poly,
};
use tpt_crypto_kem::sampler::{cbd, sample_ntt};

/// Packs `p` into a 384-byte buffer with `d` bits per coefficient; returns the first byte.
#[no_panic::no_panic]
#[inline(never)]
pub fn p_pack(p: &Poly, d: usize) -> u8 {
    let mut out = [0u8; 384];
    pack_poly(&mut out, p, d);
    out[0]
}
/// Unpacks a polynomial from `b` with `d` bits per coefficient.
#[no_panic::no_panic]
#[inline(never)]
pub fn p_unpack(b: &[u8], d: usize) -> Poly {
    unpack_poly(b, d)
}
/// Forward number-theoretic transform of `p`.
#[no_panic::no_panic]
#[inline(never)]
pub fn p_ntt(p: &Poly) -> Poly {
    ntt_p(p)
}
/// Inverse number-theoretic transform of `p`.
#[no_panic::no_panic]
#[inline(never)]
pub fn p_invntt(p: &Poly) -> Poly {
    invntt_p(p)
}
/// Pointwise base multiplication of two NTT-domain polynomials.
#[no_panic::no_panic]
#[inline(never)]
pub fn p_basemul(a: &Poly, b: &Poly) -> Poly {
    basemul_polys(a, b)
}
/// Coefficient-wise addition of two polynomials.
#[no_panic::no_panic]
#[inline(never)]
pub fn p_add(a: &Poly, b: &Poly) -> Poly {
    poly_add(a, b)
}
/// Samples an NTT-domain polynomial from the XOF keyed by `rho` at indices `(i, j)`.
#[no_panic::no_panic]
#[inline(never)]
pub fn p_sample(rho: &[u8; 32], i: u8, j: u8) -> Poly {
    sample_ntt(rho, i, j)
}
/// Centred binomial sampling of a polynomial with parameter `eta` from `seed` and counter `c`.
#[no_panic::no_panic]
#[inline(never)]
pub fn p_cbd(seed: &[u8; 32], c: u8, eta: usize) -> Poly {
    let mut o = [0i32; 256];
    cbd(&mut o, seed, c, eta);
    o
}
/// Encodes a 32-byte message as a polynomial.
#[no_panic::no_panic]
#[inline(never)]
pub fn p_frommsg(m: &[u8; 32]) -> Poly {
    poly_frommsg(m)
}
/// Decodes a polynomial back into a 32-byte message.
#[no_panic::no_panic]
#[inline(never)]
pub fn p_tomsg(p: &Poly) -> [u8; 32] {
    poly_tomsg(p)
}
/// Compresses `x` to `d` bits.
#[no_panic::no_panic]
#[inline(never)]
pub fn p_compress(x: i32, d: usize) -> i32 {
    compress(x, d)
}
/// Reduces `x` to its canonical representative.
#[no_panic::no_panic]
#[inline(never)]
pub fn p_freeze(x: i32) -> i32 {
    freeze(x)
}

#[test]
fn run() {
    let z = core::hint::black_box([0i32; 256]);
    let b = core::hint::black_box([0u8; 384]);
    let s = core::hint::black_box([0u8; 32]);
    let _ = p_pack(&z, 10);
    let _ = p_unpack(&b, 10);
    let _ = p_ntt(&z);
    let _ = p_invntt(&z);
    let _ = p_basemul(&z, &z);
    let _ = p_add(&z, &z);
    let _ = p_sample(&s, 0, 0);
    let _ = p_cbd(&s, 0, 2);
    let _ = p_frommsg(&s);
    let _ = p_tomsg(&z);
    let _ = p_compress(5, 10);
    let _ = p_freeze(5);
}
