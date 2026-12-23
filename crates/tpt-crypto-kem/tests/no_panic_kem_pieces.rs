//! Link-time check that the building blocks of ML-KEM decapsulation cannot panic:
//! the NTT, base multiplication, polynomial packing, the sampler, and the message
//! and compression helpers. `no_panic_decaps` covers the whole path; this file
//! localises a failure to one function. Release builds only.
#![cfg(not(debug_assertions))]

use tpt_crypto_kem::encode::{pack_poly, unpack_poly};
use tpt_crypto_kem::poly::{
    basemul_polys, compress, freeze, invntt_p, ntt_p, poly_add, poly_frommsg, poly_tomsg, Poly,
};
use tpt_crypto_kem::sampler::{cbd, sample_ntt};

#[no_panic::no_panic]
#[inline(never)]
pub fn p_pack(p: &Poly, d: usize) -> u8 {
    let mut out = [0u8; 384];
    pack_poly(&mut out, p, d);
    out[0]
}
#[no_panic::no_panic]
#[inline(never)]
pub fn p_unpack(b: &[u8], d: usize) -> Poly {
    unpack_poly(b, d)
}
#[no_panic::no_panic]
#[inline(never)]
pub fn p_ntt(p: &Poly) -> Poly {
    ntt_p(p)
}
#[no_panic::no_panic]
#[inline(never)]
pub fn p_invntt(p: &Poly) -> Poly {
    invntt_p(p)
}
#[no_panic::no_panic]
#[inline(never)]
pub fn p_basemul(a: &Poly, b: &Poly) -> Poly {
    basemul_polys(a, b)
}
#[no_panic::no_panic]
#[inline(never)]
pub fn p_add(a: &Poly, b: &Poly) -> Poly {
    poly_add(a, b)
}
#[no_panic::no_panic]
#[inline(never)]
pub fn p_sample(rho: &[u8; 32], i: u8, j: u8) -> Poly {
    sample_ntt(rho, i, j)
}
#[no_panic::no_panic]
#[inline(never)]
pub fn p_cbd(seed: &[u8; 32], c: u8, eta: usize) -> Poly {
    let mut o = [0i32; 256];
    cbd(&mut o, seed, c, eta);
    o
}
#[no_panic::no_panic]
#[inline(never)]
pub fn p_frommsg(m: &[u8; 32]) -> Poly {
    poly_frommsg(m)
}
#[no_panic::no_panic]
#[inline(never)]
pub fn p_tomsg(p: &Poly) -> [u8; 32] {
    poly_tomsg(p)
}
#[no_panic::no_panic]
#[inline(never)]
pub fn p_compress(x: i32, d: usize) -> i32 {
    compress(x, d)
}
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
