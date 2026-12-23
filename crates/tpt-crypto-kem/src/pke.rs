//! K-PKE: the IND-CPA core of ML-KEM (FIPS 203 §7.1).
//!
//! [`kpke_keygen`] derives the public key `(ρ, t̂)`; [`kpke_encrypt`] produces a
//! ciphertext `(c1, c2)`; [`kpke_decrypt`] recovers the 32-byte message. All
//! operations are constant-time. The Fujisaki–Okamoto-style transform that turns
//! this into CCA-secure ML-KEM lives in [`crate::ml_kem`].
//!
//! This module stores serialized keys/ciphertexts in `alloc::Vec<u8>` (the ML-KEM
//! payloads are too large for the fixed-array, `no_std` core; the lower layers in
//! [`crate::poly`], [`crate::sampler`], [`crate::encode`] remain heap-free).

use alloc::vec;
use alloc::vec::Vec;

use crate::encode::{pack_bits, pack_poly, unpack_bits, unpack_poly};
use crate::params::MlKemParams;
use crate::poly::{
    basemul_polys, freeze, indexed, invntt_p, ntt_p, poly_add, poly_frommsg, poly_tomont,
    poly_tomsg, Poly, N,
};
use crate::sampler::{cbd, sample_ntt};
use tpt_crypto_core::Error;
use tpt_crypto_hash::sha3::Sha3_512;
use tpt_crypto_hash::Hasher;

/// Largest module rank in ML-KEM (`K = 4`, ML-KEM-1024).
pub const MAX_K: usize = 4;

/// A vector of `K` polynomials, stored inline.
///
/// The storage is a fixed `[Poly; MAX_K]` and `k` gives the live length. A `Vec`
/// would put an allocation panic path on every decode, so decoding can never panic.
/// Use [`PolyVec::polys`] and [`PolyVec::polys_mut`] to iterate over the live
/// entries; they never touch the unused slots.
#[derive(Clone)]
pub struct PolyVec {
    /// The constituent polynomials. Only the first `k` entries are live.
    pub vec: [Poly; MAX_K],
    k: usize,
}

impl PolyVec {
    /// The all-zero vector of length `k` (capped at [`MAX_K`]).
    pub fn zero(k: usize) -> Self {
        PolyVec {
            vec: [[0i32; N]; MAX_K],
            k: k.min(MAX_K),
        }
    }

    /// The live polynomials, `vec[..k]`.
    pub fn polys(&self) -> &[Poly] {
        self.vec.get(..self.k).unwrap_or(&[])
    }

    /// The live polynomials, mutably.
    pub fn polys_mut(&mut self) -> &mut [Poly] {
        let k = self.k;
        self.vec.get_mut(..k).unwrap_or(&mut [])
    }
}

/// Expand the 32-byte seed `d` into `(ρ, σ)` via `G(d ‖ ⟨k⟩) = SHA3-512(...)`
/// (FIPS 203 Algorithm 13, line 1).
fn expand_d<P: MlKemParams>(d: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut h = Sha3_512::new();
    h.update(d);
    h.update(&[P::K as u8]);
    let g = h.finalize();
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&g[..32]);
    let mut sigma = [0u8; 32];
    sigma.copy_from_slice(&g[32..]);
    (rho, sigma)
}

/// Re-derive the NTT-domain secret vector `ŝ` from the K-PKE seed `d`. Used by
/// decapsulation, which keeps the seed rather than the packed `dk_PKE`.
pub fn derive_s_hat<P: MlKemParams>(d: &[u8; 32]) -> PolyVec {
    let (_rho, sigma) = expand_d::<P>(d);
    let mut s_hat = PolyVec::zero(P::K);
    for (i, slot) in s_hat.polys_mut().iter_mut().enumerate() {
        let mut si = [0i32; N];
        cbd(&mut si, &sigma, i as u8, P::ETA1);
        *slot = ntt_p(&si);
    }
    s_hat
}

/// Derive the K-PKE keypair from the 32-byte seed `d`, returning
/// `(ek, dk_PKE)` with `ek = ByteEncode₁₂(t̂) ‖ ρ` and
/// `dk_PKE = ByteEncode₁₂(ŝ)` (FIPS 203 Algorithm 13).
pub fn kpke_keygen<P: MlKemParams>(d: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    // (ρ, σ) = G(d ‖ ⟨k⟩)
    let (rho, sigma) = expand_d::<P>(d);

    let mut s = PolyVec::zero(P::K);
    for (i, si) in s.polys_mut().iter_mut().enumerate() {
        cbd(si, &sigma, i as u8, P::ETA1);
    }
    let mut e = PolyVec::zero(P::K);
    for (i, ei) in e.polys_mut().iter_mut().enumerate() {
        // FIPS 203 Algorithm 13: `e` uses η₁ in K-PKE key generation.
        cbd(ei, &sigma, (P::K + i) as u8, P::ETA1);
    }

    let mut s_hat = PolyVec::zero(P::K);
    for (j, slot) in s_hat.polys_mut().iter_mut().enumerate() {
        *slot = ntt_p(&s.vec[j]);
    }
    let mut t_hat = PolyVec::zero(P::K);
    for (i, t_i) in t_hat.polys_mut().iter_mut().enumerate() {
        for (j, s_hat_j) in s_hat.polys().iter().enumerate() {
            // Â[i][j] = SampleNTT(XOF(ρ, j, i)); already in the NTT domain.
            let a_hat = sample_ntt(&rho, j as u8, i as u8);
            let prod = basemul_polys(&a_hat, s_hat_j);
            *t_i = poly_add(t_i, &prod);
        }
        // `basemul` leaves an R^-1 deficit; lift the whole row back (reference
        // `polyvec_tomont`), then add the (already NTT-domain) error term.
        poly_tomont(t_i);
        let e_hat = ntt_p(&e.vec[i]);
        *t_i = poly_add(t_i, &e_hat);
    }
    for t_i in t_hat.polys_mut().iter_mut() {
        for x in t_i.iter_mut() {
            *x = freeze(*x);
        }
    }
    let ek = encode_pk::<P>(&rho, &t_hat);
    let dk_pke = encode_poly_vec_12::<P>(&s_hat);
    (ek, dk_pke)
}

/// Cast canonical NTT-domain coefficients (each `< q`) to `u32` for packing.
fn as_u32(p: &Poly) -> [u32; N] {
    let mut out = [0u32; N];
    for (o, x) in out.iter_mut().zip(p.iter()) {
        *o = *x as u32;
    }
    out
}

/// `dk_PKE = ByteEncode₁₂(ŝ)` — plain 12-bit packing (no compression),
/// `384·k` bytes (FIPS 203 Algorithm 13 output).
pub fn encode_poly_vec_12<P: MlKemParams>(v: &PolyVec) -> Vec<u8> {
    let mut out = vec![0u8; 384 * P::K];
    for i in 0..P::K {
        let mut buf = [0u8; 384];
        pack_bits(&mut buf, &as_u32(&v.vec[i]), 12);
        out[i * 384..(i + 1) * 384].copy_from_slice(&buf);
    }
    out
}

/// Decode a plain `ByteEncode₁₂` vector (`dk_PKE`), rejecting the wrong length.
pub fn decode_poly_vec_12<P: MlKemParams>(bytes: &[u8]) -> Result<PolyVec, Error> {
    if bytes.len() != 384 * P::K {
        return Err(Error::InvalidLength);
    }
    let mut v = PolyVec::zero(P::K);
    // `zip` with `chunks_exact` walks the 384-byte blocks without indexing.
    for (slot, chunk) in v.polys_mut().iter_mut().zip(bytes.chunks_exact(384)) {
        *slot = unpack_bits(chunk, N, 12).map(|x| x as i32);
    }
    Ok(v)
}

/// Encode a public key as `ByteEncode₁₂(t̂) ‖ ρ` (FIPS 203 Algorithm 13).
fn encode_pk<P: MlKemParams>(rho: &[u8; 32], t_hat: &PolyVec) -> Vec<u8> {
    let mut pk = vec![0u8; P::PK_LEN];
    let mut off = 0usize;
    for t_i in t_hat.polys().iter() {
        let mut buf = [0u8; 384];
        pack_bits(&mut buf, &as_u32(t_i), 12);
        pk[off..off + 384].copy_from_slice(&buf);
        off += 384;
    }
    pk[off..off + 32].copy_from_slice(rho);
    pk
}

/// Decode a public key into `(ρ, t̂)` (canonical `t̂`).
pub fn decode_pk<P: MlKemParams>(pk: &[u8]) -> Result<([u8; 32], PolyVec), Error> {
    if pk.len() != P::PK_LEN {
        return Err(Error::InvalidLength);
    }
    // Both splits are checked: the length test above makes them succeed, but the
    // checked forms let the optimiser see that no panic path exists.
    let (body, rho_bytes) = pk
        .split_at_checked(384 * P::K)
        .ok_or(Error::InvalidLength)?;
    let rho: [u8; 32] = rho_bytes.try_into().map_err(|_| Error::InvalidLength)?;
    let mut t_hat = PolyVec::zero(P::K);
    for (t_i, chunk) in t_hat.polys_mut().iter_mut().zip(body.chunks_exact(384)) {
        *t_i = unpack_bits(chunk, N, 12).map(|x| x as i32);
    }
    Ok((rho, t_hat))
}

/// K-PKE encryption. `m` is the 32-byte message; `r_seed` seeds the ciphertext
/// noise (the FO transform's `r`).
pub fn kpke_encrypt<P: MlKemParams>(
    rho: &[u8; 32],
    t_hat: &PolyVec,
    m: &[u8; 32],
    r_seed: &[u8; 32],
) -> Vec<u8> {
    let mut ct = vec![0u8; P::CT_LEN];
    kpke_encrypt_into::<P>(rho, t_hat, m, r_seed, &mut ct);
    ct
}

/// Largest ML-KEM ciphertext (ML-KEM-1024, 1568 bytes). Decapsulation uses a stack
/// buffer of this size, so it needs no heap.
pub const MAX_CT_LEN: usize = 1568;

/// K-PKE encryption into a caller-provided buffer. `out` must be zeroed and at least
/// `P::CT_LEN` bytes. Bytes beyond the parameter set's length are left alone.
pub fn kpke_encrypt_into<P: MlKemParams>(
    rho: &[u8; 32],
    t_hat: &PolyVec,
    m: &[u8; 32],
    r_seed: &[u8; 32],
    out: &mut [u8],
) {
    let mut rv = PolyVec::zero(P::K);
    for (i, r_i) in indexed(rv.polys_mut().iter_mut()) {
        cbd(r_i, r_seed, i as u8, P::ETA1);
    }
    let mut e1 = PolyVec::zero(P::K);
    for (i, e1_i) in indexed(e1.polys_mut().iter_mut()) {
        cbd(e1_i, r_seed, (P::K.wrapping_add(i)) as u8, P::ETA2);
    }
    let mut e2 = [0i32; N];
    cbd(&mut e2, r_seed, (2 * P::K) as u8, P::ETA2);

    // û = Aᵀ · r + e1
    let mut r_hat = [[0i32; N]; MAX_K];
    for (dst, src) in r_hat.iter_mut().zip(rv.polys()) {
        *dst = ntt_p(src);
    }
    let mut u_hat = PolyVec::zero(P::K);
    for (i, u_i) in indexed(u_hat.polys_mut().iter_mut()) {
        for (j, r_hat_j) in indexed(r_hat.iter().take(P::K)) {
            // (Âᵀ)[i][j] = Â[j][i] = SampleNTT(XOF(ρ, i, j)); NTT domain already.
            let a_hat = sample_ntt(rho, i as u8, j as u8);
            let prod = basemul_polys(&a_hat, r_hat_j);
            *u_i = poly_add(u_i, &prod);
        }
    }

    // v̂ = t̂ · r + e2 + m
    let mut v_hat = [0i32; N];
    for (t_i, r_hat_i) in t_hat.polys().iter().zip(r_hat.iter()) {
        let prod = basemul_polys(t_i, r_hat_i);
        v_hat = poly_add(&v_hat, &prod);
    }

    let c1_len = P::K * 32 * P::DU;
    let n = P::DU * 32;
    for (i, (u_hat_i, e1_i)) in indexed(u_hat.polys().iter().zip(e1.polys())) {
        let u = poly_add(&invntt_p(u_hat_i), e1_i);
        let mut u_canon = [0i32; N];
        for (dst, src) in u_canon.iter_mut().zip(u.iter()) {
            *dst = freeze(*src);
        }
        let mut tmp = [0u8; 352];
        pack_poly(&mut tmp, &u_canon, P::DU);
        copy_into(out, i.wrapping_mul(n), tmp.get(..n).unwrap_or(&[]));
    }

    let mut v = invntt_p(&v_hat);
    v = poly_add(&v, &e2);
    let m_poly = poly_frommsg(m);
    v = poly_add(&v, &m_poly);
    let mut v_canon = [0i32; N];
    for (dst, src) in v_canon.iter_mut().zip(v.iter()) {
        *dst = freeze(*src);
    }
    let mut tmp = [0u8; 352];
    pack_poly(&mut tmp, &v_canon, P::DV);
    let n = P::DV * 32;
    copy_into(out, c1_len, tmp.get(..n).unwrap_or(&[]));
}

/// Copy `src` into `dst` at byte offset `off`. The caller sizes `dst` from the
/// parameter set, so the copy always fits. If it did not, nothing is written
/// rather than panicking.
fn copy_into(dst: &mut [u8], off: usize, src: &[u8]) {
    let end = off.wrapping_add(src.len());
    if let Some(d) = dst.get_mut(off..end) {
        for (a, b) in d.iter_mut().zip(src) {
            *a = *b;
        }
    }
}

/// Take the next `n` bytes off the front of `rest`, or `None` when `rest` is short.
fn next_block<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = rest.split_at_checked(n)?;
    *rest = tail;
    Some(head)
}

/// K-PKE decryption: recover the 32-byte message from a ciphertext.
pub fn kpke_decrypt<P: MlKemParams>(s_hat: &PolyVec, ct: &[u8]) -> Result<[u8; 32], Error> {
    if ct.len() != P::CT_LEN {
        return Err(Error::InvalidLength);
    }
    let c1_len = P::K * 32 * P::DU;
    let (c1, c2) = ct.split_at_checked(c1_len).ok_or(Error::InvalidLength)?;

    let n = P::DU * 32;
    let mut u = PolyVec::zero(P::K);
    let mut rest = c1;
    for u_i in u.polys_mut().iter_mut() {
        if let Some(block) = next_block(&mut rest, n) {
            *u_i = unpack_poly(block, P::DU);
        }
    }
    let v = unpack_poly(c2, P::DV);

    // w = ŝᵀ · NTT(u)  (s_hat is already in the NTT domain).
    let mut w_hat = [0i32; N];
    for (s_i, u_i) in s_hat.polys().iter().zip(u.polys()) {
        let u_hat_i = ntt_p(u_i);
        let prod = basemul_polys(s_i, &u_hat_i);
        w_hat = poly_add(&w_hat, &prod);
    }
    let w = invntt_p(&w_hat);

    let mut m_poly = [0i32; N];
    for ((dst, v_k), w_k) in m_poly.iter_mut().zip(v.iter()).zip(w.iter()) {
        *dst = freeze((*v_k).wrapping_sub(*w_k));
    }
    Ok(poly_tomsg(&m_poly))
}
