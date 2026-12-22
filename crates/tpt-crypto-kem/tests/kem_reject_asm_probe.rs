//! Binary-level probe for the implicit-rejection tail of ML-KEM decapsulation
//! (todo V3): the ciphertext comparison `ct_eq_bytes` and the secret select
//! `ct_select_array`. Both run on secret data, so neither may branch on it.
//!
//! `cargo xtask ct-asm` compiles this file to assembly and inspects the `probe_*`
//! functions. The probe is compiled only, not called.

#![allow(dead_code)]

use tpt_crypto_ct::ct_eq_bytes;
use tpt_crypto_ct::select::ct_select_array;

/// Re-encryption check and rejection select, as in `decapsulate`. Compiled for the
/// assembly scan only.
pub fn probe_implicit_reject(
    ct_prime: &[u8],
    ct: &[u8],
    k_prime: &[u8; 32],
    reject: &[u8; 32],
) -> [u8; 32] {
    let eq = ct_eq_bytes(ct_prime, ct);
    ct_select_array(eq, *k_prime, *reject)
}

/// Signature of `probe_implicit_reject`.
type RejectProbeFn = fn(&[u8], &[u8], &[u8; 32], &[u8; 32]) -> [u8; 32];

/// Not run. Taking the address keeps the probe in the emitted code.
#[test]
#[ignore = "keeps the probe in the emitted assembly; never run"]
fn keep_probes_alive() {
    let f: RejectProbeFn = probe_implicit_reject;
    std::hint::black_box(f);
}
