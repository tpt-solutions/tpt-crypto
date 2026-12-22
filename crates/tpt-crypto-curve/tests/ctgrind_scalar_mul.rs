//! ctgrind check for Ed25519 scalar multiplication (todo V3).
//!
//! The secret scalar is marked undefined with a Valgrind client request, then the
//! release code runs under memcheck. Memcheck reports any branch, or memory index,
//! that depends on the scalar. Run it under Valgrind:
//!
//! ```text
//! cargo test --release -p tpt-crypto-curve --test ctgrind_scalar_mul --no-run
//! valgrind --error-exitcode=2 <test binary> --exact ctgrind_ed25519_scalar_mul --nocapture
//! ```
//!
//! The marking uses the `crabgrind` client-request bindings (Linux x86-64 only).

#![cfg(all(target_arch = "x86_64", target_os = "linux", not(debug_assertions)))]

use tpt_crypto_curve::edwards25519::EdwardsPoint;

/// Mark `buf` as undefined for memcheck. Outside Valgrind this request fails;
/// the harness is ignored by default, so it only runs under Valgrind.
fn make_undefined(buf: &[u8]) {
    crabgrind::memcheck::mark_memory(
        buf.as_ptr().cast(),
        buf.len(),
        crabgrind::memcheck::MemState::Undefined,
    )
    .expect("run this harness under valgrind (see module docs)");
}
#[test]
#[ignore = "run under valgrind: see module docs"]
fn ctgrind_ed25519_scalar_mul() {
    let base = EdwardsPoint::basepoint();
    let mut k = [0x42u8; 32];
    k[31] &= 0x7f;
    make_undefined(&k);
    let out = base.mul(&k).compress();
    core::hint::black_box(out);
}
