//! ctgrind check for ML-KEM-768 decapsulation (todo V3).
//!
//! The decapsulation key bytes are marked undefined with a Valgrind client request,
//! then decapsulation runs on a public ciphertext under memcheck. Memcheck reports any
//! branch or memory index that depends on the key. Run under Valgrind:
//!
//! ```text
//! cargo test --release -p tpt-crypto-kem --test ctgrind_decaps --all-features --no-run
//! valgrind --error-exitcode=2 <test binary> --exact ctgrind_ml_kem768_decaps --nocapture
//! ```

#![cfg(all(
    feature = "alloc",
    target_arch = "x86_64",
    target_os = "linux",
    not(debug_assertions)
))]

use tpt_crypto_kem::ml_kem::{decapsulate, encapsulate_msg, keygen_seed};
use tpt_crypto_kem::params::{MlKem768, MlKemParams};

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
fn ctgrind_ml_kem768_decaps() {
    // Key generation runs on defined seeds; only decapsulation is the target.
    let (_pk, mut sk) = keygen_seed::<MlKem768>(&[0xAA; 32], &[0x55; 32]);
    // Only dk_PKE (the secret NTT vector) and z are secret. The encapsulation key and
    // H(ek) are public, so they stay defined.
    let k_bytes = 384 * 3;
    let n = sk.bytes.len();
    make_undefined(&sk.bytes[..k_bytes]);
    make_undefined(&sk.bytes[n - 32..]);
    let ct = core::hint::black_box(vec![0u8; MlKem768::CT_LEN]);
    let out = decapsulate::<MlKem768>(&sk, &ct);
    core::hint::black_box(out.is_ok());
}

/// Same key marking, but on a valid ciphertext, so the success path (re-encryption
/// matches, real shared secret returned) runs under memcheck as well.
#[test]
#[ignore = "run under valgrind: see module docs"]
fn ctgrind_ml_kem768_decaps_valid() {
    let (pk, mut sk) = keygen_seed::<MlKem768>(&[0xAA; 32], &[0x55; 32]);
    let (_ss, ct) = encapsulate_msg::<MlKem768>(&pk, &[0x33; 32]).expect("encapsulate");
    let k_bytes = 384 * 3;
    let n = sk.bytes.len();
    make_undefined(&sk.bytes[..k_bytes]);
    make_undefined(&sk.bytes[n - 32..]);
    let out = decapsulate::<MlKem768>(&sk, &ct.bytes);
    core::hint::black_box(out.is_ok());
}
