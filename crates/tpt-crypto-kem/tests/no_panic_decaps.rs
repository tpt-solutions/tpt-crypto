//! Link-time check that ML-KEM-768 decapsulation cannot panic.
//!
//! `#[no_panic]` fails the link if any panic path survives in the optimised code
//! of the annotated function or anything it calls. Release builds only:
//! `cargo test --release -p tpt-crypto-kem --test no_panic_decaps`.
#![cfg(not(debug_assertions))]
// `#[no_panic]` expands to wrapper items that do not inherit the doc comments
// below, so `missing_docs` (denied by CI's `-D warnings`) fires on them.
#![allow(missing_docs)]

use tpt_crypto_kem::ml_kem::{decapsulate, DecapsKey, MlKem768};

/// ML-KEM-768 decapsulation must never panic, for any key bytes and any ciphertext bytes.
#[no_panic::no_panic]
#[inline(never)]
pub fn decaps_ml_kem_768(sk: &DecapsKey, ct: &[u8]) -> bool {
    decapsulate::<MlKem768>(sk, ct).is_ok()
}

#[test]
fn decaps_ml_kem_768_runs() {
    let sk = core::hint::black_box(DecapsKey {
        bytes: alloc::vec![0u8; 8],
    });
    let ct = core::hint::black_box([0u8; 1088]);
    let _ = decaps_ml_kem_768(&sk, &ct);
}

extern crate alloc;
