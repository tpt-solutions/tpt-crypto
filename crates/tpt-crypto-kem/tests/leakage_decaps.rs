//! dudect-style timing check for ML-KEM-768 decapsulation.
//!
//! Two classes, partitioned by the secret-dependent property "does the
//! ciphertext re-encrypt to itself" (the accept path vs. the implicit-rejection
//! path):
//!
//! - class 0: valid ciphertexts (accept path, returns `K'`);
//! - class 1: the same ciphertexts with one byte flipped (reject path, returns
//!   `J(z ‖ c)`).
//!
//! A constant-time decapsulation takes the same time for both. The test is
//! `#[ignore]` because wall-clock timing is noisy on shared machines. Run it in
//! release mode:
//!
//! ```text
//! cargo test --release -p tpt-crypto-kem --test leakage_decaps -- --ignored --nocapture
//! ```
//!
//! Tune with `TPT_LEAKAGE_SAMPLES` (default 20000) and `TPT_LEAKAGE_T` (default 10).
//! `TPT_LEAKAGE_CONTROL=1` adds a deliberate 10 µs delay to the reject class; the
//! test must then fail, which shows the harness can detect a leak.
//! A `|t|` near zero is not a proof of constant time. It is evidence against a
//! large, easily measured timing difference.

use std::hint::black_box;
use std::time::Instant;

use tpt_crypto_core::CryptoRng;
use tpt_crypto_kem::ml_kem::{decapsulate, encapsulate, keygen, MlKem768};

/// Deterministic xorshift RNG for reproducible key material.
struct TestRng(u64);

impl CryptoRng for TestRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), tpt_crypto_core::Error> {
        for b in dest.iter_mut() {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (self.0 >> 33) as u8;
        }
        Ok(())
    }
}

/// Two-class Welch t accumulator.
#[derive(Default)]
struct Welch {
    n: [f64; 2],
    s: [f64; 2],
    ss: [f64; 2],
}

impl Welch {
    fn add(&mut self, class: usize, x: f64) {
        self.n[class] += 1.0;
        self.s[class] += x;
        self.ss[class] += x * x;
    }

    fn t(&self) -> f64 {
        if self.n[0] < 2.0 || self.n[1] < 2.0 {
            return 0.0;
        }
        let mean = |c: usize| self.s[c] / self.n[c];
        let var = |c: usize| (self.ss[c] - self.s[c] * self.s[c] / self.n[c]) / (self.n[c] - 1.0);
        let denom = (var(0) / self.n[0] + var(1) / self.n[1]).sqrt();
        if denom == 0.0 {
            0.0
        } else {
            (mean(1) - mean(0)) / denom
        }
    }
}

fn env_or<T: std::str::FromStr>(key: &str, default: T) -> T {
    std::env::var(key)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

#[test]
#[ignore = "wall-clock timing; run with --release --ignored"]
fn leakage_mlkem768_decapsulate_accept_vs_reject() {
    let samples: usize = env_or("TPT_LEAKAGE_SAMPLES", 20_000);
    let threshold: f64 = env_or("TPT_LEAKAGE_T", 10.0);
    // Set TPT_LEAKAGE_CONTROL=1 to add a deliberate leak; the test must then fail.
    let control: bool = env_or("TPT_LEAKAGE_CONTROL", 0u8) == 1;

    let mut rng = TestRng(0x5eed_1234_abcd_0001);
    let (pk, sk) = keygen::<MlKem768>(&mut rng);

    // A small pool of (valid, tampered) ciphertext pairs, so the measurement
    // does not depend on one particular ciphertext.
    let pool: Vec<(Vec<u8>, Vec<u8>)> = (0..32)
        .map(|i| {
            let (_, ct) = encapsulate::<MlKem768>(&pk, &mut rng).expect("encapsulate");
            let valid = ct.bytes.clone();
            let mut bad = valid.clone();
            let pos = (i * 37) % bad.len();
            bad[pos] ^= 0x01;
            (valid, bad)
        })
        .collect();

    // Sanity: the two classes really take different paths.
    let good = decapsulate::<MlKem768>(&sk, &pool[0].0).unwrap();
    let rej = decapsulate::<MlKem768>(&sk, &pool[0].1).unwrap();
    assert_ne!(
        good.as_ref(),
        rej.as_ref(),
        "reject path must return a different key"
    );

    let mut acc = Welch::default();
    // Pick the class and the pool entry from one stream, so timing drift does not
    // line up with the class.
    let mut pick = TestRng(0x0bad_c0de_0000_0002);
    let mut buf = [0u8; 2];
    for _ in 0..samples {
        pick.try_fill_bytes(&mut buf).unwrap();
        let class = (buf[0] & 1) as usize;
        let idx = buf[1] as usize % pool.len();
        let ct = if class == 0 {
            &pool[idx].0
        } else {
            &pool[idx].1
        };

        let start = Instant::now();
        let out = decapsulate::<MlKem768>(black_box(&sk), black_box(ct));
        if control && class == 1 {
            // Negative control: a deliberate class-dependent delay the harness must catch.
            let spin_until = Instant::now() + std::time::Duration::from_micros(10);
            while Instant::now() < spin_until {
                black_box(0u64);
            }
        }
        let elapsed = start.elapsed().as_nanos() as f64;
        black_box(out.is_ok());
        acc.add(class, elapsed);
    }

    let t = acc.t();
    let mean = |c: usize| acc.s[c] / acc.n[c];
    let sd = |c: usize| ((acc.ss[c] - acc.s[c] * acc.s[c] / acc.n[c]) / (acc.n[c] - 1.0)).sqrt();
    println!(
        "leakage_mlkem768_decapsulate: n = [{}, {}], mean ns = [{:.0}, {:.0}], sd ns = [{:.0}, {:.0}], Welch t = {t:.3} (threshold {threshold})",
        acc.n[0], acc.n[1], mean(0), mean(1), sd(0), sd(1)
    );
    assert!(
        t.abs() < threshold,
        "decapsulation timing depends on accept vs. reject: t = {t:.3}"
    );
}
