//! NIST ACVP `ctrDRBG` 1.0 AFT vectors (AES-128/192/256, with and without the
//! derivation function, with and without prediction resistance).
//!
//! Vectors: `tests/kat/ctr_drbg_acvp.txt` (see PROVENANCE.md). Flow per record:
//!
//! - instantiate(entropy, nonce, personalization);
//! - each op in order: `reseed` calls `reseed(entropy, additional)`; `gen`
//!   generates with its additional input, or, with prediction resistance,
//!   reseeds with the op's entropy and additional input and then generates
//!   with none;
//! - the last generate's output must equal `returnedBits` byte-for-byte.

use tpt_crypto_aead::{CtrDrbg, KeySize};
use tpt_crypto_core::DrbgCore;

const VECTORS: &str = include_str!("kat/ctr_drbg_acvp.txt");

fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

#[test]
fn acvp_ctr_drbg_aft_vectors() {
    let mut checked = 0usize;
    let mut failures = Vec::new();

    for line in VECTORS.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let sections: Vec<&str> = line.split('|').map(str::trim).collect();
        assert_eq!(sections.len(), 4, "malformed record: {line}");

        let head: Vec<&str> = sections[0].split_whitespace().collect();
        let (tg, tc, key_bits, df, pr) = (head[0], head[1], head[2], head[3] == "1", head[4] == "1");
        let key_size = match key_bits {
            "128" => KeySize::Aes128,
            "192" => KeySize::Aes192,
            "256" => KeySize::Aes256,
            other => panic!("unknown key size {other}"),
        };

        let inputs: Vec<&str> = sections[1].split_whitespace().collect();
        let entropy = hex(inputs[0]);
        let nonce = hex(inputs[1]);
        let perso = hex(inputs[2]);
        let expected = hex(sections[3]);

        let label = format!("tg {tg} tc {tc} aes{key_bits} df={df} pr={pr}");
        let mut drbg = match CtrDrbg::instantiate(key_size, df, &entropy, &nonce, &perso) {
            Ok(d) => d,
            Err(e) => {
                failures.push(format!("{label}: instantiate failed: {e:?}"));
                continue;
            }
        };

        let mut out = vec![0u8; expected.len()];
        for op in sections[2].split_whitespace() {
            let parts: Vec<&str> = op.splitn(3, ':').collect();
            let (kind, ai, ei) = (parts[0], hex(parts[1]), hex(parts[2]));
            match kind {
                "reseed" => drbg.reseed(&ei, &ai),
                "gen" => {
                    if pr {
                        // SP 800-90A section 9.3.1: the prediction-resistance reseed
                        // consumes the additional input; the generate that
                        // follows runs with none.
                        drbg.reseed(&ei, &ai);
                        drbg.generate(&mut out, &[]).expect("generate");
                    } else {
                        drbg.generate(&mut out, &ai).expect("generate");
                    }
                }
                other => panic!("unknown op {other}"),
            }
        }

        if out != expected {
            let first = out.iter().zip(&expected).position(|(a, b)| a != b);
            failures.push(format!("{label}: output mismatch at byte {first:?}"));
        }
        checked += 1;
    }

    assert!(checked > 0, "no vectors were read");
    assert!(
        failures.is_empty(),
        "{} of {} ACVP ctrDRBG records failed:\n{}",
        failures.len(),
        checked,
        failures.iter().cloned().collect::<Vec<_>>().join("\n")
    );
}
