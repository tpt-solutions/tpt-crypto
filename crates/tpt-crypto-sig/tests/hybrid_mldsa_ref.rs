//! End-to-end KAT for the ML-DSA-65 half of the hybrid (Ed25519 + ML-DSA-65)
//! signature (todo: "No independent end-to-end KAT for the ML-DSA half").
//!
//! The vectors in `tests/kat/hybrid_mldsa65_ref.txt` were produced by
//! dilithium-py 1.5.1, an independent Python implementation of FIPS 204, by
//! signing the hybrid-framed message `LABEL ‖ u8(|ctx|) ‖ ctx ‖ M` with an
//! empty ML-DSA context in deterministic mode.
//!
//! The checks cover key derivation, the exact signature bytes produced by
//! `hybrid::sign`, the standalone ML-DSA verification of the reference
//! signature, and the hybrid verify path.

use tpt_crypto_sig::hybrid;
use tpt_crypto_sig::ml_dsa::{self, MlDsa65, PublicKey, Signature};

const VECTORS: &str = include_str!("kat/hybrid_mldsa65_ref.txt");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

struct Case {
    name: String,
    fields: Vec<(String, String)>,
}

fn parse(text: &str) -> (Vec<u8>, Vec<Case>) {
    let mut label = Vec::new();
    let mut cases: Vec<Case> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            cases.push(Case {
                name: name.to_string(),
                fields: Vec::new(),
            });
            continue;
        }
        let (k, v) = line.split_once('=').expect("`key = value` line");
        let (k, v) = (k.trim().to_string(), v.trim().to_string());
        match cases.last_mut() {
            Some(c) => c.fields.push((k, v)),
            None => {
                assert_eq!(k, "label", "top-level field must be label");
                label = unhex(&v);
            }
        }
    }
    (label, cases)
}

fn field<'a>(c: &'a Case, key: &str) -> &'a str {
    &c.fields
        .iter()
        .find(|(k, _)| k == key)
        .unwrap_or_else(|| panic!("{}: missing {key}", c.name))
        .1
}

#[test]
fn hybrid_mldsa65_half_matches_independent_reference() {
    let (label, cases) = parse(VECTORS);
    assert_eq!(
        label,
        hybrid::LABEL,
        "label constant drifted from the vectors"
    );
    assert_eq!(cases.len(), 3, "expected all reference cases");

    for c in &cases {
        let ed_seed: [u8; 32] = unhex(field(c, "ed_seed")).try_into().unwrap();
        let xi: [u8; 32] = unhex(field(c, "xi")).try_into().unwrap();
        let ctx = unhex(field(c, "ctx"));
        let msg = unhex(field(c, "msg"));
        let ml_pk = unhex(field(c, "ml_pk"));
        let ml_sig = unhex(field(c, "ml_sig"));

        // 1. Key derivation: the ML-DSA half of the hybrid public key.
        let sk = hybrid::keygen_from_seeds(&ed_seed, &xi);
        let vk_bytes = sk.verifying_key().to_bytes();
        assert_eq!(
            &vk_bytes[hybrid::ED_PUBLIC_LEN..],
            &ml_pk[..],
            "{}: ML-DSA pk",
            c.name
        );

        // 2. Signing: the ML-DSA half of the hybrid signature matches the reference
        //    byte for byte (deterministic mode in both implementations).
        let sig = hybrid::sign(&sk, &ctx, &msg).expect("sign");
        assert_eq!(
            &sig.0[hybrid::ED_SIG_LEN..],
            &ml_sig[..],
            "{}: ML-DSA sig",
            c.name
        );

        // 3. Standalone ML-DSA verification of the reference signature over the framed message.
        let mut framed = hybrid::LABEL.to_vec();
        framed.push(ctx.len() as u8);
        framed.extend_from_slice(&ctx);
        framed.extend_from_slice(&msg);
        let pk = PublicKey::<MlDsa65>::from_bytes(&ml_pk).expect("pk parse");
        let s = Signature::<MlDsa65>::from_bytes(&ml_sig).expect("sig parse");
        ml_dsa::verify::<MlDsa65>(&pk, &framed, &s, &[])
            .unwrap_or_else(|_| panic!("{}: reference signature rejected", c.name));

        // 4. Hybrid verify accepts, and rejects a flipped ML-DSA byte.
        let vk = hybrid::VerifyingKey::from_bytes(&vk_bytes).unwrap();
        hybrid::verify(&vk, &ctx, &msg, &sig.0).expect("hybrid verify");
        let mut bad = sig.0;
        bad[hybrid::ED_SIG_LEN + 100] ^= 1;
        assert!(
            hybrid::verify(&vk, &ctx, &msg, &bad).is_err(),
            "{}: tampered ML half accepted",
            c.name
        );
    }
}
