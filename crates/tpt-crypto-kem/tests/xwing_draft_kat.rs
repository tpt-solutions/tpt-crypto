//! X-Wing known-answer tests from the draft's published vectors
//! (`tests/kat/xwing_draft_vectors.txt`, see PROVENANCE.md).
//!
//! Each record checks keygen (seed → public key), deterministic encapsulation
//! (`eseed` → ciphertext and shared secret) and decapsulation (ciphertext →
//! shared secret) against the draft's reference values.

use tpt_crypto_kem::xwing::{decapsulate, encapsulate_with, keygen_seed, PublicKey};

const VECTORS: &str = include_str!("kat/xwing_draft_vectors.txt");

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    v.try_into().expect("length")
}

#[test]
fn xwing_draft_vectors() {
    let mut count = 0;
    for line in VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
    {
        let f: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(f.len(), 6, "malformed record");
        let seed: [u8; 32] = arr(&hex(f[0]));
        let eseed = hex(f[1]);
        let ss_want = hex(f[2]);
        let sk_want = hex(f[3]);
        let pk_want = hex(f[4]);
        let ct_want = hex(f[5]);

        // Keygen: the secret key is the seed, and the public key is ML-KEM ‖ X25519.
        let (pk, sk) = keygen_seed(&seed);
        assert_eq!(
            sk.seed().as_slice(),
            sk_want.as_slice(),
            "sk record {count}"
        );
        assert_eq!(pk.0.as_slice(), pk_want.as_slice(), "pk record {count}");

        // Encapsulation: eseed[0..32] is the ML-KEM message, eseed[32..64] the X25519 ephemeral.
        let m: [u8; 32] = arr(&eseed[..32]);
        let eph: [u8; 32] = arr(&eseed[32..64]);
        let (ss, ct) = encapsulate_with(&PublicKey(arr(&pk_want)), &eph, &m)
            .expect("encapsulate with draft randomness");
        assert_eq!(ct.as_slice(), ct_want.as_slice(), "ct record {count}");
        assert_eq!(ss.as_slice(), ss_want.as_slice(), "ss record {count}");

        // Decapsulation recovers the same shared secret.
        let ss_dec = decapsulate(&sk, &ct_want).expect("decapsulate");
        assert_eq!(
            ss_dec.as_slice(),
            ss_want.as_slice(),
            "decap record {count}"
        );

        count += 1;
    }
    assert_eq!(count, 3, "expected the three draft records");
}
