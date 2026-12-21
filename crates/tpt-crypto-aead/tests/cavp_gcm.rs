//! NIST CAVP AES-GCM known-answer tests (CAVS 14.0 `gcmEncryptExtIV*.rsp` and
//! `gcmDecrypt*.rsp`), sampled into `tests/kat/cavp_gcm.txt` (see PROVENANCE.md).
//!
//! Covers AES-128, AES-192 and AES-256, IV lengths 8, 96 and 1024 bits, and tag
//! lengths 32 to 128 bits. Encrypt records must reproduce `CT` and `Tag` exactly.
//! Decrypt records marked `fail` must be rejected, and must leave the buffer
//! unchanged; the others must recover `PT`.

use tpt_crypto_aead::{Aes128Gcm, Aes192Gcm, Aes256Gcm};
use tpt_crypto_core::Error;

const VECTORS: &str = include_str!("kat/cavp_gcm.txt");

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

/// Keyed GCM for one of the three AES key sizes.
enum Gcm {
    K128(Aes128Gcm),
    K192(Aes192Gcm),
    K256(Aes256Gcm),
}

impl Gcm {
    fn new(keylen_bits: usize, key: &[u8]) -> Gcm {
        match keylen_bits {
            128 => Gcm::K128(Aes128Gcm::new(key).expect("key")),
            192 => Gcm::K192(Aes192Gcm::new(key).expect("key")),
            256 => Gcm::K256(Aes256Gcm::new(key).expect("key")),
            other => panic!("unsupported key size {other}"),
        }
    }

    fn seal(&self, iv: &[u8], aad: &[u8], buf: &mut [u8], tag: &mut [u8]) -> Result<(), Error> {
        match self {
            Gcm::K128(g) => g.seal_detached_var(iv, aad, buf, tag),
            Gcm::K192(g) => g.seal_detached_var(iv, aad, buf, tag),
            Gcm::K256(g) => g.seal_detached_var(iv, aad, buf, tag),
        }
    }

    fn open(&self, iv: &[u8], aad: &[u8], buf: &mut [u8], tag: &[u8]) -> Result<(), Error> {
        match self {
            Gcm::K128(g) => g.open_detached_var(iv, aad, buf, tag),
            Gcm::K192(g) => g.open_detached_var(iv, aad, buf, tag),
            Gcm::K256(g) => g.open_detached_var(iv, aad, buf, tag),
        }
    }
}

#[test]
fn cavp_gcm_sampled_vectors() {
    let mut encrypt_checked = 0usize;
    let mut decrypt_checked = 0usize;
    let mut failures = Vec::new();

    for line in VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
    {
        let sections: Vec<&str> = line.split('|').map(str::trim).collect();
        assert_eq!(sections.len(), 3, "malformed record: {line}");

        let head: Vec<&str> = sections[0].split_whitespace().collect();
        let op = head[0];
        let keylen: usize = head[1].parse().expect("keylen");
        let ivlen_bits: usize = head[2].parse().expect("ivlen");
        let taglen_bits: usize = head[5].parse().expect("taglen");

        let body: Vec<&str> = sections[1].split_whitespace().collect();
        let key = hex(body[0]);
        let iv = hex(body[1]);
        let aad = hex(body[2]);
        let pt = hex(body[3]);
        let ct = hex(body[4]);
        let tag = hex(body[5]);
        let result = sections[2];

        // Sanity: the section header and the body agree on lengths.
        assert_eq!(iv.len() * 8, ivlen_bits, "iv length vs header: {line}");
        assert_eq!(tag.len() * 8, taglen_bits, "tag length vs header: {line}");

        let gcm = Gcm::new(keylen, &key);
        let label = format!("{op} aes{keylen} iv{ivlen_bits} tag{taglen_bits}");

        match op {
            "enc" => {
                assert_eq!(result, "ok", "encrypt records are all valid");
                let mut buf = pt.clone();
                let mut out_tag = vec![0u8; taglen_bits / 8];
                match gcm.seal(&iv, &aad, &mut buf, &mut out_tag) {
                    Ok(()) => {
                        if buf != ct || out_tag != tag {
                            failures.push(format!("{label}: ciphertext or tag mismatch"));
                        }
                    }
                    Err(e) => failures.push(format!("{label}: seal failed: {e:?}")),
                }
                encrypt_checked += 1;
            }
            "dec" => {
                let mut buf = ct.clone();
                let got = gcm.open(&iv, &aad, &mut buf, &tag);
                match (result, got) {
                    ("ok", Ok(())) => {
                        if buf != pt {
                            failures.push(format!("{label}: plaintext mismatch"));
                        }
                    }
                    ("fail", Err(Error::Verification)) => {
                        if buf != ct {
                            failures.push(format!("{label}: buffer changed on rejected tag"));
                        }
                    }
                    (want, other) => {
                        failures.push(format!("{label}: expected {want}, got {other:?}"))
                    }
                }
                decrypt_checked += 1;
            }
            other => panic!("unknown op {other}"),
        }
    }

    assert!(
        encrypt_checked > 0 && decrypt_checked > 0,
        "no vectors were read"
    );
    assert!(
        failures.is_empty(),
        "{} CAVP GCM records failed (of {} encrypt, {} decrypt):\n{}",
        failures.len(),
        encrypt_checked,
        decrypt_checked,
        failures.join("\n")
    );
}
