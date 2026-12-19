//! Project Wycheproof (testvectors_v1) verify-vector harness for Ed25519 and
//! ECDSA P-256 / P-384 (`tests/kat/wycheproof.txt`, distilled — see
//! `tests/kat/PROVENANCE.md`).
//!
//! ECDSA policy: a record must be **accepted iff** either
//!
//! * `result = valid`, or
//! * it is the high-`s` malleation of a valid corpus signature: `flags =
//!   ModifiedSignature`, and some valid record has the same public key,
//!   message and `r`, with `s_valid + s_record = n`.
//!
//! The second case is labelled `invalid` in the corpus under Wycheproof's
//! strict malleability rule. This crate signs in low-`S` form and verifies
//! both `s` and `n − s`, so those malleations must verify. A `ModifiedSignature`
//! record that changes anything else (`r`, the encoding, or a non-complementary
//! `s`) matches no valid original and must still be rejected.
//!
//! Any failure at any stage (public-key parse, signature parse, verification)
//! counts as a rejection.

use tpt_crypto_hash::sha2::{Sha256, Sha384};
use tpt_crypto_hash::Hasher;
use tpt_crypto_sig as sig;
use tpt_crypto_sig::ecdsa::{EcdsaCurve, P256, P384};

const VECTORS: &str = include_str!("kat/wycheproof.txt");

const P256_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];
const P384_N: [u8; 48] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37, 0x2D, 0xDF,
    0x58, 0x1A, 0x0D, 0xB2, 0x48, 0xB0, 0xA7, 0x7A, 0xEC, 0xEC, 0x19, 0x6A, 0xCC, 0xC5, 0x29, 0x73,
];

/// One `[section]` block of `key = value` fields.
struct Record {
    kind: String,
    fields: Vec<(String, String)>,
}

fn parse(text: &str) -> Vec<Record> {
    let mut out: Vec<Record> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            out.push(Record {
                kind: name.to_string(),
                fields: Vec::new(),
            });
            continue;
        }
        let (k, v) = line.split_once('=').expect("`key = value` line");
        out.last_mut()
            .expect("field inside a section")
            .fields
            .push((k.trim().to_string(), v.trim().to_string()));
    }
    out
}

fn f<'a>(r: &'a Record, key: &str) -> &'a str {
    &r.fields.iter().find(|(k, _)| k == key).expect(key).1
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Flags reported in the assert message (absent on most records).
fn flags_of(r: &Record) -> &str {
    r.fields
        .iter()
        .find(|(k, _)| k == "flags")
        .map(|(_, v)| v.as_str())
        .unwrap_or("-")
}

/// Strict ASN.1 parse of an ECDSA signature for `width`-byte scalars: a
/// short-form `SEQUENCE` of exactly two short-form `INTEGER`s, each fitting
/// `width` bytes once one sign byte is removed. Returns `(r, s)` left-padded
/// to `width` bytes.
fn parse_der_pair(der: &[u8], width: usize) -> Option<(Vec<u8>, Vec<u8>)> {
    if der.len() < 2 || der[0] != 0x30 || der[1] >= 0x80 || der[1] as usize != der.len() - 2 {
        return None;
    }
    let body = &der[2..];
    let mut i = 0;
    let mut ints = Vec::with_capacity(2);
    for _ in 0..2 {
        if i + 2 > body.len() || body[i] != 0x02 || body[i + 1] >= 0x80 {
            return None;
        }
        let len = body[i + 1] as usize;
        let content = body.get(i + 2..i + 2 + len)?;
        let mag = if content.len() > 1 && content[0] == 0 {
            &content[1..]
        } else {
            content
        };
        if mag.len() > width {
            return None;
        }
        let mut padded = vec![0u8; width - mag.len()];
        padded.extend_from_slice(mag);
        ints.push(padded);
        i += 2 + len;
    }
    if i != body.len() {
        return None;
    }
    let s = ints.pop()?;
    let r = ints.pop()?;
    Some((r, s))
}

/// Big-endian `a + b` over equal widths; true iff the sum equals `n` exactly.
fn sums_to(a: &[u8], b: &[u8], n: &[u8]) -> bool {
    let mut sum = vec![0u8; a.len()];
    let mut carry = 0u16;
    for i in (0..a.len()).rev() {
        let t = a[i] as u16 + b[i] as u16 + carry;
        sum[i] = t as u8;
        carry = t >> 8;
    }
    carry == 0 && sum == n
}

/// Canonical record facts for ECDSA: `(pk, msg, r, s, valid)`.
struct EcdsaCase {
    pk: Vec<u8>,
    msg: Vec<u8>,
    r: Vec<u8>,
    s: Vec<u8>,
    valid: bool,
    malleated: bool,
}

fn ecdsa_cases(records: &[&Record], width: usize) -> Vec<Option<EcdsaCase>> {
    records
        .iter()
        .map(|r| {
            let (rr, ss) = parse_der_pair(&unhex(f(r, "sig")), width)?;
            Some(EcdsaCase {
                pk: unhex(f(r, "pk")),
                msg: unhex(f(r, "msg")),
                r: rr,
                s: ss,
                valid: f(r, "result") == "valid",
                malleated: flags_of(r) == "ModifiedSignature",
            })
        })
        .collect()
}

/// True iff `case` is the high-`s` complement of a valid corpus signature:
/// same key, message and `r`, and `s_valid + s_case = n`.
fn is_complement_of_valid(
    case: &EcdsaCase,
    all: &[Option<EcdsaCase>],
    n: &[u8],
) -> bool {
    all.iter().flatten().any(|v| {
        v.valid
            && v.pk == case.pk
            && v.msg == case.msg
            && v.r == case.r
            && sums_to(&v.s, &case.s, n)
    })
}

fn ecdsa_try_verify<C: EcdsaCurve>(r: &Record, digest: fn(&[u8]) -> Vec<u8>) -> bool {
    let pk = unhex(f(r, "pk"));
    let Ok(vk) = sig::ecdsa::VerifyingKey::<C>::from_sec1(&pk) else {
        return false;
    };
    let der = unhex(f(r, "sig"));
    let Ok(s) = sig::ecdsa::Signature::<C>::from_der(&der) else {
        return false;
    };
    let prehash = digest(&unhex(f(r, "msg")));
    sig::ecdsa::VerifyingKey::<C>::verify_prehash_allow_high_s(&vk, &prehash, &s).is_ok()
}

fn run_ecdsa<C: EcdsaCurve>(records: &[&Record], digest: fn(&[u8]) -> Vec<u8>, n: &[u8]) {
    let width = n.len();
    let cases = ecdsa_cases(records, width);
    for (r, case) in records.iter().zip(&cases) {
        let want = match case {
            Some(c) if c.valid => true,
            Some(c) if c.malleated => is_complement_of_valid(c, &cases, n),
            _ => false,
        };
        let got = ecdsa_try_verify::<C>(r, digest);
        assert_eq!(
            got,
            want,
            "[{} tcId {}] expected verify={} (result={}, flags: {}, high_s={})",
            f(r, "curve"),
            f(r, "count"),
            want,
            f(r, "result"),
            flags_of(r),
            r.fields
                .iter()
                .find(|(k, _)| k == "high_s")
                .map(|(_, v)| v.as_str())
                .unwrap_or("-"),
        );
    }
}

fn digest_sha256(msg: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(msg);
    h.finalize().to_vec()
}

fn digest_sha384(msg: &[u8]) -> Vec<u8> {
    let mut h = Sha384::new();
    h.update(msg);
    h.finalize().to_vec()
}

#[test]
fn wycheproof_ecdsa_p256_sha256() {
    let records = parse(VECTORS);
    let mine: Vec<&Record> = records
        .iter()
        .filter(|r| r.kind == "sv" && f(r, "curve") == "P-256")
        .collect();
    assert_eq!(mine.len(), 484, "expected 484 P-256 records");
    run_ecdsa::<P256>(&mine, digest_sha256, &P256_N);
}

#[test]
fn wycheproof_ecdsa_p384_sha384() {
    let records = parse(VECTORS);
    let mine: Vec<&Record> = records
        .iter()
        .filter(|r| r.kind == "sv" && f(r, "curve") == "P-384")
        .collect();
    assert_eq!(mine.len(), 504, "expected 504 P-384 records");
    run_ecdsa::<P384>(&mine, digest_sha384, &P384_N);
}

#[test]
fn wycheproof_ed25519() {
    let records = parse(VECTORS);
    let mine: Vec<&Record> = records
        .iter()
        .filter(|r| r.kind == "sv" && f(r, "curve") == "ED25519")
        .collect();
    assert_eq!(mine.len(), 151, "expected 151 Ed25519 records");

    for r in mine {
        let got = (|| -> bool {
            let pk: [u8; 32] = match unhex(f(r, "pk")).try_into() {
                Ok(pk) => pk,
                Err(_) => return false,
            };
            let Some(vk) = sig::ed25519::VerifyingKey::from_bytes(&pk).ok() else {
                return false;
            };
            let raw = unhex(f(r, "sig"));
            if raw.len() != sig::ed25519::SIGNATURE_LEN {
                return false;
            }
            let s = sig::ed25519::Signature::from_bytes(raw.try_into().expect("64 bytes"));
            vk.verify(&unhex(f(r, "msg")), &s).is_ok()
        })();
        let want = f(r, "result") == "valid";
        assert_eq!(
            got,
            want,
            "[ED25519 tcId {}] expected result={} (flags: {})",
            f(r, "count"),
            f(r, "result"),
            flags_of(r),
        );
    }
}
