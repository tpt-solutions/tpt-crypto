//! HMAC-DRBG (SP 800-90A) ACVP known-answer tests
//! (`tests/kat/hmac_drbg_acvp.txt`, see `tests/kat/PROVENANCE.md`).
//!
//! Covers every SHA-2 and SHA-3 group of the ACVP `hmacDRBG-1.0` suite, with
//! and without prediction resistance, at all returned-bits lengths (300
//! records). SHA-1 groups are not covered because the crate has no SHA-1.
//!
//! Each record instantiates from `entropy ‖ nonce` + personalization, replays
//! the reseed/generate op list in order, and must reproduce the ACVP `returned`
//! bytes exactly.

use tpt_crypto_core::DrbgCore;
use tpt_crypto_hash::sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
use tpt_crypto_hash::sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512};
use tpt_crypto_hash::HmacDrbg;

const VECTORS: &str = include_str!("kat/hmac_drbg_acvp.txt");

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
    r.fields
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or("")
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Run one record with the DRBG type `HmacDrbg<H, BLOCK, OUT>`, returning the
/// output of the last generate call.
fn run<H, const BLOCK: usize, const OUT: usize>(r: &Record) -> Vec<u8>
where
    H: tpt_crypto_hash::Hasher<OUT> + Default + Clone,
{
    let pr = f(r, "pr") == "true";
    let ret_len: usize = f(r, "ret_len").parse().expect("ret_len");
    let mut seed = unhex(f(r, "entropy"));
    seed.extend_from_slice(&unhex(f(r, "nonce")));
    let pers = unhex(f(r, "pers"));

    let mut drbg = HmacDrbg::<H, BLOCK, OUT>::new(&pers, &seed);

    // Ops in index order: `op<i>_(reseed|generate)_ai`, with an optional
    // `op<i>_entropy` (the entropy of a reseed, or of a PR generate).
    let mut ops: Vec<(usize, bool, Vec<u8>, Vec<u8>)> = r
        .fields
        .iter()
        .filter_map(|(k, v)| {
            let rest = k.strip_prefix("op")?;
            let idx_end = rest.find('_')?;
            let idx: usize = rest[..idx_end].parse().ok()?;
            let kind = rest[idx_end + 1..].strip_suffix("_ai")?;
            let entropy = unhex(f(r, &format!("op{idx}_entropy")));
            Some((idx, kind == "generate", unhex(v), entropy))
        })
        .collect();
    ops.sort_by_key(|(i, _, _, _)| *i);
    assert!(
        ops.iter().any(|(_, g, _, _)| *g),
        "record has no generate op"
    );

    // ACVP semantics (checked against the ACVP-Server expected results):
    // - PR groups: each generate is preceded by Reseed(op.entropy, op.ai), and
    //   the generate call itself runs WITHOUT additional input.
    // - non-PR groups: a reseed op is Reseed(op.entropy, op.ai); each generate
    //   runs with its own op.ai as additional input.
    let mut out = None;
    for (_, is_generate, ai, entropy) in ops {
        if !is_generate {
            drbg.reseed(&entropy, &ai);
            continue;
        }
        let mut buf = vec![0u8; ret_len];
        if pr {
            drbg.reseed(&entropy, &ai);
            drbg.generate(&mut buf, &[]).expect("generate succeeds");
        } else {
            drbg.generate(&mut buf, &ai).expect("generate succeeds");
        }
        out = Some(buf);
    }
    out.expect("a generate op ran")
}

#[test]
fn hmac_drbg_acvp_all_sha2_and_sha3_groups() {
    let records = parse(VECTORS);
    let kats: Vec<&Record> = records.iter().filter(|r| r.kind == "kat").collect();
    assert_eq!(kats.len(), 300, "expected 300 HMAC-DRBG records");

    let mut failures = Vec::new();
    let mut per_mode = std::collections::BTreeMap::new();
    for r in &kats {
        let mode = f(r, "mode");
        let got = match mode {
            "SHA2-224" => run::<Sha224, 64, 28>(r),
            "SHA2-256" => run::<Sha256, 64, 32>(r),
            "SHA2-384" => run::<Sha384, 128, 48>(r),
            "SHA2-512" => run::<Sha512, 128, 64>(r),
            "SHA2-512/224" => run::<Sha512_224, 128, 28>(r),
            "SHA2-512/256" => run::<Sha512_256, 128, 32>(r),
            "SHA3-224" => run::<Sha3_224, 144, 28>(r),
            "SHA3-256" => run::<Sha3_256, 136, 32>(r),
            "SHA3-384" => run::<Sha3_384, 104, 48>(r),
            "SHA3-512" => run::<Sha3_512, 72, 64>(r),
            other => panic!("unknown mode {other}"),
        };
        *per_mode.entry(mode.to_string()).or_insert(0usize) += 1;
        if got != unhex(f(r, "returned")) {
            failures.push(format!(
                "{mode} count {}: returned bits mismatch",
                f(r, "count")
            ));
        }
    }
    assert_eq!(per_mode.len(), 10, "expected 10 hash modes");
    assert!(
        failures.is_empty(),
        "{} of {} records failed:\n{}",
        failures.len(),
        kats.len(),
        failures.join("\n")
    );
}
