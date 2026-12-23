//! Self-consistency tests for the customisable XOFs (cSHAKE, KMAC) and their
//! `reset` / `finalize_xof_reset` paths. These catch mutants that the KATs miss:
//! a reused instance must behave exactly like a fresh one, the streaming API
//! must agree with the one-shot functions, and a non-empty prefix (N/S or key)
//! must survive `reset`.

use tpt_crypto_hash::sha3::{
    cshake128, cshake256, kmac128, kmac256, shake128, shake256, CShake128, CShake256, Kmac128,
    Kmac256, Shake128, Shake256,
};
use tpt_crypto_hash::Xof;

const LENS: [usize; 4] = [1, 32, 136, 300];

#[test]
fn cshake_streaming_matches_one_shot() {
    for &len in &LENS {
        let mut a = vec![0u8; len];
        let mut b = vec![0u8; len];
        cshake128(b"data", &mut a, b"N", b"S");
        let mut h = CShake128::new(b"N", b"S");
        h.update(b"data");
        h.finalize_xof(&mut b);
        assert_eq!(a, b, "cshake128 len {len}");

        let mut a = vec![0u8; len];
        let mut b = vec![0u8; len];
        cshake256(b"data", &mut a, b"N", b"S");
        let mut h = CShake256::new(b"N", b"S");
        h.update(b"data");
        h.finalize_xof(&mut b);
        assert_eq!(a, b, "cshake256 len {len}");
    }
}

#[test]
fn cshake_reset_restores_prefix_state() {
    for &len in &LENS {
        let mut fresh = CShake256::new(b"N", b"custom");
        fresh.update(b"msg");
        let mut want = vec![0u8; len];
        fresh.finalize_xof(&mut want);

        let mut h = CShake256::new(b"N", b"custom");
        h.update(b"other");
        let mut scratch = vec![0u8; 64];
        h.finalize_xof_reset(&mut scratch);
        h.update(b"msg");
        let mut got = vec![0u8; len];
        h.finalize_xof_reset(&mut got);
        assert_eq!(got, want, "cshake256 finalize_xof_reset len {len}");

        let mut h = CShake128::new(b"N", b"custom");
        h.update(b"other");
        h.reset();
        h.update(b"msg");
        let mut got = vec![0u8; len];
        h.finalize_xof_reset(&mut got);
        let mut want = vec![0u8; len];
        cshake128(b"msg", &mut want, b"N", b"custom");
        assert_eq!(got, want, "cshake128 reset len {len}");
    }
}

#[test]
fn shake_reset_and_reuse_match_fresh() {
    for &len in &LENS {
        let mut want = vec![0u8; len];
        let mut f = Shake128::new();
        f.update(b"abc");
        f.squeeze(&mut want);

        let mut h = Shake128::new();
        h.update(b"zzz");
        let mut scratch = vec![0u8; 40];
        h.squeeze(&mut scratch);
        h.reset();
        h.update(b"abc");
        let mut got = vec![0u8; len];
        h.squeeze(&mut got);
        assert_eq!(got, want, "shake128 reset len {len}");

        let mut want = vec![0u8; len];
        let mut f = Shake256::new();
        f.update(b"abc");
        f.squeeze(&mut want);
        let mut h = Shake256::new();
        h.update(b"zzz");
        h.finalize_xof_reset(&mut scratch);
        h.update(b"abc");
        let mut got = vec![0u8; len];
        h.finalize_xof_reset(&mut got);
        assert_eq!(got, want, "shake256 finalize_xof_reset len {len}");
    }
}

#[test]
fn kmac128_streaming_matches_one_shot_and_reset() {
    for &len in &LENS {
        let mut want = vec![0u8; len];
        kmac128(b"key", b"data", &mut want, b"S");

        let mut h = Kmac128::new(b"key", b"S");
        h.update(b"junk");
        let mut scratch = vec![0u8; 16];
        h.finalize_xof_reset(&mut scratch);
        h.update(b"data");
        let mut got = vec![0u8; len];
        h.finalize_xof_reset(&mut got);
        assert_eq!(got, want, "kmac128 finalize_xof_reset len {len}");

        let mut h = Kmac128::new(b"key", b"S");
        h.update(b"junk");
        h.reset();
        h.update(b"data");
        let mut got = vec![0u8; len];
        h.finalize_xof(&mut got);
        assert_eq!(got, want, "kmac128 reset len {len}");
    }
}

#[test]
fn kmac256_streaming_matches_one_shot_and_reset() {
    for &len in &LENS {
        let mut want = vec![0u8; len];
        kmac256(b"key", b"data", &mut want, b"S");

        let mut h = Kmac256::new(b"key", b"S");
        h.update(b"data");
        let mut got = vec![0u8; len];
        h.clone_finalize(&mut got);
        assert_eq!(got, want, "kmac256 finalize_xof len {len}");

        let mut h = Kmac256::new(b"key", b"S");
        h.update(b"junk");
        let mut scratch = vec![0u8; 16];
        h.finalize_xof_reset(&mut scratch);
        h.update(b"data");
        let mut got = vec![0u8; len];
        h.finalize_xof_reset(&mut got);
        assert_eq!(got, want, "kmac256 finalize_xof_reset len {len}");

        let mut h = Kmac256::new(b"key", b"S");
        h.update(b"junk");
        h.reset();
        h.update(b"data");
        let mut got = vec![0u8; len];
        h.finalize_xof(&mut got);
        assert_eq!(got, want, "kmac256 reset len {len}");
    }
}

#[test]
fn kmac_output_length_is_bound_into_the_tag() {
    // The requested length is absorbed, so a 32-byte output must not be a prefix
    // of a 64-byte output, and both must differ from the 8-byte case.
    let mut a = [0u8; 32];
    let mut b = [0u8; 64];
    kmac256(b"k", b"m", &mut a, b"");
    kmac256(b"k", b"m", &mut b, b"");
    assert_ne!(a[..], b[..32]);
    let mut c = [0u8; 8];
    kmac256(b"k", b"m", &mut c, b"");
    assert_ne!(c[..], a[..8]);
}

// ---- Independent oracles (SP 800-185) -------------------------------------
// These do not go through the code under test's `update`, so a no-op `update`
// on the implementation is detected.

/// cSHAKE with empty N and S is SHAKE (SP 800-185 §3.3), so this is an oracle
/// for the cSHAKE absorb path that does not use `CShake256::update`.
#[test]
fn cshake256_empty_customisation_equals_shake256() {
    for &len in &LENS {
        let mut want = vec![0u8; len];
        shake256(b"oracle input", &mut want);
        let mut got = vec![0u8; len];
        cshake256(b"oracle input", &mut got, b"", b"");
        assert_eq!(got, want, "len {len}");
        let mut got = vec![0u8; len];
        let mut h = CShake256::new(b"", b"");
        h.update(b"junk");
        h.reset();
        h.update(b"oracle input");
        h.finalize_xof(&mut got);
        assert_eq!(got, want, "streaming+reset len {len}");
    }
}

fn left_encode(x: u64) -> Vec<u8> {
    let bytes = x.to_be_bytes();
    let skip = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    let mut v = vec![(8 - skip) as u8];
    v.extend_from_slice(&bytes[skip..]);
    v
}

fn right_encode(x: u64) -> Vec<u8> {
    let mut v = left_encode(x);
    v.rotate_left(1);
    v
}

fn bytepad(x: &[u8], w: usize) -> Vec<u8> {
    let mut v = left_encode(w as u64);
    v.extend_from_slice(x);
    while v.len() % w != 0 {
        v.push(0);
    }
    v
}

fn encode_string(s: &[u8]) -> Vec<u8> {
    let mut v = left_encode(s.len() as u64 * 8);
    v.extend_from_slice(s);
    v
}

/// KMAC(K, X, L, S) = cSHAKE(bytepad(encode_string(K), rate) || X || right_encode(L), L, "KMAC", S)
/// built by hand from the spec and run through the independent cSHAKE path.
#[test]
fn kmac_matches_manual_cshake_construction() {
    let key = b"a-key-of-some-length";
    let data = b"payload";
    let s = b"custom";
    for &len in &LENS {
        let mut input = bytepad(&encode_string(key), 136);
        input.extend_from_slice(data);
        input.extend_from_slice(&right_encode(len as u64 * 8));
        let mut want = vec![0u8; len];
        cshake256(&input, &mut want, b"KMAC", s);

        let mut got = vec![0u8; len];
        kmac256(key, data, &mut got, s);
        assert_eq!(got, want, "kmac256 len {len}");

        let mut input = bytepad(&encode_string(key), 168);
        input.extend_from_slice(data);
        input.extend_from_slice(&right_encode(len as u64 * 8));
        let mut want = vec![0u8; len];
        cshake128(&input, &mut want, b"KMAC", s);
        let mut got = vec![0u8; len];
        kmac128(key, data, &mut got, s);
        assert_eq!(got, want, "kmac128 len {len}");
    }
}

#[test]
fn shake_finalize_xof_reset_and_reset_paths() {
    for &len in &LENS {
        let mut want = vec![0u8; len];
        shake128(b"abc", &mut want);

        let mut h = Shake128::new();
        h.update(b"junk");
        h.reset();
        h.update(b"abc");
        let mut got = vec![0u8; len];
        h.finalize_xof_reset(&mut got);
        assert_eq!(got, want, "shake128 finalize_xof_reset len {len}");

        let mut want = vec![0u8; len];
        shake256(b"abc", &mut want);
        let mut h = Shake256::new();
        h.update(b"junk");
        h.reset();
        h.update(b"abc");
        let mut got = vec![0u8; len];
        h.finalize_xof(&mut got);
        assert_eq!(got, want, "shake256 reset len {len}");
    }
}

// Small helper so the streaming finalize can be called on a clone without moving
// the hasher; keeps the test body readable.
trait CloneFinalize {
    fn clone_finalize(&self, out: &mut [u8]);
}
impl CloneFinalize for Kmac256 {
    fn clone_finalize(&self, out: &mut [u8]) {
        let h = self.clone();
        h.finalize_xof(out);
    }
}
