//! ECDSA tests: RFC 6979 deterministic-`r` KATs (P-256/SHA-256, P-384/SHA-384),
//! sign/verify round-trips, tamper rejection, `S`-form policy (low-`S` output,
//! high-`S` accepted on verify, out-of-range `s` rejected), and encoding
//! round-trips.

use tpt_crypto_hash::sha2::{Sha256, Sha384};
use tpt_crypto_hash::Hasher;
use tpt_crypto_sig::ecdsa::{Signature, SigningKey, VerifyingKey, P256, P384};

fn hx(s: &str) -> Vec<u8> {
    hex::decode(s.replace([' ', '\n'], "")).unwrap()
}
fn sha256(m: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(m);
    h.finalize()
}
fn sha384(m: &[u8]) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(m);
    h.finalize()
}

// RFC 6979 Appendix A.2.5 — P-256, SHA-256.
const P256_X: &str = "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
const P256_UX: &str = "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6";
const P256_UY: &str = "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299";

#[test]
fn rfc6979_p256_sha256_r_kats() {
    let sk = SigningKey::<P256>::from_bytes(&hx(P256_X)).unwrap();

    // Public key matches the RFC.
    let sec1 = sk.verifying_key().to_sec1_uncompressed();
    assert_eq!(&sec1[1..33], hx(P256_UX).as_slice());
    assert_eq!(&sec1[33..65], hx(P256_UY).as_slice());

    // message "sample": r = EFD48B2A...
    let sig = sk.sign_prehash(&sha256(b"sample")).unwrap();
    assert_eq!(
        &sig.r_bytes()[..32],
        hx("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716").as_slice()
    );
    sk.verifying_key()
        .verify_prehash(&sha256(b"sample"), &sig)
        .unwrap();

    // message "test": r = F1ABB023...
    let sig = sk.sign_prehash(&sha256(b"test")).unwrap();
    assert_eq!(
        &sig.r_bytes()[..32],
        hx("F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367").as_slice()
    );
    sk.verifying_key()
        .verify_prehash(&sha256(b"test"), &sig)
        .unwrap();
}

#[test]
fn rfc6979_p256_is_deterministic() {
    let sk = SigningKey::<P256>::from_bytes(&hx(P256_X)).unwrap();
    let a = sk.sign_prehash(&sha256(b"sample")).unwrap();
    let b = sk.sign_prehash(&sha256(b"sample")).unwrap();
    assert_eq!(a.to_der(), b.to_der());
}

// RFC 6979 Appendix A.2.6 — P-384, SHA-384.
const P384_X: &str =
    "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5";

#[test]
fn rfc6979_p384_sha384_r_kat() {
    let sk = SigningKey::<P384>::from_bytes(&hx(P384_X)).unwrap();
    // message "sample": r = 94EDBB92...
    let sig = sk.sign_prehash(&sha384(b"sample")).unwrap();
    assert_eq!(
        &sig.r_bytes()[..48],
        hx(
            "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C8\
            1A648152E44ACF96E36DD1E80FABE46"
        )
        .as_slice()
    );
    sk.verifying_key()
        .verify_prehash(&sha384(b"sample"), &sig)
        .unwrap();
}

#[test]
fn round_trip_and_tamper() {
    let sk = SigningKey::<P256>::from_bytes(&hx(P256_X)).unwrap();
    let vk = sk.verifying_key();
    let d = sha256(b"a real message");
    let sig = sk.sign_prehash(&d).unwrap();

    vk.verify_prehash(&d, &sig).unwrap();
    // wrong digest
    assert!(vk
        .verify_prehash(&sha256(b"another message"), &sig)
        .is_err());
    // wrong key
    let other = SigningKey::<P256>::from_bytes(&hx(
        "0000000000000000000000000000000000000000000000000000000000000002",
    ))
    .unwrap();
    assert!(other.verifying_key().verify_prehash(&d, &sig).is_err());
}

const P256_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// Big-endian `n − s` for equal-width big-endian `n` and `s ≤ n`.
fn n_minus(n: &[u8], s: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; n.len()];
    let mut borrow = 0i16;
    for i in (0..n.len()).rev() {
        let d = n[i] as i16 - s[i] as i16 - borrow;
        borrow = if d < 0 { 1 } else { 0 };
        out[i] = (d + 256 * borrow) as u8;
    }
    assert_eq!(borrow, 0, "s must not exceed n");
    out
}

#[test]
fn signing_emits_low_s() {
    // Every signature we produce must be in low-S form (`s ≤ (n−1)/2`).
    let sk = SigningKey::<P256>::from_bytes(&hx(P256_X)).unwrap();
    let vk = sk.verifying_key();
    for i in 0..32u8 {
        let d = sha256(&[i; 7]);
        let sig = sk.sign_prehash(&d).unwrap();
        let fixed = sig.to_fixed();
        let s = &fixed[32..];
        assert!(s <= &n_minus(&P256_N, s)[..], "signature {i} is not low-S");
        vk.verify_prehash(&d, &sig).expect("low-s verifies");
    }
}

#[test]
fn high_s_form_verifies() {
    // Verification accepts `n − s` as well as the low-S `s` we emit (TLS / X.509
    // interop: OpenSSL produces high-S signatures about half the time).
    let sk = SigningKey::<P256>::from_bytes(&hx(P256_X)).unwrap();
    let vk = sk.verifying_key();
    for i in 0..32u8 {
        let d = sha256(&[i; 7]);
        let sig = sk.sign_prehash(&d).unwrap();
        let fixed = sig.to_fixed();
        let r = &fixed[..32];
        let high = n_minus(&P256_N, &fixed[32..]);
        let high_sig = Signature::<P256>::from_fixed(&[r, &high[..]].concat()).unwrap();
        assert!(
            high_sig.to_fixed()[32..] > fixed[32..],
            "constructed s is high"
        );
        vk.verify_prehash_allow_high_s(&d, &high_sig)
            .expect("high-s verifies");
    }
}

#[test]
fn out_of_range_s_rejected() {
    // `s = 0` and `s = n` are outside `[1, n−1]` and fail at parse time.
    let sk = SigningKey::<P256>::from_bytes(&hx(P256_X)).unwrap();
    let sig = sk.sign_prehash(&sha256(b"range")).unwrap();
    let r = sig.to_fixed()[..32].to_vec();
    let zero = [0u8; 32];
    assert!(Signature::<P256>::from_fixed(&[&r[..], &zero[..]].concat()).is_err());
    assert!(Signature::<P256>::from_fixed(&[&r[..], &P256_N[..]].concat()).is_err());
}

#[test]
fn oversized_der_integer_rejected() {
    // Corpus record (Wycheproof P-256 tcId 145): `s` is encoded as 33 bytes,
    // `02 ‖ b329…`, so its value is ≥ 2^256. It must not be truncated to its
    // low 32 bytes and accepted.
    let der = hx(
        "304502202ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859b8cc6af9bd5c2e18\
         022102b329f479a2bbd0a5c384ee1493b1f5186a87139cac5df4087c134b49156847db",
    );
    assert!(Signature::<P256>::from_der(&der).is_err());
}

#[test]
fn encoding_round_trips() {
    let sk = SigningKey::<P256>::from_bytes(&hx(P256_X)).unwrap();
    let d = sha256(b"encode me");
    let sig = sk.sign_prehash(&d).unwrap();

    let der = sig.to_der();
    let back = Signature::<P256>::from_der(&der).unwrap();
    assert_eq!(back.to_der(), der);

    let fixed = sig.to_fixed();
    assert_eq!(fixed.len(), 64);
    let back = Signature::<P256>::from_fixed(&fixed).unwrap();
    assert_eq!(back.to_fixed(), fixed);

    // Truncated / garbage DER is rejected, not panicked.
    assert!(Signature::<P256>::from_der(&der[..der.len() - 1]).is_err());
    assert!(Signature::<P256>::from_der(b"\x30\x00").is_err());
}

#[test]
fn public_key_sec1_round_trip() {
    let sk = SigningKey::<P384>::from_bytes(&hx(P384_X)).unwrap();
    let vk = sk.verifying_key();
    let enc = vk.to_sec1_uncompressed();
    let back = VerifyingKey::<P384>::from_sec1(&enc).unwrap();
    assert_eq!(back.to_sec1_uncompressed(), enc);
}
