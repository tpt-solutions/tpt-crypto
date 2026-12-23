//! BLS12-381 compressed point encodings (the standard "zcash" format), the subgroup
//! order constant, and the identity handling in `multi_pairing`. These are checked
//! against a published G1 generator encoding and the group order `r`, and otherwise
//! by round-trip and rejection.

use tpt_crypto_curve::bls12_381::{multi_pairing, pairing, subgroup_order_be, G1, G2};

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn g1_bytes(s: &str) -> [u8; 48] {
    hex(s).try_into().expect("48-byte encoding")
}

/// Standard compressed G1 generator (x with the compression flag, sign bit clear).
const G1_GEN_COMPRESSED: &str = "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb";

#[test]
fn g1_generator_matches_published_encoding() {
    assert_eq!(G1::generator().to_compressed(), g1_bytes(G1_GEN_COMPRESSED));
    let back = G1::from_compressed(&g1_bytes(G1_GEN_COMPRESSED)).expect("valid encoding");
    assert_eq!(back.to_compressed(), G1::generator().to_compressed());
}

#[test]
fn subgroup_order_is_bls12_381_r() {
    let r = hex("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001");
    assert_eq!(subgroup_order_be().to_vec(), r);
}

#[test]
fn g1_round_trips_both_sort_bits() {
    let g = G1::generator();
    let mut signs = [false; 2];
    for k in 1u8..=8 {
        let mut sc = [0u8; 32];
        sc[0] = k;
        let p = g.mul(&sc);
        for q in [p, p.neg()] {
            let c = q.to_compressed();
            signs[usize::from((c[0] >> 5) & 1)] = true;
            let back = G1::from_compressed(&c).expect("valid encoding");
            assert_eq!(back.to_compressed(), c, "k={k}");
        }
    }
    assert!(signs[0] && signs[1], "both y sort bits must be exercised");
}

#[test]
fn g2_round_trips_both_sort_bits() {
    let g = G2::generator();
    let mut signs = [false; 2];
    for k in 1u8..=4 {
        let mut sc = [0u8; 32];
        sc[0] = k;
        let p = g.mul(&sc);
        for q in [p, p.neg()] {
            let c = q.to_compressed();
            assert_ne!(c[0] & 0x80, 0, "compression flag set");
            signs[usize::from((c[0] >> 5) & 1)] = true;
            let back = G2::from_compressed(&c).expect("valid encoding");
            assert_eq!(back.to_compressed(), c, "k={k}");
        }
    }
    assert!(signs[0] && signs[1], "both y sort bits must be exercised");
}

#[test]
fn identity_encoding_and_rejections() {
    let mut inf = [0u8; 48];
    inf[0] = 0xc0;
    assert_eq!(G1::identity().to_compressed(), inf);
    assert!(G1::from_compressed(&inf)
        .expect("identity")
        .is_identity()
        .into_bool());

    // Compression flag must be set.
    let mut gen = G1::generator().to_compressed();
    gen[0] &= !0x80;
    assert!(
        G1::from_compressed(&gen).is_none(),
        "uncompressed flag rejected"
    );

    // Infinity with the sign bit set, or with a non-zero payload, is malformed.
    let mut sign_inf = inf;
    sign_inf[0] |= 0x20;
    assert!(G1::from_compressed(&sign_inf).is_none());
    let mut payload_inf = inf;
    payload_inf[47] = 1;
    assert!(G1::from_compressed(&payload_inf).is_none());

    // x >= p is not canonical. All-ones payload exceeds the modulus.
    let mut big = [0xffu8; 48];
    big[0] = 0x9f;
    assert!(G1::from_compressed(&big).is_none());
}

#[test]
fn g2_identity_encoding() {
    let mut inf = [0u8; 96];
    inf[0] = 0xc0;
    assert_eq!(G2::identity().to_compressed().to_vec(), inf.to_vec());
    let mut payload_inf = inf;
    payload_inf[95] = 1;
    assert!(G2::from_compressed(&payload_inf).is_none());
}

#[test]
fn multi_pairing_skips_identity_on_either_side() {
    let g1 = G1::generator();
    let g2 = G2::generator();
    let e = pairing(&g1, &g2);

    // A term with an identity G1 point must be skipped, not paired.
    let with_p_identity = multi_pairing(&[(G1::identity(), g2), (g1, g2)]);
    assert!(with_p_identity == e, "identity G1 term must be skipped");

    // Same for an identity G2 point.
    let with_q_identity = multi_pairing(&[(g1, G2::identity()), (g1, g2)]);
    assert!(with_q_identity == e, "identity G2 term must be skipped");

    // All terms skipped gives the identity of Gt.
    let all_identity = multi_pairing(&[(G1::identity(), g2)]);
    assert!(all_identity == pairing(&G1::identity(), &g2));
}
