//! `X25519::dbg_trace` must describe the same ladder as `X25519::diffie_hellman`.
//! After clamping, bit 0 of the scalar is zero, so the last recorded state is the
//! result: `x2 / z2` at the final step. Compare that with the public function.

use tpt_crypto_curve::montgomery25519::X25519;
use tpt_crypto_field::Ed25519Field;

/// Little-endian 32-byte value to a field element (the field encoding is 48-byte
/// big-endian, so the value is placed in the low 32 bytes).
fn le_to_field(le: &[u8; 32]) -> Ed25519Field {
    let mut be = [0u8; 48];
    for i in 0..32 {
        be[16 + i] = le[31 - i];
    }
    Ed25519Field::from_bytes(&be).unwrap()
}

fn check_trace_matches(scalar: &[u8; 32], u: &[u8; 32]) {
    let trace = X25519::dbg_trace(scalar, u);
    // Index 254 is the final step (t = 0).
    let last = trace[254];
    assert_eq!(last.t, 0);
    for (idx, step) in trace.iter().enumerate() {
        assert_eq!(step.t, 254 - idx, "bit index at step {idx}");
    }

    let x2 = le_to_field(&last.x2);
    let z2 = le_to_field(&last.z2);
    let from_trace = x2.mul(&z2.invert().unwrap()).to_bytes();
    let from_dh = le_to_field(&X25519::diffie_hellman(scalar, u)).to_bytes();
    assert_eq!(from_trace, from_dh, "trace disagrees with diffie_hellman");
}

#[test]
fn trace_matches_diffie_hellman_for_basepoint() {
    let mut u = [0u8; 32];
    u[0] = 9;
    for seed in [1u8, 2, 0x55, 0xAA, 0xFF] {
        let mut k = [seed; 32];
        k[0] = seed.wrapping_mul(31);
        check_trace_matches(&k, &u);
    }
}

#[test]
fn trace_matches_diffie_hellman_for_other_points() {
    // A non-base u-coordinate with high bits in the scalar, so clamping and the
    // swap bits are exercised beyond the basepoint case.
    let u = [0x42u8; 32];
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(11);
    }
    check_trace_matches(&k, &u);
}
