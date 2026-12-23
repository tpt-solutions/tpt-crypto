//! `expand_message_xmd` at the DST length boundary. RFC 9380 §5.3.3 hashes a DST
//! only when it is longer than 255 bytes, so a 255-byte DST must be used as is.
//! The expected value is built by hand from §5.3.1 (one output block, so `b1`).

use tpt_crypto_curve::hash_to_curve::expand_message_xmd;
use tpt_crypto_hash::sha2::{sha256, Sha256};

#[test]
fn expand_message_xmd_uses_raw_dst_at_255_bytes() {
    let msg = b"msg";
    let dst = [b'D'; 255];
    let mut out = [0u8; 32];
    expand_message_xmd::<32, Sha256>(msg, &dst, &mut out, 64);

    // b_0 = H(Z_pad || msg || l_i_b_str || 0x00 || DST_prime), with l = 32 and
    // DST_prime = DST || I2OSP(len(DST), 1). Z_pad is 64 zero bytes.
    let mut b0_in = vec![0u8; 64];
    b0_in.extend_from_slice(msg);
    b0_in.extend_from_slice(&[0, 32]);
    b0_in.push(0);
    b0_in.extend_from_slice(&dst);
    b0_in.push(255);
    let b0 = sha256(&b0_in);

    // b_1 = H(b_0 || 0x01 || DST_prime) is the single output block.
    let mut b1_in = b0.to_vec();
    b1_in.push(1);
    b1_in.extend_from_slice(&dst);
    b1_in.push(255);
    assert_eq!(out, sha256(&b1_in));
}
