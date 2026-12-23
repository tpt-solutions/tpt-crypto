//! Bit-packing for ML-KEM ciphertexts and public keys.
//!
//! Coefficients are first [`compress`](crate::poly::compress)ed to `d` bits and
//! then packed little-endian (LSB first) into the output byte string. Both the
//! pack and unpack paths are constant-time: they index only public offsets.

use crate::poly::{compress, decompress, Poly, N};

/// Pack `vals.len()` `d`-bit values into `out` (LSB-first, no secret indexing).
pub fn pack_bits(out: &mut [u8], vals: &[u32], bits: usize) {
    // One running bit position, as in `unpack_bits`. Writes go through `get_mut`, so
    // no step can panic. The OR is unconditional: a branch on the (possibly secret)
    // coefficient bit would leak it. The position is public.
    let mut bit_pos = 0usize;
    for &v in vals {
        let mut val = v;
        for _ in 0..bits {
            if let Some(byte) = out.get_mut(bit_pos.wrapping_shr(3)) {
                *byte |= ((val & 1) as u8).wrapping_shl((bit_pos & 7) as u32);
            }
            val >>= 1;
            bit_pos = bit_pos.wrapping_add(1);
        }
    }
}

/// Unpack `n` `d`-bit values from `inp` (LSB-first).
///
/// Callers pass at least `n * bits / 8` bytes (their lengths are checked on the way
/// in). A short input reads as zero bytes instead of panicking; that case is not
/// reached by the decoders.
pub fn unpack_bits(inp: &[u8], n: usize, bits: usize) -> [u32; 256] {
    // One running bit position replaces the byte and bit counters. The arithmetic
    // wraps and the reads use `get`, so no step can panic. Overflow checks are on in
    // release builds and would otherwise add a panic path to every step.
    let mut out = [0u32; 256];
    let mut bit_pos = 0usize;
    // `take(n)` would carry its own counter, so the bound is checked by hand.
    let mut idx = 0usize;
    for out_i in out.iter_mut() {
        if idx < n {
            let mut val = 0u32;
            for b in 0..bits {
                let byte = inp.get(bit_pos.wrapping_shr(3)).copied().unwrap_or(0);
                let bit = u32::from(byte.wrapping_shr((bit_pos & 7) as u32)) & 1;
                val |= bit.wrapping_shl(b as u32);
                bit_pos = bit_pos.wrapping_add(1);
            }
            *out_i = val;
        }
        idx = idx.wrapping_add(1);
    }
    out
}

/// Compress and pack a single polynomial (`d` bits per coefficient).
pub fn pack_poly(out: &mut [u8], p: &Poly, d: usize) {
    let mut vals = [0u32; N];
    for (dst, src) in vals.iter_mut().zip(p.iter()) {
        *dst = compress(*src, d) as u32;
    }
    pack_bits(out, &vals, d);
}

/// Unpack and decompress a single polynomial (`d` bits per coefficient).
pub fn unpack_poly(inp: &[u8], d: usize) -> Poly {
    let vals = unpack_bits(inp, N, d);
    let mut p = [0i32; N];
    for (dst, src) in p.iter_mut().zip(vals.iter()) {
        *dst = decompress(*src as i32, d);
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpack_bits_stops_at_n() {
        // 10 values of 12 bits need 15 bytes. Every bit is set, so the first 10
        // outputs are 0xFFF and the rest must stay zero.
        let inp = [0xFFu8; 64];
        let out = unpack_bits(&inp, 10, 12);
        assert!(out[..10].iter().all(|&v| v == 0xFFF));
        assert!(out[10..].iter().all(|&v| v == 0));
    }

    #[test]
    fn pack_then_unpack_round_trips() {
        let vals: [u32; 256] = core::array::from_fn(|i| (i as u32 * 37) & 0x3FF);
        let mut buf = [0u8; 320];
        pack_bits(&mut buf, &vals, 10);
        let back = unpack_bits(&buf, 256, 10);
        assert_eq!(back, vals);
    }
}
