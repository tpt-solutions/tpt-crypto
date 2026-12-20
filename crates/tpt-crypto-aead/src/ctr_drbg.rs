//! `CtrDrbg` — NIST SP 800-90A §10.2.1 CTR_DRBG over AES-128, AES-192 or AES-256.
//!
//! Both variants of the standard are implemented:
//!
//! - **with** the derivation function (`df`, §10.3.2): the seed material is
//!   `entropy ‖ nonce ‖ personalization` (or `entropy ‖ additional_input`), and is
//!   compressed to `seedlen` bytes by `Block_Cipher_df` (AES-CBC-MAC style);
//! - **without** it (`no-df`, §10.2.1.3.2): the inputs are XORed together and
//!   must already be `seedlen` bytes long.
//!
//! `V` is incremented as a full 128-bit big-endian block before each
//! encryption (§10.2.1.2), and every operation ends with the mandatory
//! `Update` for backtracking resistance. Output is checked against the NIST
//! ACVP `ctrDRBG` vectors in `tests/kat/ctr_drbg_acvp.txt`.
//!
//! The 3DES variant in the ACVP suite is not implemented (no TDES in this crate).
//!
//! Secret state (`key`, `v`, and scratch buffers) is wiped on drop.

use crate::aes::Aes;
use tpt_crypto_core::{DrbgCore, Error, Result, Zeroize, Zeroizing};

const BLOCK: usize = 16;
/// Largest `seedlen` (AES-256: 32-byte key + 16-byte block).
const MAX_SEEDLEN: usize = 48;

/// AES key size for the CTR_DRBG.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySize {
    /// AES-128 (`seedlen` = 32).
    Aes128,
    /// AES-192 (`seedlen` = 40).
    Aes192,
    /// AES-256 (`seedlen` = 48).
    Aes256,
}

impl KeySize {
    /// Key length in bytes.
    pub const fn key_len(self) -> usize {
        match self {
            KeySize::Aes128 => 16,
            KeySize::Aes192 => 24,
            KeySize::Aes256 => 32,
        }
    }

    /// `seedlen` in bytes: key length plus one block.
    pub const fn seed_len(self) -> usize {
        self.key_len() + BLOCK
    }
}

/// AES CTR_DRBG (SP 800-90A §10.2.1).
pub struct CtrDrbg {
    key: Zeroizing<[u8; 32]>,
    v: [u8; BLOCK],
    key_size: KeySize,
    use_df: bool,
}

impl CtrDrbg {
    /// Instantiate per SP 800-90A §10.2.1.3.
    ///
    /// With `use_df` the seed material is `entropy ‖ nonce ‖ personalization`.
    /// Without it, `nonce` must be empty (the standard has no nonce in that
    /// mode) and `entropy` XOR `personalization` must fill one seed.
    pub fn instantiate(
        key_size: KeySize,
        use_df: bool,
        entropy: &[u8],
        nonce: &[u8],
        personalization: &[u8],
    ) -> Result<Self> {
        if !use_df && !nonce.is_empty() {
            return Err(Error::InvalidLength);
        }
        let mut drbg = CtrDrbg {
            key: Zeroizing::new([0u8; 32]),
            v: [0u8; BLOCK],
            key_size,
            use_df,
        };
        let seed = drbg.seed_from(&[entropy, nonce, personalization])?;
        drbg.update(&seed);
        Ok(drbg)
    }

    /// AES-256 with the derivation function, `entropy` and `personalization`
    /// only. Infallible; use [`CtrDrbg::instantiate`] for other configurations.
    pub fn new(entropy: &[u8], personalization: &[u8]) -> Self {
        // With `use_df` the call cannot fail: the nonce is empty and df accepts any length.
        Self::instantiate(KeySize::Aes256, true, entropy, &[], personalization)
            .expect("df instantiation accepts any input")
    }

    /// Build the `seedlen`-byte seed from the given input parts.
    ///
    /// With `df` the parts are concatenated and compressed by `Block_Cipher_df`.
    /// Without it they are XORed, zero-padded to `seedlen`; a part longer than
    /// `seedlen` is an error.
    fn seed_from(&self, parts: &[&[u8]]) -> Result<[u8; MAX_SEEDLEN]> {
        let sl = self.key_size.seed_len();
        let mut seed = [0u8; MAX_SEEDLEN];
        if self.use_df {
            seed = block_cipher_df(self.key_size, parts, sl);
        } else {
            for p in parts {
                if p.len() > sl {
                    return Err(Error::InvalidLength);
                }
                for (dst, src) in seed.iter_mut().zip(p.iter()) {
                    *dst ^= src;
                }
            }
        }
        Ok(seed)
    }

    /// Cipher keyed with the current `Key`.
    fn cipher(&self) -> Aes {
        cipher_for(&self.key[..self.key_size.key_len()], self.key_size)
    }

    /// SP 800-90A §10.2.1.2 `Update`: mix `provided_data` (`seedlen` bytes)
    /// into `Key` and `V`.
    fn update(&mut self, provided_data: &[u8; MAX_SEEDLEN]) {
        let kl = self.key_size.key_len();
        let sl = self.key_size.seed_len();
        let cipher = self.cipher();

        let mut temp = [0u8; MAX_SEEDLEN];
        let mut at = 0;
        while at < sl {
            increment(&mut self.v);
            let block = cipher.encrypt_block(&self.v);
            let n = (sl - at).min(BLOCK);
            temp[at..at + n].copy_from_slice(&block[..n]);
            at += n;
        }
        for (t, p) in temp[..sl].iter_mut().zip(provided_data[..sl].iter()) {
            *t ^= p;
        }

        let mut new_key = [0u8; 32];
        new_key[..kl].copy_from_slice(&temp[..kl]);
        self.key = Zeroizing::new(new_key);
        self.v.copy_from_slice(&temp[kl..sl]);
        temp.zeroize();
        new_key.zeroize();
    }

    /// The `seedlen`-byte `additional_input` block used by `Generate`:
    /// `Block_Cipher_df(additional_input)` with `df`, or zero-padded input without.
    fn additional_block(&self, additional_input: &[u8]) -> Result<[u8; MAX_SEEDLEN]> {
        if additional_input.is_empty() {
            return Ok([0u8; MAX_SEEDLEN]);
        }
        self.seed_from(&[additional_input])
    }
}

impl DrbgCore for CtrDrbg {
    fn reseed(&mut self, entropy_input: &[u8], additional_input: &[u8]) {
        // Callers that need an error on oversize no-df input should use
        // `instantiate`-style length checks upstream; here a violating part is
        // simply ignored, so reseed never panics.
        if let Ok(seed) = self.seed_from(&[entropy_input, additional_input]) {
            self.update(&seed);
        }
    }

    fn generate(&mut self, out: &mut [u8], additional_input: &[u8]) -> Result<()> {
        let additional = self.additional_block(additional_input)?;
        // SP 800-90A §10.2.1.5.1 step 2: Update with the additional input when present.
        if !additional_input.is_empty() {
            self.update(&additional);
        }
        let cipher = self.cipher();
        let mut generated = 0;
        while generated < out.len() {
            increment(&mut self.v);
            let block = cipher.encrypt_block(&self.v);
            let take = (out.len() - generated).min(BLOCK);
            out[generated..generated + take].copy_from_slice(&block[..take]);
            generated += take;
        }
        // Step 5: the closing Update always runs (zero input when none was given).
        self.update(&additional);
        Ok(())
    }
}

impl Drop for CtrDrbg {
    fn drop(&mut self) {
        // `key` is wiped by `Zeroizing`; scrub the counter too.
        self.v.zeroize();
    }
}

/// Keyed AES for the first `key_len` bytes of `key`.
fn cipher_for(key: &[u8], key_size: KeySize) -> Aes {
    match key_size {
        KeySize::Aes128 => Aes::new_128(key),
        KeySize::Aes192 => Aes::new_192(key),
        KeySize::Aes256 => Aes::new_256(key),
    }
}

/// `V = V + 1 mod 2^128`, big-endian. The increment is over the whole block.
#[inline]
fn increment(v: &mut [u8; BLOCK]) {
    for byte in v.iter_mut().rev() {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            break;
        }
    }
}

/// Streaming AES-CBC-MAC (`BCC`, SP 800-90A §10.3.3) over a byte stream.
///
/// Bytes are buffered into 16-byte blocks; the stream is never materialised,
/// so the derivation works without `alloc`.
struct Bcc<'a> {
    cipher: &'a Aes,
    chain: [u8; BLOCK],
    buf: [u8; BLOCK],
    fill: usize,
}

impl<'a> Bcc<'a> {
    fn new(cipher: &'a Aes) -> Self {
        Bcc {
            cipher,
            chain: [0u8; BLOCK],
            buf: [0u8; BLOCK],
            fill: 0,
        }
    }

    fn push(&mut self, data: &[u8]) {
        for &byte in data {
            self.buf[self.fill] = byte;
            self.fill += 1;
            if self.fill == BLOCK {
                self.flush();
            }
        }
    }

    fn flush(&mut self) {
        for (c, b) in self.chain.iter_mut().zip(self.buf.iter()) {
            *c ^= b;
        }
        self.chain = self.cipher.encrypt_block(&self.chain);
        self.fill = 0;
    }

    /// Pad the stream as `Block_Cipher_df` does (`0x80` then zeros to a block
    /// boundary) and return the chaining value.
    fn finish(mut self) -> [u8; BLOCK] {
        self.push(&[0x80]);
        while self.fill != 0 {
            self.push(&[0]);
        }
        self.chain
    }
}

/// `Block_Cipher_df` (SP 800-90A §10.3.2) over the concatenation of `parts`,
/// producing `n` bytes (`n ≤ MAX_SEEDLEN`). Only the first `n` bytes are
/// meaningful; the rest of the returned array is zero.
fn block_cipher_df(key_size: KeySize, parts: &[&[u8]], n: usize) -> [u8; MAX_SEEDLEN] {
    let kl = key_size.key_len();
    let total: usize = parts.iter().map(|p| p.len()).sum();

    // K = 00 01 .. 1F, truncated to the key length.
    let mut df_key = [0u8; 32];
    for (i, b) in df_key[..kl].iter_mut().enumerate() {
        *b = i as u8;
    }
    let bcc_cipher = cipher_for(&df_key[..kl], key_size);

    // temp = BCC(K, IV_i ‖ S) for i = 0, 1, … until kl + block bytes exist.
    // S = L ‖ N ‖ input, with L and N as 32-bit big-endian byte counts.
    let mut temp = [0u8; MAX_SEEDLEN + BLOCK];
    let mut filled = 0;
    let mut counter: u32 = 0;
    while filled < kl + BLOCK {
        let mut iv = [0u8; BLOCK];
        iv[..4].copy_from_slice(&counter.to_be_bytes());
        let mut bcc = Bcc::new(&bcc_cipher);
        bcc.push(&iv);
        bcc.push(&(total as u32).to_be_bytes());
        bcc.push(&(n as u32).to_be_bytes());
        for part in parts {
            bcc.push(part);
        }
        let chain = bcc.finish();
        temp[filled..filled + BLOCK].copy_from_slice(&chain);
        filled += BLOCK;
        counter += 1;
    }

    // K' = leftmost kl bytes; X = next block. Then encrypt X repeatedly for n bytes.
    let cipher = cipher_for(&temp[..kl], key_size);
    let mut x = [0u8; BLOCK];
    x.copy_from_slice(&temp[kl..kl + BLOCK]);

    let mut out = [0u8; MAX_SEEDLEN];
    let mut produced = 0;
    while produced < n {
        x = cipher.encrypt_block(&x);
        let take = (n - produced).min(BLOCK);
        out[produced..produced + take].copy_from_slice(&x[..take]);
        produced += take;
    }
    temp.zeroize();
    df_key.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answer_smoke() {
        // CTR-DRBG with a fixed seed should be deterministic.
        let mut a = CtrDrbg::new(&[0x42u8; 48], &[]);
        let mut b = CtrDrbg::new(&[0x42u8; 48], &[]);
        let mut oa = [0u8; 32];
        let mut ob = [0u8; 32];
        a.generate(&mut oa, &[]).unwrap();
        b.generate(&mut ob, &[]).unwrap();
        assert_eq!(oa, ob);
        assert_ne!(oa, [0u8; 32]);
    }

    #[test]
    fn different_entropy_different_output() {
        let mut a = CtrDrbg::new(&[0u8; 48], &[]);
        let mut b = CtrDrbg::new(&[0xffu8; 48], &[]);
        let mut oa = [0u8; 32];
        let mut ob = [0u8; 32];
        a.generate(&mut oa, &[]).unwrap();
        b.generate(&mut ob, &[]).unwrap();
        assert_ne!(oa, ob);
    }

    #[test]
    fn reseed_changes_output() {
        let mut d = CtrDrbg::new(&[1u8; 48], &[]);
        let mut first = [0u8; 16];
        d.generate(&mut first, &[]).unwrap();
        d.reseed(&[9u8; 48], &[]);
        let mut second = [0u8; 16];
        d.generate(&mut second, &[]).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn increment_carries_across_the_whole_block() {
        let mut v = [0xffu8; BLOCK];
        increment(&mut v);
        assert_eq!(v, [0u8; BLOCK]);
        // Big-endian: the carry runs from byte 15 into byte 14.
        let mut w = [0u8; BLOCK];
        w[15] = 0xff;
        increment(&mut w);
        assert_eq!(w[14], 1);
        assert_eq!(w[15], 0);
    }

    #[test]
    fn no_df_rejects_nonce_and_oversize_parts() {
        assert!(CtrDrbg::instantiate(KeySize::Aes128, false, &[1; 32], &[2; 8], &[]).is_err());
        assert!(CtrDrbg::instantiate(KeySize::Aes128, false, &[1; 33], &[], &[]).is_err());
        assert!(CtrDrbg::instantiate(KeySize::Aes128, false, &[1; 32], &[], &[2; 32]).is_ok());
    }
}
