//! Composite ML-DSA-65 + Ed25519: `id-MLDSA65-Ed25519-SHA512`, per RFC 10073.
//!
//! This is the IETF composite-signature construction (draft-ietf-lamps-pq-composite-sigs,
//! published as RFC 10073). Both components sign the same to-be-signed representative:
//!
//! ```text
//! M' = Prefix ‖ Label ‖ u8(len(ctx)) ‖ ctx ‖ SHA-512(M)
//! Prefix = "CompositeAlgorithmSignatures2025"
//! Label  = "COMPSIG-MLDSA65-Ed25519-SHA512"
//! ```
//!
//! ML-DSA-65 signs `M'` with the label as its FIPS 204 context. Ed25519 signs `M'`
//! as a pure Ed25519 message. Both must verify.
//!
//! Wire format (fixed length):
//!
//! * Public key: `mldsa65_pk (1952) ‖ ed25519_pk (32)`.
//! * Private key (seeds): `mldsa65_seed (32) ‖ ed25519_seed (32)`.
//! * Signature: `mldsa65_sig (3309) ‖ ed25519_sig (64)`.
//!
//! Checked against the RFC's Appendix E test vectors in `tests/kat/`.
//! Use this module in preference to [`crate::hybrid`], which uses a crate-specific
//! encoding.

use crate::ed25519::{
    Signature as EdSignature, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey,
};
use crate::ml_dsa::{
    self, MlDsa65, MlDsaParams, PublicKey as MlPublicKey, SecretKey as MlSecretKey,
    Signature as MlSignature,
};
use alloc::vec::Vec;
use tpt_crypto_core::{CryptoRng, Error, Result, SecretBox};
use tpt_crypto_hash::sha2::sha512;

/// Prefix bound into every to-be-signed representative (RFC 10073 §2.2).
pub const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// Signature label for `id-MLDSA65-Ed25519-SHA512` (RFC 10073 §6). Also the ML-DSA context.
pub const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// Object identifier `1.3.6.1.5.5.7.6.48`, as DER content octets.
pub const OID_DER: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x30];
/// ML-DSA-65 public-key length.
pub const ML_PUBLIC_LEN: usize = MlDsa65::PUBLICKEYBYTES;
/// Ed25519 public-key length.
pub const ED_PUBLIC_LEN: usize = 32;
/// Composite public-key length.
pub const PUBLIC_KEY_LEN: usize = ML_PUBLIC_LEN + ED_PUBLIC_LEN;
/// ML-DSA-65 seed length.
pub const ML_SEED_LEN: usize = 32;
/// Ed25519 seed length.
pub const ED_SEED_LEN: usize = 32;
/// Composite private-key (seed) length.
pub const PRIVATE_KEY_LEN: usize = ML_SEED_LEN + ED_SEED_LEN;
/// ML-DSA-65 signature length.
pub const ML_SIG_LEN: usize = MlDsa65::SIGNATUREBYTES;
/// Ed25519 signature length.
pub const ED_SIG_LEN: usize = 64;
/// Composite signature length.
pub const SIGNATURE_LEN: usize = ML_SIG_LEN + ED_SIG_LEN;
/// Maximum context length.
pub const CTX_MAX: usize = 255;

/// A composite verifying key.
#[derive(Clone)]
pub struct VerifyingKey {
    ml: MlPublicKey<MlDsa65>,
    ed: [u8; ED_PUBLIC_LEN],
}

/// A composite signing key. Holds both seeds (zeroed on drop) and the expanded ML-DSA key.
pub struct SigningKey {
    ml_seed: SecretBox<[u8; ML_SEED_LEN]>,
    ed_seed: SecretBox<[u8; ED_SEED_LEN]>,
    ml: MlSecretKey<MlDsa65>,
    verifying: VerifyingKey,
}

/// A composite signature: `mldsa65_sig ‖ ed25519_sig`.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature(pub [u8; SIGNATURE_LEN]);

/// Build the to-be-signed representative `M'` (RFC 10073 §3.2 step 2).
fn encode_message(ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    if ctx.len() > CTX_MAX {
        return Err(Error::InvalidLength);
    }
    let digest = sha512(msg);
    let mut m = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + ctx.len() + digest.len());
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(LABEL);
    m.push(ctx.len() as u8);
    m.extend_from_slice(ctx);
    m.extend_from_slice(&digest);
    Ok(m)
}

impl VerifyingKey {
    /// Parse a composite public key of exact length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(Error::InvalidLength);
        }
        let ml = MlPublicKey::<MlDsa65>::from_bytes(&bytes[..ML_PUBLIC_LEN])
            .ok_or(Error::InvalidEncoding)?;
        let mut ed = [0u8; ED_PUBLIC_LEN];
        ed.copy_from_slice(&bytes[ML_PUBLIC_LEN..]);
        Ok(Self { ml, ed })
    }

    /// Encode as `mldsa65_pk ‖ ed25519_pk`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUBLIC_KEY_LEN);
        out.extend_from_slice(&self.ml.bytes);
        out.extend_from_slice(&self.ed);
        out
    }
}

impl SigningKey {
    /// The matching verifying key.
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying
    }

    /// Parse a composite private key (`mldsa65_seed ‖ ed25519_seed`) and expand it.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PRIVATE_KEY_LEN {
            return Err(Error::InvalidLength);
        }
        let mut ml_seed = [0u8; ML_SEED_LEN];
        ml_seed.copy_from_slice(&bytes[..ML_SEED_LEN]);
        let mut ed_seed = [0u8; ED_SEED_LEN];
        ed_seed.copy_from_slice(&bytes[ML_SEED_LEN..]);
        Ok(keygen_from_seeds(&ml_seed, &ed_seed))
    }
}

/// Deterministic key generation from the two component seeds.
pub fn keygen_from_seeds(ml_seed: &[u8; ML_SEED_LEN], ed_seed: &[u8; ED_SEED_LEN]) -> SigningKey {
    let (ml_pk, ml_sk) = ml_dsa::keygen_from_seed::<MlDsa65>(ml_seed);
    let ed_pk = EdSigningKey::from_seed(*ed_seed).verifying_key().to_bytes();
    SigningKey {
        ml_seed: SecretBox::new(*ml_seed),
        ed_seed: SecretBox::new(*ed_seed),
        ml: ml_sk,
        verifying: VerifyingKey {
            ml: ml_pk,
            ed: ed_pk,
        },
    }
}

/// Generate a composite key pair from an RNG.
pub fn keygen(rng: &mut impl CryptoRng) -> SigningKey {
    let ml_seed = rng.gen_array::<ML_SEED_LEN>();
    let ed_seed = rng.gen_array::<ED_SEED_LEN>();
    keygen_from_seeds(&ml_seed, &ed_seed)
}

impl SigningKey {
    /// Encode as `mldsa65_seed ‖ ed25519_seed`. The output is secret; the caller
    /// is responsible for zeroing it.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PRIVATE_KEY_LEN);
        out.extend_from_slice(self.ml_seed.expose_secret());
        out.extend_from_slice(self.ed_seed.expose_secret());
        out
    }
}

/// Sign `msg` with application context `ctx` (at most [`CTX_MAX`] bytes).
///
/// Deterministic: the ML-DSA half uses FIPS 204 deterministic signing. RFC 10073's
/// default is hedged signing; use [`sign_hedged`] for that. Both modes verify under
/// [`verify`].
pub fn sign(sk: &SigningKey, ctx: &[u8], msg: &[u8]) -> Result<Signature> {
    sign_with(sk, ctx, msg, None)
}

/// Sign with fresh per-signature randomness `rnd` for the ML-DSA half (FIPS 204
/// hedged mode, the default in RFC 10073). The Ed25519 half is deterministic.
pub fn sign_hedged(sk: &SigningKey, ctx: &[u8], msg: &[u8], rnd: &[u8; 32]) -> Result<Signature> {
    sign_with(sk, ctx, msg, Some(rnd))
}

fn sign_with(sk: &SigningKey, ctx: &[u8], msg: &[u8], rnd: Option<&[u8; 32]>) -> Result<Signature> {
    let m_prime = encode_message(ctx, msg)?;
    let ml = match rnd {
        Some(r) => ml_dsa::sign_hedged::<MlDsa65>(&sk.ml, &m_prime, LABEL, r),
        None => ml_dsa::sign::<MlDsa65>(&sk.ml, &m_prime, LABEL),
    }
    .map_err(|_| Error::RngFailure)?;
    if ml.bytes.len() != ML_SIG_LEN {
        return Err(Error::InvalidLength);
    }
    let ed = EdSigningKey::from_seed(*sk.ed_seed.expose_secret())
        .sign(&m_prime)
        .to_bytes();
    let mut out = [0u8; SIGNATURE_LEN];
    out[..ML_SIG_LEN].copy_from_slice(&ml.bytes);
    out[ML_SIG_LEN..].copy_from_slice(&ed);
    Ok(Signature(out))
}

/// Verify a composite signature. Both components must verify.
///
/// Returns [`Error::InvalidLength`] for a wrong-length signature and
/// [`Error::Verification`] when either component fails. Both checks run before the
/// result is decided, so the outcome does not depend on which one failed.
pub fn verify(vk: &VerifyingKey, ctx: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    if sig.len() != SIGNATURE_LEN {
        return Err(Error::InvalidLength);
    }
    let m_prime = encode_message(ctx, msg)?;

    let ml_ok = match MlSignature::<MlDsa65>::from_bytes(&sig[..ML_SIG_LEN]) {
        Some(ml_sig) => ml_dsa::verify::<MlDsa65>(&vk.ml, &m_prime, &ml_sig, LABEL).is_ok(),
        None => false,
    };

    let mut ed_bytes = [0u8; ED_SIG_LEN];
    ed_bytes.copy_from_slice(&sig[ML_SIG_LEN..]);
    let ed_ok = EdVerifyingKey::from_bytes(&vk.ed)
        .and_then(|k| k.verify(&m_prime, &EdSignature::from_bytes(ed_bytes)))
        .is_ok();

    if ml_ok & ed_ok {
        Ok(())
    } else {
        Err(Error::Verification)
    }
}

impl Signature {
    /// Parse a signature of exact length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SIGNATURE_LEN {
            return Err(Error::InvalidLength);
        }
        let mut out = [0u8; SIGNATURE_LEN];
        out.copy_from_slice(bytes);
        Ok(Signature(out))
    }
}
