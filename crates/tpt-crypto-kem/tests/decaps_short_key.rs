//! A decapsulation key whose `bytes` field has the wrong length is rejected with
//! an error. `DecapsKey::bytes` is public, so the length cannot be assumed.
use tpt_crypto_core::Error;
use tpt_crypto_kem::ml_kem::{decapsulate, keygen_seed, DecapsKey, MlKem768};

#[test]
fn short_and_long_keys_are_rejected_without_panic() {
    let (_, sk) = keygen_seed::<MlKem768>(&[1u8; 32], &[2u8; 32]);
    let ct = [0u8; 1088];
    let short = DecapsKey {
        bytes: sk.bytes[..100].to_vec(),
    };
    assert_eq!(
        decapsulate::<MlKem768>(&short, &ct),
        Err(Error::InvalidLength)
    );
    let mut long = sk.bytes.clone();
    long.push(0);
    let long = DecapsKey { bytes: long };
    assert_eq!(
        decapsulate::<MlKem768>(&long, &ct),
        Err(Error::InvalidLength)
    );
    let empty = DecapsKey { bytes: Vec::new() };
    assert_eq!(
        decapsulate::<MlKem768>(&empty, &ct),
        Err(Error::InvalidLength)
    );
}
