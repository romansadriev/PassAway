//! XChaCha20-Poly1305 AEAD, single cipher used across every platform.
//!
//! Nonces are 192-bit (24 byte), generated fresh per call from the OS CSPRNG
//! (`rand::rngs::OsRng`, backed by `getrandom`) — never derived, never
//! counter-based. At this nonce size, random generation is safe for the
//! lifetime of any personal vault (birthday bound is far beyond any
//! realistic number of items/revisions).

use chacha20poly1305::{
    aead::{Aead, Payload},
    Key, KeyInit, XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, TryRngCore};

use crate::error::CryptoError;

pub const NONCE_LEN: usize = 24;

pub struct EncryptedBlob {
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// Encrypts `plaintext` under `key`, authenticating (but not encrypting)
/// `aad`. Callers should pass a stable identifier (e.g. the item id) as
/// `aad` to bind ciphertext to its record and prevent swap attacks.
pub fn encrypt(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<EncryptedBlob, CryptoError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.try_fill_bytes(&mut nonce_bytes).expect("OS CSPRNG failure");
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|_| CryptoError::Encrypt)?;

    Ok(EncryptedBlob {
        nonce: nonce_bytes.to_vec(),
        ciphertext,
    })
}

pub fn decrypt(key: &[u8; 32], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if nonce.len() != NONCE_LEN {
        return Err(CryptoError::InvalidLength);
    }
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = XNonce::from_slice(nonce);

    cipher
        .decrypt(nonce, Payload { msg: ciphertext, aad })
        .map_err(|_| CryptoError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let key = [7u8; 32];
        let blob = encrypt(&key, b"hunter2", b"item-id-1").unwrap();
        let plaintext = decrypt(&key, &blob.nonce, &blob.ciphertext, b"item-id-1").unwrap();
        assert_eq!(plaintext, b"hunter2");
    }

    #[test]
    fn wrong_key_fails() {
        let blob = encrypt(&[1u8; 32], b"secret", b"aad").unwrap();
        assert!(decrypt(&[2u8; 32], &blob.nonce, &blob.ciphertext, b"aad").is_err());
    }

    #[test]
    fn wrong_aad_fails() {
        let key = [3u8; 32];
        let blob = encrypt(&key, b"secret", b"item-1").unwrap();
        assert!(decrypt(&key, &blob.nonce, &blob.ciphertext, b"item-2").is_err());
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let key = [9u8; 32];
        let mut blob = encrypt(&key, b"secret", b"aad").unwrap();
        let last = blob.ciphertext.len() - 1;
        blob.ciphertext[last] ^= 0x01;
        assert!(decrypt(&key, &blob.nonce, &blob.ciphertext, b"aad").is_err());
    }

    #[test]
    fn nonces_are_not_reused_across_many_calls() {
        let key = [4u8; 32];
        let mut seen = std::collections::HashSet::new();
        for _ in 0..5000 {
            let blob = encrypt(&key, b"x", b"aad").unwrap();
            assert!(seen.insert(blob.nonce), "nonce reuse detected");
        }
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// Round-trips for arbitrary key/plaintext/aad combinations.
        #[test]
        fn round_trip_holds_for_arbitrary_inputs(
            key in proptest::array::uniform32(any::<u8>()),
            plaintext in proptest::collection::vec(any::<u8>(), 0..500),
            aad in proptest::collection::vec(any::<u8>(), 0..50),
        ) {
            let blob = encrypt(&key, &plaintext, &aad).unwrap();
            let decrypted = decrypt(&key, &blob.nonce, &blob.ciphertext, &aad).unwrap();
            prop_assert_eq!(decrypted, plaintext);
        }

        /// The OS-CSPRNG-sourced nonce must never repeat across a batch of
        /// encryptions, regardless of key/plaintext used to drive each call.
        #[test]
        fn nonces_never_repeat_within_a_batch(
            plaintexts in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 200..300),
        ) {
            let key = [11u8; 32];
            let mut seen = std::collections::HashSet::new();
            for pt in &plaintexts {
                let blob = encrypt(&key, pt, b"aad").unwrap();
                prop_assert!(seen.insert(blob.nonce), "nonce reuse detected");
            }
        }
    }
}
