//! Recovery kit: a BIP39-style word list that grants full vault access,
//! independent of the master password.
//!
//! - 128 bits of CSPRNG entropy — same floor as a BIP39 12-word mnemonic.
//! - The wordlist encoding carries a built-in checksum, so a typo when the
//!   user copies the words back in is caught immediately instead of failing
//!   silently or (worse) producing a *different but valid-looking* key.
//! - The raw entropy is expanded via HKDF-SHA256 (not Argon2id: this input
//!   already has full CSPRNG entropy, unlike a human-chosen password, so a
//!   slow memory-hard KDF buys nothing here) into a 256-bit key that wraps
//!   the `VaultKey` exactly like the master-password path does.
//! - Neither the entropy nor the derived key material is ever stored:
//!   only the resulting `WrappedVaultKey` (ciphertext) persists.

use bip39::{Language, Mnemonic};
use hkdf::Hkdf;
use rand::{rngs::OsRng, TryRngCore};
use sha2::Sha256;
use zeroize::Zeroize;

use crate::crypto::keys::RecoveryKeyMaterial;
use crate::error::CryptoError;

pub const RECOVERY_ENTROPY_BYTES: usize = 16; // 128 bits
const HKDF_SALT: &[u8] = b"passaway.recovery_key.v1";
const HKDF_INFO: &[u8] = b"vault-key-wrap";

/// The human-facing side of a freshly generated recovery kit. `mnemonic` is
/// shown to the user exactly once (print / write down / offline storage) and
/// is never persisted by the application itself.
pub struct RecoveryKit {
    pub mnemonic: String,
}

/// Generates a new recovery kit and the key material used to wrap the
/// `VaultKey` under it. Call `envelope::wrap_with_recovery_key` next.
pub fn generate_recovery_kit() -> (RecoveryKit, RecoveryKeyMaterial) {
    let mut entropy = [0u8; RECOVERY_ENTROPY_BYTES];
    OsRng.try_fill_bytes(&mut entropy).expect("OS CSPRNG failure");

    let mnemonic =
        Mnemonic::from_entropy_in(Language::English, &entropy).expect("16 bytes is a valid BIP39 entropy length");
    let material = derive_key_material(&entropy);
    entropy.zeroize();

    (
        RecoveryKit {
            mnemonic: mnemonic.to_string(),
        },
        material,
    )
}

/// Re-derives the same key material from user-entered recovery words.
/// Validates the BIP39 checksum, so a mistyped word is rejected here rather
/// than producing a silently-wrong key that fails only at unwrap time.
pub fn recover_key_material(mnemonic_words: &str) -> Result<RecoveryKeyMaterial, CryptoError> {
    let mnemonic =
        Mnemonic::parse_in(Language::English, mnemonic_words).map_err(|_| CryptoError::InvalidRecoveryKey)?;
    let mut entropy = mnemonic.to_entropy();
    if entropy.len() != RECOVERY_ENTROPY_BYTES {
        entropy.zeroize();
        return Err(CryptoError::InvalidRecoveryKey);
    }
    let material = derive_key_material(&entropy);
    entropy.zeroize();
    Ok(material)
}

fn derive_key_material(entropy: &[u8]) -> RecoveryKeyMaterial {
    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), entropy);
    let mut okm = [0u8; 32];
    hk.expand(HKDF_INFO, &mut okm).expect("32 bytes is a valid HKDF-SHA256 output length");
    RecoveryKeyMaterial::new(okm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_through_words() {
        let (kit, original) = generate_recovery_kit();
        let recovered = recover_key_material(&kit.mnemonic).unwrap();
        assert_eq!(original.expose(), recovered.expose());
    }

    #[test]
    fn mnemonic_has_at_least_128_bits_of_entropy() {
        let (kit, _) = generate_recovery_kit();
        // 128 bits / 11 bits-per-word (BIP39) + checksum word = 12 words.
        assert_eq!(kit.mnemonic.split_whitespace().count(), 12);
    }

    #[test]
    fn typo_is_rejected_by_checksum() {
        let (kit, _) = generate_recovery_kit();
        let mut words: Vec<String> = kit.mnemonic.split_whitespace().map(String::from).collect();
        let wordlist = Language::English.word_list();

        // Substituting a single non-last word changes the entropy bits the
        // checksum (stored in the last word) is computed over; only 1/16 of
        // substitutions coincidentally keep the checksum valid, so scanning
        // the wordlist is guaranteed to find a checksum-breaking typo
        // without relying on which exact random mnemonic this test run got.
        let original_first = words[0].clone();
        let found_invalid = wordlist.iter().any(|&candidate_word| {
            if candidate_word == original_first {
                return false;
            }
            words[0] = candidate_word.to_string();
            recover_key_material(&words.join(" ")).is_err()
        });
        assert!(found_invalid, "expected at least one single-word substitution to break the checksum");
    }

    #[test]
    fn garbage_input_is_rejected() {
        assert!(recover_key_material("not a valid recovery phrase at all").is_err());
    }

    #[test]
    fn two_generated_kits_are_independent() {
        let (kit_a, key_a) = generate_recovery_kit();
        let (kit_b, key_b) = generate_recovery_kit();
        assert_ne!(kit_a.mnemonic, kit_b.mnemonic);
        assert_ne!(key_a.expose(), key_b.expose());
    }
}
