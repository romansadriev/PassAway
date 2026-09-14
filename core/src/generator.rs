//! Password/passphrase generation. Shared logic — every platform's "generate
//! password" button calls this, not its own ad-hoc implementation.

use rand::{rngs::OsRng, TryRngCore};

use bip39::Language;

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
// Excludes characters that are visually ambiguous or commonly cause quoting
// trouble when pasted into shells/URLs/forms: ` ' " \ (backslash) and space.
const SYMBOLS: &[u8] = b"!#$%&()*+,-./:;<=>?@[]^_{|}~";

#[derive(Debug, Clone, Copy)]
pub struct PasswordPolicy {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
        }
    }
}

/// Uniformly random index in `0..bound` via rejection sampling against a
/// `u32` draw, so the result has no modulo bias. `bound` may be as large as
/// a wordlist (thousands of entries), not just a small alphabet.
fn random_index(bound: usize) -> usize {
    assert!(bound > 0 && bound <= u32::MAX as usize);
    let bound = bound as u32;
    let limit = u32::MAX - (u32::MAX % bound);
    loop {
        let mut buf = [0u8; 4];
        OsRng.try_fill_bytes(&mut buf).expect("OS CSPRNG failure");
        let draw = u32::from_le_bytes(buf);
        if draw < limit {
            return (draw % bound) as usize;
        }
    }
}

/// Generates a random password from the given character-class policy.
/// Guarantees at least one character from each *enabled* class when
/// `length` allows it, by generating uniformly at random and rejecting
/// draws that miss a required class (fair — no fixed-position classes that
/// would leak structure).
pub fn generate_password(policy: &PasswordPolicy) -> String {
    let mut alphabet = Vec::new();
    if policy.lowercase {
        alphabet.extend_from_slice(LOWER);
    }
    if policy.uppercase {
        alphabet.extend_from_slice(UPPER);
    }
    if policy.digits {
        alphabet.extend_from_slice(DIGITS);
    }
    if policy.symbols {
        alphabet.extend_from_slice(SYMBOLS);
    }
    assert!(!alphabet.is_empty(), "at least one character class must be enabled");
    assert!(policy.length > 0, "length must be positive");

    let required_classes: Vec<&[u8]> = [
        (policy.lowercase, LOWER),
        (policy.uppercase, UPPER),
        (policy.digits, DIGITS),
        (policy.symbols, SYMBOLS),
    ]
    .into_iter()
    .filter(|(enabled, _)| *enabled)
    .map(|(_, class)| class)
    .collect();

    loop {
        let candidate: Vec<u8> = (0..policy.length)
            .map(|_| alphabet[random_index(alphabet.len())])
            .collect();

        let satisfies_all = policy.length < required_classes.len()
            || required_classes
                .iter()
                .all(|class| candidate.iter().any(|c| class.contains(c)));

        if satisfies_all {
            return String::from_utf8(candidate).expect("all bytes are ASCII");
        }
    }
}

/// Diceware-style passphrase using the BIP39 English wordlist (2048 words,
/// 11 bits/word) purely as a convenient, already-audited, already-vendored
/// wordlist — nothing here is a BIP39 mnemonic or touches vault key material.
pub fn generate_passphrase(word_count: usize, separator: &str) -> String {
    assert!(word_count > 0, "word_count must be positive");
    let wordlist = Language::English.word_list();
    (0..word_count)
        .map(|_| wordlist[random_index(wordlist.len())])
        .collect::<Vec<_>>()
        .join(separator)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respects_requested_length() {
        let policy = PasswordPolicy { length: 32, ..Default::default() };
        assert_eq!(generate_password(&policy).len(), 32);
    }

    #[test]
    fn only_uses_enabled_classes() {
        let policy = PasswordPolicy {
            length: 40,
            lowercase: true,
            uppercase: false,
            digits: false,
            symbols: false,
        };
        let pw = generate_password(&policy);
        assert!(pw.bytes().all(|b| LOWER.contains(&b)));
    }

    #[test]
    fn includes_all_enabled_classes_when_length_allows() {
        let policy = PasswordPolicy::default();
        for _ in 0..50 {
            let pw = generate_password(&policy);
            assert!(pw.bytes().any(|b| LOWER.contains(&b)));
            assert!(pw.bytes().any(|b| UPPER.contains(&b)));
            assert!(pw.bytes().any(|b| DIGITS.contains(&b)));
            assert!(pw.bytes().any(|b| SYMBOLS.contains(&b)));
        }
    }

    #[test]
    fn two_generated_passwords_differ() {
        let policy = PasswordPolicy::default();
        assert_ne!(generate_password(&policy), generate_password(&policy));
    }

    #[test]
    fn passphrase_has_requested_word_count() {
        let phrase = generate_passphrase(6, "-");
        assert_eq!(phrase.split('-').count(), 6);
    }

    #[test]
    fn random_index_never_exceeds_bound() {
        for bound in [1usize, 2, 26, 62, 90, 255, 256, 2048] {
            for _ in 0..500 {
                assert!(random_index(bound) < bound);
            }
        }
    }
}
