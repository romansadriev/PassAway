//! TOTP (RFC 6238) code generation for `VaultItem::Login::totp_secret`.
//!
//! Storing the 2FA secret next to the password it protects collapses two
//! factors into one: anyone who unlocks the vault gets both. That is an
//! explicit, user-visible trade-off (ТЗ.md Phase 5), not something this
//! module hides — it only computes codes.
//!
//! The stored string may be either a bare base32 secret (what most sites
//! show under "can't scan the QR code?") or a full `otpauth://totp/...` URI
//! (what the QR code encodes, and what Bitwarden/KeePassXC exports contain).

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone, PartialEq, Eq)]
pub struct TotpConfig {
    pub secret: Vec<u8>,
    pub digits: u32,
    pub period: u64,
    pub algorithm: TotpAlgorithm,
}

/// Never prints the secret.
impl std::fmt::Debug for TotpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpConfig")
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TotpCode {
    pub code: String,
    /// Seconds until this code stops being valid.
    pub remaining_seconds: u64,
    pub period: u64,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TotpError {
    #[error("TOTP secret is not valid base32")]
    InvalidSecret,
    #[error("unsupported or malformed otpauth URI")]
    InvalidUri,
}

impl TotpConfig {
    /// Parses either a bare base32 secret or an `otpauth://totp/` URI.
    pub fn parse(input: &str) -> Result<Self, TotpError> {
        let trimmed = input.trim();
        if trimmed.len() >= 10 && trimmed[..10].eq_ignore_ascii_case("otpauth://") {
            return Self::parse_uri(trimmed);
        }
        Ok(Self {
            secret: decode_base32(trimmed)?,
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        })
    }

    fn parse_uri(uri: &str) -> Result<Self, TotpError> {
        let parsed = url::Url::parse(uri).map_err(|_| TotpError::InvalidUri)?;
        if !parsed.host_str().is_some_and(|h| h.eq_ignore_ascii_case("totp")) {
            return Err(TotpError::InvalidUri);
        }
        let mut config = Self {
            secret: Vec::new(),
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        };
        let mut saw_secret = false;
        for (key, value) in parsed.query_pairs() {
            match key.to_ascii_lowercase().as_str() {
                "secret" => {
                    config.secret = decode_base32(&value)?;
                    saw_secret = true;
                }
                "digits" => {
                    config.digits = value.parse().map_err(|_| TotpError::InvalidUri)?;
                    if !(6..=10).contains(&config.digits) {
                        return Err(TotpError::InvalidUri);
                    }
                }
                "period" => {
                    config.period = value.parse().map_err(|_| TotpError::InvalidUri)?;
                    if config.period == 0 {
                        return Err(TotpError::InvalidUri);
                    }
                }
                "algorithm" => {
                    config.algorithm = match value.to_ascii_uppercase().as_str() {
                        "SHA1" => TotpAlgorithm::Sha1,
                        "SHA256" => TotpAlgorithm::Sha256,
                        "SHA512" => TotpAlgorithm::Sha512,
                        _ => return Err(TotpError::InvalidUri),
                    }
                }
                _ => {}
            }
        }
        if !saw_secret {
            return Err(TotpError::InvalidUri);
        }
        Ok(config)
    }

    /// HOTP (RFC 4226) for an explicit counter.
    pub fn hotp(&self, counter: u64) -> String {
        let msg = counter.to_be_bytes();
        let digest = match self.algorithm {
            TotpAlgorithm::Sha1 => hmac_digest::<Hmac<Sha1>>(&self.secret, &msg),
            TotpAlgorithm::Sha256 => hmac_digest::<Hmac<Sha256>>(&self.secret, &msg),
            TotpAlgorithm::Sha512 => hmac_digest::<Hmac<Sha512>>(&self.secret, &msg),
        };
        let offset = (digest[digest.len() - 1] & 0x0f) as usize;
        let binary = ((digest[offset] as u32 & 0x7f) << 24)
            | ((digest[offset + 1] as u32) << 16)
            | ((digest[offset + 2] as u32) << 8)
            | digest[offset + 3] as u32;
        let modulus = 10u64.pow(self.digits);
        format!("{:0width$}", binary as u64 % modulus, width = self.digits as usize)
    }

    pub fn code_at(&self, unix_seconds: u64) -> TotpCode {
        let counter = unix_seconds / self.period;
        TotpCode {
            code: self.hotp(counter),
            remaining_seconds: self.period - (unix_seconds % self.period),
            period: self.period,
        }
    }
}

fn hmac_digest<M: Mac + hmac::digest::KeyInit>(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = <M as hmac::digest::KeyInit>::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

/// RFC 4648 base32, tolerant of what users actually paste: lowercase,
/// spaces/dashes between groups, and missing `=` padding.
fn decode_base32(input: &str) -> Result<Vec<u8>, TotpError> {
    let mut bits: u64 = 0;
    let mut bit_count = 0u32;
    let mut out = Vec::new();
    for ch in input.chars() {
        let value = match ch.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u64 - 'A' as u64,
            c @ '2'..='7' => c as u64 - '2' as u64 + 26,
            ' ' | '-' | '=' => continue,
            _ => return Err(TotpError::InvalidSecret),
        };
        bits = (bits << 5) | value;
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            out.push((bits >> bit_count) as u8);
            bits &= (1 << bit_count) - 1;
        }
    }
    if out.is_empty() {
        return Err(TotpError::InvalidSecret);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Appendix B test vectors (8 digits, ASCII seeds).
    fn rfc_config(algorithm: TotpAlgorithm) -> TotpConfig {
        let seed: &[u8] = match algorithm {
            TotpAlgorithm::Sha1 => b"12345678901234567890",
            TotpAlgorithm::Sha256 => b"12345678901234567890123456789012",
            TotpAlgorithm::Sha512 => b"1234567890123456789012345678901234567890123456789012345678901234",
        };
        TotpConfig {
            secret: seed.to_vec(),
            digits: 8,
            period: 30,
            algorithm,
        }
    }

    #[test]
    fn rfc6238_vectors() {
        let cases: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (time, sha1, sha256, sha512) in cases {
            assert_eq!(rfc_config(TotpAlgorithm::Sha1).code_at(time).code, sha1, "sha1 @ {time}");
            assert_eq!(rfc_config(TotpAlgorithm::Sha256).code_at(time).code, sha256, "sha256 @ {time}");
            assert_eq!(rfc_config(TotpAlgorithm::Sha512).code_at(time).code, sha512, "sha512 @ {time}");
        }
    }

    #[test]
    fn bare_base32_secret_is_tolerant_of_formatting() {
        // "12345678901234567890" in base32.
        let canonical = TotpConfig::parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        let messy = TotpConfig::parse("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap();
        assert_eq!(canonical, messy);
        assert_eq!(canonical.secret, b"12345678901234567890");
        assert_eq!(canonical.code_at(59).code, "287082");
    }

    #[test]
    fn otpauth_uri_parameters_are_honoured() {
        let config =
            TotpConfig::parse("otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&digits=8&period=60&algorithm=SHA256")
                .unwrap();
        assert_eq!(config.digits, 8);
        assert_eq!(config.period, 60);
        assert_eq!(config.algorithm, TotpAlgorithm::Sha256);
        let code = config.code_at(125);
        assert_eq!(code.code.len(), 8);
        assert_eq!(code.remaining_seconds, 55);
    }

    #[test]
    fn remaining_seconds_counts_down_within_period() {
        let config = TotpConfig::parse("GEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(config.code_at(0).remaining_seconds, 30);
        assert_eq!(config.code_at(29).remaining_seconds, 1);
        assert_eq!(config.code_at(30).remaining_seconds, 30);
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(TotpConfig::parse("not base32 !!"), Err(TotpError::InvalidSecret));
        assert_eq!(TotpConfig::parse(""), Err(TotpError::InvalidSecret));
        assert_eq!(TotpConfig::parse("otpauth://hotp/x?secret=GEZDGNBV"), Err(TotpError::InvalidUri));
        assert_eq!(TotpConfig::parse("otpauth://totp/x?issuer=nosecret"), Err(TotpError::InvalidUri));
    }
}
