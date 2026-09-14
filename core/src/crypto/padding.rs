//! Fixed-size-bucket padding.
//!
//! Even with authenticated encryption, ciphertext length leaks plaintext
//! length: a 20-byte TOTP secret and a 2 KiB secure note look nothing alike
//! on the wire even if their content is never read. Padding every plaintext
//! up to the nearest bucket before encryption collapses that signal down to
//! "which bucket", not "how many bytes".

use crate::error::CryptoError;

/// Ascending size buckets (bytes), chosen to comfortably cover TOTP secrets,
/// logins and notes without excessive overhead. Anything bigger than the
/// largest bucket is padded up to the next multiple of it instead of growing
/// the bucket list unboundedly.
const BUCKETS: [usize; 5] = [256, 512, 1024, 4096, 16384];
const LEN_PREFIX: usize = 4;

/// Prepends a 4-byte little-endian length, then zero-pads to the smallest
/// bucket that fits (or the next multiple of the largest bucket).
pub fn pad(plaintext: &[u8]) -> Vec<u8> {
    let needed = plaintext.len() + LEN_PREFIX;
    let largest = *BUCKETS.last().expect("non-empty bucket list");
    let target = BUCKETS
        .into_iter()
        .find(|&b| b >= needed)
        .unwrap_or_else(|| needed.div_ceil(largest) * largest);

    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
    out.extend_from_slice(plaintext);
    out.resize(target, 0u8);
    out
}

/// Reverses `pad`. Rejects malformed input rather than panicking, since the
/// input comes straight out of decryption of (nominally trusted, but never
/// fully trust decrypted bytes) data.
pub fn unpad(padded: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if padded.len() < LEN_PREFIX {
        return Err(CryptoError::InvalidPadding);
    }
    let len = u32::from_le_bytes(padded[..LEN_PREFIX].try_into().unwrap()) as usize;
    let end = LEN_PREFIX.checked_add(len).ok_or(CryptoError::InvalidPadding)?;
    if end > padded.len() {
        return Err(CryptoError::InvalidPadding);
    }
    Ok(padded[LEN_PREFIX..end].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_various_sizes() {
        for len in [0usize, 1, 31, 255, 256, 1000, 4096, 4097, 20000] {
            let data = vec![0xABu8; len];
            let padded = pad(&data);
            assert_eq!(unpad(&padded).unwrap(), data);
        }
    }

    #[test]
    fn pads_into_fixed_buckets() {
        assert_eq!(pad(b"totp-secret-ish").len(), 256);
        assert_eq!(pad(&vec![0u8; 300]).len(), 512);
        assert_eq!(pad(&vec![0u8; 4090]).len(), 4096);
    }

    #[test]
    fn same_bucket_hides_length_difference() {
        let a = pad(b"short");
        let b = pad(b"a bit longer but still tiny");
        assert_eq!(a.len(), b.len());
    }

    #[test]
    fn oversized_input_overflows_to_next_multiple() {
        let data = vec![0u8; 16384 + 1];
        let padded = pad(&data);
        assert_eq!(padded.len(), 16384 * 2);
    }

    #[test]
    fn rejects_truncated_padding() {
        assert!(unpad(&[1, 2]).is_err());
    }

    #[test]
    fn rejects_length_prefix_larger_than_buffer() {
        let mut buf = 1000u32.to_le_bytes().to_vec();
        buf.extend_from_slice(&[0u8; 10]);
        assert!(unpad(&buf).is_err());
    }
}
