//! Windows DPAPI (`CryptProtectData`/`CryptUnprotectData`), used only for
//! the local "quick unlock" device key and the Firebase session — never for
//! the master password or the `VaultKey` itself. DPAPI is bound to the
//! current Windows login, not to this application: on a shared Windows
//! account (see ТЗ.md section H) it gives no real per-person isolation, which
//! is why quick-unlock is an explicit opt-in and is refused when several
//! vault profiles share one Windows account.
//!
//! Blobs are protected with application-specific entropy, so generic DPAPI
//! extraction tooling can't decrypt them without also knowing PassAway's
//! format. (A determined attacker running as the same user can still do it —
//! that is inherent to DPAPI and documented in SECURITY.md.)

use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};

const ENTROPY: &[u8] = b"passaway.dpapi.v1";

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    }
}

/// Encrypts `data` such that only the current Windows user account (via
/// their login credentials, backed by the OS) can decrypt it back.
pub fn protect(data: &[u8]) -> Result<Vec<u8>, String> {
    let input = blob(data);
    let entropy = blob(ENTROPY);
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptProtectData(&input, PCWSTR::null(), Some(&entropy), None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut output)
            .map_err(|e| format!("CryptProtectData failed: {e}"))?;
        let result = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(Some(HLOCAL(output.pbData as *mut _)));
        Ok(result)
    }
}

fn unprotect_with(data: &[u8], entropy: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let input = blob(data);
    let entropy_blob = entropy.map(blob);
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(&input, None, entropy_blob.as_ref().map(|b| b as *const _), None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut output)
            .map_err(|e| format!("CryptUnprotectData failed: {e}"))?;
        let result = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(Some(HLOCAL(output.pbData as *mut _)));
        Ok(result)
    }
}

/// Decrypts a blob. Returns `(plaintext, legacy)`: `legacy` is set for blobs
/// written before entropy was added — callers re-protect those.
pub fn unprotect(data: &[u8]) -> Result<(Vec<u8>, bool), String> {
    match unprotect_with(data, Some(ENTROPY)) {
        Ok(plaintext) => Ok((plaintext, false)),
        Err(error) => unprotect_with(data, None).map(|p| (p, true)).map_err(|_| error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let secret = b"32-byte-ish device key material".to_vec();
        let protected = protect(&secret).unwrap();
        assert_ne!(protected, secret, "DPAPI output should not equal plaintext");
        assert_eq!(unprotect(&protected).unwrap(), (secret, false));
    }

    #[test]
    fn tampered_blob_fails_to_unprotect() {
        let secret = b"some secret bytes".to_vec();
        let mut protected = protect(&secret).unwrap();
        let last = protected.len() - 1;
        protected[last] ^= 0xFF;
        assert!(unprotect(&protected).is_err());
    }

    #[test]
    fn entropy_is_required_and_legacy_blobs_are_flagged() {
        let secret = b"legacy".to_vec();
        let protected = protect(&secret).unwrap();
        assert!(unprotect_with(&protected, None).is_err(), "no entropy, no plaintext");

        let input = blob(&secret);
        let mut output = CRYPT_INTEGER_BLOB::default();
        let legacy = unsafe {
            CryptProtectData(&input, PCWSTR::null(), None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut output).unwrap();
            let bytes = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
            LocalFree(Some(HLOCAL(output.pbData as *mut _)));
            bytes
        };
        assert_eq!(unprotect(&legacy).unwrap(), (secret, true));
    }
}
