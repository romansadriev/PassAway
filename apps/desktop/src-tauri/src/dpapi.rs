//! Windows DPAPI (`CryptProtectData`/`CryptUnprotectData`), used only for
//! the local "quick unlock" device key — never for the master password or
//! the `VaultKey` itself. DPAPI is bound to the current Windows login, not
//! to this application: on a shared Windows account (see ТЗ.md section H),
//! this gives no real per-person isolation, which is why quick-unlock is an
//! explicit opt-in toggle, not silently enabled.

use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};

/// Encrypts `data` such that only the current Windows user account (via
/// their login credentials, backed by the OS) can decrypt it back.
pub fn protect(data: &[u8]) -> Result<Vec<u8>, String> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptProtectData(&input, PCWSTR::null(), None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut output)
            .map_err(|e| format!("CryptProtectData failed: {e}"))?;
        let result = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(Some(HLOCAL(output.pbData as *mut _)));
        Ok(result)
    }
}

pub fn unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptUnprotectData(&input, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut output)
            .map_err(|e| format!("CryptUnprotectData failed: {e}"))?;
        let result = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(Some(HLOCAL(output.pbData as *mut _)));
        Ok(result)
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
        let recovered = unprotect(&protected).unwrap();
        assert_eq!(recovered, secret);
    }

    #[test]
    fn tampered_blob_fails_to_unprotect() {
        let secret = b"some secret bytes".to_vec();
        let mut protected = protect(&secret).unwrap();
        let last = protected.len() - 1;
        protected[last] ^= 0xFF;
        assert!(unprotect(&protected).is_err());
    }
}
