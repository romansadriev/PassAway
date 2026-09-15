//! Argon2id master key derivation.
//!
//! The derived `MasterKey` never leaves the device and is never sent to any
//! server in any form (no separate "auth hash" pattern here — Firebase Auth
//! handles authentication to the sync backend entirely separately from the
//! master password). `KdfParams` (profile + salt) are *not* secret and may
//! be stored server-side alongside the account, purely so a new device knows
//! which parameters to re-derive with.

use argon2::{Algorithm, Argon2, Params, Version};
use rand::{rngs::OsRng, TryRngCore};
use serde::{Deserialize, Serialize};

use super::keys::MasterKey;
use crate::error::CryptoError;

pub const SALT_LEN: usize = 16;

/// Two tuned profiles: `Standard` for anything with a real CPU/RAM budget
/// (Windows, desktop-class Android), `Weak` as an explicit, deliberate
/// fallback for constrained devices — never silently chosen, the caller
/// decides based on a device capability check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KdfProfile {
    Standard,
    Weak,
}

impl KdfProfile {
    fn cost(self) -> (u32, u32, u32) {
        match self {
            // m=64 MiB, t=3, p=4
            KdfProfile::Standard => (64 * 1024, 3, 4),
            // m=19 MiB, t=2, p=1
            KdfProfile::Weak => (19 * 1024, 2, 1),
        }
    }

    fn params(self) -> Params {
        let (m_cost, t_cost, p_cost) = self.cost();
        Params::new(m_cost, t_cost, p_cost, Some(32)).expect("hard-coded Argon2id params are valid")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    pub profile: KdfProfile,
    #[serde(with = "crate::serde_b64")]
    pub salt: Vec<u8>,
}

impl KdfParams {
    /// Fresh params for a brand-new vault: CSPRNG salt, caller-chosen profile.
    pub fn generate(profile: KdfProfile) -> Self {
        let mut salt = vec![0u8; SALT_LEN];
        OsRng.try_fill_bytes(&mut salt).expect("OS CSPRNG failure");
        Self { profile, salt }
    }
}

pub fn derive_master_key(password: &str, params: &KdfParams) -> Result<MasterKey, CryptoError> {
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.profile.params());
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), &params.salt, &mut out)
        .map_err(|_| CryptoError::Kdf)?;
    Ok(MasterKey::new(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_for_same_password_and_salt() {
        let params = KdfParams::generate(KdfProfile::Weak);
        let a = derive_master_key("correct horse battery staple", &params).unwrap();
        let b = derive_master_key("correct horse battery staple", &params).unwrap();
        assert_eq!(a.expose(), b.expose());
    }

    #[test]
    fn different_passwords_give_different_keys() {
        let params = KdfParams::generate(KdfProfile::Weak);
        let a = derive_master_key("password one", &params).unwrap();
        let b = derive_master_key("password two", &params).unwrap();
        assert_ne!(a.expose(), b.expose());
    }

    #[test]
    fn different_salts_give_different_keys() {
        let p1 = KdfParams::generate(KdfProfile::Weak);
        let p2 = KdfParams::generate(KdfProfile::Weak);
        let a = derive_master_key("same password", &p1).unwrap();
        let b = derive_master_key("same password", &p2).unwrap();
        assert_ne!(a.expose(), b.expose());
    }

    #[test]
    fn salts_are_random_per_call() {
        let p1 = KdfParams::generate(KdfProfile::Standard);
        let p2 = KdfParams::generate(KdfProfile::Standard);
        assert_ne!(p1.salt, p2.salt);
    }
}
