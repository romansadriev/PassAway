//! `VaultMeta`: the one small, non-secret-content document every vault has —
//! KDF params plus every way the `VaultKey` is currently wrapped. Mirrors
//! the planned Firestore `/users/{uid}/vaultMeta/{singleton}` document
//! shape, so the same struct can be reused there once sync (Phase 2) lands.

use serde::{Deserialize, Serialize};

use crate::crypto::{KdfParams, WrapMethod, WrappedVaultKey};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultMeta {
    pub kdf_params: KdfParams,
    pub wrapped_keys: Vec<WrappedVaultKey>,
}

impl VaultMeta {
    pub fn new(kdf_params: KdfParams, wrapped_keys: Vec<WrappedVaultKey>) -> Self {
        Self { kdf_params, wrapped_keys }
    }

    pub fn find(&self, method: WrapMethod) -> Option<&WrappedVaultKey> {
        self.wrapped_keys.iter().find(|w| w.method == method)
    }

    /// Replaces the wrapping for `method` if present, otherwise appends it.
    /// Used e.g. when a master-password reset re-wraps the same `VaultKey`
    /// under a new password without touching any other unlock method.
    pub fn upsert(&mut self, wrapped: WrappedVaultKey) {
        if let Some(existing) = self.wrapped_keys.iter_mut().find(|w| w.method == wrapped.method) {
            *existing = wrapped;
        } else {
            self.wrapped_keys.push(wrapped);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{envelope, keys::VaultKey, KdfProfile, MasterKey};

    #[test]
    fn find_locates_by_method() {
        let master = MasterKey::new([1u8; 32]);
        let vault_key = VaultKey::new([2u8; 32]);
        let wrapped = envelope::wrap_with_master_key(&master, &vault_key).unwrap();
        let meta = VaultMeta::new(KdfParams::generate(KdfProfile::Weak), vec![wrapped]);
        assert!(meta.find(WrapMethod::MasterPassword).is_some());
        assert!(meta.find(WrapMethod::RecoveryKey).is_none());
    }

    #[test]
    fn upsert_replaces_existing_method_in_place() {
        let vault_key = VaultKey::new([2u8; 32]);
        let master_a = MasterKey::new([1u8; 32]);
        let master_b = MasterKey::new([3u8; 32]);

        let wrapped_a = envelope::wrap_with_master_key(&master_a, &vault_key).unwrap();
        let mut meta = VaultMeta::new(KdfParams::generate(KdfProfile::Weak), vec![wrapped_a]);
        assert_eq!(meta.wrapped_keys.len(), 1);

        let wrapped_b = envelope::wrap_with_master_key(&master_b, &vault_key).unwrap();
        meta.upsert(wrapped_b);

        assert_eq!(meta.wrapped_keys.len(), 1, "same method should replace, not duplicate");
        let unwrapped = envelope::unwrap_with_master_key(&master_b, meta.find(WrapMethod::MasterPassword).unwrap()).unwrap();
        assert_eq!(unwrapped.expose(), vault_key.expose());
    }

    #[test]
    fn upsert_appends_new_method() {
        let vault_key = VaultKey::new([2u8; 32]);
        let master = MasterKey::new([1u8; 32]);
        let wrapped_master = envelope::wrap_with_master_key(&master, &vault_key).unwrap();
        let mut meta = VaultMeta::new(KdfParams::generate(KdfProfile::Weak), vec![wrapped_master]);

        let (_, recovery_material) = crate::recovery::generate_recovery_kit();
        let wrapped_recovery = envelope::wrap_with_recovery_key(&recovery_material, &vault_key).unwrap();
        meta.upsert(wrapped_recovery);

        assert_eq!(meta.wrapped_keys.len(), 2);
    }
}
