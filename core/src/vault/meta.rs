//! `VaultMeta`: the one small, non-secret-content document every vault has —
//! KDF params plus every way the `VaultKey` is currently wrapped. Mirrors
//! the planned Firestore `/users/{uid}/vaultMeta/{singleton}` document
//! shape, so the same struct can be reused there once sync (Phase 2) lands.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::crypto::{KdfParams, KdfProfile, VaultKey, WrapMethod, WrappedVaultKey};

const MAC_KEY_SALT: &[u8] = b"passaway.meta-mac.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultMeta {
    /// Random, non-secret identity of this vault (the `VaultKey`), so sync
    /// can tell "same vault on another device" from "a different vault
    /// already in this account". `None` only for Phase 1 vaults until
    /// [`VaultMeta::ensure_vault_id`] runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    pub kdf_params: KdfParams,
    pub wrapped_keys: Vec<WrappedVaultKey>,
    /// Base64 HMAC-SHA256 over the synced parts (vault id, KDF params,
    /// master-password and recovery wrappings), keyed from the vault key.
    /// Lets every device holding the key reject metadata written by anyone
    /// who doesn't (e.g. a compromised Google account swapping wrappings).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta_mac: Option<String>,
}

impl VaultMeta {
    pub fn new(kdf_params: KdfParams, wrapped_keys: Vec<WrappedVaultKey>) -> Self {
        Self {
            vault_id: Some(uuid::Uuid::new_v4().to_string()),
            kdf_params,
            wrapped_keys,
            meta_mac: None,
        }
    }

    /// Assigns a vault id to a vault created before ids existed. Returns
    /// `true` if one was assigned (the caller must persist the meta).
    pub fn ensure_vault_id(&mut self) -> bool {
        if self.vault_id.is_some() {
            return false;
        }
        self.vault_id = Some(uuid::Uuid::new_v4().to_string());
        true
    }

    /// Canonical, length-prefixed encoding of everything the MAC covers.
    fn authenticated_bytes(&self) -> Vec<u8> {
        fn push(out: &mut Vec<u8>, bytes: &[u8]) {
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(bytes);
        }
        let mut out = b"passaway.meta.v1".to_vec();
        push(&mut out, self.vault_id.as_deref().unwrap_or("").as_bytes());
        push(&mut out, match self.kdf_params.profile {
            KdfProfile::Standard => b"standard",
            KdfProfile::Weak => b"weak",
        });
        push(&mut out, &self.kdf_params.salt);
        let mut synced: Vec<&WrappedVaultKey> = self
            .wrapped_keys
            .iter()
            .filter(|w| matches!(w.method, WrapMethod::MasterPassword | WrapMethod::RecoveryKey))
            .collect();
        synced.sort_by_key(|w| matches!(w.method, WrapMethod::RecoveryKey));
        out.extend_from_slice(&(synced.len() as u32).to_be_bytes());
        for wrapped in synced {
            push(&mut out, match wrapped.method {
                WrapMethod::MasterPassword => b"master",
                _ => b"recovery",
            });
            push(&mut out, &wrapped.nonce);
            push(&mut out, &wrapped.wrapped_bytes);
        }
        out
    }

    fn mac(&self, vault_key: &VaultKey) -> Hmac<Sha256> {
        let mut key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(MAC_KEY_SALT), vault_key.expose())
            .expand(b"mac", key.as_mut())
            .expect("32 bytes is a valid HKDF-SHA256 output length");
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_ref()).expect("HMAC accepts any key length");
        mac.update(&self.authenticated_bytes());
        mac
    }

    /// (Re)computes `meta_mac`. Returns whether it changed.
    pub fn seal_mac(&mut self, vault_key: &VaultKey) -> bool {
        let fresh = Some(STANDARD.encode(self.mac(vault_key).finalize().into_bytes()));
        let changed = self.meta_mac != fresh;
        self.meta_mac = fresh;
        changed
    }

    /// Constant-time check of `meta_mac`; `false` if it's missing.
    pub fn verify_mac(&self, vault_key: &VaultKey) -> bool {
        let Some(encoded) = &self.meta_mac else { return false };
        let Ok(tag) = STANDARD.decode(encoded) else { return false };
        self.mac(vault_key).verify_slice(&tag).is_ok()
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
    fn mac_detects_tampering_but_ignores_device_wrappings() {
        let vault_key = VaultKey::new([2u8; 32]);
        let master = MasterKey::new([1u8; 32]);
        let wrapped = envelope::wrap_with_master_key(&master, &vault_key).unwrap();
        let mut meta = VaultMeta::new(KdfParams::generate(KdfProfile::Weak), vec![wrapped]);
        assert!(!meta.verify_mac(&vault_key), "no MAC yet");
        assert!(meta.seal_mac(&vault_key));
        assert!(!meta.seal_mac(&vault_key), "idempotent");
        assert!(meta.verify_mac(&vault_key));
        assert!(!meta.verify_mac(&VaultKey::new([3u8; 32])), "other key");

        let device = envelope::wrap_with_device_key(&crate::crypto::DeviceKeyMaterial::new([4u8; 32]), &vault_key, crate::crypto::DevicePlatform::Windows).unwrap();
        meta.upsert(device);
        assert!(meta.verify_mac(&vault_key), "device-local wrappings are not covered");

        let mut tampered = meta.clone();
        tampered.wrapped_keys[0].wrapped_bytes[0] ^= 1;
        assert!(!tampered.verify_mac(&vault_key));
        let mut downgraded = meta.clone();
        downgraded.kdf_params.profile = KdfProfile::Standard;
        assert!(!downgraded.verify_mac(&vault_key));
        let mut renamed = meta.clone();
        renamed.vault_id = Some("other".into());
        assert!(!renamed.verify_mac(&vault_key));
        let mut garbage = meta;
        garbage.meta_mac = Some("!!!".into());
        assert!(!garbage.verify_mac(&vault_key));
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
