//! Envelope encryption for the `VaultKey`.
//!
//! The `VaultKey` (random 256-bit, encrypts every item) is never stored
//! raw — only as one or more `WrappedVaultKey`s, each independently able to
//! unwrap it. This is what lets "unlock with master password", "unlock with
//! recovery key" and "unlock with this device's keystore" coexist: adding a
//! new unlock method never means re-encrypting the vault, just wrapping the
//! same `VaultKey` one more way.
//!
//! `DeviceKeystore` wrapping is deliberately generic over a raw key handed
//! in by platform-specific glue (Android Keystore / Windows DPAPI live
//! outside `core`, which stays platform-agnostic) — the actual hardware/OS
//! backing is what provides the security boundary there, this module just
//! gives it the same data shape as the other two methods.

use serde::{Deserialize, Serialize};

use super::cipher;
use super::keys::{DeviceKeyMaterial, MasterKey, RecoveryKeyMaterial, VaultKey};
use crate::error::CryptoError;

const WRAP_AAD: &[u8] = b"passaway.vault_key.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DevicePlatform {
    Android,
    Windows,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WrapMethod {
    MasterPassword,
    RecoveryKey,
    DeviceKeystore(DevicePlatform),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappedVaultKey {
    pub method: WrapMethod,
    #[serde(with = "crate::serde_b64")]
    pub nonce: Vec<u8>,
    #[serde(with = "crate::serde_b64")]
    pub wrapped_bytes: Vec<u8>,
}

fn wrap_with(key: &[u8; 32], vault_key: &VaultKey, method: WrapMethod) -> Result<WrappedVaultKey, CryptoError> {
    let blob = cipher::encrypt(key, vault_key.expose(), WRAP_AAD)?;
    Ok(WrappedVaultKey {
        method,
        nonce: blob.nonce,
        wrapped_bytes: blob.ciphertext,
    })
}

fn unwrap_with(key: &[u8; 32], wrapped: &WrappedVaultKey) -> Result<VaultKey, CryptoError> {
    let plaintext = cipher::decrypt(key, &wrapped.nonce, &wrapped.wrapped_bytes, WRAP_AAD)?;
    let bytes: [u8; 32] = plaintext.try_into().map_err(|_| CryptoError::InvalidLength)?;
    Ok(VaultKey::new(bytes))
}

pub fn wrap_with_master_key(master_key: &MasterKey, vault_key: &VaultKey) -> Result<WrappedVaultKey, CryptoError> {
    wrap_with(master_key.expose(), vault_key, WrapMethod::MasterPassword)
}

pub fn unwrap_with_master_key(master_key: &MasterKey, wrapped: &WrappedVaultKey) -> Result<VaultKey, CryptoError> {
    unwrap_with(master_key.expose(), wrapped)
}

pub fn wrap_with_recovery_key(recovery_key: &RecoveryKeyMaterial, vault_key: &VaultKey) -> Result<WrappedVaultKey, CryptoError> {
    wrap_with(recovery_key.expose(), vault_key, WrapMethod::RecoveryKey)
}

pub fn unwrap_with_recovery_key(recovery_key: &RecoveryKeyMaterial, wrapped: &WrappedVaultKey) -> Result<VaultKey, CryptoError> {
    unwrap_with(recovery_key.expose(), wrapped)
}

pub fn wrap_with_device_key(
    device_key: &DeviceKeyMaterial,
    vault_key: &VaultKey,
    platform: DevicePlatform,
) -> Result<WrappedVaultKey, CryptoError> {
    wrap_with(device_key.expose(), vault_key, WrapMethod::DeviceKeystore(platform))
}

pub fn unwrap_with_device_key(device_key: &DeviceKeyMaterial, wrapped: &WrappedVaultKey) -> Result<VaultKey, CryptoError> {
    unwrap_with(device_key.expose(), wrapped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_password_round_trip() {
        let master = MasterKey::new([1u8; 32]);
        let vault_key = VaultKey::new([2u8; 32]);
        let wrapped = wrap_with_master_key(&master, &vault_key).unwrap();
        assert_eq!(wrapped.method, WrapMethod::MasterPassword);
        let unwrapped = unwrap_with_master_key(&master, &wrapped).unwrap();
        assert_eq!(unwrapped.expose(), vault_key.expose());
    }

    #[test]
    fn recovery_key_round_trip() {
        let recovery = RecoveryKeyMaterial::new([3u8; 32]);
        let vault_key = VaultKey::new([4u8; 32]);
        let wrapped = wrap_with_recovery_key(&recovery, &vault_key).unwrap();
        let unwrapped = unwrap_with_recovery_key(&recovery, &wrapped).unwrap();
        assert_eq!(unwrapped.expose(), vault_key.expose());
    }

    #[test]
    fn device_keystore_round_trip_both_platforms() {
        for platform in [DevicePlatform::Android, DevicePlatform::Windows] {
            let device_key = DeviceKeyMaterial::new([5u8; 32]);
            let vault_key = VaultKey::new([6u8; 32]);
            let wrapped = wrap_with_device_key(&device_key, &vault_key, platform).unwrap();
            assert_eq!(wrapped.method, WrapMethod::DeviceKeystore(platform));
            let unwrapped = unwrap_with_device_key(&device_key, &wrapped).unwrap();
            assert_eq!(unwrapped.expose(), vault_key.expose());
        }
    }

    #[test]
    fn wrong_unlock_method_cannot_unwrap() {
        let master = MasterKey::new([9u8; 32]);
        let vault_key = VaultKey::new([8u8; 32]);
        let wrapped = wrap_with_master_key(&master, &vault_key).unwrap();

        let wrong_recovery = RecoveryKeyMaterial::new([7u8; 32]);
        assert!(unwrap_with_recovery_key(&wrong_recovery, &wrapped).is_err());
    }

    #[test]
    fn same_vault_key_independently_wrapped_two_ways() {
        let vault_key = VaultKey::new([42u8; 32]);
        let master = MasterKey::new([1u8; 32]);
        let recovery = RecoveryKeyMaterial::new([2u8; 32]);

        let wrapped_master = wrap_with_master_key(&master, &vault_key).unwrap();
        let wrapped_recovery = wrap_with_recovery_key(&recovery, &vault_key).unwrap();

        let via_master = unwrap_with_master_key(&master, &wrapped_master).unwrap();
        let via_recovery = unwrap_with_recovery_key(&recovery, &wrapped_recovery).unwrap();
        assert_eq!(via_master.expose(), via_recovery.expose());
    }
}
