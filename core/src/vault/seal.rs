//! Bridges the plaintext model (`VaultRecord`) and its encrypted,
//! syncable/storable form (`SealedItem`): JSON-serialize -> pad -> encrypt,
//! and back.
//!
//! AAD (format v3) binds each ciphertext to its item id, its deleted flag
//! *and its revision*; tombstones carry an authenticated empty payload.
//! Anyone with write access to the account (e.g. a compromised Google
//! account) therefore cannot:
//! - relabel one item's ciphertext under another id;
//! - forge a "deleted" marker that wipes an item on every device;
//! - replay an older version of an item (say, a previous password) as a
//!   newer revision — the old ciphertext only authenticates at its old
//!   revision, and the sync engine never moves an item backwards.
//!
//! Older formats (v1: AAD = id; v2: id + deleted) are still readable for data
//! already on this device via [`unseal_item`]; [`upgrade_legacy_items`]
//! re-seals them as v3. Remote data is only ever accepted through
//! [`unseal_item_strict`], which accepts v3 alone.

use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{cipher, padding, VaultKey};
use crate::error::{CryptoError, StoreError};
use crate::vault::model::{SealedItem, VaultItem, VaultRecord};
use crate::vault::store::ItemStore;

const AAD_V2_PREFIX: &[u8] = b"passaway.item.v2";
const AAD_V3_PREFIX: &[u8] = b"passaway.item.v3";

fn aad_v2(id: &Uuid, deleted: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_V2_PREFIX.len() + 17);
    aad.extend_from_slice(AAD_V2_PREFIX);
    aad.extend_from_slice(id.as_bytes());
    aad.push(deleted as u8);
    aad
}

fn aad_v3(id: &Uuid, deleted: bool, revision: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_V3_PREFIX.len() + 25);
    aad.extend_from_slice(AAD_V3_PREFIX);
    aad.extend_from_slice(id.as_bytes());
    aad.push(deleted as u8);
    aad.extend_from_slice(&revision.to_be_bytes());
    aad
}

pub fn seal_item(vault_key: &VaultKey, record: &VaultRecord) -> Result<SealedItem, CryptoError> {
    let plaintext = Zeroizing::new(match (&record.item, record.deleted) {
        (Some(item), false) => serde_json::to_vec(item)?,
        (None, true) => Vec::new(),
        _ => return Err(CryptoError::Encrypt),
    });
    let padded = Zeroizing::new(padding::pad(&plaintext));
    let blob = cipher::encrypt(vault_key.expose(), &padded, &aad_v3(&record.id, record.deleted, record.revision))?;

    Ok(SealedItem {
        id: record.id,
        revision: record.revision,
        deleted: record.deleted,
        updated_at: record.updated_at,
        nonce: blob.nonce,
        ciphertext: blob.ciphertext,
    })
}

fn record_from(sealed: &SealedItem, item: Option<VaultItem>) -> VaultRecord {
    VaultRecord {
        id: sealed.id,
        revision: sealed.revision,
        deleted: sealed.deleted,
        updated_at: sealed.updated_at,
        item,
    }
}

fn open(vault_key: &VaultKey, sealed: &SealedItem, aad: &[u8]) -> Result<VaultRecord, CryptoError> {
    let padded = Zeroizing::new(cipher::decrypt(vault_key.expose(), &sealed.nonce, &sealed.ciphertext, aad)?);
    let plaintext = Zeroizing::new(padding::unpad(&padded)?);
    let item = if sealed.deleted {
        if !plaintext.is_empty() {
            return Err(CryptoError::Decrypt);
        }
        None
    } else {
        Some(serde_json::from_slice(&plaintext)?)
    };
    Ok(record_from(sealed, item))
}

/// Accepts only v3 ciphertext. Use for anything that came from the network.
pub fn unseal_item_strict(vault_key: &VaultKey, sealed: &SealedItem) -> Result<VaultRecord, CryptoError> {
    open(vault_key, sealed, &aad_v3(&sealed.id, sealed.deleted, sealed.revision))
}

/// v3, falling back to the legacy v2/v1 formats for data already on this device.
pub fn unseal_item(vault_key: &VaultKey, sealed: &SealedItem) -> Result<VaultRecord, CryptoError> {
    let strict_error = match unseal_item_strict(vault_key, sealed) {
        Ok(record) => return Ok(record),
        Err(e) => e,
    };
    if let Ok(record) = open(vault_key, sealed, &aad_v2(&sealed.id, sealed.deleted)) {
        return Ok(record);
    }
    if sealed.deleted {
        // v1 tombstones had no ciphertext at all.
        if sealed.nonce.is_empty() && sealed.ciphertext.is_empty() {
            return Ok(record_from(sealed, None));
        }
        return Err(strict_error);
    }
    open(vault_key, sealed, sealed.id.as_bytes()).map_err(|_| strict_error)
}

/// Re-seals every legacy (v1/v2) item in `store` as v3, preserving revision,
/// timestamps and sync state. Returns how many items were upgraded.
pub fn upgrade_legacy_items<S: ItemStore + ?Sized>(store: &S, vault_key: &VaultKey) -> Result<usize, StoreError> {
    let mut upgraded = 0;
    for stored in store.list_all_with_state()? {
        if unseal_item_strict(vault_key, &stored.sealed).is_ok() {
            continue;
        }
        let record = unseal_item(vault_key, &stored.sealed)?;
        store.replace_sealed(&seal_item(vault_key, &record)?)?;
        upgraded += 1;
    }
    Ok(upgraded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_login() -> VaultItem {
        VaultItem::Login {
            title: "GitHub".into(),
            username: "roman".into(),
            password: "hunter2".into(),
            url: Some("https://github.com".into()),
            totp_secret: None,
            notes: None,
        }
    }

    /// Legacy formats, kept here only to test compatibility.
    fn seal_legacy(vault_key: &VaultKey, record: &VaultRecord, version: u8) -> SealedItem {
        let (nonce, ciphertext) = match (&record.item, version) {
            (None, 1) => (Vec::new(), Vec::new()),
            (item, _) => {
                let json = item.as_ref().map(|i| serde_json::to_vec(i).unwrap()).unwrap_or_default();
                let aad = if version == 1 { record.id.as_bytes().to_vec() } else { aad_v2(&record.id, record.deleted) };
                let blob = cipher::encrypt(vault_key.expose(), &padding::pad(&json), &aad).unwrap();
                (blob.nonce, blob.ciphertext)
            }
        };
        SealedItem {
            id: record.id,
            revision: record.revision,
            deleted: record.deleted,
            updated_at: record.updated_at,
            nonce,
            ciphertext,
        }
    }

    #[test]
    fn round_trip() {
        let key = VaultKey::new([1u8; 32]);
        let record = VaultRecord::new(sample_login());
        let sealed = seal_item(&key, &record).unwrap();
        assert_eq!(unseal_item_strict(&key, &sealed).unwrap(), record);
        assert_eq!(unseal_item(&key, &sealed).unwrap(), record);
    }

    #[test]
    fn tombstones_are_authenticated() {
        let key = VaultKey::new([1u8; 32]);
        let record = VaultRecord::new(sample_login()).tombstoned();
        let sealed = seal_item(&key, &record).unwrap();
        assert!(!sealed.ciphertext.is_empty());
        let unsealed = unseal_item_strict(&key, &sealed).unwrap();
        assert!(unsealed.item.is_none() && unsealed.deleted);
        // A tombstone is the same size as a small item: deletions don't stand out.
        assert_eq!(sealed.ciphertext.len(), seal_item(&key, &VaultRecord::new(sample_login())).unwrap().ciphertext.len());
    }

    #[test]
    fn forged_deletion_is_rejected() {
        let key = VaultKey::new([1u8; 32]);
        let mut sealed = seal_item(&key, &VaultRecord::new(sample_login())).unwrap();
        sealed.deleted = true;
        assert!(unseal_item_strict(&key, &sealed).is_err());
        assert!(unseal_item(&key, &sealed).is_err());
        sealed.nonce.clear();
        sealed.ciphertext.clear();
        assert!(unseal_item_strict(&key, &sealed).is_err());
    }

    #[test]
    fn resurrecting_a_tombstone_is_rejected() {
        let key = VaultKey::new([1u8; 32]);
        let mut sealed = seal_item(&key, &VaultRecord::new(sample_login()).tombstoned()).unwrap();
        sealed.deleted = false;
        assert!(unseal_item(&key, &sealed).is_err());
    }

    #[test]
    fn replaying_ciphertext_at_another_revision_is_rejected() {
        let key = VaultKey::new([1u8; 32]);
        let old = seal_item(&key, &VaultRecord::new(sample_login())).unwrap();
        let mut replay = old.clone();
        replay.revision = old.revision + 5;
        assert!(unseal_item_strict(&key, &replay).is_err());
        assert!(unseal_item(&key, &replay).is_err());
    }

    #[test]
    fn wrong_vault_key_fails_to_unseal() {
        let record = VaultRecord::new(sample_login());
        let sealed = seal_item(&VaultKey::new([1u8; 32]), &record).unwrap();
        assert!(unseal_item(&VaultKey::new([2u8; 32]), &sealed).is_err());
    }

    #[test]
    fn swapping_ciphertext_between_items_is_detected() {
        let key = VaultKey::new([1u8; 32]);
        let mut sealed_a = seal_item(&key, &VaultRecord::new(sample_login())).unwrap();
        let sealed_b = seal_item(&key, &VaultRecord::new(sample_login())).unwrap();
        sealed_a.nonce = sealed_b.nonce;
        sealed_a.ciphertext = sealed_b.ciphertext;
        assert!(unseal_item(&key, &sealed_a).is_err());
    }

    #[test]
    fn different_item_types_seal_to_the_same_size_bucket() {
        let key = VaultKey::new([1u8; 32]);
        let totp = VaultRecord::new(VaultItem::Login {
            title: "x".into(),
            username: "y".into(),
            password: "z".into(),
            url: None,
            totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
            notes: None,
        });
        let sealed_totp = seal_item(&key, &totp).unwrap();
        let sealed_login = seal_item(&key, &VaultRecord::new(sample_login())).unwrap();
        assert_eq!(sealed_totp.ciphertext.len(), sealed_login.ciphertext.len());
    }

    #[test]
    fn legacy_items_still_open_and_upgrade_in_place() {
        use crate::vault::MemoryStore;
        let key = VaultKey::new([3u8; 32]);
        let v1_live = VaultRecord::new(sample_login());
        let v1_dead = VaultRecord::new(sample_login()).tombstoned();
        let v2_live = VaultRecord::new(sample_login());
        let legacy = [seal_legacy(&key, &v1_live, 1), seal_legacy(&key, &v1_dead, 1), seal_legacy(&key, &v2_live, 2)];

        assert_eq!(unseal_item(&key, &legacy[0]).unwrap(), v1_live);
        assert!(unseal_item(&key, &legacy[1]).unwrap().deleted);
        assert_eq!(unseal_item(&key, &legacy[2]).unwrap(), v2_live);
        assert!(legacy.iter().all(|s| unseal_item_strict(&key, s).is_err()));

        let store = MemoryStore::new();
        for sealed in &legacy {
            store.save_local(sealed).unwrap();
        }
        assert_eq!(upgrade_legacy_items(&store, &key).unwrap(), 3);
        assert_eq!(upgrade_legacy_items(&store, &key).unwrap(), 0);
        let upgraded = store.get(v2_live.id).unwrap().unwrap();
        assert_eq!(unseal_item_strict(&key, &upgraded).unwrap(), v2_live);
        assert!(store.get_with_state(v1_live.id).unwrap().unwrap().sync.dirty);
    }
}
