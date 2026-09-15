//! Bridges the plaintext model (`VaultRecord`) and its encrypted,
//! syncable/storable form (`SealedItem`): JSON-serialize -> pad -> encrypt,
//! and back.
//!
//! AAD (format v2) binds each ciphertext to its item id *and* its deleted
//! flag, and tombstones carry an authenticated empty payload. Together this
//! means a server (or anyone with write access to the account) can neither
//! relabel one item's ciphertext under another id, nor forge a "deleted"
//! marker that would wipe an item from every device on the next sync — both
//! require the vault key.
//!
//! Format v1 (Phase 0/1, AAD = id only, empty tombstones) is still readable
//! for local data via [`unseal_item`]; [`upgrade_legacy_items`] re-seals it as
//! v2 before anything is ever pushed. Remote data is only ever accepted
//! through [`unseal_item_strict`].

use uuid::Uuid;

use crate::crypto::{cipher, padding, VaultKey};
use crate::error::{CryptoError, StoreError};
use crate::vault::model::{SealedItem, VaultItem, VaultRecord};
use crate::vault::store::ItemStore;

const AAD_V2_PREFIX: &[u8] = b"passaway.item.v2";

fn aad_v2(id: &Uuid, deleted: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_V2_PREFIX.len() + 17);
    aad.extend_from_slice(AAD_V2_PREFIX);
    aad.extend_from_slice(id.as_bytes());
    aad.push(deleted as u8);
    aad
}

pub fn seal_item(vault_key: &VaultKey, record: &VaultRecord) -> Result<SealedItem, CryptoError> {
    let plaintext = match (&record.item, record.deleted) {
        (Some(item), false) => serde_json::to_vec(item)?,
        (None, true) => Vec::new(),
        _ => return Err(CryptoError::Encrypt),
    };
    let padded = padding::pad(&plaintext);
    let blob = cipher::encrypt(vault_key.expose(), &padded, &aad_v2(&record.id, record.deleted))?;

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

/// Accepts only v2 ciphertext. Use for anything that came from the network.
pub fn unseal_item_strict(vault_key: &VaultKey, sealed: &SealedItem) -> Result<VaultRecord, CryptoError> {
    let padded = cipher::decrypt(vault_key.expose(), &sealed.nonce, &sealed.ciphertext, &aad_v2(&sealed.id, sealed.deleted))?;
    let plaintext = padding::unpad(&padded)?;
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

/// v2, falling back to the legacy v1 format for data already on this device.
pub fn unseal_item(vault_key: &VaultKey, sealed: &SealedItem) -> Result<VaultRecord, CryptoError> {
    match unseal_item_strict(vault_key, sealed) {
        Ok(record) => Ok(record),
        Err(strict_error) => {
            if sealed.deleted {
                if sealed.nonce.is_empty() && sealed.ciphertext.is_empty() {
                    return Ok(record_from(sealed, None));
                }
                return Err(strict_error);
            }
            let padded = cipher::decrypt(vault_key.expose(), &sealed.nonce, &sealed.ciphertext, sealed.id.as_bytes())
                .map_err(|_| strict_error)?;
            let json = padding::unpad(&padded)?;
            Ok(record_from(sealed, Some(serde_json::from_slice(&json)?)))
        }
    }
}

/// Re-seals every legacy (v1) item in `store` as v2, preserving revision,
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

    /// The Phase 0/1 sealing format, kept here only to test compatibility.
    fn seal_v1(vault_key: &VaultKey, record: &VaultRecord) -> SealedItem {
        let (nonce, ciphertext) = match &record.item {
            Some(item) => {
                let padded = padding::pad(&serde_json::to_vec(item).unwrap());
                let blob = cipher::encrypt(vault_key.expose(), &padded, record.id.as_bytes()).unwrap();
                (blob.nonce, blob.ciphertext)
            }
            None => (Vec::new(), Vec::new()),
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

        // Flip the flag on real ciphertext.
        sealed.deleted = true;
        assert!(unseal_item_strict(&key, &sealed).is_err());
        assert!(unseal_item(&key, &sealed).is_err());

        // Empty "legacy-looking" tombstone: only tolerated by the lenient
        // local path, never by the strict path used for remote data.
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
    fn legacy_v1_items_still_open_and_upgrade_in_place() {
        use crate::vault::MemoryStore;
        let key = VaultKey::new([3u8; 32]);
        let live = VaultRecord::new(sample_login());
        let dead = VaultRecord::new(sample_login()).tombstoned();
        let legacy_live = seal_v1(&key, &live);
        let legacy_dead = seal_v1(&key, &dead);

        assert_eq!(unseal_item(&key, &legacy_live).unwrap(), live);
        assert!(unseal_item(&key, &legacy_dead).unwrap().deleted);
        assert!(unseal_item_strict(&key, &legacy_live).is_err());

        let store = MemoryStore::new();
        store.save_local(&legacy_live).unwrap();
        store.save_local(&legacy_dead).unwrap();
        assert_eq!(upgrade_legacy_items(&store, &key).unwrap(), 2);
        assert_eq!(upgrade_legacy_items(&store, &key).unwrap(), 0);
        let upgraded = store.get(live.id).unwrap().unwrap();
        assert_eq!(unseal_item_strict(&key, &upgraded).unwrap(), live);
        assert!(store.get_with_state(live.id).unwrap().unwrap().sync.dirty);
    }
}
