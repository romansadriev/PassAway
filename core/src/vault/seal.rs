//! Bridges the plaintext model (`VaultRecord`) and its encrypted,
//! syncable/storable form (`SealedItem`): JSON-serialize -> pad -> encrypt,
//! and back. The item id is used as AAD, binding each ciphertext to its
//! record so a malicious or buggy server can't relabel one item's
//! ciphertext under a different id without detection.

use crate::crypto::{cipher, padding, VaultKey};
use crate::error::CryptoError;
use crate::vault::model::{SealedItem, VaultItem, VaultRecord};

pub fn seal_item(vault_key: &VaultKey, record: &VaultRecord) -> Result<SealedItem, CryptoError> {
    let (nonce, ciphertext) = match &record.item {
        Some(item) => {
            let json = serde_json::to_vec(item)?;
            let padded = padding::pad(&json);
            let blob = cipher::encrypt(vault_key.expose(), &padded, record.id.as_bytes())?;
            (blob.nonce, blob.ciphertext)
        }
        None => (Vec::new(), Vec::new()),
    };

    Ok(SealedItem {
        id: record.id,
        revision: record.revision,
        deleted: record.deleted,
        updated_at: record.updated_at,
        nonce,
        ciphertext,
    })
}

pub fn unseal_item(vault_key: &VaultKey, sealed: &SealedItem) -> Result<VaultRecord, CryptoError> {
    let item: Option<VaultItem> = if sealed.deleted {
        None
    } else {
        let padded = cipher::decrypt(vault_key.expose(), &sealed.nonce, &sealed.ciphertext, sealed.id.as_bytes())?;
        let json = padding::unpad(&padded)?;
        Some(serde_json::from_slice(&json)?)
    };

    Ok(VaultRecord {
        id: sealed.id,
        revision: sealed.revision,
        deleted: sealed.deleted,
        updated_at: sealed.updated_at,
        item,
    })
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

    #[test]
    fn round_trip() {
        let key = VaultKey::new([1u8; 32]);
        let record = VaultRecord::new(sample_login());
        let sealed = seal_item(&key, &record).unwrap();
        let unsealed = unseal_item(&key, &sealed).unwrap();
        assert_eq!(unsealed, record);
    }

    #[test]
    fn tombstone_has_no_ciphertext_and_unseals_to_no_item() {
        let key = VaultKey::new([1u8; 32]);
        let record = VaultRecord::new(sample_login()).tombstoned();
        let sealed = seal_item(&key, &record).unwrap();
        assert!(sealed.ciphertext.is_empty());
        let unsealed = unseal_item(&key, &sealed).unwrap();
        assert!(unsealed.item.is_none());
        assert!(unsealed.deleted);
    }

    #[test]
    fn wrong_vault_key_fails_to_unseal() {
        let key_a = VaultKey::new([1u8; 32]);
        let key_b = VaultKey::new([2u8; 32]);
        let record = VaultRecord::new(sample_login());
        let sealed = seal_item(&key_a, &record).unwrap();
        assert!(unseal_item(&key_b, &sealed).is_err());
    }

    #[test]
    fn swapping_ciphertext_between_items_is_detected() {
        let key = VaultKey::new([1u8; 32]);
        let record_a = VaultRecord::new(sample_login());
        let record_b = VaultRecord::new(sample_login());
        let mut sealed_a = seal_item(&key, &record_a).unwrap();
        let sealed_b = seal_item(&key, &record_b).unwrap();

        // Attacker relabels item B's ciphertext as if it belonged to item A.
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
        let login = VaultRecord::new(sample_login());
        let sealed_totp = seal_item(&key, &totp).unwrap();
        let sealed_login = seal_item(&key, &login).unwrap();
        assert_eq!(sealed_totp.ciphertext.len(), sealed_login.ciphertext.len());
    }
}
