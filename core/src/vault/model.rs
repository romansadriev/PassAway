//! Plaintext vault data model. Never serialize `VaultItem`/`VaultRecord`
//! anywhere persistent or over the network directly — always go through
//! `seal_item`/`unseal_item` first. The only type that's meant to touch disk
//! or Firestore as-is is `SealedItem`.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum VaultItem {
    Login {
        title: String,
        username: String,
        password: String,
        url: Option<String>,
        totp_secret: Option<String>,
        notes: Option<String>,
    },
    Note {
        title: String,
        content: String,
    },
    Card {
        title: String,
        cardholder_name: String,
        number: String,
        expiry: String,
        cvv: String,
        notes: Option<String>,
    },
    /// A synced, software (non-hardware) WebAuthn credential. `private_key`
    /// is a PKCS#8-encoded ECDSA P-256 private key (see `core::passkey`).
    Passkey {
        rp_id: String,
        #[serde(with = "crate::serde_b64")]
        user_handle: Vec<u8>,
        #[serde(with = "crate::serde_b64")]
        credential_id: Vec<u8>,
        #[serde(with = "crate::serde_b64")]
        private_key: Vec<u8>,
        username: Option<String>,
        created_at: i64,
    },
}

impl VaultItem {
    pub fn kind_name(&self) -> &'static str {
        match self {
            VaultItem::Login { .. } => "Login",
            VaultItem::Note { .. } => "Note",
            VaultItem::Card { .. } => "Card",
            VaultItem::Passkey { .. } => "Passkey",
        }
    }
}

/// Only the kind: `{:?}` in a log line, panic or error message must never
/// print a password, note, card number or key.
impl std::fmt::Debug for VaultItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct(self.kind_name()).finish_non_exhaustive()
    }
}

/// The plaintext, in-memory form of one vault entry plus its sync metadata.
/// `item: None` together with `deleted: true` is a tombstone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRecord {
    pub id: Uuid,
    pub revision: u64,
    pub deleted: bool,
    pub updated_at: i64,
    pub item: Option<VaultItem>,
}

impl VaultRecord {
    pub fn new(item: VaultItem) -> Self {
        Self {
            id: Uuid::new_v4(),
            revision: 1,
            deleted: false,
            updated_at: now_unix(),
            item: Some(item),
        }
    }

    /// The next revision of this record with new content — same id, bumped
    /// revision, matching Firestore's `revision == prev + 1` rule.
    pub fn updated(&self, item: VaultItem) -> Self {
        Self {
            id: self.id,
            revision: self.revision + 1,
            deleted: false,
            updated_at: now_unix(),
            item: Some(item),
        }
    }

    /// The next revision of this record marking it deleted.
    pub fn tombstoned(&self) -> Self {
        Self {
            id: self.id,
            revision: self.revision + 1,
            deleted: true,
            updated_at: now_unix(),
            item: None,
        }
    }
}

/// The encrypted, sync/storage form of a `VaultRecord`. This is what goes
/// into the local SQLite cache and into `/users/{uid}/items/{itemId}` in
/// Firestore. `nonce`/`ciphertext` are empty for tombstones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedItem {
    pub id: Uuid,
    pub revision: u64,
    pub deleted: bool,
    pub updated_at: i64,
    #[serde(with = "crate::serde_b64")]
    pub nonce: Vec<u8>,
    #[serde(with = "crate::serde_b64")]
    pub ciphertext: Vec<u8>,
}

fn now_unix() -> i64 {
    crate::clock::now_unix()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_never_contains_item_contents() {
        let secret = "s3cret-Value-42";
        let items = [
            VaultItem::Login {
                title: secret.into(),
                username: secret.into(),
                password: secret.into(),
                url: Some(secret.into()),
                totp_secret: Some(secret.into()),
                notes: Some(secret.into()),
            },
            VaultItem::Note { title: secret.into(), content: secret.into() },
            VaultItem::Card {
                title: secret.into(),
                cardholder_name: secret.into(),
                number: secret.into(),
                expiry: secret.into(),
                cvv: secret.into(),
                notes: Some(secret.into()),
            },
            VaultItem::Passkey {
                rp_id: secret.into(),
                user_handle: secret.as_bytes().to_vec(),
                credential_id: secret.as_bytes().to_vec(),
                private_key: secret.as_bytes().to_vec(),
                username: Some(secret.into()),
                created_at: 0,
            },
        ];
        for item in items {
            let record = VaultRecord::new(item);
            for text in [format!("{record:?}"), format!("{record:#?}")] {
                assert!(!text.contains(secret), "{text}");
                assert!(!text.contains("115, 51, 99"), "byte form leaked: {text}");
            }
        }
    }
}
