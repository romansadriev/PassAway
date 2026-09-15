//! Plaintext vault data model. Never serialize `VaultItem`/`VaultRecord`
//! anywhere persistent or over the network directly — always go through
//! `seal_item`/`unseal_item` first. The only type that's meant to touch disk
//! or Firestore as-is is `SealedItem`.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
