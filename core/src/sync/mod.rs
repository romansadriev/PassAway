//! Phase 2 sync: every client talks to Firestore directly (no custom
//! backend, ТЗ.md section B), authenticated with Firebase Auth.
//!
//! The whole protocol lives here, once, shared by all three clients:
//!
//! - [`firestore`] — the Firestore REST document encoding and a
//!   [`Remote`] implementation over it;
//! - [`auth`] — Firebase Auth REST (Google sign-in exchange, token refresh);
//! - [`engine`] — reconciliation: pull, conflict detection, push with
//!   optimistic-concurrency preconditions.
//!
//! Network I/O is abstracted behind [`HttpTransport`] so the same async code
//! runs natively (blocking `ureq`, desktop and Android) and in the browser
//! extension (`fetch`, via `core-wasm`).
//!
//! The server only ever sees `SealedItem` ciphertext and the wrapped
//! `VaultKey`s. Nothing derived from the master password is sent.

pub mod auth;
pub mod engine;
pub mod firestore;
#[cfg(feature = "native-http")]
pub mod http_native;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{CryptoError, StoreError};
use crate::vault::{SealedItem, VaultMeta};

pub use engine::{sync_items, sync_meta, MetaSyncOutcome};
pub use firestore::{FirebaseConfig, FirestoreRemote};

#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("network error: {0}")]
    Network(String),
    #[error("not signed in, or the sign-in expired — sign in again")]
    Unauthenticated,
    #[error("server error {status}: {message}")]
    Server { status: u16, message: String },
    #[error("unexpected server response: {0}")]
    Protocol(String),
    #[error("the account's vault metadata failed authentication and was not applied")]
    MetaAuthentication,
    #[error("the account already holds a different vault")]
    DifferentVault { remote_vault_id: String },
    #[error("sync kept conflicting with concurrent changes; try again")]
    TooManyRetries,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

pub struct HttpRequest {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

/// Minimal HTTP client abstraction. Implementations must return non-2xx
/// responses as `Ok` (status codes carry protocol meaning here); `Err` is
/// for transport failures only.
#[allow(async_fn_in_trait)]
pub trait HttpTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Precondition {
    /// Create: fails if the document already exists.
    MustNotExist,
    /// Update: fails unless the document is still at this `updateTime`
    /// (compare-and-swap against the version we last saw).
    UpdateTime(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitOutcome {
    Committed { update_time: String },
    /// Precondition failed or the security rules rejected the revision —
    /// someone else wrote first. The next pull resolves it.
    Rejected,
}

#[derive(Debug, Clone)]
pub struct RemoteItem {
    pub sealed: SealedItem,
    pub update_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteMeta {
    pub meta: VaultMeta,
    pub revision: u64,
    pub update_time: String,
}

/// The server side of sync, as the engine sees it.
#[allow(async_fn_in_trait)]
pub trait Remote {
    async fn list_items(&self) -> Result<Vec<RemoteItem>, SyncError>;
    async fn commit_item(&self, item: &SealedItem, precondition: &Precondition) -> Result<CommitOutcome, SyncError>;
    async fn get_meta(&self) -> Result<Option<RemoteMeta>, SyncError>;
    async fn commit_meta(&self, meta: &VaultMeta, revision: u64, precondition: &Precondition) -> Result<CommitOutcome, SyncError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictKind {
    /// Both sides edited: the remote version keeps the id, the local edit is
    /// preserved as a new "(conflict copy)" item.
    BothEdited,
    /// Edited here, deleted elsewhere: the local edit is preserved as a copy.
    EditedLocallyDeletedRemotely,
    /// Deleted here, edited elsewhere: the remote edit wins, item restored.
    DeletedLocallyEditedRemotely,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictInfo {
    pub item_id: Uuid,
    pub copy_id: Option<Uuid>,
    pub kind: ConflictKind,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncReport {
    pub pulled: usize,
    pub pushed: usize,
    pub conflicts: Vec<ConflictInfo>,
    /// Remote documents that failed authentication under our vault key
    /// (corrupted, or written by something that doesn't hold the key) and
    /// were therefore ignored instead of overwriting local data.
    pub rejected_remote: usize,
}
