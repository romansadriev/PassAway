//! Platform-agnostic core: crypto, vault model, local storage. Shared by
//! the Android (via `core-ffi`/UniFFI), Windows desktop (Tauri, linked
//! directly) and Chrome extension (via `core-wasm`/wasm-bindgen) targets.
//! See `/ТЗ.md` at the repo root for the full architecture and threat model.

pub mod app;
pub mod autofill;
pub mod clock;
pub mod crypto;
pub mod error;
pub mod generator;
pub mod import;
pub mod passkey;
pub mod recovery;
pub(crate) mod serde_b64;
pub mod sync;
pub mod totp;
pub mod vault;

pub use error::{CryptoError, StoreError};
