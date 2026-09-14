//! Platform-agnostic core: crypto, vault model, local storage. Shared by
//! the Android (via `core-ffi`/UniFFI), Windows desktop (Tauri, linked
//! directly) and Chrome extension (via `core-wasm`/wasm-bindgen) targets.
//! See `/ТЗ.md` at the repo root for the full architecture and threat model.

pub mod crypto;
pub mod error;
pub mod generator;
pub mod recovery;
pub mod vault;

pub use error::{CryptoError, StoreError};
