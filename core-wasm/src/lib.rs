//! Browser-extension bindings over `passaway-core` (ТЗ.md Phase 4).
//!
//! Everything crosses the JS boundary as JSON strings (or `Uint8Array` for
//! the session key), keeping the TypeScript side a thin typed wrapper. The
//! extension's background service worker owns the single [`WasmVault`] and
//! serializes calls to it.
//!
//! Randomness: `passaway-core` binds `getrandom` (0.2 and 0.3) to
//! `crypto.getRandomValues` for this target; `tests/web.rs` verifies that
//! keys and nonces really come out random in a JS runtime.

use std::cell::RefCell;
use std::rc::Rc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use js_sys::{Function, Promise};
use passaway_core::crypto::cipher;
use serde::Serialize;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::{future_to_promise, JsFuture};

use passaway_core::app::{ItemInput, Vault};
use passaway_core::crypto::{KdfProfile, VaultKey};
use passaway_core::generator::{self, PasswordPolicy};
use passaway_core::sync::auth::{self, AuthSession, GoogleCredential};
use passaway_core::sync::{FirebaseConfig, FirestoreRemote, HttpRequest, HttpResponse, HttpTransport, Remote, RemoteMeta};
use passaway_core::vault::{MemoryStore, VaultMeta};

const LOCAL_SECRET_AAD: &[u8] = b"passaway.extension.local-secret.v1";

fn js_error(error: impl std::fmt::Display) -> JsError {
    JsError::new(&error.to_string())
}

fn to_json<T: Serialize>(value: &T) -> Result<String, JsError> {
    serde_json::to_string(value).map_err(js_error)
}

fn parse<T: for<'de> serde::Deserialize<'de>>(json: &str, what: &str) -> Result<T, JsError> {
    serde_json::from_str(json).map_err(|e| JsError::new(&format!("invalid {what}: {e}")))
}

fn load_store(store_json: Option<String>) -> Result<MemoryStore, JsError> {
    match store_json.filter(|s| !s.is_empty()) {
        Some(json) => MemoryStore::from_json(&json).map_err(js_error),
        None => Ok(MemoryStore::new()),
    }
}

/// HTTP through a JS callback: `fetch(method, url, requestJson) =>
/// Promise<responseJson>` where `requestJson = {headers, body}` and
/// `responseJson = {status, body}`. The extension implements it with
/// `fetch()`; tests can stub it.
struct JsTransport {
    fetch: Function,
}

impl HttpTransport for JsTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, String> {
        let headers: serde_json::Map<String, serde_json::Value> = request
            .headers
            .into_iter()
            .map(|(k, v)| (k, serde_json::Value::String(v)))
            .collect();
        let payload = serde_json::json!({ "headers": headers, "body": request.body }).to_string();
        let returned = self
            .fetch
            .call3(&JsValue::NULL, &JsValue::from_str(request.method), &JsValue::from_str(&request.url), &JsValue::from_str(&payload))
            .map_err(|e| format!("fetch callback threw: {e:?}"))?;
        let resolved = JsFuture::from(Promise::resolve(&returned))
            .await
            .map_err(|e| format!("network request failed: {}", e.as_string().unwrap_or_else(|| format!("{e:?}"))))?;
        let text = resolved.as_string().ok_or("fetch callback must resolve to a JSON string")?;
        let parsed: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        Ok(HttpResponse {
            status: parsed["status"].as_u64().ok_or("response is missing status")? as u16,
            body: parsed["body"].as_str().unwrap_or_default().to_string(),
        })
    }
}

#[wasm_bindgen]
pub struct WasmVault {
    inner: Rc<RefCell<Vault<MemoryStore>>>,
    recovery_words: RefCell<Option<String>>,
}

impl WasmVault {
    fn wrap(vault: Vault<MemoryStore>) -> Self {
        Self {
            inner: Rc::new(RefCell::new(vault)),
            recovery_words: RefCell::new(None),
        }
    }

    fn with<T>(&self, f: impl FnOnce(&Vault<MemoryStore>) -> Result<T, passaway_core::app::AppError>) -> Result<T, JsError> {
        let vault = self.inner.try_borrow().map_err(|_| JsError::new("vault is busy syncing; retry"))?;
        f(&vault).map_err(js_error)
    }
}

#[wasm_bindgen]
impl WasmVault {
    /// Creates a new vault. Call `takeRecoveryWords()` once, show them, and
    /// persist `metaJson()` + `storeJson()`.
    pub fn create(password: &str, weak_kdf: bool) -> Result<WasmVault, JsError> {
        let profile = if weak_kdf { KdfProfile::Weak } else { KdfProfile::Standard };
        let (vault, words) = Vault::create(password, profile, MemoryStore::new()).map_err(js_error)?;
        let wrapped = Self::wrap(vault);
        *wrapped.recovery_words.borrow_mut() = Some(words);
        Ok(wrapped)
    }

    pub fn unlock(meta_json: &str, store_json: Option<String>, password: &str) -> Result<WasmVault, JsError> {
        let meta: VaultMeta = parse(meta_json, "vault meta")?;
        Ok(Self::wrap(Vault::unlock(meta, password, load_store(store_json)?).map_err(js_error)?))
    }

    /// Re-opens an already unlocked vault after the MV3 service worker was
    /// restarted, using the key kept in `chrome.storage.session` (memory
    /// only, cleared when the browser closes).
    #[wasm_bindgen(js_name = unlockWithSessionKey)]
    pub fn unlock_with_session_key(meta_json: &str, store_json: Option<String>, key: &[u8]) -> Result<WasmVault, JsError> {
        let meta: VaultMeta = parse(meta_json, "vault meta")?;
        let bytes: [u8; 32] = key.try_into().map_err(|_| JsError::new("session key must be 32 bytes"))?;
        Ok(Self::wrap(Vault::unlock_with_key(meta, VaultKey::new(bytes), load_store(store_json)?)))
    }

    pub fn recover(meta_json: &str, store_json: Option<String>, words: &str, new_password: &str) -> Result<WasmVault, JsError> {
        let meta: VaultMeta = parse(meta_json, "vault meta")?;
        Ok(Self::wrap(Vault::recover(meta, words, new_password, load_store(store_json)?).map_err(js_error)?))
    }

    /// Joins an existing account vault on this browser: `remote_meta_json`
    /// comes from `fetchRemoteMeta`, unlocked with the account's master
    /// password. Items arrive with the first `sync`.
    pub fn join(remote_meta_json: &str, password: &str) -> Result<WasmVault, JsError> {
        let remote: RemoteMeta = parse(remote_meta_json, "remote vault meta")?;
        let vault = Vault::unlock(remote.meta.clone(), password, MemoryStore::new()).map_err(js_error)?;
        passaway_core::sync::engine::record_adopted_meta(vault.store(), &remote).map_err(js_error)?;
        Ok(Self::wrap(vault))
    }

    #[wasm_bindgen(js_name = takeRecoveryWords)]
    pub fn take_recovery_words(&self) -> Option<String> {
        self.recovery_words.borrow_mut().take()
    }

    #[wasm_bindgen(js_name = sessionKey)]
    pub fn session_key(&self) -> Result<Vec<u8>, JsError> {
        self.with(|v| Ok(v.vault_key().expose().to_vec()))
    }

    #[wasm_bindgen(js_name = metaJson)]
    pub fn meta_json(&self) -> Result<String, JsError> {
        let vault = self.inner.try_borrow().map_err(|_| JsError::new("vault is busy"))?;
        to_json(vault.meta())
    }

    #[wasm_bindgen(js_name = storeJson)]
    pub fn store_json(&self) -> Result<String, JsError> {
        self.with(|v| Ok(v.store().to_json()))
    }

    pub fn list(&self) -> Result<String, JsError> {
        to_json(&self.with(|v| v.list())?)
    }

    /// Counts and settings for a bug report; no item contents.
    pub fn diagnostics(&self) -> Result<String, JsError> {
        to_json(&self.with(|v| v.diagnostics())?)
    }

    pub fn get(&self, id: &str) -> Result<String, JsError> {
        to_json(&self.with(|v| v.get(id))?)
    }

    pub fn add(&self, input_json: &str) -> Result<String, JsError> {
        let input: ItemInput = parse(input_json, "item")?;
        self.with(|v| v.add(input))
    }

    pub fn update(&self, id: &str, input_json: &str) -> Result<(), JsError> {
        let input: ItemInput = parse(input_json, "item")?;
        self.with(|v| v.update(id, input))
    }

    #[wasm_bindgen(js_name = deleteItem)]
    pub fn delete_item(&self, id: &str) -> Result<(), JsError> {
        self.with(|v| v.delete(id))
    }

    /// Encrypts a small extension-local secret (the Firebase refresh token)
    /// under the vault key, so nothing usable sits in `chrome.storage.local`
    /// while the vault is locked.
    #[wasm_bindgen(js_name = sealLocalSecret)]
    pub fn seal_local_secret(&self, plaintext: &str) -> Result<String, JsError> {
        let vault = self.inner.try_borrow().map_err(|_| JsError::new("vault is busy"))?;
        let blob = cipher::encrypt(vault.vault_key().expose(), plaintext.as_bytes(), LOCAL_SECRET_AAD).map_err(js_error)?;
        let mut bytes = blob.nonce;
        bytes.extend_from_slice(&blob.ciphertext);
        Ok(STANDARD.encode(bytes))
    }

    #[wasm_bindgen(js_name = openLocalSecret)]
    pub fn open_local_secret(&self, sealed: &str) -> Result<String, JsError> {
        let vault = self.inner.try_borrow().map_err(|_| JsError::new("vault is busy"))?;
        let bytes = STANDARD.decode(sealed).map_err(js_error)?;
        if bytes.len() < cipher::NONCE_LEN {
            return Err(JsError::new("sealed secret is corrupted"));
        }
        let (nonce, ciphertext) = bytes.split_at(cipher::NONCE_LEN);
        let plaintext = cipher::decrypt(vault.vault_key().expose(), nonce, ciphertext, LOCAL_SECRET_AAD).map_err(js_error)?;
        String::from_utf8(plaintext).map_err(js_error)
    }

    #[wasm_bindgen(js_name = matchLogins)]
    pub fn match_logins(&self, page_url: &str) -> Result<String, JsError> {
        to_json(&self.with(|v| v.match_logins(page_url))?)
    }

    pub fn totp(&self, id: &str, now_unix: f64) -> Result<String, JsError> {
        to_json(&self.with(|v| v.totp(id, now_unix as u64))?)
    }

    #[wasm_bindgen(js_name = importFile)]
    pub fn import_file(&self, content: &str) -> Result<String, JsError> {
        to_json(&self.with(|v| v.import(content))?)
    }

    #[wasm_bindgen(js_name = exportEncrypted)]
    pub fn export_encrypted(&self) -> Result<String, JsError> {
        self.with(|v| v.export_encrypted())
    }

    /// Plain-text CSV for another password manager: needs the master password
    /// again, and the caller must warn the user about the file.
    #[wasm_bindgen(js_name = exportCsv)]
    pub fn export_csv(&self, password: &str) -> Result<String, JsError> {
        self.with(|v| v.export_csv(password))
    }

    #[wasm_bindgen(js_name = importEncrypted)]
    pub fn import_encrypted(&self, json: &str, password: &str) -> Result<String, JsError> {
        to_json(&self.with(|v| v.import_encrypted(json, password))?)
    }

    /// `user_verified`: the user re-entered the master password for this
    /// request (sets the UV flag; required when the RP demands it).
    #[wasm_bindgen(js_name = passkeyRegister)]
    pub fn passkey_register(&self, options_json: &str, origin: &str, user_verified: bool) -> Result<String, JsError> {
        self.with(|v| v.passkey_register(options_json, origin, None, user_verified))
    }

    #[wasm_bindgen(js_name = verifyMasterPassword)]
    pub fn verify_master_password(&self, password: &str) -> Result<(), JsError> {
        self.with(|v| v.verify_master_password(password))
    }

    #[wasm_bindgen(js_name = passkeyCandidates)]
    pub fn passkey_candidates(&self, options_json: &str, origin: &str) -> Result<String, JsError> {
        to_json(&self.with(|v| v.passkey_candidates(options_json, origin))?)
    }

    #[wasm_bindgen(js_name = passkeyAssert)]
    pub fn passkey_assert(&self, options_json: &str, origin: &str, item_id: &str, user_verified: bool) -> Result<String, JsError> {
        self.with(|v| v.passkey_assert(options_json, origin, item_id, None, user_verified))
    }

    /// Full sync. Resolves to `SyncOutcome` JSON; when `meta_changed` is set
    /// the caller must persist `metaJson()`. Rejects with "vault is busy" if
    /// another sync is still running.
    // Holding the vault across the network awaits is deliberate: every other
    // method uses `try_borrow` and reports "busy" instead of panicking, and
    // the extension's background worker queues calls anyway.
    #[allow(clippy::await_holding_refcell_ref)]
    pub fn sync(&self, config_json: String, session_json: String, fetch: Function) -> Promise {
        let inner = self.inner.clone();
        future_to_promise(async move {
            let to_js = |e: String| JsValue::from(JsError::new(&e));
            let config: FirebaseConfig = serde_json::from_str(&config_json).map_err(|e| to_js(e.to_string()))?;
            let session: AuthSession = serde_json::from_str(&session_json).map_err(|e| to_js(e.to_string()))?;
            let transport = JsTransport { fetch };
            let remote = FirestoreRemote::new(&transport, &config, &session.uid, &session.id_token);
            let mut vault = inner.try_borrow_mut().map_err(|_| to_js("vault is busy".into()))?;
            let outcome = vault.sync(&remote).await.map_err(|e| to_js(e.to_string()))?;
            Ok(JsValue::from_str(&serde_json::to_string(&outcome).map_err(|e| to_js(e.to_string()))?))
        })
    }
}

#[wasm_bindgen(js_name = signInWithGoogleIdToken)]
pub async fn sign_in_with_google_id_token(config_json: String, id_token: String, now_unix: f64, fetch: Function) -> Result<String, JsError> {
    let config: FirebaseConfig = parse(&config_json, "Firebase config")?;
    let transport = JsTransport { fetch };
    let session = auth::sign_in_with_google(&transport, &config, GoogleCredential::IdToken(&id_token), now_unix as i64)
        .await
        .map_err(js_error)?;
    to_json(&session)
}

#[wasm_bindgen(js_name = emulatorSignIn)]
pub async fn emulator_sign_in(config_json: String, sub: String, email: String, now_unix: f64, fetch: Function) -> Result<String, JsError> {
    let config: FirebaseConfig = parse(&config_json, "Firebase config")?;
    let transport = JsTransport { fetch };
    let session = auth::emulator_fake_google_sign_in(&transport, &config, &sub, &email, now_unix as i64)
        .await
        .map_err(js_error)?;
    to_json(&session)
}

/// Returns the session unchanged, or refreshed if it's about to expire.
#[wasm_bindgen(js_name = ensureFreshSession)]
pub async fn ensure_fresh_session(config_json: String, session_json: String, now_unix: f64, fetch: Function) -> Result<String, JsError> {
    let config: FirebaseConfig = parse(&config_json, "Firebase config")?;
    let session: AuthSession = parse(&session_json, "session")?;
    let transport = JsTransport { fetch };
    let fresh = auth::ensure_fresh(&transport, &config, session, now_unix as i64).await.map_err(js_error)?;
    to_json(&fresh)
}

/// The account's vault meta, or `null` if this account has no vault yet.
#[wasm_bindgen(js_name = fetchRemoteMeta)]
pub async fn fetch_remote_meta(config_json: String, session_json: String, fetch: Function) -> Result<Option<String>, JsError> {
    let config: FirebaseConfig = parse(&config_json, "Firebase config")?;
    let session: AuthSession = parse(&session_json, "session")?;
    let transport = JsTransport { fetch };
    let remote = FirestoreRemote::new(&transport, &config, &session.uid, &session.id_token);
    match remote.get_meta().await.map_err(js_error)? {
        Some(meta) => Ok(Some(to_json(&meta)?)),
        None => Ok(None),
    }
}

#[wasm_bindgen(js_name = generatePassword)]
pub fn generate_password(length: usize, lowercase: bool, uppercase: bool, digits: bool, symbols: bool) -> Result<String, JsError> {
    if length == 0 || !(lowercase || uppercase || digits || symbols) {
        return Err(JsError::new("enable at least one character class and a positive length"));
    }
    Ok(generator::generate_password(&PasswordPolicy {
        length: length.min(256),
        lowercase,
        uppercase,
        digits,
        symbols,
    }))
}

#[wasm_bindgen(js_name = generatePassphrase)]
pub fn generate_passphrase(words: usize) -> String {
    generator::generate_passphrase(words.clamp(3, 20), "-")
}

/// Checks a WebAuthn request against the calling origin *before* any UI is
/// shown. `kind` is `"create"` or `"get"`. Returns the effective rp_id.
#[wasm_bindgen(js_name = validatePasskeyRequest)]
pub fn validate_passkey_request(kind: &str, options_json: &str, origin: &str) -> Result<String, JsError> {
    use passaway_core::app::webauthn;
    let requested = match kind {
        "create" => webauthn::parse::<webauthn::CreationOptions>(options_json).map_err(js_error)?.rp.id,
        "get" => webauthn::parse::<webauthn::RequestOptions>(options_json).map_err(js_error)?.rp_id,
        _ => return Err(JsError::new("unknown WebAuthn ceremony")),
    };
    let rp_id = match requested.filter(|id| !id.is_empty()) {
        Some(id) => id.to_ascii_lowercase(),
        None => webauthn::origin_host(origin).map_err(js_error)?,
    };
    passaway_core::passkey::validate_rp_id(origin, &rp_id).map_err(js_error)?;
    Ok(rp_id)
}

/// `true` if `page_url` may be offered a login saved for `saved_url`.
#[wasm_bindgen(js_name = urlMatches)]
pub fn url_matches(saved_url: &str, page_url: &str) -> bool {
    passaway_core::autofill::match_url(saved_url, page_url).is_some()
}
