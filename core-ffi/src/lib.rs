//! Android bindings over `passaway-core` (ТЗ.md Phase 3), generated with
//! UniFFI. The Kotlin app is a thin UI over [`PassAwayVault`]; all crypto,
//! matching, passkey checks and sync live in the shared core.
//!
//! Values cross the boundary as JSON strings (same DTOs as the desktop and
//! extension) to keep the generated surface small.
//!
//! On-device files (in the app's private `filesDir/vault/`):
//! - `meta.json`        — wrapped vault keys + KDF params
//! - `items.db`         — encrypted item cache (SQLite)
//! - `sync-config.json` — the Firebase project config (not secret)
//! - `account.sealed`   — Firebase session, encrypted under the vault key
//! - `account.email`    — display only

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::json;
use zeroize::{Zeroize, Zeroizing};

use passaway_core::app::{webauthn, AppError, Caller, ItemInput, Vault};
use passaway_core::clock::now_unix;
use passaway_core::crypto::{cipher, envelope, DeviceKeyMaterial, DevicePlatform, KdfProfile, WrapMethod};
use passaway_core::generator::{self, PasswordPolicy};
use passaway_core::sync::auth::{self, AuthSession, GoogleCredential};
use passaway_core::sync::http_native::UreqTransport;
use passaway_core::sync::{engine, FirebaseConfig, FirestoreRemote, Remote, RemoteMeta, SyncError};
use passaway_core::vault::{LocalStore, VaultItem, VaultMeta};

uniffi::setup_scaffolding!();

const LOCAL_SECRET_AAD: &[u8] = b"passaway.android.local-secret.v1";
const ASSET_LINKS_TTL: Duration = Duration::from_secs(300);

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiError {
    #[error("{reason}")]
    Failed { reason: String },
    #[error("wrong master password")]
    WrongPassword,
    #[error("vault is locked")]
    Locked,
    #[error("sign in again to keep syncing")]
    NeedsSignIn,
}

fn failed(error: impl std::fmt::Display) -> FfiError {
    FfiError::Failed { reason: error.to_string() }
}

impl From<AppError> for FfiError {
    fn from(error: AppError) -> Self {
        match error {
            AppError::WrongPassword => FfiError::WrongPassword,
            AppError::Sync(SyncError::Unauthenticated) => FfiError::NeedsSignIn,
            other => failed(other),
        }
    }
}

impl From<SyncError> for FfiError {
    fn from(error: SyncError) -> Self {
        match error {
            SyncError::Unauthenticated => FfiError::NeedsSignIn,
            other => failed(other),
        }
    }
}

#[derive(Default)]
struct Pending {
    auth: Option<AuthSession>,
    remote_meta: Option<RemoteMeta>,
}

#[derive(Default)]
struct SyncStatus {
    last_success_at: Option<i64>,
    last_error: Option<String>,
    needs_sign_in: bool,
    conflicts: usize,
    password_changed_elsewhere: bool,
}

#[derive(uniffi::Object)]
pub struct PassAwayVault {
    dir: PathBuf,
    vault: Mutex<Option<Vault<LocalStore>>>,
    pending: Mutex<Pending>,
    status: Mutex<SyncStatus>,
    sync_lock: Mutex<()>,
    asset_links: Mutex<HashMap<String, (Instant, String)>>,
}

type Result<T> = std::result::Result<T, FfiError>;

impl PassAwayVault {
    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn load_meta(&self) -> Option<VaultMeta> {
        serde_json::from_slice(&std::fs::read(self.path("meta.json")).ok()?).ok()
    }

    fn save_meta(&self, meta: &VaultMeta) -> Result<()> {
        write_atomically(&self.path("meta.json"), &serde_json::to_vec_pretty(meta).map_err(failed)?)
    }

    fn open_store(&self) -> Result<LocalStore> {
        LocalStore::open(&self.path("items.db")).map_err(failed)
    }

    fn config(&self) -> Option<FirebaseConfig> {
        let config: FirebaseConfig = serde_json::from_slice(&std::fs::read(self.path("sync-config.json")).ok()?).ok()?;
        config.validate().ok()?;
        Some(config)
    }

    fn require_config(&self) -> Result<FirebaseConfig> {
        self.config().ok_or_else(|| failed("Set up sync first"))
    }

    fn with_vault<T>(&self, f: impl FnOnce(&Vault<LocalStore>) -> std::result::Result<T, AppError>) -> Result<T> {
        let guard = self.vault.lock().unwrap();
        let vault = guard.as_ref().ok_or(FfiError::Locked)?;
        f(vault).map_err(FfiError::from)
    }

    fn set_vault(&self, vault: Vault<LocalStore>) -> Result<()> {
        *self.vault.lock().unwrap() = Some(vault);
        let pending_auth = self.pending.lock().unwrap().auth.take();
        if let Some(auth) = pending_auth {
            self.save_auth(auth)?;
        }
        Ok(())
    }

    fn seal(&self, plaintext: &[u8]) -> Result<String> {
        self.with_vault(|v| {
            let blob = cipher::encrypt(v.vault_key().expose(), plaintext, LOCAL_SECRET_AAD)?;
            let mut bytes = blob.nonce;
            bytes.extend_from_slice(&blob.ciphertext);
            Ok(STANDARD.encode(bytes))
        })
    }

    fn open_sealed(&self, sealed: &str) -> Result<Vec<u8>> {
        let bytes = STANDARD.decode(sealed.trim()).map_err(failed)?;
        if bytes.len() < cipher::NONCE_LEN {
            return Err(failed("sealed data is corrupted"));
        }
        let (nonce, ciphertext) = bytes.split_at(cipher::NONCE_LEN);
        self.with_vault(|v| Ok(cipher::decrypt(v.vault_key().expose(), nonce, ciphertext, LOCAL_SECRET_AAD)?))
    }

    /// The Firebase session: sealed under the vault key on disk, or held in
    /// memory only until the vault is unlocked.
    fn save_auth(&self, auth: AuthSession) -> Result<()> {
        if let Some(email) = &auth.email {
            let _ = std::fs::write(self.path("account.email"), email);
        }
        if self.vault.lock().unwrap().is_none() {
            self.pending.lock().unwrap().auth = Some(auth);
            return Ok(());
        }
        let sealed = self.seal(&serde_json::to_vec(&auth).map_err(failed)?)?;
        write_atomically(&self.path("account.sealed"), sealed.as_bytes())
    }

    fn load_auth(&self) -> Option<AuthSession> {
        if let Some(auth) = self.pending.lock().unwrap().auth.clone() {
            return Some(auth);
        }
        let sealed = std::fs::read_to_string(self.path("account.sealed")).ok()?;
        serde_json::from_slice(&self.open_sealed(&sealed).ok()?).ok()
    }

    fn connect(&self, auth: AuthSession) -> Result<String> {
        let config = self.require_config()?;
        let transport = UreqTransport::new();
        let remote = FirestoreRemote::new(&transport, &config, &auth.uid, &auth.id_token);
        let remote_meta = pollster::block_on(remote.get_meta())?;
        if let Some(email) = &auth.email {
            let _ = std::fs::write(self.path("account.email"), email);
        }
        let local_meta = self.load_meta();
        if let Some(remote_meta) = remote_meta {
            if remote_meta.meta.vault_id != local_meta.as_ref().and_then(|m| m.vault_id.clone()) {
                let next = if local_meta.is_some() { "different-vault" } else { "join" };
                let mut pending = self.pending.lock().unwrap();
                pending.auth = Some(auth);
                pending.remote_meta = Some(remote_meta);
                return Ok(next.into());
            }
        }
        self.save_auth(auth)?;
        if local_meta.is_none() {
            return Ok("create".into());
        }
        if !self.is_unlocked() {
            return Ok("unlock".into());
        }
        self.sync_now()?;
        Ok("synced".into())
    }

    fn fetch_asset_links(&self, rp_id: &str) -> Result<String> {
        passaway_core::passkey::android::validate_app_rp_id(rp_id).map_err(failed)?;
        if let Some((fetched, body)) = self.asset_links.lock().unwrap().get(rp_id) {
            if fetched.elapsed() < ASSET_LINKS_TTL {
                return Ok(body.clone());
            }
        }
        // Digital Asset Links must be served directly over HTTPS, no redirects.
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .max_redirects(0)
            .https_only(true)
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .into();
        let mut response = agent
            .get(&format!("https://{rp_id}/.well-known/assetlinks.json"))
            .call()
            .map_err(|e| failed(format!("couldn't verify the app for {rp_id}: {e}")))?;
        let body = response
            .body_mut()
            .with_config()
            .limit(1024 * 1024)
            .read_to_string()
            .map_err(failed)?;
        self.asset_links.lock().unwrap().insert(rp_id.to_string(), (Instant::now(), body.clone()));
        Ok(body)
    }

    fn app_rp_id(options_json: &str, create: bool) -> Result<String> {
        let requested = if create {
            webauthn::parse::<webauthn::CreationOptions>(options_json)?.rp.id
        } else {
            webauthn::parse::<webauthn::RequestOptions>(options_json)?.rp_id
        };
        requested
            .filter(|id| !id.is_empty())
            .map(|id| id.to_ascii_lowercase())
            .ok_or_else(|| failed("apps must specify an rpId"))
    }
}

fn hash32(bytes: Option<Vec<u8>>) -> Result<Option<[u8; 32]>> {
    bytes
        .map(|b| b.try_into().map_err(|_| failed("clientDataHash must be 32 bytes")))
        .transpose()
}

fn write_atomically(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(failed)?;
    std::fs::rename(&tmp, path).map_err(failed)
}

#[uniffi::export]
impl PassAwayVault {
    #[uniffi::constructor]
    pub fn new(data_dir: String) -> Arc<Self> {
        let dir = PathBuf::from(data_dir);
        let _ = std::fs::create_dir_all(&dir);
        Arc::new(Self {
            dir,
            vault: Mutex::new(None),
            pending: Mutex::new(Pending::default()),
            status: Mutex::new(SyncStatus::default()),
            sync_lock: Mutex::new(()),
            asset_links: Mutex::new(HashMap::new()),
        })
    }

    pub fn is_unlocked(&self) -> bool {
        self.vault.lock().unwrap().is_some()
    }

    pub fn status(&self) -> String {
        let meta = self.load_meta();
        let config = self.config();
        let pending = self.pending.lock().unwrap();
        let status = self.status.lock().unwrap();
        json!({
            "vault_exists": meta.is_some(),
            "unlocked": self.is_unlocked(),
            "device_unlock_enabled": meta.as_ref().is_some_and(|m| m.find(WrapMethod::DeviceKeystore(DevicePlatform::Android)).is_some()),
            "pending_join": pending.remote_meta.is_some() && meta.is_none(),
            "different_vault": pending.remote_meta.is_some() && meta.is_some(),
            "sync": {
                "configured": config.is_some(),
                "emulator": config.as_ref().is_some_and(|c| c.emulator_host.is_some()),
                "email": std::fs::read_to_string(self.path("account.email")).ok(),
                "signed_in": pending.auth.is_some() || self.path("account.sealed").exists(),
                "last_success_at": status.last_success_at,
                "last_error": status.last_error,
                "needs_sign_in": status.needs_sign_in,
                "conflicts": status.conflicts,
                "password_changed_elsewhere": status.password_changed_elsewhere,
            }
        })
        .to_string()
    }

    // --- lifecycle -----------------------------------------------------------

    pub fn create_vault(&self, password: String) -> Result<String> {
        let password = Zeroizing::new(password);
        if self.load_meta().is_some() {
            return Err(failed("a vault already exists on this device"));
        }
        let (vault, words) = Vault::create(&password, KdfProfile::Standard, self.open_store()?)?;
        self.save_meta(vault.meta())?;
        self.set_vault(vault)?;
        Ok(words)
    }

    pub fn unlock(&self, password: String) -> Result<()> {
        let password = Zeroizing::new(password);
        let meta = self.load_meta().ok_or_else(|| failed("no vault on this device"))?;
        let mut vault = Vault::unlock(meta, &password, self.open_store()?)?;
        if vault.meta_mut().ensure_vault_id() {
            self.save_meta(vault.meta())?;
        }
        self.set_vault(vault)
    }

    /// Unlock with the device key released by BiometricPrompt from the
    /// Android Keystore.
    pub fn unlock_with_device_key(&self, mut key: Vec<u8>) -> Result<()> {
        let meta = self.load_meta().ok_or_else(|| failed("no vault on this device"))?;
        let wrapped = meta
            .find(WrapMethod::DeviceKeystore(DevicePlatform::Android))
            .ok_or_else(|| failed("biometric unlock is not enabled"))?
            .clone();
        let bytes: std::result::Result<[u8; 32], _> = key.as_slice().try_into();
        key.zeroize();
        let device_key = DeviceKeyMaterial::new(bytes.map_err(|_| failed("invalid device key"))?);
        let vault_key = envelope::unwrap_with_device_key(&device_key, &wrapped).map_err(|_| failed("biometric unlock failed; use the master password"))?;
        let store = self.open_store()?;
        self.set_vault(Vault::unlock_with_key(meta, vault_key, store))
    }

    /// Wraps the vault key under a fresh device key and returns that key, for
    /// the app to encrypt with a biometric-bound Android Keystore key. The
    /// raw key must not be stored anywhere else.
    pub fn enable_device_unlock(&self) -> Result<Vec<u8>> {
        let mut guard = self.vault.lock().unwrap();
        let vault = guard.as_mut().ok_or(FfiError::Locked)?;
        let device_key = DeviceKeyMaterial::generate();
        let wrapped = envelope::wrap_with_device_key(&device_key, vault.vault_key(), DevicePlatform::Android).map_err(failed)?;
        vault.meta_mut().upsert(wrapped);
        self.save_meta(vault.meta())?;
        Ok(device_key.expose().to_vec())
    }

    pub fn disable_device_unlock(&self) -> Result<()> {
        let strip = |meta: &mut VaultMeta| meta.wrapped_keys.retain(|w| w.method != WrapMethod::DeviceKeystore(DevicePlatform::Android));
        let mut guard = self.vault.lock().unwrap();
        if let Some(vault) = guard.as_mut() {
            strip(vault.meta_mut());
            return self.save_meta(vault.meta());
        }
        drop(guard);
        if let Some(mut meta) = self.load_meta() {
            strip(&mut meta);
            self.save_meta(&meta)?;
        }
        Ok(())
    }

    pub fn lock(&self) {
        *self.vault.lock().unwrap() = None;
    }

    pub fn recover(&self, words: String, new_password: String) -> Result<()> {
        let (words, new_password) = (Zeroizing::new(words), Zeroizing::new(new_password));
        let meta = self.load_meta().ok_or_else(|| failed("no vault on this device"))?;
        let vault = Vault::recover(meta, words.trim(), &new_password, self.open_store()?)?;
        self.save_meta(vault.meta())?;
        self.set_vault(vault)
    }

    pub fn change_master_password(&self, current: String, new_password: String) -> Result<()> {
        let (current, new_password) = (Zeroizing::new(current), Zeroizing::new(new_password));
        let mut guard = self.vault.lock().unwrap();
        let vault = guard.as_mut().ok_or(FfiError::Locked)?;
        vault.change_master_password(&current, &new_password)?;
        self.save_meta(vault.meta())
    }

    // --- items ---------------------------------------------------------------

    pub fn list_items(&self) -> Result<String> {
        let items = self.with_vault(|v| v.list())?;
        serde_json::to_string(&items).map_err(failed)
    }

    /// Counts and settings for a bug report; no item contents.
    pub fn diagnostics(&self) -> Result<String> {
        let report = self.with_vault(|v| v.diagnostics())?;
        serde_json::to_string(&report).map_err(failed)
    }

    pub fn get_item(&self, id: String) -> Result<String> {
        let item = self.with_vault(|v| v.get(&id))?;
        serde_json::to_string(&item).map_err(failed)
    }

    pub fn add_item(&self, input_json: String) -> Result<String> {
        let input: ItemInput = serde_json::from_str(&input_json).map_err(failed)?;
        self.with_vault(|v| v.add(input))
    }

    pub fn update_item(&self, id: String, input_json: String) -> Result<()> {
        let input: ItemInput = serde_json::from_str(&input_json).map_err(failed)?;
        self.with_vault(|v| v.update(&id, input))
    }

    pub fn delete_item(&self, id: String) -> Result<()> {
        self.with_vault(|v| v.delete(&id))
    }

    pub fn totp(&self, id: String) -> Result<String> {
        let code = self.with_vault(|v| v.totp(&id, now_unix() as u64))?;
        serde_json::to_string(&code).map_err(failed)
    }

    pub fn generate_password(&self, length: u32, symbols: bool) -> String {
        generator::generate_password(&PasswordPolicy {
            length: (length as usize).clamp(8, 128),
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols,
        })
    }

    pub fn import_file(&self, content: String) -> Result<String> {
        let summary = self.with_vault(|v| v.import(&content))?;
        serde_json::to_string(&summary).map_err(failed)
    }

    pub fn export_encrypted(&self) -> Result<String> {
        self.with_vault(|v| v.export_encrypted())
    }

    /// Plain-text CSV for another password manager: needs the master password
    /// again, and the caller must warn the user about the file.
    pub fn export_csv(&self, password: String) -> Result<String> {
        let password = Zeroizing::new(password);
        self.with_vault(|v| v.export_csv(&password))
    }

    // --- autofill ------------------------------------------------------------

    /// `web_domain` must only be passed for trusted browsers (the app checks
    /// the requesting package against its allowlist first).
    /// `cert_fingerprints`: SHA-256 of the requesting app's *current* signing
    /// certificates (PackageManager `apkContentsSigners`).
    pub fn match_android(&self, package_name: String, web_domain: Option<String>, cert_fingerprints: Vec<String>) -> Result<String> {
        let matches = self.with_vault(|v| v.match_android(&package_name, web_domain.as_deref(), &cert_fingerprints))?;
        serde_json::to_string(&matches).map_err(failed)
    }

    /// The URL to save for a login captured from a native app, pinning its
    /// signing certificate(s).
    pub fn android_app_url(&self, package_name: String, cert_fingerprints: Vec<String>) -> String {
        passaway_core::autofill::android_app_url(&package_name, &cert_fingerprints)
    }

    pub fn login_credentials(&self, id: String) -> Result<String> {
        match self.with_vault(|v| v.item(&id))? {
            VaultItem::Login { username, password, .. } => Ok(json!({ "username": username, "password": password }).to_string()),
            _ => Err(failed("not a login")),
        }
    }

    // --- passkeys ------------------------------------------------------------

    pub fn passkey_register_web(&self, options_json: String, origin: String, client_data_hash: Option<Vec<u8>>, user_verified: bool) -> Result<String> {
        let hash = hash32(client_data_hash)?;
        self.with_vault(|v| v.passkey_register(&options_json, &origin, hash, user_verified))
    }

    pub fn passkey_candidates_web(&self, options_json: String, origin: String) -> Result<String> {
        let candidates = self.with_vault(|v| v.passkey_candidates(&options_json, &origin))?;
        serde_json::to_string(&candidates).map_err(failed)
    }

    pub fn passkey_assert_web(&self, options_json: String, origin: String, item_id: String, client_data_hash: Option<Vec<u8>>, user_verified: bool) -> Result<String> {
        let hash = hash32(client_data_hash)?;
        self.with_vault(|v| v.passkey_assert(&options_json, &origin, &item_id, hash, user_verified))
    }

    pub fn passkey_register_app(
        &self,
        options_json: String,
        package_name: String,
        cert_sha256: Vec<u8>,
        client_data_hash: Option<Vec<u8>>,
        user_verified: bool,
    ) -> Result<String> {
        let hash = hash32(client_data_hash)?;
        let links = self.fetch_asset_links(&Self::app_rp_id(&options_json, true)?)?;
        let caller = Caller::AndroidApp { package: &package_name, cert_sha256: &cert_sha256, asset_links_json: &links };
        self.with_vault(|v| v.passkey_register_as(&options_json, &caller, hash, user_verified))
    }

    pub fn passkey_candidates_app(&self, options_json: String, package_name: String, cert_sha256: Vec<u8>) -> Result<String> {
        let links = self.fetch_asset_links(&Self::app_rp_id(&options_json, false)?)?;
        let caller = Caller::AndroidApp { package: &package_name, cert_sha256: &cert_sha256, asset_links_json: &links };
        let candidates = self.with_vault(|v| v.passkey_candidates_as(&options_json, &caller))?;
        serde_json::to_string(&candidates).map_err(failed)
    }

    pub fn passkey_assert_app(
        &self,
        options_json: String,
        package_name: String,
        cert_sha256: Vec<u8>,
        item_id: String,
        client_data_hash: Option<Vec<u8>>,
        user_verified: bool,
    ) -> Result<String> {
        let hash = hash32(client_data_hash)?;
        let links = self.fetch_asset_links(&Self::app_rp_id(&options_json, false)?)?;
        let caller = Caller::AndroidApp { package: &package_name, cert_sha256: &cert_sha256, asset_links_json: &links };
        self.with_vault(|v| v.passkey_assert_as(&options_json, &caller, &item_id, hash, user_verified))
    }

    // --- sync ----------------------------------------------------------------

    pub fn set_sync_config(&self, config_json: String) -> Result<()> {
        let value: serde_json::Value = serde_json::from_str(config_json.trim()).map_err(|_| failed("sync settings are not valid JSON"))?;
        let text = |keys: &[&str]| keys.iter().find_map(|k| value[*k].as_str()).filter(|s| !s.is_empty()).map(str::to_string);
        let config = FirebaseConfig {
            project_id: text(&["project_id", "projectId"]).unwrap_or_default(),
            api_key: text(&["api_key", "apiKey"]).unwrap_or_default(),
            emulator_host: text(&["emulator_host", "emulatorHost"]),
            emulator_firestore_port: value["emulator_firestore_port"].as_u64().map(|p| p as u16),
            emulator_auth_port: value["emulator_auth_port"].as_u64().map(|p| p as u16),
            google_desktop_client_id: None,
            google_desktop_client_secret: None,
            google_web_client_id: text(&["google_web_client_id", "googleWebClientId"]),
        };
        config.validate().map_err(failed)?;
        write_atomically(&self.path("sync-config.json"), &serde_json::to_vec_pretty(&config).map_err(failed)?)
    }

    pub fn clear_sync_config(&self) -> Result<()> {
        for name in ["sync-config.json", "account.sealed", "account.email"] {
            let _ = std::fs::remove_file(self.path(name));
        }
        *self.pending.lock().unwrap() = Pending::default();
        Ok(())
    }

    pub fn google_web_client_id(&self) -> Option<String> {
        self.config().and_then(|c| c.google_web_client_id)
    }

    /// Returns what the app should do next: `unlock`, `join` (enter the
    /// account vault's password), `create`, `synced`, or `different-vault`.
    pub fn sign_in_with_google(&self, id_token: String) -> Result<String> {
        let config = self.require_config()?;
        let session = pollster::block_on(auth::sign_in_with_google(&UreqTransport::new(), &config, GoogleCredential::IdToken(&id_token), now_unix()))?;
        self.connect(session)
    }

    pub fn emulator_sign_in(&self, email: String) -> Result<String> {
        let config = self.require_config()?;
        let sub: String = email.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        let session = pollster::block_on(auth::emulator_fake_google_sign_in(&UreqTransport::new(), &config, &sub, &email, now_unix()))?;
        self.connect(session)
    }

    pub fn join_account_vault(&self, password: String) -> Result<()> {
        let password = Zeroizing::new(password);
        let remote = self
            .pending
            .lock()
            .unwrap()
            .remote_meta
            .clone()
            .ok_or_else(|| failed("sign in first"))?;
        let store = self.open_store()?;
        let vault = Vault::unlock(remote.meta.clone(), &password, store)?;
        engine::record_adopted_meta(vault.store(), &remote)?;
        self.save_meta(vault.meta())?;
        self.pending.lock().unwrap().remote_meta = None;
        self.set_vault(vault)?;
        self.sync_now()
    }

    /// Replaces this device's local-only vault with the account's vault.
    pub fn use_account_vault(&self) -> Result<()> {
        let _no_sync = self.sync_lock.lock().unwrap();
        self.lock();
        for name in ["meta.json", "items.db", "items.db-wal", "items.db-shm", "account.sealed"] {
            let _ = std::fs::remove_file(self.path(name));
        }
        Ok(())
    }

    pub fn sign_out(&self) -> Result<()> {
        for name in ["account.sealed", "account.email"] {
            let _ = std::fs::remove_file(self.path(name));
        }
        *self.pending.lock().unwrap() = Pending::default();
        *self.status.lock().unwrap() = SyncStatus::default();
        Ok(())
    }

    /// Syncs without holding the vault lock during network I/O (autofill
    /// requests must keep answering meanwhile).
    pub fn sync_now(&self) -> Result<()> {
        let Ok(_running) = self.sync_lock.try_lock() else {
            return Ok(());
        };
        let Some(config) = self.config() else {
            return Ok(());
        };
        let Some(auth) = self.load_auth() else {
            return Ok(());
        };
        let snapshot = {
            let guard = self.vault.lock().unwrap();
            guard.as_ref().map(|v| (v.vault_key().duplicate(), v.meta().clone()))
        };
        let Some((vault_key, meta_snapshot)) = snapshot else {
            return Err(FfiError::Locked);
        };

        let result = (|| -> std::result::Result<(), FfiError> {
            let transport = UreqTransport::new();
            let fresh = pollster::block_on(auth::ensure_fresh(&transport, &config, auth.clone(), now_unix()))?;
            if fresh != auth {
                self.save_auth(fresh.clone())?;
            }
            let mut detached = Vault::unlock_with_key(meta_snapshot.clone(), vault_key, self.open_store()?);
            let remote = FirestoreRemote::new(&transport, &config, &fresh.uid, &fresh.id_token);
            let outcome = pollster::block_on(detached.sync(&remote))?;
            if outcome.meta_changed {
                let mut guard = self.vault.lock().unwrap();
                if let Some(vault) = guard.as_mut() {
                    let unchanged = serde_json::to_string(vault.meta()).ok() == serde_json::to_string(&meta_snapshot).ok();
                    if unchanged {
                        *vault.meta_mut() = detached.meta().clone();
                        self.save_meta(detached.meta())?;
                    }
                }
            }
            let mut status = self.status.lock().unwrap();
            status.last_success_at = Some(now_unix());
            status.conflicts += outcome.report.conflicts.len();
            status.password_changed_elsewhere |= outcome.password_changed_elsewhere;
            Ok(())
        })();

        let mut status = self.status.lock().unwrap();
        match &result {
            Ok(()) => {
                status.last_error = None;
                status.needs_sign_in = false;
            }
            Err(error) => {
                status.needs_sign_in = matches!(error, FfiError::NeedsSignIn);
                status.last_error = Some(error.to_string());
            }
        }
        result
    }

    pub fn acknowledge_sync_notices(&self) {
        let mut status = self.status.lock().unwrap();
        status.conflicts = 0;
        status.password_changed_elsewhere = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_vault() -> Arc<PassAwayVault> {
        let dir = std::env::temp_dir().join(format!("passaway-ffi-{}", std::process::id() as u64 * 1000 + now_unix() as u64 % 1000));
        let _ = std::fs::remove_dir_all(&dir);
        PassAwayVault::new(dir.to_string_lossy().into_owned())
    }

    #[test]
    fn lifecycle_device_unlock_and_sealed_session() {
        let vault = temp_vault();
        assert!(matches!(vault.list_items(), Err(FfiError::Locked)));
        let words = vault.create_vault("android fennel crest 2279".into()).unwrap();
        assert_eq!(words.split(' ').count(), 12);
        let id = vault
            .add_item(r#"{"kind":"login","title":"Bank","username":"u","password":"p","url":"androidapp://com.bank.app"}"#.into())
            .unwrap();
        assert!(vault.match_android("com.bank.app".into(), None, vec![]).unwrap().contains(&id));
        assert_eq!(vault.match_android("com.evil.app".into(), None, vec![]).unwrap(), "[]");
        assert!(vault.login_credentials(id.clone()).unwrap().contains("\"password\":\"p\""));

        let device_key = vault.enable_device_unlock().unwrap();
        assert!(vault.status().contains("\"device_unlock_enabled\":true"));
        vault.lock();
        assert!(matches!(vault.unlock("nope nope nope".into()), Err(FfiError::WrongPassword)));
        assert!(vault.unlock_with_device_key(vec![0u8; 32]).is_err());
        vault.unlock_with_device_key(device_key).unwrap();
        assert!(vault.get_item(id).unwrap().contains("Bank"));

        let session = AuthSession {
            uid: "uid".into(),
            email: Some("a@b.c".into()),
            id_token: "t".into(),
            refresh_token: "secret-refresh-token".into(),
            expires_at: 0,
        };
        vault.save_auth(session.clone()).unwrap();
        let on_disk = std::fs::read_to_string(vault.path("account.sealed")).unwrap();
        assert!(!on_disk.contains("secret-refresh-token"));
        assert_eq!(vault.load_auth(), Some(session));

        vault.disable_device_unlock().unwrap();
        assert!(vault.status().contains("\"device_unlock_enabled\":false"));
        let _ = std::fs::remove_dir_all(&vault.dir);
    }
}
