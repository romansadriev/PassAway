//! Tauri commands: the entire surface the React frontend talks to. Thin glue
//! over `passaway_core::app::Vault` — vault logic lives in the core; this file
//! only does session bookkeeping, OS integration and error mapping to strings
//! (Tauri's IPC error channel).
//!
//! Anything slow (Argon2id, network) is an `async` command running on a
//! blocking worker: synchronous Tauri commands execute on the UI thread.

use std::fmt::Display;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_opener::OpenerExt;
use zeroize::{Zeroize, Zeroizing};

use passaway_core::app::{AppError, ImportSummary, ItemDetail, ItemInput, ItemSummary, Vault};
use passaway_core::crypto::{envelope, DeviceKeyMaterial, DevicePlatform, KdfProfile, WrapMethod};
use passaway_core::generator::{self, PasswordPolicy};
use passaway_core::sync::FirebaseConfig;
use passaway_core::totp::TotpCode;
use passaway_core::vault::{ItemStore, LocalStore, VaultItem, VaultMeta};

use crate::profiles::{ProfileInfo, LOCAL_PROFILE};
use crate::state::{AppState, ArmedAutotype, Session, AUTOTYPE_ARM_WINDOW};
use crate::sync_service::{self, ConnectResult, SyncStatus};
use crate::{autotype, clipboard, dpapi};

pub type CmdResult<T> = Result<T, String>;

const MAX_IMPORT_BYTES: u64 = 50 * 1024 * 1024;
const QUICK_UNLOCK_SHARED: &str = "Quick unlock is turned off because more than one vault profile lives in this Windows account: \
     Windows (DPAPI) can't keep them apart. Use a separate Windows account per person to enable it.";
const QUICK_UNLOCK_TEST_MODE: &str = "Quick unlock is unavailable when PassAway runs with a custom data folder (PASSAWAY_DATA_DIR).";

fn err(e: impl Display) -> String {
    e.to_string()
}

async fn blocking<T, F>(app: &AppHandle, f: F) -> CmdResult<T>
where
    T: Send + 'static,
    F: FnOnce(&AppState) -> CmdResult<T> + Send + 'static,
{
    let app = app.clone();
    tauri::async_runtime::spawn_blocking(move || f(&app.state::<AppState>()))
        .await
        .map_err(err)?
}

/// Runs `f` against the unlocked vault without counting as user activity
/// (background refreshes and the TOTP countdown must not postpone auto-lock).
fn peek_vault<T>(state: &AppState, f: impl FnOnce(&Vault<LocalStore>) -> Result<T, AppError>) -> CmdResult<T> {
    let guard = state.session.lock().unwrap();
    let session = guard.as_ref().ok_or("vault is locked")?;
    f(&session.vault).map_err(err)
}

fn with_vault<T>(state: &AppState, f: impl FnOnce(&Vault<LocalStore>) -> Result<T, AppError>) -> CmdResult<T> {
    state.touch_activity();
    peek_vault(state, f)
}

fn change_vault<T>(state: &AppState, f: impl FnOnce(&Vault<LocalStore>) -> Result<T, AppError>) -> CmdResult<T> {
    let result = with_vault(state, f)?;
    state.sync.request();
    Ok(result)
}

fn open_store(state: &AppState, profile: &str) -> CmdResult<LocalStore> {
    LocalStore::open(&state.profiles.items_db_path(profile)?).map_err(err)
}

fn start_session(state: &AppState, profile: String, vault: Vault<LocalStore>) {
    *state.session.lock().unwrap() = Some(Session {
        profile,
        vault,
        autotype_selection: None,
    });
    state.touch_activity();
    state.sync.request_now();
}

// ---------------------------------------------------------------------------
// App / profiles

#[derive(Serialize)]
pub struct AppStatus {
    pub profiles: Vec<ProfileInfo>,
    pub active_profile: String,
    pub active_is_account: bool,
    pub vault_exists: bool,
    pub unlocked: bool,
    pub local_vault_exists: bool,
    pub sync_configured: bool,
    pub emulator: bool,
    pub quick_unlock_enabled: bool,
    pub quick_unlock_isolated: bool,
}

fn quick_unlock_enabled(state: &AppState, profile: &str) -> bool {
    !state.test_mode && state.profiles.quick_unlock_isolated() && state.profiles.device_key_path(profile).is_ok_and(|p| p.exists())
}

#[tauri::command]
pub fn app_status(state: State<AppState>) -> AppStatus {
    let active = state.active_profile();
    let config = sync_service::load_config(&state);
    AppStatus {
        profiles: state.profiles.list(),
        active_is_account: active != LOCAL_PROFILE,
        vault_exists: state.profiles.vault_exists(&active),
        unlocked: state.is_unlocked(),
        local_vault_exists: state.profiles.vault_exists(LOCAL_PROFILE),
        sync_configured: config.is_some(),
        emulator: config.as_ref().is_some_and(|c| c.emulator_host.is_some()),
        quick_unlock_enabled: quick_unlock_enabled(&state, &active),
        quick_unlock_isolated: state.profiles.quick_unlock_isolated(),
        active_profile: active,
    }
}

#[tauri::command]
pub fn switch_profile(id: String, state: State<AppState>) -> CmdResult<()> {
    if !state.profiles.list().iter().any(|p| p.id == id) {
        return Err("unknown profile".into());
    }
    state.switch_profile(&id)
}

// ---------------------------------------------------------------------------
// Vault lifecycle

#[tauri::command]
pub async fn init_vault(app: AppHandle, password: String) -> CmdResult<String> {
    let password = Zeroizing::new(password);
    blocking(&app, move |state| {
        let profile = state.active_profile();
        if state.profiles.vault_exists(&profile) {
            return Err("a vault already exists".into());
        }
        let (vault, words) = Vault::create(&password, KdfProfile::Standard, open_store(state, &profile)?).map_err(err)?;
        state.profiles.save_meta(&profile, vault.meta())?;
        start_session(state, profile, vault);
        Ok(words)
    })
    .await
}

#[tauri::command]
pub async fn unlock(app: AppHandle, password: String) -> CmdResult<()> {
    let password = Zeroizing::new(password);
    blocking(&app, move |state| {
        let profile = state.active_profile();
        let meta = state.profiles.load_meta(&profile)?;
        let mut vault = Vault::unlock(meta, &password, open_store(state, &profile)?).map_err(err)?;
        if vault.meta_mut().ensure_vault_id() {
            state.profiles.save_meta(&profile, vault.meta())?;
        }
        start_session(state, profile, vault);
        Ok(())
    })
    .await
}

#[tauri::command]
pub fn lock(state: State<AppState>) {
    state.lock();
}

#[tauri::command]
pub async fn recover_with_kit(app: AppHandle, mnemonic: String, new_password: String) -> CmdResult<()> {
    let (mnemonic, new_password) = (Zeroizing::new(mnemonic), Zeroizing::new(new_password));
    blocking(&app, move |state| {
        let profile = state.active_profile();
        let meta = state.profiles.load_meta(&profile)?;
        let vault = Vault::recover(meta, mnemonic.trim(), &new_password, open_store(state, &profile)?).map_err(err)?;
        state.profiles.save_meta(&profile, vault.meta())?;
        start_session(state, profile, vault);
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn change_master_password(app: AppHandle, current: String, new_password: String) -> CmdResult<()> {
    let (current, new_password) = (Zeroizing::new(current), Zeroizing::new(new_password));
    blocking(&app, move |state| {
        state.touch_activity();
        let mut guard = state.session.lock().unwrap();
        let session = guard.as_mut().ok_or("vault is locked")?;
        session.vault.change_master_password(&current, &new_password).map_err(err)?;
        state.profiles.save_meta(&session.profile, session.vault.meta())?;
        drop(guard);
        state.sync.request_now();
        Ok(())
    })
    .await
}

// ---------------------------------------------------------------------------
// Items

#[tauri::command]
pub fn list_items(state: State<AppState>) -> CmdResult<Vec<ItemSummary>> {
    peek_vault(&state, |v| v.list())
}

#[tauri::command]
pub fn get_item(id: String, state: State<AppState>) -> CmdResult<ItemDetail> {
    with_vault(&state, |v| v.get(&id))
}

#[tauri::command]
pub fn add_item(input: ItemInput, state: State<AppState>) -> CmdResult<String> {
    change_vault(&state, |v| v.add(input))
}

#[tauri::command]
pub fn update_item(id: String, input: ItemInput, state: State<AppState>) -> CmdResult<()> {
    change_vault(&state, |v| v.update(&id, input))
}

#[tauri::command]
pub fn delete_item(id: String, state: State<AppState>) -> CmdResult<()> {
    change_vault(&state, |v| v.delete(&id))
}

#[tauri::command]
pub fn totp_code(id: String, state: State<AppState>) -> CmdResult<TotpCode> {
    peek_vault(&state, |v| v.totp(&id, passaway_core::clock::now_unix() as u64))
}

#[derive(serde::Deserialize)]
pub struct GeneratePasswordInput {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
}

#[tauri::command]
pub fn generate_password_cmd(input: GeneratePasswordInput) -> CmdResult<String> {
    if input.length == 0 || !(input.lowercase || input.uppercase || input.digits || input.symbols) {
        return Err("enable at least one character type".into());
    }
    Ok(generator::generate_password(&PasswordPolicy {
        length: input.length.min(256),
        lowercase: input.lowercase,
        uppercase: input.uppercase,
        digits: input.digits,
        symbols: input.symbols,
    }))
}

#[tauri::command]
pub fn generate_passphrase_cmd(word_count: usize) -> String {
    generator::generate_passphrase(word_count.clamp(3, 20), "-")
}

#[tauri::command]
pub fn copy_to_clipboard(text: String, state: State<AppState>) -> CmdResult<()> {
    state.touch_activity();
    clipboard::copy_secret(&text)
}

#[tauri::command]
pub fn get_auto_lock_seconds(state: State<AppState>) -> u64 {
    state.auto_lock_seconds()
}

#[tauri::command]
pub fn set_auto_lock_seconds(seconds: u64, state: State<AppState>) {
    state.set_auto_lock_seconds(seconds);
}

// ---------------------------------------------------------------------------
// Windows quick unlock (DPAPI)

#[tauri::command]
pub fn enable_quick_unlock(state: State<AppState>) -> CmdResult<()> {
    if state.test_mode {
        return Err(QUICK_UNLOCK_TEST_MODE.into());
    }
    if !state.profiles.quick_unlock_isolated() {
        return Err(QUICK_UNLOCK_SHARED.into());
    }
    let mut guard = state.session.lock().unwrap();
    let session = guard.as_mut().ok_or("unlock the vault with the master password first")?;
    let device_key = DeviceKeyMaterial::generate();
    let wrapped = envelope::wrap_with_device_key(&device_key, session.vault.vault_key(), DevicePlatform::Windows).map_err(err)?;
    let protected = dpapi::protect(device_key.expose())?;
    std::fs::write(state.profiles.device_key_path(&session.profile)?, protected).map_err(err)?;
    session.vault.meta_mut().upsert(wrapped);
    state.profiles.save_meta(&session.profile, session.vault.meta())
}

#[tauri::command]
pub fn disable_quick_unlock(state: State<AppState>) -> CmdResult<()> {
    let profile = state.active_profile();
    let _ = std::fs::remove_file(state.profiles.device_key_path(&profile)?);
    let strip = |meta: &mut VaultMeta| meta.wrapped_keys.retain(|w| w.method != WrapMethod::DeviceKeystore(DevicePlatform::Windows));
    let mut guard = state.session.lock().unwrap();
    match guard.as_mut() {
        Some(session) if session.profile == profile => {
            strip(session.vault.meta_mut());
            state.profiles.save_meta(&profile, session.vault.meta())
        }
        _ if state.profiles.vault_exists(&profile) => {
            let mut meta = state.profiles.load_meta(&profile)?;
            strip(&mut meta);
            state.profiles.save_meta(&profile, &meta)
        }
        _ => Ok(()),
    }
}

#[tauri::command]
pub async fn quick_unlock(app: AppHandle) -> CmdResult<()> {
    blocking(&app, |state| {
        // A vault folder copied elsewhere (test mode) must still need the
        // master password, even though DPAPI would decrypt its device key.
        if state.test_mode {
            return Err(QUICK_UNLOCK_TEST_MODE.into());
        }
        if !state.profiles.quick_unlock_isolated() {
            return Err(QUICK_UNLOCK_SHARED.into());
        }
        let profile = state.active_profile();
        let meta = state.profiles.load_meta(&profile)?;
        let wrapped = meta
            .find(WrapMethod::DeviceKeystore(DevicePlatform::Windows))
            .ok_or("quick unlock is not enabled for this vault")?
            .clone();
        let key_path = state.profiles.device_key_path(&profile)?;
        let protected = std::fs::read(&key_path).map_err(|_| "quick unlock is not enabled on this PC")?;
        let (mut raw, legacy) = dpapi::unprotect(&protected)?;
        if legacy {
            // Written before app-specific DPAPI entropy existed: upgrade in place.
            std::fs::write(&key_path, dpapi::protect(&raw)?).map_err(err)?;
        }
        let bytes: Result<[u8; 32], _> = raw.as_slice().try_into();
        raw.zeroize();
        let device_key = DeviceKeyMaterial::new(bytes.map_err(|_| "corrupted device key")?);
        let vault_key = envelope::unwrap_with_device_key(&device_key, &wrapped).map_err(|_| "quick unlock failed; use the master password")?;
        let store = open_store(state, &profile)?;
        start_session(state, profile, Vault::unlock_with_key(meta, vault_key, store));
        Ok(())
    })
    .await
}

// ---------------------------------------------------------------------------
// Auto-type

#[tauri::command]
pub fn set_autotype_selection(id: String, state: State<AppState>) -> CmdResult<()> {
    state.touch_activity();
    let mut guard = state.session.lock().unwrap();
    let session = guard.as_mut().ok_or("vault is locked")?;
    match session.vault.item(&id).map_err(err)? {
        VaultItem::Login { username, password, .. } => {
            session.autotype_selection = Some(ArmedAutotype {
                username: Zeroizing::new(username),
                password: Zeroizing::new(password),
                armed_at: std::time::Instant::now(),
            });
            Ok(())
        }
        _ => Err("only login items support auto-type".into()),
    }
}

pub fn trigger_autotype(state: &AppState) -> CmdResult<()> {
    state.touch_activity();
    let armed = {
        let mut guard = state.session.lock().unwrap();
        let session = guard.as_mut().ok_or("vault is locked")?;
        // Consumed by this press whatever happens next.
        session
            .autotype_selection
            .take()
            .ok_or("No item is armed. Open an item and click \"Set for auto-type\" first, then focus the target field and press the hotkey again.")?
    };
    if armed.armed_at.elapsed() > AUTOTYPE_ARM_WINDOW {
        return Err("Auto-type expired (it stays armed for 2 minutes). Click \"Set for auto-type\" again.".into());
    }
    autotype::autotype_credentials(&armed.username, &armed.password, false).map_err(err)
}

// ---------------------------------------------------------------------------
// Import / export

fn read_text_file(path: &std::path::Path) -> CmdResult<Zeroizing<String>> {
    let len = std::fs::metadata(path).map_err(err)?.len();
    if len > MAX_IMPORT_BYTES {
        return Err("file is too large to import".into());
    }
    String::from_utf8(std::fs::read(path).map_err(err)?)
        .map(Zeroizing::new)
        .map_err(|_| "file is not UTF-8 text".into())
}

/// File paths never come from the webview: the native dialog runs here, so
/// even a compromised frontend can't read or write arbitrary files.
fn pick_file(app: &AppHandle, filter_name: &str, extensions: &[&str]) -> Option<std::path::PathBuf> {
    app.dialog()
        .file()
        .add_filter(filter_name, extensions)
        .blocking_pick_file()
        .and_then(|path| path.into_path().ok())
}

/// Returns `None` if the user cancelled the file dialog.
#[tauri::command]
pub async fn import_file(app: AppHandle) -> CmdResult<Option<ImportSummary>> {
    let dialogs = app.clone();
    let summary = blocking(&app, move |state| {
        let Some(path) = pick_file(&dialogs, "Password manager export", &["json", "csv", "xml"]) else {
            return Ok(None);
        };
        let content = read_text_file(&path)?;
        change_vault(state, |v| v.import(&content)).map(Some)
    })
    .await?;
    // The item list only reloads on this event.
    if summary.is_some() {
        let _ = app.emit("vault-changed", ());
    }
    Ok(summary)
}

#[tauri::command]
pub async fn import_encrypted_file(app: AppHandle, password: String) -> CmdResult<Option<ImportSummary>> {
    let password = Zeroizing::new(password);
    let dialogs = app.clone();
    let summary = blocking(&app, move |state| {
        let Some(path) = pick_file(&dialogs, "PassAway encrypted backup", &["json"]) else {
            return Ok(None);
        };
        let content = read_text_file(&path)?;
        change_vault(state, |v| v.import_encrypted(&content, &password)).map(Some)
    })
    .await?;
    if summary.is_some() {
        let _ = app.emit("vault-changed", ());
    }
    Ok(summary)
}

/// Returns `false` if the user cancelled the save dialog.
#[tauri::command]
pub async fn export_encrypted_file(app: AppHandle) -> CmdResult<bool> {
    let dialogs = app.clone();
    blocking(&app, move |state| {
        let json = with_vault(state, |v| v.export_encrypted())?;
        let Some(path) = dialogs
            .dialog()
            .file()
            .set_file_name("passaway-backup.json")
            .add_filter("PassAway encrypted backup", &["json"])
            .blocking_save_file()
            .and_then(|path| path.into_path().ok())
        else {
            return Ok(false);
        };
        std::fs::write(path, json).map_err(err)?;
        Ok(true)
    })
    .await
}

/// Plain-text CSV for moving to another password manager. Needs the master
/// password again; returns `false` if the user cancelled the save dialog.
#[tauri::command]
pub async fn export_csv_file(app: AppHandle, password: String) -> CmdResult<bool> {
    let password = Zeroizing::new(password);
    let dialogs = app.clone();
    blocking(&app, move |state| {
        let csv = Zeroizing::new(with_vault(state, |v| v.export_csv(&password))?);
        let Some(path) = dialogs
            .dialog()
            .file()
            .set_file_name("passaway-passwords.csv")
            .add_filter("CSV", &["csv"])
            .blocking_save_file()
            .and_then(|path| path.into_path().ok())
        else {
            return Ok(false);
        };
        std::fs::write(path, csv.as_bytes()).map_err(err)?;
        Ok(true)
    })
    .await
}

// ---------------------------------------------------------------------------
// Sync

#[tauri::command]
pub fn get_sync_config(state: State<AppState>) -> Option<FirebaseConfig> {
    sync_service::load_config(&state)
}

#[tauri::command]
pub fn set_sync_config(config_json: String, state: State<AppState>) -> CmdResult<FirebaseConfig> {
    let config = sync_service::parse_config(&config_json)?;
    sync_service::save_config(&state, &config)?;
    state.sync.reset();
    Ok(config)
}

#[tauri::command]
pub fn clear_sync_config(state: State<AppState>) {
    sync_service::clear_config(&state);
    state.sync.reset();
}

#[tauri::command]
pub fn sync_status(state: State<AppState>) -> SyncStatus {
    state.sync.status()
}

#[tauri::command]
pub fn sync_now(state: State<AppState>) {
    state.sync.request_now();
}

#[tauri::command]
pub fn dismiss_sync_notices(state: State<AppState>) {
    state.sync.dismiss_conflicts();
}

// ---------------------------------------------------------------------------
// Diagnostics

/// Plain-text bug report: versions, settings, counts and sync state. Built
/// from non-secret fields only (no e-mail, profile names or item contents),
/// so users can share it with support or an AI assistant instead of
/// screenshots.
#[tauri::command]
pub fn diagnostic_report(state: State<AppState>) -> String {
    let active = state.active_profile();
    let profiles = state.profiles.list();
    let config = sync_service::load_config(&state);
    let sync = state.sync.status();
    let now = passaway_core::clock::now_unix();
    let mut lines = vec![
        "PassAway diagnostic report (no passwords, item names, usernames, URLs or notes)".to_string(),
        format!("app: PassAway desktop {} ({}/{})", env!("CARGO_PKG_VERSION"), std::env::consts::OS, std::env::consts::ARCH),
        format!("test mode: {}", state.test_mode),
        format!("profiles: {} ({} with a vault)", profiles.len(), profiles.iter().filter(|p| p.has_vault).count()),
        format!("active profile: {}", if active == LOCAL_PROFILE { "local" } else { "account" }),
        format!(
            "vault: {}",
            if state.is_unlocked() {
                "unlocked"
            } else if state.profiles.vault_exists(&active) {
                "locked"
            } else {
                "not created"
            }
        ),
        format!("quick unlock: {}", quick_unlock_enabled(&state, &active)),
        format!("auto-lock: {} s", state.auto_lock_seconds()),
        format!(
            "sync: {}",
            match &config {
                None => "not configured",
                Some(c) if c.emulator_host.is_some() => "local emulator",
                Some(_) => "Firebase",
            }
        ),
        format!("last sync: {}", sync.last_success_at.map_or("never".to_string(), |t| format!("{} s ago", now - t))),
        format!("sync error: {}", sync.last_error.as_deref().unwrap_or("none")),
        format!("needs sign-in: {}", sync.needs_sign_in),
        format!("unresolved conflicts: {}", sync.conflicts.len()),
    ];
    if let Ok(d) = peek_vault(&state, |v| v.diagnostics()) {
        lines.push(format!(
            "items: {} logins, {} notes, {} cards, {} passkeys, {} unreadable",
            d.logins, d.notes, d.cards, d.passkeys, d.unreadable_items
        ));
        lines.push(format!(
            "core {}: KDF {}, unlock methods {}, metadata authenticated: {}",
            d.core_version,
            d.kdf_profile,
            d.unlock_methods.join(", "),
            d.metadata_authenticated
        ));
    }
    lines.join("\n")
}

#[tauri::command]
pub async fn sign_in(app: AppHandle, emulator_email: Option<String>) -> CmdResult<ConnectResult> {
    let opener = app.clone();
    blocking(&app, move |state| {
        let open = |url: &str| opener.opener().open_url(url, None::<&str>).map_err(err);
        sync_service::sign_in(state, emulator_email, &open)
    })
    .await
}

/// Copies every item of this PC's local-only vault into the unlocked account
/// vault (used when the account already had a vault of its own).
#[tauri::command]
pub async fn merge_local_vault(app: AppHandle, local_password: String) -> CmdResult<ImportSummary> {
    let local_password = Zeroizing::new(local_password);
    blocking(&app, move |state| {
        let meta = state.profiles.load_meta(LOCAL_PROFILE).map_err(|_| "there is no local vault on this PC")?;
        let local = Vault::unlock(meta, &local_password, open_store(state, LOCAL_PROFILE)?).map_err(err)?;
        let guard = state.session.lock().unwrap();
        let session = guard.as_ref().ok_or("unlock the account vault first")?;
        if session.profile == LOCAL_PROFILE {
            return Err("switch to the account profile first".into());
        }
        let summary = local.copy_items_into(&session.vault).map_err(err)?;
        drop(guard);
        state.sync.request_now();
        Ok(summary)
    })
    .await
}

/// Removes an account profile's local cache from this PC (the account's
/// synced data is untouched). Refuses while there are unsynced changes
/// unless `force` is set.
#[tauri::command]
pub fn sign_out(profile_id: String, force: bool, state: State<AppState>) -> CmdResult<()> {
    if profile_id == LOCAL_PROFILE {
        return Err("the local vault isn't signed in to an account".into());
    }
    if !force && state.profiles.vault_exists(&profile_id) {
        let store = open_store(&state, &profile_id)?;
        let unsynced = store.list_all_with_state().map_err(err)?.iter().filter(|i| i.sync.dirty).count();
        if unsynced > 0 {
            return Err(format!("{unsynced} change(s) on this PC haven't synced yet"));
        }
    }
    let was_active = state.active_profile() == profile_id;
    {
        let _no_sync = state.sync.exclusive();
        if was_active {
            state.lock();
        }
        state.profiles.remove_account_profile(&profile_id)?;
    }
    if was_active {
        let fallback = state.profiles.active();
        state.switch_profile(&fallback)?;
    }
    Ok(())
}
