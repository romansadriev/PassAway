//! Desktop side of Phase 2 sync: configuration, account connection, and a
//! background sync runner around `passaway_core::app::Vault::sync`.
//!
//! Sync never holds the session lock during network I/O: it snapshots the
//! vault key and meta, syncs through its own SQLite connection (WAL mode
//! makes that safe alongside the UI's connection), and only takes the lock
//! again to adopt a changed vault meta — and only if the user didn't change
//! it locally in the meantime.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;
use zeroize::Zeroize;

use passaway_core::app::{AppError, Vault};
use passaway_core::clock::now_unix;
use passaway_core::crypto::VaultKey;
use passaway_core::sync::auth::{self, AuthSession};
use passaway_core::sync::http_native::UreqTransport;
use passaway_core::sync::{engine, ConflictKind, FirebaseConfig, FirestoreRemote, Remote, SyncError};
use passaway_core::vault::{LocalStore, VaultMeta};

use crate::profiles::{AccountRecord, LOCAL_PROFILE};
use crate::state::AppState;

pub const AUTO_SYNC_INTERVAL: Duration = Duration::from_secs(5 * 60);
const CHANGE_DEBOUNCE: Duration = Duration::from_secs(2);
const CONFIG_FILE: &str = "firebase-config.json";

#[derive(Debug, Clone, Serialize)]
pub struct ConflictView {
    pub item_id: String,
    pub copy_id: Option<String>,
    pub title: String,
    pub kind: ConflictKind,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SyncStatus {
    pub syncing: bool,
    pub last_success_at: Option<i64>,
    pub last_error: Option<String>,
    pub needs_sign_in: bool,
    pub last_pulled: usize,
    pub last_pushed: usize,
    pub conflicts: Vec<ConflictView>,
    pub password_changed_elsewhere: bool,
}

#[derive(Default)]
pub struct SyncCoordinator {
    status: Mutex<SyncStatus>,
    run_lock: Mutex<()>,
    requested_at: Mutex<Option<Instant>>,
    last_attempt: Mutex<Option<Instant>>,
}

impl SyncCoordinator {
    /// Ask for a sync soon (debounced), e.g. after a local edit.
    pub fn request(&self) {
        *self.requested_at.lock().unwrap() = Some(Instant::now());
    }

    pub fn request_now(&self) {
        *self.requested_at.lock().unwrap() = Some(Instant::now() - CHANGE_DEBOUNCE);
    }

    /// Blocks until no sync is running and prevents new ones while held
    /// (for operations that move or delete profile files).
    pub fn exclusive(&self) -> std::sync::MutexGuard<'_, ()> {
        self.run_lock.lock().unwrap()
    }

    pub fn status(&self) -> SyncStatus {
        self.status.lock().unwrap().clone()
    }

    pub fn dismiss_conflicts(&self) {
        let mut status = self.status.lock().unwrap();
        status.conflicts.clear();
        status.password_changed_elsewhere = false;
    }

    pub fn reset(&self) {
        *self.status.lock().unwrap() = SyncStatus::default();
        *self.last_attempt.lock().unwrap() = None;
        *self.requested_at.lock().unwrap() = None;
    }

    pub fn is_due(&self) -> bool {
        if self.status.lock().unwrap().needs_sign_in {
            return false;
        }
        let requested = self.requested_at.lock().unwrap().is_some_and(|t| t.elapsed() >= CHANGE_DEBOUNCE);
        let stale = self.last_attempt.lock().unwrap().is_none_or(|t| t.elapsed() >= AUTO_SYNC_INTERVAL);
        requested || stale
    }
}

pub fn load_config(state: &AppState) -> Option<FirebaseConfig> {
    let bytes = std::fs::read(state.profiles.data_dir().join(CONFIG_FILE)).ok()?;
    let config: FirebaseConfig = serde_json::from_slice(&bytes).ok()?;
    config.validate().ok()?;
    Some(config)
}

/// Accepts either PassAway's own config shape or the web-app snippet Firebase
/// console shows (`apiKey`, `projectId`, …), plus optional OAuth client ids.
pub fn parse_config(json: &str) -> Result<FirebaseConfig, String> {
    let value: serde_json::Value = serde_json::from_str(json.trim()).map_err(|e| format!("not valid JSON: {e}"))?;
    let text = |keys: &[&str]| keys.iter().find_map(|k| value[*k].as_str()).filter(|s| !s.is_empty()).map(str::to_string);
    let config = FirebaseConfig {
        project_id: text(&["project_id", "projectId"]).unwrap_or_default(),
        api_key: text(&["api_key", "apiKey"]).unwrap_or_default(),
        emulator_host: text(&["emulator_host", "emulatorHost"]),
        emulator_firestore_port: value["emulator_firestore_port"].as_u64().map(|p| p as u16),
        emulator_auth_port: value["emulator_auth_port"].as_u64().map(|p| p as u16),
        google_desktop_client_id: text(&["google_desktop_client_id", "googleDesktopClientId"]),
        google_desktop_client_secret: text(&["google_desktop_client_secret", "googleDesktopClientSecret"]),
        google_web_client_id: text(&["google_web_client_id", "googleWebClientId"]),
    };
    config.validate()?;
    Ok(config)
}

pub fn save_config(state: &AppState, config: &FirebaseConfig) -> Result<(), String> {
    std::fs::create_dir_all(state.profiles.data_dir()).map_err(|e| e.to_string())?;
    let bytes = serde_json::to_vec_pretty(config).map_err(|e| e.to_string())?;
    std::fs::write(state.profiles.data_dir().join(CONFIG_FILE), bytes).map_err(|e| e.to_string())
}

pub fn clear_config(state: &AppState) {
    let _ = std::fs::remove_file(state.profiles.data_dir().join(CONFIG_FILE));
}

fn describe(error: &AppError) -> String {
    match error {
        AppError::Sync(SyncError::DifferentVault { .. }) => {
            "This account already holds a different vault. Sign out of this profile and sign in again to join the account's vault.".into()
        }
        other => other.to_string(),
    }
}

fn is_unauthenticated(error: &AppError) -> bool {
    matches!(error, AppError::Sync(SyncError::Unauthenticated))
}

fn meta_fingerprint(meta: &VaultMeta) -> String {
    serde_json::to_string(meta).unwrap_or_default()
}

/// Runs one sync of the unlocked account profile, if any. Returns `Ok(true)`
/// when a sync ran (the UI should refresh), `Ok(false)` when there was
/// nothing to sync (locked, or a local-only vault).
pub fn run_sync(state: &AppState) -> Result<bool, String> {
    let Ok(_running) = state.sync.run_lock.try_lock() else {
        return Err("sync is already running".into());
    };
    *state.sync.last_attempt.lock().unwrap() = Some(Instant::now());
    *state.sync.requested_at.lock().unwrap() = None;

    let Some(config) = load_config(state) else {
        return Ok(false);
    };
    let snapshot = {
        let guard = state.session.lock().unwrap();
        match guard.as_ref() {
            Some(s) if s.profile != LOCAL_PROFILE => Some((s.profile.clone(), *s.vault.vault_key().expose(), s.vault.meta().clone())),
            _ => None,
        }
    };
    let Some((profile, mut key_bytes, meta_snapshot)) = snapshot else {
        return Ok(false);
    };
    let vault_key = VaultKey::new(key_bytes);
    key_bytes.zeroize();

    state.sync.status.lock().unwrap().syncing = true;
    let result = sync_profile(state, &config, &profile, vault_key, meta_snapshot);
    let mut status = state.sync.status.lock().unwrap();
    status.syncing = false;
    match result {
        Ok(()) => {
            status.last_error = None;
            status.needs_sign_in = false;
            Ok(true)
        }
        Err(error) => {
            status.needs_sign_in = is_unauthenticated(&error);
            status.last_error = Some(describe(&error));
            Err(describe(&error))
        }
    }
}

fn sync_profile(state: &AppState, config: &FirebaseConfig, profile: &str, vault_key: VaultKey, meta_snapshot: VaultMeta) -> Result<(), AppError> {
    let account = state
        .profiles
        .load_account(profile)
        .map_err(AppError::Invalid)?
        .ok_or(AppError::Sync(SyncError::Unauthenticated))?;
    let transport = UreqTransport::new();
    let session = pollster::block_on(auth::ensure_fresh(&transport, config, account.session.clone(), now_unix()))?;
    if session != account.session {
        state
            .profiles
            .save_account(profile, &AccountRecord { session: session.clone() })
            .map_err(AppError::Invalid)?;
    }

    let store = LocalStore::open(&state.profiles.items_db_path(profile).map_err(AppError::Invalid)?)?;
    let mut vault = Vault::unlock_with_key(meta_snapshot.clone(), vault_key, store);
    let remote = FirestoreRemote::new(&transport, config, &session.uid, &session.id_token);
    let outcome = pollster::block_on(vault.sync(&remote))?;

    if outcome.meta_changed {
        let mut guard = state.session.lock().unwrap();
        let unchanged_since_snapshot = |meta: &VaultMeta| meta_fingerprint(meta) == meta_fingerprint(&meta_snapshot);
        match guard.as_mut() {
            Some(session) if session.profile == profile => {
                if unchanged_since_snapshot(session.vault.meta()) {
                    *session.vault.meta_mut() = vault.meta().clone();
                    state.profiles.save_meta(profile, vault.meta()).map_err(AppError::Invalid)?;
                } else {
                    // The user changed the password/quick-unlock meanwhile:
                    // keep that, and sync again to reconcile.
                    state.sync.request_now();
                }
            }
            _ => {
                let on_disk = state.profiles.load_meta(profile).map_err(AppError::Invalid)?;
                if unchanged_since_snapshot(&on_disk) {
                    state.profiles.save_meta(profile, vault.meta()).map_err(AppError::Invalid)?;
                }
            }
        }
    }

    let mut status = state.sync.status.lock().unwrap();
    status.last_success_at = Some(now_unix());
    status.last_pulled = outcome.report.pulled;
    status.last_pushed = outcome.report.pushed;
    status.password_changed_elsewhere |= outcome.password_changed_elsewhere;
    for conflict in outcome.report.conflicts {
        let shown_id = conflict.copy_id.unwrap_or(conflict.item_id).to_string();
        let title = vault
            .list()
            .ok()
            .and_then(|items| items.into_iter().find(|i| i.id == shown_id || i.id == conflict.item_id.to_string()))
            .map(|i| i.title)
            .unwrap_or_else(|| "an item".into());
        status.conflicts.push(ConflictView {
            item_id: conflict.item_id.to_string(),
            copy_id: conflict.copy_id.map(|id| id.to_string()),
            title,
            kind: conflict.kind,
        });
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectResult {
    pub profile_id: String,
    pub email: Option<String>,
    /// `unlock` — the account's vault is ready to unlock with its master
    /// password; `migrated` — this PC's vault was connected to the (empty)
    /// account, unlock with its existing password; `create` — new account,
    /// no vault anywhere yet.
    pub next: &'static str,
    pub local_vault_exists: bool,
}

pub fn sign_in(state: &AppState, emulator_email: Option<String>, open_url: &dyn Fn(&str) -> Result<(), String>) -> Result<ConnectResult, String> {
    let config = load_config(state).ok_or("sync is not set up yet")?;
    let transport = UreqTransport::new();
    let session = if config.emulator_host.is_some() {
        let email = emulator_email.filter(|e| e.contains('@')).ok_or("enter an email for the emulator test account")?;
        let sub = email.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>();
        pollster::block_on(auth::emulator_fake_google_sign_in(&transport, &config, &sub, &email, now_unix())).map_err(|e| e.to_string())?
    } else {
        let id_token = crate::oauth::obtain_google_id_token(&config, open_url)?;
        pollster::block_on(auth::sign_in_with_google(&transport, &config, auth::GoogleCredential::IdToken(&id_token), now_unix()))
            .map_err(|e| e.to_string())?
    };
    connect_account(state, &config, session)
}

pub fn connect_account(state: &AppState, config: &FirebaseConfig, session: AuthSession) -> Result<ConnectResult, String> {
    let transport = UreqTransport::new();
    let remote = FirestoreRemote::new(&transport, config, &session.uid, &session.id_token);
    let remote_meta = pollster::block_on(remote.get_meta()).map_err(|e| e.to_string())?;

    // No sync may run while vault files change hands, and the previously
    // unlocked profile is locked (and its key zeroized) before switching.
    let _no_sync = state.sync.run_lock.lock().unwrap();
    state.lock();

    let profile = session.uid.clone();
    let email = session.email.clone();
    state.profiles.save_account(&profile, &AccountRecord { session })?;

    let next = if state.profiles.vault_exists(&profile) {
        "unlock"
    } else if let Some(remote_meta) = remote_meta {
        state.profiles.save_meta(&profile, &remote_meta.meta)?;
        let store = LocalStore::open(&state.profiles.items_db_path(&profile)?).map_err(|e| e.to_string())?;
        engine::record_adopted_meta(&store, &remote_meta).map_err(|e| e.to_string())?;
        "unlock"
    } else if state.profiles.vault_exists(LOCAL_PROFILE) {
        state.profiles.move_vault(LOCAL_PROFILE, &profile)?;
        "migrated"
    } else {
        "create"
    };

    if !state.profiles.quick_unlock_isolated() {
        state.profiles.revoke_all_quick_unlock();
    }
    drop(_no_sync);
    state.switch_profile(&profile)?;
    Ok(ConnectResult {
        profile_id: profile,
        email,
        next,
        local_vault_exists: state.profiles.vault_exists(LOCAL_PROFILE),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_firebase_console_snippet_and_own_format() {
        let snippet = r#"{"apiKey":"AIza","authDomain":"x.firebaseapp.com","projectId":"passaway-123","googleDesktopClientId":"cid"}"#;
        let config = parse_config(snippet).unwrap();
        assert_eq!(config.project_id, "passaway-123");
        assert_eq!(config.google_desktop_client_id.as_deref(), Some("cid"));

        let own = r#"{"project_id":"demo-passaway","api_key":"k","emulator_host":"127.0.0.1"}"#;
        assert_eq!(parse_config(own).unwrap().emulator_host.as_deref(), Some("127.0.0.1"));
        assert!(parse_config(r#"{"apiKey":"k"}"#).is_err());
        assert!(parse_config("nope").is_err());
    }

    #[test]
    fn scheduling() {
        let coordinator = SyncCoordinator::default();
        assert!(coordinator.is_due(), "never synced yet");
        *coordinator.last_attempt.lock().unwrap() = Some(Instant::now());
        assert!(!coordinator.is_due());
        coordinator.request();
        assert!(!coordinator.is_due(), "debounced");
        coordinator.request_now();
        assert!(coordinator.is_due());
        coordinator.status.lock().unwrap().needs_sign_in = true;
        assert!(!coordinator.is_due(), "don't hammer the server when signed out");
    }
}
