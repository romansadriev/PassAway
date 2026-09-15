//! Vault profiles on this PC (ТЗ.md section H).
//!
//! - `local` — the Phase 1 vault in `<app data>/vault/`, not connected to
//!   any account;
//! - one profile per signed-in Google/Firebase account, in
//!   `<app data>/profiles/<uid>/`, each with its *own* `meta.json`,
//!   `items.db` cache and (DPAPI-protected) account session — profiles never
//!   share a database file, and only one is ever unlocked at a time.
//!
//! DPAPI quick-unlock is tied to the Windows login, not to a profile. When
//! more than one profile has a vault on this Windows account, DPAPI can't
//! keep them apart, so quick-unlock is refused and existing device keys are
//! revoked rather than pretending to offer isolation.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use passaway_core::sync::auth::AuthSession;
use passaway_core::vault::VaultMeta;

use crate::dpapi;

pub const LOCAL_PROFILE: &str = "local";

const META_FILE: &str = "meta.json";
const ITEMS_DB: &str = "items.db";
const DEVICE_KEY_FILE: &str = "device_key.dpapi";
const ACCOUNT_FILE: &str = "account.dpapi";
/// Files making up one vault profile, moved together on migration.
const VAULT_FILES: [&str; 5] = [META_FILE, ITEMS_DB, "items.db-wal", "items.db-shm", DEVICE_KEY_FILE];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountRecord {
    pub session: AuthSession,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileInfo {
    pub id: String,
    pub label: String,
    pub kind: &'static str,
    pub email: Option<String>,
    pub has_vault: bool,
}

#[derive(Default, Serialize, Deserialize)]
struct ProfilesFile {
    active: Option<String>,
}

pub struct Profiles {
    data_dir: PathBuf,
}

fn io_err(context: &str, e: impl std::fmt::Display) -> String {
    format!("{context}: {e}")
}

impl Profiles {
    pub fn new(data_dir: PathBuf) -> Self {
        Self { data_dir }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn dir(&self, id: &str) -> Result<PathBuf, String> {
        if id == LOCAL_PROFILE {
            return Ok(self.data_dir.join("vault"));
        }
        // Firebase uids are alphanumeric; anything else must never become a path.
        let valid = !id.is_empty() && id.len() <= 128 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if !valid {
            return Err("invalid profile id".into());
        }
        Ok(self.data_dir.join("profiles").join(id))
    }

    pub fn meta_path(&self, id: &str) -> Result<PathBuf, String> {
        Ok(self.dir(id)?.join(META_FILE))
    }

    pub fn items_db_path(&self, id: &str) -> Result<PathBuf, String> {
        let dir = self.dir(id)?;
        std::fs::create_dir_all(&dir).map_err(|e| io_err("creating profile directory", e))?;
        Ok(dir.join(ITEMS_DB))
    }

    pub fn device_key_path(&self, id: &str) -> Result<PathBuf, String> {
        Ok(self.dir(id)?.join(DEVICE_KEY_FILE))
    }

    pub fn vault_exists(&self, id: &str) -> bool {
        self.meta_path(id).map(|p| p.exists()).unwrap_or(false)
    }

    fn account_ids(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(self.data_dir.join("profiles")) else {
            return Vec::new();
        };
        let mut ids: Vec<String> = entries
            .filter_map(|e| e.ok())
            .filter(|e| e.path().join(ACCOUNT_FILE).exists())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|id| self.dir(id).is_ok())
            .collect();
        ids.sort();
        ids
    }

    pub fn list(&self) -> Vec<ProfileInfo> {
        let accounts = self.account_ids();
        let mut profiles = Vec::new();
        if self.vault_exists(LOCAL_PROFILE) || accounts.is_empty() {
            profiles.push(ProfileInfo {
                id: LOCAL_PROFILE.into(),
                label: "This PC only (not synced)".into(),
                kind: "local",
                email: None,
                has_vault: self.vault_exists(LOCAL_PROFILE),
            });
        }
        for id in accounts {
            let email = self.load_account(&id).ok().flatten().and_then(|a| a.session.email);
            profiles.push(ProfileInfo {
                label: email.clone().unwrap_or_else(|| format!("Account {id}")),
                has_vault: self.vault_exists(&id),
                kind: "account",
                email,
                id,
            });
        }
        profiles
    }

    fn profiles_file(&self) -> PathBuf {
        self.data_dir.join("profiles.json")
    }

    pub fn active(&self) -> String {
        let stored = std::fs::read(self.profiles_file())
            .ok()
            .and_then(|b| serde_json::from_slice::<ProfilesFile>(&b).ok())
            .and_then(|f| f.active);
        let known = self.list();
        match stored {
            Some(id) if known.iter().any(|p| p.id == id) => id,
            _ => known.first().map(|p| p.id.clone()).unwrap_or_else(|| LOCAL_PROFILE.into()),
        }
    }

    pub fn set_active(&self, id: &str) -> Result<(), String> {
        self.dir(id)?;
        std::fs::create_dir_all(&self.data_dir).map_err(|e| io_err("creating app data directory", e))?;
        let json = serde_json::to_vec(&ProfilesFile { active: Some(id.to_string()) }).map_err(|e| e.to_string())?;
        write_atomically(&self.profiles_file(), &json)
    }

    pub fn load_meta(&self, id: &str) -> Result<VaultMeta, String> {
        let bytes = std::fs::read(self.meta_path(id)?).map_err(|_| "no vault found".to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| io_err("vault metadata is corrupted", e))
    }

    /// `meta.json` holds every wrapping of the vault key: losing it means
    /// losing the vault, so it's replaced atomically (write + rename), never
    /// truncated in place.
    pub fn save_meta(&self, id: &str, meta: &VaultMeta) -> Result<(), String> {
        let dir = self.dir(id)?;
        std::fs::create_dir_all(&dir).map_err(|e| io_err("creating profile directory", e))?;
        let bytes = serde_json::to_vec_pretty(meta).map_err(|e| e.to_string())?;
        write_atomically(&dir.join(META_FILE), &bytes)
    }

    pub fn load_account(&self, id: &str) -> Result<Option<AccountRecord>, String> {
        if id == LOCAL_PROFILE {
            return Ok(None);
        }
        let path = self.dir(id)?.join(ACCOUNT_FILE);
        let Ok(protected) = std::fs::read(&path) else {
            return Ok(None);
        };
        let (bytes, legacy) = dpapi::unprotect(&protected)?;
        let record: AccountRecord = serde_json::from_slice(&bytes).map_err(|e| io_err("account session is corrupted", e))?;
        if legacy {
            // Written before app-specific DPAPI entropy existed: upgrade in place.
            self.save_account(id, &record)?;
        }
        Ok(Some(record))
    }

    /// The Firebase refresh token grants access to this account's ciphertext;
    /// it's stored DPAPI-protected, never in plain JSON.
    pub fn save_account(&self, id: &str, record: &AccountRecord) -> Result<(), String> {
        if id == LOCAL_PROFILE || record.session.uid != id {
            return Err("account record does not belong to this profile".into());
        }
        let dir = self.dir(id)?;
        std::fs::create_dir_all(&dir).map_err(|e| io_err("creating profile directory", e))?;
        let json = serde_json::to_vec(record).map_err(|e| e.to_string())?;
        write_atomically(&dir.join(ACCOUNT_FILE), &dpapi::protect(&json)?)
    }

    /// Moves a vault's files into another (empty) profile — used when the
    /// local vault gets connected to an account for the first time.
    pub fn move_vault(&self, from: &str, to: &str) -> Result<(), String> {
        if self.vault_exists(to) {
            return Err("the target profile already has a vault".into());
        }
        let (from_dir, to_dir) = (self.dir(from)?, self.dir(to)?);
        std::fs::create_dir_all(&to_dir).map_err(|e| io_err("creating profile directory", e))?;
        for name in VAULT_FILES {
            let source = from_dir.join(name);
            if source.exists() {
                std::fs::rename(&source, to_dir.join(name)).map_err(|e| io_err(&format!("moving {name}"), e))?;
            }
        }
        Ok(())
    }

    /// Deletes a signed-out account's local cache. The account's data in
    /// Firestore is untouched.
    pub fn remove_account_profile(&self, id: &str) -> Result<(), String> {
        if id == LOCAL_PROFILE {
            return Err("the local vault can't be signed out".into());
        }
        let dir = self.dir(id)?;
        if dir.exists() {
            std::fs::remove_dir_all(&dir).map_err(|e| io_err("removing profile", e))?;
        }
        Ok(())
    }

    /// DPAPI can only isolate vaults that live under different Windows logins.
    pub fn quick_unlock_isolated(&self) -> bool {
        self.list().iter().filter(|p| p.has_vault).count() <= 1
    }

    pub fn revoke_all_quick_unlock(&self) {
        for profile in self.list() {
            if let Ok(path) = self.device_key_path(&profile.id) {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

fn write_atomically(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(|e| io_err("writing file", e))?;
    std::fs::rename(&tmp, path).map_err(|e| io_err("replacing file", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use passaway_core::crypto::{KdfParams, KdfProfile};

    fn temp_profiles() -> Profiles {
        let dir = std::env::temp_dir().join(format!("passaway-profiles-{}", uuid::Uuid::new_v4()));
        Profiles::new(dir)
    }

    fn session(uid: &str) -> AuthSession {
        AuthSession {
            uid: uid.into(),
            email: Some(format!("{uid}@example.com")),
            id_token: "id".into(),
            refresh_token: "refresh".into(),
            expires_at: 0,
        }
    }

    #[test]
    fn profile_ids_cannot_escape_the_data_directory() {
        let profiles = temp_profiles();
        for bad in ["..", "../x", "a/b", "a\\b", "C:", ""] {
            assert!(profiles.dir(bad).is_err(), "{bad}");
        }
        assert!(profiles.dir("AbC123_-").is_ok());
    }

    #[test]
    fn accounts_meta_and_isolation() {
        let profiles = temp_profiles();
        assert_eq!(profiles.list().len(), 1, "fresh install shows the local profile");
        assert_eq!(profiles.active(), LOCAL_PROFILE);

        let meta = VaultMeta::new(KdfParams::generate(KdfProfile::Weak), vec![]);
        profiles.save_meta(LOCAL_PROFILE, &meta).unwrap();
        profiles.save_account("uid1", &AccountRecord { session: session("uid1") }).unwrap();
        assert!(profiles.save_account("uid2", &AccountRecord { session: session("uid1") }).is_err());

        let listed = profiles.list();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[1].email.as_deref(), Some("uid1@example.com"));
        assert!(profiles.quick_unlock_isolated(), "only one profile has a vault");

        // Account session is DPAPI-protected on disk.
        let raw = std::fs::read(profiles.dir("uid1").unwrap().join(ACCOUNT_FILE)).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("refresh"));
        assert_eq!(profiles.load_account("uid1").unwrap().unwrap().session, session("uid1"));

        profiles.move_vault(LOCAL_PROFILE, "uid1").unwrap();
        assert!(!profiles.vault_exists(LOCAL_PROFILE));
        assert_eq!(profiles.load_meta("uid1").unwrap().vault_id, meta.vault_id);
        assert_eq!(profiles.list().len(), 1, "empty local profile is hidden once an account exists");

        profiles.save_meta(LOCAL_PROFILE, &meta).unwrap();
        std::fs::write(profiles.device_key_path("uid1").unwrap(), b"k").unwrap();
        assert!(!profiles.quick_unlock_isolated());
        profiles.revoke_all_quick_unlock();
        assert!(!profiles.device_key_path("uid1").unwrap().exists());

        profiles.set_active("uid1").unwrap();
        assert_eq!(profiles.active(), "uid1");
        profiles.remove_account_profile("uid1").unwrap();
        assert_eq!(profiles.active(), LOCAL_PROFILE);
        let _ = std::fs::remove_dir_all(profiles.data_dir());
    }
}
