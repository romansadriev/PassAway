use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use passaway_core::vault::{LocalStore, VaultMeta};
use passaway_core::crypto::VaultKey;

pub const DEFAULT_AUTO_LOCK_SECONDS: u64 = 5 * 60;

/// Everything that only exists while the vault is unlocked. Dropping this
/// (on lock, on auto-lock, on app exit) drops the `VaultKey`, which
/// zeroizes it (see `core::crypto::keys`).
pub struct Session {
    pub vault_key: VaultKey,
    pub meta: VaultMeta,
    pub store: LocalStore,
    /// (username, password) most recently armed via `set_autotype_selection`,
    /// consumed by the global-hotkey handler. Cleared on lock.
    pub autotype_selection: Option<(String, String)>,
}

pub struct AppState {
    pub vault_dir: PathBuf,
    pub session: Mutex<Option<Session>>,
    last_activity: Mutex<Instant>,
    auto_lock_seconds: AtomicU64,
}

impl AppState {
    pub fn new(vault_dir: PathBuf) -> Self {
        Self {
            vault_dir,
            session: Mutex::new(None),
            last_activity: Mutex::new(Instant::now()),
            auto_lock_seconds: AtomicU64::new(DEFAULT_AUTO_LOCK_SECONDS),
        }
    }

    pub fn meta_path(&self) -> PathBuf {
        self.vault_dir.join("meta.json")
    }

    pub fn items_db_path(&self) -> PathBuf {
        self.vault_dir.join("items.db")
    }

    /// Windows-DPAPI-protected device key blob, used for quick-unlock.
    pub fn device_key_path(&self) -> PathBuf {
        self.vault_dir.join("device_key.dpapi")
    }

    pub fn touch_activity(&self) {
        *self.last_activity.lock().unwrap() = Instant::now();
    }

    pub fn auto_lock_seconds(&self) -> u64 {
        self.auto_lock_seconds.load(Ordering::Relaxed)
    }

    pub fn set_auto_lock_seconds(&self, seconds: u64) {
        self.auto_lock_seconds.store(seconds, Ordering::Relaxed);
    }

    /// Locks the vault if unlocked and idle beyond the configured timeout.
    /// Called periodically from a background thread.
    pub fn lock_if_idle(&self) {
        let idle_for = self.last_activity.lock().unwrap().elapsed();
        if idle_for >= Duration::from_secs(self.auto_lock_seconds()) {
            let mut session = self.session.lock().unwrap();
            *session = None;
        }
    }

    pub fn lock(&self) {
        *self.session.lock().unwrap() = None;
    }

    pub fn is_unlocked(&self) -> bool {
        self.session.lock().unwrap().is_some()
    }
}
