use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use passaway_core::app::Vault;
use passaway_core::vault::LocalStore;

use crate::profiles::Profiles;
use crate::sync_service::SyncCoordinator;

pub const DEFAULT_AUTO_LOCK_SECONDS: u64 = 5 * 60;

/// Everything that only exists while a vault is unlocked. Dropping it (lock,
/// auto-lock, profile switch, exit) drops the `VaultKey`, which zeroizes it.
pub struct Session {
    pub profile: String,
    pub vault: Vault<LocalStore>,
    /// (username, password) armed via `set_autotype_selection` for the
    /// global hotkey. Cleared on lock.
    pub autotype_selection: Option<(String, String)>,
}

pub struct AppState {
    pub profiles: Profiles,
    pub session: Mutex<Option<Session>>,
    pub sync: SyncCoordinator,
    active_profile: Mutex<String>,
    last_activity: Mutex<Instant>,
    auto_lock_seconds: AtomicU64,
}

impl AppState {
    pub fn new(data_dir: PathBuf) -> Self {
        let profiles = Profiles::new(data_dir);
        let active = profiles.active();
        Self {
            profiles,
            session: Mutex::new(None),
            sync: SyncCoordinator::default(),
            active_profile: Mutex::new(active),
            last_activity: Mutex::new(Instant::now()),
            auto_lock_seconds: AtomicU64::new(DEFAULT_AUTO_LOCK_SECONDS),
        }
    }

    pub fn active_profile(&self) -> String {
        self.active_profile.lock().unwrap().clone()
    }

    /// Switching profiles always locks first: two profiles' keys never
    /// coexist in memory (ТЗ.md section H).
    pub fn switch_profile(&self, id: &str) -> Result<(), String> {
        self.lock();
        self.profiles.set_active(id)?;
        *self.active_profile.lock().unwrap() = id.to_string();
        self.sync.reset();
        Ok(())
    }

    pub fn touch_activity(&self) {
        *self.last_activity.lock().unwrap() = Instant::now();
    }

    pub fn auto_lock_seconds(&self) -> u64 {
        self.auto_lock_seconds.load(Ordering::Relaxed)
    }

    pub fn set_auto_lock_seconds(&self, seconds: u64) {
        self.auto_lock_seconds.store(seconds.max(30), Ordering::Relaxed);
    }

    /// Locks the vault if unlocked and idle beyond the configured timeout.
    /// Returns whether it locked. Called periodically from a background thread.
    pub fn lock_if_idle(&self) -> bool {
        let idle_for = self.last_activity.lock().unwrap().elapsed();
        if idle_for < Duration::from_secs(self.auto_lock_seconds()) {
            return false;
        }
        let mut session = self.session.lock().unwrap();
        session.take().is_some()
    }

    pub fn lock(&self) {
        *self.session.lock().unwrap() = None;
    }

    pub fn is_unlocked(&self) -> bool {
        self.session.lock().unwrap().is_some()
    }
}
