use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use passaway_core::app::Vault;
use passaway_core::vault::LocalStore;
use zeroize::Zeroizing;

use crate::profiles::Profiles;
use crate::sync_service::SyncCoordinator;

pub const DEFAULT_AUTO_LOCK_SECONDS: u64 = 5 * 60;

/// Everything that only exists while a vault is unlocked. Dropping it (lock,
/// auto-lock, profile switch, exit) drops the `VaultKey`, which zeroizes it.
pub struct Session {
    pub profile: String,
    pub vault: Vault<LocalStore>,
    /// Credentials armed via `set_autotype_selection` for the global hotkey.
    /// Single use, short-lived, cleared on lock.
    pub autotype_selection: Option<ArmedAutotype>,
}

/// An armed auto-type expires quickly and is consumed by the first hotkey
/// press, so a later accidental Ctrl+Alt+\ in some chat window can't type a
/// password that was armed long ago.
pub struct ArmedAutotype {
    pub username: Zeroizing<String>,
    pub password: Zeroizing<String>,
    pub armed_at: Instant,
}

pub const AUTOTYPE_ARM_WINDOW: Duration = Duration::from_secs(120);

pub struct AppState {
    pub profiles: Profiles,
    pub session: Mutex<Option<Session>>,
    pub sync: SyncCoordinator,
    active_profile: Mutex<String>,
    last_activity: Mutex<Instant>,
    auto_lock_seconds: AtomicU64,
    /// Throwaway data folder with debugging allowed (see `devguard`): quick
    /// unlock is unavailable.
    pub test_mode: bool,
}

impl AppState {
    pub fn new(data_dir: PathBuf, test_mode: bool) -> Self {
        let profiles = Profiles::new(data_dir);
        let active = profiles.active();
        Self {
            profiles,
            session: Mutex::new(None),
            sync: SyncCoordinator::default(),
            active_profile: Mutex::new(active),
            last_activity: Mutex::new(Instant::now()),
            auto_lock_seconds: AtomicU64::new(DEFAULT_AUTO_LOCK_SECONDS),
            test_mode,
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
        self.auto_lock_seconds.store(seconds.clamp(30, 60 * 60), Ordering::Relaxed);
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
