//! Detects a locked Windows session. While the lock screen (or any other
//! secure desktop, e.g. Ctrl+Alt+Del or a UAC prompt) is active, the input
//! desktop can't be opened and switched to from a normal process. Treating
//! every such state as "locked" errs on the safe side.

use windows::Win32::System::StationsAndDesktops::{CloseDesktop, OpenInputDesktop, SwitchDesktop, DESKTOP_CONTROL_FLAGS, DESKTOP_SWITCHDESKTOP};

pub fn is_locked() -> bool {
    unsafe {
        match OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_SWITCHDESKTOP) {
            Ok(desktop) => {
                let switchable = SwitchDesktop(desktop).is_ok();
                let _ = CloseDesktop(desktop);
                !switchable
            }
            Err(_) => true,
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn interactive_test_session_is_not_locked() {
        // The test runner is started from an unlocked, interactive session.
        assert!(!super::is_locked());
    }
}
