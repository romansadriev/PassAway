//! Keeps debugging and screen-capture tools away from an unlocked vault.
//!
//! WebView2 honours `WEBVIEW2_*` environment variables and per-app registry
//! policies that can open a remote-debugging port or swap in another browser
//! runtime. Whatever connects through them reads the live UI, revealed
//! passwords included, without knowing the master password. Outside test
//! mode those variables are removed before the webview starts, and a policy
//! that forces them makes PassAway refuse to start.
//!
//! Test mode means `PASSAWAY_DATA_DIR` points somewhere other than the real
//! vault folder: the E2E tests drive the UI over the debugging port with
//! throwaway vaults. The real vault folder never runs in test mode, and quick
//! unlock (DPAPI) is off in test mode, so a copied vault folder still needs
//! the master password.

use std::path::{Path, PathBuf};

use tauri::Manager;
use windows::core::HSTRING;
use windows::Win32::Foundation::{ERROR_SUCCESS, HWND};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_ANY};
use windows::Win32::UI::Shell::{FOLDERID_RoamingAppData, SHGetKnownFolderPath, KF_FLAG_DEFAULT};
use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, SetWindowDisplayAffinity, MB_ICONERROR, MB_OK, WDA_EXCLUDEFROMCAPTURE};

/// Tauri's app data folder name: `identifier` in tauri.conf.json.
const APP_IDENTIFIER: &str = "com.passaway.desktop";
const WEBVIEW2_POLICIES: [&str; 2] = ["AdditionalBrowserArguments", "BrowserExecutableFolder"];

/// Runs before any webview exists. Returns whether this is test mode.
pub fn prepare() -> bool {
    let test_mode = std::env::var_os("PASSAWAY_DATA_DIR").is_some_and(|dir| real_data_dir().is_some_and(|real| !is_inside(Path::new(&dir), &real)));
    if test_mode {
        return true;
    }
    let webview_vars: Vec<_> = std::env::vars_os()
        .map(|(name, _)| name)
        .filter(|name| name.to_string_lossy().to_ascii_uppercase().starts_with("WEBVIEW2_"))
        .collect();
    for name in webview_vars {
        std::env::remove_var(name);
    }
    if let Some(policy) = forced_webview_policy() {
        let text = format!(
            "PassAway won't start: a Windows policy ({policy}) changes how its window runs and could expose your passwords to other programs.\n\n\
             Remove it under Software\\Policies\\Microsoft\\Edge\\WebView2 in the registry, then start PassAway again."
        );
        unsafe { MessageBoxW(None, &HSTRING::from(text), &HSTRING::from("PassAway"), MB_OK | MB_ICONERROR) };
        std::process::exit(1);
    }
    false
}

/// Hides every PassAway window from screenshots, screen recording and screen
/// sharing (they capture a black rectangle instead). Call on the main
/// thread; returns whether every window is protected.
pub fn exclude_from_capture(app: &tauri::AppHandle) -> bool {
    let windows = app.webview_windows();
    !windows.is_empty()
        && windows
            .values()
            .all(|window| window.hwnd().is_ok_and(|hwnd| unsafe { SetWindowDisplayAffinity(HWND(hwnd.0), WDA_EXCLUDEFROMCAPTURE) }.is_ok()))
}

fn real_data_dir() -> Option<PathBuf> {
    unsafe {
        let raw = SHGetKnownFolderPath(&FOLDERID_RoamingAppData, KF_FLAG_DEFAULT, None).ok()?;
        let path = raw.to_string().ok();
        CoTaskMemFree(Some(raw.0 as *const _));
        path.map(|p| PathBuf::from(p).join(APP_IDENTIFIER))
    }
}

/// Whether `candidate` is `real` or inside it, however it's spelled (case,
/// `..`, junctions, `\\?\` prefix).
fn is_inside(candidate: &Path, real: &Path) -> bool {
    let spellings = |p: &Path| -> Vec<PathBuf> {
        let mut forms = vec![p.to_path_buf()];
        if let Ok(canonical) = std::fs::canonicalize(p) {
            forms.push(canonical);
        }
        forms
            .iter()
            .map(|f| PathBuf::from(f.to_string_lossy().trim_start_matches(r"\\?\").to_lowercase()))
            .collect()
    };
    let reals = spellings(real);
    spellings(candidate).iter().any(|c| reals.iter().any(|r| c.starts_with(r)))
}

fn forced_webview_policy() -> Option<&'static str> {
    let exe = std::env::current_exe().ok()?.file_name()?.to_string_lossy().into_owned();
    for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        for policy in WEBVIEW2_POLICIES {
            let key = HSTRING::from(format!(r"Software\Policies\Microsoft\Edge\WebView2\{policy}"));
            for value in [exe.as_str(), "*"] {
                let status = unsafe { RegGetValueW(root, &key, &HSTRING::from(value), RRF_RT_ANY, None, None, None) };
                if status == ERROR_SUCCESS {
                    return Some(policy);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_vault_folder_is_recognised_however_it_is_spelled() {
        let base = std::env::temp_dir().join(format!("passaway-devguard-{}", std::process::id()));
        let real = base.join(APP_IDENTIFIER);
        std::fs::create_dir_all(real.join("profiles")).unwrap();
        std::fs::create_dir_all(base.join("other")).unwrap();

        assert!(is_inside(&real, &real));
        assert!(is_inside(&real.join("profiles"), &real));
        assert!(is_inside(Path::new(&real.to_string_lossy().to_uppercase()), &real));
        assert!(is_inside(&base.join("other").join("..").join(APP_IDENTIFIER), &real));
        assert!(!is_inside(&base.join("other"), &real));
        assert!(!is_inside(&base.join(format!("{APP_IDENTIFIER}-test")), &real));
        assert!(!is_inside(&base, &real));

        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn resolves_the_roaming_app_data_folder() {
        let real = real_data_dir().unwrap();
        assert!(real.ends_with(APP_IDENTIFIER));
        assert!(real.parent().unwrap().is_dir());
    }
}
