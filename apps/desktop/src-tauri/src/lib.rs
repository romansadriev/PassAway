mod autotype;
mod clipboard;
mod commands;
mod devguard;
mod dpapi;
mod oauth;
mod profiles;
mod state;
mod sync_service;
mod workstation;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tauri::{Emitter, Manager};
use tauri_plugin_global_shortcut::{Code, GlobalShortcutExt, Modifiers, Shortcut, ShortcutState};
use tauri_plugin_notification::NotificationExt;

use state::AppState;

const BACKGROUND_TICK: Duration = Duration::from_secs(1);

/// Ctrl+Alt+\ — chosen to avoid colliding with common browser/OS shortcuts.
fn autotype_shortcut() -> Shortcut {
    Shortcut::new(Some(Modifiers::CONTROL | Modifiers::ALT), Code::Backslash)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Before any webview exists: no debugging hooks unless this is a test run.
    let test_mode = devguard::prepare();
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_dialog::init())
        // Only the bundled UI may ever load inside the window; links go to
        // the system browser via the opener plugin instead.
        .plugin(
            tauri::plugin::Builder::<tauri::Wry, ()>::new("navigation-guard")
                .on_navigation(|_webview, url| {
                    url.host_str() == Some("tauri.localhost") || url.scheme() == "tauri" || (cfg!(dev) && url.host_str() == Some("localhost"))
                })
                .build(),
        )
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app_handle, _shortcut, event| {
                    if event.state == ShortcutState::Pressed {
                        let app_handle = app_handle.clone();
                        std::thread::spawn(move || {
                            // The hotkey fires with no window focused on PassAway (the
                            // whole point is typing into some *other* app), so failures
                            // here are otherwise invisible — surface them as a toast
                            // instead of only logging to a console nobody sees.
                            let state = app_handle.state::<AppState>();
                            if let Err(e) = commands::trigger_autotype(&state) {
                                let _ = app_handle.notification().builder().title("Auto-type failed").body(e).show();
                            }
                        });
                    }
                })
                .build(),
        )
        .setup(move |app| {
            // PASSAWAY_DATA_DIR lets tests (and a portable install) use a
            // separate folder instead of %APPDATA%\com.passaway.desktop.
            let data_dir = match std::env::var_os("PASSAWAY_DATA_DIR") {
                Some(dir) => std::path::PathBuf::from(dir),
                None => app.path().app_data_dir().expect("app data dir must be resolvable"),
            };
            app.manage(AppState::new(data_dir, test_mode));

            // Best-effort: an unavailable/duplicate hotkey shouldn't crash the app.
            if let Err(e) = app.global_shortcut().register(autotype_shortcut()) {
                eprintln!("failed to register auto-type hotkey (Ctrl+Alt+\\): {e}");
            }

            // Auto-lock watchdog: after inactivity, and immediately when the
            // Windows session is locked (ТЗ.md section A).
            // Also keeps the window out of screenshots and screen sharing,
            // retrying until the window exists.
            let handle = app.handle().clone();
            let capture_excluded = Arc::new(AtomicBool::new(false));
            std::thread::spawn(move || loop {
                std::thread::sleep(BACKGROUND_TICK);
                if !capture_excluded.load(Ordering::Relaxed) {
                    let (app, done) = (handle.clone(), capture_excluded.clone());
                    let _ = handle.run_on_main_thread(move || done.store(devguard::exclude_from_capture(&app), Ordering::Relaxed));
                }
                let state = handle.state::<AppState>();
                let session_locked = state.is_unlocked() && workstation::is_locked();
                if session_locked {
                    state.lock();
                }
                if session_locked || state.lock_if_idle() {
                    let _ = handle.emit("vault-locked", ());
                }
            });

            // Sync scheduler: shortly after local changes, and every few
            // minutes while an account vault is unlocked.
            let handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(BACKGROUND_TICK);
                let state = handle.state::<AppState>();
                if !state.is_unlocked() || state.active_profile() == profiles::LOCAL_PROFILE || !state.sync.is_due() {
                    continue;
                }
                let _ = handle.emit("sync-status", ());
                if let Ok(true) = sync_service::run_sync(&state) {
                    let _ = handle.emit("vault-changed", ());
                }
                let _ = handle.emit("sync-status", ());
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::app_status,
            commands::switch_profile,
            commands::init_vault,
            commands::unlock,
            commands::lock,
            commands::recover_with_kit,
            commands::change_master_password,
            commands::list_items,
            commands::get_item,
            commands::add_item,
            commands::update_item,
            commands::delete_item,
            commands::totp_code,
            commands::generate_password_cmd,
            commands::generate_passphrase_cmd,
            commands::copy_to_clipboard,
            commands::get_auto_lock_seconds,
            commands::set_auto_lock_seconds,
            commands::enable_quick_unlock,
            commands::disable_quick_unlock,
            commands::quick_unlock,
            commands::set_autotype_selection,
            commands::import_file,
            commands::import_encrypted_file,
            commands::export_encrypted_file,
            commands::export_csv_file,
            commands::get_sync_config,
            commands::set_sync_config,
            commands::clear_sync_config,
            commands::sync_status,
            commands::sync_now,
            commands::dismiss_sync_notices,
            commands::sign_in,
            commands::merge_local_vault,
            commands::sign_out,
            commands::diagnostic_report,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
