mod autotype;
mod clipboard;
mod commands;
mod dpapi;
mod state;

use std::time::Duration;

use tauri::Manager;
use tauri_plugin_global_shortcut::{Code, GlobalShortcutExt, Modifiers, Shortcut, ShortcutState};
use tauri_plugin_notification::NotificationExt;

use state::AppState;

const AUTO_LOCK_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Ctrl+Alt+\ — chosen to avoid colliding with common browser/OS shortcuts.
fn autotype_shortcut() -> Shortcut {
    Shortcut::new(Some(Modifiers::CONTROL | Modifiers::ALT), Code::Backslash)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_notification::init())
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
                            if let Err(e) = commands::trigger_autotype(state) {
                                let _ = app_handle.notification().builder().title("Auto-type failed").body(e).show();
                            }
                        });
                    }
                })
                .build(),
        )
        .setup(|app| {
            let vault_dir = app.path().app_data_dir().expect("app data dir must be resolvable").join("vault");
            println!("vault directory: {}", vault_dir.display());
            app.manage(AppState::new(vault_dir));

            // Best-effort: an unavailable/duplicate hotkey shouldn't crash the app.
            if let Err(e) = app.global_shortcut().register(autotype_shortcut()) {
                eprintln!("failed to register auto-type hotkey (Ctrl+Alt+\\): {e}");
            }

            let app_handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(AUTO_LOCK_POLL_INTERVAL);
                app_handle.state::<AppState>().lock_if_idle();
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::vault_exists,
            commands::is_unlocked,
            commands::init_vault,
            commands::unlock,
            commands::lock,
            commands::list_items,
            commands::get_item,
            commands::add_login,
            commands::update_login,
            commands::add_note,
            commands::add_card,
            commands::delete_item,
            commands::generate_password_cmd,
            commands::generate_passphrase_cmd,
            commands::copy_to_clipboard,
            commands::get_auto_lock_seconds,
            commands::set_auto_lock_seconds,
            commands::recover_with_kit,
            commands::dpapi_quick_unlock_available,
            commands::enable_dpapi_quick_unlock,
            commands::disable_dpapi_quick_unlock,
            commands::quick_unlock_with_dpapi,
            commands::set_autotype_selection,
            commands::trigger_autotype,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
