//! Global-hotkey auto-type, hardened against the two most realistic attacks
//! on this feature (ТЗ.md section F):
//!
//! - **Focus-stealing**: the foreground window is captured once when
//!   auto-type is triggered, then re-checked immediately before *every*
//!   chunk of simulated input. If anything changes focus in between (a
//!   popup stealing it, a race with the user alt-tabbing), we abort instead
//!   of typing a password into the wrong window.
//! - **Naive keylogging**: a plain `SendInput` sequence is exactly what a
//!   low-level keyboard hook is built to capture in full. KeePass-style
//!   two-channel obfuscation splits the text between two delivery channels
//!   — real keystrokes and clipboard paste — so a keylogger that only
//!   listens on one channel captures an incomplete, out-of-order picture.
//!   This raises the bar; it does not defeat a keylogger that also
//!   monitors the clipboard.

use std::thread;
use std::time::Duration;

use windows::Win32::Foundation::HWND;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, VIRTUAL_KEY, VK_CONTROL, VK_MENU,
    VK_RETURN, VK_TAB, VK_V,
};
use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};

use crate::clipboard;

const INTER_CHUNK_DELAY: Duration = Duration::from_millis(20);

#[derive(Debug)]
pub enum AutoTypeError {
    /// The foreground window changed between capturing the target and
    /// actually sending input — refuses to type into the wrong place.
    FocusChanged,
    /// The focused window is PassAway itself.
    OwnWindow,
}

impl std::fmt::Display for AutoTypeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AutoTypeError::FocusChanged => write!(f, "target window lost focus; auto-type aborted"),
            AutoTypeError::OwnWindow => write!(f, "click into the other app's field first: PassAway doesn't type into its own window"),
        }
    }
}

fn foreground_window() -> HWND {
    unsafe { GetForegroundWindow() }
}

fn is_key_down(vk: VIRTUAL_KEY) -> bool {
    unsafe { (GetAsyncKeyState(vk.0 as i32) as u16) & 0x8000 != 0 }
}

/// The hotkey that triggers auto-type is itself held with Ctrl+Alt — if we
/// start sending synthetic keystrokes while the user's fingers are still
/// physically on those keys, releasing them mid-sequence can be
/// misinterpreted by the target window (Alt in particular is special to a
/// lot of Windows UI — menu activation, etc.) and yank focus away, which
/// looks exactly like "auto-type stops after a couple of characters" even
/// though nothing actually went wrong on our end. Wait briefly for a clean
/// keyboard state before typing anything.
fn wait_for_hotkey_modifiers_released() {
    const TIMEOUT: Duration = Duration::from_millis(500);
    const POLL_INTERVAL: Duration = Duration::from_millis(10);

    let deadline = std::time::Instant::now() + TIMEOUT;
    while (is_key_down(VK_CONTROL) || is_key_down(VK_MENU)) && std::time::Instant::now() < deadline {
        thread::sleep(POLL_INTERVAL);
    }
}

fn belongs_to_this_process(window: HWND) -> bool {
    let mut pid = 0u32;
    unsafe {
        GetWindowThreadProcessId(window, Some(&mut pid));
    }
    pid == std::process::id()
}

fn ensure_focus_unchanged(expected: HWND) -> Result<(), AutoTypeError> {
    if foreground_window() != expected {
        Err(AutoTypeError::FocusChanged)
    } else {
        Ok(())
    }
}

fn key_input(vk: VIRTUAL_KEY, flags: windows::Win32::UI::Input::KeyboardAndMouse::KEYBD_EVENT_FLAGS) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: 0,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn unicode_char_input(ch: u16, key_up: bool) -> INPUT {
    let mut flags = KEYEVENTF_UNICODE;
    if key_up {
        flags |= KEYEVENTF_KEYUP;
    }
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: VIRTUAL_KEY(0),
                wScan: ch,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn send(inputs: &[INPUT]) {
    unsafe {
        SendInput(inputs, std::mem::size_of::<INPUT>() as i32);
    }
}

/// Sends a run of real characters via direct `SendInput` (Unicode key
/// events — layout-independent).
fn send_real_chars(chars: &[char]) {
    let mut inputs = Vec::with_capacity(chars.len() * 2);
    for &ch in chars {
        let mut buf = [0u16; 2];
        for unit in ch.encode_utf16(&mut buf) {
            inputs.push(unicode_char_input(*unit, false));
            inputs.push(unicode_char_input(*unit, true));
        }
    }
    send(&inputs);
}

/// Sends one character via the clipboard: set clipboard to just that
/// character, send Ctrl+V, then immediately overwrite the clipboard again
/// (not with the auto-clearing `clipboard::copy_secret`, which would leave
/// a 30s window — the leftover character is overwritten synchronously here
/// instead).
///
/// The clipboard is shared OS-wide state — Clipboard History and other
/// clipboard-watching software routinely hold it for a moment right after
/// any change. `clipboard::copy_secret` already retries the underlying
/// `OpenClipboard`, but if it *still* can't get the clipboard, degrading to
/// a direct keystroke for just this one character is far better than
/// aborting the rest of the credential — obfuscation is a best-effort
/// hardening layer, not something worth breaking correctness for.
fn send_via_clipboard_paste(ch: char) {
    if clipboard::copy_secret(&ch.to_string()).is_err() {
        send_real_chars(&[ch]);
        return;
    }

    let ctrl_down = key_input(VK_CONTROL, Default::default());
    let v_down = key_input(VK_V, Default::default());
    let v_up = key_input(VK_V, KEYEVENTF_KEYUP);
    let ctrl_up = key_input(VK_CONTROL, KEYEVENTF_KEYUP);
    send(&[ctrl_down, v_down, v_up, ctrl_up]);

    thread::sleep(Duration::from_millis(30));
    let _ = clipboard::clear_clipboard();
}

fn send_tab() {
    send(&[key_input(VK_TAB, Default::default()), key_input(VK_TAB, KEYEVENTF_KEYUP)]);
}

fn send_enter() {
    send(&[key_input(VK_RETURN, Default::default()), key_input(VK_RETURN, KEYEVENTF_KEYUP)]);
}

/// Two-channel-obfuscated typing of `text`: every 3rd character goes via a
/// clipboard paste round-trip instead of a direct keystroke, breaking up
/// what a keystroke-only logger sees into a partial, discontinuous capture.
fn type_obfuscated(text: &str, target: HWND) -> Result<(), AutoTypeError> {
    let chars: Vec<char> = text.chars().collect();
    let mut real_run: Vec<char> = Vec::new();

    for (i, &ch) in chars.iter().enumerate() {
        ensure_focus_unchanged(target)?;

        if i % 3 == 2 {
            if !real_run.is_empty() {
                send_real_chars(&real_run);
                real_run.clear();
                thread::sleep(INTER_CHUNK_DELAY);
                ensure_focus_unchanged(target)?;
            }
            send_via_clipboard_paste(ch);
            thread::sleep(INTER_CHUNK_DELAY);
        } else {
            real_run.push(ch);
        }
    }
    if !real_run.is_empty() {
        ensure_focus_unchanged(target)?;
        send_real_chars(&real_run);
    }
    Ok(())
}

/// Types `username`, Tab, `password`, and (if `submit`) Enter, into whatever
/// window is currently focused — captured at call time and re-verified
/// before every chunk sent.
pub fn autotype_credentials(username: &str, password: &str, submit: bool) -> Result<(), AutoTypeError> {
    wait_for_hotkey_modifiers_released();

    let target = foreground_window();
    if belongs_to_this_process(target) {
        return Err(AutoTypeError::OwnWindow);
    }
    ensure_focus_unchanged(target)?;

    if !username.is_empty() {
        type_obfuscated(username, target)?;
        ensure_focus_unchanged(target)?;
        send_tab();
        thread::sleep(INTER_CHUNK_DELAY);
    }

    ensure_focus_unchanged(target)?;
    type_obfuscated(password, target)?;

    if submit {
        ensure_focus_unchanged(target)?;
        send_enter();
    }
    Ok(())
}
