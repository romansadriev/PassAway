//! Clipboard copy for secrets: auto-clears after 30s, and marks the data
//! excluded from Windows' clipboard history and cloud-clipboard sync so a
//! copied password doesn't quietly end up on another of the user's devices
//! or in a "paste from history" list days later (ТЗ.md section A).

use std::time::Duration;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{HANDLE, HGLOBAL};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
};
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows::Win32::System::Ole::CF_UNICODETEXT;

const AUTO_CLEAR_SECONDS: u64 = 30;

/// Windows-documented clipboard format names whose mere presence (any
/// non-null handle) tells Clipboard History / Cloud Clipboard to skip this
/// clipboard entry entirely.
const EXCLUSION_FORMATS: [&str; 2] = ["CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"];

/// Copies `text`, tagged so Windows won't add it to clipboard history or
/// sync it to other devices, and schedules clearing it again after 30s —
/// but only if nothing else has touched the clipboard in the meantime
/// (tracked via the OS clipboard sequence number).
pub fn copy_secret(text: &str) -> Result<(), String> {
    set_clipboard_text_excluded_from_history(text)?;
    let sequence_at_copy = unsafe { GetClipboardSequenceNumber() };

    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(AUTO_CLEAR_SECONDS));
        let unchanged_since_copy = unsafe { GetClipboardSequenceNumber() } == sequence_at_copy;
        if unchanged_since_copy {
            let _ = clear_clipboard();
        }
    });

    Ok(())
}

pub fn clear_clipboard() -> Result<(), String> {
    unsafe {
        open_clipboard_with_retry()?;
        let result = EmptyClipboard().map_err(|e| format!("EmptyClipboard failed: {e}"));
        let _ = CloseClipboard();
        result
    }
}

/// The clipboard is a single shared OS resource: Windows' own Clipboard
/// History service (and other clipboard-watching apps) routinely grabs it
/// for a few milliseconds right after any change, so a bare `OpenClipboard`
/// intermittently fails under completely normal conditions. Retry briefly
/// before giving up — this is standard practice for clipboard code on
/// Windows, not a sign anything is actually wrong.
unsafe fn open_clipboard_with_retry() -> Result<(), String> {
    const ATTEMPTS: u32 = 30;
    const RETRY_DELAY: Duration = Duration::from_millis(20);

    let mut last_error = String::new();
    for attempt in 0..ATTEMPTS {
        match OpenClipboard(None) {
            Ok(()) => return Ok(()),
            Err(e) => last_error = e.to_string(),
        }
        if attempt + 1 < ATTEMPTS {
            std::thread::sleep(RETRY_DELAY);
        }
    }
    Err(format!("OpenClipboard failed after {ATTEMPTS} attempts: {last_error}"))
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Allocates movable global memory (required by the clipboard API, which
/// takes ownership of it on a successful `SetClipboardData`) and copies
/// `bytes` into it.
fn alloc_global(bytes: &[u8]) -> Result<HGLOBAL, String> {
    unsafe {
        let handle = GlobalAlloc(GMEM_MOVEABLE, bytes.len()).map_err(|e| e.to_string())?;
        let ptr = GlobalLock(handle);
        if ptr.is_null() {
            return Err("GlobalLock returned null".into());
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, bytes.len());
        let _ = GlobalUnlock(handle);
        Ok(handle)
    }
}

fn set_clipboard_text_excluded_from_history(text: &str) -> Result<(), String> {
    unsafe {
        open_clipboard_with_retry()?;
        let result = (|| {
            EmptyClipboard().map_err(|e| format!("EmptyClipboard failed: {e}"))?;

            let wide = to_wide_null(text);
            let wide_bytes = std::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * 2);
            let text_mem = alloc_global(wide_bytes)?;
            SetClipboardData(CF_UNICODETEXT.0 as u32, Some(HANDLE(text_mem.0)))
                .map_err(|e| format!("SetClipboardData(text) failed: {e}"))?;

            for format_name in EXCLUSION_FORMATS {
                let wide_name = to_wide_null(format_name);
                let format_id = RegisterClipboardFormatW(PCWSTR(wide_name.as_ptr()));
                if format_id != 0 {
                    // A zero-length placeholder: only presence is checked.
                    let marker = alloc_global(&0u32.to_ne_bytes())?;
                    SetClipboardData(format_id, Some(HANDLE(marker.0)))
                        .map_err(|e| format!("SetClipboardData(exclusion format) failed: {e}"))?;
                }
            }
            Ok(())
        })();

        let _ = CloseClipboard();
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::DataExchange::GetClipboardData;

    fn read_clipboard_text() -> String {
        unsafe {
            open_clipboard_with_retry().unwrap();
            let handle = GetClipboardData(CF_UNICODETEXT.0 as u32).unwrap();
            let ptr = GlobalLock(HGLOBAL(handle.0)) as *const u16;
            let mut len = 0usize;
            while *ptr.add(len) != 0 {
                len += 1;
            }
            let text = String::from_utf16(std::slice::from_raw_parts(ptr, len)).unwrap();
            let _ = GlobalUnlock(HGLOBAL(handle.0));
            let _ = CloseClipboard();
            text
        }
    }

    // These tests share one real OS clipboard, so they must not run
    // concurrently with each other (`cargo test` runs test-fns in parallel
    // by default) — serialize with a process-wide lock.
    static CLIPBOARD_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn copy_secret_round_trips_through_the_real_clipboard() {
        let _guard = CLIPBOARD_TEST_LOCK.lock().unwrap();
        copy_secret("hello from passaway").unwrap();
        assert_eq!(read_clipboard_text(), "hello from passaway");
    }

    /// Regression test for the bug that made auto-type stop after a couple
    /// of characters: Windows' Clipboard History service (and other
    /// clipboard-watching software) briefly holds `OpenClipboard` after
    /// every change, so a bare, non-retried open call fails under
    /// completely normal conditions. Deterministic version of that: hold
    /// the clipboard open on another thread for a fixed, bounded window
    /// comfortably inside our retry budget, and confirm we still get
    /// through once it's released — instead of racing an unbounded
    /// competing thread and counting statistical failures, which is flaky
    /// by construction (no finite retry can *guarantee* winning a fight
    /// against a thread that never stops trying).
    #[test]
    fn set_clipboard_recovers_after_a_bounded_external_hold() {
        let _guard = CLIPBOARD_TEST_LOCK.lock().unwrap();
        let holder_has_clipboard = std::sync::Arc::new(std::sync::Barrier::new(2));
        let holder_has_clipboard_2 = holder_has_clipboard.clone();
        const HOLD_TIME: Duration = Duration::from_millis(150);

        let holder = std::thread::spawn(move || unsafe {
            OpenClipboard(None).expect("test setup: holder thread must acquire the clipboard first");
            holder_has_clipboard_2.wait();
            std::thread::sleep(HOLD_TIME);
            let _ = CloseClipboard();
        });

        holder_has_clipboard.wait();
        // The retry budget (30 attempts * 20ms = 600ms) comfortably outlasts
        // the 150ms external hold started above.
        let result = set_clipboard_text_excluded_from_history("recovers-after-a-bounded-hold");
        holder.join().unwrap();

        assert!(result.is_ok(), "should recover once the external hold on the clipboard is released: {result:?}");
    }
}
