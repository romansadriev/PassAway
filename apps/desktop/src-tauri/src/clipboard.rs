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
        OpenClipboard(None).map_err(|e| format!("OpenClipboard failed: {e}"))?;
        let result = EmptyClipboard().map_err(|e| format!("EmptyClipboard failed: {e}"));
        let _ = CloseClipboard();
        result
    }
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
        OpenClipboard(None).map_err(|e| format!("OpenClipboard failed: {e}"))?;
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
