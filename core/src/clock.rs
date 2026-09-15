//! Wall-clock time that also works in the browser: `std::time::SystemTime`
//! panics on `wasm32-unknown-unknown`, so the extension build reads
//! `Date.now()` instead.

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub fn now_unix() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}
