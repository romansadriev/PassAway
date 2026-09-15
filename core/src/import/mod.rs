//! Importers from other password managers (ТЗ.md Phase 5). Every importer
//! produces plaintext `VaultItem`s in memory only; the caller seals them
//! into the vault immediately. Nothing here touches disk.
//!
//! Unencrypted exports of other managers are plaintext files full of
//! passwords: callers should tell the user to delete the source file after
//! a successful import.

mod bitwarden;
mod csv_generic;
mod keepass;

use crate::vault::VaultItem;

pub use bitwarden::import_bitwarden_json;
pub use csv_generic::import_csv;
pub use keepass::import_keepass_xml;

#[derive(Default)]
pub struct ImportReport {
    pub items: Vec<VaultItem>,
    /// Human-readable reasons for entries that were not imported.
    pub skipped: Vec<String>,
}

/// Counts only: skip reasons can name entries from the imported file.
impl std::fmt::Debug for ImportReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportReport").field("items", &self.items.len()).field("skipped", &self.skipped.len()).finish()
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ImportError {
    #[error("unrecognized file format")]
    UnknownFormat,
    #[error("this export is encrypted; export again as unencrypted JSON (then delete that file after importing)")]
    EncryptedExport,
    #[error("file is malformed: {0}")]
    Malformed(String),
}

/// Picks an importer from the content itself (not the file name, which is
/// often renamed): JSON → Bitwarden, XML → KeePass 2, otherwise CSV with
/// header auto-detection (Chrome, Bitwarden CSV, KeePassXC, 1Password…).
pub fn import_auto(content: &str) -> Result<ImportReport, ImportError> {
    let trimmed = content.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with('{') {
        import_bitwarden_json(trimmed)
    } else if trimmed.starts_with("<?xml") || trimmed.starts_with("<KeePassFile") {
        import_keepass_xml(trimmed)
    } else {
        import_csv(trimmed)
    }
}

fn non_empty(value: Option<&str>) -> Option<String> {
    value.map(str::trim).filter(|v| !v.is_empty()).map(str::to_string)
}

/// Parses the `YYYY-MM-DDTHH:MM:SS[.fff]Z` timestamps used by exports into
/// unix seconds; `None` for anything else.
fn parse_iso8601_utc(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.len() < 19 || bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' {
        return None;
    }
    let num = |range: std::ops::Range<usize>| value.get(range)?.parse::<i64>().ok();
    let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hour, minute, second) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Days from civil (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour * 3600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso8601_parsing() {
        assert_eq!(parse_iso8601_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_iso8601_utc("2024-02-29T12:34:56.789Z"), Some(1709210096));
        assert_eq!(parse_iso8601_utc("garbage"), None);
    }

    #[test]
    fn auto_detection_routes_by_content() {
        assert!(matches!(import_auto("{\"encrypted\": true}"), Err(ImportError::EncryptedExport)));
        assert!(import_auto("name,url,username,password\nx,https://x.com,u,p\n").unwrap().items.len() == 1);
        assert!(import_auto("\u{feff}<?xml version=\"1.0\"?><KeePassFile><Root></Root></KeePassFile>").is_ok());
    }

    #[test]
    fn malformed_files_are_reported_without_quoting_them() {
        let secret = "hunter2-Secret";
        let json = import_auto(&format!(r#"{{"encrypted": "{secret}"}}"#)).unwrap_err();
        let xml = import_auto(&format!("<?xml version=\"1.0\"?><KeePassFile>&{secret};</KeePassFile>")).unwrap_err();
        for error in [json, xml] {
            assert!(matches!(error, ImportError::Malformed(_)), "{error}");
            assert!(!error.to_string().contains(secret), "{error}");
        }
    }
}
