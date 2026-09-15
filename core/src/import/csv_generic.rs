//! CSV exports with header auto-detection. Covers the common formats:
//!
//! - Chrome / Edge: `name,url,username,password[,note]`
//! - Bitwarden CSV: `folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp`
//! - KeePassXC: `Group,Title,Username,Password,URL,Notes,TOTP,…`
//! - 1Password / generic: `Title,Url,Username,Password,Notes,OTPAuth`

use super::{non_empty, ImportError, ImportReport};
use crate::vault::VaultItem;

#[derive(Default)]
struct Columns {
    title: Option<usize>,
    url: Option<usize>,
    username: Option<usize>,
    password: Option<usize>,
    notes: Option<usize>,
    totp: Option<usize>,
    kind: Option<usize>,
}

fn detect_columns(headers: &csv::StringRecord) -> Columns {
    let mut columns = Columns::default();
    for (index, header) in headers.iter().enumerate() {
        let normalized = header.trim().trim_start_matches('\u{feff}').to_ascii_lowercase();
        let slot = match normalized.as_str() {
            "name" | "title" => &mut columns.title,
            "url" | "login_uri" | "website" | "web site" => &mut columns.url,
            "username" | "login_username" | "user name" | "login" => &mut columns.username,
            "password" | "login_password" => &mut columns.password,
            "note" | "notes" | "comments" => &mut columns.notes,
            "totp" | "login_totp" | "otpauth" | "otp" | "one-time password" => &mut columns.totp,
            "type" => &mut columns.kind,
            _ => continue,
        };
        slot.get_or_insert(index);
    }
    columns
}

pub fn import_csv(content: &str) -> Result<ImportReport, ImportError> {
    let mut reader = csv::ReaderBuilder::new().flexible(true).from_reader(content.as_bytes());
    let headers = reader.headers().map_err(|e| ImportError::Malformed(e.to_string()))?.clone();
    let columns = detect_columns(&headers);
    if columns.password.is_none() && columns.username.is_none() {
        return Err(ImportError::UnknownFormat);
    }

    let mut report = ImportReport::default();
    for (row_index, record) in reader.records().enumerate() {
        let record = match record {
            Ok(r) => r,
            Err(e) => {
                report.skipped.push(format!("row {}: {e}", row_index + 2));
                continue;
            }
        };
        let get = |column: Option<usize>| column.and_then(|i| record.get(i));

        let url = non_empty(get(columns.url));
        let notes = non_empty(get(columns.notes));
        let title = non_empty(get(columns.title))
            .or_else(|| url.as_deref().and_then(crate::autofill::parse_saved_url).and_then(|u| u.host_str().map(str::to_string)))
            .unwrap_or_else(|| "Untitled".into());

        // Bitwarden CSV marks secure notes with type=note.
        if get(columns.kind).is_some_and(|k| k.eq_ignore_ascii_case("note")) {
            report.items.push(VaultItem::Note {
                title,
                content: notes.unwrap_or_default(),
            });
            continue;
        }

        let username = get(columns.username).unwrap_or("").to_string();
        let password = get(columns.password).unwrap_or("").to_string();
        if username.is_empty() && password.is_empty() && url.is_none() {
            report.skipped.push(format!("row {}: empty entry", row_index + 2));
            continue;
        }
        report.items.push(VaultItem::Login {
            title,
            username,
            password,
            url,
            totp_secret: non_empty(get(columns.totp)),
            notes,
        });
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chrome_csv() {
        let csv = "name,url,username,password,note\n\
                   github.com,https://github.com/login,roman,\"pa,ss\"\"word\",\n\
                   ,https://example.com/,alice,secret,remember me\n";
        let report = import_csv(csv).unwrap();
        assert_eq!(report.items.len(), 2);
        assert!(matches!(&report.items[0], VaultItem::Login { password, notes: None, .. } if password == "pa,ss\"word"));
        assert!(matches!(&report.items[1], VaultItem::Login { title, notes: Some(n), .. } if title == "example.com" && n == "remember me"));
    }

    #[test]
    fn bitwarden_csv_with_notes() {
        let csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
                   ,,login,Mail,,,0,https://mail.example.com,bob,pw,otpauth://totp/x?secret=JBSWY3DP\n\
                   ,,note,Door code,1234,,0,,,,\n";
        let report = import_csv(csv).unwrap();
        assert_eq!(report.items.len(), 2);
        assert!(matches!(&report.items[0], VaultItem::Login { totp_secret: Some(t), .. } if t.starts_with("otpauth://")));
        assert!(matches!(&report.items[1], VaultItem::Note { content, .. } if content == "1234"));
    }

    #[test]
    fn keepassxc_csv() {
        let csv = "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\
                   \"Root/Web\",\"Forum\",\"u\",\"p\",\"https://forum.example\",\"\",\"\",\"0\",\"2024-01-01T00:00:00Z\",\"2024-01-01T00:00:00Z\"\n";
        let report = import_csv(csv).unwrap();
        assert!(matches!(&report.items[0], VaultItem::Login { title, url: Some(u), totp_secret: None, .. } if title == "Forum" && u == "https://forum.example"));
    }

    #[test]
    fn unrelated_csv_is_rejected() {
        assert_eq!(import_csv("a,b,c\n1,2,3\n").err(), Some(ImportError::UnknownFormat));
    }
}
