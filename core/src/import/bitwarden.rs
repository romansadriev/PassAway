//! Bitwarden unencrypted JSON export (`Tools → Export vault → .json`),
//! including `login.fido2Credentials` (passkeys).

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde::Deserialize;

use super::{non_empty, parse_iso8601_utc, ImportError, ImportReport};
use crate::passkey;
use crate::vault::VaultItem;

#[derive(Deserialize)]
struct Export {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    items: Vec<Item>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    #[serde(rename = "type")]
    kind: u8,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    login: Option<Login>,
    #[serde(default)]
    card: Option<Card>,
    #[serde(default)]
    identity: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default)]
    fields: Vec<Field>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Login {
    #[serde(default)]
    uris: Option<Vec<Uri>>,
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    #[serde(default)]
    fido2_credentials: Vec<Fido2Credential>,
}

#[derive(Deserialize)]
struct Uri {
    uri: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Card {
    cardholder_name: Option<String>,
    number: Option<String>,
    exp_month: Option<String>,
    exp_year: Option<String>,
    code: Option<String>,
}

#[derive(Deserialize)]
struct Field {
    name: Option<String>,
    value: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Fido2Credential {
    credential_id: String,
    key_algorithm: Option<String>,
    key_curve: Option<String>,
    key_value: String,
    rp_id: String,
    user_handle: Option<String>,
    user_name: Option<String>,
    creation_date: Option<String>,
}

const TYPE_LOGIN: u8 = 1;
const TYPE_NOTE: u8 = 2;
const TYPE_CARD: u8 = 3;
const TYPE_IDENTITY: u8 = 4;

pub fn import_bitwarden_json(content: &str) -> Result<ImportReport, ImportError> {
    // serde_json quotes offending values ("invalid type: string \"hunter2\""): position only.
    let export: Export = serde_json::from_str(content).map_err(|e| ImportError::Malformed(crate::error::redacted_json_error(&e)))?;
    if export.encrypted {
        return Err(ImportError::EncryptedExport);
    }

    let mut report = ImportReport::default();
    for item in export.items {
        let title = non_empty(item.name.as_deref()).unwrap_or_else(|| "Untitled".into());
        let notes = notes_with_custom_fields(item.notes.as_deref(), &item.fields);
        match item.kind {
            TYPE_LOGIN => {
                let login = item.login.unwrap_or(Login {
                    uris: None,
                    username: None,
                    password: None,
                    totp: None,
                    fido2_credentials: Vec::new(),
                });
                let uris: Vec<String> = login.uris.unwrap_or_default().into_iter().filter_map(|u| non_empty(u.uri.as_deref())).collect();
                let mut notes = notes;
                if uris.len() > 1 {
                    let extra = format!("Other URLs:\n{}", uris[1..].join("\n"));
                    notes = Some(match notes {
                        Some(n) => format!("{n}\n\n{extra}"),
                        None => extra,
                    });
                }

                for credential in &login.fido2_credentials {
                    match convert_passkey(credential, login.username.as_deref()) {
                        Ok(passkey) => report.items.push(passkey),
                        Err(reason) => report.skipped.push(format!("{title}: passkey for {} skipped ({reason})", credential.rp_id)),
                    }
                }

                // A passkey-only entry becomes just the passkey item(s); a
                // separate login is only worth creating if it holds a
                // password or other data beyond the username.
                let has_login_data = login.fido2_credentials.is_empty()
                    || login.password.as_deref().is_some_and(|p| !p.is_empty())
                    || login.totp.as_deref().is_some_and(|t| !t.is_empty())
                    || notes.is_some();
                if has_login_data {
                    report.items.push(VaultItem::Login {
                        title,
                        username: login.username.unwrap_or_default(),
                        password: login.password.unwrap_or_default(),
                        url: uris.first().cloned(),
                        totp_secret: non_empty(login.totp.as_deref()),
                        notes,
                    });
                }
            }
            TYPE_NOTE => report.items.push(VaultItem::Note {
                title,
                content: notes.unwrap_or_default(),
            }),
            TYPE_CARD => {
                let card = item.card.unwrap_or(Card {
                    cardholder_name: None,
                    number: None,
                    exp_month: None,
                    exp_year: None,
                    code: None,
                });
                let expiry = match (non_empty(card.exp_month.as_deref()), non_empty(card.exp_year.as_deref())) {
                    (Some(m), Some(y)) => format!("{:0>2}/{}", m, y),
                    (Some(m), None) => m,
                    (None, Some(y)) => y,
                    (None, None) => String::new(),
                };
                report.items.push(VaultItem::Card {
                    title,
                    cardholder_name: card.cardholder_name.unwrap_or_default(),
                    number: card.number.unwrap_or_default(),
                    expiry,
                    cvv: card.code.unwrap_or_default(),
                    notes,
                });
            }
            TYPE_IDENTITY => {
                // No identity type in PassAway: keep the data as a note.
                let mut lines: Vec<String> = item
                    .identity
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|(k, v)| v.as_str().filter(|s| !s.is_empty()).map(|s| format!("{k}: {s}")))
                    .collect();
                if let Some(n) = notes {
                    lines.push(String::new());
                    lines.push(n);
                }
                report.items.push(VaultItem::Note {
                    title,
                    content: lines.join("\n"),
                });
            }
            other => report.skipped.push(format!("{title}: unsupported Bitwarden item type {other}")),
        }
    }
    Ok(report)
}

fn notes_with_custom_fields(notes: Option<&str>, fields: &[Field]) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(n) = non_empty(notes) {
        parts.push(n);
    }
    let custom: Vec<String> = fields
        .iter()
        .filter_map(|f| Some(format!("{}: {}", f.name.as_deref()?, f.value.as_deref().unwrap_or(""))))
        .collect();
    if !custom.is_empty() {
        parts.push(custom.join("\n"));
    }
    (!parts.is_empty()).then(|| parts.join("\n\n"))
}

fn decode_b64_any(value: &str) -> Option<Vec<u8>> {
    let trimmed = value.trim().trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .ok()
        .or_else(|| STANDARD.decode(value.trim()).ok())
}

/// Bitwarden stores credential ids either as a GUID string (for credentials
/// it created itself — the GUID's 16 bytes are the id) or `b64.<base64url>`.
fn decode_credential_id(value: &str) -> Option<Vec<u8>> {
    if let Some(rest) = value.strip_prefix("b64.") {
        return decode_b64_any(rest);
    }
    uuid::Uuid::parse_str(value).ok().map(|u| u.as_bytes().to_vec())
}

fn convert_passkey(credential: &Fido2Credential, login_username: Option<&str>) -> Result<VaultItem, &'static str> {
    if credential.key_algorithm.as_deref().is_some_and(|a| a != "ECDSA") || credential.key_curve.as_deref().is_some_and(|c| c != "P-256") {
        return Err("only ES256 keys are supported");
    }
    let credential_id = decode_credential_id(&credential.credential_id).ok_or("bad credential id")?;
    let private_key = decode_b64_any(&credential.key_value).ok_or("bad key encoding")?;
    if !passkey::is_valid_private_key(&private_key) {
        return Err("private key is not valid PKCS#8 P-256");
    }
    let user_handle = credential.user_handle.as_deref().and_then(decode_b64_any).unwrap_or_default();
    Ok(VaultItem::Passkey {
        rp_id: credential.rp_id.to_ascii_lowercase(),
        user_handle,
        credential_id,
        private_key,
        username: non_empty(credential.user_name.as_deref()).or_else(|| non_empty(login_username)),
        created_at: credential.creation_date.as_deref().and_then(parse_iso8601_utc).unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_all_supported_item_types_and_passkeys() {
        let created = passkey::create_credential("https://example.com", "example.com", &[], &[0u8; 32], true).unwrap();
        let key_b64 = URL_SAFE_NO_PAD.encode(&created.private_key_pkcs8);
        let json = format!(
            r#"{{
            "encrypted": false,
            "folders": [],
            "items": [
                {{"type": 1, "name": "GitHub", "notes": null, "fields": [{{"name": "PIN", "value": "1234", "type": 1}}],
                  "login": {{"uris": [{{"uri": "https://github.com"}}, {{"uri": "https://gist.github.com"}}],
                             "username": "roman", "password": "hunter2", "totp": "JBSWY3DPEHPK3PXP", "fido2Credentials": []}}}},
                {{"type": 1, "name": "Example passkey",
                  "login": {{"uris": [], "username": "alice", "password": null, "totp": null,
                             "fido2Credentials": [{{"credentialId": "b64.AAECAw", "keyType": "public-key", "keyAlgorithm": "ECDSA",
                               "keyCurve": "P-256", "keyValue": "{key_b64}", "rpId": "Example.com", "userHandle": "dXNlcg",
                               "userName": "alice@example.com", "counter": "0", "discoverable": "true",
                               "creationDate": "2024-01-01T00:00:00.000Z"}}]}}}},
                {{"type": 2, "name": "Wifi", "notes": "password: abc", "secureNote": {{"type": 0}}}},
                {{"type": 3, "name": "Visa", "card": {{"cardholderName": "R S", "brand": "Visa", "number": "4111111111111111",
                  "expMonth": "3", "expYear": "2030", "code": "123"}}}},
                {{"type": 4, "name": "Me", "identity": {{"firstName": "Roman", "lastName": null}}}},
                {{"type": 5, "name": "SSH key"}}
            ]}}"#
        );

        let report = import_bitwarden_json(&json).unwrap();
        assert_eq!(report.skipped.len(), 1, "{:?}", report.skipped);
        assert_eq!(report.items.len(), 5);

        match &report.items[0] {
            VaultItem::Login { title, username, password, url, totp_secret, notes } => {
                assert_eq!((title.as_str(), username.as_str(), password.as_str()), ("GitHub", "roman", "hunter2"));
                assert_eq!(url.as_deref(), Some("https://github.com"));
                assert_eq!(totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
                let notes = notes.as_deref().unwrap();
                assert!(notes.contains("PIN: 1234") && notes.contains("https://gist.github.com"));
            }
            other => panic!("expected login, got {other:?}"),
        }
        match &report.items[1] {
            VaultItem::Passkey { rp_id, credential_id, user_handle, username, created_at, .. } => {
                assert_eq!(rp_id, "example.com");
                assert_eq!(credential_id, &vec![0, 1, 2, 3]);
                assert_eq!(user_handle, b"user");
                assert_eq!(username.as_deref(), Some("alice@example.com"));
                assert_eq!(*created_at, 1704067200);
            }
            other => panic!("expected passkey, got {other:?}"),
        }
        assert!(matches!(&report.items[2], VaultItem::Note { content, .. } if content == "password: abc"));
        assert!(matches!(&report.items[3], VaultItem::Card { expiry, cvv, .. } if expiry == "03/2030" && cvv == "123"));
        assert!(matches!(&report.items[4], VaultItem::Note { content, .. } if content.contains("firstName: Roman")));
    }

    #[test]
    fn guid_credential_ids_decode_to_their_bytes() {
        let id = decode_credential_id("00010203-0405-0607-0809-0a0b0c0d0e0f").unwrap();
        assert_eq!(id, (0u8..16).collect::<Vec<_>>());
    }

    #[test]
    fn corrupt_passkeys_are_skipped_not_imported() {
        let json = r#"{"encrypted": false, "items": [{"type": 1, "name": "x", "login": {"fido2Credentials": [
            {"credentialId": "b64.AAEC", "keyValue": "Z2FyYmFnZQ", "rpId": "example.com"}]}}]}"#;
        let report = import_bitwarden_json(json).unwrap();
        assert!(report.items.is_empty());
        assert_eq!(report.skipped.len(), 1);
    }

    #[test]
    fn encrypted_export_is_refused() {
        assert_eq!(import_bitwarden_json(r#"{"encrypted": true, "items": []}"#).err(), Some(ImportError::EncryptedExport));
    }
}
