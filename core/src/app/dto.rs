//! Serializable shapes exchanged with UIs (Tauri IPC, wasm-bindgen, UniFFI
//! JSON). Plaintext secrets appear here only on the way to being displayed
//! or typed; they're never persisted in this form.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};

use super::AppError;
use crate::totp::TotpConfig;
use crate::vault::VaultItem;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ItemInput {
    Login {
        title: String,
        #[serde(default)]
        username: String,
        #[serde(default)]
        password: String,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        totp_secret: Option<String>,
        #[serde(default)]
        notes: Option<String>,
    },
    Note {
        title: String,
        #[serde(default)]
        content: String,
    },
    Card {
        title: String,
        #[serde(default)]
        cardholder_name: String,
        #[serde(default)]
        number: String,
        #[serde(default)]
        expiry: String,
        #[serde(default)]
        cvv: String,
        #[serde(default)]
        notes: Option<String>,
    },
}

fn optional(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn required_title(title: String) -> Result<String, AppError> {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return Err(AppError::Invalid("title is required".into()));
    }
    Ok(trimmed.to_string())
}

impl ItemInput {
    pub fn into_item(self) -> Result<VaultItem, AppError> {
        Ok(match self {
            ItemInput::Login { title, username, password, url, totp_secret, notes } => {
                let totp_secret = optional(totp_secret);
                if let Some(secret) = &totp_secret {
                    TotpConfig::parse(secret).map_err(|e| AppError::Invalid(format!("2FA secret: {e}")))?;
                }
                VaultItem::Login {
                    title: required_title(title)?,
                    username,
                    password,
                    url: optional(url),
                    totp_secret,
                    notes: optional(notes),
                }
            }
            ItemInput::Note { title, content } => VaultItem::Note {
                title: required_title(title)?,
                content,
            },
            ItemInput::Card { title, cardholder_name, number, expiry, cvv, notes } => VaultItem::Card {
                title: required_title(title)?,
                cardholder_name,
                number: number.chars().filter(|c| !c.is_whitespace()).collect(),
                expiry,
                cvv,
                notes: optional(notes),
            },
        })
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemSummary {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub subtitle: String,
    pub url: Option<String>,
    pub has_totp: bool,
    pub updated_at: i64,
}

impl ItemSummary {
    pub fn from_item(id: String, updated_at: i64, item: &VaultItem) -> Self {
        let (kind, title, subtitle, url, has_totp) = match item {
            VaultItem::Login { title, username, url, totp_secret, .. } => ("login", title.clone(), username.clone(), url.clone(), totp_secret.is_some()),
            VaultItem::Note { title, .. } => ("note", title.clone(), String::new(), None, false),
            VaultItem::Card { title, number, .. } => {
                let digits: Vec<char> = number.chars().filter(|c| c.is_ascii_digit()).collect();
                let last4: String = digits[digits.len().saturating_sub(4)..].iter().collect();
                ("card", title.clone(), format!("•••• {last4}"), None, false)
            }
            VaultItem::Passkey { rp_id, username, .. } => ("passkey", rp_id.clone(), username.clone().unwrap_or_default(), Some(format!("https://{rp_id}")), false),
        };
        Self {
            id,
            kind: kind.into(),
            title,
            subtitle,
            url,
            has_totp,
            updated_at,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ItemDetail {
    Login {
        id: String,
        title: String,
        username: String,
        password: String,
        url: Option<String>,
        totp_secret: Option<String>,
        notes: Option<String>,
        updated_at: i64,
    },
    Note {
        id: String,
        title: String,
        content: String,
        updated_at: i64,
    },
    Card {
        id: String,
        title: String,
        cardholder_name: String,
        number: String,
        expiry: String,
        cvv: String,
        notes: Option<String>,
        updated_at: i64,
    },
    /// The private key never leaves the core.
    Passkey {
        id: String,
        rp_id: String,
        username: Option<String>,
        credential_id: String,
        created_at: i64,
        updated_at: i64,
    },
}

impl ItemDetail {
    pub fn from_item(id: String, updated_at: i64, item: VaultItem) -> Self {
        match item {
            VaultItem::Login { title, username, password, url, totp_secret, notes } => ItemDetail::Login {
                id,
                title,
                username,
                password,
                url,
                totp_secret,
                notes,
                updated_at,
            },
            VaultItem::Note { title, content } => ItemDetail::Note { id, title, content, updated_at },
            VaultItem::Card { title, cardholder_name, number, expiry, cvv, notes } => ItemDetail::Card {
                id,
                title,
                cardholder_name,
                number,
                expiry,
                cvv,
                notes,
                updated_at,
            },
            VaultItem::Passkey { rp_id, username, credential_id, created_at, .. } => ItemDetail::Passkey {
                id,
                rp_id,
                username,
                credential_id: URL_SAFE_NO_PAD.encode(credential_id),
                created_at,
                updated_at,
            },
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginMatch {
    pub id: String,
    pub title: String,
    pub username: String,
    pub url: Option<String>,
    /// Same host (vs. only the same registrable domain).
    pub exact: bool,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSummary {
    pub imported: usize,
    /// Entries identical to an item already in the vault (not re-added).
    pub duplicates: usize,
    pub skipped: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCandidate {
    pub id: String,
    pub rp_id: String,
    pub username: Option<String>,
    pub credential_id: String,
}

// Debug shows ids, kinds and flags only. These types carry passwords, notes,
// titles and usernames, which must never reach a log line, panic message or
// error report.

impl std::fmt::Debug for ItemInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self {
            ItemInput::Login { .. } => "Login",
            ItemInput::Note { .. } => "Note",
            ItemInput::Card { .. } => "Card",
        };
        f.debug_struct(kind).finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ItemDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (kind, id) = match self {
            ItemDetail::Login { id, .. } => ("Login", id),
            ItemDetail::Note { id, .. } => ("Note", id),
            ItemDetail::Card { id, .. } => ("Card", id),
            ItemDetail::Passkey { id, .. } => ("Passkey", id),
        };
        f.debug_struct(kind).field("id", id).finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ItemSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ItemSummary").field("id", &self.id).field("kind", &self.kind).field("has_totp", &self.has_totp).finish_non_exhaustive()
    }
}

impl std::fmt::Debug for LoginMatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginMatch").field("id", &self.id).field("exact", &self.exact).finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ImportSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportSummary")
            .field("imported", &self.imported)
            .field("duplicates", &self.duplicates)
            .field("skipped", &self.skipped.len())
            .finish()
    }
}

impl std::fmt::Debug for PasskeyCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasskeyCandidate").field("id", &self.id).finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_input_normalizes_and_validates() {
        let input: ItemInput = serde_json::from_str(
            r#"{"kind":"login","title":"  Mail ","username":"u","password":"p","url":"  ","totp_secret":"JBSWY3DPEHPK3PXP"}"#,
        )
        .unwrap();
        match input.into_item().unwrap() {
            VaultItem::Login { title, url, totp_secret, notes, .. } => {
                assert_eq!(title, "Mail");
                assert_eq!(url, None);
                assert_eq!(totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
                assert_eq!(notes, None);
            }
            other => panic!("{other:?}"),
        }
        let bad_totp = ItemInput::Login {
            title: "x".into(),
            username: String::new(),
            password: String::new(),
            url: None,
            totp_secret: Some("not base32!".into()),
            notes: None,
        };
        assert!(matches!(bad_totp.into_item(), Err(AppError::Invalid(_))));
        assert!(matches!(ItemInput::Note { title: " ".into(), content: String::new() }.into_item(), Err(AppError::Invalid(_))));
    }

    #[test]
    fn card_summary_masks_number() {
        let card = VaultItem::Card {
            title: "Visa".into(),
            cardholder_name: "R".into(),
            number: "4111 1111 1111 1234".into(),
            expiry: "01/30".into(),
            cvv: "123".into(),
            notes: None,
        };
        assert_eq!(ItemSummary::from_item("id".into(), 0, &card).subtitle, "•••• 1234");
    }

    #[test]
    fn debug_output_never_contains_user_data() {
        let secret = "s3cret-Value-42";
        let input = ItemInput::Login {
            title: secret.into(),
            username: secret.into(),
            password: secret.into(),
            url: Some(secret.into()),
            totp_secret: Some(secret.into()),
            notes: Some(secret.into()),
        };
        let detail = ItemDetail::Card {
            id: "id".into(),
            title: secret.into(),
            cardholder_name: secret.into(),
            number: secret.into(),
            expiry: secret.into(),
            cvv: secret.into(),
            notes: Some(secret.into()),
            updated_at: 0,
        };
        let summary = ItemSummary {
            id: "id".into(),
            kind: "login".into(),
            title: secret.into(),
            subtitle: secret.into(),
            url: Some(secret.into()),
            has_totp: true,
            updated_at: 0,
        };
        let matched = LoginMatch { id: "id".into(), title: secret.into(), username: secret.into(), url: Some(secret.into()), exact: true };
        let candidate = PasskeyCandidate { id: "id".into(), rp_id: secret.into(), username: Some(secret.into()), credential_id: secret.into() };
        let import = ImportSummary { imported: 1, duplicates: 0, skipped: vec![secret.into()] };
        for text in [
            format!("{input:?}"),
            format!("{detail:#?}"),
            format!("{summary:?}"),
            format!("{matched:?}"),
            format!("{candidate:?}"),
            format!("{import:?}"),
        ] {
            assert!(!text.contains(secret), "{text}");
        }
    }
}
