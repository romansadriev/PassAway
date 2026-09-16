//! High-level vault operations shared by every client: the Tauri commands,
//! the extension's wasm bindings and the Android UniFFI bindings are all thin
//! adapters over [`Vault`]. Anything security-relevant (password policy,
//! validation, matching, passkey origin checks, sync orchestration) is
//! implemented and tested once, here.

mod dto;
pub mod webauthn;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use dto::{ImportSummary, ItemDetail, ItemInput, ItemSummary, LoginMatch, PasskeyCandidate};

use crate::autofill::{self, MatchQuality};
use crate::crypto::{self, envelope, KdfParams, KdfProfile, VaultKey, WrapMethod};
use crate::error::{CryptoError, StoreError};
use crate::import::{self, ImportError};
use crate::passkey::{self, Ceremony, PasskeyError};
use crate::recovery;
use crate::sync::{self, MetaSyncOutcome, Remote, SyncError, SyncReport};
use crate::totp::{TotpCode, TotpConfig};
use crate::vault::{self, ItemStore, SealedItem, VaultItem, VaultMeta, VaultRecord};

pub const MIN_MASTER_PASSWORD_CHARS: usize = 12;
pub const EXPORT_FORMAT: &str = "passaway-encrypted-export";

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("wrong master password")]
    WrongPassword,
    #[error("invalid recovery words (check spelling and order)")]
    InvalidRecoveryWords,
    #[error("these recovery words belong to a different vault")]
    RecoveryMismatch,
    #[error("item not found")]
    NotFound,
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Import(#[from] ImportError),
    #[error(transparent)]
    Passkey(#[from] PasskeyError),
    #[error(transparent)]
    Sync(#[from] SyncError),
}

/// The master password is the one secret an attacker with a copy of the
/// encrypted vault (stolen laptop, compromised Google account) can attack
/// offline; Argon2id only slows guessing down. Require real strength, not
/// just length: at least 12 characters *and* a zxcvbn score of 3+ (resists
/// ~10^8 guesses in its model, i.e. not a dictionary word + digits).
pub fn validate_new_password(password: &str) -> Result<(), AppError> {
    if password.chars().count() < MIN_MASTER_PASSWORD_CHARS {
        return Err(AppError::Invalid(format!(
            "master password must be at least {MIN_MASTER_PASSWORD_CHARS} characters"
        )));
    }
    if zxcvbn::zxcvbn(password, &[]).score() < zxcvbn::Score::Three {
        return Err(AppError::Invalid(
            "master password is too easy to guess: use a longer passphrase, e.g. four or more unrelated words".into(),
        ));
    }
    Ok(())
}

fn parse_id(id: &str) -> Result<Uuid, AppError> {
    Uuid::parse_str(id).map_err(|_| AppError::NotFound)
}

/// Encrypted, self-contained backup (ТЗ.md section E): the synced key
/// wrappings plus every item's ciphertext. Opening it needs the master
/// password (or, via a normal vault, the recovery words) that was current
/// when it was exported.
#[derive(Debug, Serialize, Deserialize)]
pub struct EncryptedExport {
    pub format: String,
    pub version: u32,
    pub exported_at: i64,
    pub meta: VaultMeta,
    pub items: Vec<SealedItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncOutcome {
    pub report: SyncReport,
    /// The caller must persist `vault.meta()` when this is set.
    pub meta_changed: bool,
    /// The master password was changed on another device and that change
    /// was adopted here.
    pub password_changed_elsewhere: bool,
}

/// See [`Vault::diagnostics`]. Safe to show to anyone helping with a bug.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Diagnostics {
    pub core_version: &'static str,
    pub logins: usize,
    pub notes: usize,
    pub cards: usize,
    pub passkeys: usize,
    pub unreadable_items: usize,
    pub kdf_profile: String,
    pub unlock_methods: Vec<String>,
    pub metadata_authenticated: bool,
}

/// Who is asking for a passkey operation.
pub enum Caller<'a> {
    /// A web page; `origin` as reported by the browser (never by the page).
    Web { origin: &'a str },
    /// A native Android app, identified by the platform, plus the Digital
    /// Asset Links document fetched from `https://<rp_id>/.well-known/assetlinks.json`.
    AndroidApp {
        package: &'a str,
        cert_sha256: &'a [u8],
        asset_links_json: &'a str,
    },
}

impl Caller<'_> {
    /// The effective rp_id for this request, after verifying the caller may use it.
    fn resolve_rp_id(&self, requested: Option<&str>) -> Result<String, AppError> {
        let requested = requested.filter(|id| !id.is_empty()).map(str::to_ascii_lowercase);
        match self {
            Caller::Web { origin } => {
                let rp_id = match requested {
                    Some(id) => id,
                    None => webauthn::origin_host(origin)?,
                };
                passkey::validate_rp_id(origin, &rp_id)?;
                Ok(rp_id)
            }
            Caller::AndroidApp { package, cert_sha256, asset_links_json } => {
                let rp_id = requested.ok_or_else(|| AppError::Invalid("apps must specify an rpId".into()))?;
                passkey::android::validate_app_rp_id(&rp_id)?;
                if !passkey::android::asset_links_allow(asset_links_json, package, cert_sha256) {
                    return Err(AppError::Passkey(PasskeyError::RpIdMismatch));
                }
                Ok(rp_id)
            }
        }
    }

    fn client_data_origin(&self) -> String {
        match self {
            Caller::Web { origin } => origin.to_string(),
            Caller::AndroidApp { cert_sha256, .. } => passkey::android::apk_key_hash_origin(cert_sha256),
        }
    }
}

/// An unlocked vault. Dropping it drops (and zeroizes) the `VaultKey`.
pub struct Vault<S: ItemStore> {
    vault_key: VaultKey,
    meta: VaultMeta,
    store: S,
}

impl<S: ItemStore> Vault<S> {
    /// Creates a brand-new vault. Returns the recovery words, which must be
    /// shown to the user exactly once and never stored. The caller persists
    /// `vault.meta()`.
    pub fn create(password: &str, profile: KdfProfile, store: S) -> Result<(Self, String), AppError> {
        validate_new_password(password)?;
        let kdf_params = KdfParams::generate(profile);
        let master_key = crypto::kdf::derive_master_key(password, &kdf_params)?;
        let vault_key = VaultKey::generate();
        let wrapped_master = envelope::wrap_with_master_key(&master_key, &vault_key)?;
        let (kit, recovery_material) = recovery::generate_recovery_kit();
        let wrapped_recovery = envelope::wrap_with_recovery_key(&recovery_material, &vault_key)?;
        let mut meta = VaultMeta::new(kdf_params, vec![wrapped_master, wrapped_recovery]);
        meta.seal_mac(&vault_key);
        Ok((Self { vault_key, meta, store }, kit.mnemonic))
    }

    pub fn unlock(meta: VaultMeta, password: &str, store: S) -> Result<Self, AppError> {
        let vault_key = unwrap_with_password(&meta, password)?;
        // Metadata that came from sync always carries a MAC; if it doesn't
        // verify, the wrappings were not written by a holder of this key.
        if meta.meta_mac.is_some() && !meta.verify_mac(&vault_key) {
            return Err(AppError::Invalid("vault metadata failed authentication".into()));
        }
        Ok(Self { vault_key, meta, store })
    }

    /// Re-checks the master password of an unlocked vault (user verification
    /// for sensitive actions such as signing with a passkey).
    pub fn verify_master_password(&self, password: &str) -> Result<(), AppError> {
        use subtle::ConstantTimeEq;
        let candidate = unwrap_with_password(&self.meta, password)?;
        if bool::from(candidate.expose().ct_eq(self.vault_key.expose())) {
            Ok(())
        } else {
            Err(AppError::WrongPassword)
        }
    }

    /// Unlock with a key recovered from a platform keystore (DPAPI, Android
    /// Keystore, `chrome.storage.session`).
    pub fn unlock_with_key(meta: VaultMeta, vault_key: VaultKey, store: S) -> Self {
        Self { vault_key, meta, store }
    }

    /// Sets a new master password using the recovery words. The caller
    /// persists `vault.meta()` and marks it dirty for sync.
    pub fn recover(mut meta: VaultMeta, mnemonic: &str, new_password: &str, store: S) -> Result<Self, AppError> {
        let wrapped_recovery = meta
            .find(WrapMethod::RecoveryKey)
            .ok_or_else(|| AppError::Invalid("this vault has no recovery-key unlock method".into()))?;
        let material = recovery::recover_key_material(mnemonic).map_err(|_| AppError::InvalidRecoveryWords)?;
        let vault_key = envelope::unwrap_with_recovery_key(&material, wrapped_recovery).map_err(|_| AppError::RecoveryMismatch)?;
        validate_new_password(new_password)?;
        rewrap_master(&mut meta, &vault_key, new_password)?;
        let vault = Self { vault_key, meta, store };
        sync::engine::mark_meta_dirty(&vault.store)?;
        Ok(vault)
    }

    pub fn change_master_password(&mut self, current: &str, new_password: &str) -> Result<(), AppError> {
        self.verify_master_password(current)?;
        validate_new_password(new_password)?;
        rewrap_master(&mut self.meta, &self.vault_key, new_password)?;
        sync::engine::mark_meta_dirty(&self.store)?;
        Ok(())
    }

    pub fn meta(&self) -> &VaultMeta {
        &self.meta
    }

    pub fn meta_mut(&mut self) -> &mut VaultMeta {
        &mut self.meta
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn vault_key(&self) -> &VaultKey {
        &self.vault_key
    }

    /// Facts for a bug report: counts and settings only, never titles,
    /// usernames, URLs, passwords or any other item content.
    pub fn diagnostics(&self) -> Result<Diagnostics, AppError> {
        let mut report = Diagnostics {
            core_version: env!("CARGO_PKG_VERSION"),
            kdf_profile: format!("{:?}", self.meta.kdf_params.profile),
            unlock_methods: self.meta.wrapped_keys.iter().map(|w| format!("{:?}", w.method)).collect(),
            metadata_authenticated: self.meta.meta_mac.is_some() && self.meta.verify_mac(&self.vault_key),
            ..Diagnostics::default()
        };
        for sealed in self.store.list_active()? {
            match vault::unseal_item(&self.vault_key, &sealed).ok().and_then(|record| record.item) {
                Some(VaultItem::Login { .. }) => report.logins += 1,
                Some(VaultItem::Note { .. }) => report.notes += 1,
                Some(VaultItem::Card { .. }) => report.cards += 1,
                Some(VaultItem::Passkey { .. }) => report.passkeys += 1,
                None => report.unreadable_items += 1,
            }
        }
        Ok(report)
    }

    fn record(&self, id: &str) -> Result<VaultRecord, AppError> {
        let sealed = self.store.get(parse_id(id)?)?.ok_or(AppError::NotFound)?;
        let record = vault::unseal_item(&self.vault_key, &sealed)?;
        if record.deleted || record.item.is_none() {
            return Err(AppError::NotFound);
        }
        Ok(record)
    }

    fn active_records(&self) -> Result<Vec<VaultRecord>, AppError> {
        let mut records = Vec::new();
        for sealed in self.store.list_active()? {
            // One undecryptable row must not make the whole vault unusable.
            if let Ok(record) = vault::unseal_item(&self.vault_key, &sealed) {
                if record.item.is_some() {
                    records.push(record);
                }
            }
        }
        Ok(records)
    }

    pub fn list(&self) -> Result<Vec<ItemSummary>, AppError> {
        let mut summaries: Vec<ItemSummary> = self
            .active_records()?
            .iter()
            .map(|r| ItemSummary::from_item(r.id.to_string(), r.updated_at, r.item.as_ref().expect("filtered")))
            .collect();
        summaries.sort_by(|a, b| a.title.to_lowercase().cmp(&b.title.to_lowercase()).then(a.id.cmp(&b.id)));
        Ok(summaries)
    }

    pub fn get(&self, id: &str) -> Result<ItemDetail, AppError> {
        let record = self.record(id)?;
        Ok(ItemDetail::from_item(record.id.to_string(), record.updated_at, record.item.expect("checked")))
    }

    pub fn item(&self, id: &str) -> Result<VaultItem, AppError> {
        Ok(self.record(id)?.item.expect("checked"))
    }

    pub fn add(&self, input: ItemInput) -> Result<String, AppError> {
        self.add_item(input.into_item()?)
    }

    pub fn add_item(&self, item: VaultItem) -> Result<String, AppError> {
        let record = VaultRecord::new(item);
        self.store.save_local(&vault::seal_item(&self.vault_key, &record)?)?;
        Ok(record.id.to_string())
    }

    pub fn update(&self, id: &str, input: ItemInput) -> Result<(), AppError> {
        let existing = self.record(id)?;
        if matches!(existing.item, Some(VaultItem::Passkey { .. })) {
            return Err(AppError::Invalid("passkeys can't be edited".into()));
        }
        let updated = existing.updated(input.into_item()?);
        self.store.save_local(&vault::seal_item(&self.vault_key, &updated)?)?;
        Ok(())
    }

    pub fn delete(&self, id: &str) -> Result<(), AppError> {
        let existing = self.record(id)?;
        self.store.save_local(&vault::seal_item(&self.vault_key, &existing.tombstoned())?)?;
        Ok(())
    }

    fn add_unless_duplicate(&self, items: Vec<VaultItem>, summary: &mut ImportSummary) -> Result<(), AppError> {
        let mut existing: Vec<VaultItem> = self.active_records()?.into_iter().filter_map(|r| r.item).collect();
        for item in items {
            if existing.contains(&item) {
                summary.duplicates += 1;
                continue;
            }
            self.add_item(item.clone())?;
            existing.push(item);
            summary.imported += 1;
        }
        Ok(())
    }

    /// Imports another manager's export (format auto-detected).
    pub fn import(&self, content: &str) -> Result<ImportSummary, AppError> {
        let report = import::import_auto(content)?;
        let mut summary = ImportSummary {
            skipped: report.skipped,
            ..Default::default()
        };
        self.add_unless_duplicate(report.items, &mut summary)?;
        Ok(summary)
    }

    pub fn export_encrypted(&self) -> Result<String, AppError> {
        let mut meta = self.meta.clone();
        meta.wrapped_keys.retain(|w| !matches!(w.method, WrapMethod::DeviceKeystore(_)));
        let export = EncryptedExport {
            format: EXPORT_FORMAT.into(),
            version: 1,
            exported_at: crate::clock::now_unix(),
            meta,
            items: self.store.list_active()?,
        };
        serde_json::to_string_pretty(&export).map_err(|e| AppError::Invalid(e.to_string()))
    }

    /// Plain-text CSV for moving to another password manager, in Bitwarden's
    /// column layout (Bitwarden, KeePassXC and this importer all read it).
    ///
    /// Every password ends up in the file unencrypted, so the master password
    /// is required again here and callers must warn the user to delete the
    /// file afterwards. Passkeys are left out: their private keys are not
    /// exportable. Cards become secure notes, which is all the format carries.
    pub fn export_csv(&self, password: &str) -> Result<String, AppError> {
        self.verify_master_password(password)?;
        // One message for every failure mode of the writer: CSV errors quote
        // the row they choked on, and the rows here are passwords.
        fn failed<E>(_: E) -> AppError {
            AppError::Invalid("could not write the CSV file".into())
        }
        let mut writer = csv::Writer::from_writer(Vec::new());
        writer
            .write_record([
                "folder",
                "favorite",
                "type",
                "name",
                "notes",
                "fields",
                "reprompt",
                "login_uri",
                "login_username",
                "login_password",
                "login_totp",
            ])
            .map_err(failed)?;

        let note_row = |title: String, body: String| {
            [
                String::new(),
                String::new(),
                "note".to_string(),
                title,
                body,
                String::new(),
                "0".to_string(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ]
        };
        for record in self.active_records()? {
            let row = match record.item.expect("active records carry an item") {
                VaultItem::Login { title, username, password, url, totp_secret, notes } => [
                    String::new(),
                    String::new(),
                    "login".to_string(),
                    title,
                    notes.unwrap_or_default(),
                    String::new(),
                    "0".to_string(),
                    url.unwrap_or_default(),
                    username,
                    password,
                    totp_secret.unwrap_or_default(),
                ],
                VaultItem::Note { title, content } => note_row(title, content),
                VaultItem::Card { title, cardholder_name, number, expiry, cvv, notes } => {
                    let body = format!("Card number {number}, expires {expiry}, CVV {cvv}, cardholder {cardholder_name}");
                    note_row(title, match notes {
                        Some(extra) => format!("{body}\n{extra}"),
                        None => body,
                    })
                }
                VaultItem::Passkey { .. } => continue,
            };
            writer.write_record(&row).map_err(failed)?;
        }
        let bytes = writer.into_inner().map_err(failed)?;
        String::from_utf8(bytes).map_err(failed)
    }

    /// Restores items from an encrypted export, as new items (duplicates of
    /// existing items are skipped). `password` is the master password that
    /// was current when the export was made.
    pub fn import_encrypted(&self, json: &str, password: &str) -> Result<ImportSummary, AppError> {
        let export: EncryptedExport = serde_json::from_str(json).map_err(|_| AppError::Invalid("not a PassAway encrypted export".into()))?;
        if export.format != EXPORT_FORMAT || export.version != 1 {
            return Err(AppError::Invalid("not a PassAway encrypted export".into()));
        }
        let export_key = unwrap_with_password(&export.meta, password)?;
        let mut summary = ImportSummary::default();
        let mut items = Vec::new();
        for sealed in &export.items {
            match vault::unseal_item(&export_key, sealed) {
                Ok(VaultRecord { item: Some(item), .. }) => items.push(item),
                Ok(_) => {}
                Err(_) => summary.skipped.push(format!("item {} could not be decrypted", sealed.id)),
            }
        }
        self.add_unless_duplicate(items, &mut summary)?;
        Ok(summary)
    }

    /// Logins that may be offered on `page_url`, best matches first.
    pub fn match_logins(&self, page_url: &str) -> Result<Vec<LoginMatch>, AppError> {
        let mut matches = Vec::new();
        for record in self.active_records()? {
            if let Some(VaultItem::Login { title, username, url: Some(url), .. }) = &record.item {
                if let Some(quality) = autofill::match_url(url, page_url) {
                    matches.push(LoginMatch {
                        id: record.id.to_string(),
                        title: title.clone(),
                        username: username.clone(),
                        url: Some(url.clone()),
                        exact: quality == MatchQuality::Exact,
                    });
                }
            }
        }
        matches.sort_by(|a, b| b.exact.cmp(&a.exact).then(a.title.to_lowercase().cmp(&b.title.to_lowercase())));
        Ok(matches)
    }

    /// Android: logins for a native app (`androidapp://package` URLs), plus
    /// web matches when the app hosts a WebView on a known domain.
    /// `cert_fingerprints`: SHA-256 fingerprints of the requesting app's
    /// current signing certificates, as reported by the platform. Logins
    /// saved with a pinned certificate only match an app signed with it.
    pub fn match_android(&self, package_name: &str, web_domain: Option<&str>, cert_fingerprints: &[String]) -> Result<Vec<LoginMatch>, AppError> {
        let mut matches = Vec::new();
        for record in self.active_records()? {
            if let Some(VaultItem::Login { title, username, url: Some(url), .. }) = &record.item {
                let app_match = autofill::match_android_package(url, package_name, cert_fingerprints);
                let web_match = web_domain.and_then(|d| autofill::match_url(url, &format!("https://{d}/")));
                if app_match || web_match.is_some() {
                    matches.push(LoginMatch {
                        id: record.id.to_string(),
                        title: title.clone(),
                        username: username.clone(),
                        url: Some(url.clone()),
                        exact: app_match || web_match == Some(MatchQuality::Exact),
                    });
                }
            }
        }
        matches.sort_by(|a, b| b.exact.cmp(&a.exact).then(a.title.to_lowercase().cmp(&b.title.to_lowercase())));
        Ok(matches)
    }

    pub fn totp(&self, id: &str, now_unix: u64) -> Result<TotpCode, AppError> {
        match self.item(id)? {
            VaultItem::Login { totp_secret: Some(secret), .. } => Ok(TotpConfig::parse(&secret)
                .map_err(|e| AppError::Invalid(e.to_string()))?
                .code_at(now_unix)),
            _ => Err(AppError::Invalid("this item has no 2FA secret".into())),
        }
    }

    /// `navigator.credentials.create()` from a web origin. `client_data_hash`
    /// is supplied by Android privileged callers (browsers); otherwise
    /// `clientDataJSON` is built here from `origin`. Returns
    /// `RegistrationResponseJSON`.
    pub fn passkey_register(&self, options_json: &str, origin: &str, client_data_hash: Option<[u8; 32]>, user_verified: bool) -> Result<String, AppError> {
        self.passkey_register_as(options_json, &Caller::Web { origin }, client_data_hash, user_verified)
    }

    pub fn passkey_candidates(&self, options_json: &str, origin: &str) -> Result<Vec<PasskeyCandidate>, AppError> {
        self.passkey_candidates_as(options_json, &Caller::Web { origin })
    }

    pub fn passkey_assert(&self, options_json: &str, origin: &str, item_id: &str, client_data_hash: Option<[u8; 32]>, user_verified: bool) -> Result<String, AppError> {
        self.passkey_assert_as(options_json, &Caller::Web { origin }, item_id, client_data_hash, user_verified)
    }

    fn passkeys(&self) -> Result<Vec<(VaultRecord, String, Vec<u8>)>, AppError> {
        Ok(self
            .active_records()?
            .into_iter()
            .filter_map(|r| match &r.item {
                Some(VaultItem::Passkey { rp_id, credential_id, .. }) => {
                    let (rp, cred) = (rp_id.clone(), credential_id.clone());
                    Some((r, rp, cred))
                }
                _ => None,
            })
            .collect())
    }

    /// `user_verified`: the user re-proved who they are for this very request
    /// (master password re-entry, biometric/device credential). Sets the UV
    /// flag; a request demanding `userVerification: "required"` is refused
    /// without it.
    pub fn passkey_register_as(&self, options_json: &str, caller: &Caller, client_data_hash: Option<[u8; 32]>, user_verified: bool) -> Result<String, AppError> {
        let options: webauthn::CreationOptions = webauthn::parse(options_json)?;
        let rp_id = caller.resolve_rp_id(options.rp.id.as_deref())?;
        let requirement = options.authenticator_selection.as_ref().and_then(|s| s.user_verification.as_deref());
        if requirement == Some("required") && !user_verified {
            return Err(AppError::Invalid("NotAllowedError: this site requires user verification".into()));
        }

        let excluded: Vec<Vec<u8>> = options
            .exclude_credentials
            .iter()
            .filter_map(|c| webauthn::b64url_decode(&c.id).ok())
            .collect();
        if self.passkeys()?.iter().any(|(_, rp, cred)| rp == &rp_id && excluded.contains(cred)) {
            return Err(AppError::Invalid("InvalidStateError: a passkey for this account already exists".into()));
        }

        let client_data_json = match client_data_hash {
            Some(_) => None,
            None => Some(passkey::client_data_json(Ceremony::Create, &options.challenge, &caller.client_data_origin(), false)?),
        };
        let hash = client_data_hash.unwrap_or_else(|| passkey::sha256(client_data_json.as_deref().unwrap_or("").as_bytes()));
        let algs: Vec<i64> = options.pub_key_cred_params.iter().map(|p| p.alg).collect();
        let created = passkey::create_credential_unchecked(&rp_id, &algs, &hash, user_verified)?;

        let user_handle = webauthn::b64url_decode(&options.user.id)?;
        let username = Some(options.user.name.clone())
            .filter(|n| !n.is_empty())
            .or(options.user.display_name.clone());
        self.add_item(VaultItem::Passkey {
            rp_id,
            user_handle,
            credential_id: created.credential_id.clone(),
            private_key: created.private_key_pkcs8.clone(),
            username,
            created_at: crate::clock::now_unix(),
        })?;

        Ok(webauthn::registration_response(webauthn::RegistrationParts {
            credential_id: &created.credential_id,
            client_data_json: client_data_json.as_deref(),
            attestation_object: &created.attestation_object,
            authenticator_data: &created.authenticator_data,
            public_key_spki: &created.public_key_spki,
        })
        .to_string())
    }

    /// Stored passkeys usable for this `navigator.credentials.get()` call.
    /// The caller's right to the rp_id is verified first: a mismatch gets an
    /// error, never a candidate list.
    pub fn passkey_candidates_as(&self, options_json: &str, caller: &Caller) -> Result<Vec<PasskeyCandidate>, AppError> {
        let options: webauthn::RequestOptions = webauthn::parse(options_json)?;
        let rp_id = caller.resolve_rp_id(options.rp_id.as_deref())?;
        let allowed: Vec<Vec<u8>> = options
            .allow_credentials
            .iter()
            .filter_map(|c| webauthn::b64url_decode(&c.id).ok())
            .collect();
        Ok(self
            .passkeys()?
            .into_iter()
            .filter(|(_, rp, cred)| rp == &rp_id && (allowed.is_empty() || allowed.contains(cred)))
            .map(|(record, rp, cred)| PasskeyCandidate {
                id: record.id.to_string(),
                rp_id: rp,
                username: match record.item {
                    Some(VaultItem::Passkey { username, .. }) => username,
                    _ => None,
                },
                credential_id: webauthn::b64url(&cred),
            })
            .collect())
    }

    /// Signs the assertion with the chosen candidate. Returns
    /// `AuthenticationResponseJSON`.
    pub fn passkey_assert_as(&self, options_json: &str, caller: &Caller, item_id: &str, client_data_hash: Option<[u8; 32]>, user_verified: bool) -> Result<String, AppError> {
        let options: webauthn::RequestOptions = webauthn::parse(options_json)?;
        if options.user_verification.as_deref() == Some("required") && !user_verified {
            return Err(AppError::Invalid("NotAllowedError: this site requires user verification".into()));
        }
        let requested_rp = caller.resolve_rp_id(options.rp_id.as_deref())?;
        let candidates = self.passkey_candidates_as(options_json, caller)?;
        if !candidates.iter().any(|c| c.id == item_id) {
            return Err(AppError::Passkey(PasskeyError::RpIdMismatch));
        }
        let Some(VaultItem::Passkey { rp_id, user_handle, credential_id, private_key, .. }) = self.record(item_id)?.item else {
            return Err(AppError::NotFound);
        };

        let client_data_json = match client_data_hash {
            Some(_) => None,
            None => Some(passkey::client_data_json(Ceremony::Get, &options.challenge, &caller.client_data_origin(), false)?),
        };
        let hash = client_data_hash.unwrap_or_else(|| passkey::sha256(client_data_json.as_deref().unwrap_or("").as_bytes()));
        let assertion = passkey::get_assertion_unchecked(&requested_rp, &rp_id, &private_key, &hash, user_verified)?;
        Ok(webauthn::assertion_response(webauthn::AssertionParts {
            credential_id: &credential_id,
            client_data_json: client_data_json.as_deref(),
            authenticator_data: &assertion.authenticator_data,
            signature: &assertion.signature,
            user_handle: &user_handle,
        })
        .to_string())
    }

    /// One full sync: vault meta first (so a password change elsewhere is
    /// adopted), then items.
    pub async fn sync<R: Remote>(&mut self, remote: &R) -> Result<SyncOutcome, AppError> {
        let mac_before = self.meta.meta_mac.clone();
        let assigned_id = self.meta.ensure_vault_id();
        let meta_outcome = sync::sync_meta(&self.store, &mut self.meta, &self.vault_key, remote).await?;
        let report = sync::sync_items(&self.store, &self.vault_key, remote).await?;
        let adopted = matches!(meta_outcome, MetaSyncOutcome::Adopted | MetaSyncOutcome::ConflictRemoteKept);
        Ok(SyncOutcome {
            report,
            meta_changed: assigned_id || adopted || self.meta.meta_mac != mac_before,
            password_changed_elsewhere: adopted,
        })
    }

    /// Copies every item of this vault into `target` (another, already
    /// unlocked vault — e.g. the account vault found when first signing in)
    /// as new items. Used to merge a local-only vault into an account.
    pub fn copy_items_into<T: ItemStore>(&self, target: &Vault<T>) -> Result<ImportSummary, AppError> {
        let items = self.active_records()?.into_iter().filter_map(|r| r.item).collect();
        let mut summary = ImportSummary::default();
        target.add_unless_duplicate(items, &mut summary)?;
        Ok(summary)
    }
}

fn unwrap_with_password(meta: &VaultMeta, password: &str) -> Result<VaultKey, AppError> {
    let wrapped = meta
        .find(WrapMethod::MasterPassword)
        .ok_or_else(|| AppError::Invalid("vault has no master-password unlock method".into()))?;
    let master_key = crypto::kdf::derive_master_key(password, &meta.kdf_params)?;
    envelope::unwrap_with_master_key(&master_key, wrapped).map_err(|_| AppError::WrongPassword)
}

fn rewrap_master(meta: &mut VaultMeta, vault_key: &VaultKey, new_password: &str) -> Result<(), AppError> {
    let new_params = KdfParams::generate(meta.kdf_params.profile);
    let master_key = crypto::kdf::derive_master_key(new_password, &new_params)?;
    let wrapped = envelope::wrap_with_master_key(&master_key, vault_key)?;
    meta.kdf_params = new_params;
    meta.upsert(wrapped);
    meta.seal_mac(vault_key);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::MemoryStore;

    const PASSWORD: &str = "quiet-meadow lantern 4817";

    fn new_vault() -> (Vault<MemoryStore>, String) {
        Vault::create(PASSWORD, KdfProfile::Weak, MemoryStore::new()).unwrap()
    }

    fn login(title: &str, url: &str) -> ItemInput {
        ItemInput::Login {
            title: title.into(),
            username: "roman".into(),
            password: "pw".into(),
            url: Some(url.into()),
            totp_secret: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
            notes: None,
        }
    }

    #[test]
    fn create_unlock_recover_and_change_password() {
        let (vault, words) = new_vault();
        let meta = vault.meta().clone();
        let id = vault.add(login("GitHub", "https://github.com")).unwrap();
        let (_, _, store) = (vault.vault_key, vault.meta, vault.store);

        assert!(matches!(Vault::unlock(meta.clone(), "wrong password", MemoryStore::new()), Err(AppError::WrongPassword)));
        let unlocked = Vault::unlock(meta.clone(), PASSWORD, store).unwrap();
        assert_eq!(unlocked.list().unwrap().len(), 1);
        let store = unlocked.store;

        assert!(matches!(Vault::recover(meta.clone(), "abandon abandon", "new password!", MemoryStore::new()), Err(AppError::InvalidRecoveryWords)));
        assert!(matches!(Vault::recover(meta.clone(), &words, "short", MemoryStore::new()), Err(AppError::Invalid(_))));
        assert!(matches!(Vault::recover(meta.clone(), &words, "password1234", MemoryStore::new()), Err(AppError::Invalid(_))), "long but guessable");
        let mut recovered = Vault::recover(meta, &words, "brand-new orbit lantern 5521", store).unwrap();
        assert!(matches!(recovered.get(&id).unwrap(), ItemDetail::Login { .. }));
        assert_eq!(recovered.store().get_setting("sync.meta.dirty").unwrap().as_deref(), Some("1"));
        assert!(Vault::unlock(recovered.meta().clone(), PASSWORD, MemoryStore::new()).is_err());

        assert!(matches!(recovered.change_master_password("nope nope", "another cobalt harbor 9087"), Err(AppError::WrongPassword)));
        recovered.change_master_password("brand-new orbit lantern 5521", "another cobalt harbor 9087").unwrap();
        assert!(Vault::unlock(recovered.meta().clone(), "another cobalt harbor 9087", MemoryStore::new()).is_ok());
        assert!(recovered.verify_master_password("another cobalt harbor 9087").is_ok());
        assert!(matches!(recovered.verify_master_password("nope nope nope"), Err(AppError::WrongPassword)));

        // Tampered synced metadata is refused at unlock.
        let mut tampered = recovered.meta().clone();
        tampered.kdf_params.salt[0] ^= 1;
        tampered.seal_mac(&VaultKey::new([1u8; 32]));
        assert!(Vault::unlock(tampered, "another cobalt harbor 9087", MemoryStore::new()).is_err());
    }

    #[test]
    fn crud_matching_and_totp() {
        let (vault, _) = new_vault();
        let github = vault.add(login("GitHub", "https://github.com")).unwrap();
        vault.add(login("Evil", "https://github.com.evil.net")).unwrap();
        vault.add(ItemInput::Note { title: "note".into(), content: "x".into() }).unwrap();

        let matches = vault.match_logins("https://gist.github.com/new").unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].id, github);
        assert!(!matches[0].exact);

        let code = vault.totp(&github, 59).unwrap();
        assert_eq!(code.code, "287082");

        vault.update(&github, login("GitHub 2", "https://github.com")).unwrap();
        assert!(matches!(vault.get(&github).unwrap(), ItemDetail::Login { title, .. } if title == "GitHub 2"));
        vault.delete(&github).unwrap();
        assert!(matches!(vault.get(&github), Err(AppError::NotFound)));
        assert!(matches!(vault.get("not-a-uuid"), Err(AppError::NotFound)));
        assert_eq!(vault.list().unwrap().len(), 2);
    }

    #[test]
    fn import_skips_duplicates_and_encrypted_export_round_trips() {
        let (vault, _) = new_vault();
        let csv = "name,url,username,password\nSite,https://site.example,u,p\n";
        assert_eq!(vault.import(csv).unwrap().imported, 1);
        let again = vault.import(csv).unwrap();
        assert_eq!((again.imported, again.duplicates), (0, 1));

        let export = vault.export_encrypted().unwrap();
        assert!(!export.contains("site.example"), "export must not contain plaintext");

        let (other, _) = Vault::create("another cobalt harbor 9087", KdfProfile::Weak, MemoryStore::new()).unwrap();
        assert!(matches!(other.import_encrypted(&export, "wrong"), Err(AppError::WrongPassword)));
        assert_eq!(other.import_encrypted(&export, PASSWORD).unwrap().imported, 1);
        assert_eq!(other.list().unwrap()[0].title, "Site");
        assert!(other.import_encrypted("{}", PASSWORD).is_err());
    }

    #[test]
    fn csv_export_needs_the_master_password_and_imports_back() {
        let (vault, _) = new_vault();
        vault
            .add_item(VaultItem::Login {
                title: "Mail".into(),
                username: "alice".into(),
                password: "s3cret-Value-42".into(),
                url: Some("https://mail.example".into()),
                totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
                notes: Some("line one".into()),
            })
            .unwrap();
        vault.add_item(VaultItem::Note { title: "Door".into(), content: "1234".into() }).unwrap();
        vault
            .add_item(VaultItem::Card {
                title: "Visa".into(),
                cardholder_name: "R".into(),
                number: "4111111111111234".into(),
                expiry: "01/30".into(),
                cvv: "123".into(),
                notes: None,
            })
            .unwrap();
        vault
            .add_item(VaultItem::Passkey {
                rp_id: "webauthn.io".into(),
                user_handle: vec![1],
                credential_id: vec![2],
                private_key: vec![3],
                username: Some("alice".into()),
                created_at: 0,
            })
            .unwrap();

        assert!(matches!(vault.export_csv("not the master password"), Err(AppError::WrongPassword)));
        let csv = vault.export_csv(PASSWORD).unwrap();
        assert!(csv.contains("s3cret-Value-42"), "the point of this export is readable passwords");
        assert!(!csv.contains("webauthn.io"), "passkeys can't be exported");

        let (other, _) = Vault::create("another cobalt harbor 9087", KdfProfile::Weak, MemoryStore::new()).unwrap();
        let summary = other.import(&csv).unwrap();
        assert_eq!(summary.imported, 3, "login, note and card came back");
        let restored = other.list().unwrap();
        let mail = restored.iter().find(|i| i.title == "Mail").unwrap();
        assert!(mail.has_totp);
        match other.get(&mail.id).unwrap() {
            ItemDetail::Login { password, username, notes, .. } => {
                assert_eq!(password, "s3cret-Value-42");
                assert_eq!(username, "alice");
                assert_eq!(notes.as_deref(), Some("line one"));
            }
            other => panic!("{other:?}"),
        }
        assert!(restored.iter().any(|i| i.title == "Visa" && i.kind == "note"));
    }

    #[test]
    fn passkey_registration_and_assertion_via_webauthn_json() {
        let (vault, _) = new_vault();
        let create = r#"{"rp":{"id":"webauthn.io","name":"WebAuthn.io"},"user":{"id":"dXNlci0x","name":"alice","displayName":"Alice"},
            "challenge":"Y2hhbGxlbmdlLTE","pubKeyCredParams":[{"type":"public-key","alg":-7},{"type":"public-key","alg":-257}],
            "excludeCredentials":[],"authenticatorSelection":{"residentKey":"required"},"attestation":"none"}"#;

        // A phishing origin cannot register for webauthn.io.
        assert!(matches!(vault.passkey_register(create, "https://webauthn.io.evil.com", None, true), Err(AppError::Passkey(_))));

        let response: serde_json::Value = serde_json::from_str(&vault.passkey_register(create, "https://webauthn.io", None, true).unwrap()).unwrap();
        let credential_id = response["id"].as_str().unwrap().to_string();
        let client_data = webauthn::b64url_decode(response["response"]["clientDataJSON"].as_str().unwrap()).unwrap();
        assert!(String::from_utf8(client_data).unwrap().contains("\"origin\":\"https://webauthn.io\""));

        // Re-registering an excluded credential fails.
        let exclude = create.replace("\"excludeCredentials\":[]", &format!("\"excludeCredentials\":[{{\"type\":\"public-key\",\"id\":\"{credential_id}\"}}]"));
        assert!(matches!(vault.passkey_register(&exclude, "https://webauthn.io", None, true), Err(AppError::Invalid(_))));

        let get = format!(r#"{{"challenge":"Z2V0LTE","rpId":"webauthn.io","allowCredentials":[{{"type":"public-key","id":"{credential_id}"}}]}}"#);
        let candidates = vault.passkey_candidates(&get, "https://webauthn.io").unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].username.as_deref(), Some("alice"));

        // Origin mismatch: no candidates leak, no assertion is produced.
        assert!(vault.passkey_candidates(&get, "https://evil.com").is_err());
        assert!(vault.passkey_assert(&get, "https://evil.com", &candidates[0].id, None, true).is_err());
        let evil_rp = get.replace("\"rpId\":\"webauthn.io\"", "\"rpId\":\"evil.com\"");
        assert!(vault.passkey_assert(&evil_rp, "https://evil.com", &candidates[0].id, None, true).is_err());

        let assertion: serde_json::Value =
            serde_json::from_str(&vault.passkey_assert(&get, "https://webauthn.io", &candidates[0].id, None, true).unwrap()).unwrap();
        let flags = webauthn::b64url_decode(assertion["response"]["authenticatorData"].as_str().unwrap()).unwrap()[32];
        assert_eq!(flags & 0x04, 0x04, "UV set after verification");
        let unverified: serde_json::Value =
            serde_json::from_str(&vault.passkey_assert(&get, "https://webauthn.io", &candidates[0].id, None, false).unwrap()).unwrap();
        let flags = webauthn::b64url_decode(unverified["response"]["authenticatorData"].as_str().unwrap()).unwrap()[32];
        assert_eq!(flags & 0x04, 0, "UV never claimed without verification");
        let required = get.replace("\"challenge\"", "\"userVerification\":\"required\",\"challenge\"");
        assert!(vault.passkey_assert(&required, "https://webauthn.io", &candidates[0].id, None, false).is_err());
        assert_eq!(assertion["id"], credential_id.as_str());
        assert_eq!(webauthn::b64url_decode(assertion["response"]["userHandle"].as_str().unwrap()).unwrap(), b"user-1");

        // Verify the signature against the public key returned at registration.
        use p256::ecdsa::signature::Verifier;
        use p256::pkcs8::DecodePublicKey;
        let spki = webauthn::b64url_decode(response["response"]["publicKey"].as_str().unwrap()).unwrap();
        let key = p256::ecdsa::VerifyingKey::from_public_key_der(&spki).unwrap();
        let mut signed = webauthn::b64url_decode(assertion["response"]["authenticatorData"].as_str().unwrap()).unwrap();
        let cdj = webauthn::b64url_decode(assertion["response"]["clientDataJSON"].as_str().unwrap()).unwrap();
        signed.extend_from_slice(&passkey::sha256(&cdj));
        let sig = p256::ecdsa::Signature::from_der(&webauthn::b64url_decode(assertion["response"]["signature"].as_str().unwrap()).unwrap()).unwrap();
        key.verify(&signed, &sig).unwrap();

        // Passkeys are listed but can't be edited through ItemInput.
        assert!(matches!(vault.update(&candidates[0].id, login("x", "https://x")), Err(AppError::Invalid(_))));
    }

    #[test]
    fn android_app_passkeys_require_digital_asset_links() {
        let (vault, _) = new_vault();
        let cert = [0x42u8; 32];
        let fp = passkey::android::fingerprint(&cert);
        let links = format!(
            r#"[{{"relation":["delegate_permission/common.get_login_creds"],"target":{{"namespace":"android_app","package_name":"com.bank.app","sha256_cert_fingerprints":["{fp}"]}}}}]"#
        );
        let app = Caller::AndroidApp { package: "com.bank.app", cert_sha256: &cert, asset_links_json: &links };
        let impostor = Caller::AndroidApp { package: "com.evil.app", cert_sha256: &cert, asset_links_json: &links };
        let create = r#"{"rp":{"id":"bank.com"},"user":{"id":"dQ","name":"roman"},"challenge":"Yw","pubKeyCredParams":[{"type":"public-key","alg":-7}]}"#;

        assert!(vault.passkey_register_as(create, &impostor, None, true).is_err());
        let no_rp = r#"{"rp":{},"user":{"id":"dQ","name":"roman"},"challenge":"Yw"}"#;
        assert!(vault.passkey_register_as(no_rp, &app, None, true).is_err());

        let response: serde_json::Value = serde_json::from_str(&vault.passkey_register_as(create, &app, None, true).unwrap()).unwrap();
        let cdj = String::from_utf8(webauthn::b64url_decode(response["response"]["clientDataJSON"].as_str().unwrap()).unwrap()).unwrap();
        assert!(cdj.contains("android:apk-key-hash:"), "{cdj}");

        let get = r#"{"challenge":"Yw","rpId":"bank.com"}"#;
        assert!(vault.passkey_candidates_as(get, &impostor).is_err());
        let candidates = vault.passkey_candidates_as(get, &app).unwrap();
        assert_eq!(candidates.len(), 1);
        // The browser path for the real site sees the same passkey…
        assert_eq!(vault.passkey_candidates(get, "https://bank.com").unwrap().len(), 1);
        // …and a browser-supplied client data hash is used as-is.
        assert!(vault.passkey_assert_as(get, &app, &candidates[0].id, Some([7u8; 32]), true).is_ok());
        assert!(vault.passkey_assert_as(get, &impostor, &candidates[0].id, None, true).is_err());
    }

    #[test]
    fn copy_items_into_another_vault() {
        let (local, _) = new_vault();
        local.add(login("A", "https://a.example")).unwrap();
        let (account, _) = Vault::create("account violet summit 3310", KdfProfile::Weak, MemoryStore::new()).unwrap();
        assert_eq!(local.copy_items_into(&account).unwrap().imported, 1);
        assert_eq!(local.copy_items_into(&account).unwrap().duplicates, 1);
    }
}
