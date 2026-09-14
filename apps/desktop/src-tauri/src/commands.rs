//! Tauri commands: the entire surface the React frontend talks to. Kept as
//! thin glue over `passaway-core` — crypto/vault logic lives there, this
//! file only does (de)serialization, session-state bookkeeping and mapping
//! core errors to strings (Tauri's IPC error channel).

use serde::{Deserialize, Serialize};
use tauri::State;
use uuid::Uuid;

use passaway_core::crypto::keys::DeviceKeyMaterial;
use passaway_core::crypto::{self, envelope, DevicePlatform, KdfParams, KdfProfile, VaultKey, WrapMethod};
use passaway_core::generator::{self, PasswordPolicy};
use passaway_core::recovery;
use passaway_core::vault::{self, LocalStore, VaultItem, VaultMeta, VaultRecord};

use crate::state::{AppState, Session};
use crate::{autotype, clipboard, dpapi};

type CmdResult<T> = Result<T, String>;

#[derive(Serialize)]
pub struct ItemSummary {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub subtitle: String,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ItemDetail {
    Login {
        title: String,
        username: String,
        password: String,
        url: Option<String>,
        notes: Option<String>,
    },
    Note {
        title: String,
        content: String,
    },
    Card {
        title: String,
        cardholder_name: String,
        number: String,
        expiry: String,
        cvv: String,
        notes: Option<String>,
    },
    Passkey {
        rp_id: String,
        username: Option<String>,
    },
}

fn item_summary(record: &VaultRecord) -> Option<ItemSummary> {
    let id = record.id.to_string();
    match record.item.as_ref()? {
        VaultItem::Login { title, username, .. } => Some(ItemSummary {
            id,
            kind: "login".into(),
            title: title.clone(),
            subtitle: username.clone(),
        }),
        VaultItem::Note { title, .. } => Some(ItemSummary {
            id,
            kind: "note".into(),
            title: title.clone(),
            subtitle: String::new(),
        }),
        VaultItem::Card { title, number, .. } => {
            let last4: String = number.chars().rev().take(4).collect::<String>().chars().rev().collect();
            Some(ItemSummary {
                id,
                kind: "card".into(),
                title: title.clone(),
                subtitle: format!("•••• {last4}"),
            })
        }
        VaultItem::Passkey { rp_id, username, .. } => Some(ItemSummary {
            id,
            kind: "passkey".into(),
            title: rp_id.clone(),
            subtitle: username.clone().unwrap_or_default(),
        }),
    }
}

fn item_detail(item: VaultItem) -> ItemDetail {
    match item {
        VaultItem::Login { title, username, password, url, notes, .. } => ItemDetail::Login { title, username, password, url, notes },
        VaultItem::Note { title, content } => ItemDetail::Note { title, content },
        VaultItem::Card { title, cardholder_name, number, expiry, cvv, notes } => {
            ItemDetail::Card { title, cardholder_name, number, expiry, cvv, notes }
        }
        VaultItem::Passkey { rp_id, username, .. } => ItemDetail::Passkey { rp_id, username },
    }
}

fn save_meta(state: &AppState, meta: &VaultMeta) -> CmdResult<()> {
    let bytes = serde_json::to_vec_pretty(meta).map_err(|e| e.to_string())?;
    std::fs::write(state.meta_path(), bytes).map_err(|e| e.to_string())
}

fn load_meta(state: &AppState) -> CmdResult<VaultMeta> {
    let bytes = std::fs::read(state.meta_path()).map_err(|_| "no vault found".to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

fn find_record(session: &Session, id: &str) -> CmdResult<VaultRecord> {
    let uuid = Uuid::parse_str(id).map_err(|_| "invalid item id".to_string())?;
    let sealed = session.store.get(uuid).map_err(|e| e.to_string())?.ok_or("item not found")?;
    vault::unseal_item(&session.vault_key, &sealed).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn vault_exists(state: State<AppState>) -> bool {
    state.meta_path().exists()
}

#[tauri::command]
pub fn is_unlocked(state: State<AppState>) -> bool {
    state.is_unlocked()
}

#[tauri::command]
pub fn init_vault(password: String, state: State<AppState>) -> CmdResult<String> {
    if state.meta_path().exists() {
        return Err("a vault already exists".into());
    }
    if password.len() < 8 {
        return Err("master password must be at least 8 characters".into());
    }
    std::fs::create_dir_all(&state.vault_dir).map_err(|e| e.to_string())?;

    let kdf_params = KdfParams::generate(KdfProfile::Standard);
    let master_key = crypto::kdf::derive_master_key(&password, &kdf_params).map_err(|e| e.to_string())?;
    let vault_key = VaultKey::generate();
    let wrapped_master = envelope::wrap_with_master_key(&master_key, &vault_key).map_err(|e| e.to_string())?;

    let (recovery_kit, recovery_material) = recovery::generate_recovery_kit();
    let wrapped_recovery = envelope::wrap_with_recovery_key(&recovery_material, &vault_key).map_err(|e| e.to_string())?;

    let meta = VaultMeta::new(kdf_params, vec![wrapped_master, wrapped_recovery]);
    save_meta(&state, &meta)?;

    let store = LocalStore::open(&state.items_db_path()).map_err(|e| e.to_string())?;
    *state.session.lock().unwrap() = Some(Session {
        vault_key,
        meta,
        store,
        autotype_selection: None,
    });
    state.touch_activity();

    Ok(recovery_kit.mnemonic)
}

#[tauri::command]
pub fn unlock(password: String, state: State<AppState>) -> CmdResult<()> {
    let meta = load_meta(&state)?;
    let wrapped = meta.find(WrapMethod::MasterPassword).ok_or("vault has no master-password unlock method")?;
    let master_key = crypto::kdf::derive_master_key(&password, &meta.kdf_params).map_err(|e| e.to_string())?;
    let vault_key = envelope::unwrap_with_master_key(&master_key, wrapped).map_err(|_| "wrong master password".to_string())?;
    let store = LocalStore::open(&state.items_db_path()).map_err(|e| e.to_string())?;

    *state.session.lock().unwrap() = Some(Session {
        vault_key,
        meta,
        store,
        autotype_selection: None,
    });
    state.touch_activity();
    Ok(())
}

#[tauri::command]
pub fn lock(state: State<AppState>) {
    state.lock();
}

#[tauri::command]
pub fn list_items(state: State<AppState>) -> CmdResult<Vec<ItemSummary>> {
    state.touch_activity();
    let session_guard = state.session.lock().unwrap();
    let session = session_guard.as_ref().ok_or("vault is locked")?;
    let sealed_items = session.store.list_active().map_err(|e| e.to_string())?;
    let mut summaries = Vec::new();
    for sealed in sealed_items {
        let record = vault::unseal_item(&session.vault_key, &sealed).map_err(|e| e.to_string())?;
        if let Some(summary) = item_summary(&record) {
            summaries.push(summary);
        }
    }
    Ok(summaries)
}

#[tauri::command]
pub fn get_item(id: String, state: State<AppState>) -> CmdResult<ItemDetail> {
    state.touch_activity();
    let session_guard = state.session.lock().unwrap();
    let session = session_guard.as_ref().ok_or("vault is locked")?;
    let record = find_record(session, &id)?;
    let item = record.item.ok_or("item not found")?;
    Ok(item_detail(item))
}

#[derive(Deserialize)]
pub struct LoginInput {
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: Option<String>,
    pub notes: Option<String>,
}

#[tauri::command]
pub fn add_login(input: LoginInput, state: State<AppState>) -> CmdResult<String> {
    state.touch_activity();
    let session_guard = state.session.lock().unwrap();
    let session = session_guard.as_ref().ok_or("vault is locked")?;
    let item = VaultItem::Login {
        title: input.title,
        username: input.username,
        password: input.password,
        url: input.url,
        totp_secret: None,
        notes: input.notes,
    };
    let record = VaultRecord::new(item);
    let sealed = vault::seal_item(&session.vault_key, &record).map_err(|e| e.to_string())?;
    session.store.upsert(&sealed).map_err(|e| e.to_string())?;
    Ok(record.id.to_string())
}

#[tauri::command]
pub fn update_login(id: String, input: LoginInput, state: State<AppState>) -> CmdResult<()> {
    state.touch_activity();
    let session_guard = state.session.lock().unwrap();
    let session = session_guard.as_ref().ok_or("vault is locked")?;
    let existing = find_record(session, &id)?;
    let item = VaultItem::Login {
        title: input.title,
        username: input.username,
        password: input.password,
        url: input.url,
        totp_secret: None,
        notes: input.notes,
    };
    let updated = existing.updated(item);
    let sealed = vault::seal_item(&session.vault_key, &updated).map_err(|e| e.to_string())?;
    session.store.upsert(&sealed).map_err(|e| e.to_string())?;
    Ok(())
}

#[derive(Deserialize)]
pub struct NoteInput {
    pub title: String,
    pub content: String,
}

#[tauri::command]
pub fn add_note(input: NoteInput, state: State<AppState>) -> CmdResult<String> {
    state.touch_activity();
    let session_guard = state.session.lock().unwrap();
    let session = session_guard.as_ref().ok_or("vault is locked")?;
    let record = VaultRecord::new(VaultItem::Note { title: input.title, content: input.content });
    let sealed = vault::seal_item(&session.vault_key, &record).map_err(|e| e.to_string())?;
    session.store.upsert(&sealed).map_err(|e| e.to_string())?;
    Ok(record.id.to_string())
}

#[derive(Deserialize)]
pub struct CardInput {
    pub title: String,
    pub cardholder_name: String,
    pub number: String,
    pub expiry: String,
    pub cvv: String,
    pub notes: Option<String>,
}

#[tauri::command]
pub fn add_card(input: CardInput, state: State<AppState>) -> CmdResult<String> {
    state.touch_activity();
    let session_guard = state.session.lock().unwrap();
    let session = session_guard.as_ref().ok_or("vault is locked")?;
    let record = VaultRecord::new(VaultItem::Card {
        title: input.title,
        cardholder_name: input.cardholder_name,
        number: input.number,
        expiry: input.expiry,
        cvv: input.cvv,
        notes: input.notes,
    });
    let sealed = vault::seal_item(&session.vault_key, &record).map_err(|e| e.to_string())?;
    session.store.upsert(&sealed).map_err(|e| e.to_string())?;
    Ok(record.id.to_string())
}

#[tauri::command]
pub fn delete_item(id: String, state: State<AppState>) -> CmdResult<()> {
    state.touch_activity();
    let session_guard = state.session.lock().unwrap();
    let session = session_guard.as_ref().ok_or("vault is locked")?;
    let record = find_record(session, &id)?;
    let tombstone = record.tombstoned();
    let sealed = vault::seal_item(&session.vault_key, &tombstone).map_err(|e| e.to_string())?;
    session.store.upsert(&sealed).map_err(|e| e.to_string())?;
    Ok(())
}

#[derive(Deserialize)]
pub struct GeneratePasswordInput {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
}

#[tauri::command]
pub fn generate_password_cmd(input: GeneratePasswordInput) -> String {
    let policy = PasswordPolicy {
        length: input.length,
        lowercase: input.lowercase,
        uppercase: input.uppercase,
        digits: input.digits,
        symbols: input.symbols,
    };
    generator::generate_password(&policy)
}

#[tauri::command]
pub fn generate_passphrase_cmd(word_count: usize) -> String {
    generator::generate_passphrase(word_count, "-")
}

#[tauri::command]
pub fn copy_to_clipboard(text: String) -> CmdResult<()> {
    clipboard::copy_secret(&text)
}

#[tauri::command]
pub fn get_auto_lock_seconds(state: State<AppState>) -> u64 {
    state.auto_lock_seconds()
}

#[tauri::command]
pub fn set_auto_lock_seconds(seconds: u64, state: State<AppState>) {
    state.set_auto_lock_seconds(seconds);
}

#[tauri::command]
pub fn recover_with_kit(mnemonic: String, new_password: String, state: State<AppState>) -> CmdResult<()> {
    let mut meta = load_meta(&state)?;
    let wrapped_recovery = meta
        .find(WrapMethod::RecoveryKey)
        .ok_or("this vault has no recovery-key unlock method")?
        .clone();

    let recovery_material = recovery::recover_key_material(&mnemonic).map_err(|_| "invalid recovery words".to_string())?;
    let vault_key = envelope::unwrap_with_recovery_key(&recovery_material, &wrapped_recovery)
        .map_err(|_| "recovery words did not unlock this vault".to_string())?;

    if new_password.len() < 8 {
        return Err("master password must be at least 8 characters".into());
    }
    let new_kdf_params = KdfParams::generate(KdfProfile::Standard);
    let new_master_key = crypto::kdf::derive_master_key(&new_password, &new_kdf_params).map_err(|e| e.to_string())?;
    let wrapped_master = envelope::wrap_with_master_key(&new_master_key, &vault_key).map_err(|e| e.to_string())?;

    meta.kdf_params = new_kdf_params;
    meta.upsert(wrapped_master);
    save_meta(&state, &meta)?;

    let store = LocalStore::open(&state.items_db_path()).map_err(|e| e.to_string())?;
    *state.session.lock().unwrap() = Some(Session {
        vault_key,
        meta,
        store,
        autotype_selection: None,
    });
    state.touch_activity();
    Ok(())
}

#[tauri::command]
pub fn dpapi_quick_unlock_available(state: State<AppState>) -> bool {
    state.device_key_path().exists()
}

#[tauri::command]
pub fn enable_dpapi_quick_unlock(state: State<AppState>) -> CmdResult<()> {
    let mut session_guard = state.session.lock().unwrap();
    let session = session_guard.as_mut().ok_or("vault must be unlocked with the master password first")?;

    let device_key = DeviceKeyMaterial::generate();
    let wrapped_device = envelope::wrap_with_device_key(&device_key, &session.vault_key, DevicePlatform::Windows).map_err(|e| e.to_string())?;

    session.meta.upsert(wrapped_device);
    save_meta(&state, &session.meta)?;

    let protected = dpapi::protect(device_key.expose())?;
    std::fs::write(state.device_key_path(), protected).map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
pub fn disable_dpapi_quick_unlock(state: State<AppState>) -> CmdResult<()> {
    if state.device_key_path().exists() {
        std::fs::remove_file(state.device_key_path()).map_err(|e| e.to_string())?;
    }
    let mut meta = load_meta(&state)?;
    meta.wrapped_keys.retain(|w| w.method != WrapMethod::DeviceKeystore(DevicePlatform::Windows));
    save_meta(&state, &meta)?;
    Ok(())
}

#[tauri::command]
pub fn quick_unlock_with_dpapi(state: State<AppState>) -> CmdResult<()> {
    let meta = load_meta(&state)?;
    let wrapped = meta
        .find(WrapMethod::DeviceKeystore(DevicePlatform::Windows))
        .ok_or("quick-unlock is not enabled for this vault")?;

    let protected = std::fs::read(state.device_key_path()).map_err(|_| "no device key found; re-enable quick-unlock".to_string())?;
    let raw = dpapi::unprotect(&protected)?;
    let bytes: [u8; 32] = raw.try_into().map_err(|_| "corrupted device key".to_string())?;
    let device_key = DeviceKeyMaterial::new(bytes);

    let vault_key = envelope::unwrap_with_device_key(&device_key, wrapped).map_err(|_| "quick-unlock failed".to_string())?;
    let store = LocalStore::open(&state.items_db_path()).map_err(|e| e.to_string())?;
    *state.session.lock().unwrap() = Some(Session {
        vault_key,
        meta,
        store,
        autotype_selection: None,
    });
    state.touch_activity();
    Ok(())
}

#[tauri::command]
pub fn set_autotype_selection(id: String, state: State<AppState>) -> CmdResult<()> {
    state.touch_activity();
    let mut session_guard = state.session.lock().unwrap();
    let session = session_guard.as_mut().ok_or("vault is locked")?;
    let record = find_record(session, &id)?;
    match record.item {
        Some(VaultItem::Login { username, password, .. }) => {
            session.autotype_selection = Some((username, password));
            Ok(())
        }
        _ => Err("only login items support auto-type".into()),
    }
}

#[tauri::command]
pub fn trigger_autotype(state: State<AppState>) -> CmdResult<()> {
    state.touch_activity();
    let selection = {
        let session_guard = state.session.lock().unwrap();
        let session = session_guard.as_ref().ok_or("vault is locked")?;
        session
            .autotype_selection
            .clone()
            .ok_or("No item is armed. Open an item and click \"Set for auto-type\" first, then focus the target field and press the hotkey again.")?
    };
    let (username, password) = selection;
    autotype::autotype_credentials(&username, &password, false).map_err(|e| e.to_string())
}
