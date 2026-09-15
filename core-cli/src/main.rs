//! Manual test/reference harness for `passaway-core` (Phase 0).
//!
//! This is NOT the secure, polished UX (that's the Tauri desktop app in
//! Phase 1 — auto-lock, clipboard auto-clear with history exclusion,
//! auto-type, etc.). This CLI unlocks with a plaintext prompt and prints
//! secrets straight to stdout; it exists so the core crypto/vault logic can
//! be exercised end-to-end from a terminal while the real apps are built.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use passaway_core::crypto::{self, envelope, KdfParams, KdfProfile, VaultKey, WrapMethod};
use passaway_core::generator::{self, PasswordPolicy};
use passaway_core::recovery;
use passaway_core::vault::{self, ItemStore, LocalStore, VaultItem, VaultMeta, VaultRecord};

#[derive(Parser)]
#[command(name = "passaway", about = "Personal password manager — core-cli", version)]
struct Cli {
    /// Directory holding this vault's meta.json and items.db.
    #[arg(long, global = true, default_value = "./vault")]
    vault_dir: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a brand-new vault: sets a master password and prints a
    /// one-time recovery kit. Refuses to run if the vault dir already has one.
    Init,
    /// Add a login item.
    Add,
    /// List items (titles/usernames only — no passwords).
    List,
    /// Show one item in full, including its password. `id_prefix` may be a
    /// short unambiguous prefix of the item's UUID.
    Show { id_prefix: String },
    /// Delete (tombstone) an item.
    Delete { id_prefix: String },
    /// Reset the master password using the recovery kit words.
    Recover,
    /// Generate a password/passphrase without touching any vault.
    Generate {
        #[arg(long, default_value_t = 20)]
        length: usize,
        #[arg(long)]
        passphrase: bool,
        #[arg(long, default_value_t = 6)]
        words: usize,
    },
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Command::Init => cmd_init(&cli.vault_dir),
        Command::Add => cmd_add(&cli.vault_dir),
        Command::List => cmd_list(&cli.vault_dir),
        Command::Show { id_prefix } => cmd_show(&cli.vault_dir, &id_prefix),
        Command::Delete { id_prefix } => cmd_delete(&cli.vault_dir, &id_prefix),
        Command::Recover => cmd_recover(&cli.vault_dir),
        Command::Generate { length, passphrase, words } => {
            cmd_generate(length, passphrase, words);
            Ok(())
        }
    }
}

fn meta_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("meta.json")
}

fn items_db_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("items.db")
}

fn load_meta(vault_dir: &Path) -> Result<VaultMeta, Box<dyn std::error::Error>> {
    let bytes = std::fs::read(meta_path(vault_dir)).map_err(|_| {
        format!(
            "no vault found at {} (run `init` first)",
            vault_dir.display()
        )
    })?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn save_meta(vault_dir: &Path, meta: &VaultMeta) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::write(meta_path(vault_dir), serde_json::to_vec_pretty(meta)?)?;
    Ok(())
}

fn prompt(label: &str) -> String {
    print!("{label}");
    io::stdout().flush().ok();
    let mut line = String::new();
    io::stdin().read_line(&mut line).expect("failed to read stdin");
    line.trim().to_string()
}

/// Hidden input from a real terminal only. Piped passwords are refused: a
/// password in a pipe also sits in shell history, scripts, CI logs or an
/// assistant's command transcript.
fn prompt_password(label: &str) -> String {
    use std::io::IsTerminal;
    if !io::stdin().is_terminal() {
        eprintln!("error: passwords can only be typed into an interactive terminal (piped input is refused)");
        std::process::exit(1);
    }
    rpassword::prompt_password(label).expect("failed to read password")
}

/// Unlocks a vault by master password, returning the derived `VaultKey`.
fn unlock(meta: &VaultMeta) -> Result<VaultKey, Box<dyn std::error::Error>> {
    let wrapped = meta
        .find(WrapMethod::MasterPassword)
        .ok_or("vault has no master-password unlock method")?;
    let password = prompt_password("Master password: ");
    let master_key = crypto::kdf::derive_master_key(&password, &meta.kdf_params)?;
    envelope::unwrap_with_master_key(&master_key, wrapped)
        .map_err(|_| "wrong master password, or vault meta is corrupted".into())
}

fn cmd_init(vault_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if meta_path(vault_dir).exists() {
        return Err(format!("a vault already exists at {}", vault_dir.display()).into());
    }
    std::fs::create_dir_all(vault_dir)?;

    let password = prompt_password("New master password: ");
    let confirm = prompt_password("Confirm master password: ");
    if password != confirm {
        return Err("passwords did not match".into());
    }
    if password.len() < 8 {
        return Err("master password must be at least 8 characters".into());
    }

    let kdf_params = KdfParams::generate(KdfProfile::Standard);
    let master_key = crypto::kdf::derive_master_key(&password, &kdf_params)?;
    let vault_key = VaultKey::generate();

    let wrapped_master = envelope::wrap_with_master_key(&master_key, &vault_key)?;

    let (recovery_kit, recovery_material) = recovery::generate_recovery_kit();
    let wrapped_recovery = envelope::wrap_with_recovery_key(&recovery_material, &vault_key)?;

    let meta = VaultMeta::new(kdf_params, vec![wrapped_master, wrapped_recovery]);
    save_meta(vault_dir, &meta)?;

    // Touch items.db so it exists even before the first item is added.
    LocalStore::open(&items_db_path(vault_dir))?;

    println!();
    println!("Vault created at {}", vault_dir.display());
    println!();
    println!("=================== RECOVERY KIT — WRITE THIS DOWN =====================");
    println!("{}", recovery_kit.mnemonic);
    println!("=========================================================================");
    println!(
        "This is the ONLY copy. Store it offline (paper, safe). Anyone with these\n\
         words gets full access to this vault, same as the master password.\n\
         It will not be shown again."
    );
    Ok(())
}

fn cmd_add(vault_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let meta = load_meta(vault_dir)?;
    let vault_key = unlock(&meta)?;
    let store = LocalStore::open(&items_db_path(vault_dir))?;

    let title = prompt("Title: ");
    let username = prompt("Username: ");
    let url = {
        let v = prompt("URL (optional): ");
        if v.is_empty() { None } else { Some(v) }
    };

    let gen_choice = prompt("Generate a random password? [Y/n]: ");
    let password = if gen_choice.is_empty() || gen_choice.eq_ignore_ascii_case("y") {
        let generated = generator::generate_password(&PasswordPolicy::default());
        println!("Generated: {generated}");
        generated
    } else {
        prompt_password("Password: ")
    };

    let item = VaultItem::Login {
        title,
        username,
        password,
        url,
        totp_secret: None,
        notes: None,
    };
    let record = VaultRecord::new(item);
    let sealed = vault::seal_item(&vault_key, &record)?;
    store.save_local(&sealed)?;

    println!("Saved item {}", record.id);
    Ok(())
}

fn cmd_list(vault_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let meta = load_meta(vault_dir)?;
    let vault_key = unlock(&meta)?;
    let store = LocalStore::open(&items_db_path(vault_dir))?;

    let items = store.list_active()?;
    if items.is_empty() {
        println!("(no items)");
        return Ok(());
    }
    for sealed in items {
        let record = vault::unseal_item(&vault_key, &sealed)?;
        match record.item {
            Some(VaultItem::Login { title, username, .. }) => {
                println!("{}  {title:<24}  {username}", record.id);
            }
            Some(VaultItem::Note { title, .. }) => println!("{}  {title:<24}  (note)", record.id),
            Some(VaultItem::Card { title, .. }) => println!("{}  {title:<24}  (card)", record.id),
            Some(VaultItem::Passkey { rp_id, .. }) => println!("{}  {rp_id:<24}  (passkey)", record.id),
            None => {}
        }
    }
    Ok(())
}

fn find_by_prefix(store: &LocalStore, id_prefix: &str) -> Result<passaway_core::vault::SealedItem, Box<dyn std::error::Error>> {
    let matches: Vec<_> = store
        .list_all()?
        .into_iter()
        .filter(|i| i.id.to_string().starts_with(id_prefix))
        .collect();
    match matches.len() {
        0 => Err(format!("no item matches id prefix '{id_prefix}'").into()),
        1 => Ok(matches.into_iter().next().unwrap()),
        _ => Err(format!("id prefix '{id_prefix}' is ambiguous ({} matches)", matches.len()).into()),
    }
}

fn cmd_show(vault_dir: &Path, id_prefix: &str) -> Result<(), Box<dyn std::error::Error>> {
    let meta = load_meta(vault_dir)?;
    let vault_key = unlock(&meta)?;
    let store = LocalStore::open(&items_db_path(vault_dir))?;

    let sealed = find_by_prefix(&store, id_prefix)?;
    let record = vault::unseal_item(&vault_key, &sealed)?;
    let field = |name: &str, value: &str| println!("{name:<16}{value}");
    let optional = |value: &Option<String>| value.clone().unwrap_or_default();
    match &record.item {
        Some(VaultItem::Login { title, username, password, url, totp_secret, notes }) => {
            field("Title:", title);
            field("Username:", username);
            field("Password:", password);
            field("URL:", &optional(url));
            field("2FA secret:", &optional(totp_secret));
            field("Notes:", &optional(notes));
        }
        Some(VaultItem::Note { title, content }) => {
            field("Title:", title);
            field("Content:", content);
        }
        Some(VaultItem::Card { title, cardholder_name, number, expiry, cvv, notes }) => {
            field("Title:", title);
            field("Cardholder:", cardholder_name);
            field("Number:", number);
            field("Expiry:", expiry);
            field("CVV:", cvv);
            field("Notes:", &optional(notes));
        }
        Some(VaultItem::Passkey { rp_id, username, .. }) => {
            field("Site:", rp_id);
            field("Username:", &optional(username));
            field("Private key:", "(never displayed)");
        }
        None => println!("(deleted)"),
    }
    Ok(())
}

fn cmd_delete(vault_dir: &Path, id_prefix: &str) -> Result<(), Box<dyn std::error::Error>> {
    let meta = load_meta(vault_dir)?;
    let vault_key = unlock(&meta)?;
    let store = LocalStore::open(&items_db_path(vault_dir))?;

    let sealed = find_by_prefix(&store, id_prefix)?;
    let record = vault::unseal_item(&vault_key, &sealed)?;
    let tombstone = record.tombstoned();
    let sealed_tombstone = vault::seal_item(&vault_key, &tombstone)?;
    store.save_local(&sealed_tombstone)?;
    println!("Deleted {}", record.id);
    Ok(())
}

fn cmd_recover(vault_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut meta = load_meta(vault_dir)?;
    let wrapped_recovery = meta
        .find(WrapMethod::RecoveryKey)
        .ok_or("this vault has no recovery-key unlock method")?
        .clone();

    let words = prompt("Recovery words: ");
    let recovery_material = recovery::recover_key_material(&words)
        .map_err(|_| "those recovery words are invalid (typo, or wrong phrase)")?;
    let vault_key = envelope::unwrap_with_recovery_key(&recovery_material, &wrapped_recovery)
        .map_err(|_| "recovery words did not unlock this vault")?;

    let new_password = prompt_password("New master password: ");
    let confirm = prompt_password("Confirm new master password: ");
    if new_password != confirm {
        return Err("passwords did not match".into());
    }

    let new_kdf_params = KdfParams::generate(KdfProfile::Standard);
    let new_master_key = crypto::kdf::derive_master_key(&new_password, &new_kdf_params)?;
    let wrapped_master = envelope::wrap_with_master_key(&new_master_key, &vault_key)?;

    meta.kdf_params = new_kdf_params;
    meta.upsert(wrapped_master);
    save_meta(vault_dir, &meta)?;

    println!("Master password reset. The recovery kit above still works unchanged.");
    Ok(())
}

fn cmd_generate(length: usize, passphrase: bool, words: usize) {
    if passphrase {
        println!("{}", generator::generate_passphrase(words, "-"));
    } else {
        let policy = PasswordPolicy { length, ..Default::default() };
        println!("{}", generator::generate_password(&policy));
    }
}
