//! End-to-end sync against the Firebase emulators (Auth + Firestore running
//! the real `firestore/firestore.rules`), over real HTTP with the production
//! REST code paths. Ignored by default; run with:
//!
//! ```text
//! cd firestore
//! firebase emulators:exec --only auth,firestore "cargo test -p passaway-core --test firestore_emulator -- --ignored"
//! ```

#![cfg(all(feature = "native-http", feature = "sqlite"))]

use passaway_core::app::{ItemInput, ItemSummary, Vault};
use passaway_core::crypto::KdfProfile;
use passaway_core::sync::auth::{self, AuthSession};
use passaway_core::sync::http_native::UreqTransport;
use passaway_core::sync::{engine, FirebaseConfig, FirestoreRemote, Remote, SyncError};
use passaway_core::vault::{ItemStore, LocalStore, MemoryStore};
use pollster::block_on;

fn config() -> FirebaseConfig {
    FirebaseConfig {
        project_id: "demo-passaway".into(),
        api_key: "emulator-api-key".into(),
        emulator_host: Some("127.0.0.1".into()),
        ..Default::default()
    }
}

fn sign_in(transport: &UreqTransport, name: &str) -> AuthSession {
    let unique = uuid::Uuid::new_v4().simple().to_string();
    block_on(auth::emulator_fake_google_sign_in(
        transport,
        &config(),
        &format!("{name}-{unique}"),
        &format!("{name}-{unique}@example.com"),
        passaway_core::clock::now_unix(),
    ))
    .expect("emulator sign-in (is the Auth emulator running on :9099?)")
}

fn login(title: &str, password: &str) -> ItemInput {
    ItemInput::Login {
        title: title.into(),
        username: "user".into(),
        password: password.into(),
        url: Some("https://bank.example".into()),
        totp_secret: None,
        notes: None,
    }
}

fn contents<S: ItemStore>(vault: &Vault<S>) -> Vec<String> {
    let mut out: Vec<String> = vault
        .list()
        .unwrap()
        .into_iter()
        .map(|ItemSummary { id, title, .. }| match vault.get(&id).unwrap() {
            passaway_core::app::ItemDetail::Login { password, .. } => format!("{title}={password}"),
            _ => title,
        })
        .collect();
    out.sort();
    out
}

#[test]
#[ignore = "needs `firebase emulators:exec --only auth,firestore`"]
fn two_devices_sync_through_the_emulator() {
    let transport = UreqTransport::new();
    let cfg = config();
    let alice = sign_in(&transport, "alice");
    let remote = FirestoreRemote::new(&transport, &cfg, &alice.uid, &alice.id_token);

    // Device A (desktop-like, SQLite) creates the vault and pushes it.
    let (mut a, _words) = Vault::create("emulator quartz field 6620", KdfProfile::Weak, LocalStore::open_in_memory().unwrap()).unwrap();
    let id = a.add(login("Bank", "v1")).unwrap();
    let first = block_on(a.sync(&remote)).unwrap();
    assert_eq!(first.report.pushed, 1);
    assert!(first.meta_changed || a.meta().vault_id.is_some());

    // Device B (extension-like, in-memory) joins with the master password.
    let remote_meta = block_on(remote.get_meta()).unwrap().expect("meta uploaded");
    assert!(Vault::unlock(remote_meta.meta.clone(), "wrong password guess 1", MemoryStore::new()).is_err());
    let mut b = Vault::unlock(remote_meta.meta.clone(), "emulator quartz field 6620", MemoryStore::new()).unwrap();
    engine::record_adopted_meta(b.store(), &remote_meta).unwrap();
    assert_eq!(block_on(b.sync(&remote)).unwrap().report.pulled, 1);
    assert_eq!(contents(&b), vec!["Bank=v1"]);

    // Concurrent offline edits: explicit conflict copy, both devices converge.
    a.update(&id, login("Bank", "from-a")).unwrap();
    b.update(&id, login("Bank", "from-b")).unwrap();
    block_on(a.sync(&remote)).unwrap();
    let conflicted = block_on(b.sync(&remote)).unwrap();
    assert_eq!(conflicted.report.conflicts.len(), 1);
    block_on(a.sync(&remote)).unwrap();
    assert_eq!(contents(&a), vec!["Bank (conflict copy)=from-b", "Bank=from-a"]);
    assert_eq!(contents(&a), contents(&b));

    // Deletes propagate as authenticated tombstones.
    let copy_id = conflicted.report.conflicts[0].copy_id.unwrap().to_string();
    b.delete(&copy_id).unwrap();
    block_on(b.sync(&remote)).unwrap();
    block_on(a.sync(&remote)).unwrap();
    assert_eq!(contents(&a), vec!["Bank=from-a"]);

    // A master-password change on A is adopted by B on its next sync.
    a.change_master_password("emulator quartz field 6620", "changed amber delta 1184").unwrap();
    block_on(a.sync(&remote)).unwrap();
    let adopted = block_on(b.sync(&remote)).unwrap();
    assert!(adopted.password_changed_elsewhere);
    assert!(Vault::unlock(b.meta().clone(), "changed amber delta 1184", MemoryStore::new()).is_ok());

    // Token refresh keeps the same identity.
    let refreshed = block_on(auth::refresh_session(&transport, &cfg, &alice, passaway_core::clock::now_unix())).unwrap();
    assert_eq!(refreshed.uid, alice.uid);
    let with_refreshed = FirestoreRemote::new(&transport, &cfg, &refreshed.uid, &refreshed.id_token);
    assert_eq!(block_on(with_refreshed.list_items()).unwrap().len(), 2, "item + tombstone");
}

#[test]
#[ignore = "needs `firebase emulators:exec --only auth,firestore`"]
fn security_rules_isolate_accounts_and_vaults() {
    let transport = UreqTransport::new();
    let cfg = config();
    let alice = sign_in(&transport, "alice");
    let bob = sign_in(&transport, "bob");

    let alice_remote = FirestoreRemote::new(&transport, &cfg, &alice.uid, &alice.id_token);
    let (mut alice_vault, _) = Vault::create("alice juniper coast 5157", KdfProfile::Weak, MemoryStore::new()).unwrap();
    alice_vault.add(login("Alice secret", "a")).unwrap();
    block_on(alice_vault.sync(&alice_remote)).unwrap();

    // Bob's valid token, pointed at Alice's documents: denied by the rules.
    let bob_on_alice = FirestoreRemote::new(&transport, &cfg, &alice.uid, &bob.id_token);
    assert!(matches!(block_on(bob_on_alice.list_items()), Err(SyncError::Server { status: 403, .. })));
    assert!(matches!(block_on(bob_on_alice.get_meta()), Err(SyncError::Server { status: 403, .. })));
    let (mut intruder, _) = Vault::create("bob saffron valley 2046", KdfProfile::Weak, MemoryStore::new()).unwrap();
    intruder.add(login("planted", "x")).unwrap();
    assert!(block_on(intruder.sync(&bob_on_alice)).is_err());

    // No token at all.
    let anonymous = FirestoreRemote::new(&transport, &cfg, &alice.uid, "not-a-token");
    assert!(block_on(anonymous.list_items()).is_err());

    // A different vault can't be pushed into an account that already has one.
    let (mut other_vault, _) = Vault::create("second walnut ridge 7392", KdfProfile::Weak, MemoryStore::new()).unwrap();
    let err = block_on(other_vault.sync(&alice_remote)).unwrap_err();
    assert!(err.to_string().contains("different vault"), "{err}");

    // Alice's data is untouched.
    let remote_meta = block_on(alice_remote.get_meta()).unwrap().unwrap();
    assert_eq!(remote_meta.meta.vault_id, alice_vault.meta().vault_id);
    assert_eq!(block_on(alice_remote.list_items()).unwrap().len(), 1);
}
