//! Runs inside a real JS runtime: `wasm-pack test --node --release`.
//!
//! The first test is the explicit Phase 0/4 check from ТЗ.md: on wasm32 the
//! CSPRNG must actually be wired to `crypto.getRandomValues` — a broken
//! binding would either panic here or yield constant output.

use passaway_core::crypto::cipher;
use passaway_core_wasm::WasmVault;
use wasm_bindgen_test::*;

#[wasm_bindgen_test]
fn csprng_is_backed_by_crypto_get_random_values() {
    let mut nonces = std::collections::HashSet::new();
    for _ in 0..200 {
        let blob = cipher::encrypt(&[1u8; 32], b"x", b"aad").unwrap();
        assert_ne!(blob.nonce, vec![0u8; 24]);
        assert!(nonces.insert(blob.nonce), "nonce repeated: RNG is not random");
    }
    let a = passaway_core_wasm::generate_password(32, true, true, true, true).unwrap();
    let b = passaway_core_wasm::generate_password(32, true, true, true, true).unwrap();
    assert_ne!(a, b);
}

#[wasm_bindgen_test]
fn vault_lifecycle_in_wasm() {
    let vault = WasmVault::create("wasm-test cedar river 7741", true).unwrap();
    let words = vault.take_recovery_words().unwrap();
    assert_eq!(words.split(' ').count(), 12);
    assert!(vault.take_recovery_words().is_none(), "recovery words are handed out once");

    let id = vault
        .add(r#"{"kind":"login","title":"GitHub","username":"u","password":"p","url":"https://github.com"}"#)
        .unwrap();
    let meta = vault.meta_json().unwrap();
    let store = vault.store_json().unwrap();
    assert!(!store.contains("GitHub"), "persisted store must be ciphertext only");

    let reopened = WasmVault::unlock(&meta, Some(store.clone()), "wasm-test cedar river 7741").unwrap();
    let list: serde_json::Value = serde_json::from_str(&reopened.list().unwrap()).unwrap();
    assert_eq!(list[0]["id"], id.as_str());
    assert!(list[0]["updated_at"].as_i64().unwrap() > 1_600_000_000, "Date.now()-based clock works");
    assert!(WasmVault::unlock(&meta, Some(store.clone()), "wrong password").is_err());

    let key = reopened.session_key().unwrap();
    let restarted = WasmVault::unlock_with_session_key(&meta, Some(store), &key).unwrap();
    let matches: serde_json::Value = serde_json::from_str(&restarted.match_logins("https://github.com/login").unwrap()).unwrap();
    assert_eq!(matches.as_array().unwrap().len(), 1);
    let phishing: serde_json::Value = serde_json::from_str(&restarted.match_logins("https://github.com.evil.io/").unwrap()).unwrap();
    assert!(phishing.as_array().unwrap().is_empty());
}

#[wasm_bindgen_test]
fn passkey_origin_mismatch_is_rejected_in_wasm() {
    let vault = WasmVault::create("wasm-test cedar river 7741", true).unwrap();
    let create = r#"{"rp":{"id":"example.com"},"user":{"id":"dQ","name":"u"},"challenge":"Yw","pubKeyCredParams":[{"type":"public-key","alg":-7}]}"#;
    assert!(vault.passkey_register(create, "https://evil.example.net", true).is_err());
    let registered: serde_json::Value = serde_json::from_str(&vault.passkey_register(create, "https://login.example.com", true).unwrap()).unwrap();
    let get = r#"{"challenge":"Yw","rpId":"example.com"}"#;
    assert!(vault.passkey_candidates(get, "https://evil.com").is_err());
    let candidates: serde_json::Value = serde_json::from_str(&vault.passkey_candidates(get, "https://example.com").unwrap()).unwrap();
    assert_eq!(candidates[0]["credential_id"], registered["id"]);
}
