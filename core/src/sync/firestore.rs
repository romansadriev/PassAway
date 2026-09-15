//! Firestore REST (v1) encoding of vault documents, and [`Remote`] over it.
//!
//! Layout (ТЗ.md section B):
//! ```text
//! /users/{uid}/vaultMeta/vault   { vault_id, revision, kdf_profile, kdf_salt, wrapped_keys[] }
//! /users/{uid}/items/{itemId}    { revision, deleted, updated_at, nonce, ciphertext }
//! ```
//! Writes use `documents:commit` with a `currentDocument` precondition, so
//! every write is an atomic compare-and-swap against the version this client
//! last saw; `firestore.rules` additionally enforces `revision == prev + 1`.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::{CommitOutcome, HttpRequest, HttpResponse, HttpTransport, Precondition, Remote, RemoteItem, RemoteMeta, SyncError};
use crate::crypto::{KdfParams, KdfProfile, WrapMethod, WrappedVaultKey};
use crate::vault::{SealedItem, VaultMeta};

pub const META_DOC_ID: &str = "vault";
const PAGE_SIZE: u32 = 300;

/// Public, non-secret client configuration of the user's own Firebase
/// project (the same values Firebase puts in `google-services.json` /
/// the web config snippet). The API key only identifies the project;
/// access control is Firebase Auth + `firestore.rules`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirebaseConfig {
    pub project_id: String,
    pub api_key: String,
    /// `"127.0.0.1"` to target the local Firebase emulators instead of
    /// production.
    #[serde(default)]
    pub emulator_host: Option<String>,
    /// Emulator ports; defaults match `firestore/firebase.json`.
    #[serde(default)]
    pub emulator_firestore_port: Option<u16>,
    #[serde(default)]
    pub emulator_auth_port: Option<u16>,
    /// OAuth client of type "Desktop app" (Windows sign-in, loopback flow).
    #[serde(default)]
    pub google_desktop_client_id: Option<String>,
    /// Desktop OAuth clients have a "secret" Google documents as not
    /// confidential for installed apps; PKCE protects the flow.
    #[serde(default)]
    pub google_desktop_client_secret: Option<String>,
    /// OAuth client of type "Web application" (Android Credential Manager
    /// `serverClientId`, Chrome extension `launchWebAuthFlow`).
    #[serde(default)]
    pub google_web_client_id: Option<String>,
}

impl FirebaseConfig {
    pub fn firestore_base(&self) -> String {
        match &self.emulator_host {
            Some(host) => format!("http://{host}:{}/v1", self.emulator_firestore_port.unwrap_or(8085)),
            None => "https://firestore.googleapis.com/v1".into(),
        }
    }

    fn auth_emulator_origin(&self, host: &str) -> String {
        format!("http://{host}:{}", self.emulator_auth_port.unwrap_or(9099))
    }

    pub fn identity_toolkit_base(&self) -> String {
        match &self.emulator_host {
            Some(host) => format!("{}/identitytoolkit.googleapis.com/v1", self.auth_emulator_origin(host)),
            None => "https://identitytoolkit.googleapis.com/v1".into(),
        }
    }

    pub fn secure_token_url(&self) -> String {
        match &self.emulator_host {
            Some(host) => format!("{}/securetoken.googleapis.com/v1/token", self.auth_emulator_origin(host)),
            None => "https://securetoken.googleapis.com/v1/token".into(),
        }
    }

    /// Rejects configurations that could send tokens somewhere unintended:
    /// every value ends up in a URL, and `emulator_host` switches the client
    /// to plain HTTP, so it may only point at this machine (or the Android
    /// emulator's alias for it).
    pub fn validate(&self) -> Result<(), String> {
        fn charset(value: &str, max: usize, extra: &[char]) -> bool {
            !value.is_empty() && value.len() <= max && value.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(&c))
        }
        if !charset(&self.project_id, 64, &['-']) {
            return Err("project_id is missing or invalid".into());
        }
        if !charset(&self.api_key, 128, &['-', '_']) {
            return Err("api_key is missing or invalid".into());
        }
        if let Some(host) = &self.emulator_host {
            if !ALLOWED_EMULATOR_HOSTS.contains(&host.as_str()) {
                return Err("emulator_host must be this computer (127.0.0.1 / localhost) or the Android emulator host (10.0.2.2)".into());
            }
        }
        for (name, value) in [("google_desktop_client_id", &self.google_desktop_client_id), ("google_web_client_id", &self.google_web_client_id)] {
            if value.as_deref().is_some_and(|v| !charset(v, 256, &['-', '_', '.'])) {
                return Err(format!("{name} is invalid"));
            }
        }
        if self.google_desktop_client_secret.as_deref().is_some_and(|v| !charset(v, 128, &['-', '_'])) {
            return Err("google_desktop_client_secret is invalid".into());
        }
        Ok(())
    }
}

/// Keys and OAuth client values stay out of logs.
impl std::fmt::Debug for FirebaseConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirebaseConfig")
            .field("project_id", &self.project_id)
            .field("emulator_host", &self.emulator_host)
            .field("emulator_firestore_port", &self.emulator_firestore_port)
            .field("emulator_auth_port", &self.emulator_auth_port)
            .finish_non_exhaustive()
    }
}

const ALLOWED_EMULATOR_HOSTS: [&str; 5] = ["127.0.0.1", "localhost", "::1", "[::1]", "10.0.2.2"];

/// Every host PassAway may send a request to: Firebase Auth, Firestore and
/// Google's OAuth token endpoint over HTTPS, and plain HTTP only to the local
/// emulators. Checked before each request on every platform, so neither a
/// bug nor a tampered config can send tokens or vault data anywhere else.
const ALLOWED_HTTPS_HOSTS: [&str; 4] = [
    "firestore.googleapis.com",
    "identitytoolkit.googleapis.com",
    "securetoken.googleapis.com",
    "oauth2.googleapis.com",
];

pub fn check_egress(url: &str) -> Result<(), String> {
    let parsed = url::Url::parse(url).map_err(|_| "blocked a request with an invalid URL".to_string())?;
    let host = parsed.host_str().unwrap_or_default();
    let allowed = parsed.username().is_empty()
        && parsed.password().is_none()
        && match parsed.scheme() {
            "https" => ALLOWED_HTTPS_HOSTS.contains(&host) && parsed.port().is_none(),
            "http" => ALLOWED_EMULATOR_HOSTS.contains(&host),
            _ => false,
        };
    if allowed {
        Ok(())
    } else {
        Err(format!("blocked a request to {host}: not on PassAway's network allowlist"))
    }
}

#[cfg(test)]
mod egress_tests {
    use super::check_egress;

    #[test]
    fn only_firebase_and_local_emulators_are_reachable() {
        for allowed in [
            "https://firestore.googleapis.com/v1/projects/p/databases/(default)/documents:commit",
            "https://identitytoolkit.googleapis.com/v1/accounts:signInWithIdp?key=k",
            "https://securetoken.googleapis.com/v1/token?key=k",
            "https://oauth2.googleapis.com/token",
            "https://FIRESTORE.googleapis.com:443/v1",
            "http://127.0.0.1:8085/v1",
            "http://localhost:9099/identitytoolkit.googleapis.com/v1",
            "http://10.0.2.2:8085/v1",
            "http://[::1]:8085/v1",
        ] {
            assert!(check_egress(allowed).is_ok(), "{allowed}");
        }
        for blocked in [
            "http://firestore.googleapis.com/v1",
            "https://firestore.googleapis.com.evil.example/v1",
            "https://evil.example/token",
            "https://googleapis.com/v1",
            "https://user:pw@securetoken.googleapis.com/v1/token",
            "https://firestore.googleapis.com:8443/v1",
            "http://192.168.1.10:8085/v1",
            "ftp://127.0.0.1/",
            "not a url",
        ] {
            assert!(check_egress(blocked).is_err(), "{blocked}");
        }
    }
}

/// Firebase uids are opaque alphanumeric strings; anything else must never be
/// spliced into a document path.
pub fn validate_uid(uid: &str) -> Result<(), SyncError> {
    if uid.is_empty() || uid.len() > 128 || !uid.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(SyncError::Protocol("invalid account id".into()));
    }
    Ok(())
}

pub struct FirestoreRemote<'a, T: HttpTransport> {
    transport: &'a T,
    config: &'a FirebaseConfig,
    uid: String,
    id_token: String,
}

impl<'a, T: HttpTransport> FirestoreRemote<'a, T> {
    pub fn new(transport: &'a T, config: &'a FirebaseConfig, uid: &str, id_token: &str) -> Self {
        Self {
            transport,
            config,
            uid: uid.to_string(),
            id_token: id_token.to_string(),
        }
    }

    fn documents_root(&self) -> String {
        format!("projects/{}/databases/(default)/documents", self.config.project_id)
    }

    fn item_name(&self, id: Uuid) -> String {
        format!("{}/users/{}/items/{}", self.documents_root(), self.uid, id)
    }

    fn meta_name(&self) -> String {
        format!("{}/users/{}/vaultMeta/{META_DOC_ID}", self.documents_root(), self.uid)
    }

    async fn call(&self, method: &'static str, path_and_query: String, body: Option<Value>) -> Result<HttpResponse, SyncError> {
        self.config.validate().map_err(SyncError::Protocol)?;
        validate_uid(&self.uid)?;
        let request = HttpRequest {
            method,
            url: format!("{}/{}", self.config.firestore_base(), path_and_query),
            headers: vec![
                ("Authorization".into(), format!("Bearer {}", self.id_token)),
                ("Content-Type".into(), "application/json".into()),
            ],
            body: body.map(|b| b.to_string()),
        };
        check_egress(&request.url).map_err(SyncError::Network)?;
        let response = self.transport.send(request).await.map_err(SyncError::Network)?;
        if response.status == 401 {
            return Err(SyncError::Unauthenticated);
        }
        Ok(response)
    }

    async fn commit(&self, name: String, fields: Value, precondition: &Precondition) -> Result<CommitOutcome, SyncError> {
        let current_document = match precondition {
            Precondition::MustNotExist => json!({ "exists": false }),
            Precondition::UpdateTime(t) => json!({ "updateTime": t }),
        };
        let body = json!({
            "writes": [{
                "update": { "name": name, "fields": fields },
                "currentDocument": current_document,
            }]
        });
        let response = self.call("POST", format!("{}:commit", self.documents_root()), Some(body)).await?;
        if (200..300).contains(&response.status) {
            let parsed: Value = parse_json(&response.body)?;
            let update_time = parsed["writeResults"][0]["updateTime"]
                .as_str()
                .or_else(|| parsed["commitTime"].as_str())
                .ok_or_else(|| SyncError::Protocol("commit response without updateTime".into()))?;
            return Ok(CommitOutcome::Committed {
                update_time: update_time.to_string(),
            });
        }
        let status = error_status(&response.body);
        if matches!(status.as_str(), "FAILED_PRECONDITION" | "ALREADY_EXISTS" | "ABORTED" | "NOT_FOUND" | "PERMISSION_DENIED") {
            return Ok(CommitOutcome::Rejected);
        }
        Err(server_error(&response))
    }
}

impl<T: HttpTransport> Remote for FirestoreRemote<'_, T> {
    async fn list_items(&self) -> Result<Vec<RemoteItem>, SyncError> {
        let mut items = Vec::new();
        let mut page_token: Option<String> = None;
        loop {
            let mut path = format!("{}/users/{}/items?pageSize={PAGE_SIZE}", self.documents_root(), self.uid);
            if let Some(token) = &page_token {
                path.push_str("&pageToken=");
                path.push_str(&url::form_urlencoded::byte_serialize(token.as_bytes()).collect::<String>());
            }
            let response = self.call("GET", path, None).await?;
            if !(200..300).contains(&response.status) {
                return Err(server_error(&response));
            }
            let parsed = parse_json(&response.body)?;
            if let Some(documents) = parsed["documents"].as_array() {
                for doc in documents {
                    items.push(decode_item_document(doc)?);
                }
            }
            match parsed["nextPageToken"].as_str() {
                Some(token) if !token.is_empty() => page_token = Some(token.to_string()),
                _ => return Ok(items),
            }
        }
    }

    async fn commit_item(&self, item: &SealedItem, precondition: &Precondition) -> Result<CommitOutcome, SyncError> {
        self.commit(self.item_name(item.id), encode_item_fields(item), precondition).await
    }

    async fn get_meta(&self) -> Result<Option<RemoteMeta>, SyncError> {
        let response = self.call("GET", self.meta_name(), None).await?;
        if response.status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&response.status) {
            return Err(server_error(&response));
        }
        decode_meta_document(&parse_json(&response.body)?).map(Some)
    }

    async fn commit_meta(&self, meta: &VaultMeta, revision: u64, precondition: &Precondition) -> Result<CommitOutcome, SyncError> {
        self.commit(self.meta_name(), encode_meta_fields(meta, revision)?, precondition).await
    }
}

fn parse_json(body: &str) -> Result<Value, SyncError> {
    serde_json::from_str(body).map_err(|e| SyncError::Protocol(format!("invalid JSON: {e}")))
}

fn error_status(body: &str) -> String {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v["error"]["status"].as_str().map(str::to_string))
        .unwrap_or_default()
}

fn server_error(response: &HttpResponse) -> SyncError {
    let message = serde_json::from_str::<Value>(&response.body)
        .ok()
        .and_then(|v| v["error"]["message"].as_str().map(str::to_string))
        .unwrap_or_else(|| response.body.chars().take(200).collect());
    SyncError::Server {
        status: response.status,
        message,
    }
}

fn int_value(v: i64) -> Value {
    json!({ "integerValue": v.to_string() })
}

fn bytes_value(b: &[u8]) -> Value {
    json!({ "bytesValue": STANDARD.encode(b) })
}

fn string_value(s: &str) -> Value {
    json!({ "stringValue": s })
}

pub fn encode_item_fields(item: &SealedItem) -> Value {
    json!({
        "revision": int_value(item.revision as i64),
        "deleted": { "booleanValue": item.deleted },
        "updated_at": int_value(item.updated_at),
        "nonce": bytes_value(&item.nonce),
        "ciphertext": bytes_value(&item.ciphertext),
    })
}

fn field<'v>(fields: &'v Map<String, Value>, name: &str) -> Result<&'v Value, SyncError> {
    fields.get(name).ok_or_else(|| SyncError::Protocol(format!("document is missing field `{name}`")))
}

fn read_int(fields: &Map<String, Value>, name: &str) -> Result<i64, SyncError> {
    let value = field(fields, name)?;
    value["integerValue"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .or_else(|| value["integerValue"].as_i64())
        .ok_or_else(|| SyncError::Protocol(format!("field `{name}` is not an integer")))
}

fn read_bytes(fields: &Map<String, Value>, name: &str) -> Result<Vec<u8>, SyncError> {
    let value = field(fields, name)?;
    let encoded = value["bytesValue"]
        .as_str()
        .ok_or_else(|| SyncError::Protocol(format!("field `{name}` is not bytes")))?;
    STANDARD
        .decode(encoded)
        .map_err(|_| SyncError::Protocol(format!("field `{name}` has invalid base64")))
}

fn read_string(fields: &Map<String, Value>, name: &str) -> Result<String, SyncError> {
    field(fields, name)?["stringValue"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| SyncError::Protocol(format!("field `{name}` is not a string")))
}

fn document_fields(doc: &Value) -> Result<&Map<String, Value>, SyncError> {
    doc["fields"]
        .as_object()
        .ok_or_else(|| SyncError::Protocol("document has no fields".into()))
}

fn document_update_time(doc: &Value) -> Result<String, SyncError> {
    doc["updateTime"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| SyncError::Protocol("document has no updateTime".into()))
}

pub fn decode_item_document(doc: &Value) -> Result<RemoteItem, SyncError> {
    let name = doc["name"].as_str().ok_or_else(|| SyncError::Protocol("document has no name".into()))?;
    let id = name
        .rsplit('/')
        .next()
        .and_then(|segment| Uuid::parse_str(segment).ok())
        .ok_or_else(|| SyncError::Protocol(format!("item document id is not a UUID: {name}")))?;
    let fields = document_fields(doc)?;
    let revision = read_int(fields, "revision")?;
    if revision < 1 {
        return Err(SyncError::Protocol("item revision must be positive".into()));
    }
    Ok(RemoteItem {
        sealed: SealedItem {
            id,
            revision: revision as u64,
            deleted: field(fields, "deleted")?["booleanValue"]
                .as_bool()
                .ok_or_else(|| SyncError::Protocol("field `deleted` is not a boolean".into()))?,
            updated_at: read_int(fields, "updated_at")?,
            nonce: read_bytes(fields, "nonce")?,
            ciphertext: read_bytes(fields, "ciphertext")?,
        },
        update_time: document_update_time(doc)?,
    })
}

fn method_name(method: WrapMethod) -> Option<&'static str> {
    match method {
        WrapMethod::MasterPassword => Some("MasterPassword"),
        WrapMethod::RecoveryKey => Some("RecoveryKey"),
        // Device-keystore wrappings are bound to one physical device and
        // are useless (and needlessly exposed) anywhere else: never synced.
        WrapMethod::DeviceKeystore(_) => None,
    }
}

pub fn encode_meta_fields(meta: &VaultMeta, revision: u64) -> Result<Value, SyncError> {
    let vault_id = meta
        .vault_id
        .as_deref()
        .ok_or_else(|| SyncError::Protocol("vault meta has no vault_id".into()))?;
    let meta_mac = meta
        .meta_mac
        .as_deref()
        .and_then(|m| STANDARD.decode(m).ok())
        .ok_or_else(|| SyncError::Protocol("vault meta is not authenticated".into()))?;
    let wrapped: Vec<Value> = meta
        .wrapped_keys
        .iter()
        .filter_map(|w| {
            Some(json!({ "mapValue": { "fields": {
                "method": string_value(method_name(w.method)?),
                "nonce": bytes_value(&w.nonce),
                "wrapped": bytes_value(&w.wrapped_bytes),
            }}}))
        })
        .collect();
    let profile = match meta.kdf_params.profile {
        KdfProfile::Standard => "Standard",
        KdfProfile::Weak => "Weak",
    };
    Ok(json!({
        "vault_id": string_value(vault_id),
        "revision": int_value(revision as i64),
        "kdf_profile": string_value(profile),
        "kdf_salt": bytes_value(&meta.kdf_params.salt),
        "wrapped_keys": { "arrayValue": { "values": wrapped } },
        "meta_mac": bytes_value(&meta_mac),
    }))
}

pub fn decode_meta_document(doc: &Value) -> Result<RemoteMeta, SyncError> {
    let fields = document_fields(doc)?;
    let profile = match read_string(fields, "kdf_profile")?.as_str() {
        "Standard" => KdfProfile::Standard,
        "Weak" => KdfProfile::Weak,
        other => return Err(SyncError::Protocol(format!("unknown kdf profile {other}"))),
    };
    let mut wrapped_keys = Vec::new();
    let empty = Vec::new();
    let values = field(fields, "wrapped_keys")?["arrayValue"]["values"].as_array().unwrap_or(&empty);
    for value in values {
        let entry = value["mapValue"]["fields"]
            .as_object()
            .ok_or_else(|| SyncError::Protocol("wrapped key entry is not a map".into()))?;
        let method = match read_string(entry, "method")?.as_str() {
            "MasterPassword" => WrapMethod::MasterPassword,
            "RecoveryKey" => WrapMethod::RecoveryKey,
            // Unknown future methods are ignored rather than failing sync.
            _ => continue,
        };
        wrapped_keys.push(WrappedVaultKey {
            method,
            nonce: read_bytes(entry, "nonce")?,
            wrapped_bytes: read_bytes(entry, "wrapped")?,
        });
    }
    let revision = read_int(fields, "revision")?;
    Ok(RemoteMeta {
        meta: VaultMeta {
            vault_id: Some(read_string(fields, "vault_id")?),
            kdf_params: KdfParams {
                profile,
                salt: read_bytes(fields, "kdf_salt")?,
            },
            wrapped_keys,
            meta_mac: Some(STANDARD.encode(read_bytes(fields, "meta_mac")?)),
        },
        revision: revision.max(0) as u64,
        update_time: document_update_time(doc)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{envelope, DevicePlatform, DeviceKeyMaterial, MasterKey, VaultKey};

    #[test]
    fn item_round_trips_through_document_encoding() {
        let item = SealedItem {
            id: Uuid::new_v4(),
            revision: 7,
            deleted: false,
            updated_at: 1_700_000_123,
            nonce: vec![1, 2, 3],
            ciphertext: vec![255, 0, 128],
        };
        let doc = json!({
            "name": format!("projects/p/databases/(default)/documents/users/u/items/{}", item.id),
            "fields": encode_item_fields(&item),
            "updateTime": "2026-01-01T00:00:00.123456Z",
        });
        let decoded = decode_item_document(&doc).unwrap();
        assert_eq!(decoded.sealed, item);
        assert_eq!(decoded.update_time, "2026-01-01T00:00:00.123456Z");
    }

    #[test]
    fn malformed_item_documents_are_rejected() {
        let bad_id = json!({"name": "x/items/not-a-uuid", "fields": {}, "updateTime": "t"});
        assert!(decode_item_document(&bad_id).is_err());
        let id = Uuid::new_v4();
        let wrong_type = json!({
            "name": format!("x/items/{id}"),
            "fields": {"revision": {"stringValue": "1"}, "deleted": {"booleanValue": false},
                       "updated_at": {"integerValue": "0"}, "nonce": {"bytesValue": ""}, "ciphertext": {"bytesValue": ""}},
            "updateTime": "t"
        });
        assert!(decode_item_document(&wrong_type).is_err());
    }

    #[test]
    fn meta_round_trip_never_includes_device_wrappings() {
        let vault_key = VaultKey::new([9u8; 32]);
        let master = envelope::wrap_with_master_key(&MasterKey::new([1u8; 32]), &vault_key).unwrap();
        let device = envelope::wrap_with_device_key(&DeviceKeyMaterial::new([2u8; 32]), &vault_key, DevicePlatform::Windows).unwrap();
        let mut meta = VaultMeta::new(KdfParams::generate(KdfProfile::Weak), vec![master, device]);
        meta.vault_id = Some("vault-123".into());
        assert!(encode_meta_fields(&meta, 3).is_err(), "unauthenticated meta must not be uploaded");
        meta.seal_mac(&vault_key);

        let fields = encode_meta_fields(&meta, 3).unwrap();
        assert!(!fields.to_string().contains("DeviceKeystore"));
        let doc = json!({"name": "x/vaultMeta/vault", "fields": fields, "updateTime": "t1"});
        let decoded = decode_meta_document(&doc).unwrap();
        assert_eq!(decoded.revision, 3);
        assert_eq!(decoded.meta.vault_id.as_deref(), Some("vault-123"));
        assert_eq!(decoded.meta.kdf_params.salt, meta.kdf_params.salt);
        assert_eq!(decoded.meta.wrapped_keys.len(), 1);
        assert_eq!(decoded.meta.wrapped_keys[0].method, WrapMethod::MasterPassword);
        assert!(decoded.meta.verify_mac(&vault_key));
    }

    #[test]
    fn emulator_and_production_endpoints() {
        let mut config = FirebaseConfig {
            project_id: "demo-passaway".into(),
            api_key: "k".into(),
            ..Default::default()
        };
        assert_eq!(config.firestore_base(), "https://firestore.googleapis.com/v1");
        config.emulator_host = Some("127.0.0.1".into());
        assert_eq!(config.firestore_base(), "http://127.0.0.1:8085/v1");
        assert_eq!(config.secure_token_url(), "http://127.0.0.1:9099/securetoken.googleapis.com/v1/token");
        assert!(config.validate().is_ok());
        config.project_id = "bad/../id".into();
        assert!(config.validate().is_err());
        config.project_id = "demo-passaway".into();
        for evil in ["evil.com", "192.168.1.5", "127.0.0.1.evil.com", "0.0.0.0"] {
            config.emulator_host = Some(evil.into());
            assert!(config.validate().is_err(), "{evil}");
        }
        config.emulator_host = Some("10.0.2.2".into());
        assert!(config.validate().is_ok());
        config.api_key = "key&other=1".into();
        assert!(config.validate().is_err());
        assert!(validate_uid("abcDEF123").is_ok());
        assert!(validate_uid("../../users/victim").is_err());
        assert!(validate_uid("").is_err());
    }
}
