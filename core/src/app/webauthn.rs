//! WebAuthn JSON (`PublicKeyCredentialCreationOptionsJSON` /
//! `PublicKeyCredentialRequestOptionsJSON` in, `RegistrationResponseJSON` /
//! `AuthenticationResponseJSON` out). This is the wire format of both
//! `chrome.webAuthenticationProxy` (extension) and Android Credential
//! Manager (`CredentialProviderService`), so one implementation serves both.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};

use super::AppError;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreationOptions {
    pub rp: RelyingParty,
    pub user: User,
    pub challenge: String,
    #[serde(default)]
    pub pub_key_cred_params: Vec<CredentialParameter>,
    #[serde(default)]
    pub exclude_credentials: Vec<CredentialDescriptor>,
    #[serde(default)]
    pub authenticator_selection: Option<AuthenticatorSelection>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorSelection {
    #[serde(default)]
    pub user_verification: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RelyingParty {
    pub id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub display_name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CredentialParameter {
    pub alg: i64,
}

#[derive(Debug, Deserialize)]
pub struct CredentialDescriptor {
    pub id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestOptions {
    pub challenge: String,
    #[serde(default)]
    pub rp_id: Option<String>,
    #[serde(default)]
    pub allow_credentials: Vec<CredentialDescriptor>,
    #[serde(default)]
    pub user_verification: Option<String>,
}

pub fn parse<T: for<'de> Deserialize<'de>>(json: &str) -> Result<T, AppError> {
    serde_json::from_str(json).map_err(|e| AppError::Invalid(format!("malformed WebAuthn request: {e}")))
}

pub fn b64url_decode(value: &str) -> Result<Vec<u8>, AppError> {
    URL_SAFE_NO_PAD
        .decode(value.trim_end_matches('='))
        .map_err(|_| AppError::Invalid("malformed base64url in WebAuthn request".into()))
}

pub fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The origin's host, used as the default `rp_id` when the RP omits it.
pub fn origin_host(origin: &str) -> Result<String, AppError> {
    url::Url::parse(origin)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .ok_or_else(|| AppError::Invalid("invalid origin".into()))
}

pub struct RegistrationParts<'a> {
    pub credential_id: &'a [u8],
    pub client_data_json: Option<&'a str>,
    pub attestation_object: &'a [u8],
    pub authenticator_data: &'a [u8],
    pub public_key_spki: &'a [u8],
}

pub fn registration_response(parts: RegistrationParts) -> Value {
    let id = b64url(parts.credential_id);
    json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": {
            "clientDataJSON": b64url(parts.client_data_json.unwrap_or("").as_bytes()),
            "attestationObject": b64url(parts.attestation_object),
            "authenticatorData": b64url(parts.authenticator_data),
            "transports": ["internal", "hybrid"],
            "publicKey": b64url(parts.public_key_spki),
            "publicKeyAlgorithm": crate::passkey::COSE_ALG_ES256,
        },
        "clientExtensionResults": { "credProps": { "rk": true } },
    })
}

pub struct AssertionParts<'a> {
    pub credential_id: &'a [u8],
    pub client_data_json: Option<&'a str>,
    pub authenticator_data: &'a [u8],
    pub signature: &'a [u8],
    pub user_handle: &'a [u8],
}

pub fn assertion_response(parts: AssertionParts) -> Value {
    let id = b64url(parts.credential_id);
    json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": {
            "clientDataJSON": b64url(parts.client_data_json.unwrap_or("").as_bytes()),
            "authenticatorData": b64url(parts.authenticator_data),
            "signature": b64url(parts.signature),
            "userHandle": b64url(parts.user_handle),
        },
        "clientExtensionResults": {},
    })
}
