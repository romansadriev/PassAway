//! Firebase Auth over REST. Each platform obtains a Google credential its
//! own native way (desktop: OAuth loopback + PKCE; Android: Credential
//! Manager; extension: `chrome.identity.launchWebAuthFlow`) and hands it to
//! [`sign_in_with_google`], which exchanges it for a Firebase session.
//!
//! The master password plays no part in any of this: the Firebase session
//! only grants access to ciphertext.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{FirebaseConfig, HttpRequest, HttpTransport, SyncError};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthSession {
    pub uid: String,
    pub email: Option<String>,
    pub id_token: String,
    pub refresh_token: String,
    /// Unix seconds.
    pub expires_at: i64,
}

/// Never prints the tokens or the e-mail address.
impl std::fmt::Debug for AuthSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthSession").field("uid", &self.uid).field("expires_at", &self.expires_at).finish_non_exhaustive()
    }
}

impl AuthSession {
    /// ID tokens live one hour; refresh a few minutes early so a sync that
    /// starts just before expiry doesn't fail halfway through.
    pub fn needs_refresh(&self, now_unix: i64) -> bool {
        now_unix >= self.expires_at - 300
    }
}

pub enum GoogleCredential<'a> {
    IdToken(&'a str),
    AccessToken(&'a str),
}

async fn post_json<T: HttpTransport>(transport: &T, url: String, body: Value) -> Result<Value, SyncError> {
    super::firestore::check_egress(&url).map_err(SyncError::Network)?;
    let response = transport
        .send(HttpRequest {
            method: "POST",
            url,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: Some(body.to_string()),
        })
        .await
        .map_err(SyncError::Network)?;
    let parsed: Value = serde_json::from_str(&response.body).unwrap_or(Value::Null);
    if !(200..300).contains(&response.status) {
        let message = parsed["error"]["message"].as_str().unwrap_or("authentication failed").to_string();
        // Revoked/expired refresh tokens, disabled users, bad credentials:
        // all mean "sign in again" from the user's point of view.
        let session_gone = message.contains("TOKEN_EXPIRED") || message.contains("INVALID_REFRESH_TOKEN") || message.contains("USER_DISABLED");
        if matches!(response.status, 400 | 401 | 403) && session_gone {
            return Err(SyncError::Unauthenticated);
        }
        return Err(SyncError::Server {
            status: response.status,
            message,
        });
    }
    Ok(parsed)
}

fn expires_at(now_unix: i64, expires_in: &Value) -> i64 {
    let seconds = expires_in
        .as_str()
        .and_then(|s| s.parse::<i64>().ok())
        .or_else(|| expires_in.as_i64())
        .unwrap_or(3600);
    now_unix + seconds
}

/// Exchanges a Google credential for a Firebase session
/// (`accounts:signInWithIdp`).
pub async fn sign_in_with_google<T: HttpTransport>(
    transport: &T,
    config: &FirebaseConfig,
    credential: GoogleCredential<'_>,
    now_unix: i64,
) -> Result<AuthSession, SyncError> {
    config.validate().map_err(SyncError::Protocol)?;
    let (param, value) = match credential {
        GoogleCredential::IdToken(t) => ("id_token", t),
        GoogleCredential::AccessToken(t) => ("access_token", t),
    };
    let post_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair(param, value)
        .append_pair("providerId", "google.com")
        .finish();
    let url = format!("{}/accounts:signInWithIdp?key={}", config.identity_toolkit_base(), config.api_key);
    let response = post_json(
        transport,
        url,
        json!({
            "postBody": post_body,
            "requestUri": "http://localhost",
            "returnSecureToken": true,
            "returnIdpCredential": true,
        }),
    )
    .await?;
    session_from_sign_in(&response, now_unix)
}

fn session_from_sign_in(response: &Value, now_unix: i64) -> Result<AuthSession, SyncError> {
    let text = |key: &str| {
        response[key]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| SyncError::Protocol(format!("sign-in response is missing `{key}`")))
    };
    let uid = text("localId")?;
    super::firestore::validate_uid(&uid)?;
    Ok(AuthSession {
        uid,
        email: response["email"].as_str().map(str::to_string),
        id_token: text("idToken")?,
        refresh_token: text("refreshToken")?,
        expires_at: expires_at(now_unix, &response["expiresIn"]),
    })
}

/// Trades the long-lived refresh token for a fresh ID token.
pub async fn refresh_session<T: HttpTransport>(
    transport: &T,
    config: &FirebaseConfig,
    session: &AuthSession,
    now_unix: i64,
) -> Result<AuthSession, SyncError> {
    config.validate().map_err(SyncError::Protocol)?;
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("refresh_token", &session.refresh_token)
        .finish();
    let url = format!("{}?key={}", config.secure_token_url(), config.api_key);
    super::firestore::check_egress(&url).map_err(SyncError::Network)?;
    let response = transport
        .send(HttpRequest {
            method: "POST",
            url,
            headers: vec![("Content-Type".into(), "application/x-www-form-urlencoded".into())],
            body: Some(body),
        })
        .await
        .map_err(SyncError::Network)?;
    let parsed: Value = serde_json::from_str(&response.body).unwrap_or(Value::Null);
    if !(200..300).contains(&response.status) {
        return Err(if (400..500).contains(&response.status) {
            SyncError::Unauthenticated
        } else {
            SyncError::Server {
                status: response.status,
                message: parsed["error"]["message"].as_str().unwrap_or("token refresh failed").to_string(),
            }
        });
    }
    let uid = parsed["user_id"].as_str().unwrap_or(&session.uid).to_string();
    if uid != session.uid {
        return Err(SyncError::Protocol("token refresh returned a different user".into()));
    }
    Ok(AuthSession {
        uid,
        email: session.email.clone(),
        id_token: parsed["id_token"]
            .as_str()
            .ok_or_else(|| SyncError::Protocol("refresh response is missing id_token".into()))?
            .to_string(),
        refresh_token: parsed["refresh_token"].as_str().unwrap_or(&session.refresh_token).to_string(),
        expires_at: expires_at(now_unix, &parsed["expires_in"]),
    })
}

/// Refreshes only when needed.
pub async fn ensure_fresh<T: HttpTransport>(
    transport: &T,
    config: &FirebaseConfig,
    session: AuthSession,
    now_unix: i64,
) -> Result<AuthSession, SyncError> {
    if session.needs_refresh(now_unix) {
        refresh_session(transport, config, &session, now_unix).await
    } else {
        Ok(session)
    }
}

/// Emulator-only: the Auth emulator accepts an unsigned JSON "ID token", so
/// tests and local development can sign in as an arbitrary Google user
/// without any real OAuth client. Refuses to run against production.
pub async fn emulator_fake_google_sign_in<T: HttpTransport>(
    transport: &T,
    config: &FirebaseConfig,
    sub: &str,
    email: &str,
    now_unix: i64,
) -> Result<AuthSession, SyncError> {
    if config.emulator_host.is_none() {
        return Err(SyncError::Protocol("fake sign-in is only available against the Firebase emulator".into()));
    }
    let fake_token = json!({ "sub": sub, "email": email, "email_verified": true }).to_string();
    sign_in_with_google(transport, config, GoogleCredential::IdToken(&fake_token), now_unix).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_window() {
        let session = AuthSession {
            uid: "u".into(),
            email: None,
            id_token: "t".into(),
            refresh_token: "r".into(),
            expires_at: 10_000,
        };
        assert!(!session.needs_refresh(9_000));
        assert!(session.needs_refresh(9_700));
    }

    #[test]
    fn parses_sign_in_response() {
        let response = json!({"localId": "uid1", "email": "a@b.c", "idToken": "id", "refreshToken": "rt", "expiresIn": "3600"});
        let session = session_from_sign_in(&response, 100).unwrap();
        assert_eq!(session.uid, "uid1");
        assert_eq!(session.expires_at, 3700);
        assert!(session_from_sign_in(&json!({"email": "x"}), 0).is_err());
    }
}
