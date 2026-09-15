//! Software, synced WebAuthn authenticator (ТЗ.md section G).
//!
//! PassAway acts as its own passkey provider: `create_credential` makes a
//! fresh ES256 (ECDSA P-256 / SHA-256) key pair and the WebAuthn
//! registration blobs, `get_assertion` signs a login challenge with a stored
//! key. Private keys are PKCS#8 DER (the same encoding Bitwarden exports use)
//! and live in `VaultItem::Passkey`, sealed and synced exactly like any
//! other item.
//!
//! Authenticator properties: attestation `none`, backup-eligible and
//! backed-up flags set, sign counter pinned at 0 (a synced credential has no
//! meaningful monotonic counter across devices).
//!
//! **Origin / `rp_id` validation is the security-critical part.** Passkeys
//! are phishing-resistant *only* because a credential is bound to its
//! relying party's domain. When the browser delegates WebAuthn to us
//! (`chrome.webAuthenticationProxy`), nothing else re-checks that binding —
//! a bug in `validate_rp_id` would let `evil.com` obtain assertions for
//! `bank.com`. Every public entry point here validates before touching keys.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use rand::{rngs::OsRng, TryRngCore};
use sha2::{Digest, Sha256};

use crate::autofill::registrable_domain;

/// COSE algorithm identifier for ES256.
pub const COSE_ALG_ES256: i64 = -7;

/// All-zero AAGUID: the conventional value for `none` attestation.
const AAGUID: [u8; 16] = [0u8; 16];

const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;
const FLAG_BACKUP_ELIGIBLE: u8 = 0x08;
const FLAG_BACKED_UP: u8 = 0x10;
const FLAG_ATTESTED_CREDENTIAL_DATA: u8 = 0x40;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PasskeyError {
    #[error("origin is not a valid secure web origin")]
    InvalidOrigin,
    #[error("rp_id is not valid for this origin")]
    RpIdMismatch,
    #[error("relying party does not accept ES256")]
    UnsupportedAlgorithm,
    #[error("stored passkey private key is corrupted")]
    InvalidPrivateKey,
    #[error("challenge is not valid base64url")]
    InvalidChallenge,
}

/// WebAuthn's "is a registrable domain suffix of or is equal to" check,
/// plus the secure-context requirement:
///
/// - `origin` must be `https://…`; plain `http` only for `localhost`
///   (WebAuthn treats it as a secure context for development);
/// - IP-address origins are rejected (browsers reject them too);
/// - `rp_id` must equal the origin's host or be a parent domain of it, on a
///   label boundary (`example.com` for `login.example.com`, never
///   `ample.com`);
/// - `rp_id` must not itself be a public suffix (`com`, `co.uk`,
///   `github.io`) — otherwise one tenant could mint credentials usable by
///   every other site under that suffix.
pub fn validate_rp_id(origin: &str, rp_id: &str) -> Result<(), PasskeyError> {
    let url = url::Url::parse(origin).map_err(|_| PasskeyError::InvalidOrigin)?;
    let host = match url.host() {
        Some(url::Host::Domain(d)) => d.to_ascii_lowercase(),
        _ => return Err(PasskeyError::InvalidOrigin),
    };
    match url.scheme() {
        "https" => {}
        "http" if host == "localhost" => {}
        _ => return Err(PasskeyError::InvalidOrigin),
    }
    // An origin is scheme://host[:port] only.
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() || !url.username().is_empty() {
        return Err(PasskeyError::InvalidOrigin);
    }

    let rp_id = rp_id.to_ascii_lowercase();
    if rp_id.is_empty() || rp_id.starts_with('.') || rp_id.ends_with('.') {
        return Err(PasskeyError::RpIdMismatch);
    }
    let is_suffix_on_label_boundary = host == rp_id || host.ends_with(&format!(".{rp_id}"));
    if !is_suffix_on_label_boundary {
        return Err(PasskeyError::RpIdMismatch);
    }
    if rp_id == "localhost" {
        return Ok(());
    }
    // `registrable_domain(rp_id)` is `None` for a bare public suffix; when it
    // exists it must be a suffix of rp_id (i.e. rp_id is at or below eTLD+1).
    match registrable_domain(&rp_id) {
        Some(site) if rp_id == site || rp_id.ends_with(&format!(".{site}")) => Ok(()),
        _ => Err(PasskeyError::RpIdMismatch),
    }
}

/// A newly created credential: what gets stored in the vault plus what gets
/// returned to the relying party.
pub struct NewCredential {
    pub credential_id: Vec<u8>,
    /// PKCS#8 DER. Goes into `VaultItem::Passkey::private_key`.
    pub private_key_pkcs8: Vec<u8>,
    /// SubjectPublicKeyInfo DER (`AuthenticatorAttestationResponse.getPublicKey()`).
    pub public_key_spki: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

pub struct Assertion {
    pub authenticator_data: Vec<u8>,
    /// DER-encoded ECDSA signature over `authenticator_data || client_data_hash`.
    pub signature: Vec<u8>,
}

/// Builds `clientDataJSON` the way a browser would. Used by the extension,
/// which receives the raw request from `webAuthenticationProxy` and must
/// produce this itself. Field order follows the WebAuthn spec's "limited
/// verification" serialization.
pub fn client_data_json(ceremony: Ceremony, challenge_b64url: &str, origin: &str, cross_origin: bool) -> Result<String, PasskeyError> {
    // Validates the challenge is real base64url, and re-encodes it
    // canonically (no padding) so relying parties comparing strings match.
    let challenge = URL_SAFE_NO_PAD
        .decode(challenge_b64url.trim_end_matches('='))
        .map_err(|_| PasskeyError::InvalidChallenge)?;
    let origin_trimmed = origin.trim_end_matches('/');
    Ok(format!(
        "{{\"type\":\"{}\",\"challenge\":\"{}\",\"origin\":{},\"crossOrigin\":{}}}",
        ceremony.as_str(),
        URL_SAFE_NO_PAD.encode(challenge),
        serde_json::to_string(origin_trimmed).expect("string serialization is infallible"),
        cross_origin
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ceremony {
    Create,
    Get,
}

impl Ceremony {
    fn as_str(self) -> &'static str {
        match self {
            Ceremony::Create => "webauthn.create",
            Ceremony::Get => "webauthn.get",
        }
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Registration. `pub_key_cred_params_algs` are the `alg` values from the
/// RP's `pubKeyCredParams`; empty means the RP didn't restrict (spec default
/// is ES256 + RS256).
pub fn create_credential(
    origin: &str,
    rp_id: &str,
    pub_key_cred_params_algs: &[i64],
    client_data_hash: &[u8; 32],
    user_verified: bool,
) -> Result<NewCredential, PasskeyError> {
    validate_rp_id(origin, rp_id)?;
    create_credential_unchecked(rp_id, pub_key_cred_params_algs, client_data_hash, user_verified)
}

/// Authenticator flags: presence is always tested (an explicit click/tap);
/// UV is only claimed when the user re-verified for this request.
fn flags(user_verified: bool) -> u8 {
    let base = FLAG_USER_PRESENT | FLAG_BACKUP_ELIGIBLE | FLAG_BACKED_UP;
    if user_verified {
        base | FLAG_USER_VERIFIED
    } else {
        base
    }
}

/// Registration for a caller whose right to `rp_id` was already verified by
/// other means (an Android app proven by Digital Asset Links, see
/// [`android`]). Never call this with an unverified caller.
pub(crate) fn create_credential_unchecked(
    rp_id: &str,
    pub_key_cred_params_algs: &[i64],
    client_data_hash: &[u8; 32],
    user_verified: bool,
) -> Result<NewCredential, PasskeyError> {
    if !pub_key_cred_params_algs.is_empty() && !pub_key_cred_params_algs.contains(&COSE_ALG_ES256) {
        return Err(PasskeyError::UnsupportedAlgorithm);
    }
    let _ = client_data_hash; // `none` attestation: nothing is signed at registration.

    let signing_key = generate_signing_key();
    let mut credential_id = vec![0u8; 16];
    OsRng.try_fill_bytes(&mut credential_id).expect("OS CSPRNG failure");

    let verifying_key = signing_key.verifying_key();
    let point = verifying_key.to_encoded_point(false);
    let cose_key = cose_ec2_key(point.x().expect("uncompressed point has x"), point.y().expect("uncompressed point has y"));

    let mut authenticator_data = auth_data_prefix(rp_id, flags(user_verified) | FLAG_ATTESTED_CREDENTIAL_DATA);
    authenticator_data.extend_from_slice(&AAGUID);
    authenticator_data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
    authenticator_data.extend_from_slice(&credential_id);
    authenticator_data.extend_from_slice(&cose_key);

    let mut attestation_object = Vec::new();
    cbor::map_header(&mut attestation_object, 3);
    cbor::text(&mut attestation_object, "fmt");
    cbor::text(&mut attestation_object, "none");
    cbor::text(&mut attestation_object, "attStmt");
    cbor::map_header(&mut attestation_object, 0);
    cbor::text(&mut attestation_object, "authData");
    cbor::bytes(&mut attestation_object, &authenticator_data);

    Ok(NewCredential {
        credential_id,
        private_key_pkcs8: signing_key
            .to_pkcs8_der()
            .map_err(|_| PasskeyError::InvalidPrivateKey)?
            .as_bytes()
            .to_vec(),
        public_key_spki: verifying_key
            .to_public_key_der()
            .map_err(|_| PasskeyError::InvalidPrivateKey)?
            .as_bytes()
            .to_vec(),
        authenticator_data,
        attestation_object,
    })
}

/// Authentication. `stored_rp_id` is the rp_id saved with the credential;
/// the requested `rp_id` must equal it *and* be valid for `origin`.
pub fn get_assertion(
    origin: &str,
    rp_id: &str,
    stored_rp_id: &str,
    private_key_pkcs8: &[u8],
    client_data_hash: &[u8; 32],
    user_verified: bool,
) -> Result<Assertion, PasskeyError> {
    validate_rp_id(origin, rp_id)?;
    get_assertion_unchecked(rp_id, stored_rp_id, private_key_pkcs8, client_data_hash, user_verified)
}

/// Assertion for an already-verified caller (see [`create_credential_unchecked`]).
pub(crate) fn get_assertion_unchecked(
    rp_id: &str,
    stored_rp_id: &str,
    private_key_pkcs8: &[u8],
    client_data_hash: &[u8; 32],
    user_verified: bool,
) -> Result<Assertion, PasskeyError> {
    if !rp_id.eq_ignore_ascii_case(stored_rp_id) {
        return Err(PasskeyError::RpIdMismatch);
    }
    let signing_key = SigningKey::from_pkcs8_der(private_key_pkcs8).map_err(|_| PasskeyError::InvalidPrivateKey)?;

    let authenticator_data = auth_data_prefix(rp_id, flags(user_verified));
    let mut signed = authenticator_data.clone();
    signed.extend_from_slice(client_data_hash);
    let signature: Signature = signing_key.sign(&signed);

    Ok(Assertion {
        authenticator_data,
        signature: signature.to_der().as_bytes().to_vec(),
    })
}

/// Whether a stored private key parses — used when importing passkeys from
/// other managers' exports, so a corrupt key is rejected at import time.
pub fn is_valid_private_key(private_key_pkcs8: &[u8]) -> bool {
    SigningKey::from_pkcs8_der(private_key_pkcs8).is_ok()
}

fn generate_signing_key() -> SigningKey {
    loop {
        let mut bytes = [0u8; 32];
        OsRng.try_fill_bytes(&mut bytes).expect("OS CSPRNG failure");
        // Rejects zero / values >= the curve order; retry is astronomically rare.
        if let Ok(key) = SigningKey::from_slice(&bytes) {
            zeroize::Zeroize::zeroize(&mut bytes);
            return key;
        }
    }
}

fn auth_data_prefix(rp_id: &str, flags: u8) -> Vec<u8> {
    let mut data = Vec::with_capacity(37);
    data.extend_from_slice(&sha256(rp_id.to_ascii_lowercase().as_bytes()));
    data.push(flags);
    data.extend_from_slice(&0u32.to_be_bytes());
    data
}

/// COSE_Key for an EC2 P-256 public key, CTAP2 canonical key order.
fn cose_ec2_key(x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    cbor::map_header(&mut out, 5);
    cbor::int(&mut out, 1); // kty
    cbor::int(&mut out, 2); // EC2
    cbor::int(&mut out, 3); // alg
    cbor::int(&mut out, COSE_ALG_ES256);
    cbor::int(&mut out, -1); // crv
    cbor::int(&mut out, 1); // P-256
    cbor::int(&mut out, -2); // x
    cbor::bytes(&mut out, x);
    cbor::int(&mut out, -3); // y
    cbor::bytes(&mut out, y);
    out
}

/// Native Android apps as WebAuthn callers (Credential Manager provider).
///
/// A browser passes the web origin it verified; a native app has no web
/// origin, and Android does *not* check on the provider's behalf that the
/// app may act for `rp_id`. The standard proof is Digital Asset Links: the
/// site publishes `https://<rp_id>/.well-known/assetlinks.json` naming the
/// app's package and signing-certificate SHA-256 fingerprint with the
/// `delegate_permission/common.get_login_creds` relation. Without that proof
/// any installed app could request any site's passkey.
pub mod android {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use serde_json::Value;

    use super::PasskeyError;
    use crate::autofill::registrable_domain;

    const RELATION: &str = "delegate_permission/common.get_login_creds";

    /// The origin Android uses in `clientDataJSON` for native apps.
    pub fn apk_key_hash_origin(cert_sha256: &[u8]) -> String {
        format!("android:apk-key-hash:{}", URL_SAFE_NO_PAD.encode(cert_sha256))
    }

    /// `AB:CD:…` — the fingerprint format used in assetlinks.json.
    pub fn fingerprint(cert_sha256: &[u8]) -> String {
        cert_sha256.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
    }

    /// Whether the statement list grants `package`, signed with the
    /// certificate whose SHA-256 is `cert_sha256`, login credentials for the site.
    pub fn asset_links_allow(asset_links_json: &str, package: &str, cert_sha256: &[u8]) -> bool {
        if cert_sha256.len() != 32 || package.is_empty() {
            return false;
        }
        let expected = fingerprint(cert_sha256);
        let Ok(Value::Array(statements)) = serde_json::from_str::<Value>(asset_links_json) else {
            return false;
        };
        statements.iter().any(|statement| {
            let grants_login = statement["relation"]
                .as_array()
                .is_some_and(|relations| relations.iter().any(|r| r.as_str() == Some(RELATION)));
            let target = &statement["target"];
            grants_login
                && target["namespace"].as_str() == Some("android_app")
                && target["package_name"].as_str() == Some(package)
                && target["sha256_cert_fingerprints"]
                    .as_array()
                    .is_some_and(|fps| fps.iter().filter_map(Value::as_str).any(|fp| fp.eq_ignore_ascii_case(&expected)))
        })
    }

    /// An app-requested rp_id must be a real, registrable site (no public
    /// suffixes, IPs or single labels) — the asset links fetched from it are
    /// what authorizes the app.
    pub fn validate_app_rp_id(rp_id: &str) -> Result<(), PasskeyError> {
        let rp_id = rp_id.to_ascii_lowercase();
        match registrable_domain(&rp_id) {
            Some(site) if rp_id == site || rp_id.ends_with(&format!(".{site}")) => Ok(()),
            _ => Err(PasskeyError::RpIdMismatch),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const CERT: [u8; 32] = [0xAB; 32];

        fn links(package: &str, fingerprint: &str, relation: &str) -> String {
            format!(
                r#"[{{"relation":["{relation}"],"target":{{"namespace":"android_app","package_name":"{package}","sha256_cert_fingerprints":["{fingerprint}"]}}}}]"#
            )
        }

        #[test]
        fn accepts_matching_statement() {
            let fp = fingerprint(&CERT);
            assert!(fp.starts_with("AB:AB:") && fp.len() == 95);
            assert!(asset_links_allow(&links("com.bank.app", &fp, RELATION), "com.bank.app", &CERT));
            assert!(asset_links_allow(&links("com.bank.app", &fp.to_lowercase(), RELATION), "com.bank.app", &CERT));
        }

        #[test]
        fn rejects_other_apps_certs_relations_and_garbage() {
            let fp = fingerprint(&CERT);
            assert!(!asset_links_allow(&links("com.bank.app", &fp, RELATION), "com.evil.app", &CERT));
            assert!(!asset_links_allow(&links("com.bank.app", &fp, RELATION), "com.bank.app", &[0xCD; 32]));
            assert!(!asset_links_allow(&links("com.bank.app", &fp, "delegate_permission/common.handle_all_urls"), "com.bank.app", &CERT));
            assert!(!asset_links_allow("{}", "com.bank.app", &CERT));
            assert!(!asset_links_allow("not json", "com.bank.app", &CERT));
            let web_target = format!(r#"[{{"relation":["{RELATION}"],"target":{{"namespace":"web","site":"https://bank.com"}}}}]"#);
            assert!(!asset_links_allow(&web_target, "com.bank.app", &CERT));
        }

        #[test]
        fn app_rp_ids_must_be_registrable() {
            assert!(validate_app_rp_id("bank.com").is_ok());
            assert!(validate_app_rp_id("login.bank.com").is_ok());
            for bad in ["com", "github.io", "localhost", "10.0.0.1", ""] {
                assert!(validate_app_rp_id(bad).is_err(), "{bad}");
            }
        }

        #[test]
        fn apk_key_hash_origin_format() {
            assert_eq!(apk_key_hash_origin(&[0u8; 32]), "android:apk-key-hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        }
    }
}

/// The handful of CBOR (RFC 8949) encodings WebAuthn needs — not worth a
/// dependency.
mod cbor {
    fn header(out: &mut Vec<u8>, major: u8, value: u64) {
        let major = major << 5;
        match value {
            0..=23 => out.push(major | value as u8),
            24..=0xff => out.extend_from_slice(&[major | 24, value as u8]),
            0x100..=0xffff => {
                out.push(major | 25);
                out.extend_from_slice(&(value as u16).to_be_bytes());
            }
            0x1_0000..=0xffff_ffff => {
                out.push(major | 26);
                out.extend_from_slice(&(value as u32).to_be_bytes());
            }
            _ => {
                out.push(major | 27);
                out.extend_from_slice(&value.to_be_bytes());
            }
        }
    }

    pub fn int(out: &mut Vec<u8>, value: i64) {
        if value >= 0 {
            header(out, 0, value as u64);
        } else {
            header(out, 1, (-1 - value) as u64);
        }
    }

    pub fn bytes(out: &mut Vec<u8>, value: &[u8]) {
        header(out, 2, value.len() as u64);
        out.extend_from_slice(value);
    }

    pub fn text(out: &mut Vec<u8>, value: &str) {
        header(out, 3, value.len() as u64);
        out.extend_from_slice(value.as_bytes());
    }

    pub fn map_header(out: &mut Vec<u8>, entries: u64) {
        header(out, 5, entries);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::VerifyingKey;
    use p256::pkcs8::DecodePublicKey;

    #[test]
    fn rp_id_accepts_exact_and_parent_domains() {
        assert_eq!(validate_rp_id("https://example.com", "example.com"), Ok(()));
        assert_eq!(validate_rp_id("https://login.example.com", "example.com"), Ok(()));
        assert_eq!(validate_rp_id("https://login.example.com:8443", "login.example.com"), Ok(()));
        assert_eq!(validate_rp_id("https://WebAuthn.IO", "webauthn.io"), Ok(()));
        assert_eq!(validate_rp_id("http://localhost:5173", "localhost"), Ok(()));
    }

    #[test]
    fn rp_id_rejects_origin_mismatch() {
        // Phishing site asking for the bank's credential.
        assert_eq!(validate_rp_id("https://evil.com", "bank.com"), Err(PasskeyError::RpIdMismatch));
        // Parent origin cannot claim a subdomain's rp_id.
        assert_eq!(validate_rp_id("https://example.com", "login.example.com"), Err(PasskeyError::RpIdMismatch));
        // Suffix match must be on a label boundary.
        assert_eq!(validate_rp_id("https://notbank.com", "bank.com"), Err(PasskeyError::RpIdMismatch));
        assert_eq!(validate_rp_id("https://bank.com.evil.net", "bank.com"), Err(PasskeyError::RpIdMismatch));
        // Empty / dotted rp_ids.
        assert_eq!(validate_rp_id("https://bank.com", ""), Err(PasskeyError::RpIdMismatch));
        assert_eq!(validate_rp_id("https://bank.com", ".bank.com"), Err(PasskeyError::RpIdMismatch));
    }

    #[test]
    fn rp_id_rejects_public_suffixes() {
        assert_eq!(validate_rp_id("https://example.com", "com"), Err(PasskeyError::RpIdMismatch));
        assert_eq!(validate_rp_id("https://shop.co.uk", "co.uk"), Err(PasskeyError::RpIdMismatch));
        assert_eq!(validate_rp_id("https://alice.github.io", "github.io"), Err(PasskeyError::RpIdMismatch));
        assert_eq!(validate_rp_id("https://alice.github.io", "alice.github.io"), Ok(()));
    }

    #[test]
    fn insecure_or_malformed_origins_are_rejected() {
        assert_eq!(validate_rp_id("http://example.com", "example.com"), Err(PasskeyError::InvalidOrigin));
        assert_eq!(validate_rp_id("https://192.168.0.1", "192.168.0.1"), Err(PasskeyError::InvalidOrigin));
        assert_eq!(validate_rp_id("file:///tmp/x.html", "x"), Err(PasskeyError::InvalidOrigin));
        assert_eq!(validate_rp_id("chrome-extension://abc", "abc"), Err(PasskeyError::InvalidOrigin));
        assert_eq!(validate_rp_id("https://example.com/login", "example.com"), Err(PasskeyError::InvalidOrigin));
        assert_eq!(validate_rp_id("https://user@example.com", "example.com"), Err(PasskeyError::InvalidOrigin));
        assert_eq!(validate_rp_id("not a url", "example.com"), Err(PasskeyError::InvalidOrigin));
    }

    #[test]
    fn registration_then_assertion_verifies_with_the_registered_public_key() {
        let client_data = client_data_json(Ceremony::Create, "Y2hhbGxlbmdl", "https://webauthn.io", false).unwrap();
        let created = create_credential("https://webauthn.io", "webauthn.io", &[COSE_ALG_ES256, -257], &sha256(client_data.as_bytes()), true).unwrap();

        // authData layout: rpIdHash | flags | counter | aaguid | credIdLen | credId | COSE key
        assert_eq!(&created.authenticator_data[..32], &sha256(b"webauthn.io"));
        assert_eq!(created.authenticator_data[32] & 0x5D, 0x5D, "UP, UV, BE, BS and AT must be set");
        assert_eq!(&created.authenticator_data[33..37], &[0, 0, 0, 0]);
        assert_eq!(&created.authenticator_data[55..71], created.credential_id.as_slice());

        let get_client_data = client_data_json(Ceremony::Get, "YW5vdGhlcg", "https://webauthn.io", false).unwrap();
        let hash = sha256(get_client_data.as_bytes());
        let assertion = get_assertion("https://webauthn.io", "webauthn.io", "webauthn.io", &created.private_key_pkcs8, &hash, true).unwrap();

        let verifying_key = VerifyingKey::from_public_key_der(&created.public_key_spki).unwrap();
        let signature = Signature::from_der(&assertion.signature).unwrap();
        let mut signed = assertion.authenticator_data.clone();
        signed.extend_from_slice(&hash);
        verifying_key.verify(&signed, &signature).expect("assertion signature must verify");
        assert_eq!(assertion.authenticator_data[32] & FLAG_ATTESTED_CREDENTIAL_DATA, 0);
    }

    #[test]
    fn assertion_refuses_rp_id_different_from_stored_credential() {
        let created = create_credential("https://bank.com", "bank.com", &[], &[0u8; 32], false).unwrap();
        // Even if evil.com passes validation for its own rp_id, it can't use bank.com's key.
        assert_eq!(
            get_assertion("https://evil.com", "evil.com", "bank.com", &created.private_key_pkcs8, &[0u8; 32], true).err(),
            Some(PasskeyError::RpIdMismatch)
        );
        assert_eq!(
            get_assertion("https://evil.com", "bank.com", "bank.com", &created.private_key_pkcs8, &[0u8; 32], true).err(),
            Some(PasskeyError::RpIdMismatch)
        );
    }

    #[test]
    fn rs256_only_relying_parties_are_refused() {
        assert_eq!(
            create_credential("https://example.com", "example.com", &[-257], &[0u8; 32], true).err(),
            Some(PasskeyError::UnsupportedAlgorithm)
        );
    }

    #[test]
    fn attestation_object_is_none_format_cbor() {
        let created = create_credential("https://example.com", "example.com", &[], &[0u8; 32], true).unwrap();
        // {"fmt": "none", "attStmt": {}, "authData": h'…'}
        assert_eq!(created.attestation_object[0], 0xA3);
        assert_eq!(&created.attestation_object[1..5], b"\x63fmt");
        assert_eq!(&created.attestation_object[5..10], b"\x64none");
        assert_eq!(&created.attestation_object[10..19], b"\x67attStmt\xA0");
        assert!(is_valid_private_key(&created.private_key_pkcs8));
        assert!(!is_valid_private_key(b"garbage"));
    }

    #[test]
    fn client_data_json_is_canonical() {
        let json = client_data_json(Ceremony::Get, "YWJj==", "https://example.com/", false).unwrap();
        assert_eq!(json, r#"{"type":"webauthn.get","challenge":"YWJj","origin":"https://example.com","crossOrigin":false}"#);
        assert_eq!(client_data_json(Ceremony::Get, "!!!", "https://example.com", false), Err(PasskeyError::InvalidChallenge));
    }
}
