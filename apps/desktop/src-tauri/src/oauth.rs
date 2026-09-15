//! Google sign-in for an installed desktop app: OAuth 2.0 authorization code
//! flow with PKCE and a loopback redirect (RFC 8252). The system browser
//! handles the Google login; PassAway never sees the Google password, only
//! the resulting ID token, which is immediately exchanged for a Firebase
//! session.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};

use passaway_core::generator::{self, PasswordPolicy};
use passaway_core::sync::http_native::UreqTransport;
use passaway_core::sync::{FirebaseConfig, HttpRequest, HttpTransport};

const AUTH_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);

fn random_token(length: usize) -> String {
    generator::generate_password(&PasswordPolicy {
        length,
        lowercase: true,
        uppercase: true,
        digits: true,
        symbols: false,
    })
}

pub fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

struct Redirect {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

fn parse_redirect(request_line: &str) -> Option<Redirect> {
    // "GET /?code=...&state=... HTTP/1.1"
    let target = request_line.split_whitespace().nth(1)?;
    let url = url::Url::parse(&format!("http://127.0.0.1{target}")).ok()?;
    if url.path() != "/" {
        return None;
    }
    let mut redirect = Redirect {
        code: None,
        state: None,
        error: None,
    };
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "code" => redirect.code = Some(value.into_owned()),
            "state" => redirect.state = Some(value.into_owned()),
            "error" => redirect.error = Some(value.into_owned()),
            _ => {}
        }
    }
    Some(redirect)
}

fn respond(mut stream: &TcpStream, status: &str, message: &str) {
    let body = format!(
        "<!doctype html><meta charset=utf-8><title>PassAway</title>\
         <body style=\"font-family:system-ui;padding:3em;text-align:center\"><h2>{message}</h2></body>"
    );
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

fn read_request_line(stream: &mut TcpStream) -> Option<String> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut buffer = [0u8; 8192];
    let mut filled = 0;
    while filled < buffer.len() {
        let n = stream.read(&mut buffer[filled..]).ok()?;
        if n == 0 {
            break;
        }
        filled += n;
        if buffer[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buffer[..filled]);
    text.lines().next().map(str::to_string)
}

/// Opens the system browser on Google's consent page and waits (up to five
/// minutes) for the redirect back to a one-shot loopback listener. Returns
/// the Google ID token.
pub fn obtain_google_id_token(config: &FirebaseConfig, open_url: &dyn Fn(&str) -> Result<(), String>) -> Result<String, String> {
    let client_id = config
        .google_desktop_client_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or("Google sign-in isn't configured: google_desktop_client_id is missing from the sync settings")?;

    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("could not start sign-in listener: {e}"))?;
    let redirect_uri = format!("http://127.0.0.1:{}", listener.local_addr().map_err(|e| e.to_string())?.port());
    let verifier = random_token(64);
    let state = random_token(32);

    let auth_url = url::Url::parse_with_params(
        AUTH_ENDPOINT,
        &[
            ("client_id", client_id),
            ("redirect_uri", &redirect_uri),
            ("response_type", "code"),
            ("scope", "openid email profile"),
            ("code_challenge", &pkce_challenge(&verifier)),
            ("code_challenge_method", "S256"),
            ("state", &state),
            ("prompt", "select_account"),
        ],
    )
    .map_err(|e| e.to_string())?;
    open_url(auth_url.as_str())?;

    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let deadline = Instant::now() + LOGIN_TIMEOUT;
    let code = loop {
        if Instant::now() > deadline {
            return Err("sign-in timed out".into());
        }
        let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            Err(e) => return Err(e.to_string()),
        };
        let _ = stream.set_nonblocking(false);
        let Some(redirect) = read_request_line(&mut stream).as_deref().and_then(parse_redirect) else {
            respond(&stream, "404 Not Found", "Not found");
            continue;
        };
        if redirect.state.as_deref() != Some(state.as_str()) {
            respond(&stream, "400 Bad Request", "Sign-in failed: unexpected response. Please try again from PassAway.");
            continue;
        }
        if let Some(error) = redirect.error {
            respond(&stream, "200 OK", "Sign-in was cancelled. You can close this tab.");
            return Err(format!("sign-in was cancelled ({error})"));
        }
        match redirect.code {
            Some(code) => {
                respond(&stream, "200 OK", "Signed in. You can close this tab and return to PassAway.");
                break code;
            }
            None => respond(&stream, "400 Bad Request", "Sign-in failed. Please try again from PassAway."),
        }
    };

    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.append_pair("code", &code)
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("grant_type", "authorization_code")
        .append_pair("code_verifier", &verifier);
    if let Some(secret) = config.google_desktop_client_secret.as_deref().filter(|s| !s.is_empty()) {
        form.append_pair("client_secret", secret);
    }
    let transport = UreqTransport::new();
    let response = pollster::block_on(transport.send(HttpRequest {
        method: "POST",
        url: TOKEN_ENDPOINT.into(),
        headers: vec![("Content-Type".into(), "application/x-www-form-urlencoded".into())],
        body: Some(form.finish()),
    }))?;
    let parsed: serde_json::Value = serde_json::from_str(&response.body).map_err(|e| e.to_string())?;
    if !(200..300).contains(&response.status) {
        return Err(format!(
            "Google rejected the sign-in: {}",
            parsed["error_description"].as_str().or(parsed["error"].as_str()).unwrap_or("unknown error")
        ));
    }
    parsed["id_token"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| "Google did not return an ID token".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_matches_rfc7636_example() {
        assert_eq!(pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn parses_redirect_and_ignores_other_paths() {
        let r = parse_redirect("GET /?state=abc&code=4%2F0Ab HTTP/1.1").unwrap();
        assert_eq!(r.code.as_deref(), Some("4/0Ab"));
        assert_eq!(r.state.as_deref(), Some("abc"));
        assert!(parse_redirect("GET /favicon.ico HTTP/1.1").is_none());
        assert!(parse_redirect("garbage").is_none());
    }

    #[test]
    fn loopback_flow_rejects_wrong_state_then_accepts_the_real_redirect() {
        let config = FirebaseConfig {
            google_desktop_client_id: Some("client".into()),
            ..Default::default()
        };
        // Stand-in for the browser: parse the auth URL, then hit the loopback
        // redirect twice (forged state first). The token exchange afterwards
        // fails without network access to Google, which is expected here.
        let opener = |auth_url: &str| -> Result<(), String> {
            let url = url::Url::parse(auth_url).unwrap();
            let get = |k: &str| url.query_pairs().find(|(key, _)| key == k).map(|(_, v)| v.into_owned()).unwrap();
            let redirect = get("redirect_uri");
            let state = get("state");
            assert_eq!(get("code_challenge_method"), "S256");
            std::thread::spawn(move || {
                let port: u16 = redirect.rsplit(':').next().unwrap().parse().unwrap();
                let hit = |query: String| {
                    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
                    write!(s, "GET /?{query} HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
                    let mut out = String::new();
                    let _ = s.read_to_string(&mut out);
                    out
                };
                assert!(hit("state=forged&code=evil".into()).contains("400"));
                assert!(hit(format!("state={state}&error=access_denied")).contains("cancelled"));
            });
            Ok(())
        };
        let result = obtain_google_id_token(&config, &opener);
        assert!(result.unwrap_err().contains("cancelled"));
    }
}
