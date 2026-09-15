//! Which saved logins may be offered for a given page/app — the anti-phishing
//! core of every autofill surface (ТЗ.md section F).
//!
//! The rule is strict eTLD+1 equality: `login.example.com` and
//! `www.example.com` share credentials, `example.com.evil.net` and
//! `examp1e.com` never match anything saved for `example.com`. The
//! registrable domain is computed against the Public Suffix List, so e.g.
//! `alice.github.io` and `bob.github.io` are correctly treated as *different*
//! sites (github.io is itself a public suffix).
//!
//! Additional hard rules on top of eTLD+1:
//! - a saved `https` login is never offered on an `http` page of the same
//!   site (downgrade: the password would travel in cleartext);
//! - IP-address and single-label hosts (`localhost`, intranet names) have no
//!   registrable domain, so they only match exactly (host + port);
//! - anything that isn't http(s) never matches.

use url::{Host, Url};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchQuality {
    /// Same scheme, host and port.
    Exact,
    /// Same registrable domain (eTLD+1), different subdomain.
    SameSite,
}

/// Normalizes user-entered URLs from vault items: people save
/// `github.com`, not `https://github.com/`. A missing scheme is assumed to
/// be `https`.
pub fn parse_saved_url(saved: &str) -> Option<Url> {
    let trimmed = saved.trim();
    if trimmed.is_empty() {
        return None;
    }
    let url = if trimmed.contains("://") {
        Url::parse(trimmed).ok()?
    } else {
        Url::parse(&format!("https://{trimmed}")).ok()?
    };
    matches!(url.scheme(), "http" | "https").then_some(url)
}

/// The registrable domain (eTLD+1) of a host, lowercase. `None` for IPs,
/// single-label hosts, and hosts that are themselves a public suffix.
pub fn registrable_domain(host: &str) -> Option<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<std::net::IpAddr>().is_ok() || !host.contains('.') {
        return None;
    }
    // `psl::domain` returns `None` when the host is itself a public suffix
    // (`co.uk`, `github.io`); unknown TLDs fall under the implicit `*` rule.
    let domain = psl::domain(host.as_bytes())?;
    std::str::from_utf8(domain.as_bytes()).ok().map(str::to_string)
}

fn host_string(url: &Url) -> Option<String> {
    match url.host()? {
        Host::Domain(d) => Some(d.to_ascii_lowercase()),
        Host::Ipv4(ip) => Some(ip.to_string()),
        Host::Ipv6(ip) => Some(format!("[{ip}]")),
    }
}

/// Decides whether a login saved for `saved_url` may be offered on
/// `page_url`. Returns the match quality, or `None` if it must not be
/// offered.
pub fn match_url(saved_url: &str, page_url: &str) -> Option<MatchQuality> {
    let saved = parse_saved_url(saved_url)?;
    let page = Url::parse(page_url).ok()?;
    if !matches!(page.scheme(), "http" | "https") {
        return None;
    }
    // Never offer a credential saved for https on a plain-http page.
    if saved.scheme() == "https" && page.scheme() == "http" {
        return None;
    }

    let saved_host = host_string(&saved)?;
    let page_host = host_string(&page)?;

    if saved_host == page_host && saved.port_or_known_default() == page.port_or_known_default() {
        return Some(MatchQuality::Exact);
    }

    let saved_site = registrable_domain(&saved_host)?;
    let page_site = registrable_domain(&page_host)?;
    (saved_site == page_site).then_some(MatchQuality::SameSite)
}

/// Upper-case hex without separators, so `ab:cd` and `ABCD` compare equal.
pub fn normalize_fingerprint(value: &str) -> String {
    value.chars().filter(char::is_ascii_hexdigit).collect::<String>().to_ascii_uppercase()
}

/// `androidapp://<package>?cert=<sha256 hex>[,<sha256 hex>…]` — how PassAway
/// saves logins captured from a native app, pinning the signing certificate.
pub fn android_app_url(package_name: &str, cert_fingerprints: &[String]) -> String {
    let pins: Vec<String> = cert_fingerprints.iter().map(|f| normalize_fingerprint(f)).filter(|f| f.len() == 64).collect();
    if pins.is_empty() {
        format!("androidapp://{package_name}")
    } else {
        format!("androidapp://{package_name}?cert={}", pins.join(","))
    }
}

/// Android autofill identifies native apps by package name rather than URL.
/// Saved items reference an app as `androidapp://<package>` (the convention
/// Bitwarden exports use) and must match it exactly. A package name alone is
/// not an identity — any app can be installed under an unused name — so when
/// the saved URL pins signing certificates (`?cert=`), the requesting app
/// must be signed with one of them.
pub fn match_android_package(saved_url: &str, package_name: &str, cert_fingerprints: &[String]) -> bool {
    let Some(rest) = saved_url.trim().strip_prefix("androidapp://") else {
        return false;
    };
    let (package, query) = rest.split_once('?').unwrap_or((rest, ""));
    if package_name.is_empty() || package.trim_end_matches('/') != package_name {
        return false;
    }
    let pins: Vec<String> = query
        .split('&')
        .filter_map(|pair| pair.strip_prefix("cert="))
        .flat_map(|list| list.split(','))
        .map(normalize_fingerprint)
        .filter(|f| !f.is_empty())
        .collect();
    pins.is_empty() || cert_fingerprints.iter().map(|f| normalize_fingerprint(f)).any(|f| pins.contains(&f))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_subdomain_matches() {
        assert_eq!(match_url("https://github.com", "https://github.com/login"), Some(MatchQuality::Exact));
        assert_eq!(match_url("github.com", "https://github.com/login"), Some(MatchQuality::Exact));
        assert_eq!(match_url("https://github.com", "https://gist.github.com/"), Some(MatchQuality::SameSite));
        assert_eq!(match_url("https://accounts.google.com", "https://mail.google.com"), Some(MatchQuality::SameSite));
    }

    #[test]
    fn lookalike_and_suffix_attacks_do_not_match() {
        assert_eq!(match_url("https://example.com", "https://example.com.evil.net/login"), None);
        assert_eq!(match_url("https://example.com", "https://examp1e.com/"), None);
        assert_eq!(match_url("https://example.com", "https://notexample.com/"), None);
        assert_eq!(match_url("https://example.com", "https://evil.net/?next=example.com"), None);
        assert_eq!(match_url("https://example.com", "https://example.com@evil.net/"), None);
    }

    #[test]
    fn public_suffix_hosted_sites_are_isolated_from_each_other() {
        assert_eq!(match_url("https://alice.github.io", "https://bob.github.io"), None);
        assert_eq!(match_url("https://shop.co.uk", "https://other.co.uk"), None);
        assert_eq!(match_url("https://shop.co.uk", "https://www.shop.co.uk"), Some(MatchQuality::SameSite));
    }

    #[test]
    fn https_credentials_are_never_offered_over_http() {
        assert_eq!(match_url("https://example.com", "http://example.com/login"), None);
        assert_eq!(match_url("http://example.com", "https://example.com/login"), Some(MatchQuality::SameSite));
    }

    #[test]
    fn ip_and_localhost_require_exact_host_and_port() {
        assert_eq!(match_url("http://192.168.1.1", "http://192.168.1.1/admin"), Some(MatchQuality::Exact));
        assert_eq!(match_url("http://192.168.1.1", "http://192.168.1.2/admin"), None);
        assert_eq!(match_url("http://localhost:8080", "http://localhost:8080/"), Some(MatchQuality::Exact));
        assert_eq!(match_url("http://localhost:8080", "http://localhost:3000/"), None);
    }

    #[test]
    fn non_web_schemes_never_match() {
        assert_eq!(match_url("https://example.com", "file:///C:/example.com.html"), None);
        assert_eq!(match_url("https://example.com", "javascript:alert(1)"), None);
        assert_eq!(match_url("androidapp://com.example", "https://com.example"), None);
    }

    #[test]
    fn android_package_matching_is_exact() {
        assert!(match_android_package("androidapp://com.example.app", "com.example.app", &[]));
        assert!(!match_android_package("androidapp://com.example.app", "com.example.app.evil", &[]));
        assert!(!match_android_package("https://example.com", "com.example", &[]));
        assert!(!match_android_package("androidapp://", "", &[]));
    }

    #[test]
    fn pinned_android_logins_require_the_signing_certificate() {
        let genuine = "AB:".repeat(31) + "AB";
        let other = "CD".repeat(32);
        let url = android_app_url("com.bank.app", std::slice::from_ref(&genuine));
        assert_eq!(url, format!("androidapp://com.bank.app?cert={}", "AB".repeat(32)));
        assert!(match_android_package(&url, "com.bank.app", &[genuine.to_lowercase()]));
        assert!(!match_android_package(&url, "com.bank.app", std::slice::from_ref(&other)), "same package, different signer");
        assert!(!match_android_package(&url, "com.bank.app", &[]));
        assert!(match_android_package(&format!("{url},{other}"), "com.bank.app", &[other]));
        assert_eq!(android_app_url("com.x", &[]), "androidapp://com.x");
    }

    #[test]
    fn registrable_domain_edge_cases() {
        assert_eq!(registrable_domain("WWW.Example.COM").as_deref(), Some("example.com"));
        assert_eq!(registrable_domain("localhost"), None);
        assert_eq!(registrable_domain("10.0.0.1"), None);
        assert_eq!(registrable_domain("co.uk"), None);
        assert_eq!(registrable_domain("github.io"), None);
    }
}
