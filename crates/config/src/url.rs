//! Minimal WHATWG-flavoured URL parsing for env validation.
//!
//! The workspace does not pin a `url` crate, and zod's `.url()` acceptance is
//! "`new URL(value)` succeeds". Env-provided URLs are ordinary absolute URLs,
//! so this module covers exactly that shape:
//!
//! * `<scheme>:<rest>` with scheme `[a-zA-Z][a-zA-Z0-9+.-]*`
//! * authority form (`scheme://[user[:pass]@]host[:port][/path][?q][#f]`)
//!   for any scheme; special schemes (`http`, `https`, `ws`, `wss`, `ftp`)
//!   additionally require a non-empty host
//! * scheme and host are lowercased, like WHATWG normalization

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedUrl {
    pub scheme: String,
    pub username: String,
    pub password: String,
    pub host: String,
    /// Port with WHATWG default-port elision applied (`https://h:443/` →
    /// ""); empty when absent or equal to the scheme's default.
    pub port: String,
}

fn is_scheme_start(b: u8) -> bool {
    b.is_ascii_alphabetic()
}

fn is_scheme_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.'
}

fn requires_host(scheme: &str) -> bool {
    matches!(scheme, "http" | "https" | "ws" | "wss" | "ftp")
}

/// Parse an absolute URL; `Err(())` mirrors `new URL(...)` throwing.
pub(crate) fn parse_url(input: &str) -> Result<ParsedUrl, ()> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !is_scheme_start(bytes[0]) {
        return Err(());
    }
    let mut i = 1;
    while i < bytes.len() && is_scheme_char(bytes[i]) {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b':' {
        return Err(());
    }
    let scheme = input[..i].to_ascii_lowercase();
    let rest = &input[i + 1..];

    let Some(authority_and_rest) = rest.strip_prefix("//") else {
        // Non-authority form (e.g. mailto:x@y.z): valid as long as non-empty rest.
        if rest.is_empty() {
            return Err(());
        }
        return Ok(ParsedUrl {
            scheme,
            username: String::new(),
            password: String::new(),
            host: String::new(),
            port: String::new(),
        });
    };

    // Authority ends at the first '/', '?' or '#'.
    let authority_end =
        authority_and_rest.find(['/', '?', '#']).unwrap_or(authority_and_rest.len());
    let authority = &authority_and_rest[..authority_end];

    // userinfo split at the LAST '@'.
    let (userinfo, host_port) = match authority.rfind('@') {
        Some(at) => (&authority[..at], &authority[at + 1..]),
        None => ("", authority),
    };
    let (username, password) = match userinfo.split_once(':') {
        Some((u, p)) => (u.to_owned(), p.to_owned()),
        None => (userinfo.to_owned(), String::new()),
    };

    let (host, port) = split_host_port(host_port)?;
    if host.is_empty() && requires_host(&scheme) {
        return Err(());
    }

    let elided = elide_default_port(&scheme, port);
    Ok(ParsedUrl { scheme, username, password, host: host.to_ascii_lowercase(), port: elided })
}

/// Split `host:port`; bracketed IPv6 literals may contain colons.
/// The returned host keeps its brackets when the input had them.
fn split_host_port(host_port: &str) -> Result<(String, String), ()> {
    if let Some(rest) = host_port.strip_prefix('[') {
        let close = rest.find(']').ok_or(())?;
        let literal = format!("[{}]", &rest[..close]);
        let after = &rest[close + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => validate_port(p)?,
            None if after.is_empty() => String::new(),
            None => return Err(()),
        };
        return Ok((literal, port));
    }
    match host_port.rsplit_once(':') {
        Some((h, p)) => Ok((h.to_owned(), validate_port(p)?)),
        None => Ok((host_port.to_owned(), String::new())),
    }
}

fn validate_port(p: &str) -> Result<String, ()> {
    // Empty port ("h:") normalizes away, like WHATWG.
    if p.is_empty() {
        return Ok(String::new());
    }
    if !p.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    Ok(p.to_owned())
}

/// Compute `url.origin` for http/https (default ports elided).
/// Returns `None` for schemes without a hierarchical origin.
pub(crate) fn origin(parsed: &ParsedUrl) -> Option<String> {
    match parsed.scheme.as_str() {
        "http" | "https" => {}
        _ => return None,
    }
    if parsed.host.is_empty() {
        return None;
    }
    let port = if parsed.port.is_empty() { String::new() } else { format!(":{}", parsed.port) };
    // Bracketed IPv6 hosts keep their brackets in the origin.
    Some(format!("{}://{}{port}", parsed.scheme, parsed.host))
}

fn default_port(scheme: &str) -> &'static str {
    match scheme {
        "https" | "wss" => "443",
        "http" | "ws" => "80",
        "ftp" => "21",
        _ => "",
    }
}

/// WHATWG drops the port when it equals the scheme's default (special schemes).
fn elide_default_port(scheme: &str, port: String) -> String {
    if !port.is_empty() && default_port(scheme) == port { String::new() } else { port }
}

/// True when username or password percent-decodes to the given credential.
pub(crate) fn credential_matches(parsed: &ParsedUrl, credential: &str) -> bool {
    fn decode(component: &str) -> String {
        // decodeURIComponent throws on malformed escapes → TS falls back to
        // the raw component. percent-encoding passes malformed sequences
        // through literally, producing the same effective comparison.
        percent_encoding::percent_decode_str(component).decode_utf8_lossy().into_owned()
    }
    decode(&parsed.username) == credential || decode(&parsed.password) == credential
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_authority_urls_and_rejects_garbage() -> Result<(), Box<dyn std::error::Error>> {
        assert!(parse_url("notaurl").is_err());
        assert!(parse_url("http://").is_err()); // special scheme needs a host
        assert!(parse_url("mysql://user:pass@db:3306/app").is_ok());
        assert!(
            parse_url("postgres://hootifactory:hootifactory@localhost:5432/hootifactory").is_ok()
        );
        assert!(parse_url("postgresql://alice:s3cret@db:5432/hootifactory").is_ok());
        assert!(parse_url("mailto:someone@example.test").is_ok());
        assert!(parse_url("").is_err());

        let u = parse_url("HTTPS://Example.Test:443/x").map_err(|_| "parse failed")?;
        assert_eq!(u.scheme, "https");
        assert_eq!(u.host, "example.test");
        assert_eq!(u.port, "");

        // WHATWG default-port elision per special scheme; non-default and
        // unknown-scheme ports are kept.
        for (input, expected) in [
            ("http://h:80/", ""),
            ("ws://h:80", ""),
            ("wss://h:443/", ""),
            ("ftp://h:21", ""),
            ("https://h:8443/", "8443"),
            ("http://h:", ""), // empty port normalizes away
            ("mysql://db:3306", "3306"),
        ] {
            let u = parse_url(input).map_err(|_| input)?;
            assert_eq!(u.port, expected, "{input}");
        }
        let v6 = parse_url("https://[2001:db8::1]:443/").map_err(|_| "v6 parse failed")?;
        assert_eq!(v6.host, "[2001:db8::1]");
        assert_eq!(v6.port, "");
        Ok(())
    }

    #[test]
    fn origins_normalize_scheme_host_and_default_ports() -> Result<(), Box<dyn std::error::Error>> {
        let o = |s: &str| parse_url(s).ok().and_then(|u| origin(&u));
        assert_eq!(o("HTTP://LocalHost:5173/").as_deref(), Some("http://localhost:5173"));
        assert_eq!(o("https://app.example/path").as_deref(), Some("https://app.example"));
        assert_eq!(o("https://x.test:443/").as_deref(), Some("https://x.test"));
        assert_eq!(o("http://x.test:8080").as_deref(), Some("http://x.test:8080"));
        assert_eq!(o("foo://x.test"), None);
        Ok(())
    }

    #[test]
    fn detects_dev_default_credentials_with_percent_decoding()
    -> Result<(), Box<dyn std::error::Error>> {
        let m = |s: &str| {
            parse_url(s)
                .ok()
                .filter(|u| matches!(u.scheme.as_str(), "postgres" | "postgresql"))
                .map(|u| credential_matches(&u, "hootifactory"))
                .unwrap_or(false)
        };
        assert!(m("postgres://hootifactory:hootifactory@localhost:5432/hootifactory"));
        assert!(m("postgres://hootifactory:prod_password@db:5432/h"));
        assert!(m("postgres://prod_user:hootifactory@db:5432/h"));
        // %68 = 'h': decodes to the dev credential.
        assert!(m("postgres://%68ootifactory:x@db:5432/h"));
        assert!(!m("postgres://prod_user:prod_password@localhost:5432/hootifactory"));
        assert!(!m("mysql://hootifactory:hootifactory@db/app"));
        Ok(())
    }
}
