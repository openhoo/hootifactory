//! Cross-origin session-write rejection (cookie CSRF). Port of
//! `rejectCrossOriginSessionWrites` + `buildTrustedOrigins` in
//! `request-safety.ts`: mutating requests authenticated via the session cookie
//! are rejected when their `Origin` is not trusted, or — absent an `Origin`
//! header — when `Sec-Fetch-Site` says cross-site/same-site. Token- and
//! anonymous-authenticated requests always pass.

use axum::extract::State;
use axum::response::{IntoResponse, Response};

use crate::error_response::ApiError;
use crate::middleware::authenticate::{AuthContext, AuthSource};
use crate::state::AppState;

const SAFE_METHODS: [&str; 3] = ["GET", "HEAD", "OPTIONS"];

/// Config inputs for trust computation (`{ trusted, registryPublicUrl,
/// appPublicUrl }`).
#[derive(Debug, Clone)]
pub struct TrustedOriginsConfig<'a> {
    pub trusted: &'a [String],
    pub registry_public_url: &'a str,
    pub app_public_url: &'a str,
}

/// Extract an URL's origin (`scheme://host[:port]`, lowercased scheme/host).
/// Mirrors `new URL(...).origin`: a default port is dropped, unknown schemes
/// serialize as `"null"` and therefore never match.
#[must_use]
pub fn origin_of(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let (scheme, rest) = raw.split_once("://")?;
    if scheme.is_empty() || !rest.starts_with(|c: char| !c.is_whitespace()) {
        return None;
    }
    let known_default_port = match scheme.to_ascii_lowercase().as_str() {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        _ => return None,
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let mut authority = &rest[..authority_end];
    // Strip userinfo.
    if let Some((_, at)) = authority.rsplit_once('@') {
        authority = at;
    }
    let authority = authority.trim();
    if authority.is_empty() || authority.contains(char::is_whitespace) {
        return None;
    }
    let lowered_host = match authority.rsplit_once(':') {
        Some((host, port)) => {
            let host = host.trim();
            if host.starts_with('[') && host.ends_with(']') {
                // Bracketed IPv6 literal with explicit port.
                let inner = &host[1..host.len() - 1];
                if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let port_num: u16 = port.parse().ok()?;
                return Some(format!(
                    "{}://[{inner}]:{}",
                    scheme.to_ascii_lowercase(),
                    if Some(port_num) == known_default_port {
                        String::new()
                    } else {
                        format!(":{port_num}")
                    }
                ));
            }
            // Plain host with explicit port: keep non-default ports (WHATWG
            // URL origin parity), drop default ones.
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let port_num: u16 = port.parse().ok()?;
            if Some(port_num) == known_default_port {
                host.to_ascii_lowercase()
            } else {
                format!("{host}:{port_num}")
            }
        }
        None => authority.to_ascii_lowercase(),
    };
    if lowered_host.is_empty() {
        return None;
    }
    if lowered_host.contains(':') || lowered_host == authority.to_ascii_lowercase() {
        Some(format!("{}://{}", scheme.to_ascii_lowercase(), lowered_host))
    } else {
        Some(format!("{}://{}", scheme.to_ascii_lowercase(), lowered_host))
    }
}

/// The trusted-origin set for a request (`buildTrustedOrigins` +
/// `trustedOriginsForRequest`): explicitly configured origins, the request's
/// own origin, and the registry/app public URLs.
#[must_use]
pub fn is_trusted_origin(
    request_url_origin: Option<&str>,
    origin: &str,
    config: &TrustedOriginsConfig<'_>,
) -> bool {
    let candidate = origin_of(origin);
    let Some(candidate) = candidate else { return false };
    // Same-origin check compares host[:port] only: TLS terminates at the
    // proxy, so the Origin scheme may differ from the request URL scheme.
    if request_url_origin.is_some_and(|o| match (origin_of(o), None::<&str>) {
        (Some(req), _) => {
            let req_authority = req.split_once("://").map(|(_, rest)| rest);
            let cand_authority = candidate.split_once("://").map(|(_, rest)| rest);
            req_authority.is_some() && req_authority == cand_authority
        }
        _ => false,
    }) {
        return true;
    }
    for configured in config.trusted.iter() {
        if origin_of(configured).as_deref() == Some(candidate.as_str()) {
            return true;
        }
    }
    if origin_of(config.registry_public_url).as_deref() == Some(candidate.as_str()) {
        return true;
    }
    if origin_of(config.app_public_url).as_deref() == Some(candidate.as_str()) {
        return true;
    }
    false
}

/// The pure CSRF decision (`rejectsCookieCsrf`).
#[must_use]
pub fn cross_origin_session_rejected(
    method: &str,
    auth_source: AuthSource,
    origin: Option<&str>,
    sec_fetch_site: Option<&str>,
    request_origin: Option<&str>,
    config: &TrustedOriginsConfig<'_>,
) -> bool {
    if SAFE_METHODS.contains(&method) {
        return false;
    }
    if auth_source != AuthSource::Session {
        return false;
    }
    match origin {
        Some(origin) => !is_trusted_origin(request_origin, origin, config),
        // No Origin header: fall back to Fetch Metadata. `same-site` counts as
        // suspicious because it can still cross registrable-domain boundaries.
        None => matches!(sec_fetch_site, Some("cross-site") | Some("same-site")),
    }
}

/// The axum layer body (`rejectCrossOriginSessionWrites`). Reads the
/// [`AuthContext`] extension installed by the authenticate layer, so it MUST
/// sit inside authentication in the stack order.
pub async fn reject_cross_origin_session_writes(
    State(state): State<AppState>,
    request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Result<Response, ApiError> {
    let auth_source =
        request.extensions().get::<AuthContext>().map_or(AuthSource::Anonymous, |a| a.auth_source);
    let method = request.method().as_str().to_owned();
    let request_origin = request
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|host| format!("http://{host}"));
    let origin = request.headers().get("origin").and_then(|v| v.to_str().ok());
    let sec_fetch_site = request.headers().get("sec-fetch-site").and_then(|v| v.to_str().ok());
    let config = TrustedOriginsConfig {
        trusted: &state.env.api.trusted_origins,
        registry_public_url: &state.env.registry.public_url,
        app_public_url: &state.env.api.app_public_url,
    };
    if cross_origin_session_rejected(
        &method,
        auth_source,
        origin,
        sec_fetch_site,
        request_origin.as_deref(),
        &config,
    ) {
        tracing::warn!(
            method = %method,
            path = request.uri().path(),
            origin = ?origin,
            sec_fetch_site = ?sec_fetch_site,
            "cross-origin session request denied"
        );
        return Ok((
            axum::http::StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({ "error": "cross-origin session request denied" })),
        )
            .into_response());
    }
    Ok(next.run(request).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(trusted: &[String]) -> TrustedOriginsConfig<'_> {
        TrustedOriginsConfig {
            trusted,
            registry_public_url: "https://reg.example.com",
            app_public_url: "https://app.example.com",
        }
    }

    #[test]
    fn safe_methods_never_reject() {
        assert!(!cross_origin_session_rejected(
            "GET",
            AuthSource::Session,
            Some("https://evil.example"),
            None,
            None,
            &config(&["https://console.example.com".to_owned()])
        ));
        assert!(!cross_origin_session_rejected(
            "HEAD",
            AuthSource::Session,
            Some("https://evil.example"),
            None,
            None,
            &config(&["https://console.example.com".to_owned()])
        ));
        assert!(!cross_origin_session_rejected(
            "OPTIONS",
            AuthSource::Session,
            Some("https://evil.example"),
            None,
            None,
            &config(&["https://console.example.com".to_owned()])
        ));
    }

    #[test]
    fn non_session_auth_never_rejects() {
        for source in [AuthSource::Anonymous, AuthSource::Authorization, AuthSource::RegistryApiKey]
        {
            assert!(!cross_origin_session_rejected(
                "POST",
                source,
                Some("https://evil.example"),
                None,
                None,
                &config(&["https://console.example.com".to_owned()])
            ));
        }
    }

    #[test]
    fn untrusted_origin_is_rejected_and_configured_ones_pass() {
        assert!(cross_origin_session_rejected(
            "POST",
            AuthSource::Session,
            Some("https://evil.example"),
            None,
            None,
            &config(&["https://console.example.com".to_owned()])
        ));
        for good in
            ["https://console.example.com", "https://reg.example.com", "https://app.example.com"]
        {
            assert!(
                !cross_origin_session_rejected(
                    "PUT",
                    AuthSource::Session,
                    Some(good),
                    None,
                    None,
                    &config(&["https://console.example.com".to_owned()])
                ),
                "{good} should be trusted"
            );
        }
    }

    #[test]
    fn same_origin_request_is_trusted_even_if_unlisted() {
        assert!(!cross_origin_session_rejected(
            "DELETE",
            AuthSource::Session,
            Some("https://api.internal:8080"),
            None,
            Some("http://api.internal:8080"),
            &TrustedOriginsConfig {
                trusted: &[],
                registry_public_url: "https://reg.example.com",
                app_public_url: "https://app.example.com",
            },
        ));
    }

    #[test]
    fn fetch_metadata_fallback_when_origin_absent() {
        assert!(cross_origin_session_rejected(
            "POST",
            AuthSource::Session,
            None,
            Some("cross-site"),
            None,
            &config(&["https://console.example.com".to_owned()])
        ));
        assert!(cross_origin_session_rejected(
            "POST",
            AuthSource::Session,
            None,
            Some("same-site"),
            None,
            &config(&["https://console.example.com".to_owned()])
        ));
        assert!(!cross_origin_session_rejected(
            "POST",
            AuthSource::Session,
            None,
            Some("same-origin"),
            None,
            &config(&["https://console.example.com".to_owned()])
        ));
        assert!(!cross_origin_session_rejected(
            "POST",
            AuthSource::Session,
            None,
            None,
            None,
            &config(&["https://console.example.com".to_owned()])
        ));
    }

    #[test]
    fn origin_parsing_mirrors_new_url_origin() {
        assert_eq!(
            origin_of("HTTPS://Example.COM/a/b?q=1").as_deref(),
            Some("https://example.com")
        );
        assert_eq!(origin_of("http://h:80/x").as_deref(), Some("http://h"));
        assert_eq!(origin_of("https://h:8443/x").as_deref(), Some("https://h:8443"));
        assert_eq!(origin_of("https://user:pw@h/").as_deref(), Some("https://h"));
        assert_eq!(origin_of("not-a-url").is_none(), true);
    }
}
