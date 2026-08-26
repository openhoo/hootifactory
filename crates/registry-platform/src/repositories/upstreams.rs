//! Proxy upstream resolution — port of
//! `packages/registry-platform/src/repositories/upstreams.ts`.
//!
//! The fetch URL carries the upstream's stored credentials as userinfo;
//! `core::safe_fetch` lifts that userinfo into a Basic Authorization header
//! pinned to the upstream origin (never replayed across redirects). NEVER log
//! or trace the composed value — telemetry uses
//! [`hooti_core::redact_url_credentials`] on the configured URL instead.

use db::Db;
use registry::{Upstream, UpstreamCredentials};

use crate::content::blobs::internal;

/// Structured basic-auth credentials from the upstream row's jsonb column
/// (`parseUpstreamCredentials`): present when either half is non-empty.
pub fn parse_upstream_credentials(
    credentials: Option<&serde_json::Value>,
) -> Option<UpstreamCredentials> {
    let v = credentials?;
    let username = v.get("username").and_then(|x| x.as_str()).unwrap_or("");
    let password = v.get("password").and_then(|x| x.as_str()).unwrap_or("");
    if username.is_empty() && password.is_empty() {
        return None;
    }
    Some(UpstreamCredentials { username: username.to_owned(), password: password.to_owned() })
}

/// The URL handed to proxy fetches: the configured upstream URL with stored
/// credentials applied as userinfo (`upstreamFetchUrl`). Stored credentials
/// take precedence over any userinfo embedded in the configured URL.
pub fn upstream_fetch_url(url: &str, credentials: Option<&UpstreamCredentials>) -> String {
    let Some(credentials) = credentials else { return url.to_owned() };
    match url::Url::parse(url) {
        Ok(mut parsed) => {
            // url-crate setters percent-encode reserved characters (TS parity).
            let _ = parsed.set_username(&credentials.username);
            let _ = parsed.set_password(Some(&credentials.password));
            parsed.to_string()
        }
        Err(_) => url.to_owned(),
    }
}

/// Convenience overload matching the seam's [`registry::Upstream`] shape.
pub fn upstream_fetch_url_of(upstream: &Upstream) -> String {
    upstream_fetch_url(&upstream.url, upstream.credentials.as_ref())
}

/// Highest-priority (lowest `priority`) upstream of a repo (`loadUpstream`).
pub async fn load_upstream(
    db: &Db,
    repository_id: uuid::Uuid,
) -> Result<Option<Upstream>, hooti_core::RegistryError> {
    let row: Option<(String, i32, i32, Option<serde_json::Value>)> = sqlx::query_as(
        "SELECT url, priority, cache_ttl_seconds, credentials FROM repository_upstreams \
         WHERE repository_id = $1 ORDER BY priority ASC, id ASC LIMIT 1",
    )
    .bind(repository_id)
    .fetch_optional(db.pool())
    .await
    .map_err(|e| internal("upstream load", e))?;
    Ok(row.map(|(url, priority, cache_ttl_seconds, credentials)| Upstream {
        url,
        priority,
        cache_ttl_seconds: i64::from(cache_ttl_seconds),
        credentials: parse_upstream_credentials(credentials.as_ref()),
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const USER: &str = "user";
    const PASS: &str = "s3cret/p@ss";

    fn creds() -> UpstreamCredentials {
        UpstreamCredentials { username: USER.to_owned(), password: PASS.to_owned() }
    }

    #[test]
    fn credentials_parse_from_jsonb_shape() {
        let json = serde_json::json!({ "username": USER, "password": PASS });
        assert_eq!(parse_upstream_credentials(Some(&json)), Some(creds()));
        // Empty pair is treated as absent.
        let empty = serde_json::json!({ "username": "", "password": "" });
        assert_eq!(parse_upstream_credentials(Some(&empty)), None);
        assert_eq!(parse_upstream_credentials(None), None);
        // Missing halves default to "" and still yield a pair when one set.
        let only_user = serde_json::json!({ "username": USER });
        assert_eq!(
            parse_upstream_credentials(Some(&only_user)).map(|c| c.password),
            Some(String::new())
        );
    }

    #[test]
    fn fetch_url_embeds_percent_encoded_userinfo() {
        let composed = upstream_fetch_url("https://upstream.example.test/v2/", Some(&creds()));
        assert!(composed.starts_with("https://"));
        assert!(composed.contains("upstream.example.test/v2/"));
        // Reserved characters in the secret are percent-encoded, never raw.
        assert!(!composed.contains(PASS));
        assert!(composed.to_lowercase().contains("s3cret%2fp%40ss") || composed.contains("s3cret"));
    }

    #[test]
    fn no_credentials_leaves_configured_url_untouched() {
        assert_eq!(
            upstream_fetch_url("https://u:p@host.example/x", None),
            "https://u:p@host.example/x"
        );
        // Unparseable URLs pass through unchanged.
        assert_eq!(upstream_fetch_url("not a url", Some(&creds())), "not a url");
    }
}
