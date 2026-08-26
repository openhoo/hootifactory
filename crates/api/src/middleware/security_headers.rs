//! Security response headers. Port of `apps/api/src/middleware/security-headers.ts`:
//! a fixed CSP/referrer/frame policy set on every response, plus
//! `cache-control: no-store` + a credential-sensitive `Vary` list whenever the
//! request is credentialed (unless the handler already emitted an immutable
//! cache-control, e.g. content-addressed blobs).

use axum::http::{HeaderName, HeaderValue};
use std::sync::Arc;

use config::NodeEnv;
use std::collections::BTreeSet;

use registry::RegistryPluginRegistry;

const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; base-uri 'none'; object-src 'none'; \
     frame-ancestors 'none'; form-action 'self'; img-src 'self' data: blob:; \
     style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'";

/// The deduped, case-insensitive union of every plugin's API-key headers,
/// memoized on the immutable plugin set (`registryApiKeyHeaders`).
#[must_use]
pub fn registry_api_key_headers(registry: &RegistryPluginRegistry) -> Arc<ArcVec> {
    registry.derive("apiKeyHeaders", || {
        let mut seen = BTreeSet::new();
        let mut headers: Vec<&'static str> = Vec::new();
        for plugin in registry.all() {
            for header in plugin.descriptor().api_key_headers {
                if seen.insert(header.to_ascii_lowercase()) {
                    headers.push(*header);
                }
            }
        }
        ArcVec(headers)
    })
}

/// Wrapper so the derived value can live in the registry's `Arc` memo.
#[derive(Debug, Clone)]
pub struct ArcVec(pub Vec<&'static str>);

/// The `Vary` list covering credentialed request surfaces (`sensitiveVary`).
#[must_use]
pub fn sensitive_vary_header(registry: &RegistryPluginRegistry) -> Arc<ArcVec> {
    // Resolve the API-key header list BEFORE entering `derive`: nesting a
    // `derive` call inside another `derive` closure deadlocks the memo mutex.
    let api_key_headers = registry_api_key_headers(registry);
    registry.derive("sensitiveVary", move || {
        let mut parts = vec!["Authorization", "Cookie"];
        for header in &api_key_headers.0 {
            parts.push(header);
        }
        ArcVec(parts)
    })
}

fn is_api_or_token_path(path: &str) -> bool {
    path == "/api" || path.starts_with("/api/") || path == "/token" || path.starts_with("/token/")
}

/// Environment-independent security headers (`securityHeadersForNodeEnv`).
#[must_use]
pub fn security_headers_for_node_env(node_env: NodeEnv) -> Vec<(&'static str, String)> {
    let mut headers: Vec<(&'static str, String)> = vec![
        ("content-security-policy", CONTENT_SECURITY_POLICY.to_owned()),
        ("referrer-policy", "strict-origin-when-cross-origin".to_owned()),
        ("x-content-type-options", "nosniff".to_owned()),
        ("x-frame-options", "DENY".to_owned()),
    ];
    if node_env == NodeEnv::Production {
        headers
            .push(("strict-transport-security", "max-age=63072000; includeSubDomains".to_owned()));
    }
    headers
}

/// Full per-request header set (`securityHeadersForRequest`). `has_credentials`
/// covers authorization/cookie/registry-API-key presence; `immutable_path`
/// short-circuits the no-store force for content-addressed responses.
#[must_use]
pub fn security_headers_for_request(
    node_env: NodeEnv,
    path: &str,
    has_credentials: bool,
    immutable_path: bool,
    registry: &RegistryPluginRegistry,
) -> Vec<(&'static str, String)> {
    let mut headers = security_headers_for_node_env(node_env);
    if is_api_or_token_path(path) || (has_credentials && !immutable_path) {
        headers.push(("cache-control", "no-store".to_owned()));
        headers.push(("vary", sensitive_vary_header(registry).0.join(", ")));
    }
    headers
}

fn header_name(name: &str) -> Option<HeaderName> {
    HeaderName::try_from(name).ok()
}

/// Apply the computed headers onto a response builder's header map, keeping an
/// existing `immutable` cache-control intact (`isImmutableCacheControl` skip).
#[must_use]
pub fn apply_security_headers(
    headers: &mut axum::http::HeaderMap,
    computed: &[(&'static str, String)],
) {
    let existing_immutable = headers
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("immutable"));
    for (name, value) in computed {
        if *name == "cache-control" && existing_immutable {
            continue;
        }
        let Some(name) = header_name(name) else { continue };
        if let Ok(value) = HeaderValue::from_str(value) {
            headers.insert(name, value);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::test_support::empty_registry;

    #[test]
    fn production_adds_hsts_and_dev_does_not() {
        let dev = security_headers_for_node_env(NodeEnv::Development);
        assert!(dev.iter().all(|(n, _)| *n != "strict-transport-security"));
        let prod = security_headers_for_node_env(NodeEnv::Production);
        assert!(
            prod.iter()
                .any(|(n, v)| *n == "strict-transport-security" && v.contains("max-age=63072000"))
        );
    }

    #[test]
    fn api_paths_force_no_store_even_without_credentials() {
        let headers = security_headers_for_request(
            NodeEnv::Test,
            "/api/v1/orgs",
            false,
            false,
            &empty_registry(),
        );
        assert!(headers.iter().any(|(n, v)| *n == "cache-control" && v == "no-store"));
        assert!(headers.iter().any(|(n, v)| *n == "vary" && v.contains("Authorization")));
    }

    #[test]
    fn credentialed_registry_traffic_is_no_stored_unless_immutable() {
        let mutable = security_headers_for_request(
            NodeEnv::Test,
            "/npm/acme/pkg",
            true,
            false,
            &empty_registry(),
        );
        assert!(mutable.iter().any(|(n, _)| *n == "cache-control"));

        let immutable = security_headers_for_request(
            NodeEnv::Test,
            "/npm/acme/pkg",
            true,
            true,
            &empty_registry(),
        );
        assert!(immutable.iter().all(|(n, _)| *n != "cache-control"));
    }

    #[test]
    fn anonymous_uncacheable_free_registry_paths_get_no_cache_control() {
        let headers = security_headers_for_request(
            NodeEnv::Test,
            "/npm/acme/pkg",
            false,
            false,
            &empty_registry(),
        );
        assert!(headers.iter().all(|(n, _)| *n != "cache-control"));
    }

    #[test]
    fn application_skips_cache_control_when_response_is_immutable() {
        let mut map = axum::http::HeaderMap::new();
        map.insert("cache-control", HeaderValue::from_static("public, max-age=3600, immutable"));
        let computed =
            vec![("cache-control", "no-store".to_owned()), ("x-frame-options", "DENY".to_owned())];
        apply_security_headers(&mut map, &computed);
        assert_eq!(map["cache-control"], "public, max-age=3600, immutable");
        assert_eq!(map["x-frame-options"], "DENY");
    }
}
