//! Shared foundation utilities for the Hootifactory Rust workspace:
//! content digests, the registry error vocabulary, SSRF-safe HTTP fetching,
//! runtime caches/concurrency primitives, and string/JSON validation helpers.
//!
//! Port of `packages/core/src` (see `docs/ARCHITECTURE-RUST.md` §4.2).

pub mod client_ip;
pub mod digest;
pub mod errors;
pub mod net;
pub mod private_network;
pub mod runtime;
pub mod strings;
pub mod validation;

// ---- digest ----
pub use digest::{
    DEFAULT_BLOB_KEY_PREFIX, Digest, InvalidDigestError, SHA256_PREFIX, assert_digest, blob_key,
    blob_key_with_prefix, compute_digest, digest_hex, is_valid_digest, staging_key,
};

// ---- errors ----
pub use errors::{
    BoxError, Errors, HttpError, HttpErrorOptions, RegistryError, RegistryErrorCode, as_error,
    error_message, is_unique_violation,
};

// ---- net (incl. private-network re-export, mirroring net.ts) ----
pub use net::{
    AssertResolvedOptions, DEFAULT_MAX_HOPS, HostLookup, NetError, PublicUrlOptions, SafeClient,
    SafeFetchOptions, SafeResponse, assert_public_http_url, assert_public_resolved_url,
    inherit_url_credentials, redact_url_credentials, safe_fetch,
};
pub use private_network::{is_private_host, is_private_ip};

// ---- runtime ----
#[allow(clippy::wildcard_imports)]
pub use runtime::*;

// ---- strings / validation ----
pub use strings::{strip_trailing_slashes, trim_char};
pub use validation::{
    JsonParseError, JsonRecord, ParseRegistryInputOpts, as_json_record, json_record_or_empty,
    parse_json_with_schema, parse_registry_input, safe_json_parse,
};

#[cfg(test)]
mod surface {
    /// Compile-time + behavioral guarantee that the pinned §4.2 surface is
    /// reachable from the crate root.
    #[test]
    fn re_exports_the_shared_public_surface() {
        use super::*;
        assert_eq!(SHA256_PREFIX, "sha256:");
        assert_eq!(DEFAULT_BLOB_KEY_PREFIX, "blobs/sha2");
        assert_eq!(DEFAULT_MAX_HOPS, 3);

        let digest = compute_digest(b"hello");
        assert_eq!(
            digest.as_str(),
            "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        assert_eq!(
            blob_key(&digest),
            "blobs/sha2/2c/f2/2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        assert!(is_valid_digest(digest.as_str()));
        assert!(assert_digest("sha256:nope").is_err());
    }

    #[test]
    fn re_exports_network_and_error_surfaces() {
        use super::*;

        assert!(is_private_host("127.0.0.1"));
        assert!(!is_private_host("example.com"));

        assert!(matches!(
            assert_public_http_url("file:///etc/passwd", PublicUrlOptions::default()),
            Err(NetError(_))
        ));
        assert_eq!(redact_url_credentials("https://u:p@host.test/x"), "https://host.test/x");
        assert_eq!(
            inherit_url_credentials("https://host.test/a", "https://u:p@host.test/b"),
            "https://u:p@host.test/a"
        );

        let not_found = Errors::not_found(None);
        assert_eq!(not_found.status.as_u16(), 404);
        assert_eq!(not_found.code.to_string(), "NOT_FOUND");
        let response = not_found.to_response(&[]);
        assert_eq!(response.status().as_u16(), 404);

        let http_error = HttpError::new(http::StatusCode::SERVICE_UNAVAILABLE, "X", "boom");
        assert!(!http_error.expose);

        assert_eq!(error_message(std::io::Error::other("boom")), "boom");
        let boxed: BoxError = as_error(std::io::Error::other("boxed"));
        assert_eq!(boxed.to_string(), "boxed");
    }

    #[test]
    fn re_exports_validation_and_runtime_surfaces() {
        use super::*;

        assert_eq!(trim_char("//a/b//", '/'), "a/b");
        assert_eq!(strip_trailing_slashes(Some("https://x/")), Some("https://x"));
        assert_eq!(
            safe_json_parse("{\"ok\":true}")
                .map(|v| v == serde_json::json!({"ok": true}))
                .map_err(|e| e.to_string()),
            Ok(true)
        );
        assert!(as_json_record(&serde_json::json!([])).is_none());
        assert!(json_record_or_empty(&serde_json::Value::Null).is_empty());
        assert!(parse_json_with_schema(|v: &serde_json::Value| Ok(v.as_u64()), "7",).is_some());

        // Unique-violation helper accepts any sqlx error without panicking.
        assert!(!is_unique_violation(&sqlx::Error::RowNotFound));

        // Generic runtime types constructible through their public API.
        let cache: BoundedLruCache<String, u8> =
            BoundedLruCache::try_new(1).unwrap_or_else(|e| panic!("{e}"));
        cache.set("k".to_owned(), 1);
        assert_eq!(cache.get(&"k".to_owned()), Some(1));

        let dedupe: InFlightDeduper<String, u8> = InFlightDeduper::new();
        assert_eq!(dedupe.size(), 0);

        let ttl: TtlPromiseCache<String, String> =
            TtlPromiseCache::try_new(|key: String| Box::pin(async move { Ok(key) }), 60_000)
                .unwrap_or_else(|e| panic!("{e}"));
        drop(ttl);
    }
}
