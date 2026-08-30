//! OCI blob serving — port of `packages/registry-oci/src/oci-blobs.ts` plus the
//! blob half of `DockerAdapterState` (`docker-adapter.ts`: getBlob / headBlob /
//! deleteBlob).
//!
//! Deliberate adaptation to REGISTRY_DATA_V1: the TS adapter streams bytes
//! through adapter-held closures (`get()` / `getRange()`), while byte access in
//! the Rust SDK stays platform-side. A GET therefore delegates to
//! [`registry::RegistryData::serve_blob_if_clean`] with a docker-shaped
//! [`registry::ServeBlobDirective`] — the data service owns storage access,
//! scan-policy blocking, and proxy-vs-presigned-redirect, matching the TS
//! presign usage. HEAD stays stat-only: existence + scan-policy checks, then
//! headers built from the blob-ref size without ever touching stored bytes
//! (`headOnly` short-circuit in TS `buildOciBlobResponse`). DELETE releases the
//! `oci_layer` blob ref per `deleteOciBlobReference`.

use bytes::Bytes;
use hooti_core::errors::{Errors, RegistryError};
use http::header::CONTENT_LENGTH;
use http::{HeaderName, HeaderValue};
use registry::{BlobRefInfo, RequestCtx, ServeBlobDirective, ServeBlobRefKey};
use serde_json::json;

use super::validation::{is_valid_digest, parse_blob_range};

/// Content type every OCI blob body carries (`buildOciBlobHeaders`).
pub const OCI_BLOB_CONTENT_TYPE: &str = "application/octet-stream";

/// Blob-ref kind docker layers are stored under (`RegistryBlobRefKind`).
pub const OCI_BLOB_KIND: &str = "oci_layer";

/// `buildOciBlobHeaders`: stable header set shared by GET and HEAD responses,
/// in declaration order.
pub fn build_oci_blob_headers(
    digest: &str,
    size: i64,
    cache_control: &str,
) -> Vec<(String, String)> {
    vec![
        ("accept-ranges".to_string(), "bytes".to_string()),
        ("cache-control".to_string(), cache_control.to_string()),
        ("docker-content-digest".to_string(), digest.to_string()),
        ("etag".to_string(), format!("\"{digest}\"")),
        ("content-length".to_string(), size.to_string()),
        ("content-type".to_string(), OCI_BLOB_CONTENT_TYPE.to_string()),
    ]
}

/// `buildOciRangeNotSatisfiableResponse`.
pub fn build_oci_range_not_satisfiable_response(size: i64) -> registry::RegistryResponse {
    let mut res = http::Response::new(axum::body::Body::empty());
    *res.status_mut() = http::StatusCode::RANGE_NOT_SATISFIABLE;
    {
        let map = res.headers_mut();
        map.insert(HeaderName::from_static("accept-ranges"), HeaderValue::from_static("bytes"));
        #[allow(clippy::expect_used)] // invariant: "bytes */{i64}" is always visible ASCII
        map.insert(
            HeaderName::from_static("content-range"),
            HeaderValue::from_str(&format!("bytes */{size}")).expect("valid content-range"),
        );
        map.insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
    }
    res
}

/// Apply precomputed headers to an empty-bodied response (HEAD shape).
fn head_response(headers: &[(String, String)]) -> registry::RegistryResponse {
    let mut res = http::Response::new(axum::body::Body::empty());
    *res.status_mut() = http::StatusCode::OK;
    {
        let map = res.headers_mut();
        // invariant: pairs come from build_oci_blob_headers' static ASCII literals
        #[allow(clippy::expect_used)]
        for (name, value) in headers {
            let name = HeaderName::from_bytes(name.as_bytes()).expect("valid header name");
            let value = HeaderValue::from_str(value).expect("valid header value");
            map.insert(name, value);
        }
    }
    res
}

/// Route-param validation the declarative table cannot express: the TS
/// `blobDigestParam` schema rejects malformed digests with DIGEST_INVALID.
fn assert_blob_digest(digest: &str) -> Result<(), RegistryError> {
    if is_valid_digest(digest) {
        return Ok(());
    }
    Err(Errors::digest_invalid(Some(json!({
        "reason": "invalid blob digest"
    }))))
}

/// `DockerAdapterState.getBlob` preamble shared by GET and HEAD: the ref must
/// exist, the artifact itself must be clean, and — defense-in-depth — no live
/// manifest referencing the blob may be blocked either.
async fn assert_blob_serveable(
    ctx: &RequestCtx,
    image: &str,
    digest: &str,
) -> Result<BlobRefInfo, RegistryError> {
    let key = ServeBlobRefKey {
        digest: digest.to_string(),
        kind: OCI_BLOB_KIND.to_string(),
        scope: image.to_string(),
    };
    let Some(info) = ctx.data.get_blob_ref(&key).await? else {
        return Err(Errors::blob_unknown(Some(json!({ "digest": digest }))));
    };
    if ctx.data.is_artifact_blocked(digest).await? {
        return Err(Errors::denied(Some(json!({
            "reason": "blocked by scan policy"
        }))));
    }
    if is_oci_blob_blocked(ctx, image, digest).await? {
        return Err(Errors::denied(Some(json!({
            "reason": "blocked by scan policy"
        }))));
    }
    Ok(info)
}

/// `isOciBlobBlocked`: a layer reachable only through blocked manifests is
/// blocked too. Unknown packages are trivially unblocked (no lookups).
pub async fn is_oci_blob_blocked(
    ctx: &RequestCtx,
    image: &str,
    digest: &str,
) -> Result<bool, RegistryError> {
    let Some(pkg) = ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, image).await?
    else {
        return Ok(false);
    };
    let manifest_digests = ctx
        .content
        .list_manifest_digests_referencing_blob(&registry::PackageHandle::from(&pkg), digest)
        .await?;
    ctx.data.are_all_artifacts_blocked(&manifest_digests).await
}

/// `GET /v2/:name+/blobs/:digest` — delegate clean serving to the data service
/// (proxy or presigned redirect at its discretion).
pub async fn get_blob(
    ctx: &RequestCtx,
    image: &str,
    digest: &str,
    headers: &http::HeaderMap,
) -> Result<registry::RegistryResponse, RegistryError> {
    assert_blob_digest(digest)?;
    let info = assert_blob_serveable(ctx, image, digest).await?;
    let range = match parse_blob_range(
        headers.get(http::header::RANGE).and_then(|value| value.to_str().ok()),
        info.size_bytes,
    ) {
        Ok(range) => range,
        Err(_) => return Ok(build_oci_range_not_satisfiable_response(info.size_bytes)),
    };
    let cache_control = registry::immutable_registry_blob_cache_control(&ctx.repo, &ctx.principal);
    ctx.data
        .serve_blob_if_clean(ServeBlobDirective {
            digest: digest.to_string(),
            content_type: OCI_BLOB_CONTENT_TYPE.to_string(),
            download_filename: None,
            byte_range: range,
            extra_headers: vec![
                ("accept-ranges".to_string(), "bytes".to_string()),
                ("cache-control".to_string(), cache_control.to_string()),
                ("docker-content-digest".to_string(), digest.to_string()),
            ],
            blocked_response: registry::blocked_by_scan_policy(),
            not_modified_response: None,
        })
        .await
}

/// `HEAD /v2/:name+/blobs/:digest` — stat-only; never touches stored bytes.
pub async fn head_blob(
    ctx: &RequestCtx,
    image: &str,
    digest: &str,
) -> Result<registry::RegistryResponse, RegistryError> {
    assert_blob_digest(digest)?;
    let info = assert_blob_serveable(ctx, image, digest).await?;
    let cache_control = registry::immutable_registry_blob_cache_control(&ctx.repo, &ctx.principal);
    Ok(head_response(&build_oci_blob_headers(digest, info.size_bytes, cache_control)))
}

/// `DELETE /v2/:name+/blobs/:digest` — release the blob ref (`202`) after an
/// existence check; missing refs answer BLOB_UNKNOWN.
pub async fn delete_blob(
    ctx: &RequestCtx,
    image: &str,
    digest: &str,
) -> Result<registry::RegistryResponse, RegistryError> {
    assert_blob_digest(digest)?;
    let key = ServeBlobRefKey {
        digest: digest.to_string(),
        kind: OCI_BLOB_KIND.to_string(),
        scope: image.to_string(),
    };
    if !ctx.data.blob_ref_exists(&key).await? {
        return Err(Errors::blob_unknown(Some(json!({ "digest": digest }))));
    }
    ctx.data.release_blob_ref(&key).await?;
    let mut res = http::Response::new(axum::body::Body::from(Bytes::new()));
    *res.status_mut() = http::StatusCode::ACCEPTED;
    {
        let map = res.headers_mut();
        #[allow(clippy::expect_used)] // invariant: assert_blob_digest validated sha256-hex above
        map.insert(
            HeaderName::from_static("docker-content-digest"),
            HeaderValue::from_str(digest).expect("valid digest header"),
        );
        map.insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use http::StatusCode;

    fn body_text(res: registry::RegistryResponse) -> String {
        let bytes = futures::executor::block_on(axum::body::to_bytes(res.into_body(), usize::MAX))
            .expect("body");
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// Port of "builds stable blob headers".
    #[test]
    fn builds_stable_blob_headers() {
        assert_eq!(
            build_oci_blob_headers("sha256:abc", 10, "private, max-age=31536000, immutable"),
            vec![
                ("accept-ranges".to_string(), "bytes".to_string()),
                ("cache-control".to_string(), "private, max-age=31536000, immutable".to_string()),
                ("docker-content-digest".to_string(), "sha256:abc".to_string()),
                ("etag".to_string(), "\"sha256:abc\"".to_string()),
                ("content-length".to_string(), "10".to_string()),
                ("content-type".to_string(), "application/octet-stream".to_string()),
            ]
        );
    }

    /// Port of the HEAD half of "serves full blob bodies and HEAD responses":
    /// stat-only responses carry the digest header and never a body.
    #[test]
    fn head_responses_carry_headers_without_a_body() {
        let res = head_response(&build_oci_blob_headers(
            "sha256:abc",
            10,
            "private, max-age=31536000, immutable",
        ));
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers().get("docker-content-digest").and_then(|v| v.to_str().ok()),
            Some("sha256:abc")
        );
        assert_eq!(res.headers().get(CONTENT_LENGTH).unwrap(), "10");
        assert_eq!(body_text(res), "");
    }

    /// Port of "returns 416 responses for invalid ranges".
    #[test]
    fn range_not_satisfiable_responses_match_ts_shape() {
        let res = build_oci_range_not_satisfiable_response(10);
        assert_eq!(res.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(res.headers().get("accept-ranges").unwrap(), "bytes");
        assert_eq!(res.headers().get("content-range").unwrap(), "bytes */10");
        assert_eq!(res.headers().get(CONTENT_LENGTH).unwrap(), "0");
        let smaller = build_oci_range_not_satisfiable_response(5);
        assert_eq!(smaller.headers().get("content-range").unwrap(), "bytes */5");
    }

    /// Malformed digests fail before any lookup, mirroring the TS
    /// `blobDigestParam` schema (DIGEST_INVALID).
    #[test]
    fn rejects_malformed_blob_digests() {
        let err = assert_blob_digest("not-a-digest").unwrap_err();
        assert_eq!(err.code, hooti_core::errors::RegistryErrorCode::DigestInvalid);
        assert!(assert_blob_digest(&format!("sha256:{}", "a".repeat(64))).is_ok());
    }
}
