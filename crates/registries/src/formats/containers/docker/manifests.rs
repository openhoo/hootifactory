//! OCI manifest lifecycle — port of
//! `packages/registry-oci/src/oci-manifest-lifecycle.ts`,
//! `oci-manifest-put.ts`, and the manifest half of `DockerAdapterState`
//! (`docker-adapter.ts`: getManifest/headManifest/putManifest/deleteManifest).
//!
//! GET/HEAD resolve a tag-or-digest through [`registry::OciContentStore::
//! resolve_manifest`] and serve the EXACT stored raw bytes with
//! `Docker-Content-Digest` plus the stored media type; HEAD never carries a
//! body. PUT negotiates the media type against the request, batch-asserts
//! referenced child manifests and scoped blob refs, commits manifest + tags
//! atomically (`commit_manifest`; tags re-pointed, blob digests asserted under
//! advisory locks), records package versions/assets, and answers `201` with a
//! `Location` + `Docker-Content-Digest`. DELETE removes tags first, then the
//! manifest if unassociated, releasing layer refs no other live manifest uses
//! (per TS `releaseOciManifestBlobs` double-snapshot semantics).

use bytes::Bytes;
use hooti_core::digest::compute_digest;
use hooti_core::errors::{Errors, RegistryError};
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use registry::{
    AssetUpsertInput, CommitManifestInput, FindOrCreatePackageInput, ManifestHandle,
    ManifestRecord, PackageHandle, RequestCtx, ScanTag, ScopedDigests, ServeBlobRefKey,
    VersionWriteInput,
};
use serde_json::{Value, json};

use super::{
    blobs::OCI_BLOB_KIND,
    manifest_graph,
    uploads::body_bytes,
    validation::{
        MAX_OCI_MANIFEST_BYTES, ManifestReference, assert_tag, is_valid_digest,
        manifest_media_type, parse_manifest_request_raw, parse_reference, validate_descriptor,
        validate_manifest,
    },
};

/// `parseOciManifestPutRequest` result.
#[derive(Debug)]
pub struct OciManifestPutRequest {
    pub reference: ManifestReference,
    pub bytes: Bytes,
    /// Decoded manifest text (single-decode convention).
    pub raw: String,
    pub digest: String,
    pub parsed: Value,
    pub media_type: String,
    pub subject_digest: Option<String>,
    pub config_digest: Option<String>,
    pub referenced_blobs: Vec<String>,
    pub referenced_manifests: Vec<String>,
    pub accepted_tags: Vec<String>,
}

impl OciManifestPutRequest {
    /// `"digest"` | `"tag"`, as recorded in asset metadata.
    pub fn reference_kind(&self) -> &'static str {
        match self.reference {
            ManifestReference::Digest(_) => "digest",
            ManifestReference::Tag(_) => "tag",
        }
    }
}

fn manifest_unknown(reference: &str) -> RegistryError {
    Errors::manifest_unknown(Some(json!({ "reference": reference })))
}

fn manifest_too_large(size: usize) -> RegistryError {
    Errors::manifest_invalid(Some(json!({
        "reason":
            format!("manifest size {size} exceeds limit of {MAX_OCI_MANIFEST_BYTES} bytes")
    })))
}

/// Transport half of `parseOciManifestPutRequest`: collect headers, `?tag=`
/// query values, and the body, then run [`parse_manifest_put_bytes`].
pub async fn parse_manifest_put_request(
    reference: &str,
    req: &mut registry::RegistryRequest,
) -> Result<OciManifestPutRequest, RegistryError> {
    let content_length = header_value(req.headers(), CONTENT_LENGTH);
    let content_type = header_value(req.headers(), CONTENT_TYPE);
    let tag_values = query_tag_values(req.uri().query());
    let bytes = body_bytes(req).await?;
    parse_manifest_put_bytes(
        reference,
        content_length.as_deref(),
        bytes,
        content_type.as_deref(),
        &tag_values,
    )
}

fn header_value(headers: &HeaderMap, name: http::header::HeaderName) -> Option<String> {
    headers.get(name).and_then(|v| v.to_str().ok()).map(str::to_string)
}

/// Decoded `?tag=` query values in order (`searchParams.getAll("tag")`).
fn query_tag_values(query: Option<&str>) -> Vec<String> {
    let Some(query) = query else { return Vec::new() };
    query
        .split('&')
        .filter_map(|pair| pair.split_once('=').filter(|(key, _)| *key == "tag"))
        .map(|(_, value)| {
            percent_encoding::percent_decode_str(value)
                .decode_utf8()
                .map(|decoded| decoded.into_owned())
                .unwrap_or_else(|_| value.to_string())
        })
        .collect()
}

/// Pure core of `parseOciManifestPutRequest` — everything after the body has
/// been collected. Enforces the byte ceiling (content-length precheck and real
/// size), digest-reference agreement, JSON shape, media-type negotiation,
/// descriptor validation, child-manifest digest validity, and tag grammar.
pub fn parse_manifest_put_bytes(
    reference: &str,
    content_length_header: Option<&str>,
    bytes: Bytes,
    content_type_header: Option<&str>,
    tag_query_values: &[String],
) -> Result<OciManifestPutRequest, RegistryError> {
    let parsed_reference = parse_reference(reference)?;
    if let Some(length) = content_length_header.and_then(|v| v.trim().parse::<usize>().ok())
        && length > MAX_OCI_MANIFEST_BYTES
    {
        return Err(manifest_too_large(length));
    }
    if bytes.len() > MAX_OCI_MANIFEST_BYTES {
        return Err(manifest_too_large(bytes.len()));
    }
    let digest = compute_digest(&bytes).to_string();
    if let ManifestReference::Digest(expected) = &parsed_reference
        && expected != &digest
    {
        return Err(Errors::digest_invalid(Some(json!({
            "expected": reference,
            "got": digest
        }))));
    }

    let raw = String::from_utf8_lossy(&bytes).into_owned();
    let parsed = parse_manifest_request_raw(&raw)?;
    let media_type = manifest_media_type(content_type_header, &parsed)?;
    validate_manifest(&parsed, &media_type)?;
    let subject_digest = parsed
        .get("subject")
        .map(|value| Ok::<_, RegistryError>(validate_descriptor(value, "subject")?.digest))
        .transpose()?;
    let config_digest = parsed
        .get("config")
        .map(|value| Ok::<_, RegistryError>(validate_descriptor(value, "config")?.digest))
        .transpose()?;

    let references = manifest_graph::oci_manifest_references_from_value(&parsed);
    for manifest_digest in &references.manifests {
        if !is_valid_digest(manifest_digest) {
            return Err(Errors::digest_invalid(Some(json!({
                "reason": "manifest descriptor digest is invalid"
            }))));
        }
    }

    let mut accepted_tags: Vec<String> = Vec::new();
    match &parsed_reference {
        ManifestReference::Tag(tag) => accepted_tags.push(tag.clone()),
        ManifestReference::Digest(_) => {
            for tag in tag_query_values {
                if !accepted_tags.contains(tag) {
                    accepted_tags.push(tag.clone());
                }
            }
        }
    }
    for tag in &accepted_tags {
        assert_tag(tag)?;
    }

    Ok(OciManifestPutRequest {
        reference: parsed_reference,
        bytes,
        raw,
        digest,
        parsed,
        media_type,
        subject_digest,
        config_digest,
        referenced_blobs: references.blobs,
        referenced_manifests: references.manifests,
        accepted_tags,
    })
}

/// Input of [`build_oci_manifest_created_headers`]
/// (`OciManifestCreatedHeadersInput`).
#[derive(Debug)]
pub struct OciManifestCreatedHeadersInput<'a> {
    pub base_url: &'a str,
    pub mount_path: &'a str,
    pub image: &'a str,
    pub digest: &'a str,
    pub subject_digest: Option<&'a str>,
    pub accepted_tags: &'a [String],
    /// True when the push addressed a digest (enables the `oci-tag` header).
    pub reference_is_digest: bool,
}

/// `buildOciManifestCreatedHeaders`.
pub fn build_oci_manifest_created_headers(
    input: OciManifestCreatedHeadersInput<'_>,
) -> std::collections::BTreeMap<String, String> {
    let mut headers = std::collections::BTreeMap::new();
    headers.insert(
        "location".to_string(),
        format!(
            "{}/{}/{}/manifests/{}",
            input.base_url, input.mount_path, input.image, input.digest
        ),
    );
    headers.insert("docker-content-digest".to_string(), input.digest.to_string());
    if let Some(subject) = input.subject_digest {
        headers.insert("oci-subject".to_string(), subject.to_string());
    }
    if input.reference_is_digest && !input.accepted_tags.is_empty() {
        headers.insert("oci-tag".to_string(), input.accepted_tags.join(", "));
    }
    headers
}

fn response_with(
    status: StatusCode,
    headers: &[(String, String)],
    body: impl Into<axum::body::Body>,
) -> registry::RegistryResponse {
    let mut res = http::Response::new(body.into());
    *res.status_mut() = status;
    {
        let map = res.headers_mut();
        // invariant: header pairs are static ASCII values built within this module
        #[allow(clippy::expect_used)]
        for (name, value) in headers {
            let name = HeaderName::from_bytes(name.as_bytes()).expect("valid header name");
            let value = HeaderValue::from_str(value).expect("valid header value");
            map.insert(name, value);
        }
    }
    res
}

/// `resolveOciManifestForImage`: unknown images resolve to nothing instead of
/// erroring.
pub async fn resolve_manifest_for_image(
    ctx: &RequestCtx,
    image: &str,
    reference: &str,
) -> Result<Option<ManifestRecord>, RegistryError> {
    let Some(pkg) = ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, image).await?
    else {
        return Ok(None);
    };
    ctx.content.resolve_manifest(&PackageHandle::from(&pkg), reference).await
}

fn denied_by_scan_policy() -> RegistryError {
    Errors::denied(Some(json!({ "reason": "blocked by scan policy" })))
}

fn manifest_response_headers(
    record: &ManifestRecord,
    etag: &str,
    cache_control: Option<&str>,
) -> Vec<(String, String)> {
    let mut headers = vec![
        ("content-type".to_string(), record.media_type.clone()),
        ("docker-content-digest".to_string(), record.digest.clone()),
        ("content-length".to_string(), record.size.to_string()),
        ("etag".to_string(), etag.to_string()),
    ];
    if let Some(cache_control) = cache_control {
        headers.push(("cache-control".to_string(), cache_control.to_string()));
    }
    headers
}

/// `DockerAdapterState.getManifest` (GET and HEAD): serve the exact stored raw
/// bytes; HEAD short-circuits before any body exists. Digest references are
/// immutable and long-cacheable; `if-none-match` yields a bodyless `304`
/// without `Content-Length`.
pub async fn get_manifest(
    ctx: &RequestCtx,
    image: &str,
    reference: &str,
    req_headers: &HeaderMap,
    head_only: bool,
) -> Result<registry::RegistryResponse, RegistryError> {
    let parsed = parse_reference(reference)?;
    let Some(record) = resolve_manifest_for_image(ctx, image, reference).await? else {
        return Err(manifest_unknown(reference));
    };
    if ctx.data.is_artifact_blocked(&record.digest).await? {
        return Err(denied_by_scan_policy());
    }
    let etag = format!("\"{}\"", record.digest);
    let cache_control = if parsed.is_digest() {
        Some(registry::immutable_registry_blob_cache_control(&ctx.repo, &ctx.principal))
    } else {
        None
    };
    let headers = manifest_response_headers(&record, &etag, cache_control);

    if registry::if_none_match(req_headers, &etag) {
        let not_modified: Vec<(String, String)> =
            headers.iter().filter(|(name, _)| name != "content-length").cloned().collect();
        return Ok(response_with(
            StatusCode::NOT_MODIFIED,
            &not_modified,
            axum::body::Body::empty(),
        ));
    }
    if head_only {
        return Ok(response_with(StatusCode::OK, &headers, axum::body::Body::empty()));
    }
    Ok(response_with(StatusCode::OK, &headers, Bytes::clone(&record.raw)))
}

/// `putOciManifest` + `DockerAdapterState.putManifest` (`201` with the created
/// headers).
pub async fn put_manifest(
    ctx: &RequestCtx,
    image: &str,
    reference: &str,
    req: &mut registry::RegistryRequest,
) -> Result<registry::RegistryResponse, RegistryError> {
    let manifest_put = parse_manifest_put_request(reference, req).await?;
    assert_manifest_blob_refs_exist(ctx, image, &manifest_put.referenced_blobs).await?;

    let pkg_row = ctx
        .data
        .find_or_create_package(&FindOrCreatePackageInput {
            name: image.to_string(),
            namespace: None,
        })
        .await?;
    let pkg = PackageHandle::from(&pkg_row);
    assert_referenced_manifests_exist(ctx, &pkg, &manifest_put.referenced_manifests).await?;

    // Commit the manifest and its tags atomically so a concurrent manifest
    // delete cannot cascade-remove a tag this push just created, and so blob-ref
    // existence is re-asserted inside the commit transaction under per-digest
    // advisory locks (serializing against the DELETE path).
    let record = ManifestRecord {
        // Identity fields are ignored on upsert; the store assigns them.
        id: String::new(),
        repository_id: String::new(),
        digest: manifest_put.digest.clone(),
        media_type: manifest_put.media_type.clone(),
        artifact_type: manifest_put
            .parsed
            .get("artifactType")
            .and_then(Value::as_str)
            .map(str::to_string),
        subject_digest: manifest_put.subject_digest.clone(),
        raw: manifest_put.bytes.clone(),
        size: manifest_put.bytes.len() as i64,
        config_digest: manifest_put.config_digest.clone(),
    };
    let handle = ctx
        .content
        .commit_manifest(CommitManifestInput {
            package: pkg.clone(),
            tags: manifest_put.accepted_tags.clone(),
            manifest: record,
            blob_digests: Some(ScopedDigests {
                scope: image.to_string(),
                digests: manifest_put.referenced_blobs.clone(),
            }),
        })
        .await?;

    let version_id = record_manifest_versions(ctx, &pkg, &manifest_put).await?;
    ctx.content.replace_manifest_blob_refs(&pkg, &handle, &manifest_put.referenced_blobs).await?;

    let size_bytes = manifest_put.bytes.len() as i64;
    ctx.data
        .upsert_asset(AssetUpsertInput {
            digest: manifest_put.digest.clone(),
            role: "oci_manifest".to_string(),
            package: Some(pkg),
            package_version_id: Some(version_id),
            scope: Some(image.to_string()),
            path: Some(format!("{image}@{}", manifest_put.digest)),
            media_type: Some(manifest_put.media_type.clone()),
            size_bytes: Some(size_bytes),
            metadata: Some(json!({
                "reference": manifest_put.reference.value(),
                "referenceKind": manifest_put.reference_kind(),
                "artifactType":
                    manifest_put.parsed.get("artifactType").cloned().unwrap_or(Value::Null),
                "subjectDigest": manifest_put.subject_digest,
            })),
            scan: Some(ScanTag {
                name: Some(image.to_string()),
                version: manifest_put.accepted_tags.first().cloned(),
                media_type: Some(manifest_put.media_type.clone()),
            }),
        })
        .await?;

    let headers = build_oci_manifest_created_headers(OciManifestCreatedHeadersInput {
        base_url: &ctx.base_url,
        mount_path: &ctx.repo.mount_path,
        image,
        digest: &manifest_put.digest,
        subject_digest: manifest_put.subject_digest.as_deref(),
        accepted_tags: &manifest_put.accepted_tags,
        reference_is_digest: manifest_put.reference.is_digest(),
    });
    let header_list: Vec<(String, String)> = headers.into_iter().collect();
    Ok(response_with(StatusCode::CREATED, &header_list, axum::body::Body::empty()))
}

async fn assert_manifest_blob_refs_exist(
    ctx: &RequestCtx,
    image: &str,
    referenced_blobs: &[String],
) -> Result<(), RegistryError> {
    if referenced_blobs.is_empty() {
        return Ok(());
    }
    let present = ctx.content.list_existing_blob_ref_digests(image, referenced_blobs).await?;
    let missing: Vec<String> =
        referenced_blobs.iter().filter(|digest| !present.contains(digest)).cloned().collect();
    if !missing.is_empty() {
        return Err(Errors::manifest_blob_unknown(Some(json!({ "missing": missing }))));
    }
    Ok(())
}

async fn assert_referenced_manifests_exist(
    ctx: &RequestCtx,
    pkg: &PackageHandle,
    referenced_manifests: &[String],
) -> Result<(), RegistryError> {
    if referenced_manifests.is_empty() {
        return Ok(());
    }
    let present = ctx.content.list_existing_manifest_digests(pkg, referenced_manifests).await?;
    let missing: Vec<String> =
        referenced_manifests.iter().filter(|digest| !present.contains(digest)).cloned().collect();
    if !missing.is_empty() {
        return Err(Errors::manifest_blob_unknown(Some(json!({ "missing": missing }))));
    }
    Ok(())
}

/// `recordOciManifestVersions`: one package-version row per tag, or one for a
/// digest push. Tags themselves were already created inside
/// `commit_manifest`.
async fn record_manifest_versions(
    ctx: &RequestCtx,
    pkg: &PackageHandle,
    manifest_put: &OciManifestPutRequest,
) -> Result<String, RegistryError> {
    let metadata = json!({
        "digest": manifest_put.digest,
        "mediaType": manifest_put.media_type,
        "manifest": manifest_put.parsed,
    });
    let size_bytes = manifest_put.bytes.len() as i64;

    if !manifest_put.accepted_tags.is_empty() {
        let mut version_id = String::new();
        for tag in &manifest_put.accepted_tags {
            version_id = ctx
                .data
                .upsert_package_version(VersionWriteInput {
                    package: pkg.clone(),
                    version: tag.clone(),
                    metadata: metadata.clone(),
                    size_bytes,
                })
                .await?;
        }
        return Ok(version_id);
    }

    ctx.data
        .upsert_package_version(VersionWriteInput {
            package: pkg.clone(),
            version: manifest_put.reference.value().to_string(),
            metadata,
            size_bytes,
        })
        .await
}

/// Blob digests still referenced by the given live manifest rows
/// (`manifestBlobDigests` over each raw body).
fn used_blob_digests(
    live_rows: &[registry::ManifestRawRecord],
) -> std::collections::HashSet<String> {
    live_rows
        .iter()
        .flat_map(|row| {
            manifest_graph::oci_manifest_references(&String::from_utf8_lossy(&row.raw)).blobs
        })
        .collect()
}

/// `releaseOciManifestBlobs`: release each candidate digest whose config/layer
/// set no longer appears in ANY live manifest of the image. Live rows are
/// fetched twice — once for the candidate cut and again immediately before
/// release — so a concurrent commit that lands between the snapshot and the
/// release cannot lose a shared layer.
async fn release_manifest_blobs(
    ctx: &RequestCtx,
    pkg: &PackageHandle,
    image: &str,
    deleted_digests: &[String],
) -> Result<(), RegistryError> {
    if deleted_digests.is_empty() {
        return Ok(());
    }
    let live = ctx.content.list_live_manifests_for_package(pkg).await?;
    let still_used = used_blob_digests(&live);
    let candidates: Vec<String> =
        deleted_digests.iter().filter(|digest| !still_used.contains(*digest)).cloned().collect();
    if candidates.is_empty() {
        return Ok(());
    }
    let refetch = ctx.content.list_live_manifests_for_package(pkg).await?;
    let refetch_used = used_blob_digests(&refetch);
    for digest in candidates {
        if refetch_used.contains(&digest) {
            continue;
        }
        ctx.data
            .release_blob_ref(&ServeBlobRefKey {
                digest,
                kind: OCI_BLOB_KIND.to_string(),
                scope: image.to_string(),
            })
            .await?;
    }
    Ok(())
}

/// `deleteOciManifestReference`: digest references delete their tags, mark the
/// matching package versions deleted, drop the manifest when unassociated, and
/// release orphaned blob refs; tag references delete just the tag. Unknown
/// images/references answer MANIFEST_UNKNOWN.
pub async fn delete_manifest_reference(
    ctx: &RequestCtx,
    image: &str,
    reference: &str,
) -> Result<(), RegistryError> {
    let parsed = parse_reference(reference)?;
    let Some(pkg_row) =
        ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, image).await?
    else {
        return Err(manifest_unknown(reference));
    };
    let pkg = PackageHandle::from(&pkg_row);

    if let ManifestReference::Digest(_) = parsed {
        let Some(record) = ctx.content.resolve_manifest(&pkg, reference).await? else {
            return Err(manifest_unknown(reference));
        };
        let handle = ManifestHandle {
            id: record.id.clone(),
            repository_id: record.repository_id.clone(),
            digest: record.digest.clone(),
        };
        ctx.content.delete_tags_for_manifest(&pkg, &handle).await?;
        ctx.data.mark_package_versions_deleted_by_digest(&pkg, reference).await?;
        ctx.content.delete_manifest_if_unassociated(&handle, reference).await?;
        let deleted_blobs =
            manifest_graph::oci_manifest_references(&String::from_utf8_lossy(&record.raw)).blobs;
        release_manifest_blobs(ctx, &pkg, image, &deleted_blobs).await?;
        return Ok(());
    }

    if !ctx.content.delete_tag(&pkg, reference).await? {
        return Err(manifest_unknown(reference));
    }
    Ok(())
}

/// `DockerAdapterState.deleteManifest` (`202`).
pub async fn delete_manifest(
    ctx: &RequestCtx,
    image: &str,
    reference: &str,
) -> Result<registry::RegistryResponse, RegistryError> {
    delete_manifest_reference(ctx, image, reference).await?;
    Ok(response_with(StatusCode::ACCEPTED, &[], axum::body::Body::empty()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use hooti_core::errors::RegistryErrorCode;

    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SUBJECT_DIGEST: &str =
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const CHILD_DIGEST_A: &str =
        "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const CONFIG_DIGEST: &str =
        "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    const LAYER_DIGEST: &str =
        "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    fn created_headers(
        subject: Option<&str>,
        tags: &[&str],
        reference_is_digest: bool,
    ) -> std::collections::BTreeMap<String, String> {
        build_oci_manifest_created_headers(OciManifestCreatedHeadersInput {
            base_url: "https://registry.test",
            mount_path: "v2/acme/containers",
            image: "team/api",
            digest: DIGEST,
            subject_digest: subject,
            accepted_tags: &tags.iter().map(|t| t.to_string()).collect::<Vec<_>>(),
            reference_is_digest,
        })
    }

    /// Port of "builds Docker-compatible manifest-created headers for tag pushes".
    #[test]
    fn builds_created_headers_for_tag_pushes() {
        assert_eq!(
            created_headers(None, &["latest"], false),
            std::collections::BTreeMap::from([
                (
                    "location".to_string(),
                    format!("https://registry.test/v2/acme/containers/team/api/manifests/{DIGEST}")
                ),
                ("docker-content-digest".to_string(), DIGEST.to_string()),
            ])
        );
    }

    /// Port of "preserves OCI subject and query tags for digest pushes".
    #[test]
    fn preserves_subject_and_query_tags_for_digest_pushes() {
        assert_eq!(
            created_headers(Some(SUBJECT_DIGEST), &["latest", "beta"], true),
            std::collections::BTreeMap::from([
                (
                    "location".to_string(),
                    format!("https://registry.test/v2/acme/containers/team/api/manifests/{DIGEST}")
                ),
                ("docker-content-digest".to_string(), DIGEST.to_string()),
                ("oci-subject".to_string(), SUBJECT_DIGEST.to_string()),
                ("oci-tag".to_string(), "latest, beta".to_string()),
            ])
        );
    }

    fn valid_index_body() -> String {
        json!({
            "schemaVersion": 2,
            "mediaType": super::super::media_types::OciMediaTypes::IMAGE_INDEX_V1,
            "manifests": [
                {
                    "mediaType": super::super::media_types::OciMediaTypes::MANIFEST_V1,
                    "digest": CHILD_DIGEST_A,
                    "size": 1
                }
            ]
        })
        .to_string()
    }

    fn put_bytes(
        reference: &str,
        content_length: Option<&str>,
        body: &str,
        content_type: Option<&str>,
        tags: &[String],
    ) -> Result<OciManifestPutRequest, RegistryError> {
        parse_manifest_put_bytes(
            reference,
            content_length,
            Bytes::from(body.to_string()),
            content_type,
            tags,
        )
    }

    /// A well-formed index PUT parses fully: media type negotiated from the
    /// header, child manifests collected, single accepted tag from the URL.
    #[test]
    fn parses_valid_index_put() {
        let body = valid_index_body();
        let put = put_bytes(
            "latest",
            None,
            &body,
            Some(super::super::media_types::OciMediaTypes::IMAGE_INDEX_V1),
            &[],
        )
        .expect("parses");
        assert_eq!(put.reference, ManifestReference::Tag("latest".to_string()));
        assert_eq!(put.referenced_manifests, vec![CHILD_DIGEST_A.to_string()]);
        assert!(put.referenced_blobs.is_empty());
        assert_eq!(put.accepted_tags, vec!["latest"]);
        assert_eq!(put.digest, compute_digest(body.as_bytes()).to_string());
        assert_eq!(put.subject_digest, None);
    }

    /// Content-length precheck rejects oversized pushes before reading.
    #[test]
    fn rejects_oversize_content_length_precheck() {
        let err =
            put_bytes("latest", Some(&(MAX_OCI_MANIFEST_BYTES + 1).to_string()), "{}", None, &[])
                .unwrap_err();
        assert_eq!(err.status, http::StatusCode::BAD_REQUEST);
        let reason = err
            .detail
            .as_ref()
            .and_then(|detail| detail.get("reason"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        assert!(reason.contains("exceeds limit"), "{reason}");
    }
    /// Actual body bytes beyond the ceiling are rejected even without a
    /// content-length hint.
    #[test]
    fn rejects_oversize_body() {
        let oversized = "x".repeat(MAX_OCI_MANIFEST_BYTES + 1);
        let err = put_bytes("latest", None, &oversized, None, &[]).unwrap_err();
        assert_eq!(err.code, RegistryErrorCode::ManifestInvalid);
    }

    /// Digest-addressed pushes must hash-match the reference (DIGEST_INVALID).
    #[test]
    fn rejects_digest_reference_mismatch() {
        let err = put_bytes(DIGEST, None, "{\"schemaVersion\":2}", None, &[]).unwrap_err();
        assert_eq!(err.code, RegistryErrorCode::DigestInvalid);
    }

    /// Child-manifest descriptors must be valid digests (DIGEST_INVALID via
    /// the descriptor validator, TS `validateDescriptor` parity).
    #[test]
    fn rejects_invalid_child_manifest_digest() {
        let body = json!({
            "schemaVersion": 2,
            "mediaType": super::super::media_types::OciMediaTypes::IMAGE_INDEX_V1,
            "manifests": [
                {
                    "mediaType": super::super::media_types::OciMediaTypes::MANIFEST_V1,
                    "digest": "sha256:nothex",
                    "size": 1
                }
            ]
        })
        .to_string();
        let err = put_bytes("latest", None, &body, None, &[]).unwrap_err();
        assert_eq!(err.code, RegistryErrorCode::DigestInvalid);
    }

    /// Query tags are deduplicated in first-seen order and grammar-checked.
    #[test]
    fn collects_and_validates_query_tags_for_digest_pushes() {
        let body = valid_index_body();
        let reference = compute_digest(body.as_bytes()).to_string();
        let put = put_bytes(
            &reference,
            None,
            &body,
            Some(super::super::media_types::OciMediaTypes::IMAGE_INDEX_V1),
            &["v1".to_string(), "v1".to_string(), "v2".to_string()],
        )
        .expect("parses");
        assert_eq!(put.accepted_tags, vec!["v1", "v2"]);

        let err = put_bytes(
            &reference,
            None,
            &body,
            Some(super::super::media_types::OciMediaTypes::IMAGE_INDEX_V1),
            &["bad tag!".to_string()],
        )
        .unwrap_err();
        assert_eq!(err.code, RegistryErrorCode::TagInvalid);
    }

    /// Subject/config descriptor digests surface on the parsed request.
    #[test]
    fn extracts_subject_and_config_digests() {
        let body = json!({
            "schemaVersion": 2,
            "mediaType": super::super::media_types::OciMediaTypes::MANIFEST_V1,
            "config": {
                "mediaType": super::super::media_types::OciMediaTypes::CONFIG_V1,
                "digest": CONFIG_DIGEST,
                "size": 2
            },
            "layers": [],
            "subject": {
                "mediaType": super::super::media_types::OciMediaTypes::MANIFEST_V1,
                "digest": SUBJECT_DIGEST,
                "size": 4
            }
        })
        .to_string();
        let put = put_bytes(
            "latest",
            None,
            &body,
            Some(super::super::media_types::OciMediaTypes::MANIFEST_V1),
            &[],
        )
        .expect("parses");
        assert_eq!(put.config_digest.as_deref(), Some(CONFIG_DIGEST));
        assert_eq!(put.subject_digest.as_deref(), Some(SUBJECT_DIGEST));
        assert_eq!(put.referenced_blobs, vec![CONFIG_DIGEST.to_string()]);
    }

    /// Port of the release-selection half of "keeps blobs that are still
    /// referenced by another live manifest": candidates exclude digests any
    /// live row still uses.
    #[test]
    fn release_candidates_exclude_still_referenced_digests() {
        let live_rows = vec![registry::ManifestRawRecord {
            digest: SUBJECT_DIGEST.to_string(),
            raw: Bytes::from(
                json!({
                    "schemaVersion": 2,
                    "layers": [
                        {
                            "mediaType": super::super::media_types::OciMediaTypes::LAYER_TAR_GZIP,
                            "digest": LAYER_DIGEST,
                            "size": 9
                        }
                    ]
                })
                .to_string(),
            ),
        }];
        let still_used = used_blob_digests(&live_rows);
        let deleted = [CONFIG_DIGEST.to_string(), LAYER_DIGEST.to_string()];
        let candidates: Vec<String> =
            deleted.iter().filter(|d| !still_used.contains(*d)).cloned().collect();
        assert_eq!(candidates, vec![CONFIG_DIGEST.to_string()]);
    }

    /// Empty live rows release every candidate (port of "deletes a digest
    /// reference and releases now-unused layer blobs").
    #[test]
    fn release_candidates_include_everything_when_no_live_rows() {
        let still_used = used_blob_digests(&[]);
        let deleted = [CONFIG_DIGEST.to_string(), LAYER_DIGEST.to_string()];
        let released: Vec<&String> = deleted.iter().filter(|d| !still_used.contains(*d)).collect();
        assert_eq!(released.len(), 2);
    }
}
