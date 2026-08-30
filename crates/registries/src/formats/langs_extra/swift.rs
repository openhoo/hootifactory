//! Swift Package Registry adapter (SE-0292) — port of
//! `packages/registry-swift/src`. Serves release listings, release metadata,
//! source archives, the package manifest, `/identifiers`, and the SwiftPM
//! multipart publish flow.
//!
//! Every response carries the SE-0292 `Content-Version` header, and thrown
//! protocol errors render as RFC 7807 `application/problem+json` bodies.

use std::io::Read as _;
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use http::{StatusCode, header};
use serde_json::{Value, json};

use hooti_core::digest::{SHA256_PREFIX, is_valid_digest};
use hooti_core::errors::RegistryError;
use registry::{
    AssetWriteInput, AuthChallenge, DataError, ListVersionsOpts, ModuleDescriptor, NewPackageRef,
    PackageHandle, PackageRow, Permission, PublishImmutableVersionBlobInput, RegistryPlugin,
    RegistryRequest, RegistryResponse, RequestCtx, RouteEntry, RouteMatch, ScanProvider, ScanTag,
    ServeRegistryBlobOptions, StoreBlobWithRefInput, artifact_permission, bearer_auth_challenge,
    json_response_with_etag_and, package_permission, read_write_permission,
    text_response_with_etag,
};

const CONTENT_VERSION: &str = "1";
/// SE-0292 JSON endpoints respond with plain `application/json`; the vendored
/// `application/vnd.swift.registry.v1+json` media type is only the request
/// Accept value.
const JSON_CONTENT_TYPE: &str = "application/json";
const MANIFEST_CONTENT_TYPE: &str = "text/x-swift";
/// Blob-ref kind for stored Swift source archives.
pub const SWIFT_ARCHIVE_KIND: &str = "swift_archive";
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
pub const MAX_PUBLISH_BYTES: u64 = 256 * 1024 * 1024;
/// Version rows consulted when matching a repository URL to a package.
const IDENTIFIER_VERSION_METADATA_LIMIT: i64 = 32;

// ---------------------------------------------------------------------------
// Validation (port of swift-validation.ts)
// ---------------------------------------------------------------------------

fn leading_alnum(s: &str) -> bool {
    s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
}

/// SwiftPM scopes: 1-39 char alphanumeric runs separated by single hyphens
/// (`isValidSwiftScope`; SE-0292). Written as a linear scan because Rust's
/// `regex` crate has no lookahead support.
pub fn is_valid_swift_scope(scope: &str) -> bool {
    if scope.is_empty() || scope.len() > 39 || !leading_alnum(scope) {
        return false;
    }
    let chars: Vec<char> = scope.chars().collect();
    for i in 1..chars.len() {
        let c = chars[i];
        if c == '-' && chars.get(i + 1).is_some_and(|n| n.is_ascii_alphanumeric()) {
            continue;
        }
        if !c.is_ascii_alphanumeric() {
            return false;
        }
    }
    true
}

/// SwiftPM names: 1-100 char alphanumeric tokens that may contain single
/// internal hyphens/underscores (`isValidSwiftName`; SE-0292).
pub fn is_valid_swift_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 100 || !leading_alnum(name) {
        return false;
    }
    let chars: Vec<char> = name.chars().collect();
    for i in 1..chars.len() {
        let c = chars[i];
        if (c == '-' || c == '_') && chars.get(i + 1).is_some_and(|n| n.is_ascii_alphanumeric()) {
            continue;
        }
        if !c.is_ascii_alphanumeric() {
            return false;
        }
    }
    true
}

/// Releases are identified by SemVer 2.0.0 version strings.
pub fn is_valid_swift_version(version: &str) -> bool {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        crate::static_regex(concat!(
            r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)",
            r"(?:-(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*)?",
            r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
        ))
    })
    .is_match(version)
}

fn valid_scope_param(scope: &str) -> bool {
    !scope.is_empty() && scope.len() <= 39 && is_valid_swift_scope(scope)
}

fn valid_name_param(name: &str) -> bool {
    !name.is_empty() && name.len() <= 100 && is_valid_swift_name(name)
}

fn valid_version_param(version: &str) -> bool {
    !version.is_empty() && version.len() <= 256 && is_valid_swift_version(version)
}

/// Canonical package identifier `scope.name`, lowercased (SE-0292 makes scope
/// and name case-insensitive).
pub fn swift_package_id(scope: &str, name: &str) -> String {
    format!("{scope}.{name}").to_lowercase()
}

/// The blob-ref scope for a release's source archive (case-normalized).
pub fn swift_archive_scope(scope: &str, name: &str, version: &str) -> String {
    format!("{}@{version}.zip", swift_package_id(scope, name))
}

fn bare_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Per-version metadata stored at publish time (`SwiftVersionMetaSchema`,
/// strict-object semantics).
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SwiftVersionMeta {
    pub archive_digest: String,
    pub checksum: String,
    pub metadata: serde_json::Map<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<String>,
}

impl SwiftVersionMeta {
    fn validate(self) -> Option<Self> {
        if !is_valid_digest(&self.archive_digest) || !bare_sha256_hex(&self.checksum) {
            return None;
        }
        if self.manifest.as_ref().is_some_and(|m| m.len() > MAX_MANIFEST_BYTES) {
            return None;
        }
        Some(self)
    }
}

/// `parseSwiftVersionMeta`: strict parse of stored version metadata, or `None`.
pub fn parse_swift_version_meta(value: &Value) -> Option<SwiftVersionMeta> {
    SwiftVersionMeta::validate(serde_json::from_value(value.clone()).ok()?)
}

/// Best-effort read of the stored client metadata object
/// (`readSwiftClientMetadata`).
pub fn read_swift_client_metadata(value: &Value) -> serde_json::Map<String, Value> {
    if let Some(meta) = parse_swift_version_meta(value) {
        return meta.metadata;
    }
    value.get("metadata").and_then(Value::as_object).cloned().unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Manifest extraction (port of swift-manifest.ts)
// ---------------------------------------------------------------------------

fn u16_at(b: &[u8], o: usize) -> u32 {
    (b.get(o).copied().unwrap_or(0) as u32) | ((b.get(o + 1).copied().unwrap_or(0) as u32) << 8)
}

#[allow(clippy::erasing_op, clippy::identity_op)]
fn u32_at(b: &[u8], o: usize) -> u64 {
    (b.get(o).copied().unwrap_or(0) as u64)
        | ((b.get(o + 1).copied().unwrap_or(0) as u64) << 8)
        | ((b.get(o + 2).copied().unwrap_or(0) as u64) << 16)
        | ((b.get(o + 3).copied().unwrap_or(0) as u64) << 24)
}

/// Source-archive manifests sit under one top-level directory or at the root.
fn is_top_level_manifest(name: &str) -> bool {
    let normalized = name.replace('\\', "/");
    let mut parts = normalized.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(top), Some(leaf), None) => {
            leaf.eq_ignore_ascii_case("Package.swift") && !top.is_empty()
        }
        (Some(leaf), None, None) => leaf.eq_ignore_ascii_case("Package.swift"),
        _ => false,
    }
}

/// Inflate a raw-deflate/stored entry bounded by the expected size and cap.
fn inflate_entry(data: &[u8], method: u16, expected: u64) -> Option<Vec<u8>> {
    if expected > MAX_MANIFEST_BYTES as u64 {
        return None;
    }
    match method {
        0 => (data.len() as u64 == expected).then(|| data.to_vec()),
        8 => {
            // Bound output like node's maxOutputLength: at most one byte past
            // the declared size (or the cap), so bombs cannot expand freely.
            let limit = (expected as usize + 1).min(MAX_MANIFEST_BYTES + 1);
            let mut out = Vec::with_capacity(limit.min(1 << 20));
            let mut decoder = flate2::read::DeflateDecoder::new(data);
            decoder.by_ref().take(limit as u64).read_to_end(&mut out).ok()?;
            (out.len() as u64 == expected && out.len() <= MAX_MANIFEST_BYTES).then_some(out)
        }
        _ => None,
    }
}

/// Extract the text of the top-level `Package.swift` from a source archive
/// (`extractPackageManifest`) by walking the ZIP central directory. Returns
/// `None` when it cannot be located/inflated; never panics.
pub fn extract_package_manifest(zip_bytes: &[u8]) -> Option<String> {
    // Locate the End Of Central Directory record (scan back; comment ≤ 0xffff).
    let len = zip_bytes.len();
    let min = len.saturating_sub(22 + 0xffff);
    let mut eocd = None;
    let mut i = len.checked_sub(22)?;
    loop {
        if u32_at(zip_bytes, i) == 0x06054b50 {
            eocd = Some(i);
            break;
        }
        if i == min {
            break;
        }
        i -= 1;
    }
    let eocd = eocd?;

    let count = u16_at(zip_bytes, eocd + 10);
    let mut p = u32_at(zip_bytes, eocd + 16) as usize;
    for _ in 0..count {
        if u32_at(zip_bytes, p) != 0x02014b50 {
            break;
        }
        let method = u16_at(zip_bytes, p + 10) as u16;
        let comp_size = u32_at(zip_bytes, p + 20);
        let uncomp_size = u32_at(zip_bytes, p + 24);
        let name_len = u16_at(zip_bytes, p + 28) as usize;
        let extra_len = u16_at(zip_bytes, p + 30) as usize;
        let comment_len = u16_at(zip_bytes, p + 32) as usize;
        let local_off = u32_at(zip_bytes, p + 42) as usize;
        if p + 46 + name_len + extra_len + comment_len > len {
            return None;
        }
        let name = String::from_utf8_lossy(&zip_bytes[p + 46..p + 46 + name_len]).into_owned();
        p += 46 + name_len + extra_len + comment_len;
        if !is_top_level_manifest(&name) {
            continue;
        }
        if comp_size > MAX_MANIFEST_BYTES as u64 || uncomp_size > MAX_MANIFEST_BYTES as u64 {
            return None;
        }
        if u32_at(zip_bytes, local_off) != 0x04034b50 {
            return None;
        }
        let data_start = local_off
            + 30
            + u16_at(zip_bytes, local_off + 26) as usize
            + u16_at(zip_bytes, local_off + 28) as usize;
        if data_start > len || data_start + comp_size as usize > len {
            return None;
        }
        let data = &zip_bytes[data_start..data_start + comp_size as usize];
        let raw = inflate_entry(data, method, uncomp_size)?;
        return Some(String::from_utf8_lossy(&raw).into_owned());
    }
    None
}

// ---------------------------------------------------------------------------
// Multipart (port of swift-multipart.ts)
// ---------------------------------------------------------------------------

/// A named part of a multipart body (`SwiftMultipartPart`).
#[derive(Debug)]
pub struct SwiftMultipartPart {
    pub name: String,
    pub bytes: Vec<u8>,
}

fn multipart_boundary(content_type: &str) -> Option<String> {
    let idx = content_type.find("boundary=")?;
    let mut boundary = content_type[idx + "boundary=".len()..].trim().to_string();
    if boundary.starts_with('"') {
        boundary = boundary.trim_matches('"').to_string();
    }
    (!boundary.is_empty()).then_some(boundary)
}

/// Minimal named-part reader over a multipart body (`parseSwiftMultipart`
/// over the shared `parseMultipartParts`); parts without a `name` are dropped.
/// Binary parts are preserved byte-for-byte so the SHA256 checksum can be
/// recomputed. Returns `None` for any structurally malformed body.
pub fn parse_swift_multipart(content_type: &str, body: &[u8]) -> Option<Vec<SwiftMultipartPart>> {
    let boundary = multipart_boundary(content_type)?;
    let marker = format!("--{boundary}");
    let delimiter = format!("\r\n--{boundary}");

    let mut cursor = find_sub_from(body, marker.as_bytes(), 0)?;
    let mut parts = Vec::new();
    loop {
        cursor += marker.len();
        // A trailing "--" marks the closing boundary.
        if body.get(cursor) == Some(&b'-') && body.get(cursor + 1) == Some(&b'-') {
            break;
        }
        // The boundary is followed by CRLF before the part headers.
        if find_sub_from(body, b"\r\n", cursor) != Some(cursor) {
            return None;
        }
        cursor += 2;
        let header_end = find_sub_from(body, b"\r\n\r\n", cursor)?;
        let headers = String::from_utf8_lossy(&body[cursor..header_end]).into_owned();
        let data_start = header_end + 4;
        let next = find_sub_from(body, delimiter.as_bytes(), data_start)?;

        if let Some(name) = disposition_field_param(&headers, "name").filter(|n| !n.is_empty()) {
            parts.push(SwiftMultipartPart { name, bytes: body[data_start..next].to_vec() });
        }
        // Re-enter at the start of the following `--boundary` marker.
        cursor = next + 2;
    }
    Some(parts)
}

/// The first byte-slice index of `needle` in `haystack` at or after `from`.
fn find_sub_from(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() || from > haystack.len() - needle.len() {
        return None;
    }
    (from..=haystack.len() - needle.len()).find(|&i| &haystack[i..i + needle.len()] == needle)
}

/// Match `;\s*param\s*=\s*(?:"([^"]*)"|([^;\s]+))` against the
/// `content-disposition:` header line (`contentDispositionParam`).
fn disposition_field_param(headers: &str, param: &str) -> Option<String> {
    let line = headers
        .split("\r\n")
        .find(|l| l.to_ascii_lowercase().starts_with("content-disposition:"))?;
    let lower = line.to_ascii_lowercase();
    let needle = format!("{param}=");
    let mut from = 0;
    while let Some(rel) = lower[from..].find(&needle) {
        let at = from + rel;
        // `;\s*`: the parameter name must directly follow a `;`.
        if !lower[..at].trim_end().ends_with(';') {
            from = at + needle.len();
            continue;
        }
        let value = line[at + needle.len()..].trim_start();
        return Some(if let Some(rest) = value.strip_prefix('"') {
            let end = rest.find('"')?;
            rest[..end].to_string()
        } else {
            let end = value.find([';', ' ', '\t']).unwrap_or(value.len());
            value[..end].to_string()
        });
    }
    None
}

// ---------------------------------------------------------------------------
// Publish (port of swift-publish-lifecycle.ts)
// ---------------------------------------------------------------------------

/// A normalized publish plan (`SwiftPublishPlan`).
#[derive(Debug)]
pub struct SwiftPublishPlan {
    pub archive: Bytes,
    pub metadata: serde_json::Map<String, Value>,
    pub manifest: Option<String>,
}

/// A publish failure carrying an HTTP status + RFC 7807 detail string.
#[derive(Debug)]
pub struct SwiftPublishError {
    pub status: StatusCode,
    pub detail: String,
}

fn decode_json_metadata(bytes: &[u8]) -> Option<serde_json::Map<String, Value>> {
    if bytes.is_empty() {
        return Some(serde_json::Map::new());
    }
    let parsed: Value = serde_json::from_slice(bytes).ok()?;
    parsed.as_object().cloned()
}

/// Parse the SwiftPM publish multipart body into a normalized plan
/// (`parseSwiftPublishRequest`). Failures are returned, not thrown.
pub fn parse_swift_publish_request(
    content_type: Option<&str>,
    body: &[u8],
) -> Result<SwiftPublishPlan, SwiftPublishError> {
    let ct = content_type.unwrap_or_default();
    let fail =
        |status: StatusCode, detail: &str| SwiftPublishError { status, detail: detail.to_string() };
    if !ct.to_ascii_lowercase().contains("multipart/form-data") {
        return Err(fail(StatusCode::UNSUPPORTED_MEDIA_TYPE, "expected multipart/form-data body"));
    }
    if body.len() as u64 > MAX_PUBLISH_BYTES {
        return Err(fail(StatusCode::PAYLOAD_TOO_LARGE, "source archive too large"));
    }
    let Some(parts) = parse_swift_multipart(ct, body) else {
        return Err(fail(StatusCode::BAD_REQUEST, "malformed multipart body"));
    };

    let archive = parts.iter().find(|p| p.name == "source-archive").map(|p| &p.bytes);
    let Some(archive) = archive else {
        return Err(fail(StatusCode::UNPROCESSABLE_ENTITY, "missing source-archive part"));
    };
    if archive.is_empty() {
        return Err(fail(StatusCode::UNPROCESSABLE_ENTITY, "missing source-archive part"));
    }

    let metadata = match parts.iter().find(|p| p.name == "metadata").map(|p| &p.bytes) {
        Some(bytes) => decode_json_metadata(bytes),
        None => Some(serde_json::Map::new()),
    };
    let Some(metadata) = metadata else {
        return Err(fail(StatusCode::BAD_REQUEST, "metadata part is not a JSON object"));
    };

    Ok(SwiftPublishPlan {
        // Copy out of the multipart buffer so the archive is independently
        // retained.
        archive: Bytes::from(archive.clone()),
        manifest: extract_package_manifest(archive),
        metadata,
    })
}

/// Both the CAS digest and the advertised checksum derive from the stored blob
/// digest so they can never disagree (`buildSwiftVersionMetadata`).
pub fn build_swift_version_metadata(plan: &SwiftPublishPlan, digest: &str) -> SwiftVersionMeta {
    SwiftVersionMeta {
        archive_digest: digest.to_string(),
        checksum: digest_bare_hex(digest),
        metadata: plan.metadata.clone(),
        manifest: plan.manifest.clone(),
    }
}

fn digest_bare_hex(digest: &str) -> String {
    digest.strip_prefix(SHA256_PREFIX).unwrap_or(digest).to_string()
}

/// Publish outcome (`SwiftPublishResult`): either created (with location +
/// checksum headers) or an error status/detail pair.
#[derive(Debug)]
pub enum SwiftPublishResult {
    Created { location: String, checksum: String },
    Failed { status: StatusCode, detail: String },
}

#[expect(
    clippy::too_many_lines,
    reason = "linear publish transaction keeps protocol ordering auditable"
)]
async fn handle_swift_publish(
    scope: &str,
    name: &str,
    version: &str,
    req: RegistryRequest,
    ctx: &RequestCtx,
) -> Result<(String, String), SwiftPublishResult> {
    // Returns Ok((package_id, scope_key)) after validation; Err renders directly.
    let content_type =
        req.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).map(str::to_string);
    let body =
        match axum::body::to_bytes(req.into_body(), (MAX_PUBLISH_BYTES + 1024) as usize).await {
            Ok(bytes) => bytes,
            Err(_) => {
                return Err(SwiftPublishResult::Failed {
                    status: StatusCode::PAYLOAD_TOO_LARGE,
                    detail: "source archive too large".to_string(),
                });
            }
        };
    let plan = match parse_swift_publish_request(content_type.as_deref(), &body) {
        Ok(plan) => plan,
        Err(err) => {
            return Err(SwiftPublishResult::Failed { status: err.status, detail: err.detail });
        }
    };

    let package_id = swift_package_id(scope, name);
    let scope_key = swift_archive_scope(scope, name, version);

    // Reject re-publishing an existing release before touching the blob store.
    let existing = ctx
        .data
        .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &package_id)
        .await
        .ok()
        .flatten();
    if let Some(pkg) = &existing
        && ctx.data.version_exists(&PackageHandle::from(pkg), version).await.unwrap_or(false)
    {
        return Err(SwiftPublishResult::Failed {
            status: StatusCode::CONFLICT,
            detail: "version already exists".to_string(),
        });
    }

    let conflict_ctx = ctx.clone();
    let conflict_version = version.to_string();
    let meta_plan = SwiftPublishPlan {
        archive: plan.archive.clone(),
        metadata: plan.metadata.clone(),
        manifest: plan.manifest.clone(),
    };
    let asset_name = name.to_string();
    let asset_version = version.to_string();
    let asset_scope = scope_key.clone();

    let input = PublishImmutableVersionBlobInput {
        // `packageId` is case-normalized; the namespace mirrors it so a
        // package published as mona/LinkedList resolves under Mona/linkedlist.
        package: NewPackageRef { name: package_id.clone(), namespace: Some(scope.to_lowercase()) },
        version: version.to_string(),
        blob: StoreBlobWithRefInput {
            data: plan.archive.clone(),
            media_type: Some("application/zip".to_string()),
            kind: SWIFT_ARCHIVE_KIND.to_string(),
            scope: scope_key.clone(),
            asset: None,
        },
        kind: SWIFT_ARCHIVE_KIND.to_string(),
        scope: scope_key.clone(),
        metadata_fn: Arc::new(move |stored: &registry::StoredBlob| {
            serde_json::to_value(build_swift_version_metadata(&meta_plan, &stored.digest))
                .unwrap_or(Value::Null)
        }),
        size_bytes: plan.archive.len() as i64,
        scan: ScanTag {
            name: Some(package_id.clone()),
            version: Some(version.to_string()),
            media_type: Some("application/zip".to_string()),
        },
        asset_fn: Some(Arc::new(move |stored: &registry::StoredBlob| {
            Some(AssetWriteInput {
                role: SWIFT_ARCHIVE_KIND.to_string(),
                package: None,
                scope: Some(asset_scope.clone()),
                path: Some(format!("{asset_name}-{asset_version}.zip")),
                media_type: Some("application/zip".to_string()),
                size_bytes: None,
                metadata: Some(json!({
                    "packageId": package_id,
                    "checksum": digest_bare_hex(&stored.digest),
                })),
            })
        })),
        version_conflict: Some(Arc::new(move |pkg: &PackageRow| {
            let ctx = conflict_ctx.clone();
            let handle = PackageHandle::from(pkg);
            let version = conflict_version.clone();
            Box::pin(
                async move { ctx.data.version_exists(&handle, &version).await.unwrap_or(false) },
            )
        })),
    };

    let base_url = ctx.base_url.clone();
    let mount_path = ctx.repo.mount_path.clone();
    let location = format!("{base_url}/{mount_path}/{scope}/{name}/{version}");

    match registry::publish_immutable_version_blob(ctx, input).await {
        Ok(registry::PublishVersionBlobOutcome::Success(success)) => {
            Ok((location, digest_bare_hex(&success.stored.digest)))
        }
        Ok(registry::PublishVersionBlobOutcome::Conflict { .. }) => {
            Err(SwiftPublishResult::Failed {
                status: StatusCode::CONFLICT,
                detail: "version already exists".to_string(),
            })
        }
        Err(err) => Err(SwiftPublishResult::Failed { status: err.status, detail: err.message }),
    }
}

// ---------------------------------------------------------------------------
// Repository URL identity mapping (/identifiers)
// ---------------------------------------------------------------------------

/// Map an `https?://host/owner/repo(.git)` URL to its `owner.repo` package id
/// (`swiftPackageIdentityFromRepositoryUrl`), or `None`.
pub fn swift_package_identity_from_repository_url(value: &str) -> Option<String> {
    let (scheme, rest) = value.split_once("://")?;
    if scheme != "https" && scheme != "http" {
        return None;
    }
    // Strip query/fragment, then take the path segments.
    let authority_and_path = rest.split(['?', '#']).next()?;
    let (_authority, path) = authority_and_path.split_once('/')?;
    let segments: Vec<String> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|segment| {
            percent_encoding::percent_decode_str(segment).decode_utf8_lossy().trim().to_string()
        })
        .collect();
    if segments.len() < 2 {
        return None;
    }
    let owner = &segments[segments.len() - 2];
    let repo = segments[segments.len() - 1]
        .strip_suffix(".git")
        .map(str::to_string)
        .unwrap_or_else(|| segments[segments.len() - 1].clone());
    if owner.is_empty() || repo.is_empty() {
        return None;
    }
    Some(swift_package_id(owner, &repo))
}

fn swift_repository_url_matches_package(claimed: &str, queried: &str, package_id: &str) -> bool {
    if claimed != queried {
        return false;
    }
    swift_package_identity_from_repository_url(claimed)
        .is_some_and(|identity| identity == package_id.to_lowercase())
}

// ---------------------------------------------------------------------------
// Adapter helpers shared across handlers
// ---------------------------------------------------------------------------

/// Stamp the SE-0292 `Content-Version` header onto a response (`withContentVersion`).
fn with_content_version(mut res: RegistryResponse) -> RegistryResponse {
    res.headers_mut()
        .entry("content-version")
        .or_insert(header::HeaderValue::from_static(CONTENT_VERSION));
    res
}

/// Render a protocol error as RFC 7807 `application/problem+json`
/// (`problemResponse`).
pub fn problem_response(status: StatusCode, detail: &str) -> RegistryResponse {
    let body = json!({ "status": status.as_u16(), "detail": detail });
    let text = serde_json::to_string(&body).unwrap_or_else(|_| "{}".to_string());
    let mut res = http::Response::new(axum::body::Body::from(text));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/problem+json"));
    with_content_version(res)
}

fn param_problem(code_invalid_scope: bool) -> RegistryResponse {
    // Scope/name failures carry NAME_INVALID, versions MANIFEST_INVALID; both
    // render identically here (the code is informational in SE-0292 problems).
    let _ = code_invalid_scope;
    problem_response(StatusCode::BAD_REQUEST, "invalid request")
}

/// The Swift Package Registry plugin (`SwiftAdapter` / `swiftRegistryPlugin`).
#[derive(Debug, Default)]
pub struct SwiftAdapter;

impl SwiftAdapter {
    async fn find_package(
        &self,
        ctx: &RequestCtx,
        scope: &str,
        name: &str,
    ) -> Result<Option<PackageRow>, DataError> {
        ctx.data
            .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &swift_package_id(scope, name))
            .await
    }

    /// `GET /:scope/:name` — list the live releases of a package.
    async fn releases(
        &self,
        scope: &str,
        name: &str,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let pkg = match self.find_package(&ctx, scope, name).await {
            Ok(Some(pkg)) => pkg,
            Ok(None) => return problem_response(StatusCode::NOT_FOUND, "Not Found"),
            Err(err) => return problem_response(err.status, &err.message),
        };
        let rows = match ctx
            .data
            .list_live_versions(
                &PackageHandle::from(&pkg),
                ListVersionsOpts { order_created_desc: true, limit: None },
            )
            .await
        {
            Ok(rows) => rows,
            Err(err) => return problem_response(err.status, &err.message),
        };
        let base = format!("{}/{}/{}/{}", ctx.base_url, ctx.repo.mount_path, scope, name);
        let mut releases = serde_json::Map::new();
        for row in &rows {
            releases
                .insert(row.version.clone(), json!({ "url": format!("{base}/{}", row.version) }));
        }
        json_response_with_etag_and(
            req.headers(),
            &json!({ "releases": releases }),
            &[("content-type", JSON_CONTENT_TYPE)],
        )
    }

    /// `GET /:scope/:name/:version` — release metadata.
    async fn release_metadata(
        &self,
        scope: &str,
        name: &str,
        version: &str,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let pkg = match self.find_package(&ctx, scope, name).await {
            Ok(Some(pkg)) => pkg,
            Ok(None) => return problem_response(StatusCode::NOT_FOUND, "Not Found"),
            Err(err) => return problem_response(err.status, &err.message),
        };
        let row = match ctx.data.find_live_version(&PackageHandle::from(&pkg), version).await {
            Ok(row) => row,
            Err(err) => return problem_response(err.status, &err.message),
        };
        let Some(row) = row else {
            return problem_response(StatusCode::NOT_FOUND, "Not Found");
        };
        let Some(meta) = parse_swift_version_meta(&row.metadata) else {
            return problem_response(StatusCode::NOT_FOUND, "Not Found");
        };
        let base = format!("{}/{}/{}/{}", ctx.base_url, ctx.repo.mount_path, scope, name);
        // Second precision: SwiftPM's ISO-8601 decoder rejects fractional
        // seconds, so strip any millisecond suffix.
        let published_at = row.created_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let body = json!({
            "id": swift_package_id(scope, name),
            "version": version,
            "resources": [
                { "name": "source-archive", "type": "application/zip", "checksum": meta.checksum }
            ],
            "metadata": meta.metadata,
            "publishedAt": published_at,
            "_links": {
                "latest": { "url": base },
                "source-archive": { "url": format!("{base}/{version}.zip") },
            },
        });
        json_response_with_etag_and(req.headers(), &body, &[("content-type", JSON_CONTENT_TYPE)])
    }

    /// `GET /:scope/:name/:ref.zip` — serve the source archive.
    async fn download_archive(
        &self,
        scope: &str,
        name: &str,
        version: &str,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let pkg = match self.find_package(&ctx, scope, name).await {
            Ok(Some(pkg)) => pkg,
            Ok(None) => return problem_response(StatusCode::NOT_FOUND, "Not Found"),
            Err(err) => return problem_response(err.status, &err.message),
        };
        let row = match ctx.data.find_live_version(&PackageHandle::from(&pkg), version).await {
            Ok(row) => row,
            Err(err) => return problem_response(err.status, &err.message),
        };
        let Some(meta) = row.and_then(|row| parse_swift_version_meta(&row.metadata)) else {
            return problem_response(StatusCode::NOT_FOUND, "Not Found");
        };
        use base64::Engine as _;
        let checksum_base64 = base64::engine::general_purpose::STANDARD
            .encode(hex::decode(&meta.checksum).unwrap_or_default());
        match registry::serve_registry_blob(
            &ctx,
            ServeRegistryBlobOptions {
                digest: meta.archive_digest.clone(),
                kind: SWIFT_ARCHIVE_KIND.to_string(),
                scope: swift_archive_scope(scope, name, version),
                content_type: "application/zip".to_string(),
                download_filename: Some(format!("{name}-{version}.zip")),
                extra_headers: vec![
                    ("digest".to_string(), format!("sha-256={checksum_base64}")),
                    ("content-version".to_string(), CONTENT_VERSION.to_string()),
                ],
                blocked: Some(problem_response(StatusCode::FORBIDDEN, "blocked by scan policy")),
                req_headers: None,
                etag: None,
                missing: None,
            },
        )
        .await
        {
            Ok(res) => res,
            Err(err) => problem_response(err.status, &err.message),
        }
    }

    /// `GET /:scope/:name/:version/Package.swift` — the manifest text.
    async fn manifest(
        &self,
        scope: &str,
        name: &str,
        version: &str,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let pkg = match self.find_package(&ctx, scope, name).await {
            Ok(Some(pkg)) => pkg,
            Ok(None) => return problem_response(StatusCode::NOT_FOUND, "Not Found"),
            Err(err) => return problem_response(err.status, &err.message),
        };
        let row = match ctx.data.find_live_version(&PackageHandle::from(&pkg), version).await {
            Ok(row) => row,
            Err(err) => return problem_response(err.status, &err.message),
        };
        let Some(meta) = row.and_then(|row| parse_swift_version_meta(&row.metadata)) else {
            return problem_response(StatusCode::NOT_FOUND, "Not Found");
        };
        let text = meta.manifest.unwrap_or_else(|| "// swift-tools-version:5.0\n".to_string());
        text_response_with_etag(
            req.headers(),
            &text,
            &[
                ("content-type", MANIFEST_CONTENT_TYPE),
                ("content-disposition", "attachment; filename=\"Package.swift\""),
            ],
        )
    }

    /// `PUT /:scope/:name/:version` — publish a release.
    async fn publish(
        &self,
        scope: &str,
        name: &str,
        version: &str,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        match handle_swift_publish(scope, name, version, req, &ctx).await {
            Ok((location, checksum)) => {
                let mut res = http::Response::new(axum::body::Body::empty());
                *res.status_mut() = StatusCode::CREATED;
                if let Ok(v) = header::HeaderValue::from_str(&location) {
                    res.headers_mut().insert(header::LOCATION, v);
                }
                if let Ok(v) = header::HeaderValue::from_str(&checksum) {
                    res.headers_mut().insert("swift-package-digest", v);
                }
                with_content_version(res)
            }
            Err(SwiftPublishResult::Failed { status, detail }) => problem_response(status, &detail),
            Err(SwiftPublishResult::Created { .. }) => {
                unreachable!("publish returns Created only via Ok")
            }
        }
    }

    /// `GET /identifiers?url=...` — map a repository URL to package ids.
    async fn identifiers(&self, req: RegistryRequest, ctx: RequestCtx) -> RegistryResponse {
        // Minimal query parsing: find `url=` in the request path's query. The
        // SDK seam carries the full URI in the request extensions-less path,
        // so reconstruct from the raw request URI.
        let uri = req.uri().to_string();
        let query = uri.split_once('?').map(|(_, q)| q).unwrap_or_default();
        let mut url_value = None;
        for pair in query.split('&') {
            if let Some(rest) = pair.strip_prefix("url=")
                && !rest.is_empty()
            {
                url_value = Some(
                    percent_encoding::percent_decode_str(rest).decode_utf8_lossy().into_owned(),
                );
            }
        }
        let Some(url) = url_value else {
            return problem_response(StatusCode::BAD_REQUEST, "missing url query parameter");
        };
        let Some(identity) = swift_package_identity_from_repository_url(&url) else {
            return problem_response(StatusCode::NOT_FOUND, "Not Found");
        };
        let row =
            match ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &identity).await {
                Ok(row) => row,
                Err(err) => return problem_response(err.status, &err.message),
            };
        let matched = match &row {
            Some(row) => self.matches_repository_url(&ctx, row, &url).await,
            None => false,
        };
        let Some(row) = row.filter(|_| matched) else {
            return problem_response(StatusCode::NOT_FOUND, "Not Found");
        };
        let body = json!({ "identifiers": [row.name] });
        let text = serde_json::to_string(&body).unwrap_or_else(|_| "{}".to_string());
        let mut res = http::Response::new(axum::body::Body::from(text));
        res.headers_mut()
            .insert(header::CONTENT_TYPE, header::HeaderValue::from_static(JSON_CONTENT_TYPE));
        res
    }

    /// Confirm at least one recent version's client metadata claims this URL.
    async fn matches_repository_url(&self, ctx: &RequestCtx, row: &PackageRow, url: &str) -> bool {
        let versions = match ctx
            .data
            .list_live_versions(
                &PackageHandle::from(row),
                ListVersionsOpts {
                    order_created_desc: true,
                    limit: Some(IDENTIFIER_VERSION_METADATA_LIMIT),
                },
            )
            .await
        {
            Ok(versions) => versions,
            Err(_) => return false,
        };
        for version in &versions {
            let client = read_swift_client_metadata(&version.metadata);
            let repo_url = client.get("repositoryURLs").or_else(|| client.get("repositoryURL"));
            match repo_url {
                Some(Value::String(s))
                    if swift_repository_url_matches_package(s, url, &row.name) =>
                {
                    return true;
                }
                Some(Value::Array(items))
                    if items.iter().any(|item| {
                        item.as_str().is_some_and(|s| {
                            swift_repository_url_matches_package(s, url, &row.name)
                        })
                    }) =>
                {
                    return true;
                }
                _ => {}
            }
        }
        false
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for SwiftAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
            id: "swift",
            display_name: "Swift",
            mount_segment: "swift",
            aliases: &[],
            capabilities: registry::Capabilities {
                content_addressable: false,
                resumable_uploads: false,
                proxyable: false,
                virtualizable: true,
            },
            accepts_registry_bearer_token: false,
            api_key_headers: &[],
            error_response_kind: registry::ErrorResponseKind::SingleError,
            compressible_content_types: &[JSON_CONTENT_TYPE, MANIFEST_CONTENT_TYPE],
        };
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        use http::Method;
        vec![
            RouteEntry::new(Method::GET, "/identifiers", "identifiers"),
            RouteEntry::new(Method::GET, "/:scope/:name", "releases"),
            // Declared before `/:scope/:name/:ref` so the manifest path wins.
            RouteEntry::new(Method::GET, "/:scope/:name/:version/Package.swift", "manifest"),
            RouteEntry::new(Method::GET, "/:scope/:name/:ref", "release"),
            RouteEntry::new(Method::PUT, "/:scope/:name/:version", "publish"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // Param-schema rejection happens before authorization (TS
        // `.params({...})` equivalents raise RegistryErrors rendered as
        // problems by aroundHandle).
        if let (Some(scope), Some(name)) = (m.param("scope"), m.param("name")) {
            if !valid_scope_param(scope) {
                return Err(RegistryError {
                    status: StatusCode::BAD_REQUEST,
                    code: hooti_core::errors::RegistryErrorCode::NameInvalid,
                    message: "invalid package scope".to_string(),
                    detail: None,
                });
            }
            if !valid_name_param(name) {
                return Err(RegistryError {
                    status: StatusCode::BAD_REQUEST,
                    code: hooti_core::errors::RegistryErrorCode::NameInvalid,
                    message: "invalid package name".to_string(),
                    detail: None,
                });
            }
        }
        if let Some(version) = m.param("version")
            && !valid_version_param(version)
        {
            return Err(RegistryError {
                status: StatusCode::BAD_REQUEST,
                code: hooti_core::errors::RegistryErrorCode::ManifestInvalid,
                message: "invalid package version".to_string(),
                detail: None,
            });
        }
        if let Some(ref_param) = m.param("ref")
            && ref_param.ends_with(".zip")
            && !valid_version_param(ref_param.strip_suffix(".zip").unwrap_or_default())
        {
            return Err(RegistryError {
                status: StatusCode::BAD_REQUEST,
                code: hooti_core::errors::RegistryErrorCode::ManifestInvalid,
                message: "invalid package version".to_string(),
                detail: None,
            });
        }
        // Direct resolution of the TS `byParams([artifactRule(ref),
        // packageRule(name)])` chain.
        let action = read_write_permission(method).action;
        if let (Some(scope), Some(name), Some(reference)) =
            (m.param("scope"), m.param("name"), m.param("ref"))
            && let Some(version) = reference.strip_suffix(".zip")
            && valid_scope_param(scope)
            && valid_name_param(name)
            && valid_version_param(version)
        {
            let package_id = swift_package_id(scope, name);
            return Ok(artifact_permission(
                action,
                &swift_archive_scope(scope, name, version),
                None,
                Some(package_id.as_str()),
            ));
        }
        if let (Some(scope), Some(name)) = (m.param("scope"), m.param("name"))
            && valid_scope_param(scope)
        {
            return Ok(package_permission(action, &swift_package_id(scope, name), None));
        }
        Ok(read_write_permission(method))
    }

    async fn handle(
        &self,
        m: RouteMatch,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let params = |key: &str| m.param(key).map(str::to_string);
        let result = match m.entry.handler_id {
            "identifiers" => self.identifiers(req, ctx).await,
            "releases" => {
                let (Some(scope), Some(name)) = (params("scope"), params("name")) else {
                    return param_problem(true);
                };
                if !valid_scope_param(&scope) || !valid_name_param(&name) {
                    return param_problem(true);
                }
                self.releases(&scope, &name, req, ctx).await
            }
            "manifest" => {
                let (Some(scope), Some(name), Some(version)) =
                    (params("scope"), params("name"), params("version"))
                else {
                    return param_problem(false);
                };
                self.manifest(&scope, &name, &version, req, ctx).await
            }
            "release" => {
                let (Some(scope), Some(name), Some(release_ref)) =
                    (params("scope"), params("name"), params("ref"))
                else {
                    return param_problem(false);
                };
                if release_ref.ends_with(".zip") {
                    let version = release_ref.trim_end_matches(".zip").to_string();
                    if !valid_version_param(&version) {
                        return param_problem(false);
                    }
                    self.download_archive(&scope, &name, &version, ctx).await
                } else {
                    if !valid_version_param(&release_ref) {
                        return param_problem(false);
                    }
                    self.release_metadata(&scope, &name, &release_ref, req, ctx).await
                }
            }
            "publish" => {
                let (Some(scope), Some(name), Some(version)) =
                    (params("scope"), params("name"), params("version"))
                else {
                    return param_problem(false);
                };
                self.publish(&scope, &name, &version, req, ctx).await
            }
            other => problem_response(StatusCode::NOT_FOUND, &format!("no handler for {other}")),
        };
        with_content_version(result)
    }

    fn auth_challenge(&self, _perm: &Permission, _ctx: &RequestCtx) -> Option<AuthChallenge> {
        // TS `.bearerAuth()`.
        Some(bearer_auth_challenge())
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            default_osv_ecosystem: Some("SwiftURL"),
            dependency_graph: Some(Arc::new(|_: &registry::DependencyScanInput| {
                registry::DependencyScanResult {
                    deps: Vec::new(),
                    osv_ecosystem: None,
                    purl_type: Some("swift"),
                }
            })),
            referenced_digests: Some(Arc::new(|metadata: &Value| {
                parse_swift_version_meta(metadata)
                    .map(|meta| vec![meta.archive_digest])
                    .unwrap_or_default()
            })),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn scopes_names_versions_validate() {
        assert!(is_valid_swift_scope("apple"));
        assert!(is_valid_swift_scope("a1"));
        assert!(!is_valid_swift_scope("-lead"));
        assert!(!is_valid_swift_scope("trail-"));
        assert!(!is_valid_swift_scope("dou--ble"));
        assert!(is_valid_swift_name("LinkedList"));
        assert!(is_valid_swift_name("my_pkg"));
        assert!(!is_valid_swift_name("_under"));
        assert!(!is_valid_swift_name("a__b"));
        assert!(is_valid_swift_version("1.2.3"));
        assert!(is_valid_swift_version("1.0.0-rc.1+build.5"));
        assert!(!is_valid_swift_version("1.2"));
        assert!(!is_valid_swift_version("v1.2.3"));
    }

    #[test]
    fn package_ids_are_case_normalized() {
        assert_eq!(swift_package_id("mona", "LinkedList"), "mona.linkedlist");
        assert_eq!(swift_archive_scope("Mona", "LINKEDLIST", "1.0.0"), "mona.linkedlist@1.0.0.zip");
    }

    /// Build a minimal ZIP with one stored entry.
    fn zip_with_entry(name: &str, data: &[u8]) -> Vec<u8> {
        fn le32(v: u32) -> [u8; 4] {
            v.to_le_bytes()
        }
        fn le16(v: u16) -> [u8; 2] {
            v.to_le_bytes()
        }
        let crc32 = |data: &[u8]| -> u32 {
            let mut table = [0u32; 256];
            for (i, slot) in table.iter_mut().enumerate() {
                let mut c = i as u32;
                for _ in 0..8 {
                    c = if c & 1 != 0 { 0xEDB88320 ^ (c >> 1) } else { c >> 1 };
                }
                *slot = c;
            }
            let mut crc = 0xFFFF_FFFFu32;
            for &b in data {
                crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
            }
            crc ^ 0xFFFF_FFFF
        };
        let mut local = Vec::new();
        local.extend_from_slice(&le32(0x04034b50));
        local.extend_from_slice(&le16(20)); // version needed
        local.extend_from_slice(&le16(0)); // flags
        local.extend_from_slice(&le16(0)); // method: stored
        local.extend_from_slice(&[0u8; 4]); // mod time + date
        local.extend_from_slice(&le32(crc32(data)));
        local.extend_from_slice(&le32(data.len() as u32));
        local.extend_from_slice(&le32(data.len() as u32));
        local.extend_from_slice(&le16(name.len() as u16));
        local.extend_from_slice(&le16(0)); // extra len
        local.extend_from_slice(name.as_bytes());
        let local_offset = 0usize;
        let mut out = local;
        out.extend_from_slice(data);

        // Central directory: standard 46-byte fixed header.
        let mut central = Vec::new();
        central.extend_from_slice(&le32(0x02014b50));
        central.extend_from_slice(&le16(20)); // version made by
        central.extend_from_slice(&le16(20)); // version needed
        central.extend_from_slice(&le16(0)); // flags
        central.extend_from_slice(&le16(0)); // method: stored
        central.extend_from_slice(&[0u8; 4]); // mod time + date
        central.extend_from_slice(&le32(crc32(data)));
        central.extend_from_slice(&le32(data.len() as u32)); // comp size
        central.extend_from_slice(&le32(data.len() as u32)); // uncomp size
        central.extend_from_slice(&le16(name.len() as u16));
        central.extend_from_slice(&le16(0)); // extra len
        central.extend_from_slice(&le16(0)); // comment len
        central.extend_from_slice(&le16(0)); // disk number start
        central.extend_from_slice(&le16(0)); // internal attrs
        central.extend_from_slice(&[0u8; 4]); // external attrs
        central.extend_from_slice(&le32(local_offset as u32));
        central.extend_from_slice(name.as_bytes());

        let mut zip = out;
        let central_offset = zip.len() as u32;
        zip.extend_from_slice(&central);
        let central_size = zip.len() as u32 - central_offset;
        zip.extend_from_slice(&le32(0x06054b50));
        zip.extend_from_slice(&[0u8; 4]);
        zip.extend_from_slice(&le16(1));
        zip.extend_from_slice(&le16(1));
        zip.extend_from_slice(&le32(central_size));
        zip.extend_from_slice(&le32(central_offset));
        zip.extend_from_slice(&le16(0));
        zip
    }

    const MANIFEST: &str = "// swift-tools-version:5.0\nlet package = Package(name: \"Demo\")\n";

    #[test]
    fn extracts_top_level_manifest_from_zip() {
        assert_eq!(
            extract_package_manifest(&zip_with_entry("Demo/Package.swift", MANIFEST.as_bytes()))
                .as_deref(),
            Some(MANIFEST)
        );
        assert_eq!(
            extract_package_manifest(&zip_with_entry("Package.swift", MANIFEST.as_bytes()))
                .as_deref(),
            Some(MANIFEST)
        );
        // Manifests deeper than one directory segment do not count (TS accepts
        // `<root>/Package.swift` and a bare `Package.swift` only).
        assert_eq!(
            extract_package_manifest(&zip_with_entry(
                "Sources/demo/Package.swift",
                MANIFEST.as_bytes()
            )),
            None
        );
        assert_eq!(extract_package_manifest(b"not a zip"), None);
    }

    #[test]
    fn multipart_parts_preserve_binary_bytes() {
        let boundary = "sep";
        let archive = b"PK\x03\x04binary\x00\x01\x02";
        let mut body = Vec::new();
        body.extend_from_slice(
            format!("--{boundary}\r\ncontent-disposition: form-data; name=\"metadata\"\r\n\r\n{{\"repositoryURL\":\"https://github.com/mona/linkedlist\"}}\r\n").as_bytes(),
        );
        body.extend_from_slice(
            format!("--{boundary}\r\ncontent-disposition: form-data; name=\"source-archive\"; filename=\"archive.zip\"\r\ncontent-type: application/zip\r\n\r\n").as_bytes(),
        );
        body.extend_from_slice(archive);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let parts =
            parse_swift_multipart(&format!("multipart/form-data; boundary={boundary}"), &body)
                .expect("parts");
        assert_eq!(parts.len(), 2);
        let meta_part = parts.iter().find(|p| p.name == "metadata").expect("metadata");
        let archive_part = parts.iter().find(|p| p.name == "source-archive").expect("archive");
        assert_eq!(archive_part.bytes, archive);
        assert!(meta_part.bytes.starts_with(b"{\"repositoryURL\":"));
    }

    #[test]
    fn publish_request_parses_and_rejects_bad_bodies() {
        let boundary = "sep";
        let archive = b"PK\x03\x04";
        let mut body = Vec::new();
        body.extend_from_slice(
            format!(
                "--{boundary}\r\ncontent-disposition: form-data; name=\"source-archive\"\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(archive);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let ct = format!("multipart/form-data; boundary={boundary}");

        let plan = parse_swift_publish_request(Some(&ct), &body).expect("plan");
        assert_eq!(plan.archive.as_ref(), archive);

        let err = parse_swift_publish_request(Some("application/json"), &body).unwrap_err();
        assert_eq!(err.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(err.detail, "expected multipart/form-data body");

        let err = parse_swift_publish_request(Some(&ct), b"garbage-no-boundary").unwrap_err();
        assert_eq!(err.detail, "malformed multipart body");

        let err = parse_swift_publish_request(Some(&ct), b"").unwrap_err();
        assert_eq!(err.detail, "malformed multipart body");
    }

    #[test]
    fn repository_urls_map_to_identities() {
        assert_eq!(
            swift_package_identity_from_repository_url("https://github.com/mona/Linked.git"),
            Some("mona.linked".to_string())
        );
        assert_eq!(
            swift_package_identity_from_repository_url("http://host.example/a/b/c/d"),
            Some("c.d".to_string())
        );
        assert_eq!(swift_package_identity_from_repository_url("git@github.com:mona/x.git"), None);
        assert_eq!(swift_package_identity_from_repository_url("https://h/only-one"), None);
        assert!(swift_repository_url_matches_package(
            "https://github.com/mona/linked",
            "https://github.com/mona/linked",
            "mona.linked"
        ));
        assert!(!swift_repository_url_matches_package(
            "https://github.com/other/linked",
            "https://github.com/mona/linked",
            "mona.linked"
        ));
    }

    #[test]
    fn version_meta_round_trips_and_validates() {
        let meta = SwiftVersionMeta {
            archive_digest: format!("sha256:{}", "a".repeat(64)),
            checksum: "a".repeat(64),
            metadata: serde_json::Map::from_iter([(
                "repositoryURL".to_string(),
                json!("https://github.com/mona/linked"),
            )]),
            manifest: None,
        };
        let value = serde_json::to_value(&meta).unwrap();
        assert_eq!(parse_swift_version_meta(&value), Some(meta.clone()));
        assert_eq!(
            read_swift_client_metadata(&value).get("repositoryURL"),
            Some(&json!("https://github.com/mona/linked"))
        );
        let bad = json!({
            "archiveDigest": "nope",
            "checksum": "a".repeat(64),
            "metadata": {}
        });
        assert_eq!(parse_swift_version_meta(&bad), None);
    }
}
