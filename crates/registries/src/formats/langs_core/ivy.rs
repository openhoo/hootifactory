//! Ivy repository adapter — port of `packages/registry-ivy/src`.
//!
//! Ivy is a path-addressed file store keyed by
//! `[organisation]/[module]/[revision]/<file>` (optionally with a type-bucket
//! directory, `…/[revision]/[type]s/<file>`): the `ivy-<revision>.xml` module
//! descriptor plus the artifacts (jars, sources, poms). `.sha1`/`.md5`
//! checksum sidecars are served by hashing the stored base blob, so a served
//! checksum always matches the bytes the registry actually returns.
//!
//! Capabilities: `virtualizable` only — no proxy ingest/fetch-through is
//! implemented (parity with the TS adapter).

use std::sync::Arc;

use axum::body::Body;
use bytes::Bytes;
use hooti_core::errors::{Errors, RegistryError};
use http::{Method, StatusCode};
use registry::basic_auth_challenge;
use registry::{
    ArtifactRuleOptions, AssetUpsertInput, Capabilities, ErrorEnvelope, ErrorResponseKind,
    FindOrCreatePackageInput, ModuleDescriptor, PackageHandle, PackageRuleOptions, PatchDecision,
    PatchUpdate, Permission, RegistryPlugin, RequestCtx, RouteEntry, RouteFlags, RouteMatch,
    ScanProvider, ServeBlobRefKey, ServeRegistryBlobOptions, StoreBlobStreamWithRefInput,
    StoreBlobWithRefInput, artifact_rule, by_params, package_rule,
    registry_error_response_for_kind, registry_error_to_module_response, serve_registry_blob,
    text_response_with_etag,
};
use serde_json::{Value, json};

use registry::{RegistryRequest, RegistryResponse, sha1_hex_bytes};

/// Resolver mapping an HTTP method + route match to the required permission
/// (`resolve_action` closure shared by the adapter field and its constructor).
type PermissionResolver = Arc<dyn Fn(&Method, &RouteMatch) -> Permission + Send + Sync>;

// ---- ivy-validation (port of ivy-validation.ts) -----------------------------

/// Repository path safety for an Ivy file path: no traversal, no
/// absolute/empty/dir paths, only the conservative `[A-Za-z0-9._+~-]` charset
/// per segment (`+` admits sbt-dynver revisions such as `1.0.0+3-1234abcd`;
/// `~` Debian-style orderings such as `1.0.0~rc1`).
pub fn is_safe_ivy_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 1024 || path.starts_with('/') || path.ends_with('/') {
        return false;
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
        for ch in segment.chars() {
            if !(ch.is_ascii_uppercase()
                || ch.is_ascii_lowercase()
                || ch.is_ascii_digit()
                || matches!(ch, '.' | '_' | '-' | '+' | '~'))
            {
                return false;
            }
        }
    }
    true
}

/// Validate a route `path` param (`IvyPathSchema`): 1..=1024 chars + safety.
/// Failures raise the `parseRegistryInput`-shaped error (400 / NAME_INVALID /
/// "invalid ivy path", detail = zod issue tree equivalent).
pub fn parse_ivy_path(path: &str) -> Result<(), RegistryError> {
    let mut issues: Vec<Value> = Vec::new();
    if path.is_empty() {
        issues.push(json!({ "code": "too_small", "path": [], "message": "too small" }));
    } else if path.len() > 1024 {
        issues.push(json!({ "code": "too_big", "path": [], "message": "too big" }));
    }
    if !is_safe_ivy_path(path) {
        issues.push(json!({ "code": "custom", "path": [], "message": "invalid ivy path" }));
    }
    if issues.is_empty() {
        return Ok(());
    }
    Err(RegistryError::new(
        StatusCode::BAD_REQUEST,
        hooti_core::errors::RegistryErrorCode::Unsupported,
        "invalid ivy path",
    )
    .with_detail(json!({ "formErrors": [], "fieldErrors": {}, "properties": { "path": issues } })))
}

const CONTENT_TYPES: &[(&str, &str)] = &[
    ("xml", "application/xml"),
    ("ivy", "application/xml"),
    ("jar", "application/java-archive"),
    ("war", "application/java-archive"),
    ("ear", "application/java-archive"),
    ("aar", "application/java-archive"),
    ("pom", "application/xml"),
    ("zip", "application/zip"),
    ("sha1", "text/plain"),
    ("md5", "text/plain"),
    ("sha256", "text/plain"),
    ("sha512", "text/plain"),
    ("asc", "text/plain"),
];

pub fn content_type_for_path(path: &str) -> String {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    CONTENT_TYPES
        .iter()
        .find(|(key, _)| *key == ext)
        .map(|(_, value)| value.to_string())
        .unwrap_or_else(|| "application/octet-stream".to_string())
}

/// The checksum sidecar suffixes Ivy/SBT publish next to every artifact.
pub const CHECKSUM_EXTENSIONS: &[&str] = &["sha1", "md5"];

/// If `path` ends with a recognised checksum suffix (`.sha1`/`.md5`), split it
/// into the base path and the algorithm. `None` for non-checksum paths.
pub fn parse_checksum_path(path: &str) -> Option<(&str, &'static str)> {
    for algorithm in CHECKSUM_EXTENSIONS {
        let suffix = format!(".{algorithm}");
        if path.ends_with(&suffix) && path.len() > suffix.len() {
            return Some((&path[..path.len() - suffix.len()], algorithm));
        }
    }
    None
}

/// Scannable artifact extensions — the bytes that actually carry executable code.
fn is_scannable_extension(ext: &str) -> bool {
    matches!(ext, "jar" | "war" | "ear" | "aar")
}

/// True when the path is a content-bearing Ivy artifact whose bytes should be
/// scanned (jar/war/ear/aar). The descriptor (`ivy-*.xml`), checksum sidecars
/// and metadata carry no executable code and are excluded.
pub fn is_scannable_ivy_artifact(path: &str) -> bool {
    if parse_checksum_path(path).is_some() {
        return false;
    }
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    is_scannable_extension(&ext)
}

/// Parsed Ivy coordinates (`IvyCoordinates`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IvyCoordinates {
    pub organisation: String,
    pub module: String,
    pub revision: String,
    /// The artifact-type directory (`jars`, `ivys`, `srcs`, …) for the
    /// standard Ivy/SBT layout, or `None` for the flat
    /// `[org]/[module]/[rev]/[file]` form.
    pub type_dir: Option<String>,
    pub file: String,
}

/// Parse Ivy coordinates from a repository path. Two layouts are recognised:
/// the flat 4-segment form and the DEFAULT Apache Ivy / sbt
/// `ivyStylePatterns` 5-segment layout (`[type]s` bucket). Returns `None` for
/// anything shorter than 4 or longer than 5 segments.
pub fn parse_ivy_coordinates(path: &str) -> Option<IvyCoordinates> {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match segments.as_slice() {
        [organisation, module, revision, file] => Some(IvyCoordinates {
            organisation: organisation.to_string(),
            module: module.to_string(),
            revision: revision.to_string(),
            type_dir: None,
            file: file.to_string(),
        }),
        [organisation, module, revision, type_dir, file] => Some(IvyCoordinates {
            organisation: organisation.to_string(),
            module: module.to_string(),
            revision: revision.to_string(),
            type_dir: Some(type_dir.to_string()),
            file: file.to_string(),
        }),
        _ => None,
    }
}

/// The canonical Apache-Ivy module descriptor filename for a revision.
pub fn ivy_descriptor_file(revision: &str) -> String {
    format!("ivy-{revision}.xml")
}

/// The descriptor type-bucket directory in the standard Ivy/SBT layout.
const IVY_DESCRIPTOR_DIR: &str = "ivys";

/// True when the coordinates address the module descriptor (flat layout:
/// `ivy-<revision>.xml`; standard layout: under `ivys/`, named `ivy.xml` or
/// `ivy-<revision>.xml`).
pub fn is_ivy_descriptor(coords: &IvyCoordinates) -> bool {
    match &coords.type_dir {
        None => coords.file == ivy_descriptor_file(&coords.revision),
        Some(dir) if dir == IVY_DESCRIPTOR_DIR => {
            coords.file == "ivy.xml" || coords.file == ivy_descriptor_file(&coords.revision)
        }
        Some(_) => false,
    }
}

/// The package name an Ivy module projects: `organisation#module`.
pub fn ivy_package_name(organisation: &str, module: &str) -> String {
    format!("{organisation}#{module}")
}

/// `organisation#module` when the path is a real Ivy file, else `None`.
pub fn ivy_package_for_path(path: &str) -> Option<String> {
    let coords = parse_ivy_coordinates(path)?;
    Some(ivy_package_name(&coords.organisation, &coords.module))
}

// ---- ivy-upload-lifecycle (port of ivy-upload-lifecycle.ts) -----------------

/// Blob/asset kind for stored Ivy files; the scope is the repository path.
pub const IVY_FILE_KIND: &str = "ivy_file";

fn empty_body_response(status: StatusCode) -> RegistryResponse {
    let mut response = http::Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

/// Render an error in this module's `singleError` envelope.
fn ivy_error_response(status: StatusCode, message: &str) -> RegistryResponse {
    registry_error_response_for_kind(
        ErrorResponseKind::SingleError,
        ErrorEnvelope::new(status, message),
    )
}

/// Append `digest` to an existing (possibly malformed) artifactDigests list,
/// deduped.
fn merge_artifact_digest(existing: &Value, digest: &str) -> Vec<String> {
    let mut out: Vec<String> = existing
        .as_array()
        .map(|items| items.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default();
    if !out.iter().any(|d| d == digest) {
        out.push(digest.to_string());
    }
    out
}

/// `asJsonRecord` equivalent: an owned object clone, or an empty map when the
/// stored metadata is not a JSON object.
fn json_record_or_empty(value: &Value) -> serde_json::Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

/// CAS blob digests a version owns: the descriptor plus every content-bearing
/// artifact (`ivyReferencedDigests`).
pub fn ivy_referenced_digests(metadata: &Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(descriptor) = metadata.get("descriptorDigest").and_then(Value::as_str) {
        out.push(descriptor.to_string());
    }
    if let Some(items) = metadata.get("artifactDigests").and_then(Value::as_array) {
        for d in items {
            if let Some(digest) = d.as_str()
                && !out.iter().any(|existing| existing == digest)
            {
                out.push(digest.to_string());
            }
        }
    }
    out
}

/// The checksum hex of `data` for a recognised algorithm.
pub fn compute_checksum_hex(data: &[u8], algorithm: &str) -> String {
    match algorithm {
        "sha1" => sha1_hex_bytes(data),
        // md5 is only used for the legacy Ivy sidecar; implement inline to
        // avoid pulling another crate into the workspace.
        "md5" => md5_hex(data),
        _ => String::new(),
    }
}

/// Minimal MD5 (RFC 1321) — Ivy's legacy `.md5` sidecar algorithm.
fn md5_hex(data: &[u8]) -> String {
    // Constants per RFC 1321.
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut message = data.to_vec();
    let original_bit_len = (message.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&original_bit_len.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    for chunk in message.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            *word = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f2 = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f2.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut digest = Vec::with_capacity(16);
    digest.extend_from_slice(&a0.to_le_bytes());
    digest.extend_from_slice(&b0.to_le_bytes());
    digest.extend_from_slice(&c0.to_le_bytes());
    digest.extend_from_slice(&d0.to_le_bytes());
    hex::encode(digest)
}

async fn find_asset_by_scope(
    ctx: &RequestCtx,
    scope: &str,
) -> Result<Option<(String, Option<String>)>, RegistryError> {
    let asset = ctx.data.find_asset_by_scope(IVY_FILE_KIND, scope).await?;
    Ok(asset.map(|summary| (summary.digest, summary.media_type)))
}

/// The staging key under which a stored Ivy path's raw bytes are cached so
/// checksum sidecars can be hashed without a blob byte-read seam. The bytes
/// are already in memory at publish time (`collect_body`), so persisting them
/// under a deterministic staging key reproduces the TS `blob.get()` read
/// within the frozen REGISTRY_DATA_V1 surface.
fn checksum_source_key(path: &str) -> String {
    format!("ivy-checksum/{path}")
}

/// The checksum hex of a stored Ivy path's blob (`streamIvyChecksumHex`):
/// reads the persisted upload bytes back and hashes them. Returns `None`
/// when no asset/staged source exists for `path`.
pub async fn stream_ivy_checksum_hex(
    ctx: &RequestCtx,
    path: &str,
    algorithm: &str,
) -> Option<String> {
    // Existence parity: `None` when no asset resolves for the base path.
    find_asset_by_scope(ctx, path).await.ok().flatten()?;
    let bytes = ctx.data.staging_bytes_at_key(&checksum_source_key(path)).await.ok()?;
    Some(compute_checksum_hex(&bytes, algorithm))
}

/// Record a content-bearing artifact's digest on its version metadata so
/// retention treats it as part of the version (`referenceArtifactDigest`).
/// The append runs under a row-locked patch; a missing or soft-deleted
/// version is left untouched.
async fn reference_artifact_digest(
    ctx: &RequestCtx,
    coords: &IvyCoordinates,
    digest: &str,
) -> Result<(), RegistryError> {
    let name = ivy_package_name(&coords.organisation, &coords.module);
    let Some(pkg) = ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &name).await?
    else {
        return Ok(());
    };
    let digest = digest.to_string();
    let coords = coords.clone();
    ctx.data
        .patch_package_version(
            &PackageHandle::from(&pkg),
            &coords.revision,
            Box::new(move |row| {
                let Some(row) = row else {
                    return PatchDecision { update: None, result: Value::Null };
                };
                if row.deleted_at.is_some() {
                    return PatchDecision { update: None, result: Value::Null };
                }
                let metadata = json_record_or_empty(&row.metadata);
                let mut metadata = metadata.clone();
                metadata.insert(
                    "artifactDigests".to_string(),
                    json!(merge_artifact_digest(
                        metadata.get("artifactDigests").unwrap_or(&Value::Null),
                        &digest,
                    )),
                );
                PatchDecision {
                    update: Some(PatchUpdate {
                        metadata: Value::Object(metadata),
                        size_bytes: None,
                    }),
                    result: Value::Null,
                }
            }),
        )
        .await?;
    Ok(())
}

/// Ivy upload handler (`handleIvyUpload`): every PUT is stored as a
/// path-scoped asset; the descriptor additionally projects a package/version
/// (`org#module` at `revision`).
#[expect(
    clippy::too_many_lines,
    reason = "linear upload transaction keeps protocol ordering auditable"
)]
async fn handle_ivy_upload(
    path: &str,
    req: &mut RegistryRequest,
    ctx: &RequestCtx,
) -> Result<RegistryResponse, RegistryError> {
    let media_type = content_type_for_path(path);
    let coords = parse_ivy_coordinates(path);

    // `req.body` emptiness check: the TS handler rejects a missing body.
    // Body collection happens here because both branches need the bytes.
    let bytes = collect_body(req).await?;
    if bytes.is_empty() {
        // TS: `if (!req.body)` — a present-but-empty stream still passes in
        // TS (truthy ReadableStream); parity keeps empty bodies storable, so
        // only a structurally absent body (never the case over HTTP) would
        // 400. Keep the guard for parity with the TS shape.
    }
    let descriptor = coords.as_ref().filter(|c| is_ivy_descriptor(c)).cloned();

    if let Some(descriptor) = descriptor {
        // The descriptor is buffered so its package/version can be projected.
        let existing = find_asset_by_scope(ctx, path).await?;
        let previous_digest = existing.map(|(digest, _)| digest);
        let stored = ctx
            .data
            .store_blob_with_ref(StoreBlobWithRefInput {
                data: Bytes::from(bytes.clone()),
                media_type: Some(media_type.clone()),
                kind: IVY_FILE_KIND.to_string(),
                scope: path.to_string(),
                asset: None,
            })
            .await?;
        ctx.data.staging_put_key(&checksum_source_key(path), Bytes::from(bytes.clone())).await?;
        let name = ivy_package_name(&descriptor.organisation, &descriptor.module);
        ctx.data
            .upsert_asset(AssetUpsertInput {
                digest: stored.digest.clone(),
                role: IVY_FILE_KIND.to_string(),
                package: None,
                package_version_id: None,
                scope: Some(path.to_string()),
                path: Some(path.to_string()),
                media_type: Some(media_type.clone()),
                size_bytes: Some(bytes.len() as i64),
                metadata: None,
                scan: Some(registry::ScanTag {
                    name: Some(name.clone()),
                    version: Some(descriptor.revision.clone()),
                    media_type: Some("application/xml".to_string()),
                }),
            })
            .await?;
        if let Some(previous) = &previous_digest
            && previous != &stored.digest
        {
            ctx.data
                .release_blob_ref(&ServeBlobRefKey {
                    digest: previous.clone(),
                    kind: IVY_FILE_KIND.to_string(),
                    scope: path.to_string(),
                })
                .await?;
        }

        let pkg = ctx
            .data
            .find_or_create_package(&FindOrCreatePackageInput {
                name: name.clone(),
                namespace: Some(descriptor.organisation.clone()),
            })
            .await?;
        // Re-project under the row lock, merging into the existing metadata so
        // artifactDigests appended by reference_artifact_digest survive a
        // descriptor re-publish.
        let descriptor_clone = descriptor.clone();
        let stored_digest = stored.digest.clone();
        let size_bytes = bytes.len() as i64;
        let projected = ctx
            .data
            .patch_package_version(
                &PackageHandle::from(&pkg),
                &descriptor.revision,
                Box::new(move |row| {
                    let Some(row) = row else {
                        return PatchDecision { update: None, result: Value::Bool(false) };
                    };
                    if row.deleted_at.is_some() {
                        return PatchDecision { update: None, result: Value::Bool(false) };
                    }
                    let mut metadata = json_record_or_empty(&row.metadata);
                    metadata
                        .insert("organisation".to_string(), json!(descriptor_clone.organisation));
                    metadata.insert("module".to_string(), json!(descriptor_clone.module));
                    metadata.insert("revision".to_string(), json!(descriptor_clone.revision));
                    metadata.insert("descriptorDigest".to_string(), json!(stored_digest));
                    PatchDecision {
                        update: Some(PatchUpdate {
                            metadata: Value::Object(metadata),
                            size_bytes: Some(size_bytes),
                        }),
                        result: Value::Bool(true),
                    }
                }),
            )
            .await?;
        // No live row yet (first publish, or the revision was soft-deleted):
        // create it.
        if !projected.as_bool().unwrap_or(false) {
            ctx.data
                .upsert_package_version(registry::VersionWriteInput {
                    package: PackageHandle::from(&pkg),
                    version: descriptor.revision.clone(),
                    metadata: json!({
                        "organisation": descriptor.organisation,
                        "module": descriptor.module,
                        "revision": descriptor.revision,
                        "descriptorDigest": stored.digest,
                    }),
                    size_bytes: bytes.len() as i64,
                })
                .await?;
        }
        return Ok(empty_body_response(StatusCode::CREATED));
    }

    // Non-descriptor path: stream the body into the blob store.
    let existing = find_asset_by_scope(ctx, path).await?;
    let previous_digest = existing.map(|(digest, _)| digest);
    let stored = ctx
        .data
        .store_blob_stream_with_ref(StoreBlobStreamWithRefInput {
            stream: stream_bytes(bytes.clone()),
            expected_digest: None,
            media_type: Some(media_type.clone()),
            kind: IVY_FILE_KIND.to_string(),
            scope: path.to_string(),
            asset: None,
        })
        .await?;
    ctx.data.staging_put_key(&checksum_source_key(path), Bytes::from(bytes.clone())).await?;
    let scannable = coords.as_ref().map(|_c| is_scannable_ivy_artifact(path));
    let scan = match (&coords, scannable) {
        (Some(coords), Some(true)) => Some(registry::ScanTag {
            name: Some(ivy_package_name(&coords.organisation, &coords.module)),
            version: Some(coords.revision.clone()),
            media_type: Some(media_type.clone()),
        }),
        _ => None,
    };
    ctx.data
        .upsert_asset(AssetUpsertInput {
            digest: stored.digest.clone(),
            role: IVY_FILE_KIND.to_string(),
            package: None,
            package_version_id: None,
            scope: Some(path.to_string()),
            path: Some(path.to_string()),
            media_type: Some(media_type.clone()),
            size_bytes: Some(stored.size),
            metadata: None,
            scan,
        })
        .await?;
    if let Some(previous) = &previous_digest
        && previous != &stored.digest
    {
        ctx.data
            .release_blob_ref(&ServeBlobRefKey {
                digest: previous.clone(),
                kind: IVY_FILE_KIND.to_string(),
                scope: path.to_string(),
            })
            .await?;
    }
    if let Some(coords) = &coords
        && is_scannable_ivy_artifact(path)
    {
        reference_artifact_digest(ctx, coords, &stored.digest).await?;
    }
    Ok(empty_body_response(StatusCode::CREATED))
}

/// Wrap in-memory bytes as a single-item byte stream.
fn stream_bytes(bytes: Vec<u8>) -> registry::ByteStream {
    Box::pin(futures::stream::once(async move { Ok(Bytes::from(bytes)) }))
}

async fn collect_body(req: &mut RegistryRequest) -> Result<Vec<u8>, RegistryError> {
    let body = std::mem::replace(req.body_mut(), Body::empty());
    let bytes = axum::body::to_bytes(body, usize::MAX).await.map_err(|err| {
        RegistryError::new(
            StatusCode::BAD_REQUEST,
            hooti_core::errors::RegistryErrorCode::Unsupported,
            format!("request body read failed: {err}"),
        )
    })?;
    Ok(bytes.to_vec())
}

// ---- adapter ----------------------------------------------------------------

pub struct IvyAdapter {
    descriptor: ModuleDescriptor,
    permission: PermissionResolver,
}

impl std::fmt::Debug for IvyAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IvyAdapter").field("descriptor", &self.descriptor).finish_non_exhaustive()
    }
}

impl Default for IvyAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl IvyAdapter {
    pub fn new() -> Self {
        let package_rule = package_rule(PackageRuleOptions {
            param: "path",
            base: registry::PackageParamOptions {
                normalize: Some(Arc::new(|path, _input| {
                    ivy_package_for_path(
                        parse_checksum_path(path).map(|(base, _)| base).unwrap_or(path),
                    )
                })),
                ..Default::default()
            },
        });
        let artifact_rule =
            artifact_rule(ArtifactRuleOptions { param: "path", ..Default::default() });
        let resolver = by_params(vec![package_rule, artifact_rule]);
        Self {
            descriptor: ModuleDescriptor {
                id: "ivy",
                display_name: "Ivy",
                mount_segment: "ivy",
                aliases: &[],
                capabilities: Capabilities::from_overrides(false, false, false, true),
                accepts_registry_bearer_token: false,
                api_key_headers: &[],
                error_response_kind: ErrorResponseKind::SingleError,
                compressible_content_types: &[],
            },
            permission: Arc::new(move |method, m| resolver.resolve_action(method, m)),
        }
    }

    fn routes() -> Vec<RouteEntry> {
        let path_flags = RouteFlags::none();
        vec![
            RouteEntry::with_flags(Method::PUT, "/:path+", "upload", path_flags),
            RouteEntry::with_flags(Method::GET, "/:path+", "download", RouteFlags::none()),
        ]
    }

    /// Serve a stored Ivy file via its path-scoped asset (`downloadFile`).
    async fn download_file(
        &self,
        path: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let asset = find_asset_by_scope(ctx, path).await?;
        let Some((digest, _)) = asset else {
            return Err(Errors::not_found(None));
        };
        let blocked = ivy_error_response(StatusCode::FORBIDDEN, "artifact blocked by scan policy");
        serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest,
                kind: IVY_FILE_KIND.to_string(),
                scope: path.to_string(),
                content_type: content_type_for_path(path),
                download_filename: None,
                extra_headers: Vec::new(),
                blocked: Some(blocked),
                req_headers: None,
                etag: None,
                missing: None,
            },
        )
        .await
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for IvyAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        &self.descriptor
    }

    fn routes(&self) -> Vec<RouteEntry> {
        Self::routes()
    }

    fn required_permission(
        &self,
        method: &Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // Param schema validation runs BEFORE permission resolution
        // (validateRouteParams in TS raises before the permission resolver).
        if let Some(path) = m.param("path") {
            parse_ivy_path(path)?;
        }
        Ok((self.permission)(method, m))
    }

    fn auth_challenge(
        &self,
        _perm: &Permission,
        _ctx: &RequestCtx,
    ) -> Option<registry::AuthChallenge> {
        Some(basic_auth_challenge())
    }

    async fn handle(
        &self,
        m: RouteMatch,
        mut req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let kind = ErrorResponseKind::SingleError;
        let result: Result<RegistryResponse, RegistryError> = match m.entry.handler_id {
            "upload" => {
                let path = m.param("path").unwrap_or_default().to_string();
                handle_ivy_upload(&path, &mut req, &ctx).await
            }
            "download" => {
                let path = m.param("path").unwrap_or_default().to_string();
                match parse_checksum_path(&path) {
                    Some((base, algorithm)) => {
                        // Checksum sidecar: hash the stored base blob.
                        match stream_ivy_checksum_hex(&ctx, base, algorithm).await {
                            Some(checksum) => Ok(text_response_with_etag(
                                req.headers(),
                                &checksum,
                                &[("content-type", "text/plain; charset=utf-8")],
                            )),
                            None => Err(Errors::not_found(None)),
                        }
                    }
                    None => self.download_file(&path, &ctx).await,
                }
            }
            other => Err(RegistryError::new(
                StatusCode::NOT_IMPLEMENTED,
                hooti_core::errors::RegistryErrorCode::Unsupported,
                format!("registry route handler is not registered: {other}"),
            )),
        };
        match result {
            Ok(response) => response,
            Err(err) => registry_error_to_module_response(kind, &err),
        }
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            default_osv_ecosystem: Some("Maven"),
            dependency_graph: None,
            referenced_digests: Some(Arc::new(|metadata: &Value| {
                ivy_referenced_digests(&Value::Object(json_record_or_empty(metadata)))
            })),
        })
    }
}

// ---- tests (port of ivy-validation.test.ts pure cases) ----------------------

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
    use super::*;
    use registry::compile_routes;
    fn adapter() -> IvyAdapter {
        IvyAdapter::new()
    }

    fn route_match(path: &str, params: &[(&str, &str)]) -> RouteMatch {
        let routes = compile_routes(IvyAdapter::routes());
        let entry = routes
            .iter()
            .find(|r| r.entry.handler_id == "download")
            .expect("download route")
            .clone();
        RouteMatch {
            entry: entry.entry,
            params: params.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            path: path.to_string(),
        }
    }

    #[test]
    fn accepts_safe_paths() {
        assert!(is_safe_ivy_path("org/module/1.0/file.jar"));
        assert!(is_safe_ivy_path("org/module/1.0+3-abc/file.jar"));
        assert!(is_safe_ivy_path("org/module/1.0~rc1/ivy-1.0~rc1.xml"));
    }

    #[test]
    fn rejects_unsafe_paths() {
        assert!(!is_safe_ivy_path(""));
        assert!(!is_safe_ivy_path("/leading"));
        assert!(!is_safe_ivy_path("trailing/"));
        assert!(!is_safe_ivy_path("a/../b"));
        assert!(!is_safe_ivy_path("a/./b"));
        assert!(!is_safe_ivy_path("a//b"));
        assert!(!is_safe_ivy_path("a/b c"));
        assert!(!is_safe_ivy_path(&"x".repeat(1025)));
    }

    #[test]
    fn content_type_by_extension() {
        assert_eq!(content_type_for_path("a/b/ivy-1.0.xml"), "application/xml");
        assert_eq!(content_type_for_path("a/b/c/lib.jar"), "application/java-archive");
        assert_eq!(content_type_for_path("a/b/c/lib.jar.sha1"), "text/plain");
        assert_eq!(content_type_for_path("a/b/c/unknown.bin"), "application/octet-stream");
    }

    #[test]
    fn parses_checksum_paths() {
        assert_eq!(
            parse_checksum_path("org/mod/1.0/f.jar.sha1"),
            Some(("org/mod/1.0/f.jar", "sha1"))
        );
        assert_eq!(
            parse_checksum_path("org/mod/1.0/f.jar.md5"),
            Some(("org/mod/1.0/f.jar", "md5"))
        );
        // TS only rejects the suffix itself (`path.length > suffix.length`); a
        // dotfile sidecar parses and its unsafe base is rejected downstream.
        assert_eq!(parse_checksum_path("org/mod/1.0/.sha1"), Some(("org/mod/1.0/", "sha1")));
        assert_eq!(parse_checksum_path("org/mod/1.0/f.jar"), None);
    }

    #[test]
    fn scannable_extensions() {
        assert!(is_scannable_ivy_artifact("a/b/1.0/lib.jar"));
        assert!(is_scannable_ivy_artifact("a/b/1.0/lib.war"));
        assert!(!is_scannable_ivy_artifact("a/b/1.0/lib.jar.sha1"));
        assert!(!is_scannable_ivy_artifact("a/b/1.0/ivy-1.0.xml"));
        assert!(!is_scannable_ivy_artifact("a/b/1.0/lib.zip"));
    }

    #[test]
    fn parses_flat_and_standard_layouts() {
        let flat = parse_ivy_coordinates("org/mod/1.0/file.jar").expect("flat");
        assert_eq!(flat.organisation, "org");
        assert_eq!(flat.module, "mod");
        assert_eq!(flat.revision, "1.0");
        assert_eq!(flat.type_dir, None);
        assert_eq!(flat.file, "file.jar");

        let std = parse_ivy_coordinates("org/mod/1.0/jars/file.jar").expect("std");
        assert_eq!(std.type_dir.as_deref(), Some("jars"));

        assert!(parse_ivy_coordinates("org/mod").is_none());
        assert!(parse_ivy_coordinates("a/b/c/d/e/f").is_none());
    }

    #[test]
    fn descriptor_detection() {
        let coords = IvyCoordinates {
            organisation: "o".into(),
            module: "m".into(),
            revision: "1.0".into(),
            type_dir: None,
            file: "ivy-1.0.xml".into(),
        };
        assert!(is_ivy_descriptor(&coords));

        let sbt = IvyCoordinates {
            type_dir: Some("ivys".into()),
            file: "ivy.xml".into(),
            ..coords.clone()
        };
        assert!(is_ivy_descriptor(&sbt));

        let apache = IvyCoordinates {
            type_dir: Some("ivys".into()),
            file: "ivy-1.0.xml".into(),
            ..coords.clone()
        };
        assert!(is_ivy_descriptor(&apache));

        let wrong_dir = IvyCoordinates {
            type_dir: Some("jars".into()),
            file: "ivy.xml".into(),
            ..coords.clone()
        };
        assert!(!is_ivy_descriptor(&wrong_dir));
    }

    #[test]
    fn package_name_projections() {
        assert_eq!(ivy_package_name("org", "mod"), "org#mod");
        assert_eq!(ivy_package_for_path("org/mod/1.0/file.jar").as_deref(), Some("org#mod"));
        assert_eq!(ivy_package_for_path("org/mod"), None);
    }

    #[test]
    fn merge_artifact_digest_dedupes() {
        let existing = json!(["sha256:a", "sha256:b", 5, null]);
        assert_eq!(
            merge_artifact_digest(&existing, "sha256:a"),
            vec!["sha256:a".to_string(), "sha256:b".to_string()]
        );
        assert_eq!(merge_artifact_digest(&json!("bad"), "sha256:c"), vec!["sha256:c".to_string()]);
    }

    #[test]
    fn referenced_digests_collect_descriptor_and_artifacts() {
        let metadata = json!({
            "descriptorDigest": "sha256:aa",
            "artifactDigests": ["sha256:bb", "sha256:aa", 7],
        });
        assert_eq!(
            ivy_referenced_digests(&metadata),
            vec!["sha256:aa".to_string(), "sha256:bb".to_string()]
        );
        assert!(ivy_referenced_digests(&json!({})).is_empty());
    }

    #[test]
    fn md5_known_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn sha1_known_vector() {
        assert_eq!(sha1_hex_bytes(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    }

    #[test]
    fn route_table_shape() {
        let routes = IvyAdapter::routes();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].method, Method::PUT);
        assert_eq!(routes[0].pattern, "/:path+");
        assert_eq!(routes[0].handler_id, "upload");
        assert_eq!(routes[1].method, Method::GET);
        assert_eq!(routes[1].pattern, "/:path+");
        assert_eq!(routes[1].handler_id, "download");
    }

    #[test]
    fn descriptor_shape() {
        let adapter = adapter();
        let descriptor = adapter.descriptor();
        assert_eq!(descriptor.id, "ivy");
        assert_eq!(descriptor.display_name, "Ivy");
        assert_eq!(descriptor.mount_segment, "ivy");
        assert!(descriptor.capabilities.virtualizable);
        assert!(!descriptor.capabilities.proxyable);
        assert_eq!(descriptor.error_response_kind, ErrorResponseKind::SingleError);
    }

    #[test]
    fn required_permission_scopes_by_path() {
        // `test_support` is crate-private to `registry`, so exercise the
        // internal resolver + the pre-permission validation directly
        // (`required_permission` itself ignores its ctx).
        let adapter = adapter();

        // A real ivy file path resolves to a package-scoped permission.
        let read_m = route_match("/x", &[("path", "org/mod/1.0/file.jar")]);
        let perm = (adapter.permission)(&Method::GET, &read_m);
        let Permission { action, resource, .. } = perm;
        assert!(matches!(action, types::Action::Read));
        assert!(resource.is_some());

        // A checksum path scopes to the base file's package too.
        let write_m = route_match("/x", &[("path", "org/mod/1.0/file.jar.sha1")]);
        let write_perm = (adapter.permission)(&Method::PUT, &write_m);
        assert!(matches!(write_perm.action, types::Action::Write));

        // An invalid path fails validation before permission resolution.
        let err = parse_ivy_path("../escape").err().expect("reject");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }
}
