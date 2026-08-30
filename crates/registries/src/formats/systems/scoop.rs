//! Scoop bucket — port of `packages/registry-scoop/src`
//! (`scoop-adapter.ts`, `scoop-validation.ts`, `scoop-publish.ts`,
//! `scoop-publish-lifecycle.ts`).
//!
//! A repo's mount URL is added as a `scoop bucket`: clients fetch JSON app
//! manifests (`/<app>.json`) plus a convenience `/index.json`. Publish is a
//! HOOTIFACTORY EXTENSION — real Scoop buckets are git repos PR'd by hand, so
//! we accept `PUT /<app>` with a multipart/form-data body carrying the JSON
//! `manifest` part and the binary `artifact` part, hosting the blob ourselves.
//!
//! Deviations from TS (documented):
//! - The artifact upload buffers through `axum::body::to_bytes` capped at
//!   `limits.max_upload_bytes` instead of an unbounded `arrayBuffer()`;
//!   statuses and envelopes are unchanged.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Body;
use bytes::Bytes;
use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use http::{HeaderValue, StatusCode};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use registry::{
    ArtifactParamOptions, ArtifactRuleOptions, AuthChallenge, Capabilities, ErrorResponseKind,
    ListVersionsOpts, ModuleDescriptor, NewPackageRef, PackageHandle, PackageParamOptions,
    PackageRow, PackageRuleOptions, Permission, PermissionInput, PublishImmutableVersionBlobInput,
    RegistryPlugin, RegistryRequest, RegistryResponse, RequestCtx, RouteEntry, RouteMatch,
    ScanProvider, ScanTag, ServeRegistryBlobOptions, StoreBlobWithRefInput, artifact_rule,
    basic_auth_challenge, by_params, json_response_with_etag, package_rule,
    publish_immutable_version_blob_response, response_with_etag, serve_registry_blob, text_etag,
};

const SCOOP_ARTIFACT_KIND: &str = "scoop_artifact";
const OCTET_STREAM: &str = "application/octet-stream";
const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";
const INDEX_CACHE_MAX_ENTRIES: usize = 64;

/// `encodeURIComponent` leaves exactly `A-Za-z0-9 - _ . ! ~ * ' ( )` bare.
const URI_COMPONENT_ENCODE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b'!')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

// ---- validation (scoop-validation.ts) -----------------------------------------

/// Scoop app names: letters, digits, dot, underscore, dash.
pub fn is_valid_scoop_app_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Scoop versions are permissive: letters, digits, dot, plus, underscore, dash.
pub fn is_valid_scoop_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 128
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'_' | b'-'))
}

fn is_lower_hex(value: &str) -> bool {
    value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Canonical `sha256:<64-lower-hex>` digest (`Sha256DigestSchema`).
fn is_sha256_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| hex.len() == 64 && is_lower_hex(hex))
}

/// Bare lowercase-hex sha256 (`Sha256HexSchema`).
fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && is_lower_hex(value)
}

/// A `bin` entry: one string, or an array of strings / argument arrays.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ScoopBin {
    One(String),
    Many(Vec<ScoopBinItem>),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ScoopBinItem {
    One(String),
    Args(Vec<String>),
}

fn valid_bin_string(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512
}

impl ScoopBin {
    fn is_valid(&self) -> bool {
        match self {
            ScoopBin::One(value) => valid_bin_string(value),
            ScoopBin::Many(items) => {
                items.len() <= 256
                    && items.iter().all(|item| match item {
                        ScoopBinItem::One(value) => valid_bin_string(value),
                        ScoopBinItem::Args(args) => {
                            args.len() <= 8 && args.iter().all(|a| valid_bin_string(a))
                        }
                    })
            }
        }
    }
}

/// Per-architecture overrides. STRICT: only `bin` is accepted, so a publisher
/// cannot inject an arch-specific url/hash that 64-bit clients would prefer
/// over the server-computed top-level pair.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScoopArchOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bin: Option<ScoopBin>,
}

/// Architecture map limited to Scoop's recognized arch keys.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScoopArchitecture {
    #[serde(rename = "64bit", default, skip_serializing_if = "Option::is_none")]
    pub bit64: Option<ScoopArchOverride>,
    #[serde(rename = "32bit", default, skip_serializing_if = "Option::is_none")]
    pub bit32: Option<ScoopArchOverride>,
    #[serde(rename = "arm64", default, skip_serializing_if = "Option::is_none")]
    pub arm64: Option<ScoopArchOverride>,
}

/// The publish-side `manifest` part (loose: unknown members are ignored).
#[derive(Debug, Default, Deserialize)]
struct ScoopPublishManifestRaw {
    #[serde(rename = "version")]
    version: Option<String>,
    #[serde(rename = "description")]
    description: Option<String>,
    #[serde(rename = "homepage")]
    homepage: Option<String>,
    #[serde(rename = "license")]
    license: Option<String>,
    #[serde(rename = "bin")]
    bin: Option<Value>,
    #[serde(rename = "architecture")]
    architecture: Option<Value>,
}

/// Validated publish manifest; the server computes `url`/`hash`, so they are
/// intentionally absent here.
#[derive(Debug, Default)]
pub struct ScoopPublishManifest {
    version: String,
    description: Option<String>,
    homepage: Option<String>,
    license: Option<String>,
    bin_json: Option<Value>,
    architecture_json: Option<Value>,
}

/// The metadata persisted per version: the publisher manifest minus computed
/// fields, plus the blob coordinates the download route resolves against.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScoopVersionMeta {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bin: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<Value>,
    #[serde(rename = "blobDigest")]
    pub blob_digest: String,
    pub sha256: String,
    pub filename: String,
}

/// Parse stored version metadata strictly on the required coordinates
/// (`None` on any violation).
pub fn parse_scoop_version_meta(value: Option<&Value>) -> Option<ScoopVersionMeta> {
    let meta: ScoopVersionMeta = serde_json::from_value(value?.clone()).ok()?;
    let bounded = |s: &Option<String>, max: usize| s.as_ref().is_none_or(|text| text.len() <= max);
    let bin_ok = meta
        .bin
        .as_ref()
        .and_then(|value| serde_json::from_value::<ScoopBin>(value.clone()).ok())
        .is_none_or(|bin| bin.is_valid());
    let arch_ok = meta
        .architecture
        .as_ref()
        .and_then(|value| serde_json::from_value::<ScoopArchitecture>(value.clone()).ok())
        .is_some();
    if !is_valid_scoop_version(&meta.version)
        || !bounded(&meta.description, 2048)
        || !bounded(&meta.homepage, 2048)
        || !bounded(&meta.license, 512)
        || !bin_ok
        || !arch_ok
        || !is_sha256_digest(&meta.blob_digest)
        || !is_sha256_hex(&meta.sha256)
        || meta.filename.is_empty()
        || meta.filename.len() > 512
        || !is_valid_scoop_filename(&meta.filename)
    {
        return None;
    }
    Some(meta)
}

/// The artifact filenames Scoop understands; anything else is rejected.
const ARTIFACT_EXTENSIONS: [&str; 12] = [
    ".zip", ".7z", ".tar", ".tar.gz", ".tgz", ".gz", ".lzma", ".lzh", ".msi", ".exe", ".nupkg",
    ".json",
];

/// Filename schema: no separators, bounded length, known artifact extension
/// (case-insensitive like the TS regex).
pub fn is_valid_scoop_filename(filename: &str) -> bool {
    if filename.is_empty() || filename.len() > 512 {
        return false;
    }
    if filename.contains('/') || filename.contains('\\') {
        return false;
    }
    let lowered = filename.to_ascii_lowercase();
    ARTIFACT_EXTENSIONS.iter().any(|ext| lowered.ends_with(ext))
}

/// Build the `<app>.json` body Scoop consumes from stored version metadata.
pub fn build_scoop_app_manifest(meta: &ScoopVersionMeta, download_url: &str) -> Value {
    let mut manifest = serde_json::Map::new();
    manifest.insert("version".into(), Value::String(meta.version.clone()));
    if let Some(description) = &meta.description {
        manifest.insert("description".into(), Value::String(description.clone()));
    }
    if let Some(homepage) = &meta.homepage {
        manifest.insert("homepage".into(), Value::String(homepage.clone()));
    }
    if let Some(license) = &meta.license {
        manifest.insert("license".into(), Value::String(license.clone()));
    }
    // `url` + `hash` are derived at read time from the hosted blob.
    manifest.insert("url".into(), Value::String(download_url.to_string()));
    manifest.insert("hash".into(), Value::String(meta.sha256.clone()));
    if let Some(bin) = &meta.bin {
        manifest.insert("bin".into(), bin.clone());
    }
    if let Some(architecture) = &meta.architecture {
        manifest.insert("architecture".into(), architecture.clone());
    }
    Value::Object(manifest)
}

/// Persist the publisher manifest alongside the blob coordinates. `sha256` is
/// the bare hex of the stored blob digest; no `url`/`hash` are stored — those
/// are re-derived at read time.
pub fn build_scoop_version_meta(
    manifest: &ScoopPublishManifest,
    blob: (&str, &str, &str),
) -> ScoopVersionMeta {
    let (digest, sha256, filename) = blob;
    ScoopVersionMeta {
        version: manifest.version.clone(),
        description: manifest.description.clone(),
        homepage: manifest.homepage.clone(),
        license: manifest.license.clone(),
        bin: manifest.bin_json.clone(),
        architecture: manifest.architecture_json.clone(),
        blob_digest: digest.to_string(),
        sha256: sha256.to_string(),
        filename: filename.to_string(),
    }
}

// ---- publish request parsing (scoop-publish.ts) --------------------------------

struct MultipartPart {
    name: Option<String>,
    filename: Option<String>,
    data: Bytes,
}

/// Extract the `boundary=` parameter of a content type (quoted or bare).
pub fn multipart_boundary(content_type: &str) -> Option<String> {
    let idx = content_type.to_ascii_lowercase().find("boundary=")?;
    let rest = content_type[idx + "boundary=".len()..].trim_start();
    let value = if let Some(quoted) = rest.strip_prefix('"') {
        let end = quoted.find('"')?;
        &quoted[..end]
    } else {
        let end = rest.find(';').unwrap_or(rest.len());
        rest[..end].trim_end()
    };
    (!value.is_empty()).then(|| value.to_string())
}

fn find_sub(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() || from >= haystack.len() {
        return None;
    }
    haystack[from..].windows(needle.len()).position(|window| window == needle).map(|pos| pos + from)
}

fn header_field_param(headers: &str, param: &str) -> Option<String> {
    for line in headers.split("\r\n") {
        if !line[..line.len().min("content-disposition:".len())]
            .eq_ignore_ascii_case("content-disposition:")
        {
            continue;
        }
        let needle = format!("{param}=\"");
        let lowered = line.to_ascii_lowercase();
        if let Some(rel) = lowered.find(&needle) {
            let value_start = rel + needle.len();
            if let Some(end_rel) = line[value_start..].find('"') {
                return Some(line[value_start..value_start + end_rel].to_string());
            }
        }
    }
    None
}

fn parse_part_headers(chunk: &[u8]) -> Option<(Option<String>, Option<String>, usize)> {
    let header_end = find_sub(chunk, b"\r\n\r\n", 0)?;
    let headers = String::from_utf8_lossy(&chunk[..header_end]).to_string();
    let name = header_field_param(&headers, "name");
    let filename = header_field_param(&headers, "filename");
    Some((name, filename, header_end + 4))
}

/// Split a multipart/form-data body into its named parts. Mirrors the TS
/// scanner: strict CRLF framing, parts terminated by the next
/// `\r\n--boundary`, scanning stops at anomalies or the closing delimiter.
fn parse_multipart_parts(boundary: &str, body: &[u8]) -> Vec<MultipartPart> {
    let marker = format!("--{boundary}");
    let delimiter = format!("\r\n{marker}");
    let mb = marker.as_bytes();
    let db = delimiter.as_bytes();
    let mut parts = Vec::new();
    let mut cursor = match find_sub(body, mb, 0) {
        Some(pos) => pos + mb.len(),
        None => return parts,
    };
    loop {
        // A trailing `--` marks the closing boundary.
        if body.get(cursor..cursor + 2) == Some(b"--") {
            break;
        }
        if find_sub(body, b"\r\n", cursor) != Some(cursor) {
            break;
        }
        cursor += 2;
        let Some((name, filename, data_start)) = parse_part_headers(&body[cursor..]) else {
            break;
        };
        let absolute_data_start = cursor + data_start;
        let Some(next) = find_sub(body, db, absolute_data_start) else {
            break;
        };
        parts.push(MultipartPart {
            name,
            filename,
            data: Bytes::copy_from_slice(&body[absolute_data_start..next]),
        });
        // Skip past the CRLF-prefixed delimiter; db already contains both.
        cursor = next + db.len();
    }
    parts
}

struct ScoopPublishPlan {
    manifest: ScoopPublishManifest,
    artifact: Bytes,
    filename: String,
}

fn scoop_publish_error(message: &'static str) -> RegistryError {
    RegistryError::new(StatusCode::BAD_REQUEST, RegistryErrorCode::ManifestInvalid, message)
}

/// Validate the loose manifest schema: `version` required, optional bounded
/// descriptive fields, `bin` shape-checked, strict architecture map.
fn validate_publish_manifest_raw(
    raw: ScoopPublishManifestRaw,
) -> Result<ScoopPublishManifest, RegistryError> {
    let invalid = || {
        RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::ManifestInvalid,
            "invalid Scoop manifest",
        )
    };
    let version = raw.version.unwrap_or_default();
    if !is_valid_scoop_version(&version) {
        return Err(invalid());
    }
    let bounded = |s: &Option<String>, max: usize| s.as_ref().is_none_or(|t| t.len() <= max);
    if !bounded(&raw.description, 2048)
        || !bounded(&raw.homepage, 2048)
        || !bounded(&raw.license, 512)
    {
        return Err(invalid());
    }
    let bin_json = match raw.bin {
        Some(value) => {
            let bin: ScoopBin = serde_json::from_value(value).map_err(|_| invalid())?;
            if !bin.is_valid() {
                return Err(invalid());
            }
            serde_json::to_value(&bin).ok()
        }
        None => None,
    };
    let architecture_json = match raw.architecture {
        Some(value) => {
            let architecture: ScoopArchitecture =
                serde_json::from_value(value).map_err(|_| invalid())?;
            serde_json::to_value(&architecture).ok()
        }
        None => None,
    };
    Ok(ScoopPublishManifest {
        version,
        description: raw.description.filter(|s| !s.is_empty()),
        homepage: raw.homepage.filter(|s| !s.is_empty()),
        license: raw.license.filter(|s| !s.is_empty()),
        bin_json,
        architecture_json,
    })
}

/// Parse the `<app>` publish: multipart/form-data with a `manifest` (JSON)
/// part and an `artifact` (blob) part. Name comes from the URL path.
fn parse_scoop_publish_body(
    app_name: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> Result<ScoopPublishPlan, RegistryError> {
    // A multipart boundary is REQUIRED in the content type.
    let boundary = content_type
        .filter(|ct| ct.len() <= 512)
        .and_then(multipart_boundary)
        .ok_or_else(|| scoop_publish_error("expected multipart/form-data body"))?;

    let parts = parse_multipart_parts(&boundary, body);

    let manifest_part = parts.iter().find(|part| part.name.as_deref() == Some("manifest"));
    let raw_manifest = manifest_part.map(|part| String::from_utf8_lossy(&part.data).to_string());
    let Some(raw_manifest) = raw_manifest else {
        return Err(scoop_publish_error("missing 'manifest' part"));
    };
    let artifact_part = parts.iter().find(|part| part.name.as_deref() == Some("artifact"));
    let Some(artifact) = artifact_part else {
        return Err(scoop_publish_error("missing 'artifact' part"));
    };

    let manifest_json: Value = serde_json::from_str(&raw_manifest)
        .map_err(|_| scoop_publish_error("'manifest' part is not valid JSON"))?;
    let raw: ScoopPublishManifestRaw = serde_json::from_value(manifest_json)
        .map_err(|_| scoop_publish_error("invalid Scoop manifest"))?;
    let manifest = validate_publish_manifest_raw(raw)?;

    // Prefer the uploaded filename; fall back to a deterministic name.
    let raw_filename = match artifact.filename.as_deref() {
        Some(name) if !name.is_empty() => name.to_string(),
        _ => format!("{app_name}-{}.zip", manifest.version),
    };
    if !is_valid_scoop_filename(&raw_filename) {
        return Err(RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::NameInvalid,
            "invalid artifact filename",
        ));
    }

    Ok(ScoopPublishPlan { manifest, artifact: artifact.data.clone(), filename: raw_filename })
}

// ---- publish lifecycle (scoop-publish-lifecycle.ts) -----------------------------

/// Stable blob-ref scope for a published Scoop artifact.
pub fn scoop_blob_scope(app: &str, version: &str, filename: &str) -> String {
    format!("{app}@{version}/{filename}")
}

fn json_response(status: StatusCode, body: &Value) -> RegistryResponse {
    let mut res = RegistryResponse::new(Body::from(serde_json::to_vec(body).unwrap_or_default()));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, HeaderValue::from_static(JSON_CONTENT_TYPE));
    res
}

/// Handle `PUT /<app>` (HOOTIFACTORY EXTENSION): store the artifact immutably
/// and commit its derived metadata via the shared immutable-version flow.
#[expect(
    clippy::too_many_lines,
    reason = "linear publish transaction keeps protocol ordering auditable"
)]
async fn handle_scoop_publish(
    app: &str,
    content_type: Option<&str>,
    body: Bytes,
    ctx: &RequestCtx,
) -> Result<RegistryResponse, RegistryError> {
    let plan = match parse_scoop_publish_body(app, content_type, &body) {
        Ok(plan) => plan,
        Err(err) => {
            return Ok(json_response(err.status, &serde_json::json!({ "error": err.message })));
        }
    };
    let version = plan.manifest.version.clone();
    let scope = scoop_blob_scope(app, &version, &plan.filename);

    // Owned clones captured by the publish closures (the plan stays intact).
    let meta_version = plan.manifest.version.clone();
    let meta_description = plan.manifest.description.clone();
    let meta_homepage = plan.manifest.homepage.clone();
    let meta_license = plan.manifest.license.clone();
    let meta_bin = plan.manifest.bin_json.clone();
    let meta_architecture = plan.manifest.architecture_json.clone();
    let filename_for_meta = plan.filename.clone();

    let conflict_data = ctx.data.clone();
    let conflict_version = version.clone();

    let success_app = app.to_string();
    let success_version = version.clone();
    let asset_scope = scope.clone();
    let asset_filename = plan.filename.clone();
    let asset_app = app.to_string();
    let asset_version = version.clone();

    publish_immutable_version_blob_response(
        ctx,
        PublishImmutableVersionBlobInput {
            package: NewPackageRef { name: app.to_string(), namespace: None },
            version: version.clone(),
            blob: StoreBlobWithRefInput {
                data: plan.artifact.clone(),
                media_type: Some(OCTET_STREAM.into()),
                kind: SCOOP_ARTIFACT_KIND.into(),
                scope: scope.clone(),
                asset: None,
            },
            kind: SCOOP_ARTIFACT_KIND.into(),
            scope,
            metadata_fn: Arc::new(move |stored: &registry::StoredBlob| {
                let manifest_view = ScoopPublishManifest {
                    version: meta_version.clone(),
                    description: meta_description.clone(),
                    homepage: meta_homepage.clone(),
                    license: meta_license.clone(),
                    bin_json: meta_bin.clone(),
                    architecture_json: meta_architecture.clone(),
                };
                let sha_hex =
                    stored.digest.strip_prefix("sha256:").unwrap_or(&stored.digest).to_string();
                serde_json::to_value(build_scoop_version_meta(
                    &manifest_view,
                    (&stored.digest, &sha_hex, &filename_for_meta),
                ))
                .unwrap_or(Value::Null)
            }),
            size_bytes: plan.artifact.len() as i64,
            scan: ScanTag {
                name: Some(app.to_string()),
                version: Some(version.clone()),
                media_type: Some(OCTET_STREAM.into()),
            },
            asset_fn: Some(Arc::new(move |stored: &registry::StoredBlob| {
                let sha_hex =
                    stored.digest.strip_prefix("sha256:").unwrap_or(&stored.digest).to_string();
                Some(registry::AssetWriteInput {
                    role: SCOOP_ARTIFACT_KIND.into(),
                    package: None,
                    scope: Some(asset_scope.clone()),
                    path: Some(asset_filename.clone()),
                    media_type: Some(OCTET_STREAM.into()),
                    size_bytes: None,
                    metadata: Some(serde_json::json!({
                        "app": asset_app,
                        "version": asset_version,
                        "sha256": sha_hex,
                    })),
                })
            })),
            // Scoop artifacts are immutable: a re-publish conflicts.
            version_conflict: Some(Arc::new(move |pkg: &PackageRow| {
                let data = conflict_data.clone();
                let package = PackageHandle::from(pkg);
                let version = conflict_version.clone();
                Box::pin(
                    async move { data.version_exists(&package, &version).await.unwrap_or(false) },
                )
            })),
        },
        Some(Arc::new(move |_success: &registry::PublishSuccess| {
            let app = success_app.clone();
            let version = success_version.clone();
            Box::pin(async move {
                json_response(
                    StatusCode::CREATED,
                    &serde_json::json!({ "ok": true, "app": app, "version": version }),
                )
            })
        })),
        Some(Arc::new(|_pkg: &PackageRow| {
            Box::pin(async {
                json_response(
                    StatusCode::CONFLICT,
                    &serde_json::json!({ "error": "version already exists" }),
                )
            })
        })),
    )
    .await
}

// ---- index cache -----------------------------------------------------------------

/// Process-wide per-repo index cache + invalidation generations (TS keeps both
/// maps on adapter state): repo id → rendered body + etag, and a generation
/// bumped on publish so in-flight builds skip caching stale snapshots.
struct IndexCacheState {
    entries: HashMap<String, (String, String)>,
    generations: HashMap<String, u64>,
    order: Vec<String>,
}

static INDEX_CACHE: OnceLock<Mutex<IndexCacheState>> = OnceLock::new();

fn index_cache() -> &'static Mutex<IndexCacheState> {
    INDEX_CACHE.get_or_init(|| {
        Mutex::new(IndexCacheState {
            entries: HashMap::new(),
            generations: HashMap::new(),
            order: Vec::new(),
        })
    })
}

fn cached_index(repo_id: &str) -> Option<(String, String)> {
    let cache = index_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    cache.entries.get(repo_id).cloned()
}

fn index_generation(repo_id: &str) -> u64 {
    let cache = index_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    cache.generations.get(repo_id).copied().unwrap_or(0)
}

fn remember_index(repo_id: String, generation: u64, body: String, etag: String) {
    let mut cache = index_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if cache.generations.get(&repo_id).copied().unwrap_or(0) != generation {
        return;
    }
    if !cache.entries.contains_key(&repo_id) {
        cache.order.push(repo_id.clone());
    }
    cache.entries.insert(repo_id, (body, etag));
    while cache.order.len() > INDEX_CACHE_MAX_ENTRIES {
        let oldest = cache.order.remove(0);
        cache.entries.remove(&oldest);
    }
}

fn clear_index_cache(repo_id: &str) {
    let mut cache = index_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    cache.entries.remove(repo_id);
    cache.order.retain(|key| key != repo_id);
    *cache.generations.entry(repo_id.to_string()).or_insert(0) += 1;
}

// ---- plugin --------------------------------------------------------------------

/// The Scoop bucket adapter.
#[derive(Debug)]
pub struct ScoopAdapter;

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    id: "scoop",
    display_name: "Scoop",
    mount_segment: "scoop",
    aliases: &[],
    capabilities: Capabilities::from_overrides(false, false, false, true),
    accepts_registry_bearer_token: false,
    api_key_headers: &[],
    error_response_kind: ErrorResponseKind::SingleError,
    // The TS module declares compressible HANDLERS only; the SDK defaults the
    // compressible content-type list to none.
    compressible_content_types: &[],
};

/// App name a route param addresses, stripping the `.json` suffix on manifest
/// reads; `None` when absent or not a valid app name.
fn scoop_app_name(app: Option<&str>, handler_id: &str) -> Option<String> {
    let app = app?;
    let stripped = if handler_id == "manifest" && app.to_lowercase().ends_with(".json") {
        &app[..app.len() - ".json".len()]
    } else {
        app
    };
    is_valid_scoop_app_name(stripped).then(|| stripped.to_string())
}

fn require_app_name(raw: &str) -> Result<String, RegistryError> {
    if !is_valid_scoop_app_name(raw.trim()) {
        return Err(RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::NameInvalid,
            "invalid Scoop app name",
        ));
    }
    Ok(raw.trim().to_string())
}

fn require_scoop_version(raw: &str) -> Result<String, RegistryError> {
    if !is_valid_scoop_version(raw.trim()) {
        return Err(RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::ManifestInvalid,
            "invalid Scoop version",
        ));
    }
    Ok(raw.trim().to_string())
}

fn require_filename(raw: &str) -> Result<String, RegistryError> {
    if !is_valid_scoop_filename(raw) {
        return Err(RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::NameInvalid,
            "invalid artifact filename",
        ));
    }
    Ok(raw.to_string())
}

fn not_found_error() -> RegistryError {
    Errors::not_found(None)
}

impl ScoopAdapter {
    /// Latest live version's stored metadata (versions ordered newest-first).
    async fn latest_meta(
        &self,
        ctx: &RequestCtx,
        pkg: &PackageHandle,
    ) -> Result<Option<ScoopVersionMeta>, RegistryError> {
        let rows = ctx
            .data
            .list_live_versions(
                pkg,
                ListVersionsOpts { order_created_desc: true, ..ListVersionsOpts::default() },
            )
            .await?;
        for row in &rows {
            if let Some(meta) = parse_scoop_version_meta(Some(&row.metadata)) {
                return Ok(Some(meta));
            }
        }
        Ok(None)
    }

    /// `GET /index.json` — `{<app>: {version}}` over live packages, sorted by
    /// codepoint so the ETag is byte-stable across hosts/locales.
    async fn index(
        &self,
        req_headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        if let Some((body, etag)) = cached_index(&ctx.repo.id) {
            return Ok(response_with_etag(
                req_headers,
                Bytes::from(body),
                &[("content-type", JSON_CONTENT_TYPE)],
                &etag,
            ));
        }

        let generation = index_generation(&ctx.repo.id);
        let names = ctx.data.list_package_names(&ctx.repo.id, None, None, 0).await?;
        let mut sorted: Vec<String> = names.into_iter().map(|row| row.name).collect();
        sorted.sort();
        let mut index = BTreeMap::new();
        for name in sorted {
            let Some(pkg) =
                ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &name).await?
            else {
                continue;
            };
            if let Some(latest) = self.latest_meta(ctx, &PackageHandle::from(&pkg)).await? {
                index.insert(name.clone(), serde_json::json!({ "version": latest.version }));
            }
        }
        let body = serde_json::to_string(&index).unwrap_or_else(|_| "null".into());
        let etag = text_etag(&body);
        remember_index(ctx.repo.id.clone(), generation, body.clone(), etag.clone());
        Ok(response_with_etag(
            req_headers,
            Bytes::from(body),
            &[("content-type", JSON_CONTENT_TYPE)],
            &etag,
        ))
    }

    /// `GET /<app>.json` — the app manifest assembled from the latest live
    /// version with a hosted download URL + computed hash.
    async fn manifest(
        &self,
        app_raw: &str,
        req_headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        if !app_raw.to_lowercase().ends_with(".json") {
            return Err(not_found_error());
        }
        let app = require_app_name(&app_raw[..app_raw.len() - ".json".len()])?;
        let pkg = ctx
            .data
            .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &app)
            .await?
            .ok_or_else(not_found_error)?;
        let meta =
            self.latest_meta(ctx, &PackageHandle::from(&pkg)).await?.ok_or_else(not_found_error)?;
        let encode = |part: &str| utf8_percent_encode(part, URI_COMPONENT_ENCODE).to_string();
        let download_url = format!(
            "{}/{}/download/{}/{}/{}",
            ctx.base_url,
            ctx.repo.mount_path,
            encode(&app),
            encode(&meta.version),
            encode(&meta.filename),
        );
        Ok(json_response_with_etag(req_headers, &build_scoop_app_manifest(&meta, &download_url)))
    }

    /// `GET /download/<app>/<version>/<filename>` — serve the hosted blob.
    async fn download(
        &self,
        app: &str,
        version: &str,
        filename: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let pkg = ctx
            .data
            .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, app)
            .await?
            .ok_or_else(not_found_error)?;
        let row = ctx
            .data
            .find_live_version(&PackageHandle::from(&pkg), version)
            .await?
            .ok_or_else(not_found_error)?;
        let meta = parse_scoop_version_meta(Some(&row.metadata));
        // The requested filename must match the canonical artifact this
        // version stored.
        if meta.as_ref().map(|m| m.filename.as_str()) != Some(filename) {
            return Err(not_found_error());
        }
        let Some(meta) = meta else {
            return Err(not_found_error());
        };
        serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest: meta.blob_digest,
                kind: SCOOP_ARTIFACT_KIND.into(),
                scope: scoop_blob_scope(app, version, filename),
                content_type: OCTET_STREAM.into(),
                download_filename: None,
                extra_headers: vec![],
                blocked: Some({
                    let mut res = RegistryResponse::new(Body::from("blocked by scan policy"));
                    *res.status_mut() = StatusCode::FORBIDDEN;
                    res.headers_mut().insert(
                        http::header::CONTENT_TYPE,
                        HeaderValue::from_static("text/plain; charset=utf-8"),
                    );
                    res
                }),
                req_headers: None,
                etag: None,
                missing: None,
            },
        )
        .await
    }

    async fn dispatch(
        &self,
        m: RouteMatch,
        req: RegistryRequest,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        match m.entry.handler_id {
            "index" => {
                let headers = req.headers().clone();
                self.index(&headers, ctx).await
            }
            "manifest" => {
                let headers = req.headers().clone();
                self.manifest(m.param("app").unwrap_or_default(), &headers, ctx).await
            }
            "download" => {
                let app = require_app_name(m.param("app").unwrap_or_default())?;
                let version = require_scoop_version(m.param("version").unwrap_or_default())?;
                let filename = require_filename(m.param("filename").unwrap_or_default())?;
                self.download(&app, &version, &filename, ctx).await
            }
            "publish" => {
                let app = require_app_name(m.param("app").unwrap_or_default())?;
                let content_type = req
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let (_, body) = req.into_parts();
                match axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await {
                    Ok(bytes) => {
                        let response =
                            handle_scoop_publish(&app, content_type.as_deref(), bytes, ctx).await?;
                        // A successful publish invalidates the cached index.
                        if response.status() == StatusCode::CREATED {
                            clear_index_cache(&ctx.repo.id);
                        }
                        Ok(response)
                    }
                    // The bounded read crossed maxUploadBytes.
                    Err(_) => Ok(json_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        &serde_json::json!({ "error": "payload too large" }),
                    )),
                }
            }
            other => {
                tracing::warn!(handler = other, "scoop: unknown handler");
                Err(not_found_error())
            }
        }
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for ScoopAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        // `/index.json` is a literal segment declared before `/:app` so it
        // cannot be shadowed by the app-manifest route (routes try in order).
        vec![
            RouteEntry::new(http::Method::GET, "/index.json", "index"),
            RouteEntry::new(http::Method::GET, "/download/:app/:version/:filename", "download"),
            RouteEntry::new(http::Method::GET, "/:app", "manifest"),
            RouteEntry::new(http::Method::PUT, "/:app", "publish"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // Normalizers resolve None on malformed names (falling through to the
        // bare permission); strict rejection happens in-handler so the errors
        // render through the module envelope exactly as TS threw them there.
        let handler_id = m.entry.handler_id;
        let resolver = by_params(vec![
            artifact_rule(ArtifactRuleOptions {
                param: "filename",
                base: ArtifactParamOptions {
                    normalize: Some(Arc::new(move |filename: &str, input: &PermissionInput| {
                        let app = scoop_app_name(input.param("app"), handler_id)?;
                        input
                            .param("version")
                            .filter(|v| !v.is_empty())
                            .map(|version| scoop_blob_scope(&app, version, filename))
                    })),
                    package_name: Some(Arc::new(move |input: &PermissionInput| {
                        scoop_app_name(input.param("app"), handler_id)
                    })),
                    ..ArtifactParamOptions::default()
                },
            }),
            package_rule(PackageRuleOptions {
                param: "app",
                base: PackageParamOptions {
                    normalize: Some(Arc::new(move |app: &str, _: &PermissionInput| {
                        scoop_app_name(Some(app), handler_id)
                    })),
                    ..PackageParamOptions::default()
                },
            }),
        ]);
        Ok(resolver.resolve_action(method, m))
    }

    fn auth_challenge(&self, _perm: &Permission, _ctx: &RequestCtx) -> Option<AuthChallenge> {
        Some(basic_auth_challenge())
    }

    async fn handle(
        &self,
        m: RouteMatch,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let result: Result<RegistryResponse, RegistryError> = self.dispatch(m, req, &ctx).await;
        match result {
            Ok(res) => res,
            Err(err) => {
                registry::registry_error_to_module_response(ErrorResponseKind::SingleError, &err)
            }
        }
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        // Referenced digests: each version pins its artifact blob via the
        // `blobDigest` metadata path.
        Some(ScanProvider {
            referenced_digests: Some(Arc::new(|metadata: &Value| {
                metadata
                    .get("blobDigest")
                    .and_then(Value::as_str)
                    .map(|d| vec![d.to_string()])
                    .unwrap_or_default()
            })),
            ..ScanProvider::default()
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    const DIGEST: &str =
        concat!("sha256:", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    const HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn stored_meta() -> ScoopVersionMeta {
        ScoopVersionMeta {
            version: "1.2.3".into(),
            description: Some("demo app".into()),
            homepage: None,
            license: None,
            bin: Some(Value::String("demo.exe".into())),
            architecture: None,
            blob_digest: DIGEST.into(),
            sha256: HEX.into(),
            filename: "demo-1.2.3.zip".into(),
        }
    }

    #[test]
    fn app_names_accept_the_documented_charset_only() {
        assert!(is_valid_scoop_app_name("7zip"));
        assert!(is_valid_scoop_app_name("my.app_name-1"));
        assert!(!is_valid_scoop_app_name("bad/name"));
        assert!(!is_valid_scoop_app_name("../escape"));
        assert!(!is_valid_scoop_app_name("bad name"));
        assert!(!is_valid_scoop_app_name(""));
    }

    #[test]
    fn versions_are_permissive_but_reject_pathy_shapes() {
        assert!(is_valid_scoop_version("1.2.3"));
        assert!(is_valid_scoop_version("2024.01-beta+build"));
        assert!(is_valid_scoop_version("v1.0"));
        assert!(!is_valid_scoop_version("1/2"));
        assert!(!is_valid_scoop_version("1 2"));
        assert!(!is_valid_scoop_version(""));
    }

    #[test]
    fn filenames_reject_traversal_and_unknown_extensions() {
        assert!(is_valid_scoop_filename("app-1.2.3.zip"));
        assert!(is_valid_scoop_filename("app.exe"));
        assert!(is_valid_scoop_filename("app.TAR.GZ")); // case-insensitive
        assert!(!is_valid_scoop_filename("sub/app.zip"));
        assert!(!is_valid_scoop_filename("..\\app.zip"));
        assert!(!is_valid_scoop_filename("app.txt"));
    }

    #[test]
    fn publish_manifest_requires_a_version_and_accepts_arch_overrides() {
        let ok = validate_publish_manifest_raw(manifest_raw(serde_json::json!({
            "version": "1.0.0",
            "description": "demo",
            "bin": "demo.exe",
            "architecture": { "64bit": { "bin": ["demo.exe"] } },
        })));
        assert!(ok.is_ok());
        assert!(validate_publish_manifest_raw(manifest_raw(serde_json::json!({}))).is_err());
    }

    fn manifest_raw(json: Value) -> ScoopPublishManifestRaw {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn arch_level_url_hash_and_unknown_keys_cannot_bypass_integrity() {
        // Arch-level url/hash would let a publisher point 64-bit clients at an
        // attacker download bypassing the hosted blob — strict objects reject it.
        let injected = manifest_raw(serde_json::json!({
            "version": "1.0.0",
            "architecture": {
                "64bit": {
                    "bin": "x.exe",
                    "url": "https://evil.example/malware.zip",
                    "hash": DIGEST,
                },
            },
        }));
        assert!(validate_publish_manifest_raw(injected).is_err());
        // Other dangerous arch keys are likewise rejected.
        for key in ["autoupdate", "installer", "persist", "shortcuts"] {
            let probe = manifest_raw(serde_json::json!({
                "version": "1.0.0",
                "architecture": { "64bit": { key: { "foo": "bar" } } },
            }));
            assert!(validate_publish_manifest_raw(probe).is_err(), "{key}");
        }
        // Unknown ARCH keys are rejected too (only recognized arches survive).
        let unknown_arch = manifest_raw(serde_json::json!({
            "version": "1.0.0",
            "architecture": { "ia64": { "bin": "x.exe" } },
        }));
        assert!(validate_publish_manifest_raw(unknown_arch).is_err());
    }

    #[test]
    fn version_meta_and_app_manifest_round_trip_computed_url_hash() {
        let parsed = validate_publish_manifest_raw(manifest_raw(serde_json::json!({
            "version": "1.2.3",
            "description": "demo app",
            "homepage": "https://example.test",
            "license": "MIT",
            "bin": "demo.exe",
            "architecture": { "64bit": { "bin": ["demo.exe"] } },
        })))
        .unwrap();
        let meta = build_scoop_version_meta(&parsed, (DIGEST, HEX, "demo-1.2.3.zip"));
        assert_eq!(meta.blob_digest, DIGEST);
        assert_eq!(meta.sha256, HEX);
        assert_eq!(meta.filename, "demo-1.2.3.zip");

        let round = parse_scoop_version_meta(Some(&serde_json::to_value(&meta).unwrap()))
            .expect("round-trips");
        let manifest = build_scoop_app_manifest(
            &round,
            "https://reg.test/scoop/private/download/demo/1.2.3/demo-1.2.3.zip",
        );
        assert_eq!(
            manifest,
            serde_json::json!({
                "version": "1.2.3",
                "description": "demo app",
                "homepage": "https://example.test",
                "license": "MIT",
                "bin": "demo.exe",
                "architecture": { "64bit": { "bin": ["demo.exe"] } },
                "url": "https://reg.test/scoop/private/download/demo/1.2.3/demo-1.2.3.zip",
                "hash": HEX,
            })
        );

        // Stored metadata never carries url/hash — those derive at read time.
        let text = serde_json::to_string(&meta).unwrap();
        assert!(!text.contains("\"url\""));
        assert!(!text.contains("\"hash\""));
    }

    #[test]
    fn version_meta_rejects_malformed_coordinates() {
        assert!(parse_scoop_version_meta(None).is_none());
        assert!(
            parse_scoop_version_meta(Some(&serde_json::json!({ "version": "1.0.0" }))).is_none()
        );
        assert!(
            parse_scoop_version_meta(Some(&serde_json::json!({
                "version": "1.0.0",
                "blobDigest": "nope",
                "sha256": HEX,
                "filename": "a.zip",
            })))
            .is_none()
        );
    }

    #[test]
    fn boundary_extraction_handles_quoted_and_bare_values() {
        assert_eq!(
            multipart_boundary("multipart/form-data; boundary=abc123"),
            Some("abc123".to_string())
        );
        assert_eq!(
            multipart_boundary("multipart/form-data; boundary=\"quoted-b\""),
            Some("quoted-b".to_string())
        );
        assert_eq!(multipart_boundary("application/json"), None);
    }

    fn build_multipart_body(boundary: &str, fields: &[(&str, Option<&str>, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, filename, data) in fields {
            let disposition = match filename {
                Some(filename) => format!(
                    "Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\n\r\n"
                ),
                None => format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n"),
            };
            out.extend_from_slice(format!("--{boundary}\r\n{disposition}").as_bytes());
            out.extend_from_slice(data);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        out
    }

    #[test]
    fn multipart_scan_splits_named_parts_with_filenames() {
        let body = build_multipart_body(
            "BOUND",
            &[
                ("manifest", None, b"{\"version\":\"1.0.0\"}" as &[u8]),
                ("artifact", Some("demo-1.0.0.zip"), &[1, 2, 3, 4]),
            ],
        );
        let parts = parse_multipart_parts("BOUND", &body);
        let names: Vec<Option<&str>> = parts.iter().map(|part| part.name.as_deref()).collect();
        assert_eq!(names, vec![Some("manifest"), Some("artifact")]);
        assert_eq!(parts[1].filename.as_deref(), Some("demo-1.0.0.zip"));
        assert_eq!(parts[1].data.as_ref(), &[1, 2, 3, 4]);
        assert_eq!(std::str::from_utf8(&parts[0].data).unwrap(), "{\"version\":\"1.0.0\"}");
    }

    #[test]
    fn publish_plan_prefers_upload_filenames_and_falls_back_deterministically() {
        let content_type = "multipart/form-data; boundary=BOUND";
        let manifest =
            serde_json::json!({ "version": "1.2.3", "description": "demo app", "bin": "demo.exe" });

        let body = build_multipart_body(
            "BOUND",
            &[
                ("manifest", None, serde_json::to_vec(&manifest).unwrap().as_slice()),
                ("artifact", Some("demo-1.2.3.zip"), &[1, 2, 3, 4]),
            ],
        );
        let plan = parse_scoop_publish_body("demo", Some(content_type), &body).expect("parses");
        assert_eq!(plan.filename, "demo-1.2.3.zip");
        assert_eq!(plan.artifact.as_ref(), &[1, 2, 3, 4]);
        assert_eq!(plan.manifest.description.as_deref(), Some("demo app"));

        // No uploaded filename → deterministic app-version-derived name.
        let body = build_multipart_body(
            "BOUND",
            &[
                ("manifest", None, serde_json::to_vec(&manifest).unwrap().as_slice()),
                ("artifact", Some(""), &[9]),
            ],
        );
        let plan = parse_scoop_publish_body("demo", Some(content_type), &body).expect("parses");
        assert_eq!(plan.filename, "demo-1.2.3.zip");
    }

    #[test]
    fn publish_body_rejects_each_broken_shape_with_ts_messages() {
        let content_type = "multipart/form-data; boundary=BOUND";
        let manifest_bytes = serde_json::json!({ "version": "1.2.3" }).to_string();

        let err = parse_scoop_publish_body("demo", Some("application/json"), b"{}").err().unwrap();
        assert_eq!(err.message, "expected multipart/form-data body");

        let missing_artifact =
            build_multipart_body("BOUND", &[("manifest", None, manifest_bytes.as_bytes())]);
        let err =
            parse_scoop_publish_body("demo", Some(content_type), &missing_artifact).err().unwrap();
        assert_eq!(err.message, "missing 'artifact' part");

        let bad_json = build_multipart_body(
            "BOUND",
            &[("manifest", None, b"{oops" as &[u8]), ("artifact", Some("a.zip"), &[1])],
        );
        let err = parse_scoop_publish_body("demo", Some(content_type), &bad_json).err().unwrap();
        assert_eq!(err.message, "'manifest' part is not valid JSON");

        let bad_ext = build_multipart_body(
            "BOUND",
            &[("manifest", None, manifest_bytes.as_bytes()), ("artifact", Some("a.txt"), &[1])],
        );
        let err = parse_scoop_publish_body("demo", Some(content_type), &bad_ext).err().unwrap();
        assert_eq!(err.code, RegistryErrorCode::NameInvalid);
        assert_eq!(err.message, "invalid artifact filename");
    }

    #[test]
    fn blob_scope_composes_app_at_version_over_filename() {
        assert_eq!(
            scoop_blob_scope("demo", "1.2.3", "demo-1.2.3.zip"),
            "demo@1.2.3/demo-1.2.3.zip"
        );
    }

    #[test]
    fn app_route_names_strip_json_suffix_only_on_manifest_reads() {
        assert_eq!(scoop_app_name(Some("demo.json"), "manifest"), Some("demo".to_string()));
        assert_eq!(scoop_app_name(Some("demo.json"), "download"), Some("demo.json".to_string()));
        assert_eq!(scoop_app_name(Some("demo"), "download"), Some("demo".to_string()));
        assert_eq!(scoop_app_name(Some("bad name.json"), "manifest"), None);
        assert_eq!(scoop_app_name(None, "manifest"), None);
    }

    #[test]
    fn param_guards_reject_with_ts_codes_and_messages() {
        assert_eq!(
            require_app_name("bad name").err().map(|e| e.code),
            Some(RegistryErrorCode::NameInvalid)
        );
        assert_eq!(
            require_scoop_version("1/2").err().map(|e| e.code),
            Some(RegistryErrorCode::ManifestInvalid)
        );
        assert_eq!(
            require_filename("a.txt").err().map(|e| e.code),
            Some(RegistryErrorCode::NameInvalid)
        );
        assert!(require_app_name("demo").is_ok());
    }

    #[test]
    fn index_cache_evicts_past_capacity_and_survives_generations() {
        clear_index_cache("gen-repo");
        for n in 0..(INDEX_CACHE_MAX_ENTRIES + 5) {
            remember_index(format!("cache-{n}"), 0, format!("body{n}"), format!("etag{n}"));
        }
        assert!(cached_index("cache-0").is_none());
        assert!(cached_index(&format!("cache-{}", INDEX_CACHE_MAX_ENTRIES)).is_some());

        // A generation bump makes stale writes invisible…
        clear_index_cache("gen-repo");
        remember_index(
            "gen-repo".into(),
            index_generation("gen-repo"),
            "fresh".into(),
            "\"a\"".into(),
        );
        assert_eq!(cached_index("gen-repo"), Some(("fresh".to_string(), "\"a\"".to_string())));
        clear_index_cache("gen-repo");
        remember_index(
            "gen-repo".into(),
            index_generation("gen-repo") - 1,
            "stale".into(),
            "\"b\"".into(),
        );
        assert_ne!(cached_index("gen-repo").map(|(body, _)| body), Some("stale".to_string()));

        for n in 0..(INDEX_CACHE_MAX_ENTRIES + 5) {
            clear_index_cache(&format!("cache-{n}"));
        }
        clear_index_cache("gen-repo");
    }

    #[test]
    fn route_table_order_puts_index_before_the_app_catch_all() {
        let adapter = ScoopAdapter;
        let routes: Vec<(String, String, String)> = adapter
            .routes()
            .into_iter()
            .map(|entry| {
                (entry.method.to_string(), entry.pattern.to_string(), entry.handler_id.to_string())
            })
            .collect();
        assert_eq!(
            routes,
            vec![
                ("GET".into(), "/index.json".into(), "index".into()),
                ("GET".into(), "/download/:app/:version/:filename".into(), "download".into()),
                ("GET".into(), "/:app".into(), "manifest".into()),
                ("PUT".into(), "/:app".into(), "publish".into()),
            ]
        );
        assert_eq!(adapter.descriptor().id, "scoop");
        assert_eq!(adapter.descriptor().display_name, "Scoop");
        assert_eq!(adapter.descriptor().mount_segment, "scoop");
        assert!(adapter.descriptor().aliases.is_empty());
        assert!(adapter.descriptor().capabilities.virtualizable);
        assert!(!adapter.descriptor().capabilities.proxyable);
        assert_eq!(adapter.descriptor().error_response_kind, ErrorResponseKind::SingleError);
        assert!(adapter.descriptor().compressible_content_types.is_empty());
    }

    #[test]
    fn scan_referenced_digests_surface_the_stored_blob_digest() {
        let provider = ScoopAdapter.scan_provider().expect("scan provider");
        let digests = (provider.referenced_digests.as_ref().unwrap())(
            &serde_json::to_value(stored_meta()).unwrap(),
        );
        assert_eq!(digests, vec![DIGEST.to_string()]);
        // Metadata without a blob digest references nothing.
        assert!(
            (provider.referenced_digests.as_ref().unwrap())(&serde_json::json!({
                "version": "1.0.0",
            }))
            .is_empty()
        );
    }
}
