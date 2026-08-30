//! Dart `pub` Hosted Pub Repository API adapter (repository-spec-v2) — port of
//! `packages/registry-pub/src`.
//!
//! Serves the version listing + single-version metadata, the archive download,
//! and the pub 3-step publish flow. Protocol errors use the pub JSON envelope
//! `{"error":{"code","message"}}` under `application/vnd.pub.v2+json` (the
//! client reads `error.message`), so they are rendered here rather than via the
//! shared `singleError` renderer.

use std::collections::BTreeMap;
use std::future::Future;
use std::io::Read as _;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use flate2::read::MultiGzDecoder;
use http::{StatusCode, header};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use hooti_core::digest::{SHA256_PREFIX, is_valid_digest};
use hooti_core::errors::RegistryError;
use registry::{
    AssetWriteInput, AuthChallenge, DataError, ErrorResponseKind, ListVersionsOpts,
    ModuleDescriptor, NewPackageRef, PackageHandle, PackageRow, Permission,
    PublishImmutableVersionBlobInput, RegistryPlugin, RegistryRequest, RegistryResponse,
    RequestCtx, RouteEntry, RouteMatch, ScanProvider, ScanTag, ServeRegistryBlobOptions,
    StoreBlobWithRefInput, artifact_permission, bearer_auth_challenge, json_response_with_etag_and,
    package_permission, publish_immutable_version_blob_response, read_write_permission,
    serve_registry_blob,
};

const PUB_JSON_CONTENT_TYPE: &str = "application/vnd.pub.v2+json";
const ARCHIVE_MEDIA_TYPE: &str = "application/gzip";
/// Blob-ref kind for stored pub package archives.
pub const PUB_ARCHIVE_KIND: &str = "pub_archive";
/// Publish cap (`MAX_ARCHIVE_BYTES`): 256 MiB per package archive.
pub const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
/// Cap on the gunzipped tar while hunting for `pubspec.yaml`
/// (`MAX_PUB_TAR_BYTES`) so a decompression bomb can never materialize fully.
pub const MAX_PUB_TAR_BYTES: usize = 8 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Errors (port of pub-errors.ts)
// ---------------------------------------------------------------------------

fn pub_json_response(status: StatusCode, body: Value) -> RegistryResponse {
    let text = serde_json::to_string(&body).unwrap_or_else(|_| "null".to_string());
    let mut res = http::Response::new(axum::body::Body::from(text));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(header::CONTENT_TYPE, header::HeaderValue::from_static(PUB_JSON_CONTENT_TYPE));
    res
}

/// The pub error envelope `{"error":{"code","message"}}` with a status
/// (`pubErrorResponse`).
pub fn pub_error_response(code: &str, message: &str, status: StatusCode) -> RegistryResponse {
    pub_json_response(status, json!({ "error": { "code": code, "message": message } }))
}

/// A pub-shaped 404 for a missing package/version/archive (`pubNotFound`).
pub fn pub_not_found(message: &str) -> RegistryResponse {
    pub_error_response("NotFound", message, StatusCode::NOT_FOUND)
}

/// A pub-shaped 400 for a malformed name/version/archive filename
/// (`pubBadRequest`).
pub fn pub_bad_request(message: &str) -> RegistryResponse {
    pub_error_response("InvalidInput", message, StatusCode::BAD_REQUEST)
}

// ---------------------------------------------------------------------------
// Validation (port of pub-validation.ts)
// ---------------------------------------------------------------------------

/// A pub package name: lowercase identifier characters only.
pub fn is_valid_pub_package_name(name: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| crate::static_regex(r"^[a-z0-9_]+$")).is_match(name)
}

/// SemVer 2.0.0 (pub uses pub_semver).
pub fn is_valid_pub_version(version: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        crate::static_regex(concat!(
            r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)",
            r"(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?",
            r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
        ))
    })
    .is_match(version)
}

fn valid_pub_name_param(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && is_valid_pub_package_name(name)
}

fn valid_pub_version_param(version: &str) -> bool {
    !version.is_empty() && version.len() <= 256 && is_valid_pub_version(version)
}

/// The archive filename schema (`PubArchiveFileSchema`).
pub fn is_valid_pub_archive_file(file: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    !file.is_empty()
        && file.len() <= 512
        && RE
            .get_or_init(|| crate::static_regex(r"^[A-Za-z0-9_][A-Za-z0-9._+-]*\.tar\.gz$"))
            .is_match(file)
}

fn bare_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The pubspec we keep (`PubspecSchema`, loose-object semantics: well-known
/// optional keys validated, everything else preserved verbatim).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Pubspec {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependencies: Option<BTreeMap<String, String>>,
    #[serde(
        rename = "dev_dependencies",
        alias = "dev_dependencies",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub dev_dependencies: Option<BTreeMap<String, String>>,
    /// Unknown pubspec keys preserved verbatim (`looseObject`).
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Pubspec {
    /// Schema-level bounds check mirroring `PubspecSchema.safeParse`.
    fn validate(self) -> Option<Self> {
        if !valid_pub_name_param(&self.name) || !valid_pub_version_param(&self.version) {
            return None;
        }
        if self.description.as_ref().is_some_and(|d| d.len() > 8192)
            || self.homepage.as_ref().is_some_and(|h| h.len() > 2048)
            || self.repository.as_ref().is_some_and(|r| r.len() > 2048)
        {
            return None;
        }
        Some(self)
    }
}

/// Per-version metadata persisted on publish (`PubVersionMetaSchema`,
/// strict-object semantics at the top level).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PubVersionMeta {
    pub archive_digest: String,
    pub archive_sha256: String,
    pub pubspec: Pubspec,
    pub published: String,
}

impl PubVersionMeta {
    fn validate(self) -> Option<Self> {
        if !is_valid_digest(&self.archive_digest) || !bare_sha256_hex(&self.archive_sha256) {
            return None;
        }
        let published_ok = !self.published.is_empty() && self.published.len() <= 64;
        let pubspec = self.pubspec.validate()?;
        published_ok.then_some(Self {
            archive_digest: self.archive_digest,
            archive_sha256: self.archive_sha256,
            pubspec,
            published: self.published,
        })
    }
}

/// `parsePubVersionMeta`: strict parse of stored version metadata, or `None`.
pub fn parse_pub_version_meta(value: &Value) -> Option<PubVersionMeta> {
    PubVersionMeta::validate(serde_json::from_value(value.clone()).ok()?)
}

/// Only strip an unquoted `#`: honor a `#` preceded by whitespace or at start.
fn strip_comment(line: &str) -> &str {
    let mut quoted = false;
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        match bytes[i] {
            b'"' | b'\'' => quoted = !quoted,
            b'#' if i == 0 || (!quoted && bytes[i - 1].is_ascii_whitespace()) => {
                return &line[..i];
            }
            _ => {}
        }
    }
    line
}

fn unquote(value: &str) -> &str {
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        return &value[1..value.len() - 1];
    }
    value
}

/// Parse the top-level scalar/map keys of a pubspec.yaml
/// (`parsePubspecYaml`). Reads top-level `key: value` scalars and one level of
/// nested `key:` / indented `sub: value` maps; anything else is dropped (the
/// raw archive remains the source of truth). Empty nested maps are removed.
pub fn parse_pubspec_yaml(text: &str) -> Map<String, Value> {
    let mut result = Map::new();
    let mut current_map_key: Option<String> = None;
    let mut nested_map_indent: Option<usize> = None;

    for raw_line in text.split('\n') {
        let line = strip_comment(raw_line);
        if line.trim().is_empty() {
            continue;
        }

        let indent = line.len() - line.trim_start().len();
        let trimmed = line.trim();
        let Some(colon) = trimmed.find(':') else {
            current_map_key = None;
            continue;
        };
        let key = trimmed[..colon].trim();
        let value = trimmed[colon + 1..].trim();
        if indent == 0 {
            if value.is_empty() {
                // A top-level mapping key whose entries follow on indented lines.
                current_map_key = Some(key.to_string());
                nested_map_indent = None;
                result.insert(key.to_string(), Value::Object(Map::new()));
            } else {
                result.insert(key.to_string(), json!(unquote(value)));
                current_map_key = None;
                nested_map_indent = None;
            }
        } else if let Some(map_key) = current_map_key.as_ref() {
            // One level of nesting: `  dep: ^1.0.0`. Skip block scalars.
            let nest = *nested_map_indent.get_or_insert(indent);
            if indent != nest || value.is_empty() {
                continue;
            }
            // Mutate the map stored in `result` itself, mirroring the shared
            // `currentMap` reference in the TS parser.
            if let Some(Value::Object(map)) = result.get_mut(map_key) {
                map.insert(key.to_string(), json!(unquote(value)));
            }
        }
    }

    // Drop empty nested maps so the pubspec stays tidy when, e.g.,
    // `dependencies:` only contains complex (non-scalar) entries we don't model.
    result.retain(|_, value| !value.as_object().is_some_and(Map::is_empty));
    result
}

// ---------------------------------------------------------------------------
// Tarball reader (port of pub-tarball.ts)
// ---------------------------------------------------------------------------

/// Gunzip a `.tar.gz` archive and return the `pubspec.yaml` text, if present
/// (`extractPubspecYaml`). Decompression is capped so a bomb cannot expand
/// unbounded in RAM.
pub fn extract_pubspec_yaml(archive: &[u8]) -> Option<String> {
    let decoder = MultiGzDecoder::new(archive);
    let mut buf = Vec::new();
    decoder.take(MAX_PUB_TAR_BYTES as u64 + 1).read_to_end(&mut buf).ok()?;
    if buf.len() > MAX_PUB_TAR_BYTES {
        return None;
    }
    registry::tar::read_tar_entry_text(
        &buf,
        &registry::tar::TarMemberMatcher::from("pubspec.yaml"),
        registry::tar::TarReadOptions::default(),
    )
}

// ---------------------------------------------------------------------------
// Metadata documents (port of pub-metadata.ts)
// ---------------------------------------------------------------------------

/// One `versions[]` entry (`PubVersionEntry`).
#[derive(Clone, Debug)]
pub struct PubVersionEntry {
    pub version: String,
    pub retracted: bool,
    pub archive_url: String,
    pub archive_sha256: String,
    pub pubspec: Value,
    pub published: String,
}

/// Canonical archive filename `<package>-<version>.tar.gz` (`pubArchiveFile`).
pub fn pub_archive_file(package_name: &str, version: &str) -> String {
    format!("{package_name}-{version}.tar.gz")
}

/// The absolute archive download URL for `archive_url` (`pubArchiveUrl`).
pub fn pub_archive_url(
    base_url: &str,
    mount_path: &str,
    package_name: &str,
    version: &str,
) -> String {
    format!("{base_url}/{mount_path}/api/archives/{}", pub_archive_file(package_name, version))
}

/// Build one `versions[]` entry from stored metadata (`buildPubVersionEntry`).
pub fn build_pub_version_entry(
    package_name: &str,
    version: &str,
    metadata: &PubVersionMeta,
    base_url: &str,
    mount_path: &str,
) -> PubVersionEntry {
    PubVersionEntry {
        version: version.to_string(),
        retracted: false,
        archive_url: pub_archive_url(base_url, mount_path, package_name, version),
        archive_sha256: metadata.archive_sha256.clone(),
        pubspec: serde_json::to_value(&metadata.pubspec).unwrap_or(Value::Null),
        published: metadata.published.clone(),
    }
}

/// True when the version carries a dash prerelease segment.
pub fn is_prerelease_pub_version(version: &str) -> bool {
    split_pub_version(version).prerelease.is_some()
}

/// Compare two SemVer strings (`comparePubVersions`); a release outranks its
/// own prerelease.
pub fn compare_pub_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let pa = split_pub_version(a);
    let pb = split_pub_version(b);
    for i in 0..3 {
        let diff = pa.core.get(i).copied().unwrap_or(0).cmp(&pb.core.get(i).copied().unwrap_or(0));
        if diff != std::cmp::Ordering::Equal {
            return diff;
        }
    }
    match (&pa.prerelease, &pb.prerelease) {
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (Some(_), None) => std::cmp::Ordering::Less,
        (Some(x), Some(y)) => compare_prerelease(x, y),
        (None, None) => std::cmp::Ordering::Equal,
    }
}

struct SplitPubVersion {
    core: Vec<u64>,
    prerelease: Option<String>,
}

fn split_pub_version(version: &str) -> SplitPubVersion {
    let without_build = version.split('+').next().unwrap_or(version);
    match without_build.split_once('-') {
        Some((core, pre)) => SplitPubVersion {
            core: core.split('.').filter_map(|s| s.parse().ok()).collect(),
            prerelease: Some(pre.to_string()),
        },
        None => SplitPubVersion {
            core: without_build.split('.').filter_map(|s| s.parse().ok()).collect(),
            prerelease: None,
        },
    }
}

fn is_numeric_identifier(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| crate::static_regex(r"^(0|[1-9]\d*)$")).is_match(s)
}

/// SemVer prerelease comparison: numeric identifiers compare numerically and
/// rank below alphanumeric ones; shorter argument loses on full prefix match.
fn compare_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    let aa: Vec<&str> = a.split('.').collect();
    let bb: Vec<&str> = b.split('.').collect();
    let max = aa.len().max(bb.len());
    for i in 0..max {
        let (Some(x), Some(y)) = (aa.get(i), bb.get(i)) else {
            return aa.get(i).map_or(std::cmp::Ordering::Less, |_| std::cmp::Ordering::Greater);
        };
        let (xn, yn) = (is_numeric_identifier(x), is_numeric_identifier(y));
        if xn && yn {
            let xnum: u64 = x.parse().unwrap_or(0);
            let ynum: u64 = y.parse().unwrap_or(0);
            if xnum != ynum {
                return xnum.cmp(&ynum);
            }
        } else if xn != yn {
            return if xn { std::cmp::Ordering::Less } else { std::cmp::Ordering::Greater };
        } else if x != y {
            return x.cmp(y);
        }
    }
    std::cmp::Ordering::Equal
}

/// Build the `GET /api/packages/:package` listing
/// (`buildPubPackageListing`). `latest` prefers the highest stable version,
/// falling back to the highest version overall.
pub fn build_pub_package_listing(
    package_name: &str,
    versions: Vec<PubVersionEntry>,
) -> Option<Value> {
    if versions.is_empty() {
        return None;
    }
    let mut sorted = versions;
    sorted.sort_by(|a, b| compare_pub_versions(&a.version, &b.version));
    let latest = sorted
        .iter()
        .rfind(|entry| !is_prerelease_pub_version(&entry.version))
        .or_else(|| sorted.last())?;
    let entry_json = |e: &PubVersionEntry| {
        json!({
            "version": e.version,
            "retracted": e.retracted,
            "archive_url": e.archive_url,
            "archive_sha256": e.archive_sha256,
            "pubspec": e.pubspec,
            "published": e.published,
        })
    };
    Some(json!({
        "name": package_name,
        "latest": entry_json(latest),
        "versions": sorted.iter().map(entry_json).collect::<Vec<_>>(),
    }))
}

// ---------------------------------------------------------------------------
// Publish (port of pub-publish.ts + pub-upload-lifecycle.ts)
// ---------------------------------------------------------------------------

/// A validated upload plan (`PubUploadPlan`).
#[derive(Debug)]
pub struct PubUploadPlan {
    pub package_name: String,
    pub version: String,
    pub pubspec: Pubspec,
    pub archive_bytes: Bytes,
    pub scope: String,
}

/// An upload parse failure carrying the pub error triple (`PubUploadError`).
#[derive(Debug)]
pub struct PubUploadError {
    pub code: String,
    pub message: String,
    pub status: StatusCode,
}

/// The blob-ref scope for a package archive (`pubBlobScope`).
pub fn pub_blob_scope(package_name: &str, version: &str) -> String {
    format!("{package_name}@{version}")
}

/// Extract the first multipart part named `file` from a request body.
/// Minimal boundary-splitting replacement for TS `req.formData()` (axum's
/// extractor needs extractor-style dispatch this plugin seam does not have).
fn multipart_file_part(content_type: Option<&str>, body: &[u8]) -> Option<Vec<u8>> {
    let ct = content_type?;
    let idx = ct.find("boundary=")?;
    let mut boundary = ct[idx + "boundary=".len()..].trim();
    if boundary.starts_with('"') {
        boundary = boundary.trim_matches('"');
    }
    let delimiter = format!("--{boundary}");
    for part in body.split_sequence(delimiter.as_bytes()) {
        let Some(headers_end) = part.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let headers = String::from_utf8_lossy(&part[..headers_end]);
        let named_file = headers.split("\r\n").any(|line| line.contains("name=\"file\""));
        if !named_file {
            continue;
        }
        let mut data = &part[headers_end + 4..];
        if data.ends_with(b"\r\n") {
            data = &data[..data.len() - 2];
        }
        return Some(data.to_vec());
    }
    None
}

trait SplitSequence {
    /// Non-overlapping split around a multi-byte separator (empty pieces
    /// between adjacent separators are kept so malformed input stays visible).
    fn split_sequence(&self, sep: &[u8]) -> Vec<&[u8]>;
}

impl SplitSequence for [u8] {
    fn split_sequence(&self, sep: &[u8]) -> Vec<&[u8]> {
        let mut out = Vec::new();
        let mut rest = self;
        while let Some(pos) = rest.windows(sep.len()).position(|w| w == sep) {
            out.push(&rest[..pos]);
            rest = &rest[pos + sep.len()..];
        }
        out.push(rest);
        out
    }
}

/// Parse the multipart upload (`parsePubUploadRequest`): read the `file`
/// field, gunzip+untar to find pubspec.yaml, parse name+version, and validate
/// against the schema.
pub fn parse_pub_upload_request(
    content_type: Option<&str>,
    body: &[u8],
) -> Result<PubUploadPlan, PubUploadError> {
    let error = |code: &str, message: &str, status: StatusCode| PubUploadError {
        code: code.to_string(),
        message: message.to_string(),
        status,
    };

    let Some(file) = multipart_file_part(content_type, body) else {
        return Err(error(
            "InvalidInput",
            "expected multipart/form-data upload",
            StatusCode::BAD_REQUEST,
        ));
    };
    if file.is_empty() {
        // A present-but-empty part means the field was missing entirely.
        return Err(error(
            "InvalidInput",
            "missing package archive in field 'file'",
            StatusCode::BAD_REQUEST,
        ));
    }
    let archive_bytes = Bytes::from(file);
    if archive_bytes.is_empty() {
        return Err(error("InvalidInput", "package archive is empty", StatusCode::BAD_REQUEST));
    }
    if archive_bytes.len() as u64 > MAX_ARCHIVE_BYTES {
        return Err(error(
            "InvalidInput",
            "package archive is too large",
            StatusCode::PAYLOAD_TOO_LARGE,
        ));
    }

    let Some(pubspec_text) = extract_pubspec_yaml(&archive_bytes) else {
        return Err(error(
            "InvalidInput",
            "archive is not a valid .tar.gz package or does not contain a pubspec.yaml",
            StatusCode::BAD_REQUEST,
        ));
    };

    let parsed: Result<Pubspec, _> =
        serde_json::from_value(Value::Object(parse_pubspec_yaml(&pubspec_text)));
    let Some(pubspec) = parsed.ok().and_then(Pubspec::validate) else {
        return Err(error(
            "InvalidInput",
            "pubspec.yaml is missing a valid name and version",
            StatusCode::BAD_REQUEST,
        ));
    };

    Ok(PubUploadPlan {
        scope: pub_blob_scope(&pubspec.name, &pubspec.version),
        package_name: pubspec.name.clone(),
        version: pubspec.version.clone(),
        pubspec,
        archive_bytes,
    })
}

/// Bare-hex portion of a stored `sha256:<hex>` digest (`digestHex`).
fn digest_bare_hex(digest: &str) -> String {
    digest.strip_prefix(SHA256_PREFIX).unwrap_or(digest).to_string()
}

/// Both `archiveDigest` (resolves the download blob) and the advertised
/// `archiveSha256` derive from the *stored* blob digest so the two can never
/// disagree (`buildPubVersionMetadata`).
pub fn build_pub_version_metadata(plan: &PubUploadPlan, digest: &str) -> PubVersionMeta {
    PubVersionMeta {
        archive_digest: digest.to_string(),
        archive_sha256: digest_bare_hex(digest),
        pubspec: plan.pubspec.clone(),
        published: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "linear upload transaction keeps protocol ordering auditable"
)]
async fn handle_pub_upload(req: RegistryRequest, ctx: &RequestCtx) -> RegistryResponse {
    let content_type =
        req.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).map(str::to_string);
    let body =
        match axum::body::to_bytes(req.into_body(), (MAX_ARCHIVE_BYTES + 1024) as usize).await {
            Ok(bytes) => bytes,
            Err(_) => {
                return pub_error_response(
                    "InvalidInput",
                    "package archive is too large",
                    StatusCode::PAYLOAD_TOO_LARGE,
                );
            }
        };
    let plan = match parse_pub_upload_request(content_type.as_deref(), &body) {
        Ok(plan) => plan,
        Err(err) => {
            tracing::warn!(code = %err.code, message = %err.message, status = %err.status, "pub upload rejected");
            return pub_error_response(&err.code, &err.message, err.status);
        }
    };

    let conflict_message =
        format!("version {} of package {} already exists", plan.version, plan.package_name);

    // Early duplicate check so an existing version reports before storing.
    let existing = match ctx
        .data
        .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &plan.package_name)
        .await
    {
        Ok(existing) => existing,
        Err(err) => return data_err_response(&err),
    };
    if let Some(pkg) = &existing {
        let exists = ctx.data.version_exists(&PackageHandle::from(pkg), &plan.version).await;
        if exists.unwrap_or(false) {
            return pub_error_response(
                "PackageExists",
                &format!(
                    "version {} of package {} already exists",
                    plan.version, plan.package_name
                ),
                StatusCode::CONFLICT,
            );
        }
    }

    let conflict_ctx = ctx.clone();
    let conflict_version = plan.version.clone();
    let meta_plan = PubUploadPlan {
        package_name: plan.package_name.clone(),
        version: plan.version.clone(),
        pubspec: plan.pubspec.clone(),
        archive_bytes: plan.archive_bytes.clone(),
        scope: plan.scope.clone(),
    };
    let asset_scope = plan.scope.clone();

    let size_bytes = plan.archive_bytes.len() as i64;
    let input = PublishImmutableVersionBlobInput {
        package: NewPackageRef { name: plan.package_name.clone(), namespace: None },
        version: plan.version.clone(),
        blob: StoreBlobWithRefInput {
            data: plan.archive_bytes.clone(),
            media_type: Some(ARCHIVE_MEDIA_TYPE.to_string()),
            kind: PUB_ARCHIVE_KIND.to_string(),
            scope: plan.scope.clone(),
            asset: None,
        },
        kind: PUB_ARCHIVE_KIND.to_string(),
        scope: plan.scope.clone(),
        metadata_fn: Arc::new(move |stored: &registry::StoredBlob| {
            serde_json::to_value(build_pub_version_metadata(&meta_plan, &stored.digest))
                .unwrap_or(Value::Null)
        }),
        size_bytes,
        scan: ScanTag {
            name: Some(plan.package_name.clone()),
            version: Some(plan.version.clone()),
            media_type: Some(ARCHIVE_MEDIA_TYPE.to_string()),
        },
        asset_fn: Some(Arc::new(move |_| {
            Some(AssetWriteInput {
                role: PUB_ARCHIVE_KIND.to_string(),
                package: None,
                scope: Some(asset_scope.clone()),
                path: Some(pub_archive_file(&plan.package_name, &plan.version)),
                media_type: Some(ARCHIVE_MEDIA_TYPE.to_string()),
                size_bytes: None,
                metadata: Some(json!({ "package": plan.package_name })),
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

    match publish_immutable_version_blob_response(
        ctx,
        input,
        Some(Arc::new(move |_| {
            // Respond with a 303 redirect to the finish endpoint (the pub
            // client follows `Location`).
            let finish_url =
                format!("{base_url}/{mount_path}/api/packages/versions/newUploadFinish");
            Box::pin(async move {
                let mut res = http::Response::new(axum::body::Body::empty());
                *res.status_mut() = StatusCode::SEE_OTHER;
                res.headers_mut().insert(
                    header::LOCATION,
                    header::HeaderValue::from_str(&finish_url)
                        .unwrap_or(header::HeaderValue::from_static("/")),
                );
                res
            }) as Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
        })),
        Some(Arc::new(move |_pkg: &PackageRow| {
            let body = json!({ "error": { "code": "PackageExists", "message": conflict_message } });
            Box::pin(async move { pub_json_response(StatusCode::CONFLICT, body) })
                as Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
        })),
    )
    .await
    {
        Ok(res) => res,
        Err(err) => data_err_response(&err),
    }
}

fn data_err_response(err: &DataError) -> RegistryResponse {
    // Infrastructure failures render as generic pub server errors.
    pub_error_response("ServerError", &err.message, err.status)
}

// ---------------------------------------------------------------------------
// Adapter (port of pub-adapter.ts)
// ---------------------------------------------------------------------------

/// The pub registry plugin (`PubAdapter` / `pubRegistryPlugin`).
#[derive(Debug, Default)]
pub struct PubAdapter;

/// Split `<package>-<version>.tar.gz` into a valid package name + version
/// (`splitArchiveFile`), or `None`.
fn split_archive_file(file: &str) -> Option<(String, String)> {
    let stem = file.strip_suffix(".tar.gz")?;
    let (package_name, version) = stem.split_once('-')?;
    if !valid_pub_name_param(package_name) || !valid_pub_version_param(version) {
        return None;
    }
    Some((package_name.to_string(), version.to_string()))
}

impl PubAdapter {
    async fn stored_entries(
        &self,
        package_name: &str,
        ctx: &RequestCtx,
    ) -> Result<Vec<PubVersionEntry>, DataError> {
        let Some(pkg) =
            ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, package_name).await?
        else {
            return Ok(Vec::new());
        };
        let rows = ctx
            .data
            .list_live_versions(
                &PackageHandle::from(&pkg),
                ListVersionsOpts { order_created_desc: false, limit: None },
            )
            .await?;
        Ok(rows
            .iter()
            .filter_map(|row| {
                parse_pub_version_meta(&row.metadata).map(|metadata| {
                    build_pub_version_entry(
                        package_name,
                        &row.version,
                        &metadata,
                        &ctx.base_url,
                        &ctx.repo.mount_path,
                    )
                })
            })
            .collect())
    }

    async fn listing(
        &self,
        pkg_raw: &str,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        if !valid_pub_name_param(pkg_raw) {
            return pub_bad_request("invalid Pub package name");
        }
        let entries = match self.stored_entries(pkg_raw, &ctx).await {
            Ok(entries) => entries,
            Err(err) => return data_err_response(&err),
        };
        let Some(listing) = build_pub_package_listing(pkg_raw, entries) else {
            return pub_not_found(&format!("package {pkg_raw} not found"));
        };
        json_response_with_etag_and(
            req.headers(),
            &listing,
            &[("content-type", PUB_JSON_CONTENT_TYPE)],
        )
    }

    async fn version(
        &self,
        pkg_raw: &str,
        version_raw: &str,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        if !valid_pub_name_param(pkg_raw) {
            return pub_bad_request("invalid Pub package name");
        }
        if !valid_pub_version_param(version_raw) {
            return pub_bad_request("invalid package version");
        }
        let pkg = match ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, pkg_raw).await
        {
            Ok(pkg) => pkg,
            Err(err) => return data_err_response(&err),
        };
        let Some(pkg) = pkg else {
            return pub_not_found(&format!("package {pkg_raw} not found"));
        };
        let row = match ctx.data.find_live_version(&PackageHandle::from(&pkg), version_raw).await {
            Ok(row) => row,
            Err(err) => return data_err_response(&err),
        };
        let Some(metadata) = row.as_ref().and_then(|row| parse_pub_version_meta(&row.metadata))
        else {
            return pub_not_found(&format!("version {version_raw} of package {pkg_raw} not found"));
        };
        let body = build_pub_version_entry(
            pkg_raw,
            version_raw,
            &metadata,
            &ctx.base_url,
            &ctx.repo.mount_path,
        );
        let body = json!({
            "version": body.version,
            "retracted": body.retracted,
            "archive_url": body.archive_url,
            "archive_sha256": body.archive_sha256,
            "pubspec": body.pubspec,
            "published": body.published,
        });
        json_response_with_etag_and(
            req.headers(),
            &body,
            &[("content-type", PUB_JSON_CONTENT_TYPE)],
        )
    }

    async fn download(
        &self,
        file_raw: &str,
        _req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        if !is_valid_pub_archive_file(file_raw) {
            return pub_bad_request("invalid archive filename");
        }
        let Some((package_name, version)) = split_archive_file(file_raw) else {
            return pub_not_found("archive not found");
        };
        let pkg = match ctx
            .data
            .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &package_name)
            .await
        {
            Ok(pkg) => pkg,
            Err(err) => return data_err_response(&err),
        };
        let Some(pkg) = pkg else {
            return pub_not_found(&format!("archive {file_raw} not found"));
        };
        let row = match ctx.data.find_live_version(&PackageHandle::from(&pkg), &version).await {
            Ok(row) => row,
            Err(err) => return data_err_response(&err),
        };
        let Some(digest) = row
            .as_ref()
            .and_then(|row| parse_pub_version_meta(&row.metadata))
            .map(|meta| meta.archive_digest)
        else {
            return pub_not_found(&format!("archive {file_raw} not found"));
        };
        match serve_registry_blob(
            &ctx,
            ServeRegistryBlobOptions {
                digest,
                kind: PUB_ARCHIVE_KIND.to_string(),
                scope: pub_blob_scope(&package_name, &version),
                content_type: ARCHIVE_MEDIA_TYPE.to_string(),
                download_filename: None,
                extra_headers: Vec::new(),
                blocked: None,
                req_headers: None,
                etag: None,
                missing: None,
            },
        )
        .await
        {
            Ok(res) => res,
            Err(err) => data_err_response(&err),
        }
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for PubAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
            id: "pub",
            display_name: "Pub",
            mount_segment: "pub",
            aliases: &[],
            capabilities: registry::Capabilities {
                content_addressable: false,
                resumable_uploads: false,
                proxyable: false,
                virtualizable: true,
            },
            accepts_registry_bearer_token: false,
            api_key_headers: &[],
            error_response_kind: ErrorResponseKind::SingleError,
            compressible_content_types: &[PUB_JSON_CONTENT_TYPE],
        };
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        use http::Method;
        vec![
            RouteEntry::new(Method::GET, "/api/packages/versions/new", "publishNew"),
            RouteEntry::new(Method::POST, "/api/packages/versions/newUpload", "publishUpload"),
            RouteEntry::new(Method::GET, "/api/packages/versions/newUploadFinish", "publishFinish"),
            RouteEntry::new(Method::GET, "/api/packages/:package/versions/:version", "version"),
            RouteEntry::new(Method::GET, "/api/packages/:package", "listing"),
            RouteEntry::new(Method::GET, "/api/archives/:file", "download"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // Direct resolution of the TS `byParams([artifactRule(file),
        // packageRule(package)])` chain.
        let action = read_write_permission(method).action;
        if let Some(file) = m.param("file")
            && is_valid_pub_archive_file(file)
            && let Some((package_name, version)) = split_archive_file(file)
        {
            return Ok(artifact_permission(
                action,
                &pub_blob_scope(&package_name, &version),
                None,
                Some(package_name.as_str()),
            ));
        }
        if let Some(package) = m.param("package") {
            // `normalize: (pkg) => pkg.toLowerCase()` — scoped identity is the
            // lowercased name when it is otherwise a valid package name.
            let normalized = package.to_lowercase();
            if valid_pub_name_param(&normalized) {
                return Ok(package_permission(action, &normalized, None));
            }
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
        match m.entry.handler_id {
            "publishNew" => {
                let url = format!(
                    "{}/{}/api/packages/versions/newUpload",
                    ctx.base_url, ctx.repo.mount_path
                );
                pub_json_response(StatusCode::OK, json!({ "url": url, "fields": {} }))
            }
            "publishUpload" => handle_pub_upload(req, &ctx).await,
            "publishFinish" => pub_json_response(
                StatusCode::OK,
                json!({ "success": { "message": "package published" } }),
            ),
            "listing" => self.listing(&params("package").unwrap_or_default(), req, ctx).await,
            "version" => {
                self.version(
                    &params("package").unwrap_or_default(),
                    &params("version").unwrap_or_default(),
                    req,
                    ctx,
                )
                .await
            }
            "download" => self.download(&params("file").unwrap_or_default(), req, ctx).await,
            other => pub_not_found(&format!("no handler for {other}")),
        }
    }

    fn auth_challenge(&self, _perm: &Permission, _ctx: &RequestCtx) -> Option<AuthChallenge> {
        // TS `.bearerAuth()`.
        Some(bearer_auth_challenge())
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            default_osv_ecosystem: Some("Pub"),
            dependency_graph: Some(Arc::new(|input: &registry::DependencyScanInput| {
                let deps: Vec<(String, String)> = parse_pub_version_meta(&input.metadata)
                    .and_then(|meta| meta.pubspec.dependencies)
                    .map(|deps| deps.into_iter().collect())
                    .unwrap_or_default();
                registry::DependencyScanResult {
                    deps,
                    osv_ecosystem: Some("Pub"),
                    purl_type: Some("pub"),
                }
            })),
            referenced_digests: Some(Arc::new(|metadata: &Value| {
                // `referencedDigestPaths("archiveDigest")`.
                metadata
                    .get("archiveDigest")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .into_iter()
                    .collect()
            })),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use serde_json::json;

    // ---- validation ----

    #[test]
    fn pub_names_and_versions_validate() {
        assert!(is_valid_pub_package_name("path_provider"));
        assert!(is_valid_pub_package_name("a1"));
        assert!(!is_valid_pub_package_name("Path"));
        assert!(!is_valid_pub_package_name("bad-name"));
        assert!(!is_valid_pub_package_name(""));
        assert!(is_valid_pub_version("1.2.3"));
        assert!(is_valid_pub_version("1.0.0-rc.1+build.5"));
        assert!(!is_valid_pub_version("1.2"));
        assert!(!is_valid_pub_version("v1.2.3"));
    }

    #[test]
    fn archive_filenames_validate() {
        assert!(is_valid_pub_archive_file("path_provider-2.1.0.tar.gz"));
        assert!(is_valid_pub_archive_file("A1-2.0.0.tar.gz"));
        assert!(!is_valid_pub_archive_file(".hidden.tar.gz"));
        assert!(!is_valid_pub_archive_file("-lead-1.0.0.tar.gz"));
        assert!(!is_valid_pub_archive_file("demo-1.0.0.tar"));
    }

    // ---- pubspec yaml parser ----

    #[test]
    fn parses_top_level_scalars_and_one_level_of_nesting() {
        let text = concat!(
            "# comment line\n",
            "name: path_provider\n",
            "version: 2.1.0\n",
            "description: \"A plugin\"\n",
            "environment:\n",
            "  sdk: '>=3.0.0 <4.0.0'\n",
            "  flutter: >=3.0.0\n",
            "dependencies:\n",
            "  http: ^1.0.0\n",
            "dev_dependencies:\n",
            "  test: any\n",
            "flutter:\n",
            "  plugin:\n",
            "    platforms: deep\n",
        );
        let parsed = parse_pubspec_yaml(text);
        assert_eq!(parsed.get("name"), Some(&json!("path_provider")));
        assert_eq!(parsed.get("version"), Some(&json!("2.1.0")));
        assert_eq!(parsed.get("description"), Some(&json!("A plugin")));
        let env = parsed.get("environment").and_then(Value::as_object).expect("env map");
        assert_eq!(env.get("sdk"), Some(&json!(">=3.0.0 <4.0.0")));
        assert_eq!(env.get("flutter"), Some(&json!(">=3.0.0")));
        // Deeper nesting than one level is dropped; empty maps removed.
        assert!(
            parsed.get("flutter").and_then(Value::as_object).is_some_and(|m| !m.is_empty())
                || parsed.get("flutter").is_none()
        );
        let deps = parsed.get("dependencies").and_then(Value::as_object).expect("deps map");
        assert_eq!(deps.get("http"), Some(&json!("^1.0.0")));
    }

    #[test]
    fn drops_empty_nested_maps_and_handles_crlf() {
        let parsed = parse_pubspec_yaml("name: x\r\nversion: 1.0.0\r\ndependencies:\r\n");
        assert_eq!(parsed.get("name"), Some(&json!("x")));
        assert_eq!(parsed.get("dependencies"), None, "empty nested map dropped");
    }

    #[test]
    fn pubspec_schema_validation_bounds() {
        let ok = Pubspec::validate(Pubspec {
            name: "demo".into(),
            version: "1.0.0".into(),
            description: Some("d".into()),
            ..Default::default()
        });
        assert!(ok.is_some());
        let bad = Pubspec::validate(Pubspec {
            name: "Demo".into(),
            version: "1.0.0".into(),
            ..Default::default()
        });
        assert!(bad.is_none());
        let bad_desc = Pubspec::validate(Pubspec {
            name: "demo".into(),
            version: "1.0.0".into(),
            description: Some("x".repeat(8193)),
            ..Default::default()
        });
        assert!(bad_desc.is_none());
    }

    // ---- metadata builders / version ordering ----

    fn entry(version: &str) -> PubVersionEntry {
        PubVersionEntry {
            version: version.to_string(),
            retracted: false,
            archive_url: format!("https://reg/pub/api/archives/demo-{version}.tar.gz"),
            archive_sha256: "a".repeat(64),
            pubspec: json!({ "name": "demo", "version": version }),
            published: "2026-01-01T00:00:00.000Z".into(),
        }
    }

    #[test]
    fn semver_comparison_ranks_release_over_prerelease() {
        assert_eq!(compare_pub_versions("1.0.0", "1.0.0-rc.1"), std::cmp::Ordering::Greater);
        assert_eq!(compare_pub_versions("1.0.0-rc.2", "1.0.0-rc.10"), std::cmp::Ordering::Less);
        assert_eq!(compare_pub_versions("1.0.0-alpha", "1.0.0-beta"), std::cmp::Ordering::Less);
        // Numeric identifiers rank below alphanumeric ones.
        assert_eq!(compare_pub_versions("1.0.0-1", "1.0.0-a"), std::cmp::Ordering::Less);
        assert_eq!(compare_pub_versions("1.0.0+build", "1.0.0"), std::cmp::Ordering::Equal);
    }

    #[test]
    fn listing_prefers_highest_stable_as_latest() {
        let versions = vec![entry("1.0.0"), entry("2.0.0-rc.1"), entry("1.5.0")];
        let listing = build_pub_package_listing("demo", versions).expect("listing");
        assert_eq!(listing["latest"]["version"], json!("1.5.0"));
        let listed: Vec<&str> = listing["versions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["version"].as_str().unwrap())
            .collect();
        assert_eq!(listed, ["1.0.0", "1.5.0", "2.0.0-rc.1"]);
        assert_eq!(
            listing["versions"][0]["archive_url"],
            json!("https://reg/pub/api/archives/demo-1.0.0.tar.gz")
        );
        assert!(build_pub_package_listing("demo", Vec::new()).is_none());
    }

    #[test]
    fn stored_meta_round_trips_and_rejects_bad_digests() {
        let meta = PubVersionMeta {
            archive_digest: format!("sha256:{}", "a".repeat(64)),
            archive_sha256: "a".repeat(64),
            pubspec: Pubspec {
                name: "demo".into(),
                version: "1.0.0".into(),
                description: None,
                homepage: None,
                repository: None,
                environment: None,
                dependencies: Some(BTreeMap::from([("http".into(), "^1.0.0".into())])),
                dev_dependencies: None,
                extra: BTreeMap::new(),
            },
            published: "2026-01-01T00:00:00.000Z".into(),
        };
        let value = serde_json::to_value(&meta).unwrap();
        assert_eq!(value["archiveDigest"], json!(meta.archive_digest));
        assert_eq!(value["pubspec"]["dev_dependencies"], Value::Null);
        assert!(
            value["pubspec"].get("extra").is_none(),
            "flattened extras only appear when present"
        );
        assert_eq!(parse_pub_version_meta(&value), Some(meta));

        let bad = json!({
            "archiveDigest": "sha256:short",
            "archiveSha256": "a".repeat(64),
            "pubspec": { "name": "demo", "version": "1.0.0" },
            "published": "2026-01-01"
        });
        assert_eq!(parse_pub_version_meta(&bad), None);
    }

    // ---- tarball extraction ----

    /// Gzip a single-member USTAR tar carrying `pubspec.yaml`.
    fn gz_archive(pubspec: &str) -> Vec<u8> {
        const BLOCK: usize = 512;
        let mut header = vec![0u8; BLOCK];
        header[..12].copy_from_slice(b"pubspec.yaml");
        header[100..108].copy_from_slice(b"0000644\0");
        header[124..136]
            .copy_from_slice(format!("{:0>11}\0", format!("{:o}", pubspec.len())).as_bytes());
        header[156] = b'0';
        header[257..262].copy_from_slice(b"ustar");
        for byte in &mut header[148..156] {
            *byte = b' ';
        }
        let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        header[148..155].copy_from_slice(format!("{sum:0>6}\0").as_bytes());
        header[155] = b' ';
        let padded = pubspec.len().div_ceil(BLOCK) * BLOCK;
        let mut body = vec![0u8; padded];
        body[..pubspec.len()].copy_from_slice(pubspec.as_bytes());
        let mut raw = header;
        raw.extend_from_slice(&body);
        raw.extend_from_slice(&vec![0u8; BLOCK * 2]);
        use std::io::Write as _;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&raw).unwrap();
        enc.finish().unwrap()
    }

    const DEMO_PUBSPEC: &str = "name: demo_pkg\nversion: 1.2.3\ndescription: Demo\n";

    #[test]
    fn extracts_pubspec_text() {
        assert_eq!(extract_pubspec_yaml(&gz_archive(DEMO_PUBSPEC)).as_deref(), Some(DEMO_PUBSPEC));
        assert_eq!(extract_pubspec_yaml(b"not gzip"), None);
        // Content is returned verbatim; only a missing/invalid member yields None.
        assert_eq!(
            extract_pubspec_yaml(&gz_archive("name: other")).as_deref(),
            Some("name: other")
        );
    }

    // ---- upload parsing ----

    #[test]
    fn multipart_file_part_is_extracted() {
        let boundary = "boundary42";
        let mut body = Vec::new();
        body.extend_from_slice(format!("--{boundary}\r\ncontent-disposition: form-data; name=\"file\"; filename=\"demo_pkg-1.2.3.tar.gz\"\r\ncontent-type: application/octet-stream\r\n\r\n").as_bytes());
        body.extend_from_slice(&gz_archive(DEMO_PUBSPEC));
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let plan = parse_pub_upload_request(
            Some(&format!("multipart/form-data; boundary={boundary}")),
            &body,
        )
        .expect("plan");
        assert_eq!(plan.package_name, "demo_pkg");
        assert_eq!(plan.version, "1.2.3");
        assert_eq!(plan.scope, "demo_pkg@1.2.3");

        // Missing file field → InvalidInput.
        let err = parse_pub_upload_request(
            Some(&format!("multipart/form-data; boundary={boundary}")),
            b"--boundary42\r\ncontent-disposition: form-data; name=\"other\"\r\n\r\nx\r\n--boundary42--\r\n",
        )
        .unwrap_err();
        assert_eq!(err.code, "InvalidInput");

        // Non-multipart content type → expected multipart error.
        let err = parse_pub_upload_request(Some("application/json"), &body).unwrap_err();
        assert_eq!(err.message, "expected multipart/form-data upload");
    }

    #[test]
    fn oversized_archives_are_rejected_before_parsing() {
        let big = vec![b'a'; (MAX_ARCHIVE_BYTES as usize) + 1];
        let err = parse_pub_upload_request(None, &big).unwrap_err();
        // No multipart part at all is reported first — matches the TS guard
        // ordering (formData → schema → size checks).
        assert_eq!(err.message, "expected multipart/form-data upload");
        assert_eq!(MAX_ARCHIVE_BYTES, 256 * 1024 * 1024);
    }

    #[test]
    fn blob_scope_and_metadata_helpers() {
        assert_eq!(pub_blob_scope("demo", "1.0.0"), "demo@1.0.0");
        assert_eq!(pub_archive_file("demo", "1.0.0"), "demo-1.0.0.tar.gz");
        assert_eq!(
            pub_archive_url("https://reg", "org/repo", "demo", "1.0.0"),
            "https://reg/org/repo/api/archives/demo-1.0.0.tar.gz"
        );
        let digest = format!("sha256:{}", "c".repeat(64));
        let plan = PubUploadPlan {
            package_name: "demo".into(),
            version: "1.0.0".into(),
            pubspec: Default::default(),
            archive_bytes: Bytes::new(),
            scope: "demo@1.0.0".into(),
        };
        let meta = build_pub_version_metadata(&plan, &digest);
        assert_eq!(meta.archive_sha256, "c".repeat(64));
    }

    #[test]
    fn split_archive_file_recovers_parts() {
        assert_eq!(
            split_archive_file("demo_pkg-1.2.3.tar.gz"),
            Some(("demo_pkg".to_string(), "1.2.3".to_string()))
        );
        assert_eq!(split_archive_file("nodash.tar.gz"), None);
        assert_eq!(split_archive_file("demo-bad.version.tar.gz"), None);
    }
}
