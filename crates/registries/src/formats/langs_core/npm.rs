//! npm registry adapter — port of `packages/registry-npm/src`.
//!
//! npm is a packument protocol: publishes PUT a JSON document carrying every
//! version manifest plus base64 `_attachments` tarballs; reads serve the
//! version-index packument (`GET /:pkg`), tarballs (`GET /:pkg/-/:filename`),
//! dist-tags and the `-v1/search` endpoint. Stored versions keep
//! `{ manifest, dist }` metadata where `dist` carries the strict tarball
//! coordinates (filename / blob digest / shasum / integrity / size).
//!
//! Capabilities: `proxyable` + `virtualizable`. Proxy ingest mirrors an entire
//! upstream packument (digest-verified tarballs pinned to the configured
//! upstream host); virtual repos merge member packuments (metadata merge) and
//! fan out `-v1/search`.
//!
//! Parity notes:
//! - The TS publish payload carries version manifests inline; tarball bytes are
//!   never opened server-side, so no gzip/tar parsing happens here either.
//! - The TS mirror loop fans out four concurrent tarball fetches
//!   (`mapWithBoundedConcurrency(4)`); this port processes versions
//!   sequentially — every observable store/tag outcome is identical, only the
//!   internal fetch scheduling differs.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, LazyLock, Mutex};

use axum::body::Body;
use bytes::Bytes;
use chrono::{DateTime, SecondsFormat, Utc};
use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use http::{Method, StatusCode};
use regex::Regex;
use registry::{
    AssetWriteInput, Capabilities, CommitOutcome, CommitVersionBlobInput, DependencyScanResult,
    ErrorResponseKind, FindOrCreatePackageInput, ModuleDescriptor, PackageHandle, PackageRow,
    Permission, PermissionResource, RegistryMetadata, RegistryPlugin, RegistryRequest,
    RegistryResponse, RequestCtx, ResolvedRepo, RouteEntry, RouteFlags, RouteMatch, ScanProvider,
    ScanTag, SearchVersion, ServeRegistryBlobOptions, StoreBlobWithRefInput, TagReplacement,
    UpsertVersionBlobInput, VersionBlobInput, VersionRow, VersionWriteInput, VirtualMemberResponse,
    VirtualSearchInput, basic_auth_challenge, json_response_with_etag, read_only_permission,
    registry_error_to_module_response, serve_registry_blob, sha1_hex_bytes, text_etag,
    write_permission,
};
use serde_json::{Map, Value, json};

// ---- npm-validation (port of npm-validation.ts) -----------------------------

pub const NPM_SEARCH_MAX_SIZE: usize = 250;

static NPM_NAME_STRICT: LazyLock<Regex> = LazyLock::new(|| {
    // Verbatim TS: /^(@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/
    crate::static_regex(r"^(@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*$")
});
static NPM_NAME_LEGACY: LazyLock<Regex> = LazyLock::new(|| {
    // Verbatim TS: /^(@[A-Za-z0-9-~][A-Za-z0-9-._~]*\/)?[A-Za-z0-9-~][A-Za-z0-9-._~]*$/
    crate::static_regex(r"^(@[A-Za-z0-9-~][A-Za-z0-9-._~]*/)?[A-Za-z0-9-~][A-Za-z0-9-._~]*$")
});
static NPM_VERSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    crate::static_regex(
        r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$",
    )
});
static DIST_TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| crate::static_regex(r"^[A-Za-z][A-Za-z0-9._~-]*$"));
static V_NUM_RE: LazyLock<Regex> = LazyLock::new(|| crate::static_regex(r"(?i)^v\d"));

/// Last `/`-separated segment (`basename`).
pub fn basename(name: &str) -> &str {
    match name.rfind('/') {
        Some(i) => &name[i + 1..],
        None => name,
    }
}

/// Derive the exact semver version from `<basename>-<version>.tgz`.
/// `None` when the prefix/suffix do not line up or the version is invalid.
pub fn version_from_tarball_filename(package_name: &str, filename: &str) -> Option<String> {
    let prefix = format!("{}-", basename(package_name));
    let rest = filename.strip_prefix(&prefix)?;
    let version = rest.strip_suffix(".tgz")?;
    is_valid_npm_version(version).then(|| version.to_string())
}

/// `encodeURIComponent`: escapes everything except `A-Za-z0-9-_.!~*'()`.
pub fn package_path(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for byte in name.bytes() {
        let c = byte as char;
        if c.is_ascii_alphanumeric()
            || matches!(c, '-' | '_' | '.' | '!' | '~' | '*' | '\'' | '(' | ')')
        {
            out.push(c);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

/// npm new-package rules: optional scope, URL-safe, lowercase-only, <=214 chars.
pub fn is_valid_npm_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 214 && NPM_NAME_STRICT.is_match(name)
}

/// npm legacy read/proxy rules: old public packages may contain uppercase letters.
pub fn is_valid_legacy_npm_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 214 && NPM_NAME_LEGACY.is_match(name)
}

/// Strict semver `MAJOR.MINOR.PATCH[-prerelease][+build]`; numeric prerelease
/// identifiers reject leading zeros (`01`).
pub fn is_valid_npm_version(version: &str) -> bool {
    let Some(caps) = NPM_VERSION_RE.captures(version) else {
        return false;
    };
    match caps.get(4) {
        None => true,
        Some(prerelease) => prerelease.as_str().split('.').filter(|id| !id.is_empty()).all(|id| {
            !(id.bytes().all(|b| b.is_ascii_digit()) && id.len() > 1 && id.starts_with('0'))
        }),
    }
}

/// Dist-tag rules: letter-led, `[A-Za-z0-9._~-]`, never `v<digits…>` and never
/// a valid semver version.
pub fn is_valid_dist_tag(tag: &str) -> bool {
    if tag.is_empty() || tag.len() > 214 || !DIST_TAG_RE.is_match(tag) || V_NUM_RE.is_match(tag) {
        return false;
    }
    !is_valid_npm_version(tag)
}

const TARBALL_FILENAME_MAX: usize = 512;

/// `NpmTarballFilenameSchema`: 1..=512 chars, no path separators, `.tgz`.
pub fn is_valid_tarball_filename(filename: &str) -> bool {
    !filename.is_empty()
        && filename.len() <= TARBALL_FILENAME_MAX
        && !filename.contains('/')
        && !filename.contains('\\')
        && filename.ends_with(".tgz")
}

fn is_sha256_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_sha1_hex(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `NpmStoredDistSchema` — strict shape of stored tarball coordinates.
#[derive(Clone, Debug, PartialEq)]
pub struct NpmDist {
    pub filename: String,
    pub blob_digest: String,
    pub shasum: String,
    pub integrity: String,
    pub size: i64,
}

fn dist_to_value(dist: &NpmDist) -> Value {
    json!({
        "filename": dist.filename,
        "blobDigest": dist.blob_digest,
        "shasum": dist.shasum,
        "integrity": dist.integrity,
        "size": dist.size,
    })
}

/// Parsed stored version metadata: the manifest record plus (when well-formed)
/// the tarball `dist`. Malformed halves fall back to defaults exactly like the
/// TS `parseNpmStoredVersionMetadata`; consumers never read other keys.
#[derive(Clone, Debug, PartialEq)]
pub struct NpmStoredVersionMetadata {
    pub manifest: Map<String, Value>,
    pub dist: Option<NpmDist>,
}

/// Validate `value` against `NpmStoredDistSchema` (strict object).
pub fn parse_npm_dist(value: &Value) -> Option<NpmDist> {
    let obj = value.as_object()?;
    let unexpected = obj.keys().any(|k| {
        !matches!(k.as_str(), "filename" | "blobDigest" | "shasum" | "integrity" | "size")
    });
    if unexpected {
        return None;
    }
    let filename = obj.get("filename")?.as_str()?;
    if !is_valid_tarball_filename(filename) {
        return None;
    }
    let blob_digest = obj.get("blobDigest")?.as_str()?;
    if !is_sha256_digest(blob_digest) {
        return None;
    }
    let shasum = obj.get("shasum")?.as_str()?;
    if !is_sha1_hex(shasum) {
        return None;
    }
    let integrity = obj.get("integrity")?.as_str()?;
    if integrity.is_empty() || integrity.len() > 1024 {
        return None;
    }
    let size = obj.get("size")?.as_i64()?;
    if size < 0 {
        return None;
    }
    Some(NpmDist {
        filename: filename.to_string(),
        blob_digest: blob_digest.to_string(),
        shasum: shasum.to_string(),
        integrity: integrity.to_string(),
        size,
    })
}

/// `parseNpmStoredVersionMetadata`: manifest falls back to `{}`, dist survives
/// only when it passes the strict schema.
pub fn parse_npm_stored_version_metadata(value: &Value) -> NpmStoredVersionMetadata {
    let metadata = value.as_object().cloned().unwrap_or_default();
    let manifest = match metadata.get("manifest") {
        Some(m @ Value::Object(_)) => m.as_object().cloned().unwrap_or_default(),
        _ => Map::new(),
    };
    let dist = metadata.get("dist").and_then(parse_npm_dist);
    NpmStoredVersionMetadata { manifest, dist }
}

/// A zod-issue-tree detail body shared by every schema rejection
/// (`parseRegistryInput` failure shape).
fn schema_error(code: RegistryErrorCode, message: &str, issues: Vec<Value>) -> RegistryError {
    RegistryError::new(StatusCode::BAD_REQUEST, code, message).with_detail(json!({
        "formErrors": [],
        "fieldErrors": {},
        "properties": { "input": issues },
    }))
}

fn issue(message: &str) -> Value {
    json!({ "code": "custom", "path": [], "message": message })
}

/// `parseNpmName` (legacy charset): 400 NAME_INVALID on failure.
pub fn parse_npm_name(name: &str) -> Result<String, RegistryError> {
    if is_valid_legacy_npm_name(name) {
        Ok(name.to_string())
    } else {
        Err(schema_error(
            RegistryErrorCode::NameInvalid,
            "invalid package name",
            vec![issue("invalid npm package name")],
        ))
    }
}

/// Strict new-package name (used by publish).
fn parse_strict_npm_name(name: &str) -> Result<String, RegistryError> {
    if is_valid_npm_name(name) {
        Ok(name.to_string())
    } else {
        Err(schema_error(
            RegistryErrorCode::NameInvalid,
            "invalid package name",
            vec![issue("invalid npm package name")],
        ))
    }
}

fn parse_tarball_filename(filename: &str) -> Result<(), RegistryError> {
    if is_valid_tarball_filename(filename) {
        Ok(())
    } else {
        Err(schema_error(
            RegistryErrorCode::NameInvalid,
            "invalid tarball filename",
            vec![issue("invalid tarball filename")],
        ))
    }
}

fn parse_npm_version(
    version: &str,
    code: RegistryErrorCode,
    message: &str,
) -> Result<String, RegistryError> {
    if !version.is_empty() && version.len() <= 256 && is_valid_npm_version(version) {
        Ok(version.to_string())
    } else {
        Err(schema_error(code, message, vec![issue("invalid npm version")]))
    }
}

fn parse_npm_dist_tag(tag: &str) -> Result<String, RegistryError> {
    if !tag.is_empty() && tag.len() <= 214 && is_valid_dist_tag(tag) {
        Ok(tag.to_string())
    } else {
        Err(schema_error(
            RegistryErrorCode::TagInvalid,
            "invalid dist-tag",
            vec![issue("invalid npm dist-tag")],
        ))
    }
}

// ---- npm-dist-tags (port of npm-dist-tags.ts) -------------------------------

/// Validated dist-tag assignment (`NpmDistTagAssignment`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmDistTagAssignment {
    pub tag: String,
    pub version: String,
}

fn parse_npm_dist_tag_target_version(
    version: &str,
    message: &str,
) -> Result<String, RegistryError> {
    parse_npm_version(version, RegistryErrorCode::ManifestInvalid, message)
}

/// PUT body text is a bare version, optionally double-quoted, whitespace-trimmed.
pub fn parse_npm_dist_tag_request_body(text: &str) -> Result<String, RegistryError> {
    let stripped = text.trim_matches('"').trim();
    parse_npm_dist_tag_target_version(stripped, "invalid package version")
}

/// Validate a (tag, version) assignment pair.
pub fn parse_npm_dist_tag_assignment(
    tag: &str,
    version: &str,
    version_message: &str,
) -> Result<NpmDistTagAssignment, RegistryError> {
    let parsed_tag = parse_npm_dist_tag(tag)?;
    let default_message = format!("dist-tag {parsed_tag} points to an invalid version");
    let message = if version_message.is_empty() { &default_message } else { version_message };
    Ok(NpmDistTagAssignment {
        tag: parsed_tag,
        version: parse_npm_dist_tag_target_version(version, message)?,
    })
}

// ---- npm-http (port of npm-http.ts) -----------------------------------------

/// `decodeBase64`: strict standard-alphabet attachment decoding. Whitespace is
/// ignored; empty results and malformed padding are rejected.
pub fn decode_base64(data: &Value) -> Option<Vec<u8>> {
    use base64::Engine;
    let text = data.as_str()?;
    let normalized: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if normalized.is_empty() || normalized.len() % 4 == 1 {
        return None;
    }
    if !normalized.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD.decode(normalized.as_bytes()).ok()?;
    if decoded.is_empty() { None } else { Some(decoded) }
}

// ---- npm-integrity (port of npm-integrity.ts) -------------------------------

/// Digest bundle computed over tarball bytes (`NpmTarballDigests`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmTarballDigests {
    /// Canonical CAS digest: `sha256:<hex>`.
    pub blob_digest: String,
    /// npm shasum: lowercase sha1 hex.
    pub shasum: String,
    /// Subresource-integrity style token: `sha512-<base64>`.
    pub integrity: String,
}

/// `computeDigest`: canonical sha256 CAS digest of `data`.
pub fn compute_sha256_digest(data: &[u8]) -> String {
    use sha2::Digest as _;
    format!("sha256:{}", hex::encode(sha2::Sha256::digest(data)))
}

/// `sha512b64`.
pub fn sha512_b64(data: &[u8]) -> String {
    use base64::Engine;
    use sha2::Digest as _;
    base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(data))
}

fn sha384_b64(data: &[u8]) -> String {
    use base64::Engine;
    use sha2::Digest as _;
    base64::engine::general_purpose::STANDARD.encode(sha2::Sha384::digest(data))
}

fn digest_b64(algorithm: &str, data: &[u8]) -> String {
    use base64::Engine;
    match algorithm {
        "sha1" => hex_to_b64(&sha1_hex_bytes(data)).unwrap_or_default(),
        "sha256" => {
            use sha2::Digest as _;
            base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(data))
        }
        "sha384" => sha384_b64(data),
        _ => sha512_b64(data),
    }
}

fn hex_to_b64(hex: &str) -> Option<String> {
    use base64::Engine;
    Some(base64::engine::general_purpose::STANDARD.encode(hex::decode(hex).ok()?))
}

/// `computeNpmTarballDigests`.
pub fn compute_npm_tarball_digests(data: &[u8]) -> NpmTarballDigests {
    NpmTarballDigests {
        blob_digest: compute_sha256_digest(data),
        shasum: sha1_hex_bytes(data),
        integrity: format!("sha512-{}", sha512_b64(data)),
    }
}

/// Split an SRI-style token into `(algorithm, expected)` (`integrityTokenParts`).
fn integrity_token_parts(token: &str) -> Option<(&str, &str)> {
    let value = token.split('?').next().unwrap_or("");
    let separator = value.find('-')?;
    if separator == 0 {
        return None;
    }
    let algorithm = &value[..separator];
    let expected = &value[separator + 1..];
    if !matches!(algorithm, "sha1" | "sha256" | "sha384" | "sha512") || expected.is_empty() {
        return None;
    }
    Some((algorithm, expected))
}

/// Does one SRI token match the computed digests?
fn integrity_token_matches_digests(token: &str, digests: &NpmTarballDigests, data: &[u8]) -> bool {
    let Some((algorithm, expected)) = integrity_token_parts(token) else {
        return false;
    };
    match algorithm {
        "sha512" => digests.integrity == format!("sha512-{expected}"),
        "sha1" => hex_to_b64(&digests.shasum).as_deref() == Some(expected),
        "sha256" => {
            hex_to_b64(digests.blob_digest.strip_prefix("sha256:").unwrap_or("")).as_deref()
                == Some(expected)
        }
        _ => digest_b64(algorithm, data) == expected,
    }
}

/// `upstreamDistMatchesDigests`: verify upstream `dist` claims against freshly
/// computed digests. At least one claim must be present; every present claim
/// must hold.
pub fn upstream_dist_matches_digests(
    dist_integrity: Option<&str>,
    dist_shasum: Option<&str>,
    digests: &NpmTarballDigests,
    data: &[u8],
) -> bool {
    let integrity = dist_integrity.map(str::trim).filter(|v| !v.is_empty());
    let shasum = dist_shasum.map(str::trim).filter(|v| !v.is_empty());
    if integrity.is_none() && shasum.is_none() {
        return false;
    }
    if let Some(integrity) = integrity
        && !integrity
            .split_whitespace()
            .any(|token| integrity_token_matches_digests(token, digests, data))
    {
        return false;
    }
    if let Some(shasum) = shasum
        && digests.shasum != shasum.to_lowercase()
    {
        return false;
    }
    true
}

/// `upstreamDistMatchesBytes`.
pub fn upstream_dist_matches_bytes(
    dist_integrity: Option<&str>,
    dist_shasum: Option<&str>,
    data: &[u8],
) -> bool {
    let digests = compute_npm_tarball_digests(data);
    upstream_dist_matches_digests(dist_integrity, dist_shasum, &digests, data)
}

/// `upstreamDistMatchesStored`: compare upstream `dist` claims against stored
/// metadata only (no fetch). True iff at least one claim was checked and every
/// checked claim matches.
pub fn upstream_dist_matches_stored(
    dist_integrity: Option<&str>,
    dist_shasum: Option<&str>,
    stored: &NpmDist,
) -> bool {
    let mut checked = false;
    if let Some(integrity) = dist_integrity.map(str::trim).filter(|v| !v.is_empty()) {
        checked = true;
        let tokens: Vec<&str> = integrity
            .split_whitespace()
            .map(|token| token.split('?').next().unwrap_or(""))
            .collect();
        if !tokens.contains(&stored.integrity.as_str()) {
            return false;
        }
    }
    if let Some(shasum) = dist_shasum.map(str::trim).filter(|v| !v.is_empty()) {
        checked = true;
        if shasum.to_lowercase() != stored.shasum {
            return false;
        }
    }
    checked
}

// ---- npm-publish (port of npm-publish.ts) -----------------------------------

/// One tarball publish candidate (`PublishVersion`).
#[derive(Debug)]
pub struct PublishVersion {
    pub version: String,
    pub manifest: Value,
    pub tarball: Vec<u8>,
}

/// Validated publish plan (`NpmPublishPlan`).
#[derive(Debug)]
pub enum NpmPublishPlan {
    MetadataOnly { name: String, versions: Vec<(String, Value)>, dist_tags: Vec<(String, String)> },
    Tarballs { name: String, versions: Vec<PublishVersion>, dist_tags: Vec<(String, String)> },
}

#[derive(Debug)]
pub struct PublishError {
    error: String,
    status: StatusCode,
}

impl PublishError {
    fn bad(error: impl Into<String>) -> Self {
        Self { error: error.into(), status: StatusCode::BAD_REQUEST }
    }
}

type PublishPlanResult = Result<NpmPublishPlan, PublishError>;

/// `parseNpmPublishRequest`: route the payload into the metadata-only or
/// tarballs plan, validating identities and attachments on the way.
pub fn parse_npm_publish_request(name_input: &str, raw_body: &Value) -> PublishPlanResult {
    let body = raw_body.as_object().ok_or_else(|| PublishError {
        error: "invalid publish payload".into(),
        status: StatusCode::BAD_REQUEST,
    })?;
    let name = parse_strict_npm_name(name_input).map_err(|_| PublishError {
        error: "invalid package name".into(),
        status: StatusCode::BAD_REQUEST,
    })?;
    if let Some(body_name) = body.get("name").and_then(Value::as_str)
        && body_name != name
    {
        return Err(PublishError::bad("package name in body does not match URL"));
    }

    let attachments =
        body.get("_attachments").and_then(Value::as_object).cloned().unwrap_or_default();
    let versions_obj = body.get("versions").and_then(Value::as_object).cloned().unwrap_or_default();
    let had_dist_tags = body.get("dist-tags").map(|v| !v.is_null()).unwrap_or(false);
    let mut dist_tags: Vec<(String, String)> = body
        .get("dist-tags")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect()
        })
        .unwrap_or_default();

    if attachments.is_empty() {
        let versions: Vec<(String, Value)> =
            versions_obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        return Ok(NpmPublishPlan::MetadataOnly { name, versions, dist_tags });
    }

    let base = basename(&name);
    let mut publish_versions: Vec<PublishVersion> = Vec::new();
    for (version, manifest_raw) in &versions_obj {
        parse_npm_version(version, RegistryErrorCode::ManifestInvalid, "invalid package version")
            .map_err(|_| PublishError {
            error: "invalid package version".into(),
            status: StatusCode::BAD_REQUEST,
        })?;
        let mut manifest = manifest_raw.as_object().cloned().unwrap_or_default();
        if let Some(m_name) = manifest.get("name").and_then(Value::as_str)
            && m_name != name
        {
            return Err(PublishError::bad("version manifest name does not match URL"));
        }
        if let Some(m_version) = manifest.get("version").and_then(Value::as_str)
            && m_version != *version
        {
            return Err(PublishError::bad("version manifest version does not match version key"));
        }
        manifest.insert("name".into(), Value::String(name.clone()));
        manifest.insert("version".into(), Value::String(version.clone()));

        let scoped_key = format!("{name}-{version}.tgz");
        let base_key = format!("{base}-{version}.tgz");
        let attachment_key = if attachments.contains_key(&scoped_key) {
            scoped_key
        } else if attachments.contains_key(&base_key) {
            base_key
        } else {
            return Err(PublishError::bad(format!("missing tarball attachment for {version}")));
        };
        let tarball_data = attachments
            .get(&attachment_key)
            .and_then(|entry| entry.get("data"))
            .cloned()
            .unwrap_or(Value::Null);
        let Some(tarball) = decode_base64(&tarball_data) else {
            return Err(PublishError::bad(format!("invalid tarball attachment for {version}")));
        };
        publish_versions.push(PublishVersion {
            version: version.clone(),
            manifest: Value::Object(manifest),
            tarball,
        });
    }

    if publish_versions.is_empty() {
        return Err(PublishError::bad("publish payload must include a version"));
    }
    if !had_dist_tags && publish_versions.len() == 1 {
        dist_tags.push(("latest".into(), publish_versions[0].version.clone()));
    }

    Ok(NpmPublishPlan::Tarballs { name, versions: publish_versions, dist_tags })
}

/// Minimal live-version projection used across publish flows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionIdRow {
    pub id: String,
    pub package_id: String,
    pub version: String,
}

fn version_id_of(row: &VersionRow) -> VersionIdRow {
    VersionIdRow {
        id: row.id.clone(),
        package_id: row.package_id.clone(),
        version: row.version.clone(),
    }
}

/// Object-safe async version lookup (the TS closure parameter).
#[async_trait::async_trait]
pub trait AsyncVersionLookup: Send {
    async fn lookup(&mut self, version: &str) -> Result<Option<VersionIdRow>, RegistryError>;
}

/// `resolveNpmPublishDistTags`: pre-flight every dist-tag against the published
/// set or the existing live rows; fails with the first unknown version.
pub(crate) async fn resolve_npm_publish_dist_tags(
    dist_tags: &[(String, String)],
    published_versions: &[String],
    lookup: &mut dyn AsyncVersionLookup,
) -> Result<BTreeMap<String, VersionIdRow>, String> {
    let published: std::collections::HashSet<&String> = published_versions.iter().collect();
    let mut existing_rows = BTreeMap::new();
    for (tag, version) in dist_tags {
        let assignment = parse_npm_dist_tag_assignment(
            tag,
            version,
            &format!("dist-tag {tag} points to an invalid version"),
        )
        .map_err(|_| format!("dist-tag {tag} points to an invalid version"))?;
        if published.contains(&assignment.version) {
            continue;
        }
        let row =
            lookup.lookup(&assignment.version).await.map_err(|err| err.to_string())?.ok_or_else(
                || format!("dist-tag {} points to an unknown version", assignment.tag),
            )?;
        existing_rows.insert(assignment.version, row);
    }
    Ok(existing_rows)
}

// ---- npm-metadata-only (port of npm-metadata-only.ts) -----------------------

/// Outcome of one metadata-only patch (`NpmMetadataOnlyVersionPatch`).
#[derive(Debug, PartialEq)]
pub enum MetadataOnlyPatch {
    Noop(String),
    Patch { version: String, metadata: Value },
    Invalid { error: String, status: u16 },
}

/// `buildNpmMetadataOnlyVersionPatch`: identity checks plus deprecation merge.
pub fn build_npm_metadata_only_version_patch(
    package_name: &str,
    version_input: &str,
    manifest: &Value,
    live_metadata: &Value,
) -> MetadataOnlyPatch {
    let version = match parse_npm_version(
        version_input,
        RegistryErrorCode::ManifestInvalid,
        "invalid package version",
    ) {
        Ok(v) => v,
        Err(_) => {
            return MetadataOnlyPatch::Invalid {
                error: "invalid package version".into(),
                status: 400,
            };
        }
    };

    if let Some(name) = manifest.get("name").and_then(Value::as_str)
        && name != package_name
    {
        return MetadataOnlyPatch::Invalid {
            error: "version manifest name does not match URL".into(),
            status: 400,
        };
    }
    if let Some(ver) = manifest.get("version").and_then(Value::as_str)
        && ver != version
    {
        return MetadataOnlyPatch::Invalid {
            error: "version manifest version does not match version key".into(),
            status: 400,
        };
    }
    let Some(deprecated) = manifest.get("deprecated") else {
        return MetadataOnlyPatch::Noop(version);
    };

    let metadata_obj = live_metadata.as_object().cloned().unwrap_or_default();
    let existing_manifest =
        metadata_obj.get("manifest").and_then(Value::as_object).cloned().unwrap_or_else(|| {
            Map::from_iter([
                ("name".to_string(), Value::String(package_name.to_string())),
                ("version".to_string(), Value::String(version.clone())),
            ])
        });

    let mut patched_manifest = existing_manifest;
    patched_manifest.insert("name".into(), Value::String(package_name.to_string()));
    patched_manifest.insert("version".into(), Value::String(version.clone()));
    patched_manifest.insert("deprecated".into(), deprecated.clone());

    let mut metadata = metadata_obj;
    metadata.insert("manifest".into(), Value::Object(patched_manifest));
    MetadataOnlyPatch::Patch { version, metadata: Value::Object(metadata) }
}

// ---- packument (port of packument.ts) ---------------------------------------

/// Input row for [`build_packument`].
#[derive(Debug)]
pub struct PackumentVersionRow<'a> {
    pub version: &'a str,
    pub metadata: &'a Value,
    pub created_at: DateTime<Utc>,
}

fn iso_millis(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Build an npm packument (package metadata document) from stored versions.
pub fn build_packument(
    name: &str,
    versions: &[PackumentVersionRow<'_>],
    dist_tags: &Map<String, Value>,
) -> Value {
    let mut versions_obj = Map::new();
    let mut time = Map::new();
    let mut created: Option<DateTime<Utc>> = None;
    let mut modified: Option<DateTime<Utc>> = None;

    for v in versions {
        let stored_metadata = v.metadata.as_object().cloned().unwrap_or_default();
        let stored_manifest = match stored_metadata.get("manifest") {
            Some(m @ Value::Object(_)) => m.as_object().cloned().unwrap_or_default(),
            _ => Map::new(),
        };
        let manifest: Value = if !stored_manifest.is_empty() {
            Value::Object(stored_manifest)
        } else {
            json!({ "name": name, "version": v.version })
        };
        versions_obj.insert(v.version.to_string(), manifest);
        time.insert(v.version.to_string(), Value::String(iso_millis(v.created_at)));
        created = Some(match created {
            Some(prev) if prev <= v.created_at => prev,
            _ => v.created_at,
        });
        modified = Some(match modified {
            Some(prev) if prev >= v.created_at => prev,
            _ => v.created_at,
        });
    }
    if let Some(created) = created {
        time.insert("created".into(), Value::String(iso_millis(created)));
    }
    if let Some(modified) = modified {
        time.insert("modified".into(), Value::String(iso_millis(modified)));
    }

    let latest = dist_tags.get("latest").and_then(Value::as_str).map(str::to_string);
    let latest_manifest: Option<Map<String, Value>> =
        latest.as_deref().and_then(|l| versions_obj.get(l)).and_then(|v| v.as_object().cloned());
    let description: Option<String> = latest_manifest
        .as_ref()
        .and_then(|m| m.get("description"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let readme: Option<String> = latest_manifest
        .as_ref()
        .and_then(|m| m.get("readme"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut doc = Map::new();
    doc.insert("_id".into(), Value::String(name.to_string()));
    doc.insert("name".into(), Value::String(name.to_string()));
    doc.insert("dist-tags".into(), Value::Object(dist_tags.clone()));
    doc.insert("versions".into(), Value::Object(versions_obj));
    doc.insert("time".into(), Value::Object(time));
    if let Some(description) = description {
        doc.insert("description".into(), Value::String(description.to_string()));
    }
    if let Some(readme) = readme {
        doc.insert("readme".into(), Value::String(readme.to_string()));
    }
    Value::Object(doc)
}

/// `mergePackuments`: first-writer-wins union of member packuments.
pub fn merge_packuments(parts: &[RegistryMetadata]) -> RegistryMetadata {
    let docs: Vec<Map<String, Value>> = parts
        .iter()
        .filter_map(|part| {
            let body = match &part.body {
                registry::MetadataBody::Text(text) => text.as_str(),
                registry::MetadataBody::Bytes(bytes) => std::str::from_utf8(bytes).ok()?,
            };
            serde_json::from_str::<Value>(body).ok()?.as_object().cloned()
        })
        .collect();

    let mut versions = Map::new();
    let mut dist_tags = Map::new();
    let mut time = Map::new();
    for doc in &docs {
        if let Some(obj) = doc.get("versions").and_then(Value::as_object) {
            for (version, manifest) in obj {
                versions.entry(version.clone()).or_insert_with(|| manifest.clone());
            }
        }
        if let Some(obj) = doc.get("dist-tags").and_then(Value::as_object) {
            for (tag, version) in obj {
                dist_tags.entry(tag.clone()).or_insert_with(|| version.clone());
            }
        }
        if let Some(obj) = doc.get("time").and_then(Value::as_object) {
            for (key, value) in obj {
                time.entry(key.clone()).or_insert_with(|| value.clone());
            }
        }
    }

    let mut merged = docs.first().cloned().unwrap_or_default();
    merged.insert("dist-tags".into(), Value::Object(dist_tags));
    merged.insert("versions".into(), Value::Object(versions));
    merged.insert("time".into(), Value::Object(time));

    RegistryMetadata {
        content_type: "application/json; charset=utf-8".to_string(),
        body: registry::MetadataBody::Text(Value::Object(merged).to_string()),
        headers: Vec::new(),
    }
}

// ---- shared URL/query parsing ------------------------------------------------

/// Decode one query component (`URLSearchParams` semantics: `+` is space).
fn decode_query_component(raw: &str) -> String {
    let plus_decoded = raw.replace('+', " ");
    let bytes = plus_decoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Some(byte) = bytes
                .get(i + 1..i + 3)
                .and_then(|pair| std::str::from_utf8(pair).ok())
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        {
            out.push(byte);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse a URL query string into decoded pairs, preserving order.
fn query_pairs(query: Option<&str>) -> Vec<(String, String)> {
    let Some(query) = query else { return Vec::new() };
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => (decode_query_component(key), decode_query_component(value)),
            None => (decode_query_component(pair), String::new()),
        })
        .collect()
}

fn encode_query_component(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (byte as char).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}

/// JS `Number(value)` subset sufficient for bounded integers.
fn js_number(value: &str) -> f64 {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return 0.0;
    }
    trimmed.parse::<f64>().unwrap_or(f64::NAN)
}

/// `boundedSearchInteger`: missing falls back; present-but-invalid rejects.
fn bounded_search_integer(
    value: Option<&str>,
    fallback: i64,
    min: i64,
    max: i64,
) -> Result<i64, RegistryError> {
    let Some(value) = value else { return Ok(fallback) };
    let parsed = js_number(value);
    if !parsed.is_finite()
        || parsed.fract() != 0.0
        || (parsed as i64) < min
        || (parsed as i64) > max
    {
        return Err(Errors::pagination_number_invalid(None));
    }
    Ok(parsed as i64)
}

fn query_lookup<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

// ---- npm-search (port of npm-search.ts) -------------------------------------

/// Parsed `-v1/search` query (`NpmSearchQuery`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmSearchQueryParsed {
    pub text: String,
    pub from: i64,
    pub size: i64,
}

/// `parseNpmSearchQuery` operating on the raw query string.
pub fn parse_npm_search_query(query: Option<&str>) -> Result<NpmSearchQueryParsed, RegistryError> {
    let pairs = query_pairs(query);
    let text = query_lookup(&pairs, "text").unwrap_or("").to_string();
    if text.len() > 256 {
        return Err(Errors::pagination_number_invalid(None));
    }
    let from = bounded_search_integer(query_lookup(&pairs, "from"), 0, 0, 10_000)?;
    let size =
        bounded_search_integer(query_lookup(&pairs, "size"), 20, 0, NPM_SEARCH_MAX_SIZE as i64)?;
    Ok(NpmSearchQueryParsed { text, from, size })
}

/// `buildNpmSearchObject`: render one selected version as a search hit.
pub fn build_npm_search_object(
    package_name: &str,
    selected: &SearchVersion,
    base_url: &str,
    mount_path: &str,
) -> Value {
    let manifest = parse_npm_stored_version_metadata(&selected.metadata).manifest;
    let description = manifest.get("description").and_then(Value::as_str).unwrap_or("");
    let keywords = manifest.get("keywords").cloned().unwrap_or_else(|| Value::Array(vec![]));
    let keywords = if keywords.is_array() { keywords } else { Value::Array(vec![]) };
    json!({
        "package": {
            "name": package_name,
            "version": selected.version,
            "description": description,
            "keywords": keywords,
            "date": iso_millis(selected.created_at),
            "links": {
                "npm": format!("{base_url}/{mount_path}/{}", package_path(package_name)),
            },
            "publisher": { "username": "hootifactory", "email": "" },
            "maintainers": [{ "username": "hootifactory", "email": "" }],
        },
        "score": { "final": 1, "detail": { "quality": 1, "popularity": 1, "maintenance": 1 } },
        "searchScore": 1,
    })
}

/// `buildNpmSearchResponse`.
pub fn build_npm_search_response(objects: Vec<Value>, total: i64, time: Option<String>) -> Value {
    json!({
        "objects": objects,
        "total": total,
        "time": time.unwrap_or_else(|| iso_millis(Utc::now())),
    })
}

// ---- npm-virtual-search (port of npm-virtual-search.ts) ---------------------

const NPM_MEMBER_SEARCH_SIZE: i64 = 250;

/// Virtual-search window (`npmSearchWindow`; looser caps than the direct
/// search endpoint).
pub fn npm_search_window(query: Option<&str>) -> Result<(i64, i64), RegistryError> {
    let pairs = query_pairs(query);
    let from = bounded_search_integer(query_lookup(&pairs, "from"), 0, 0, 10_000)?;
    let size = bounded_search_integer(query_lookup(&pairs, "size"), 20, 0, 100)?;
    Ok((from, size))
}

/// Rewrite the query string setting `key=value` at the first occurrence,
/// dropping later duplicates (`URLSearchParams.set`).
fn set_query_param(query: Option<&str>, key: &str, value: &str) -> String {
    let pairs = query_pairs(query);
    let mut out = String::new();
    let mut replaced = false;
    for (k, v) in pairs {
        if k == key {
            if replaced {
                continue;
            }
            replaced = true;
            if !out.is_empty() {
                out.push('&');
            }
            out.push_str(&format!("{k}={}", encode_query_component(value)));
        } else {
            if !out.is_empty() {
                out.push('&');
            }
            out.push_str(&format!("{}={}", encode_query_component(&k), encode_query_component(&v)));
        }
    }
    if !replaced {
        if !out.is_empty() {
            out.push('&');
        }
        out.push_str(&format!("{key}={}", encode_query_component(value)));
    }
    out
}

/// `allNpmSearchResultsRequest`: reset the member window to page zero at the
/// member page size, keeping method/headers/other params intact.
pub fn all_npm_search_results_request(req: &mut RegistryRequest) {
    let query = req.uri().query().map(str::to_string);
    let once = set_query_param(query.as_deref(), "from", "0");
    let rewritten = format!(
        "{}?{}",
        req.uri().path(),
        set_query_param(Some(&once), "size", &NPM_MEMBER_SEARCH_SIZE.to_string()),
    );
    // invariant: path/query recombined from an already-parsed request URI
    #[allow(clippy::expect_used)]
    let uri = http::Uri::builder()
        .path_and_query(rewritten)
        .build()
        .expect("rewritten member search URI");
    *req.uri_mut() = uri;
}

/// `parseNpmSearchBody`: object with an `objects` array; numeric total optional.
pub fn parse_npm_search_body(value: &Value) -> Option<Map<String, Value>> {
    let obj = value.as_object()?;
    if !obj.get("objects").map(Value::is_array).unwrap_or(false) {
        return None;
    }
    if let Some(total) = obj.get("total")
        && !total.is_number()
    {
        return None;
    }
    Some(obj.clone())
}

/// Replace `/memberMount/` markers in every link value with the virtual mount.
fn rewrite_mount_path_in_url(
    value: &str,
    member_mount_path: &str,
    virtual_mount_path: &str,
) -> String {
    let marker = format!("/{}/", member_mount_path.trim_matches('/'));
    if !value.contains(&marker) {
        return value.to_string();
    }
    value.replace(&marker, &format!("/{}/", virtual_mount_path.trim_matches('/')))
}

/// `rewriteNpmSearchBodyLinks`.
pub fn rewrite_npm_search_body_links(
    body: &mut Map<String, Value>,
    member_mount_path: &str,
    virtual_mount_path: &str,
) {
    if member_mount_path == virtual_mount_path {
        return;
    }
    let Some(objects) = body.get_mut("objects").and_then(Value::as_array_mut) else {
        return;
    };
    for object in objects.iter_mut() {
        let Some(package) = object.get_mut("package").and_then(Value::as_object_mut) else {
            continue;
        };
        let Some(links) = package.get_mut("links").and_then(Value::as_object_mut) else {
            continue;
        };
        for (_, link) in links.iter_mut() {
            if let Value::String(url) = link {
                let rewritten =
                    rewrite_mount_path_in_url(url, member_mount_path, virtual_mount_path);
                *url = rewritten;
            }
        }
    }
}

/// `mergeNpmSearchBodies`: dedupe by first `package.name`, then slice.
pub fn merge_npm_search_bodies(
    bodies: Vec<Option<Map<String, Value>>>,
    from: i64,
    size: i64,
) -> (Vec<Value>, i64) {
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut items: Vec<Value> = Vec::new();
    for body in bodies.into_iter().flatten() {
        let objects = body.get("objects").and_then(Value::as_array).cloned().unwrap_or_default();
        for object in objects {
            let key = object
                .get("package")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .map(str::to_string);
            match key {
                None => continue,
                Some(key) if seen.contains(&key) => continue,
                Some(key) => {
                    seen.insert(key);
                    items.push(object);
                }
            }
        }
    }
    let total = items.len() as i64;
    let start = (from.max(0) as usize).min(items.len());
    let end = (start + size.max(0) as usize).min(items.len());
    (items[start..end].to_vec(), total)
}

// ---- npm-proxy (port of npm-proxy.ts) ---------------------------------------

/// Loose upstream `dist` view (`NpmUpstreamDist`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NpmUpstreamDist {
    pub integrity: Option<String>,
    pub shasum: Option<String>,
    pub tarball: Option<String>,
}

/// Parsed upstream packument (`NpmUpstreamPackument`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NpmUpstreamPackument {
    pub versions: BTreeMap<String, Value>,
    pub dist_tags: BTreeMap<String, String>,
}

/// Normalized upstream manifest (`NpmProxyManifest`).
#[derive(Debug)]
pub struct NpmProxyManifest {
    pub manifest: Value,
    pub upstream_dist: NpmUpstreamDist,
    pub tarball_url: String,
}

/// `parseNpmUpstreamPackument`: keep object manifests and string dist-tags only.
pub fn parse_npm_upstream_packument(value: &Value) -> Option<NpmUpstreamPackument> {
    let obj = value.as_object()?;
    let mut versions = BTreeMap::new();
    for (version, manifest) in obj.get("versions").and_then(Value::as_object).unwrap_or(&Map::new())
    {
        if let Some(record) = manifest.as_object() {
            versions.insert(version.clone(), Value::Object(record.clone()));
        }
    }
    let mut dist_tags = BTreeMap::new();
    for (tag, version) in obj.get("dist-tags").and_then(Value::as_object).unwrap_or(&Map::new()) {
        if let Some(v) = version.as_str() {
            dist_tags.insert(tag.clone(), v.to_string());
        }
    }
    Some(NpmUpstreamPackument { versions, dist_tags })
}

/// Host (authority minus userinfo) of an absolute http(s) URL.
pub fn npm_upstream_host(upstream_base: &str) -> Option<String> {
    let rest =
        upstream_base.strip_prefix("https://").or_else(|| upstream_base.strip_prefix("http://"))?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let mut authority = &rest[..authority_end];
    if let Some(at) = authority.rfind('@') {
        // Userinfo credentials never participate in host matching.
        authority = &authority[at + 1..];
    }
    if authority.is_empty() || (!authority.contains('.') && authority != "localhost") {
        return None;
    }
    Some(authority.to_string())
}

/// `npmUpstreamPackumentUrl`.
pub fn npm_upstream_packument_url(upstream_base: &str, package_name: &str) -> String {
    format!("{}/{package_name}", upstream_base.trim_end_matches('/'))
}

/// `isNpmTarballUrlOnUpstreamHost`: untrusted JSON URLs stay on the pin host.
pub fn is_tarball_url_on_upstream_host(tarball_url: &str, upstream_host: &str) -> bool {
    npm_upstream_host(tarball_url).as_deref() == Some(upstream_host)
}

/// `normalizeUpstreamDist` (loose object with bounded string lengths).
pub fn normalize_upstream_dist(value: &Value) -> Option<NpmUpstreamDist> {
    let obj = value.as_object()?;
    let integrity = match obj.get("integrity") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.is_empty() && s.len() <= 4096 => Some(s.clone()),
        Some(_) => return None,
    };
    let shasum = match obj.get("shasum") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.is_empty() && s.len() <= 256 => Some(s.clone()),
        Some(_) => return None,
    };
    let tarball = match obj.get("tarball") {
        Some(Value::String(s)) if !s.is_empty() && s.len() <= 4096 => Some(s.clone()),
        _ => return None,
    };
    Some(NpmUpstreamDist { integrity, shasum, tarball })
}

/// `normalizeNpmProxyManifest`: usable identity + tarball URL, name/version
/// forced onto the manifest.
pub fn normalize_npm_proxy_manifest(
    package_name: &str,
    version: &str,
    manifest_raw: &Value,
) -> Option<NpmProxyManifest> {
    let mut manifest = manifest_raw.as_object()?.clone();
    if let Some(name) = manifest.get("name").and_then(Value::as_str)
        && name != package_name
    {
        return None;
    }
    if let Some(ver) = manifest.get("version").and_then(Value::as_str)
        && ver != version
    {
        return None;
    }
    let upstream_dist = normalize_upstream_dist(manifest.get("dist").unwrap_or(&Value::Null))?;
    let tarball_url = upstream_dist.tarball.clone()?;
    manifest.insert("name".into(), Value::String(package_name.to_string()));
    manifest.insert("version".into(), Value::String(version.to_string()));
    Some(NpmProxyManifest { manifest: Value::Object(manifest), upstream_dist, tarball_url })
}

/// `buildNpmLocalTarballUrl`.
pub fn build_local_tarball_url(
    base_url: &str,
    mount_path: &str,
    package_name: &str,
    filename: &str,
) -> String {
    format!("{base_url}/{mount_path}/{}/-/{filename}", package_path(package_name))
}

/// `rewriteNpmProxyManifestForExistingDist`: point the manifest at the locally
/// stored tarball while keeping its verified checksums.
pub fn rewrite_proxy_manifest_for_existing_dist(
    manifest: &Value,
    upstream_dist: &NpmUpstreamDist,
    existing_dist: &NpmDist,
    base_url: &str,
    mount_path: &str,
    package_name: &str,
) -> Value {
    let mut manifest_obj = manifest.as_object().cloned().unwrap_or_default();
    let mut dist = Map::new();
    if let Some(integrity) = &upstream_dist.integrity {
        dist.insert("integrity".into(), Value::String(integrity.clone()));
    }
    if let Some(shasum) = &upstream_dist.shasum {
        dist.insert("shasum".into(), Value::String(shasum.clone()));
    }
    if let Some(tarball) = &upstream_dist.tarball {
        dist.insert("tarball".into(), Value::String(tarball.clone()));
    }
    dist.insert(
        "tarball".into(),
        Value::String(build_local_tarball_url(
            base_url,
            mount_path,
            package_name,
            &existing_dist.filename,
        )),
    );
    dist.insert("shasum".into(), Value::String(existing_dist.shasum.clone()));
    dist.insert("integrity".into(), Value::String(existing_dist.integrity.clone()));
    manifest_obj.insert("dist".into(), Value::Object(dist));
    Value::Object(manifest_obj)
}

/// `buildNpmMirroredDist`: local dist metadata derived from verified bytes.
pub fn build_mirrored_dist(
    package_name: &str,
    version: &str,
    upstream_dist: &NpmUpstreamDist,
    tarball: &[u8],
    digests: &NpmTarballDigests,
    base_url: &str,
    mount_path: &str,
) -> (Value, NpmDist) {
    let filename = format!("{}-{version}.tgz", basename(package_name));
    let tarball_url = build_local_tarball_url(base_url, mount_path, package_name, &filename);
    let mut manifest_dist = Map::new();
    if let Some(integrity) = &upstream_dist.integrity {
        manifest_dist.insert("integrity".into(), Value::String(integrity.clone()));
    }
    if let Some(shasum) = &upstream_dist.shasum {
        manifest_dist.insert("shasum".into(), Value::String(shasum.clone()));
    }
    if let Some(tarball) = &upstream_dist.tarball {
        manifest_dist.insert("tarball".into(), Value::String(tarball.clone()));
    }
    manifest_dist.insert("tarball".into(), Value::String(tarball_url));
    manifest_dist.insert("shasum".into(), Value::String(digests.shasum.clone()));
    manifest_dist.insert("integrity".into(), Value::String(digests.integrity.clone()));

    let dist = NpmDist {
        filename,
        blob_digest: digests.blob_digest.clone(),
        shasum: digests.shasum.clone(),
        integrity: digests.integrity.clone(),
        size: tarball.len() as i64,
    };
    (Value::Object(manifest_dist), dist)
}

/// `inheritUrlCredentials` (packages/core/src/net.ts): copy base userinfo onto
/// a same-host target that carries none.
pub fn inherit_url_credentials(target: &str, base: &str) -> String {
    fn split_authority(url: &str) -> Option<(Option<String>, String)> {
        let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"))?;
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..end];
        match authority.rfind('@') {
            Some(at) => Some((Some(authority[..at].to_string()), authority[at + 1..].to_string())),
            None => Some((None, authority.to_string())),
        }
    }
    let Some((base_userinfo, base_host)) = split_authority(base) else {
        return target.to_string();
    };
    let Some(base_userinfo) = base_userinfo.filter(|u| !u.is_empty()) else {
        return target.to_string();
    };
    let Some((target_userinfo, target_host)) = split_authority(target) else {
        return target.to_string();
    };
    if target_userinfo.is_some() || target_host != base_host {
        return target.to_string();
    }
    // invariant: split_authority(target) succeeded, so target carries a known scheme
    #[allow(clippy::expect_used)]
    let scheme_len = target.find("://").expect("checked scheme") + 3;
    format!("{}{}@{}", &target[..scheme_len], base_userinfo, &target[scheme_len..])
}

/// Tag replacement triple feeding `tags.replace`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagReplacementInput {
    pub tag: String,
    pub version: String,
    pub version_id: String,
}

/// `resolveNpmProxyDistTags`: keep tags whose version was actually ingested.
pub fn resolve_npm_proxy_dist_tags(
    dist_tags: &BTreeMap<String, String>,
    versions_by_name: &BTreeMap<String, VersionIdRow>,
) -> Vec<TagReplacementInput> {
    let mut desired = Vec::new();
    for (tag, version) in dist_tags {
        if !is_valid_dist_tag(tag) {
            continue;
        }
        if let Some(row) = versions_by_name.get(version) {
            desired.push(TagReplacementInput {
                tag: tag.clone(),
                version: row.version.clone(),
                version_id: row.id.clone(),
            });
        }
    }
    desired
}

// ---- npm-publish-lifecycle (port of npm-publish-lifecycle.ts) ---------------

/// `buildNpmPublishedDist`: local dist block stamped onto the manifest.
pub fn build_published_dist(
    package_name: &str,
    version: &str,
    tarball: &[u8],
    blob_digest: &str,
    base_url: &str,
    mount_path: &str,
) -> (Value, NpmDist) {
    let filename = format!("{}-{version}.tgz", basename(package_name));
    let shasum = sha1_hex_bytes(tarball);
    let integrity = format!("sha512-{}", sha512_b64(tarball));
    let tarball_url =
        format!("{base_url}/{mount_path}/{}/-/{filename}", package_path(package_name));
    let manifest_dist = json!({
        "tarball": tarball_url,
        "shasum": shasum,
        "integrity": integrity,
    });
    let dist = NpmDist {
        filename,
        blob_digest: blob_digest.to_string(),
        shasum,
        integrity,
        size: tarball.len() as i64,
    };
    (manifest_dist, dist)
}

fn json_status_response(status: StatusCode, body: &Value) -> RegistryResponse {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    let mut response = RegistryResponse::new(Body::from(bytes));
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::header::HeaderValue::from_static("application/json; charset=utf-8"),
    );
    response
}

fn single_error_json(message: &str, status: StatusCode) -> RegistryResponse {
    json_status_response(status, &json!({ "error": message }))
}

async fn find_live_version_row(
    ctx: &RequestCtx,
    pkg: &PackageHandle,
    version: &str,
) -> Result<Option<VersionRow>, RegistryError> {
    ctx.data.find_live_version(pkg, version).await
}

fn blob_scope_for(name: &str, version: &str) -> String {
    format!("{name}@{version}")
}

/// `handleNpmPublish`.
pub async fn handle_npm_publish(
    name: &str,
    body_bytes: &[u8],
    ctx: &RequestCtx,
) -> Result<RegistryResponse, RegistryError> {
    let raw_body: Value = serde_json::from_slice(body_bytes).unwrap_or(Value::Null);
    let plan = match parse_npm_publish_request(name, &raw_body) {
        Ok(plan) => plan,
        Err(err) => return Ok(single_error_json(&err.error, err.status)),
    };
    match plan {
        NpmPublishPlan::MetadataOnly { name, versions, dist_tags } => {
            update_metadata_only(&name, versions, dist_tags, ctx).await
        }
        NpmPublishPlan::Tarballs { name, versions, dist_tags } => {
            publish_tarballs(&name, versions, dist_tags, ctx).await
        }
    }
}

struct PublishLookup<'a> {
    ctx: &'a RequestCtx,
    pkg: Option<PackageHandle>,
}

#[async_trait::async_trait]
impl AsyncVersionLookup for PublishLookup<'_> {
    async fn lookup(&mut self, version: &str) -> Result<Option<VersionIdRow>, RegistryError> {
        match &self.pkg {
            Some(pkg) => {
                Ok(self.ctx.data.find_live_version(pkg, version).await?.as_ref().map(version_id_of))
            }
            None => Ok(None),
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "linear multi-tarball transaction keeps rollback ordering auditable"
)]
async fn publish_tarballs(
    name: &str,
    versions: Vec<PublishVersion>,
    dist_tags: Vec<(String, String)>,
    ctx: &RequestCtx,
) -> Result<RegistryResponse, RegistryError> {
    let existing_pkg = ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, name).await?;

    let published_versions: Vec<String> = versions.iter().map(|v| v.version.clone()).collect();
    let dist_tag_targets = resolve_npm_publish_dist_tags(
        &dist_tags,
        &published_versions,
        &mut PublishLookup { ctx, pkg: existing_pkg.as_ref().map(PackageHandle::from) },
    )
    .await;
    let dist_tag_targets = match dist_tag_targets {
        Ok(rows) => rows,
        Err(err) => return Ok(single_error_json(&err, StatusCode::BAD_REQUEST)),
    };

    let scope =
        name.starts_with('@').then(|| name.split('/').next().unwrap_or_default().to_string());
    let pkg = match existing_pkg {
        Some(pkg) => pkg,
        None => {
            ctx.data
                .find_or_create_package(&FindOrCreatePackageInput {
                    name: name.to_string(),
                    namespace: scope,
                })
                .await?
        }
    };
    let handle = PackageHandle::from(&pkg);

    let mut reserved_versions: std::collections::HashSet<String> = std::collections::HashSet::new();
    for version in &published_versions {
        if ctx.data.version_exists(&handle, version).await? {
            reserved_versions.insert(version.clone());
        }
    }

    let mut version_rows: BTreeMap<String, VersionIdRow> = BTreeMap::new();
    for version_payload in &versions {
        // Any version row, including a retention tombstone, reserves the version.
        if reserved_versions.contains(&version_payload.version) {
            return Ok(single_error_json(
                &format!(
                    "cannot publish over the previously published version {}",
                    version_payload.version
                ),
                StatusCode::FORBIDDEN,
            ));
        }

        let blob_scope = blob_scope_for(name, &version_payload.version);
        let stored = ctx
            .data
            .store_blob_with_ref(StoreBlobWithRefInput {
                data: Bytes::from(version_payload.tarball.clone()),
                media_type: Some("application/octet-stream".to_string()),
                kind: "npm_tarball".to_string(),
                scope: blob_scope.clone(),
                asset: None,
            })
            .await?;
        let (manifest_dist, dist) = build_published_dist(
            name,
            &version_payload.version,
            &version_payload.tarball,
            &stored.digest,
            &ctx.base_url,
            &ctx.repo.mount_path,
        );
        let mut manifest = version_payload.manifest.as_object().cloned().unwrap_or_default();
        let mut merged_dist =
            manifest.remove("dist").and_then(|d| d.as_object().cloned()).unwrap_or_default();
        if let Value::Object(overlay) = &manifest_dist {
            for (key, value) in overlay {
                merged_dist.insert(key.clone(), value.clone());
            }
        }
        manifest.insert("dist".into(), Value::Object(merged_dist));

        let result = ctx
            .data
            .commit_or_release_blob(CommitVersionBlobInput {
                stored,
                kind: "npm_tarball".to_string(),
                scope: blob_scope,
                package: handle.clone(),
                version: version_payload.version.clone(),
                metadata: json!({
                    "manifest": Value::Object(manifest),
                    "dist": dist_to_value(&dist),
                }),
                size_bytes: version_payload.tarball.len() as i64,
                scan: ScanTag {
                    name: Some(name.to_string()),
                    version: Some(version_payload.version.clone()),
                    media_type: Some("application/octet-stream".to_string()),
                },
                asset: Some(AssetWriteInput {
                    role: "npm_tarball".to_string(),
                    scope: Some(blob_scope_for(name, &version_payload.version)),
                    path: Some(dist.filename.clone()),
                    media_type: Some("application/octet-stream".to_string()),
                    metadata: Some(json!({
                        "shasum": dist.shasum,
                        "integrity": dist.integrity,
                    })),
                    ..AssetWriteInput::default()
                }),
            })
            .await?;
        match result {
            CommitOutcome::Conflict => {
                return Ok(single_error_json(
                    &format!(
                        "cannot publish over the previously published version {}",
                        version_payload.version
                    ),
                    StatusCode::FORBIDDEN,
                ));
            }
            CommitOutcome::Created { version_id } => {
                version_rows.insert(
                    version_payload.version.clone(),
                    VersionIdRow {
                        id: version_id,
                        package_id: handle.id.clone(),
                        version: version_payload.version.clone(),
                    },
                );
            }
        }
    }

    for (tag, version) in &dist_tags {
        let row = version_rows.get(version).or_else(|| dist_tag_targets.get(version)).ok_or_else(
            || {
                RegistryError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    RegistryErrorCode::Unsupported,
                    format!("validated npm dist-tag {tag} lost version {version}"),
                )
            },
        )?;
        ctx.data.set_tag(&handle, tag, &row.id).await?;
    }
    let latest = dist_tags.iter().find(|(tag, _)| tag == "latest").map(|(_, v)| v.clone());
    if let Some(latest_version) = &latest {
        ctx.data.update_latest_version(&handle, Some(latest_version)).await?;
    }

    Ok(json_status_response(StatusCode::CREATED, &json!({ "success": true })))
}

async fn update_metadata_only(
    name: &str,
    versions: Vec<(String, Value)>,
    dist_tags: Vec<(String, String)>,
    ctx: &RequestCtx,
) -> Result<RegistryResponse, RegistryError> {
    if versions.is_empty() {
        return Ok(single_error_json(
            "publish payload must include a version",
            StatusCode::BAD_REQUEST,
        ));
    }

    let pkg = ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, name).await?;
    let Some(pkg) = pkg else {
        let first_version = versions[0].0.clone();
        return Ok(single_error_json(
            &format!("missing tarball attachment for {first_version}"),
            StatusCode::BAD_REQUEST,
        ));
    };
    let handle = PackageHandle::from(&pkg);

    let live_rows = ctx.data.list_live_versions(&handle, Default::default()).await?;
    let mut version_rows: BTreeMap<String, VersionIdRow> = BTreeMap::new();
    for (version, manifest_raw) in &versions {
        let Some(live) = live_rows.iter().find(|row| &row.version == version) else {
            return Ok(single_error_json(
                &format!("version not found: {version}"),
                StatusCode::NOT_FOUND,
            ));
        };
        let patch =
            build_npm_metadata_only_version_patch(name, version, manifest_raw, &live.metadata);
        let (patched_version, metadata) = match patch {
            MetadataOnlyPatch::Noop(v) => (v, None),
            MetadataOnlyPatch::Patch { version, metadata } => (version, Some(metadata)),
            MetadataOnlyPatch::Invalid { error, status } => {
                let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
                return Ok(single_error_json(&error, status));
            }
        };
        let live_row =
            live_rows.iter().find(|row| row.version == patched_version).ok_or_else(|| {
                RegistryError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    RegistryErrorCode::Unsupported,
                    format!("npm metadata-only patch lost version {patched_version}"),
                )
            })?;
        version_rows.insert(patched_version.clone(), version_id_of(live_row));
        if let Some(metadata) = metadata {
            ctx.data
                .upsert_package_version(VersionWriteInput {
                    package: handle.clone(),
                    version: patched_version,
                    metadata,
                    size_bytes: live.size_bytes,
                })
                .await?;
        }
    }

    for (tag, version) in &dist_tags {
        let assignment = match parse_npm_dist_tag_assignment(
            tag,
            version,
            &format!("dist-tag {tag} points to an invalid version"),
        ) {
            Ok(a) => a,
            Err(_) => {
                return Ok(single_error_json(
                    &format!("dist-tag {tag} points to an invalid version"),
                    StatusCode::BAD_REQUEST,
                ));
            }
        };
        let row = match version_rows.get(&assignment.version) {
            Some(row) => Some(row.clone()),
            None => find_live_version_row(ctx, &handle, &assignment.version)
                .await?
                .as_ref()
                .map(version_id_of),
        };
        let Some(row) = row else {
            return Ok(single_error_json(
                &format!("dist-tag {} points to an unknown version", assignment.tag),
                StatusCode::BAD_REQUEST,
            ));
        };
        ctx.data.set_tag(&handle, &assignment.tag, &row.id).await?;
        if assignment.tag == "latest" {
            ctx.data.update_latest_version(&handle, Some(&assignment.version)).await?;
        }
    }

    Ok(json_status_response(StatusCode::OK, &json!({ "success": true })))
}

// ---- npm-proxy-lifecycle (port of npm-proxy-lifecycle.ts) -------------------

/// Mirrored-tarball fetch cap parity: packument reads cap at min(upload cap, 10 MiB).
const NPM_PROXY_PACKUMENT_MAX_BYTES: u64 = 10 * 1024 * 1024;

/// `handleNpmProxyIngest`: mirror an upstream packument (all versions) into
/// this proxy repo. `true` on success.
#[expect(
    clippy::too_many_lines,
    reason = "linear mirror transaction keeps fetch and persistence ordering auditable"
)]
pub async fn handle_npm_proxy_ingest(
    pkg_name: &str,
    upstream_base: &str,
    ctx: &RequestCtx,
) -> bool {
    if !is_valid_legacy_npm_name(pkg_name) {
        return false;
    }
    let Some(upstream_pin) = npm_upstream_host(upstream_base) else {
        return false;
    };
    let Some(packument) = fetch_npm_upstream_packument(upstream_base, pkg_name, ctx).await else {
        return false;
    };

    let scope = pkg_name
        .starts_with('@')
        .then(|| pkg_name.split('/').next().unwrap_or_default().to_string());
    let mut pkg: Option<PackageHandle> =
        match ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, pkg_name).await {
            Ok(Some(row)) => Some(PackageHandle::from(&row)),
            Ok(None) => None,
            Err(_) => return false,
        };
    let mut ingested_versions: BTreeMap<String, VersionIdRow> = BTreeMap::new();
    let mut live_versions: BTreeMap<String, VersionRow> = BTreeMap::new();
    if let Some(handle) = &pkg {
        match ctx.data.list_live_versions(handle, Default::default()).await {
            Ok(rows) => {
                for row in rows {
                    live_versions.insert(row.version.clone(), row);
                }
            }
            Err(_) => return false,
        }
    }

    for (version, manifest_raw) in &packument.versions {
        if !is_valid_npm_version(version) {
            continue;
        }
        let Some(proxy_manifest) = normalize_npm_proxy_manifest(pkg_name, version, manifest_raw)
        else {
            continue;
        };
        let mut manifest = proxy_manifest.manifest.clone();
        let upstream_dist = &proxy_manifest.upstream_dist;
        let tarball_url = proxy_manifest.tarball_url.clone();

        let existing_version = live_versions.get(version);
        let existing_metadata =
            existing_version.map(|row| parse_npm_stored_version_metadata(&row.metadata));
        let existing_dist = existing_metadata.as_ref().and_then(|meta| meta.dist.clone());

        if let (Some(handle), Some(existing_row), Some(existing_dist)) =
            (pkg.as_ref(), existing_version, existing_dist.as_ref())
            && upstream_dist_matches_stored(
                upstream_dist.integrity.as_deref(),
                upstream_dist.shasum.as_deref(),
                existing_dist,
            )
        {
            let rewritten = rewrite_proxy_manifest_for_existing_dist(
                &manifest,
                upstream_dist,
                existing_dist,
                &ctx.base_url,
                &ctx.repo.mount_path,
                pkg_name,
            );
            if existing_metadata.as_ref().map(|meta| Value::Object(meta.manifest.clone())).as_ref()
                == Some(&rewritten)
            {
                ingested_versions.insert(
                    version.clone(),
                    VersionIdRow {
                        id: existing_row.id.clone(),
                        package_id: existing_row.package_id.clone(),
                        version: version.clone(),
                    },
                );
                continue;
            }
            let mut metadata = Map::new();
            metadata.insert("manifest".into(), rewritten);
            metadata.insert("dist".into(), dist_to_value(existing_dist));
            match ctx
                .data
                .upsert_package_version(VersionWriteInput {
                    package: handle.clone(),
                    version: version.clone(),
                    metadata: Value::Object(metadata),
                    size_bytes: existing_dist.size,
                })
                .await
            {
                Ok(version_id) => {
                    ingested_versions.insert(
                        version.clone(),
                        VersionIdRow {
                            id: version_id,
                            package_id: handle.id.clone(),
                            version: version.clone(),
                        },
                    );
                }
                Err(_) => return false,
            }
            continue;
        }

        let Some(verified) = fetch_verified_npm_tarball(
            &tarball_url,
            upstream_base,
            &upstream_pin,
            upstream_dist,
            ctx,
        )
        .await
        else {
            continue;
        };
        let (digests, tarball) = verified;

        let target_pkg = match pkg.as_ref() {
            Some(handle) => handle.clone(),
            None => match ctx
                .data
                .find_or_create_package(&FindOrCreatePackageInput {
                    name: pkg_name.to_string(),
                    namespace: scope.clone(),
                })
                .await
            {
                Ok(row) => {
                    let handle = PackageHandle::from(&row);
                    pkg = Some(handle.clone());
                    handle
                }
                Err(_) => return false,
            },
        };

        let previous_digest = existing_dist.as_ref().map(|d| d.blob_digest.clone());
        let (manifest_dist, dist) = build_mirrored_dist(
            pkg_name,
            version,
            upstream_dist,
            &tarball,
            &digests,
            &ctx.base_url,
            &ctx.repo.mount_path,
        );
        if let Some(manifest_obj) = manifest.as_object_mut() {
            manifest_obj.insert("dist".into(), manifest_dist);
        }
        let outcome = ctx
            .data
            .upsert_package_version_with_blob_ref(UpsertVersionBlobInput {
                package: target_pkg.clone(),
                version: version.clone(),
                metadata: json!({ "manifest": manifest, "dist": dist_to_value(&dist) }),
                size_bytes: tarball.len() as i64,
                scan: Some(ScanTag {
                    name: Some(pkg_name.to_string()),
                    version: Some(version.clone()),
                    media_type: Some("application/octet-stream".to_string()),
                }),
                blob: VersionBlobInput {
                    data: Bytes::from(tarball),
                    media_type: Some("application/octet-stream".to_string()),
                    kind: "npm_tarball".to_string(),
                    scope: blob_scope_for(pkg_name, version),
                    previous_digest,
                    asset: None,
                },
            })
            .await;
        let Ok(outcome) = outcome else { return false };
        if outcome.stored.digest != dist.blob_digest {
            // Parity: TS throws here, failing the whole ingest.
            return false;
        }
        ingested_versions.insert(
            version.clone(),
            VersionIdRow {
                id: outcome.version_id,
                package_id: target_pkg.id.clone(),
                version: version.clone(),
            },
        );
    }

    let Some(handle) = pkg else { return false };
    let desired: Vec<TagReplacement> =
        resolve_npm_proxy_dist_tags(&packument.dist_tags, &ingested_versions)
            .into_iter()
            .map(|t| TagReplacement { tag: t.tag, version: t.version, version_id: t.version_id })
            .collect();
    ctx.data.replace_tags(&handle, &desired).await.is_ok()
}

async fn fetch_npm_upstream_packument(
    upstream_base: &str,
    package_name: &str,
    ctx: &RequestCtx,
) -> Option<NpmUpstreamPackument> {
    let upstream_pin = npm_upstream_host(upstream_base)?;
    let url = npm_upstream_packument_url(upstream_base, package_name);
    let client = crate::formats::systems::support::safe_client()?;
    let response = hooti_core::safe_fetch(
        client,
        &url,
        hooti_core::SafeFetchOptions {
            allowed_hosts: Some(vec![upstream_pin]),
            enforce_public_network: ctx.limits.enforce_public_network,
            ..hooti_core::SafeFetchOptions::default()
        },
    )
    .await
    .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let cap = ctx.limits.max_upload_bytes.min(NPM_PROXY_PACKUMENT_MAX_BYTES);
    let bytes = response.bytes().await.ok()?;
    if bytes.len() as u64 > cap {
        return None;
    }
    let decoded: Value = serde_json::from_slice(&bytes).ok()?;
    parse_npm_upstream_packument(&decoded)
}

type VerifiedTarball = (NpmTarballDigests, Vec<u8>);

async fn fetch_verified_npm_tarball(
    tarball_url: &str,
    upstream_base: &str,
    upstream_host: &str,
    upstream_dist: &NpmUpstreamDist,
    ctx: &RequestCtx,
) -> Option<VerifiedTarball> {
    // Upstream packument JSON is untrusted; tarballs must stay on the configured host.
    if !is_tarball_url_on_upstream_host(tarball_url, upstream_host) {
        return None;
    }
    let client = crate::formats::systems::support::safe_client()?;
    let response = hooti_core::safe_fetch(
        client,
        &inherit_url_credentials(tarball_url, upstream_base),
        hooti_core::SafeFetchOptions {
            allowed_hosts: Some(vec![upstream_host.to_string()]),
            enforce_public_network: ctx.limits.enforce_public_network,
            ..hooti_core::SafeFetchOptions::default()
        },
    )
    .await
    .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let bytes = response.bytes().await.ok()?;
    if bytes.len() as u64 > ctx.limits.max_upload_bytes {
        return None;
    }
    let digests = NpmTarballDigests {
        blob_digest: compute_sha256_digest(&bytes),
        shasum: sha1_hex_bytes(&bytes),
        integrity: format!("sha512-{}", sha512_b64(&bytes)),
    };
    if !upstream_dist_matches_digests(
        upstream_dist.integrity.as_deref(),
        upstream_dist.shasum.as_deref(),
        &digests,
        &bytes,
    ) {
        return None;
    }
    Some((digests, bytes.to_vec()))
}

// ---- packument response cache (parity with repoResponseCache) ---------------

const PACKUMENT_CACHE_MAX_ENTRIES: usize = 512;
const PACKUMENT_CONTENT_TYPE: &str = "application/json; charset=utf-8";

struct CachedPackument {
    token: String,
    text: String,
    etag: String,
}

/// Repo-keyed bounded LRU cache (`repoResponseCache<CachedPackument>`):
/// entries are keyed `repo_id:pkg_id`, evicting the least recently used past
/// the 512-entry bound. Tokens are re-checked by callers, so staleness only
/// costs one rebuild.
#[derive(Default)]
struct PackumentCache(Mutex<LruCache>);

#[derive(Default)]
struct LruCache {
    map: HashMap<String, (CachedPackument, u64)>,
    tick: u64,
}

impl LruCache {
    fn get(&mut self, key: &str) -> Option<(String, String, String)> {
        self.tick += 1;
        let tick = self.tick;
        self.map.get_mut(key).map(|(entry, stamp)| {
            *stamp = tick;
            (entry.token.clone(), entry.text.clone(), entry.etag.clone())
        })
    }

    fn put(&mut self, key: String, entry: CachedPackument) {
        if self.map.len() >= PACKUMENT_CACHE_MAX_ENTRIES && !self.map.contains_key(&key) {
            let oldest =
                self.map.iter().min_by_key(|(_, (_, stamp))| *stamp).map(|(k, _)| k.clone());
            if let Some(oldest) = oldest {
                self.map.remove(&oldest);
            }
        }
        self.tick += 1;
        let tick = self.tick;
        self.map.insert(key, (entry, tick));
    }
}

// ---- adapter ----------------------------------------------------------------

/// The npm registry adapter (`NpmAdapter`).
pub struct NpmAdapter {
    descriptor: ModuleDescriptor,
    packument_cache: PackumentCache,
}

impl std::fmt::Debug for NpmAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NpmAdapter").field("descriptor", &self.descriptor).finish_non_exhaustive()
    }
}

impl Default for NpmAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl NpmAdapter {
    pub fn new() -> Self {
        Self {
            descriptor: ModuleDescriptor {
                id: "npm",
                display_name: "npm",
                mount_segment: "npm",
                aliases: &[],
                capabilities: Capabilities::from_overrides(false, false, true, true),
                accepts_registry_bearer_token: false,
                api_key_headers: &[],
                error_response_kind: ErrorResponseKind::SingleError,
                compressible_content_types: &["application/json", PACKUMENT_CONTENT_TYPE],
            },
            packument_cache: PackumentCache::default(),
        }
    }

    fn routes() -> Vec<RouteEntry> {
        vec![
            RouteEntry::new(Method::GET, "/-/ping", "ping"),
            RouteEntry::new(Method::GET, "/-/whoami", "whoami"),
            RouteEntry::with_flags(
                Method::GET,
                "/-/v1/search",
                "search",
                RouteFlags { searchable: true, ..RouteFlags::none() },
            ),
            RouteEntry::new(Method::POST, "/-/npm/v1/security/advisories/bulk", "auditBulk"),
            RouteEntry::new(Method::POST, "/-/npm/v1/security/audits/quick", "auditQuick"),
            RouteEntry::new(Method::GET, "/-/package/:pkg+/dist-tags", "distTagsList"),
            RouteEntry::new(Method::PUT, "/-/package/:pkg+/dist-tags/:tag", "distTagSet"),
            RouteEntry::new(Method::DELETE, "/-/package/:pkg+/dist-tags/:tag", "distTagDelete"),
            RouteEntry::new(Method::GET, "/:pkg+/-/:filename", "tarball"),
            RouteEntry::new(Method::PUT, "/:pkg+", "publish"),
            RouteEntry::with_flags(
                Method::GET,
                "/:pkg+",
                "packument",
                RouteFlags {
                    proxy_refresh_trigger: true,
                    metadata_mergeable: true,
                    package_param: Some("pkg"),
                    ..RouteFlags::none()
                },
            ),
        ]
    }

    /// `requiredRoutePermission`: reads are GET/HEAD plus the audit endpoints;
    /// resources narrow to the package/artifact named by the route.
    fn required_route_permission(&self, method: &Method, m: &RouteMatch) -> Permission {
        let is_read = method == Method::GET
            || method == Method::HEAD
            || m.entry.handler_id.starts_with("audit");
        let pkg = m.param("pkg");
        let filename = m.param("filename");
        let resource = match (pkg, filename) {
            (Some(pkg), Some(filename)) => Some(PermissionResource::Artifact {
                artifact_ref: filename.to_string(),
                package_name: Some(pkg.to_string()),
            }),
            (Some(pkg), None) => {
                Some(PermissionResource::Package { package_name: pkg.to_string() })
            }
            _ => None,
        };
        if is_read { read_only_permission(resource) } else { write_permission(resource) }
    }

    async fn require_package(
        &self,
        ctx: &RequestCtx,
        name: &str,
    ) -> Result<PackageRow, RegistryError> {
        ctx.data
            .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, name)
            .await?
            .ok_or_else(|| Errors::not_found(None))
    }

    /// `whoamiUsername`.
    fn whoami_username(ctx: &RequestCtx) -> String {
        match ctx.principal.as_ref() {
            types::Principal::User { username, .. } => username.clone(),
            types::Principal::RegistryToken { subject, .. } => subject.clone(),
            types::Principal::Token(token) => token
                .owner_username
                .clone()
                .or_else(|| token.name.clone())
                .unwrap_or_else(|| format!("token:{}", token.token_id)),
            types::Principal::Anonymous => "anonymous".to_string(),
        }
    }

    async fn dist_tags(
        ctx: &RequestCtx,
        pkg: &PackageHandle,
    ) -> Result<Map<String, Value>, RegistryError> {
        let entries = ctx.data.list_live_tags(pkg).await?;
        let mut tags = Map::new();
        for entry in entries {
            tags.insert(entry.tag, Value::String(entry.version));
        }
        Ok(tags)
    }

    async fn packument_token(
        ctx: &RequestCtx,
        pkg: &PackageHandle,
        tags: &Map<String, Value>,
    ) -> Result<String, RegistryError> {
        let versions = ctx.data.list_live_fingerprints(pkg).await?;
        let mut sorted_tags: Vec<(&String, &Value)> = tags.iter().collect();
        sorted_tags.sort_by(|a, b| a.0.cmp(b.0));
        let token = json!({
            "tags": sorted_tags.into_iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
            "versions": versions
                .iter()
                .map(|v| json!([v.version, iso_millis(v.updated_at)]))
                .collect::<Vec<_>>(),
        });
        Ok(token.to_string())
    }

    async fn build_packument_entry(
        ctx: &RequestCtx,
        name: &str,
        pkg: &PackageHandle,
        tags: &Map<String, Value>,
        token: &str,
    ) -> Result<CachedPackument, RegistryError> {
        let rows = ctx.data.list_live_versions(pkg, Default::default()).await?;
        let inputs: Vec<PackumentVersionRow<'_>> = rows
            .iter()
            .map(|row| PackumentVersionRow {
                version: &row.version,
                metadata: &row.metadata,
                created_at: row.created_at,
            })
            .collect();
        let text = build_packument(name, &inputs, tags).to_string();
        let etag = text_etag(&text);
        Ok(CachedPackument { token: token.to_string(), text, etag })
    }

    async fn packument_entry(
        &self,
        ctx: &RequestCtx,
        name: &str,
        pkg: &PackageHandle,
        tags: &Map<String, Value>,
        token: &str,
    ) -> Result<CachedPackument, RegistryError> {
        let key = format!("{}:{}", ctx.repo.id, pkg.id);
        if let Some((cached_token, cached_text, cached_etag)) = self
            .packument_cache
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
            && cached_token == token
        {
            return Ok(CachedPackument {
                token: cached_token,
                text: cached_text,
                etag: cached_etag,
            });
        }
        let refreshed = Self::build_packument_entry(ctx, name, pkg, tags, token).await?;
        self.packument_cache.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).put(
            key,
            CachedPackument {
                token: refreshed.token.clone(),
                text: refreshed.text.clone(),
                etag: refreshed.etag.clone(),
            },
        );
        Ok(refreshed)
    }

    /// `GET /:pkg` — the packument document.
    async fn packument_handler(
        &self,
        name: &str,
        req_headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let name = parse_npm_name(name)?;
        let pkg = self.require_package(ctx, &name).await?;
        let handle = PackageHandle::from(&pkg);
        let tags = Self::dist_tags(ctx, &handle).await?;
        let token = Self::packument_token(ctx, &handle, &tags).await?;
        let cached = self.packument_entry(ctx, &name, &handle, &tags, &token).await?;
        Ok(registry::response_with_etag(
            req_headers,
            Bytes::from(cached.text),
            &[("content-type", PACKUMENT_CONTENT_TYPE)],
            &cached.etag,
        ))
    }

    /// `GET /:pkg/-/:filename` — serve a stored tarball by its dist metadata.
    async fn tarball(
        &self,
        name: &str,
        filename: &str,
        req_headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let name = parse_npm_name(name)?;
        let pkg = self.require_package(ctx, &name).await?;
        let handle = PackageHandle::from(&pkg);
        let Some(dist_version) = version_from_tarball_filename(&name, filename) else {
            return Err(Errors::not_found(None));
        };
        let version = find_live_version_row(ctx, &handle, &dist_version).await?;
        let metadata = version.as_ref().map(|row| parse_npm_stored_version_metadata(&row.metadata));
        let dist = metadata.and_then(|meta| meta.dist).filter(|d| d.filename == filename);
        let Some(dist) = dist else {
            return Err(Errors::not_found(None));
        };
        let blocked = single_error_json("artifact blocked by scan policy", StatusCode::FORBIDDEN);
        serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest: dist.blob_digest.clone(),
                kind: "npm_tarball".to_string(),
                scope: format!("{name}@{dist_version}"),
                content_type: "application/octet-stream".to_string(),
                download_filename: None,
                extra_headers: Vec::new(),
                blocked: Some(blocked),
                req_headers: Some(req_headers.clone()),
                etag: Some(format!("\"{}\"", dist.shasum)),
                missing: None,
            },
        )
        .await
    }

    async fn dist_tags_list(
        &self,
        name: &str,
        req_headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let name = parse_npm_name(name)?;
        let pkg = self.require_package(ctx, &name).await?;
        let tags = Self::dist_tags(ctx, &PackageHandle::from(&pkg)).await?;
        Ok(json_response_with_etag(req_headers, &Value::Object(tags)))
    }

    async fn dist_tag_set(
        &self,
        name: &str,
        tag: &str,
        body_text: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let name = parse_npm_name(name)?;
        let pkg = self.require_package(ctx, &name).await?;
        let handle = PackageHandle::from(&pkg);
        let tag = parse_npm_dist_tag(tag)?;
        let version = parse_npm_dist_tag_request_body(body_text)?;
        let row = find_live_version_row(ctx, &handle, &version).await?;
        let Some(row) = row else { return Err(Errors::not_found(None)) };
        ctx.data.set_tag(&handle, &tag, &row.id).await?;
        if tag == "latest" {
            ctx.data.update_latest_version(&handle, Some(&version)).await?;
        }
        Ok(json_status_response(StatusCode::OK, &json!({ "ok": true })))
    }

    async fn dist_tag_delete(
        &self,
        name: &str,
        tag: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let name = parse_npm_name(name)?;
        let pkg = self.require_package(ctx, &name).await?;
        let handle = PackageHandle::from(&pkg);
        let tag = parse_npm_dist_tag(tag)?;
        let tags = ctx.data.list_live_tags(&handle).await?;
        if !tags.iter().any(|entry| entry.tag == tag) {
            return Err(Errors::not_found(None));
        }
        ctx.data.delete_tag(&handle, &tag).await?;
        if tag == "latest" {
            ctx.data.update_latest_version(&handle, None).await?;
        }
        Ok(json_status_response(StatusCode::OK, &json!({ "ok": true })))
    }

    /// `GET /-/v1/search` — repo-scoped search rendered as npm hits.
    async fn search_handler(
        &self,
        query: Option<&str>,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let parsed = parse_npm_search_query(query)?;
        let result =
            ctx.data.search_packages(&ctx.repo.id, &parsed.text, parsed.from, parsed.size).await?;
        let handles: Vec<PackageHandle> = result.packages.clone();
        let tags_by_package_id = ctx.data.list_live_tags_for_packages(&handles).await?;
        let preferred: Vec<(String, String)> = handles
            .iter()
            .filter_map(|p| {
                tags_by_package_id
                    .get(&p.id)
                    .and_then(|tags| tags.iter().find(|t| t.tag == "latest"))
                    .map(|latest| (p.id.clone(), latest.version.clone()))
            })
            .collect();
        let versions_by_package_id =
            ctx.data.list_search_versions_for_packages(&handles, &preferred).await?;

        let mut objects = Vec::new();
        for p in &result.packages {
            let Some(selected) = versions_by_package_id.get(&p.id) else { continue };
            objects.push(build_npm_search_object(
                &p.name,
                selected,
                &ctx.base_url,
                &ctx.repo.mount_path,
            ));
        }
        Ok(json_status_response(
            StatusCode::OK,
            &build_npm_search_response(objects, result.total, None),
        ))
    }

    /// Virtual-repo `-v1/search`: fan out with a reset window, merge bodies.
    async fn handle_virtual_search(&self, input: VirtualSearchInput) -> RegistryResponse {
        let window = match npm_search_window(input.req.uri().query()) {
            Ok(window) => window,
            Err(err) => {
                return registry_error_to_module_response(ErrorResponseKind::SingleError, &err);
            }
        };
        let virtual_mount_path = input.ctx.repo.mount_path.clone();
        let member_req = rebuild_member_request(&input.req);
        let responses = (input.collect_member_responses)(member_req, input.ctx.repo.clone()).await;

        let mut bodies: Vec<Option<Map<String, Value>>> = Vec::new();
        for item in responses {
            match collect_virtual_member_body(item).await {
                Some((member, mut parsed)) => {
                    rewrite_npm_search_body_links(
                        &mut parsed,
                        &member.mount_path,
                        &virtual_mount_path,
                    );
                    bodies.push(Some(parsed));
                }
                None => bodies.push(None),
            }
        }

        let (objects, total) = merge_npm_search_bodies(bodies, window.0, window.1);
        json_status_response(StatusCode::OK, &build_npm_search_response(objects, total, None))
    }

    /// `generateMetadata`: the cached packument document.
    async fn generate_packument_metadata(
        &self,
        name: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryMetadata, RegistryError> {
        let name = parse_npm_name(name)?;
        let pkg = self.require_package(ctx, &name).await?;
        let handle = PackageHandle::from(&pkg);
        let tags = Self::dist_tags(ctx, &handle).await?;
        let token = Self::packument_token(ctx, &handle, &tags).await?;
        let packed = self.packument_entry(ctx, &name, &handle, &tags, &token).await?;
        Ok(RegistryMetadata {
            content_type: PACKUMENT_CONTENT_TYPE.to_string(),
            body: registry::MetadataBody::Text(packed.text),
            headers: Vec::new(),
        })
    }
}

/// Buffer a member response body and parse its search document; `None` for
/// failed statuses or unparseable bodies (both merge as absent).
async fn collect_virtual_member_body(
    item: VirtualMemberResponse,
) -> Option<(ResolvedRepo, Map<String, Value>)> {
    if item.response.status().as_u16() >= 400 {
        return None;
    }
    let member = item.member.clone();
    let (_, body) = item.response.into_parts();
    use futures::StreamExt;
    let mut stream = body.into_data_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        bytes.extend_from_slice(&chunk.ok()?);
    }
    let parsed: Value = serde_json::from_slice(&bytes).ok()?;
    let map = parse_npm_search_body(&parsed)?;
    Some((member, map))
}

/// Clone an incoming search request's method/headers/URI for member fan-out,
/// then reset its paging window (`allNpmSearchResultsRequest`).
fn rebuild_member_request(req: &RegistryRequest) -> RegistryRequest {
    // invariant: method/URI cloned from an already-parsed request
    #[allow(clippy::expect_used)]
    let mut member = http::Request::builder()
        .method(req.method().clone())
        .uri(req.uri().clone())
        .body(Body::empty())
        .expect("member request");
    *member.headers_mut() = req.headers().clone();
    all_npm_search_results_request(&mut member);
    member
}

/// Drain a request body into bytes.
async fn collect_body(req: &mut RegistryRequest) -> Result<Vec<u8>, RegistryError> {
    let body = std::mem::replace(req.body_mut(), Body::empty());
    use futures::StreamExt;
    let mut stream = body.into_data_stream();
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|err| {
            RegistryError::new(
                StatusCode::BAD_REQUEST,
                RegistryErrorCode::Unsupported,
                format!("request body read failed: {err}"),
            )
        })?;
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// `npmDependencyGraph`: string-valued dependencies + devDependencies.
fn npm_dependency_graph(metadata: &Value) -> Vec<(String, String)> {
    let stored = parse_npm_stored_version_metadata(metadata);
    let mut out: Vec<(String, String)> = Vec::new();
    for section in ["dependencies", "devDependencies"] {
        if let Some(map) = stored.manifest.get(section).and_then(Value::as_object) {
            for (key, value) in map {
                if let Some(spec) = value.as_str() {
                    out.push((key.clone(), spec.to_string()));
                }
            }
        }
    }
    out
}

#[async_trait::async_trait]
impl RegistryPlugin for NpmAdapter {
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
        // Param schemas run BEFORE permission resolution (validateRouteParams in
        // TS raises ahead of the permission resolver).
        if let Some(pkg) = m.param("pkg") {
            parse_npm_name(pkg)?;
        }
        if let Some(filename) = m.param("filename") {
            parse_tarball_filename(filename)?;
        }
        Ok(self.required_route_permission(method, m))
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
            "ping" => Ok(json_status_response(StatusCode::OK, &json!({}))),
            "whoami" => Ok(json_status_response(
                StatusCode::OK,
                &json!({ "username": Self::whoami_username(&ctx) }),
            )),
            "search" => self.search_handler(req.uri().query(), &ctx).await,
            "auditBulk" => Ok(json_status_response(StatusCode::OK, &json!({}))),
            "auditQuick" => Ok(json_status_response(
                StatusCode::OK,
                &json!({ "advisories": {}, "vulnerabilities": {}, "metadata": {} }),
            )),
            "distTagsList" => {
                let name = m.param("pkg").unwrap_or_default().to_string();
                self.dist_tags_list(&name, req.headers(), &ctx).await
            }
            "distTagSet" => {
                let name = m.param("pkg").unwrap_or_default().to_string();
                let tag = m.param("tag").unwrap_or_default().to_string();
                let body = match collect_body(&mut req).await {
                    Ok(body) => body,
                    Err(err) => return registry_error_to_module_response(kind, &err),
                };
                let text = String::from_utf8_lossy(&body).into_owned();
                self.dist_tag_set(&name, &tag, &text, &ctx).await
            }
            "distTagDelete" => {
                let name = m.param("pkg").unwrap_or_default().to_string();
                let tag = m.param("tag").unwrap_or_default().to_string();
                self.dist_tag_delete(&name, &tag, &ctx).await
            }
            "tarball" => {
                let name = m.param("pkg").unwrap_or_default().to_string();
                let filename = m.param("filename").unwrap_or_default().to_string();
                self.tarball(&name, &filename, req.headers(), &ctx).await
            }
            "publish" => {
                let name = m.param("pkg").unwrap_or_default().to_string();
                let body = match collect_body(&mut req).await {
                    Ok(body) => body,
                    Err(err) => return registry_error_to_module_response(kind, &err),
                };
                handle_npm_publish(&name, &body, &ctx).await
            }
            "packument" => {
                let name = m.param("pkg").unwrap_or_default().to_string();
                self.packument_handler(&name, req.headers(), &ctx).await
            }
            other => Err(RegistryError::new(
                StatusCode::NOT_IMPLEMENTED,
                RegistryErrorCode::Unsupported,
                format!("registry route handler is not registered: {other}"),
            )),
        };
        match result {
            Ok(response) => response,
            Err(err) => registry_error_to_module_response(kind, &err),
        }
    }

    async fn generate_metadata(&self, pkg: &str, ctx: &RequestCtx) -> Option<RegistryMetadata> {
        self.generate_packument_metadata(pkg, ctx).await.ok()
    }

    async fn merge_metadata(
        &self,
        parts: Vec<RegistryMetadata>,
        _ctx: &RequestCtx,
    ) -> Option<RegistryMetadata> {
        Some(merge_packuments(&parts))
    }

    async fn search(
        &self,
        query: &registry::SearchQuery,
        ctx: &RequestCtx,
    ) -> registry::SearchResult {
        let limit = query.limit.unwrap_or(20) as i64;
        let Ok(result) = ctx.data.search_packages(&ctx.repo.id, &query.text, 0, limit).await else {
            return registry::SearchResult::default();
        };
        registry::SearchResult {
            items: result
                .packages
                .iter()
                .map(|p| registry::SearchResultItem {
                    name: p.name.clone(),
                    version: None,
                    description: None,
                })
                .collect(),
            total: result.total,
        }
    }

    async fn virtual_search(&self, input: VirtualSearchInput) -> Option<RegistryResponse> {
        Some(self.handle_virtual_search(input).await)
    }

    async fn proxy_ingest(&self, name: &str, upstream_base: &str, ctx: &RequestCtx) -> bool {
        handle_npm_proxy_ingest(name, upstream_base, ctx).await
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            default_osv_ecosystem: Some("npm"),
            dependency_graph: Some(Arc::new(|input: &registry::DependencyScanInput| {
                DependencyScanResult {
                    deps: npm_dependency_graph(&input.metadata),
                    osv_ecosystem: Some("npm"),
                    purl_type: Some("npm"),
                }
            })),
            referenced_digests: Some(Arc::new(|metadata: &Value| {
                // referencedDigestPaths("dist.blobDigest")
                metadata
                    .get("dist")
                    .and_then(|dist| dist.get("blobDigest"))
                    .and_then(Value::as_str)
                    .map(|digest| vec![digest.to_string()])
                    .unwrap_or_default()
            })),
        })
    }
}

// ---- tests (ports of the pure *.test.ts cases) ------------------------------

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use registry::compile_routes;

    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn sample_dist() -> NpmDist {
        NpmDist {
            filename: "pkg-1.0.0.tgz".into(),
            blob_digest: DIGEST.into(),
            shasum: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            integrity: "sha512-deadbeef".into(),
            size: 123,
        }
    }

    // npm-validation.test.ts

    #[test]
    fn validates_package_names_and_builds_url_safe_paths() {
        assert!(is_valid_npm_name("left-pad"));
        assert!(is_valid_npm_name("@scope/pkg.name"));
        assert!(!is_valid_npm_name("BadName"));
        assert!(is_valid_legacy_npm_name("BadName"));
        assert!(is_valid_legacy_npm_name("JSONStream"));
        assert!(is_valid_legacy_npm_name("@Scope/LegacyPkg"));
        assert!(!is_valid_npm_name("@scope/"));
        assert!(!is_valid_legacy_npm_name("@scope/"));
        assert_eq!(package_path("@scope/pkg"), "%40scope%2Fpkg");
        assert_eq!(basename("@scope/pkg"), "pkg");
    }

    #[test]
    fn validates_semver_and_rejects_leading_zero_identifiers() {
        assert!(is_valid_npm_version("1.2.3"));
        assert!(is_valid_npm_version("1.2.3-beta.1+build.5"));
        assert!(!is_valid_npm_version("01.2.3"));
        assert!(!is_valid_npm_version("1.2.3-beta.01"));
    }

    #[test]
    fn derives_exact_versions_from_tarball_filenames() {
        assert_eq!(version_from_tarball_filename("pkg", "pkg-1.2.3.tgz"), Some("1.2.3".into()));
        assert_eq!(
            version_from_tarball_filename("@scope/pkg", "pkg-1.2.3-beta.1.tgz"),
            Some("1.2.3-beta.1".into())
        );
        assert_eq!(
            version_from_tarball_filename("pkg-with-dash", "pkg-with-dash-1.0.0+build.5.tgz"),
            Some("1.0.0+build.5".into())
        );
        assert_eq!(version_from_tarball_filename("@scope/pkg", "other-1.2.3.tgz"), None);
        assert_eq!(version_from_tarball_filename("pkg", "pkg-latest.tgz"), None);
    }

    #[test]
    fn dist_tags_cannot_masquerade_as_semver_versions() {
        assert!(is_valid_dist_tag("latest"));
        assert!(is_valid_dist_tag("next-1"));
        assert!(!is_valid_dist_tag("1.0.0"));
        assert!(!is_valid_dist_tag("v1"));
        assert!(!is_valid_dist_tag("_bad"));
    }

    #[test]
    fn parses_stored_metadata_through_strict_dist_schema() {
        let dist = sample_dist();
        let meta = json!({ "manifest": { "name": "pkg", "version": "1.0.0" }, "dist": {
            "filename": dist.filename, "blobDigest": dist.blob_digest,
            "shasum": dist.shasum, "integrity": dist.integrity, "size": dist.size,
        }});
        assert_eq!(
            parse_npm_stored_version_metadata(&meta),
            NpmStoredVersionMetadata {
                manifest: json!({"name":"pkg","version":"1.0.0"}).as_object().cloned().unwrap(),
                dist: Some(dist)
            }
        );

        let bad = json!({ "manifest": "not a manifest", "dist": {
            "filename": "../pkg.tgz", "blobDigest": "not-a-digest",
            "shasum": "not-a-sha1", "integrity": "", "size": -1,
        }});
        assert_eq!(
            parse_npm_stored_version_metadata(&bad),
            NpmStoredVersionMetadata { manifest: Map::new(), dist: None }
        );
    }

    // npm-dist-tags.test.ts

    #[test]
    fn validates_dist_tag_names_and_target_versions() {
        assert_eq!(parse_npm_dist_tag("latest").unwrap(), "latest");
        assert_eq!(parse_npm_dist_tag_target_version("1.2.3-beta.1", "").unwrap(), "1.2.3-beta.1");
        assert_eq!(
            parse_npm_dist_tag_assignment("beta", "1.2.3", "").unwrap(),
            NpmDistTagAssignment { tag: "beta".into(), version: "1.2.3".into() }
        );
    }

    #[test]
    fn normalizes_dist_tag_put_bodies() {
        assert_eq!(parse_npm_dist_tag_request_body("  1.2.3  ").unwrap(), "1.2.3");
        assert_eq!(parse_npm_dist_tag_request_body("\"1.2.3\"").unwrap(), "1.2.3");
    }

    #[test]
    fn rejects_invalid_tags_and_target_versions() {
        assert!(parse_npm_dist_tag("1.2.3").is_err());
        assert!(parse_npm_dist_tag_target_version("latest", "").is_err());
        assert!(parse_npm_dist_tag_request_body("\"latest\"").is_err());
        assert!(
            parse_npm_dist_tag_assignment(
                "latest",
                "not-a-version",
                "dist-tag latest points to an invalid version"
            )
            .is_err()
        );
    }

    // npm-http.test.ts

    #[test]
    fn decodes_strict_base64_attachments() {
        let s = |v: &str| Value::String(v.to_string());
        assert_eq!(decode_base64(&s("dGFyYmFsbA==")), Some(b"tarball".to_vec()));
        assert_eq!(decode_base64(&s(" dGFy\nYmFsbA== ")), Some(b"tarball".to_vec()));
        assert_eq!(decode_base64(&s("")), None);
        assert_eq!(decode_base64(&s("not-base64!")), None);
        assert_eq!(decode_base64(&s("abcde")), None);
    }

    // npm-integrity.test.ts

    #[test]
    fn computes_tarball_digest_bundle() {
        let data = b"tarball bytes";
        let digests = compute_npm_tarball_digests(data);
        assert_eq!(digests.blob_digest, compute_sha256_digest(data));
        assert_eq!(digests.shasum, sha1_hex_bytes(data));
        assert!(digests.integrity.starts_with("sha512-"));
        assert_eq!(digests.integrity, format!("sha512-{}", sha512_b64(data)));
    }

    #[test]
    fn checks_upstream_dist_metadata_against_stored_metadata() {
        let dist = sample_dist();
        assert!(upstream_dist_matches_stored(Some(&dist.integrity), None, &dist));
        assert!(upstream_dist_matches_stored(
            None,
            Some("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"),
            &dist
        ));
        assert!(!upstream_dist_matches_stored(None, None, &dist));
    }

    #[test]
    fn verifies_each_sri_algorithm_branch() {
        let data = b"tarball";
        let digests = compute_npm_tarball_digests(data);
        let sha1_token = format!("sha1-{}", hex_to_b64(&digests.shasum).unwrap());
        let sha256_token = format!(
            "sha256-{}",
            hex_to_b64(digests.blob_digest.strip_prefix("sha256:").unwrap()).unwrap()
        );
        let sha384_token = format!("sha384-{}", digest_b64("sha384", data));
        assert!(upstream_dist_matches_digests(Some(&digests.integrity), None, &digests, data));
        assert!(upstream_dist_matches_digests(Some(&sha1_token), None, &digests, data));
        assert!(upstream_dist_matches_digests(Some(&sha256_token), None, &digests, data));
        assert!(upstream_dist_matches_digests(Some(&sha384_token), None, &digests, data));
        assert!(!upstream_dist_matches_digests(Some("sha512-wrong"), None, &digests, data));
        assert!(!upstream_dist_matches_digests(Some(""), Some("deadbeef"), &digests, data));
        assert!(upstream_dist_matches_bytes(Some(&digests.integrity), None, data));
    }

    // npm-publish.test.ts

    fn attachment(data: &str) -> Value {
        use base64::Engine;
        json!({ "data": base64::engine::general_purpose::STANDARD.encode(data) })
    }

    #[test]
    fn normalizes_single_version_tarball_publish_and_defaults_latest() {
        let parsed = parse_npm_publish_request(
            "pkg",
            &json!({
                "versions": { "1.0.0": { "description": "first" } },
                "_attachments": { "pkg-1.0.0.tgz": attachment("tarball") },
            }),
        )
        .unwrap();
        match parsed {
            NpmPublishPlan::Tarballs { name, versions, dist_tags } => {
                assert_eq!(name, "pkg");
                assert_eq!(dist_tags, vec![("latest".to_string(), "1.0.0".to_string())]);
                assert_eq!(versions[0].version, "1.0.0");
                assert_eq!(versions[0].tarball, b"tarball");
                assert_eq!(versions[0].manifest.get("name").and_then(Value::as_str), Some("pkg"));
            }
            _ => panic!("expected tarball plan"),
        }
    }

    #[test]
    fn accepts_basename_tarball_keys_for_scoped_packages() {
        let parsed = parse_npm_publish_request(
            "@scope/pkg",
            &json!({
                "versions": { "1.0.0": { "name": "@scope/pkg", "version": "1.0.0" } },
                "_attachments": { "pkg-1.0.0.tgz": attachment("scoped") },
                "dist-tags": { "beta": "1.0.0" },
            }),
        )
        .unwrap();
        match parsed {
            NpmPublishPlan::Tarballs { versions, dist_tags, .. } => {
                assert_eq!(dist_tags, vec![("beta".to_string(), "1.0.0".to_string())]);
                assert_eq!(versions[0].tarball, b"scoped");
            }
            _ => panic!("expected tarball plan"),
        }
    }

    #[test]
    fn keeps_metadata_only_publishes_separate() {
        let parsed = parse_npm_publish_request(
            "pkg",
            &json!({
                "versions": { "1.0.0": { "deprecated": "old" } },
                "dist-tags": { "latest": "1.0.0" },
            }),
        )
        .unwrap();
        match parsed {
            NpmPublishPlan::MetadataOnly { versions, dist_tags, .. } => {
                assert_eq!(dist_tags.len(), 1);
                assert_eq!(versions.len(), 1);
            }
            _ => panic!("expected metadata-only plan"),
        }
    }

    #[test]
    fn rejects_missing_and_invalid_attachments() {
        let err = parse_npm_publish_request(
            "pkg",
            &json!({
                "versions": { "1.0.0": {} },
                "_attachments": { "other.tgz": attachment("x") },
            }),
        )
        .unwrap_err();
        assert_eq!(err.error, "missing tarball attachment for 1.0.0");

        let err = parse_npm_publish_request(
            "pkg",
            &json!({
                "versions": { "1.0.0": {} },
                "_attachments": { "pkg-1.0.0.tgz": { "data": 42 } },
            }),
        )
        .unwrap_err();
        assert_eq!(err.error, "invalid tarball attachment for 1.0.0");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    // npm-metadata-only.test.ts

    #[test]
    fn keeps_noop_metadata_publishes_separate_from_patches() {
        assert_eq!(
            build_npm_metadata_only_version_patch(
                "pkg",
                "1.0.0",
                &json!({ "name": "pkg", "version": "1.0.0" }),
                &json!({ "manifest": { "name": "pkg", "version": "1.0.0", "description": "current" } }),
            ),
            MetadataOnlyPatch::Noop("1.0.0".into())
        );
    }

    #[test]
    fn validates_metadata_only_identity_against_the_url_package() {
        assert_eq!(
            build_npm_metadata_only_version_patch(
                "pkg",
                "1.0.0",
                &json!({ "name": "other", "version": "1.0.0" }),
                &Value::Null,
            ),
            MetadataOnlyPatch::Invalid {
                error: "version manifest name does not match URL".into(),
                status: 400,
            }
        );
        assert_eq!(
            build_npm_metadata_only_version_patch(
                "pkg",
                "1.0.0",
                &json!({ "name": "pkg", "version": "2.0.0" }),
                &Value::Null,
            ),
            MetadataOnlyPatch::Invalid {
                error: "version manifest version does not match version key".into(),
                status: 400,
            }
        );
    }

    #[test]
    fn builds_deprecation_patches_without_dropping_existing_metadata() {
        assert_eq!(
            build_npm_metadata_only_version_patch(
                "@scope/pkg",
                "1.0.0",
                &json!({ "deprecated": "use 2.x" }),
                &json!({
                    "dist": { "filename": "pkg-1.0.0.tgz" },
                    "manifest": {
                        "name": "@scope/pkg",
                        "version": "1.0.0",
                        "description": "current",
                        "dist": { "shasum": "abc" },
                    },
                }),
            ),
            MetadataOnlyPatch::Patch {
                version: "1.0.0".into(),
                metadata: json!({
                    "dist": { "filename": "pkg-1.0.0.tgz" },
                    "manifest": {
                        "name": "@scope/pkg",
                        "version": "1.0.0",
                        "description": "current",
                        "dist": { "shasum": "abc" },
                        "deprecated": "use 2.x",
                    },
                }),
            }
        );
    }

    #[test]
    fn normalizes_malformed_stored_metadata_for_deprecations() {
        assert_eq!(
            build_npm_metadata_only_version_patch(
                "pkg",
                "1.0.0",
                &json!({ "deprecated": "" }),
                &json!("not metadata"),
            ),
            MetadataOnlyPatch::Patch {
                version: "1.0.0".into(),
                metadata: json!({
                    "manifest": { "name": "pkg", "version": "1.0.0", "deprecated": "" },
                }),
            }
        );
    }

    // packument.test.ts

    fn ts(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn builds_versions_dist_tags_and_times_from_stored_rows() {
        let rows = [
            PackumentVersionRow {
                version: "1.0.0",
                metadata: &json!({ "manifest": { "name": "@scope/pkg", "version": "1.0.0" } }),
                created_at: ts("2024-01-01T00:00:00Z"),
            },
            PackumentVersionRow {
                version: "1.1.0",
                metadata: &json!({ "manifest": {
                    "name": "@scope/pkg", "version": "1.1.0",
                    "description": "latest description", "readme": "# Readme",
                }}),
                created_at: ts("2024-02-01T00:00:00Z"),
            },
            PackumentVersionRow {
                version: "1.2.0",
                metadata: &json!({
                    "manifest": { "name": "@scope/pkg", "version": "1.2.0" },
                    "dist": { "filename": "../invalid.tgz" },
                }),
                created_at: ts("2024-03-01T00:00:00Z"),
            },
        ];
        let tags = Map::from_iter([
            ("latest".to_string(), Value::String("1.1.0".into())),
            ("beta".to_string(), Value::String("1.0.0".into())),
        ]);
        let doc = build_packument("@scope/pkg", &rows, &tags);
        assert_eq!(doc.get("_id"), Some(&Value::String("@scope/pkg".into())));
        assert_eq!(doc.get("name"), Some(&Value::String("@scope/pkg".into())));
        assert_eq!(doc.get("dist-tags"), Some(&json!({ "latest": "1.1.0", "beta": "1.0.0" })));
        assert_eq!(doc.get("description"), Some(&Value::String("latest description".into())));
        assert_eq!(doc.get("readme"), Some(&Value::String("# Readme".into())));
        assert_eq!(
            doc.get("time"),
            Some(&json!({
                "1.0.0": "2024-01-01T00:00:00.000Z",
                "1.1.0": "2024-02-01T00:00:00.000Z",
                "1.2.0": "2024-03-01T00:00:00.000Z",
                "created": "2024-01-01T00:00:00.000Z",
                "modified": "2024-03-01T00:00:00.000Z",
            }))
        );
        let versions = doc.get("versions").unwrap().as_object().unwrap();
        assert!(versions["1.1.0"].get("version").is_some());
        assert!(versions["1.2.0"].get("version").is_some());
    }

    #[test]
    fn falls_back_to_minimal_manifests_when_metadata_is_missing() {
        let empty = Value::Object(Map::new());
        let rows = [PackumentVersionRow {
            version: "0.1.0",
            metadata: &empty,
            created_at: ts("2024-01-01T00:00:00Z"),
        }];
        let doc = build_packument("pkg", &rows, &Map::new());
        assert_eq!(
            doc.get("versions").unwrap().get("0.1.0"),
            Some(&json!({ "name": "pkg", "version": "0.1.0" }))
        );
    }

    fn metadata(body: &str) -> RegistryMetadata {
        RegistryMetadata {
            content_type: "application/json".into(),
            body: registry::MetadataBody::Text(body.to_string()),
            headers: vec![],
        }
    }

    #[test]
    fn merges_member_packuments_with_first_writer_precedence() {
        let merged = merge_packuments(&[
            metadata(
                &serde_json::to_string(&json!({
                    "name": "pkg",
                    "description": "first",
                    "dist-tags": { "latest": "1.0.0" },
                    "versions": { "1.0.0": { "version": "1.0.0", "source": "first" } },
                    "time": { "1.0.0": "2024-01-01T00:00:00.000Z" },
                }))
                .unwrap(),
            ),
            metadata(
                &serde_json::to_string(&json!({
                    "name": "pkg",
                    "description": "second",
                    "dist-tags": { "latest": "2.0.0", "beta": "2.0.0" },
                    "versions": {
                        "1.0.0": { "version": "1.0.0", "source": "second" },
                        "2.0.0": { "version": "2.0.0", "source": "second" },
                    },
                    "time": {
                        "1.0.0": "2024-01-02T00:00:00.000Z",
                        "2.0.0": "2024-02-01T00:00:00.000Z",
                    },
                }))
                .unwrap(),
            ),
        ]);
        assert_eq!(merged.content_type, "application/json; charset=utf-8");
        let doc: Value = serde_json::from_str(match &merged.body {
            registry::MetadataBody::Text(t) => t,
            _ => unreachable!(),
        })
        .unwrap();
        assert_eq!(doc.get("description"), Some(&Value::String("first".into())));
        assert_eq!(doc.get("dist-tags"), Some(&json!({ "latest": "1.0.0", "beta": "2.0.0" })));
        assert_eq!(
            doc.get("versions"),
            Some(&json!({
                "1.0.0": { "version": "1.0.0", "source": "first" },
                "2.0.0": { "version": "2.0.0", "source": "second" },
            }))
        );
        assert_eq!(
            doc.get("time"),
            Some(&json!({
                "1.0.0": "2024-01-01T00:00:00.000Z",
                "2.0.0": "2024-02-01T00:00:00.000Z",
            }))
        );
    }

    #[test]
    fn skips_invalid_packument_bodies_while_merging() {
        let valid = json!({
            "name": "pkg",
            "versions": { "1.0.0": { "version": "1.0.0" } },
            "dist-tags": { "latest": "1.0.0" },
        });
        let merged = merge_packuments(&[
            metadata("not json"),
            metadata(&serde_json::to_string(&json!(["not", "a", "packument"])).unwrap()),
            RegistryMetadata {
                content_type: "application/json".into(),
                body: registry::MetadataBody::Bytes(serde_json::to_vec(&valid).unwrap()),
                headers: vec![],
            },
        ]);
        let body = match &merged.body {
            registry::MetadataBody::Text(t) => t.clone(),
            _ => unreachable!(),
        };
        let doc: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(doc.get("name"), Some(&Value::String("pkg".into())));
        assert_eq!(doc.get("versions"), Some(&json!({ "1.0.0": { "version": "1.0.0" } })));
        assert_eq!(doc.get("dist-tags"), Some(&json!({ "latest": "1.0.0" })));
    }

    // npm-search.test.ts

    #[test]
    fn parses_search_query_defaults_and_pagination_values() {
        assert_eq!(
            parse_npm_search_query(None).unwrap(),
            NpmSearchQueryParsed { text: "".into(), from: 0, size: 20 }
        );
        assert_eq!(
            parse_npm_search_query(Some("text=hoot&from=3&size=10")).unwrap(),
            NpmSearchQueryParsed { text: "hoot".into(), from: 3, size: 10 }
        );
        assert_eq!(
            parse_npm_search_query(Some(&format!("size={NPM_SEARCH_MAX_SIZE}"))).unwrap(),
            NpmSearchQueryParsed { text: "".into(), from: 0, size: NPM_SEARCH_MAX_SIZE as i64 }
        );
    }

    #[test]
    fn rejects_invalid_search_query_values_before_database_work() {
        assert!(parse_npm_search_query(Some("from=-1")).is_err());
        assert!(
            parse_npm_search_query(Some(&format!("size={}", NPM_SEARCH_MAX_SIZE + 1))).is_err()
        );
        assert!(parse_npm_search_query(Some(&format!("text={}", "x".repeat(257)))).is_err());
    }

    #[test]
    fn builds_npm_compatible_search_objects_from_stored_metadata() {
        let selected = SearchVersion {
            package_id: "pkg_1".into(),
            version: "1.2.3".into(),
            metadata: json!({ "manifest": {
                "description": "registry helper",
                "keywords": ["registry", "hoot"],
            }}),
            created_at: ts("2026-01-02T03:04:05Z"),
        };
        let object = build_npm_search_object(
            "@scope/hoot",
            &selected,
            "https://registry.test",
            "npm/private",
        );
        assert_eq!(
            object,
            json!({
                "package": {
                    "name": "@scope/hoot",
                    "version": "1.2.3",
                    "description": "registry helper",
                    "keywords": ["registry", "hoot"],
                    "date": "2026-01-02T03:04:05.000Z",
                    "links": { "npm": "https://registry.test/npm/private/%40scope%2Fhoot" },
                    "publisher": { "username": "hootifactory", "email": "" },
                    "maintainers": [{ "username": "hootifactory", "email": "" }],
                },
                "score": { "final": 1, "detail": { "quality": 1, "popularity": 1, "maintenance": 1 } },
                "searchScore": 1,
            })
        );
    }

    #[test]
    fn wraps_search_objects_with_total_and_response_time() {
        assert_eq!(
            build_npm_search_response(vec![], 3, Some("2026-01-02T03:04:05.000Z".into())),
            json!({ "objects": [], "total": 3, "time": "2026-01-02T03:04:05.000Z" })
        );
    }

    // npm-virtual-search.test.ts

    #[test]
    fn parses_search_windows_with_defaults() {
        assert_eq!(npm_search_window(Some("text=foo")).unwrap(), (0, 20));
        assert_eq!(npm_search_window(Some("from=2&size=5")).unwrap(), (2, 5));
    }

    #[test]
    fn normalizes_invalid_search_windows_into_registry_errors() {
        assert!(npm_search_window(Some("size=101")).is_err());
    }

    #[test]
    fn builds_all_results_member_requests_preserving_method_and_headers() {
        let mut req = http::Request::builder()
            .method(Method::HEAD)
            .uri("https://registry.test/-/v1/search?from=40&size=10&text=foo")
            .header("authorization", "Bearer token")
            .body(Body::empty())
            .unwrap();
        all_npm_search_results_request(&mut req);
        assert_eq!(req.method(), Method::HEAD);
        assert_eq!(req.headers().get("authorization").unwrap(), "Bearer token");
        let query = req.uri().query().unwrap();
        let pairs: Vec<(String, String)> = query
            .split('&')
            .map(|p| p.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())).unwrap())
            .collect();
        assert!(pairs.contains(&("from".to_string(), "0".to_string())));
        assert!(pairs.contains(&("size".to_string(), "250".to_string())));
        assert!(pairs.contains(&("text".to_string(), "foo".to_string())));
    }

    #[test]
    fn merges_search_bodies_by_first_package_name_and_slices_results() {
        let first = parse_npm_search_body(&json!({
            "total": 3,
            "objects": [
                { "package": { "name": "alpha" } },
                { "package": { "name": "beta" } },
                { "package": { "name": "alpha" } },
            ],
        }));
        let second = parse_npm_search_body(&json!({
            "objects": [
                { "package": { "name": "gamma" } },
                { "package": { "name": 123 } },
                { "package": { "name": "beta" } },
            ],
        }));
        let (objects, total) = merge_npm_search_bodies(vec![first, second], 1, 2);
        assert_eq!(
            objects,
            vec![
                json!({ "package": { "name": "beta" } }),
                json!({ "package": { "name": "gamma" } }),
            ]
        );
        assert_eq!(total, 3);
    }

    #[test]
    fn validates_search_bodies_from_members() {
        assert!(
            parse_npm_search_body(&json!({
                "total": 1,
                "objects": [{ "package": { "name": "alpha" }, "score": 1 }],
            }))
            .is_some()
        );
        assert!(parse_npm_search_body(&json!({ "objects": null })).is_none());
        assert!(parse_npm_search_body(&json!({ "total": "1", "objects": [] })).is_none());
    }

    // npm-proxy.test.ts

    const UPSTREAM: &str = "https://registry.npmjs.org";

    #[test]
    fn keeps_mirrored_tarball_fetches_on_the_configured_upstream_host() {
        assert!(is_tarball_url_on_upstream_host(
            &format!("{UPSTREAM}/pkg/-/pkg-1.0.0.tgz"),
            "registry.npmjs.org"
        ));
        assert!(!is_tarball_url_on_upstream_host(
            "https://evil.test/pkg/-/pkg-1.0.0.tgz",
            "registry.npmjs.org"
        ));
        assert!(!is_tarball_url_on_upstream_host("not a url", "registry.npmjs.org"));
    }

    #[test]
    fn normalizes_upstream_manifests_only_when_identity_and_tarball_are_usable() {
        let tarball = format!("{UPSTREAM}/pkg/-/pkg-1.0.0.tgz");
        let normalized = normalize_npm_proxy_manifest(
            "pkg",
            "1.0.0",
            &json!({ "dist": { "tarball": tarball } }),
        )
        .expect("usable");
        assert_eq!(
            normalized.manifest,
            json!({ "name": "pkg", "version": "1.0.0", "dist": { "tarball": tarball } })
        );
        assert_eq!(normalized.upstream_dist.tarball.as_deref(), Some(tarball.as_str()));
        assert_eq!(normalized.tarball_url, tarball);

        assert!(
            normalize_npm_proxy_manifest(
                "pkg",
                "1.0.0",
                &json!({ "name": "other", "dist": { "tarball": tarball } })
            )
            .is_none()
        );
        assert!(normalize_npm_proxy_manifest("pkg", "1.0.0", &json!({ "dist": {} })).is_none());
    }

    #[test]
    fn parses_upstream_packuments_into_versions_and_dist_tags() {
        let parsed = parse_npm_upstream_packument(&json!({
            "versions": {
                "1.0.0": { "name": "pkg" },
                "2.0.0": "not-an-object",
            },
            "dist-tags": { "latest": "1.0.0", "broken": 7 },
        }))
        .unwrap();
        assert_eq!(parsed.versions.len(), 1);
        assert!(parsed.versions.contains_key("1.0.0"));
        assert_eq!(parsed.dist_tags.get("latest").map(String::as_str), Some("1.0.0"));
        assert!(!parsed.dist_tags.contains_key("broken"));
        assert!(parse_npm_upstream_packument(&json!("scalar")).is_none());
    }

    #[test]
    fn rewrites_local_tarball_urls_for_existing_and_newly_mirrored_dists() {
        let existing_dist = sample_dist();
        let rewritten = rewrite_proxy_manifest_for_existing_dist(
            &json!({ "name": "pkg", "version": "1.0.0", "dist": { "tarball": "upstream" } }),
            &NpmUpstreamDist {
                tarball: Some("upstream".into()),
                integrity: Some("sha512-upstream".into()),
                shasum: None,
            },
            &existing_dist,
            "https://repo.test",
            "npm",
            "pkg",
        );
        let dist = rewritten.get("dist").unwrap();
        assert_eq!(
            dist.get("tarball"),
            Some(&Value::String("https://repo.test/npm/pkg/-/pkg-1.0.0.tgz".into()))
        );
        assert_eq!(dist.get("integrity"), Some(&Value::String("sha512-deadbeef".into())));
        assert_eq!(dist.get("shasum"), Some(&Value::String(existing_dist.shasum.clone())));

        let tarball = b"tarball bytes";
        let digests = compute_npm_tarball_digests(tarball);
        let (manifest_dist, mirrored) = build_mirrored_dist(
            "pkg",
            "1.0.0",
            &NpmUpstreamDist {
                tarball: Some(format!("{UPSTREAM}/pkg/-/pkg-1.0.0.tgz")),
                ..Default::default()
            },
            tarball,
            &digests,
            "https://repo.test",
            "npm",
        );
        assert_eq!(
            manifest_dist.get("tarball"),
            Some(&Value::String("https://repo.test/npm/pkg/-/pkg-1.0.0.tgz".into()))
        );
        assert_eq!(manifest_dist.get("shasum"), Some(&Value::String(mirrored.shasum.clone())));
        assert_eq!(
            manifest_dist.get("integrity"),
            Some(&Value::String(mirrored.integrity.clone()))
        );
        assert_eq!(mirrored.blob_digest, digests.blob_digest);
        assert_eq!(mirrored.size, tarball.len() as i64);
    }

    // npm-publish-lifecycle.test.ts (pure part)

    #[test]
    fn builds_publish_dist_metadata_with_scoped_package_tarball_paths() {
        let tarball = b"package bytes";
        let (manifest_dist, dist) = build_published_dist(
            "@scope/pkg",
            "1.2.3",
            tarball,
            "sha256:abc",
            "https://registry.test",
            "npm/acme/packages",
        );
        assert_eq!(
            manifest_dist.get("tarball"),
            Some(&Value::String(
                "https://registry.test/npm/acme/packages/%40scope%2Fpkg/-/pkg-1.2.3.tgz".into()
            ))
        );
        let shasum = manifest_dist.get("shasum").and_then(Value::as_str).unwrap();
        assert_eq!(shasum.len(), 40);
        assert!(shasum.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(dist.size, tarball.len() as i64);
        assert_eq!(dist.blob_digest, "sha256:abc");
        assert_eq!(dist.shasum, shasum);
    }

    #[test]
    fn inherits_upstream_credentials_only_for_same_host_targets() {
        let cred_base = "https://user:pass@registry.npmjs.org";
        assert_eq!(
            inherit_url_credentials("https://registry.npmjs.org/pkg/-/pkg.tgz", cred_base),
            "https://user:pass@registry.npmjs.org/pkg/-/pkg.tgz"
        );
        assert_eq!(
            inherit_url_credentials("https://bot:x@registry.npmjs.org/pkg/-/pkg.tgz", cred_base),
            "https://bot:x@registry.npmjs.org/pkg/-/pkg.tgz"
        );
        assert_eq!(
            inherit_url_credentials("https://other.test/pkg/-/pkg.tgz", cred_base),
            "https://other.test/pkg/-/pkg.tgz"
        );
        assert_eq!(
            inherit_url_credentials("https://registry.npmjs.org/pkg/-/pkg.tgz", UPSTREAM),
            "https://registry.npmjs.org/pkg/-/pkg.tgz"
        );
    }

    #[test]
    fn resolves_proxy_dist_tags_to_ingested_versions() {
        let mut rows = BTreeMap::new();
        rows.insert(
            "1.0.0".to_string(),
            VersionIdRow { id: "v1".into(), package_id: "p".into(), version: "1.0.0".into() },
        );
        let mut tags = BTreeMap::new();
        tags.insert("latest".to_string(), "1.0.0".to_string());
        tags.insert("missing".to_string(), "9.9.9".to_string());
        tags.insert("1.0.0".to_string(), "1.0.0".to_string());
        let desired = resolve_npm_proxy_dist_tags(&tags, &rows);
        assert_eq!(desired.len(), 1);
        assert_eq!(desired[0].tag, "latest");
        assert_eq!(desired[0].version_id, "v1");
    }

    // npm-adapter.test.ts (permissions + scan)

    fn adapter() -> NpmAdapter {
        NpmAdapter::new()
    }

    fn route_match(handler_id: &str, params: &[(&str, &str)]) -> RouteMatch {
        let routes = compile_routes(NpmAdapter::routes());
        let compiled = routes
            .into_iter()
            .find(|r| r.entry.handler_id == handler_id)
            .unwrap_or_else(|| panic!("no route for {handler_id}"));
        let entry = compiled.entry;
        RouteMatch {
            path: entry.pattern.to_string(),
            entry,
            params: params.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        }
    }

    #[test]
    fn maps_read_write_actions_and_package_artifact_resources() {
        let adapter = adapter();
        let perm = |method: Method, handler: &str, params: &[(&str, &str)]| {
            adapter.required_route_permission(&method, &route_match(handler, params))
        };

        // Reads carry no resource without route identity params.
        assert!(perm(Method::GET, "packument", &[]).resource.is_none());
        // Audit handlers stay read-only even on POST.
        assert!(perm(Method::POST, "auditBulk", &[]).resource.is_none());

        let pkg_perm = perm(Method::GET, "packument", &[("pkg", "left-pad")]);
        assert!(matches!(
            pkg_perm.resource,
            Some(PermissionResource::Package { ref package_name }) if package_name == "left-pad"
        ));

        let artifact = perm(
            Method::GET,
            "tarball",
            &[("pkg", "left-pad"), ("filename", "left-pad-1.0.0.tgz")],
        );
        match artifact.resource {
            Some(PermissionResource::Artifact { artifact_ref, package_name }) => {
                assert_eq!(artifact_ref, "left-pad-1.0.0.tgz");
                assert_eq!(package_name.as_deref(), Some("left-pad"));
            }
            other => panic!("expected artifact resource, got {other:?}"),
        }
    }

    #[test]
    fn rejects_invalid_route_param_values() {
        assert!(parse_tarball_filename("../etc.tgz").is_err());
        assert!(parse_npm_name("").is_err());
        assert!(parse_npm_name("ok-name").is_ok());
    }
}
