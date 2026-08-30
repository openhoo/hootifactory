//! Ansible Galaxy v3 collection registry — port of `packages/registry-ansible/src`
//! (`ansible-adapter.ts`, `ansible-validation.ts`, `ansible-metadata.ts`,
//! `ansible-publish.ts`, `ansible-publish-lifecycle.ts`, `ansible-tarball.ts`,
//! `ansible-errors.ts`).
//!
//! Serves the discovery prelude (`/api/`, `/api/v3/`), the collection summary +
//! paginated version list + single-version detail, the artifact download, the
//! import-task status the publish client polls, and the multipart publish
//! (`POST /api/v3/artifacts/collections/`), which gunzips the uploaded archive
//! to read its `MANIFEST.json`.
//!
//! Deviations from TS (documented):
//! - Upload bodies buffer through `axum::body::to_bytes` capped at
//!   `limits.max_upload_bytes` (rendered as a galaxy 413) instead of the WHATWG
//!   formData stream; an empty archive still rejects with 400 and the size cap
//!   (256 MiB) is enforced identically.
//! - `MANIFEST.json` is stored as the verbatim parsed JSON value after
//!   structural validation, which matches the zod `looseObject` passthrough for
//!   every field the served documents consume.

use std::future::Future;
use std::io::Read;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};

use axum::body::Body;
use bytes::Bytes;
use flate2::read::MultiGzDecoder;
use hooti_core::errors::{Errors, RegistryError};
use http::{HeaderMap, HeaderValue, StatusCode};
use regex::Regex;
use serde::Deserialize;

use registry::{
    AssetWriteInput, AuthChallenge, Capabilities, ErrorResponseKind, ListVersionsOpts,
    ModuleDescriptor, NewPackageRef, PackageHandle, PackageParamOptions, PackageRuleOptions,
    Permission, PermissionInput, PublishImmutableVersionBlobInput, RegistryPlugin, RegistryRequest,
    RegistryResponse, RequestCtx, RouteEntry, RouteMatch, ScanProvider, ScanTag,
    ServeRegistryBlobOptions, StoreBlobWithRefInput, artifact_rule, bearer_auth_challenge,
    by_params, json_response_with_etag, package_rule, publish_immutable_version_blob_response,
    registry_error_to_module_response, serve_registry_blob,
};

const ARTIFACT_MEDIA_TYPE: &str = "application/gzip";
const ARTIFACT_BLOB_KIND: &str = "ansible_collection";
const JSON_CONTENT_TYPE: &str = "application/json";
const DEFAULT_PAGE_LIMIT: i64 = 100;
const MAX_PAGE_LIMIT: i64 = 100;
/// Cap on a published archive (`MAX_ARCHIVE_BYTES` upstream).
const MAX_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;
/// Gunzipped-tar cap so a decompression bomb cannot materialize in RAM
/// (`MAX_COLLECTION_TAR_BYTES`: we only need the small `MANIFEST.json`).
const MAX_COLLECTION_TAR_BYTES: usize = 16 * 1024 * 1024;

// ---- errors (ansible-errors.ts) ------------------------------------------------

/// Build the Ansible Galaxy error envelope `{"errors":[{...}]}` with a status.
/// ansible-galaxy surfaces `detail`; this mirrors the module's `errorsDetail`
/// response kind for handler-level (publish + GET) errors.
pub fn ansible_error_response(code: &str, detail: &str, status: StatusCode) -> RegistryResponse {
    let body = serde_json::json!({
        "errors": [{ "status": status.as_u16().to_string(), "code": code, "detail": detail }],
    });
    json_body(status, &body)
}

fn json_body(status: StatusCode, body: &serde_json::Value) -> RegistryResponse {
    let mut res = RegistryResponse::new(Body::from(serde_json::to_vec(body).unwrap_or_default()));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, HeaderValue::from_static(JSON_CONTENT_TYPE));
    res
}

/// A galaxy-shaped 404 for a missing collection/version/artifact.
pub fn ansible_not_found(detail: &str) -> RegistryResponse {
    ansible_error_response("not_found", detail, StatusCode::NOT_FOUND)
}

/// A galaxy-shaped 400 for malformed namespace / name / version / filename.
pub fn ansible_bad_request(detail: &str) -> RegistryResponse {
    ansible_error_response("invalid", detail, StatusCode::BAD_REQUEST)
}

/// A galaxy-shaped 409 for a duplicate collection version on publish.
pub fn ansible_conflict(detail: &str) -> RegistryResponse {
    ansible_error_response("conflict.collection_exists", detail, StatusCode::CONFLICT)
}

// ---- validation (ansible-validation.ts) ---------------------------------------

static IDENTIFIER_RE: LazyLock<Regex> = LazyLock::new(|| crate::static_regex(r"^[a-z][a-z0-9_]*$"));
static SEMVER_RE: LazyLock<Regex> = LazyLock::new(|| {
    crate::static_regex(concat!(
        r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)",
        r"(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?",
        r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
    ))
});
static ARTIFACT_FILE_RE: LazyLock<Regex> = LazyLock::new(|| {
    crate::static_regex(r"^[a-z][a-z0-9_]*-[a-z][a-z0-9_]*-[A-Za-z0-9.+-]+\.tar\.gz$")
});
static SHA256_HEX_RE: LazyLock<Regex> = LazyLock::new(|| crate::static_regex(r"^[a-f0-9]{64}$"));

fn identifier_re() -> &'static Regex {
    &IDENTIFIER_RE
}

/// SemVer 2.0.0 — collections are versioned with strict SemVer.
fn semver_re() -> &'static Regex {
    &SEMVER_RE
}

/// The artifact filename `<namespace>-<name>-<version>.tar.gz` served on download.
fn artifact_file_re() -> &'static Regex {
    &ARTIFACT_FILE_RE
}

fn sha256_hex_re() -> &'static Regex {
    &SHA256_HEX_RE
}

/// Lowercase identifier starting with an alpha character. 1..=64 chars.
pub fn is_valid_ansible_identifier(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64 && identifier_re().is_match(value)
}

pub fn is_valid_ansible_version(version: &str) -> bool {
    !version.is_empty() && version.len() <= 256 && semver_re().is_match(version)
}

pub fn is_valid_ansible_artifact_file(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && artifact_file_re().is_match(value)
}

/// Canonical collection key `<namespace>.<name>` used as the package name.
pub fn collection_fqcn(namespace: &str, name: &str) -> String {
    format!("{namespace}.{name}")
}

/// Split a stored `<namespace>.<name>` package name back into its parts.
pub fn split_fqcn(fqcn: &str) -> Option<(String, String)> {
    let dot = fqcn.find('.')?;
    if dot == 0 {
        return None;
    }
    let namespace = &fqcn[..dot];
    let name = &fqcn[dot + 1..];
    (is_valid_ansible_identifier(namespace) && is_valid_ansible_identifier(name))
        .then(|| (namespace.to_string(), name.to_string()))
}

/// Canonical artifact filename `<namespace>-<name>-<version>.tar.gz`.
pub fn ansible_artifact_file(namespace: &str, name: &str, version: &str) -> String {
    format!("{namespace}-{name}-{version}.tar.gz")
}

/// The blob-ref scope for a collection artifact: stable + download-addressable.
pub fn ansible_blob_scope(fqcn: &str, version: &str) -> String {
    format!("{fqcn}@{version}")
}

/// The typed subset of `CollectionInfoSchema` the served documents consume;
/// unknown keys are preserved by storing the manifest as its raw JSON value.
#[derive(Clone, Debug, Default)]
pub struct CollectionInfoView {
    pub authors: Option<Vec<String>>,
    pub description: Option<String>,
    pub documentation: Option<String>,
    pub homepage: Option<String>,
    pub issues: Option<String>,
    pub license: Option<Vec<String>>,
    pub repository: Option<String>,
    pub tags: Option<Vec<String>>,
    pub dependencies: Option<std::collections::BTreeMap<String, String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
struct CollectionInfoRaw {
    namespace: String,
    name: String,
    version: String,
    #[serde(default)]
    authors: Option<Vec<String>>,
    #[serde(default)]
    description: Option<Option<String>>,
    #[serde(default)]
    license: Option<Vec<String>>,
    #[serde(default)]
    _license_file: Option<Option<String>>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    homepage: Option<Option<String>>,
    #[serde(default)]
    repository: Option<Option<String>>,
    #[serde(default)]
    documentation: Option<Option<String>>,
    #[serde(default)]
    issues: Option<Option<String>>,
    #[serde(default)]
    dependencies: Option<BTreeMapOrAny>,
}

/// `z.record(z.string(), z.string())` — any non-object value fails validation.
#[derive(Debug)]
struct BTreeMapOrAny(std::collections::BTreeMap<String, String>);

impl<'de> Deserialize<'de> for BTreeMapOrAny {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let map = std::collections::BTreeMap::<String, String>::deserialize(deserializer)?;
        Ok(Self(map))
    }
}

fn valid_optional_list(values: &Option<Vec<String>>, max_items: usize, max_len: usize) -> bool {
    values.as_ref().is_none_or(|items| {
        items.len() <= max_items && items.iter().all(|item| item.len() <= max_len)
    })
}

fn valid_optional_text(value: &Option<Option<String>>, max_len: usize) -> bool {
    value.as_ref().is_none_or(|inner| inner.as_ref().is_none_or(|text| text.len() <= max_len))
}

/// Validate a `MANIFEST.json` document and extract the typed view. Returns the
/// fqcn components plus the optional-field view; the raw value is preserved
/// verbatim by the caller.
fn validate_collection_manifest(
    manifest: &serde_json::Value,
) -> Option<(String, String, String, CollectionInfoView)> {
    // Unknown keys are ignored here (looseObject); the required trio plus each
    // known optional field's constraints are enforced.
    let raw: CollectionInfoRaw =
        serde_json::from_value(manifest.get("collection_info")?.clone()).ok()?;
    if !is_valid_ansible_identifier(&raw.namespace)
        || !is_valid_ansible_identifier(&raw.name)
        || !is_valid_ansible_version(&raw.version)
    {
        return None;
    }
    if !valid_optional_list(&raw.authors, 256, 512)
        || !valid_optional_list(&raw.license, 64, 128)
        || !valid_optional_list(&raw.tags, 128, 64)
        || !valid_optional_text(&raw.description, 8192)
        || !valid_optional_text(&raw.homepage, 2048)
        || !valid_optional_text(&raw.repository, 2048)
        || !valid_optional_text(&raw.documentation, 2048)
        || !valid_optional_text(&raw.issues, 2048)
    {
        return None;
    }
    // `format`, when present, must be an integer.
    if let Some(format) = manifest.get("format")
        && (!format.is_number() || format.as_f64().map(|f| f.fract() != 0.0).unwrap_or(true))
    {
        return None;
    }
    let unwrap_nullable =
        |value: &Option<Option<String>>| value.as_ref().and_then(|inner| inner.clone());
    Some((
        raw.namespace,
        raw.name,
        raw.version,
        CollectionInfoView {
            authors: raw.authors.filter(|a| !a.is_empty()),
            description: unwrap_nullable(&raw.description),
            license: raw.license.filter(|l| !l.is_empty()),
            tags: raw.tags.filter(|t| !t.is_empty()),
            homepage: unwrap_nullable(&raw.homepage),
            repository: unwrap_nullable(&raw.repository),
            documentation: unwrap_nullable(&raw.documentation),
            issues: unwrap_nullable(&raw.issues),
            dependencies: raw.dependencies.map(|deps| deps.0),
        },
    ))
}

/// What we persist per published collection version (strict schema).
#[derive(Clone, Debug, PartialEq, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AnsibleVersionMeta {
    pub artifact_digest: String,
    pub artifact_sha256: String,
    pub artifact_size: i64,
    pub filename: String,
    pub manifest: serde_json::Value,
    pub published: String,
}

/// Parse stored version metadata (`None` on any shape violation).
pub fn parse_ansible_version_meta(value: Option<&serde_json::Value>) -> Option<AnsibleVersionMeta> {
    let meta: AnsibleVersionMeta = serde_json::from_value(value?.clone()).ok()?;
    let digest_ok = meta
        .artifact_digest
        .strip_prefix("sha256:")
        .is_some_and(|hex| sha256_hex_re().is_match(hex));
    if !digest_ok
        || !sha256_hex_re().is_match(&meta.artifact_sha256)
        || meta.artifact_size < 0
        || !is_valid_ansible_artifact_file(&meta.filename)
        || meta.published.is_empty()
        || meta.published.len() > 64
        || validate_collection_manifest(&meta.manifest).is_none()
    {
        return None;
    }
    Some(meta)
}

// ---- tarball reader (ansible-tarball.ts) ----------------------------------------

/// Gunzip a collection `.tar.gz` archive (bounded) and return the
/// `MANIFEST.json` text, if present.
pub fn extract_collection_manifest(archive: &[u8]) -> Option<String> {
    // Bounded decompression: read at most MAX+1 bytes so a bomb is rejected.
    let mut decoded = Vec::new();
    std::io::Read::take(MultiGzDecoder::new(archive), (MAX_COLLECTION_TAR_BYTES + 1) as u64)
        .read_to_end(&mut decoded)
        .ok()?;
    if decoded.len() > MAX_COLLECTION_TAR_BYTES {
        return None;
    }
    registry::tar::read_tar_entry_text(
        &decoded,
        &"MANIFEST.json".into(),
        registry::tar::TarReadOptions::default(),
    )
}

// ---- metadata (ansible-metadata.ts) ----------------------------------------------

/// A single stored version paired with the version string it was published as.
#[derive(Debug)]
pub struct AnsibleStoredVersion {
    pub version: String,
    pub metadata: AnsibleVersionMeta,
}

/// Base mount URL for the v3 collections tree (no trailing slash).
fn collections_base(base_url: &str, mount_path: &str) -> String {
    format!("{base_url}/{mount_path}/api/v3/collections")
}

/// Relative (mount-rooted) collection href the protocol uses for cross-links.
fn collection_href(mount_path: &str, namespace: &str, name: &str) -> String {
    format!("/{mount_path}/api/v3/collections/{namespace}/{name}/")
}

fn version_href(mount_path: &str, namespace: &str, name: &str, version: &str) -> String {
    // The collection href already ends in `/`; the versions segment follows it.
    let collection = collection_href(mount_path, namespace, name);
    format!("{collection}versions/{version}/")
}

/// The absolute download URL the version-detail `download_url` points at.
pub fn ansible_artifact_url(
    base_url: &str,
    mount_path: &str,
    namespace: &str,
    name: &str,
    version: &str,
) -> String {
    format!(
        "{}/download/{}",
        collections_base(base_url, mount_path),
        ansible_artifact_file(namespace, name, version)
    )
}

fn requires_ansible(metadata: &AnsibleVersionMeta) -> String {
    metadata
        .manifest
        .get("collection_info")
        .and_then(|info| info.get("dependencies"))
        .and_then(|deps| deps.get("ansible"))
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        // Modern ansible-core parses this as a Python specifier set; `*`
        // is no longer valid. `>=0` remains the protocol's accept-all value.
        .unwrap_or(">=0")
        .to_string()
}

/// Compare two SemVer strings; a release outranks its own prerelease.
pub fn compare_semver(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    fn split(version: &str) -> (Vec<u64>, Option<&str>) {
        let without_build = version.split('+').next().unwrap_or(version);
        match without_build.split_once('-') {
            Some((core, pre)) => {
                (core.split('.').filter_map(|n| n.parse().ok()).collect(), Some(pre))
            }
            None => (without_build.split('.').filter_map(|n| n.parse().ok()).collect(), None),
        }
    }
    let (core_a, pre_a) = split(a);
    let (core_b, pre_b) = split(b);
    for index in 0..3 {
        let pa = core_a.get(index).copied().unwrap_or(0);
        let pb = core_b.get(index).copied().unwrap_or(0);
        if pa != pb {
            return pa.cmp(&pb);
        }
    }
    match (&pre_a, &pre_b) {
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(x), Some(y)) => compare_prerelease(x, y),
        (None, None) => Ordering::Equal,
    }
}

fn numeric_identifier(value: &str) -> bool {
    !value.is_empty()
        && (value == "0" || (!value.starts_with('0') && value.bytes().all(|b| b.is_ascii_digit())))
}

fn compare_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let aa: Vec<&str> = a.split('.').collect();
    let bb: Vec<&str> = b.split('.').collect();
    for index in 0..aa.len().max(bb.len()) {
        match (aa.get(index), bb.get(index)) {
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let x_num = numeric_identifier(x);
                let y_num = numeric_identifier(y);
                if x_num && y_num {
                    let order = x.parse::<u64>().ok().cmp(&y.parse::<u64>().ok());
                    if order != Ordering::Equal {
                        return order;
                    }
                } else if x_num != y_num {
                    return if x_num { Ordering::Less } else { Ordering::Greater };
                } else if x != y {
                    return x.cmp(y);
                }
            }
            (None, None) => break,
        }
    }
    Ordering::Equal
}

pub fn is_prerelease(version: &str) -> bool {
    version.split('+').next().unwrap_or(version).contains('-')
}

/// Pick the highest version, preferring stable releases (a stable outranks any
/// prerelease, mirroring how Galaxy advertises `highest_version`).
pub fn highest_version(versions: &[AnsibleStoredVersion]) -> Option<&AnsibleStoredVersion> {
    let mut sorted: Vec<&AnsibleStoredVersion> = versions.iter().collect();
    sorted.sort_by(|a, b| compare_semver(&a.version, &b.version));
    let highest_stable = sorted.iter().rev().find(|entry| !is_prerelease(&entry.version));
    highest_stable.or_else(|| sorted.last()).copied()
}

/// Build the collection summary (`GET .../:namespace/:name/`), or `None` when
/// no live versions exist.
pub fn build_collection_summary(
    namespace: &str,
    name: &str,
    versions: &[AnsibleStoredVersion],
    _base_url: &str,
    mount_path: &str,
) -> Option<serde_json::Value> {
    let highest = highest_version(versions)?;
    // created/updated track the earliest/latest publish *timestamps*, which can
    // differ from SemVer order when versions are published out-of-order.
    let mut created = versions[0].metadata.published.clone();
    let mut updated = versions[0].metadata.published.clone();
    for entry in versions {
        if entry.metadata.published < created {
            created = entry.metadata.published.clone();
        }
        if entry.metadata.published > updated {
            updated = entry.metadata.published.clone();
        }
    }
    Some(serde_json::json!({
        "href": collection_href(mount_path, namespace, name),
        "namespace": namespace,
        "name": name,
        "deprecated": false,
        "versions_url": format!("{}versions/", collection_href(mount_path, namespace, name)),
        "highest_version": {
            "href": version_href(mount_path, namespace, name, &highest.version),
            "version": highest.version,
        },
        "created_at": created,
        "updated_at": updated,
    }))
}

/// Build the paginated version list (`GET .../versions/`), newest first.
pub fn build_version_list(
    namespace: &str,
    name: &str,
    versions: &[AnsibleStoredVersion],
    mount_path: &str,
    limit: i64,
    offset: i64,
) -> serde_json::Value {
    let mut sorted: Vec<&AnsibleStoredVersion> = versions.iter().collect();
    sorted.sort_by(|a, b| compare_semver(&b.version, &a.version));
    let count = sorted.len() as i64;
    let page: Vec<&AnsibleStoredVersion> =
        sorted.into_iter().skip(offset.max(0) as usize).take(limit.max(0) as usize).collect();
    let data: Vec<serde_json::Value> = page
        .iter()
        .map(|entry| {
            serde_json::json!({
                "version": entry.version,
                "href": version_href(mount_path, namespace, name, &entry.version),
                "created_at": entry.metadata.published,
                "updated_at": entry.metadata.published,
                "requires_ansible": requires_ansible(&entry.metadata),
                "marks": [],
            })
        })
        .collect();
    let last_offset = if count == 0 { 0 } else { ((count - 1) / limit).max(0) * limit };
    // Server-root-relative page links (ansible-galaxy rewrites these against
    // the host-rooted request path — unlike the absolute download_url).
    let link = |offset: i64| {
        format!(
            "{}versions/?limit={limit}&offset={offset}",
            collection_href(mount_path, namespace, name)
        )
    };
    serde_json::json!({
        "meta": { "count": count },
        "links": {
            "first": link(0),
            "previous": if offset > 0 { Some(link((offset - limit).max(0))) } else { None },
            "next": if offset + limit < count { Some(link(offset + limit)) } else { None },
            "last": link(last_offset),
        },
        "data": data,
    })
}

/// Build the version detail (`GET .../versions/:version/`) consumed by
/// ansible-galaxy.
pub fn build_version_detail(
    namespace: &str,
    name: &str,
    version: &str,
    metadata: &AnsibleVersionMeta,
    base_url: &str,
    mount_path: &str,
) -> serde_json::Value {
    let info_view = validate_collection_manifest(&metadata.manifest)
        .map(|(_, _, _, view)| view)
        .unwrap_or_default();
    serde_json::json!({
        "version": version,
        "href": version_href(mount_path, namespace, name, version),
        "created_at": metadata.published,
        "updated_at": metadata.published,
        "requires_ansible": requires_ansible(metadata),
        "marks": [],
        "artifact": {
            "filename": metadata.filename,
            "sha256": metadata.artifact_sha256,
            "size": metadata.artifact_size,
        },
        "collection": {
            "id": format!("{namespace}.{name}"),
            "name": name,
            "href": collection_href(mount_path, namespace, name),
        },
        "download_url": ansible_artifact_url(base_url, mount_path, namespace, name, version),
        "name": name,
        "namespace": { "name": namespace, "metadata_sha256": serde_json::Value::Null },
        "signatures": [],
        "metadata": {
            "authors": info_view.authors.unwrap_or_default(),
            "contents": [],
            "dependencies": info_view.dependencies
                .map(|deps| serde_json::Map::from_iter(
                    deps.into_iter().map(|(k, v)| (k, serde_json::Value::String(v)))
                ))
                .unwrap_or_default(),
            "description": info_view.description.map(serde_json::Value::String).unwrap_or(serde_json::Value::Null),
            "documentation": info_view.documentation.map(serde_json::Value::String).unwrap_or(serde_json::Value::Null),
            "homepage": info_view.homepage.map(serde_json::Value::String).unwrap_or(serde_json::Value::Null),
            "issues": info_view.issues.map(serde_json::Value::String).unwrap_or(serde_json::Value::Null),
            "license": info_view.license.unwrap_or_default(),
            "repository": info_view.repository.map(serde_json::Value::String).unwrap_or(serde_json::Value::Null),
            "tags": info_view.tags.unwrap_or_default(),
        },
        "git_url": serde_json::Value::Null,
        "git_commit_sha": serde_json::Value::Null,
        "manifest": metadata.manifest.clone(),
    })
}

// ---- publish parsing -------------------------------------------------------------

struct UploadPlan {
    namespace: String,
    name: String,
    version: String,
    fqcn: String,
    manifest: serde_json::Value,
    archive_bytes: Bytes,
    scope: String,
    /// The lowercase hex sha256 declared in the multipart `sha256` field, or
    /// `None` when omitted. Verified against the stored blob before persisting.
    declared_sha256: Option<String>,
}

enum UploadError {
    Message(String, StatusCode),
}

impl UploadError {
    fn render(self) -> RegistryResponse {
        let UploadError::Message(message, status) = self;
        let code = match status {
            StatusCode::BAD_REQUEST => "invalid",
            _ => "invalid",
        };
        ansible_error_response(code, &message, status)
    }
}

/// Minimal multipart/form-data reader over a buffered body: extracts the named
/// fields the publish endpoint consumes (`file`, optional `sha256`).
fn multipart_field<'a>(boundary: &str, body: &'a [u8], wanted: &str) -> Option<&'a [u8]> {
    let marker = format!("--{boundary}").into_bytes();
    let delimiter = format!("\r\n--{boundary}").into_bytes();
    let crlf = b"\r\n";
    let find = |haystack: &[u8], needle: &[u8], from: usize| {
        haystack[from..].windows(needle.len()).position(|w| w == needle).map(|rel| rel + from)
    };

    let mut cursor = find(body, &marker, 0)?;
    loop {
        cursor += marker.len();
        if body.get(cursor) == Some(&b'-') && body.get(cursor + 1) == Some(&b'-') {
            return None;
        }
        if find(body, crlf, cursor) != Some(cursor) {
            return None;
        }
        cursor += crlf.len();
        let header_end = find(body, b"\r\n\r\n", cursor)?;
        let headers = String::from_utf8_lossy(&body[cursor..header_end]).to_string();
        let data_start = header_end + 4;
        let next = find(body, &delimiter, data_start)?;
        // Content-Disposition parameter scan (case-insensitive attribute).
        for line in headers.split("\r\n") {
            if !line.to_ascii_lowercase().starts_with("content-disposition:") {
                continue;
            }
            for parameter in line.split(';').skip(1) {
                let Some((key, raw_value)) = parameter.trim().split_once('=') else {
                    continue;
                };
                if !key.trim().eq_ignore_ascii_case("name") {
                    continue;
                }
                let raw_value = raw_value.trim();
                let value = raw_value
                    .strip_prefix('"')
                    .and_then(|quoted| quoted.strip_suffix('"'))
                    .unwrap_or(raw_value);
                if value == wanted {
                    return Some(&body[data_start..next]);
                }
            }
        }
        cursor = next + crlf.len();
    }
}

fn multipart_boundary(content_type: &str) -> Option<String> {
    let mut segments = content_type.split(';');
    if !segments.next()?.trim().eq_ignore_ascii_case("multipart/form-data") {
        return None;
    }
    for segment in segments {
        let segment = segment.trim();
        let Some(rest) = segment.strip_prefix("boundary=") else {
            continue;
        };
        let rest = rest.trim();
        if let Some(quoted) = rest.strip_prefix('"') {
            let end = quoted.find('"')?;
            return Some(quoted[..end].to_string());
        }
        return (!rest.is_empty()).then(|| rest.to_string());
    }
    None
}

/// Parse the multipart publish: read the `file` field, gunzip+untar to find
/// MANIFEST.json, parse namespace/name/version from its `collection_info`.
async fn parse_ansible_upload_request(
    content_type: Option<&str>,
    body: Body,
    ctx: &RequestCtx,
) -> Result<UploadPlan, UploadError> {
    let bad = |message: &str| UploadError::Message(message.into(), StatusCode::BAD_REQUEST);
    let boundary = content_type
        .filter(|value| !value.is_empty() && value.len() <= 512)
        .and_then(multipart_boundary)
        .ok_or_else(|| bad("expected multipart/form-data upload"))?;

    let raw = match axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await {
        Ok(raw) => raw,
        Err(_) => {
            return Err(UploadError::Message(
                "collection artifact is too large".into(),
                StatusCode::PAYLOAD_TOO_LARGE,
            ));
        }
    };

    let file = multipart_field(&boundary, &raw, "file")
        .ok_or_else(|| bad("missing collection artifact in field 'file'"))?;
    if file.is_empty() {
        return Err(bad("collection artifact is empty"));
    }
    if file.len() > MAX_ARCHIVE_BYTES {
        return Err(UploadError::Message(
            "collection artifact is too large".into(),
            StatusCode::PAYLOAD_TOO_LARGE,
        ));
    }

    // The optional `sha256` field: absent → lenient; present → must be a
    // well-formed hex digest (lowercased for the comparison below).
    let declared_sha256 = match multipart_field(&boundary, &raw, "sha256") {
        None => None,
        Some(value) => {
            let text = String::from_utf8_lossy(value).trim().to_lowercase();
            if !sha256_hex_re().is_match(&text) {
                return Err(bad("sha256 field is not a valid hex digest"));
            }
            Some(text)
        }
    };

    let Some(manifest_text) = extract_collection_manifest(file) else {
        return Err(bad(
            "artifact is not a valid .tar.gz collection or does not contain a MANIFEST.json",
        ));
    };
    let manifest_json: serde_json::Value =
        serde_json::from_str(&manifest_text).map_err(|_| bad("MANIFEST.json is not valid JSON"))?;
    let (namespace, name, version, _) =
        validate_collection_manifest(&manifest_json).ok_or_else(|| {
            bad("MANIFEST.json is missing a valid collection namespace, name, and version")
        })?;
    let fqcn = collection_fqcn(&namespace, &name);
    Ok(UploadPlan {
        scope: ansible_blob_scope(&fqcn, &version),
        namespace,
        name,
        version,
        fqcn,
        manifest: manifest_json,
        archive_bytes: Bytes::copy_from_slice(file),
        declared_sha256,
    })
}

/// Both `artifactDigest` (which resolves the download blob) and the advertised
/// `artifactSha256` derive from the *stored* blob digest so they can never
/// disagree with what the client downloads.
fn build_ansible_version_metadata(plan: &UploadPlan, digest: &str) -> AnsibleVersionMeta {
    AnsibleVersionMeta {
        artifact_digest: digest.to_string(),
        artifact_sha256: digest.strip_prefix("sha256:").unwrap_or(digest).to_string(),
        artifact_size: plan.archive_bytes.len() as i64,
        filename: ansible_artifact_file(&plan.namespace, &plan.name, &plan.version),
        manifest: plan.manifest.clone(),
        published: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    }
}

/// Handle `POST /api/v3/artifacts/collections/`: read the artifact, verify the
/// client-declared sha256, parse its MANIFEST, reject duplicates, store the
/// blob immutably, and respond with the galaxy import-task envelope (202 with
/// a `task` URL the client polls until completed).
#[expect(
    clippy::too_many_lines,
    reason = "linear publish transaction keeps protocol ordering auditable"
)]
async fn handle_ansible_publish(
    content_type: Option<&str>,
    body: Body,
    ctx: &RequestCtx,
) -> RegistryResponse {
    let plan = match parse_ansible_upload_request(content_type, body, ctx).await {
        Ok(plan) => Arc::new(plan),
        Err(err) => return err.render(),
    };
    let fqcn = plan.fqcn.clone();
    let version = plan.version.clone();

    // Verify the declared sha256 against the actual bytes BEFORE persisting so
    // an upload corrupted in transit rejects at publish rather than storing.
    if let Some(declared) = &plan.declared_sha256 {
        let computed = hooti_core::compute_digest(&plan.archive_bytes);
        if computed.hex() != declared.as_str() {
            return ansible_bad_request("artifact sha256 does not match uploaded bytes");
        }
    }

    // Reject a duplicate version up front (the immutable publish re-checks
    // under its own conflict guard below).
    let existing = ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &fqcn).await;
    let existing = match existing {
        Ok(found) => found,
        Err(err) => {
            return registry_error_to_module_response(ErrorResponseKind::ErrorsDetail, &err);
        }
    };
    if let Some(pkg) = existing {
        match ctx.data.version_exists(&PackageHandle::from(&pkg), &version).await {
            Ok(true) => {
                return ansible_conflict(&format!(
                    "collection {fqcn} version {version} already exists"
                ));
            }
            Ok(false) => {}
            Err(err) => {
                return registry_error_to_module_response(ErrorResponseKind::ErrorsDetail, &err);
            }
        }
    }

    // The immutable-publish closures are 'static: each owns an `Arc` clone of
    // the parsed upload plan (plus clones of the request context where needed).
    let meta_plan = Arc::clone(&plan);
    let asset_plan = Arc::clone(&plan);
    let success_ctx = ctx.clone();
    let success_fqcn = fqcn.clone();
    let success_version = version.clone();
    let conflict_fqcn = fqcn.clone();
    let conflict_version = version.clone();
    let guard_ctx = ctx.clone();
    let guard_version = version.clone();

    let result = publish_immutable_version_blob_response(
        ctx,
        PublishImmutableVersionBlobInput {
            package: NewPackageRef { name: fqcn, namespace: None },
            version: version.clone(),
            blob: StoreBlobWithRefInput {
                data: plan.archive_bytes.clone(),
                media_type: Some(ARTIFACT_MEDIA_TYPE.into()),
                kind: ARTIFACT_BLOB_KIND.into(),
                scope: plan.scope.clone(),
                asset: None,
            },
            kind: ARTIFACT_BLOB_KIND.into(),
            scope: plan.scope.clone(),
            metadata_fn: Arc::new(move |stored: &registry::StoredBlob| {
                serde_json::to_value(build_ansible_version_metadata(&meta_plan, &stored.digest))
                    .unwrap_or(serde_json::Value::Null)
            }),
            size_bytes: plan.archive_bytes.len() as i64,
            scan: ScanTag {
                name: Some(plan.fqcn.clone()),
                version: Some(plan.version.clone()),
                media_type: Some(ARTIFACT_MEDIA_TYPE.into()),
            },
            asset_fn: Some(Arc::new(move |_stored: &registry::StoredBlob| {
                Some(AssetWriteInput {
                    role: ARTIFACT_BLOB_KIND.into(),
                    package: None,
                    scope: Some(ansible_blob_scope(&asset_plan.fqcn, &asset_plan.version)),
                    path: Some(ansible_artifact_file(
                        &asset_plan.namespace,
                        &asset_plan.name,
                        &asset_plan.version,
                    )),
                    media_type: Some(ARTIFACT_MEDIA_TYPE.into()),
                    size_bytes: None,
                    metadata: Some(serde_json::json!({
                        "namespace": asset_plan.namespace,
                        "name": asset_plan.name,
                        "version": asset_plan.version,
                    })),
                })
            })),
            version_conflict: Some(Arc::new(move |pkg: &registry::PackageRow| {
                let ctx = guard_ctx.clone();
                let handle = PackageHandle::from(pkg);
                let version = guard_version.clone();
                Box::pin(async move {
                    ctx.data.version_exists(&handle, &version).await.unwrap_or(false)
                }) as Pin<Box<dyn Future<Output = bool> + Send>>
            })),
        },
        // Success: 202 Accepted with the completed import-task URL (`<fqcn>-<version>`).
        Some(Arc::new(move |_success: &registry::PublishSuccess| {
            let task_url = format!(
                "{}/{}/api/v3/imports/collections/{success_fqcn}-{success_version}/",
                success_ctx.base_url, success_ctx.repo.mount_path,
            );
            Box::pin(async move {
                json_body(StatusCode::ACCEPTED, &serde_json::json!({ "task": task_url }))
            }) as Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
        })),
        Some(Arc::new(move |_pkg: &registry::PackageRow| {
            let detail =
                format!("collection {conflict_fqcn} version {conflict_version} already exists");
            Box::pin(async move { ansible_conflict(&detail) })
                as Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
        })),
    )
    .await;
    match result {
        Ok(res) => res,
        Err(err) => registry_error_to_module_response(ErrorResponseKind::ErrorsDetail, &err),
    }
}

// ---- param helpers ---------------------------------------------------------------

/// Split `<namespace>-<name>-<version>.tar.gz`, validating each part against
/// its grammar. Identifiers cannot contain dashes, so the first two dash-
/// delimited fields are unambiguously namespace + name.
fn split_artifact_file(file: &str) -> Option<(String, String, String)> {
    let stem = file.strip_suffix(".tar.gz")?;
    let first_dash = stem.find('-')?;
    if first_dash == 0 {
        return None;
    }
    let second_dash = stem[first_dash + 1..].find('-')? + first_dash + 1;
    if second_dash <= first_dash + 1 {
        return None;
    }
    let namespace = &stem[..first_dash];
    let name = &stem[first_dash + 1..second_dash];
    let version = &stem[second_dash + 1..];
    (is_valid_ansible_identifier(namespace)
        && is_valid_ansible_identifier(name)
        && is_valid_ansible_version(version))
    .then(|| (namespace.to_string(), name.to_string(), version.to_string()))
}

/// Parse an import-task id `<fqcn>-<version>`; both identifier halves are
/// dash-free, so the first dash begins the (dash-bearing) SemVer version.
fn parse_import_task_id(id: &str) -> Option<(String, String)> {
    let first_dash = id.find('-')?;
    if first_dash == 0 {
        return None;
    }
    let fqcn = &id[..first_dash];
    let version = &id[first_dash + 1..];
    split_fqcn(fqcn)?;
    is_valid_ansible_version(version).then(|| (fqcn.to_string(), version.to_string()))
}

/// Clamp a `?limit=` / `?offset=` query value into a sane non-negative integer.
fn parse_positive_int(value: Option<&str>, fallback: i64, max: Option<i64>) -> i64 {
    let Some(value) = value else { return fallback };
    match value.parse::<i64>() {
        Ok(parsed) if parsed >= 0 => max.map_or(parsed, |max| parsed.min(max)),
        _ => fallback,
    }
}

// ---- plugin --------------------------------------------------------------------

/// The Ansible Galaxy registry adapter.
#[derive(Debug)]
pub struct AnsibleAdapter;

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    id: "ansible",
    display_name: "Ansible Galaxy",
    mount_segment: "ansible",
    aliases: &["galaxy"],
    // Only `virtualizable`: no proxyIngest/upstream mirror is implemented.
    capabilities: Capabilities::from_overrides(false, false, false, true),
    accepts_registry_bearer_token: false,
    api_key_headers: &[],
    error_response_kind: ErrorResponseKind::ErrorsDetail,
    compressible_content_types: &[JSON_CONTENT_TYPE],
};

impl AnsibleAdapter {
    /// `GET /api/` — the discovery document advertising available API versions.
    fn root() -> RegistryResponse {
        json_body(
            StatusCode::OK,
            &serde_json::json!({
                "description": "hootifactory Ansible Galaxy registry",
                "current_version": "v3",
                "available_versions": { "v3": "v3/" },
                "api_version": 3,
            }),
        )
    }

    /// `GET /api/v3/` — the v3 discovery document linking the collections
    /// endpoints.
    fn v3_root(ctx: &RequestCtx) -> RegistryResponse {
        let base = format!("/{}/api/v3", ctx.repo.mount_path);
        json_body(
            StatusCode::OK,
            &serde_json::json!({
                "published": { "collections": { "index": format!("{base}/collections/") } },
            }),
        )
    }

    async fn stored_versions(
        &self,
        fqcn: &str,
        ctx: &RequestCtx,
    ) -> Result<Vec<AnsibleStoredVersion>, RegistryError> {
        let Some(pkg) = ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, fqcn).await?
        else {
            return Ok(Vec::new());
        };
        let rows = ctx
            .data
            .list_live_versions(&PackageHandle::from(&pkg), ListVersionsOpts::default())
            .await?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                parse_ansible_version_meta(Some(&row.metadata))
                    .map(|metadata| AnsibleStoredVersion { version: row.version, metadata })
            })
            .collect())
    }

    /// Shared namespace/name validation prologue.
    fn parse_collection_params(
        namespace_raw: &str,
        name_raw: &str,
    ) -> Option<(String, String, String)> {
        if !is_valid_ansible_identifier(namespace_raw) || !is_valid_ansible_identifier(name_raw) {
            return None;
        }
        Some((
            namespace_raw.to_string(),
            name_raw.to_string(),
            collection_fqcn(namespace_raw, name_raw),
        ))
    }

    /// `GET /api/v3/collections/:namespace/:name/` — the collection summary.
    async fn summary(
        &self,
        namespace_raw: &str,
        name_raw: &str,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> RegistryResponse {
        let Some((ns, nm, fqcn)) = Self::parse_collection_params(namespace_raw, name_raw) else {
            return ansible_bad_request("invalid Ansible namespace");
        };
        let versions = self.stored_versions(&fqcn, ctx).await.unwrap_or_default();
        let summary =
            build_collection_summary(&ns, &nm, &versions, &ctx.base_url, &ctx.repo.mount_path);
        match summary {
            Some(body) => json_response_with_etag(req_headers, &body),
            None => ansible_not_found(&format!("collection {fqcn} not found")),
        }
    }

    /// `GET /api/v3/collections/:namespace/:name/versions/` — paginated list.
    async fn versions(
        &self,
        namespace_raw: &str,
        name_raw: &str,
        query: Option<&str>,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> RegistryResponse {
        let Some((ns, nm, fqcn)) = Self::parse_collection_params(namespace_raw, name_raw) else {
            return ansible_bad_request("invalid Ansible namespace");
        };
        let stored = self.stored_versions(&fqcn, ctx).await.unwrap_or_default();
        if stored.is_empty() {
            return ansible_not_found(&format!("collection {fqcn} not found"));
        }
        let limit = parse_positive_int(
            query_param(query, "limit"),
            DEFAULT_PAGE_LIMIT,
            Some(MAX_PAGE_LIMIT),
        )
        .max(1);
        let offset = parse_positive_int(query_param(query, "offset"), 0, None);
        let list = build_version_list(&ns, &nm, &stored, &ctx.repo.mount_path, limit, offset);
        json_response_with_etag(req_headers, &list)
    }

    /// `GET .../versions/:version/` — the single-version detail.
    async fn version_detail(
        &self,
        namespace_raw: &str,
        name_raw: &str,
        version_raw: &str,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> RegistryResponse {
        let Some((ns, nm, fqcn)) = Self::parse_collection_params(namespace_raw, name_raw) else {
            return ansible_bad_request("invalid Ansible namespace");
        };
        if !is_valid_ansible_version(version_raw) {
            return ansible_bad_request("invalid SemVer version");
        }
        let pkg = ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &fqcn).await;
        let pkg = match pkg {
            Ok(Some(pkg)) => pkg,
            Ok(None) => return ansible_not_found(&format!("collection {fqcn} not found")),
            Err(err) => {
                return registry_error_to_module_response(ErrorResponseKind::ErrorsDetail, &err);
            }
        };
        let row = ctx.data.find_live_version(&PackageHandle::from(&pkg), version_raw).await;
        let row = match row {
            Ok(row) => row,
            Err(err) => {
                return registry_error_to_module_response(ErrorResponseKind::ErrorsDetail, &err);
            }
        };
        let Some(metadata) = parse_ansible_version_meta(row.as_ref().map(|r| &r.metadata)) else {
            return ansible_not_found(&format!(
                "version {version_raw} of collection {fqcn} not found"
            ));
        };
        let detail = build_version_detail(
            &ns,
            &nm,
            version_raw,
            &metadata,
            &ctx.base_url,
            &ctx.repo.mount_path,
        );
        json_response_with_etag(req_headers, &detail)
    }

    /// `GET /api/v3/collections/` — the paginated index over every hosted
    /// collection, ordered by fully-qualified collection name.
    async fn collections_index(
        &self,
        query: Option<&str>,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let handles = ctx.data.list_packages(&ctx.repo.id).await?;
        let mut handles = handles;
        handles.sort_by(|a, b| a.name.cmp(&b.name));
        let live_by_package = if handles.is_empty() {
            std::collections::BTreeMap::new()
        } else {
            ctx.data.list_live_versions_for_packages(&handles, false).await?
        };
        let collections: Vec<serde_json::Value> = handles
            .iter()
            .filter_map(|handle| {
                let (namespace, name) = split_fqcn(&handle.name)?;
                let rows = live_by_package.get(&handle.id)?;
                let versions: Vec<AnsibleStoredVersion> = rows
                    .iter()
                    .filter_map(|row| {
                        parse_ansible_version_meta(Some(&row.metadata)).map(|metadata| {
                            AnsibleStoredVersion { version: row.version.clone(), metadata }
                        })
                    })
                    .collect();
                build_collection_summary(
                    &namespace,
                    &name,
                    &versions,
                    &ctx.base_url,
                    &ctx.repo.mount_path,
                )
            })
            .collect();

        let limit = parse_positive_int(
            query_param(query, "limit"),
            DEFAULT_PAGE_LIMIT,
            Some(MAX_PAGE_LIMIT),
        )
        .max(1);
        let offset = parse_positive_int(query_param(query, "offset"), 0, None);
        let count = collections.len() as i64;
        let last_offset = if count == 0 { 0 } else { ((count - 1) / limit).max(0) * limit };
        let base = format!("/{}/api/v3/collections", ctx.repo.mount_path);
        let link = |offset: i64| format!("{base}/?limit={limit}&offset={offset}");
        let body = serde_json::json!({
            "meta": { "count": count },
            "links": {
                "first": link(0),
                "previous": if offset > 0 { Some(link((offset - limit).max(0))) } else { None },
                "next": if offset + limit < count { Some(link(offset + limit)) } else { None },
                "last": link(last_offset),
            },
            "data": collections.iter().skip(offset.max(0) as usize).take(limit as usize)
                .cloned().collect::<Vec<_>>(),
        });
        Ok(json_response_with_etag(req_headers, &body))
    }

    /// `GET /api/v3/imports/collections/:id/` — terminal import-task status so
    /// the client's `wait_import_task` loop exits successfully; unknown → 404.
    async fn import_task(
        &self,
        id_raw: &str,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> RegistryResponse {
        let Some((fqcn, version)) = parse_import_task_id(id_raw) else {
            return ansible_bad_request("invalid import task id");
        };
        let pkg = ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &fqcn).await;
        let pkg = match pkg {
            Ok(Some(pkg)) => pkg,
            Ok(None) => return ansible_not_found(&format!("import task {id_raw} not found")),
            Err(err) => {
                return registry_error_to_module_response(ErrorResponseKind::ErrorsDetail, &err);
            }
        };
        let row = ctx.data.find_live_version(&PackageHandle::from(&pkg), &version).await;
        let row = match row {
            Ok(row) => row,
            Err(err) => {
                return registry_error_to_module_response(ErrorResponseKind::ErrorsDetail, &err);
            }
        };
        let Some(metadata) = parse_ansible_version_meta(row.as_ref().map(|r| &r.metadata)) else {
            return ansible_not_found(&format!("import task {id_raw} not found"));
        };
        // Imports are synchronous: started_at/finished_at use the publish stamp.
        let at = metadata.published;
        json_response_with_etag(
            req_headers,
            &serde_json::json!({
                "id": id_raw,
                "state": "completed",
                "started_at": at,
                "finished_at": at,
                "error": null,
                "messages": [],
            }),
        )
    }

    /// `GET /api/v3/collections/download/:filename` — serve the artifact blob.
    async fn download(&self, filename_raw: &str, ctx: &RequestCtx) -> RegistryResponse {
        if !is_valid_ansible_artifact_file(filename_raw) {
            return ansible_bad_request("invalid artifact filename");
        }
        let Some((namespace, name, version)) = split_artifact_file(filename_raw) else {
            return ansible_not_found(&format!("artifact {filename_raw} not found"));
        };
        let fqcn = collection_fqcn(&namespace, &name);
        let pkg = ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &fqcn).await;
        let pkg = match pkg {
            Ok(Some(pkg)) => pkg,
            Ok(None) => return ansible_not_found(&format!("artifact {filename_raw} not found")),
            Err(err) => {
                return registry_error_to_module_response(ErrorResponseKind::ErrorsDetail, &err);
            }
        };
        let row = ctx.data.find_live_version(&PackageHandle::from(&pkg), &version).await;
        let row = match row {
            Ok(row) => row,
            Err(err) => {
                return registry_error_to_module_response(ErrorResponseKind::ErrorsDetail, &err);
            }
        };
        let metadata = parse_ansible_version_meta(row.as_ref().map(|r| &r.metadata));
        // The requested filename must match the canonical artifact this version
        // stored; otherwise the coordinates would resolve a different archive.
        if metadata.as_ref().map(|m| m.filename.as_str()) != Some(filename_raw) {
            return ansible_not_found(&format!("artifact {filename_raw} not found"));
        }
        let digest = metadata.map(|m| m.artifact_digest).unwrap_or_default();
        match serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest,
                kind: ARTIFACT_BLOB_KIND.into(),
                scope: ansible_blob_scope(&fqcn, &version),
                content_type: ARTIFACT_MEDIA_TYPE.into(),
                download_filename: None,
                extra_headers: vec![],
                blocked: None,
                req_headers: None,
                etag: None,
                missing: None,
            },
        )
        .await
        {
            Ok(res) => res,
            Err(err) => registry_error_to_module_response(ErrorResponseKind::ErrorsDetail, &err),
        }
    }
}

fn query_param<'a>(query: Option<&'a str>, key: &str) -> Option<&'a str> {
    query?.split('&').find_map(|pair| pair.strip_prefix(&format!("{key}=")))
}

#[async_trait::async_trait]
impl RegistryPlugin for AnsibleAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        // Literal `artifacts`/`download` segments before the `:namespace`
        // catch-alls so they cannot be shadowed.
        vec![
            RouteEntry::new(http::Method::GET, "/api/", "root"),
            RouteEntry::new(http::Method::GET, "/api/v3/", "v3Root"),
            RouteEntry::new(http::Method::GET, "/api/v3/collections/", "collectionsIndex"),
            RouteEntry::new(http::Method::POST, "/api/v3/artifacts/collections/", "publish"),
            RouteEntry::new(
                http::Method::GET,
                "/api/v3/collections/download/:filename",
                "download",
            ),
            RouteEntry::new(http::Method::GET, "/api/v3/imports/collections/:id/", "import"),
            RouteEntry::new(
                http::Method::GET,
                "/api/v3/collections/:namespace/:name/versions/:version/",
                "version",
            ),
            RouteEntry::new(
                http::Method::GET,
                "/api/v3/collections/:namespace/:name/versions/",
                "versions",
            ),
            RouteEntry::new(http::Method::GET, "/api/v3/collections/:namespace/:name/", "summary"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // No route-level param schemas upstream: malformed params reject
        // in-handler with galaxy 400s. Permission resolution only scopes.
        let resolver = by_params(vec![
            artifact_rule(registry::ArtifactRuleOptions {
                param: "filename",
                base: registry::ArtifactParamOptions {
                    normalize: Some(Arc::new(|filename: &str, _: &PermissionInput| {
                        split_artifact_file(filename).map(|(namespace, name, version)| {
                            ansible_blob_scope(&collection_fqcn(&namespace, &name), &version)
                        })
                    })),
                    package_name: Some(Arc::new(|input: &PermissionInput| {
                        let filename = input.param("filename")?;
                        split_artifact_file(filename)
                            .map(|(namespace, name, _)| collection_fqcn(&namespace, &name))
                    })),
                    ..registry::ArtifactParamOptions::default()
                },
            }),
            package_rule(PackageRuleOptions {
                param: "name",
                base: PackageParamOptions {
                    normalize: Some(Arc::new(|name: &str, input: &PermissionInput| {
                        let namespace = input.param("namespace")?;
                        (is_valid_ansible_identifier(namespace)
                            && is_valid_ansible_identifier(name))
                        .then(|| collection_fqcn(namespace, name))
                    })),
                    ..PackageParamOptions::default()
                },
            }),
        ]);
        Ok(resolver.resolve_action(method, m))
    }

    fn auth_challenge(&self, _perm: &Permission, _ctx: &RequestCtx) -> Option<AuthChallenge> {
        Some(bearer_auth_challenge())
    }

    async fn handle(
        &self,
        m: RouteMatch,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let handler_id = m.entry.handler_id;
        // Collect request-derived inputs BEFORE consuming the body.
        let content_type = req
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let result: Result<RegistryResponse, RegistryError> = match handler_id {
            "root" => Ok(Self::root()),
            "v3Root" => Ok(Self::v3_root(&ctx)),
            "collectionsIndex" => {
                self.collections_index(req.uri().query(), req.headers(), &ctx).await
            }
            "publish" => {
                let (_, body) = req.into_parts();
                Ok(handle_ansible_publish(content_type.as_deref(), body, &ctx).await)
            }
            "download" => Ok(self.download(m.param("filename").unwrap_or_default(), &ctx).await),
            "import" => {
                Ok(self.import_task(m.param("id").unwrap_or_default(), req.headers(), &ctx).await)
            }
            "version" => Ok(self
                .version_detail(
                    m.param("namespace").unwrap_or_default(),
                    m.param("name").unwrap_or_default(),
                    m.param("version").unwrap_or_default(),
                    req.headers(),
                    &ctx,
                )
                .await),
            "versions" => Ok(self
                .versions(
                    m.param("namespace").unwrap_or_default(),
                    m.param("name").unwrap_or_default(),
                    req.uri().query(),
                    req.headers(),
                    &ctx,
                )
                .await),
            "summary" => Ok(self
                .summary(
                    m.param("namespace").unwrap_or_default(),
                    m.param("name").unwrap_or_default(),
                    req.headers(),
                    &ctx,
                )
                .await),
            other => {
                tracing::warn!(handler = other, "ansible: unknown handler");
                Err(Errors::not_found(None))
            }
        };
        match result {
            Ok(res) => res,
            Err(err) => registry_error_to_module_response(ErrorResponseKind::ErrorsDetail, &err),
        }
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            referenced_digests: Some(Arc::new(|metadata: &serde_json::Value| {
                metadata
                    .get("artifactDigest")
                    .and_then(serde_json::Value::as_str)
                    .map(|digest| vec![digest.to_string()])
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

    #[test]
    fn multipart_boundary_accepts_real_content_type_parameters() {
        assert_eq!(
            multipart_boundary("multipart/form-data; boundary=hoot-boundary"),
            Some("hoot-boundary".into())
        );
        assert_eq!(
            multipart_boundary("Multipart/Form-Data; charset=utf-8; boundary=\"quoted-boundary\""),
            Some("quoted-boundary".into())
        );
        assert_eq!(multipart_boundary("application/json; boundary=nope"), None);
        assert_eq!(multipart_boundary("multipart/form-data"), None);
    }

    #[test]
    fn multipart_field_matches_name_parameter_not_filename_text() {
        let body = b"--hoot\r\nContent-Disposition: form-data; name=\"file\"; filename=\"artifact.tar.gz\"\r\nContent-Type: application/gzip\r\n\r\npayload\r\n--hoot--\r\n";
        assert_eq!(multipart_field("hoot", body, "file"), Some(b"payload".as_slice()));
        assert_eq!(multipart_field("hoot", body, "sha256"), None);
    }

    /// Build a single-member USTAR tar (one file) as bytes, mirroring the TS
    /// `buildTar` fixture helper.
    fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        fn put(header: &mut [u8], at: usize, value: &[u8]) {
            header[at..at + value.len()].copy_from_slice(value);
        }
        let mut blocks: Vec<Vec<u8>> = Vec::new();
        for (name, data) in entries {
            let mut header = [0u8; 512];
            let name_bytes = name.as_bytes();
            let name_len = name_bytes.len().min(100);
            header[..name_len].copy_from_slice(&name_bytes[..name_len]);
            put(&mut header, 100, b"0000644\0");
            put(&mut header, 108, b"0000000\0");
            put(&mut header, 116, b"0000000\0");
            put(&mut header, 124, format!("{:011o}\0", data.len()).as_bytes());
            put(&mut header, 136, b"00000000000\0");
            header[156] = b'0';
            put(&mut header, 257, b"ustar\0");
            put(&mut header, 263, b"00");
            header[148..156].fill(b' ');
            let sum: u32 = header.iter().map(|b| u32::from(*b)).sum();
            put(&mut header, 148, format!("{:06o}\0 ", sum).as_bytes());
            blocks.push(header.to_vec());
            let padded_len = data.len().div_ceil(512) * 512;
            let mut padded = vec![0u8; padded_len];
            padded[..data.len()].copy_from_slice(data);
            blocks.push(padded);
        }
        blocks.push(vec![0u8; 1024]);
        blocks.concat()
    }

    /// Build a gzipped collection `.tar.gz` carrying the given MANIFEST.json.
    fn build_collection_archive(manifest: &serde_json::Value) -> Vec<u8> {
        let manifest_text = serde_json::to_string(manifest).unwrap_or_default();
        let tar = build_tar(&[
            ("MANIFEST.json", manifest_text.as_bytes()),
            (r#"FILES.json"#, br#"{"files":[],"format":1}"#.as_slice()),
        ]);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &tar).expect("gzip write");
        gz.finish().expect("gzip finish")
    }

    pub fn sample_manifest() -> serde_json::Value {
        serde_json::json!({
            "format": 1,
            "collection_info": {
                "namespace": "acme",
                "name": "tools",
                "version": "1.2.3",
                "authors": ["Jane Doe <jane@example.test>"],
                "description": "handy tools",
                "license": ["GPL-3.0-or-later"],
                "tags": ["utils"],
                "dependencies": { "ansible": ">=2.9.10" },
                "repository": "https://example.test/acme/tools",
            },
        })
    }

    fn stored(version: &str, published: &str) -> AnsibleStoredVersion {
        let mut manifest = sample_manifest();
        manifest["collection_info"]["version"] = serde_json::Value::String(version.into());
        AnsibleStoredVersion {
            version: version.to_string(),
            metadata: AnsibleVersionMeta {
                artifact_digest: DIGEST.into(),
                artifact_sha256: HEX.into(),
                artifact_size: 100,
                filename: format!("acme-tools-{version}.tar.gz"),
                manifest,
                published: published.to_string(),
            },
        }
    }

    #[test]
    fn identifier_validation_accepts_and_rejects() {
        assert!(is_valid_ansible_identifier("acme"));
        assert!(is_valid_ansible_identifier("my_collection1"));
        assert!(!is_valid_ansible_identifier("1bad"));
        assert!(!is_valid_ansible_identifier("bad-name"));
        assert!(!is_valid_ansible_identifier("Bad"));
        assert!(!is_valid_ansible_identifier("bad.name"));
        assert!(!is_valid_ansible_identifier(""));
        assert!(!is_valid_ansible_identifier(&"a".repeat(65)));
    }

    #[test]
    fn semver_validation_accepts_strict_and_rejects_loose() {
        assert!(is_valid_ansible_version("1.2.3"));
        assert!(is_valid_ansible_version("1.0.0-beta.1"));
        assert!(is_valid_ansible_version("1.0.0+build"));
        assert!(!is_valid_ansible_version("1.2"));
        assert!(!is_valid_ansible_version("v1.0.0"));
        assert!(!is_valid_ansible_version(""));
        assert!(!is_valid_ansible_version("01.2.3"));
    }

    #[test]
    fn artifact_filename_schema_rejects_traversal_and_bad_shapes() {
        assert!(is_valid_ansible_artifact_file("acme-tools-1.2.3.tar.gz"));
        assert!(is_valid_ansible_artifact_file("acme-tools-1.0.0-beta.1.tar.gz"));
        assert!(!is_valid_ansible_artifact_file("sub/acme-tools-1.2.3.tar.gz"));
        assert!(!is_valid_ansible_artifact_file("acme-tools-1.2.3.zip"));
        assert!(!is_valid_ansible_artifact_file("Acme-tools-1.2.3.tar.gz"));
    }

    #[test]
    fn fqcn_round_trip_and_artifact_file_builder() {
        assert_eq!(collection_fqcn("acme", "tools"), "acme.tools");
        assert_eq!(split_fqcn("acme.tools"), Some(("acme".into(), "tools".into())));
        assert_eq!(split_fqcn("nodot"), None);
        assert_eq!(split_fqcn("bad-ns.tools"), None);
        assert_eq!(ansible_artifact_file("acme", "tools", "1.2.3"), "acme-tools-1.2.3.tar.gz");
    }

    #[test]
    fn manifest_validation_requires_namespace_name_version() {
        assert!(validate_collection_manifest(&sample_manifest()).is_some());
        assert!(
            validate_collection_manifest(&serde_json::json!({
                "format": 1,
                "collection_info": { "namespace": "acme" },
            }))
            .is_none()
        );
    }

    #[test]
    fn version_meta_parse_accepts_stored_shape_rejects_bad_digest() {
        let meta = AnsibleVersionMeta {
            artifact_digest: DIGEST.into(),
            artifact_sha256: HEX.into(),
            artifact_size: 42,
            filename: "acme-tools-1.2.3.tar.gz".into(),
            manifest: sample_manifest(),
            published: "2026-01-02T00:00:00.000Z".into(),
        };
        let json = serde_json::to_value(&meta).unwrap();
        assert!(parse_ansible_version_meta(Some(&json)).is_some());
        assert!(parse_ansible_version_meta(None).is_none());

        let mut bad = json.clone();
        bad["artifactDigest"] = serde_json::Value::String("nope".into());
        assert!(parse_ansible_version_meta(Some(&bad)).is_none());
    }

    #[test]
    fn tarball_reader_finds_named_entry_and_gunzips_manifest() {
        let tar = build_tar(&[("MANIFEST.json", b"{}".as_slice())]);
        let entry = registry::tar::read_tar_entry_text(
            &tar,
            &"MANIFEST.json".into(),
            registry::tar::TarReadOptions::default(),
        );
        assert_eq!(entry.as_deref(), Some("{}"));
        let missing = registry::tar::read_tar_entry_text(
            &tar,
            &"missing.json".into(),
            registry::tar::TarReadOptions::default(),
        );
        assert!(missing.is_none());

        let manifest_text = serde_json::to_string(&sample_manifest()).unwrap();
        let _raw_tar = build_tar(&[
            ("MANIFEST.json", manifest_text.as_bytes()),
            (r#"FILES.json"#, br#"{"files":[],"format":1}"#.as_slice()),
        ]);
        let archive = build_collection_archive(&sample_manifest());
        let text = extract_collection_manifest(&archive).expect("manifest extracts");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&text).unwrap(), sample_manifest());
        // A non-gzip blob yields no manifest.
        assert!(extract_collection_manifest(&[1u8, 2, 3, 4]).is_none());
    }

    #[test]
    fn compare_semver_orders_releases_above_prereleases() {
        use std::cmp::Ordering;
        assert_eq!(compare_semver("1.0.0", "1.0.1"), Ordering::Less);
        assert_eq!(compare_semver("2.0.0", "1.9.9"), Ordering::Greater);
        assert_eq!(compare_semver("1.0.0", "1.0.0-rc.1"), Ordering::Greater);
        assert!(is_prerelease("1.0.0-beta"));
        assert!(!is_prerelease("1.0.0"));
    }

    #[test]
    fn highest_version_prefers_the_highest_stable_release() {
        let versions = [stored("1.0.0", "t"), stored("2.0.0-rc.1", "t"), stored("1.5.0", "t")];
        assert_eq!(highest_version(&versions).map(|v| v.version.as_str()), Some("1.5.0"));
        let only_pre = [stored("2.0.0-rc.1", "t")];
        assert_eq!(highest_version(&only_pre).map(|v| v.version.as_str()), Some("2.0.0-rc.1"));
        assert!(highest_version(&[]).is_none());
    }

    #[test]
    fn summary_advertises_highest_version_and_timestamp_extremes() {
        let versions = [
            stored("1.0.0", "2026-01-01T00:00:00.000Z"),
            stored("1.2.3", "2026-01-03T00:00:00.000Z"),
        ];
        let summary = build_collection_summary(
            "acme",
            "tools",
            &versions,
            "https://reg.test",
            "ansible/private",
        )
        .expect("summary");
        assert_eq!(
            summary,
            serde_json::json!({
                "href": "/ansible/private/api/v3/collections/acme/tools/",
                "namespace": "acme",
                "name": "tools",
                "deprecated": false,
                "versions_url": "/ansible/private/api/v3/collections/acme/tools/versions/",
                "highest_version": {
                    "href": "/ansible/private/api/v3/collections/acme/tools/versions/1.2.3/",
                    "version": "1.2.3",
                },
                "created_at": "2026-01-01T00:00:00.000Z",
                "updated_at": "2026-01-03T00:00:00.000Z",
            })
        );
        // Empty version set → no summary.
        assert!(build_collection_summary("acme", "tools", &[], "https://reg.test", "m").is_none());

        // created/updated follow publish timestamps, not SemVer order.
        let out_of_order = [
            stored("2.0.0-rc.1", "2026-01-01T00:00:00.000Z"),
            stored("1.5.0", "2026-01-05T00:00:00.000Z"),
            stored("1.0.0", "2026-01-03T00:00:00.000Z"),
        ];
        let summary = build_collection_summary(
            "acme",
            "tools",
            &out_of_order,
            "https://reg.test",
            "ansible/private",
        )
        .expect("summary");
        assert_eq!(summary["created_at"], "2026-01-01T00:00:00.000Z");
        assert_eq!(summary["updated_at"], "2026-01-05T00:00:00.000Z");
        assert_eq!(summary["highest_version"]["version"], "1.5.0");
    }

    #[test]
    fn version_list_paginates_newest_first_with_links() {
        let versions = [stored("1.0.0", "t"), stored("1.1.0", "t"), stored("1.2.0", "t")];
        let list = build_version_list("acme", "tools", &versions, "ansible/private", 2, 0);
        assert_eq!(list["meta"]["count"], 3);
        let data_versions: Vec<&str> = list["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["version"].as_str().unwrap())
            .collect();
        assert_eq!(data_versions, ["1.2.0", "1.1.0"]);
        assert_eq!(
            list["data"][0]["href"],
            "/ansible/private/api/v3/collections/acme/tools/versions/1.2.0/"
        );
        assert_eq!(list["data"][0]["requires_ansible"], ">=2.9.10");
        assert_eq!(
            list["links"]["first"],
            "/ansible/private/api/v3/collections/acme/tools/versions/?limit=2&offset=0"
        );
        assert_eq!(
            list["links"]["next"],
            "/ansible/private/api/v3/collections/acme/tools/versions/?limit=2&offset=2"
        );
        assert_eq!(list["links"]["previous"], serde_json::Value::Null);
        assert_eq!(
            list["links"]["last"],
            "/ansible/private/api/v3/collections/acme/tools/versions/?limit=2&offset=2"
        );

        let second_page = build_version_list("acme", "tools", &versions, "ansible/private", 2, 2);
        let tail: Vec<&str> = second_page["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["version"].as_str().unwrap())
            .collect();
        assert_eq!(tail, ["1.0.0"]);
        assert_eq!(second_page["links"]["next"], serde_json::Value::Null);
        assert_eq!(
            second_page["links"]["previous"],
            "/ansible/private/api/v3/collections/acme/tools/versions/?limit=2&offset=0"
        );
    }

    #[test]
    fn version_detail_emits_artifact_download_url_and_manifest() {
        let detail = build_version_detail(
            "acme",
            "tools",
            "1.2.3",
            &stored("1.2.3", "2026-01-02T00:00:00.000Z").metadata,
            "https://reg.test",
            "ansible/private",
        );
        assert_eq!(
            detail["artifact"],
            serde_json::json!({
                "filename": "acme-tools-1.2.3.tar.gz",
                "sha256": HEX,
                "size": 100,
            })
        );
        assert_eq!(
            detail["download_url"],
            "https://reg.test/ansible/private/api/v3/collections/download/acme-tools-1.2.3.tar.gz"
        );
        assert_eq!(detail["namespace"], {
            serde_json::json!({ "name": "acme", "metadata_sha256": null })
        });
        assert_eq!(
            detail["collection"],
            serde_json::json!({
                "id": "acme.tools",
                "name": "tools",
                "href": "/ansible/private/api/v3/collections/acme/tools/",
            })
        );
        assert_eq!(detail["requires_ansible"], ">=2.9.10");
        assert_eq!(
            detail["metadata"]["authors"],
            serde_json::json!(["Jane Doe <jane@example.test>"])
        );
        assert_eq!(detail["manifest"], sample_manifest());
    }

    #[test]
    fn missing_requires_ansible_uses_valid_accept_all_specifier() {
        let mut metadata = stored("1.2.3", "2026-01-02T00:00:00.000Z").metadata;
        metadata.manifest["collection_info"]["dependencies"] = serde_json::json!({});
        assert_eq!(requires_ansible(&metadata), ">=0");
    }

    #[test]
    fn split_artifact_file_and_import_task_id_tables() {
        assert_eq!(
            split_artifact_file("acme-tools-1.2.3.tar.gz"),
            Some(("acme".into(), "tools".into(), "1.2.3".into()))
        );
        assert_eq!(split_artifact_file("acmetools.tar.gz"), None);
        assert_eq!(split_artifact_file("acme-tools-1.2.zip"), None);
        assert_eq!(split_artifact_file("bad-ns-tools-1.2.3.tar.gz"), None);

        assert_eq!(
            parse_import_task_id("acme.tools-1.2.3"),
            Some(("acme.tools".into(), "1.2.3".into()))
        );
        assert_eq!(parse_import_task_id("-1.2.3"), None);
        assert_eq!(parse_import_task_id("nodot-1.2.3"), None);
        assert_eq!(parse_import_task_id("acme.tools-notasemver"), None);
    }

    #[test]
    fn page_int_clamping_matches_ts_semantics() {
        assert_eq!(parse_positive_int(None, 100, Some(100)), 100);
        assert_eq!(parse_positive_int(Some("abc"), 100, Some(100)), 100);
        assert_eq!(parse_positive_int(Some("-5"), 100, Some(100)), 100);
        assert_eq!(parse_positive_int(Some("500"), 100, Some(100)), 100);
        assert_eq!(parse_positive_int(Some("7"), 100, Some(100)), 7);
        assert_eq!(parse_positive_int(Some("0"), 100, None), 0);
    }

    #[test]
    fn descriptor_declares_galaxy_alias_errors_detail_bearer_auth() {
        assert_eq!(DESCRIPTOR.id, "ansible");
        assert_eq!(DESCRIPTOR.mount_segment, "ansible");
        assert_eq!(DESCRIPTOR.aliases, ["galaxy"]);
        let caps = DESCRIPTOR.capabilities;
        assert!(caps.virtualizable);
        assert!(!caps.proxyable);
        assert_eq!(DESCRIPTOR.error_response_kind, ErrorResponseKind::ErrorsDetail);
        assert_eq!(DESCRIPTOR.compressible_content_types, ["application/json"]);
        assert_eq!(bearer_auth_challenge().header, "Bearer realm=\"hootifactory\"");
    }

    #[test]
    fn route_table_declares_discovery_publish_download_and_collections() {
        let adapter = AnsibleAdapter;
        let ids: Vec<(&'static str, &'static str)> =
            adapter.routes().iter().map(|r| (r.handler_id, r.pattern)).collect();
        assert_eq!(
            ids,
            [
                ("root", "/api/"),
                ("v3Root", "/api/v3/"),
                ("collectionsIndex", "/api/v3/collections/"),
                ("publish", "/api/v3/artifacts/collections/"),
                ("download", "/api/v3/collections/download/:filename"),
                ("import", "/api/v3/imports/collections/:id/"),
                ("version", "/api/v3/collections/:namespace/:name/versions/:version/"),
                ("versions", "/api/v3/collections/:namespace/:name/versions/"),
                ("summary", "/api/v3/collections/:namespace/:name/"),
            ]
        );
        let compiled = registry::compile_routes(adapter.routes());
        let handler_for = |method: &http::Method, path: &str| {
            registry::match_route(&compiled, method, path).map(|m| m.entry.handler_id)
        };
        // Literal download/import segments win over the :namespace catch-alls.
        assert_eq!(
            handler_for(&http::Method::GET, "/api/v3/collections/download/x.tar.gz"),
            Some("download")
        );
        assert_eq!(
            handler_for(&http::Method::GET, "/api/v3/collections/acme/tools/versions/1.0.0/"),
            Some("version")
        );
        assert_eq!(
            handler_for(&http::Method::GET, "/api/v3/collections/acme/tools/"),
            Some("summary")
        );
    }
}
