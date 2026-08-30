//! Puppet Forge v3 API — port of `packages/registry-puppet/src`
//! (`puppet-adapter.ts`, `puppet-validation.ts`, `puppet-metadata.ts`,
//! `puppet-publish.ts`, `puppet-publish-lifecycle.ts`, `puppet-tarball.ts`,
//! `puppet-proxy.ts`, `puppet-proxy-lifecycle.ts`, `puppet-errors.ts`).
//!
//! Serves the module JSON (`current_release` + `releases`), the paginated
//! release listing (`GET /v3/releases?module=<slug>`), single-release detail,
//! the `.tar.gz` blob, and the `POST /v3/releases` multipart publish. Module
//! and release JSON are regenerated from the live stored versions on every
//! read. Proxyable and virtualizable; every protocol error — publish *and*
//! read-side not-found — renders the Forge `{message, errors}` envelope rather
//! than the shared `singleError` renderer.
//!
//! Deviations from TS (documented):
//! - The publish buffers through `axum::body::to_bytes` capped at
//!   `limits.max_upload_bytes` (413 beyond); the explicit `MAX_ARCHIVE_BYTES`
//!   check below still mirrors the TS 256 MiB rejection.
//! - Proxy mirroring walks releases sequentially instead of
//!   `mapWithBoundedConcurrency(4)`; the mirrored result is identical.
//! - Upstream JSON bodies buffer fully before the byte-cap check instead of
//!   streaming through `readBoundedBytes`.
//! - SemVer validation is a hand-written recognizer equivalent to the TS
//!   `SEMVER_RE` (this port avoids a regex dependency for hot-path checks).

use std::future::Future;
use std::io::Read as _;
use std::pin::Pin;
use std::sync::Arc;

use axum::body::Body;
use bytes::Bytes;
use chrono::{SecondsFormat, Utc};
use flate2::read::GzDecoder;
use hooti_core::digest::{compute_digest, is_valid_digest};
use hooti_core::errors::RegistryError;
use http::{HeaderMap, StatusCode};
use serde_json::{Value, json};

use registry::{
    ArtifactParamOptions, ArtifactRuleOptions, AssetWriteInput, AuthChallenge, Capabilities,
    DependencyScanInput, DependencyScanResult, ErrorResponseKind, FindOrCreatePackageInput,
    ListVersionsOpts, MetadataBody, ModuleDescriptor, NewPackageRef, PackageHandle,
    PackageParamOptions, PackageRow, PackageRuleOptions, Permission, PermissionInput,
    PublishImmutableVersionBlobInput, RegistryMetadata, RegistryPlugin, RegistryRequest,
    RegistryResponse, RequestCtx, RouteEntry, RouteFlags, RouteMatch, ScanProvider, ScanTag,
    ServeRegistryBlobOptions, StoreBlobWithRefInput, UpsertVersionBlobInput, VersionBlobInput,
    artifact_rule, bearer_auth_challenge, by_params, package_rule,
    publish_immutable_version_blob_response, registry_error_to_module_response, response_with_etag,
    serve_registry_blob, text_etag,
};

const PUPPET_JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";
/// Content type of served release archives (`ARCHIVE_CONTENT_TYPE`).
pub const ARCHIVE_CONTENT_TYPE: &str = "application/gzip";
/// Blob-ref kind for release archives.
pub const PUPPET_RELEASE_KIND: &str = "puppet_release";

const DEFAULT_RELEASE_LIMIT: i64 = 20;
const MAX_RELEASE_LIMIT: i64 = 100;
/// Publish cap: 256 MiB per module archive (`MAX_ARCHIVE_BYTES`).
pub const MAX_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;
/// Cap on the gunzipped tar while hunting for `metadata.json`
/// (`MAX_PUPPET_TAR_BYTES`) so a decompression bomb cannot materialize.
pub const MAX_PUPPET_TAR_BYTES: usize = 8 * 1024 * 1024;
/// Tar-entry scan cap while hunting for `metadata.json` (`MAX_TAR_ENTRIES`).
pub const MAX_TAR_ENTRIES: usize = 256;

const PROXY_MAX_MODULE_JSON_BYTES: usize = 8 * 1024 * 1024;

// ---- validation (puppet-validation.ts) --------------------------------------

/// A Forge username: `[A-Za-z0-9]+` within 1..=64 chars.
pub fn is_valid_puppet_owner(owner: &str) -> bool {
    (1..=64).contains(&owner.len()) && owner.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// A module name: `[a-z][a-z0-9_]*` within 1..=128 chars.
pub fn is_valid_puppet_module_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name.bytes().skip(1).all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A single SemVer prerelease/build identifier: `0|[1-9]\d*` for numeric, or
/// any `[0-9A-Za-z-]+` containing at least one non-digit.
fn is_valid_semver_identifier(part: &str) -> bool {
    if part.is_empty() {
        return false;
    }
    if part.bytes().all(|b| b.is_ascii_digit()) {
        return part == "0" || !part.starts_with('0');
    }
    part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// SemVer 2.0.0 — Puppet module metadata.json versions are SemVer
/// (`isValidPuppetVersion`, incl. the schema's 1..=256 length bound).
pub fn is_valid_puppet_version(version: &str) -> bool {
    if version.is_empty() || version.len() > 256 {
        return false;
    }
    let (without_build, build) = match version.split_once('+') {
        Some((core, build)) => (core, Some(build)),
        None => (version, None),
    };
    if let Some(build) = build
        && (build.is_empty() || !build.split('.').all(is_valid_semver_identifier))
    {
        return false;
    }
    let (core, prerelease) = match without_build.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (without_build, None),
    };
    let segments: Vec<&str> = core.split('.').collect();
    if segments.len() != 3 || !segments.iter().all(|s| is_valid_semver_identifier(s)) {
        return false;
    }
    prerelease.is_none_or(|pre| pre.split('.').all(is_valid_semver_identifier))
}

/// A release filename: `[A-Za-z0-9][A-Za-z0-9._+-]*\.tar\.gz` within 512 chars.
pub fn is_valid_puppet_filename(filename: &str) -> bool {
    if filename.is_empty() || filename.len() > 512 {
        return false;
    }
    let Some(stem) = filename.strip_suffix(".tar.gz") else {
        return false;
    };
    let mut chars = stem.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A module slug: `<owner>-<name>`. The internal package name we persist under
/// is the slug itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PuppetSlug {
    pub owner: String,
    pub name: String,
    pub slug: String,
}

/// Split a module slug `<owner>-<name>` into its parts. Module names never
/// contain a dash, so the first dash is unambiguous (`parsePuppetSlug`).
pub fn parse_puppet_slug(slug: &str) -> Option<PuppetSlug> {
    let dash = slug.find('-')?;
    if dash == 0 {
        return None;
    }
    let owner = &slug[..dash];
    let name = &slug[dash + 1..];
    if !is_valid_puppet_owner(owner) || !is_valid_puppet_module_name(name) {
        return None;
    }
    Some(PuppetSlug {
        owner: owner.to_string(),
        name: name.to_string(),
        slug: format!("{owner}-{name}"),
    })
}

/// A release slug `<owner>-<name>-<version>` split into module + version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PuppetReleaseSlug {
    pub owner: String,
    pub name: String,
    pub slug: String,
    pub version: String,
}

/// Split a release slug into module slug + SemVer version. The boundary is the
/// FIRST dash whose suffix parses as SemVer (SemVer itself may contain dashes
/// for prereleases), so underscored module names survive intact.
pub fn parse_puppet_release_slug(release_slug: &str) -> Option<PuppetReleaseSlug> {
    let mut search_from = 0;
    loop {
        let rel = search_from + release_slug[search_from..].find('-')?;
        let candidate_version = &release_slug[rel + 1..];
        if is_valid_puppet_version(candidate_version)
            && let Some(module) = parse_puppet_slug(&release_slug[..rel])
        {
            return Some(PuppetReleaseSlug {
                owner: module.owner,
                name: module.name,
                slug: module.slug,
                version: candidate_version.to_string(),
            });
        }
        search_from = rel + 1;
    }
}

/// Build the canonical module slug from owner + name.
pub fn puppet_module_slug(owner: &str, name: &str) -> String {
    format!("{owner}-{name}")
}

/// Build the canonical release slug from owner + name + version.
pub fn puppet_release_slug(owner: &str, name: &str, version: &str) -> String {
    format!("{owner}-{name}-{version}")
}

/// The artifact filename Puppet serves: `<owner>-<name>-<version>.tar.gz`.
pub fn puppet_release_file_name(owner: &str, name: &str, version: &str) -> String {
    format!("{}.tar.gz", puppet_release_slug(owner, name, version))
}

/// One entry of the tarball `metadata.json` dependency list.
#[derive(Clone, Debug, PartialEq)]
pub struct PuppetDependency {
    pub name: String,
    pub version_requirement: Option<String>,
}

/// The parsed `metadata.json` kept from a published module tarball. Unknown
/// fields are preserved verbatim (`looseObject` passthrough): the original
/// JSON object rides along so documents echo it exactly.
#[derive(Clone, Debug, PartialEq)]
pub struct PuppetMetadata {
    value: Value,
    pub name: String,
    pub version: String,
    pub license: Option<String>,
    pub project_page: Option<String>,
    pub issues_url: Option<String>,
    pub dependencies: Option<Vec<PuppetDependency>>,
}

impl PuppetMetadata {
    /// The preserved raw JSON object (snake_case keys verbatim).
    pub fn raw(&self) -> &Value {
        &self.value
    }
}

fn opt_bounded_string(value: &Value, key: &str, max: usize) -> Option<Option<String>> {
    match value.get(key) {
        None | Some(Value::Null) => Some(None),
        Some(Value::String(s)) if s.len() <= max => Some(Some(s.clone())),
        Some(_) => None,
    }
}

/// Validate + parse a `metadata.json` object (`parsePuppetMetadata`). Returns
/// `None` on any known-field violation; unknown fields pass through.
pub fn parse_puppet_metadata(value: &Value) -> Option<PuppetMetadata> {
    let obj = value.as_object()?;
    let name = obj.get("name")?.as_str()?;
    if name.is_empty() || name.len() > 256 {
        return None;
    }
    let version = obj.get("version")?.as_str()?;
    if !is_valid_puppet_version(version) {
        return None;
    }
    opt_bounded_string(value, "author", 256)?;
    opt_bounded_string(value, "summary", 4096)?;
    let license = opt_bounded_string(value, "license", 256)?;
    opt_bounded_string(value, "source", 2048)?;
    let project_page = opt_bounded_string(value, "project_page", 2048)?;
    let issues_url = opt_bounded_string(value, "issues_url", 2048)?;

    let dependencies = match obj.get("dependencies") {
        None | Some(Value::Null) => None,
        Some(Value::Array(items)) => {
            if items.len() > 512 {
                return None;
            }
            let mut deps = Vec::with_capacity(items.len());
            for item in items {
                let dep_obj = item.as_object()?;
                let dep_name = dep_obj.get("name")?.as_str()?;
                if dep_name.is_empty() || dep_name.len() > 256 {
                    return None;
                }
                let requirement = match dep_obj.get("version_requirement") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(s)) if s.len() <= 256 => Some(s.clone()),
                    Some(_) => return None,
                };
                deps.push(PuppetDependency {
                    name: dep_name.to_string(),
                    version_requirement: requirement,
                });
            }
            Some(deps)
        }
        Some(_) => return None,
    };

    Some(PuppetMetadata {
        value: value.clone(),
        name: name.to_string(),
        version: version.to_string(),
        license,
        project_page,
        issues_url,
        dependencies,
    })
}

/// What we persist per release: the publisher's parsed metadata plus the blob
/// coordinates the download route resolves against.
#[derive(Clone, Debug, PartialEq)]
pub struct PuppetReleaseMeta {
    pub version: String,
    pub metadata: PuppetMetadata,
    pub blob_digest: String,
    pub file_sha256: String,
    pub file_md5: String,
    pub file_size: i64,
    pub published: String,
}

/// Parse persisted per-release metadata (`parsePuppetReleaseMeta`); `None` on
/// any shape violation, mirroring zod `safeParse`.
pub fn parse_puppet_release_meta(value: &Value) -> Option<PuppetReleaseMeta> {
    let obj = value.as_object()?;
    let version = obj.get("version")?.as_str()?;
    if !is_valid_puppet_version(version) {
        return None;
    }
    let metadata = parse_puppet_metadata(obj.get("metadata")?)?;
    let blob_digest = obj.get("blobDigest")?.as_str()?;
    if !is_valid_digest(blob_digest) {
        return None;
    }
    let file_sha256 = obj.get("fileSha256")?.as_str()?;
    if !is_lower_hex(file_sha256, 64) {
        return None;
    }
    let file_md5 = obj.get("fileMd5")?.as_str()?;
    if !is_lower_hex(file_md5, 32) {
        return None;
    }
    let file_size = obj.get("fileSize")?.as_i64()?;
    if file_size < 0 {
        return None;
    }
    let published = obj.get("published")?.as_str()?;
    if published.is_empty() || published.len() > 64 {
        return None;
    }
    Some(PuppetReleaseMeta {
        version: version.to_string(),
        metadata,
        blob_digest: blob_digest.to_string(),
        file_sha256: file_sha256.to_string(),
        file_md5: file_md5.to_string(),
        file_size,
        published: published.to_string(),
    })
}

/// The blob-ref scope for a release archive: stable and download-route
/// addressable (`puppetBlobScope`).
pub fn puppet_blob_scope(slug: &str, version: &str) -> String {
    format!("{slug}@{version}")
}

// ---- metadata document builders (puppet-metadata.ts) ------------------------

/// Forge `file_uri` for a release tarball, RELATIVE to the forge base URL. It
/// must NOT repeat the mount path nor be absolute (the real client appends it
/// onto its configured `--module_repository`).
pub fn puppet_file_uri(owner: &str, name: &str, version: &str) -> String {
    format!("/v3/files/{}", puppet_release_file_name(owner, name, version))
}

fn module_ref(mount_path: &str, owner: &str, name: &str) -> Value {
    let slug = puppet_module_slug(owner, name);
    json!({
        "uri": format!("/{mount_path}/v3/modules/{slug}"),
        "slug": slug,
        "name": name,
        "owner": { "slug": owner, "username": owner },
    })
}

fn release_uri(mount_path: &str, owner: &str, name: &str, version: &str) -> String {
    format!("/{mount_path}/v3/releases/{}", puppet_release_slug(owner, name, version))
}

/// Build the full release object (release detail and the release list).
pub fn build_puppet_release_object(
    owner: &str,
    name: &str,
    version: &str,
    meta: &PuppetReleaseMeta,
    mount_path: &str,
) -> Value {
    json!({
        "uri": release_uri(mount_path, owner, name, version),
        "slug": puppet_release_slug(owner, name, version),
        "module": module_ref(mount_path, owner, name),
        "version": version,
        "metadata": meta.metadata.raw(),
        "tags": [],
        "supported": false,
        "file_uri": puppet_file_uri(owner, name, version),
        "file_size": meta.file_size,
        "file_md5": meta.file_md5,
        "file_sha256": meta.file_sha256,
        "downloads": 0,
        "readme": Value::Null,
        "changelog": Value::Null,
        "license": meta.metadata.license,
        "created_at": meta.published,
        "updated_at": meta.published,
        "deleted_at": Value::Null,
    })
}

fn build_release_summary(
    owner: &str,
    name: &str,
    version: &str,
    meta: &PuppetReleaseMeta,
    mount_path: &str,
) -> Value {
    json!({
        "uri": release_uri(mount_path, owner, name, version),
        "slug": puppet_release_slug(owner, name, version),
        "version": version,
        "supported": false,
        "created_at": meta.published,
        "deleted_at": Value::Null,
        "file_uri": puppet_file_uri(owner, name, version),
        "file_size": meta.file_size,
    })
}

/// A live release paired with its parsed metadata.
#[derive(Clone, Debug)]
pub struct PuppetReleaseInput {
    pub version: String,
    pub meta: PuppetReleaseMeta,
}

/// Whether a version carries a SemVer prerelease tag. Build metadata is
/// stripped first: `2.0.0+b2026-08-24` is a stable release, not a prerelease.
pub fn is_prerelease_puppet_version(version: &str) -> bool {
    version.split('+').next().unwrap_or(version).contains('-')
}

/// Compare two SemVer strings ascending; a release outranks its own prerelease.
pub fn compare_puppet_versions(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    let pa = split_puppet_version(a);
    let pb = split_puppet_version(b);
    for i in 0..3 {
        let diff = pa.core.get(i).copied().unwrap_or(0) as i64
            - pb.core.get(i).copied().unwrap_or(0) as i64;
        if diff != 0 {
            return diff.cmp(&0);
        }
    }
    match (&pa.prerelease, &pb.prerelease) {
        (None, Some(_)) => Greater,
        (Some(_), None) => Less,
        (Some(x), Some(y)) => compare_prerelease(x, y),
        (None, None) => Equal,
    }
}

struct SplitVersion {
    core: Vec<u64>,
    prerelease: Option<String>,
}

fn split_puppet_version(version: &str) -> SplitVersion {
    let without_build = version.split('+').next().unwrap_or(version);
    let (core_part, prerelease) = match without_build.split_once('-') {
        Some((core, pre)) => (core, Some(pre.to_string())),
        None => (without_build, None),
    };
    SplitVersion {
        core: core_part.split('.').map(|p| p.parse::<u64>().unwrap_or(0)).collect(),
        prerelease,
    }
}

/// Numeric identifiers match `^(0|[1-9]\d*)$`.
fn is_numeric_identifier(part: &str) -> bool {
    !part.is_empty()
        && part.bytes().all(|b| b.is_ascii_digit())
        && (part == "0" || !part.starts_with('0'))
}

fn compare_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    let aa: Vec<&str> = a.split('.').collect();
    let bb: Vec<&str> = b.split('.').collect();
    for i in 0..aa.len().max(bb.len()) {
        let x = match aa.get(i) {
            Some(x) => *x,
            None => return Less,
        };
        let y = match bb.get(i) {
            Some(y) => *y,
            None => return Greater,
        };
        let x_number = is_numeric_identifier(x);
        let y_number = is_numeric_identifier(y);
        if x_number && y_number {
            let xn = x.parse::<u64>().unwrap_or(0);
            let yn = y.parse::<u64>().unwrap_or(0);
            if xn != yn {
                return xn.cmp(&yn);
            }
        } else if x_number != y_number {
            // Numeric identifiers have lower precedence than alphanumeric ones.
            return if x_number { Less } else { Greater };
        } else if x != y {
            return x.cmp(y);
        }
    }
    Equal
}

/// Build the module JSON. `releases` is newest-first; `current_release` is the
/// highest stable release (Forge prefers a stable default), else the highest
/// release overall. Returns `None` when the module has no live releases.
pub fn build_puppet_module_object(
    owner: &str,
    name: &str,
    releases: &[PuppetReleaseInput],
    mount_path: &str,
) -> Option<Value> {
    if releases.is_empty() {
        return None;
    }
    let mut sorted: Vec<&PuppetReleaseInput> = releases.iter().collect();
    sorted.sort_by(|a, b| compare_puppet_versions(&b.version, &a.version));
    let current = sorted
        .iter()
        .find(|r| !is_prerelease_puppet_version(&r.version))
        .or_else(|| sorted.first())?;
    let slug = puppet_module_slug(owner, name);
    // Timestamps reflect actual publish chronology (min/max of `published`),
    // not the version-sorted ends, so updated_at >= created_at holds even for
    // out-of-order publishes / proxy mirroring. ISO timestamps order lexically.
    let mut created_at = current.meta.published.as_str();
    let mut updated_at = current.meta.published.as_str();
    for release in &sorted {
        let t = release.meta.published.as_str();
        if t < created_at {
            created_at = t;
        }
        if t > updated_at {
            updated_at = t;
        }
    }
    let summaries: Vec<Value> = sorted
        .iter()
        .map(|r| build_release_summary(owner, name, &r.version, &r.meta, mount_path))
        .collect();
    Some(json!({
        "uri": format!("/{mount_path}/v3/modules/{slug}"),
        "slug": slug,
        "name": name,
        "downloads": 0,
        "created_at": created_at,
        "updated_at": updated_at,
        "deprecated_at": Value::Null,
        "deprecated_for": Value::Null,
        "owner": { "slug": owner, "username": owner },
        "current_release": build_puppet_release_object(
            owner, name, &current.version, &current.meta, mount_path,
        ),
        "releases": summaries,
        "homepage_url": current.meta.metadata.project_page,
        "issues_url": current.meta.metadata.issues_url,
    }))
}

/// One entry handed to [`build_puppet_release_list_response`].
#[derive(Debug)]
pub struct PuppetReleaseListEntry<'a> {
    pub owner: &'a str,
    pub name: &'a str,
    pub meta: &'a PuppetReleaseMeta,
}

/// Build the paginated `GET /v3/releases` envelope over a page of entries.
pub fn build_puppet_release_list_response(
    entries: &[PuppetReleaseListEntry<'_>],
    limit: i64,
    offset: i64,
    total: i64,
    base_path: &str,
    mount_path: &str,
) -> Value {
    let page_uri = |page_offset: i64| format!("{base_path}&limit={limit}&offset={page_offset}");
    let has_next = offset + limit < total;
    let has_previous = offset > 0;
    let results: Vec<Value> = entries
        .iter()
        .map(|entry| {
            build_puppet_release_object(
                entry.owner,
                entry.name,
                &entry.meta.version,
                entry.meta,
                mount_path,
            )
        })
        .collect();
    json!({
        "pagination": {
            "limit": limit,
            "offset": offset,
            "first": page_uri(0),
            "previous": if has_previous {
                Value::String(page_uri((offset - limit).max(0)))
            } else {
                Value::Null
            },
            "current": page_uri(offset),
            "next": if has_next { Value::String(page_uri(offset + limit)) } else { Value::Null },
            "total": total,
        },
        "results": results,
    })
}

// ---- errors (puppet-errors.ts) ----------------------------------------------

/// Build the Forge error envelope `{"message","errors"}` with a status. Every
/// protocol error renders through this (the shared `singleError` renderer would
/// emit `{"error":"..."}`, which the puppet client does not understand).
pub fn puppet_error_response(message: &str, status: StatusCode) -> RegistryResponse {
    let body =
        serde_json::to_vec(&json!({ "message": message, "errors": [message] })).unwrap_or_default();
    let mut res = RegistryResponse::new(Body::from(body));
    *res.status_mut() = status;
    res.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static(PUPPET_JSON_CONTENT_TYPE),
    );
    res
}

/// A Forge-shaped 404 for a missing module/release/file.
pub fn puppet_not_found(message: &str) -> RegistryResponse {
    puppet_error_response(message, StatusCode::NOT_FOUND)
}

/// A Forge-shaped 400 for a malformed slug / version / filename.
pub fn puppet_bad_request(message: &str) -> RegistryResponse {
    puppet_error_response(message, StatusCode::BAD_REQUEST)
}

fn json_etag_response(req_headers: &HeaderMap, body: &Value) -> RegistryResponse {
    let text = serde_json::to_string(body).unwrap_or_else(|_| "null".to_string());
    response_with_etag(
        req_headers,
        Bytes::copy_from_slice(text.as_bytes()),
        &[("content-type", PUPPET_JSON_CONTENT_TYPE)],
        &text_etag(&text),
    )
}

fn render_data_error(err: RegistryError) -> RegistryResponse {
    registry_error_to_module_response(ErrorResponseKind::SingleError, &err)
}

// ---- tarball extraction (puppet-tarball.ts) ----------------------------------

/// Gunzip a gzip stream with a hard cap on decompressed output. `None` when
/// more than `max` bytes would be produced (decompression bomb guard).
fn gunzip_capped(data: &[u8], max: usize) -> Option<Vec<u8>> {
    let mut decoder = GzDecoder::new(data);
    let mut out = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match decoder.read(&mut chunk) {
            Ok(0) => return Some(out),
            Ok(n) => {
                if out.len() + n > max {
                    return None;
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(_) => return None,
        }
    }
}

/// Gunzip a `.tar.gz` module archive and return the `metadata.json` text, if
/// present (`extractPuppetMetadataJson`).
pub fn extract_puppet_metadata_json(archive: &[u8]) -> Option<String> {
    let tar = gunzip_capped(archive, MAX_PUPPET_TAR_BYTES)?;
    registry::tar::read_tar_entry_by_basename_text(
        &tar,
        "metadata.json",
        registry::tar::TarReadOptions { max_entries: Some(MAX_TAR_ENTRIES) },
    )
}

// ---- multipart plumbing (req.formData() equivalent) --------------------------

/// Extract the `boundary` parameter from a multipart `content-type` value
/// (`multipartBoundary`: `(?:^|;)\s*boundary=(?:"([^"]+)"|([^;]+))`).
fn multipart_boundary(content_type: &str) -> Option<String> {
    const NEEDLE: &[u8] = b"boundary=";
    let hay = content_type.as_bytes();
    if hay.len() < NEEDLE.len() {
        return None;
    }
    for i in 0..=hay.len() - NEEDLE.len() {
        if !hay[i..i + NEEDLE.len()].eq_ignore_ascii_case(NEEDLE) {
            continue;
        }
        // `(?:^|;)`: only start-of-value or a `;` (plus optional whitespace)
        // may precede the parameter name.
        let before = &content_type[..i];
        let anchored = before.is_empty()
            || before
                .rsplit_once(';')
                .is_some_and(|(_, tail)| tail.bytes().all(|b| b.is_ascii_whitespace()));
        if !anchored {
            continue;
        }
        let value = &content_type[i + NEEDLE.len()..];
        // Quoted values may contain `;`; bare values end at the first `;`.
        return if let Some(quoted) = value.strip_prefix('"') {
            let end = quoted.find('"')?;
            Some(quoted[..end].to_string())
        } else {
            let bare = value.split(';').next().unwrap_or_default().trim_end();
            (!bare.is_empty()).then(|| bare.to_string())
        };
    }
    None
}

/// Match `;\s*param\s*=\s*(?:"([^"]*)"|([^;\s]+))` against one
/// content-disposition line.
fn disposition_param(line: &str, param: &str) -> Option<String> {
    let colon = line.find(':')?;
    if !line[..colon].trim().eq_ignore_ascii_case("content-disposition") {
        return None;
    }
    let needle = format!("{param}=");
    for token in line[colon + 1..].split(';') {
        let token = token.trim_start();
        if token.len() >= needle.len() && token[..needle.len()].eq_ignore_ascii_case(&needle) {
            let value = &token[needle.len()..];
            return match value.strip_prefix('"') {
                Some(quoted) => {
                    let end = quoted.find('"')?;
                    Some(quoted[..end].to_string())
                }
                None => {
                    let bare = value.trim_end();
                    (!bare.is_empty()).then(|| bare.to_string())
                }
            };
        }
    }
    None
}

fn header_field_param(headers: &str, param: &str) -> Option<String> {
    headers.split("\r\n").find_map(|line| disposition_param(line, param))
}

struct MultipartPart<'a> {
    name: Option<String>,
    #[allow(dead_code)]
    filename: Option<String>,
    data: &'a [u8],
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    find_subslice_from(haystack, needle, 0)
}

fn find_subslice_from(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() || from > haystack.len() - needle.len() {
        return None;
    }
    (from..=haystack.len() - needle.len()).find(|&i| &haystack[i..i + needle.len()] == needle)
}

/// Split a multipart/form-data body into its named parts. `None` on any
/// structural malformation (mirrors the SDK parser's null contract).
fn parse_multipart_parts<'a>(boundary: &str, body: &'a [u8]) -> Option<Vec<MultipartPart<'a>>> {
    let marker = format!("--{boundary}").into_bytes();
    let delimiter = format!("\r\n--{boundary}").into_bytes();

    let mut cursor = find_subslice(body, &marker)?;
    let mut parts = Vec::new();
    loop {
        let headers_start = cursor + marker.len();
        // A trailing `--` marks the closing boundary.
        if body.get(headers_start) == Some(&b'-') && body.get(headers_start + 1) == Some(&b'-') {
            break;
        }
        // The boundary is followed by CRLF before the part headers.
        if body.get(headers_start..headers_start + 2) != Some(&b"\r\n"[..]) {
            return None;
        }
        let headers_start = headers_start + 2;
        let header_end = find_subslice_from(body, b"\r\n\r\n", headers_start)?;
        let headers = std::str::from_utf8(&body[headers_start..header_end]).ok()?;
        let data_start = header_end + 4;
        let next = find_subslice_from(body, &delimiter, data_start)?;
        parts.push(MultipartPart {
            name: header_field_param(headers, "name"),
            filename: header_field_param(headers, "filename"),
            data: &body[data_start..next],
        });
        // The delimiter ends with the CRLF preceding the next `--boundary`.
        cursor = next + 2;
    }
    Some(parts)
}

// ---- publish (puppet-publish.ts + puppet-publish-lifecycle.ts) ---------------

#[derive(Debug)]
struct PuppetUploadPlan {
    owner: String,
    name: String,
    version: String,
    slug: String,
    metadata: PuppetMetadata,
    archive: Bytes,
    scope: String,
}

#[derive(Debug)]
struct PuppetUploadError {
    message: String,
    status: StatusCode,
}

fn upload_error(message: &str, status: StatusCode) -> PuppetUploadError {
    PuppetUploadError { message: message.to_string(), status }
}

/// Parse the `POST /v3/releases` multipart upload: read the `file` field,
/// gunzip the module tarball to find metadata.json, validate name+version, and
/// split the dashed metadata `name` into owner + module name. Validation
/// failures carry their Forge status/message so the caller renders the envelope.
fn parse_puppet_upload_request(
    content_type: &str,
    body: &Bytes,
) -> Result<PuppetUploadPlan, PuppetUploadError> {
    let invalid_form =
        || upload_error("expected multipart/form-data upload", StatusCode::BAD_REQUEST);
    if !content_type.contains("multipart/form-data") {
        return Err(invalid_form());
    }
    let boundary = multipart_boundary(content_type).ok_or_else(invalid_form)?;
    let parts = parse_multipart_parts(&boundary, body).ok_or_else(invalid_form)?;
    let file = parts.iter().find(|p| p.name.as_deref() == Some("file")).ok_or_else(|| {
        upload_error("missing module archive in field 'file'", StatusCode::BAD_REQUEST)
    })?;

    let archive = Bytes::copy_from_slice(file.data);
    if archive.is_empty() {
        return Err(upload_error("module archive is empty", StatusCode::BAD_REQUEST));
    }
    if archive.len() > MAX_ARCHIVE_BYTES {
        return Err(upload_error("module archive is too large", StatusCode::PAYLOAD_TOO_LARGE));
    }

    let metadata_text = extract_puppet_metadata_json(&archive).ok_or_else(|| {
        upload_error(
            "archive is not a valid .tar.gz module or does not contain a metadata.json",
            StatusCode::BAD_REQUEST,
        )
    })?;
    let metadata_json: Value = serde_json::from_str(&metadata_text)
        .map_err(|_| upload_error("metadata.json is not valid JSON", StatusCode::BAD_REQUEST))?;
    let metadata = parse_puppet_metadata(&metadata_json).ok_or_else(|| {
        upload_error("metadata.json is missing a valid name and version", StatusCode::BAD_REQUEST)
    })?;
    // Forge metadata.json `name` is the dashed slug `<owner>-<name>`.
    let slug = parse_puppet_slug(&metadata.name).ok_or_else(|| {
        upload_error(
            "metadata.json name is not a valid <owner>-<name> slug",
            StatusCode::BAD_REQUEST,
        )
    })?;

    Ok(PuppetUploadPlan {
        scope: puppet_blob_scope(&slug.slug, &metadata.version),
        owner: slug.owner,
        name: slug.name,
        slug: slug.slug,
        version: metadata.version.clone(),
        metadata,
        archive,
    })
}

/// Build the per-release metadata we persist. `fileSha256` derives from the
/// *stored* blob digest so the advertised hash can never disagree with the
/// downloaded bytes; `fileMd5` comes from the archive bytes themselves.
fn build_puppet_release_meta(
    plan: &PuppetUploadPlan,
    stored: &registry::StoredBlob,
) -> PuppetReleaseMeta {
    PuppetReleaseMeta {
        version: plan.version.clone(),
        metadata: plan.metadata.clone(),
        blob_digest: stored.digest.clone(),
        file_sha256: stored.digest.strip_prefix("sha256:").unwrap_or_default().to_string(),
        file_md5: crate::formats::systems::support::md5_hex(&plan.archive),
        file_size: plan.archive.len() as i64,
        published: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
    }
}

fn meta_to_json(meta: &PuppetReleaseMeta) -> Value {
    json!({
        "version": meta.version,
        "metadata": meta.metadata.raw(),
        "blobDigest": meta.blob_digest,
        "fileSha256": meta.file_sha256,
        "fileMd5": meta.file_md5,
        "fileSize": meta.file_size,
        "published": meta.published,
    })
}

/// Handle `POST /v3/releases`: read the module archive, parse metadata.json,
/// reject a duplicate release, store the blob immutably, and respond 201 with
/// the release slug (any 2xx reads as success to the Forge client).
#[expect(
    clippy::too_many_lines,
    reason = "linear publish transaction keeps protocol ordering auditable"
)]
async fn handle_puppet_publish(
    content_type: Option<&str>,
    body: Bytes,
    ctx: &RequestCtx,
) -> RegistryResponse {
    let plan = match parse_puppet_upload_request(content_type.unwrap_or_default(), &body) {
        Ok(plan) => plan,
        Err(err) => return puppet_error_response(&err.message, err.status),
    };
    let release_slug = format!("{}-{}", plan.slug, plan.version);

    // Early duplicate check so an existing release reports before storing.
    match ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &plan.slug).await {
        Ok(Some(pkg)) => {
            let exists = ctx.data.version_exists(&PackageHandle::from(&pkg), &plan.version).await;
            if exists.unwrap_or(false) {
                return puppet_error_response(
                    &format!("release {release_slug} already exists"),
                    StatusCode::CONFLICT,
                );
            }
        }
        Ok(None) => {}
        Err(err) => return render_data_error(err),
    }

    let conflict_ctx = ctx.clone();
    let conflict_version = plan.version.clone();
    let conflict_message = format!("release {release_slug} already exists");
    let success_body = json!({ "slug": release_slug, "version": plan.version });

    let meta_plan = PuppetUploadPlan {
        owner: plan.owner.clone(),
        name: plan.name.clone(),
        version: plan.version.clone(),
        slug: plan.slug.clone(),
        metadata: plan.metadata.clone(),
        archive: plan.archive.clone(),
        scope: plan.scope.clone(),
    };
    let size_bytes = plan.archive.len() as i64;
    let asset_scope = plan.scope.clone();
    let asset_owner = plan.owner.clone();
    let asset_name = plan.name.clone();
    let asset_version = plan.version.clone();
    let asset_module = plan.slug.clone();

    let input = PublishImmutableVersionBlobInput {
        package: NewPackageRef { name: plan.slug.clone(), namespace: Some(plan.owner.clone()) },
        version: plan.version.clone(),
        blob: StoreBlobWithRefInput {
            data: plan.archive.clone(),
            media_type: Some(ARCHIVE_CONTENT_TYPE.to_string()),
            kind: PUPPET_RELEASE_KIND.to_string(),
            scope: plan.scope.clone(),
            asset: None,
        },
        kind: PUPPET_RELEASE_KIND.to_string(),
        scope: plan.scope.clone(),
        metadata_fn: Arc::new(move |stored: &registry::StoredBlob| {
            meta_to_json(&build_puppet_release_meta(&meta_plan, stored))
        }),
        size_bytes,
        scan: ScanTag {
            name: Some(plan.slug.clone()),
            version: Some(plan.version.clone()),
            media_type: Some(ARCHIVE_CONTENT_TYPE.to_string()),
        },
        asset_fn: Some(Arc::new(move |_| {
            Some(AssetWriteInput {
                role: PUPPET_RELEASE_KIND.to_string(),
                package: None,
                scope: Some(asset_scope.clone()),
                path: Some(puppet_release_file_name(&asset_owner, &asset_name, &asset_version)),
                media_type: Some(ARCHIVE_CONTENT_TYPE.to_string()),
                size_bytes: None,
                metadata: Some(json!({ "module": asset_module, "owner": asset_owner })),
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

    type ResponseFuture = Pin<Box<dyn Future<Output = RegistryResponse> + Send>>;
    let result = publish_immutable_version_blob_response(
        ctx,
        input,
        Some(Arc::new(move |_| {
            let body = success_body.clone();
            Box::pin(async move {
                let mut res = RegistryResponse::new(Body::from(
                    serde_json::to_vec(&body).unwrap_or_default(),
                ));
                *res.status_mut() = StatusCode::CREATED;
                res.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/json"),
                );
                res
            }) as ResponseFuture
        })),
        Some(Arc::new(move |_| {
            let message = conflict_message.clone();
            Box::pin(async move { puppet_error_response(&message, StatusCode::CONFLICT) })
                as ResponseFuture
        })),
    )
    .await;
    match result {
        Ok(res) => res,
        Err(err) => render_data_error(err),
    }
}

// ---- proxy (puppet-proxy.ts + puppet-proxy-lifecycle.ts) ---------------------

/// Host of an upstream base URL (host includes port), or `None`. Hand-rolled
/// because this crate carries no URL-parser dependency.
fn url_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"))?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let mut authority = &rest[..authority_end];
    if let Some(at) = authority.rfind('@') {
        authority = &authority[at + 1..];
    }
    if authority.is_empty() || (!authority.contains('.') && authority != "localhost") {
        return None;
    }
    Some(authority.to_string())
}

/// The upstream module-JSON URL for a slug.
fn puppet_upstream_module_url(upstream_base: &str, slug: &str) -> String {
    format!("{}/v3/modules/{slug}", upstream_base.trim_end_matches('/'))
}

/// Resolve an upstream `file_uri` against the upstream base into an absolute
/// URL (`resolvePuppetFileUrl`). Supports absolute URLs, root-relative paths,
/// and paths relative to the base's directory.
fn resolve_puppet_file_url(upstream_base: &str, file_uri: &str) -> Option<String> {
    if url_host(file_uri).is_some() {
        return Some(file_uri.to_string());
    }
    if !file_uri.starts_with('/') {
        // Other schemes (ftp:, data:, ...) never resolve.
        if file_uri.contains(':') {
            return None;
        }
    }
    let scheme_end = upstream_base.find("://")?;
    let after_scheme = &upstream_base[scheme_end + 3..];
    let authority_end = after_scheme.find('/').unwrap_or(after_scheme.len());
    let origin = &upstream_base[..scheme_end + 3 + authority_end];
    if file_uri.starts_with('/') {
        return Some(format!("{origin}{file_uri}"));
    }
    let base_dir = match upstream_base.rfind('/') {
        Some(at) if at >= scheme_end + 3 => &upstream_base[..at],
        _ => upstream_base,
    };
    Some(format!("{base_dir}/{file_uri}"))
}

struct PuppetUpstreamRelease {
    version: String,
    metadata: Option<Value>,
    file_uri: Option<String>,
    file_sha256: Option<String>,
}

fn parse_upstream_release(value: &Value) -> Option<PuppetUpstreamRelease> {
    let obj = value.as_object()?;
    let version = obj.get("version")?.as_str()?;
    if version.is_empty() || version.len() > 256 {
        return None;
    }
    let metadata = match obj.get("metadata") {
        None | Some(Value::Null) => None,
        Some(md) => Some(parse_puppet_metadata(md)?.value),
    };
    let file_uri = match obj.get("file_uri") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.is_empty() && s.len() <= 2048 => Some(s.clone()),
        Some(_) => return None,
    };
    let file_sha256 = match obj.get("file_sha256") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if is_lower_hex(s, 64) => Some(s.clone()),
        Some(_) => return None,
    };
    Some(PuppetUpstreamRelease { version: version.to_string(), metadata, file_uri, file_sha256 })
}

// NOTE: the upstream module's module *name* is not carried separately —
// REGISTRY_DATA_V1's upsert seam has no asset slot, so the only consumer of
// `module.name` (the TS asset path) does not exist here. It remains recoverable
// as everything after the first dash of `slug`.
struct ParsedPuppetUpstreamModule {
    owner: String,
    slug: String,
    releases: Vec<PuppetUpstreamRelease>,
}

/// Parse an upstream module JSON document into the owner/name and the deduped
/// set of releases to mirror. Malformed individual entries are dropped; an
/// invalid `current_release` is ignored. When both carry the same version, the
/// entry with a mirrorable `file_uri` wins.
fn parse_puppet_upstream_module(value: &Value) -> Option<ParsedPuppetUpstreamModule> {
    let obj = value.as_object()?;
    let slug_raw = obj.get("slug")?.as_str()?;
    if slug_raw.is_empty() || slug_raw.len() > 256 {
        return None;
    }
    let slug = parse_puppet_slug(slug_raw)?;
    let mut by_version: Vec<(String, PuppetUpstreamRelease)> = Vec::new();
    let mut insert = |candidate: PuppetUpstreamRelease| {
        if let Some(existing) = by_version.iter_mut().find(|(v, _)| *v == candidate.version) {
            if existing.1.file_uri.is_none() && candidate.file_uri.is_some() {
                existing.1 = candidate;
            }
        } else {
            by_version.push((candidate.version.clone(), candidate));
        }
    };
    if let Some(current) = obj.get("current_release").filter(|v| !v.is_null())
        && let Some(parsed) = parse_upstream_release(current)
    {
        insert(parsed);
    }
    if let Some(releases) = obj.get("releases").and_then(Value::as_array) {
        if releases.len() > 5000 {
            return None;
        }
        for release in releases {
            if let Some(parsed) = parse_upstream_release(release) {
                insert(parsed);
            }
        }
    }
    Some(ParsedPuppetUpstreamModule {
        owner: slug.owner,
        slug: slug.slug,
        releases: by_version.into_iter().map(|(_, r)| r).collect(),
    })
}

/// Read a bounded JSON body from a successful upstream response.
async fn read_bounded_json(response: hooti_core::SafeResponse, max_bytes: usize) -> Option<Value> {
    let bytes = response.bytes().await.ok()?;
    if bytes.len() > max_bytes {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

fn safe_fetch_options(upstream_host: &str, ctx: &RequestCtx) -> hooti_core::SafeFetchOptions {
    hooti_core::SafeFetchOptions {
        allowed_hosts: Some(vec![upstream_host.to_string()]),
        enforce_public_network: ctx.limits.enforce_public_network,
        ..hooti_core::SafeFetchOptions::default()
    }
}

/// Download a release tarball from the upstream-advertised `file_uri` (kept on
/// the configured upstream host) and verify it matches `file_sha256`. Releases
/// without a verifiable sha256 are skipped: upstream JSON is untrusted.
async fn fetch_verified_puppet_release(
    client: &hooti_core::SafeClient,
    upstream_base: &str,
    upstream_host: &str,
    release: &PuppetUpstreamRelease,
    ctx: &RequestCtx,
) -> Option<(Bytes, String)> {
    let file_uri = release.file_uri.as_deref()?;
    let expected_sha256 = release.file_sha256.as_deref()?;
    let file_url = resolve_puppet_file_url(upstream_base, file_uri)?;
    if url_host(&file_url).as_deref() != Some(upstream_host) {
        return None;
    }
    let response =
        hooti_core::safe_fetch(client, &file_url, safe_fetch_options(upstream_host, ctx))
            .await
            .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let bytes = response.bytes().await.ok()?;
    if bytes.len() as u64 > ctx.limits.max_upload_bytes {
        return None;
    }
    let sha256 = compute_digest(&bytes).hex().to_string();
    if sha256 != expected_sha256 {
        return None;
    }
    Some((bytes, sha256))
}

/// Pull-through: mirror an upstream Forge module (all releases that advertise a
/// verifiable file + metadata) into this proxy repo's CAS. `true` when the
/// package row exists afterwards.
#[expect(
    clippy::too_many_lines,
    reason = "linear mirror transaction keeps fetch and persistence ordering auditable"
)]
async fn handle_puppet_proxy_ingest(slug: &str, upstream_base: &str, ctx: &RequestCtx) -> bool {
    let Some(upstream_host) = url_host(upstream_base) else { return false };
    let Some(client) = crate::formats::systems::support::safe_client() else { return false };

    let module_url = puppet_upstream_module_url(upstream_base, slug);
    let response =
        match hooti_core::safe_fetch(client, &module_url, safe_fetch_options(&upstream_host, ctx))
            .await
        {
            Ok(res) if res.status().is_success() => res,
            _ => return false,
        };
    let json = match read_bounded_json(response, PROXY_MAX_MODULE_JSON_BYTES).await {
        Some(json) => json,
        None => return false,
    };
    let module = match parse_puppet_upstream_module(&json) {
        Some(module) if module.slug == slug => module,
        _ => return false,
    };

    let mut pkg =
        ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, slug).await.ok().flatten();
    let live_versions: std::collections::HashSet<String> = match &pkg {
        Some(row) => ctx
            .data
            .list_live_versions(&PackageHandle::from(row), ListVersionsOpts::default())
            .await
            .map(|rows| rows.into_iter().map(|row| row.version).collect())
            .unwrap_or_default(),
        None => Default::default(),
    };

    // Sequential walk preserves the mirrored result (TS fans out at 4).
    for release in &module.releases {
        if !is_valid_puppet_version(&release.version) || live_versions.contains(&release.version) {
            continue;
        }
        let Some((tarball, sha256)) =
            fetch_verified_puppet_release(client, upstream_base, &upstream_host, release, ctx)
                .await
        else {
            continue;
        };
        let Some(metadata_value) = &release.metadata else { continue };
        let parsed = match parse_puppet_metadata(metadata_value) {
            Some(parsed) if parsed.version == release.version => parsed,
            _ => continue,
        };
        let target_pkg = match &pkg {
            Some(row) => PackageHandle::from(row),
            None => {
                let created = match ctx
                    .data
                    .find_or_create_package(&FindOrCreatePackageInput {
                        name: slug.to_string(),
                        namespace: Some(module.owner.clone()),
                    })
                    .await
                {
                    Ok(row) => row,
                    Err(_) => return false,
                };
                pkg = Some(created.clone());
                PackageHandle::from(&created)
            }
        };
        let scope = puppet_blob_scope(slug, &release.version);
        let meta = PuppetReleaseMeta {
            version: release.version.clone(),
            metadata: parsed,
            blob_digest: format!("sha256:{sha256}"),
            file_sha256: sha256,
            file_md5: crate::formats::systems::support::md5_hex(&tarball),
            file_size: tarball.len() as i64,
            published: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        };
        let outcome = match ctx
            .data
            .upsert_package_version_with_blob_ref(UpsertVersionBlobInput {
                package: target_pkg,
                version: release.version.clone(),
                metadata: meta_to_json(&meta),
                size_bytes: tarball.len() as i64,
                scan: Some(ScanTag {
                    name: Some(slug.to_string()),
                    version: Some(release.version.clone()),
                    media_type: Some(ARCHIVE_CONTENT_TYPE.to_string()),
                }),
                blob: VersionBlobInput {
                    data: tarball,
                    media_type: Some(ARCHIVE_CONTENT_TYPE.to_string()),
                    kind: PUPPET_RELEASE_KIND.to_string(),
                    scope,
                    previous_digest: None,
                    asset: None,
                },
            })
            .await
        {
            Ok(outcome) => outcome,
            Err(_) => return false,
        };
        if outcome.stored.digest != meta.blob_digest {
            tracing::warn!("stored puppet release digest mismatch");
            return false;
        }
    }
    pkg.is_some()
}

// ---- virtual metadata ---------------------------------------------------------

fn parse_metadata_body(body: &MetadataBody) -> Option<Value> {
    let text = match body {
        MetadataBody::Text(text) => text.as_str(),
        MetadataBody::Bytes(bytes) => std::str::from_utf8(bytes).ok()?,
    };
    serde_json::from_str(text).ok()
}

/// Merge module JSON across virtual members: union the `releases` by version
/// and recompute `current_release` with the same stable-preference rule the
/// module endpoint uses, so a virtual repo never drives clients to a prerelease.
fn merge_puppet_module_documents(parts: &[MetadataBody]) -> Option<Value> {
    let objects: Vec<Value> = parts.iter().filter_map(parse_metadata_body).collect();
    let primary = objects.iter().find(|o| {
        o.pointer("/owner/username").is_some_and(Value::is_string)
            && o.get("name").is_some_and(Value::is_string)
    })?;
    let primary_owner =
        primary.pointer("/owner/username").and_then(Value::as_str).unwrap_or_default();
    let primary_name = primary.get("name").and_then(Value::as_str).unwrap_or_default();

    let mut release_by_version: Vec<(String, Value)> = Vec::new();
    let mut current_candidates: Vec<(String, Value)> = Vec::new();
    for object in &objects {
        let owner = object.pointer("/owner/username").and_then(Value::as_str).unwrap_or_default();
        let name = object.get("name").and_then(Value::as_str).unwrap_or_default();
        if owner != primary_owner || name != primary_name {
            continue;
        }
        if let Some(releases) = object.get("releases").and_then(Value::as_array) {
            for release in releases {
                if let Some(version) = release.get("version").and_then(Value::as_str)
                    && !release_by_version.iter().any(|(v, _)| v == version)
                {
                    release_by_version.push((version.to_string(), release.clone()));
                }
            }
        }
        if let Some(current) = object.get("current_release")
            && let Some(version) = current.get("version").and_then(Value::as_str)
            && !current_candidates.iter().any(|(v, _)| v == version)
        {
            current_candidates.push((version.to_string(), current.clone()));
        }
    }

    release_by_version.sort_by(|a, b| compare_puppet_versions(&a.0, &b.0));
    release_by_version.reverse();
    current_candidates.sort_by(|a, b| compare_puppet_versions(&a.0, &b.0));
    current_candidates.reverse();
    let current_version = current_candidates
        .iter()
        .find(|(v, _)| !is_prerelease_puppet_version(v))
        .or_else(|| current_candidates.first());

    let mut merged = primary.clone();
    if let Some(obj) = merged.as_object_mut() {
        obj.insert(
            "releases".into(),
            Value::Array(release_by_version.into_iter().map(|(_, r)| r).collect()),
        );
        obj.insert(
            "current_release".into(),
            current_version
                .map(|(_, v)| v.clone())
                .or_else(|| primary.get("current_release").cloned())
                .unwrap_or(Value::Null),
        );
    }
    Some(merged)
}

// ---- plugin --------------------------------------------------------------------

/// The Puppet Forge adapter.
#[derive(Debug)]
pub struct PuppetAdapter;

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    id: "puppet",
    display_name: "Puppet Forge",
    mount_segment: "puppet",
    aliases: &["forge"],
    capabilities: Capabilities::from_overrides(false, false, true, true),
    accepts_registry_bearer_token: true,
    api_key_headers: &[],
    error_response_kind: ErrorResponseKind::SingleError,
    compressible_content_types: &[PUPPET_JSON_CONTENT_TYPE],
};

/// Live releases for a module slug, newest-created-first from storage.
async fn stored_releases(
    ctx: &RequestCtx,
    slug: &str,
) -> Result<Vec<PuppetReleaseInput>, RegistryError> {
    let Some(pkg) = ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, slug).await?
    else {
        return Ok(Vec::new());
    };
    let rows = ctx
        .data
        .list_live_versions(
            &PackageHandle::from(&pkg),
            ListVersionsOpts { order_created_desc: true, ..Default::default() },
        )
        .await?;
    Ok(rows
        .iter()
        .filter_map(|row| {
            parse_puppet_release_meta(&row.metadata)
                .map(|meta| PuppetReleaseInput { version: row.version.clone(), meta })
        })
        .collect())
}

fn require_param<'a>(m: &'a RouteMatch, key: &str) -> &'a str {
    m.param(key).unwrap_or_default()
}

impl PuppetAdapter {
    /// `GET /v3/modules/:slug` — the module JSON regenerated from live releases.
    async fn module(
        &self,
        slug_raw: &str,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> RegistryResponse {
        let Some(slug) = parse_puppet_slug(slug_raw) else {
            return puppet_bad_request("invalid module slug");
        };
        let releases = match stored_releases(ctx, &slug.slug).await {
            Ok(releases) => releases,
            Err(err) => return render_data_error(err),
        };
        match build_puppet_module_object(&slug.owner, &slug.name, &releases, &ctx.repo.mount_path) {
            Some(object) => json_etag_response(req_headers, &object),
            None => puppet_not_found(&format!("module {} not found", slug.slug)),
        }
    }

    /// `GET /v3/releases/:release` — the single-release detail object.
    async fn release(
        &self,
        release_raw: &str,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> RegistryResponse {
        let not_found = || puppet_not_found(&format!("release {release_raw} not found"));
        let Some(release) = parse_puppet_release_slug(release_raw) else {
            return puppet_bad_request("invalid release slug");
        };
        let pkg = match ctx
            .data
            .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &release.slug)
            .await
        {
            Ok(Some(pkg)) => pkg,
            Ok(None) => return not_found(),
            Err(err) => return render_data_error(err),
        };
        let row =
            match ctx.data.find_live_version(&PackageHandle::from(&pkg), &release.version).await {
                Ok(row) => row,
                Err(err) => return render_data_error(err),
            };
        let meta = row.and_then(|r| parse_puppet_release_meta(&r.metadata));
        let Some(meta) = meta else { return not_found() };
        json_etag_response(
            req_headers,
            &build_puppet_release_object(
                &release.owner,
                &release.name,
                &release.version,
                &meta,
                &ctx.repo.mount_path,
            ),
        )
    }

    /// `GET /v3/releases?module=<slug>[&limit&offset]` — the paginated list.
    async fn release_list(
        &self,
        query: Option<&str>,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> RegistryResponse {
        let module_param = query_param(query, "module").filter(|v| !v.is_empty());
        let Some(module_param) = module_param else {
            return puppet_bad_request("the 'module' query parameter is required");
        };
        let Some(slug) = parse_puppet_slug(&module_param) else {
            return puppet_bad_request("invalid module slug");
        };
        let limit = clamp_limit(query_param(query, "limit"));
        let offset = clamp_offset(query_param(query, "offset"));
        let mut releases = match stored_releases(ctx, &slug.slug).await {
            Ok(releases) => releases,
            Err(err) => return render_data_error(err),
        };
        // Forge orders the release list newest-version-first; storage returns
        // creation order, so sort before paginating to stay deterministic.
        releases.sort_by(|a, b| compare_puppet_versions(&b.version, &a.version));
        let total = releases.len() as i64;
        let start = (offset as usize).min(releases.len());
        let end = ((offset + limit) as usize).min(releases.len());
        let page: Vec<PuppetReleaseListEntry<'_>> = releases[start..end]
            .iter()
            .map(|r| PuppetReleaseListEntry { owner: &slug.owner, name: &slug.name, meta: &r.meta })
            .collect();
        let body = build_puppet_release_list_response(
            &page,
            limit,
            offset,
            total,
            &format!("/{}/v3/releases?module={}", ctx.repo.mount_path, slug.slug),
            &ctx.repo.mount_path,
        );
        json_etag_response(req_headers, &body)
    }

    /// `GET /v3/files/:filename` — serve the hosted release tarball blob.
    async fn file(
        &self,
        filename_raw: &str,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> RegistryResponse {
        let not_found = || puppet_not_found(&format!("file {filename_raw} not found"));
        if !is_valid_puppet_filename(filename_raw) {
            return puppet_bad_request("invalid release filename");
        }
        let Some(release) =
            filename_raw.strip_suffix(".tar.gz").and_then(parse_puppet_release_slug)
        else {
            return not_found();
        };
        let pkg = match ctx
            .data
            .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &release.slug)
            .await
        {
            Ok(Some(pkg)) => pkg,
            Ok(None) => return not_found(),
            Err(err) => return render_data_error(err),
        };
        let row =
            match ctx.data.find_live_version(&PackageHandle::from(&pkg), &release.version).await {
                Ok(row) => row,
                Err(err) => return render_data_error(err),
            };
        let meta = row.and_then(|r| parse_puppet_release_meta(&r.metadata));
        let Some(meta) = meta else { return not_found() };
        // The requested filename must match the canonical name for this release.
        if puppet_release_file_name(&release.owner, &release.name, &release.version) != filename_raw
        {
            return not_found();
        }
        match serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest: meta.blob_digest.clone(),
                kind: PUPPET_RELEASE_KIND.to_string(),
                scope: puppet_blob_scope(&release.slug, &release.version),
                content_type: ARCHIVE_CONTENT_TYPE.to_string(),
                download_filename: None,
                extra_headers: vec![],
                blocked: None,
                req_headers: Some(req_headers.clone()),
                etag: None,
                missing: Some(not_found()),
            },
        )
        .await
        {
            Ok(res) => res,
            Err(err) => render_data_error(err),
        }
    }
}

/// Parse one decoded query parameter (first occurrence wins).
fn query_param(query: Option<&str>, wanted: &str) -> Option<String> {
    for pair in query?.split('&') {
        if let Some((key, value)) = pair.split_once('=')
            && percent_encoding::percent_decode_str(key).decode_utf8_lossy() == wanted
        {
            return Some(
                percent_encoding::percent_decode_str(value).decode_utf8_lossy().to_string(),
            );
        }
    }
    None
}

/// JS `Number(raw)` semantics for the pagination clamps (null/"" coerce to 0).
fn js_number(raw: Option<&str>) -> Option<f64> {
    match raw {
        None => Some(0.0),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Some(0.0);
            }
            trimmed.parse::<f64>().ok().filter(|v| v.is_finite())
        }
    }
}

fn clamp_limit(raw: Option<String>) -> i64 {
    match js_number(raw.as_deref()) {
        Some(v) if v > 0.0 => (v.floor() as i64).min(MAX_RELEASE_LIMIT),
        _ => DEFAULT_RELEASE_LIMIT,
    }
}

fn clamp_offset(raw: Option<String>) -> i64 {
    match js_number(raw.as_deref()) {
        Some(v) if v > 0.0 => v.floor() as i64,
        _ => 0,
    }
}

fn puppet_dependency_graph(metadata: &Value) -> Vec<(String, String)> {
    parse_puppet_release_meta(metadata)
        .and_then(|meta| meta.metadata.dependencies)
        .map(|deps| {
            deps.into_iter()
                .map(|dep| (dep.name, dep.version_requirement.unwrap_or_else(|| "*".to_string())))
                .collect()
        })
        .unwrap_or_default()
}

#[async_trait::async_trait]
impl RegistryPlugin for PuppetAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        // Literal `/v3/releases` (list + publish) precedes the `:release`
        // catch-all so it cannot be shadowed.
        vec![
            RouteEntry::new(http::Method::GET, "/v3/releases", "releaseList"),
            RouteEntry::new(http::Method::POST, "/v3/releases", "publish"),
            RouteEntry::new(http::Method::GET, "/v3/releases/:release", "release"),
            RouteEntry::new(http::Method::GET, "/v3/files/:filename", "file"),
            RouteEntry::with_flags(
                http::Method::GET,
                "/v3/modules/:slug",
                "module",
                RouteFlags {
                    proxy_refresh_trigger: true,
                    package_param: Some("slug"),
                    ..RouteFlags::none()
                },
            ),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // Direct resolution of the TS `byParams([packageRule(slug),
        // artifactRule(release), artifactRule(filename)])` chain. Slug/release/
        // filename validation happens in-handler (Forge-shaped 400s), so a
        // non-normalizing param leaves the permission unscoped rather than
        // rejecting with a shared-envelope error.
        let permission = by_params(vec![
            package_rule(PackageRuleOptions {
                param: "slug",
                base: PackageParamOptions {
                    normalize: Some(Arc::new(|value: &str, _: &PermissionInput| {
                        parse_puppet_slug(value).map(|s| s.slug)
                    })),
                    ..Default::default()
                },
            }),
            artifact_rule(ArtifactRuleOptions {
                param: "release",
                base: ArtifactParamOptions {
                    artifact_ref: Some(Arc::new(|value: &str, _: &PermissionInput| {
                        parse_puppet_release_slug(value)
                            .map(|r| puppet_blob_scope(&r.slug, &r.version))
                    })),
                    package_name: Some(Arc::new(|input: &PermissionInput| {
                        input.param("release").and_then(parse_puppet_release_slug).map(|r| r.slug)
                    })),
                    ..Default::default()
                },
            }),
            artifact_rule(ArtifactRuleOptions {
                param: "filename",
                base: ArtifactParamOptions {
                    artifact_ref: Some(Arc::new(|value: &str, _: &PermissionInput| {
                        value
                            .strip_suffix(".tar.gz")
                            .and_then(parse_puppet_release_slug)
                            .map(|r| puppet_blob_scope(&r.slug, &r.version))
                    })),
                    package_name: Some(Arc::new(|input: &PermissionInput| {
                        input
                            .param("filename")
                            .and_then(|v| v.strip_suffix(".tar.gz"))
                            .and_then(parse_puppet_release_slug)
                            .map(|r| r.slug)
                    })),
                    ..Default::default()
                },
            }),
        ])
        .resolve_action(method, m);
        Ok(permission)
    }

    fn auth_challenge(&self, _perm: &Permission, _ctx: &RequestCtx) -> Option<AuthChallenge> {
        // TS `.bearerAuth()`.
        Some(bearer_auth_challenge())
    }

    async fn handle(
        &self,
        m: RouteMatch,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let handler_id = m.entry.handler_id;
        let req_headers = req.headers().clone();
        match handler_id {
            "module" => self.module(require_param(&m, "slug"), &req_headers, &ctx).await,
            "release" => self.release(require_param(&m, "release"), &req_headers, &ctx).await,
            "releaseList" => self.release_list(req.uri().query(), &req_headers, &ctx).await,
            "file" => self.file(require_param(&m, "filename"), &req_headers, &ctx).await,
            "publish" => {
                let content_type = req
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let (_, body) = req.into_parts();
                match axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await {
                    Ok(bytes) => handle_puppet_publish(content_type.as_deref(), bytes, &ctx).await,
                    // The bounded read crossed maxUploadBytes.
                    Err(_) => {
                        puppet_error_response("payload too large", StatusCode::PAYLOAD_TOO_LARGE)
                    }
                }
            }
            other => {
                tracing::warn!(handler = other, "puppet: unknown handler");
                puppet_not_found("not found")
            }
        }
    }

    async fn generate_metadata(&self, pkg: &str, ctx: &RequestCtx) -> Option<RegistryMetadata> {
        let slug = parse_puppet_slug(pkg)?;
        let releases = stored_releases(ctx, &slug.slug).await.ok()?;
        let object =
            build_puppet_module_object(&slug.owner, &slug.name, &releases, &ctx.repo.mount_path)?;
        Some(RegistryMetadata {
            content_type: PUPPET_JSON_CONTENT_TYPE.to_string(),
            body: MetadataBody::Text(
                serde_json::to_string(&object).unwrap_or_else(|_| "{}".into()),
            ),
            headers: vec![],
        })
    }

    async fn merge_metadata(
        &self,
        parts: Vec<RegistryMetadata>,
        _ctx: &RequestCtx,
    ) -> Option<RegistryMetadata> {
        let bodies: Vec<MetadataBody> = parts.into_iter().map(|p| p.body).collect();
        let merged = merge_puppet_module_documents(&bodies)
            .or_else(|| bodies.first().and_then(parse_metadata_body))?;
        Some(RegistryMetadata {
            content_type: PUPPET_JSON_CONTENT_TYPE.to_string(),
            body: MetadataBody::Text(
                serde_json::to_string(&merged).unwrap_or_else(|_| "{}".into()),
            ),
            headers: vec![],
        })
    }

    async fn proxy_ingest(&self, name: &str, upstream_base: &str, ctx: &RequestCtx) -> bool {
        match parse_puppet_slug(name) {
            Some(slug) => handle_puppet_proxy_ingest(&slug.slug, upstream_base, ctx).await,
            None => false,
        }
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            default_osv_ecosystem: Some("Puppet"),
            dependency_graph: Some(Arc::new(|input: &DependencyScanInput| DependencyScanResult {
                deps: puppet_dependency_graph(&input.metadata),
                osv_ecosystem: Some("Puppet"),
                purl_type: Some("puppet"),
            })),
            referenced_digests: Some(Arc::new(|metadata: &Value| {
                metadata
                    .get("blobDigest")
                    .and_then(Value::as_str)
                    .map(|d| vec![d.to_string()])
                    .unwrap_or_default()
            })),
        })
    }
}

// ---- tests ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    const MOUNT: &str = "acme/puppet";

    fn release_meta(version: &str, published: &str) -> PuppetReleaseMeta {
        PuppetReleaseMeta {
            version: version.to_string(),
            metadata: parse_puppet_metadata(&json!({
                "name": "puppetlabs-apache",
                "version": version,
            }))
            .unwrap(),
            blob_digest: format!("sha256:{}", "a".repeat(64)),
            file_sha256: "b".repeat(64),
            file_md5: "c".repeat(32),
            file_size: 1234,
            published: published.to_string(),
        }
    }

    // -- validation -------------------------------------------------------------

    #[test]
    fn validates_owners_names_and_versions() {
        assert!(is_valid_puppet_owner("puppetlabs"));
        assert!(is_valid_puppet_owner("Acme0"));
        assert!(!is_valid_puppet_owner("bad-owner"));
        assert!(is_valid_puppet_module_name("apache"));
        assert!(is_valid_puppet_module_name("apache_mod"));
        assert!(!is_valid_puppet_module_name("1apache"));
        assert!(!is_valid_puppet_module_name("apache-mod"));
        assert!(is_valid_puppet_version("1.2.3"));
        assert!(is_valid_puppet_version("1.2.3-rc.1"));
        assert!(is_valid_puppet_version("1.2.3+b2026-08-24"));
        assert!(!is_valid_puppet_version("1.2"));
        assert!(!is_valid_puppet_version("01.2.3"));
        assert!(!is_valid_puppet_version("1.2.3-"));
        assert!(!is_valid_puppet_version("1.2.3-rc..1"));
        assert!(!is_valid_puppet_version(""));
    }

    #[test]
    fn splits_a_module_slug_on_the_first_dash() {
        let slug = parse_puppet_slug("puppetlabs-apache").unwrap();
        assert_eq!(slug.owner, "puppetlabs");
        assert_eq!(slug.name, "apache");
        assert_eq!(slug.slug, "puppetlabs-apache");
        let slug = parse_puppet_slug("acme-apache_mod").unwrap();
        assert_eq!(slug.name, "apache_mod");
        assert!(parse_puppet_slug("noseparator").is_none());
        assert!(parse_puppet_slug("-apache").is_none());
    }

    #[test]
    fn splits_a_release_slug_into_module_and_semver() {
        let r = parse_puppet_release_slug("puppetlabs-apache-1.2.3").unwrap();
        assert_eq!(
            (r.owner.as_str(), r.name.as_str(), r.slug.as_str()),
            ("puppetlabs", "apache", "puppetlabs-apache")
        );
        assert_eq!(r.version, "1.2.3");
        // Prerelease versions contain dashes: boundary is the first valid SemVer suffix.
        let r = parse_puppet_release_slug("acme-tool-2.0.0-rc.1").unwrap();
        assert_eq!(r.slug, "acme-tool");
        assert_eq!(r.version, "2.0.0-rc.1");
        assert!(parse_puppet_release_slug("puppetlabs-apache").is_none());
    }

    #[test]
    fn builds_canonical_slugs_and_filenames() {
        assert_eq!(puppet_module_slug("puppetlabs", "apache"), "puppetlabs-apache");
        assert_eq!(puppet_release_slug("puppetlabs", "apache", "1.2.3"), "puppetlabs-apache-1.2.3");
        assert_eq!(
            puppet_release_file_name("puppetlabs", "apache", "1.2.3"),
            "puppetlabs-apache-1.2.3.tar.gz"
        );
    }

    #[test]
    fn file_name_schema_accepts_only_tar_gz() {
        assert!(is_valid_puppet_filename("puppetlabs-apache-1.2.3.tar.gz"));
        assert!(!is_valid_puppet_filename("puppetlabs-apache-1.2.3.zip"));
        assert!(!is_valid_puppet_filename("../escape.tar.gz"));
    }

    // -- metadata documents -------------------------------------------------------

    #[test]
    fn file_uri_is_forge_relative_without_mount_or_host() {
        assert_eq!(
            puppet_file_uri("puppetlabs", "apache", "1.2.3"),
            "/v3/files/puppetlabs-apache-1.2.3.tar.gz"
        );
    }

    #[test]
    fn release_object_carries_module_ref_and_file_metadata() {
        let mut meta = release_meta("1.2.3", "2026-01-01T00:00:00Z");
        meta.metadata.value["license"] = json!("Apache-2.0");
        meta.metadata.license = Some("Apache-2.0".into());
        let obj = build_puppet_release_object("puppetlabs", "apache", "1.2.3", &meta, MOUNT);
        assert_eq!(obj["slug"], "puppetlabs-apache-1.2.3");
        assert_eq!(obj["uri"], format!("/{MOUNT}/v3/releases/puppetlabs-apache-1.2.3"));
        assert_eq!(obj["module"]["slug"], "puppetlabs-apache");
        assert_eq!(obj["module"]["owner"]["username"], "puppetlabs");
        assert!(obj["file_uri"].as_str().unwrap().contains("puppetlabs-apache-1.2.3.tar.gz"));
        assert_eq!(obj["file_sha256"], "b".repeat(64));
        assert_eq!(obj["license"], "Apache-2.0");
        assert_eq!(obj["created_at"], "2026-01-01T00:00:00Z");
    }

    #[test]
    fn license_defaults_to_null_when_absent() {
        let meta = release_meta("1.0.0", "2026-01-01T00:00:00Z");
        let obj = build_puppet_release_object("puppetlabs", "apache", "1.0.0", &meta, MOUNT);
        assert!(obj["license"].is_null());
    }

    #[test]
    fn module_object_picks_highest_stable_current_and_sorts_newest_first() {
        let releases = vec![
            PuppetReleaseInput {
                version: "1.0.0".into(),
                meta: release_meta("1.0.0", "2026-01-01T00:00:00Z"),
            },
            PuppetReleaseInput {
                version: "2.0.0".into(),
                meta: release_meta("2.0.0", "2026-03-01T00:00:00Z"),
            },
            PuppetReleaseInput {
                version: "2.1.0-rc1".into(),
                meta: release_meta("2.1.0-rc1", "2026-02-01T00:00:00Z"),
            },
        ];
        assert!(build_puppet_module_object("p", "apache", &[], MOUNT).is_none());
        let module = build_puppet_module_object("puppetlabs", "apache", &releases, MOUNT).unwrap();
        assert_eq!(module["current_release"]["version"], "2.0.0");
        let order: Vec<&str> = module["releases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["version"].as_str().unwrap())
            .collect();
        assert_eq!(order, ["2.1.0-rc1", "2.0.0", "1.0.0"]);
        // Timestamps span the actual publish chronology.
        assert_eq!(module["created_at"], "2026-01-01T00:00:00Z");
        assert_eq!(module["updated_at"], "2026-03-01T00:00:00Z");
    }

    #[test]
    fn falls_back_to_highest_prerelease_when_no_stable_exists() {
        let releases = vec![PuppetReleaseInput {
            version: "1.0.0-rc1".into(),
            meta: release_meta("1.0.0-rc1", "2026-01-01T00:00:00Z"),
        }];
        let module = build_puppet_module_object("puppetlabs", "apache", &releases, MOUNT).unwrap();
        assert_eq!(module["current_release"]["version"], "1.0.0-rc1");
    }

    #[test]
    fn surfaces_homepage_and_issues_urls_from_current_metadata() {
        let mut meta = release_meta("1.0.0", "2026-01-01T00:00:00Z");
        meta.metadata.value["project_page"] = json!("https://example.test");
        meta.metadata.value["issues_url"] = json!("https://example.test/issues");
        meta.metadata.project_page = Some("https://example.test".into());
        meta.metadata.issues_url = Some("https://example.test/issues".into());
        let releases = vec![PuppetReleaseInput { version: "1.0.0".into(), meta }];
        let module = build_puppet_module_object("puppetlabs", "apache", &releases, MOUNT).unwrap();
        assert_eq!(module["homepage_url"], "https://example.test");
        assert_eq!(module["issues_url"], "https://example.test/issues");
    }

    #[test]
    fn release_list_pagination_links_respect_boundaries() {
        let meta = release_meta("2.0.0", "t");
        let entries =
            vec![PuppetReleaseListEntry { owner: "puppetlabs", name: "apache", meta: &meta }];
        let res = build_puppet_release_list_response(
            &entries,
            1,
            1,
            3,
            "/acme/puppet/v3/releases?module=puppetlabs-apache",
            MOUNT,
        );
        assert_eq!(res["pagination"]["total"], 3);
        assert!(res["pagination"]["previous"].as_str().unwrap().contains("offset=0"));
        assert!(res["pagination"]["next"].as_str().unwrap().contains("offset=2"));
        assert_eq!(res["results"].as_array().unwrap().len(), 1);

        let res = build_puppet_release_list_response(&[], 10, 0, 5, "/p?module=x", MOUNT);
        assert!(res["pagination"]["previous"].is_null());
        assert!(res["pagination"]["next"].is_null());
    }

    // -- version comparison ---------------------------------------------------------

    #[test]
    fn compare_orders_core_release_and_prerelease_identifiers() {
        use std::cmp::Ordering::*;
        assert_eq!(compare_puppet_versions("2.0.0", "1.9.9"), Greater);
        assert_eq!(compare_puppet_versions("1.0.0", "1.0.1"), Less);
        assert_eq!(compare_puppet_versions("1.2.3", "1.2.3"), Equal);
        assert_eq!(compare_puppet_versions("1.0.0", "1.0.0-rc1"), Greater);
        assert_eq!(compare_puppet_versions("1.0.0-rc1", "1.0.0"), Less);
        assert_eq!(compare_puppet_versions("1.0.0-1", "1.0.0-2"), Less);
        assert_eq!(compare_puppet_versions("1.0.0-rc.2", "1.0.0-rc.10"), Less);
        assert_eq!(compare_puppet_versions("1.0.0-alpha", "1.0.0-beta"), Less);
        // Numeric identifiers rank below alphanumeric ones.
        assert_eq!(compare_puppet_versions("1.0.0-1", "1.0.0-alpha"), Less);
        // A longer prerelease with extra identifiers outranks its prefix.
        assert_eq!(compare_puppet_versions("1.0.0-rc", "1.0.0-rc.1"), Less);
        assert_eq!(compare_puppet_versions("1.0.0-rc.1", "1.0.0-rc"), Greater);
        assert_eq!(compare_puppet_versions("1.0.0-rc.1", "1.0.0-rc.1"), Equal);
    }

    #[test]
    fn build_metadata_is_stripped_before_prerelease_detection() {
        assert!(is_prerelease_puppet_version("1.0.0-rc1"));
        assert!(!is_prerelease_puppet_version("1.0.0"));
        assert_eq!(
            compare_puppet_versions("1.0.0+build1", "1.0.0+build2"),
            std::cmp::Ordering::Equal
        );
    }

    // -- release meta parsing ---------------------------------------------------------

    #[test]
    fn parses_and_rejects_release_meta_shapes() {
        let good = json!({
            "version": "1.2.3",
            "metadata": { "name": "puppetlabs-apache", "version": "1.2.3" },
            "blobDigest": format!("sha256:{}", "a".repeat(64)),
            "fileSha256": "b".repeat(64),
            "fileMd5": "c".repeat(32),
            "fileSize": 42,
            "published": "2026-01-02T00:00:00.000Z",
        });
        let parsed = parse_puppet_release_meta(&good).expect("parses");
        assert_eq!(parsed.version, "1.2.3");

        let bad_digest = json!({
            "version": "1.2.3",
            "metadata": { "name": "puppetlabs-apache", "version": "1.2.3" },
            "blobDigest": "not-a-digest",
            "fileSha256": "b".repeat(64),
            "fileMd5": "c".repeat(32),
            "fileSize": 42,
            "published": "t",
        });
        assert!(parse_puppet_release_meta(&bad_digest).is_none());

        let bad_version = json!({
            "version": "nope",
            "metadata": { "name": "acme-tool", "version": "1.0.0" },
            "blobDigest": format!("sha256:{}", "a".repeat(64)),
            "fileSha256": "b".repeat(64),
            "fileMd5": "c".repeat(32),
            "fileSize": 0,
            "published": "t",
        });
        assert!(parse_puppet_release_meta(&bad_version).is_none());
    }

    // -- tarball extraction ------------------------------------------------------------

    /// Build a minimal USTAR archive whose members are `(name, contents)`.
    fn ustar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar = Vec::new();
        for (name, contents) in entries {
            let mut header = [0u8; 512];
            header[..name.len()].copy_from_slice(name.as_bytes());
            let octal = format!("{:011o}", contents.len());
            header[124..124 + octal.len()].copy_from_slice(octal.as_bytes());
            header[156] = b'0';
            tar.extend_from_slice(&header);
            tar.extend_from_slice(contents);
            let padding = (512 - contents.len() % 512) % 512;
            tar.extend(std::iter::repeat_n(0u8, padding));
        }
        tar.extend(std::iter::repeat_n(0u8, 1024));
        tar
    }

    fn gz(data: &[u8]) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write as _;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).expect("gzip write");
        encoder.finish().expect("gzip finish")
    }

    #[test]
    fn extracts_metadata_json_from_a_wrapped_tar_gz() {
        let metadata = br#"{"name":"puppetlabs-apache","version":"1.2.3"}"#;
        let archive = gz(&ustar(&[
            ("puppetlabs-apache-1.2.3/", b""),
            ("puppetlabs-apache-1.2.3/metadata.json", metadata),
            ("puppetlabs-apache-1.2.3/other.txt", b"x"),
        ]));
        let text = extract_puppet_metadata_json(&archive).expect("found metadata.json");
        assert_eq!(text.trim(), String::from_utf8_lossy(metadata).trim());

        // No metadata.json member -> None.
        let archive = gz(&ustar(&[("only.txt", b"nothing")]));
        assert!(extract_puppet_metadata_json(&archive).is_none());
        // Not gzip at all -> None.
        assert!(extract_puppet_metadata_json(b"plain text").is_none());
    }

    // -- multipart plumbing ---------------------------------------------------------------

    fn multipart_body(boundary: &str, fields: &[(&str, &[u8])]) -> Bytes {
        let mut body = Vec::new();
        for (name, data) in fields {
            body.extend_from_slice(
                format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n")
                    .as_bytes(),
            );
            body.extend_from_slice(data);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        Bytes::from(body)
    }

    #[test]
    fn extracts_the_named_file_field_from_a_multipart_body() {
        let body = multipart_body("xyz", &[("file", b"tarball-bytes")]);
        let parts = parse_multipart_parts("xyz", &body).expect("parts");
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].name.as_deref(), Some("file"));
        assert_eq!(parts[0].data, b"tarball-bytes");

        // Missing field.
        let body = multipart_body("xyz", &[("other", b"nope")]);
        let parts = parse_multipart_parts("xyz", &body).expect("parts");
        assert!(parts.iter().all(|p| p.name.as_deref() != Some("file")));

        // Structurally broken (garbage right after the opening marker).
        assert!(parse_multipart_parts("xyz", b"--xyz-nope").is_none());
    }

    #[test]
    fn boundary_extraction_matches_the_ts_regex_contract() {
        assert_eq!(multipart_boundary("multipart/form-data; boundary=abc"), Some("abc".into()));
        assert_eq!(multipart_boundary("multipart/form-data; boundary=\"a;b\""), Some("a;b".into()));
        assert_eq!(multipart_boundary("BOUNDARY=x"), Some("x".into()));
        assert_eq!(multipart_boundary("application/json"), None);
    }

    // -- publish request parsing -------------------------------------------------------------

    #[test]
    fn rejects_a_non_multipart_publish_body() {
        let err = parse_puppet_upload_request("application/json", &Bytes::from("{}")).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.message, "expected multipart/form-data upload");
    }

    #[test]
    fn rejects_an_archive_missing_the_file_field() {
        let body = multipart_body("xyz", &[("nope", b"data")]);
        let err =
            parse_puppet_upload_request("multipart/form-data; boundary=xyz", &body).unwrap_err();
        assert_eq!(err.message, "missing module archive in field 'file'");
    }

    #[test]
    fn rejects_an_empty_archive() {
        let body = multipart_body("xyz", &[("file", b"")]);
        let err =
            parse_puppet_upload_request("multipart/form-data; boundary=xyz", &body).unwrap_err();
        assert_eq!(err.message, "module archive is empty");
    }

    #[test]
    fn rejects_an_archive_without_a_readable_metadata_json() {
        let archive = gz(&ustar(&[("random.txt", b"nothing")]));
        let body = multipart_body("xyz", &[("file", &archive)]);
        let err =
            parse_puppet_upload_request("multipart/form-data; boundary=xyz", &body).unwrap_err();
        assert_eq!(
            err.message,
            "archive is not a valid .tar.gz module or does not contain a metadata.json"
        );
    }

    #[test]
    fn rejects_metadata_whose_name_is_not_a_valid_slug() {
        let metadata = br#"{"name":"noseparator","version":"1.2.3"}"#;
        let archive = gz(&ustar(&[("n/metadata.json", metadata)]));
        let body = multipart_body("xyz", &[("file", &archive)]);
        let err =
            parse_puppet_upload_request("multipart/form-data; boundary=xyz", &body).unwrap_err();
        assert_eq!(err.message, "metadata.json name is not a valid <owner>-<name> slug");
    }

    #[test]
    fn builds_an_upload_plan_from_a_valid_archive() {
        let metadata =
            br#"{"name":"puppetlabs-apache","version":"1.2.3","summary":"Apache module"}"#;
        let archive = gz(&ustar(&[("puppetlabs-apache-1.2.3/metadata.json", metadata)]));
        let body = multipart_body("xyz", &[("file", &archive)]);
        let plan =
            parse_puppet_upload_request("multipart/form-data; boundary=xyz", &body).expect("plan");
        assert_eq!(plan.slug, "puppetlabs-apache");
        assert_eq!(plan.version, "1.2.3");
        assert_eq!(plan.scope, "puppetlabs-apache@1.2.3");
        assert_eq!(plan.metadata.raw()["summary"], json!("Apache module"));
    }

    // -- proxy helpers --------------------------------------------------------------------------

    #[test]
    fn upstream_hosts_parse_like_the_url_constructor() {
        assert_eq!(
            url_host("https://forge.example.com/base/").as_deref(),
            Some("forge.example.com")
        );
        assert_eq!(
            url_host("http://user:pass@host.example:8080/x").as_deref(),
            Some("host.example:8080")
        );
        assert!(url_host("notaurl").is_none());
        assert!(url_host("https:///path").is_none());
    }

    #[test]
    fn upstream_module_urls_trim_the_trailing_slash() {
        assert_eq!(
            puppet_upstream_module_url("https://forge.example/", "puppetlabs-apache"),
            "https://forge.example/v3/modules/puppetlabs-apache"
        );
    }

    #[test]
    fn file_urls_resolve_against_the_upstream_base() {
        let base = "https://forge.example/prefix";
        assert_eq!(
            resolve_puppet_file_url(base, "/v3/files/a.tar.gz").as_deref(),
            Some("https://forge.example/v3/files/a.tar.gz")
        );
        assert_eq!(
            resolve_puppet_file_url(base, "rel/a.tar.gz").as_deref(),
            Some("https://forge.example/rel/a.tar.gz")
        );
        assert_eq!(
            resolve_puppet_file_url(base, "https://other.example/x").as_deref(),
            Some("https://other.example/x")
        );
        // Off-host absolute URLs are detectable for the allowlist check.
        let resolved = resolve_puppet_file_url(base, "https://evil.example/x").unwrap();
        assert_ne!(url_host(&resolved).as_deref(), Some("forge.example"));
        // Non-http schemes never resolve.
        assert!(resolve_puppet_file_url(base, "ftp://host/x").is_none());
    }

    #[test]
    fn upstream_modules_validate_entries_individually_and_prefer_file_uris() {
        let doc = json!({
            "slug": "puppetlabs-apache",
            "current_release": { "version": "2.0.0" },
            "releases": [
                { "version": "2.0.0", "file_uri": "/v3/files/a.tar.gz", "file_sha256": "b".repeat(64) },
                { "version": "bad version!" },
                { "version": "1.0.0", "metadata": { "name": "puppetlabs-apache", "version": "1.0.0" } },
            ],
        });
        let parsed = parse_puppet_upstream_module(&doc).expect("parses");
        assert_eq!(parsed.owner, "puppetlabs");
        assert_eq!(parsed.slug, "puppetlabs-apache");
        assert_eq!(parsed.releases.len(), 3);
        // The releases[] entry with a file_uri displaces the poorer current summary.
        let two = parsed.releases.iter().find(|r| r.version == "2.0.0").unwrap();
        assert_eq!(two.file_uri.as_deref(), Some("/v3/files/a.tar.gz"));
        // Schema-level validation keeps any 1..=256-char version string; the
        // ingest loop applies isValidPuppetVersion separately.
        assert_eq!(
            parsed.releases.iter().map(|r| r.version.as_str()).collect::<Vec<_>>(),
            ["2.0.0", "bad version!", "1.0.0"]
        );

        assert!(parse_puppet_upstream_module(&json!({ "slug": "nosuchshape" })).is_none());
    }
}
