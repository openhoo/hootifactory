//! Chef Supermarket — port of `packages/registry-chef/src`
//! (`chef-adapter.ts`, `chef-validation.ts`, `chef-metadata.ts`,
//! `chef-publish.ts`, `chef-publish-lifecycle.ts`, `chef-proxy.ts`,
//! `chef-proxy-lifecycle.ts`).
//!
//! Serves the `/universe` dependency document (at both `/universe` and
//! `/api/v1/universe`), the v1 cookbook API (`knife supermarket list/search`,
//! cookbook listing, per-version detail, tarball download), and accepts
//! `POST /api/v1/cookbooks` publishes (multipart `tarball` + `cookbook`
//! JSON). Proxyable (mirrors supermarket.chef.io) and virtualizable.
//!
//! Deviations from TS (documented):
//! - The publish/proxy bodies buffer through `axum::body::to_bytes` /
//!   `response.bytes()` capped at the relevant limits instead of streaming;
//!   status codes, envelopes, and clamping behavior are unchanged.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::body::Body;
use bytes::Bytes;
use chrono::{SecondsFormat, Utc};
use hooti_core::digest::{compute_digest, is_valid_digest};
use hooti_core::errors::{Errors, RegistryError};
use http::{HeaderMap, StatusCode};
use serde_json::{Map, Value, json};

use registry::{
    ArtifactParamOptions, ArtifactRuleOptions, AssetWriteInput, AuthChallenge, Capabilities,
    DependencyScanInput, DependencyScanResult, ErrorResponseKind, ListVersionsOpts, MetadataBody,
    ModuleDescriptor, NewPackageRef, PackageHandle, PackageParamOptions, PackageRow,
    PackageRuleOptions, Permission, PermissionInput, PublishImmutableVersionBlobInput,
    RegistryMetadata, RegistryPlugin, RegistryRequest, RegistryResponse, RequestCtx, RouteEntry,
    RouteFlags, RouteMatch, ScanProvider, ScanTag, ServeRegistryBlobOptions, StoreBlobWithRefInput,
    artifact_rule, basic_auth_challenge, blocked_by_scan_policy, by_params,
    json_response_with_etag, package_rule, publish_immutable_version_blob_response,
    registry_error_to_module_response, serve_registry_blob,
};

const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";
const TARBALL_MEDIA_TYPE: &str = "application/gzip";
/// Blob-ref kind for stored cookbook tarballs.
pub const CHEF_COOKBOOK_KIND: &str = "chef_cookbook";

const MAX_PROXY_REFRESH_VERSION_DETAILS: usize = 64;
const MAX_PROXY_REFRESH_NEW_VERSIONS: usize = 16;
const MAX_PROXY_REFRESH_TARBALL_BYTES: u64 = 64 * 1024 * 1024;
const PROXY_MAX_JSON_BYTES: usize = 4 * 1024 * 1024;

// ---- validation (chef-validation.ts) ----------------------------------------

/// Field length caps shared by the stored-metadata schema and the proxy-ingest
/// clamper (`CHEF_FIELD_LIMITS`).
pub mod limits {
    pub const DESCRIPTION: usize = 4096;
    pub const LICENSE: usize = 512;
    pub const MAINTAINER: usize = 512;
    pub const CATEGORY: usize = 256;
    pub const URL: usize = 2048;
    pub const DEPENDENCY_NAME: usize = 128;
    pub const DEPENDENCY_CONSTRAINT: usize = 128;
}

/// Cookbook names: lowercase letters, digits, underscore, dash (1..=128).
pub fn is_valid_chef_cookbook_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Versions are numeric dotted tuples `x`, `x.y`, `x.y.z` (1..=64 chars).
pub fn is_valid_chef_version(version: &str) -> bool {
    if version.is_empty() || version.len() > 64 {
        return false;
    }
    let mut dot_count = 0usize;
    for segment in version.split('.') {
        dot_count += 1;
        if segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    dot_count <= 3
}

fn is_sha256_digest(value: &str) -> bool {
    is_valid_digest(value)
}

/// A dependency constraint string, e.g. `>= 1.0.0` or `~> 2.1`.
fn is_valid_dependency_constraint(value: &str) -> bool {
    (1..=limits::DEPENDENCY_CONSTRAINT).contains(&value.len())
}

/// A dependency map KEY. Kept permissive (any bounded non-empty string) rather
/// than the strict cookbook-name regex: dependency names supplied by publishers
/// or mirrored from an upstream can carry characters outside the canonical set.
fn is_valid_dependency_name(value: &str) -> bool {
    (1..=limits::DEPENDENCY_NAME).contains(&value.len())
}

/// The dependency map a cookbook version declares (cookbook name -> constraint).
type ChefDependencies = Map<String, Value>;

fn parse_dependencies(value: &Value) -> Option<ChefDependencies> {
    let obj = value.as_object()?;
    let mut out = Map::new();
    for (key, value) in obj {
        if !is_valid_dependency_name(key) {
            return None;
        }
        let constraint = value.as_str()?;
        if !is_valid_dependency_constraint(constraint) {
            return None;
        }
        out.insert(key.clone(), Value::String(constraint.to_string()));
    }
    Some(out)
}

/// The publish-side `cookbook` JSON part (`ChefPublishMetadataSchema`,
/// looseObject: unknown fields accepted and ignored — the server derives the
/// stored metadata from the validated subset).
#[derive(Clone, Debug, PartialEq)]
pub struct ChefPublishMetadata {
    pub category: Option<String>,
    pub name: Option<String>,
    pub version: String,
    pub description: Option<String>,
    pub maintainer: Option<String>,
    pub license: Option<String>,
    pub source_url: Option<String>,
    pub issues_url: Option<String>,
    pub dependencies: Option<ChefDependencies>,
}

/// Parse + validate the publish-side `cookbook` JSON part.
pub fn parse_chef_publish_metadata(value: &Value) -> Option<ChefPublishMetadata> {
    let obj = value.as_object()?;
    let version = obj.get("version")?.as_str()?;
    if !is_valid_chef_version(version) {
        return None;
    }
    let bounded = |key: &str, max: usize| -> Option<Option<String>> {
        match obj.get(key) {
            None | Some(Value::Null) => Some(None),
            Some(Value::String(s)) if s.len() <= max => Some(Some(s.clone())),
            Some(_) => None,
        }
    };
    let name = match obj.get("name") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if is_valid_chef_cookbook_name(s) => Some(s.clone()),
        Some(_) => return None,
    };
    let dependencies = match obj.get("dependencies") {
        None | Some(Value::Null) => None,
        Some(deps) => Some(parse_dependencies(deps)?),
    };
    Some(ChefPublishMetadata {
        category: bounded("category", limits::CATEGORY)?,
        name,
        version: version.to_string(),
        description: bounded("description", limits::DESCRIPTION)?,
        maintainer: bounded("maintainer", limits::MAINTAINER)?,
        license: bounded("license", limits::LICENSE)?,
        source_url: bounded("source_url", limits::URL)?,
        issues_url: bounded("issues_url", limits::URL)?,
        dependencies,
    })
}

/// What we persist per cookbook version (`ChefVersionMetaSchema`, strictObject:
/// unknown keys reject so a stale shape never half-renders).
#[derive(Clone, Debug, PartialEq)]
pub struct ChefVersionMeta {
    pub version: String,
    pub description: Option<String>,
    pub maintainer: Option<String>,
    pub license: Option<String>,
    pub source_url: Option<String>,
    pub issues_url: Option<String>,
    pub category: Option<String>,
    pub dependencies: Option<ChefDependencies>,
    pub tarball_digest: String,
    pub published: String,
}

impl ChefVersionMeta {
    /// camelCase JSON form as persisted (`buildChefVersionMeta` output shape).
    pub fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("version".into(), Value::String(self.version.clone()));
        for (key, value) in [
            ("description", &self.description),
            ("maintainer", &self.maintainer),
            ("license", &self.license),
            ("source_url", &self.source_url),
            ("issues_url", &self.issues_url),
            ("category", &self.category),
        ] {
            if let Some(v) = value {
                obj.insert(key.into(), Value::String(v.clone()));
            }
        }
        if let Some(deps) = &self.dependencies {
            obj.insert("dependencies".into(), Value::Object(deps.clone()));
        }
        obj.insert("tarballDigest".into(), Value::String(self.tarball_digest.clone()));
        obj.insert("published".into(), Value::String(self.published.clone()));
        Value::Object(obj)
    }
}

const META_KEYS: &[&str] = &[
    "version",
    "description",
    "maintainer",
    "license",
    "source_url",
    "issues_url",
    "category",
    "dependencies",
    "tarballDigest",
    "published",
];

/// Parse persisted per-version metadata (`parseChefVersionMeta`); `None` on any
/// shape violation including unknown keys (strictObject).
pub fn parse_chef_version_meta(value: &Value) -> Option<ChefVersionMeta> {
    let obj = value.as_object()?;
    if obj.keys().any(|key| !META_KEYS.contains(&key.as_str())) {
        return None;
    }
    let bounded = |key: &str, max: usize| -> Option<Option<String>> {
        match obj.get(key) {
            None | Some(Value::Null) => Some(None),
            Some(Value::String(s)) if s.len() <= max => Some(Some(s.clone())),
            Some(_) => None,
        }
    };
    let version = obj.get("version")?.as_str()?;
    if !is_valid_chef_version(version) {
        return None;
    }
    let dependencies = match obj.get("dependencies") {
        None | Some(Value::Null) => None,
        Some(deps) => Some(parse_dependencies(deps)?),
    };
    let tarball_digest = obj.get("tarballDigest")?.as_str()?;
    if !is_sha256_digest(tarball_digest) {
        return None;
    }
    let published = obj.get("published")?.as_str()?;
    if published.is_empty() || published.len() > 64 {
        return None;
    }
    Some(ChefVersionMeta {
        version: version.to_string(),
        description: bounded("description", limits::DESCRIPTION)?,
        maintainer: bounded("maintainer", limits::MAINTAINER)?,
        license: bounded("license", limits::LICENSE)?,
        source_url: bounded("source_url", limits::URL)?,
        issues_url: bounded("issues_url", limits::URL)?,
        category: bounded("category", limits::CATEGORY)?,
        dependencies,
        tarball_digest: tarball_digest.to_string(),
        published: published.to_string(),
    })
}

/// Build the stored metadata for a cookbook version (`buildChefVersionMeta`).
/// `published` defaults to now (fresh hosted publish); the proxy path passes
/// the upstream release timestamp so mirrored `published_at` stays faithful.
pub fn build_chef_version_meta(
    metadata: &ChefPublishMetadata,
    digest: &str,
    published: Option<&str>,
) -> ChefVersionMeta {
    ChefVersionMeta {
        version: metadata.version.clone(),
        description: metadata.description.clone(),
        maintainer: metadata.maintainer.clone(),
        license: metadata.license.clone(),
        source_url: metadata.source_url.clone(),
        issues_url: metadata.issues_url.clone(),
        category: metadata.category.clone(),
        dependencies: metadata.dependencies.clone(),
        tarball_digest: digest.to_string(),
        published: published
            .map(str::to_string)
            .unwrap_or_else(|| Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)),
    }
}

/// Stable blob-ref scope for a published cookbook version tarball.
pub fn chef_blob_scope(name: &str, version: &str) -> String {
    format!("{name}@{version}")
}

// ---- URL + version-segment helpers (chef-metadata.ts) -------------------------

/// Absolute URL of a cookbook's API resource.
pub fn chef_cookbook_url(base_url: &str, mount_path: &str, name: &str) -> String {
    // Names are `[a-z0-9_-]+`, so encodeURIComponent is the identity here.
    format!("{base_url}/{mount_path}/api/v1/cookbooks/{name}")
}

/// Absolute URL of a single version resource (underscored version segment).
pub fn chef_version_url(base_url: &str, mount_path: &str, name: &str, version: &str) -> String {
    format!(
        "{}/versions/{}",
        chef_cookbook_url(base_url, mount_path, name),
        chef_version_segment(version)
    )
}

/// Absolute URL of a version's tarball download.
pub fn chef_download_url(base_url: &str, mount_path: &str, name: &str, version: &str) -> String {
    format!("{}/download", chef_version_url(base_url, mount_path, name, version))
}

/// Supermarket addresses versions with underscores in URL segments.
pub fn chef_version_segment(version: &str) -> String {
    version.replace('.', "_")
}

/// Normalize a `:version` URL segment back to dotted form.
pub fn chef_version_from_segment(segment: &str) -> String {
    segment.replace('_', ".")
}

/// The `/api/v1` root a universe `location_path` must point at (berkshelf joins
/// relative paths onto it by concatenation).
pub fn chef_api_root(base_url: &str, mount_path: &str) -> String {
    format!("{base_url}/{mount_path}/api/v1")
}

/// One entry of the universe document.
fn build_chef_universe_entry(
    base_url: &str,
    mount_path: &str,
    name: &str,
    version: &str,
    metadata: &ChefVersionMeta,
) -> Value {
    json!({
        "location_type": "supermarket",
        "location_path": chef_api_root(base_url, mount_path),
        "download_url": chef_download_url(base_url, mount_path, name, version),
        "dependencies": metadata.dependencies.clone().unwrap_or_default(),
    })
}

/// Sort versions descending (newest first); numeric component-wise compare.
pub fn compare_chef_versions_desc(a: &str, b: &str) -> std::cmp::Ordering {
    let pa: Vec<u64> = a.split('.').map(|p| p.parse::<u64>().unwrap_or(0)).collect();
    let pb: Vec<u64> = b.split('.').map(|p| p.parse::<u64>().unwrap_or(0)).collect();
    for i in 0..3 {
        let diff = pb.get(i).copied().unwrap_or(0) as i64 - pa.get(i).copied().unwrap_or(0) as i64;
        if diff != 0 {
            return diff.cmp(&0);
        }
    }
    std::cmp::Ordering::Equal
}

/// Build the cookbook JSON, with `versions` as absolute version URLs
/// (newest first). `None` when there are no live versions.
fn build_chef_cookbook(
    base_url: &str,
    mount_path: &str,
    name: &str,
    versions: &[ChefStoredVersion],
) -> Option<Value> {
    if versions.is_empty() {
        return None;
    }
    let mut sorted: Vec<&ChefStoredVersion> = versions.iter().collect();
    sorted.sort_by(|a, b| compare_chef_versions_desc(&a.version, &b.version));
    let latest = sorted.first()?;
    Some(json!({
        "name": name,
        "maintainer": latest.metadata.maintainer.clone().unwrap_or_default(),
        "description": latest.metadata.description.clone().unwrap_or_default(),
        "category": latest.metadata.category.clone().unwrap_or_else(|| "Other".into()),
        "latest_version": chef_version_url(base_url, mount_path, name, &latest.version),
        "external_url": latest.metadata.source_url.clone().unwrap_or_default(),
        "average_rating": Value::Null,
        // Oldest-by-version publish time; falls back to the newest when singular.
        "created_at": sorted.last()?.metadata.published,
        "updated_at": latest.metadata.published,
        "deprecated": false,
        "versions": sorted
            .iter()
            .map(|v| Value::String(chef_version_url(base_url, mount_path, name, &v.version)))
            .collect::<Vec<_>>(),
    }))
}

/// Build the single-version detail JSON for a stored cookbook version.
fn build_chef_cookbook_version(
    base_url: &str,
    mount_path: &str,
    name: &str,
    version: &ChefStoredVersion,
) -> Value {
    let metadata = &version.metadata;
    json!({
        "version": version.version,
        "license": metadata.license.clone().unwrap_or_default(),
        "description": metadata.description.clone().unwrap_or_default(),
        "average_rating": Value::Null,
        "cookbook": chef_cookbook_url(base_url, mount_path, name),
        "file": chef_download_url(base_url, mount_path, name, &version.version),
        "dependencies": metadata.dependencies.clone().unwrap_or_default(),
        // Supermarket version detail always carries a `platforms` map.
        "platforms": {},
        "tarball_file_size": version.size_bytes,
        "published_at": metadata.published,
    })
}

/// One row of the `GET /api/v1/cookbooks` index / search results.
fn build_chef_cookbook_list_item(
    base_url: &str,
    mount_path: &str,
    name: &str,
    latest: &ChefVersionMeta,
) -> Value {
    json!({
        "cookbook_name": name,
        "cookbook": chef_cookbook_url(base_url, mount_path, name),
        "cookbook_maintainer": latest.maintainer.clone().unwrap_or_default(),
        "cookbook_description": latest.description.clone().unwrap_or_default(),
    })
}

// ---- virtual merge -------------------------------------------------------------

/// Merge cookbook listings across virtual members, preferring the first member
/// (`mergeChefCookbooks`): union `versions` URL lists (first wins), re-sorted
/// newest-first.
fn merge_chef_cookbooks(parts: &[MetadataBody]) -> Value {
    let mut base: Option<Map<String, Value>> = None;
    let mut version_urls: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for part in parts {
        let Some(parsed) = parse_metadata_body(part) else { continue };
        let Some(record) = parsed.as_object() else { continue };
        if base.is_none() {
            base = Some(record.clone());
        }
        if let Some(urls) = record.get("versions").and_then(Value::as_array) {
            for url in urls {
                if let Some(url) = url.as_str()
                    && seen.insert(url.to_string())
                {
                    version_urls.push(url.to_string());
                }
            }
        }
    }
    let mut merged = base.unwrap_or_default();
    merged.insert(
        "versions".into(),
        Value::Array(sort_version_urls_desc(version_urls).into_iter().map(Value::String).collect()),
    );
    Value::Object(merged)
}

/// Re-sort merged cookbook `versions` URLs newest-first. URLs whose trailing
/// segment is not a recognizable version keep their original relative order,
/// after the parseable ones.
fn sort_version_urls_desc(urls: Vec<String>) -> Vec<String> {
    let mut indexed: Vec<(usize, Option<String>, String)> = urls
        .into_iter()
        .enumerate()
        .map(|(index, url)| {
            let version = extract_version_segment(&url)
                .map(|segment| chef_version_from_segment(&segment))
                .filter(|v| is_valid_chef_version(v));
            (index, version, url)
        })
        .collect();
    indexed.sort_by(|a, b| match (&a.1, &b.1) {
        (Some(av), Some(bv)) => compare_chef_versions_desc(av, bv),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.0.cmp(&b.0),
    });
    indexed.into_iter().map(|(_, _, url)| url).collect()
}

/// The `.../versions/<segment>` path segment of a URL, if present.
fn extract_version_segment(url: &str) -> Option<String> {
    let at = url.find("/versions/")?;
    let rest = &url[at + "/versions/".len()..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    Some(rest[..end].to_string())
}

fn parse_metadata_body(body: &MetadataBody) -> Option<Value> {
    let text = match body {
        MetadataBody::Text(text) => text.as_str(),
        MetadataBody::Bytes(bytes) => std::str::from_utf8(bytes).ok()?,
    };
    serde_json::from_str(text).ok()
}

// ---- pagination clamps ----------------------------------------------------------

/// JS `Number(raw)`; `None`/empty coerce to 0 like `Number(null)`.
fn js_number(raw: Option<&str>) -> Option<f64> {
    match raw {
        None => Some(0.0),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Some(0.0);
            }
            trimmed.parse::<f64>().ok()
        }
    }
}

/// Parse a query param as a non-negative integer, falling back to `fallback`.
fn clamp_non_negative_int(raw: Option<&str>, fallback: i64) -> i64 {
    match js_number(raw) {
        Some(v) if v.is_finite() && v >= 0.0 && v.fract() == 0.0 && v <= i64::MAX as f64 => {
            v as i64
        }
        _ => fallback,
    }
}

/// Parse a query param as a positive integer in `[1, max]`, default `fallback`.
fn clamp_positive_int(raw: Option<&str>, fallback: i64, max: i64) -> i64 {
    match js_number(raw) {
        Some(v) if v.is_finite() && v >= 1.0 && v.fract() == 0.0 && v <= i64::MAX as f64 => {
            (v as i64).min(max)
        }
        _ => fallback,
    }
}

// ---- query-string helper ---------------------------------------------------------

/// First decoded value of one query parameter.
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

// ---- errors ---------------------------------------------------------------------

/// The Supermarket error envelope `{error_code, error_messages}`.
fn chef_error(code: &str, messages: &[String], status: StatusCode) -> RegistryResponse {
    let body = serde_json::to_vec(&json!({
        "error_code": code,
        "error_messages": messages,
    }))
    .unwrap_or_default();
    let mut res = RegistryResponse::new(Body::from(body));
    *res.status_mut() = status;
    res
}

fn chef_single_error(code: &str, message: &str, status: StatusCode) -> RegistryResponse {
    chef_error(code, &[message.to_string()], status)
}

// ---- multipart plumbing (chef-publish.ts) ---------------------------------------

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
                Some(quoted) => Some(quoted[..quoted.find('"')?].to_string()),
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
    #[allow(dead_code)]
    name: Option<String>,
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

/// Split a multipart/form-data body into its named parts (`parseMultipartParts`
/// of chef-publish.ts: structural problems BREAK, returning what was parsed).
fn parse_multipart_parts<'a>(boundary: &str, body: &'a [u8]) -> Vec<MultipartPart<'a>> {
    let marker = format!("--{boundary}").into_bytes();
    let delimiter = format!("\r\n--{boundary}").into_bytes();
    let mut parts = Vec::new();
    let Some(mut cursor) = find_subslice(body, &marker) else {
        return parts;
    };
    loop {
        let headers_start = cursor + marker.len();
        // A trailing `--` marks the closing boundary.
        if body.get(headers_start) == Some(&b'-') && body.get(headers_start + 1) == Some(&b'-') {
            break;
        }
        if body.get(headers_start..headers_start + 2) != Some(&b"\r\n"[..]) {
            break;
        }
        let headers_start = headers_start + 2;
        let Some(header_end) = find_subslice_from(body, b"\r\n\r\n", headers_start) else { break };
        let Ok(headers) = std::str::from_utf8(&body[headers_start..header_end]) else { break };
        let data_start = header_end + 4;
        let Some(next) = find_subslice_from(body, &delimiter, data_start) else { break };
        parts.push(MultipartPart {
            name: header_field_param(headers, "name"),
            data: &body[data_start..next],
        });
        cursor = next + 2;
    }
    parts
}

#[derive(Debug)]
struct ChefPublishPlan {
    metadata: ChefPublishMetadata,
    tarball: Bytes,
}

#[derive(Debug)]
struct ChefPublishError {
    message: String,
    status: StatusCode,
}

/// Parse a Supermarket `POST /api/v1/cookbooks` publish: multipart/form-data
/// with a `tarball` part (the cookbook .tar.gz) and a `cookbook` part (the
/// metadata JSON).
fn parse_chef_publish_request(
    content_type: &str,
    body: &Bytes,
) -> Result<ChefPublishPlan, ChefPublishError> {
    let error = |message: &str| ChefPublishError {
        message: message.to_string(),
        status: StatusCode::BAD_REQUEST,
    };
    let boundary = multipart_boundary(content_type)
        .filter(|_| content_type.len() <= 512)
        .ok_or_else(|| error("expected multipart/form-data body"))?;
    let parts = parse_multipart_parts(&boundary, body);
    let cookbook_part = parts.iter().find(|p| p.name.as_deref() == Some("cookbook"));
    let Some(cookbook_part) = cookbook_part else {
        return Err(error("missing 'cookbook' part"));
    };
    let tarball_part = parts.iter().find(|p| p.name.as_deref() == Some("tarball"));
    let Some(tarball_part) = tarball_part else {
        return Err(error("missing 'tarball' part"));
    };
    if tarball_part.data.is_empty() {
        return Err(error("cookbook tarball is empty"));
    }
    let cookbook_text = std::str::from_utf8(cookbook_part.data)
        .map_err(|_| error("'cookbook' part is not valid JSON"))?;
    let cookbook_json: Value = serde_json::from_str(cookbook_text)
        .map_err(|_| error("'cookbook' part is not valid JSON"))?;
    let metadata = parse_chef_publish_metadata(&cookbook_json)
        .ok_or_else(|| error("invalid cookbook metadata"))?;
    Ok(ChefPublishPlan { metadata, tarball: Bytes::copy_from_slice(tarball_part.data) })
}

// ---- publish lifecycle (chef-publish-lifecycle.ts) -------------------------------

/// Handle `POST /api/v1/cookbooks`: parse the multipart `tarball` + `cookbook`
/// metadata, reject a duplicate version, store the tarball immutably, and
/// respond with the Supermarket-style created envelope.
async fn handle_chef_publish(
    content_type: Option<&str>,
    body: Bytes,
    ctx: &RequestCtx,
) -> RegistryResponse {
    let plan = match parse_chef_publish_request(content_type.unwrap_or_default(), &body) {
        Ok(plan) => plan,
        Err(err) => return chef_single_error("INVALID_DATA", &err.message, err.status),
    };
    let metadata = plan.metadata;
    let Some(cookbook_name) = metadata.name.clone() else {
        return chef_single_error(
            "MISSING_DATA",
            "cookbook metadata is missing 'name'",
            StatusCode::BAD_REQUEST,
        );
    };
    let version = metadata.version.clone();
    let scope = chef_blob_scope(&cookbook_name, &version);

    let conflict_ctx = ctx.clone();
    let conflict_message = format!("cookbook version {cookbook_name} {version} already exists");
    let success_uri = chef_cookbook_url(&ctx.base_url, &ctx.repo.mount_path, &cookbook_name);

    let meta_for_store = metadata.clone();
    let size_bytes = plan.tarball.len() as i64;
    let asset_scope = scope.clone();
    let asset_name = cookbook_name.clone();
    let asset_version = version.clone();

    let input = PublishImmutableVersionBlobInput {
        package: NewPackageRef { name: cookbook_name.clone(), namespace: None },
        version: version.clone(),
        blob: StoreBlobWithRefInput {
            data: plan.tarball.clone(),
            media_type: Some(TARBALL_MEDIA_TYPE.to_string()),
            kind: CHEF_COOKBOOK_KIND.to_string(),
            scope: scope.clone(),
            asset: None,
        },
        kind: CHEF_COOKBOOK_KIND.to_string(),
        scope,
        metadata_fn: Arc::new(move |stored: &registry::StoredBlob| {
            build_chef_version_meta(&meta_for_store, &stored.digest, None).to_json()
        }),
        size_bytes,
        scan: ScanTag {
            name: Some(cookbook_name.clone()),
            version: Some(version.clone()),
            media_type: Some(TARBALL_MEDIA_TYPE.to_string()),
        },
        asset_fn: Some(Arc::new(move |_| {
            Some(AssetWriteInput {
                role: CHEF_COOKBOOK_KIND.to_string(),
                package: None,
                scope: Some(asset_scope.clone()),
                path: Some(format!("{asset_name}-{asset_version}.tar.gz")),
                media_type: Some(TARBALL_MEDIA_TYPE.to_string()),
                size_bytes: None,
                metadata: Some(json!({ "cookbook": asset_name, "version": asset_version })),
            })
        })),
        version_conflict: Some(Arc::new(move |pkg: &PackageRow| {
            let ctx = conflict_ctx.clone();
            let handle = PackageHandle::from(pkg);
            let version = version.clone();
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
            let uri = success_uri.clone();
            Box::pin(async move {
                let mut res = RegistryResponse::new(Body::from(
                    serde_json::to_vec(&json!({ "uri": uri })).unwrap_or_default(),
                ));
                *res.status_mut() = StatusCode::CREATED;
                res
            }) as ResponseFuture
        })),
        Some(Arc::new(move |_| {
            let message = conflict_message.clone();
            Box::pin(async move {
                chef_single_error("COOKBOOK_VERSION_EXISTS", &message, StatusCode::CONFLICT)
            }) as ResponseFuture
        })),
    )
    .await;
    match result {
        Ok(res) => res,
        Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
    }
}

// ---- proxy (chef-proxy.ts + chef-proxy-lifecycle.ts) -----------------------------

/// Coerce an untrusted upstream string into the stored-metadata bounds.
/// Over-long values are TRUNCATED (not dropped) so a mirrored version still
/// carries the field AND round-trips through the read schema.
fn clamp_field(value: &Value, max: usize) -> Option<String> {
    let s = value.as_str()?;
    if s.len() <= max {
        return Some(s.to_string());
    }
    // Truncate on a char boundary (TS slices UTF-16 code units).
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    Some(s[..end].to_string())
}

/// Keep only dependency entries whose name and constraint fit the stored caps.
fn clamp_dependencies(deps: &Map<String, Value>) -> ChefDependencies {
    let mut out = Map::new();
    for (dep, range) in deps {
        let Some(range) = range.as_str() else { continue };
        if is_valid_dependency_name(dep) && is_valid_dependency_constraint(range) {
            out.insert(dep.clone(), Value::String(range.to_string()));
        }
    }
    out
}

/// Keep the cookbook-level descriptive fields a real Supermarket listing
/// carries (`parseUpstreamCookbookMeta`; accepts `external_url` as a
/// `source_url` spelling).
fn parse_upstream_cookbook_meta(
    value: &Value,
) -> (Option<String>, Option<String>, Option<String>, Option<String>) {
    let maintainer = value.get("maintainer").and_then(|v| clamp_field(v, limits::MAINTAINER));
    let category = value.get("category").and_then(|v| clamp_field(v, limits::CATEGORY));
    let source_value = match value.get("source_url") {
        Some(v @ Value::String(_)) => v.clone(),
        _ => value.get("external_url").cloned().unwrap_or(Value::Null),
    };
    let source_url = clamp_field(&source_value, limits::URL);
    let issues_url = value.get("issues_url").and_then(|v| clamp_field(v, limits::URL));
    (maintainer, category, source_url, issues_url)
}

/// The shape of the upstream cookbook JSON we depend on.
struct ChefUpstreamCookbook {
    name: String,
    versions: Vec<String>,
    meta: UpstreamCookbookMeta,
}

#[derive(Default, Clone)]
struct UpstreamCookbookMeta {
    maintainer: Option<String>,
    category: Option<String>,
    source_url: Option<String>,
    issues_url: Option<String>,
}

/// Parse + validate the upstream cookbook listing (rejecting malformed docs).
fn parse_chef_upstream_cookbook(value: &Value) -> Option<ChefUpstreamCookbook> {
    let obj = value.as_object()?;
    let name = obj.get("name")?.as_str()?;
    if !is_valid_chef_cookbook_name(name) {
        return None;
    }
    let arr = obj.get("versions")?.as_array()?;
    let versions: Vec<String> = arr.iter().filter_map(Value::as_str).map(str::to_string).collect();
    let (maintainer, category, source_url, issues_url) = parse_upstream_cookbook_meta(value);
    Some(ChefUpstreamCookbook {
        name: name.to_string(),
        versions,
        meta: UpstreamCookbookMeta { maintainer, category, source_url, issues_url },
    })
}

/// The shape of an upstream version-detail JSON we depend on.
struct ChefUpstreamVersion {
    version: String,
    file: String,
    license: Option<String>,
    description: Option<String>,
    dependencies: Option<ChefDependencies>,
    /// Upstream release time, preserved so mirrored `published_at` stays faithful.
    published: Option<String>,
}

/// Parse + validate an upstream version-detail JSON.
fn parse_chef_upstream_version(value: &Value) -> Option<ChefUpstreamVersion> {
    let obj = value.as_object()?;
    let version = obj.get("version")?.as_str()?;
    if !is_valid_chef_version(version) {
        return None;
    }
    let file = obj.get("file")?.as_str()?;
    if file.is_empty() {
        return None;
    }
    let dependencies = match obj.get("dependencies") {
        Some(Value::Object(deps)) => Some(clamp_dependencies(deps)),
        Some(_) => return None,
        None => None,
    };
    // The published time must fit the read schema bounds (1..=64) or a mirrored
    // version would silently vanish from every surface; fall back to ingest time.
    let published = match obj.get("published_at").and_then(Value::as_str) {
        Some(p) if (1..=64).contains(&p.len()) => Some(p.to_string()),
        _ => None,
    };
    Some(ChefUpstreamVersion {
        version: version.to_string(),
        file: file.to_string(),
        license: obj.get("license").cloned().and_then(|v| clamp_field(&v, limits::LICENSE)),
        description: obj
            .get("description")
            .cloned()
            .and_then(|v| clamp_field(&v, limits::DESCRIPTION)),
        dependencies,
        published,
    })
}

/// True when `url` resolves onto the configured upstream host (no off-host
/// fetches).
fn is_chef_url_on_upstream_host(url: &str, upstream_host: &str) -> bool {
    url_host(url).as_deref() == Some(upstream_host)
}

/// Host of a URL (host includes port), or `None`. Hand-rolled because this
/// crate carries no URL-parser dependency.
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

/// Build the upstream `GET /api/v1/cookbooks/:name` URL.
fn chef_upstream_cookbook_url(upstream_base: &str, name: &str) -> String {
    format!("{}/api/v1/cookbooks/{name}", upstream_base.trim_end_matches('/'))
}

async fn fetch_json(
    client: &hooti_core::SafeClient,
    url: &str,
    upstream_host: &str,
    ctx: &RequestCtx,
) -> Option<Value> {
    if !is_chef_url_on_upstream_host(url, upstream_host) {
        return None;
    }
    let response = hooti_core::safe_fetch(
        client,
        url,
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
    // Buffered-then-checked instead of streamed (documented deviation).
    let bytes = response.bytes().await.ok()?;
    if bytes.len() > PROXY_MAX_JSON_BYTES {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

async fn fetch_tarball(
    client: &hooti_core::SafeClient,
    url: &str,
    upstream_host: &str,
    ctx: &RequestCtx,
    max_bytes: u64,
) -> Option<Bytes> {
    if !is_chef_url_on_upstream_host(url, upstream_host) {
        return None;
    }
    let response = hooti_core::safe_fetch(
        client,
        url,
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
    if bytes.is_empty() || bytes.len() as u64 > max_bytes {
        return None;
    }
    Some(bytes)
}

/// Pull-through: mirror a bounded prefix of an upstream Supermarket cookbook
/// into this proxy repo's CAS. `true` when at least the cookbook listing was
/// fetched and the package row exists so local reads succeed.
#[expect(
    clippy::too_many_lines,
    reason = "linear mirror transaction keeps fetch and persistence ordering auditable"
)]
async fn handle_chef_proxy_ingest(
    cookbook_name: &str,
    upstream_base: &str,
    ctx: &RequestCtx,
) -> bool {
    let Some(upstream_host) = url_host(upstream_base) else {
        return false;
    };
    let Some(client) = crate::formats::systems::support::safe_client() else { return false };

    let cookbook = fetch_json(
        client,
        &chef_upstream_cookbook_url(upstream_base, cookbook_name),
        &upstream_host,
        ctx,
    )
    .await;
    let parsed = match cookbook.as_ref().and_then(parse_chef_upstream_cookbook) {
        Some(parsed) if parsed.name == cookbook_name => parsed,
        _ => return false,
    };

    let mut pkg = ctx
        .data
        .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, cookbook_name)
        .await
        .ok()
        .flatten();
    let existing_versions: std::collections::HashSet<String> = match &pkg {
        Some(row) => ctx
            .data
            .list_live_versions(&PackageHandle::from(row), ListVersionsOpts::default())
            .await
            .map(|rows| rows.into_iter().map(|row| row.version).collect())
            .unwrap_or_default(),
        None => Default::default(),
    };

    let mut mirrored_versions = 0usize;
    let mut remaining_tarball_bytes =
        ctx.limits.max_upload_bytes.min(MAX_PROXY_REFRESH_TARBALL_BYTES);
    for version_url in parsed.versions.iter().take(MAX_PROXY_REFRESH_VERSION_DETAILS) {
        if mirrored_versions >= MAX_PROXY_REFRESH_NEW_VERSIONS || remaining_tarball_bytes == 0 {
            break;
        }
        if !is_chef_url_on_upstream_host(version_url, &upstream_host) {
            continue;
        }
        // Same-host version/tarball fetches reuse the upstream base's credentials
        // (safe_fetch lifts URL userinfo into Basic auth on the origin).
        let detail = fetch_json(client, version_url, &upstream_host, ctx)
            .await
            .as_ref()
            .and_then(parse_chef_upstream_version);
        let Some(detail) = detail else { continue };
        if existing_versions.contains(&detail.version) {
            continue;
        }
        let Some(tarball) =
            fetch_tarball(client, &detail.file, &upstream_host, ctx, remaining_tarball_bytes).await
        else {
            continue;
        };

        let target_pkg = match &pkg {
            Some(row) => PackageHandle::from(row),
            None => {
                let created = match ctx
                    .data
                    .find_or_create_package(&registry::FindOrCreatePackageInput {
                        name: cookbook_name.to_string(),
                        namespace: None,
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
        let scope = chef_blob_scope(cookbook_name, &detail.version);
        // Storage hashes with sha256, so the locally computed digest is exactly
        // the digest the stored blob ref resolves against in the download route.
        let digest = compute_digest(&tarball).as_str().to_string();
        let meta = build_chef_version_meta(
            &ChefPublishMetadata {
                version: detail.version.clone(),
                name: None,
                category: parsed.meta.category.clone(),
                description: detail.description.clone(),
                maintainer: parsed.meta.maintainer.clone(),
                license: detail.license.clone(),
                source_url: parsed.meta.source_url.clone(),
                issues_url: parsed.meta.issues_url.clone(),
                dependencies: detail.dependencies.clone(),
            },
            &digest,
            detail.published.as_deref(),
        );
        let outcome = match ctx
            .data
            .upsert_package_version_with_blob_ref(registry::UpsertVersionBlobInput {
                package: target_pkg,
                version: detail.version.clone(),
                metadata: meta.to_json(),
                size_bytes: tarball.len() as i64,
                scan: Some(ScanTag {
                    name: Some(cookbook_name.to_string()),
                    version: Some(detail.version.clone()),
                    media_type: Some(TARBALL_MEDIA_TYPE.to_string()),
                }),
                blob: registry::VersionBlobInput {
                    data: tarball.clone(),
                    media_type: Some(TARBALL_MEDIA_TYPE.to_string()),
                    kind: CHEF_COOKBOOK_KIND.to_string(),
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
        if outcome.stored.digest != digest {
            tracing::warn!("stored chef tarball digest mismatch");
            return false;
        }
        mirrored_versions += 1;
        remaining_tarball_bytes -= tarball.len() as u64;
    }

    pkg.is_some()
}

// ---- plugin --------------------------------------------------------------------

/// The Chef Supermarket adapter.
#[derive(Debug)]
pub struct ChefAdapter;

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    id: "chef",
    display_name: "Chef Supermarket",
    mount_segment: "chef",
    aliases: &["supermarket"],
    capabilities: Capabilities::from_overrides(false, false, true, true),
    accepts_registry_bearer_token: false,
    api_key_headers: &[],
    error_response_kind: ErrorResponseKind::SingleError,
    compressible_content_types: &[JSON_CONTENT_TYPE],
};

/// A live cookbook version paired with its already-validated metadata.
struct ChefStoredVersion {
    version: String,
    metadata: ChefVersionMeta,
    size_bytes: i64,
}

/// All live versions of a cookbook, paired with parsed metadata (unlisted rows
/// kept — Chef has no OData listing concept; call sites sort).
async fn stored_versions(
    ctx: &RequestCtx,
    pkg: &PackageHandle,
) -> Result<Vec<ChefStoredVersion>, RegistryError> {
    let rows = ctx.data.list_live_versions(pkg, ListVersionsOpts::default()).await?;
    Ok(rows
        .iter()
        .filter_map(|row| {
            parse_chef_version_meta(&row.metadata).map(|metadata| ChefStoredVersion {
                version: row.version.clone(),
                metadata,
                size_bytes: row.size_bytes,
            })
        })
        .collect())
}

fn require_cookbook_name(name_raw: &str) -> Result<&str, RegistryError> {
    if is_valid_chef_cookbook_name(name_raw) {
        Ok(name_raw)
    } else {
        Err(RegistryError::new(
            StatusCode::BAD_REQUEST,
            hooti_core::errors::RegistryErrorCode::NameInvalid,
            "invalid Chef cookbook name",
        ))
    }
}

fn require_cookbook_version(version_raw: &str) -> Result<String, RegistryError> {
    if is_valid_chef_version(version_raw) {
        Ok(version_raw.to_string())
    } else {
        Err(RegistryError::new(
            StatusCode::BAD_REQUEST,
            hooti_core::errors::RegistryErrorCode::ManifestInvalid,
            "invalid Chef cookbook version",
        ))
    }
}

fn chef_dependency_graph(metadata: &Value) -> Vec<(String, String)> {
    parse_chef_version_meta(metadata)
        .and_then(|meta| meta.dependencies)
        .map(|deps| {
            deps.into_iter()
                .filter_map(|(name, range)| range.as_str().map(|r| (name, r.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

/// Sorted cookbook names (codepoint order so ETags are byte-stable).
async fn sorted_cookbook_names(ctx: &RequestCtx) -> Result<Vec<String>, RegistryError> {
    let names = ctx.data.list_package_names(&ctx.repo.id, None, None, 0).await?;
    let mut out: Vec<String> = names.into_iter().map(|p| p.name).collect();
    out.sort();
    Ok(out)
}

impl ChefAdapter {
    /// `GET /universe` (+ `/api/v1/universe`) — the dependency-resolution
    /// document over all live cookbooks.
    async fn universe(
        &self,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let names = sorted_cookbook_names(ctx).await?;
        let mut universe = Map::new();
        for name in names {
            let Some(pkg) =
                ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &name).await?
            else {
                continue;
            };
            let mut versions = stored_versions(ctx, &PackageHandle::from(&pkg)).await?;
            if versions.is_empty() {
                continue;
            }
            // Sort each cookbook's versions newest-first so the serialized key
            // order (body + ETag) is deterministic regardless of DB row order.
            versions.sort_by(|a, b| compare_chef_versions_desc(&a.version, &b.version));
            let mut entries = Map::new();
            for version in &versions {
                entries.insert(
                    version.version.clone(),
                    build_chef_universe_entry(
                        &ctx.base_url,
                        &ctx.repo.mount_path,
                        &name,
                        &version.version,
                        &version.metadata,
                    ),
                );
            }
            universe.insert(name, Value::Object(entries));
        }
        Ok(json_response_with_etag(req_headers, &Value::Object(universe)))
    }

    /// One list/search row per cookbook from its newest live version, ordered
    /// alphabetically by cookbook name for a deterministic body + ETag.
    async fn list_items(&self, ctx: &RequestCtx) -> Result<Vec<Value>, RegistryError> {
        let names = sorted_cookbook_names(ctx).await?;
        let mut items = Vec::new();
        for name in names {
            let Some(latest) = self.latest_version(ctx, &name).await? else { continue };
            items.push(build_chef_cookbook_list_item(
                &ctx.base_url,
                &ctx.repo.mount_path,
                &name,
                &latest.metadata,
            ));
        }
        Ok(items)
    }

    /// Window `items` by `start`/`items` and render the `{start,total,items}`
    /// envelope.
    fn paginated_list_response(
        &self,
        req_headers: &HeaderMap,
        query: Option<&str>,
        items: Vec<Value>,
    ) -> RegistryResponse {
        let start = clamp_non_negative_int(query_param(query, "start").as_deref(), 0);
        // Supermarket defaults to 10 results per page; cap the window.
        let size = clamp_positive_int(query_param(query, "items").as_deref(), 10, 100);
        let total = items.len() as i64;
        let window: Vec<Value> =
            items.into_iter().skip(start.max(0) as usize).take(size as usize).collect();
        let body = json!({ "start": start, "total": total, "items": window });
        json_response_with_etag(req_headers, &body)
    }

    /// The newest live version of a cookbook, or `None`.
    async fn latest_version(
        &self,
        ctx: &RequestCtx,
        name: &str,
    ) -> Result<Option<ChefStoredVersion>, RegistryError> {
        let Some(pkg) = ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, name).await?
        else {
            return Ok(None);
        };
        let mut versions = stored_versions(ctx, &PackageHandle::from(&pkg)).await?;
        versions.sort_by(|a, b| compare_chef_versions_desc(&a.version, &b.version));
        Ok(versions.into_iter().next())
    }

    /// A live cookbook version paired with its metadata, or `None`.
    async fn find_version(
        &self,
        ctx: &RequestCtx,
        name: &str,
        version: &str,
    ) -> Result<Option<ChefStoredVersion>, RegistryError> {
        let Some(pkg) = ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, name).await?
        else {
            return Ok(None);
        };
        let row = ctx.data.find_live_version(&PackageHandle::from(&pkg), version).await?;
        Ok(row.and_then(|row| {
            parse_chef_version_meta(&row.metadata).map(|metadata| ChefStoredVersion {
                version: version.to_string(),
                metadata,
                size_bytes: row.size_bytes,
            })
        }))
    }

    /// Resolve a `:version` segment; Supermarket accepts the literal `latest`.
    async fn resolve_version(
        &self,
        ctx: &RequestCtx,
        name: &str,
        version_raw: &str,
    ) -> Result<Option<ChefStoredVersion>, RegistryError> {
        if version_raw == "latest" {
            return self.latest_version(ctx, name).await;
        }
        let version = require_cookbook_version(&chef_version_from_segment(version_raw))?;
        self.find_version(ctx, name, &version).await
    }

    /// `GET /api/v1/cookbooks/:name` — the cookbook JSON (versions as URLs).
    async fn cookbook(
        &self,
        name_raw: &str,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let name = require_cookbook_name(name_raw)?;
        let Some(doc) = self.cookbook_document(ctx, name).await? else {
            return Err(Errors::not_found(None));
        };
        Ok(json_response_with_etag(req_headers, &doc))
    }

    /// Cookbook JSON document, or `None` when absent/liveless.
    async fn cookbook_document(
        &self,
        ctx: &RequestCtx,
        name: &str,
    ) -> Result<Option<Value>, RegistryError> {
        let Some(pkg) = ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, name).await?
        else {
            return Ok(None);
        };
        let versions = stored_versions(ctx, &PackageHandle::from(&pkg)).await?;
        Ok(build_chef_cookbook(&ctx.base_url, &ctx.repo.mount_path, name, &versions))
    }

    /// `GET /api/v1/cookbooks/:name/versions/:version[/download]` shared
    /// resolution.
    async fn resolved(
        &self,
        ctx: &RequestCtx,
        name_raw: &str,
        version_raw: &str,
    ) -> Result<ChefStoredVersion, RegistryError> {
        let name = require_cookbook_name(name_raw)?;
        self.resolve_version(ctx, name, version_raw).await?.ok_or_else(|| Errors::not_found(None))
    }

    /// `GET /api/v1/cookbooks/:name/versions/:version` rendered response.
    async fn cookbook_version_response(
        &self,
        ctx: &RequestCtx,
        name_raw: &str,
        version_raw: &str,
        req_headers: &HeaderMap,
    ) -> Result<RegistryResponse, RegistryError> {
        let name = require_cookbook_name(name_raw)?;
        let stored = self.resolved(ctx, name_raw, version_raw).await?;
        Ok(json_response_with_etag(
            req_headers,
            &build_chef_cookbook_version(&ctx.base_url, &ctx.repo.mount_path, name, &stored),
        ))
    }

    /// `GET /api/v1/cookbooks/:name/versions/:version/download` tarball.
    async fn download_response(
        &self,
        ctx: &RequestCtx,
        name_raw: &str,
        version_raw: &str,
    ) -> Result<RegistryResponse, RegistryError> {
        let name = require_cookbook_name(name_raw)?;
        let stored = self.resolved(ctx, name_raw, version_raw).await?;
        serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest: stored.metadata.tarball_digest.clone(),
                kind: CHEF_COOKBOOK_KIND.to_string(),
                scope: chef_blob_scope(name, &stored.version),
                content_type: TARBALL_MEDIA_TYPE.to_string(),
                download_filename: None,
                extra_headers: vec![],
                blocked: Some(blocked_by_scan_policy()),
                req_headers: None,
                etag: None,
                missing: None,
            },
        )
        .await
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for ChefAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        // Literals precede the `:name` catch-alls so they cannot be shadowed.
        vec![
            RouteEntry::new(http::Method::GET, "/universe", "universe"),
            RouteEntry::new(http::Method::GET, "/api/v1/universe", "universeV1"),
            RouteEntry::with_flags(
                http::Method::GET,
                "/api/v1/search",
                "search",
                RouteFlags { searchable: true, ..RouteFlags::none() },
            ),
            RouteEntry::new(http::Method::POST, "/api/v1/cookbooks", "publish"),
            RouteEntry::new(http::Method::GET, "/api/v1/cookbooks", "cookbookIndex"),
            RouteEntry::new(
                http::Method::GET,
                "/api/v1/cookbooks/:name/versions/:version/download",
                "download",
            ),
            RouteEntry::new(
                http::Method::GET,
                "/api/v1/cookbooks/:name/versions/:version",
                "cookbookVersion",
            ),
            RouteEntry::with_flags(
                http::Method::GET,
                "/api/v1/cookbooks/:name",
                "cookbook",
                RouteFlags {
                    proxy_refresh_trigger: true,
                    package_param: Some("name"),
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
        // Direct resolution of the TS `byParams([artifactRule(version),
        // packageRule(name)])` chain. The TS version normalize guard only
        // scopes the download handler, so the artifact rule is registered
        // exclusively on that route; every other route falls through to the
        // package rule (or an action-only permission when neither param fits).
        let mut rules = Vec::new();
        if m.entry.handler_id == "download" {
            rules.push(artifact_rule(ArtifactRuleOptions {
                param: "version",
                base: ArtifactParamOptions {
                    artifact_ref: Some(Arc::new(|value: &str, input: &PermissionInput| {
                        let name = input.param("name")?;
                        if !is_valid_chef_cookbook_name(name) {
                            return None;
                        }
                        let normalized = chef_version_from_segment(value);
                        let version = if is_valid_chef_version(&normalized) {
                            normalized
                        } else {
                            value.to_string()
                        };
                        Some(chef_blob_scope(name, &version))
                    })),
                    package_name: Some(Arc::new(|input: &PermissionInput| {
                        input.param("name").map(str::to_string)
                    })),
                    ..Default::default()
                },
            }));
        }
        rules.push(package_rule(PackageRuleOptions {
            param: "name",
            base: PackageParamOptions {
                normalize: Some(Arc::new(|value: &str, _: &PermissionInput| {
                    is_valid_chef_cookbook_name(value).then(|| value.to_string())
                })),
                ..Default::default()
            },
        }));
        Ok(by_params(rules).resolve_action(method, m))
    }

    fn auth_challenge(&self, _perm: &Permission, _ctx: &RequestCtx) -> Option<AuthChallenge> {
        // TS `.basicAuth()`.
        Some(basic_auth_challenge())
    }

    async fn handle(
        &self,
        m: RouteMatch,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let handler_id = m.entry.handler_id;
        let req_headers = req.headers().clone();
        let result: Result<RegistryResponse, RegistryError> = match handler_id {
            "universe" | "universeV1" => self.universe(&req_headers, &ctx).await,
            "search" => {
                let items = match self.list_items(&ctx).await {
                    Ok(items) => items,
                    Err(err) => {
                        return registry_error_to_module_response(
                            ErrorResponseKind::SingleError,
                            &err,
                        );
                    }
                };
                let term = query_param(req.uri().query(), "q")
                    .map(|q| q.trim().to_lowercase())
                    .unwrap_or_default();
                let matched: Vec<Value> = items
                    .into_iter()
                    .filter(|item| {
                        term.is_empty()
                            || item["cookbook_name"]
                                .as_str()
                                .unwrap_or_default()
                                .to_lowercase()
                                .contains(&term)
                    })
                    .collect();
                Ok(self.paginated_list_response(&req_headers, req.uri().query(), matched))
            }
            "cookbookIndex" => {
                let items = match self.list_items(&ctx).await {
                    Ok(items) => items,
                    Err(err) => {
                        return registry_error_to_module_response(
                            ErrorResponseKind::SingleError,
                            &err,
                        );
                    }
                };
                Ok(self.paginated_list_response(&req_headers, req.uri().query(), items))
            }
            "publish" => {
                let content_type = req
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let (_, body) = req.into_parts();
                return match axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await
                {
                    Ok(bytes) => handle_chef_publish(content_type.as_deref(), bytes, &ctx).await,
                    Err(_) => chef_single_error(
                        "INVALID_DATA",
                        "payload too large",
                        StatusCode::PAYLOAD_TOO_LARGE,
                    ),
                };
            }
            "cookbook" => {
                self.cookbook(m.param("name").unwrap_or_default(), &req_headers, &ctx).await
            }
            "cookbookVersion" => {
                self.cookbook_version_response(
                    &ctx,
                    m.param("name").unwrap_or_default(),
                    m.param("version").unwrap_or_default(),
                    &req_headers,
                )
                .await
            }
            "download" => {
                self.download_response(
                    &ctx,
                    m.param("name").unwrap_or_default(),
                    m.param("version").unwrap_or_default(),
                )
                .await
            }
            other => {
                tracing::warn!(handler = other, "chef: unknown handler");
                Err(Errors::not_found(None))
            }
        };
        match result {
            Ok(res) => res,
            Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
        }
    }

    async fn generate_metadata(&self, pkg: &str, ctx: &RequestCtx) -> Option<RegistryMetadata> {
        let name = require_cookbook_name(pkg).ok()?;
        let doc = self.cookbook_document(ctx, name).await.ok()??;
        Some(RegistryMetadata {
            content_type: JSON_CONTENT_TYPE.to_string(),
            body: MetadataBody::Text(serde_json::to_string(&doc).unwrap_or_else(|_| "{}".into())),
            headers: vec![],
        })
    }

    async fn merge_metadata(
        &self,
        parts: Vec<RegistryMetadata>,
        _ctx: &RequestCtx,
    ) -> Option<RegistryMetadata> {
        let bodies: Vec<MetadataBody> = parts.into_iter().map(|p| p.body).collect();
        let merged = merge_chef_cookbooks(&bodies);
        Some(RegistryMetadata {
            content_type: JSON_CONTENT_TYPE.to_string(),
            body: MetadataBody::Text(
                serde_json::to_string(&merged).unwrap_or_else(|_| "{}".into()),
            ),
            headers: vec![],
        })
    }

    async fn proxy_ingest(&self, name: &str, upstream_base: &str, ctx: &RequestCtx) -> bool {
        if !is_valid_chef_cookbook_name(name) {
            return false;
        }
        handle_chef_proxy_ingest(name, upstream_base, ctx).await
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            default_osv_ecosystem: None,
            dependency_graph: Some(Arc::new(|input: &DependencyScanInput| DependencyScanResult {
                deps: chef_dependency_graph(&input.metadata),
                osv_ecosystem: None,
                purl_type: Some("chef"),
            })),
            referenced_digests: Some(Arc::new(|metadata: &Value| {
                metadata
                    .get("tarballDigest")
                    .and_then(Value::as_str)
                    .map(|d| vec![d.to_string()])
                    .unwrap_or_default()
            })),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    // -- validation -------------------------------------------------------------

    #[test]
    fn cookbook_names_allow_lowercase_digits_underscore_dash_only() {
        assert!(is_valid_chef_cookbook_name("nginx"));
        assert!(is_valid_chef_cookbook_name("my_cookbook-2"));
        assert!(!is_valid_chef_cookbook_name("Nginx"));
        assert!(!is_valid_chef_cookbook_name("with space"));
        assert!(!is_valid_chef_cookbook_name("a/b"));
        assert!(!is_valid_chef_cookbook_name(""));
    }

    #[test]
    fn versions_are_numeric_dotted_tuples() {
        assert!(is_valid_chef_version("1"));
        assert!(is_valid_chef_version("1.2"));
        assert!(is_valid_chef_version("1.2.3"));
        assert!(!is_valid_chef_version("1.2.3.4"));
        assert!(!is_valid_chef_version("1.2.3-beta"));
        assert!(!is_valid_chef_version("v1"));
        assert!(!is_valid_chef_version(""));
    }

    #[test]
    fn version_meta_round_trips_and_rejects_unknown_keys() {
        let meta = ChefVersionMeta {
            version: "1.2.3".into(),
            description: Some("Installs nginx".into()),
            maintainer: Some("acme".into()),
            license: Some("Apache-2.0".into()),
            source_url: None,
            issues_url: None,
            category: None,
            dependencies: Some(
                serde_json::from_str(r#"{"apt":">= 2.0.0","Acme::Web":"~> 1.0"}"#).unwrap(),
            ),
            tarball_digest: format!("sha256:{}", "a".repeat(64)),
            published: "2026-01-01T00:00:00.000Z".into(),
        };
        let parsed = parse_chef_version_meta(&meta.to_json()).expect("round-trips");
        assert_eq!(parsed, meta);
        // Permissive dependency keys survive the round trip.
        assert!(parsed.dependencies.unwrap().contains_key("Acme::Web"));

        let mut extra = meta.to_json();
        extra["surprise"] = json!(1);
        assert!(parse_chef_version_meta(&extra).is_none());

        let bad_version = json!({
            "version": "nope",
            "tarballDigest": format!("sha256:{}", "a".repeat(64)),
            "published": "t",
        });
        assert!(parse_chef_version_meta(&bad_version).is_none());

        // Over-long dependency values reject the whole record.
        let long_range = "x".repeat(limits::DEPENDENCY_CONSTRAINT + 1);
        let bad_dep = json!({
            "version": "1.0.0",
            "tarballDigest": format!("sha256:{}", "a".repeat(64)),
            "published": "t",
            "dependencies": { "apt": long_range },
        });
        assert!(parse_chef_version_meta(&bad_dep).is_none());
    }

    #[test]
    fn publish_metadata_rejects_an_invalid_version_but_keeps_permissive_dep_keys() {
        assert!(parse_chef_publish_metadata(&json!({ "version": "nope" })).is_none());
        let parsed = parse_chef_publish_metadata(&json!({
            "name": "nginx",
            "version": "1.2.3",
            "dependencies": { "Acme::Web": "~> 1.0", "apt": ">= 2.0.0" },
        }))
        .expect("parses");
        let meta = build_chef_version_meta(&parsed, &format!("sha256:{}", "b".repeat(64)), None);
        assert_eq!(meta.version, "1.2.3");
        assert!((1..=64).contains(&meta.published.len()));
        assert!(parse_chef_version_meta(&meta.to_json()).is_some());
    }

    // -- metadata documents -------------------------------------------------------

    #[test]
    fn version_segments_use_underscores_and_back() {
        assert_eq!(chef_version_segment("1.2.3"), "1_2_3");
        assert_eq!(chef_version_from_segment("1_2_3"), "1.2.3");
        assert_eq!(
            chef_version_url("https://reg.test", "acme/chef", "nginx", "1.2.3"),
            "https://reg.test/acme/chef/api/v1/cookbooks/nginx/versions/1_2_3"
        );
        assert_eq!(
            chef_download_url("https://reg.test", "acme/chef", "nginx", "1.2.3"),
            "https://reg.test/acme/chef/api/v1/cookbooks/nginx/versions/1_2_3/download"
        );
        assert_eq!(
            chef_api_root("https://reg.test", "acme/chef"),
            "https://reg.test/acme/chef/api/v1"
        );
    }

    #[test]
    fn compare_orders_numerically_newest_first() {
        use std::cmp::Ordering::*;
        // Mirrors the numeric `pb - pa` comparator: Less keeps `a` first
        // (newest-first), Greater moves `a` after `b`.
        assert_eq!(compare_chef_versions_desc("2.0.0", "1.9.9"), Less);
        assert_eq!(compare_chef_versions_desc("1.2", "1.10"), Greater);
        assert_eq!(compare_chef_versions_desc("1.2.3", "1.2.3"), Equal);
        assert_eq!(compare_chef_versions_desc("1.2", "1.2.0"), Equal);
    }

    #[test]
    fn builds_a_cookbook_listing_newest_first_with_chronology_span() {
        let mk = |version: &str, published: &str| ChefStoredVersion {
            version: version.to_string(),
            metadata: ChefVersionMeta {
                version: version.to_string(),
                description: None,
                maintainer: Some("acme".into()),
                license: None,
                source_url: None,
                issues_url: None,
                category: Some("Web".into()),
                dependencies: None,
                tarball_digest: format!("sha256:{}", "a".repeat(64)),
                published: published.to_string(),
            },
            size_bytes: 7,
        };
        let versions =
            vec![mk("1.0.0", "2026-01-01T00:00:00Z"), mk("2.0.0", "2026-03-01T00:00:00Z")];
        let doc = build_chef_cookbook("https://reg.test", "chef", "nginx", &versions).unwrap();
        assert_eq!(
            doc["latest_version"],
            "https://reg.test/chef/api/v1/cookbooks/nginx/versions/2_0_0"
        );
        assert_eq!(doc["created_at"], "2026-01-01T00:00:00Z");
        assert_eq!(doc["updated_at"], "2026-03-01T00:00:00Z");
        assert_eq!(doc["category"], "Web");
        let urls: Vec<&str> =
            doc["versions"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        assert_eq!(
            urls,
            [
                "https://reg.test/chef/api/v1/cookbooks/nginx/versions/2_0_0",
                "https://reg.test/chef/api/v1/cookbooks/nginx/versions/1_0_0"
            ]
        );
        assert!(build_chef_cookbook("https://reg.test", "chef", "nginx", &[]).is_none());
    }

    // -- pagination clamps -----------------------------------------------------------

    #[test]
    fn clamps_follow_number_semantics() {
        assert_eq!(clamp_non_negative_int(Some("5"), 0), 5);
        assert_eq!(clamp_non_negative_int(Some("-1"), 0), 0);
        assert_eq!(clamp_non_negative_int(Some("abc"), 7), 7);
        assert_eq!(clamp_non_negative_int(Some("2.5"), 7), 7);
        assert_eq!(clamp_positive_int(Some("50"), 10, 100), 50);
        assert_eq!(clamp_positive_int(Some("500"), 10, 100), 100);
        assert_eq!(clamp_positive_int(Some("0"), 10, 100), 10);
        assert_eq!(clamp_positive_int(None, 10, 100), 10);
    }

    // -- merge -----------------------------------------------------------------------

    #[test]
    fn merge_unions_version_urls_and_sorts_newest_first() {
        let url = |v: &str| format!("/r/api/v1/cookbooks/nginx/versions/{v}");
        let part = |urls: &[String]| {
            MetadataBody::Text(json!({ "name": "nginx", "versions": urls }).to_string())
        };
        let merged = merge_chef_cookbooks(&[
            part(&[url("1_0_0"), url("2_0_0")]),
            MetadataBody::Text("not json".into()),
            part(&[url("1_5_0"), url("2_0_0")]),
        ]);
        assert_eq!(merged["versions"], json!([url("2_0_0"), url("1_5_0"), url("1_0_0")]));
        assert_eq!(merged["name"], "nginx");

        // Unparseable trailing segments keep original relative order, last.
        let merged = merge_chef_cookbooks(&[part(&[url("1_0_0"), "/x/latest".to_string()])]);
        assert_eq!(merged["versions"], json!([url("1_0_0"), "/x/latest"]));
    }

    fn multipart_body(fields: &[(&str, &[u8])]) -> Bytes {
        let boundary = "xyz";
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
    fn parses_the_tarball_and_cookbook_parts() {
        let body = multipart_body(&[
            ("cookbook", br#"{"name":"nginx","version":"1.2.3"}"#),
            ("tarball", b"gz-bytes"),
        ]);
        let plan =
            parse_chef_publish_request("multipart/form-data; boundary=xyz", &body).expect("plan");
        assert_eq!(plan.metadata.name.as_deref(), Some("nginx"));
        assert_eq!(plan.tarball, Bytes::from_static(b"gz-bytes"));
    }

    #[test]
    fn publish_parse_errors_match_the_ts_messages() {
        let err = parse_chef_publish_request("application/json", &Bytes::new()).unwrap_err();
        assert_eq!(err.message, "expected multipart/form-data body");

        let body = multipart_body(&[("tarball", b"gz")]);
        let err =
            parse_chef_publish_request("multipart/form-data; boundary=xyz", &body).unwrap_err();
        assert_eq!(err.message, "missing 'cookbook' part");

        let body = multipart_body(&[("cookbook", br#"{}"#)]);
        let err =
            parse_chef_publish_request("multipart/form-data; boundary=xyz", &body).unwrap_err();
        assert_eq!(err.message, "missing 'tarball' part");

        let body = multipart_body(&[("cookbook", br#"{}"#), ("tarball", b"")]);
        let err =
            parse_chef_publish_request("multipart/form-data; boundary=xyz", &body).unwrap_err();
        assert_eq!(err.message, "cookbook tarball is empty");

        let body = multipart_body(&[("cookbook", b"not-json"), ("tarball", b"g")]);
        let err =
            parse_chef_publish_request("multipart/form-data; boundary=xyz", &body).unwrap_err();
        assert_eq!(err.message, "'cookbook' part is not valid JSON");

        let body = multipart_body(&[("cookbook", br#"{"version":"nope"}"#), ("tarball", b"g")]);
        let err =
            parse_chef_publish_request("multipart/form-data; boundary=xyz", &body).unwrap_err();
        assert_eq!(err.message, "invalid cookbook metadata");
    }

    // -- proxy parsing ---------------------------------------------------------------

    #[test]
    fn upstream_cookbook_parsing_validates_and_clamps() {
        let doc = json!({
            "name": "nginx",
            "versions": ["https://up.example/api/v1/cookbooks/nginx/versions/1_2_3", 42],
            "maintainer": "x".repeat(600),
            "category": "Web",
            "external_url": "https://github.com/acme/nginx",
        });
        let parsed = parse_chef_upstream_cookbook(&doc).expect("parses");
        assert_eq!(parsed.name, "nginx");
        assert_eq!(parsed.versions.len(), 1);
        assert_eq!(parsed.meta.maintainer.as_ref().unwrap().len(), limits::MAINTAINER);
        assert_eq!(parsed.meta.source_url.as_deref(), Some("https://github.com/acme/nginx"));

        assert!(
            parse_chef_upstream_cookbook(&json!({ "name": "Bad Name", "versions": [] })).is_none()
        );
        assert!(parse_chef_upstream_cookbook(&json!({ "name": "nginx" })).is_none());
    }

    #[test]
    fn upstream_version_parsing_validates_and_preserves_published_time() {
        let doc = json!({
            "version": "1.2.3",
            "file": "https://up.example/x.tgz",
            "description": "d".repeat(5000),
            "license": "Apache-2.0",
            "dependencies": { "apt": ">= 2.0.0", "bad": "" },
            "published_at": "2026-02-02T00:00:00Z",
        });
        let parsed = parse_chef_upstream_version(&doc).expect("parses");
        assert_eq!(parsed.published.as_deref(), Some("2026-02-02T00:00:00Z"));
        assert_eq!(parsed.description.as_ref().unwrap().len(), limits::DESCRIPTION);
        let deps = parsed.dependencies.unwrap();
        assert!(deps.contains_key("apt"));
        // An empty constraint drops the entry instead of rejecting the version.
        assert!(!deps.contains_key("bad"));

        assert!(parse_chef_upstream_version(&json!({ "version": "x", "file": "f" })).is_none());
        assert!(parse_chef_upstream_version(&json!({ "version": "1.0", "file": "" })).is_none());
        // Out-of-bounds published_at falls back to None (local ingest time).
        let parsed = parse_chef_upstream_version(&json!({
            "version": "1.0",
            "file": "f",
            "published_at": "z".repeat(65),
        }))
        .unwrap();
        assert!(parsed.published.is_none());
    }

    #[test]
    fn upstream_host_checks_gate_off_host_urls() {
        assert!(is_chef_url_on_upstream_host("https://up.example/a", "up.example"));
        assert!(!is_chef_url_on_upstream_host("https://evil.example/a", "up.example"));
        assert_eq!(
            chef_upstream_cookbook_url("https://up.example/", "nginx"),
            "https://up.example/api/v1/cookbooks/nginx"
        );
    }
}
