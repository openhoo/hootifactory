//! Hackage (Haskell) repository adapter — port of
//! `packages/registry-hackage/src`. Serves the package index tarball
//! (`01-index.tar.gz` secure / `01-index.tar` uncompressed / `00-index.tar.gz`
//! legacy), per-package version lists, per-version summaries,
//! preferred-versions, and the sdist tarball / `.cabal` downloads. Publish is
//! `POST /upload`, `POST /packages/`, or `PUT /package/<name>-<version>`; the
//! accepted `.cabal` fields are parsed from the uploaded sdist and persisted.

use std::collections::HashMap;
use std::future::Future;
use std::io::Read as _;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use flate2::read::MultiGzDecoder;
use http::{StatusCode, header};
use regex::Regex;
use serde_json::{Value, json};

use hooti_core::digest::{SHA256_PREFIX, is_valid_digest};
use hooti_core::errors::{RegistryError, RegistryErrorCode};
use registry::{
    AssetWriteInput, AuthChallenge, DataError, ErrorEnvelope, ErrorResponseKind, ListVersionsOpts,
    ModuleDescriptor, NewPackageRef, PackageHandle, PackageRow, Permission,
    PublishImmutableVersionBlobInput, RegistryPlugin, RegistryRequest, RegistryResponse,
    RequestCtx, RouteEntry, RouteMatch, ScanProvider, ScanTag, ServeRegistryBlobOptions,
    StoreBlobWithRefInput, artifact_permission, basic_auth_challenge, bytes_etag,
    bytes_response_with_etag, json_response_with_etag_and, package_permission,
    publish_immutable_version_blob_response, read_write_permission,
    registry_error_response_for_kind, registry_error_to_module_response, serve_registry_blob,
    text_response_with_etag,
};

/// Blob/asset kind for stored Hackage sdists (TS literal `"hackage_sdist"`).
pub const HACKAGE_SDIST_KIND: &str = "hackage_sdist";
const SDIST_MEDIA_TYPE: &str = "application/gzip";
/// Publish cap (`MAX_SDIST_BYTES`): 256 MiB per sdist.
pub const MAX_SDIST_BYTES: u64 = 256 * 1024 * 1024;
/// Cap on the gunzipped sdist tar while locating the `.cabal`
/// (`MAX_SDIST_TAR_BYTES`) so a decompression bomb cannot expand unbounded.
pub const MAX_SDIST_TAR_BYTES: usize = 64 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Validation (port of hackage-validation.ts)
// ---------------------------------------------------------------------------

fn name_component_ok(component: &str) -> bool {
    static ALNUM: LazyLock<Regex> = LazyLock::new(|| crate::static_regex(r"^[A-Za-z0-9]+$"));
    static HAS_LETTER: LazyLock<Regex> = LazyLock::new(|| crate::static_regex(r"[A-Za-z]"));
    ALNUM.is_match(component) && HAS_LETTER.is_match(component)
}

/// Hackage names: dash-separated alphanumeric components where every component
/// contains at least one letter (so trailing numeric components are version).
pub fn is_valid_hackage_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 {
        return false;
    }
    name.split('-').all(name_component_ok)
}

/// Cabal/PVP versions: dot-separated non-negative integers.
pub fn is_valid_hackage_version(version: &str) -> bool {
    static RE: LazyLock<Regex> =
        LazyLock::new(|| crate::static_regex(r"^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*$"));
    !version.is_empty() && version.len() <= 128 && RE.is_match(version)
}

fn valid_name_param(name: &str) -> bool {
    !name.is_empty() && name.len() <= 128 && is_valid_hackage_name(name)
}

fn valid_hackage_version(version: &str) -> bool {
    !version.is_empty() && version.len() <= 128 && is_valid_hackage_version(version)
}

fn bare_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Per-version metadata persisted at publish (`HackageVersionMetaSchema`,
/// loose-object read semantics).
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HackageVersionMeta {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synopsis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_depends: Option<Vec<String>>,
    /// Raw `.cabal` text re-served verbatim in the index tarball.
    pub cabal: String,
    pub blob_digest: String,
    pub sha256: String,
}

impl HackageVersionMeta {
    fn validate(mut self) -> Option<Self> {
        if !valid_name_param(&self.name) || !valid_hackage_version(&self.version) {
            return None;
        }
        if let Some(synopsis) = &self.synopsis
            && synopsis.chars().count() > 2048
        {
            self.synopsis = None;
            return None;
        }
        for field in [&self.license] {
            if field.as_ref().is_some_and(|v| v.len() > 512) {
                return None;
            }
        }
        for field in [&self.author, &self.homepage] {
            if field.as_ref().is_some_and(|v| v.len() > 2048) {
                return None;
            }
        }
        if let Some(depends) = &self.build_depends
            && (depends.len() > 2048 || depends.iter().any(|d| d.is_empty() || d.len() > 256))
        {
            return None;
        }
        if self.cabal.is_empty() || self.cabal.len() > 4 * 1024 * 1024 {
            return None;
        }
        if !is_valid_digest(&self.blob_digest) || !bare_sha256_hex(&self.sha256) {
            return None;
        }
        Some(self)
    }

    fn validate_lenient(self) -> Option<Self> {
        // TS zod `.optional()` fields with invalid shapes fail safeParse; mirror
        // by rejecting rather than stripping when present-but-invalid.
        if let Some(synopsis) = &self.synopsis
            && synopsis.chars().count() > 2048
        {
            return None;
        }
        self.validate()
    }
}

/// `parseHackageVersionMeta`: strict parse of stored metadata, or `None`.
pub fn parse_hackage_version_meta(value: &Value) -> Option<HackageVersionMeta> {
    HackageVersionMeta::validate_lenient(serde_json::from_value(value.clone()).ok()?)
}

/// Strip a `--` line comment that begins at whitespace or line start.
fn strip_cabal_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    for i in 0..bytes.len().saturating_sub(1) {
        if bytes[i] == b'-'
            && bytes[i + 1] == b'-'
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
        {
            return &line[..i];
        }
    }
    line
}

fn is_field_name(field: &str) -> bool {
    static RE: LazyLock<Regex> = LazyLock::new(|| crate::static_regex(r"^[a-z][a-z0-9-]*$"));
    RE.is_match(field)
}

fn dep_component_name(token: &str) -> Option<String> {
    static SPLIT: LazyLock<Regex> = LazyLock::new(|| crate::static_regex(r"[\s>=<^]"));
    let name = SPLIT.split(token.trim()).next()?.trim();
    (!name.is_empty() && is_valid_hackage_name(name)).then(|| name.to_string())
}

/// The accepted fields parsed from an uploaded `.cabal` file (`CabalFields`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CabalFields {
    pub name: String,
    pub version: String,
    pub synopsis: Option<String>,
    pub license: Option<String>,
    pub author: Option<String>,
    pub homepage: Option<String>,
    pub build_depends: Vec<String>,
}

/// Parse the top-level fields of a `.cabal` file we care about
/// (`parseCabal`). Line-oriented `field: value` format, case-insensitive
/// field names, indentation-based continuation lines; every `build-depends`
/// across all stanzas contributes dependency names. Returns `None` when the
/// mandatory `name`/`version` are absent or invalid.
pub fn parse_cabal(text: &str) -> Option<CabalFields> {
    let lines: Vec<&str> = text.split("\n").collect();
    let mut scalars: Vec<(String, String)> = Vec::new();
    fn has_scalar(scalars: &[(String, String)], key: &str) -> bool {
        scalars.iter().any(|(k, _)| k == key)
    }
    let mut dependency_tokens: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < lines.len() {
        let stripped = strip_cabal_comment(lines[i].trim_end_matches('\r'));
        if stripped.trim().is_empty() {
            i += 1;
            continue;
        }
        let indent = stripped.len() - stripped.trim_start().len();

        let Some(colon) = stripped.find(':') else {
            i += 1;
            continue;
        };
        let field = stripped[..colon].trim().to_lowercase();
        if !is_field_name(&field) {
            i += 1;
            continue;
        }
        let mut value = stripped[colon + 1..].trim().to_string();

        // Fold continuation lines (indented deeper than this field) in.
        while i + 1 < lines.len() {
            let raw = lines[i + 1];
            let next_raw = strip_cabal_comment(raw.trim_end_matches('\r'));
            if next_raw.trim().is_empty() {
                if raw.trim().is_empty() {
                    break;
                }
                i += 1;
                continue;
            }
            let next_indent = next_raw.len() - next_raw.trim_start().len();
            if next_indent <= indent {
                break;
            }
            value = format!("{value} {}", next_raw.trim());
            i += 1;
        }

        if field == "build-depends" {
            for token in value.split(',') {
                if let Some(dep) = dep_component_name(token)
                    && !dependency_tokens.contains(&dep)
                {
                    dependency_tokens.push(dep);
                }
            }
            i += 1;
            continue;
        }
        // First occurrence of a scalar field wins (package stanza is first).
        if !has_scalar(&scalars, &field) {
            scalars.push((field, value));
        }
        i += 1;
    }

    let scalar = |key: &str| {
        scalars.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone()).filter(|v| !v.is_empty())
    };
    let name = scalar("name")?;
    let version = scalar("version")?;
    if !is_valid_hackage_name(&name) || !is_valid_hackage_version(&version) {
        return None;
    }

    let mut sorted_deps = dependency_tokens;
    sorted_deps.sort();
    Some(CabalFields {
        name,
        version,
        synopsis: scalar("synopsis").map(|s| s.chars().take(2048).collect()),
        license: scalar("license").map(|s| s.chars().take(512).collect()),
        author: scalar("author").map(|s| s.chars().take(2048).collect()),
        homepage: scalar("homepage").map(|s| s.chars().take(2048).collect()),
        build_depends: sorted_deps,
    })
}

fn last_version_dash(id: &str) -> Option<usize> {
    for (i, byte) in id.bytes().enumerate() {
        if byte == b'-' && is_valid_hackage_version(&id[i + 1..]) {
            return Some(i);
        }
    }
    None
}

/// Split a `<name>-<version>` id (`splitPackageId`); the first dash whose
/// suffix is a valid version wins.
pub fn split_package_id(id: &str) -> Option<(String, String)> {
    let dash = last_version_dash(id)?;
    let name = &id[..dash];
    let version = &id[dash + 1..];
    if !is_valid_hackage_name(name) || !is_valid_hackage_version(version) {
        return None;
    }
    Some((name.to_string(), version.to_string()))
}

/// The canonical sdist tarball filename for a package id.
pub fn sdist_filename(name: &str, version: &str) -> String {
    format!("{name}-{version}.tar.gz")
}

// ---------------------------------------------------------------------------
// Tarball reader/writer (port of hackage-tarball.ts)
// ---------------------------------------------------------------------------

const TAR_BLOCK: usize = 512;

/// Gunzip an sdist `.tar.gz` and return the text of the first `.cabal` member
/// directly under the single root directory (`extractCabalFromSdist`), or
/// `None`. Decompression is capped so bombs cannot expand unbounded.
pub fn extract_cabal_from_sdist(archive: &[u8]) -> Option<String> {
    let decoder = MultiGzDecoder::new(archive);
    let mut buf = Vec::new();
    decoder.take(MAX_SDIST_TAR_BYTES as u64 + 1).read_to_end(&mut buf).ok()?;
    if buf.len() > MAX_SDIST_TAR_BYTES {
        return None;
    }
    for member in registry::tar::tar_members(&buf) {
        if !member.path.to_lowercase().ends_with(".cabal") {
            continue;
        }
        // Only `<root>/<pkg>.cabal` (exactly two path segments).
        if member.path.split('/').count() != 2 {
            continue;
        }
        return Some(String::from_utf8_lossy(member.bytes(&buf)).into_owned());
    }
    None
}

/// An index entry: repo-relative path plus the cabal text (`IndexEntry`).
#[derive(Debug)]
pub struct IndexEntry {
    /// `<name>/<version>/<name>.cabal`.
    pub path: String,
    pub cabal: String,
}

fn write_octal(header: &mut [u8], len: usize, offset: usize, value: usize) {
    let str = format!("{:0>len$}\0", format!("{value:o}"), len = len - 1);
    header[offset..offset + str.len()].copy_from_slice(str.as_bytes());
}

fn split_ustar_path_bytes(path: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    // Smallest split point whose suffix still fits the name field.
    let lowest = path.len().saturating_sub(100);
    let highest = (155).min(path.len() - 1);
    for i in lowest..=highest {
        if path.get(i) == Some(&b'/') && i < path.len() - 1 {
            return Some((path[..i].to_vec(), path[i + 1..].to_vec()));
        }
    }
    None
}

/// Write one USTAR header + padded data block into `out` (`pushTarEntry`);
/// long paths split at a `/` into prefix/name or the call panics loudly
/// instead of writing a corrupt member.
fn push_tar_entry(out: &mut Vec<u8>, name: &str, data: &[u8]) {
    let mut header = vec![0u8; TAR_BLOCK];
    let mut name_bytes = name.as_bytes().to_vec();
    if name_bytes.len() > 100 {
        let (prefix, short_name) = split_ustar_path_bytes(&name_bytes).unwrap_or_else(|| {
            panic!("tar member path exceeds USTAR limits ({} bytes): {name}", name_bytes.len())
        });
        header[345..345 + prefix.len().min(155)].copy_from_slice(&prefix[..prefix.len().min(155)]);
        name_bytes = short_name;
    }
    header[..name_bytes.len()].copy_from_slice(&name_bytes);
    write_octal(&mut header, 8, 100, 0o644);
    write_octal(&mut header, 8, 108, 0);
    write_octal(&mut header, 8, 116, 0);
    write_octal(&mut header, 12, 124, data.len());
    write_octal(&mut header, 12, 136, 0);
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    header[148..156].fill(0x20);
    let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let padded = format!("{:0>6}\0 ", format!("{checksum:o}"));
    header[148..156].copy_from_slice(padded.as_bytes());

    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    let remainder = data.len() % TAR_BLOCK;
    if remainder != 0 {
        out.extend(std::iter::repeat_n(0u8, TAR_BLOCK - remainder));
    }
}

/// Build the uncompressed `01-index.tar` bytes from the entries, in caller
/// order, terminated by two zero blocks (`buildIndexTar`).
pub fn build_index_tar(entries: &[IndexEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        push_tar_entry(&mut out, &entry.path, entry.cabal.as_bytes());
    }
    out.extend(std::iter::repeat_n(0u8, TAR_BLOCK * 2));
    out
}

/// Build the gzipped `01-index.tar.gz` bytes (`buildIndexTarGz`).
pub fn build_index_tar_gz(entries: &[IndexEntry]) -> Vec<u8> {
    use std::io::Write as _;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&build_index_tar(entries)).ok();
    encoder.finish().unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Metadata documents (port of hackage-metadata.ts)
// ---------------------------------------------------------------------------

/// Absolute sdist download URL for a package id (`tarballUrl`).
pub fn tarball_url(base_url: &str, mount_path: &str, name: &str, version: &str) -> String {
    let id = format!("{name}-{version}");
    format!(
        "{base_url}/{mount_path}/package/{}/{}",
        percent_encoding::utf8_percent_encode(&id, percent_encoding::NON_ALPHANUMERIC),
        percent_encoding::utf8_percent_encode(
            &format!("{id}.tar.gz"),
            percent_encoding::NON_ALPHANUMERIC
        ),
    )
}

/// Absolute `.cabal` URL for a package id (`cabalUrl`).
pub fn cabal_url(base_url: &str, mount_path: &str, name: &str, version: &str) -> String {
    let id = format!("{name}-{version}");
    format!(
        "{base_url}/{mount_path}/package/{}/{}",
        percent_encoding::utf8_percent_encode(&id, percent_encoding::NON_ALPHANUMERIC),
        percent_encoding::utf8_percent_encode(
            &format!("{name}.cabal"),
            percent_encoding::NON_ALPHANUMERIC
        ),
    )
}

/// Assemble the per-version summary (`buildPackageSummary`).
pub fn build_package_summary(
    meta: &HackageVersionMeta,
    tarball_url: String,
    cabal_url: String,
) -> Value {
    let mut summary = json!({
        "name": meta.name,
        "version": meta.version,
        "buildDepends": meta.build_depends.clone().unwrap_or_default(),
        "tarballUrl": tarball_url,
        "cabalUrl": cabal_url,
        "sha256": meta.sha256,
    });
    if let Some(synopsis) = &meta.synopsis {
        summary["synopsis"] = json!(synopsis);
    }
    if let Some(license) = &meta.license {
        summary["license"] = json!(license);
    }
    if let Some(author) = &meta.author {
        summary["author"] = json!(author);
    }
    if let Some(homepage) = &meta.homepage {
        summary["homepage"] = json!(homepage);
    }
    summary
}

/// Compare two PVP versions numerically component-by-component
/// (`compareHackageVersions`).
pub fn compare_hackage_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let pa: Vec<u64> = a.split('.').filter_map(|s| s.parse().ok()).collect();
    let pb: Vec<u64> = b.split('.').filter_map(|s| s.parse().ok()).collect();
    let max = pa.len().max(pb.len());
    for i in 0..max {
        let va = pa.get(i).copied().unwrap_or(0);
        let vb = pb.get(i).copied().unwrap_or(0);
        match va.cmp(&vb) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

/// Build the persisted per-version metadata from parsed fields + coordinates
/// (`buildHackageVersionMeta`).
pub fn build_hackage_version_meta(
    fields: &CabalFields,
    cabal: String,
    digest: String,
    sha256: String,
) -> HackageVersionMeta {
    HackageVersionMeta {
        name: fields.name.clone(),
        version: fields.version.clone(),
        synopsis: fields.synopsis.clone(),
        license: fields.license.clone(),
        author: fields.author.clone(),
        homepage: fields.homepage.clone(),
        build_depends: Some(fields.build_depends.clone()),
        cabal,
        blob_digest: digest,
        sha256,
    }
}

// ---------------------------------------------------------------------------
// Publish parsing (port of hackage-publish.ts)
// ---------------------------------------------------------------------------

fn digest_bare_hex(digest: &str) -> String {
    digest.strip_prefix(SHA256_PREFIX).unwrap_or(digest).to_string()
}

/// A validated publish plan (`HackagePublishPlan`).
#[derive(Debug)]
pub struct HackagePublishPlan {
    pub name: String,
    pub version: String,
    pub cabal: String,
    pub fields: CabalFields,
    pub sdist: Bytes,
}

/// A publish failure carrying the TS error text + status.
#[derive(Debug)]
pub struct HackagePublishError {
    pub error: String,
    pub status: StatusCode,
}

/// Extract the `package` multipart file field's bytes, mirroring TS
/// `req.formData()` handling.
fn multipart_package_part(content_type: &str, body: &[u8]) -> Result<Vec<u8>, HackagePublishError> {
    let fail = |error: &str| HackagePublishError {
        error: error.to_string(),
        status: StatusCode::BAD_REQUEST,
    };
    let Some(idx) = content_type.find("boundary=") else {
        return Err(fail("invalid multipart/form-data body"));
    };
    let boundary = content_type[idx + "boundary=".len()..]
        .split(';')
        .next()
        .unwrap_or_default()
        .trim_matches('"')
        .to_string();
    let delimiter = format!("--{boundary}");
    for part in body.split_sequence(delimiter.as_bytes()) {
        let Some(headers_end) = part.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let headers = String::from_utf8_lossy(&part[..headers_end]);
        let named = headers.split("\r\n").any(|line| {
            line.to_ascii_lowercase().starts_with("content-disposition:")
                && line.to_ascii_lowercase().contains("name=\"package\"")
        });
        if !named {
            continue;
        }
        let mut data = &part[headers_end + 4..];
        if data.ends_with(b"\r\n") {
            data = &data[..data.len() - 2];
        }
        return Ok(data.to_vec());
    }
    Err(fail("missing 'package' file field"))
}

trait SplitSequenceBytes {
    fn split_sequence<'a>(&'a self, sep: &'a [u8]) -> Vec<&'a [u8]>;
}

impl SplitSequenceBytes for [u8] {
    fn split_sequence<'a>(&'a self, sep: &'a [u8]) -> Vec<&'a [u8]> {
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

/// Parse a publish upload (`parseHackagePublishRequest`): the sdist arrives as
/// a multipart `package` field or raw bytes; the `.cabal` is extracted and its
/// name/version must match `id` when supplied.
pub async fn parse_hackage_publish_request(
    id: Option<&(String, String)>,
    req: RegistryRequest,
) -> Result<HackagePublishPlan, HackagePublishError> {
    let fail =
        |error: &str, status: StatusCode| HackagePublishError { error: error.to_string(), status };
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .unwrap_or_default();
    let bytes = if content_type.contains("multipart/form-data") {
        let body = axum::body::to_bytes(req.into_body(), (MAX_SDIST_BYTES + 1024) as usize).await;
        match body {
            Ok(bytes) => multipart_package_part(&content_type, &bytes)?,
            Err(_) => {
                return Err(fail("invalid multipart/form-data body", StatusCode::BAD_REQUEST));
            }
        }
    } else {
        axum::body::to_bytes(req.into_body(), (MAX_SDIST_BYTES + 1) as usize)
            .await
            .map_err(|_| fail("package archive is too large", StatusCode::PAYLOAD_TOO_LARGE))?
            .to_vec()
    };

    if bytes.is_empty() {
        return Err(fail("package archive is empty", StatusCode::BAD_REQUEST));
    }
    if bytes.len() as u64 > MAX_SDIST_BYTES {
        return Err(fail("package archive is too large", StatusCode::PAYLOAD_TOO_LARGE));
    }

    let Some(cabal_text) = extract_cabal_from_sdist(&bytes) else {
        return Err(fail(
            "archive is not a valid .tar.gz sdist or has no .cabal file",
            StatusCode::BAD_REQUEST,
        ));
    };
    let Some(fields) = parse_cabal(&cabal_text) else {
        return Err(fail(".cabal is missing a valid name and version", StatusCode::BAD_REQUEST));
    };
    if let Some((id_name, id_version)) = id
        && (fields.name != *id_name || fields.version != *id_version)
    {
        return Err(fail(
            &format!(
                ".cabal name-version ({}-{}) does not match {}-{}",
                fields.name, fields.version, id_name, id_version
            ),
            StatusCode::BAD_REQUEST,
        ));
    }

    Ok(HackagePublishPlan {
        name: fields.name.clone(),
        version: fields.version.clone(),
        cabal: cabal_text,
        fields,
        sdist: Bytes::from(bytes),
    })
}

// ---------------------------------------------------------------------------
// Publish lifecycle (port of hackage-publish-lifecycle.ts)
// ---------------------------------------------------------------------------

/// Stable blob-ref scope for a published sdist (`hackageBlobScope`).
pub fn hackage_blob_scope(name: &str, version: &str) -> String {
    format!("{name}@{version}")
}

fn json_status(status: StatusCode, body: Value) -> RegistryResponse {
    let text = serde_json::to_string(&body).unwrap_or_else(|_| "null".to_string());
    let mut res = http::Response::new(axum::body::Body::from(text));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/json"));
    res
}

async fn handle_hackage_publish(
    id: Option<(String, String)>,
    req: RegistryRequest,
    ctx: &RequestCtx,
) -> RegistryResponse {
    let parsed = parse_hackage_publish_request(id.as_ref(), req).await;
    let plan = match parsed {
        Ok(plan) => plan,
        Err(err) => return json_status(err.status, json!({ "error": err.error })),
    };
    let HackagePublishPlan { name, version, cabal, fields, sdist } = plan;

    // Enforce publisher-controlled bounds at publish time so no slot strands
    // behind an eternal 409 (every read drops unparseable metadata).
    let meta_probe = build_hackage_version_meta(
        &fields,
        cabal.clone(),
        format!("{SHA256_PREFIX}{}", "0".repeat(64)),
        "0".repeat(64),
    );
    if HackageVersionMeta::validate(meta_probe).is_none() {
        return json_status(
            StatusCode::BAD_REQUEST,
            json!({ "error": "package metadata exceeds size limits" }),
        );
    }
    let scope = hackage_blob_scope(&name, &version);

    let conflict_ctx = ctx.clone();
    let conflict_version = version.clone();
    let meta_fields = fields.clone();
    let asset_name = name.clone();
    let asset_version = version.clone();
    let asset_scope = scope.clone();

    let input = PublishImmutableVersionBlobInput {
        package: NewPackageRef { name: name.clone(), namespace: None },
        version: version.clone(),
        blob: StoreBlobWithRefInput {
            data: sdist.clone(),
            media_type: Some(SDIST_MEDIA_TYPE.to_string()),
            kind: HACKAGE_SDIST_KIND.to_string(),
            scope: scope.clone(),
            asset: None,
        },
        kind: HACKAGE_SDIST_KIND.to_string(),
        scope,
        metadata_fn: Arc::new(move |stored: &registry::StoredBlob| {
            serde_json::to_value(build_hackage_version_meta(
                &meta_fields,
                cabal.clone(),
                stored.digest.clone(),
                digest_bare_hex(&stored.digest),
            ))
            .unwrap_or(Value::Null)
        }),
        size_bytes: sdist.len() as i64,
        scan: ScanTag {
            name: Some(name.clone()),
            version: Some(version.clone()),
            media_type: Some(SDIST_MEDIA_TYPE.to_string()),
        },
        asset_fn: Some(Arc::new(move |stored: &registry::StoredBlob| {
            Some(AssetWriteInput {
                role: HACKAGE_SDIST_KIND.to_string(),
                package: None,
                scope: Some(asset_scope.clone()),
                path: Some(sdist_filename(&asset_name, &asset_version)),
                media_type: Some(SDIST_MEDIA_TYPE.to_string()),
                size_bytes: None,
                metadata: Some(json!({
                    "name": asset_name,
                    "version": asset_version,
                    "sha256": digest_bare_hex(&stored.digest),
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

    let success_id = format!("{name}-{version}");

    publish_immutable_version_blob_response(
        ctx,
        input,
        Some(Arc::new(move |_| {
            let body = json!({ "ok": true, "package": success_id });
            Box::pin(async move { json_status(StatusCode::CREATED, body) })
                as Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
        })),
        Some(Arc::new(|_pkg: &PackageRow| {
            Box::pin(async move {
                json_status(StatusCode::CONFLICT, json!({ "error": "version already exists" }))
            }) as Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
        })),
    )
    .await
    .unwrap_or_else(|err| registry_error_to_module_response(ErrorResponseKind::SingleError, &err))
}

// ---------------------------------------------------------------------------
// Adapter (port of hackage-adapter.ts)
// ---------------------------------------------------------------------------

/// Bounded index cache standing in for the TS adapter-state Map
/// (`INDEX_CACHE_MAX_ENTRIES`), keyed `repoId:format` with publish-time
/// generation bump so in-flight rebuilds never repopulate stale snapshots.
struct IndexCache {
    entries: Mutex<HashMap<String, (Instant, CachedIndex)>>,
    generations: Mutex<HashMap<String, u64>>,
}

struct CachedIndex {
    body: Bytes,
    etag: String,
    content_type: &'static str,
}

const INDEX_CACHE_MAX_ENTRIES: usize = 64;
const INDEX_TTL: Duration = Duration::from_secs(5);

impl IndexCache {
    fn new() -> Self {
        Self { entries: Mutex::new(HashMap::new()), generations: Mutex::new(HashMap::new()) }
    }

    fn generation(&self, key: &str) -> u64 {
        self.generations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(key)
            .copied()
            .unwrap_or(0)
    }

    fn clear(&self, repo_id: &str) {
        let mut gens = self.generations.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for format in ["gz", "tar"] {
            let key = format!("{repo_id}:{format}");
            self.entries.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&key);
            *gens.entry(key).or_insert(0) += 1;
        }
    }

    fn remember(&self, key: &str, cached: CachedIndex) {
        let mut entries = self.entries.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.insert(key.to_string(), (Instant::now(), cached));
        while entries.len() > INDEX_CACHE_MAX_ENTRIES {
            let oldest = entries.keys().next().cloned();
            match oldest {
                Some(k) => {
                    entries.remove(&k);
                }
                None => break,
            }
        }
    }
}

/// The Hackage registry plugin (`HackageAdapter` / `hackageRegistryPlugin`).
#[derive(Default)]
#[allow(missing_debug_implementations)]
pub struct HackageAdapter {
    index_cache: IndexCache,
}

impl Default for IndexCache {
    fn default() -> Self {
        Self::new()
    }
}

fn not_found() -> RegistryResponse {
    registry_error_response_for_kind(
        ErrorResponseKind::SingleError,
        ErrorEnvelope::new(StatusCode::NOT_FOUND, "Not Found"),
    )
}

fn err_response(err: &RegistryError) -> RegistryResponse {
    registry_error_to_module_response(ErrorResponseKind::SingleError, err)
}

impl HackageAdapter {
    /// Regenerate (or reuse) the index body for `(repo, format)` (`index`).
    async fn index(
        &self,
        req_headers: &http::HeaderMap,
        ctx: &RequestCtx,
        gz: bool,
    ) -> RegistryResponse {
        let cache_key = format!("{}:{}", ctx.repo.id, if gz { "gz" } else { "tar" });
        if let Some((at, cached)) = self
            .index_cache
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&cache_key)
            .filter(|(at, _)| at.elapsed() < INDEX_TTL)
        {
            let _ = at;
            return bytes_response_with_etag(
                req_headers,
                &cached.body,
                &[("content-type", cached.content_type)],
                Some(&cached.etag),
            );
        }

        let generation = self.index_cache.generation(&cache_key);
        let entries = match self.index_entries(ctx).await {
            Ok(entries) => entries,
            Err(err) => return err_response(&err),
        };
        let (body, content_type) = if gz {
            (build_index_tar_gz(&entries), "application/gzip")
        } else {
            (build_index_tar(&entries), "application/x-tar")
        };
        let etag = bytes_etag(&body);
        // Compare-and-set: drop a pre-publish snapshot if invalidated meanwhile.
        if self.index_cache.generation(&cache_key) == generation {
            self.index_cache.remember(
                &cache_key,
                CachedIndex { body: Bytes::from(body.clone()), etag: etag.clone(), content_type },
            );
        }
        bytes_response_with_etag(req_headers, &body, &[("content-type", content_type)], Some(&etag))
    }

    /// Index entries `<name>/<version>/<name>.cabal` in deterministic order.
    async fn index_entries(&self, ctx: &RequestCtx) -> Result<Vec<IndexEntry>, DataError> {
        let mut names: Vec<String> = ctx
            .data
            .list_package_names(&ctx.repo.id, None, None, 0)
            .await?
            .into_iter()
            .map(|n| n.name)
            .collect();
        names.sort();
        let mut entries = Vec::new();
        for name in names {
            let Some(pkg) =
                ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &name).await?
            else {
                continue;
            };
            for meta in self.live_metas(ctx, &pkg).await? {
                entries.push(IndexEntry {
                    path: format!("{}/{}/{}.cabal", meta.name, meta.version, meta.name),
                    cabal: meta.cabal,
                });
            }
        }
        Ok(entries)
    }

    /// All live versions' parsed metadata for a package (oldest first).
    async fn live_metas(
        &self,
        ctx: &RequestCtx,
        pkg: &PackageRow,
    ) -> Result<Vec<HackageVersionMeta>, DataError> {
        let rows = ctx
            .data
            .list_live_versions(
                &PackageHandle::from(pkg),
                ListVersionsOpts { order_created_desc: false, limit: None },
            )
            .await?;
        Ok(rows.iter().filter_map(|row| parse_hackage_version_meta(&row.metadata)).collect())
    }

    /// `GET /package/:id` — version summary or bare-name version list
    /// (`summaryOrVersions`).
    async fn summary_or_versions(
        &self,
        id_raw: &str,
        req_headers: &http::HeaderMap,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        if let Some((name, version)) = split_package_id(id_raw) {
            let pkg =
                match ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &name).await {
                    Ok(Some(pkg)) => pkg,
                    Ok(None) => return not_found(),
                    Err(err) => return err_response(&err),
                };
            let row = match ctx.data.find_live_version(&PackageHandle::from(&pkg), &version).await {
                Ok(row) => row,
                Err(err) => return err_response(&err),
            };
            let Some(meta) = row.and_then(|row| parse_hackage_version_meta(&row.metadata)) else {
                return not_found();
            };
            let body = build_package_summary(
                &meta,
                tarball_url(&ctx.base_url, &ctx.repo.mount_path, &name, &version),
                cabal_url(&ctx.base_url, &ctx.repo.mount_path, &name, &version),
            );
            return json_response_with_etag_and(req_headers, &body, &[]);
        }
        // No valid version suffix: treat as a bare package name → version list.
        if !valid_name_param(id_raw) {
            return registry_error_response_for_kind(
                ErrorResponseKind::SingleError,
                ErrorEnvelope::new(StatusCode::BAD_REQUEST, "invalid Hackage package name"),
            );
        }
        let pkg = match ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, id_raw).await
        {
            Ok(Some(pkg)) => pkg,
            Ok(None) => return not_found(),
            Err(err) => return err_response(&err),
        };
        let metas = match self.live_metas(&ctx, &pkg).await {
            Ok(metas) => metas,
            Err(err) => return err_response(&err),
        };
        if metas.is_empty() {
            return not_found();
        }
        let mut versions: Vec<String> = metas.into_iter().map(|meta| meta.version).collect();
        versions.sort_by(|a, b| compare_hackage_versions(a, b));
        json_response_with_etag_and(
            req_headers,
            &json!({ "name": id_raw, "versions": versions }),
            &[],
        )
    }

    /// `GET /package/:id/:file` — sdist tarball or stored `.cabal` (`download`).
    async fn download(
        &self,
        id_raw: &str,
        file_raw: &str,
        req_headers: &http::HeaderMap,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let Some((name, version)) = split_package_id(id_raw) else {
            return registry_error_response_for_kind(
                ErrorResponseKind::SingleError,
                ErrorEnvelope::new(StatusCode::BAD_REQUEST, "invalid Hackage package id"),
            );
        };
        let pkg = match ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &name).await {
            Ok(Some(pkg)) => pkg,
            Ok(None) => return not_found(),
            Err(err) => return err_response(&err),
        };
        let row = match ctx.data.find_live_version(&PackageHandle::from(&pkg), &version).await {
            Ok(row) => row,
            Err(err) => return err_response(&err),
        };
        let Some(meta) = row.and_then(|row| parse_hackage_version_meta(&row.metadata)) else {
            return not_found();
        };
        if file_raw == format!("{name}.cabal") {
            return text_response_with_etag(
                req_headers,
                &meta.cabal,
                &[("content-type", "text/plain; charset=utf-8")],
            );
        }
        if file_raw == sdist_filename(&name, &version) {
            return match serve_registry_blob(
                &ctx,
                ServeRegistryBlobOptions {
                    digest: meta.blob_digest,
                    kind: HACKAGE_SDIST_KIND.to_string(),
                    scope: hackage_blob_scope(&name, &version),
                    content_type: SDIST_MEDIA_TYPE.to_string(),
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
                Err(err) => err_response(&err),
            };
        }
        not_found()
    }

    async fn publish(
        &self,
        id_raw: &str,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let Some(split) = split_package_id(id_raw) else {
            return registry_error_response_for_kind(
                ErrorResponseKind::SingleError,
                ErrorEnvelope::new(StatusCode::BAD_REQUEST, "invalid Hackage package id"),
            );
        };
        // Re-validate parts so malformed name/version surfaces a 400.
        if !valid_name_param(&split.0) || !valid_hackage_version(&split.1) {
            return registry_error_response_for_kind(
                ErrorResponseKind::SingleError,
                ErrorEnvelope::new(StatusCode::BAD_REQUEST, "invalid Hackage version"),
            );
        }
        let response = handle_hackage_publish(Some(split), req, &ctx).await;
        if response.status().is_success() {
            self.index_cache.clear(&ctx.repo.id);
        }
        response
    }

    async fn publish_upload(&self, req: RegistryRequest, ctx: RequestCtx) -> RegistryResponse {
        let response = handle_hackage_publish(None, req, &ctx).await;
        if response.status().is_success() {
            self.index_cache.clear(&ctx.repo.id);
        }
        response
    }

    /// `GET /package/:name/preferred-versions` — permissive empty document so
    /// cabal's solver keeps every live version eligible (`preferredVersions`).
    async fn preferred_versions(
        &self,
        name: &str,
        req_headers: &http::HeaderMap,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let pkg = match ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, name).await {
            Ok(Some(pkg)) => pkg,
            Ok(None) => return not_found(),
            Err(err) => return err_response(&err),
        };
        let metas = match self.live_metas(&ctx, &pkg).await {
            Ok(metas) => metas,
            Err(err) => return err_response(&err),
        };
        if metas.is_empty() {
            return not_found();
        }
        json_response_with_etag_and(
            req_headers,
            &json!({ "name": name, "preferred-versions": [], "deprecated": [] }),
            &[],
        )
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for HackageAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
            id: "hackage",
            display_name: "Hackage",
            mount_segment: "hackage",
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
            compressible_content_types: &["application/json"],
        };
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        use http::Method;
        vec![
            // Literal routes before the `/package/:id` catch-alls (first match
            // wins).
            RouteEntry::new(Method::GET, "/01-index.tar.gz", "index"),
            RouteEntry::new(Method::GET, "/01-index.tar", "indexPlain"),
            RouteEntry::new(Method::GET, "/00-index.tar.gz", "indexLegacy"),
            RouteEntry::new(Method::POST, "/packages/", "publishUpload"),
            RouteEntry::new(Method::POST, "/upload", "publishUpload"),
            // Preferred-versions declared before `/package/:id/:file` so it is
            // not consumed as a `:file` download.
            RouteEntry::new(Method::GET, "/package/:id/preferred-versions", "preferredVersions"),
            RouteEntry::new(Method::GET, "/package/:id/:file", "download"),
            RouteEntry::new(Method::GET, "/package/:id", "summary"),
            RouteEntry::new(Method::PUT, "/package/:id", "publish"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        if let Some(id) = m.param("id")
            && !valid_name_param(id)
            && split_package_id(id).is_none()
            && m.entry.handler_id == "preferredVersions"
        {
            return Err(RegistryError {
                status: StatusCode::BAD_REQUEST,
                code: RegistryErrorCode::NameInvalid,
                message: "invalid Hackage package name".to_string(),
                detail: None,
            });
        }
        // Direct resolution of the TS `byParams([artifactRule(id),
        // packageRule(id)])` chain.
        let action = read_write_permission(method).action;
        if let Some(id) = m.param("id") {
            if let Some((name, version)) = split_package_id(id)
                && matches!(m.entry.handler_id, "download" | "publish")
            {
                return Ok(artifact_permission(
                    action,
                    &hackage_blob_scope(&name, &version),
                    None,
                    Some(name.as_str()),
                ));
            }
            // Package rule: split to the name part, else accept a bare name.
            let package = split_package_id(id)
                .map(|(name, _)| name)
                .filter(|name| valid_name_param(name))
                .or_else(|| valid_name_param(id).then(|| id.to_string()));
            if let Some(package) = package {
                return Ok(package_permission(action, &package, None));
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
            "index" => self.index(req.headers(), &ctx, true).await,
            "indexPlain" => self.index(req.headers(), &ctx, false).await,
            "indexLegacy" => self.index(req.headers(), &ctx, true).await,
            "publishUpload" => self.publish_upload(req, ctx).await,
            "preferredVersions" => {
                self.preferred_versions(&params("id").unwrap_or_default(), req.headers(), ctx).await
            }
            "download" => {
                self.download(
                    &params("id").unwrap_or_default(),
                    &params("file").unwrap_or_default(),
                    req.headers(),
                    ctx,
                )
                .await
            }
            "summary" => {
                self.summary_or_versions(&params("id").unwrap_or_default(), req.headers(), ctx)
                    .await
            }
            "publish" => self.publish(&params("id").unwrap_or_default(), req, ctx).await,
            _other => not_found(),
        }
    }

    fn auth_challenge(&self, _perm: &Permission, _ctx: &RequestCtx) -> Option<AuthChallenge> {
        // TS `.basicAuth()`.
        Some(basic_auth_challenge())
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            default_osv_ecosystem: Some("Hackage"),
            dependency_graph: None,
            referenced_digests: Some(Arc::new(|metadata: &Value| {
                metadata
                    .get("blobDigest")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .into_iter()
                    .collect()
            })),
        })
    }
}
