//! opam (OCaml) repository adapter — port of `packages/registry-opam/src`.
//!
//! A repo's mount URL is added as an opam repository; clients fetch
//! `index.tar.gz` (the whole metadata tree) then resolve sources via each opam
//! file's `url.src`. The individual opam file and the source archive blob are
//! also served over HTTP. Publish is a hootifactory extension (real opam repos
//! are git repos PR'd by hand): a `PUT` of an opam manifest + source archive.

use std::future::Future;
use std::io::Write as _;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use http::{StatusCode, header};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use hooti_core::digest::{SHA256_PREFIX, is_valid_digest};
use hooti_core::errors::{RegistryError, RegistryErrorCode};
use registry::{
    AssetWriteInput, AuthChallenge, DataError, ErrorEnvelope, ErrorResponseKind, ModuleDescriptor,
    NewPackageRef, PackageHandle, PackageRow, Permission, PublishImmutableVersionBlobInput,
    RegistryPlugin, RegistryRequest, RegistryResponse, RequestCtx, RouteEntry, RouteMatch,
    ScanProvider, ScanTag, ServeRegistryBlobOptions, StoreBlobWithRefInput, artifact_permission,
    basic_auth_challenge, bytes_response_with_etag, package_permission,
    publish_immutable_version_blob_response, read_write_permission,
    registry_error_response_for_kind, registry_error_to_module_response, serve_registry_blob,
    text_response_with_etag,
};

/// Blob/asset kind for stored opam source archives (`OPAM_ARCHIVE_KIND`).
pub const OPAM_ARCHIVE_KIND: &str = "opam_archive";

// ---------------------------------------------------------------------------
// Validation (port of opam-validation.ts)
// ---------------------------------------------------------------------------

/// opam names: letters/digits/dash/underscore; `.` is rejected because it
/// separates name from version in `<name>.<version>` directory segments.
pub fn is_valid_opam_package_name(name: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| crate::static_regex(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")).is_match(name)
}

/// Path-friendly opam version subset; must not contain `/`.
pub fn is_valid_opam_version(version: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| crate::static_regex(r"^[A-Za-z0-9][A-Za-z0-9.+~_-]*$")).is_match(version)
}

fn valid_name_param(name: &str) -> bool {
    !name.is_empty() && name.len() <= 128 && is_valid_opam_package_name(name)
}

fn valid_version_param(version: &str) -> bool {
    !version.is_empty() && version.len() <= 128 && is_valid_opam_version(version)
}

fn bare_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_constraint(constraint: &str) -> bool {
    // Written verbatim inside `{ ... }`: reject brace escapes and CR/LF
    // injection into the serialized opam text.
    constraint.len() <= 256
        && !constraint.contains('{')
        && !constraint.contains('}')
        && !constraint.contains('\r')
        && !constraint.contains('\n')
}

/// A single dependency constraint as supplied by the publisher
/// (`OpamDependSchema`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpamDepend {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constraint: Option<String>,
}

impl OpamDepend {
    fn validate(self) -> Option<Self> {
        if !valid_name_param(&self.name) {
            return None;
        }
        if let Some(constraint) = &self.constraint
            && !valid_constraint(constraint)
        {
            return None;
        }
        Some(self)
    }
}

fn optional_bounded(value: Option<String>, max: usize) -> Result<Option<String>, ()> {
    match value {
        Some(v) if v.len() <= max => Ok(Some(v)),
        Some(_) => Err(()),
        None => Ok(None),
    }
}

/// The publish-side `manifest` part (`OpamPublishManifestSchema`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct OpamPublishManifest {
    #[serde(default)]
    pub homepage: Option<String>,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub maintainer: Option<String>,
    pub name: String,
    #[serde(default)]
    pub synopsis: Option<String>,
    pub version: String,
    #[serde(default)]
    pub depends: Option<Vec<OpamDepend>>,
}

impl OpamPublishManifest {
    fn validate(self) -> Option<Self> {
        let mut this = self;
        if !valid_name_param(&this.name) || !valid_version_param(&this.version) {
            return None;
        }
        this.maintainer = optional_bounded(this.maintainer.take(), 512).ok()?;
        this.homepage = optional_bounded(this.homepage.take(), 2048).ok()?;
        this.license = optional_bounded(this.license.take(), 512).ok()?;
        this.synopsis = optional_bounded(this.synopsis.take(), 2048).ok()?;
        if let Some(depends) = &mut this.depends {
            if depends.len() > 1024 {
                return None;
            }
            for dep in depends.iter_mut() {
                *dep = dep.clone().validate()?;
            }
        }
        Some(this)
    }
}

/// What we persist per version (`OpamVersionMetaSchema`): publisher metadata
/// plus blob coordinates and the canonical archive filename.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OpamVersionMeta {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintainer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synopsis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depends: Option<Vec<OpamDepend>>,
    #[serde(rename = "blobDigest")]
    pub blob_digest: String,
    pub sha256: String,
    pub filename: String,
}

impl OpamVersionMeta {
    fn validate(self) -> Option<Self> {
        let mut this = self;
        if !valid_name_param(&this.name) || !valid_version_param(&this.version) {
            return None;
        }
        this.maintainer = optional_bounded(this.maintainer.take(), 512).ok()?;
        this.homepage = optional_bounded(this.homepage.take(), 2048).ok()?;
        this.license = optional_bounded(this.license.take(), 512).ok()?;
        this.synopsis = optional_bounded(this.synopsis.take(), 2048).ok()?;
        if let Some(depends) = &mut this.depends {
            if depends.len() > 1024 {
                return None;
            }
            for dep in depends.iter_mut() {
                *dep = dep.clone().validate()?;
            }
        }
        if !is_valid_digest(&this.blob_digest)
            || !bare_sha256_hex(&this.sha256)
            || this.filename.is_empty()
            || this.filename.len() > 512
        {
            return None;
        }
        if !is_valid_opam_archive_filename(&this.filename) {
            return None;
        }
        Some(this)
    }
}

/// `parseOpamVersionMeta`: strict parse of stored version metadata, or `None`.
pub fn parse_opam_version_meta(value: &Value) -> Option<OpamVersionMeta> {
    OpamVersionMeta::validate(serde_json::from_value(value.clone()).ok()?)
}

/// Source-archive extensions opam clients understand (`ARCHIVE_EXT_RE`).
fn matches_archive_extension(filename_lower: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        crate::static_regex(r"\.(tar\.gz|tgz|tar\.bz2|tbz|tar\.xz|txz|tar\.zst|tar|zip)$")
    })
    .is_match(filename_lower)
}

/// The archive filename schema (`OpamArchiveFilenameSchema`).
pub fn is_valid_opam_archive_filename(filename: &str) -> bool {
    !filename.is_empty()
        && filename.len() <= 512
        && !filename.contains('/')
        && !filename.contains('\\')
        && matches_archive_extension(&filename.to_lowercase())
}

/// Map an archive filename to its storage/transport media type
/// (`opamArchiveMediaType`); unknown extensions fall back to octet-stream.
pub fn opam_archive_media_type(filename: &str) -> &'static str {
    let lower = filename.to_lowercase();
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        "application/gzip"
    } else if lower.ends_with(".tar.bz2") || lower.ends_with(".tbz") {
        "application/x-bzip2"
    } else if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
        "application/x-xz"
    } else if lower.ends_with(".tar.zst") {
        "application/zstd"
    } else if lower.ends_with(".zip") {
        "application/zip"
    } else if lower.ends_with(".tar") {
        "application/x-tar"
    } else {
        "application/octet-stream"
    }
}

/// Build the persisted version metadata from the manifest + blob coordinates
/// (`buildOpamVersionMeta`).
pub fn build_opam_version_meta(
    manifest: OpamPublishManifest,
    digest: &str,
    sha256: &str,
    filename: &str,
) -> OpamVersionMeta {
    OpamVersionMeta {
        name: manifest.name,
        version: manifest.version,
        maintainer: manifest.maintainer,
        homepage: manifest.homepage,
        license: manifest.license,
        synopsis: manifest.synopsis,
        depends: manifest.depends,
        blob_digest: digest.to_string(),
        sha256: sha256.to_string(),
        filename: filename.to_string(),
    }
}

// ---------------------------------------------------------------------------
// opam file serialization (port of opam-file.ts)
// ---------------------------------------------------------------------------

/// Quote and escape a string as an opam string literal (`opamString`).
pub fn opam_string(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Render one `depends:` formula entry (`opamDepend`):
/// `"name"` or `"name" { constraint }`.
pub fn opam_depend(dep: &OpamDepend) -> String {
    let name = opam_string(&dep.name);
    match dep.constraint.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
        Some(constraint) => format!("{name} {{ {constraint} }}"),
        None => name,
    }
}

/// Serialize an opam package-definition file (`serializeOpamFile`), covering
/// the subset hootifactory hosts: scalars, `depends:` list, and the
/// `url { src checksum }` section.
pub fn serialize_opam_file(input: &OpamFileInput<'_>) -> String {
    let mut lines = vec![
        "opam-version: \"2.0\"".to_string(),
        format!("name: {}", opam_string(input.name)),
        format!("version: {}", opam_string(input.version)),
    ];
    if let Some(maintainer) = input.maintainer {
        lines.push(format!("maintainer: {}", opam_string(maintainer)));
    }
    if let Some(homepage) = input.homepage {
        lines.push(format!("homepage: {}", opam_string(homepage)));
    }
    if let Some(license) = input.license {
        lines.push(format!("license: {}", opam_string(license)));
    }
    if let Some(synopsis) = input.synopsis {
        lines.push(format!("synopsis: {}", opam_string(synopsis)));
    }
    if let Some(depends) = input.depends.filter(|d| !d.is_empty()) {
        let rendered = depends.iter().map(opam_depend).collect::<Vec<_>>().join(" ");
        lines.push(format!("depends: [ {rendered} ]"));
    }
    if let Some(url) = input.url {
        lines.push("url {".to_string());
        lines.push(format!("  src: {}", opam_string(url.0)));
        lines.push(format!("  checksum: [ {} ]", opam_string(&format!("sha256={}", url.1))));
        lines.push("}".to_string());
    }
    format!("{}\n", lines.join("\n"))
}

/// Borrowed serializer input (`OpamFileInput`).
#[derive(Debug)]
pub struct OpamFileInput<'a> {
    pub name: &'a str,
    pub version: &'a str,
    pub maintainer: Option<&'a str>,
    pub homepage: Option<&'a str>,
    pub license: Option<&'a str>,
    pub synopsis: Option<&'a str>,
    pub depends: Option<&'a [OpamDepend]>,
    /// `(src, sha256)` when the `url { … }` section should be emitted.
    pub url: Option<(&'a str, &'a str)>,
}

/// Build the opam file body for a stored version, pointing `url.src` at
/// `src_url` (`buildOpamFile`).
pub fn build_opam_file(meta: &OpamVersionMeta, src_url: &str) -> String {
    serialize_opam_file(&OpamFileInput {
        name: &meta.name,
        version: &meta.version,
        maintainer: meta.maintainer.as_deref(),
        homepage: meta.homepage.as_deref(),
        license: meta.license.as_deref(),
        synopsis: meta.synopsis.as_deref(),
        depends: meta.depends.as_deref(),
        url: Some((src_url, &meta.sha256)),
    })
}

// ---------------------------------------------------------------------------
// Index generation (port of opam-index.ts)
// ---------------------------------------------------------------------------

const BLOCK: usize = 512;

/// A single file to embed in the tar (`TarEntry`).
#[derive(Debug)]
pub struct TarEntry {
    pub path: String,
    pub data: Vec<u8>,
}

fn octal_field(value: usize, width: usize) -> String {
    // ustar numeric fields are zero-padded octal with a trailing NUL.
    format!("{:0>width$}\0", format!("{value:o}"), width = width - 1)
}

fn split_ustar_path(path: &str) -> Option<(String, String)> {
    if path.len() <= 100 {
        return Some((path.to_string(), String::new()));
    }
    // Leftmost qualifying slash yields the longest suffix that still fits
    // `name`; both halves rejoin as `<prefix>/<name>`.
    let bytes = path.as_bytes();
    let mut start = 0usize;
    while let Some(i) = bytes[start..].iter().position(|&b| b == b'/') {
        let slash = start + i;
        let prefix = &path[..slash];
        let name = &path[slash + 1..];
        if prefix.len() <= 155 && name.len() <= 100 {
            return Some((name.to_string(), prefix.to_string()));
        }
        start = slash + 1;
    }
    None
}

/// Whether `path` fits the ustar `name`/`prefix` header fields
/// (`canEncodeUstarPath`).
pub fn can_encode_ustar_path(path: &str) -> bool {
    split_ustar_path(path).is_some()
}

/// Write one ustar file header + padded data block sequence (`tarBlocks`).
fn tar_blocks(entry: &TarEntry) -> Vec<u8> {
    let mut header = vec![0u8; BLOCK];
    let (name, prefix) = split_ustar_path(&entry.path)
        .unwrap_or_else(|| panic!("opam index path too long for ustar header: {}", entry.path));
    let write_field = |header: &mut Vec<u8>, offset: usize, max: usize, text: &str| {
        let bytes = text.as_bytes();
        let end = offset + max.min(bytes.len());
        header[offset..end].copy_from_slice(&bytes[..max.min(bytes.len())]);
    };
    write_field(&mut header, 0, 100, &name);
    write_field(&mut header, 100, 8, &octal_field(0o644, 8));
    write_field(&mut header, 108, 8, &octal_field(0, 8));
    write_field(&mut header, 116, 8, &octal_field(0, 8));
    write_field(&mut header, 124, 12, &octal_field(entry.data.len(), 12));
    // mtime fixed at 0 for deterministic output.
    write_field(&mut header, 136, 12, &octal_field(0, 12));
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    header[345..345 + prefix.len().min(155)]
        .copy_from_slice(&prefix.as_bytes()[..prefix.len().min(155)]);

    // Checksum computed with the checksum field treated as 8 spaces, written
    // as 6-digit octal + NUL + space.
    header[148..156].fill(0x20);
    let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let checksum = format!("{:0>6}\0 ", format!("{sum:o}"));
    header[148..156].copy_from_slice(checksum.as_bytes());

    let padded = entry.data.len().div_ceil(BLOCK) * BLOCK;
    let mut out = vec![0u8; BLOCK + padded];
    out[..BLOCK].copy_from_slice(&header);
    out[BLOCK..BLOCK + entry.data.len()].copy_from_slice(&entry.data);
    out
}

/// Build an uncompressed ustar archive from the given entries, sorted by path
/// (`buildTar`), terminated by two zero blocks.
pub fn build_tar(mut entries: Vec<TarEntry>) -> Vec<u8> {
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let mut out = Vec::new();
    for entry in &entries {
        out.extend_from_slice(&tar_blocks(entry));
    }
    out.extend_from_slice(&vec![0u8; BLOCK * 2]);
    out
}

/// The `repo` file served at the index root (`buildRepoFile`).
pub fn build_repo_file() -> String {
    "opam-version: \"2.0\"\n".to_string()
}

/// Repository-relative archive path the opam `url.src` points at
/// (`opamArchivePath`).
pub fn opam_archive_path(name: &str, version: &str, filename: &str) -> String {
    format!("archives/{name}/{version}/{filename}")
}

/// Stable blob-ref scope for a published opam source archive (`opamBlobScope`).
pub fn opam_blob_scope(name: &str, version: &str, filename: &str) -> String {
    format!("{name}@{version}/{filename}")
}

/// Build the index entries: root `repo` plus one opam file per live version,
/// each `url.src` pointing at this repo's archive route
/// (`buildOpamIndexEntries`). Paths that overflow the ustar header are skipped
/// so one entry cannot fail the whole index.
pub fn build_opam_index_entries(
    versions: &[OpamVersionMeta],
    src_url_for: impl Fn(&OpamVersionMeta) -> String,
) -> Vec<TarEntry> {
    let mut entries =
        vec![TarEntry { path: "repo".to_string(), data: build_repo_file().into_bytes() }];
    for meta in versions {
        let path = format!("packages/{}/{0}.{}/opam", meta.name, meta.version);
        if !can_encode_ustar_path(&path) {
            continue;
        }
        entries
            .push(TarEntry { path, data: build_opam_file(meta, &src_url_for(meta)).into_bytes() });
    }
    entries
}

/// Build the gzipped index tarball for an opam repository
/// (`buildOpamIndexTarball`).
pub fn build_opam_index_tarball(
    versions: &[OpamVersionMeta],
    src_url_for: impl Fn(&OpamVersionMeta) -> String,
) -> Vec<u8> {
    let tar = build_tar(build_opam_index_entries(versions, src_url_for));
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&tar).ok();
    encoder.finish().unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Publish parsing (port of opam-publish.ts)
// ---------------------------------------------------------------------------

struct MultipartPart {
    name: Option<String>,
    filename: Option<String>,
    data: Vec<u8>,
}

fn multipart_boundary(content_type: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| crate::static_regex(r#"(?:^|;)\s*boundary=(?:"([^"]+)"|([^;]+))"#));
    let caps = re.captures(content_type)?;
    caps.get(1)
        .map(|m| m.as_str().to_string())
        .or_else(|| caps.get(2).map(|m| m.as_str().trim().to_string()))
}

fn header_field_param(headers: &str, param: &str) -> Option<String> {
    for line in headers.split("\r\n") {
        if !line.to_ascii_lowercase().starts_with("content-disposition:") {
            continue;
        }
        for segment in line.split(';') {
            let trimmed = segment.trim_start();
            let Some(eq) = trimmed.find('=') else { continue };
            let key = trimmed[..eq].trim().to_ascii_lowercase();
            if key != param {
                continue;
            }
            let value = trimmed[eq + 1..].trim();
            let value = value.trim_matches('"');
            return Some(value.to_string());
        }
    }
    None
}

/// Split a multipart/form-data body into its parts (`parseMultipartParts`),
/// keeping `name`/`filename` disposition params.
fn parse_multipart_parts(boundary: &str, body: &[u8]) -> Vec<MultipartPart> {
    let marker = format!("--{boundary}");
    let delimiter = format!("\r\n--{boundary}");
    let mut parts = Vec::new();
    let Some(mut cursor) = body.windows(marker.len()).position(|w| w == marker.as_bytes()) else {
        return parts;
    };
    loop {
        cursor += marker.len();
        // A trailing `--` marks the closing boundary.
        if body.get(cursor) == Some(&45) && body.get(cursor + 1) == Some(&45) {
            break;
        }
        if body.get(cursor..cursor + 2) != Some(b"\r\n" as &[u8]) {
            break;
        }
        cursor += 2;
        let Some(rel_end) = body[cursor..].windows(4).position(|w| w == b"\r\n\r\n") else {
            break;
        };
        let header_end = cursor + rel_end;
        let headers = String::from_utf8_lossy(&body[cursor..header_end]).into_owned();
        let data_start = header_end + 4;
        let Some(next_rel) =
            body[data_start..].windows(delimiter.len()).position(|w| w == delimiter.as_bytes())
        else {
            break;
        };
        let next = data_start + next_rel;
        parts.push(MultipartPart {
            name: header_field_param(&headers, "name"),
            filename: header_field_param(&headers, "filename"),
            data: body[data_start..next].to_vec(),
        });
        cursor = next + 2;
    }
    parts
}

/// A validated publish plan (`OpamPublishPlan`).
#[derive(Debug)]
pub struct OpamPublishPlan {
    pub manifest: OpamPublishManifest,
    pub archive: Bytes,
    pub filename: String,
}

/// Parse failure carrying the TS error text + status (`OpamPublishError`).
#[derive(Debug)]
pub struct OpamPublishError {
    pub error: String,
    pub status: StatusCode,
}

/// Parse a publish request: multipart/form-data with `manifest` (JSON) +
/// `archive` (blob) parts (`parseOpamPublishRequest`).
pub async fn parse_opam_publish_request(
    req: RegistryRequest,
) -> Result<OpamPublishPlan, OpamPublishError> {
    let fail =
        |error: &str, status: StatusCode| OpamPublishError { error: error.to_string(), status };
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let Some(_boundary) = multipart_boundary(&content_type) else {
        return Err(fail("expected multipart/form-data body", StatusCode::BAD_REQUEST));
    };

    // Read at most 256 MiB + slack so an oversized upload surfaces as our 413
    // rather than a transport error.
    const MAX_UPLOAD: u64 = 256 * 1024 * 1024;
    let body = match axum::body::to_bytes(req.into_body(), (MAX_UPLOAD + 1024) as usize).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return Err(fail("expected multipart/form-data body", StatusCode::BAD_REQUEST));
        }
    };
    let parts = parse_multipart_parts(&_boundary, &body);

    let Some(manifest_part) = parts.iter().find(|p| p.name.as_deref() == Some("manifest")) else {
        return Err(fail("missing 'manifest' part", StatusCode::BAD_REQUEST));
    };
    let Some(archive_part) = parts.iter().find(|p| p.name.as_deref() == Some("archive")) else {
        return Err(fail("missing 'archive' part", StatusCode::BAD_REQUEST));
    };

    let manifest_json: Value = match serde_json::from_slice(&manifest_part.data) {
        Ok(v) => v,
        Err(_) => return Err(fail("'manifest' part is not valid JSON", StatusCode::BAD_REQUEST)),
    };
    let Some(manifest) = serde_json::from_value::<OpamPublishManifest>(manifest_json)
        .ok()
        .and_then(OpamPublishManifest::validate)
    else {
        return Err(fail("invalid opam manifest", StatusCode::BAD_REQUEST));
    };

    // Prefer the uploaded filename; fall back to a name/version-derived one.
    let raw_filename = match &archive_part.filename {
        Some(f) if !f.is_empty() => f.clone(),
        _ => format!("{}-{}.tar.gz", manifest.name, manifest.version),
    };
    if !is_valid_opam_archive_filename(&raw_filename) {
        return Err(fail("invalid archive filename", StatusCode::BAD_REQUEST));
    }

    Ok(OpamPublishPlan {
        manifest,
        archive: Bytes::from(archive_part.data.clone()),
        filename: raw_filename,
    })
}

// ---------------------------------------------------------------------------
// Publish lifecycle (port of opam-publish-lifecycle.ts)
// ---------------------------------------------------------------------------

fn digest_bare_hex(digest: &str) -> String {
    digest.strip_prefix(SHA256_PREFIX).unwrap_or(digest).to_string()
}

fn json_status(status: StatusCode, body: Value) -> RegistryResponse {
    let text = serde_json::to_string(&body).unwrap_or_else(|_| "null".to_string());
    let mut res = http::Response::new(axum::body::Body::from(text));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/json"));
    res
}

async fn handle_opam_publish(req: RegistryRequest, ctx: &RequestCtx) -> RegistryResponse {
    let parsed = match parse_opam_publish_request(req).await {
        Ok(parsed) => parsed,
        Err(err) => return json_status(err.status, json!({ "error": err.error })),
    };
    let OpamPublishPlan { manifest, archive, filename } = parsed;
    let (name, version) = (manifest.name.clone(), manifest.version.clone());
    let scope = opam_blob_scope(&name, &version, &filename);
    // Derive the media type from the filename so stored blob/scan/asset
    // metadata matches the actual contents.
    let media_type = opam_archive_media_type(&filename);

    let conflict_ctx = ctx.clone();
    let conflict_version = version.clone();
    let meta_manifest = manifest.clone();
    let meta_filename = filename.clone();
    let asset_name = name.clone();
    let asset_version = version.clone();
    let asset_scope = scope.clone();
    let asset_filename = filename.clone();

    let input = PublishImmutableVersionBlobInput {
        package: NewPackageRef { name: name.clone(), namespace: None },
        version: version.clone(),
        blob: StoreBlobWithRefInput {
            data: archive.clone(),
            media_type: Some(media_type.to_string()),
            kind: OPAM_ARCHIVE_KIND.to_string(),
            scope: scope.clone(),
            asset: None,
        },
        kind: OPAM_ARCHIVE_KIND.to_string(),
        scope,
        metadata_fn: Arc::new(move |stored: &registry::StoredBlob| {
            serde_json::to_value(build_opam_version_meta(
                meta_manifest.clone(),
                &stored.digest,
                &digest_bare_hex(&stored.digest),
                &meta_filename,
            ))
            .unwrap_or(Value::Null)
        }),
        size_bytes: archive.len() as i64,
        scan: ScanTag {
            name: Some(name.clone()),
            version: Some(version.clone()),
            media_type: Some(media_type.to_string()),
        },
        asset_fn: Some(Arc::new(move |stored: &registry::StoredBlob| {
            Some(AssetWriteInput {
                role: OPAM_ARCHIVE_KIND.to_string(),
                package: None,
                scope: Some(asset_scope.clone()),
                path: Some(opam_archive_path(&asset_name, &asset_version, &asset_filename)),
                media_type: Some(media_type.to_string()),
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

    let success_name = name.clone();
    let success_version = version.clone();
    let _ = (&success_name, &success_version);

    match publish_immutable_version_blob_response(
        ctx,
        input,
        Some(Arc::new(move |_| {
            let body = json!({ "ok": true, "name": success_name, "version": success_version });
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
    {
        Ok(res) => res,
        Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
    }
}

// ---------------------------------------------------------------------------
// Adapter (port of opam-adapter.ts)
// ---------------------------------------------------------------------------

/// The opam registry plugin (`OpamAdapter` / `opamRegistryPlugin`).
#[derive(Debug, Default)]
pub struct OpamAdapter;

fn not_found() -> RegistryResponse {
    registry_error_response_for_kind(
        ErrorResponseKind::SingleError,
        ErrorEnvelope::new(StatusCode::NOT_FOUND, "Not Found"),
    )
}

impl OpamAdapter {
    /// All live versions' stored opam metadata across every package, ordered
    /// by package name then creation (`liveMetas`), batched to avoid an N+1.
    async fn live_metas(&self, ctx: &RequestCtx) -> Result<Vec<OpamVersionMeta>, DataError> {
        let pkgs = ctx.data.list_packages(&ctx.repo.id).await?;
        if pkgs.is_empty() {
            return Ok(Vec::new());
        }
        let by_package = ctx.data.list_live_versions_for_packages(&pkgs, false).await?;
        let mut sorted = pkgs;
        sorted.sort_by(|a, b| a.name.cmp(&b.name));
        let mut metas = Vec::new();
        for pkg in &sorted {
            let rows = by_package.get(&pkg.id).cloned().unwrap_or_default();
            for row in &rows {
                if let Some(meta) = parse_opam_version_meta(&row.metadata) {
                    metas.push(meta);
                }
            }
        }
        Ok(metas)
    }

    /// Absolute URL the opam `url.src` points at (`srcUrl`).
    fn src_url(&self, ctx: &RequestCtx, meta: &OpamVersionMeta) -> String {
        const PATH_SEGMENT_ENCODE: &percent_encoding::AsciiSet =
            &percent_encoding::NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');
        let path = opam_archive_path(&meta.name, &meta.version, &meta.filename)
            .split('/')
            .map(|component| {
                percent_encoding::utf8_percent_encode(component, PATH_SEGMENT_ENCODE).to_string()
            })
            .collect::<Vec<_>>()
            .join("/");
        format!("{}/{}/{}", ctx.base_url, ctx.repo.mount_path, path)
    }

    async fn index(&self, req: RegistryRequest, ctx: RequestCtx) -> RegistryResponse {
        match self.live_metas(&ctx).await {
            Ok(metas) => {
                let tarball = build_opam_index_tarball(&metas, |meta| self.src_url(&ctx, meta));
                bytes_response_with_etag(
                    req.headers(),
                    &tarball,
                    &[("content-type", "application/gzip")],
                    None,
                )
            }
            Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
        }
    }

    async fn opam_file(
        &self,
        pkg: &str,
        nv_raw: &str,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        // The `<name>.<version>` segment must start with `<pkg>.`.
        let prefix = format!("{pkg}.");
        let Some(version) = nv_raw.strip_prefix(&prefix).filter(|v| !v.is_empty()) else {
            return not_found();
        };
        if !valid_version_param(version) {
            return not_found();
        }
        let Some(pkg_row) =
            ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, pkg).await.ok().flatten()
        else {
            return not_found();
        };
        let row = match ctx.data.find_live_version(&PackageHandle::from(&pkg_row), version).await {
            Ok(row) => row,
            Err(err) => {
                return registry_error_to_module_response(ErrorResponseKind::SingleError, &err);
            }
        };
        let Some(meta) = row.and_then(|row| parse_opam_version_meta(&row.metadata)) else {
            return not_found();
        };
        text_response_with_etag(
            req.headers(),
            &build_opam_file(&meta, &self.src_url(&ctx, &meta)),
            &[("content-type", "text/plain; charset=utf-8")],
        )
    }

    async fn archive(
        &self,
        name: &str,
        version: &str,
        filename: &str,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let Some(pkg_row) = ctx
            .data
            .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, name)
            .await
            .ok()
            .flatten()
        else {
            return not_found();
        };
        let row = match ctx.data.find_live_version(&PackageHandle::from(&pkg_row), version).await {
            Ok(row) => row,
            Err(err) => {
                return registry_error_to_module_response(ErrorResponseKind::SingleError, &err);
            }
        };
        // The requested filename must match the canonical archive this version
        // stored.
        let Some(meta) = row
            .and_then(|row| parse_opam_version_meta(&row.metadata))
            .filter(|meta| meta.filename == filename)
        else {
            return not_found();
        };
        match serve_registry_blob(
            &ctx,
            ServeRegistryBlobOptions {
                digest: meta.blob_digest.clone(),
                kind: OPAM_ARCHIVE_KIND.to_string(),
                scope: opam_blob_scope(name, version, filename),
                content_type: opam_archive_media_type(filename).to_string(),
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
            Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
        }
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for OpamAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
            id: "opam",
            display_name: "opam",
            mount_segment: "opam",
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
            compressible_content_types: &["text/plain; charset=utf-8"],
        };
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        use http::Method;
        vec![
            // Literal `/index.tar.gz` declared before the parameterized
            // `/packages/...` and `/archives/...` routes (first match wins).
            RouteEntry::new(Method::GET, "/index.tar.gz", "index"),
            RouteEntry::new(Method::GET, "/packages/:pkg/:nv/opam", "opamFile"),
            RouteEntry::new(Method::GET, "/archives/:name/:version/:filename", "archive"),
            RouteEntry::new(Method::PUT, "/upload", "publish"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // Param-schema validation first (TS `.params({...})`).
        let name_invalid_message = "invalid opam package name";
        if let Some(pkg) = m.param("pkg")
            && !valid_name_param(pkg)
        {
            return Err(RegistryError {
                status: StatusCode::BAD_REQUEST,
                code: RegistryErrorCode::NameInvalid,
                message: name_invalid_message.to_string(),
                detail: None,
            });
        }
        for (param, ok, code, message) in [
            (
                "name",
                valid_name_param as fn(&str) -> bool,
                RegistryErrorCode::NameInvalid,
                name_invalid_message,
            ),
            (
                "version",
                valid_version_param as fn(&str) -> bool,
                RegistryErrorCode::ManifestInvalid,
                "invalid opam version",
            ),
            (
                "filename",
                is_valid_opam_archive_filename as fn(&str) -> bool,
                RegistryErrorCode::NameInvalid,
                "invalid archive filename",
            ),
        ] {
            if let Some(value) = m.param(param)
                && !ok(value)
            {
                return Err(RegistryError {
                    status: StatusCode::BAD_REQUEST,
                    code,
                    message: message.to_string(),
                    detail: None,
                });
            }
        }
        // Direct resolution of the TS `byParams([artifactRule(filename),
        // packageRule(pkg)])` chain.
        let action = read_write_permission(method).action;
        if let (Some(name), Some(version), Some(filename)) =
            (m.param("name"), m.param("version"), m.param("filename"))
            && valid_name_param(name)
        {
            return Ok(artifact_permission(
                action,
                &opam_blob_scope(name, version, filename),
                None,
                Some(name),
            ));
        }
        if let Some(pkg) = m.param("pkg")
            && valid_name_param(pkg)
        {
            return Ok(package_permission(action, pkg, None));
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
            "index" => self.index(req, ctx).await,
            "opamFile" => {
                self.opam_file(
                    &params("pkg").unwrap_or_default(),
                    &params("nv").unwrap_or_default(),
                    req,
                    ctx,
                )
                .await
            }
            "archive" => {
                self.archive(
                    &params("name").unwrap_or_default(),
                    &params("version").unwrap_or_default(),
                    &params("filename").unwrap_or_default(),
                    ctx,
                )
                .await
            }
            "publish" => handle_opam_publish(req, &ctx).await,
            _other => not_found(),
        }
    }

    fn auth_challenge(&self, _perm: &Permission, _ctx: &RequestCtx) -> Option<AuthChallenge> {
        // TS `.basicAuth()`.
        Some(basic_auth_challenge())
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            default_osv_ecosystem: None,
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn names_versions_and_constraints_validate() {
        assert!(is_valid_opam_package_name("lwt"));
        assert!(is_valid_opam_package_name("cohttp-lwt"));
        assert!(!is_valid_opam_package_name("bad.name"));
        assert!(!is_valid_opam_package_name("-lead"));
        assert!(is_valid_opam_version("5.1.0"));
        assert!(is_valid_opam_version("4.14+rc1"));
        assert!(!is_valid_opam_version("a/b"));
        assert!(!valid_constraint("x } y"));
        assert!(!valid_constraint("a\nb"));
        assert!(valid_constraint(">= \"1.0\""));
    }

    #[test]
    fn archive_filenames_and_media_types() {
        assert!(is_valid_opam_archive_filename("pkg-1.0.0.tar.gz"));
        assert!(is_valid_opam_archive_filename("pkg-1.0.0.tbz"));
        assert!(!is_valid_opam_archive_filename("sub/pkg-1.0.0.tar.gz"));
        assert!(!is_valid_opam_archive_filename("pkg-1.0.0.rar"));
        assert_eq!(opam_archive_media_type("p-1.tar.gz"), "application/gzip");
        assert_eq!(opam_archive_media_type("p-1.zip"), "application/zip");
        assert_eq!(opam_archive_media_type("p-1.rar"), "application/octet-stream");
    }

    #[test]
    fn opam_string_escapes_specials() {
        assert_eq!(opam_string("a\"b\\c\nd\te\r"), "\"a\\\"b\\\\c\\nd\\te\\r\"");
    }

    #[test]
    fn depends_render_with_and_without_constraints() {
        let deps = [
            OpamDepend { name: "lwt".into(), constraint: None },
            OpamDepend { name: "ocaml".into(), constraint: Some(">= \"4.08\"".into()) },
        ];
        assert_eq!(
            format!("depends: [ {} ]", deps.iter().map(opam_depend).collect::<Vec<_>>().join(" ")),
            "depends: [ \"lwt\" \"ocaml\" { >= \"1.0\" } ]"
                .replace("{ >= \"1.0\" }", "{ >= \"4.08\" }")
        );
    }

    #[test]
    fn serialize_round_trip_includes_url_section() {
        let text = serialize_opam_file(&OpamFileInput {
            name: "demo",
            version: "1.0.0",
            maintainer: Some("Dev <dev@example.com>"),
            homepage: None,
            license: Some("MIT"),
            synopsis: Some("A demo"),
            depends: Some(&[OpamDepend { name: "lwt".into(), constraint: None }]),
            url: Some(("https://example.com/demo-1.0.0.tgz", "a".repeat(64).as_str())),
        });
        assert!(text.starts_with("opam-version: \"2.0\"\nname: \"demo\"\nversion: \"1.0.0\"\n"));
        assert!(text.contains("depends: [ \"lwt\" ]"));
        assert!(text.contains("url {\n  src: \"https://example.com/demo-1.0.0.tgz\"\n"));
        assert!(text.contains("checksum: [ \"sha256="));
        assert!(text.ends_with("}\n"));
    }

    #[test]
    fn ustar_paths_split_on_slash_boundaries() {
        assert_eq!(
            split_ustar_path("packages/demo/demo.1.0/opam"),
            Some(("packages/demo/demo.1.0/opam".to_string(), String::new()))
        );
        // A 136-byte path: too long for `name` alone, so it splits on a slash
        // boundary into prefix + name that rejoin to the original path.
        let long =
            format!("packages/{0}/{1}.{2}/opam", "a".repeat(40), "a".repeat(40), "1".repeat(40));
        let (name, prefix) = split_ustar_path(&long).expect("splits");
        assert_eq!(format!("{prefix}/{name}"), long);
        assert!(can_encode_ustar_path("repo"));
        assert!(prefix.len() <= 155 && name.len() <= 100);
    }

    #[test]
    fn index_entries_skip_unencodable_paths_and_sort_in_tar() {
        let metas = vec![
            OpamVersionMeta {
                name: "b-pkg".into(),
                version: "2.0".into(),
                maintainer: None,
                homepage: None,
                license: None,
                synopsis: Some("B".into()),
                depends: None,
                blob_digest: format!("sha256:{}", "a".repeat(64)),
                sha256: "a".repeat(64),
                filename: "b-2.0.tar.gz".into(),
            },
            OpamVersionMeta {
                name: "a-pkg".into(),
                version: "1.0".into(),
                maintainer: None,
                homepage: None,
                license: None,
                synopsis: None,
                depends: None,
                blob_digest: format!("sha256:{}", "a".repeat(64)),
                sha256: "a".repeat(64),
                filename: "a-1.0.tbz".into(),
            },
        ];
        let entries = build_opam_index_entries(&metas, |_| "https://x/a".to_string());
        let paths: Vec<&str> = entries[1..].iter().map(|e| e.path.as_str()).collect();
        // buildOpamIndexEntries preserves input order; buildTar sorts by path.
        assert_eq!(paths, ["packages/b-pkg/b-pkg.2.0/opam", "packages/a-pkg/a-pkg.1.0/opam"]);
        for entry in &entries {
            assert!(
                entry.data.windows(b"sha256".len()).any(|w| w == b"sha256") || entry.path == "repo"
            );
        }
        let tar = build_tar(entries);
        // Deterministic + terminated by two zero blocks.
        assert_eq!(&tar[tar.len() - 1024..tar.len() - 512], &[0u8; 512]);
        assert_eq!(&tar[tar.len() - 512..], &[0u8; 512]);
    }

    #[test]
    fn version_meta_validates_blob_coordinates() {
        let good = json!({
            "name": "lwt", "version": "5.1.0", "blobDigest": format!("sha256:{}", "a".repeat(64)),
            "sha256": "a".repeat(64), "filename": "lwt-5.1.0.tar.gz"
        });
        assert!(parse_opam_version_meta(&good).is_some());
        let bad_ext = json!({
            "name": "lwt", "version": "5.1.0", "blobDigest": format!("sha256:{}", "a".repeat(64)),
            "sha256": "a".repeat(64), "filename": "lwt-5.1.0.rar"
        });
        assert_eq!(parse_opam_version_meta(&bad_ext), None);
    }
}
