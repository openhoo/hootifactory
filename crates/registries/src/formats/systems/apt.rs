//! APT (Debian) registry — port of `packages/registry-apt/src`
//! (`apt-adapter.ts`, `apt-index.ts`, `apt-upload-lifecycle.ts`,
//! `apt-validation.ts`, `control-stanza.ts`, `deb-parse.ts`).
//!
//! Clients `PUT` `.deb` files under `/pool/<path>?suite=..&component=..`; the
//! adapter recovers the control stanza from the package's `control.tar.gz`,
//! projects a package/version, and serves generated `Release` +
//! `Packages[.gz]` indexes under `/dists/<suite>/...` whose checksums always
//! match the exact served bytes. `InRelease`/`Release.gpg` are uniformly 404
//! (unsigned v1 — the TS package implements no signing surface, so none is
//! ported here).
//!
//! Deviations from TS (documented):
//! - **Storage projection**: the frozen `REGISTRY_DATA_V1` seam keys package
//!   versions by `(package, version)` and cannot represent the same deb
//!   name+version across multiple suites/components/architectures (TS keyed
//!   the Packages index off per-asset rows). Each pool file therefore becomes
//!   its own package named by the full pool path, with the deb version as the
//!   version row, and the whole index entry (controlText/md5/sha256/debSize/
//!   package/version/architecture/suite/component/deps) persisted in the
//!   version metadata. Wire output (Packages/Release bytes) is identical.
//! - **Snapshot cache**: TS caches the built snapshot for 5s per repo; here it
//!   is rebuilt per request. The builder is deterministic, so served bytes are
//!   identical — the cache is a pure performance optimization.
//! - **Duplicate check**: TS `assets.findByScope({includeDeleted: true})`
//!   409s even tombstoned paths; the seam's `find_asset_by_scope` only sees
//!   live assets, so a retention-deleted path may be re-uploaded (and then
//!   conflicts on the version row, still 409).
//! - **gzip container bytes**: `flate2` deflate output differs byte-wise from
//!   `Bun.gzipSync`; Release checksums/sizes are computed over our own bytes,
//!   so clients verify consistently.

use std::collections::BTreeMap;
use std::io::Read as _;

use axum::body::Body;
use bytes::Bytes;
use chrono::{DateTime, TimeZone, Utc};
use flate2::Compression;
use flate2::read::{GzDecoder, GzEncoder};
use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use http::{HeaderMap, HeaderValue, StatusCode};
use registry::{
    ArtifactParamOptions, ArtifactRuleOptions, AssetWriteInput, AuthChallenge, Capabilities,
    CommitOutcome, CommitVersionBlobInput, DependencyScanInput, DependencyScanResult,
    ErrorResponseKind, FindOrCreatePackageInput, ModuleDescriptor, PackageHandle, Permission,
    PermissionInput, RegistryPlugin, RegistryRequest, RegistryResponse, RequestCtx, RouteEntry,
    RouteMatch, ScanProvider, ScanTag, ServeRegistryBlobOptions, StoreBlobWithRefInput,
    VersionDigest, artifact_rule, basic_auth_challenge, by_params, bytes_response_with_etag,
    registry_error_to_module_response, serve_asset_blob, text_response_with_etag,
};
use sha2::{Digest as ShaDigest, Sha256};

/// Blob/asset kind for stored `.deb` files; the scope is the pool path.
pub const APT_DEB_KIND: &str = "apt_deb";
const DEB_MEDIA_TYPE: &str = "application/vnd.debian.binary-package";
const TEXT_PLAIN: &str = "text/plain; charset=utf-8";
/// Version metadata discriminator marking a version row as a stored `.deb`.
const META_KIND: &str = "apt_deb";

// ---- validation (apt-validation.ts) -----------------------------------------

pub fn is_valid_suite(suite: &str) -> bool {
    suite.len() <= 128
        && suite.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && suite
            .bytes()
            .skip(1)
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn is_valid_component(component: &str) -> bool {
    component.len() <= 64
        && component.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && component.bytes().skip(1).all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn is_valid_arch(arch: &str) -> bool {
    if arch.is_empty() || arch.len() > 32 || arch.starts_with('-') || arch.ends_with('-') {
        return false;
    }
    arch.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Pool path under `pool/`, ending in `.deb`, with no traversal.
pub fn is_safe_pool_path(path: &str) -> bool {
    fn shape_ok(path: &str) -> bool {
        let bytes = path.as_bytes();
        if bytes.len() > 1024 || !path.starts_with("pool/") || !path.ends_with(".deb") {
            return false;
        }
        // `pool/` prefix then `^[A-Za-z0-9][A-Za-z0-9._~:+/-]*\.deb$` on the rest.
        let rest = &bytes["pool/".len()..bytes.len() - ".deb".len()];
        let Some((&first, tail)) = rest.split_first() else { return false };
        let body_ok = |b: u8| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b':' | b'+' | b'/')
        };
        first.is_ascii_alphanumeric() && tail.iter().all(|&b| body_ok(b))
    }
    shape_ok(path) && !path.contains("..") && !path.contains("//")
}

/// Extract the architecture from a `binary-<arch>` directory segment.
pub fn arch_from_dir(dir: &str) -> Option<&str> {
    let arch = dir.strip_prefix("binary-")?;
    is_valid_arch(arch).then_some(arch)
}

// ---- control-stanza.ts -------------------------------------------------------

/// Parse `Field: value` lines with space/tab-prefixed continuation lines folded
/// into the previous field; a blank line terminates the stanza.
pub fn parse_control_fields(text: &str) -> BTreeMap<String, String> {
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    let mut key: Option<String> = None;
    for line in text.split('\n') {
        if line.trim().is_empty() {
            key = None;
            continue;
        }
        if (line.starts_with(' ') || line.starts_with('\t'))
            && let Some(k) = key.clone()
        {
            fields.entry(k).and_modify(|v| v.push_str(&format!("\n{line}")));
            continue;
        }
        let Some(idx) = line.find(':') else {
            key = None;
            continue;
        };
        let k = line[..idx].trim().to_string();
        let value = &line[idx + 1..];
        let value = value.strip_prefix(' ').unwrap_or(value);
        fields.insert(k.clone(), value.to_string());
        key = Some(k);
    }
    fields
}

fn strip_paren_groups(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut depth = 0usize;
    for ch in value.chars() {
        match ch {
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            ')' => {}
            c if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

/// Bare dependency names from a `Depends:` value (first alternative, no version/arch).
pub fn parse_depends(value: Option<&str>) -> Vec<String> {
    let Some(value) = value else { return Vec::new() };
    value
        .split(',')
        .filter_map(|part| {
            let name = strip_paren_groups(part.split('|').next()?);
            let name = name.trim();
            let name = match name.find(':') {
                Some(colon) => &name[..colon],
                None => name,
            };
            let name = name.trim();
            (!name.is_empty()).then(|| name.to_string())
        })
        .collect()
}

// ---- deb-parse.ts ------------------------------------------------------------

const AR_MAGIC: &[u8; 8] = b"!<arch>\n";
const MAX_CONTROL_TAR_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebInfo {
    pub control_text: String,
    pub md5: String,
    pub sha256: String,
    pub size: usize,
}

/// Why a `.deb` could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebParseReason {
    Malformed,
    UnsupportedCompression,
}

/// Parse a `.deb` (a GNU `ar` archive of `debian-binary`, `control.tar.*`,
/// `data.tar.*`) and extract the `control` stanza from `control.tar[.gz]`
/// plus whole-file md5/sha256/size. v1 supports gzip (or uncompressed)
/// `control.tar`; xz/zstd are reported as [`DebParseReason::UnsupportedCompression`].
pub fn parse_deb(bytes: &[u8]) -> Result<DebInfo, DebParseReason> {
    if bytes.len() < 8 || &bytes[..8] != AR_MAGIC {
        return Err(DebParseReason::Malformed);
    }
    let mut offset = 8usize;
    let mut control_text: Option<String> = None;
    while offset + 60 <= bytes.len() {
        let header = &bytes[offset..offset + 60];
        let name_end = header[..16].iter().position(|&b| b == 0).unwrap_or(16);
        let name = String::from_utf8_lossy(&header[..name_end]);
        let name = name.trim().trim_end_matches('/');
        let size_str = String::from_utf8_lossy(&header[48..58]).trim().to_string();
        let size: usize = size_str.parse().map_err(|_| DebParseReason::Malformed)?;
        let data_start = offset + 60;
        if data_start + size > bytes.len() {
            return Err(DebParseReason::Malformed);
        }
        if name.starts_with("control.tar") {
            match extract_control(name, &bytes[data_start..data_start + size]) {
                Ok(text) => control_text = Some(text),
                // Malformed control member: keep scanning (mirrors TS, which
                // only aborts on unsupported compression here).
                Err(DebParseReason::Malformed) => {}
                Err(DebParseReason::UnsupportedCompression) => {
                    return Err(DebParseReason::UnsupportedCompression);
                }
            }
        }
        offset = data_start + size + (size % 2);
    }
    let Some(control_text) = control_text else {
        return Err(DebParseReason::Malformed);
    };
    Ok(DebInfo {
        control_text: trim_trailing_whitespace(&control_text).to_string(),
        md5: crate::formats::systems::support::md5_hex(bytes),
        sha256: hooti_core::compute_digest(bytes).hex().to_string(),
        size: bytes.len(),
    })
}

/// Decompress a gzip member, bounded like TS `gunzipSync({maxOutputLength})`.
fn gunzip_bounded(data: &[u8]) -> Option<Vec<u8>> {
    let decoder = GzDecoder::new(data);
    let mut out = Vec::new();
    let mut limited = decoder.take((MAX_CONTROL_TAR_BYTES + 1) as u64);
    std::io::Read::read_to_end(&mut limited, &mut out).ok()?;
    (out.len() <= MAX_CONTROL_TAR_BYTES).then_some(out)
}

fn extract_control(name: &str, data: &[u8]) -> Result<String, DebParseReason> {
    let tar: Vec<u8> = match name {
        "control.tar.gz" => gunzip_bounded(data).ok_or(DebParseReason::Malformed)?,
        "control.tar" => data.to_vec(),
        _ => return Err(DebParseReason::UnsupportedCompression),
    };
    read_tar_file(&tar, &["control", "./control"])
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .ok_or(DebParseReason::Malformed)
}

/// Walk a tar stream looking for one of `wanted`; mirrors the TS hand-rolled
/// 512-byte-header reader (≤256 entries scanned, NUL-terminated names).
fn read_tar_file(tar: &[u8], wanted: &[&str]) -> Option<Vec<u8>> {
    let mut offset = 0usize;
    let mut scanned = 0usize;
    while offset + 512 <= tar.len() && scanned < 256 {
        let header = &tar[offset..offset + 512];
        let name_end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = String::from_utf8_lossy(&header[..name_end]);
        if name.is_empty() {
            break;
        }
        let mut size_str = String::new();
        for &code in &header[124..136] {
            if code == 0 || code == 0x20 {
                continue;
            }
            size_str.push(code as char);
        }
        let size: usize =
            if size_str.is_empty() { 0 } else { usize::from_str_radix(size_str.trim(), 8).ok()? };
        let data_start = offset + 512;
        if data_start + size > tar.len() {
            break;
        }
        if wanted.contains(&name.as_ref()) {
            return Some(tar[data_start..data_start + size].to_vec());
        }
        offset = data_start + size.div_ceil(512) * 512;
        scanned += 1;
    }
    None
}

fn trim_trailing_whitespace(value: &str) -> &str {
    value.trim_end_matches([' ', '\t', '\n', '\r', '\u{c}'])
}

// ---- apt-index.ts ------------------------------------------------------------

/// One `.deb` as it appears in the Packages index.
#[derive(Debug, Clone, PartialEq)]
pub struct AptDebEntry {
    pub control_text: String,
    /// Repository-relative pool path, used as the Packages `Filename`.
    pub filename: String,
    pub size: i64,
    pub md5: String,
    pub sha256: String,
    pub package: String,
    pub version: String,
    pub architecture: String,
    pub component: String,
}

/// Generated indexes for one suite: the `Release` text plus per
/// `<component>/binary-<arch>` Packages documents (plain + gzipped).
#[derive(Debug, Clone, PartialEq)]
pub struct AptSnapshot {
    pub release: String,
    /// key = `<component>/binary-<arch>`
    pub packages: BTreeMap<String, AptPackagesEntry>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AptPackagesEntry {
    pub text: String,
    pub gz: Vec<u8>,
}

fn compare(a: &str, b: &str) -> std::cmp::Ordering {
    a.cmp(b)
}

/// gzip with the workspace's deflate implementation (see module deviation note).
fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(data, Compression::default());
    let mut out = Vec::new();
    encoder.read_to_end(&mut out).unwrap_or_else(|e| panic!("in-memory gzip cannot fail: {e}"));
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn sanitize_control_stanza(control_text: &str) -> String {
    let mut lines: Vec<&str> = Vec::new();
    for line in control_text.split('\n') {
        if line.trim().is_empty() {
            break;
        }
        lines.push(line);
    }
    lines.join("\n")
}

/// Concatenated, deterministically-ordered Packages stanzas for one component+arch.
pub fn build_packages_text(entries: &[AptDebEntry]) -> String {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| {
        compare(&a.package, &b.package)
            .then(compare(&a.version, &b.version))
            .then(compare(&a.architecture, &b.architecture))
    });
    sorted
        .iter()
        .map(|entry| {
            format!(
                "{}\nFilename: {}\nSize: {}\nMD5sum: {}\nSHA256: {}\n",
                &sanitize_control_stanza(&entry.control_text),
                entry.filename,
                entry.size,
                entry.md5,
                entry.sha256,
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

struct ReleaseFile {
    path: String,
    size: usize,
    md5: String,
    sha256: String,
}

fn build_release(
    suite: &str,
    components: &[&str],
    architectures: &[&str],
    date: &str,
    files: &[ReleaseFile],
) -> String {
    let mut lines = vec![
        "Origin: Hootifactory".to_string(),
        "Label: Hootifactory".to_string(),
        format!("Suite: {suite}"),
        format!("Codename: {suite}"),
        format!("Date: {date}"),
        format!("Architectures: {}", architectures.join(" ")),
        format!("Components: {}", components.join(" ")),
        "Description: Hootifactory APT repository".to_string(),
        "MD5Sum:".to_string(),
    ];
    lines.extend(files.iter().map(|f| format!(" {} {} {}", f.md5, f.size, f.path)));
    lines.push("SHA256:".to_string());
    lines.extend(files.iter().map(|f| format!(" {} {} {}", f.sha256, f.size, f.path)));
    format!("{}\n", lines.join("\n"))
}

pub fn build_apt_snapshot(suite: &str, date: &str, entries: &[AptDebEntry]) -> AptSnapshot {
    let mut components: Vec<&str> = entries.iter().map(|e| e.component.as_str()).collect();
    components.sort_unstable();
    components.dedup();

    let mut concrete: Vec<&str> = entries
        .iter()
        .filter(|e| e.architecture != "all")
        .map(|e| e.architecture.as_str())
        .collect();
    concrete.sort_unstable();
    concrete.dedup();
    let has_all_only = entries.iter().any(|e| e.architecture == "all");
    let architectures: Vec<&str> = if !concrete.is_empty() {
        concrete
    } else if has_all_only {
        vec!["all"]
    } else {
        Vec::new()
    };

    let mut packages = BTreeMap::new();
    let mut files: Vec<ReleaseFile> = Vec::new();
    for component in &components {
        for arch in &architectures {
            let subset: Vec<AptDebEntry> = entries
                .iter()
                .filter(|e| {
                    &e.component == component
                        && (&e.architecture == arch || e.architecture == "all")
                })
                .cloned()
                .collect();
            let text = build_packages_text(&subset);
            let text_bytes = text.as_bytes();
            let gz = gzip_bytes(text_bytes);
            let key = format!("{component}/binary-{arch}");
            files.push(ReleaseFile {
                path: format!("{key}/Packages"),
                size: text_bytes.len(),
                md5: crate::formats::systems::support::md5_hex(text_bytes),
                sha256: sha256_hex(text_bytes),
            });
            files.push(ReleaseFile {
                path: format!("{key}/Packages.gz"),
                size: gz.len(),
                md5: crate::formats::systems::support::md5_hex(&gz),
                sha256: sha256_hex(&gz),
            });
            packages.insert(key, AptPackagesEntry { text, gz });
        }
    }
    let release = build_release(suite, &components, &architectures, date, &files);
    AptSnapshot { release, packages }
}

/// JS `date.toUTCString().replace("GMT", "UTC")` — RFC 7231 shape with a
/// literal `UTC` zone suffix.
fn format_deb_date(date: DateTime<Utc>) -> String {
    date.format("%a, %d %b %Y %H:%M:%S UTC").to_string()
}

// ---- stored metadata projection ---------------------------------------------

/// The persisted version-metadata shape for one uploaded `.deb` (camelCase
/// keys, mirroring the TS asset metadata plus the seam-widened index fields).
#[allow(clippy::too_many_arguments)] // port parity: TS signature
fn deb_metadata_json(
    info: &DebInfo,
    name: &str,
    version: &str,
    architecture: &str,
    suite: &str,
    component: &str,
    deps: &[String],
    digest: &str,
    pool_path: &str,
) -> serde_json::Value {
    serde_json::json!({
        "kind": META_KIND,
        "controlText": info.control_text,
        "md5": info.md5,
        "sha256": info.sha256,
        "debSize": info.size,
        "package": name,
        "version": version,
        "architecture": architecture,
        "suite": suite,
        "component": component,
        "deps": deps,
        "debDigest": digest,
        "poolPath": pool_path,
    })
}

/// Parse a stored version row back into an index entry (`None` on shape mismatch).
fn deb_entry_from_metadata(
    metadata: &serde_json::Value,
    created_at: DateTime<Utc>,
) -> Option<(AptDebEntry, DateTime<Utc>)> {
    if metadata.get("kind").and_then(serde_json::Value::as_str) != Some(META_KIND) {
        return None;
    }
    let str_at = |key: &str| metadata.get(key).and_then(serde_json::Value::as_str);
    let entry = AptDebEntry {
        control_text: str_at("controlText")?.to_string(),
        filename: str_at("poolPath")?.to_string(),
        size: metadata.get("debSize").and_then(serde_json::Value::as_i64)?,
        md5: str_at("md5")?.to_string(),
        sha256: str_at("sha256")?.to_string(),
        package: str_at("package")?.to_string(),
        version: str_at("version")?.to_string(),
        architecture: str_at("architecture")?.to_string(),
        component: str_at("component")?.to_string(),
    };
    Some((entry, created_at))
}

/// Suite-filtered snapshot build: reads the stored suite straight from the
/// version metadata so entries of other suites never enter the index.
async fn snapshot_for_suite(ctx: &RequestCtx, suite: &str) -> Result<AptSnapshot, RegistryError> {
    let rows: Vec<VersionDigest> = ctx.data.list_repository_version_metadata(None, true).await?;
    let mut entries = Vec::new();
    let mut latest: Option<DateTime<Utc>> = None;
    for row in &rows {
        if row.metadata.get("kind").and_then(serde_json::Value::as_str) != Some(META_KIND) {
            continue;
        }
        if row.metadata.get("suite").and_then(serde_json::Value::as_str) != Some(suite) {
            continue;
        }
        if let Some((entry, created_at)) = deb_entry_from_metadata(&row.metadata, row.created_at) {
            latest = Some(latest.map_or(created_at, |m: DateTime<Utc>| m.max(created_at)));
            entries.push(entry);
        }
    }
    let date = format_deb_date(
        latest.unwrap_or_else(|| Utc.timestamp_opt(0, 0).single().unwrap_or_default()),
    );
    Ok(build_apt_snapshot(suite, &date, &entries))
}

// ---- upload lifecycle (apt-upload-lifecycle.ts) ------------------------------

/// Debian package name: lowercase alnum start, then alnum/`+`/`.`/`-`.
fn is_valid_deb_package_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() <= 128
        && bytes.first().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-')
        })
}

/// Debian version charset bound: alnum plus epoch/upstream/revision punctuation.
fn is_valid_deb_version(version: &str) -> bool {
    let bytes = version.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'~' | b':' | b'-'))
}

fn plain_text(status: StatusCode, body: &str) -> RegistryResponse {
    let mut res = RegistryResponse::new(Body::from(body.to_string()));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    res
}

/// Upload a `.deb` at `pool_path` (already validated) into the given suite and
/// component. Returns the TS wire responses verbatim: 201 empty, 409/415/422
/// plain-text bodies.
#[expect(
    clippy::too_many_lines,
    reason = "linear upload transaction keeps protocol ordering auditable"
)]
async fn handle_apt_upload(
    pool_path: &str,
    suite: &str,
    component: &str,
    data: Bytes,
    ctx: &RequestCtx,
) -> Result<RegistryResponse, RegistryError> {
    let parsed = match parse_deb(&data) {
        Ok(info) => info,
        Err(DebParseReason::UnsupportedCompression) => {
            return Ok(plain_text(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "control.tar.{xz,zst} is unsupported; rebuild the .deb with `dpkg-deb -Zgzip`",
            ));
        }
        Err(DebParseReason::Malformed) => {
            return Ok(plain_text(StatusCode::UNPROCESSABLE_ENTITY, "malformed .deb archive"));
        }
    };

    let fields = parse_control_fields(&parsed.control_text);
    let name = fields.get("Package").map(String::as_str).unwrap_or_default();
    let version = fields.get("Version").map(String::as_str).unwrap_or_default();
    let architecture = fields.get("Architecture").map(String::as_str).unwrap_or_default();
    if name.is_empty()
        || version.is_empty()
        || architecture.is_empty()
        || !is_valid_deb_package_name(name)
        || !is_valid_deb_version(version)
        || !is_valid_arch(architecture)
    {
        return Ok(plain_text(
            StatusCode::UNPROCESSABLE_ENTITY,
            "control is missing or has invalid Package/Version/Architecture",
        ));
    }

    // TS checks `findByScope({includeDeleted: true})` — any prior row 409s.
    // The seam only exposes live assets (see module deviation note); a
    // retention-deleted path re-uploads here and conflicts on commit instead.
    if ctx.data.find_asset_by_scope(APT_DEB_KIND, pool_path).await?.is_some() {
        return Ok(plain_text(StatusCode::CONFLICT, "pool file already exists"));
    }

    let deps = parse_depends(fields.get("Depends").map(String::as_str));
    let scan = ScanTag {
        name: Some(name.to_string()),
        version: Some(version.to_string()),
        media_type: Some(DEB_MEDIA_TYPE.to_string()),
    };

    // Store the blob first (CAS ref created), then project the package and
    // commit the version with the asset attached. On a pre-commit failure the
    // fresh ref is released so a failed upload cannot leak its storage charge;
    // once the version row landed the callee owns the ref (and a version
    // conflict releases it itself).
    let stored = ctx
        .data
        .store_blob_with_ref(StoreBlobWithRefInput {
            data,
            media_type: Some(DEB_MEDIA_TYPE.to_string()),
            kind: APT_DEB_KIND.into(),
            scope: pool_path.to_string(),
            asset: None,
        })
        .await?;

    let metadata = deb_metadata_json(
        &parsed,
        name,
        version,
        architecture,
        suite,
        component,
        &deps,
        &stored.digest,
        pool_path,
    );

    let commit = async {
        let pkg = ctx
            .data
            .find_or_create_package(&FindOrCreatePackageInput {
                name: pool_path.to_string(),
                namespace: None,
            })
            .await?;
        ctx.data
            .commit_or_release_blob(CommitVersionBlobInput {
                stored: stored.clone(),
                kind: APT_DEB_KIND.into(),
                scope: pool_path.to_string(),
                package: PackageHandle::from(&pkg),
                version: version.to_string(),
                metadata: metadata.clone(),
                size_bytes: stored.size,
                scan,
                asset: Some(AssetWriteInput {
                    role: APT_DEB_KIND.into(),
                    package: Some(PackageHandle::from(&pkg)),
                    scope: Some(pool_path.to_string()),
                    path: Some(pool_path.to_string()),
                    media_type: Some(DEB_MEDIA_TYPE.to_string()),
                    size_bytes: Some(stored.size),
                    metadata: Some(metadata.clone()),
                }),
            })
            .await
    }
    .await;

    match commit {
        Ok(CommitOutcome::Created { .. }) => {
            let mut res = RegistryResponse::new(Body::empty());
            *res.status_mut() = StatusCode::CREATED;
            Ok(res)
        }
        Ok(CommitOutcome::Conflict) => {
            // Same pool path re-uploaded after a retention tombstone: the
            // version row still exists, so the write conflicts (409), matching
            // the TS includeDeleted duplicate check.
            Ok(plain_text(StatusCode::CONFLICT, "pool file already exists"))
        }
        Err(err) => {
            // Pre-commit failure: compensate the just-created CAS ref so the
            // failed upload cannot leak its storage charge.
            if stored.ref_created {
                let _ = ctx
                    .data
                    .release_blob_ref(&registry::ServeBlobRefKey {
                        digest: stored.digest.clone(),
                        kind: APT_DEB_KIND.into(),
                        scope: pool_path.to_string(),
                    })
                    .await;
            }
            Err(err)
        }
    }
}

// ---- plugin ------------------------------------------------------------------

/// The APT (Debian) registry adapter.
#[derive(Debug)]
pub struct AptAdapter;

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    id: "apt",
    display_name: "APT",
    mount_segment: "apt",
    aliases: &[],
    capabilities: Capabilities::from_overrides(false, false, false, true),
    accepts_registry_bearer_token: false,
    api_key_headers: &[],
    error_response_kind: ErrorResponseKind::SingleError,
    // TS: `.compressibleHandlers()` with no content types.
    compressible_content_types: &[],
};

impl AptAdapter {
    fn resolve_permission(&self, method: &http::Method, m: &RouteMatch) -> Permission {
        by_params(vec![artifact_rule(ArtifactRuleOptions {
            param: "path",
            base: ArtifactParamOptions {
                artifact_ref: Some(std::sync::Arc::new(|path: &str, _input: &PermissionInput| {
                    Some(format!("pool/{path}"))
                })),
                ..ArtifactParamOptions::default()
            },
        })])
        .resolve_action(method, m)
    }

    /// `GET /dists/:suite/Release`.
    async fn release(
        &self,
        suite: &str,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let snapshot = self.snapshot(ctx, suite).await?;
        Ok(text_response_with_etag(req_headers, &snapshot.release, &[("content-type", TEXT_PLAIN)]))
    }

    /// `GET /dists/:suite/:component/:archdir/Packages[.gz]`.
    async fn packages(
        &self,
        suite: &str,
        component: &str,
        archdir: &str,
        gz: bool,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let Some(arch) = arch_from_dir(archdir) else {
            return Err(Errors::not_found(None));
        };
        let snapshot = self.snapshot(ctx, suite).await?;
        let Some(entry) = snapshot.packages.get(&format!("{component}/binary-{arch}")) else {
            return Err(Errors::not_found(None));
        };
        if !gz {
            return Ok(text_response_with_etag(
                req_headers,
                &entry.text,
                &[("content-type", TEXT_PLAIN)],
            ));
        }
        Ok(bytes_response_with_etag(
            req_headers,
            &entry.gz,
            &[("content-type", "application/gzip")],
            None,
        ))
    }

    /// `GET /pool/:path+` — serve the stored `.deb` via its pool-path asset.
    async fn download(
        &self,
        path: &str,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let pool_path = format!("pool/{path}");
        if !is_safe_pool_path(&pool_path) {
            return Err(RegistryError::new(
                StatusCode::BAD_REQUEST,
                RegistryErrorCode::NameInvalid,
                "invalid pool path",
            ));
        }
        let scope = pool_path.clone();
        serve_asset_blob(
            ctx,
            APT_DEB_KIND,
            &pool_path,
            ServeRegistryBlobOptions {
                digest: String::new(),
                kind: APT_DEB_KIND.into(),
                scope,
                content_type: DEB_MEDIA_TYPE.into(),
                download_filename: None,
                extra_headers: vec![],
                blocked: None,
                req_headers: Some(req_headers.clone()),
                etag: None,
                missing: None,
            },
        )
        .await
    }

    /// `PUT /pool/:path+` — upload a `.deb` (suite/component from the query).
    async fn upload(
        &self,
        path: &str,
        query: Option<&str>,
        body: Body,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let pool_path = format!("pool/{path}");
        if !is_safe_pool_path(&pool_path) {
            return Err(RegistryError::new(
                StatusCode::BAD_REQUEST,
                RegistryErrorCode::NameInvalid,
                "invalid pool path",
            ));
        }
        let params = parse_query(query);
        let suite = params.get("suite").map(String::as_str).unwrap_or("stable");
        let component = params.get("component").map(String::as_str).unwrap_or("main");
        if !is_valid_suite(suite) || !is_valid_component(component) {
            return Ok(plain_text(StatusCode::BAD_REQUEST, "invalid suite or component"));
        }
        let data = match axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await {
            Ok(data) => data,
            // The bounded read crossed maxUploadBytes (generic.rs parity).
            Err(_) => return Ok(plain_text(StatusCode::PAYLOAD_TOO_LARGE, "payload too large")),
        };
        handle_apt_upload(&pool_path, suite, component, data, ctx).await
    }

    async fn snapshot(&self, ctx: &RequestCtx, suite: &str) -> Result<AptSnapshot, RegistryError> {
        snapshot_for_suite(ctx, suite).await
    }
}

/// Split a query string into decoded key/value pairs (`URL.searchParams` shape).
fn parse_query(query: Option<&str>) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let Some(query) = query else { return out };
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let k = percent_encoding::percent_decode_str(k).decode_utf8_lossy().into_owned();
        // `+` means space in application/x-www-form-urlencoded query parsing.
        let v = percent_encoding::percent_decode_str(v).decode_utf8_lossy().replace('+', " ");
        out.insert(k, v);
    }
    out
}

#[async_trait::async_trait]
impl RegistryPlugin for AptAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        vec![
            RouteEntry::new(http::Method::GET, "/dists/:suite/Release", "release"),
            RouteEntry::new(http::Method::GET, "/dists/:suite/InRelease", "inRelease"),
            RouteEntry::new(http::Method::GET, "/dists/:suite/Release.gpg", "releaseSig"),
            RouteEntry::new(
                http::Method::GET,
                "/dists/:suite/:component/:archdir/Packages",
                "packages",
            ),
            RouteEntry::new(
                http::Method::GET,
                "/dists/:suite/:component/:archdir/Packages.gz",
                "packagesGz",
            ),
            RouteEntry::new(http::Method::GET, "/pool/:path+", "download"),
            RouteEntry::new(http::Method::PUT, "/pool/:path+", "upload"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // Param schemas reject before permission resolution (TS `.params()`
        // suite/component schemas → NAME_INVALID).
        if let Some(suite) = m.param("suite")
            && !is_valid_suite(suite)
        {
            return Err(RegistryError::new(
                StatusCode::BAD_REQUEST,
                RegistryErrorCode::NameInvalid,
                "invalid suite",
            ));
        }
        if let Some(component) = m.param("component")
            && !is_valid_component(component)
        {
            return Err(RegistryError::new(
                StatusCode::BAD_REQUEST,
                RegistryErrorCode::NameInvalid,
                "invalid component",
            ));
        }
        Ok(self.resolve_permission(method, m))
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
        let handler_id = m.entry.handler_id;
        let result: Result<RegistryResponse, RegistryError> = match handler_id {
            "release" => {
                let suite = m.param("suite").unwrap_or_default().to_string();
                let headers = req.headers().clone();
                self.release(&suite, &headers, &ctx).await
            }
            // Unsigned v1: both signed-release probes are uniformly 404.
            "inRelease" | "releaseSig" => Err(Errors::not_found(None)),
            "packages" | "packagesGz" => {
                let suite = m.param("suite").unwrap_or_default().to_string();
                let component = m.param("component").unwrap_or_default().to_string();
                let archdir = m.param("archdir").unwrap_or_default().to_string();
                let headers = req.headers().clone();
                self.packages(
                    &suite,
                    &component,
                    &archdir,
                    handler_id == "packagesGz",
                    &headers,
                    &ctx,
                )
                .await
            }
            "download" => {
                let path = m.param("path").unwrap_or_default().to_string();
                let headers = req.headers().clone();
                self.download(&path, &headers, &ctx).await
            }
            "upload" => {
                let path = m.param("path").unwrap_or_default().to_string();
                let query = req.uri().query().map(str::to_string);
                let (_, body) = req.into_parts();
                self.upload(&path, query.as_deref(), body, &ctx).await
            }
            other => {
                tracing::warn!(handler = other, "apt: unknown handler");
                Err(Errors::not_found(None))
            }
        };
        match result {
            Ok(res) => res,
            Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
        }
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            default_osv_ecosystem: Some("Debian:12"),
            dependency_graph: Some(std::sync::Arc::new(|input: &DependencyScanInput| {
                // TS: deps map (name → ""), osvEcosystem from metadata override
                // (static-seam limitation: the override cannot cross as a
                // non-'static str), purlType "deb".
                let deps: Vec<(String, String)> = input
                    .metadata
                    .get("deps")
                    .and_then(serde_json::Value::as_array)
                    .map(|names| {
                        names
                            .iter()
                            .filter_map(serde_json::Value::as_str)
                            .map(|n| (n.to_string(), String::new()))
                            .collect()
                    })
                    .unwrap_or_default();
                DependencyScanResult {
                    deps,
                    osv_ecosystem: Some("Debian:12"),
                    purl_type: Some("deb"),
                }
            })),
            referenced_digests: Some(std::sync::Arc::new(|metadata: &serde_json::Value| {
                metadata
                    .get("debDigest")
                    .and_then(serde_json::Value::as_str)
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

    // ---- apt-validation.test.ts ----

    #[test]
    fn suite_component_arch_tables() {
        assert!(is_valid_suite("stable"));
        assert!(is_valid_suite("bookworm-updates"));
        assert!(!is_valid_suite("../etc"));
        assert!(is_valid_component("main"));
        assert!(is_valid_component("non-free"));
        assert!(is_valid_arch("amd64"));
        assert!(is_valid_arch("all"));
        assert!(is_valid_arch("kfreebsd-amd64"));
        assert!(is_valid_arch("hurd-i386"));
        assert!(!is_valid_arch("AMD64"));
        assert!(!is_valid_arch("-amd64"));
    }

    #[test]
    fn pool_path_requires_prefix_suffix_no_traversal() {
        assert!(is_safe_pool_path("pool/main/h/hootpkg/hootpkg_1.0.0_amd64.deb"));
        assert!(is_safe_pool_path("pool/main/n/nginx/nginx_1.2.3~beta_amd64.deb"));
        assert!(!is_safe_pool_path("pool/../etc/passwd.deb"));
        assert!(!is_safe_pool_path("notpool/x.deb"));
        assert!(!is_safe_pool_path("pool/x.txt"));
    }

    #[test]
    fn arch_from_dir_strips_binary_prefix() {
        assert_eq!(arch_from_dir("binary-amd64"), Some("amd64"));
        assert_eq!(arch_from_dir("binary-all"), Some("all"));
        assert_eq!(arch_from_dir("source"), None);
        assert_eq!(arch_from_dir("binary-../x"), None);
    }

    // ---- control-stanza.test.ts ----

    const CONTROL: &str = "Package: hootpkg\nVersion: 1.0.0\nArchitecture: amd64\nMaintainer: e2e <e2e@hooti.test>\nDepends: libc6 (>= 2.2.5), libfoo:amd64 | libbar\nDescription: a short summary\n a long line\n another long line";

    #[test]
    fn control_fields_fold_continuations() {
        let fields = parse_control_fields(CONTROL);
        assert_eq!(fields.get("Package").unwrap(), "hootpkg");
        assert_eq!(fields.get("Version").unwrap(), "1.0.0");
        assert_eq!(fields.get("Architecture").unwrap(), "amd64");
        assert_eq!(
            fields.get("Description").unwrap(),
            "a short summary\n a long line\n another long line"
        );
    }

    #[test]
    fn depends_takes_first_alternative_dropping_versions_and_arch() {
        assert_eq!(
            parse_depends(Some("libc6 (>= 2.2.5), libfoo:amd64 | libbar, zlib1g")),
            vec!["libc6", "libfoo", "zlib1g"]
        );
        assert!(parse_depends(None).is_empty());
    }

    // ---- apt-index.test.ts ----

    fn entry(pkg: &str, arch: &str, filename: &str) -> AptDebEntry {
        AptDebEntry {
            control_text: format!("Package: {pkg}\nVersion: 1.0\nArchitecture: {arch}"),
            filename: filename.to_string(),
            size: 100,
            md5: format!("md5{pkg}"),
            sha256: format!("sha{pkg}"),
            package: pkg.to_string(),
            version: "1.0".to_string(),
            architecture: arch.to_string(),
            component: "main".to_string(),
        }
    }

    #[test]
    fn packages_stanza_appends_filename_size_checksums() {
        let text =
            build_packages_text(&[entry("pkg", "amd64", "pool/main/p/pkg/pkg_1.0_amd64.deb")]);
        assert!(text.contains("Package: pkg"));
        assert!(text.contains("Filename: pool/main/p/pkg/pkg_1.0_amd64.deb"));
        assert!(text.contains("Size: 100"));
        assert!(text.contains("MD5sum: md5pkg"));
        assert!(text.contains("SHA256: shapkg"));
    }

    #[test]
    fn release_checksums_match_served_packages_bytes() {
        let snapshot = build_apt_snapshot(
            "stable",
            "Thu, 01 Jan 2026 00:00:00 UTC",
            &[entry("pkg", "amd64", "pool/main/p/pkg/pkg_1.0_amd64.deb")],
        );
        let packages = snapshot.packages.get("main/binary-amd64").expect("entry exists");
        let text_bytes = packages.text.as_bytes();
        let sha = sha256_hex(text_bytes);
        assert!(
            snapshot
                .release
                .contains(&format!("{sha} {} main/binary-amd64/Packages", text_bytes.len()))
        );
        let gz_sha = sha256_hex(&packages.gz);
        assert!(
            snapshot
                .release
                .contains(&format!("{gz_sha} {} main/binary-amd64/Packages.gz", packages.gz.len()))
        );
        assert!(snapshot.release.contains("Suite: stable"));
        assert!(snapshot.release.contains("Architectures: amd64"));
        assert!(snapshot.release.contains("Components: main"));
    }

    #[test]
    fn arch_all_packages_fold_into_every_architecture() {
        let snapshot = build_apt_snapshot(
            "stable",
            "date",
            &[
                entry("amd-only", "amd64", "pool/main/a/amd/amd_1.0_amd64.deb"),
                entry("arm-only", "arm64", "pool/main/a/arm/arm_1.0_arm64.deb"),
                entry("common", "all", "pool/main/c/common/common_1.0_all.deb"),
            ],
        );
        assert!(
            snapshot.packages.get("main/binary-amd64").unwrap().text.contains("Package: common")
        );
        assert!(
            snapshot.packages.get("main/binary-arm64").unwrap().text.contains("Package: common")
        );
        assert!(
            !snapshot.packages.get("main/binary-amd64").unwrap().text.contains("Package: arm-only")
        );
    }

    #[test]
    fn injected_stanzas_are_stripped_from_control_text() {
        let malicious = AptDebEntry {
            control_text: "Package: legit\nVersion: 1.0\nArchitecture: amd64\nMaintainer: test\n\nPackage: evil\nProvides: openssl".to_string(),
            filename: "pool/main/l/legit/legit.deb".to_string(),
            size: 100,
            md5: "abc".to_string(),
            sha256: "def".to_string(),
            package: "legit".to_string(),
            version: "1.0".to_string(),
            architecture: "amd64".to_string(),
            component: "main".to_string(),
        };
        let text = build_packages_text(&[malicious]);
        assert!(!text.contains("Package: evil"));
        assert!(!text.contains("Provides: openssl"));
        assert!(text.contains("Package: legit"));
        assert!(text.contains("Filename: pool/main/l/legit/legit.deb"));
    }

    #[test]
    fn arch_all_only_suites_still_generate_packages() {
        let snapshot = build_apt_snapshot(
            "stable",
            "date",
            &[entry("common", "all", "pool/main/c/common/common_1.0_all.deb")],
        );
        assert!(snapshot.release.contains("Architectures: all"));
        assert!(snapshot.release.contains("main/binary-all/Packages"));
        assert!(snapshot.packages.get("main/binary-all").unwrap().text.contains("Package: common"));
    }

    #[test]
    fn release_header_shape_is_byte_stable() {
        let snapshot = build_apt_snapshot("stable", "Thu, 01 Jan 2026 00:00:00 UTC", &[]);
        assert_eq!(
            snapshot.release,
            "Origin: Hootifactory\nLabel: Hootifactory\nSuite: stable\nCodename: stable\nDate: Thu, 01 Jan 2026 00:00:00 UTC\nArchitectures: \nComponents: \nDescription: Hootifactory APT repository\nMD5Sum:\nSHA256:\n"
        );
    }

    // ---- deb-parse.test.ts ----

    fn concat(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    fn tar_entry(name: &str, data: &[u8]) -> Vec<u8> {
        let mut header = vec![0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        let size_octal = format!("{:011o}\0", data.len());
        header[124..124 + size_octal.len()].copy_from_slice(size_octal.as_bytes());
        header[156] = b'0';
        let padded = data.len().div_ceil(512) * 512;
        let mut body = vec![0u8; padded];
        body[..data.len()].copy_from_slice(data);
        concat(&[&header, &body])
    }

    fn make_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in entries {
            out.extend_from_slice(&tar_entry(name, data));
        }
        out.extend_from_slice(&[0u8; 1024]);
        out
    }

    fn ar_header(name: &str, size: usize) -> Vec<u8> {
        let mut header = vec![b' '; 60];
        header[..name.len()].copy_from_slice(name.as_bytes());
        let size_str = size.to_string();
        header[48..48 + size_str.len()].copy_from_slice(size_str.as_bytes());
        header[58] = b'`';
        header[59] = b'\n';
        header
    }

    fn make_ar(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut parts: Vec<Vec<u8>> = vec![AR_MAGIC.to_vec()];
        for (name, data) in members {
            parts.push(ar_header(name, data.len()));
            parts.push(data.clone());
            if data.len() % 2 == 1 {
                parts.push(vec![0x0a]);
            }
        }
        parts.concat()
    }

    fn make_deb(control_text: &str, compression: &str) -> Vec<u8> {
        let control_tar = make_tar(&[("control", control_text.as_bytes())]);
        let control_member = if compression == "gz" {
            ("control.tar.gz", gzip_bytes(&control_tar))
        } else {
            ("control.tar.xz", control_tar)
        };
        let data_tar = make_tar(&[("./usr/share/doc/x/README", b"x")]);
        make_ar(&[
            ("debian-binary", b"2.0\n".to_vec()),
            control_member,
            ("data.tar.gz", gzip_bytes(&data_tar)),
        ])
    }

    const DEB_CONTROL: &str = "Package: hootpkg\nVersion: 1.0.0\nArchitecture: amd64\nMaintainer: e2e <e2e@hooti.test>\nDescription: test package";

    #[test]
    fn parse_deb_extracts_control_and_digests() {
        let deb = make_deb(DEB_CONTROL, "gz");
        let result = parse_deb(&deb).expect("parses");
        assert!(result.control_text.contains("Package: hootpkg"));
        assert_eq!(result.size, deb.len());
        assert_eq!(result.md5.len(), 32);
        assert!(result.md5.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(result.sha256, hooti_core::compute_digest(&deb).hex());
    }

    #[test]
    fn parse_deb_reports_xz_as_unsupported() {
        let deb = make_deb(DEB_CONTROL, "xz");
        assert_eq!(parse_deb(&deb), Err(DebParseReason::UnsupportedCompression));
    }

    #[test]
    fn parse_deb_rejects_non_ar_buffer() {
        assert_eq!(parse_deb(&[1, 2, 3, 4, 5, 6, 7, 8]), Err(DebParseReason::Malformed));
    }

    // ---- metadata projection ----

    #[test]
    fn deb_metadata_roundtrips_through_the_projection() {
        let deb = make_deb(DEB_CONTROL, "gz");
        let info = parse_deb(&deb).expect("parses");
        let meta = deb_metadata_json(
            &info,
            "hootpkg",
            "1.0.0",
            "amd64",
            "stable",
            "main",
            &["libc6".to_string()],
            "sha256:abc",
            "pool/main/h/hootpkg/hootpkg_1.0.0_amd64.deb",
        );
        let (entry, _) =
            deb_entry_from_metadata(&meta, chrono::DateTime::UNIX_EPOCH).expect("parses back");
        assert_eq!(entry.package, "hootpkg");
        assert_eq!(entry.version, "1.0.0");
        assert_eq!(entry.architecture, "amd64");
        assert_eq!(entry.filename, "pool/main/h/hootpkg/hootpkg_1.0.0_amd64.deb");
        assert_eq!(entry.control_text, info.control_text);
        assert_eq!(entry.md5, info.md5);
    }

    // ---- upload validation gates ----

    #[test]
    fn deb_name_and_version_bounds_match_ts_regexes() {
        assert!(is_valid_deb_package_name("hootpkg"));
        assert!(is_valid_deb_package_name("0ad"));
        assert!(!is_valid_deb_package_name("Hoot"));
        assert!(!is_valid_deb_package_name("-lead"));
        assert!(!is_valid_deb_package_name(&"a".repeat(129)));
        assert!(is_valid_deb_version("1.0.0"));
        assert!(is_valid_deb_version("1:2.3~beta-4"));
        assert!(!is_valid_deb_version(""));
        assert!(!is_valid_deb_version("bad space"));
    }

    #[test]
    fn format_deb_date_matches_js_utcstring_shape() {
        let dt = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(format_deb_date(dt), "Thu, 01 Jan 2026 00:00:00 UTC");
        assert_eq!(format_deb_date(chrono::DateTime::UNIX_EPOCH), "Thu, 01 Jan 1970 00:00:00 UTC");
    }
}
