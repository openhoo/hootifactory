//! Go module proxy adapter — port of `packages/registry-go/src`.
//!
//! Implements the GOPROXY read protocol (`@v/list`, `@latest`,
//! `@v/<version>.info|.mod|.zip`) plus a hosted upload endpoint
//! (`PUT /<module>/@v/<version>`): a multipart form carrying the `go.mod`
//! text and the module zip. Uploaded zips are validated exactly like the Go
//! toolchain expects — rooted at `<module>@<version>/`, safe paths, no
//! case-fold collisions, `go.mod` only at the root, bounded entry sizes —
//! before the zip is stored as an immutable version blob (`generic_file`).
//!
//! Capabilities: `virtualizable` only (parity with the TS adapter: no proxy
//! ingest, no virtual metadata merge).

use std::collections::HashSet;
use std::io::Read;
use std::sync::{Arc, LazyLock};

use axum::body::Body;
use bytes::Bytes;
use chrono::{DateTime, SecondsFormat, Utc};
use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use http::{Method, StatusCode};
use regex::Regex;
use registry::{
    ArtifactParamOptions, AssetWriteInput, ErrorResponseKind, NewPackageRef, PackageRow,
    Permission, PermissionResource, PublishImmutableVersionBlobInput, RegistryPlugin,
    RegistryRequest, RegistryResponse, RequestCtx, RouteEntry, RouteMatch, ScanProvider, ScanTag,
    ServeRegistryBlobOptions, StoreBlobWithRefInput, artifact_param_resolver, basic_auth_challenge,
    json_response_with_etag, package_param_resolver, publish_immutable_version_blob_response,
    registry_error_to_module_response, serve_registry_blob, text_response_with_etag,
};
use serde_json::{Value, json};

// ---- go-validation (port of go-validation.ts) -------------------------------

static GO_VERSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    crate::static_regex(r"^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+incompatible)?$")
});
static GO_VERSION_FILE_RE: LazyLock<Regex> =
    LazyLock::new(|| crate::static_regex(r"^.+\.(info|mod|zip)$"));
static GO_PSEUDO_VERSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    crate::static_regex(
        r"^v\d+\.(?:0\.0-|\d+\.\d+-(?:[^+]*\.)?0\.)\d{14}-[A-Za-z0-9]+(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$",
    )
});
static SEMVER_HEAD_RE: LazyLock<Regex> =
    LazyLock::new(|| crate::static_regex(r"^v(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?"));
static MODULE_MAJOR_RE: LazyLock<Regex> = LazyLock::new(|| crate::static_regex(r"/v(\d+)$"));

fn schema_error(code: RegistryErrorCode, message: &str) -> RegistryError {
    RegistryError::new(StatusCode::BAD_REQUEST, code, message).with_detail(json!({
        "formErrors": [],
        "fieldErrors": {},
        "properties": { "input": [{ "code": "custom", "path": [], "message": message }] },
    }))
}

/// Strict stored-version metadata (`GoVersionMetaSchema`).
#[derive(Clone, Debug, PartialEq)]
pub struct GoVersionMeta {
    pub mod_text: String,
    pub zip_digest: String,
    pub zip_size: i64,
    /// RFC 3339 timestamp string as stored.
    pub time: String,
}

/// `parseGoVersionMeta`.
pub fn parse_go_version_meta(value: &Value) -> Option<GoVersionMeta> {
    let obj = value.as_object()?;
    // strictObject: unknown keys reject.
    for key in obj.keys() {
        if !matches!(key.as_str(), "mod" | "zipDigest" | "zipSize" | "time") {
            return None;
        }
    }
    let mod_text = obj.get("mod")?.as_str()?;
    if mod_text.is_empty() || mod_text.len() > 1_000_000 {
        return None;
    }
    let zip_digest = obj.get("zipDigest")?.as_str()?;
    let hex = zip_digest.strip_prefix("sha256:")?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let zip_size = obj.get("zipSize")?.as_i64()?;
    if !(0..=9_007_199_254_740_991).contains(&zip_size) {
        return None;
    }
    let time = obj.get("time")?.as_str()?;
    DateTime::parse_from_rfc3339(time).ok()?;
    Some(GoVersionMeta {
        mod_text: mod_text.to_string(),
        zip_digest: zip_digest.to_string(),
        zip_size,
        time: time.to_string(),
    })
}

/// Decode Go module `!`-escaping (uppercase letter encoded as `!` + lowercase).
/// `None` when the input contains uppercase letters or a malformed escape.
pub fn decode_bang(value: &str) -> Option<String> {
    let chars: Vec<char> = value.chars().collect();
    let mut decoded = String::with_capacity(value.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_ascii_uppercase() {
            return None;
        }
        if c != '!' {
            decoded.push(c);
            i += 1;
            continue;
        }
        let escaped = *chars.get(i + 1)?;
        if !escaped.is_ascii_lowercase() {
            return None;
        }
        decoded.push(escaped.to_ascii_uppercase());
        i += 2;
    }
    Some(decoded)
}

/// Canonical Go semver: `vMAJOR.MINOR.PATCH[-prerelease]`; `+incompatible` is
/// the only accepted build suffix.
pub fn is_canonical_go_version(version: &str) -> bool {
    GO_VERSION_RE.is_match(version)
}

/// `GoModuleSchema`: non-empty path ≤512, no leading `/`, no `\`, no empty/./..
/// segments.
pub fn is_valid_go_module(module: &str) -> bool {
    !module.is_empty()
        && module.len() <= 512
        && !module.starts_with('/')
        && !module.contains('\\')
        && module.split('/').all(|part| !part.is_empty() && part != "." && part != "..")
}

pub fn parse_go_module(input: &str) -> Result<String, RegistryError> {
    let module = decode_bang(input)
        .ok_or_else(|| schema_error(RegistryErrorCode::NameInvalid, "invalid Go module path"))?;
    if is_valid_go_module(&module) {
        Ok(module)
    } else {
        Err(schema_error(RegistryErrorCode::NameInvalid, "invalid Go module path"))
    }
}

pub fn parse_go_version(
    version: &str,
    code: RegistryErrorCode,
    message: &str,
) -> Result<String, RegistryError> {
    if !version.is_empty()
        && version.len() <= 256
        && is_canonical_go_version(version)
        && parse_semver(version).is_some()
    {
        Ok(version.to_string())
    } else {
        Err(schema_error(code, message))
    }
}

/// `GoVersionFileSchema`: `<version>.info|.mod|.zip`, ≤300 chars.
pub fn is_valid_go_version_file(file: &str) -> bool {
    !file.is_empty() && file.len() <= 300 && GO_VERSION_FILE_RE.is_match(file)
}

pub fn is_pseudo_version(version: &str) -> bool {
    GO_PSEUDO_VERSION_RE.is_match(version) && parse_semver(version).is_some()
}

/// Numeric parts + prerelease of a `vX.Y.Z[-pre]` head.
#[derive(Clone, Debug, PartialEq)]
pub struct SemverHead {
    pub nums: [u64; 3],
    pub pre: Option<String>,
}

/// `parseSemver`.
pub fn parse_semver(version: &str) -> Option<SemverHead> {
    let caps = SEMVER_HEAD_RE.captures(version)?;
    let nums = [
        caps.get(1)?.as_str().parse::<u64>().ok()?,
        caps.get(2)?.as_str().parse::<u64>().ok()?,
        caps.get(3)?.as_str().parse::<u64>().ok()?,
    ];
    let pre = caps.get(4).map(|m| m.as_str().to_string());
    if pre.as_ref().is_some_and(|p| !valid_prerelease(p)) {
        return None;
    }
    Some(SemverHead { nums, pre })
}

fn valid_prerelease(prerelease: &str) -> bool {
    prerelease.split('.').all(|part| {
        static PART_RE: LazyLock<Regex> = LazyLock::new(|| crate::static_regex(r"^[0-9A-Za-z-]+$"));
        static NUM_RE: LazyLock<Regex> = LazyLock::new(|| crate::static_regex(r"^(0|[1-9]\d*)$"));
        static DIGITS_RE: LazyLock<Regex> = LazyLock::new(|| crate::static_regex(r"^\d+$"));
        if !PART_RE.is_match(part) {
            return false;
        }
        !DIGITS_RE.is_match(part) || NUM_RE.is_match(part)
    })
}

/// `compareSemver`.
pub fn compare_semver(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (parse_semver(a), parse_semver(b)) {
        (Some(pa), Some(pb)) => {
            for i in 0..3 {
                match pa.nums[i].cmp(&pb.nums[i]) {
                    Ordering::Equal => {}
                    other => return other,
                }
            }
            match (&pa.pre, &pb.pre) {
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(x), Some(y)) => compare_prerelease(x, y),
                (None, None) => Ordering::Equal,
            }
        }
        _ => a.cmp(b),
    }
}

fn compare_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let aa: Vec<&str> = a.split('.').collect();
    let bb: Vec<&str> = b.split('.').collect();
    let max = aa.len().max(bb.len());
    for i in 0..max {
        let x = aa.get(i);
        let y = bb.get(i);
        let (Some(x), Some(y)) = (x, y) else {
            return x.map_or(Ordering::Less, |_| Ordering::Greater);
        };
        let x_num = x.bytes().all(|b| b.is_ascii_digit());
        let y_num = y.bytes().all(|b| b.is_ascii_digit());
        if x_num && y_num {
            let xn: u64 = x.parse().unwrap_or(0);
            let yn: u64 = y.parse().unwrap_or(0);
            match xn.cmp(&yn) {
                std::cmp::Ordering::Equal => {}
                other => return other,
            }
        } else if x_num != y_num {
            return if x_num { Ordering::Less } else { Ordering::Greater };
        } else if x != y {
            return x.cmp(y);
        }
    }
    Ordering::Equal
}

/// `modulePathMajor`: expected major from a `/vN` semantic import suffix.
pub fn module_path_major(module_path: &str) -> Option<u64> {
    let major: u64 = MODULE_MAJOR_RE.captures(module_path)?.get(1)?.as_str().parse().ok()?;
    (major >= 2).then_some(major)
}

/// `pickLatest`: highest release; fall back to prerelease only when none exist.
pub fn pick_latest(versions: &[String]) -> Option<String> {
    let mut sorted: Vec<&String> = versions.iter().collect();
    sorted.sort_by(|a, b| compare_semver(a, b));
    let releases: Vec<&&String> = sorted
        .iter()
        .filter(|v| parse_semver(v).map(|s| s.pre.is_none()).unwrap_or(false))
        .collect();
    let best = if releases.is_empty() { sorted.last() } else { releases.last().copied() };
    best.map(|v| (*v).clone())
}

// ---- go-zip (port of go-zip.ts) ---------------------------------------------

const MAX_ZIP_FILE_BYTES: u64 = 500 * 1024 * 1024;
const MAX_ZIP_CONTENT_BYTES: u64 = 500 * 1024 * 1024;
const MAX_GO_MOD_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LICENSE_BYTES: u64 = 16 * 1024 * 1024;

fn u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(offset..offset + 2)?.try_into().ok()?))
}

fn u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?))
}

/// `decodeModuleDirective`: first uncommented `module <path>` line, quoted or bare.
pub fn decode_module_directive(mod_text: &str) -> Option<String> {
    for line in mod_text.split('\n') {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        static RE: LazyLock<Regex> =
            LazyLock::new(|| crate::static_regex(r#"^module\s+("[^"]*"|\S+)\s*(?://.*)?$"#));
        let caps = RE.captures(trimmed)?;
        let path = caps.get(1)?.as_str();
        return Some(path.trim_matches('"').to_string());
    }
    None
}

fn find_zip_eocd(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 22 {
        return None;
    }
    let min = bytes.len().saturating_sub(65_557);
    let mut offset = bytes.len() - 22;
    loop {
        if u32_le(bytes, offset) == Some(0x06054b50) {
            return Some(offset);
        }
        if offset == min {
            return None;
        }
        offset -= 1;
    }
}

struct ZipEntry {
    name: String,
    method: u16,
    compressed_size: u64,
    uncompressed_size: u64,
    local_offset: u64,
    next_pos: usize,
}

enum ZipErr {
    InvalidCentral,
    Zip64,
    NameTruncated,
    LocalHeaderInvalid,
    LocalNameTruncated,
    LocalNameMismatch,
    DataTruncated,
}

fn read_central_entry(bytes: &[u8], pos: usize) -> Result<ZipEntry, ZipErr> {
    if pos + 46 > bytes.len() || u32_le(bytes, pos) != Some(0x02014b50) {
        return Err(ZipErr::InvalidCentral);
    }
    let method = u16_le(bytes, pos + 10).ok_or(ZipErr::InvalidCentral)?;
    let compressed_size = u32_le(bytes, pos + 20).ok_or(ZipErr::InvalidCentral)? as u64;
    let uncompressed_size = u32_le(bytes, pos + 24).ok_or(ZipErr::InvalidCentral)? as u64;
    let name_len = u16_le(bytes, pos + 28).ok_or(ZipErr::InvalidCentral)? as usize;
    let extra_len = u16_le(bytes, pos + 30).ok_or(ZipErr::InvalidCentral)? as usize;
    let comment_len = u16_le(bytes, pos + 32).ok_or(ZipErr::InvalidCentral)? as usize;
    let local_offset = u32_le(bytes, pos + 42).ok_or(ZipErr::InvalidCentral)? as u64;
    if compressed_size == 0xffff_ffff
        || uncompressed_size == 0xffff_ffff
        || local_offset == 0xffff_ffff
    {
        return Err(ZipErr::Zip64);
    }
    let name_start = pos + 46;
    let name_end = name_start + name_len;
    if name_end > bytes.len() {
        return Err(ZipErr::NameTruncated);
    }
    Ok(ZipEntry {
        name: String::from_utf8_lossy(&bytes[name_start..name_end]).into_owned(),
        method,
        compressed_size,
        uncompressed_size,
        local_offset,
        next_pos: name_end + extra_len + comment_len,
    })
}

fn has_unsafe_zip_path(name: &str) -> bool {
    let path = name.strip_suffix('/').unwrap_or(name);
    if path.is_empty() || path.starts_with('/') || path.contains('\\') {
        return true;
    }
    path.split('/').any(|part| part.is_empty() || part == "." || part == "..")
}

fn read_entry_data<'a>(bytes: &'a [u8], entry: &ZipEntry) -> Result<&'a [u8], ZipErr> {
    let local_offset = entry.local_offset as usize;
    if local_offset + 30 > bytes.len() || u32_le(bytes, local_offset) != Some(0x04034b50) {
        return Err(ZipErr::LocalHeaderInvalid);
    }
    let local_name_len =
        u16_le(bytes, local_offset + 26).ok_or(ZipErr::LocalHeaderInvalid)? as usize;
    let local_extra_len =
        u16_le(bytes, local_offset + 28).ok_or(ZipErr::LocalHeaderInvalid)? as usize;
    let local_name_start = local_offset + 30;
    let local_name_end = local_name_start + local_name_len;
    if local_name_end > bytes.len() {
        return Err(ZipErr::LocalNameTruncated);
    }
    if bytes[local_name_start..local_name_end] != *entry.name.as_bytes() {
        return Err(ZipErr::LocalNameMismatch);
    }
    let data_start = local_name_end + local_extra_len;
    let data_end = data_start + entry.compressed_size as usize;
    if data_end > bytes.len() {
        return Err(ZipErr::DataTruncated);
    }
    Ok(&bytes[data_start..data_end])
}

enum InflateErr {
    TooLarge,
    UnsupportedMethod,
    CannotInflate,
}

/// Raw-DEFLATE inflate bounded by `max_output_length` (`inflateRawSync` parity).
fn inflate_entry_data(
    data: &[u8],
    method: u16,
    max_output_length: u64,
) -> Result<Vec<u8>, InflateErr> {
    use flate2::read::DeflateDecoder;
    if method == 0 {
        return if data.len() as u64 <= max_output_length {
            Ok(data.to_vec())
        } else {
            Err(InflateErr::TooLarge)
        };
    }
    if method != 8 {
        return Err(InflateErr::UnsupportedMethod);
    }
    let mut decoder = DeflateDecoder::new(data);
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match decoder.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() as u64 + n as u64 > max_output_length {
                    return Err(InflateErr::TooLarge);
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(_) => return Err(InflateErr::CannotInflate),
        }
    }
    Ok(out)
}

fn zip_err_message(err: &ZipErr) -> &'static str {
    match err {
        ZipErr::InvalidCentral => "zip central directory entry is invalid",
        ZipErr::Zip64 => "zip64 module zips are not supported",
        ZipErr::NameTruncated => "zip filename is truncated",
        ZipErr::LocalHeaderInvalid => "zip local file header is invalid",
        ZipErr::LocalNameTruncated => "zip local filename is truncated",
        ZipErr::LocalNameMismatch => "zip local filename does not match central directory",
        ZipErr::DataTruncated => "zip entry data is truncated",
    }
}

fn inflate_err_message(err: &InflateErr) -> &'static str {
    match err {
        InflateErr::TooLarge => "zip entry is too large",
        InflateErr::UnsupportedMethod => "zip entry uses an unsupported compression method",
        InflateErr::CannotInflate => "zip entry cannot be inflated",
    }
}

/// Validated module zip outcome (`GoModuleZipValidationResult`).
#[derive(Debug)]
pub enum GoZipValidation {
    Ok { go_mod: String },
    Err(String),
}

/// `validateGoModuleZipResult`.
pub fn validate_go_module_zip_result(
    bytes: &[u8],
    module_name: &str,
    version: &str,
    allow_missing_go_mod: bool,
) -> GoZipValidation {
    if bytes.len() < 22 {
        return GoZipValidation::Err("zip payload is too short".into());
    }
    if bytes.len() as u64 > MAX_ZIP_FILE_BYTES {
        return GoZipValidation::Err("zip file is too large".into());
    }
    let Some(eocd) = find_zip_eocd(bytes) else {
        return GoZipValidation::Err("zip end of central directory not found".into());
    };
    let entries = u16_le(bytes, eocd + 10).unwrap_or(0) as usize;
    let central_size = u32_le(bytes, eocd + 12).unwrap_or(0) as usize;
    let central_offset = u32_le(bytes, eocd + 16).unwrap_or(0) as usize;
    if entries < 1 {
        return GoZipValidation::Err("zip has no entries".into());
    }
    if central_offset + central_size > bytes.len() {
        return GoZipValidation::Err("zip central directory is truncated".into());
    }

    let prefix = format!("{module_name}@{version}/");
    let mut pos = central_offset;
    let mut go_mod: Option<String> = None;
    let mut total_uncompressed: u64 = 0;
    let mut folded_names: HashSet<String> = HashSet::new();

    for _ in 0..entries {
        let entry = match read_central_entry(bytes, pos) {
            Ok(entry) => entry,
            Err(err) => return GoZipValidation::Err(zip_err_message(&err).into()),
        };
        if has_unsafe_zip_path(&entry.name) {
            return GoZipValidation::Err("zip contains an unsafe path".into());
        }
        if !entry.name.starts_with(&prefix) {
            return GoZipValidation::Err("zip entries must be rooted at module@version".into());
        }
        let folded = entry.name.to_lowercase();
        if !folded_names.insert(folded) {
            return GoZipValidation::Err("zip contains case-insensitive path collision".into());
        }
        if entry.uncompressed_size > MAX_ZIP_CONTENT_BYTES.saturating_sub(total_uncompressed) {
            return GoZipValidation::Err("zip contents are too large".into());
        }

        let relative = &entry.name[prefix.len()..];
        let basename = relative.rsplit('/').next().unwrap_or("");
        if basename.eq_ignore_ascii_case("go.mod") && entry.name != format!("{prefix}go.mod") {
            return GoZipValidation::Err("go.mod file not in module root directory".into());
        }
        let is_root_go_mod = entry.name == format!("{prefix}go.mod");
        if is_root_go_mod && entry.uncompressed_size > MAX_GO_MOD_BYTES {
            return GoZipValidation::Err("go.mod is too large".into());
        }
        if entry.name == format!("{prefix}LICENSE") && entry.uncompressed_size > MAX_LICENSE_BYTES {
            return GoZipValidation::Err("LICENSE is too large".into());
        }
        if entry.method != 0 && entry.method != 8 {
            return GoZipValidation::Err("zip entry uses an unsupported compression method".into());
        }

        let data = match read_entry_data(bytes, &entry) {
            Ok(data) => data,
            Err(err) => return GoZipValidation::Err(zip_err_message(&err).into()),
        };
        if entry.method == 0 && data.len() as u64 != entry.uncompressed_size {
            return GoZipValidation::Err("zip entry size does not match header".into());
        }
        if is_root_go_mod {
            let inflated = match inflate_entry_data(
                data,
                entry.method,
                (entry.uncompressed_size + 1).min(MAX_GO_MOD_BYTES + 1),
            ) {
                Ok(inflated) => inflated,
                Err(err) => return GoZipValidation::Err(inflate_err_message(&err).into()),
            };
            if inflated.len() as u64 != entry.uncompressed_size {
                return GoZipValidation::Err("zip entry size does not match header".into());
            }
            go_mod = Some(String::from_utf8_lossy(&inflated).into_owned());
        }
        total_uncompressed += entry.uncompressed_size;
        pos = entry.next_pos;
    }
    if pos > central_offset + central_size {
        return GoZipValidation::Err("zip central directory exceeds declared size".into());
    }
    match go_mod {
        None if allow_missing_go_mod => GoZipValidation::Ok { go_mod: String::new() },
        None => GoZipValidation::Err("zip is missing go.mod".into()),
        Some(go_mod) => GoZipValidation::Ok { go_mod },
    }
}

/// `validateGoModuleZip`: `None` on success, the error string otherwise.
pub fn validate_go_module_zip(bytes: &[u8], module_name: &str, version: &str) -> Option<String> {
    match validate_go_module_zip_result(bytes, module_name, version, false) {
        GoZipValidation::Ok { .. } => None,
        GoZipValidation::Err(error) => Some(error),
    }
}

/// `readZipEntryText`: extract one named entry's text, `None` on any failure.
pub fn read_zip_entry_text(bytes: &[u8], entry_name: &str) -> Option<String> {
    let eocd = find_zip_eocd(bytes)?;
    let entries = u16_le(bytes, eocd + 10)? as usize;
    let central_size = u32_le(bytes, eocd + 12)? as usize;
    let central_offset = u32_le(bytes, eocd + 16)? as usize;
    if central_offset + central_size > bytes.len() {
        return None;
    }
    let mut pos = central_offset;
    for _ in 0..entries {
        let entry = read_central_entry(bytes, pos).ok()?;
        if entry.name == entry_name {
            let data = read_entry_data(bytes, &entry).ok()?;
            let inflated = inflate_entry_data(
                data,
                entry.method,
                (entry.uncompressed_size + 1).min(MAX_GO_MOD_BYTES + 1),
            )
            .ok()?;
            if inflated.len() as u64 != entry.uncompressed_size
                || inflated.len() as u64 > MAX_GO_MOD_BYTES
            {
                return None;
            }
            return Some(String::from_utf8_lossy(&inflated).into_owned());
        }
        pos = entry.next_pos;
    }
    None
}

// ---- go-upload (port of go-upload.ts) ---------------------------------------

/// Buffered upload plan (`GoUploadPlan`).
#[derive(Debug)]
pub struct GoUploadPlan {
    pub version: String,
    pub mod_text: String,
    pub zip_bytes: Vec<u8>,
    pub scope: String,
    pub metadata_time: String,
}

#[derive(Debug)]
pub enum UploadParseFailure {
    Error(&'static str),
}

impl UploadParseFailure {
    fn message(&self) -> &'static str {
        match self {
            UploadParseFailure::Error(msg) => msg,
        }
    }
}

type UploadPlanResult = Result<GoUploadPlan, UploadParseFailure>;

/// Extracted multipart form fields (mirrors `req.formData()` access).
#[derive(Debug)]
pub struct GoUploadForm {
    pub fields: HashMapLikeFields,
    pub zip_bytes: Option<Vec<u8>>,
}

pub type HashMapLikeFields = std::collections::HashMap<String, String>;

/// `parseGoUploadRequest` over an already-extracted form.
pub fn parse_go_upload_form(
    module_name: &str,
    version_raw: &str,
    form: &HashMapLikeFields,
    zip_bytes: Option<Vec<u8>>,
) -> UploadPlanResult {
    let version = decode_bang(version_raw)
        .ok_or(UploadParseFailure::Error("version must be a canonical Go semver (e.g. v1.2.3)"))
        .and_then(|decoded| {
            parse_go_version(&decoded, RegistryErrorCode::ManifestInvalid, "").map_err(|_| {
                UploadParseFailure::Error("version must be a canonical Go semver (e.g. v1.2.3)")
            })
        })?;
    let raw_mod = match form.get("mod") {
        Some(text) => text.clone(),
        None => format!("module {module_name}\n"),
    };
    if raw_mod.is_empty() || raw_mod.len() > 1_000_000 {
        return Err(UploadParseFailure::Error("invalid Go upload form"));
    }
    let Some(zip_bytes) = zip_bytes.filter(|z| !z.is_empty()) else {
        return Err(UploadParseFailure::Error("invalid Go upload form"));
    };
    let scope = format!("{module_name}@{version}.zip");
    Ok(GoUploadPlan {
        version,
        mod_text: raw_mod,
        zip_bytes,
        scope,
        metadata_time: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
    })
}

#[derive(Debug, PartialEq)]
pub struct GoUploadValidationError {
    body: String,
}

impl GoUploadValidationError {
    fn message(&self) -> String {
        self.body.clone()
    }
}

/// `validateGoUploadPlan`.
pub fn validate_go_upload_plan(
    module_name: &str,
    plan: &GoUploadPlan,
) -> Option<GoUploadValidationError> {
    let is_incompatible = plan.version.ends_with("+incompatible");
    let zip_result =
        validate_go_module_zip_result(&plan.zip_bytes, module_name, &plan.version, is_incompatible);
    let zip_go_mod = match zip_result {
        GoZipValidation::Err(error) => {
            return Some(GoUploadValidationError { body: format!("invalid module zip: {error}") });
        }
        GoZipValidation::Ok { go_mod } => go_mod,
    };

    let declared_module = decode_module_directive(&plan.mod_text);
    let zip_module = decode_module_directive(if zip_go_mod.is_empty() {
        plan.mod_text.as_str()
    } else {
        zip_go_mod.as_str()
    });
    if declared_module.as_deref() != Some(module_name) || zip_module.as_deref() != Some(module_name)
    {
        return Some(GoUploadValidationError {
            body: "go.mod module path does not match upload URL".to_string(),
        });
    }

    let path_major = module_path_major(module_name);
    if let Some(ver_major) = parse_semver(&plan.version).map(|s| s.nums[0]) {
        let mismatch = match path_major {
            Some(path_major) => ver_major != path_major,
            None => ver_major >= 2 && !is_incompatible,
        };
        if mismatch {
            return Some(GoUploadValidationError {
                body: "version major does not match module path major suffix".to_string(),
            });
        }
    }
    None
}

// ---- go-upload-lifecycle (port of go-upload-lifecycle.ts) -------------------

fn json_status(status: StatusCode, body: &Value) -> RegistryResponse {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    let mut response = RegistryResponse::new(Body::from(bytes));
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::header::HeaderValue::from_static("application/json; charset=utf-8"),
    );
    response
}

/// `goVersionConflictResponse`.
pub fn go_version_conflict_response() -> RegistryResponse {
    json_status(StatusCode::CONFLICT, &json!({ "error": "version already exists" }))
}

/// `goUploadSuccessResponse`.
pub fn go_upload_success_response(module_name: &str, version: &str) -> RegistryResponse {
    json_status(StatusCode::OK, &json!({ "ok": true, "module": module_name, "version": version }))
}

/// `buildGoPublishedMetadata`.
pub fn build_go_published_metadata(
    mod_text: &str,
    time: &str,
    digest: &str,
    zip_size: usize,
) -> Value {
    json!({
        "mod": mod_text,
        "time": time,
        "zipDigest": digest,
        "zipSize": zip_size,
    })
}

async fn extract_upload_form(
    req_body: Body,
    content_type: Option<http::HeaderValue>,
) -> Result<(HashMapLikeFields, Option<Vec<u8>>), UploadParseFailure> {
    use axum::extract::FromRequest;
    use axum::extract::multipart::Multipart;

    let mut builder = http::Request::builder().method(Method::PUT).uri("/");
    if let Some(content_type) = content_type {
        builder = builder.header(http::header::CONTENT_TYPE, content_type);
    }
    let request =
        builder.body(req_body).map_err(|_| UploadParseFailure::Error("invalid Go upload form"))?;
    let mut multipart = Multipart::from_request(request, &())
        .await
        .map_err(|_| UploadParseFailure::Error("invalid Go upload form"))?;
    let mut fields = HashMapLikeFields::new();
    let mut zip_bytes: Option<Vec<u8>> = None;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|_| UploadParseFailure::Error("invalid Go upload form"))?
    {
        match field.name() {
            Some("zip") => {
                let data = field
                    .bytes()
                    .await
                    .map_err(|_| UploadParseFailure::Error("invalid Go upload form"))?;
                zip_bytes = Some(data.to_vec());
            }
            Some("mod") => {
                let text = field
                    .text()
                    .await
                    .map_err(|_| UploadParseFailure::Error("invalid Go upload form"))?;
                fields.insert("mod".to_string(), text);
            }
            _ => {}
        }
    }
    Ok((fields, zip_bytes))
}

/// `handleGoUpload`.
pub async fn handle_go_upload(
    module_name: &str,
    version_raw: &str,
    req_body: Body,
    content_type: Option<http::HeaderValue>,
    ctx: &RequestCtx,
) -> RegistryResponse {
    let (fields, zip_bytes) = match extract_upload_form(req_body, content_type).await {
        Ok(parts) => parts,
        Err(failure) => {
            return json_status(StatusCode::BAD_REQUEST, &json!({ "error": failure.message() }));
        }
    };
    let plan = match parse_go_upload_form(module_name, version_raw, &fields, zip_bytes) {
        Ok(plan) => plan,
        Err(failure) => {
            return json_status(StatusCode::BAD_REQUEST, &json!({ "error": failure.message() }));
        }
    };

    if let Ok(Some(pkg_row)) =
        ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, module_name).await
    {
        let handle = registry::PackageHandle::from(&pkg_row);
        if ctx.data.version_exists(&handle, &plan.version).await.unwrap_or(false) {
            return go_version_conflict_response();
        }
    }

    if let Some(validation_error) = validate_go_upload_plan(module_name, &plan) {
        return json_status(
            StatusCode::BAD_REQUEST,
            &json!({ "error": validation_error.message() }),
        );
    }

    let upload_ctx = ctx.clone();
    let upload_version = plan.version.clone();
    let module = module_name.to_string();
    let version = plan.version.clone();
    let mod_text = plan.mod_text.clone();
    let metadata_time = plan.metadata_time.clone();
    let zip_size = plan.zip_bytes.len();
    let scope = plan.scope.clone();
    let success_module = module_name.to_string();
    let success_version = plan.version.clone();
    let response = publish_immutable_version_blob_response(
        ctx,
        PublishImmutableVersionBlobInput {
            package: NewPackageRef { name: module.clone(), namespace: None },
            version: version.clone(),
            kind: "generic_file".to_string(),
            scope: scope.clone(),
            blob: StoreBlobWithRefInput {
                data: Bytes::from(plan.zip_bytes.clone()),
                media_type: Some("application/zip".to_string()),
                kind: "generic_file".to_string(),
                scope: scope.clone(),
                asset: None,
            },
            metadata_fn: Arc::new(move |_stored: &registry::StoredBlob| {
                build_go_published_metadata(&mod_text, &metadata_time, &_stored.digest, zip_size)
            }),
            size_bytes: plan.zip_bytes.len() as i64,
            scan: ScanTag {
                name: Some(module.clone()),
                version: Some(version.clone()),
                media_type: Some("application/zip".to_string()),
            },
            asset_fn: Some(Arc::new(move |_stored: &registry::StoredBlob| {
                Some(AssetWriteInput {
                    role: "go_zip".to_string(),
                    scope: Some(scope.clone()),
                    path: Some(format!("{version}.zip")),
                    media_type: Some("application/zip".to_string()),
                    metadata: Some(json!({ "module": module })),
                    ..AssetWriteInput::default()
                })
            })),
            version_conflict: Some(Arc::new(move |pkg: &PackageRow| {
                let ctx = upload_ctx.clone();
                let pkg = pkg.clone();
                let version = upload_version.clone();
                Box::pin(async move {
                    ctx.data
                        .version_exists(&registry::PackageHandle::from(&pkg), &version)
                        .await
                        .unwrap_or(false)
                }) as std::pin::Pin<Box<dyn Future<Output = bool> + Send>>
            })),
        },
        Some(Arc::new(move |_success| {
            let module = success_module.clone();
            let version = success_version.clone();
            Box::pin(async move { go_upload_success_response(&module, &version) })
        })),
        None,
    )
    .await;
    response.unwrap_or_else(|err| {
        registry_error_to_module_response(ErrorResponseKind::SingleError, &err)
    })
}

use std::future::Future;

// ---- adapter ----------------------------------------------------------------

/// The Go module proxy adapter (`GoAdapter`).
#[derive(Debug)]
pub struct GoAdapter {
    descriptor: registry::ModuleDescriptor,
}

impl Default for GoAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl GoAdapter {
    pub fn new() -> Self {
        Self {
            descriptor: registry::ModuleDescriptor {
                id: "go",
                display_name: "Go",
                mount_segment: "go",
                aliases: &[],
                capabilities: registry::Capabilities::from_overrides(false, false, false, true),
                accepts_registry_bearer_token: false,
                api_key_headers: &[],
                error_response_kind: ErrorResponseKind::SingleError,
                compressible_content_types: &["text/plain", "application/json"],
            },
        }
    }

    fn routes() -> Vec<RouteEntry> {
        vec![
            RouteEntry::new(Method::GET, "/:module+/@v/list", "list"),
            RouteEntry::new(Method::GET, "/:module+/@latest", "latest"),
            RouteEntry::new(Method::GET, "/:module+/@v/:file", "file"),
            RouteEntry::new(Method::PUT, "/:module+/@v/:version", "upload"),
        ]
    }

    async fn stored_versions(
        &self,
        ctx: &RequestCtx,
        handle: &registry::PackageHandle,
    ) -> Result<Vec<(VersionRowLite, GoVersionMeta)>, RegistryError> {
        let rows = ctx.data.list_live_versions(handle, Default::default()).await?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let meta = parse_go_version_meta(&row.metadata)?;
                Some((VersionRowLite::from(row), meta))
            })
            .collect())
    }

    async fn require_package(
        &self,
        ctx: &RequestCtx,
        module_name: &str,
    ) -> Result<PackageRow, RegistryError> {
        ctx.data
            .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, module_name)
            .await?
            .ok_or_else(|| Errors::not_found(None))
    }

    /// `@v/list` — live version names minus pseudo-versions; unknown module →
    /// 404 so the client falls through the proxy chain.
    async fn list(
        &self,
        module_name: &str,
        req_headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let pkg = self.require_package(ctx, module_name).await?;
        let names = ctx.data.list_live_version_names(&PackageRow::to_handle(&pkg), false).await?;
        let body =
            names.iter().filter(|v| !is_pseudo_version(v)).cloned().collect::<Vec<_>>().join("\n");
        Ok(text_response_with_etag(
            req_headers,
            &format!("{body}\n"),
            &[("content-type", "text/plain")],
        ))
    }

    /// `@latest` — highest release with its stored publish time.
    async fn latest(
        &self,
        module_name: &str,
        req_headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let pkg = self.require_package(ctx, module_name).await?;
        let rows = self.stored_versions(ctx, &PackageRow::to_handle(&pkg)).await?;
        let latest = pick_latest(&rows.iter().map(|(r, _)| r.version.clone()).collect::<Vec<_>>());
        let row = rows.iter().find(|(r, _)| Some(&r.version) == latest.as_ref());
        let Some((row, meta)) = row else { return Err(Errors::not_found(None)) };
        let time = row.created_at.to_rfc3339_opts(SecondsFormat::Millis, true);
        Ok(json_response_with_etag(
            req_headers,
            &json!({
                "Version": row.version,
                "Time": if meta.time.is_empty() { time } else { meta.time.clone() },
            }),
        ))
    }

    /// `@v/<version>.info|.mod|.zip`.
    async fn file(
        &self,
        module_name: &str,
        file: &str,
        req_headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let pkg = self.require_package(ctx, module_name).await?;
        let dot = file.rfind('.').ok_or_else(|| Errors::not_found(None))?;
        let version =
            decode_bang(&file[..dot]).ok_or_else(|| Errors::not_found(None)).and_then(|v| {
                parse_go_version(&v, RegistryErrorCode::NameInvalid, "invalid Go version")
            })?;
        let ext = &file[dot + 1..];
        let handle = PackageRow::to_handle(&pkg);
        let row = ctx.data.find_live_version(&handle, &version).await?;
        let Some(row) = row else { return Err(Errors::not_found(None)) };
        let Some(meta) = parse_go_version_meta(&row.metadata) else {
            return Err(Errors::not_found(None));
        };
        let fallback_time = row.created_at.to_rfc3339_opts(SecondsFormat::Millis, true);

        match ext {
            "info" => Ok(json_response_with_etag(
                req_headers,
                &json!({
                    "Version": version,
                    "Time": if meta.time.is_empty() { fallback_time } else { meta.time },
                }),
            )),
            "mod" => Ok(text_response_with_etag(
                req_headers,
                &if meta.mod_text.is_empty() {
                    format!("module {module_name}\n")
                } else {
                    meta.mod_text
                },
                &[("content-type", "text/plain")],
            )),
            "zip" => {
                let mut blocked = RegistryResponse::new(Body::from("blocked by scan policy"));
                *blocked.status_mut() = StatusCode::FORBIDDEN;
                serve_registry_blob(
                    ctx,
                    ServeRegistryBlobOptions {
                        digest: meta.zip_digest,
                        kind: "generic_file".to_string(),
                        scope: format!("{module_name}@{version}.zip"),
                        content_type: "application/zip".to_string(),
                        download_filename: None,
                        extra_headers: vec![],
                        blocked: Some(blocked),
                        req_headers: None,
                        etag: None,
                        missing: None,
                    },
                )
                .await
            }
            _ => Err(Errors::not_found(None)),
        }
    }
}

/// Minimal live-version projection used by [`GoAdapter::stored_versions`].
struct VersionRowLite {
    version: String,
    created_at: DateTime<Utc>,
}

impl From<registry::VersionRow> for VersionRowLite {
    fn from(row: registry::VersionRow) -> Self {
        Self { version: row.version, created_at: row.created_at }
    }
}

trait PackageRowExt {
    fn to_handle(&self) -> registry::PackageHandle;
}

impl PackageRowExt for PackageRow {
    fn to_handle(&self) -> registry::PackageHandle {
        registry::PackageHandle::from(self)
    }
}

impl GoAdapter {
    /// Pure (method, match) → permission mapping shared by the trait hook and
    /// tests; never touches the request context.
    fn resolve_permission(
        &self,
        method: &Method,
        m: &RouteMatch,
    ) -> Result<Permission, RegistryError> {
        // Param schemas run BEFORE permission resolution (the TS route table
        // declares a schema only for the `file` param).
        if let Some(file) = m.param("file")
            && !is_valid_go_version_file(file)
        {
            return Err(schema_error(RegistryErrorCode::NameInvalid, "invalid Go version file"));
        }
        let _module = m.param("module").and_then(decode_bang);
        let artifact = artifact_param_resolver(
            "file",
            ArtifactParamOptions {
                normalize: Some(Arc::new(|file: &str, input: &registry::PermissionInput| {
                    let module = input.param("module").and_then(decode_bang);
                    match module {
                        Some(_module) if file.ends_with(".zip") => Some(file.to_string()),
                        _ => None,
                    }
                })),
                package_name: Some(Arc::new(|input: &registry::PermissionInput| {
                    input.param("module").and_then(decode_bang)
                })),
                artifact_ref: Some(Arc::new(|file: &str, input: &registry::PermissionInput| {
                    input.param("module").and_then(decode_bang).map(|m| format!("{m}@{file}"))
                })),
                ..ArtifactParamOptions::default()
            },
        );
        let package = package_param_resolver(
            "module",
            registry::PackageParamOptions {
                normalize: Some(Arc::new(|module: &str, _input: &registry::PermissionInput| {
                    decode_bang(module)
                })),
                ..registry::PackageParamOptions::default()
            },
        );

        // byParams([artifactRule(file), packageRule(module)]): first matching
        // rule wins; the artifact resolver falls back to bare read/write when
        // its normalize rejects, so only hand the package rule a non-artifact
        // outcome.
        let input = registry::PermissionInput::from_match(method, m);
        let artifact_permission = artifact(&input);
        if matches!(artifact_permission.resource, Some(PermissionResource::Artifact { .. })) {
            return Ok(artifact_permission);
        }
        Ok(package(&input))
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for GoAdapter {
    fn descriptor(&self) -> &registry::ModuleDescriptor {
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
        self.resolve_permission(method, m)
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
            "list" | "latest" => {
                let module = match parse_go_module(m.param("module").unwrap_or_default()) {
                    Ok(module) => module,
                    Err(err) => return registry_error_to_module_response(kind, &err),
                };
                if m.entry.handler_id == "list" {
                    self.list(&module, req.headers(), &ctx).await
                } else {
                    self.latest(&module, req.headers(), &ctx).await
                }
            }
            "file" => {
                let module = match parse_go_module(m.param("module").unwrap_or_default()) {
                    Ok(module) => module,
                    Err(err) => return registry_error_to_module_response(kind, &err),
                };
                let file = m.param("file").unwrap_or_default().to_string();
                self.file(&module, &file, req.headers(), &ctx).await
            }
            "upload" => {
                let module = match parse_go_module(m.param("module").unwrap_or_default()) {
                    Ok(module) => module,
                    Err(err) => return registry_error_to_module_response(kind, &err),
                };
                let version = m.param("version").unwrap_or_default().to_string();
                let content_type = req.headers().get(http::header::CONTENT_TYPE).cloned();
                let body = std::mem::replace(req.body_mut(), Body::empty());
                return handle_go_upload(&module, &version, body, content_type, &ctx).await;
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

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            default_osv_ecosystem: Some("Go"),
            dependency_graph: Some(Arc::new(|input: &registry::DependencyScanInput| {
                registry::DependencyScanResult {
                    deps: go_dependency_graph(&input.metadata),
                    osv_ecosystem: Some("Go"),
                    purl_type: Some("golang"),
                }
            })),
            referenced_digests: Some(Arc::new(|metadata: &Value| {
                // referencedDigestPaths("zipDigest")
                metadata
                    .get("zipDigest")
                    .and_then(Value::as_str)
                    .map(|digest| vec![digest.to_string()])
                    .unwrap_or_default()
            })),
        })
    }
}

/// `goDependencyGraph`: single-line and block `require` directives.
fn go_dependency_graph(metadata: &Value) -> Vec<(String, String)> {
    let Some(parsed) = parse_go_version_meta(metadata) else { return Vec::new() };
    let mod_text = parsed.mod_text;
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut in_require_block = false;
    static REQUIRE_BLOCK_RE: LazyLock<Regex> =
        LazyLock::new(|| crate::static_regex(r"^require\s*\($"));
    static REQUIRE_LINE_RE: LazyLock<Regex> =
        LazyLock::new(|| crate::static_regex(r"^require\s+(\S+)\s+(\S+)"));
    static PAIR_RE: LazyLock<Regex> = LazyLock::new(|| crate::static_regex(r"^(\S+)\s+(\S+)"));

    for raw_line in mod_text.split('\n') {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if REQUIRE_BLOCK_RE.is_match(line) {
            in_require_block = true;
            continue;
        }
        if in_require_block && line == ")" {
            in_require_block = false;
            continue;
        }
        let caps =
            if in_require_block { PAIR_RE.captures(line) } else { REQUIRE_LINE_RE.captures(line) };
        if let (Some(_caps), Some(path), Some(ver)) = (
            caps.as_ref(),
            caps.as_ref().and_then(|c| c.get(1)),
            caps.as_ref().and_then(|c| c.get(2)),
        ) {
            entries.push((path.as_str().to_string(), ver.as_str().to_string()));
        }
    }
    entries
}

// ---- tests (ports of the pure *.test.ts cases) ------------------------------

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    const ZIP_DIGEST: &str =
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    // go-zip.test.ts fixture builder

    fn u16_bytes(value: usize) -> Vec<u8> {
        (value as u16).to_le_bytes().to_vec()
    }

    fn u32_bytes(value: usize) -> Vec<u8> {
        (value as u32).to_le_bytes().to_vec()
    }

    struct ZipEntryInput {
        name: String,
        data: Vec<u8>,
        method: u16,
        declared_compressed_size: Option<usize>,
        declared_uncompressed_size: Option<usize>,
        local_name: Option<String>,
    }

    impl ZipEntryInput {
        fn stored(name: &str, data: &str) -> Self {
            Self {
                name: name.into(),
                data: data.as_bytes().to_vec(),
                method: 0,
                declared_compressed_size: None,
                declared_uncompressed_size: None,
                local_name: None,
            }
        }
    }

    fn make_stored_zip(entries: Vec<ZipEntryInput>) -> Vec<u8> {
        let mut locals: Vec<u8> = Vec::new();
        let mut central: Vec<u8> = Vec::new();
        for entry in entries {
            let local_name = entry.local_name.unwrap_or_else(|| entry.name.clone());
            let method = entry.method;
            let compressed = entry.declared_compressed_size.unwrap_or(entry.data.len());
            let uncompressed = entry.declared_uncompressed_size.unwrap_or(entry.data.len());
            let local_offset = locals.len();
            locals.extend(u32_bytes(0x04034b50));
            locals.extend(u16_bytes(20));
            locals.extend(u16_bytes(0));
            locals.extend(u16_bytes(method as usize));
            locals.extend(u16_bytes(0));
            locals.extend(u16_bytes(0));
            locals.extend(u32_bytes(0));
            locals.extend(u32_bytes(compressed));
            locals.extend(u32_bytes(uncompressed));
            locals.extend(u16_bytes(local_name.len()));
            locals.extend(u16_bytes(0));
            locals.extend_from_slice(local_name.as_bytes());
            locals.extend_from_slice(&entry.data);
            central.extend(u32_bytes(0x02014b50));
            central.extend(u16_bytes(20));
            central.extend(u16_bytes(20));
            central.extend(u16_bytes(0));
            central.extend(u16_bytes(method as usize));
            central.extend(u16_bytes(0));
            central.extend(u16_bytes(0));
            central.extend(u32_bytes(0));
            central.extend(u32_bytes(compressed));
            central.extend(u32_bytes(uncompressed));
            central.extend(u16_bytes(entry.name.len()));
            central.extend(u16_bytes(0));
            central.extend(u16_bytes(0));
            central.extend(u16_bytes(0));
            central.extend(u16_bytes(0));
            central.extend(u32_bytes(0));
            central.extend(u32_bytes(local_offset));
            central.extend_from_slice(entry.name.as_bytes());
        }
        let central_offset = locals.len();
        let entry_count = {
            // Recount entries: locals were built one entry at a time.
            let mut n = 0usize;
            let mut cursor = 0usize;
            while cursor < locals.len() {
                let name_len = u16_le(&locals, cursor + 26).unwrap_or(0) as usize;
                let comp = u32_le(&locals, cursor + 18).unwrap_or(0) as usize;
                cursor += 30 + name_len + comp;
                n += 1;
            }
            n
        };
        let mut end = Vec::new();
        end.extend(u32_bytes(0x06054b50));
        end.extend(u16_bytes(0));
        end.extend(u16_bytes(0));
        end.extend(u16_bytes(entry_count));
        end.extend(u16_bytes(entry_count));
        end.extend(u32_bytes(central.len()));
        end.extend(u32_bytes(central_offset));
        end.extend(u16_bytes(0));
        let mut out = locals;
        out.extend(central);
        out.extend(end);
        out
    }

    #[test]
    fn validates_module_zip_root_and_reads_go_mod_text() {
        let zip = make_stored_zip(vec![
            ZipEntryInput::stored("example.com/hoot@v1.2.3/go.mod", "module example.com/hoot\n"),
            ZipEntryInput::stored("example.com/hoot@v1.2.3/hoot.go", "package hoot\n"),
        ]);
        assert_eq!(validate_go_module_zip(&zip, "example.com/hoot", "v1.2.3"), None);
        assert!(matches!(
            validate_go_module_zip_result(&zip, "example.com/hoot", "v1.2.3", false),
            GoZipValidation::Ok { ref go_mod } if go_mod == "module example.com/hoot\n"
        ));
        assert_eq!(
            read_zip_entry_text(&zip, "example.com/hoot@v1.2.3/go.mod"),
            Some("module example.com/hoot\n".to_string())
        );
    }

    #[test]
    fn rejects_unsafe_or_wrongly_rooted_module_zips() {
        let traversal =
            make_stored_zip(vec![ZipEntryInput::stored("../go.mod", "module example.com/hoot\n")]);
        assert_eq!(
            validate_go_module_zip(&traversal, "example.com/hoot", "v1.2.3"),
            Some("zip contains an unsafe path".to_string())
        );
        let wrong_root = make_stored_zip(vec![ZipEntryInput::stored(
            "other.example/hoot@v1.2.3/go.mod",
            "module other.example/hoot\n",
        )]);
        assert_eq!(
            validate_go_module_zip(&wrong_root, "example.com/hoot", "v1.2.3"),
            Some("zip entries must be rooted at module@version".to_string())
        );
    }

    #[test]
    fn enforces_declared_entry_sizes() {
        let oversized = make_stored_zip(vec![ZipEntryInput {
            declared_uncompressed_size: Some(MAX_GO_MOD_BYTES as usize + 1),
            ..ZipEntryInput::stored("example.com/hoot@v1.2.3/go.mod", "module example.com/hoot\n")
        }]);
        assert_eq!(
            validate_go_module_zip(&oversized, "example.com/hoot", "v1.2.3"),
            Some("go.mod is too large".to_string())
        );
        let size_mismatch = make_stored_zip(vec![ZipEntryInput {
            declared_uncompressed_size: Some(999),
            ..ZipEntryInput::stored("example.com/hoot@v1.2.3/go.mod", "module example.com/hoot\n")
        }]);
        assert_eq!(
            validate_go_module_zip(&size_mismatch, "example.com/hoot", "v1.2.3"),
            Some("zip entry size does not match header".to_string())
        );
    }

    #[test]
    fn bounds_the_consumed_go_mod_entry_without_inflating_other_files() {
        // A stored bomb with a lying declared size fails inflation only when it
        // is the go.mod entry.
        let bomb_data = vec![0u8; 64];
        let ok_zip = make_stored_zip(vec![
            ZipEntryInput::stored("example.com/hoot@v1.2.3/go.mod", "module example.com/hoot\n"),
            ZipEntryInput::stored("example.com/hoot@v1.2.3/bomb.bin", "")
                .with_data_and_method(bomb_data.clone(), 8)
                .with_declared_uncompressed(1),
        ]);
        assert_eq!(validate_go_module_zip(&ok_zip, "example.com/hoot", "v1.2.3"), None);

        let bomb_zip = make_stored_zip(vec![
            ZipEntryInput {
                declared_uncompressed_size: Some(1),
                ..ZipEntryInput::stored("example.com/hoot@v1.2.3/go.mod", "")
            }
            .with_data_and_method(bomb_data.clone(), 8),
        ]);
        assert_eq!(
            validate_go_module_zip(&bomb_zip, "example.com/hoot", "v1.2.3"),
            Some("zip entry cannot be inflated".to_string())
        );
        assert_eq!(read_zip_entry_text(&bomb_zip, "example.com/hoot@v1.2.3/go.mod"), None);
    }

    impl ZipEntryInput {
        fn with_declared_uncompressed(mut self, size: usize) -> Self {
            self.declared_uncompressed_size = Some(size);
            self
        }

        fn with_data_and_method(mut self, data: Vec<u8>, method: u16) -> Self {
            let len = data.len();
            self.data = data;
            self.method = method;
            self.declared_compressed_size = Some(len);
            self
        }
    }

    #[test]
    fn rejects_case_fold_collisions_and_nested_go_mod_files() {
        let collision = make_stored_zip(vec![
            ZipEntryInput::stored("example.com/hoot@v1.2.3/go.mod", "module example.com/hoot\n"),
            ZipEntryInput::stored("example.com/hoot@v1.2.3/GO.MOD", "x"),
        ]);
        assert_eq!(
            validate_go_module_zip(&collision, "example.com/hoot", "v1.2.3"),
            Some("zip contains case-insensitive path collision".to_string())
        );
        let nested = make_stored_zip(vec![
            ZipEntryInput::stored("example.com/hoot@v1.2.3/go.mod", "module example.com/hoot\n"),
            ZipEntryInput::stored(
                "example.com/hoot@v1.2.3/sub/go.mod",
                "module example.com/hoot\n",
            ),
        ]);
        assert_eq!(
            validate_go_module_zip(&nested, "example.com/hoot", "v1.2.3"),
            Some("go.mod file not in module root directory".to_string())
        );
    }

    #[test]
    fn decodes_the_first_go_mod_module_directive() {
        assert_eq!(
            decode_module_directive("// comment\nmodule example.com/hoot\n"),
            Some("example.com/hoot".to_string())
        );
        assert_eq!(decode_module_directive("// comment only\n"), None);
        assert_eq!(
            decode_module_directive("module \"example.com/quoted\"\n"),
            Some("example.com/quoted".to_string())
        );
    }

    // go-validation.test.ts

    #[test]
    fn decodes_module_bang_escaping() {
        assert_eq!(
            decode_bang("example.com/!acme/!widget"),
            Some("example.com/Acme/Widget".to_string())
        );
        assert_eq!(decode_bang("example.com/Azure/x"), None);
        assert_eq!(decode_bang("example.com/!Azure/x"), None);
        assert_eq!(decode_bang("example.com/!1/x"), None);
        assert_eq!(decode_bang("example.com/!/x"), None);
    }

    #[test]
    fn validates_and_orders_canonical_go_semver() {
        assert_eq!(parse_semver("v1.2.3"), Some(SemverHead { nums: [1, 2, 3], pre: None }));
        assert_eq!(
            parse_semver("v1.2.3-rc.1"),
            Some(SemverHead { nums: [1, 2, 3], pre: Some("rc.1".into()) })
        );
        assert_eq!(parse_semver("v1.2.3-01"), None);

        let mut versions =
            vec!["v1.0.0".to_string(), "v1.0.0-rc.10".to_string(), "v1.0.0-rc.2".to_string()];
        versions.sort_by(|a, b| compare_semver(a, b));
        assert_eq!(versions, vec!["v1.0.0-rc.2", "v1.0.0-rc.10", "v1.0.0"]);
    }

    #[test]
    fn chooses_latest_release_before_falling_back_to_prerelease() {
        assert_eq!(
            pick_latest(&[
                "v1.1.0-rc.1".to_string(),
                "v1.0.0".to_string(),
                "v1.2.0-beta.1".to_string()
            ]),
            Some("v1.0.0".to_string())
        );
        assert_eq!(
            pick_latest(&["v1.1.0-rc.1".to_string(), "v1.2.0-beta.1".to_string()]),
            Some("v1.2.0-beta.1".to_string())
        );
        assert!(is_pseudo_version("v0.0.0-20260101123456-abcdef123456"));
        assert!(is_pseudo_version("v1.2.3-pre.0.20260101123456-abcdef1234567890"));
        assert!(is_pseudo_version("v1.2.4-0.20260101123456-ABCDEF123456+incompatible"));
        assert!(!is_pseudo_version("v1.2.3"));
    }

    #[test]
    fn parses_stored_go_version_metadata_through_strict_schema() {
        let good = json!({
            "mod": "module example.com/hoot\n",
            "zipDigest": ZIP_DIGEST,
            "zipSize": 123,
            "time": "2026-01-02T03:04:05.000Z",
        });
        assert_eq!(
            parse_go_version_meta(&good),
            Some(GoVersionMeta {
                mod_text: "module example.com/hoot\n".into(),
                zip_digest: ZIP_DIGEST.into(),
                zip_size: 123,
                time: "2026-01-02T03:04:05.000Z".into(),
            })
        );
        assert_eq!(
            parse_go_version_meta(&json!({
                "mod": "module example.com/hoot\n",
                "zipDigest": "not-a-digest",
                "zipSize": 123,
                "time": "2026-01-02T03:04:05.000Z",
            })),
            None
        );
        // strictObject: unknown keys reject.
        assert_eq!(
            parse_go_version_meta(&json!({
                "mod": "module example.com/hoot\n",
                "zipDigest": ZIP_DIGEST,
                "zipSize": 123,
                "time": "2026-01-02T03:04:05.000Z",
                "extra": true,
            })),
            None
        );
    }

    #[test]
    fn extracts_major_version_from_module_path_suffix() {
        assert_eq!(module_path_major("example.com/m"), None);
        assert_eq!(module_path_major("example.com/m/v0"), None);
        assert_eq!(module_path_major("example.com/m/v1"), None);
        assert_eq!(module_path_major("example.com/m/v2"), Some(2));
        assert_eq!(module_path_major("example.com/m/v3"), Some(3));
        assert_eq!(module_path_major("example.com/m/v10"), Some(10));
        assert_eq!(module_path_major("example.com/v2/m"), None);
    }

    // go-upload.test.ts (pure parts)

    fn base_form() -> HashMapLikeFields {
        HashMapLikeFields::from([("mod".to_string(), "module example.com/hoot\n".to_string())])
    }

    #[test]
    fn normalizes_a_valid_go_module_upload_into_a_plan() {
        let zip = make_stored_zip(vec![ZipEntryInput::stored(
            "example.com/hoot@v1.0.0/go.mod",
            "module example.com/hoot\n",
        )]);
        let plan = parse_go_upload_form("example.com/hoot", "v1.0.0", &base_form(), Some(zip))
            .expect("valid plan");
        assert_eq!(plan.version, "v1.0.0");
        assert_eq!(plan.mod_text, "module example.com/hoot\n");
        assert_eq!(plan.scope, "example.com/hoot@v1.0.0.zip");
        assert_eq!(validate_go_upload_plan("example.com/hoot", &plan), None);
    }

    #[test]
    fn defaults_the_mod_field_to_the_upload_url_module() {
        let zip = make_stored_zip(vec![ZipEntryInput::stored(
            "example.com/hoot@v1.0.0/go.mod",
            "module example.com/hoot\n",
        )]);
        let plan = parse_go_upload_form(
            "example.com/hoot",
            "v1.0.0",
            &HashMapLikeFields::new(),
            Some(zip),
        )
        .expect("valid plan");
        assert_eq!(plan.mod_text, "module example.com/hoot\n");
    }

    #[test]
    fn rejects_invalid_module_zips_with_registry_error_payload() {
        let plan = parse_go_upload_form(
            "example.com/hoot",
            "v1.0.0",
            &base_form(),
            Some(make_stored_zip(vec![ZipEntryInput::stored(
                "../go.mod",
                "module example.com/hoot\n",
            )])),
        )
        .expect("plan parses before validation");
        let err = validate_go_upload_plan("example.com/hoot", &plan).expect("rejected");
        assert!(err.message().starts_with("invalid module zip: "));
    }

    #[test]
    fn rejects_disagreeing_go_mod_paths() {
        let plan = parse_go_upload_form(
            "example.com/hoot",
            "v1.0.0",
            &base_form(),
            Some(make_stored_zip(vec![ZipEntryInput::stored(
                "example.com/hoot@v1.0.0/go.mod",
                "module other.example/hoot\n",
            )])),
        )
        .expect("plan parses");
        let err = validate_go_upload_plan("example.com/hoot", &plan).expect("rejected");
        assert_eq!(err.message(), "go.mod module path does not match upload URL");
    }

    #[test]
    fn enforces_module_path_major_suffix_rules() {
        let mk = |name: &str, version: &str| {
            let prefix = format!("{name}@{version}/");
            let mut form = HashMapLikeFields::new();
            form.insert("mod".to_string(), format!("module {name}\n"));
            parse_go_upload_form(
                name,
                version,
                &form,
                Some(make_stored_zip(vec![ZipEntryInput::stored(
                    &format!("{prefix}go.mod"),
                    &format!("module {name}\n"),
                )])),
            )
            .expect("plan parses")
        };
        // v2 without a /v2 suffix and without +incompatible → rejected.
        let err = validate_go_upload_plan("example.com/hoot", &mk("example.com/hoot", "v2.0.0"))
            .expect("rejected");
        assert_eq!(err.message(), "version major does not match module path major suffix");
        // v2 with +incompatible → allowed.
        assert_eq!(
            validate_go_upload_plan(
                "example.com/hoot",
                &mk("example.com/hoot", "v2.0.0+incompatible")
            ),
            None
        );
        // v2 with /v2 suffix → allowed.
        assert_eq!(
            validate_go_upload_plan("example.com/hoot/v2", &mk("example.com/hoot/v2", "v2.1.0")),
            None
        );
    }

    // go-adapter.test.ts (scan provider)

    #[test]
    fn scan_dependency_graph_parses_require_directives() {
        let adapter = GoAdapter::new();
        let scan = adapter.scan_provider().expect("scan provider");
        let graph = scan.dependency_graph.expect("graph")(&registry::DependencyScanInput {
            metadata: json!({
                "mod": "module x\n\nrequire golang.org/x/text v0.3.0\n\nrequire (\n\t// comment\n\trsc.io/quote v1.5.2\n)\n",
                "zipSize": 1,
                "zipDigest": ZIP_DIGEST,
                "time": "2026-01-05T00:00:00.000Z",
            }),
        });
        assert!(graph.deps.contains(&("golang.org/x/text".to_string(), "v0.3.0".to_string())));
        assert!(graph.deps.contains(&("rsc.io/quote".to_string(), "v1.5.2".to_string())));
        assert_eq!(graph.purl_type, Some("golang"));
        assert_eq!(graph.osv_ecosystem, Some("Go"));
    }

    #[test]
    fn scan_referenced_digests_surfaces_the_stored_zip_digest() {
        let adapter = GoAdapter::new();
        let scan = adapter.scan_provider().expect("scan provider");
        let digests = scan.referenced_digests.expect("digests")(&json!({
            "mod": "module x\n",
            "zipSize": 1,
            "zipDigest": ZIP_DIGEST,
            "time": "2026-01-05T00:00:00.000Z",
        }));
        assert_eq!(digests, vec![ZIP_DIGEST.to_string()]);
    }

    #[test]
    fn declares_the_goproxy_route_surface() {
        let routes = GoAdapter::routes();
        let surface: Vec<(&str, &str, &str)> =
            routes.iter().map(|r| (r.method.as_str(), r.pattern, r.handler_id)).collect();
        assert_eq!(
            surface,
            vec![
                ("GET", "/:module+/@v/list", "list"),
                ("GET", "/:module+/@latest", "latest"),
                ("GET", "/:module+/@v/:file", "file"),
                ("PUT", "/:module+/@v/:version", "upload"),
            ]
        );
    }

    #[test]
    fn permission_resolvers_scope_zips_as_artifacts_and_modules_as_packages() {
        let adapter = GoAdapter::new();
        let resolve = |handler: &str, params: &[(&str, &str)], method: &Method| {
            let compiled = registry::compile_routes(GoAdapter::routes())
                .into_iter()
                .find(|r| r.entry.handler_id == handler)
                .unwrap_or_else(|| panic!("no route for {handler}"));
            let entry = compiled.entry;
            let m = RouteMatch {
                path: entry.pattern.to_string(),
                entry,
                params: params.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            };
            adapter.resolve_permission(method, &m)
        };

        let zip_perm = resolve(
            "file",
            &[("module", "example.com/acme/mod"), ("file", "v1.0.0.zip")],
            &Method::GET,
        )
        .expect("permission resolves");
        match zip_perm.resource {
            Some(PermissionResource::Artifact { artifact_ref, package_name }) => {
                assert_eq!(artifact_ref, "example.com/acme/mod@v1.0.0.zip");
                assert_eq!(package_name.as_deref(), Some("example.com/acme/mod"));
            }
            other => panic!("expected artifact resource, got {other:?}"),
        }

        let list_perm = resolve("list", &[("module", "example.com/acme/mod")], &Method::GET)
            .expect("permission resolves");
        match list_perm.resource {
            Some(PermissionResource::Package { package_name }) => {
                assert_eq!(package_name, "example.com/acme/mod");
            }
            other => panic!("expected package resource, got {other:?}"),
        }
    }
}
