//! Alpine (apk) repository — port of `packages/registry-alpine/src`
//! (`alpine-adapter.ts`, `alpine-validation.ts`, `alpine-publish-lifecycle.ts`,
//! `alpine-meta.ts`, `apkindex.ts`, `apk-parse.ts`).
//!
//! Publishing a `.apk` into `<arch>` parses its `.PKGINFO` and hosts the blob;
//! `GET /<arch>/APKINDEX.tar.gz` returns a freshly regenerated index over the
//! live versions for that arch, and `GET /<arch>/<name>-<version>.apk` serves
//! the stored package blob. The format is virtualizable only; like apt/maven it
//! implements no proxy ingest, so the proxyable capability stays off.
//!
//! Deviation from TS (documented): publish bodies buffer through
//! `axum::body::to_bytes` capped at `limits.max_upload_bytes` (413 beyond)
//! instead of an unbounded `req.arrayBuffer()`; all status codes, bodies, and
//! envelopes are unchanged.

use std::io::Write as IoWrite;
use std::sync::Arc;

use axum::body::Body;
use bytes::Bytes;
use flate2::{Compression, Decompress, FlushDecompress, Status, write::GzEncoder};
use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use http::{HeaderValue, StatusCode};
use serde_json::Value;

use registry::{
    ArtifactParamOptions, ArtifactRuleOptions, AssetWriteInput, AuthChallenge, Capabilities,
    ErrorEnvelope, ErrorResponseKind, ModuleDescriptor, NewPackageRef, PackageHandle, PackageRow,
    Permission, PermissionInput, PublishImmutableVersionBlobInput, RegistryPlugin, RegistryRequest,
    RegistryResponse, RequestCtx, RouteEntry, RouteMatch, ScanProvider, ScanTag,
    ServeRegistryBlobOptions, StoreBlobWithRefInput, artifact_rule, basic_auth_challenge,
    by_params, bytes_response_with_etag, publish_immutable_version_blob_response,
    registry_error_response_for_kind, registry_error_to_module_response, serve_registry_blob,
    sha1_hex_bytes,
};

// ---- validation (alpine-validation.ts) --------------------------------------

/// Validate an Alpine package name: letters, digits and `+-._`, starting with
/// a letter or digit (`musl`, `py3-foo`, `gcc-libs`). Bounded to avoid path or
/// index injection.
pub fn is_valid_alpine_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    name.len() <= 128
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.' | '_'))
}

/// Validate an Alpine version: `pkgver[-r<pkgrel>]`. Dashes are allowed only in
/// the release suffix so filename resolution against the package name stays
/// unambiguous.
pub fn is_valid_alpine_version(version: &str) -> bool {
    if version.is_empty() || version.len() > 128 {
        return false;
    }
    // Strip one optional `-r<digits>` suffix, then apply the pkgver shape.
    let body = split_release_suffix(version);
    let mut chars = body.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '_' | '~'))
}

/// Split a trailing `-r<digits>` suffix off a version; returns the pkgver body.
fn split_release_suffix(version: &str) -> &str {
    if let Some(rel_start) = version.rfind("-r") {
        let rel = &version[rel_start + 2..];
        if !rel.is_empty() && rel.bytes().all(|b| b.is_ascii_digit()) {
            return &version[..rel_start];
        }
    }
    version
}

/// Validate an Alpine architecture token: lowercase letters, digits, `_`
/// (`x86_64`, `aarch64`, `noarch`, ...).
pub fn is_valid_alpine_arch(arch: &str) -> bool {
    !arch.is_empty()
        && arch.len() <= 32
        && arch.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The canonical apk filename for a package version — apk clients fetch
/// `<name>-<version>.apk` (the `V:` field verbatim, release suffix included).
pub fn apk_filename(name: &str, version: &str) -> String {
    format!("{name}-{version}.apk")
}

/// A published artifact filename: `<name>-<version>.apk`, no path separators.
fn is_valid_apk_filename(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && !value.contains('/')
        && !value.contains('\\')
        && value.ends_with(".apk")
}

// ---- apkindex.ts --------------------------------------------------------------

const GZIP_CONTENT_TYPE: &str = "application/gzip";

/// One APKINDEX stanza source: the parsed `.PKGINFO` fields the index is
/// rebuilt from for a single live package version.
#[derive(Clone, Debug, PartialEq)]
pub struct ApkIndexEntry {
    pub name: String,
    pub version: String,
    pub arch: String,
    /// apk `Q1...` content checksum of the package's control segment.
    pub checksum: String,
    /// Compressed package size in bytes (the `.apk` blob size).
    pub size: i64,
    /// Uncompressed/installed size in bytes (`I:`); omitted from output when absent.
    pub installed_size: Option<i64>,
    pub description: Option<String>,
    /// Raw apk dependency tokens (`D:`), kept verbatim (incl. `!conflicts`).
    pub depends: Vec<String>,
    /// Raw apk provides tokens (`p:`).
    pub provides: Vec<String>,
}

/// One APKINDEX stanza for a single package version: `C:/P:/V:/A:/S:` always,
/// then `I:/T:/D:/p:` when present.
pub fn build_index_stanza(entry: &ApkIndexEntry) -> String {
    let mut lines = vec![
        format!("C:{}", entry.checksum),
        format!("P:{}", entry.name),
        format!("V:{}", entry.version),
        format!("A:{}", entry.arch),
        format!("S:{}", entry.size),
    ];
    if let Some(installed) = entry.installed_size {
        lines.push(format!("I:{installed}"));
    }
    if let Some(description) = entry.description.as_deref().filter(|d| !d.is_empty()) {
        lines.push(format!("T:{description}"));
    }
    if !entry.depends.is_empty() {
        lines.push(format!("D:{}", entry.depends.join(" ")));
    }
    if !entry.provides.is_empty() {
        lines.push(format!("p:{}", entry.provides.join(" ")));
    }
    format!("{}\n", lines.join("\n"))
}

/// The full APKINDEX text: deterministically ordered stanzas, each (including
/// the last) terminated by a blank line — apk-tools ends every record with a
/// separating blank line.
pub fn build_apk_index_text(entries: &[ApkIndexEntry]) -> String {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
    sorted.iter().map(|e| format!("{}\n", build_index_stanza(e))).collect()
}

/// Pad a ustar numeric field to `width - 1` octal digits plus a trailing NUL.
fn octal_field(value: u64, width: usize) -> String {
    format!("{value:0width$o}\0", width = width - 1)
}

/// Build a single ustar 512-byte header + padded file data for `name`,
/// byte-identical to the TS fixture/index tar writer (fixed mode/uid/gid/mtime).
fn ustar_entry(name: &str, data: &[u8]) -> Vec<u8> {
    let mut header = [0u8; 512];
    let name_bytes = name.as_bytes();
    header[..name_bytes.len().min(100)].copy_from_slice(&name_bytes[..name_bytes.len().min(100)]);
    header[100..108].copy_from_slice(b"0000644\0"); // mode
    header[108..116].copy_from_slice(b"0000000\0"); // uid
    header[116..124].copy_from_slice(b"0000000\0"); // gid
    header[124..136].copy_from_slice(octal_field(data.len() as u64, 12).as_bytes()); // size
    header[136..148].copy_from_slice(octal_field(0, 12).as_bytes()); // mtime
    header[156] = b'0'; // typeflag: regular file
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    // Checksum computed over the header with the checksum field as spaces.
    header[148..156].fill(b' ');
    let sum: u32 = header.iter().map(|b| *b as u32).sum();
    let checksum = format!("{sum:06o}\0 ");
    header[148..156].copy_from_slice(checksum.as_bytes());

    let padded = data.len().div_ceil(512) * 512;
    let mut out = Vec::with_capacity(512 + padded);
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    out.resize(512 + padded, 0);
    out
}

/// Pack the APKINDEX text into the `APKINDEX.tar.gz` apk clients fetch. The tar
/// ends with two zero blocks per the ustar spec; gzip is emitted with mtime 0
/// so identical repo state yields identical bytes (stable ETag).
pub fn build_apk_index_tar_gz(entries: &[ApkIndexEntry]) -> Vec<u8> {
    let text = build_apk_index_text(entries);
    let mut tar = ustar_entry("APKINDEX", text.as_bytes());
    tar.extend_from_slice(&[0u8; 1024]); // two zero blocks
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&tar).ok();
    encoder.finish().unwrap_or_default()
}

// ---- alpine-meta.ts -----------------------------------------------------------

/// What we persist per published `.apk` version: the parsed `.PKGINFO` fields
/// the APKINDEX is regenerated from plus the blob download coordinates.
#[derive(Clone, Debug, PartialEq)]
pub struct AlpineVersionMeta {
    pub name: String,
    pub version: String,
    pub arch: String,
    /// apk `Q1...` content checksum used for the index `C:` field.
    pub checksum: String,
    /// Compressed `.apk` blob size in bytes (index `S:` field).
    pub size: i64,
    /// Installed size from `.PKGINFO` `size` (index `I:` field).
    pub installed_size: Option<i64>,
    pub description: Option<String>,
    pub depends: Vec<String>,
    /// Raw apk `provides` tokens (index `p:` field).
    pub provides: Vec<String>,
    /// CAS digest of the stored blob (`sha256:<hex>`).
    pub blob_digest: String,
    /// Canonical `<name>-<version>.apk` download filename.
    pub filename: String,
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_sha256_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| is_lower_hex(hex, 64))
}

fn bounded_list(values: Option<&Vec<String>>) -> bool {
    values.is_none_or(|xs| xs.len() <= 4096 && xs.iter().all(|x| !x.is_empty() && x.len() <= 256))
}

/// Parse persisted metadata strictly (`None` on any bound violation), mirroring
/// the TS zod schema's `safeParse`.
pub fn parse_alpine_version_meta(value: Option<&Value>) -> Option<AlpineVersionMeta> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Raw {
        name: String,
        version: String,
        arch: String,
        checksum: String,
        size: i64,
        installed_size: Option<i64>,
        description: Option<String>,
        depends: Option<Vec<String>>,
        provides: Option<Vec<String>>,
        blob_digest: String,
        filename: String,
    }
    let raw: Raw = serde_json::from_value(value?.clone()).ok()?;
    if raw.name.is_empty()
        || raw.name.len() > 128
        || raw.version.is_empty()
        || raw.version.len() > 128
        || raw.arch.is_empty()
        || raw.arch.len() > 32
        || raw.checksum.is_empty()
        || raw.checksum.len() > 128
        || raw.size < 0
        || raw.installed_size.is_some_and(|s| s < 0)
        || raw.description.as_ref().is_some_and(|d| d.len() > 4096)
        || !bounded_list(raw.depends.as_ref())
        || !bounded_list(raw.provides.as_ref())
        || !is_sha256_digest(&raw.blob_digest)
        || raw.filename.is_empty()
        || raw.filename.len() > 512
    {
        return None;
    }
    Some(AlpineVersionMeta {
        name: raw.name,
        version: raw.version,
        arch: raw.arch,
        checksum: raw.checksum,
        size: raw.size,
        installed_size: raw.installed_size,
        description: raw.description,
        depends: raw.depends.unwrap_or_default(),
        provides: raw.provides.unwrap_or_default(),
        blob_digest: raw.blob_digest,
        filename: raw.filename,
    })
}

/// Assemble the persisted metadata JSON from the parsed `.PKGINFO` + blob
/// coordinates, exactly like the TS object spread (camelCase keys, optional
/// fields omitted when absent).
fn alpine_meta_to_json(
    info: &ParsedPkgInfo,
    blob: (&str, &str, i64, &str), // (digest, checksum, size, filename)
) -> Value {
    let mut obj = serde_json::json!({
        "name": info.name,
        "version": info.version,
        "arch": info.arch,
        "checksum": blob.1,
        "size": blob.2,
    });
    if let Some(installed) = info.size {
        obj["installedSize"] = Value::from(installed);
    }
    obj["description"] = match &info.description {
        Some(d) => Value::from(d.clone()),
        None => Value::Null,
    };
    obj["depends"] = serde_json::to_value(&info.depends).unwrap_or(Value::Array(vec![]));
    if !info.provides.is_empty() {
        obj["provides"] = serde_json::to_value(&info.provides).unwrap_or(Value::Array(vec![]));
    }
    obj["blobDigest"] = Value::from(blob.0);
    obj["filename"] = Value::from(blob.3);
    obj
}

// ---- apk-parse.ts ---------------------------------------------------------------

/// Cap per-gzip-member inflation (the control segment is small; the data member
/// must never be inflated at all).
const MAX_MEMBER_BYTES: usize = 16 * 1024 * 1024;
const GZIP_DEFLATE: u8 = 0x08;

/// Parsed `.PKGINFO` payload.
#[derive(Clone, Debug, PartialEq)]
pub struct ParsedPkgInfo {
    pub name: String,
    pub version: String,
    pub arch: String,
    /// Raw dependency tokens preserved verbatim (`!name` conflicts, versioned
    /// constraints, namespaced provides) so the APKINDEX `D:` field resolves.
    pub depends: Vec<String>,
    /// Raw apk provides tokens for the APKINDEX `p:` field.
    pub provides: Vec<String>,
    pub description: Option<String>,
    /// Compressed-package `size`: the installed/uncompressed size.
    pub size: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApkParseFailure {
    /// Bytes are not a gzip archive we can walk.
    Malformed,
    /// No member carried a usable `.PKGINFO` (or its identity was empty).
    MissingPkginfo,
}

struct GzipMember {
    /// The member's full gzip bytes (header + deflate + 8-byte trailer).
    end: usize,
    /// The decompressed member payload (here, a tar archive).
    content: Vec<u8>,
}

fn is_gzip_header(buf: &[u8], offset: usize) -> bool {
    buf.get(offset).copied() == Some(0x1f)
        && buf.get(offset + 1).copied() == Some(0x8b)
        && buf.get(offset + 2).copied() == Some(GZIP_DEFLATE)
}

/// Length of a gzip member header (accounting for FEXTRA/FNAME/FCOMMENT/FHCRC).
fn gzip_header_length(buf: &[u8], offset: usize) -> Option<usize> {
    if offset + 10 > buf.len() || !is_gzip_header(buf, offset) {
        return None;
    }
    let flg = buf[offset + 3];
    let mut p = offset + 10;
    if flg & 0x04 != 0 {
        // FEXTRA
        let len1 = *buf.get(p)? as usize;
        let len2 = *buf.get(p + 1)? as usize;
        p += 2 + (len1 | (len2 << 8));
    }
    if flg & 0x08 != 0 {
        // FNAME (NUL-terminated)
        while p < buf.len() && buf[p] != 0 {
            p += 1;
        }
        p += 1;
    }
    if flg & 0x10 != 0 {
        // FCOMMENT (NUL-terminated)
        while p < buf.len() && buf[p] != 0 {
            p += 1;
        }
        p += 1;
    }
    if flg & 0x02 != 0 {
        p += 2; // FHCRC
    }
    (p <= buf.len()).then_some(p - offset)
}

/// Inflate the raw deflate stream starting at `deflate_start`. Returns the
/// number of input bytes the stream consumed (so the member's exact end is the
/// trailer position) plus the decompressed content, capped at
/// [`MAX_MEMBER_BYTES`].
fn inflate_member(buf: &[u8], deflate_start: usize) -> Option<(usize, Vec<u8>)> {
    let input = &buf[deflate_start..];
    let mut decomp = Decompress::new(false);
    let mut out: Vec<u8> = Vec::with_capacity(8 * 1024);
    let mut pos = 0usize;
    loop {
        if out.len() == out.capacity() {
            if out.capacity() >= MAX_MEMBER_BYTES {
                return None;
            }
            out.reserve(16 * 1024);
        }
        let before_out = out.len();
        let status =
            decomp.decompress_vec(&input[pos..], &mut out, FlushDecompress::Finish).ok()?;
        pos = decomp.total_in() as usize;
        match status {
            Status::StreamEnd => break,
            _ => {
                // Truncated stream: no output progress possible with all input
                // consumed and the end marker never reached.
                if out.len() == before_out && pos >= input.len() {
                    return None;
                }
            }
        }
    }
    Some((pos, out))
}

/// Read one gzip member at `offset`: exact byte range plus inflated content.
fn read_gzip_member(buf: &[u8], offset: usize) -> Option<GzipMember> {
    let header_len = gzip_header_length(buf, offset)?;
    let deflate_start = offset + header_len;
    let (consumed, content) = inflate_member(buf, deflate_start)?;
    let end = deflate_start + consumed + 8; // deflate stream + CRC32/ISIZE trailer
    if end > buf.len() {
        return None;
    }
    // The next member (if any) must start with a fresh gzip header.
    if end != buf.len() && !is_gzip_header(buf, end) {
        return None;
    }
    Some(GzipMember { end, content })
}

/// Locate a named file's bytes inside an (already decompressed) ustar archive.
fn read_tar_file<'a>(tar: &'a [u8], wanted: &str) -> Option<&'a [u8]> {
    let mut offset = 0usize;
    let mut scanned = 0usize;
    while offset + 512 <= tar.len() && scanned < 4096 {
        let header = &tar[offset..offset + 512];
        let name_end = header.iter().take(100).position(|b| *b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&header[..name_end]).ok()?;
        if name.is_empty() {
            offset += 512;
            scanned += 1;
            continue;
        }
        let mut size_str = String::new();
        for code in header.iter().take(135).skip(124).copied() {
            if code == 0 || code == 0x20 {
                continue;
            }
            size_str.push(code as char);
        }
        let parsed = js_parse_int(&size_str).unwrap_or(0);
        if parsed < 0 {
            break;
        }
        let size = parsed as usize;
        let data_start = offset + 512;
        if data_start + size > tar.len() {
            break;
        }
        let alt = format!("./{wanted}");
        if name == wanted || name == alt {
            return Some(&tar[data_start..data_start + size]);
        }
        offset = data_start + size.div_ceil(512) * 512;
        scanned += 1;
    }
    None
}

/// JavaScript `Number.parseInt` semantics: leading numeric prefix, else NaN.
fn js_parse_int(raw: &str) -> Option<i64> {
    let trimmed = raw.trim_start();
    let (negative, rest) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    let magnitude: i64 = digits.parse().ok()?;
    Some(if negative { -magnitude } else { magnitude })
}

/// SHA1, base64-encoded, prefixed with apk's `Q1` checksum tag.
fn q1_checksum(bytes: &[u8]) -> String {
    use base64::Engine as _;
    let hex = sha1_hex_bytes(bytes);
    let digest = hex::decode(&hex).unwrap_or_default();
    format!("Q1{}", base64::engine::general_purpose::STANDARD.encode(digest))
}

/// Parse `.PKGINFO` `key = value` lines; repeated scalar keys keep the last
/// value while `depend`/`provides` accumulate verbatim.
pub fn parse_pkg_info(text: &str) -> ParsedPkgInfo {
    let mut scalars: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
    let mut depends: Vec<String> = Vec::new();
    let mut provides: Vec<String> = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() {
            continue;
        }
        scalars.insert(key, value);
        // Preserve raw apk tokens verbatim: `!name` conflicts, `foo>=1.0`
        // constraints, and `so:libz.so.1` provides survive into the APKINDEX.
        if key == "depend" && !value.is_empty() {
            depends.push(value.to_string());
        }
        if key == "provides" && !value.is_empty() {
            provides.push(value.to_string());
        }
    }
    let size = scalars.get("size").and_then(|s| js_parse_int(s));
    ParsedPkgInfo {
        name: scalars.get("pkgname").copied().unwrap_or_default().to_string(),
        version: scalars.get("pkgver").copied().unwrap_or_default().to_string(),
        arch: scalars.get("arch").copied().unwrap_or_default().to_string(),
        depends,
        provides,
        description: scalars.get("pkgdesc").map(|d| d.to_string()),
        size,
    }
}

/// Parse an Alpine `.apk`: several concatenated gzip members (signature tar,
/// control tar holding `.PKGINFO`, data tar). Walking stops at the control
/// member so the large data segment is never decompressed; the `C:` index
/// checksum is `Q1` + base64(SHA1) over that member's exact gzip bytes.
pub fn parse_apk(bytes: &[u8]) -> Result<(ParsedPkgInfo, String), ApkParseFailure> {
    if bytes.len() < 3 || !is_gzip_header(bytes, 0) {
        return Err(ApkParseFailure::Malformed);
    }

    let mut offset = 0usize;
    let mut scanned = 0usize;
    while offset < bytes.len() && scanned < 8 {
        let Some(member) = read_gzip_member(bytes, offset) else {
            break;
        };
        if let Some(pkginfo) = read_tar_file(&member.content, ".PKGINFO") {
            let text = String::from_utf8_lossy(pkginfo);
            let info = parse_pkg_info(&text);
            if info.name.is_empty() || info.version.is_empty() || info.arch.is_empty() {
                return Err(ApkParseFailure::MissingPkginfo);
            }
            let checksum = q1_checksum(&bytes[offset..member.end]);
            return Ok((info, checksum));
        }
        offset = member.end;
        scanned += 1;
    }
    Err(ApkParseFailure::MissingPkginfo)
}

// ---- alpine-publish-lifecycle.ts ------------------------------------------------

/// Blob/asset kind for stored `.apk` files.
pub const ALPINE_APK_KIND: &str = "alpine_apk";
const APK_MEDIA_TYPE: &str = "application/vnd.alpine.apk";

/// Stable blob-ref scope for a published `.apk`: `<arch>/<name>-<version>.apk`.
pub fn alpine_blob_scope(arch: &str, filename: &str) -> String {
    format!("{arch}/{filename}")
}

/// Internal version-row key qualified by arch so the same apk version can be
/// published for several architectures; the index's `V:` field and the download
/// filename still use the bare `.PKGINFO` version.
pub fn alpine_version_key(arch: &str, version: &str) -> String {
    format!("{arch}/{version}")
}

/// Candidate package names a `<name>-<version>.apk` filename could resolve to:
/// every dash position whose left side is a valid name and right side a valid
/// version that re-composes to exactly this filename.
fn candidate_package_names_for_filename(filename: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let Some(stem) = filename.strip_suffix(".apk") else {
        return names;
    };
    let mut search_end = stem.len();
    while let Some(index) = stem[..search_end].rfind('-') {
        search_end = index;
        if index == 0 {
            break;
        }
        let name = &stem[..index];
        let version = &stem[index + 1..];
        if is_valid_alpine_name(name)
            && is_valid_alpine_version(version)
            && apk_filename(name, version) == filename
        {
            names.push(name);
        }
    }
    names
}

/// Render a protocol-shaped `{ "error": message }` body (the module's
/// singleError envelope, matching TS `Response.json({ error }, { status })`).
fn error_json(status: StatusCode, message: impl Into<String>) -> RegistryResponse {
    let message = message.into();
    registry_error_response_for_kind(
        ErrorResponseKind::SingleError,
        ErrorEnvelope::new(status, &message),
    )
}

/// Publish a `.apk` into `<arch>`: parse its `.PKGINFO`, validate identity and
/// metadata bounds, then store the immutable artifact. The on-disk `<arch>`
/// must match the package's own `arch`; a URL filename segment (named-publish
/// route, authorization scoped to that segment) must equal the canonical
/// `<name>-<version>.apk` derived from `.PKGINFO` (confused-deputy guard).
#[expect(
    clippy::too_many_lines,
    reason = "linear publish transaction keeps protocol ordering auditable"
)]
async fn handle_alpine_publish(
    arch: &str,
    data: Bytes,
    url_filename: Option<&str>,
    ctx: &RequestCtx,
) -> Result<RegistryResponse, RegistryError> {
    let (info, checksum) = match parse_apk(&data) {
        Ok(parsed) => parsed,
        Err(ApkParseFailure::MissingPkginfo) => {
            return Ok(error_json(
                StatusCode::UNPROCESSABLE_ENTITY,
                "package is missing a valid .PKGINFO",
            ));
        }
        Err(ApkParseFailure::Malformed) => {
            return Ok(error_json(StatusCode::UNPROCESSABLE_ENTITY, "malformed .apk archive"));
        }
    };

    if !is_valid_alpine_name(&info.name)
        || !is_valid_alpine_version(&info.version)
        || !is_valid_alpine_arch(&info.arch)
    {
        return Ok(error_json(
            StatusCode::UNPROCESSABLE_ENTITY,
            "package has an invalid name, version, or arch",
        ));
    }
    // Mirror the read-side metadata bounds here so a 201 always means
    // "servable": readers drop rows violating these limits entirely.
    if info.description.as_ref().is_some_and(|d| d.len() > 4096)
        || info.depends.len() > 4096
        || info.depends.iter().any(|d| d.is_empty() || d.len() > 256)
        || info.provides.len() > 4096
        || info.provides.iter().any(|p| p.is_empty() || p.len() > 256)
        || info.size.is_some_and(|s| s < 0)
    {
        return Ok(error_json(
            StatusCode::UNPROCESSABLE_ENTITY,
            "package metadata exceeds supported limits",
        ));
    }
    if info.arch != arch {
        return Ok(error_json(
            StatusCode::BAD_REQUEST,
            format!("package arch '{}' does not match upload arch '{}'", info.arch, arch),
        ));
    }

    let filename = apk_filename(&info.name, &info.version);
    if let Some(url_filename) = url_filename
        && url_filename != filename
    {
        return Ok(error_json(
            StatusCode::BAD_REQUEST,
            format!("upload filename '{url_filename}' does not match package '{filename}'"),
        ));
    }
    let scope = alpine_blob_scope(arch, &filename);
    let version_key = alpine_version_key(arch, &info.version);
    let size = data.len() as i64;

    let scope_for_asset = scope.clone();
    let asset_info = info.clone();
    let asset_checksum = checksum.clone();
    let asset_arch = arch.to_string();
    let data_handle = ctx.data.clone();
    // Cloned before `info` moves into the metadata closure below.
    let success_name = info.name.clone();
    let success_version = info.version.clone();
    let success_arch = asset_arch.clone();

    publish_immutable_version_blob_response(
        ctx,
        PublishImmutableVersionBlobInput {
            package: NewPackageRef { name: info.name.clone(), namespace: None },
            version: version_key.clone(),
            blob: StoreBlobWithRefInput {
                data,
                media_type: Some(APK_MEDIA_TYPE.into()),
                kind: ALPINE_APK_KIND.into(),
                scope: scope.clone(),
                asset: None,
            },
            kind: ALPINE_APK_KIND.into(),
            scope,
            metadata_fn: Arc::new(move |stored: &registry::StoredBlob| {
                alpine_meta_to_json(&info, (&stored.digest, &checksum, size, &filename))
            }),
            size_bytes: size,
            scan: ScanTag {
                name: Some(asset_info.name.clone()),
                version: Some(asset_info.version.clone()),
                media_type: Some(APK_MEDIA_TYPE.into()),
            },
            asset_fn: Some(Arc::new(move |_: &registry::StoredBlob| {
                Some(AssetWriteInput {
                    role: ALPINE_APK_KIND.into(),
                    package: None,
                    scope: Some(scope_for_asset.clone()),
                    path: Some(scope_for_asset.clone()),
                    media_type: Some(APK_MEDIA_TYPE.into()),
                    size_bytes: None,
                    metadata: Some(serde_json::json!({
                        "arch": asset_arch,
                        "name": asset_info.name,
                        "version": asset_info.version,
                        "checksum": asset_checksum,
                    })),
                })
            })),
            // `.apk` artifacts are immutable: re-publishing an existing
            // (arch, version) conflicts, but another arch stays allowed.
            version_conflict: Some(Arc::new(move |pkg: &PackageRow| {
                let data = data_handle.clone();
                let version_key = version_key.clone();
                let handle = PackageHandle::from(pkg);
                Box::pin(async move {
                    data.find_live_version(&handle, &version_key)
                        .await
                        .map(|row| row.is_some())
                        .unwrap_or(false)
                })
            })),
        },
        Some(Arc::new(move |_success: &registry::PublishSuccess| {
            let body = serde_json::json!({
                "ok": true,
                "name": success_name,
                "version": success_version,
                "arch": success_arch,
            });
            Box::pin(async move { ok_json(body) })
                as std::pin::Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
        })),
        Some(Arc::new(|_pkg: &PackageRow| {
            Box::pin(async { error_json(StatusCode::CONFLICT, "version already exists") })
                as std::pin::Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
        })),
    )
    .await
}

fn ok_json(body: Value) -> RegistryResponse {
    let mut res = RegistryResponse::new(Body::from(serde_json::to_vec(&body).unwrap_or_default()));
    *res.status_mut() = StatusCode::CREATED;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    res
}

// ---- plugin ---------------------------------------------------------------------

/// The Alpine (apk) registry adapter.
#[derive(Debug)]
pub struct AlpineAdapter;

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    id: "alpine",
    display_name: "Alpine",
    mount_segment: "alpine",
    aliases: &["apk"],
    // Virtualizable only: no proxyIngest/upstream mirror is implemented.
    capabilities: Capabilities::from_overrides(false, false, false, true),
    accepts_registry_bearer_token: false,
    api_key_headers: &[],
    error_response_kind: ErrorResponseKind::SingleError,
    compressible_content_types: &[],
};

impl AlpineAdapter {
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

    /// Build APKINDEX entries from every live version whose stored arch matches.
    async fn index_entries(
        &self,
        ctx: &RequestCtx,
        arch: &str,
    ) -> Result<Vec<ApkIndexEntry>, RegistryError> {
        let mut entries = Vec::new();
        for meta in self.live_meta_for_arch(ctx, arch).await? {
            entries.push(ApkIndexEntry {
                name: meta.name,
                version: meta.version,
                arch: meta.arch,
                checksum: meta.checksum,
                size: meta.size,
                installed_size: meta.installed_size,
                description: meta.description,
                depends: meta.depends,
                provides: meta.provides,
            });
        }
        Ok(entries)
    }

    /// Every live version's metadata across all packages, filtered to one arch.
    async fn live_meta_for_arch(
        &self,
        ctx: &RequestCtx,
        arch: &str,
    ) -> Result<Vec<AlpineVersionMeta>, RegistryError> {
        if !is_valid_alpine_arch(arch) {
            return Ok(Vec::new());
        }
        let packages = ctx.data.list_packages(&ctx.repo.id).await?;
        let live_by_package = ctx.data.list_live_versions_for_packages(&packages, false).await?;
        let mut metas = Vec::new();
        for pkg in &packages {
            if let Some(rows) = live_by_package.get(&pkg.id) {
                for row in rows {
                    if let Some(meta) = parse_alpine_version_meta(Some(&row.metadata))
                        && meta.arch == arch
                    {
                        metas.push(meta);
                    }
                }
            }
        }
        Ok(metas)
    }

    /// Resolve the live version metadata matching `<arch>/<filename>`, if any.
    async fn find_by_filename(
        &self,
        ctx: &RequestCtx,
        arch: &str,
        filename: &str,
    ) -> Result<Option<AlpineVersionMeta>, RegistryError> {
        if !is_valid_alpine_arch(arch) {
            return Ok(None);
        }
        for name in candidate_package_names_for_filename(filename) {
            let Some(pkg) = self.require_package(ctx, name).await.ok() else {
                continue;
            };
            let rows =
                ctx.data.list_live_versions(&PackageHandle::from(&pkg), Default::default()).await?;
            for row in &rows {
                if let Some(meta) = parse_alpine_version_meta(Some(&row.metadata))
                    && meta.arch == arch
                    && meta.filename == filename
                {
                    return Ok(Some(meta));
                }
            }
        }
        Ok(None)
    }

    /// `GET /<arch>/APKINDEX.tar.gz` — regenerate the index over the arch's
    /// live versions, cacheable via a content-stable ETag.
    async fn index(
        &self,
        req_headers: &http::HeaderMap,
        ctx: &RequestCtx,
        arch: &str,
    ) -> Result<RegistryResponse, RegistryError> {
        let entries = self.index_entries(ctx, arch).await?;
        let tar_gz = build_apk_index_tar_gz(&entries);
        Ok(bytes_response_with_etag(
            req_headers,
            &tar_gz,
            &[("content-type", GZIP_CONTENT_TYPE)],
            None,
        ))
    }

    /// `GET /<arch>/<name>-<version>.apk` — serve the stored package blob.
    async fn download(
        &self,
        ctx: &RequestCtx,
        arch: &str,
        filename: &str,
    ) -> Result<RegistryResponse, RegistryError> {
        let meta = self
            .find_by_filename(ctx, arch, filename)
            .await?
            .ok_or_else(|| Errors::not_found(None))?;
        serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest: meta.blob_digest,
                kind: ALPINE_APK_KIND.into(),
                scope: alpine_blob_scope(arch, &meta.filename),
                content_type: APK_MEDIA_TYPE.into(),
                download_filename: None,
                extra_headers: Vec::new(),
                blocked: None,
                req_headers: None,
                etag: None,
                missing: None,
            },
        )
        .await
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for AlpineAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        // `APKINDEX.tar.gz` is a literal second segment declared before
        // `/:arch/:filename`.
        vec![
            RouteEntry::new(http::Method::GET, "/:arch/APKINDEX.tar.gz", "index"),
            RouteEntry::new(http::Method::GET, "/:arch/:filename", "download"),
            RouteEntry::new(http::Method::PUT, "/:arch/:filename", "publishNamed"),
            RouteEntry::new(http::Method::PUT, "/:arch", "publish"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // Param schemas reject before permission resolution (NAME_INVALID 400
        // rendered in this module's envelope).
        if let Some(arch) = m.param("arch")
            && !is_valid_alpine_arch(arch)
        {
            return Err(RegistryError::new(
                StatusCode::BAD_REQUEST,
                RegistryErrorCode::NameInvalid,
                "invalid Alpine architecture",
            ));
        }
        if let Some(filename) = m.param("filename")
            && !is_valid_apk_filename(filename)
        {
            return Err(RegistryError::new(
                StatusCode::BAD_REQUEST,
                RegistryErrorCode::NameInvalid,
                "invalid .apk filename",
            ));
        }
        let resolver = by_params(vec![artifact_rule(ArtifactRuleOptions {
            param: "filename",
            base: ArtifactParamOptions {
                artifact_ref: Some(Arc::new(|filename: &str, input: &PermissionInput| {
                    input.param("arch").map(|arch| alpine_blob_scope(arch, filename))
                })),
                ..ArtifactParamOptions::default()
            },
        })]);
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
        let handler_id = m.entry.handler_id;
        let result: Result<RegistryResponse, RegistryError> = match handler_id {
            "index" => self.index(req.headers(), &ctx, m.param("arch").unwrap_or_default()).await,
            "download" => {
                let arch = m.param("arch").unwrap_or_default().to_string();
                let filename = m.param("filename").unwrap_or_default().to_string();
                self.download(&ctx, &arch, &filename).await
            }
            "publishNamed" | "publish" => {
                let arch = m.param("arch").unwrap_or_default().to_string();
                let url_filename = m.param("filename").map(str::to_string);
                let (_, body) = req.into_parts();
                match axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await {
                    Ok(data) => {
                        handle_alpine_publish(&arch, data, url_filename.as_deref(), &ctx).await
                    }
                    // Bounded read crossed maxUploadBytes (TS reads unbounded).
                    Err(_) => Ok(error_json(StatusCode::PAYLOAD_TOO_LARGE, "payload too large")),
                }
            }
            other => {
                tracing::warn!(handler = other, "alpine: unknown handler");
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
            default_osv_ecosystem: Some("Alpine"),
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

// ---- tests ------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    // ---- test fixtures (port of apk-fixture.ts) ---------------------------------

    fn fixture_tar_entry(name: &str, data: &[u8]) -> Vec<u8> {
        ustar_entry(name, data)
    }

    fn fixture_tar_archive(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar = Vec::new();
        for (name, data) in files {
            tar.extend_from_slice(&fixture_tar_entry(name, data));
        }
        tar.extend_from_slice(&[0u8; 1024]); // end-of-archive trailer
        tar
    }

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    struct ApkFixtureParts {
        apk: Vec<u8>,
        /// The control gzip member (the `C:` checksum covers these bytes).
        control: Vec<u8>,
    }

    fn build_apk_fixture_parts(input: ApkFixtureInput) -> ApkFixtureParts {
        let mut lines = vec![
            format!("pkgname = {}", input.name),
            format!("pkgver = {}", input.version),
            format!("arch = {}", input.arch),
        ];
        if let Some(description) = &input.description {
            lines.push(format!("pkgdesc = {description}"));
        }
        if let Some(size) = input.size {
            lines.push(format!("size = {size}"));
        }
        for dep in &input.depends {
            lines.push(format!("depend = {dep}"));
        }
        for (k, v) in &input.extra_fields {
            lines.push(format!("{k} = {v}"));
        }
        lines.push(String::new());
        let pkginfo = lines.join("\n");

        let sig = gzip_bytes(&fixture_tar_archive(&[(".SIGN.RSA.dev.rsa.pub", b"sig".as_slice())]));
        let control = gzip_bytes(&fixture_tar_archive(&[(".PKGINFO", pkginfo.as_bytes())]));
        let data_payload: &[u8] = input.data_payload.as_deref().unwrap_or(b"ELF");
        let data = gzip_bytes(&fixture_tar_archive(&[("usr/bin/demo", data_payload)]));

        let mut apk = sig.clone();
        apk.extend_from_slice(&control);
        apk.extend_from_slice(&data);
        ApkFixtureParts { apk, control }
    }

    struct ApkFixtureInput {
        name: String,
        version: String,
        arch: String,
        description: Option<String>,
        depends: Vec<String>,
        size: Option<i64>,
        extra_fields: Vec<(String, String)>,
        data_payload: Option<Vec<u8>>,
    }

    impl Default for ApkFixtureInput {
        fn default() -> Self {
            Self {
                name: "hello".into(),
                version: "1.2.3-r0".into(),
                arch: "x86_64".into(),
                description: None,
                depends: Vec::new(),
                size: None,
                extra_fields: Vec::new(),
                data_payload: None,
            }
        }
    }

    fn q1_of(bytes: &[u8]) -> String {
        q1_checksum(bytes)
    }

    // ---- APKINDEX goldens -------------------------------------------------------

    fn entry() -> ApkIndexEntry {
        ApkIndexEntry {
            name: "hello".into(),
            version: "1.2.3-r0".into(),
            arch: "x86_64".into(),
            checksum: "Q1abc=".into(),
            size: 4096,
            installed_size: None,
            description: Some("a demo".into()),
            depends: vec!["libc".into(), "musl".into()],
            provides: vec![],
        }
    }

    #[test]
    fn stanza_uses_single_letter_fields() {
        let mut full = entry();
        full.installed_size = Some(81920);
        full.provides = vec!["so:libhello.so.1".into()];
        assert_eq!(
            build_index_stanza(&full),
            "C:Q1abc=\nP:hello\nV:1.2.3-r0\nA:x86_64\nS:4096\nI:81920\nT:a demo\nD:libc musl\np:so:libhello.so.1\n"
        );
    }

    #[test]
    fn stanza_omits_i_t_d_p_when_absent() {
        let bare = ApkIndexEntry {
            installed_size: None,
            description: None,
            depends: vec![],
            provides: vec![],
            ..entry()
        };
        assert_eq!(build_index_stanza(&bare), "C:Q1abc=\nP:hello\nV:1.2.3-r0\nA:x86_64\nS:4096\n");
    }

    #[test]
    fn conflict_markers_survive_verbatim_in_depends() {
        let mut conflicting = entry();
        conflicting.depends = vec!["!conflicts".into(), "libc>=1.2".into()];
        let text = build_index_stanza(&conflicting);
        assert!(text.contains("D:!conflicts libc>=1.2\n"));
    }

    #[test]
    fn stanzas_are_ordered_and_blank_line_terminated() {
        let zlib = ApkIndexEntry { name: "zlib".into(), version: "1.0-r0".into(), ..entry() };
        let acl = ApkIndexEntry { name: "acl".into(), version: "2.0-r0".into(), ..entry() };
        let text = build_apk_index_text(&[zlib, acl]);
        assert!(text.find("P:acl").unwrap() < text.find("P:zlib").unwrap());
        assert!(text.contains("\n\n"));
        // apk-tools terminates every record — including the last — with a blank line.
        assert!(text.ends_with("\n\n"));
    }

    #[test]
    fn tar_gz_round_trips_back_to_the_text() {
        let entries = vec![entry()];
        let tar_gz = build_apk_index_tar_gz(&entries);

        // gunzip
        let mut decoder = flate2::read::GzDecoder::new(tar_gz.as_slice());
        let mut tar = Vec::new();
        std::io::Read::read_to_end(&mut decoder, &mut tar).unwrap();

        // First 512 bytes are the ustar header for `APKINDEX`.
        assert_eq!(&tar[..8], b"APKINDEX");
        let mut size_str = String::new();
        for code in tar.iter().take(135).skip(124).copied() {
            if code == 0 || code == 0x20 {
                continue;
            }
            size_str.push(code as char);
        }
        let size = usize::from_str_radix(size_str.trim_end_matches('\0'), 8).unwrap();
        let text = std::str::from_utf8(&tar[512..512 + size]).unwrap();
        assert_eq!(text, build_apk_index_text(&entries));
    }

    // ---- validation tables ------------------------------------------------------

    #[test]
    fn names_accept_realistic_reject_unsafe() {
        assert!(is_valid_alpine_name("musl"));
        assert!(is_valid_alpine_name("py3-foo_bar"));
        assert!(is_valid_alpine_name("gcc-libs"));
        assert!(!is_valid_alpine_name("../etc"));
        assert!(!is_valid_alpine_name("with space"));
        assert!(!is_valid_alpine_name(""));
    }

    #[test]
    fn versions_accept_release_suffixes() {
        assert!(is_valid_alpine_version("1.2.3-r0"));
        assert!(is_valid_alpine_version("2.0_alpha1-r4"));
        assert!(is_valid_alpine_version("1.0~git-r1"));
        assert!(!is_valid_alpine_version("bad/version"));
    }

    #[test]
    fn arches_are_lowercase_tokens() {
        assert!(is_valid_alpine_arch("x86_64"));
        assert!(is_valid_alpine_arch("aarch64"));
        assert!(is_valid_alpine_arch("noarch"));
        assert!(!is_valid_alpine_arch("X86_64"));
        assert!(!is_valid_alpine_arch("x86/64"));
    }

    #[test]
    fn apk_filename_composes_the_download_name() {
        assert_eq!(apk_filename("hello", "1.2.3-r0"), "hello-1.2.3-r0.apk");
    }

    #[test]
    fn candidate_names_resolve_hyphenated_packages_only() {
        // Every dash position whose name+version re-compose to the filename is
        // a candidate (TS parity): the longest first, the true package last.
        assert_eq!(
            candidate_package_names_for_filename("hello-1.2.3-r0.apk"),
            vec!["hello-1.2.3", "hello"]
        );
        assert_eq!(
            candidate_package_names_for_filename("my-pkg-1.0-r0.apk"),
            vec!["my-pkg-1.0", "my-pkg"]
        );
        // A non-.apk file has no candidates; neither does an unparseable stem.
        assert!(candidate_package_names_for_filename("evil.txt").is_empty());
        assert!(candidate_package_names_for_filename("-1.2.3-r0.apk").is_empty());
    }

    // ---- metadata round-trip ----------------------------------------------------

    #[test]
    fn meta_round_trips_and_enforces_bounds() {
        let info = ParsedPkgInfo {
            name: "hello".into(),
            version: "1.2.3-r0".into(),
            arch: "x86_64".into(),
            depends: vec!["libc".into(), "!evil".into()],
            provides: vec!["so:libhello.so.1".into()],
            description: Some("demo".into()),
            size: Some(9000),
        };
        let digest = format!("sha256:{}", "a".repeat(64));
        let json = alpine_meta_to_json(&info, (&digest, "Q1abc=", 1234, "hello-1.2.3-r0.apk"));
        let meta = parse_alpine_version_meta(Some(&json)).expect("parses");
        assert_eq!(meta.name, "hello");
        assert_eq!(meta.installed_size, Some(9000));
        assert_eq!(meta.depends, vec!["libc", "!evil"]);
        assert_eq!(meta.provides, vec!["so:libhello.so.1"]);
        assert_eq!(meta.blob_digest, digest);

        // Optional provides stay absent when empty (omitted, not empty array).
        let mut bare_info = info.clone();
        bare_info.provides.clear();
        bare_info.size = None;
        let bare_json = alpine_meta_to_json(&bare_info, (&digest, "Q1abc=", 1, "f.apk"));
        assert!(bare_json.get("provides").is_none());
        assert!(bare_json.get("installedSize").is_none());

        // A violated bound drops the whole row (mirrors zod safeParse null).
        let mut bad = json.clone();
        bad["depends"] = serde_json::json!(["x".repeat(257)]);
        assert!(parse_alpine_version_meta(Some(&bad)).is_none());
        let mut bad_digest = json;
        bad_digest["blobDigest"] = serde_json::Value::String("nope".into());
        assert!(parse_alpine_version_meta(Some(&bad_digest)).is_none());
        assert!(parse_alpine_version_meta(None).is_none());
    }

    // ---- .PKGINFO parsing ---------------------------------------------------------

    #[test]
    fn pkginfo_extracts_identity_and_verbatim_dependencies() {
        let info = parse_pkg_info(
            "pkgname = hello\npkgver = 1.2.3-r0\narch = x86_64\nsize = 4096\n\
             pkgdesc = A demo\ndepend = libc\ndepend = so:libz.so.1\ndepend = foo>=2.0\n",
        );
        assert_eq!(info.name, "hello");
        assert_eq!(info.version, "1.2.3-r0");
        assert_eq!(info.arch, "x86_64");
        assert_eq!(info.size, Some(4096));
        assert_eq!(info.description.as_deref(), Some("A demo"));
        assert_eq!(info.depends, vec!["libc", "so:libz.so.1", "foo>=2.0"]);
    }

    #[test]
    fn pkginfo_skips_comments_keeps_last_scalar() {
        let info =
            parse_pkg_info("# comment\n\npkgname = a\npkgname = b\narch = x86\npkgver = 1-r0\n");
        assert_eq!(info.name, "b");
        assert_eq!(info.size, None);
    }

    #[test]
    fn pkginfo_preserves_conflict_marker() {
        let info = parse_pkg_info("pkgname = a\npkgver = 1-r0\narch = x86\ndepend = !conflicts\n");
        assert_eq!(info.depends, vec!["!conflicts"]);
    }

    #[test]
    fn pkginfo_parses_provides_verbatim() {
        let info = parse_pkg_info(
            "pkgname = a\npkgver = 1-r0\narch = x86\nprovides = so:liba.so.1\nprovides = cmd:a=1-r0\n",
        );
        assert_eq!(info.provides, vec!["so:liba.so.1", "cmd:a=1-r0"]);
    }

    // ---- .apk walking --------------------------------------------------------------

    #[test]
    fn parses_concatenated_gzip_apk_with_q1_checksum() {
        let fixture = build_apk_fixture_parts(ApkFixtureInput {
            description: Some("demo".into()),
            depends: vec!["libc".into(), "musl".into()],
            size: Some(9000),
            ..Default::default()
        });
        let (info, checksum) = parse_apk(&fixture.apk).expect("parses");
        assert_eq!(info.name, "hello");
        assert_eq!(info.version, "1.2.3-r0");
        assert_eq!(info.arch, "x86_64");
        assert_eq!(info.depends, vec!["libc", "musl"]);
        assert!(checksum.starts_with("Q1"));
        assert!(
            checksum[2..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
        );
    }

    #[test]
    fn checksum_covers_the_control_segment_not_the_whole_apk() {
        let fixture = build_apk_fixture_parts(ApkFixtureInput::default());
        let (_, checksum) = parse_apk(&fixture.apk).expect("parses");
        assert_eq!(checksum, q1_of(&fixture.control));
        assert_ne!(checksum, q1_of(&fixture.apk));
    }

    #[test]
    fn large_data_segment_is_never_inflated() {
        let data_payload = vec![0x41u8; 256 * 1024];
        let fixture = build_apk_fixture_parts(ApkFixtureInput {
            name: "big".into(),
            version: "1.0-r0".into(),
            data_payload: Some(data_payload),
            ..Default::default()
        });
        let (info, checksum) = parse_apk(&fixture.apk).expect("parses");
        assert_eq!(info.name, "big");
        assert_eq!(checksum, q1_of(&fixture.control));
    }

    #[test]
    fn rejects_non_gzip_bytes() {
        assert_eq!(parse_apk(&[1, 2, 3, 4]), Err(ApkParseFailure::Malformed));
    }

    #[test]
    fn reports_missing_pkginfo_without_control_member() {
        let tar = fixture_tar_archive(&[("usr/bin/demo", b"ELF".as_slice())]);
        let apk = gzip_bytes(&tar);
        assert_eq!(parse_apk(&apk), Err(ApkParseFailure::MissingPkginfo));
    }
}
