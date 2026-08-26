//! RPM (YUM/DNF) registry — port of `packages/registry-rpm/src`
//! (`rpm-adapter.ts`, `rpm-repodata.ts`, `rpm-publish.ts`,
//! `rpm-publish-lifecycle.ts`, `rpm-multipart.ts`, `rpm-validation.ts`,
//! `rpm-header.ts`).
//!
//! Serves a deterministic `repodata/` (`repomd.xml` + `primary.xml.gz`)
//! computed from stored package versions, serves the `.rpm` blobs, and accepts
//! publish via PUT/POST of an `.rpm` (identity from its header with a filename
//! fallback). One plugin backs the `rpm`, `yum`, and `dnf` ids.
//!
//! Deviations from TS (documented):
//! - **repodata cache**: TS caches the built primary for 5s; here it is rebuilt
//!   per request. The builder is deterministic (total order + stable gzip), so
//!   served bytes and the repomd↔primary checksum agreement are identical.
//! - **gzip container bytes**: `flate2` deflate output differs byte-wise from
//!   `Bun.gzipSync`; every checksum/size is computed over our own bytes, so
//!   clients verify consistently.
//! - **multipart helpers**: the TS SDK's `extractMultipartFilePart` /
//!   `multipartBoundary` have no Rust seam counterpart; they are ported
//!   locally below with the same part-selection semantics (a part with a
//!   `filename=` disposition attribute, or field name `file`/`package`).

use std::io::Read as _;

use axum::body::Body;
use bytes::Bytes;
use flate2::Compression;
use flate2::read::GzEncoder;
use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use http::{HeaderMap, HeaderValue, StatusCode};
use registry::{
    ArtifactRuleOptions, AssetWriteInput, AuthChallenge, Capabilities, ErrorResponseKind,
    ModuleDescriptor, NewPackageRef, PackageHandle, PackageRow, Permission,
    PublishImmutableVersionBlobInput, RegistryPlugin, RegistryRequest, RegistryResponse,
    RequestCtx, RouteEntry, RouteMatch, ScanProvider, ScanTag, ServeRegistryBlobOptions,
    ServeRegistryBlobOptions as _ServeOptions, StoreBlobWithRefInput, VersionRow, artifact_rule,
    basic_auth_challenge, by_params, bytes_response_with_etag,
    publish_immutable_version_blob_response, registry_error_to_module_response,
    serve_registry_blob, text_response_with_etag,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as ShaDigest, Sha256};

/// Blob-ref kind + scope for stored `.rpm` files (TS `RPM_BLOB_KIND`).
pub const RPM_BLOB_KIND: &str = "generic_file";
/// Asset role backing the download route.
pub const RPM_ASSET_ROLE: &str = "rpm_package";
const RPM_MEDIA_TYPE: &str = "application/x-rpm";
const REPODATA_XML: &str = "application/xml";

// ---- rpm-header.ts -----------------------------------------------------------

const HEADER_MAGIC: u32 = 0x8eade801;
const LEAD_SIZE: usize = 96;
const HEADER_PREAMBLE_SIZE: usize = 16;
const INDEX_ENTRY_SIZE: usize = 16;

const TYPE_INT16: u32 = 3;
const TYPE_INT32: u32 = 4;
const TYPE_STRING: u32 = 6;
const TYPE_STRING_ARRAY: u32 = 8;
const TYPE_I18NSTRING: u32 = 9;

pub const RPM_TAG_NAME: u32 = 1000;
pub const RPM_TAG_VERSION: u32 = 1001;
pub const RPM_TAG_RELEASE: u32 = 1002;
pub const RPM_TAG_EPOCH: u32 = 1003;
pub const RPM_TAG_SUMMARY: u32 = 1004;
pub const RPM_TAG_BUILDTIME: u32 = 1006;
pub const RPM_TAG_ARCH: u32 = 1022;

// Defensive bounds so a malformed/huge header cannot exhaust memory.
const MAX_NINDEX: u32 = 1 << 20;
const MAX_HSIZE: u32 = 256 * 1024 * 1024;

fn u32be(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn i32be(b: &[u8], o: usize) -> i64 {
    // TS `| 0` narrows to a signed 32-bit value.
    (u32be(b, o) as i32) as i64
}

fn u16be(b: &[u8], o: usize) -> i64 {
    (((b[o] as u32) << 8) | b[o + 1] as u32) as i64
}

struct IndexEntry {
    tag: u32,
    #[allow(dead_code)]
    entry_type: u32,
    offset: u32,
    #[allow(dead_code)]
    count: u32,
}

struct ParsedHeader<'a> {
    /// Absolute offset (in the whole file) where the data store begins.
    store_start: usize,
    /// Absolute offset of the first byte past this header's store.
    end: usize,
    entries: std::collections::HashMap<u32, IndexEntry>,
    bytes: &'a [u8],
}

/// Parse one header structure starting at `start`, or `None` if malformed.
fn parse_header(bytes: &[u8], start: usize) -> Option<ParsedHeader<'_>> {
    if start + HEADER_PREAMBLE_SIZE > bytes.len() {
        return None;
    }
    if u32be(bytes, start) != HEADER_MAGIC {
        return None;
    }
    let nindex = u32be(bytes, start + 8);
    let hsize = u32be(bytes, start + 12);
    if nindex > MAX_NINDEX || hsize > MAX_HSIZE {
        return None;
    }
    let index_start = start + HEADER_PREAMBLE_SIZE;
    let store_start = index_start + nindex as usize * INDEX_ENTRY_SIZE;
    let end = store_start + hsize as usize;
    if end > bytes.len() {
        return None;
    }
    let mut entries = std::collections::HashMap::new();
    for i in 0..nindex {
        let o = index_start + i as usize * INDEX_ENTRY_SIZE;
        let entry = IndexEntry {
            tag: u32be(bytes, o),
            entry_type: u32be(bytes, o + 4),
            offset: u32be(bytes, o + 8),
            count: u32be(bytes, o + 12),
        };
        // First index entry for a tag wins (matches rpm's own behavior).
        entries.entry(entry.tag).or_insert(entry);
    }
    Some(ParsedHeader { store_start, end, entries, bytes })
}

/// Read a NUL-terminated string from the data store at `offset`.
fn read_c_string(header: &ParsedHeader<'_>, offset: u32) -> Option<String> {
    let begin = header.store_start + offset as usize;
    if begin >= header.bytes.len() {
        return None;
    }
    let cursor = header.bytes[begin..].iter().position(|&b| b == 0)? + begin;
    Some(String::from_utf8_lossy(&header.bytes[begin..cursor]).into_owned())
}

fn read_string_tag(header: &ParsedHeader<'_>, entry: &IndexEntry) -> Option<String> {
    if !matches!(entry.entry_type, TYPE_STRING | TYPE_STRING_ARRAY | TYPE_I18NSTRING) {
        return None;
    }
    read_c_string(header, entry.offset)
}

fn read_int_tag(header: &ParsedHeader<'_>, entry: &IndexEntry) -> Option<i64> {
    let at = header.store_start + entry.offset as usize;
    if entry.entry_type == TYPE_INT32 {
        if at + 4 > header.bytes.len() {
            return None;
        }
        return Some(i32be(header.bytes, at));
    }
    if entry.entry_type == TYPE_INT16 {
        if at + 2 > header.bytes.len() {
            return None;
        }
        return Some(u16be(header.bytes, at));
    }
    None
}

/// Package identity tags decoded from an `.rpm`'s main header.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RpmHeaderInfo {
    pub name: Option<String>,
    pub version: Option<String>,
    pub release: Option<String>,
    pub arch: Option<String>,
    pub summary: Option<String>,
    /// Epoch as an integer; absent when the package declares no epoch.
    pub epoch: Option<i64>,
    /// Build time as epoch seconds; absent when the package declares none.
    pub build_time: Option<i64>,
}

/// Read the package identity tags from an `.rpm`'s main header. Returns the
/// tags it could decode; absent tags are simply omitted so the caller can fall
/// back to filename parsing.
pub fn read_rpm_header_info(rpm: &[u8]) -> RpmHeaderInfo {
    let mut info = RpmHeaderInfo::default();
    // The lead is fixed at 96 bytes; the signature header follows immediately.
    let Some(signature) = parse_header(rpm, LEAD_SIZE) else {
        return info;
    };
    // The signature store is padded to an 8-byte boundary before the main header.
    let main_start = signature.end + (8 - (signature.end % 8)) % 8;
    let Some(main) = parse_header(rpm, main_start) else {
        return info;
    };
    let str_at = |tag: u32| -> Option<String> {
        main.entries.get(&tag).and_then(|e| read_string_tag(&main, e))
    };
    if let Some(name) = str_at(RPM_TAG_NAME) {
        info.name = Some(name);
    }
    if let Some(version) = str_at(RPM_TAG_VERSION) {
        info.version = Some(version);
    }
    if let Some(release) = str_at(RPM_TAG_RELEASE) {
        info.release = Some(release);
    }
    if let Some(arch) = str_at(RPM_TAG_ARCH) {
        info.arch = Some(arch);
    }
    if let Some(summary) = str_at(RPM_TAG_SUMMARY) {
        info.summary = Some(summary);
    }
    if let Some(entry) = main.entries.get(&RPM_TAG_EPOCH)
        && let Some(epoch) = read_int_tag(&main, entry)
        && epoch >= 0
    {
        info.epoch = Some(epoch);
    }
    if let Some(entry) = main.entries.get(&RPM_TAG_BUILDTIME)
        && let Some(build_time) = read_int_tag(&main, entry)
        && build_time >= 0
    {
        info.build_time = Some(build_time);
    }
    info
}

// ---- rpm-validation.ts -------------------------------------------------------

/// Per-version metadata stored for an RPM package. The epoch/ver/rel/arch are
/// recorded EXPLICITLY (never re-parsed from the version string) so repodata
/// can be rebuilt deterministically and the `.rpm` blob resolved on download.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpmVersionMeta {
    /// CAS blob digest of the RPM payload (`sha256:<hex>`).
    #[serde(rename = "rpmDigest")]
    pub rpm_digest: String,
    pub file: String,
    pub name: String,
    pub ver: String,
    pub rel: String,
    pub arch: String,
    pub epoch: i64,
    /// sha256 hex of the whole `.rpm` (matches the digest hex).
    pub sha256: String,
    pub size: i64,
    /// RPM BUILDTIME tag as epoch seconds, when present.
    #[serde(rename = "buildTime", skip_serializing_if = "Option::is_none")]
    pub build_time: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

fn charset_ok(value: &str, extra: &[u8]) -> bool {
    value.bytes().all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

/// RPM package names are conservative: letters, digits, and `+ - . _ ~`.
pub fn is_valid_rpm_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name.as_bytes().first().is_some_and(|b| b.is_ascii_alphanumeric())
        && charset_ok(name, b"+-.~_")
}

fn is_valid_ver_rel(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && charset_ok(value, b"_.+~^")
}

fn is_valid_rpm_arch(arch: &str) -> bool {
    !arch.is_empty() && arch.len() <= 64 && charset_ok(arch, b"_")
}

/// `<name>-<ver>-<rel>.<arch>.rpm`, 5..=512 chars.
pub fn is_valid_rpm_file(file: &str) -> bool {
    if file.len() < 5 || file.len() > 512 || !file.ends_with(".rpm") {
        return false;
    }
    let base = &file[..file.len() - 4];
    base.as_bytes().first().is_some_and(|b| b.is_ascii_alphanumeric())
        && base.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'~' | b'^' | b'-' | b'_')
        })
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_sha256_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(is_sha256_hex)
}

/// Strict read-side parse of stored version metadata (`None` on any shape
/// violation, mirroring the TS `strictObject` + refinements).
pub fn parse_rpm_version_meta(value: Option<&serde_json::Value>) -> Option<RpmVersionMeta> {
    let value = value?;
    let meta: RpmVersionMeta = serde_json::from_value(value.clone()).ok()?;
    let ok = is_sha256_digest(&meta.rpm_digest)
        && is_valid_rpm_file(&meta.file)
        && is_valid_rpm_name(&meta.name)
        && is_valid_ver_rel(&meta.ver)
        && is_valid_ver_rel(&meta.rel)
        && is_valid_rpm_arch(&meta.arch)
        && meta.epoch >= 0
        && is_sha256_hex(&meta.sha256)
        && meta.size >= 0
        && meta.build_time.map(|t| t >= 0).unwrap_or(true)
        && meta.summary.as_ref().map(|s| s.len() <= 8192).unwrap_or(true);
    ok.then_some(meta)
}

/// The stored package-version key: `<epoch>:<ver>-<rel>.<arch>`.
pub fn rpm_version_key(epoch: i64, ver: &str, rel: &str, arch: &str) -> String {
    format!("{epoch}:{ver}-{rel}.{arch}")
}

/// The canonical `.rpm` filename: `<name>-<ver>-<rel>.<arch>.rpm`.
pub fn rpm_file_name(name: &str, ver: &str, rel: &str, arch: &str) -> String {
    format!("{name}-{ver}-{rel}.{arch}.rpm")
}

/// `<name>-<ver>-<rel>.<arch>` components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmNevra {
    pub name: String,
    pub ver: String,
    pub rel: String,
    pub arch: String,
}

/// Parse `<name>-<ver>-<rel>.<arch>.rpm` into its components. Used as a
/// fallback when an `.rpm` header tag is absent. Returns `None` if the shape
/// doesn't match.
pub fn parse_rpm_file_name(file: &str) -> Option<RpmNevra> {
    if !is_valid_rpm_file(file) {
        return None;
    }
    let base = &file[..file.len() - ".rpm".len()];
    // arch is the segment after the final dot.
    let last_dot = base.rfind('.')?;
    if last_dot == 0 {
        return None;
    }
    let arch = &base[last_dot + 1..];
    let name_ver_rel = &base[..last_dot];
    // rel is the segment after the final `-`; ver the one before it; name the rest.
    let rel_dash = name_ver_rel.rfind('-')?;
    if rel_dash == 0 {
        return None;
    }
    let rel = &name_ver_rel[rel_dash + 1..];
    let name_ver = &name_ver_rel[..rel_dash];
    let ver_dash = name_ver.rfind('-')?;
    if ver_dash == 0 {
        return None;
    }
    let ver = &name_ver[ver_dash + 1..];
    let name = &name_ver[..ver_dash];
    if name.is_empty() || ver.is_empty() || rel.is_empty() || arch.is_empty() {
        return None;
    }
    if !is_valid_rpm_name(name)
        || !is_valid_ver_rel(ver)
        || !is_valid_ver_rel(rel)
        || !is_valid_rpm_arch(arch)
    {
        return None;
    }
    Some(RpmNevra {
        name: name.to_string(),
        ver: ver.to_string(),
        rel: rel.to_string(),
        arch: arch.to_string(),
    })
}

// ---- rpm-repodata.ts ---------------------------------------------------------

/// One package as it appears in `primary.xml`.
#[derive(Debug, Clone, PartialEq)]
pub struct RpmPrimaryPackage {
    pub meta: RpmVersionMeta,
    /// Download path of the `.rpm` relative to the repo mount.
    pub href: String,
    /// createdAt epoch (seconds) of the version, used for `<time>`/repo timestamp.
    pub build_time: i64,
}

/// Rendered + hashed primary metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct BuiltPrimary {
    /// gzip(primary.xml) — the exact bytes served at repodata/primary.xml.gz.
    pub gz: Vec<u8>,
    /// the uncompressed primary.xml bytes.
    pub plain: Vec<u8>,
    pub sha256_gz: String,
    pub sha256_plain: String,
    pub size_gz: usize,
    pub size_plain: usize,
    /// repo revision/timestamp (seconds), derived from package build times.
    pub timestamp: i64,
    pub package_count: usize,
}

/// Escape text for inclusion in XML element/attribute content. Also strips
/// code points forbidden by XML 1.0 (controls other than tab/LF/CR, lone
/// surrogates, U+FFFE/U+FFFF).
pub fn escape_xml(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        let c = ch as u32;
        let forbidden = c <= 0x8
            || (0xb..=0xc).contains(&c)
            || (0xe..=0x1f).contains(&c)
            || (0xd800..=0xdfff).contains(&c)
            || c == 0xfffe
            || c == 0xffff;
        if forbidden {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Total order over packages so two builds of the same input render identical
/// bytes: by name, then arch, then `epoch:ver-rel`, then href as final tiebreak.
pub fn compare_rpm_primary_packages(
    a: &RpmPrimaryPackage,
    b: &RpmPrimaryPackage,
) -> std::cmp::Ordering {
    a.meta
        .name
        .cmp(&b.meta.name)
        .then(a.meta.arch.cmp(&b.meta.arch))
        .then(
            rpm_version_key(a.meta.epoch, &a.meta.ver, &a.meta.rel, &a.meta.arch)
                .cmp(&rpm_version_key(b.meta.epoch, &b.meta.ver, &b.meta.rel, &b.meta.arch)),
        )
        .then(a.href.cmp(&b.href))
}

fn render_package_xml(pkg: &RpmPrimaryPackage) -> String {
    let meta = &pkg.meta;
    format!(
        "<package type=\"rpm\">\
         <name>{}</name>\
         <arch>{}</arch>\
         <version epoch=\"{}\" ver=\"{}\" rel=\"{}\"/>\
         <checksum type=\"sha256\" pkgid=\"YES\">{}</checksum>\
         <summary>{}</summary>\
         <description>{}</description>\
         <packager></packager>\
         <url></url>\
         <time file=\"{}\" build=\"{}\"/>\
         <size package=\"{}\" installed=\"{}\" archive=\"{}\"/>\
         <location href=\"{}\"/>\
         <format>\
         <rpm:license></rpm:license>\
         <rpm:vendor></rpm:vendor>\
         <rpm:group></rpm:group>\
         <rpm:buildhost></rpm:buildhost>\
         <rpm:sourcerpm></rpm:sourcerpm>\
         </format>\
         </package>",
        escape_xml(&meta.name),
        escape_xml(&meta.arch),
        meta.epoch,
        escape_xml(&meta.ver),
        escape_xml(&meta.rel),
        meta.sha256,
        escape_xml(meta.summary.as_deref().unwrap_or("")),
        escape_xml(meta.summary.as_deref().unwrap_or("")),
        pkg.build_time,
        pkg.build_time,
        meta.size,
        meta.size,
        meta.size,
        escape_xml(&pkg.href),
    )
}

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

/// Render + gzip the primary metadata. Deterministic: packages are sorted with
/// a total order and the same builder feeds BOTH the repomd handler and the
/// primary.xml.gz handler so the checksum in repomd always matches the bytes.
pub fn build_primary(packages: &[RpmPrimaryPackage]) -> BuiltPrimary {
    let mut sorted = packages.to_vec();
    sorted.sort_by(compare_rpm_primary_packages);
    let body: String = sorted.iter().map(render_package_xml).collect();
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <metadata xmlns=\"http://linux.duke.edu/metadata/common\" \
         xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\" packages=\"{}\">{}</metadata>\n",
        sorted.len(),
        body,
    );
    let plain = xml.into_bytes();
    let gz = gzip_bytes(&plain);
    let sha256_plain = sha256_hex(&plain);
    let sha256_gz = sha256_hex(&gz);
    // The repo revision derives from the data (max build time), never the wall
    // clock, so repomd is reproducible. Empty repo => epoch 0.
    let timestamp = sorted.iter().map(|p| p.build_time).max().unwrap_or(0);
    BuiltPrimary {
        size_plain: plain.len(),
        plain,
        gz,
        sha256_gz,
        sha256_plain,
        size_gz: 0,
        timestamp,
        package_count: sorted.len(),
    }
    .with_sizes()
}

impl BuiltPrimary {
    fn with_sizes(mut self) -> Self {
        self.size_gz = self.gz.len();
        self.size_plain = self.plain.len();
        self
    }
}

/// Render `repomd.xml` referencing the primary metadata. Only
/// `<data type="primary">` is advertised (TS SIMPLIFICATION note preserved).
pub fn build_repomd(primary: &BuiltPrimary) -> String {
    let rev = primary.timestamp;
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <repomd xmlns=\"http://linux.duke.edu/metadata/repo\" \
         xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\">\
         <revision>{rev}</revision>\
         <data type=\"primary\">\
         <checksum type=\"sha256\">{}</checksum>\
         <open-checksum type=\"sha256\">{}</open-checksum>\
         <location href=\"repodata/primary.xml.gz\"/>\
         <timestamp>{rev}</timestamp>\
         <size>{}</size>\
         <open-size>{}</open-size>\
         </data>\
         </repomd>\n",
        primary.sha256_gz, primary.sha256_plain, primary.size_gz, primary.size_plain,
    )
}

// ---- rpm-multipart.ts (local port) -------------------------------------------

/// Extract the `boundary` token from a `multipart/form-data` content-type
/// (quoted or unquoted). `None` when absent.
pub fn multipart_boundary(content_type: &str) -> Option<String> {
    for param in content_type.split(';').skip(1) {
        let param = param.trim();
        if param.len() >= 9 && param[..9].eq_ignore_ascii_case("boundary=") {
            let value = param[9..].trim();
            let value = value.strip_prefix('"').unwrap_or(value);
            let value = value.strip_suffix('"').unwrap_or(value);
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    (0..=haystack.len() - needle.len()).find(|&i| &haystack[i..i + needle.len()] == needle)
}

/// A part's disposition declares a `filename=`, or its field name is
/// `file`/`package` — plain text fields never masquerade as the `.rpm`.
fn is_file_part(name: Option<&str>, filename: Option<&str>) -> bool {
    filename.is_some() || matches!(name, Some("file") | Some("package"))
}

fn disposition_token(disposition: &str, attr: &str) -> Option<String> {
    for piece in disposition.split(';').skip(1) {
        let piece = piece.trim();
        if piece.len() > attr.len() + 1
            && piece[..attr.len()].eq_ignore_ascii_case(attr)
            && piece.as_bytes()[attr.len()] == b'='
        {
            let value = piece[attr.len() + 1..].trim();
            let value = value.strip_prefix('"').unwrap_or(value);
            let value = value.strip_suffix('"').unwrap_or(value);
            return Some(value.to_string());
        }
    }
    None
}

fn parse_part(segment: &[u8]) -> Option<(Vec<u8>, Option<String>)> {
    let segment = segment.strip_prefix(b"\r\n").unwrap_or(segment);
    let split = find_bytes(segment, b"\r\n\r\n")?;
    let original = String::from_utf8_lossy(&segment[..split]);
    let content = &segment[split + 4..];
    let disposition_original = original
        .split("\r\n")
        .find_map(|line| line.strip_prefix("content-disposition:").map(|v| v.trim().to_string()))?;
    let name = disposition_token(&disposition_original, "name");
    let filename = disposition_token(&disposition_original, "filename");
    is_file_part(name.as_deref(), filename.as_deref()).then(|| (content.to_vec(), filename))
}

/// Extract the multipart file part as `(bytes, filename?)`: the one whose
/// Content-Disposition declares a `filename=`, or whose field name is
/// `file`/`package`.
pub fn extract_multipart_file_part(
    content_type: &str,
    body: &[u8],
) -> Option<(Vec<u8>, Option<String>)> {
    let boundary = multipart_boundary(content_type)?;
    let token = format!("--{boundary}");
    let delim = format!("\r\n{token}");
    // Segment bounds: each part runs from the end of its opening delimiter to
    // the START of the next one (the `\r\n` before `--boundary` belongs to the
    // delimiter, not the part content).
    let mut segments: Vec<(usize, usize)> = Vec::new();
    let mut seg_start = if body.starts_with(token.as_bytes()) { Some(token.len()) } else { None };
    let mut from = 0usize;
    while let Some(pos) = find_bytes(&body[from..], delim.as_bytes()) {
        let delim_start = from + pos;
        if let Some(start) = seg_start.take() {
            segments.push((start, delim_start));
        }
        seg_start = Some(delim_start + delim.len());
        from = delim_start + delim.len();
    }
    if let Some(start) = seg_start {
        segments.push((start, body.len()));
    }
    for (start, end) in segments {
        let segment = &body[start..end];
        if segment.starts_with(b"--") {
            break; // closing delimiter reached
        }
        if let Some(part) = parse_part(segment) {
            return Some(part);
        }
    }
    None
}

/// Bytes-only variant (`extractMultipartFile`; TS name kept for parity).
#[allow(non_snake_case)]
pub fn extract_multipartFile(content_type: &str, body: &[u8]) -> Option<Vec<u8>> {
    extract_multipart_file_part(content_type, body).map(|(bytes, _)| bytes)
}

/// A 400-shaped publish rejection (`{ error }` JSON body).
#[derive(Debug, Clone, PartialEq)]
pub struct RpmPublishRejection {
    pub error: String,
}

/// Publish-request parse failure: either a plain 400 body or a registry-typed
/// error (MANIFEST_INVALID) rendered through the module envelope.
#[derive(Debug)]
pub enum RpmPublishParseError {
    Plain(RpmPublishRejection),
    Typed(RegistryError),
}

/// A parsed publish request.
#[derive(Debug)]
pub struct RpmPublishPlan {
    pub name: String,
    /// Stored package-version key: `<epoch>:<ver>-<rel>.<arch>`.
    pub version: String,
    /// Canonical `.rpm` filename = blob scope.
    pub file: String,
    pub bytes: Bytes,
    /// `sha256:<hex>` of the whole `.rpm`.
    pub digest: String,
    pub metadata: RpmVersionMeta,
}

fn typed_error(code: RegistryErrorCode, message: &'static str) -> RpmPublishParseError {
    RpmPublishParseError::Typed(RegistryError::new(StatusCode::BAD_REQUEST, code, message))
}

/// Parse a publish request into a plan. Identity comes from the `.rpm` header
/// tags (NAME/VERSION/RELEASE/EPOCH/ARCH/SUMMARY); any tag the header omits
/// falls back to parsing the canonical `<name>-<ver>-<rel>.<arch>.rpm`
/// filename (the route's `:file` param or the multipart filename).
pub fn parse_rpm_publish_request(
    route_file: Option<&str>,
    content_type: Option<&str>,
    body: Bytes,
) -> Result<RpmPublishPlan, RpmPublishParseError> {
    let (bytes, multipart_filename) =
        match content_type.filter(|ct| ct.contains("multipart/form-data")) {
            Some(ct) => {
                // MultipartContentTypeSchema: must carry a boundary.
                if multipart_boundary(ct).is_none() {
                    return Err(typed_error(
                        RegistryErrorCode::ManifestInvalid,
                        "invalid multipart content-type",
                    ));
                }
                match extract_multipart_file_part(ct, &body) {
                    Some((bytes, filename)) => (Bytes::from(bytes), filename),
                    None => {
                        return Err(RpmPublishParseError::Plain(RpmPublishRejection {
                            error: "missing package file".to_string(),
                        }));
                    }
                }
            }
            None => (body, None),
        };
    if bytes.is_empty() {
        return Err(RpmPublishParseError::Plain(RpmPublishRejection {
            error: "empty package".to_string(),
        }));
    }

    let header = read_rpm_header_info(&bytes);
    let file_hint: Option<String> = match route_file {
        Some(file) => Some(file.to_string()),
        None => multipart_filename,
    };
    if let Some(hint) = &file_hint {
        // The multipart/route hint must itself be a valid RPM filename.
        if !is_valid_rpm_file(hint) {
            return Err(typed_error(RegistryErrorCode::NameInvalid, "invalid RPM filename"));
        }
    }
    let from_name = file_hint.as_deref().and_then(parse_rpm_file_name);

    let name = header.name.clone().or(from_name.as_ref().map(|n| n.name.clone()));
    let ver = header.version.clone().or(from_name.as_ref().map(|n| n.ver.clone()));
    let rel = header.release.clone().or(from_name.as_ref().map(|n| n.rel.clone()));
    let arch = header.arch.clone().or(from_name.as_ref().map(|n| n.arch.clone()));
    let epoch = header.epoch.unwrap_or(0);

    let (Some(name), Some(ver), Some(rel), Some(arch)) = (name, ver, rel, arch) else {
        return Err(RpmPublishParseError::Plain(RpmPublishRejection {
            error: "could not determine RPM name/version/release/arch".to_string(),
        }));
    };

    if !is_valid_rpm_name(&name) {
        return Err(typed_error(RegistryErrorCode::ManifestInvalid, "invalid RPM name"));
    }

    let file = rpm_file_name(&name, &ver, &rel, &arch);
    // Validate the derived filename so stored metadata is always well-formed.
    if !is_valid_rpm_file(&file) {
        return Err(typed_error(
            RegistryErrorCode::ManifestInvalid,
            "invalid derived RPM filename",
        ));
    }

    // When the URL path supplied a `:file` segment, authorization is scoped to
    // that segment; a diverging header-derived filename is a confused-deputy
    // write and is rejected.
    if let Some(route_file) = route_file
        && file != route_file
    {
        return Err(RpmPublishParseError::Plain(RpmPublishRejection {
            error: format!("upload filename '{route_file}' does not match package '{file}'"),
        }));
    }

    let digest = hooti_core::compute_digest(&bytes);
    let metadata = RpmVersionMeta {
        rpm_digest: digest.as_str().to_string(),
        file: file.clone(),
        name: name.clone(),
        ver: ver.clone(),
        rel: rel.clone(),
        arch: arch.clone(),
        epoch,
        sha256: digest.hex().to_string(),
        size: bytes.len() as i64,
        build_time: header.build_time,
        summary: header.summary,
    };
    // Validate the metadata against the strict read-side schema.
    let metadata = parse_rpm_version_meta(Some(
        &serde_json::to_value(&metadata).unwrap_or(serde_json::Value::Null),
    ))
    .ok_or_else(|| typed_error(RegistryErrorCode::ManifestInvalid, "invalid RPM metadata"))?;

    Ok(RpmPublishPlan {
        name,
        version: rpm_version_key(metadata.epoch, &metadata.ver, &metadata.rel, &metadata.arch),
        file,
        bytes,
        digest: digest.as_str().to_string(),
        metadata,
    })
}

// ---- publish lifecycle (rpm-publish-lifecycle.ts) -----------------------------

/// Publish the parsed plan as an immutable version blob. RPM files are
/// immutable: a duplicate name+version (incl. retention tombstones) is a
/// conflict, not a replace.
async fn handle_rpm_publish(
    plan: RpmPublishPlan,
    ctx: &RequestCtx,
) -> Result<RegistryResponse, RegistryError> {
    let scope = plan.file.clone();
    let metadata_json = serde_json::to_value(&plan.metadata).unwrap_or(serde_json::Value::Null);
    let scan = ScanTag {
        name: Some(plan.name.clone()),
        version: Some(plan.version.clone()),
        media_type: Some(RPM_MEDIA_TYPE.to_string()),
    };
    let asset_ctx_file = plan.file.clone();
    let conflict_ctx = ctx.clone();
    let conflict_version = plan.version.clone();
    let success_ctx = (plan.name.clone(), plan.version.clone(), plan.file.clone());

    publish_immutable_version_blob_response(
        ctx,
        PublishImmutableVersionBlobInput {
            package: NewPackageRef { name: plan.name.clone(), namespace: None },
            version: plan.version.clone(),
            blob: StoreBlobWithRefInput {
                data: plan.bytes,
                media_type: Some(RPM_MEDIA_TYPE.to_string()),
                kind: RPM_BLOB_KIND.into(),
                scope: scope.clone(),
                asset: None,
            },
            kind: RPM_BLOB_KIND.into(),
            scope,
            metadata_fn: std::sync::Arc::new(move |_stored: &registry::StoredBlob| metadata_json.clone()),
            size_bytes: plan.metadata.size,
            scan,
            asset_fn: Some(std::sync::Arc::new(move |_stored: &registry::StoredBlob| {
                Some(AssetWriteInput {
                    role: RPM_ASSET_ROLE.into(),
                    package: None,
                    scope: Some(asset_ctx_file.clone()),
                    path: Some(asset_ctx_file.clone()),
                    media_type: Some(RPM_MEDIA_TYPE.to_string()),
                    size_bytes: None,
                    metadata: Some(serde_json::json!({})),
                })
            })),
            version_conflict: Some(std::sync::Arc::new(move |pkg: &PackageRow| {
                let ctx = conflict_ctx.clone();
                let version = conflict_version.clone();
                let handle = PackageHandle::from(pkg);
                Box::pin(async move {
                    ctx.data
                        .find_version(&handle, &version)
                        .await
                        .map(|row| row.is_some())
                        .unwrap_or(false)
                }) as std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>
            })),
        },
        // Success: 201 { ok: true, name, version, file }.
        Some(std::sync::Arc::new(move |_success: &registry::PublishSuccess| {
            let (name, version, file) = success_ctx.clone();
            Box::pin(async move {
                json_status(
                    StatusCode::CREATED,
                    &serde_json::json!({ "ok": true, "name": name, "version": version, "file": file }),
                )
            }) as std::pin::Pin<Box<dyn std::future::Future<Output = RegistryResponse> + Send>>
        })),
        // Conflict: 409 { error: "package version already exists" }.
        Some(std::sync::Arc::new(|_pkg: &PackageRow| {
            Box::pin(async move {
                json_status(
                    StatusCode::CONFLICT,
                    &serde_json::json!({ "error": "package version already exists" }),
                )
            }) as std::pin::Pin<Box<dyn std::future::Future<Output = RegistryResponse> + Send>>
        })),
    )
    .await
}

fn json_status(status: StatusCode, body: &serde_json::Value) -> RegistryResponse {
    let text = serde_json::to_string(body).unwrap_or_else(|_| "null".to_string());
    let mut res = RegistryResponse::new(Body::from(text));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    res
}

fn plain_text(status: StatusCode, body: &str) -> RegistryResponse {
    let mut res = RegistryResponse::new(Body::from(body.to_string()));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    res
}

// ---- plugin ------------------------------------------------------------------

/// The RPM (YUM/DNF) registry adapter.
#[derive(Debug)]
pub struct RpmAdapter;

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    id: "rpm",
    display_name: "RPM",
    mount_segment: "rpm",
    aliases: &["yum", "dnf"],
    capabilities: Capabilities::from_overrides(false, false, false, true),
    accepts_registry_bearer_token: false,
    api_key_headers: &[],
    error_response_kind: ErrorResponseKind::SingleError,
    // TS: `.compressibleHandlers("repomd")` — handler ids, no content types.
    compressible_content_types: &[],
};

/// Collect every live RPM version across all packages as primary entries.
async fn collect_packages(ctx: &RequestCtx) -> Result<Vec<RpmPrimaryPackage>, RegistryError> {
    let pkgs = ctx.data.list_packages(&ctx.repo.id).await?;
    if pkgs.is_empty() {
        return Ok(Vec::new());
    }
    let by_package = ctx.data.list_live_versions_for_packages(&pkgs, false).await?;
    let mut out = Vec::new();
    for rows in by_package.values() {
        for row in rows {
            let Some(meta) = parse_rpm_version_meta(Some(&row.metadata)) else {
                continue;
            };
            out.push(RpmPrimaryPackage {
                href: format!("packages/{}", meta.file),
                build_time: meta.build_time.unwrap_or_else(|| row.created_at.timestamp()),
                meta,
            });
        }
    }
    Ok(out)
}

impl RpmAdapter {
    /// `GET /repodata/repomd.xml`.
    async fn repomd(
        &self,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let primary = build_primary(&collect_packages(ctx).await?);
        Ok(text_response_with_etag(
            req_headers,
            &build_repomd(&primary),
            &[("content-type", REPODATA_XML)],
        ))
    }

    /// `GET /repodata/primary.xml.gz`.
    async fn primary_xml(
        &self,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let primary = build_primary(&collect_packages(ctx).await?);
        let etag = format!("\"{}\"", primary.sha256_gz);
        Ok(bytes_response_with_etag(
            req_headers,
            &primary.gz,
            &[("content-type", "application/gzip")],
            Some(&etag),
        ))
    }

    /// `GET /packages/:file` — resolve the digest via the rpm_package asset.
    async fn download(
        &self,
        file: &str,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        // A non-`.rpm` download path is a 404 miss, not a 400 malformed request.
        if !is_valid_rpm_file(file) {
            return Err(Errors::not_found(None));
        }
        let Some(asset) = ctx.data.find_asset_by_scope(RPM_ASSET_ROLE, file).await? else {
            return Err(Errors::not_found(None));
        };
        serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest: asset.digest,
                kind: RPM_BLOB_KIND.into(),
                scope: file.to_string(),
                content_type: RPM_MEDIA_TYPE.to_string(),
                download_filename: None,
                extra_headers: vec![],
                blocked: Some(plain_text(StatusCode::FORBIDDEN, "blocked by scan policy")),
                req_headers: Some(req_headers.clone()),
                etag: None,
                missing: None,
            },
        )
        .await
    }

    /// `PUT|POST /packages/:file` and `POST /` — publish an `.rpm`.
    async fn publish(
        &self,
        route_file: Option<&str>,
        content_type: Option<&str>,
        body: Body,
        ctx: &RequestCtx,
    ) -> RegistryResponse {
        let data = match axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await {
            Ok(data) => data,
            Err(_) => return plain_text(StatusCode::PAYLOAD_TOO_LARGE, "payload too large"),
        };
        let plan = match parse_rpm_publish_request(route_file, content_type, data) {
            Ok(plan) => plan,
            Err(RpmPublishParseError::Plain(rejection)) => {
                return json_status(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": rejection.error }),
                );
            }
            Err(RpmPublishParseError::Typed(err)) => {
                return registry_error_to_module_response(ErrorResponseKind::SingleError, &err);
            }
        };
        match handle_rpm_publish(plan, ctx).await {
            Ok(res) => res,
            Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
        }
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for RpmAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        vec![
            RouteEntry::new(http::Method::GET, "/repodata/repomd.xml", "repomd"),
            RouteEntry::new(http::Method::GET, "/repodata/primary.xml.gz", "primary"),
            RouteEntry::new(http::Method::GET, "/packages/:file", "download"),
            RouteEntry::new(http::Method::PUT, "/packages/:file", "publish"),
            RouteEntry::new(http::Method::POST, "/packages/:file", "publish"),
            RouteEntry::new(http::Method::POST, "/", "publishRoot"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // The publish routes' `:file` param schema rejects with NAME_INVALID
        // before permission resolution (download keeps its in-handler 404).
        if m.entry.handler_id == "publish"
            && let Some(file) = m.param("file")
            && !is_valid_rpm_file(file)
        {
            return Err(RegistryError::new(
                StatusCode::BAD_REQUEST,
                RegistryErrorCode::NameInvalid,
                "invalid RPM filename",
            ));
        }
        Ok(by_params(vec![artifact_rule(ArtifactRuleOptions {
            param: "file",
            base: Default::default(),
        })])
        .resolve_action(method, m))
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
            "repomd" => {
                let headers = req.headers().clone();
                self.repomd(&headers, &ctx).await
            }
            "primary" => {
                let headers = req.headers().clone();
                self.primary_xml(&headers, &ctx).await
            }
            "download" => {
                let file = m.param("file").unwrap_or_default().to_string();
                let headers = req.headers().clone();
                self.download(&file, &headers, &ctx).await
            }
            "publish" | "publishRoot" => {
                let route_file = m.param("file").map(str::to_string);
                let content_type = req
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let (_, body) = req.into_parts();
                return self
                    .publish(route_file.as_deref(), content_type.as_deref(), body, &ctx)
                    .await;
            }
            other => {
                tracing::warn!(handler = other, "rpm: unknown handler");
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
            default_osv_ecosystem: Some("Red Hat"),
            referenced_digests: Some(std::sync::Arc::new(|metadata: &serde_json::Value| {
                metadata
                    .get("rpmDigest")
                    .and_then(serde_json::Value::as_str)
                    .map(|d| vec![d.to_string()])
                    .unwrap_or_default()
            })),
            ..ScanProvider::default()
        })
    }
}

#[allow(dead_code)]
fn _unused_markers(_: &VersionRow, _: &_ServeOptions) {}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    // ---- rpm-validation.test.ts ----

    #[test]
    fn validates_package_names() {
        assert!(is_valid_rpm_name("hello"));
        assert!(is_valid_rpm_name("gcc-c++"));
        assert!(is_valid_rpm_name("lib_foo.bar~1"));
        assert!(!is_valid_rpm_name("../etc"));
        assert!(!is_valid_rpm_name("bad/name"));
        assert!(!is_valid_rpm_name(""));
    }

    #[test]
    fn builds_the_canonical_version_key_and_filename() {
        assert_eq!(rpm_version_key(0, "1.2.3", "4.el9", "x86_64"), "0:1.2.3-4.el9.x86_64");
        assert_eq!(
            rpm_file_name("hello", "1.2.3", "4.el9", "x86_64"),
            "hello-1.2.3-4.el9.x86_64.rpm"
        );
    }

    #[test]
    fn parses_a_canonical_filename_back_into_nevra() {
        let nevra = parse_rpm_file_name("hello-1.2.3-4.el9.x86_64.rpm").unwrap();
        assert_eq!(
            nevra,
            RpmNevra {
                name: "hello".into(),
                ver: "1.2.3".into(),
                rel: "4.el9".into(),
                arch: "x86_64".into()
            }
        );
        // name may contain dashes; the LAST two dashes split ver/rel.
        let nevra = parse_rpm_file_name("gcc-c++-12.2.1-4.noarch.rpm").unwrap();
        assert_eq!(nevra.name, "gcc-c++");
        assert_eq!(nevra.ver, "12.2.1");
        assert_eq!(nevra.rel, "4");
        assert_eq!(nevra.arch, "noarch");
    }

    #[test]
    fn rejects_malformed_filenames() {
        assert!(parse_rpm_file_name("notanrpm.txt").is_none());
        assert!(parse_rpm_file_name("missingarch.rpm").is_none());
        assert!(parse_rpm_file_name("../evil-1-1.x86_64.rpm").is_none());
    }

    fn sample_meta() -> RpmVersionMeta {
        RpmVersionMeta {
            rpm_digest: format!("sha256:{}", "a".repeat(64)),
            file: "hello-1.2.3-4.el9.x86_64.rpm".into(),
            name: "hello".into(),
            ver: "1.2.3".into(),
            rel: "4.el9".into(),
            arch: "x86_64".into(),
            epoch: 0,
            sha256: "a".repeat(64),
            size: 1234,
            build_time: Some(1_700_000_123),
            summary: Some("A greeting".into()),
        }
    }

    #[test]
    fn round_trips_version_metadata_through_the_schema() {
        let meta = sample_meta();
        let json = serde_json::to_value(&meta).unwrap();
        assert_eq!(parse_rpm_version_meta(Some(&json)), Some(meta.clone()));

        let mut bad = json.clone();
        bad["sha256"] = serde_json::Value::String("tooshort".into());
        assert!(parse_rpm_version_meta(Some(&bad)).is_none());

        let mut bad = json.clone();
        bad["epoch"] = serde_json::Value::Number((-1).into());
        assert!(parse_rpm_version_meta(Some(&bad)).is_none());

        assert!(parse_rpm_version_meta(None).is_none());
        assert!(parse_rpm_version_meta(Some(&serde_json::Value::Null)).is_none());
    }

    // ---- rpm-header.test.ts ----

    const HEADER_MAGIC_BYTES: [u8; 4] = [0x8e, 0xad, 0xe8, 0x01];
    const FIXTURE_TYPE_INT32: u32 = 4;
    const FIXTURE_TYPE_STRING: u32 = 6;

    fn u32be_bytes(value: u32) -> [u8; 4] {
        value.to_be_bytes()
    }

    /// Build a header structure (preamble + index + store) from the given tags.
    fn build_header(tags: &[(u32, u32, TagValue)]) -> Vec<u8> {
        let mut index: Vec<u8> = Vec::new();
        let mut store: Vec<u8> = Vec::new();
        for &(tag, tag_type, ref value) in tags {
            let offset = store.len() as u32;
            match value {
                TagValue::Str(s) => {
                    store.extend_from_slice(s.as_bytes());
                    store.push(0);
                    index.extend_from_slice(&u32be_bytes(tag));
                    index.extend_from_slice(&u32be_bytes(FIXTURE_TYPE_STRING));
                    index.extend_from_slice(&u32be_bytes(offset));
                    index.extend_from_slice(&u32be_bytes(1));
                }
                TagValue::Int(v) => {
                    store.extend_from_slice(&u32be_bytes(*v as u32));
                    index.extend_from_slice(&u32be_bytes(tag));
                    index.extend_from_slice(&u32be_bytes(tag_type));
                    index.extend_from_slice(&u32be_bytes(offset));
                    index.extend_from_slice(&u32be_bytes(1));
                }
            }
        }
        let mut preamble = Vec::new();
        preamble.extend_from_slice(&HEADER_MAGIC_BYTES);
        preamble.extend_from_slice(&[0, 0, 0, 0]); // reserved
        preamble.extend_from_slice(&u32be_bytes(tags.len() as u32));
        preamble.extend_from_slice(&u32be_bytes(store.len() as u32));
        [preamble, index, store].concat()
    }

    enum TagValue {
        Str(String),
        Int(i64),
    }

    /// Construct a minimal but structurally-valid `.rpm` buffer.
    #[allow(clippy::too_many_arguments)] // port parity: TS signature
    fn build_minimal_rpm(
        name: Option<&str>,
        version: Option<&str>,
        release: Option<&str>,
        arch: Option<&str>,
        summary: Option<&str>,
        epoch: Option<i64>,
        build_time: Option<i64>,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut lead = vec![0u8; LEAD_SIZE];
        lead[..4].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb]);

        // A tiny signature header (one INT32 tag) so alignment is exercised.
        let signature = build_header(&[(62, FIXTURE_TYPE_INT32, TagValue::Int(16))]);
        let sig_pad = vec![0u8; (8 - (signature.len() % 8)) % 8];

        let mut tags: Vec<(u32, u32, TagValue)> = Vec::new();
        if let Some(v) = name {
            tags.push((RPM_TAG_NAME, FIXTURE_TYPE_STRING, TagValue::Str(v.to_string())));
        }
        if let Some(v) = version {
            tags.push((RPM_TAG_VERSION, FIXTURE_TYPE_STRING, TagValue::Str(v.to_string())));
        }
        if let Some(v) = release {
            tags.push((RPM_TAG_RELEASE, FIXTURE_TYPE_STRING, TagValue::Str(v.to_string())));
        }
        if let Some(v) = epoch {
            tags.push((RPM_TAG_EPOCH, FIXTURE_TYPE_INT32, TagValue::Int(v)));
        }
        if let Some(v) = build_time {
            tags.push((RPM_TAG_BUILDTIME, FIXTURE_TYPE_INT32, TagValue::Int(v)));
        }
        if let Some(v) = summary {
            tags.push((RPM_TAG_SUMMARY, FIXTURE_TYPE_STRING, TagValue::Str(v.to_string())));
        }
        if let Some(v) = arch {
            tags.push((RPM_TAG_ARCH, FIXTURE_TYPE_STRING, TagValue::Str(v.to_string())));
        }
        let main = build_header(&tags);

        [lead, signature, sig_pad, main, payload.to_vec()].concat()
    }

    #[test]
    fn reads_identity_tags_from_the_main_header() {
        let rpm = build_minimal_rpm(
            Some("hello"),
            Some("1.2.3"),
            Some("4.el9"),
            Some("x86_64"),
            Some("A greeting"),
            Some(2),
            Some(1_700_000_999),
            &[1, 2, 3, 4],
        );
        assert_eq!(
            read_rpm_header_info(&rpm),
            RpmHeaderInfo {
                name: Some("hello".into()),
                version: Some("1.2.3".into()),
                release: Some("4.el9".into()),
                arch: Some("x86_64".into()),
                summary: Some("A greeting".into()),
                epoch: Some(2),
                build_time: Some(1_700_000_999),
            }
        );
    }

    #[test]
    fn omits_epoch_when_the_package_declares_none() {
        let rpm = build_minimal_rpm(
            Some("noepoch"),
            None,
            None,
            Some("noarch"),
            None,
            None,
            None,
            &[1, 2, 3, 4],
        );
        let info = read_rpm_header_info(&rpm);
        assert_eq!(info.epoch, None);
        assert_eq!(info.name.as_deref(), Some("noepoch"));
        assert_eq!(info.arch.as_deref(), Some("noarch"));
    }

    #[test]
    fn returns_the_tags_it_can_decode_when_some_are_missing() {
        let rpm = build_minimal_rpm(
            Some("partial"),
            None,
            None,
            Some("aarch64"),
            None,
            None,
            None,
            &[1, 2, 3, 4],
        );
        let info = read_rpm_header_info(&rpm);
        assert_eq!(info.name.as_deref(), Some("partial"));
        assert_eq!(info.arch.as_deref(), Some("aarch64"));
        assert_eq!(info.version, None);
    }

    #[test]
    fn returns_empty_info_for_a_buffer_that_is_not_a_valid_rpm() {
        assert_eq!(read_rpm_header_info(&[0u8; 8]), RpmHeaderInfo::default());
        assert_eq!(read_rpm_header_info(&[1, 2, 3]), RpmHeaderInfo::default());
    }

    #[test]
    fn tolerates_signature_header_padding_to_an_8_byte_boundary() {
        let rpm = build_minimal_rpm(
            Some("aligned"),
            Some("1"),
            Some("1"),
            Some("src"),
            None,
            None,
            None,
            &[1, 2, 3, 4],
        );
        assert_eq!(read_rpm_header_info(&rpm).name.as_deref(), Some("aligned"));
    }

    #[test]
    fn ignores_a_payload_appended_after_the_headers() {
        let rpm = build_minimal_rpm(
            Some("withpayload"),
            None,
            None,
            Some("noarch"),
            None,
            None,
            None,
            &[9, 9, 9, 9, 9, 9, 9, 9],
        );
        assert_eq!(read_rpm_header_info(&rpm).name.as_deref(), Some("withpayload"));
    }

    #[test]
    fn decodes_a_16bit_epoch_tag() {
        // A 16-bit epoch entry (type INT16, 2-byte store) decodes via u16be;
        // an unknown string tag type in the same header is ignored.
        let mut main: Vec<u8> = Vec::new();
        main.extend_from_slice(&HEADER_MAGIC_BYTES);
        main.extend_from_slice(&[0, 0, 0, 0]); // reserved
        main.extend_from_slice(&u32be_bytes(2)); // nindex
        main.extend_from_slice(&u32be_bytes(8)); // hsize: 2-byte int + "short\0"
        // Entry 1: epoch as INT16 at store offset 0.
        main.extend_from_slice(&u32be_bytes(RPM_TAG_EPOCH));
        main.extend_from_slice(&u32be_bytes(TYPE_INT16));
        main.extend_from_slice(&u32be_bytes(0));
        main.extend_from_slice(&u32be_bytes(1));
        // Entry 2: name as an unknown-for-int-purposes STRING tag at offset 2.
        main.extend_from_slice(&u32be_bytes(RPM_TAG_NAME));
        main.extend_from_slice(&u32be_bytes(FIXTURE_TYPE_STRING));
        main.extend_from_slice(&u32be_bytes(2));
        main.extend_from_slice(&u32be_bytes(1));
        main.extend_from_slice(&[0x00, 0x07]); // epoch = 7
        main.extend_from_slice(b"short\0");

        let signature = build_header(&[(62, FIXTURE_TYPE_INT32, TagValue::Int(16))]);
        let mut rpm = vec![0u8; LEAD_SIZE];
        rpm.extend_from_slice(&signature);
        let pad_len = (8 - ((LEAD_SIZE + signature.len()) % 8)) % 8;
        rpm.extend_from_slice(&vec![0u8; pad_len]);
        rpm.extend_from_slice(&main);

        let info = read_rpm_header_info(&rpm);
        assert_eq!(info.epoch, Some(7));
        assert_eq!(info.name.as_deref(), Some("short"));
    }

    // ---- rpm-repodata.test.ts ----

    fn meta(
        name: &str,
        arch: &str,
        ver: &str,
        rel: &str,
        epoch: i64,
        summary: Option<&str>,
        file: Option<&str>,
    ) -> RpmVersionMeta {
        RpmVersionMeta {
            rpm_digest: format!("sha256:{}", "a".repeat(64)),
            file: file
                .map(str::to_string)
                .unwrap_or_else(|| format!("{name}-{ver}-{rel}.{arch}.rpm")),
            name: name.to_string(),
            ver: ver.to_string(),
            rel: rel.to_string(),
            arch: arch.to_string(),
            epoch,
            sha256: "a".repeat(64),
            size: 100,
            build_time: None,
            summary: summary.map(str::to_string),
        }
    }

    fn pkg(m: RpmVersionMeta, build_time: i64) -> RpmPrimaryPackage {
        RpmPrimaryPackage { href: format!("packages/{}", m.file), build_time, meta: m }
    }

    fn sample_packages() -> Vec<RpmPrimaryPackage> {
        vec![
            pkg(meta("zlib", "x86_64", "1.2", "5", 0, Some("compression"), None), 1_700_000_500),
            pkg(meta("acl", "noarch", "2.3", "1", 1, None, None), 1_700_002_000),
            pkg(meta("acl", "x86_64", "2.3", "1", 1, None, None), 1_700_001_000),
        ]
    }

    #[test]
    fn two_builds_over_the_same_input_produce_byte_identical_primary() {
        let a = build_primary(&sample_packages());
        let mut reversed = sample_packages();
        reversed.reverse();
        let b = build_primary(&reversed);
        assert_eq!(a.gz, b.gz);
        assert_eq!(a.plain, b.plain);
        assert_eq!(a.sha256_gz, b.sha256_gz);
    }

    #[test]
    fn repomd_checksum_equals_sha256_of_the_served_primary_bytes() {
        let primary = build_primary(&sample_packages());
        let repomd = build_repomd(&primary);
        assert_eq!(primary.sha256_gz, sha256_hex(&primary.gz));
        assert_eq!(primary.sha256_plain, sha256_hex(&primary.plain));
        assert!(
            repomd.contains(&format!("<checksum type=\"sha256\">{}</checksum>", primary.sha256_gz))
        );
        assert!(repomd.contains(&format!(
            "<open-checksum type=\"sha256\">{}</open-checksum>",
            primary.sha256_plain
        )));
        assert!(repomd.contains(&format!("<size>{}</size>", primary.size_gz)));
        assert!(repomd.contains(&format!("<open-size>{}</open-size>", primary.size_plain)));
        assert!(repomd.contains("<location href=\"repodata/primary.xml.gz\"/>"));
    }

    #[test]
    fn repomd_revision_derives_from_the_max_package_build_time() {
        let primary = build_primary(&sample_packages());
        assert_eq!(primary.timestamp, 1_700_002_000);
        let repomd = build_repomd(&primary);
        assert!(repomd.contains("<revision>1700002000</revision>"));
        assert!(repomd.contains("<timestamp>1700002000</timestamp>"));
    }

    #[test]
    fn sorts_packages_by_name_then_arch_then_epoch_ver_rel() {
        let xml = String::from_utf8(build_primary(&sample_packages()).plain).unwrap();
        let names: Vec<&str> =
            xml.split("<name>").skip(1).map(|s| &s[..s.find('<').unwrap()]).collect();
        let archs: Vec<&str> =
            xml.split("<arch>").skip(1).map(|s| &s[..s.find('<').unwrap()]).collect();
        assert_eq!(names, vec!["acl", "acl", "zlib"]);
        // acl/noarch sorts before acl/x86_64.
        assert_eq!(archs, vec!["noarch", "x86_64", "x86_64"]);
    }

    #[test]
    fn emits_a_valid_empty_repo() {
        let primary = build_primary(&[]);
        assert_eq!(primary.package_count, 0);
        assert_eq!(primary.timestamp, 0);
        assert!(String::from_utf8(primary.plain.clone()).unwrap().contains("packages=\"0\""));
        assert!(build_repomd(&primary).contains("<revision>0</revision>"));
    }

    #[test]
    fn escapes_xml_metacharacters_in_name_summary_and_href() {
        let m =
            meta("a&b<c>d\"e'f", "x86_64", "1", "1", 0, Some("a&b<c>d\"e'f"), Some("a&b<c.rpm"));
        let xml = String::from_utf8(build_primary(&[pkg(m, 10)]).plain).unwrap();
        // The derived filename for the odd name fails the file schema in TS via
        // the fixture's explicit `file` override; here the href carries the raw
        // escaped value.
        assert!(xml.contains("<name>a&amp;b&lt;c&gt;d&quot;e&apos;f</name>"));
        assert!(xml.contains("<summary>a&amp;b&lt;c&gt;d&quot;e&apos;f</summary>"));
    }

    #[test]
    fn falls_back_to_href_as_the_final_tiebreak() {
        let m = meta("dup", "x86_64", "1", "1", 0, None, Some("dup-1-1.x86_64.rpm"));
        let first =
            RpmPrimaryPackage { meta: m.clone(), href: "packages/a.rpm".into(), build_time: 5 };
        let second = RpmPrimaryPackage { meta: m, href: "packages/b.rpm".into(), build_time: 5 };
        let xml = String::from_utf8(build_primary(&[second, first]).plain).unwrap();
        assert!(xml.find("packages/a.rpm").unwrap() < xml.find("packages/b.rpm").unwrap());
    }

    #[test]
    fn renders_required_primary_fields_per_package() {
        let packages = sample_packages();
        let xml = String::from_utf8(build_primary(&[packages[0].clone()]).plain).unwrap();
        assert!(xml.contains("<package type=\"rpm\">"));
        assert!(xml.contains("<version epoch=\"0\" ver=\"1.2\" rel=\"5\"/>"));
        assert!(xml.contains("pkgid=\"YES\""));
        assert!(xml.contains("<location href=\"packages/zlib-1.2-5.x86_64.rpm\"/>"));
        assert!(xml.contains("<size package=\"100\""));
        assert!(xml.contains("<rpm:group></rpm:group>"));
    }

    // ---- rpm-multipart.test.ts ----

    const BOUNDARY: &str = "----rpmboundary";
    const MULTIPLE_CT: &str = "multipart/form-data; boundary=----rpmboundary";

    fn multipart_part(headers: &[&str], body: &[u8]) -> Vec<u8> {
        let mut out = format!("--{BOUNDARY}\r\n").into_bytes();
        for h in headers {
            out.extend_from_slice(h.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(body);
        out.extend_from_slice(b"\r\n");
        out
    }

    fn multipart_body(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut out = parts.concat();
        out.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
        out
    }

    #[test]
    fn extracts_unquoted_and_quoted_boundary_tokens() {
        assert_eq!(
            multipart_boundary("multipart/form-data; boundary=----rpmboundary").as_deref(),
            Some("----rpmboundary")
        );
        assert_eq!(
            multipart_boundary("multipart/form-data; boundary=\"----rpmboundary\"").as_deref(),
            Some("----rpmboundary")
        );
        assert_eq!(multipart_boundary("multipart/form-data"), None);
    }

    #[test]
    fn extracts_the_bytes_of_a_single_file_part() {
        let file_bytes: &[u8] = &[0xed, 0xab, 0xee, 0xdb, 1, 2, 3];
        let body = multipart_body(&[multipart_part(
            &["content-disposition: form-data; name=\"file\"; filename=\"x.rpm\""],
            file_bytes,
        )]);
        let got = extract_multipartFile(MULTIPLE_CT, &body).unwrap();
        assert_eq!(got, file_bytes);
    }

    #[test]
    fn skips_a_leading_plain_text_field() {
        let file_bytes: &[u8] = &[0xed, 0xab, 0xee, 0xdb, 1, 2, 3];
        let body = multipart_body(&[
            multipart_part(&["content-disposition: form-data; name=\"meta\""], b"somevalue"),
            multipart_part(
                &["content-disposition: form-data; name=\"file\"; filename=\"x.rpm\""],
                file_bytes,
            ),
        ]);
        let got = extract_multipartFile(MULTIPLE_CT, &body).unwrap();
        assert_eq!(got, file_bytes);
        assert_ne!(got, b"somevalue".to_vec());
    }

    #[test]
    fn treats_a_package_named_field_without_filename_as_the_file_part() {
        let file_bytes: &[u8] = &[1, 2, 3];
        let body = multipart_body(&[multipart_part(
            &["content-disposition: form-data; name=\"package\""],
            file_bytes,
        )]);
        assert_eq!(extract_multipartFile(MULTIPLE_CT, &body).unwrap(), file_bytes);
    }

    #[test]
    fn returns_none_when_only_non_file_fields_are_present() {
        let body = multipart_body(&[
            multipart_part(&["content-disposition: form-data; name=\"meta\""], b"a"),
            multipart_part(&["content-disposition: form-data; name=\"other\""], b"b"),
        ]);
        assert_eq!(extract_multipartFile(MULTIPLE_CT, &body), None);
    }

    #[test]
    fn returns_none_without_a_boundary() {
        assert_eq!(extract_multipartFile("multipart/form-data", &[1, 2]), None);
    }

    // ---- rpm-publish.test.ts ----

    #[test]
    fn parses_a_raw_put_body_using_the_header_tags() {
        let rpm = Bytes::from(build_minimal_rpm(
            Some("hello"),
            Some("1.2.3"),
            Some("4.el9"),
            Some("x86_64"),
            Some("A greeting"),
            Some(2),
            Some(1_700_000_999),
            &[1, 2, 3, 4],
        ));
        let expected_digest = hooti_core::compute_digest(&rpm);
        let plan =
            parse_rpm_publish_request(Some("hello-1.2.3-4.el9.x86_64.rpm"), None, rpm.clone())
                .ok()
                .unwrap();
        assert_eq!(plan.name, "hello");
        assert_eq!(plan.version, "2:1.2.3-4.el9.x86_64");
        assert_eq!(plan.file, "hello-1.2.3-4.el9.x86_64.rpm");
        assert_eq!(plan.digest, expected_digest.as_str());
        assert_eq!(plan.metadata.epoch, 2);
        assert_eq!(plan.metadata.build_time, Some(1_700_000_999));
        assert_eq!(plan.metadata.summary.as_deref(), Some("A greeting"));
    }

    #[test]
    fn rejects_an_empty_body() {
        let err = parse_rpm_publish_request(None, None, Bytes::new()).err().unwrap();
        match err {
            RpmPublishParseError::Plain(rej) => assert_eq!(rej.error, "empty package"),
            other => panic!("expected plain rejection, got {other:?}"),
        }
    }

    #[test]
    fn errors_when_neither_header_nor_filename_determine_identity() {
        let not_an_rpm = Bytes::from_static(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let err = parse_rpm_publish_request(None, None, not_an_rpm).err().unwrap();
        match err {
            RpmPublishParseError::Plain(rej) => {
                assert_eq!(rej.error, "could not determine RPM name/version/release/arch");
            }
            other => panic!("expected plain rejection, got {other:?}"),
        }
    }

    #[test]
    fn falls_back_to_the_route_filename_hint() {
        let not_an_rpm = Bytes::from_static(&[9, 9, 9, 9, 9, 9, 9, 9]);
        let plan = parse_rpm_publish_request(Some("mypkg-2.0-3.noarch.rpm"), None, not_an_rpm)
            .ok()
            .unwrap();
        assert_eq!(plan.name, "mypkg");
        assert_eq!(plan.version, "0:2.0-3.noarch");
        assert_eq!(plan.metadata.epoch, 0);
    }

    #[test]
    fn rejects_an_invalid_multipart_content_type() {
        let err = parse_rpm_publish_request(
            None,
            Some("multipart/form-data"),
            Bytes::from_static(&[1, 2, 3]),
        )
        .err()
        .unwrap();
        match err {
            RpmPublishParseError::Typed(e) => {
                assert_eq!(e.code, RegistryErrorCode::ManifestInvalid)
            }
            other => panic!("expected typed error, got {other:?}"),
        }
    }

    #[test]
    fn errors_when_a_multipart_upload_has_no_file_part() {
        let boundary = "----nofile";
        let body = format!(
            "--{boundary}\r\ncontent-disposition: form-data; name=\"meta\"\r\n\r\nx\r\n--{boundary}--\r\n"
        );
        let err = parse_rpm_publish_request(
            None,
            Some(&format!("multipart/form-data; boundary={boundary}")),
            Bytes::from(body),
        )
        .err()
        .unwrap();
        match err {
            RpmPublishParseError::Plain(rej) => assert_eq!(rej.error, "missing package file"),
            other => panic!("expected plain rejection, got {other:?}"),
        }
    }

    #[test]
    fn rejects_a_confused_deputy_filename_mismatch() {
        let rpm = Bytes::from(build_minimal_rpm(
            Some("hello"),
            Some("1.2.3"),
            Some("4.el9"),
            Some("x86_64"),
            None,
            None,
            None,
            &[1, 2, 3, 4],
        ));
        let err = parse_rpm_publish_request(Some("other-1-1.x86_64.rpm"), None, rpm).err().unwrap();
        match err {
            RpmPublishParseError::Plain(rej) => {
                assert!(rej.error.contains("does not match package"))
            }
            other => panic!("expected plain rejection, got {other:?}"),
        }
    }
}
