//! CRAN (R) source repository adapter — port of `packages/registry-cran/src`.
//!
//! Hosts source tarballs at `src/contrib/`, serving a regenerated
//! Debian-control-style `PACKAGES` index (and its `.gz` variant) over the live
//! versions. The optional `PACKAGES.rds` index is not served; its route 404s
//! explicitly so R's `.rds -> .gz -> plain` fallback stays reliable. Publish is
//! a hootifactory extension: clients `PUT` a `<pkg>_<version>.tar.gz`, whose
//! DESCRIPTION we parse for the index. Binary paths under `/bin/...` 404 (no
//! compiled binaries are hosted).

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io::Read as _;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use flate2::read::MultiGzDecoder;
use http::{StatusCode, header};
use regex::Regex;
use serde_json::{Value, json};

use hooti_core::digest::{SHA256_PREFIX, is_valid_digest};
use hooti_core::errors::RegistryError;
use registry::tar::{TarMemberMatcher, TarProbeResult, probe_tar_member};
use registry::{
    AssetWriteInput, AuthChallenge, DataError, ModuleDescriptor, NewPackageRef, PackageHandle,
    PackageRow, Permission, PublishImmutableVersionBlobInput, RegistryPlugin, RegistryRequest,
    RegistryResponse, RequestCtx, RouteEntry, RouteMatch, ScanProvider, ScanTag,
    ServeBlobCommonOptions, ServeVersionBlobOptions, StoreBlobWithRefInput, VersionRow,
    artifact_permission, basic_auth_challenge, bytes_response_with_etag,
    publish_immutable_version_blob_response, read_write_permission,
    registry_error_to_module_response, serve_version_blob, text_response_with_etag,
};
use registry::{ErrorEnvelope, ErrorResponseKind, registry_error_response_for_kind};

/// Blob/asset kind for stored CRAN source tarballs (`CRAN_TARBALL_KIND`).
pub const CRAN_TARBALL_KIND: &str = "cran_tarball";

const TARBALL_MEDIA_TYPE: &str = "application/gzip";
const TEXT_PLAIN: &str = "text/plain; charset=utf-8";
const INDEX_TTL: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------
// Control stanzas (port of control-stanza.ts)
// ---------------------------------------------------------------------------

/// Parse a single control stanza into an ordered field map
/// (`parseControlFields`). Fields are `Field: value`; space/tab-prefixed
/// continuation lines fold into the previous field, and a blank line
/// terminates a stanza.
pub fn parse_control_fields(text: &str) -> Vec<(String, String)> {
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut key: Option<String> = None;
    for line in text.split('\n') {
        // A `\r` is folded away so CRLF DESCRIPTION files parse identically.
        let raw = line.strip_suffix('\r').unwrap_or(line);
        if raw.trim().is_empty() {
            // A blank line ends the first stanza; DESCRIPTION has only one.
            if key.is_some() {
                break;
            }
            continue;
        }
        if (raw.starts_with(' ') || raw.starts_with('\t'))
            && let Some(k) = key.as_deref()
        {
            if let Some(&i) = index.get(k) {
                fields[i].1.push_str(&format!("\n{raw}"));
            }
            continue;
        }
        let Some(idx) = raw.find(':') else {
            key = None;
            continue;
        };
        let k = raw[..idx].trim().to_string();
        let value = &raw[idx + 1..];
        let value = value.strip_prefix(' ').unwrap_or(value).to_string();
        match index.get(&k) {
            Some(&i) => fields[i].1 = value,
            None => {
                index.insert(k.clone(), fields.len());
                fields.push((k.clone(), value));
            }
        }
        key = Some(k);
    }
    fields
}

/// Serialize ordered `[field, value]` pairs into one control stanza
/// (`serializeControlStanza`). Multi-line values are emitted verbatim; empty
/// values are skipped so a `PACKAGES` stanza never carries blank fields.
pub fn serialize_control_stanza(fields: &[(String, String)]) -> String {
    fields
        .iter()
        .filter(|(_, value)| !value.is_empty())
        .map(|(key, value)| format!("{key}: {value}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Strip `(...)` spans from a dependency entry in a single linear pass. A
/// regex would rescan from every `(` on unterminated input (ReDoS); this
/// manual scan is O(n). Text inside an unclosed `(` is dropped.
fn strip_version_constraints(part: &str) -> String {
    let mut out = String::new();
    let mut depth = 0usize;
    for ch in part.chars() {
        if ch == '(' {
            depth += 1;
        } else if ch == ')' && depth > 0 {
            depth -= 1;
        } else if depth == 0 {
            out.push(ch);
        }
    }
    out
}

/// Bare dependency names from a `Depends:`/`Imports:`/`LinkingTo:`/
/// `Suggests:` value (`parseDependencyNames`). Comma-separated
/// `name (>= x.y)` entries with the constraint dropped; the pseudo package
/// `R` is kept as a name.
pub fn parse_dependency_names(value: Option<&str>) -> Vec<String> {
    let Some(value) = value else { return Vec::new() };
    value
        .split(',')
        .map(|part| strip_version_constraints(part).trim().to_string())
        .filter(|part| !part.is_empty())
        .collect()
}

// ---------------------------------------------------------------------------
// Validation (port of cran-validation.ts)
// ---------------------------------------------------------------------------

/// CRAN package names: start with a letter, then letters/digits/dots, at least
/// two characters, and must not end with a dot (`Writing R Extensions`).
pub fn is_valid_cran_package_name(name: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    name.len() <= 128
        && RE
            .get_or_init(|| crate::static_regex(r"^[A-Za-z][A-Za-z0-9.]*[A-Za-z0-9]$"))
            .is_match(name)
}

/// CRAN versions: one or more digit groups separated by `.` or `-`
/// (e.g. `1.0`, `1.2.3`, `0.9-7`); must begin and end with a digit.
pub fn is_valid_cran_version(version: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    version.len() <= 64
        && RE.get_or_init(|| crate::static_regex(r"^[0-9]+([.-][0-9]+)*$")).is_match(version)
}

fn md5_hex32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn sha256_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Per-version metadata persisted on publish (`CranVersionMetaSchema`,
/// loose-object read semantics: unknown keys ignored).
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CranVersionMeta {
    pub name: String,
    pub version: String,
    /// Ordered DESCRIPTION field pairs carried into the PACKAGES index.
    #[serde(default)]
    pub control_fields: Vec<(String, String)>,
    /// Bare dependency names (Depends + Imports + LinkingTo), for scan graphing.
    #[serde(default)]
    pub deps: Vec<String>,
    pub blob_digest: String,
    pub sha256: String,
    pub md5: String,
    pub size_bytes: i64,
}

impl CranVersionMeta {
    /// Schema-level bounds check mirroring `CranVersionMetaSchema.safeParse`.
    fn validate(mut self) -> Option<Self> {
        self.control_fields.truncate(usize::MAX);
        if self.name.len() < 2 || self.name.len() > 128 || !is_valid_cran_package_name(&self.name) {
            return None;
        }
        if self.version.is_empty()
            || self.version.len() > 64
            || !is_valid_cran_version(&self.version)
        {
            return None;
        }
        if self.control_fields.len() > 256
            || self.control_fields.iter().any(|(k, v)| k.len() > 256 || v.len() > 65536)
        {
            return None;
        }
        if self.deps.len() > 2048 || self.deps.iter().any(|d| d.len() > 256) {
            return None;
        }
        if !is_valid_digest(&self.blob_digest)
            || !sha256_hex64(&self.sha256)
            || !md5_hex32(&self.md5)
        {
            return None;
        }
        if self.size_bytes < 0 {
            return None;
        }
        Some(self)
    }
}

/// `parseCranVersionMeta`: strict parse of stored version metadata, or `None`.
pub fn parse_cran_version_meta(value: &Value) -> Option<CranVersionMeta> {
    CranVersionMeta::validate(serde_json::from_value(value.clone()).ok()?)
}

fn is_valid_cran_filename_parts(name: &str, version: &str) -> bool {
    (2..=128).contains(&name.chars().count())
        && is_valid_cran_package_name(name)
        && !version.is_empty()
        && version.len() <= 64
        && is_valid_cran_version(version)
}

/// Parse a `<pkg>_<version>.tar.gz` filename into `(name, version)`
/// (`parseCranTarballFilename`). The split uses the FIRST underscore before
/// the suffix; path separators are rejected.
pub fn parse_cran_tarball_filename(filename: &str) -> Option<(String, String)> {
    if filename.contains('/') || filename.contains('\\') {
        return None;
    }
    let stem = filename.strip_suffix(".tar.gz")?;
    let (name, version) = stem.split_once('_')?;
    if name.is_empty() || !is_valid_cran_filename_parts(name, version) {
        return None;
    }
    Some((name.to_string(), version.to_string()))
}

/// The canonical `src/contrib/<pkg>_<version>.tar.gz` filename for a version.
pub fn cran_tarball_filename(name: &str, version: &str) -> String {
    format!("{name}_{version}.tar.gz")
}

// ---------------------------------------------------------------------------
// MD5 (RFC 1321) — CRAN's PACKAGES carries an MD5sum clients verify against;
// no md5 crate is in this crate's dependency set, so the algorithm lives here.
// ---------------------------------------------------------------------------

mod md5 {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    /// Hex-encoded MD5 digest of `data`.
    pub fn hex(data: &[u8]) -> String {
        let mut msg = data.to_vec();
        let bit_len = (data.len() as u64).wrapping_mul(8);
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_le_bytes());

        let mut a0: u32 = 0x67452301;
        let mut b0: u32 = 0xefcdab89;
        let mut c0: u32 = 0x98badcfe;
        let mut d0: u32 = 0x10325476;

        for chunk in msg.chunks_exact(64) {
            let mut m = [0u32; 16];
            for (i, word) in m.iter_mut().enumerate() {
                let mut word_bytes = [0u8; 4];
                word_bytes.copy_from_slice(&chunk[i * 4..i * 4 + 4]);
                *word = u32::from_le_bytes(word_bytes);
            }
            let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
            for i in 0..64 {
                let (f, g) = match i / 16 {
                    0 => ((b & c) | (!b & d), i),
                    1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                    2 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | !d), (7 * i) % 16),
                };
                let f2 = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
                a = d;
                d = c;
                c = b;
                b = b.wrapping_add(f2.rotate_left(S[i]));
            }
            a0 = a0.wrapping_add(a);
            b0 = b0.wrapping_add(b);
            c0 = c0.wrapping_add(c);
            d0 = d0.wrapping_add(d);
        }

        let mut out = String::with_capacity(32);
        for word in [a0, b0, c0, d0] {
            for byte in word.to_le_bytes() {
                out.push_str(&format!("{byte:02x}"));
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// DESCRIPTION extraction (port of cran-tarball.ts)
// ---------------------------------------------------------------------------

/// Cap on the DECOMPRESSED PREFIX consumed while hunting for the DESCRIPTION
/// member (`MAX_CRAN_PREFIX_BYTES`): bounds decompression-bomb expansion
/// without limiting total package size (DESCRIPTION sits at the tar front).
const MAX_CRAN_PREFIX_BYTES: usize = 4 * 1024 * 1024;

/// A gunzipped source package's `DESCRIPTION`: text plus root directory name
/// (`CranDescription`).
#[derive(Debug)]
pub struct CranDescription {
    /// Top-level directory the DESCRIPTION lived under (claimed package root).
    pub top: String,
    /// DESCRIPTION decoded to Unicode; a declared legacy `Encoding:` is
    /// honored during decoding and its stale declaration stripped.
    pub text: String,
}

/// Stream-gunzip a `.tar.gz` source package and return its top-level
/// `DESCRIPTION` (`extractCranDescription`), or `None` when absent,
/// undecompressable, or not reached before the prefix cap. Decompression stops
/// once the DESCRIPTION member has been read (or the cap crossed), so the
/// whole package is never materialized.
pub fn extract_cran_description(archive: &[u8]) -> Option<CranDescription> {
    let decoder = MultiGzDecoder::new(archive);
    let mut buf = Vec::new();
    // Read one byte past the cap so "cap crossed before found" is exact.
    decoder.take(MAX_CRAN_PREFIX_BYTES as u64 + 1).read_to_end(&mut buf).ok()?;
    if buf.len() > MAX_CRAN_PREFIX_BYTES {
        return None;
    }
    match probe_tar_member(
        &buf,
        &TarMemberMatcher::matches_when(|info| {
            let segments: Vec<&str> = info.path.split('/').collect();
            segments.len() == 2 && !segments[0].is_empty() && segments[1] == "DESCRIPTION"
        }),
        registry::tar::TarReadOptions::default(),
    ) {
        TarProbeResult::Found(member) => {
            let top = member.path.split('/').next().unwrap_or_default().to_string();
            Some(CranDescription { top, text: decode_description_text(member.bytes(&buf)) })
        }
        _ => None,
    }
}

/// Windows-1252 byte → char for the 0x80..=0x9F range (the rest is identity /
/// latin-1).
fn cp1252_special(byte: u8) -> Option<char> {
    const TABLE: [char; 32] = [
        '\u{20ac}', '\u{81}', '\u{201a}', '\u{192}', '\u{201e}', '\u{2026}', '\u{2020}',
        '\u{2021}', '\u{2c6}', '\u{2030}', '\u{160}', '\u{2039}', '\u{152}', '\u{8d}', '\u{17d}',
        '\u{8f}', '\u{90}', '\u{2018}', '\u{2019}', '\u{201c}', '\u{201d}', '\u{2022}', '\u{2013}',
        '\u{2014}', '\u{2dc}', '\u{2122}', '\u{161}', '\u{203a}', '\u{153}', '\u{9d}', '\u{17e}',
        '\u{178}',
    ];
    // Only the 0x80..=0x9F range is remapped; the rest is plain latin-1.
    if !(0x80..=0x9F).contains(&byte) {
        return None;
    }
    Some(TABLE[(byte - 0x80) as usize])
}

/// Decode DESCRIPTION bytes honoring legacy `Encoding:` declarations
/// (`decodeDescriptionText`). Only the latin1/windows-1252 family is covered —
/// the most common legacy declaration. Any other declaration keeps the plain
/// UTF-8 decode rather than failing the publish.
fn decode_description_text(bytes: &[u8]) -> String {
    let utf8 = String::from_utf8_lossy(bytes);
    let declared =
        parse_control_fields(&utf8).iter().find(|(k, _)| k == "Encoding").map(|(_, v)| v).map(
            |v| {
                v.chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .flat_map(|c| c.to_lowercase())
                    .collect::<String>()
            },
        );
    let is_legacy = matches!(
        declared.as_deref(),
        Some("latin1") | Some("iso88591") | Some("cp1252") | Some("windows1252")
    );
    if !is_legacy {
        return utf8.into_owned();
    }
    // Transcode windows-1252 → Unicode and strip the now-stale Encoding field.
    let mut text = String::with_capacity(bytes.len());
    for &byte in bytes {
        match cp1252_special(byte) {
            Some(ch) => text.push(ch),
            None => text.push(byte as char),
        }
    }
    strip_encoding_field(&text)
}

/// Drop the `Encoding:` field (and any of its continuation lines) from the
/// first stanza of a control text (`stripEncodingField`).
fn strip_encoding_field(text: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    let mut first_stanza = true;
    let mut skip_continuations = false;
    static ENCODING_RE: OnceLock<Regex> = OnceLock::new();
    let encoding_re = ENCODING_RE.get_or_init(|| crate::static_regex(r"(?i)^encoding[ \t]*:"));
    for line in text.split('\n') {
        if first_stanza {
            let raw = line.strip_suffix('\r').unwrap_or(line);
            if raw.trim().is_empty() {
                first_stanza = false;
            } else if encoding_re.is_match(raw) {
                skip_continuations = true;
                continue;
            } else if skip_continuations && (raw.starts_with(' ') || raw.starts_with('\t')) {
                continue;
            } else {
                skip_continuations = false;
            }
        }
        kept.push(line);
    }
    kept.join("\n")
}

// ---------------------------------------------------------------------------
// PACKAGES index (port of cran-index.ts)
// ---------------------------------------------------------------------------

/// One PACKAGES index entry (`CranIndexEntry`).
#[derive(Debug)]
pub struct CranIndexEntry {
    pub name: String,
    pub version: String,
    /// Ordered DESCRIPTION field pairs (already excluding Package/Version).
    pub control_fields: Vec<(String, String)>,
    /// Hex MD5 of the source tarball bytes.
    pub md5: String,
}

/// Fields the index re-derives itself; a DESCRIPTION copy of them is dropped.
fn is_reserved_field(key: &str) -> bool {
    matches!(key.to_ascii_lowercase().as_str(), "package" | "version" | "md5sum")
}

/// One PACKAGES stanza for a single package version (`buildPackageStanza`),
/// led by `Package:`/`Version:` and ending with `MD5sum:`.
pub fn build_package_stanza(entry: &CranIndexEntry) -> String {
    let mut fields: Vec<(String, String)> =
        vec![("Package".into(), entry.name.clone()), ("Version".into(), entry.version.clone())];
    for (key, value) in &entry.control_fields {
        if is_reserved_field(key) {
            continue;
        }
        fields.push((key.clone(), value.clone()));
    }
    fields.push(("MD5sum".into(), entry.md5.clone()));
    serialize_control_stanza(&fields)
}

/// The full `PACKAGES` body (`buildPackagesIndex`): deterministically ordered
/// stanzas separated by a blank line, trailing newline; empty when no entries.
pub fn build_packages_index(entries: &[CranIndexEntry]) -> String {
    let mut sorted: Vec<&CranIndexEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
    if sorted.is_empty() {
        return String::new();
    }
    format!("{}\n", sorted.iter().map(|e| build_package_stanza(e)).collect::<Vec<_>>().join("\n\n"))
}

/// Split a CRAN version string into numeric segments for comparison.
fn cran_version_segments(version: &str) -> Vec<u64> {
    version.split(['.', '-']).map(|seg| seg.parse::<u64>().unwrap_or(0)).collect()
}

/// Compare two CRAN version strings (`compareCranVersion`): -1, 0, or 1.
pub fn compare_cran_version(a: &str, b: &str) -> std::cmp::Ordering {
    let sa = cran_version_segments(a);
    let sb = cran_version_segments(b);
    let len = sa.len().max(sb.len());
    for i in 0..len {
        let va = sa.get(i).copied().unwrap_or(0);
        let vb = sb.get(i).copied().unwrap_or(0);
        match va.cmp(&vb) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

// ---------------------------------------------------------------------------
// Publish parsing (port of cran-publish.ts)
// ---------------------------------------------------------------------------

/// Parse failure carrying the TS error text + status (`CranPublishError`).
#[derive(Debug)]
pub struct CranPublishError {
    pub error: String,
    pub status: StatusCode,
}

/// A validated publish plan (`CranPublishPlan`).
#[derive(Debug)]
pub struct CranPublishPlan {
    pub name: String,
    pub version: String,
    /// Ordered DESCRIPTION fields, minus Package/Version (index re-derives).
    pub control_fields: Vec<(String, String)>,
    /// Bare dependency names from Depends + Imports + LinkingTo (deduped,
    /// insertion order preserved like the TS Set).
    pub deps: Vec<String>,
    /// Hex MD5 of the tarball bytes.
    pub md5: String,
    pub tarball: Bytes,
}

/// Fields whose comma-separated entries contribute to the dependency graph.
const DEPENDENCY_FIELDS: [&str; 3] = ["Depends", "Imports", "LinkingTo"];

/// Parse a `PUT` of a source tarball (`parseCranPublishRequest`): extract &
/// parse the package's DESCRIPTION and verify its `Package`/`Version` agree
/// with the URL filename.
pub fn parse_cran_publish_request(
    parts: &(String, String),
    body: &[u8],
    max_upload_bytes: u64,
) -> Result<CranPublishPlan, CranPublishError> {
    let fail =
        |error: &str, status: StatusCode| CranPublishError { error: error.to_string(), status };
    if body.is_empty() {
        return Err(fail("empty request body", StatusCode::BAD_REQUEST));
    }
    if body.len() as u64 > max_upload_bytes {
        return Err(fail("source archive too large", StatusCode::PAYLOAD_TOO_LARGE));
    }

    let Some(description) = extract_cran_description(body) else {
        return Err(fail(
            "tarball is not a gzipped source package with a DESCRIPTION",
            StatusCode::UNPROCESSABLE_ENTITY,
        ));
    };

    let fields = parse_control_fields(&description.text);
    let field = |key: &str| {
        fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let (Some(name), Some(version)) = (field("Package"), field("Version")) else {
        return Err(fail(
            "DESCRIPTION missing Package or Version",
            StatusCode::UNPROCESSABLE_ENTITY,
        ));
    };
    if !is_valid_cran_package_name(&name) || !is_valid_cran_version(&version) {
        return Err(fail(
            "DESCRIPTION has an invalid Package or Version",
            StatusCode::UNPROCESSABLE_ENTITY,
        ));
    }
    if name != parts.0 || version != parts.1 {
        return Err(fail(
            "filename does not match the DESCRIPTION Package/Version",
            StatusCode::UNPROCESSABLE_ENTITY,
        ));
    }
    // A valid CRAN source layout roots everything under `<packageName>/`.
    if description.top != name {
        return Err(fail(
            "tarball top directory does not match the package name",
            StatusCode::UNPROCESSABLE_ENTITY,
        ));
    }

    let mut deps: Vec<String> = Vec::new();
    for dep_field in DEPENDENCY_FIELDS {
        let raw = fields.iter().find(|(k, _)| k == dep_field).map(|(_, v)| v.as_str());
        for dep in parse_dependency_names(raw) {
            if !deps.contains(&dep) {
                deps.push(dep);
            }
        }
    }

    // Preserve DESCRIPTION field order (drop Package/Version, index re-derives).
    let control_fields: Vec<(String, String)> =
        fields.into_iter().filter(|(key, _)| key != "Package" && key != "Version").collect();

    let md5 = md5::hex(body);

    // Bound controlFields/deps to the same limits the read path enforces via
    // CranVersionMeta validation.
    let meta_check = CranVersionMeta::validate(CranVersionMeta {
        name: name.clone(),
        version: version.clone(),
        control_fields: control_fields.clone(),
        deps: deps.clone(),
        blob_digest: format!("{SHA256_PREFIX}{}", "0".repeat(64)),
        sha256: "0".repeat(64),
        md5: md5.clone(),
        size_bytes: body.len() as i64,
    });
    if meta_check.is_none() {
        return Err(fail(
            "DESCRIPTION metadata exceeds allowed size limits",
            StatusCode::UNPROCESSABLE_ENTITY,
        ));
    }

    Ok(CranPublishPlan {
        name,
        version,
        control_fields,
        deps,
        md5,
        tarball: Bytes::copy_from_slice(body),
    })
}

// ---------------------------------------------------------------------------
// Publish lifecycle (port of cran-publish-lifecycle.ts)
// ---------------------------------------------------------------------------

/// Stable blob-ref scope for a published CRAN source tarball (`cranBlobScope`).
pub fn cran_blob_scope(name: &str, version: &str) -> String {
    format!("src/contrib/{}", cran_tarball_filename(name, version))
}

/// Bare-hex portion of a stored `sha256:<hex>` digest (`digestHex`).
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

/// Handle `PUT /src/contrib/:filename` (`handleCranPublish`): read the
/// tarball, parse its DESCRIPTION, reject duplicates, store immutably and
/// commit the version.
async fn handle_cran_publish(
    parts: (String, String),
    req: RegistryRequest,
    ctx: &RequestCtx,
) -> RegistryResponse {
    let max_upload_bytes = ctx.limits.max_upload_bytes;
    let body = match axum::body::to_bytes(req.into_body(), (max_upload_bytes + 1) as usize).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return json_status(
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({ "error": "source archive too large" }),
            );
        }
    };
    let plan = match parse_cran_publish_request(&parts, &body, max_upload_bytes) {
        Ok(plan) => plan,
        Err(err) => return json_status(err.status, json!({ "error": err.error })),
    };
    let scope = cran_blob_scope(&plan.name, &plan.version);

    let conflict_ctx = ctx.clone();
    let conflict_version = plan.version.clone();

    let meta_plan = plan.clone_for_meta();
    let asset_plan_name = plan.name.clone();
    let asset_plan_version = plan.version.clone();
    let asset_scope = scope.clone();
    let size_bytes = plan.tarball.len() as i64;

    let input = PublishImmutableVersionBlobInput {
        package: NewPackageRef { name: plan.name.clone(), namespace: None },
        version: plan.version.clone(),
        blob: StoreBlobWithRefInput {
            data: plan.tarball.clone(),
            media_type: Some(TARBALL_MEDIA_TYPE.to_string()),
            kind: CRAN_TARBALL_KIND.to_string(),
            scope: scope.clone(),
            asset: None,
        },
        kind: CRAN_TARBALL_KIND.to_string(),
        scope,
        metadata_fn: Arc::new(move |_stored: &registry::StoredBlob| {
            serde_json::json!({
                "name": meta_plan.name,
                "version": meta_plan.version,
                "controlFields": meta_plan.control_fields,
                "deps": meta_plan.deps,
                "blobDigest": _stored.digest,
                "sha256": digest_bare_hex(&_stored.digest),
                "md5": meta_plan.md5,
                "sizeBytes": size_bytes,
            })
        }),
        size_bytes,
        scan: ScanTag {
            name: Some(plan.name.clone()),
            version: Some(plan.version.clone()),
            media_type: Some(TARBALL_MEDIA_TYPE.to_string()),
        },
        asset_fn: Some(Arc::new(move |stored: &registry::StoredBlob| {
            Some(AssetWriteInput {
                role: CRAN_TARBALL_KIND.to_string(),
                package: None,
                scope: Some(asset_scope.clone()),
                path: Some(cran_tarball_filename(&asset_plan_name, &asset_plan_version)),
                media_type: Some(TARBALL_MEDIA_TYPE.to_string()),
                size_bytes: None,
                metadata: Some(json!({
                    "package": asset_plan_name,
                    "version": asset_plan_version,
                    "sha256": digest_bare_hex(&stored.digest),
                })),
            })
        })),
        // CRAN source tarballs are immutable: re-publish conflicts.
        version_conflict: Some(Arc::new(move |pkg: &PackageRow| {
            let ctx = conflict_ctx.clone();
            let handle = PackageHandle::from(pkg);
            let version = conflict_version.clone();
            Box::pin(
                async move { ctx.data.version_exists(&handle, &version).await.unwrap_or(false) },
            )
        })),
    };

    let success_name = plan.name.clone();
    let success_version = plan.version.clone();
    match publish_immutable_version_blob_response(
        ctx,
        input,
        Some(Arc::new(move |_| {
            let body = json!({ "ok": true, "package": success_name, "version": success_version });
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

// helper struct clone for closures
impl CranPublishPlan {
    fn clone_for_meta(&self) -> MetaPlan {
        MetaPlan {
            name: self.name.clone(),
            version: self.version.clone(),
            control_fields: self.control_fields.clone(),
            deps: self.deps.clone(),
            md5: self.md5.clone(),
        }
    }
}

#[derive(Clone)]
struct MetaPlan {
    name: String,
    version: String,
    control_fields: Vec<(String, String)>,
    deps: Vec<String>,
    md5: String,
}

// ---------------------------------------------------------------------------
// Adapter (port of cran-adapter.ts)
// ---------------------------------------------------------------------------

/// The CRAN registry plugin (`CranAdapter` / `cranRegistryPlugin`).
#[derive(Debug, Default)]
pub struct CranAdapter {
    /// Tiny per-repo TTL cache standing in for TS `repoResponseCache`
    /// (`INDEX_TTL_MS = 5000`): repo id → (stored at, `{ text, gz }`).
    index_cache: Arc<Mutex<HashMap<String, (Instant, IndexCacheBody)>>>,
}

#[derive(Clone, Debug)]
struct IndexCacheBody {
    text: String,
    gz: Bytes,
}

impl CranAdapter {
    fn err_response(&self, err: &RegistryError) -> RegistryResponse {
        registry_error_to_module_response(ErrorResponseKind::SingleError, err)
    }

    fn not_found_response(&self) -> RegistryResponse {
        registry_error_response_for_kind(
            ErrorResponseKind::SingleError,
            ErrorEnvelope::new(StatusCode::NOT_FOUND, "Not Found"),
        )
    }

    /// Build (or reuse a cached) `{ text, gz }` PACKAGES index for this repo.
    async fn index(&self, ctx: &RequestCtx) -> Result<IndexCacheBody, DataError> {
        if let Some(entry) = self
            .index_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&ctx.repo.id)
            .filter(|(at, _)| at.elapsed() < INDEX_TTL)
            .cloned()
        {
            return Ok(entry.1);
        }
        let packages = ctx.data.list_packages(&ctx.repo.id).await?;
        let versions_by_package = if packages.is_empty() {
            BTreeMap::new()
        } else {
            ctx.data.list_live_versions_for_packages(&packages, false).await?
        };
        let mut entries: Vec<CranIndexEntry> = Vec::new();
        for pkg in &packages {
            let rows = versions_by_package.get(&pkg.id).cloned().unwrap_or_default();
            if let Some(meta) = latest_meta(&rows) {
                entries.push(CranIndexEntry {
                    name: meta.name,
                    version: meta.version,
                    control_fields: meta.control_fields,
                    md5: meta.md5,
                });
            }
        }
        let text = build_packages_index(&entries);
        // gzipSync parity: standard gzip with default compression.
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        use std::io::Write as _;
        encoder.write_all(text.as_bytes()).ok();
        let gz = Bytes::from(encoder.finish().unwrap_or_default());
        let body = IndexCacheBody { text, gz };
        self.index_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(ctx.repo.id.clone(), (Instant::now(), body.clone()));
        Ok(body)
    }

    /// `GET /src/contrib/PACKAGES[.gz]` — the regenerated control-stanza index.
    async fn packages(&self, gz: bool, req: RegistryRequest, ctx: RequestCtx) -> RegistryResponse {
        match self.index(&ctx).await {
            Ok(index) => {
                if !gz {
                    text_response_with_etag(
                        req.headers(),
                        &index.text,
                        &[("content-type", TEXT_PLAIN)],
                    )
                } else {
                    bytes_response_with_etag(
                        req.headers(),
                        &index.gz,
                        &[("content-type", "application/gzip")],
                        None,
                    )
                }
            }
            Err(err) => self.err_response(&err),
        }
    }

    /// Resolve any live version of `name` and stream its stored source tarball.
    async fn serve_tarball(&self, name: &str, version: &str, ctx: &RequestCtx) -> RegistryResponse {
        let opts = ServeVersionBlobOptions::<CranVersionMeta> {
            digest: Arc::new(|_pkg, _row, meta: &CranVersionMeta| Some(meta.blob_digest.clone())),
            parse_metadata: Some(Arc::new(|value: Value| parse_cran_version_meta(&value))),
            content_type: registry::BlobSelector::Value(TARBALL_MEDIA_TYPE.to_string()),
            download_filename: None,
            common: ServeBlobCommonOptions {
                kind: CRAN_TARBALL_KIND.to_string(),
                scope: cran_blob_scope(name, version),
                ..ServeBlobCommonOptions::default()
            },
            name: name.to_string(),
            version: version.to_string(),
        };
        match serve_version_blob(ctx, opts).await {
            Ok(res) => res,
            Err(err) => self.err_response(&err),
        }
    }

    /// `GET /src/contrib/<pkg>_<version>.tar.gz` — serve the stored source
    /// tarball.
    async fn download(
        &self,
        filename_raw: &str,
        _req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let Some(parts) = parse_cran_tarball_filename(filename_raw) else {
            return self.not_found_response();
        };
        self.serve_tarball(&parts.0, &parts.1, &ctx).await
    }

    /// `GET /src/contrib/Archive/<pkg>/<pkg>_<version>.tar.gz` — serve a
    /// superseded source tarball (remotes/renv/pak request non-current
    /// releases exclusively under this layout). The `<pkg>` segment must
    /// agree with the filename's encoded package name.
    async fn archive_download(
        &self,
        pkg_segment: &str,
        filename_raw: &str,
        _req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let Some(parts) = parse_cran_tarball_filename(filename_raw) else {
            return self.not_found_response();
        };
        if parts.0 != pkg_segment {
            return self.not_found_response();
        }
        self.serve_tarball(&parts.0, &parts.1, &ctx).await
    }

    /// `PUT /src/contrib/:filename` — publish; clears the index cache on
    /// success.
    async fn publish(
        &self,
        filename_raw: &str,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let Some(parts) = parse_cran_tarball_filename(filename_raw) else {
            return registry_error_response_for_kind(
                ErrorResponseKind::SingleError,
                ErrorEnvelope::new(StatusCode::BAD_REQUEST, "invalid CRAN tarball filename"),
            );
        };
        let res = handle_cran_publish(parts, req, &ctx).await;
        if res.status().is_success() {
            self.index_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&ctx.repo.id);
        }
        res
    }
}

/// Highest live version's stored CRAN metadata, ordered by CRAN version.
fn latest_meta(rows: &[VersionRow]) -> Option<CranVersionMeta> {
    let mut best: Option<CranVersionMeta> = None;
    for row in rows {
        let Some(meta) = parse_cran_version_meta(&row.metadata) else { continue };
        let better = match &best {
            None => true,
            Some(current) => {
                compare_cran_version(&meta.version, &current.version) == std::cmp::Ordering::Greater
            }
        };
        if better {
            best = Some(meta);
        }
    }
    best
}

#[async_trait::async_trait]
impl RegistryPlugin for CranAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
            id: "cran",
            display_name: "CRAN",
            mount_segment: "cran",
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
            compressible_content_types: &[TEXT_PLAIN],
        };
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        use http::Method;
        vec![
            // Literal index routes are declared before the `/:filename`
            // catch-all so they cannot be shadowed (first match wins).
            RouteEntry::new(Method::GET, "/src/contrib/PACKAGES", "packages"),
            RouteEntry::new(Method::GET, "/src/contrib/PACKAGES.gz", "packagesGz"),
            // R's available.packages()/install.packages() probes PACKAGES.rds
            // FIRST; this server serves no RDS index, so the route is
            // registered explicitly to return a deterministic 404.
            RouteEntry::new(Method::GET, "/src/contrib/PACKAGES.rds", "packagesRds"),
            // Superseded versions are fetched by R tooling only under
            // `Archive/<pkg>/`; declared before the flat catch-all.
            RouteEntry::new(Method::GET, "/src/contrib/Archive/:pkg/:filename", "archiveDownload"),
            RouteEntry::new(Method::GET, "/src/contrib/:filename", "download"),
            RouteEntry::new(Method::PUT, "/src/contrib/:filename", "publish"),
            // Binary packages are not hosted; any /bin/... path 404s.
            RouteEntry::new(Method::GET, "/bin/:path+", "binary"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // Direct resolution of the TS `byParams([artifactRule(filename)])`:
        // artifact-scoped permission when the filename parses, else bare
        // read/write. Action always derives from the method.
        let action = read_write_permission(method).action;
        if let Some(filename) = m.param("filename")
            && let Some((name, version)) = parse_cran_tarball_filename(filename)
        {
            return Ok(artifact_permission(
                action,
                &cran_blob_scope(&name, &version),
                None,
                Some(name.as_str()),
            ));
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
            "packages" => self.packages(false, req, ctx).await,
            "packagesGz" => self.packages(true, req, ctx).await,
            "packagesRds" | "binary" => self.not_found_response(),
            "archiveDownload" => {
                self.archive_download(
                    &params("pkg").unwrap_or_default(),
                    &params("filename").unwrap_or_default(),
                    req,
                    ctx,
                )
                .await
            }
            "download" => self.download(&params("filename").unwrap_or_default(), req, ctx).await,
            "publish" => self.publish(&params("filename").unwrap_or_default(), req, ctx).await,
            other => not_found_response_static(&format!("no handler for {other}")),
        }
    }

    fn auth_challenge(&self, _perm: &Permission, _ctx: &RequestCtx) -> Option<AuthChallenge> {
        // TS `.basicAuth()`: plain Basic challenge on 401/403.
        Some(basic_auth_challenge())
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            default_osv_ecosystem: Some("CRAN"),
            dependency_graph: Some(Arc::new(|input: &registry::DependencyScanInput| {
                let deps: Vec<(String, String)> = input
                    .metadata
                    .get("deps")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(|name| (name.to_string(), String::new()))
                            .collect()
                    })
                    .unwrap_or_default();
                registry::DependencyScanResult {
                    deps,
                    osv_ecosystem: Some("CRAN"),
                    purl_type: Some("cran"),
                }
            })),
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

fn not_found_response_static(_message: &str) -> RegistryResponse {
    registry_error_response_for_kind(
        ErrorResponseKind::SingleError,
        ErrorEnvelope::new(StatusCode::NOT_FOUND, "Not Found"),
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use serde_json::json;

    // ---- control stanzas ----

    #[test]
    fn parses_control_fields_with_folding_and_blank_terminator() {
        let text =
            "Package: demo\nVersion: 1.0\nDescription: line one\n  folded\nAuthor: A\n\nignored: x";
        let fields = parse_control_fields(text);
        assert_eq!(fields[0], ("Package".to_string(), "demo".to_string()));
        assert_eq!(fields[2].1, "line one\n  folded");
        assert_eq!(fields.len(), 4, "blank line ends the stanza");
    }

    #[test]
    fn serializes_control_stanzas_skipping_empty_values() {
        let out = serialize_control_stanza(&[
            ("Package".into(), "demo".into()),
            ("Note".into(), String::new()),
            ("License".into(), "GPL-2".into()),
        ]);
        assert_eq!(out, "Package: demo\nLicense: GPL-2");
    }

    #[test]
    fn dependency_names_drop_version_constraints_but_keep_r() {
        assert_eq!(
            parse_dependency_names(Some("R (>= 3.5.0), jsonlite, httr (>= 1.4)")),
            vec!["R", "jsonlite", "httr"]
        );
        assert_eq!(parse_dependency_names(Some("weird (((( , ok (1.0)")), vec!["weird", "ok"]);
        assert_eq!(parse_dependency_names(None), Vec::<String>::new());
    }

    #[test]
    fn strip_version_constraints_is_linear_on_unterminated_input() {
        assert_eq!(strip_version_constraints("(((("), "");
        assert_eq!(strip_version_constraints("a(b(c"), "a");
    }

    // ---- validation ----

    #[test]
    fn cran_names_and_versions_validate() {
        assert!(is_valid_cran_package_name("jsonlite"));
        assert!(is_valid_cran_package_name("A3"));
        assert!(!is_valid_cran_package_name("a"));
        assert!(!is_valid_cran_package_name("bad.name."));
        assert!(!is_valid_cran_package_name("1abc"));
        assert!(is_valid_cran_version("1.0"));
        assert!(is_valid_cran_version("0.9-7"));
        assert!(!is_valid_cran_version("1."));
        assert!(!is_valid_cran_version(".1"));
        assert!(!is_valid_cran_version("v1"));
    }

    #[test]
    fn tarball_filenames_parse_and_format() {
        assert_eq!(
            parse_cran_tarball_filename("jsonlite_1.8.7.tar.gz"),
            Some(("jsonlite".to_string(), "1.8.7".to_string()))
        );
        assert_eq!(parse_cran_tarball_filename("../evil_1.0.tar.gz"), None);
        assert_eq!(parse_cran_tarball_filename("nounderscore.tar.gz"), None);
        assert_eq!(parse_cran_tarball_filename("_1.0.tar.gz"), None);
        assert_eq!(cran_tarball_filename("demo", "1.0"), "demo_1.0.tar.gz");
    }

    // ---- version comparison ----

    #[test]
    fn cran_versions_compare_numerically_across_separators() {
        assert_eq!(compare_cran_version("1.10.0", "1.9.0"), std::cmp::Ordering::Greater);
        assert_eq!(compare_cran_version("1.0-2", "1.0-10"), std::cmp::Ordering::Less);
        assert_eq!(compare_cran_version("2.0", "2.0.0"), std::cmp::Ordering::Equal);
    }

    // ---- md5 vectors ----

    #[test]
    fn md5_matches_known_vectors() {
        assert_eq!(md5::hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5::hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5::hex(b"The quick brown fox jumps over the lazy dog"),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
    }

    // ---- PACKAGES index ----

    #[test]
    fn packages_index_is_sorted_deterministic_with_md5_appended() {
        let entries = vec![
            CranIndexEntry {
                name: "zeta".into(),
                version: "1.0".into(),
                control_fields: vec![
                    ("Package".into(), "zzz".into()),
                    ("Title".into(), "Z".into()),
                ],
                md5: "b".repeat(32),
            },
            CranIndexEntry {
                name: "alpha".into(),
                version: "2.0".into(),
                control_fields: vec![],
                md5: "a".repeat(32),
            },
        ];
        let text = build_packages_index(&entries);
        let stanzas: Vec<&str> = text.trim_end_matches('\n').split("\n\n").collect();
        assert_eq!(stanzas.len(), 2);
        assert!(stanzas[0].starts_with("Package: alpha\nVersion: 2.0\nMD5sum: "));
        assert!(stanzas[1].contains("Title: Z"));
        assert!(
            !stanzas[1].contains("Package: zzz"),
            "reserved field dropped from DESCRIPTION copy"
        );
        assert_eq!(build_packages_index(&[]), "");
    }

    // ---- DESCRIPTION extraction + publish parsing ----

    /// Build a `<top>/DESCRIPTION`-rooted source package tar.gz.
    fn gz_description_tarball(top: &str, description: &str) -> Vec<u8> {
        gz_raw(top, description.as_bytes())
    }

    /// Gzip a single-member USTAR tar carrying `<top>/DESCRIPTION` (raw bytes).
    fn gz_raw(top: &str, description_bytes: &[u8]) -> Vec<u8> {
        const BLOCK: usize = 512;
        let name = format!("{top}/DESCRIPTION");
        let mut header = vec![0u8; BLOCK];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(
            format!("{:0>11}\0", format!("{:o}", description_bytes.len())).as_bytes(),
        );
        header[136..148].copy_from_slice(b"00000000000\0");
        header[156] = b'0';
        header[257..262].copy_from_slice(b"ustar");
        header[263..265].copy_from_slice(b"00");
        for byte in &mut header[148..156] {
            *byte = b' ';
        }
        let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        header[148..155].copy_from_slice(format!("{sum:0>6}\0").as_bytes());
        header[155] = b' ';
        let padded = description_bytes.len().div_ceil(BLOCK) * BLOCK;
        let mut body = vec![0u8; padded];
        body[..description_bytes.len()].copy_from_slice(description_bytes);
        let mut raw = header;
        raw.extend_from_slice(&body);
        raw.extend_from_slice(&vec![0u8; BLOCK * 2]);
        use std::io::Write as _;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&raw).unwrap();
        enc.finish().unwrap()
    }

    const DEMO_DESCRIPTION: &str = "Package: demo\nVersion: 1.2.3\nTitle: Demo\nDepends: R (>= 3.5), jsonlite\nImports: httr (>= 1.4)\n";

    #[test]
    fn extracts_top_level_description_text() {
        let archive = gz_description_tarball("demo", DEMO_DESCRIPTION);
        let desc = extract_cran_description(&archive).expect("description found");
        assert_eq!(desc.top, "demo");
        assert!(desc.text.starts_with("Package: demo"));
    }

    #[test]
    fn returns_none_without_a_description_or_gzip() {
        assert!(extract_cran_description(b"not gzip").is_none());
        let empty_archive = {
            use std::io::Write as _;
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(b"").unwrap();
            enc.finish().unwrap()
        };
        assert!(extract_cran_description(&empty_archive).is_none());
    }

    #[test]
    fn publish_plan_parses_and_crosschecks_the_filename() {
        let archive = gz_description_tarball("demo", DEMO_DESCRIPTION);
        let plan =
            parse_cran_publish_request(&("demo".into(), "1.2.3".into()), &archive, 1024 * 1024)
                .expect("plan");
        assert_eq!(plan.name, "demo");
        assert_eq!(plan.version, "1.2.3");
        assert_eq!(plan.deps, vec!["R", "jsonlite", "httr"]);
        assert!(plan.control_fields.iter().any(|(k, v)| k == "Title" && v == "Demo"));
        assert!(!plan.control_fields.iter().any(|(k, _)| k == "Package"));
        assert_eq!(plan.md5, md5::hex(&archive));

        // Filename disagreement is rejected with the TS error text.
        let err =
            parse_cran_publish_request(&("other".into(), "1.2.3".into()), &archive, 1024 * 1024)
                .unwrap_err();
        assert_eq!(err.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(err.error, "filename does not match the DESCRIPTION Package/Version");

        // Top-directory disagreement is rejected.
        let wrong_root = gz_description_tarball("notdemo", DEMO_DESCRIPTION);
        let err =
            parse_cran_publish_request(&("demo".into(), "1.2.3".into()), &wrong_root, 1024 * 1024)
                .unwrap_err();
        assert_eq!(err.error, "tarball top directory does not match the package name");

        // Oversized upload is a 413 before any parsing.
        let err =
            parse_cran_publish_request(&("demo".into(), "1.2.3".into()), &archive, 16).unwrap_err();
        assert_eq!(err.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(err.error, "source archive too large");
    }

    #[test]
    fn legacy_encoding_is_transcoded_and_stripped() {
        // latin1 bytes for "caf\u{e9}" declared via `Encoding: latin1`.
        let latin1_body = b"Encoding: latin1\nDescription: caf\xe9\n";
        let archive = gz_raw("demo", latin1_body);
        let desc = extract_cran_description(&archive).expect("found");
        assert_eq!(desc.text, "Description: caf\u{e9}\n");
        assert!(!desc.text.contains("Encoding:"), "stale declaration stripped");
    }

    // ---- stored metadata round trip ----

    #[test]
    fn version_meta_round_trips_through_json() {
        let meta = CranVersionMeta {
            name: "demo".into(),
            version: "1.2.3".into(),
            control_fields: vec![("Title".into(), "Demo".into())],
            deps: vec!["R".into()],
            blob_digest: format!("sha256:{}", "a".repeat(64)),
            sha256: "a".repeat(64),
            md5: "b".repeat(32),
            size_bytes: 12,
        };
        let value = serde_json::to_value(&meta).unwrap();
        assert_eq!(value["blobDigest"], json!(meta.blob_digest));
        assert_eq!(value["controlFields"][0][0], json!("Title"));
        assert_eq!(parse_cran_version_meta(&value), Some(meta));
        // Invalid digest / checksum shapes fail validation.
        let bad = json!({
            "name": "demo", "version": "1.2.3", "controlFields": [], "deps": [],
            "blobDigest": "nope", "sha256": "a".repeat(64), "md5": "b".repeat(32), "sizeBytes": 1
        });
        assert_eq!(parse_cran_version_meta(&bad), None);
    }
}
