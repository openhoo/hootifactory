//! Conda channel adapter — port of `packages/registry-conda/src`.
//!
//! Conda clients add a repo's mount URL as a channel and fetch
//! `<subdir>/repodata.json` indexes plus `<subdir>/<filename>` package blobs.
//! Publish is a hootifactory extension: real channels are uploaded via
//! `anaconda upload`; we accept a `PUT /<subdir>/<filename>` of the package's
//! `index.json` metadata + the blob and host it ourselves, regenerating the
//! subdir's `repodata.json` from the live versions.
//!
//! Deviations from TS (documented, matching the other Rust ports):
//! - The frozen dependency set carries no zstd encoder, so
//!   `GET /<subdir>/repodata.json.zst` emits a spec-compliant zstd frame of
//!   RAW (uncompressed) blocks — decodable by every zstd consumer by suffix,
//!   just not size-optimized (see [`zstd_raw_frame`]).
//! - Proxy mirroring walks entries sequentially instead of
//!   `mapWithBoundedConcurrency(4)`; the mirrored result is identical.
//! - Upstream bodies buffer fully before the byte-cap check instead of
//!   streaming through `readBoundedBytes`.
//! - The proxy mirror's `blob.asset` attach has no equivalent field on the
//!   Rust [`registry::UpsertVersionBlobInput`]; the asset row is skipped.
//! - `index.arch`/`index.platform` explicitly set to JSON `null` collapse to
//!   absent in the repodata record (serde `Option` semantics).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::sync::LazyLock;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderMap, HeaderValue, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use hooti_core::digest::{SHA256_PREFIX, compute_digest, is_valid_digest};
use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use registry::{
    AssetWriteInput, AuthChallenge, Capabilities, ErrorResponseKind, FindOrCreatePackageInput,
    ModuleDescriptor, NewPackageRef, PackageHandle, PackageRow, Permission,
    PublishImmutableVersionBlobInput, PublishSuccess, RegistryMetadata, RegistryPlugin,
    RegistryRequest, RegistryResponse, RequestCtx, RouteEntry, RouteFlags, RouteMatch,
    ScanProvider, ScanTag, ServeBlobCommonOptions, ServeVersionBlobOptions, StoreBlobWithRefInput,
    UpsertVersionBlobInput, VersionBlobInput, VersionRow, artifact_permission,
    basic_auth_challenge, bytes_response_with_etag, publish_immutable_version_blob_response,
    read_write_permission, registry_error_to_module_response, serve_version_blob,
    text_response_with_etag,
};

use crate::formats::systems::support::md5_hex;

const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";
/// The conda artifact media type (octet-stream; .conda is a zip, .tar.bz2 a
/// tarball).
pub const CONDA_MEDIA_TYPE: &str = "application/octet-stream";
/// Blob/asset kind for stored Conda package files.
pub const CONDA_PACKAGE_KIND: &str = "conda_package";
/// `repodata.json` document version.
pub const CONDA_REPODATA_VERSION: i64 = 1;

/// Proxy mirror concurrency cap (`CONDA_PROXY_MAX_PACKAGES`): a real channel
/// subdir lists hundreds of thousands of packages; without a cap one
/// `repodata.json` fetch would try to download the entire channel.
const CONDA_PROXY_MAX_PACKAGES: usize = 500;
/// Upper bound on one upstream `repodata.json` download
/// (`CONDA_PROXY_MAX_REPODATA_BYTES`).
const CONDA_PROXY_MAX_REPODATA_BYTES: u64 = 512 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Validation (port of conda-validation.ts)
// ---------------------------------------------------------------------------

/// Conda channel subdirs (platforms). `noarch` plus the documented platform
/// triples. Kept permissive enough for any `<os>-<arch>` form while rejecting
/// path-y/traversal input.
pub fn is_valid_conda_subdir(subdir: &str) -> bool {
    static RE: LazyLock<regex::Regex> =
        LazyLock::new(|| crate::static_regex(r"^(?:noarch|[a-z0-9]+-[a-z0-9_]+)$"));
    RE.is_match(subdir)
}

/// `CondaSubdirSchema`.
fn conda_subdir_schema(subdir: &str) -> bool {
    (1..=64).contains(&subdir.len()) && is_valid_conda_subdir(subdir)
}

/// Conda package/channel names: lowercase letters, digits, dot, underscore,
/// dash.
pub fn is_valid_conda_package_name(name: &str) -> bool {
    static RE: LazyLock<regex::Regex> = LazyLock::new(|| crate::static_regex(r"^[a-z0-9._-]+$"));
    RE.is_match(name)
}

/// `CondaPackageNameSchema`.
fn conda_package_name_schema(name: &str) -> bool {
    (1..=256).contains(&name.len()) && is_valid_conda_package_name(name)
}

/// Conda versions are permissive: letters, digits, dot, plus, underscore,
/// dash, bang, star.
pub fn is_valid_conda_version(version: &str) -> bool {
    static RE: LazyLock<regex::Regex> =
        LazyLock::new(|| crate::static_regex(r"^[A-Za-z0-9.+_!*-]+$"));
    RE.is_match(version)
}

/// `CondaVersionSchema`.
fn conda_version_schema(version: &str) -> bool {
    (1..=128).contains(&version.len()) && is_valid_conda_version(version)
}

/// A channel name (proxy upstream segment): same charset as a package name.
pub fn is_valid_conda_channel(channel: &str) -> bool {
    is_valid_conda_package_name(channel)
}

/// ASCII control bytes (NUL..US and DEL). They never occur in real conda
/// filenames, build strings, or index fields, but URL-decoded input (`%00`)
/// carries them verbatim into storage keys and database parameters where they
/// are rejected only as opaque driver errors. Same rule as the generic
/// adapter's path validator.
fn has_ascii_control_chars(value: &str) -> bool {
    value.chars().any(|ch| (ch as u32) <= 0x1f || (ch as u32) == 0x7f)
}

/// A package filename. Conda packages are `<name>-<version>-<build>.conda`
/// (new format) or `<name>-<version>-<build>.tar.bz2` (legacy). The name must
/// not contain path separators. `CondaFilenameSchema`.
pub fn is_valid_conda_filename(filename: &str) -> bool {
    (1..=512).contains(&filename.len())
        && !has_ascii_control_chars(filename)
        && !filename.contains('/')
        && !filename.contains('\\')
        && (filename.ends_with(".conda") || filename.ends_with(".tar.bz2"))
}

/// `"packages.conda"` holds `.conda` files; `"packages"` holds legacy
/// `.tar.bz2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CondaPackageKind {
    #[serde(rename = "conda")]
    Conda,
    #[serde(rename = "tarbz2")]
    Tarbz2,
}

impl CondaPackageKind {
    fn as_str(self) -> &'static str {
        match self {
            CondaPackageKind::Conda => "conda",
            CondaPackageKind::Tarbz2 => "tarbz2",
        }
    }
}

/// Bucket a package filename by extension (`condaPackageKind`).
pub fn conda_package_kind(filename: &str) -> Option<CondaPackageKind> {
    if filename.ends_with(".conda") {
        Some(CondaPackageKind::Conda)
    } else if filename.ends_with(".tar.bz2") {
        Some(CondaPackageKind::Tarbz2)
    } else {
        None
    }
}

/// Strip the package extension to recover `<name>-<version>-<build>`
/// (`condaFilenameStem`).
pub fn conda_filename_stem(filename: &str) -> &str {
    filename
        .strip_suffix(".conda")
        .or_else(|| filename.strip_suffix(".tar.bz2"))
        .unwrap_or(filename)
}

/// `<name>-<version>-<build>` coordinates (`CondaPackageCoordinates`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CondaPackageCoordinates {
    pub name: String,
    pub version: String,
    pub build: String,
}

/// Parse `<name>-<version>-<build>` from a package filename. Conda splits on
/// the last two dashes: the final field is the build string, the
/// second-to-last is the version, and everything before is the
/// (dash-containing) package name (`parseCondaFilename`).
pub fn parse_conda_filename(filename: &str) -> Option<CondaPackageCoordinates> {
    if !is_valid_conda_filename(filename) {
        return None;
    }
    let stem = conda_filename_stem(filename);
    let (rest, build) = stem.rsplit_once('-')?;
    if rest.is_empty() || build.is_empty() {
        return None;
    }
    let (name, version) = rest.rsplit_once('-')?;
    if name.is_empty() || version.is_empty() {
        return None;
    }
    if !is_valid_conda_package_name(name) || !is_valid_conda_version(version) {
        return None;
    }
    // The build string is otherwise unconstrained (unlike name/version above);
    // keep control bytes out of the storage keys derived from it.
    if has_ascii_control_chars(build) {
        return None;
    }
    Some(CondaPackageCoordinates {
        name: name.to_string(),
        version: version.to_string(),
        build: build.to_string(),
    })
}

/// Cheap archive-format sniff for an uploaded package blob. The `index.json`
/// metadata in a publish is publisher-asserted and never cross-checked against
/// the archive contents, so at minimum the stored blob must be the archive its
/// filename claims: a `.conda` file is a zip (`PK\x03\x04` local-file header)
/// and a legacy `.tar.bz2` is a bzip2 stream (`BZh` magic). This rejects a
/// blob whose bytes are not the declared archive format (e.g. a JSON or text
/// payload smuggled under a package filename) without unpacking the archive
/// (`hasCondaArchiveMagic`).
pub fn has_conda_archive_magic(kind: CondaPackageKind, bytes: &[u8]) -> bool {
    match kind {
        // ZIP local-file header: "PK\x03\x04".
        CondaPackageKind::Conda => bytes.len() >= 4 && bytes[..4] == [0x50, 0x4b, 0x03, 0x04],
        // bzip2 stream header: "BZh".
        CondaPackageKind::Tarbz2 => bytes.len() >= 3 && bytes[..3] == *b"BZh",
    }
}

/// `noarch` index field: a string tag or a boolean flag.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CondaNoarch {
    Text(String),
    Flag(bool),
}

/// The publisher-supplied `index.json` metadata. Conda accepts a rich set of
/// fields; we capture the ones that appear in `repodata.json` entries and pass
/// the rest through loosely. `name`/`version`/`build` are required and must be
/// consistent with the filename (`CondaIndexJsonSchema`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CondaIndexJson {
    pub name: String,
    pub version: String,
    pub build: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_number: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depends: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constrains: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subdir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub track_features: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub features: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub noarch: Option<CondaNoarch>,
    /// Loose-object passthrough (`z.looseObject`).
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl CondaIndexJson {
    /// Validate a parsed `index.json` against the schema (zod `safeParse`
    /// semantics: all-or-nothing).
    fn validate(mut index: CondaIndexJson) -> Option<CondaIndexJson> {
        let valid_match_specs = |specs: &Option<Vec<String>>| {
            specs.as_ref().is_none_or(|specs| {
                specs.len() <= 4096 && specs.iter().all(|spec| (1..=512).contains(&spec.len()))
            })
        };
        if !conda_package_name_schema(&index.name)
            || !conda_version_schema(&index.version)
            || index.build.is_empty()
            || index.build.len() > 256
            || has_ascii_control_chars(&index.build)
        {
            return None;
        }
        if let Some(build_number) = index.build_number
            && !(0..=1_000_000).contains(&build_number)
        {
            return None;
        }
        if !valid_match_specs(&index.depends) || !valid_match_specs(&index.constrains) {
            return None;
        }
        if let Some(subdir) = &index.subdir
            && !conda_subdir_schema(subdir)
        {
            return None;
        }
        if index.license.as_ref().is_some_and(|l| l.len() > 512)
            || index.license_family.as_ref().is_some_and(|l| l.len() > 256)
            || index.timestamp.is_some_and(|ts| ts < 0)
            || index.arch.as_ref().is_some_and(|a| a.len() > 64)
            || index.platform.as_ref().is_some_and(|p| p.len() > 64)
            || index.track_features.as_ref().is_some_and(|t| t.len() > 2048)
            || index.features.as_ref().is_some_and(|f| f.len() > 2048)
        {
            return None;
        }
        if let Some(CondaNoarch::Text(text)) = &index.noarch
            && text.len() > 64
        {
            return None;
        }
        index.extra.clear();
        Some(index)
    }

    fn from_json(value: Value) -> Option<CondaIndexJson> {
        CondaIndexJson::validate(serde_json::from_value(value).ok()?)
    }
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_md5_hex(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// What we persist per version. The publisher's `index.json` fields plus the
/// blob coordinates the download route resolves against and the checksums the
/// `repodata.json` index advertises (`CondaVersionMetaSchema`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CondaVersionMeta {
    pub index: CondaIndexJson,
    pub subdir: String,
    pub filename: String,
    pub package_kind: CondaPackageKind,
    pub blob_digest: String,
    pub sha256: String,
    pub md5: String,
    pub size: i64,
}

/// `parseCondaVersionMeta`: strict parse of stored version metadata, or
/// `None`.
pub fn parse_conda_version_meta(value: &Value) -> Option<CondaVersionMeta> {
    let mut meta: CondaVersionMeta = serde_json::from_value(value.clone()).ok()?;
    meta.index = CondaIndexJson::validate(meta.index)?;
    if !conda_subdir_schema(&meta.subdir) || !is_valid_conda_filename(&meta.filename) {
        return None;
    }
    if !is_valid_digest(&meta.blob_digest)
        || !is_sha256_hex(&meta.sha256)
        || !is_md5_hex(&meta.md5)
        || meta.size < 0
    {
        return None;
    }
    Some(meta)
}

/// Persist the publisher index.json + blob coordinates for a version
/// (`buildCondaVersionMeta`).
#[allow(clippy::too_many_arguments)] // port parity: TS signature
pub fn build_conda_version_meta(
    index: CondaIndexJson,
    subdir: &str,
    filename: &str,
    package_kind: CondaPackageKind,
    digest: String,
    sha256: String,
    md5: String,
    size: i64,
) -> CondaVersionMeta {
    CondaVersionMeta {
        index,
        subdir: subdir.to_string(),
        filename: filename.to_string(),
        package_kind,
        blob_digest: digest,
        sha256,
        md5,
        size,
    }
}

/// A single `repodata.json` package record: the `index.json` fields plus the
/// checksums/size conda clients verify the download against. `subdir` is
/// always present so clients can locate the file (`CondaRepodataRecord`).
///
/// Build the `repodata.json` record for one stored version
/// (`buildCondaRepodataRecord`).
pub fn build_conda_repodata_record(meta: &CondaVersionMeta) -> Value {
    let idx = &meta.index;
    let mut record = serde_json::Map::new();
    record.insert("name".into(), json!(idx.name));
    record.insert("version".into(), json!(idx.version));
    record.insert("build".into(), json!(idx.build));
    record.insert("build_number".into(), json!(idx.build_number.unwrap_or(0)));
    record.insert("subdir".into(), json!(meta.subdir));
    record.insert("md5".into(), json!(meta.md5));
    record.insert("sha256".into(), json!(meta.sha256));
    record.insert("size".into(), json!(meta.size));
    record.insert("depends".into(), json!(idx.depends.clone().unwrap_or_default()));
    let mut optional = |key: &str, value: Option<Value>| {
        if let Some(value) = value {
            record.insert(key.to_string(), value);
        }
    };
    optional("constrains", idx.constrains.clone().map(|v| json!(v)));
    optional("license", idx.license.clone().map(|v| json!(v)));
    optional("license_family", idx.license_family.clone().map(|v| json!(v)));
    optional("timestamp", idx.timestamp.map(|v| json!(v)));
    optional("track_features", idx.track_features.clone().map(|v| json!(v)));
    optional("features", idx.features.clone().map(|v| json!(v)));
    optional("noarch", idx.noarch.clone().map(|v| json!(v)));
    Value::Object(record)
}

// ---------------------------------------------------------------------------
// Repodata (port of conda-repodata.ts)
// ---------------------------------------------------------------------------

/// Build a subdir's `repodata.json` from its live version metadata. Entries
/// whose stored `subdir` does not match are ignored, so each subdir document
/// only lists its own packages. Legacy `.tar.bz2` files go under `packages`;
/// `.conda` files under `packages.conda`. Keys are sorted for a deterministic,
/// cacheable body (`buildCondaRepodata`).
pub fn build_conda_repodata(subdir: &str, metas: &[CondaVersionMeta]) -> Value {
    let mut tarbz2 = serde_json::Map::new();
    let mut conda = serde_json::Map::new();
    for meta in metas {
        if meta.subdir != subdir {
            continue;
        }
        let record = build_conda_repodata_record(meta);
        match meta.package_kind {
            CondaPackageKind::Conda => {
                conda.insert(meta.filename.clone(), record);
            }
            CondaPackageKind::Tarbz2 => {
                tarbz2.insert(meta.filename.clone(), record);
            }
        }
    }
    json!({
        "info": { "subdir": subdir },
        "packages": tarbz2,
        "packages.conda": conda,
        "repodata_version": CONDA_REPODATA_VERSION,
        "removed": [],
    })
}

/// Serialize a repodata document (`serializeCondaRepodata`).
pub fn serialize_conda_repodata(doc: &Value) -> String {
    serde_json::to_string(doc).unwrap_or_else(|_| "null".to_string())
}

/// Normalize a member document to the repodata shape (`normalizeDoc`).
fn normalize_repodata_doc(doc: &Value) -> Value {
    json!({
        "info": { "subdir": doc.pointer("/info/subdir").and_then(Value::as_str).unwrap_or("noarch") },
        "packages": doc.get("packages").cloned().unwrap_or_else(|| json!({})),
        "packages.conda": doc.get("packages.conda").cloned().unwrap_or_else(|| json!({})),
        "repodata_version": doc.get("repodata_version").cloned().unwrap_or_else(|| json!(1)),
        "removed": doc.get("removed").cloned().unwrap_or_else(|| json!([])),
    })
}

/// Merge several subdir repodata documents (one per virtual member) into one.
/// Members are applied in resolution order; the first member to provide a
/// given filename wins, matching conda's "first channel in the list"
/// precedence (`mergeCondaRepodata`).
pub fn merge_conda_repodata(subdir: &str, docs: &[Value]) -> Value {
    let mut packages = serde_json::Map::new();
    let mut conda = serde_json::Map::new();
    for doc in docs {
        let doc = normalize_repodata_doc(doc);
        if let Some(entries) = doc.get("packages").and_then(Value::as_object) {
            for (filename, record) in entries {
                packages.entry(filename.clone()).or_insert_with(|| record.clone());
            }
        }
        if let Some(entries) = doc.get("packages.conda").and_then(Value::as_object) {
            for (filename, record) in entries {
                conda.entry(filename.clone()).or_insert_with(|| record.clone());
            }
        }
    }
    json!({
        "info": { "subdir": subdir },
        "packages": packages,
        "packages.conda": conda,
        "repodata_version": CONDA_REPODATA_VERSION,
        "removed": [],
    })
}

// ---------------------------------------------------------------------------
// Multipart parsing (port of conda-publish.ts)
// ---------------------------------------------------------------------------

struct MultipartPart<'a> {
    name: Option<String>,
    filename: Option<String>,
    data: &'a [u8],
}

/// Extract the boundary from a `content-type` header (`multipartBoundary`).
fn multipart_boundary(content_type: &str) -> Option<String> {
    const NEEDLE: &str = "boundary=";
    let hay = content_type.as_bytes();
    if hay.len() < NEEDLE.len() {
        return None;
    }
    for i in 0..=hay.len() - NEEDLE.len() {
        if !hay[i..i + NEEDLE.len()].eq_ignore_ascii_case(NEEDLE.as_bytes()) {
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
            (!quoted[..end].is_empty()).then(|| quoted[..end].to_string())
        } else {
            let bare = value.split(';').next().unwrap_or_default().trim();
            Some(bare.to_string())
        };
    }
    None
}

fn find_subslice_from(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() || from > haystack.len() - needle.len() {
        return None;
    }
    (from..=haystack.len() - needle.len()).find(|&i| &haystack[i..i + needle.len()] == needle)
}

/// Match `;\s*param=(?:"([^"]*)"|([^;]+))` against one content-disposition
/// line (`headerFieldParam`).
fn header_field_param(headers: &str, param: &str) -> Option<String> {
    for line in headers.split("\r\n") {
        if !line[..line.find(':').unwrap_or(line.len())].eq_ignore_ascii_case("content-disposition")
        {
            continue;
        }
        let needle = format!("{param}=");
        for token in line.split(';').skip(1) {
            let token = token.trim_start();
            if token.len() >= needle.len() && token[..needle.len()].eq_ignore_ascii_case(&needle) {
                let value = &token[needle.len()..];
                return match value.strip_prefix('"') {
                    Some(quoted) => {
                        Some(quoted[..quoted.find('"').unwrap_or(quoted.len())].to_string())
                    }
                    None => {
                        let bare = value.split(';').next().unwrap_or_default().trim();
                        Some(bare.to_string())
                    }
                };
            }
        }
    }
    None
}

/// Split a multipart/form-data body into its named parts
/// (`parseMultipartParts`). Malformed structure stops the scan and returns the
/// parts collected so far, mirroring the TS parser's `break` semantics.
fn parse_multipart_parts<'a>(boundary: &str, body: &'a [u8]) -> Vec<MultipartPart<'a>> {
    let marker = format!("--{boundary}").into_bytes();
    let delimiter = format!("\r\n--{boundary}").into_bytes();
    let mut parts = Vec::new();
    let Some(mut cursor) = find_subslice_from(body, &marker, 0) else {
        return parts;
    };
    loop {
        cursor += marker.len();
        // A trailing `--` marks the closing boundary.
        if body.get(cursor) == Some(&b'-') && body.get(cursor + 1) == Some(&b'-') {
            break;
        }
        if body.get(cursor..cursor + 2) != Some(b"\r\n") {
            break;
        }
        cursor += 2;
        let Some(header_end) = find_subslice_from(body, b"\r\n\r\n", cursor) else {
            break;
        };
        let Ok(headers) = std::str::from_utf8(&body[cursor..header_end]) else {
            break;
        };
        let data_start = header_end + 4;
        let Some(next) = find_subslice_from(body, &delimiter, data_start) else {
            break;
        };
        parts.push(MultipartPart {
            name: header_field_param(headers, "name"),
            filename: header_field_param(headers, "filename"),
            data: &body[data_start..next],
        });
        cursor = next + 2;
    }
    parts
}

// ---------------------------------------------------------------------------
// Publish (port of conda-publish.ts + conda-publish-lifecycle.ts)
// ---------------------------------------------------------------------------

/// Publish parse failure carrying the exact TS error text + status
/// (`CondaPublishError`).
#[derive(Debug)]
pub struct CondaPublishError {
    pub error: String,
    pub status: StatusCode,
}

/// A validated publish plan (`CondaPublishPlan`).
#[derive(Debug)]
pub struct CondaPublishPlan {
    pub index: CondaIndexJson,
    pub artifact: Bytes,
    pub filename: String,
}

/// Parse failure: either the TS `{error, status}` shape or a thrown
/// `RegistryError` (TS `parseRegistryInput` rejects).
#[derive(Debug)]
pub enum CondaPublishFailure {
    Error(CondaPublishError),
    Registry(RegistryError),
}

fn publish_error(error: &str, status: StatusCode) -> CondaPublishFailure {
    CondaPublishFailure::Error(CondaPublishError { error: error.to_string(), status })
}

/// Parse a package upload: `multipart/form-data` with an `index` part (the
/// publisher's `index.json`) and an `artifact` part (the package blob). The
/// artifact filename must match the request URL's `:filename`, the blob must
/// be the archive its filename claims, and the filename's
/// name/version/build must agree with the index (`parseCondaPublishRequest`).
fn parse_conda_publish_request(
    subdir: &str,
    expected_filename: &str,
    content_type: &str,
    body: &[u8],
) -> Result<CondaPublishPlan, CondaPublishFailure> {
    let Some(boundary) = multipart_boundary(content_type) else {
        return Err(publish_error("expected multipart/form-data body", StatusCode::BAD_REQUEST));
    };

    let parts = parse_multipart_parts(&boundary, body);
    let index_part = parts.iter().find(|part| part.name.as_deref() == Some("index"));
    let Some(index_part) = index_part else {
        return Err(publish_error("missing 'index' part", StatusCode::BAD_REQUEST));
    };
    let artifact_part = parts.iter().find(|part| part.name.as_deref() == Some("artifact"));
    let Some(artifact_part) = artifact_part else {
        return Err(publish_error("missing 'artifact' part", StatusCode::BAD_REQUEST));
    };

    let index_json: Value = serde_json::from_slice(index_part.data)
        .map_err(|_| publish_error("'index' part is not valid JSON", StatusCode::BAD_REQUEST))?;
    let index = CondaIndexJson::from_json(index_json)
        .ok_or_else(|| publish_error("invalid Conda index.json", StatusCode::BAD_REQUEST))?;

    let raw_filename =
        artifact_part.filename.as_deref().filter(|filename| !filename.is_empty()).ok_or_else(
            || publish_error("artifact filename is required", StatusCode::BAD_REQUEST),
        )?;
    // The uploaded filename must match the request URL's `:filename`. The
    // permission check (and audit scope) ran against the URL path, so storing
    // a different filename would let an authorized upload target an
    // unexpected `subdir/filename` scope.
    let filename = {
        let valid = (1..=512).contains(&raw_filename.len())
            && !raw_filename.contains('/')
            && !raw_filename.contains('\\');
        if !valid {
            return Err(CondaPublishFailure::Registry(RegistryError::new(
                StatusCode::BAD_REQUEST,
                RegistryErrorCode::NameInvalid,
                "invalid artifact filename",
            )));
        }
        raw_filename.to_string()
    };
    if filename != expected_filename {
        return Err(publish_error(
            "artifact filename does not match the upload path",
            StatusCode::BAD_REQUEST,
        ));
    }

    let coords = parse_conda_filename(&filename);
    let kind = conda_package_kind(&filename);
    let (Some(coords), Some(kind)) = (coords, kind) else {
        return Err(publish_error("unsupported package filename", StatusCode::BAD_REQUEST));
    };

    // The stored blob must actually be the archive its filename claims. The
    // `index.json` metadata is publisher-asserted, so without this a
    // non-archive payload (or a `.tar.bz2` mislabeled `.conda`) would be
    // hosted and indexed as a real package; conda would then fail to open it
    // at install time.
    if !has_conda_archive_magic(kind, artifact_part.data) {
        return Err(publish_error(
            "artifact is not a valid Conda package archive",
            StatusCode::BAD_REQUEST,
        ));
    }

    // The filename's name/version/build must agree with the supplied
    // index.json so the `repodata.json` record (keyed by filename) cannot
    // misrepresent the blob.
    if coords.name != index.name || coords.version != index.version || coords.build != index.build {
        return Err(publish_error(
            "filename does not match index name/version/build",
            StatusCode::BAD_REQUEST,
        ));
    }
    // If the index declares a subdir it must match the upload path.
    if let Some(index_subdir) = &index.subdir
        && index_subdir != subdir
    {
        return Err(publish_error(
            "index subdir does not match upload path",
            StatusCode::BAD_REQUEST,
        ));
    }
    // Defensive: re-validate the package name through its schema.
    if !conda_package_name_schema(&index.name) {
        return Err(CondaPublishFailure::Registry(RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::NameInvalid,
            "invalid Conda package name",
        )));
    }

    Ok(CondaPublishPlan { index, artifact: Bytes::copy_from_slice(artifact_part.data), filename })
}

/// The version string we store a package under. Conda allows multiple builds
/// of the same version, so the version key embeds the build (and, for the new
/// format, the extension) to keep each uploaded file a distinct, immutable
/// version row (`condaVersionKey`).
pub fn conda_version_key(version: &str, build: &str, kind: CondaPackageKind) -> String {
    format!("{version}-{build}-{}", kind.as_str())
}

/// Stable blob-ref scope for a published Conda package: `<subdir>/<filename>`.
/// This is exactly the channel-relative path a client fetches, so it doubles
/// as the artifact ref for permission checks (`condaBlobScope`).
pub fn conda_blob_scope(subdir: &str, filename: &str) -> String {
    format!("{subdir}/{filename}")
}

/// Bare-hex portion of a stored `sha256:<hex>` digest (`digestHex`).
fn digest_hex(digest: &str) -> &str {
    digest.strip_prefix(SHA256_PREFIX).unwrap_or(digest)
}

fn json_status(status: StatusCode, body: Value) -> RegistryResponse {
    let text = serde_json::to_string(&body).unwrap_or_else(|_| "null".to_string());
    let mut res = http::Response::new(axum::body::Body::from(text));
    *res.status_mut() = status;
    res.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    res
}

fn err_response(err: &RegistryError) -> RegistryResponse {
    registry_error_to_module_response(ErrorResponseKind::SingleError, err)
}

/// Store the published package immutably and render the response
/// (`handleCondaPublish`). The permission check (and audit scope) is performed
/// against the URL `:subdir/:filename`; the publish must store exactly that
/// path, never the filename the uploaded part happens to carry.
#[expect(
    clippy::too_many_lines,
    reason = "linear publish transaction keeps protocol ordering auditable"
)]
async fn handle_conda_publish(
    subdir: &str,
    expected_filename: &str,
    content_type: &str,
    body: Bytes,
    ctx: &RequestCtx,
) -> RegistryResponse {
    let plan = match parse_conda_publish_request(subdir, expected_filename, content_type, &body) {
        Ok(plan) => plan,
        Err(CondaPublishFailure::Error(err)) => {
            return json_status(err.status, json!({ "error": err.error }));
        }
        Err(CondaPublishFailure::Registry(err)) => return err_response(&err),
    };
    let CondaPublishPlan { index, artifact, filename } = plan;
    let Some(kind) = conda_package_kind(&filename) else {
        return json_status(
            StatusCode::BAD_REQUEST,
            json!({ "error": "unsupported package filename" }),
        );
    };
    let scope = conda_blob_scope(subdir, &filename);
    let version_key = conda_version_key(&index.version, &index.build, kind);
    let md5 = md5_hex(&artifact);
    let size = artifact.len() as i64;
    let asset_md5 = md5.clone();
    let data = artifact.clone();

    let metadata_index = index.clone();
    let metadata_subdir = subdir.to_string();
    let metadata_filename = filename.clone();
    let metadata_kind = kind;
    let metadata_fn = std::sync::Arc::new(move |stored: &registry::StoredBlob| {
        let meta = build_conda_version_meta(
            metadata_index.clone(),
            &metadata_subdir,
            &metadata_filename,
            metadata_kind,
            stored.digest.clone(),
            digest_hex(&stored.digest).to_string(),
            md5.clone(),
            size,
        );
        serde_json::to_value(&meta).unwrap_or(Value::Null)
    })
        as std::sync::Arc<dyn Fn(&registry::StoredBlob) -> Value + Send + Sync>;

    let asset_index = index.clone();
    let asset_subdir = subdir.to_string();
    let asset_filename = filename.clone();
    let asset_scope = scope.clone();
    let asset_fn = Some(std::sync::Arc::new(move |stored: &registry::StoredBlob| {
        Some(AssetWriteInput {
            role: CONDA_PACKAGE_KIND.to_string(),
            package: None,
            scope: Some(asset_scope.clone()),
            path: Some(asset_scope.clone()),
            media_type: Some(CONDA_MEDIA_TYPE.to_string()),
            size_bytes: Some(size),
            metadata: Some(json!({
                "name": asset_index.name,
                "version": asset_index.version,
                "build": asset_index.build,
                "subdir": asset_subdir,
                "filename": asset_filename,
                "sha256": digest_hex(&stored.digest),
                "md5": asset_md5,
            })),
        })
    })
        as std::sync::Arc<dyn Fn(&registry::StoredBlob) -> Option<AssetWriteInput> + Send + Sync>);

    let conflict_data = ctx.data.clone();
    let conflict_version = version_key.clone();
    let version_conflict = Some(std::sync::Arc::new(move |pkg: &PackageRow| {
        let data = conflict_data.clone();
        let handle = PackageHandle::from(pkg);
        let version = conflict_version.clone();
        Box::pin(async move { matches!(data.version_exists(&handle, &version).await, Ok(true)) })
            as std::pin::Pin<Box<dyn Future<Output = bool> + Send>>
    })
        as std::sync::Arc<
            dyn Fn(&PackageRow) -> std::pin::Pin<Box<dyn Future<Output = bool> + Send>>
                + Send
                + Sync,
        >);

    let success_index = index.clone();
    let success_subdir = subdir.to_string();
    let success_filename = filename.clone();
    let success_response = Some(std::sync::Arc::new(move |_success: &PublishSuccess| {
        let body = json!({
            "ok": true,
            "name": success_index.name,
            "version": success_index.version,
            "subdir": success_subdir,
            "filename": success_filename,
        });
        Box::pin(async move { json_status(StatusCode::CREATED, body) })
            as std::pin::Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
    })
        as std::sync::Arc<
            dyn Fn(
                    &PublishSuccess,
                )
                    -> std::pin::Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
                + Send
                + Sync,
        >);

    let conflict_response = Some(std::sync::Arc::new(|_pkg: &PackageRow| {
        Box::pin(async move {
            json_status(StatusCode::CONFLICT, json!({ "error": "package already exists" }))
        }) as std::pin::Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
    })
        as std::sync::Arc<
            dyn Fn(&PackageRow) -> std::pin::Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
                + Send
                + Sync,
        >);

    publish_immutable_version_blob_response(
        ctx,
        PublishImmutableVersionBlobInput {
            package: NewPackageRef { name: index.name.clone(), namespace: None },
            version: version_key,
            blob: StoreBlobWithRefInput {
                data,
                media_type: Some(CONDA_MEDIA_TYPE.to_string()),
                kind: CONDA_PACKAGE_KIND.to_string(),
                scope: scope.clone(),
                asset: None,
            },
            kind: CONDA_PACKAGE_KIND.to_string(),
            scope,
            metadata_fn,
            size_bytes: size,
            scan: ScanTag {
                name: Some(index.name.clone()),
                version: Some(index.version.clone()),
                media_type: Some(CONDA_MEDIA_TYPE.to_string()),
            },
            asset_fn,
            version_conflict,
        },
        success_response,
        conflict_response,
    )
    .await
    .unwrap_or_else(|err| err_response(&err))
}

// ---------------------------------------------------------------------------
// zstd raw-frame writer (documented deviation; see module docs)
// ---------------------------------------------------------------------------

/// Wrap `data` in a spec-compliant zstd frame of RAW (uncompressed) blocks:
/// magic + single-segment frame header + ≤128 KiB raw blocks. Every zstd
/// consumer decodes this by suffix exactly like a compressed frame; only the
/// compression ratio differs (the frozen dependency set carries no zstd
/// encoder — the TS port uses `Bun.zstdCompressSync`).
fn zstd_raw_frame(data: &[u8]) -> Vec<u8> {
    fn u24(v: usize) -> [u8; 3] {
        [(v & 0xff) as u8, ((v >> 8) & 0xff) as u8, ((v >> 16) & 0xff) as u8]
    }
    let mut out = Vec::with_capacity(data.len() + 24);
    out.extend_from_slice(&0xFD2FB528u32.to_le_bytes());
    let fcs = data.len();
    // Frame header: Single_Segment_flag set; Frame_Content_Size encoded with
    // the smallest fitting field (flag 0 → 1 B, 1 → 2 B (+256), 2 → 4 B,
    // 3 → 8 B).
    if fcs < 256 {
        out.push(1 << 5);
        out.push(fcs as u8);
    } else if fcs < 65536 + 256 {
        out.push((1 << 6) | (1 << 5));
        out.extend_from_slice(&((fcs - 256) as u16).to_le_bytes());
    } else if fcs < u32::MAX as usize {
        out.push((2 << 6) | (1 << 5));
        out.extend_from_slice(&(fcs as u32).to_le_bytes());
    } else {
        out.push((3 << 6) | (1 << 5));
        out.extend_from_slice(&(fcs as u64).to_le_bytes());
    }
    // Block_Maximum_Size = min(Window_Size, 128 KiB); with the single-segment
    // flag Window_Size = Frame_Content_Size.
    const BLOCK_MAX: usize = 1 << 17;
    if fcs == 0 {
        out.extend_from_slice(&u24(1));
        return out;
    }
    let mut offset = 0;
    loop {
        let end = (offset + BLOCK_MAX).min(fcs);
        let size = end - offset;
        let last = u8::from(end == fcs);
        out.extend_from_slice(&u24(usize::from(last) | (size << 3)));
        out.extend_from_slice(&data[offset..end]);
        offset = end;
        if end == fcs {
            return out;
        }
    }
}

// ---------------------------------------------------------------------------
// Proxy ingest (port of conda-proxy.ts)
// ---------------------------------------------------------------------------

/// Host of an upstream base URL (host includes port), or `None`. Hand-rolled
/// because this crate carries no URL-parser dependency.
fn upstream_host(upstream_base: &str) -> Option<String> {
    let rest =
        upstream_base.strip_prefix("https://").or_else(|| upstream_base.strip_prefix("http://"))?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let mut authority = &rest[..authority_end];
    if let Some(at) = authority.rfind('@') {
        // Userinfo credentials never participate in host matching.
        authority = &authority[at + 1..];
    }
    if authority.is_empty() || (!authority.contains('.') && authority != "localhost") {
        return None;
    }
    Some(authority.to_string())
}

fn is_json_object(value: &Value) -> bool {
    value.is_object()
}

/// Local storage coordinates a repodata entry mirrors to, or `None` when the
/// entry can never be mirrored (unparsable filename or unusable record).
/// Shared by the skip-existing scan and `mirror_package` so both derive
/// identical package/version identities (`entryStorageIdentity`).
fn entry_storage_identity(
    filename: &str,
    kind: CondaPackageKind,
    record: &Value,
) -> Option<(CondaIndexJson, String)> {
    let coords = parse_conda_filename(filename)?;
    let index = build_index_from_record(record, &coords)?;
    let version_key = conda_version_key(&index.version, &index.build, kind);
    Some((index, version_key))
}

/// Build the `index.json` from an upstream repodata record (it carries the
/// same fields), falling back to the filename coordinates for
/// name/version/build (`buildIndexFromRecord`). The record must agree with
/// the filename coordinates.
fn build_index_from_record(
    record: &Value,
    coords: &CondaPackageCoordinates,
) -> Option<CondaIndexJson> {
    let record_obj = record.as_object()?;
    let string_or = |key: &str, fallback: &str| {
        record_obj
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| fallback.to_string())
    };
    let mut candidate = serde_json::Map::new();
    candidate.insert("name".into(), json!(string_or("name", &coords.name)));
    candidate.insert("version".into(), json!(string_or("version", &coords.version)));
    candidate.insert("build".into(), json!(string_or("build", &coords.build)));
    for key in [
        "build_number",
        "depends",
        "constrains",
        "subdir",
        "license",
        "license_family",
        "timestamp",
        "track_features",
        "features",
        "noarch",
    ] {
        if let Some(value) = record_obj.get(key) {
            candidate.insert(key.to_string(), value.clone());
        }
    }
    let index = CondaIndexJson::from_json(Value::Object(candidate))?;
    // The record must agree with the filename coordinates.
    if index.name != coords.name || index.version != coords.version || index.build != coords.build {
        return None;
    }
    Some(index)
}

/// Fetch and parse an upstream `repodata.json` (`fetchUpstreamRepodata`).
async fn fetch_upstream_repodata(
    url: &str,
    upstream_host: &str,
    ctx: &RequestCtx,
) -> Option<(serde_json::Map<String, Value>, serde_json::Map<String, Value>)> {
    let client = crate::formats::systems::support::safe_client()?;
    let mut headers = HeaderMap::new();
    headers.insert(http::header::ACCEPT, HeaderValue::from_static("application/json"));
    let response = hooti_core::safe_fetch(
        client,
        url,
        hooti_core::SafeFetchOptions {
            allowed_hosts: Some(vec![upstream_host.to_string()]),
            enforce_public_network: ctx.limits.enforce_public_network,
            headers,
            ..hooti_core::SafeFetchOptions::default()
        },
    )
    .await
    .ok()?;
    if !response.status().is_success() {
        return None;
    }
    // A declared body larger than the index budget is a truncation, not a
    // miss: say so instead of silently mirroring an empty channel.
    let declared: u64 = response
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if declared > CONDA_PROXY_MAX_REPODATA_BYTES {
        tracing::warn!(
            upstream_host,
            declared_bytes = declared,
            max_bytes = CONDA_PROXY_MAX_REPODATA_BYTES,
            "upstream repodata exceeds the index size limit"
        );
        return None;
    }
    let bytes = response.bytes().await.ok()?;
    if bytes.len() as u64 > CONDA_PROXY_MAX_REPODATA_BYTES {
        // Covers an unannounced body that crossed the bound; either way this
        // subdir cannot be mirrored now.
        tracing::warn!(
            upstream_host,
            max_bytes = CONDA_PROXY_MAX_REPODATA_BYTES,
            "upstream repodata read failed or exceeded the index size limit"
        );
        return None;
    }
    let json: Value = serde_json::from_slice(&bytes).ok()?;
    if !is_json_object(&json) {
        return None;
    }
    let obj = json.as_object()?;
    let empty = serde_json::Map::new();
    let packages = obj.get("packages").and_then(Value::as_object).cloned().unwrap_or(empty);
    let packages_conda =
        obj.get("packages.conda").and_then(Value::as_object).cloned().unwrap_or_default();
    Some((packages, packages_conda))
}

/// Fetch one package blob and hash it (`fetchPackage`).
async fn fetch_package(
    url: &str,
    upstream_host: &str,
    ctx: &RequestCtx,
) -> Option<(Bytes, String, String)> {
    let client = crate::formats::systems::support::safe_client()?;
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
    if bytes.len() as u64 > ctx.limits.max_upload_bytes {
        return None;
    }
    let sha256 = compute_digest(&bytes).hex().to_string();
    let md5 = md5_hex(&bytes);
    Some((bytes, sha256, md5))
}

/// Mirror one repodata entry into the local CAS (`mirrorPackage`).
#[allow(clippy::too_many_arguments)]
async fn mirror_package(
    subdir: &str,
    base: &str,
    upstream_host: &str,
    filename: &str,
    kind: CondaPackageKind,
    record: &Value,
    ctx: &RequestCtx,
) -> bool {
    let Some((index, version_key)) = entry_storage_identity(filename, kind, record) else {
        return false;
    };

    let existing = ctx
        .data
        .find_package_by_name(ctx.repo.org_id.as_str(), ctx.repo.id.as_str(), &index.name)
        .await
        .ok()
        .flatten();
    if let Some(existing) = &existing
        && matches!(
            ctx.data.version_exists(&PackageHandle::from(existing), &version_key).await,
            Ok(true)
        )
    {
        return true;
    }

    let record_obj = match record.as_object() {
        Some(obj) => obj,
        None => return false,
    };
    let declared_sha256 = record_obj.get("sha256").and_then(Value::as_str);
    let declared_md5 = record_obj.get("md5").and_then(Value::as_str);
    // The upstream repodata is untrusted JSON: refuse to mirror a package the
    // index does not let us verify at all. Newer `.conda` records carry
    // sha256; legacy `.tar.bz2` records may only carry md5.
    if declared_sha256.is_none() && declared_md5.is_none() {
        return false;
    }
    let encoded: Vec<String> = filename
        .split('/')
        .map(|segment| {
            percent_encoding::utf8_percent_encode(segment, percent_encoding::NON_ALPHANUMERIC)
                .to_string()
        })
        .collect();
    let url = format!("{base}/{subdir}/{}", encoded.join("/"));
    let Some((bytes, sha256, md5)) = fetch_package(&url, upstream_host, ctx).await else {
        return false;
    };
    // Only store the blob if its bytes hash to every checksum the index
    // advertised.
    if declared_sha256.is_some_and(|declared| declared != sha256) {
        return false;
    }
    if declared_md5.is_some_and(|declared| declared != md5) {
        return false;
    }

    let pkg = match existing {
        Some(pkg) => pkg,
        None => match ctx
            .data
            .find_or_create_package(&FindOrCreatePackageInput {
                name: index.name.clone(),
                namespace: None,
            })
            .await
        {
            Ok(pkg) => pkg,
            Err(_) => return false,
        },
    };
    let scope = conda_blob_scope(subdir, filename);
    let metadata = build_conda_version_meta(
        index.clone(),
        subdir,
        filename,
        kind,
        format!("{SHA256_PREFIX}{sha256}"),
        sha256,
        md5,
        bytes.len() as i64,
    );
    let metadata = serde_json::to_value(&metadata).unwrap_or(Value::Null);
    ctx.data
        .upsert_package_version_with_blob_ref(UpsertVersionBlobInput {
            package: PackageHandle::from(&pkg),
            version: version_key,
            metadata,
            size_bytes: bytes.len() as i64,
            scan: Some(ScanTag {
                name: Some(index.name.clone()),
                version: Some(index.version.clone()),
                media_type: Some(CONDA_MEDIA_TYPE.to_string()),
            }),
            blob: VersionBlobInput {
                data: bytes,
                media_type: Some(CONDA_MEDIA_TYPE.to_string()),
                kind: CONDA_PACKAGE_KIND.to_string(),
                scope,
                previous_digest: None,
                asset: None,
            },
        })
        .await
        .is_ok()
}

/// Mirror a subdir's `repodata.json` from the upstream channel base into this
/// proxy repo. `name` is the channel subdir (e.g. conda-forge `linux-64`);
/// returns `true` when anything was mirrored or the channel is already fully
/// present (`handleCondaProxyIngest`).
///
/// Already-stored versions are skipped before the per-refresh cap applies, so
/// the window advances across refreshes instead of always covering the same
/// first N entries of the upstream document. Existence is resolved set-based —
/// two queries for the whole repository no matter how many entries the
/// upstream document lists. (Entries then mirror sequentially; a documented
/// deviation from the TS bounded-concurrency walk with an identical result.)
#[expect(
    clippy::too_many_lines,
    reason = "linear mirror transaction keeps fetch and persistence ordering auditable"
)]
async fn handle_conda_proxy_ingest(subdir: &str, upstream_base: &str, ctx: &RequestCtx) -> bool {
    if !is_valid_conda_subdir(subdir) {
        return false;
    }
    let Some(upstream_host) = upstream_host(upstream_base) else {
        return false;
    };
    let base = upstream_base.trim_end_matches('/').to_string();
    let repodata_url = format!("{base}/{subdir}/repodata.json");
    let Some((packages, packages_conda)) =
        fetch_upstream_repodata(&repodata_url, &upstream_host, ctx).await
    else {
        return false;
    };

    let mut entries: Vec<(String, CondaPackageKind, &Value)> = Vec::new();
    for (filename, record) in packages.iter().chain(packages_conda.iter()) {
        if let Some(kind) = conda_package_kind(filename)
            && is_json_object(record)
        {
            entries.push((filename.clone(), kind, record));
        }
    }
    if entries.is_empty() {
        return false;
    }

    // Skip versions that are already stored locally and apply the per-refresh
    // cap only to packages that still need mirroring. Existence is resolved
    // set-based — two queries for the whole repository no matter how many
    // entries the upstream document lists — so a fully-mirrored channel cannot
    // degrade a refresh into one database lookup per entry.
    let stored_packages = match ctx.data.list_packages(ctx.repo.id.as_str()).await {
        Ok(packages) => packages,
        Err(_) => return false,
    };
    let live_versions_by_package_id: HashMap<String, HashSet<String>> =
        match ctx.data.list_live_versions_for_packages(&stored_packages, false).await {
            Ok(map) => map
                .into_iter()
                .map(|(package_id, rows)| {
                    (package_id, rows.into_iter().map(|row: VersionRow| row.version).collect())
                })
                .collect(),
            Err(_) => return false,
        };
    let pkg_by_name: HashMap<&str, &PackageHandle> = stored_packages
        .iter()
        .map(|handle: &PackageHandle| (handle.name.as_str(), handle))
        .collect();

    // Classify every entry against the batch results without per-entry
    // queries. The live-version sets skip stored entries immediately; the
    // remaining candidates fall back to the per-version predicate (it also
    // matches soft-deleted rows), re-checked below so candidate accounting
    // stays exact.
    struct Candidate<'a> {
        entry: (String, CondaPackageKind, &'a Value),
        pkg: Option<PackageHandle>,
        version_key: String,
        exists_remotely: bool,
    }
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut confirmed_existing = 0usize;
    for (filename, kind, record) in &entries {
        let Some((index, version_key)) = entry_storage_identity(filename, *kind, record) else {
            continue;
        };
        let pkg = pkg_by_name.get(index.name.as_str()).map(|handle| (*handle).clone());
        if let Some(pkg) = &pkg
            && live_versions_by_package_id
                .get(&pkg.id)
                .is_some_and(|versions| versions.contains(&version_key))
        {
            confirmed_existing += 1;
            continue;
        }
        if candidates.len() >= CONDA_PROXY_MAX_PACKAGES {
            break;
        }
        candidates.push(Candidate {
            entry: (filename.clone(), *kind, record),
            pkg,
            version_key,
            exists_remotely: false,
        });
    }
    for candidate in &mut candidates {
        candidate.exists_remotely = match &candidate.pkg {
            Some(pkg) => {
                matches!(ctx.data.version_exists(pkg, &candidate.version_key).await, Ok(true))
            }
            None => false,
        };
    }
    let mut pending: Vec<(String, CondaPackageKind, &Value)> = Vec::new();
    for candidate in candidates {
        if candidate.exists_remotely {
            confirmed_existing += 1;
        } else {
            pending.push(candidate.entry);
        }
    }
    if pending.is_empty() && confirmed_existing == 0 {
        return false;
    }

    let mut mirrored = false;
    for (filename, kind, record) in pending {
        if mirror_package(subdir, &base, &upstream_host, &filename, kind, record, ctx).await {
            mirrored = true;
        }
    }
    // A fully-mirrored scan is still a successful refresh: report it as one so
    // the runtime keeps treating this repo as fresh instead of re-fetching the
    // upstream index on every read.
    mirrored || confirmed_existing > 0
}

// ---------------------------------------------------------------------------
// Adapter (port of conda-adapter.ts)
// ---------------------------------------------------------------------------

/// The Conda registry plugin (`CondaAdapter` / `condaRegistryPlugin`).
#[derive(Debug, Default)]
pub struct CondaAdapter;

/// Validate route params against their schemas (TS `.params({...})`
/// validation runs before permission resolution and fails with the module's
/// envelope). The `/:subdir/:filename` download route deliberately does NOT
/// validate `:filename`: stock conda probes index variants it does not serve
/// (`current_repodata.json`, `repodata.json.bz2`) through that route and falls
/// back to `repodata.json` only on a 404, so an invalid filename there is a
/// miss, not a malformed request.
fn validate_route_params(m: &RouteMatch) -> Result<(), RegistryError> {
    if let Some(subdir) = m.param("subdir")
        && !conda_subdir_schema(subdir)
    {
        return Err(RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::NameInvalid,
            "invalid Conda subdir",
        ));
    }
    if m.entry.handler_id == "publish"
        && let Some(filename) = m.param("filename")
        && !is_valid_conda_filename(filename)
    {
        return Err(RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::NameInvalid,
            "invalid package filename",
        ));
    }
    Ok(())
}

impl CondaAdapter {
    /// Collect a subdir's live version metadata across the repo's packages
    /// (`subdirMetas`).
    async fn subdir_metas(
        &self,
        ctx: &RequestCtx,
        subdir: &str,
    ) -> Result<Vec<CondaVersionMeta>, RegistryError> {
        let names = ctx.data.list_package_names(ctx.repo.id.as_str(), None, None, 0).await?;
        let mut metas = Vec::new();
        for name in names {
            let Some(pkg) = ctx
                .data
                .find_package_by_name(ctx.repo.org_id.as_str(), ctx.repo.id.as_str(), &name.name)
                .await?
            else {
                continue;
            };
            for row in
                ctx.data.list_live_versions(&PackageHandle::from(&pkg), Default::default()).await?
            {
                if let Some(meta) = parse_conda_version_meta(&row.metadata)
                    && meta.subdir == subdir
                {
                    metas.push(meta);
                }
            }
        }
        Ok(metas)
    }

    /// Build a subdir's repodata document (`buildSubdirRepodata`).
    async fn build_subdir_repodata(
        &self,
        ctx: &RequestCtx,
        subdir: &str,
    ) -> Result<Value, RegistryError> {
        Ok(build_conda_repodata(subdir, &self.subdir_metas(ctx, subdir).await?))
    }

    /// `GET /<subdir>/repodata.json` — the channel index for one subdir.
    async fn repodata(
        &self,
        subdir: &str,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let doc = self.build_subdir_repodata(ctx, subdir).await?;
        Ok(text_response_with_etag(
            req_headers,
            &serialize_conda_repodata(&doc),
            &[("content-type", JSON_CONTENT_TYPE)],
        ))
    }

    /// `GET /<subdir>/repodata.json.zst` — a zstd-compressed repodata variant.
    /// Modern conda/mamba clients fetch the compressed index by name and
    /// decode it by its suffix, so the bytes must be real zstd
    /// (`application/zstd`), not gzip.
    async fn repodata_compressed(
        &self,
        subdir: &str,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let doc = self.build_subdir_repodata(ctx, subdir).await?;
        let compressed = zstd_raw_frame(serialize_conda_repodata(&doc).as_bytes());
        Ok(bytes_response_with_etag(
            req_headers,
            &compressed,
            &[("content-type", "application/zstd")],
            None,
        ))
    }

    /// `GET /<subdir>/<filename>` — serve the hosted package blob
    /// (`download`).
    async fn download(
        &self,
        subdir: &str,
        filename: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        // A download path that is not a `.conda`/`.tar.bz2` package filename
        // is a miss, not a malformed request: stock conda probes index
        // variants conda does not serve here — `current_repodata.json`,
        // `current_repodata.json.zst`, `repodata.json.bz2` — through this same
        // `/:subdir/:filename` route, then falls back to `repodata.json` ONLY
        // on a 404. Returning 400 (NAME_INVALID) would surface as a hard
        // CondaHTTPError and abort the install before the working
        // `repodata.json` is ever requested, so answer these with 404.
        if !is_valid_conda_filename(filename) {
            return Err(Errors::not_found(None));
        }
        let Some(coords) = parse_conda_filename(filename) else {
            return Err(Errors::not_found(None));
        };
        let Some(kind) = conda_package_kind(filename) else {
            return Err(Errors::not_found(None));
        };
        let version_key = conda_version_key(&coords.version, &coords.build, kind);
        let subdir_owned = subdir.to_string();
        let filename_owned = filename.to_string();
        serve_version_blob::<CondaVersionMeta>(
            ctx,
            ServeVersionBlobOptions {
                name: coords.name,
                version: version_key,
                digest: std::sync::Arc::new(move |_pkg, _row, metadata: &CondaVersionMeta| {
                    (metadata.subdir == subdir_owned && metadata.filename == filename_owned)
                        .then(|| metadata.blob_digest.clone())
                }),
                parse_metadata: Some(std::sync::Arc::new(|value: Value| {
                    parse_conda_version_meta(&value)
                })),
                content_type: registry::BlobSelector::Value(CONDA_MEDIA_TYPE.to_string()),
                download_filename: None,
                common: ServeBlobCommonOptions {
                    kind: CONDA_PACKAGE_KIND.to_string(),
                    scope: conda_blob_scope(subdir, filename),
                    ..ServeBlobCommonOptions::default()
                },
            },
        )
        .await
    }

    /// Direct resolution of the TS `byParams([artifactRule(filename)])`
    /// chain: an artifact-scoped permission on `<subdir>/<filename>` when both
    /// params resolve, else the bare read/write permission. Action always
    /// derives from the method.
    fn required_permission_for(&self, method: &http::Method, m: &RouteMatch) -> Permission {
        let action = read_write_permission(method).action;
        if let (Some(filename), Some(subdir)) = (m.param("filename"), m.param("subdir"))
            && is_valid_conda_subdir(subdir)
        {
            return artifact_permission(action, &conda_blob_scope(subdir, filename), None, None);
        }
        read_write_permission(method)
    }

    /// Read the uploaded bytes (capped at the platform upload limit; a
    /// documented deviation from TS, which buffers unbounded).
    async fn upload_bytes(
        &self,
        req: RegistryRequest,
        ctx: &RequestCtx,
    ) -> Result<Bytes, RegistryError> {
        axum::body::to_bytes(req.into_body(), ctx.limits.max_upload_bytes as usize).await.map_err(
            |_| {
                RegistryError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    RegistryErrorCode::Unsupported,
                    "payload too large",
                )
            },
        )
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for CondaAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
            id: "conda",
            display_name: "Conda",
            mount_segment: "conda",
            aliases: &[],
            capabilities: Capabilities::from_overrides(false, false, true, true),
            accepts_registry_bearer_token: false,
            api_key_headers: &[],
            error_response_kind: ErrorResponseKind::SingleError,
            compressible_content_types: &["application/json", JSON_CONTENT_TYPE],
        };
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        use http::Method;
        vec![
            // Literal index routes declared before the `/:subdir/:filename`
            // catch-all.
            RouteEntry::with_flags(
                Method::GET,
                "/:subdir/repodata.json",
                "repodata",
                RouteFlags {
                    proxy_refresh_trigger: true,
                    metadata_mergeable: true,
                    package_param: Some("subdir"),
                    ..RouteFlags::none()
                },
            ),
            // Modern conda/mamba fetch the `.zst` index FIRST and only fall
            // back to plain `repodata.json` on a non-200. It refreshes proxy
            // state but is not marked mergeable because virtual metadata
            // returns plain JSON text.
            RouteEntry::with_flags(
                Method::GET,
                "/:subdir/repodata.json.zst",
                "repodataZst",
                RouteFlags {
                    proxy_refresh_trigger: true,
                    package_param: Some("subdir"),
                    ..RouteFlags::none()
                },
            ),
            RouteEntry::new(Method::GET, "/:subdir/:filename", "download"),
            RouteEntry::new(Method::PUT, "/:subdir/:filename", "publish"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        validate_route_params(m)?;
        Ok(self.required_permission_for(method, m))
    }

    async fn handle(
        &self,
        m: RouteMatch,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let param = |name: &str| m.param(name).unwrap_or_default().to_string();
        let result = match m.entry.handler_id {
            "repodata" => {
                let headers = req.headers().clone();
                self.repodata(&param("subdir"), &headers, &ctx).await
            }
            "repodataZst" => {
                let headers = req.headers().clone();
                self.repodata_compressed(&param("subdir"), &headers, &ctx).await
            }
            "download" => self.download(&param("subdir"), &param("filename"), &ctx).await,
            "publish" => {
                let content_type = req
                    .headers()
                    .get(CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
                    .to_string();
                match self.upload_bytes(req, &ctx).await {
                    Ok(bytes) => Ok(handle_conda_publish(
                        &param("subdir"),
                        &param("filename"),
                        &content_type,
                        bytes,
                        &ctx,
                    )
                    .await),
                    Err(err) => Err(err),
                }
            }
            other => Err(Errors::not_found(Some(json!({ "handler": other })))),
        };
        match result {
            Ok(response) => response,
            Err(err) => err_response(&err),
        }
    }

    fn auth_challenge(&self, _perm: &Permission, _ctx: &RequestCtx) -> Option<AuthChallenge> {
        // Conda authenticates with HTTP Basic (TS `.basicAuth()`).
        Some(basic_auth_challenge())
    }

    /// Virtual aggregation: each member generates its subdir's `repodata.json`;
    /// the runtime then calls `merge_metadata` to fold them into one document.
    /// The mergeable route's `package_param` carries the subdir, so `pkg` is
    /// the subdir (`generateMetadata`).
    async fn generate_metadata(&self, pkg: &str, ctx: &RequestCtx) -> Option<RegistryMetadata> {
        if !is_valid_conda_subdir(pkg) {
            return None;
        }
        let doc = self.build_subdir_repodata(ctx, pkg).await.ok()?;
        Some(RegistryMetadata {
            content_type: JSON_CONTENT_TYPE.to_string(),
            body: registry::MetadataBody::Text(serialize_conda_repodata(&doc)),
            headers: Vec::new(),
        })
    }

    /// Merge member repodata documents (`mergeMetadata`). Members are applied
    /// in resolution order; the last member's `info.subdir` names the merged
    /// document.
    async fn merge_metadata(
        &self,
        parts: Vec<RegistryMetadata>,
        _ctx: &RequestCtx,
    ) -> Option<RegistryMetadata> {
        let mut docs: Vec<Value> = Vec::new();
        let mut subdir = "noarch".to_string();
        for part in parts {
            let text = match part.body {
                registry::MetadataBody::Text(text) => text,
                registry::MetadataBody::Bytes(bytes) => {
                    String::from_utf8_lossy(&bytes).into_owned()
                }
            };
            let Ok(doc) = serde_json::from_str::<Value>(&text) else {
                // Skip unparseable member documents.
                continue;
            };
            if let Some(member_subdir) = doc.pointer("/info/subdir").and_then(Value::as_str) {
                subdir = member_subdir.to_string();
            }
            docs.push(doc);
        }
        Some(RegistryMetadata {
            content_type: JSON_CONTENT_TYPE.to_string(),
            body: registry::MetadataBody::Text(serialize_conda_repodata(&merge_conda_repodata(
                &subdir, &docs,
            ))),
            headers: Vec::new(),
        })
    }

    /// Mirror a subdir from the upstream channel (`proxyIngest`).
    async fn proxy_ingest(&self, name: &str, upstream_base: &str, ctx: &RequestCtx) -> bool {
        handle_conda_proxy_ingest(name, upstream_base, ctx).await
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            default_osv_ecosystem: None,
            dependency_graph: None,
            referenced_digests: Some(std::sync::Arc::new(|metadata: &Value| {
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
    use registry::PermissionResource;

    const HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DIGEST: &str =
        concat!("sha256:", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    const MD5: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn sample_index() -> CondaIndexJson {
        CondaIndexJson::from_json(json!({
            "name": "numpy",
            "version": "1.21.0",
            "build": "py39_0",
            "build_number": 0,
            "depends": ["python >=3.9", "libblas"],
            "license": "BSD-3-Clause",
            "timestamp": 1535416612069i64,
        }))
        .expect("valid index")
    }

    fn sample_meta() -> CondaVersionMeta {
        build_conda_version_meta(
            sample_index(),
            "linux-64",
            "numpy-1.21.0-py39_0.conda",
            CondaPackageKind::Conda,
            DIGEST.to_string(),
            HEX.to_string(),
            MD5.to_string(),
            1234,
        )
    }

    // ---- validation (conda-validation.test.ts) ----------------------------

    #[test]
    fn accepts_known_subdirs_and_platform_triples_rejects_pathy_ones() {
        assert!(is_valid_conda_subdir("noarch"));
        assert!(is_valid_conda_subdir("linux-64"));
        assert!(is_valid_conda_subdir("osx-arm64"));
        assert!(is_valid_conda_subdir("win-64"));
        assert!(is_valid_conda_subdir("linux-aarch64"));
        assert!(!is_valid_conda_subdir(".."));
        assert!(!is_valid_conda_subdir("sub/dir"));
        assert!(!is_valid_conda_subdir(""));
    }

    #[test]
    fn sniffs_the_declared_archive_format_from_magic_bytes() {
        let zip = [0x50u8, 0x4b, 0x03, 0x04, 0xff];
        let bzip2 = [0x42u8, 0x5a, 0x68, 0x39, 0xff];
        // `.conda` must be a zip; `.tar.bz2` must be a bzip2 stream.
        assert!(has_conda_archive_magic(CondaPackageKind::Conda, &zip));
        assert!(has_conda_archive_magic(CondaPackageKind::Tarbz2, &bzip2));
        // Wrong magic for the declared kind, or a non-archive payload, is
        // rejected.
        assert!(!has_conda_archive_magic(CondaPackageKind::Conda, &bzip2));
        assert!(!has_conda_archive_magic(CondaPackageKind::Tarbz2, &zip));
        assert!(!has_conda_archive_magic(CondaPackageKind::Conda, b"{}"));
        assert!(!has_conda_archive_magic(CondaPackageKind::Conda, &[0x50, 0x4b]));
    }

    #[test]
    fn accepts_permissive_conda_versions_and_rejects_pathy_ones() {
        assert!(is_valid_conda_version("1.2.3"));
        assert!(is_valid_conda_version("2024.1.0+build"));
        assert!(is_valid_conda_version("1.0.0rc1"));
        assert!(!is_valid_conda_version("1/2"));
        assert!(!is_valid_conda_version("1 2"));
    }

    #[test]
    fn filename_schema_requires_package_extension_and_no_traversal() {
        assert!(is_valid_conda_filename("numpy-1.0-py39_0.conda"));
        assert!(is_valid_conda_filename("numpy-1.0-py39_0.tar.bz2"));
        assert!(!is_valid_conda_filename("numpy-1.0-py39_0.zip"));
        assert!(!is_valid_conda_filename("sub/numpy-1.0-0.conda"));
        assert!(!is_valid_conda_filename("..\\numpy.conda"));
    }

    #[test]
    fn package_kind_buckets_conda_vs_tarbz2() {
        assert_eq!(conda_package_kind("a-1-0.conda"), Some(CondaPackageKind::Conda));
        assert_eq!(conda_package_kind("a-1-0.tar.bz2"), Some(CondaPackageKind::Tarbz2));
        assert_eq!(conda_package_kind("a-1-0.zip"), None);
    }

    #[test]
    fn filename_stem_strips_the_package_extension() {
        assert_eq!(conda_filename_stem("numpy-1.0-py39_0.conda"), "numpy-1.0-py39_0");
        assert_eq!(conda_filename_stem("numpy-1.0-py39_0.tar.bz2"), "numpy-1.0-py39_0");
    }

    #[test]
    fn parse_conda_filename_splits_on_the_last_two_dashes() {
        assert_eq!(
            parse_conda_filename("numpy-1.21.0-py39h_0.conda"),
            Some(CondaPackageCoordinates {
                name: "numpy".into(),
                version: "1.21.0".into(),
                build: "py39h_0".into()
            })
        );
        // A dash-containing package name is preserved.
        assert_eq!(
            parse_conda_filename("ca-certificates-2024.2.2-h0d85af4_0.tar.bz2"),
            Some(CondaPackageCoordinates {
                name: "ca-certificates".into(),
                version: "2024.2.2".into(),
                build: "h0d85af4_0".into()
            })
        );
        // Too few segments.
        assert_eq!(parse_conda_filename("noversion.conda"), None);
        assert_eq!(parse_conda_filename("bad.zip"), None);
    }

    #[test]
    fn index_schema_requires_name_version_build() {
        assert!(
            CondaIndexJson::from_json(json!({ "name": "numpy", "version": "1.0", "build": "0" }))
                .is_some()
        );
        assert!(CondaIndexJson::from_json(json!({ "name": "numpy", "version": "1.0" })).is_none());
        assert!(
            CondaIndexJson::from_json(json!({
                "name": "numpy",
                "version": "1.0",
                "build": "py39_0",
                "build_number": 0,
                "depends": ["python >=3.9"],
                "subdir": "linux-64",
                "license": "BSD-3-Clause",
            }))
            .is_some()
        );
        // Out-of-range build_number rejects.
        assert!(
            CondaIndexJson::from_json(json!({
                "name": "numpy", "version": "1.0", "build": "0", "build_number": -1
            }))
            .is_none()
        );
    }

    #[test]
    fn version_meta_and_repodata_record_round_trip() {
        let meta = sample_meta();
        assert_eq!(meta.blob_digest, DIGEST);
        assert_eq!(meta.subdir, "linux-64");
        assert_eq!(
            parse_conda_version_meta(&serde_json::to_value(&meta).unwrap()),
            Some(meta.clone())
        );

        let record = build_conda_repodata_record(&meta);
        assert_eq!(
            record,
            json!({
                "name": "numpy",
                "version": "1.21.0",
                "build": "py39_0",
                "build_number": 0,
                "subdir": "linux-64",
                "md5": MD5,
                "sha256": HEX,
                "size": 1234,
                "depends": ["python >=3.9", "libblas"],
                "license": "BSD-3-Clause",
                "timestamp": 1535416612069i64,
            })
        );
    }

    #[test]
    fn parse_version_meta_rejects_malformed_metadata() {
        assert_eq!(parse_conda_version_meta(&Value::Null), None);
        assert_eq!(parse_conda_version_meta(&json!({ "subdir": "linux-64" })), None);
        assert_eq!(
            parse_conda_version_meta(&json!({
                "index": { "name": "a", "version": "1", "build": "0" },
                "subdir": "linux-64",
                "filename": "a-1-0.conda",
                "packageKind": "conda",
                "blobDigest": "nope",
                "sha256": HEX,
                "md5": MD5,
                "size": 1,
            })),
            None
        );
    }

    // ---- publish lifecycle -------------------------------------------------

    #[test]
    fn version_key_and_blob_scope_shape_storage_coordinates() {
        assert_eq!(conda_version_key("1.0", "py39_0", CondaPackageKind::Conda), "1.0-py39_0-conda");
        assert_eq!(conda_version_key("1.0", "0", CondaPackageKind::Tarbz2), "1.0-0-tarbz2");
        assert_eq!(conda_blob_scope("linux-64", "numpy-1.0-0.conda"), "linux-64/numpy-1.0-0.conda");
    }

    // ---- multipart parsing (conda-validation.test.ts) -----------------------

    #[test]
    fn extracts_the_boundary_from_a_content_type_header() {
        assert_eq!(
            multipart_boundary("multipart/form-data; boundary=abc123"),
            Some("abc123".into())
        );
        assert_eq!(
            multipart_boundary("multipart/form-data; boundary=\"quoted-b\""),
            Some("quoted-b".into())
        );
        assert_eq!(multipart_boundary("application/json"), None);
    }

    #[test]
    fn splits_a_body_into_named_parts_with_filenames() {
        let boundary = "BOUND";
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(
            b"--BOUND\r\nContent-Disposition: form-data; name=\"index\"\r\n\r\n",
        );
        body.extend_from_slice(b"{\"name\":\"numpy\"}");
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(
            b"--BOUND\r\nContent-Disposition: form-data; name=\"artifact\"; filename=\"numpy-1.0-0.conda\"\r\n\r\n",
        );
        body.extend_from_slice(&[1, 2, 3, 4]);
        body.extend_from_slice(b"\r\n--BOUND--\r\n");

        let parts = parse_multipart_parts(boundary, &body);
        assert_eq!(
            parts.iter().map(|p| p.name.clone()).collect::<Vec<_>>(),
            vec![Some("index".into()), Some("artifact".into())]
        );
        assert_eq!(parts[1].filename.as_deref(), Some("numpy-1.0-0.conda"));
        assert_eq!(parts[1].data, &[1, 2, 3, 4]);
        assert_eq!(parts[0].data, b"{\"name\":\"numpy\"}");
    }

    // ---- publish request parsing (conda-publish.ts) -------------------------

    fn multipart_publish_body(index_json: &str, filename: &str, artifact: &[u8]) -> Vec<u8> {
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(b"--B\r\nContent-Disposition: form-data; name=\"index\"\r\n\r\n");
        body.extend_from_slice(index_json.as_bytes());
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(
            format!(
                "--B\r\nContent-Disposition: form-data; name=\"artifact\"; filename=\"{filename}\"\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(artifact);
        body.extend_from_slice(b"\r\n--B--\r\n");
        body
    }

    const ZIP_MAGIC: &[u8] = &[0x50, 0x4b, 0x03, 0x04, 1, 2, 3];

    #[test]
    fn publish_rejects_non_multipart_and_missing_parts() {
        let err = parse_conda_publish_request("linux-64", "a-1-0.conda", "application/json", b"")
            .unwrap_err();
        match err {
            CondaPublishFailure::Error(err) => {
                assert_eq!(err.status, StatusCode::BAD_REQUEST);
                assert_eq!(err.error, "expected multipart/form-data body");
            }
            CondaPublishFailure::Registry(_) => panic!("expected plain error"),
        }

        // Index part only: the artifact part is missing.
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(b"--B\r\nContent-Disposition: form-data; name=\"index\"\r\n\r\n");
        body.extend_from_slice(br#"{"name":"a","version":"1","build":"0"}"#);
        body.extend_from_slice(b"\r\n--B--\r\n");
        let err = parse_conda_publish_request(
            "linux-64",
            "a-1-0.conda",
            "multipart/form-data; boundary=B",
            &body,
        )
        .unwrap_err();
        match err {
            CondaPublishFailure::Error(err) => assert_eq!(err.error, "missing 'artifact' part"),
            CondaPublishFailure::Registry(_) => panic!("expected plain error"),
        }
    }

    #[test]
    fn publish_rejects_bad_index_json_and_mismatched_filenames() {
        // Index part is not JSON.
        let body = multipart_publish_body("{not json", "a-1-0.conda", ZIP_MAGIC);
        match parse_conda_publish_request(
            "linux-64",
            "a-1-0.conda",
            "multipart/form-data; boundary=B",
            &body,
        )
        .unwrap_err()
        {
            CondaPublishFailure::Error(err) => {
                assert_eq!(err.error, "'index' part is not valid JSON")
            }
            _ => panic!("expected plain error"),
        }
        // Index missing build.
        let body =
            multipart_publish_body(r#"{"name":"a","version":"1"}"#, "a-1-0.conda", ZIP_MAGIC);
        match parse_conda_publish_request(
            "linux-64",
            "a-1-0.conda",
            "multipart/form-data; boundary=B",
            &body,
        )
        .unwrap_err()
        {
            CondaPublishFailure::Error(err) => assert_eq!(err.error, "invalid Conda index.json"),
            _ => panic!("expected plain error"),
        }
        // Artifact filename disagrees with the upload path.
        let body = multipart_publish_body(
            r#"{"name":"a","version":"1","build":"0"}"#,
            "b-1-0.conda",
            ZIP_MAGIC,
        );
        match parse_conda_publish_request(
            "linux-64",
            "a-1-0.conda",
            "multipart/form-data; boundary=B",
            &body,
        )
        .unwrap_err()
        {
            CondaPublishFailure::Error(err) => {
                assert_eq!(err.error, "artifact filename does not match the upload path")
            }
            _ => panic!("expected plain error"),
        }
    }

    #[test]
    fn publish_rejects_non_archive_and_incoherent_metadata() {
        let index = r#"{"name":"a","version":"1","build":"0"}"#;
        // Not an archive payload.
        let body = multipart_publish_body(index, "a-1-0.conda", b"plain text");
        match parse_conda_publish_request(
            "linux-64",
            "a-1-0.conda",
            "multipart/form-data; boundary=B",
            &body,
        )
        .unwrap_err()
        {
            CondaPublishFailure::Error(err) => {
                assert_eq!(err.error, "artifact is not a valid Conda package archive")
            }
            _ => panic!("expected plain error"),
        }
        // Filename coordinates disagree with the index.
        let body = multipart_publish_body(
            r#"{"name":"a","version":"2","build":"0"}"#,
            "a-1-0.conda",
            ZIP_MAGIC,
        );
        match parse_conda_publish_request(
            "linux-64",
            "a-1-0.conda",
            "multipart/form-data; boundary=B",
            &body,
        )
        .unwrap_err()
        {
            CondaPublishFailure::Error(err) => {
                assert_eq!(err.error, "filename does not match index name/version/build")
            }
            _ => panic!("expected plain error"),
        }
        // Index subdir disagrees with the upload path.
        let body = multipart_publish_body(
            r#"{"name":"a","version":"1","build":"0","subdir":"noarch"}"#,
            "a-1-0.conda",
            ZIP_MAGIC,
        );
        match parse_conda_publish_request(
            "linux-64",
            "a-1-0.conda",
            "multipart/form-data; boundary=B",
            &body,
        )
        .unwrap_err()
        {
            CondaPublishFailure::Error(err) => {
                assert_eq!(err.error, "index subdir does not match upload path")
            }
            _ => panic!("expected plain error"),
        }
    }

    #[test]
    fn publish_accepts_a_coherent_upload() {
        let body = multipart_publish_body(
            r#"{"name":"a","version":"1","build":"0","depends":["python >=3.9"]}"#,
            "a-1-0.conda",
            ZIP_MAGIC,
        );
        let plan = parse_conda_publish_request(
            "linux-64",
            "a-1-0.conda",
            "multipart/form-data; boundary=B",
            &body,
        )
        .expect("plan");
        assert_eq!(plan.index.name, "a");
        assert_eq!(plan.index.version, "1");
        assert_eq!(plan.index.build, "0");
        assert_eq!(plan.filename, "a-1-0.conda");
        assert_eq!(&plan.artifact[..], ZIP_MAGIC);
    }

    // ---- repodata (conda-repodata.test.ts) ----------------------------------

    fn repodata_meta(
        name: &str,
        subdir: &str,
        kind: CondaPackageKind,
        filename: &str,
        depends: &[&str],
    ) -> CondaVersionMeta {
        let index = CondaIndexJson::from_json(json!({
            "name": name,
            "version": "1.0",
            "build": "0",
            "build_number": 0,
            "depends": depends,
        }))
        .expect("index");
        build_conda_version_meta(
            index,
            subdir,
            filename,
            kind,
            DIGEST.to_string(),
            HEX.to_string(),
            MD5.to_string(),
            10,
        )
    }

    #[test]
    fn buckets_conda_and_tarbz2_sorted_by_key() {
        let doc = build_conda_repodata(
            "linux-64",
            &[
                repodata_meta(
                    "numpy",
                    "linux-64",
                    CondaPackageKind::Conda,
                    "numpy-1.0-0.conda",
                    &[],
                ),
                repodata_meta(
                    "abc",
                    "linux-64",
                    CondaPackageKind::Tarbz2,
                    "abc-1.0-0.tar.bz2",
                    &[],
                ),
            ],
        );
        assert_eq!(doc["info"], json!({ "subdir": "linux-64" }));
        assert_eq!(doc["repodata_version"], json!(1));
        let tarbz2_keys: Vec<&String> =
            doc["packages"].as_object().expect("packages").keys().collect();
        let conda_keys: Vec<&String> =
            doc["packages.conda"].as_object().expect("packages.conda").keys().collect();
        assert_eq!(tarbz2_keys, vec!["abc-1.0-0.tar.bz2"]);
        assert_eq!(conda_keys, vec!["numpy-1.0-0.conda"]);
        let record = &doc["packages"]["abc-1.0-0.tar.bz2"];
        assert_eq!(record["name"], json!("abc"));
        assert_eq!(record["version"], json!("1.0"));
        assert_eq!(record["build"], json!("0"));
        assert_eq!(record["subdir"], json!("linux-64"));
        assert_eq!(record["sha256"], json!(HEX));
        assert_eq!(record["md5"], json!(MD5));
        assert_eq!(record["size"], json!(10));
        assert_eq!(record["depends"], json!([]));
    }

    #[test]
    fn repodata_ignores_entries_from_other_subdirs() {
        let doc = build_conda_repodata(
            "noarch",
            &[
                repodata_meta("tool", "linux-64", CondaPackageKind::Conda, "tool-1.0-0.conda", &[]),
                repodata_meta("pure", "noarch", CondaPackageKind::Conda, "pure-1.0-0.conda", &[]),
            ],
        );
        let conda_keys: Vec<&String> =
            doc["packages.conda"].as_object().expect("packages.conda").keys().collect();
        assert_eq!(conda_keys, vec!["pure-1.0-0.conda"]);
    }

    #[test]
    fn merge_conda_repodata_folds_members_with_first_member_wins() {
        let member_a = build_conda_repodata(
            "linux-64",
            &[repodata_meta(
                "shared",
                "linux-64",
                CondaPackageKind::Conda,
                "shared-1.0-0.conda",
                &["from-a"],
            )],
        );
        let member_b = build_conda_repodata(
            "linux-64",
            &[
                repodata_meta(
                    "shared",
                    "linux-64",
                    CondaPackageKind::Conda,
                    "shared-1.0-0.conda",
                    &["from-b"],
                ),
                repodata_meta(
                    "extra",
                    "linux-64",
                    CondaPackageKind::Tarbz2,
                    "extra-1.0-0.tar.bz2",
                    &[],
                ),
            ],
        );
        let merged = merge_conda_repodata("linux-64", &[member_a, member_b]);
        // First member wins for the shared filename.
        assert_eq!(merged["packages.conda"]["shared-1.0-0.conda"]["depends"], json!(["from-a"]));
        // The second member contributes its unique entry.
        let tarbz2_keys: Vec<&String> =
            merged["packages"].as_object().expect("packages").keys().collect();
        assert_eq!(tarbz2_keys, vec!["extra-1.0-0.tar.bz2"]);
    }

    // ---- zstd raw-frame writer ----------------------------------------------

    #[test]
    fn zstd_frames_carry_the_magic_single_segment_header_and_raw_blocks() {
        // Small payload: single-segment header, 1-byte FCS, one last raw block.
        let frame = zstd_raw_frame(b"hello");
        assert_eq!(&frame[..4], &[0x28, 0xb5, 0x2f, 0xfd]);
        assert_eq!(frame[4], 1 << 5);
        assert_eq!(frame[5], 5);
        let block = u32::from_le_bytes([frame[6], frame[7], frame[8], 0]);
        assert_eq!(block & 1, 1); // last block
        assert_eq!((block >> 1) & 3, 0); // raw block
        assert_eq!(block >> 3, 5);
        assert_eq!(&frame[9..], b"hello");

        // Empty payload: one empty last raw block.
        let empty = zstd_raw_frame(b"");
        assert_eq!(empty.len(), 9);
        assert_eq!(empty[6..9], [1, 0, 0]);

        // Large payload: 4-byte FCS, multiple blocks.
        let big = vec![7u8; 300_000];
        let frame = zstd_raw_frame(&big);
        assert_eq!(frame[4] >> 6, 2);
        let fcs = u32::from_le_bytes(frame[5..9].try_into().expect("fcs"));
        assert_eq!(u64::from(fcs), 300_000);
        // Walk the block chain and reassemble the payload.
        let mut offset = 9;
        let mut decoded = Vec::new();
        loop {
            let header = frame[offset] as u32
                | (u32::from(frame[offset + 1]) << 8)
                | (u32::from(frame[offset + 2]) << 16);
            let last = header & 1 == 1;
            let size = (header >> 3) as usize;
            offset += 3;
            decoded.extend_from_slice(&frame[offset..offset + size]);
            offset += size;
            if last {
                break;
            }
        }
        assert_eq!(decoded, big);
        assert_eq!(offset, frame.len());
    }

    // ---- adapter declaration (pure parts of conda-adapter.test.ts) ----------

    #[test]
    fn declares_repodata_repodata_zst_download_and_publish_routes_in_order() {
        use http::Method;
        let routes = CondaAdapter.routes();
        let expected: Vec<(Method, &str, &str)> = vec![
            (Method::GET, "/:subdir/repodata.json", "repodata"),
            (Method::GET, "/:subdir/repodata.json.zst", "repodataZst"),
            (Method::GET, "/:subdir/:filename", "download"),
            (Method::PUT, "/:subdir/:filename", "publish"),
        ];
        assert_eq!(routes.len(), expected.len());
        for (entry, (method, pattern, handler)) in routes.iter().zip(expected) {
            assert_eq!(entry.method, method, "{handler} method");
            assert_eq!(entry.pattern, pattern, "{handler} pattern");
            assert_eq!(entry.handler_id, handler, "{handler} id");
        }
        let repodata = routes.iter().find(|r| r.handler_id == "repodata").expect("repodata");
        assert!(repodata.flags.proxy_refresh_trigger);
        assert!(repodata.flags.metadata_mergeable);
        assert_eq!(repodata.flags.package_param, Some("subdir"));
        let zst = routes.iter().find(|r| r.handler_id == "repodataZst").expect("zst");
        assert!(zst.flags.proxy_refresh_trigger);
        assert!(!zst.flags.metadata_mergeable);
        assert_eq!(zst.flags.package_param, Some("subdir"));
    }

    #[test]
    fn declares_proxyable_and_virtualizable_capabilities() {
        let caps = CondaAdapter.descriptor().capabilities;
        assert!(!caps.content_addressable);
        assert!(!caps.resumable_uploads);
        assert!(caps.proxyable);
        assert!(caps.virtualizable);
    }

    #[test]
    fn uses_read_permissions_for_reads_and_write_for_publish() {
        let adapter = CondaAdapter;
        let m = RouteMatch {
            entry: RouteEntry::new(http::Method::GET, "/:subdir/repodata.json", "repodata"),
            params: vec![("subdir".to_string(), "linux-64".to_string())],
            path: "/linux-64/repodata.json".to_string(),
        };
        let perm = adapter.required_permission_for(&http::Method::GET, &m);
        assert_eq!(perm.action, types::Action::Read);
        assert_eq!(perm.resource, None);

        let m = RouteMatch {
            entry: RouteEntry::new(http::Method::GET, "/:subdir/:filename", "download"),
            params: vec![
                ("subdir".to_string(), "linux-64".to_string()),
                ("filename".to_string(), "numpy-1.21.0-py39_0.conda".to_string()),
            ],
            path: "/linux-64/numpy-1.21.0-py39_0.conda".to_string(),
        };
        assert_eq!(
            adapter.required_permission_for(&http::Method::GET, &m),
            Permission {
                action: types::Action::Read,
                repository_name: None,
                resource: Some(PermissionResource::Artifact {
                    artifact_ref: "linux-64/numpy-1.21.0-py39_0.conda".to_string(),
                    package_name: None,
                }),
            }
        );
    }

    #[test]
    fn invalid_route_params_reject_before_permissions() {
        let m = RouteMatch {
            entry: RouteEntry::new(http::Method::GET, "/:subdir/repodata.json", "repodata"),
            params: vec![("subdir".to_string(), "sub/dir".to_string())],
            path: "/sub/dir/repodata.json".to_string(),
        };
        let err = validate_route_params(&m).expect_err("invalid subdir");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, RegistryErrorCode::NameInvalid);
        assert_eq!(err.message, "invalid Conda subdir");

        // Download routes do NOT validate the filename param (404 miss, not
        // 400), but publish routes do.
        let m = RouteMatch {
            entry: RouteEntry::new(http::Method::GET, "/:subdir/:filename", "download"),
            params: vec![
                ("subdir".to_string(), "linux-64".to_string()),
                ("filename".to_string(), "current_repodata.json".to_string()),
            ],
            path: "/linux-64/current_repodata.json".to_string(),
        };
        assert!(validate_route_params(&m).is_ok());
        let m = RouteMatch {
            entry: RouteEntry::new(http::Method::PUT, "/:subdir/:filename", "publish"),
            params: vec![
                ("subdir".to_string(), "linux-64".to_string()),
                ("filename".to_string(), "numpy.zip".to_string()),
            ],
            path: "/linux-64/numpy.zip".to_string(),
        };
        let err = validate_route_params(&m).expect_err("invalid filename");
        assert_eq!(err.message, "invalid package filename");
    }

    // ---- scan provider ------------------------------------------------------

    #[test]
    fn scan_referenced_digests_reads_the_blob_digest() {
        let provider = CondaAdapter.scan_provider().expect("scan provider");
        let referenced = provider.referenced_digests.clone().expect("digests");
        let digests = referenced(&json!({
            "index": { "name": "numpy", "version": "1.21.0", "build": "py39_0" },
            "subdir": "linux-64",
            "filename": "numpy-1.21.0-py39_0.conda",
            "packageKind": "conda",
            "blobDigest": DIGEST,
            "sha256": HEX,
            "md5": MD5,
            "size": 4,
        }));
        assert_eq!(digests, vec![DIGEST.to_string()]);
        assert!(referenced(&json!({ "blobDigest": 1 })).is_empty());
        assert_eq!(provider.default_osv_ecosystem, None);
        assert!(provider.dependency_graph.is_none());
    }
}
