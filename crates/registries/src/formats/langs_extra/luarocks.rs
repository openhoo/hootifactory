//! LuaRocks repository adapter — port of `packages/registry-luarocks/src`.
//!
//! Serves the Lua-table `manifest` (regenerated from live versions), the
//! stored `.rock`/`.rockspec` blobs, and accepts publishes via `PUT /<file>`
//! or the LuaRocks.org-compatible upload API:
//!   GET  /api/1/:key/check_rockspec  — the client's first call; reports whether
//!        the module/revision already exists so it knows it may upload.
//!   POST /api/1/:key/upload          — the `.rockspec` (multipart `rockspec_file`);
//!        replies with `{ version = { id }, module, is_new, manifests, module_url }`
//!        so the client can chain the binary-rock upload.
//!   POST /api/1/:key/upload_rock/:id — the packed `.rock` (multipart `rock_file`)
//!        attached to the version identified by the id from `/upload`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, LazyLock, Mutex};

use bytes::Bytes;
use http::{Method, StatusCode, header};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use hooti_core::digest::is_valid_digest;
use hooti_core::errors::{RegistryError, RegistryErrorCode};
use registry::{
    AssetUpsertInput, AuthChallenge, Capabilities, ErrorEnvelope, ErrorResponseKind,
    FindOrCreatePackageInput, ListVersionsOpts, ModuleDescriptor, PackageHandle, PatchDecision,
    PatchUpdate, PatchVersionRow, Permission, RegistryPlugin, RegistryRequest, RegistryResponse,
    RequestCtx, RouteEntry, RouteMatch, ScanProvider, ScanTag, ServeBlobRefKey,
    ServeRegistryBlobOptions, StoreBlobWithRefInput, VersionWriteInput, basic_auth_challenge,
    package_permission, read_write_permission, registry_error_response_for_kind,
    registry_error_to_module_response, safe_decode, serve_registry_blob, text_response_with_etag,
};

const MANIFEST_CONTENT_TYPE: &str = "text/x-lua; charset=utf-8";
const ROCK_CONTENT_TYPE: &str = "application/octet-stream";

// ---------------------------------------------------------------------------
// Validation (port of luarocks-validation.ts)
// ---------------------------------------------------------------------------

/// Rock/module names: LuaRocks normalizes names to lowercase, allowing letters,
/// digits, dot, underscore and dash. We keep the same permissive set used to
/// resolve `<rock>-<version>` filenames.
pub fn is_valid_rock_name(name: &str) -> bool {
    static RE: LazyLock<Regex> = LazyLock::new(|| crate::static_regex(r"^[A-Za-z0-9._-]+$"));
    RE.is_match(name)
}

/// Rock versions are `<version>-<revision>` where the version part is dotted
/// (e.g. `1.0.0-1`, `2.1-3`, `scm-1`). We accept letters/digits/dots in the
/// version and a numeric revision, joined by a single dash.
pub fn is_valid_rock_version(version: &str) -> bool {
    static RE: LazyLock<Regex> =
        LazyLock::new(|| crate::static_regex(r"^[A-Za-z0-9.]+(?:-[0-9]+)?$"));
    RE.is_match(version)
}

/// Upper bound on an arch tag, mirrored by `RockArchSchema.max(64)`.
const MAX_ROCK_ARCH_LENGTH: usize = 64;

/// A rock architecture tag: `src` and `all` plus platform tags such as
/// `linux-x86_64` or `macosx-arm64`. Lowercase letters, digits and underscore,
/// with `-` separating platform from machine. Length is capped so the
/// filename-parse path enforces the same bound as `RockArchSchema`.
pub fn is_valid_rock_arch(arch: &str) -> bool {
    if arch.len() > MAX_ROCK_ARCH_LENGTH {
        return false;
    }
    static RE: LazyLock<Regex> =
        LazyLock::new(|| crate::static_regex(r"^[a-z0-9]+(?:[._-][a-z0-9]+)*$"));
    RE.is_match(arch)
}

/// `RockNameSchema`: 1..=128 chars plus the name shape.
fn valid_rock_name_param(name: &str) -> bool {
    (1..=128).contains(&name.chars().count()) && is_valid_rock_name(name)
}

/// `RockVersionSchema`: 1..=128 chars plus the version shape.
fn valid_rock_version_param(version: &str) -> bool {
    (1..=128).contains(&version.chars().count()) && is_valid_rock_version(version)
}

/// A single parsed dependency constraint string (`DependencySchema`: 1..=512).
fn valid_dependency(dep: &str) -> bool {
    (1..=512).contains(&dep.chars().count())
}

/// Stored blob coordinates for one arch (`blobs` record value).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LuarocksBlobRef {
    pub digest: String,
    pub filename: String,
    pub size_bytes: i64,
}

/// What we persist per published version (`LuarocksVersionMetaSchema`). Both
/// the `.rockspec` and any `.rock` archives for a version share the same
/// package-version row; their blob coordinates are keyed by arch (`rockspec`
/// for the rockspec itself, otherwise the rock's arch tag such as
/// `src`/`all`/`linux-x86_64`). Loose struct: unknown fields are preserved.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LuarocksVersionMeta {
    pub rock: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependencies: Option<Vec<String>>,
    /// arch tag -> stored blob coordinates for the matching `.rock`/`.rockspec`.
    #[serde(default)]
    pub blobs: BTreeMap<String, LuarocksBlobRef>,
}

impl LuarocksVersionMeta {
    /// Validate the parsed struct against the schema bounds
    /// (zod `safeParse` semantics: all-or-nothing `None` on failure).
    fn validate(self) -> Option<Self> {
        if !valid_rock_name_param(&self.rock) || !valid_rock_version_param(&self.version) {
            return None;
        }
        if let Some(summary) = &self.summary
            && summary.chars().count() > 2048
        {
            return None;
        }
        if let Some(homepage) = &self.homepage
            && homepage.chars().count() > 2048
        {
            return None;
        }
        if let Some(license) = &self.license
            && license.chars().count() > 512
        {
            return None;
        }
        if let Some(deps) = &self.dependencies {
            if deps.len() > 512 {
                return None;
            }
            if deps.iter().any(|dep| !valid_dependency(dep)) {
                return None;
            }
        }
        for blob in self.blobs.values() {
            if !is_valid_digest(&blob.digest)
                || blob.filename.is_empty()
                || blob.filename.chars().count() > 512
                || blob.size_bytes < 0
            {
                return None;
            }
        }
        Some(self)
    }
}

/// `parseLuarocksVersionMeta`: strict parse of stored version metadata, or
/// `None`.
pub fn parse_luarocks_version_meta(value: &Value) -> Option<LuarocksVersionMeta> {
    let meta: LuarocksVersionMeta = serde_json::from_value(value.clone()).ok()?;
    meta.validate()
}

/// Total bytes accounted to a version = sum of its stored blob sizes.
pub fn version_size_bytes(meta: &LuarocksVersionMeta) -> i64 {
    meta.blobs.values().map(|blob| blob.size_bytes).sum()
}

/// The artifact filename forms LuaRocks understands
/// (`ParsedArtifactFilename`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedArtifactFilename {
    /// `<rock>-<version>.rockspec`.
    Rockspec { rock: String, version: String },
    /// `<rock>-<version>.<arch>.rock`.
    Rock { rock: String, version: String, arch: String },
}

impl ParsedArtifactFilename {
    pub fn rock(&self) -> &str {
        match self {
            Self::Rockspec { rock, .. } | Self::Rock { rock, .. } => rock,
        }
    }

    pub fn version(&self) -> &str {
        match self {
            Self::Rockspec { version, .. } | Self::Rock { version, .. } => version,
        }
    }
}

/// Parse a LuaRocks artifact filename into its `<rock>-<version>` plus suffix.
/// `<rock>-<version>.rockspec` or `<rock>-<version>.<arch>.rock`. The version
/// is the last `<dotted>-<revision>` group before the suffix, so the rock name
/// may itself contain dashes.
pub fn parse_artifact_filename(filename: &str) -> Option<ParsedArtifactFilename> {
    if filename.contains('/') || filename.contains('\\') {
        return None;
    }

    if let Some(stem) = filename.strip_suffix(".rockspec") {
        let (rock, version) = split_name_version(stem)?;
        return Some(ParsedArtifactFilename::Rockspec { rock, version });
    }

    if let Some(stem) = filename.strip_suffix(".rock") {
        let dot = stem.rfind('.')?;
        if dot == 0 {
            return None;
        }
        let arch = &stem[dot + 1..];
        let (rock, version) = split_name_version(&stem[..dot])?;
        if !is_valid_rock_arch(arch) {
            return None;
        }
        return Some(ParsedArtifactFilename::Rock { rock, version, arch: arch.to_string() });
    }

    None
}

/// Split `<rock>-<version>` where version is `<dotted>` optionally followed by
/// `-<revision>`. We scan dashes left-to-right and take the first split whose
/// suffix is a complete valid version — rock names containing dashes (e.g.
/// `lua-cjson`) therefore parse correctly because their leading dashes leave an
/// invalid version suffix. The suffix need not begin with a digit, so versions
/// like `scm-1` (e.g. `lpeg-scm-1.rockspec`) split correctly too.
fn split_name_version(stem: &str) -> Option<(String, String)> {
    for (i, byte) in stem.bytes().enumerate().skip(1) {
        if byte != b'-' {
            continue;
        }
        let rock = &stem[..i];
        let version = &stem[i + 1..];
        if is_valid_rock_name(rock) && is_valid_rock_version(version) {
            return Some((rock.to_string(), version.to_string()));
        }
    }
    None
}

/// The arch a `.rockspec` occupies in the manifest's per-version arch list.
pub const ROCKSPEC_ARCH: &str = "rockspec";

/// Render the artifact filename for a stored arch. `rockspec` maps to
/// `<rock>-<version>.rockspec`; any other arch maps to
/// `<rock>-<version>.<arch>.rock`.
pub fn artifact_filename(rock: &str, version: &str, arch: &str) -> String {
    if arch == ROCKSPEC_ARCH {
        format!("{rock}-{version}.rockspec")
    } else {
        format!("{rock}-{version}.{arch}.rock")
    }
}

/// The accepted rockspec fields (`ParsedRockspec`). A rockspec is a Lua chunk
/// assigning the globals `package`, `version`, `dependencies`, `description`,
/// `source`, `build`; we extract the fields we serve without executing Lua.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedRockspec {
    pub package: String,
    pub version: String,
    pub dependencies: Vec<String>,
    pub summary: Option<String>,
    pub homepage: Option<String>,
    pub license: Option<String>,
}

pub fn parse_rockspec(text: &str) -> Option<ParsedRockspec> {
    let package = match_string(text, "package")?;
    let version = match_string(text, "version")?;
    if !is_valid_rock_name(&package) || !is_valid_rock_version(&version) {
        return None;
    }

    let summary = match_string(text, "summary").filter(|v| !v.is_empty());
    let homepage = match_string(text, "homepage").filter(|v| !v.is_empty());
    let license = match_string(text, "license").filter(|v| !v.is_empty());
    Some(ParsedRockspec {
        package,
        version,
        dependencies: match_dependencies(text),
        summary,
        homepage,
        license,
    })
}

/// Match `<key> = "value"` or `<key> = 'value'` (first occurrence). One shared
/// regex over the fixed key set scans matches in document order, so the first
/// match for `key` is exactly the first occurrence of that key's assignment.
fn match_string(text: &str, key: &str) -> Option<String> {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        crate::static_regex(
            r#"(?m)(?:^|[\s{,])(package|version|summary|homepage|license)\s*=\s*(?:"([^"]{0,2048})"|'([^']{0,2048})')"#,
        )
    });
    for caps in RE.captures_iter(text) {
        if &caps[1] != key {
            continue;
        }
        return Some(
            caps.get(2).or_else(|| caps.get(3)).map(|m| m.as_str().to_string()).unwrap_or_default(),
        );
    }
    None
}

/// Extract the string entries of the `dependencies = { ... }` table.
fn match_dependencies(text: &str) -> Vec<String> {
    static BLOCK_RE: LazyLock<Regex> = LazyLock::new(|| {
        crate::static_regex(r#"(?sm)(?:^|[\s{,])dependencies\s*=\s*\{(.{0,8192}?)\}"#)
    });
    static ITEM_RE: LazyLock<Regex> =
        LazyLock::new(|| crate::static_regex(r#"(?:"([^"]{1,512})"|'([^']{1,512})')"#));
    let Some(block) = BLOCK_RE.captures(text).and_then(|c| c.get(1)) else {
        return Vec::new();
    };
    let block = block.as_str();
    let mut deps = Vec::new();
    for caps in ITEM_RE.captures_iter(block) {
        let value = caps.get(1).or_else(|| caps.get(2)).map(|m| m.as_str()).unwrap_or_default();
        if !value.is_empty() {
            deps.push(value.to_string());
        }
    }
    deps
}

// ---------------------------------------------------------------------------
// Manifest (port of luarocks-manifest.ts)
// ---------------------------------------------------------------------------

/// One published rock version with its available archs + dependencies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestVersionEntry {
    pub rock: String,
    pub version: String,
    /// arch tags present for this version, e.g. `["rockspec", "src"]`.
    pub archs: Vec<String>,
    pub dependencies: Vec<String>,
}

/// Build the Lua-table manifest body from the live version entries. Output is
/// deterministic (rocks, versions, and archs are sorted) so ETags are stable.
pub fn build_luarocks_manifest(entries: &[ManifestVersionEntry]) -> String {
    let mut by_rock: BTreeMap<&str, Vec<&ManifestVersionEntry>> = BTreeMap::new();
    for entry in entries {
        by_rock.entry(entry.rock.as_str()).or_default().push(entry);
    }

    let mut repository = LuaTable::new();
    for (rock, list) in &by_rock {
        let mut version_entries: Vec<&ManifestVersionEntry> = list.clone();
        version_entries.sort_by(|a, b| compare(&a.version, &b.version));
        let mut versions = LuaTable::new();
        for entry in version_entries {
            // `[...new Set(entry.archs)].sort(compare)`: dedupe then sort.
            let mut archs = entry.archs.clone();
            archs.sort();
            archs.dedup();
            let mut arch_list = Vec::new();
            for arch in archs {
                let mut arch_entry = LuaTable::new();
                arch_entry.insert("arch".to_string(), LuaValue::Str(arch));
                if !entry.dependencies.is_empty() {
                    arch_entry.insert(
                        "dependencies".to_string(),
                        LuaValue::Arr(
                            entry
                                .dependencies
                                .iter()
                                .map(|dep| LuaValue::Str(dep.clone()))
                                .collect(),
                        ),
                    );
                }
                arch_list.push(LuaValue::Table(arch_entry));
            }
            versions.insert(entry.version.clone(), LuaValue::Arr(arch_list));
        }
        repository.insert(rock.to_string(), LuaValue::Table(versions));
    }

    let mut body = String::new();
    body.push_str(&serialize_assignment("repository", LuaValue::Table(repository)));
    body.push('\n');
    body.push_str(&serialize_assignment("modules", LuaValue::Table(LuaTable::new())));
    body.push('\n');
    body.push_str(&serialize_assignment("commands", LuaValue::Table(LuaTable::new())));
    body.push('\n');
    body
}

/// Map a stored version's metadata into a manifest entry.
pub fn version_entry_from_meta(meta: &LuarocksVersionMeta) -> Option<ManifestVersionEntry> {
    if meta.blobs.is_empty() {
        return None;
    }
    Some(ManifestVersionEntry {
        rock: meta.rock.clone(),
        version: meta.version.clone(),
        archs: meta.blobs.keys().cloned().collect(),
        dependencies: meta.dependencies.clone().unwrap_or_default(),
    })
}

// --- Minimal Lua-table-literal serializer ------------------------------------

type LuaTable = BTreeMap<String, LuaValue>;
#[allow(dead_code)]
type LuaTableMap = LuaTable;

#[derive(Clone, Debug)]
enum LuaValue {
    Str(String),
    Arr(Vec<LuaValue>),
    Table(LuaTableMap),
}

fn serialize_assignment(name: &str, value: LuaValue) -> String {
    format!("{name} = {}", serialize_value(&value, 0))
}

fn serialize_value(value: &LuaValue, depth: usize) -> String {
    match value {
        LuaValue::Str(s) => quote_lua_string(s),
        LuaValue::Arr(items) => serialize_array(items, depth),
        LuaValue::Table(table) => serialize_table(table, depth),
    }
}

fn serialize_array(values: &[LuaValue], depth: usize) -> String {
    if values.is_empty() {
        return "{}".to_string();
    }
    let pad = indent(depth + 1);
    let items: Vec<String> =
        values.iter().map(|item| format!("{pad}{}", serialize_value(item, depth + 1))).collect();
    format!("{{\n{}\n{}}}", items.join(",\n"), indent(depth))
}

fn serialize_table(table: &LuaTableMap, depth: usize) -> String {
    let keys: Vec<&String> = table.keys().collect();
    if keys.is_empty() {
        return "{}".to_string();
    }
    let pad = indent(depth + 1);
    let items: Vec<String> = keys
        .iter()
        .map(|key| {
            format!(
                "{pad}{} = {}",
                serialize_key(key),
                match table.get(*key) {
                    Some(v) => serialize_value(v, depth + 1),
                    None => "nil".to_string(),
                }
            )
        })
        .collect();
    format!("{{\n{}\n{}}}", items.join(",\n"), indent(depth))
}

/// Bare Lua identifier keys for valid identifiers; `["..."]` otherwise.
fn serialize_key(key: &str) -> String {
    static RE: LazyLock<Regex> = LazyLock::new(|| crate::static_regex(r"^[A-Za-z_][A-Za-z0-9_]*$"));
    if RE.is_match(key) { key.to_string() } else { format!("[{}]", quote_lua_string(key)) }
}

fn indent(depth: usize) -> String {
    "   ".repeat(depth)
}

/// Quote a Lua string literal, escaping backslashes, quotes and control chars.
pub fn quote_lua_string(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        let code = ch as u32;
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ if code < 0x20 => out.push_str(&format!("\\{code:0>3}")),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn compare(a: &str, b: &str) -> std::cmp::Ordering {
    a.cmp(b)
}

// ---------------------------------------------------------------------------
// Upload API (port of luarocks-upload-api.ts)
// ---------------------------------------------------------------------------

/// Resolved coordinates for an upload-API integer version id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadApiVersionRef {
    pub rock: String,
    pub version: String,
}

/// Derive the stable positive integer the upload API advertises as `version.id`
/// for a given package-version row. FNV-1a over the row's unique id, masked to
/// a non-zero 31-bit value so it survives `math.tointeger`/`("%d"):format` on
/// the client and never collides with the 0 sentinel the client treats as
/// "no id". Hash units follow TS `charCodeAt` (UTF-16 code units).
pub fn upload_api_version_id(version_row_id: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for unit in version_row_id.encode_utf16() {
        hash ^= u32::from(unit);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    // Keep the low 31 bits (always coerced to >= 1) so the value is a safe
    // positive integer the client can format with `("%d"):format`.
    let masked = hash & 0x7fff_ffff;
    if masked == 0 { 1 } else { masked }
}

/// Bounded id -> rock@version map capacity (`BoundedLruCache(1024)`).
const UPLOAD_API_VERSION_CAP: usize = 1024;

/// Short-lived id -> rock@version map bridging `/upload` and `/upload_rock`
/// within one `luarocks upload` invocation. Bounded so a long-running server
/// cannot accumulate entries; resolution failures degrade to a 404 on
/// `upload_rock`, leaving the already-published rockspec intact.
#[derive(Debug, Default)]
pub struct UploadApiVersionRegistry {
    entries: Mutex<HashMap<u32, UploadApiVersionRef>>,
}

impl UploadApiVersionRegistry {
    fn remember(&self, version_id: u32, r#ref: UploadApiVersionRef) {
        let mut entries = self.lock();
        if entries.len() >= UPLOAD_API_VERSION_CAP && !entries.contains_key(&version_id) {
            // Insert-time eviction keeps the map bounded (TS BoundedLruCache).
            if let Some(oldest) = entries.keys().next().copied() {
                entries.remove(&oldest);
            }
        }
        entries.insert(version_id, r#ref);
    }

    fn resolve(&self, version_id: u32) -> Option<UploadApiVersionRef> {
        self.lock().get(&version_id).cloned()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u32, UploadApiVersionRef>> {
        self.entries.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

// ---------------------------------------------------------------------------
// Multipart (minimal form-data reader for the upload API; TS `req.formData()`)
// ---------------------------------------------------------------------------

struct MultipartPart {
    name: Option<String>,
    data: Vec<u8>,
}

fn multipart_boundary(content_type: &str) -> Option<String> {
    static RE: LazyLock<Regex> =
        LazyLock::new(|| crate::static_regex(r#"(?:^|;)\s*boundary=(?:"([^"]+)"|([^;]+))"#));
    let caps = RE.captures(content_type)?;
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

/// Split a multipart/form-data body into its parts, keeping the `name`
/// disposition param. Binary parts are preserved byte-for-byte.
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
            data: body[data_start..next].to_vec(),
        });
        cursor = next + 2;
    }
    parts
}

// ---------------------------------------------------------------------------
// Publish lifecycle (port of luarocks-publish-lifecycle.ts)
// ---------------------------------------------------------------------------

/// Blob/asset kind for stored LuaRocks `.rock`/`.rockspec` files.
pub const LUAROCKS_BLOB_KIND: &str = "luarocks_rock";

/// Stable blob-ref scope: `<rock>@<version>/<filename>`.
pub fn luarocks_blob_scope(rock: &str, version: &str, filename: &str) -> String {
    format!("{rock}@{version}/{filename}")
}

/// Outcome of publishing one artifact, before it is rendered to a `Response`
/// (`LuarocksPublishResult`).
#[derive(Debug)]
pub enum LuarocksPublishOutcome {
    Ok(LuarocksPublishSuccess),
    Err { status: StatusCode, error: String },
}

/// The success half of [`LuarocksPublishOutcome`].
#[derive(Debug)]
pub struct LuarocksPublishSuccess {
    pub rock: String,
    pub version: String,
    pub arch: String,
    pub filename: String,
    /// The package row the artifact landed on (for follow-up writes).
    pub package: PackageHandle,
    /// The unique package-version row id the artifact was recorded against.
    pub version_row_id: String,
}

/// `AddArchResult`.
#[derive(Debug)]
enum AddArchResult {
    Ok { version_id: String },
    ArchExists,
    VersionGone,
}

/// Publish a single `.rock` or `.rockspec` artifact (storage + index update),
/// returning the structured outcome. A rockspec additionally supplies the
/// descriptive fields + dependencies merged into the version row; every
/// artifact records its arch -> blob coordinates so the manifest and download
/// routes can resolve them. Multiple archs accumulate on one version.
pub async fn publish_luarocks_artifact(
    parsed: &ParsedArtifactFilename,
    filename: &str,
    bytes: Bytes,
    ctx: &RequestCtx,
) -> Result<LuarocksPublishOutcome, RegistryError> {
    let rock = parsed.rock();
    let version = parsed.version();
    let arch = match parsed {
        ParsedArtifactFilename::Rockspec { .. } => ROCKSPEC_ARCH,
        ParsedArtifactFilename::Rock { arch, .. } => arch.as_str(),
    };

    // A rockspec carries the canonical package/version/dependencies; validate
    // it and ensure it agrees with the filename.
    let mut rockspec_fields: Option<ParsedRockspec> = None;
    if let ParsedArtifactFilename::Rockspec { .. } = parsed {
        let fields = parse_rockspec(&String::from_utf8_lossy(&bytes));
        let Some(fields) = fields else {
            return Ok(LuarocksPublishOutcome::Err {
                status: StatusCode::UNPROCESSABLE_ENTITY,
                error: "malformed rockspec".to_string(),
            });
        };
        if fields.package != rock || fields.version != version {
            return Ok(LuarocksPublishOutcome::Err {
                status: StatusCode::UNPROCESSABLE_ENTITY,
                error: "rockspec package/version does not match filename".to_string(),
            });
        }
        rockspec_fields = Some(fields);
    }

    let scope = luarocks_blob_scope(rock, version, filename);
    let stored = ctx
        .data
        .store_blob_with_ref(StoreBlobWithRefInput {
            data: bytes,
            media_type: Some(ROCK_CONTENT_TYPE.to_string()),
            kind: LUAROCKS_BLOB_KIND.to_string(),
            scope: scope.clone(),
            asset: None,
        })
        .await?;

    let pkg = ctx
        .data
        .find_or_create_package(&FindOrCreatePackageInput {
            name: rock.to_string(),
            namespace: None,
        })
        .await?;

    let added = add_arch_to_version(
        ctx,
        &PackageHandle::from(&pkg),
        rock,
        version,
        arch,
        filename,
        &stored,
        rockspec_fields.as_ref(),
    )
    .await?;
    let version_id = match added {
        AddArchResult::Ok { version_id } => version_id,
        ref reason => {
            if stored.ref_created {
                ctx.data
                    .release_blob_ref(&ServeBlobRefKey {
                        digest: stored.digest.clone(),
                        kind: LUAROCKS_BLOB_KIND.to_string(),
                        scope: scope.clone(),
                    })
                    .await?;
            }
            let (status, error) = match reason {
                AddArchResult::ArchExists => (StatusCode::CONFLICT, "artifact already exists"),
                _ => (StatusCode::UNPROCESSABLE_ENTITY, "version unavailable"),
            };
            return Ok(LuarocksPublishOutcome::Err { status, error: error.to_string() });
        }
    };

    Ok(LuarocksPublishOutcome::Ok(LuarocksPublishSuccess {
        rock: rock.to_string(),
        version: version.to_string(),
        arch: arch.to_string(),
        filename: filename.to_string(),
        package: PackageHandle::from(&pkg),
        version_row_id: version_id,
    }))
}

/// Publish via the `PUT /<file>` path: render the structured publish outcome to
/// the hootifactory-native response (`201`/`200` with an `{ ok, rock, ... }`
/// body).
pub async fn handle_luarocks_publish(
    parsed: &ParsedArtifactFilename,
    filename: &str,
    bytes: Bytes,
    method: &Method,
    ctx: &RequestCtx,
) -> Result<RegistryResponse, RegistryError> {
    let result = publish_luarocks_artifact(parsed, filename, bytes, ctx).await?;
    let (rock, version, arch) = match &result {
        LuarocksPublishOutcome::Err { status, error } => {
            return Ok(json_status(*status, json!({ "error": error })));
        }
        LuarocksPublishOutcome::Ok(success) => {
            (success.rock.clone(), success.version.clone(), success.arch.clone())
        }
    };
    let status = if *method == Method::POST { StatusCode::OK } else { StatusCode::CREATED };
    Ok(json_status(
        status,
        json!({ "ok": true, "rock": rock, "version": version, "arch": arch, "filename": filename }),
    ))
}

/// `descriptiveMeta`: the rockspec-supplied descriptive fields, or empty.
fn descriptive_meta(
    fields: Option<&ParsedRockspec>,
) -> (Option<String>, Option<String>, Option<String>, Option<Vec<String>>) {
    match fields {
        None => (None, None, None, None),
        Some(fields) => (
            fields.summary.clone(),
            fields.homepage.clone(),
            fields.license.clone(),
            if fields.dependencies.is_empty() { None } else { Some(fields.dependencies.clone()) },
        ),
    }
}

#[allow(clippy::too_many_arguments)]
#[expect(
    clippy::too_many_lines,
    reason = "linear metadata update keeps archive and version ordering auditable"
)]
async fn add_arch_to_version(
    ctx: &RequestCtx,
    package: &PackageHandle,
    rock: &str,
    version: &str,
    arch: &str,
    filename: &str,
    stored: &registry::StoredBlob,
    rockspec_fields: Option<&ParsedRockspec>,
) -> Result<AddArchResult, RegistryError> {
    let blob_entry = LuarocksBlobRef {
        digest: stored.digest.clone(),
        filename: filename.to_string(),
        size_bytes: stored.size,
    };
    let (summary, homepage, license, dependencies) = descriptive_meta(rockspec_fields);
    let base_meta = LuarocksVersionMeta {
        rock: rock.to_string(),
        version: version.to_string(),
        summary,
        homepage,
        license,
        dependencies,
        blobs: BTreeMap::from([(arch.to_string(), blob_entry.clone())]),
    };

    let created = ctx
        .data
        .create_package_version(VersionWriteInput {
            package: package.clone(),
            version: version.to_string(),
            metadata: serde_json::to_value(&base_meta).unwrap_or(Value::Null),
            size_bytes: version_size_bytes(&base_meta),
        })
        .await?;
    let Some(version_id) = created else {
        // Version already present: merge in the new arch (or reject a
        // duplicate arch) under the row lock.
        let rock_owned = rock.to_string();
        let version_owned = version.to_string();
        let arch_owned = arch.to_string();
        let base_meta = base_meta.clone();
        let rockspec_fields = rockspec_fields.cloned();
        let blob_entry = blob_entry.clone();
        let result = ctx
            .data
            .patch_package_version(
                package,
                version,
                Box::new(move |row: Option<&PatchVersionRow>| {
                    let Some(row) = row else {
                        return PatchDecision {
                            update: None,
                            result: json!({ "ok": false, "reason": "version_gone" }),
                        };
                    };
                    if row.id.is_empty() || row.deleted_at.is_some() {
                        return PatchDecision {
                            update: None,
                            result: json!({ "ok": false, "reason": "version_gone" }),
                        };
                    }
                    let existing = parse_luarocks_version_meta(&row.metadata)
                        .unwrap_or_else(|| base_meta.clone());
                    if existing.blobs.contains_key(&arch_owned) {
                        return PatchDecision {
                            update: None,
                            result: json!({ "ok": false, "reason": "arch_exists" }),
                        };
                    }
                    // A later rockspec upload refreshes the descriptive fields;
                    // otherwise keep whatever was already recorded.
                    let (summary, homepage, license, dependencies) = match &rockspec_fields {
                        Some(fields) => descriptive_meta(Some(fields)),
                        None => (
                            existing.summary.clone(),
                            existing.homepage.clone(),
                            existing.license.clone(),
                            existing.dependencies.clone(),
                        ),
                    };
                    let mut merged = LuarocksVersionMeta {
                        rock: rock_owned.clone(),
                        version: version_owned.clone(),
                        summary,
                        homepage,
                        license,
                        dependencies,
                        blobs: existing.blobs.clone(),
                    };
                    merged.blobs.insert(arch_owned.clone(), blob_entry);
                    PatchDecision {
                        update: Some(PatchUpdate {
                            metadata: serde_json::to_value(&merged).unwrap_or(Value::Null),
                            size_bytes: Some(version_size_bytes(&merged)),
                        }),
                        result: json!({ "ok": true, "versionId": row.id }),
                    }
                }),
            )
            .await?;
        let ok = result.get("ok").and_then(Value::as_bool).unwrap_or(false);
        if !ok {
            return Ok(match result.get("reason").and_then(Value::as_str) {
                Some("arch_exists") => AddArchResult::ArchExists,
                _ => AddArchResult::VersionGone,
            });
        }
        let version_id =
            result.get("versionId").and_then(Value::as_str).unwrap_or_default().to_string();
        upsert_arch_asset(ctx, package, rock, version, arch, filename, stored, &version_id).await?;
        return Ok(AddArchResult::Ok { version_id });
    };

    upsert_arch_asset(ctx, package, rock, version, arch, filename, stored, &version_id).await?;
    Ok(AddArchResult::Ok { version_id })
}

#[allow(clippy::too_many_arguments)]
async fn upsert_arch_asset(
    ctx: &RequestCtx,
    package: &PackageHandle,
    rock: &str,
    version: &str,
    arch: &str,
    filename: &str,
    stored: &registry::StoredBlob,
    version_id: &str,
) -> Result<(), RegistryError> {
    let scope = luarocks_blob_scope(rock, version, filename);
    ctx.data
        .upsert_asset(AssetUpsertInput {
            digest: stored.digest.clone(),
            role: LUAROCKS_BLOB_KIND.to_string(),
            package: Some(package.clone()),
            package_version_id: Some(version_id.to_string()),
            scope: Some(scope),
            path: Some(filename.to_string()),
            media_type: Some(ROCK_CONTENT_TYPE.to_string()),
            size_bytes: Some(stored.size),
            metadata: Some(json!({
                "rock": rock,
                "version": version,
                "arch": arch,
            })),
            scan: Some(ScanTag {
                name: Some(rock.to_string()),
                version: Some(version.to_string()),
                media_type: Some(ROCK_CONTENT_TYPE.to_string()),
            }),
        })
        .await
}

// ---------------------------------------------------------------------------
// Adapter (port of luarocks-adapter.ts)
// ---------------------------------------------------------------------------

/// The LuaRocks registry plugin (`LuarocksAdapter` / `luarocksRegistryPlugin`).
#[derive(Debug, Default)]
pub struct LuarocksAdapter {
    /// Bridges the `version.id` from `/upload` to the `/upload_rock/:id` step.
    upload_api_versions: UploadApiVersionRegistry,
}

fn not_found() -> RegistryResponse {
    registry_error_response_for_kind(
        ErrorResponseKind::SingleError,
        ErrorEnvelope::new(StatusCode::NOT_FOUND, "Not Found"),
    )
}

fn json_status(status: StatusCode, body: Value) -> RegistryResponse {
    let text = serde_json::to_string(&body).unwrap_or_else(|_| "null".to_string());
    let mut res = http::Response::new(axum::body::Body::from(text));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/json"));
    res
}

fn param_error(code: RegistryErrorCode, message: &str) -> RegistryError {
    RegistryError {
        status: StatusCode::BAD_REQUEST,
        code,
        message: message.to_string(),
        detail: None,
    }
}

/// `referencedDigests`: CAS blob digests a stored version's metadata points at.
fn referenced_digests(metadata: &Value) -> Vec<String> {
    parse_luarocks_version_meta(metadata)
        .map(|meta| meta.blobs.values().map(|blob| blob.digest.clone()).collect())
        .unwrap_or_default()
}

impl LuarocksAdapter {
    /// `GET /manifest` — the Lua-table manifest regenerated from live versions.
    async fn manifest(
        &self,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let names = ctx.data.list_package_names(&ctx.repo.id, None, None, 0).await?;
        let mut sorted: Vec<String> = names.into_iter().map(|n| n.name).collect();
        sorted.sort_by(|a, b| compare(a, b));
        let mut entries: Vec<ManifestVersionEntry> = Vec::new();
        // Deterministic ordering keeps the manifest body (and its ETag) stable.
        for name in sorted {
            let Some(pkg) =
                ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &name).await?
            else {
                continue;
            };
            let rows = ctx
                .data
                .list_live_versions(
                    &PackageHandle::from(&pkg),
                    ListVersionsOpts { order_created_desc: false, limit: None },
                )
                .await?;
            for row in &rows {
                let Some(meta) = parse_luarocks_version_meta(&row.metadata) else {
                    continue;
                };
                if let Some(entry) = version_entry_from_meta(&meta) {
                    entries.push(entry);
                }
            }
        }
        Ok(text_response_with_etag(
            req.headers(),
            &build_luarocks_manifest(&entries),
            &[("content-type", MANIFEST_CONTENT_TYPE)],
        ))
    }

    /// `GET /<rock>-<version>.rockspec | <rock>-<version>.<arch>.rock` — serve
    /// a blob.
    async fn download(
        &self,
        filename: &str,
        ctx: RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let Some(parsed) = parse_artifact_filename(filename) else {
            return Ok(not_found());
        };
        let rock = parsed.rock();
        let version = parsed.version();
        if !valid_rock_name_param(rock) {
            return Err(param_error(
                RegistryErrorCode::NameInvalid,
                "invalid LuaRocks module name",
            ));
        }
        if !valid_rock_version_param(version) {
            return Err(param_error(
                RegistryErrorCode::ManifestInvalid,
                "invalid LuaRocks version",
            ));
        }
        let arch = match &parsed {
            ParsedArtifactFilename::Rockspec { .. } => ROCKSPEC_ARCH,
            ParsedArtifactFilename::Rock { arch, .. } => arch.as_str(),
        };

        let Some(pkg) = ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, rock).await?
        else {
            return Ok(not_found());
        };
        let row = ctx.data.find_live_version(&PackageHandle::from(&pkg), version).await?;
        let meta = row.as_ref().and_then(|row| parse_luarocks_version_meta(&row.metadata));
        // The requested filename must match the canonical artifact this arch
        // stored.
        let blob = meta
            .as_ref()
            .and_then(|meta| meta.blobs.get(arch))
            .filter(|blob| blob.filename == filename);
        let Some(blob) = blob else {
            return Ok(not_found());
        };

        serve_registry_blob(
            &ctx,
            ServeRegistryBlobOptions {
                digest: blob.digest.clone(),
                kind: LUAROCKS_BLOB_KIND.to_string(),
                scope: luarocks_blob_scope(rock, version, filename),
                content_type: ROCK_CONTENT_TYPE.to_string(),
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

    /// `PUT /<file>` — publish a `.rock`/`.rockspec` blob.
    async fn publish(
        &self,
        filename: &str,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let Some(parsed) = parse_artifact_filename(filename) else {
            return Ok(json_status(
                StatusCode::BAD_REQUEST,
                json!({ "error": "unsupported artifact filename" }),
            ));
        };
        let method = req.method().clone();
        let bytes =
            match axum::body::to_bytes(req.into_body(), (ctx.limits.max_upload_bytes + 1) as usize)
                .await
            {
                Ok(bytes) => bytes,
                Err(_) => {
                    return Ok(json_status(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        json!({ "error": "artifact too large" }),
                    ));
                }
            };
        handle_luarocks_publish(&parsed, filename, bytes, &method, &ctx).await
    }

    /// `GET /api/1/:key/check_rockspec?package=&version=` — the first call the
    /// real `luarocks upload` client makes. It reads `module` (truthy => the
    /// module already exists) and `version` (truthy => this exact revision is
    /// already published, which blocks a re-upload without `--force`). We
    /// report both from the live index so the client can decide whether to
    /// proceed.
    async fn api_check_rockspec(
        &self,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let query = req.uri().query().unwrap_or_default();
        let pkg = query_param(query, "package").unwrap_or_default();
        let version = query_param(query, "version").unwrap_or_default();
        if pkg.is_empty()
            || version.is_empty()
            || !is_valid_rock_name(&pkg)
            || !is_valid_rock_version(&version)
        {
            return Ok(json_status(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({ "errors": ["invalid package or version"] }),
            ));
        }
        let module_exists = self.version_exists(&ctx, &pkg, None).await?;
        let revision_exists = self.version_exists(&ctx, &pkg, Some(&version)).await?;
        // `module`/`version` are truthy when present (the client only tests
        // truthiness via `not res.module` / `res.version`); `false` signals
        // "free to upload".
        Ok(json_status(
            StatusCode::OK,
            json!({
                "module": if module_exists { Value::from(pkg.as_str()) } else { Value::Bool(false) },
                "version": if revision_exists { json!({ "version": version }) } else { Value::Bool(false) },
            }),
        ))
    }

    /// `POST /api/1/:key/upload` — the LuaRocks.org-compatible rockspec upload.
    /// The `.rockspec` arrives as the `rockspec_file` multipart part; we derive
    /// the canonical filename from its parsed package/version. The response is
    /// shaped for the real client, which reads `version.id` (an integer it
    /// formats into the follow-up `upload_rock/<id>` path), `is_new`,
    /// `manifests`, and `module_url`.
    async fn api_upload(
        &self,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let content_type = content_type_of(&req);
        if !content_type.to_ascii_lowercase().starts_with("multipart/form-data") {
            return Ok(json_status(
                StatusCode::BAD_REQUEST,
                json!({ "error": "expected multipart/form-data body" }),
            ));
        }
        let Some(file) = self.multipart_named_part(req, &ctx, "rockspec_file").await else {
            return Ok(json_status(
                StatusCode::BAD_REQUEST,
                json!({ "error": "missing 'rockspec_file' part" }),
            ));
        };
        let fields = parse_rockspec(&String::from_utf8_lossy(&file.data));
        let Some(fields) = fields else {
            return Ok(json_status(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({ "error": "malformed rockspec" }),
            ));
        };
        let filename = format!("{}-{}.rockspec", fields.package, fields.version);
        let Some(parsed) = parse_artifact_filename(&filename) else {
            return Ok(json_status(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({ "error": "unsupported rockspec name" }),
            ));
        };

        // Whether the module already existed determines the client's `is_new`
        // notice; capture it before the publish creates the package.
        let is_new = !self.version_exists(&ctx, &fields.package, None).await?;
        let result =
            publish_luarocks_artifact(&parsed, &filename, Bytes::from(file.data), &ctx).await?;
        match result {
            LuarocksPublishOutcome::Err { status, error } => {
                Ok(json_status(status, json!({ "error": error })))
            }
            LuarocksPublishOutcome::Ok(success) => {
                Ok(json_status(StatusCode::OK, self.upload_response_body(&success, is_new, &ctx)))
            }
        }
    }

    /// `POST /api/1/:key/upload_rock/:versionId` — attach the packed `.rock`
    /// (multipart `rock_file`) to the version the preceding `/upload`
    /// returned. We resolve `:versionId` back to its rock+version via the id
    /// returned by `/upload`, then store the rock as that version's binary
    /// arch.
    async fn api_upload_rock(
        &self,
        version_id_param: &str,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let Some(numeric_id) = parse_positive_integer(version_id_param) else {
            return Ok(not_found());
        };
        let Some(r#ref) = self.upload_api_versions.resolve(numeric_id) else {
            return Ok(not_found());
        };

        let content_type = content_type_of(&req);
        if !content_type.to_ascii_lowercase().starts_with("multipart/form-data") {
            return Ok(json_status(
                StatusCode::BAD_REQUEST,
                json!({ "error": "expected multipart/form-data body" }),
            ));
        }
        let Some(file) = self.multipart_named_part(req, &ctx, "rock_file").await else {
            return Ok(json_status(
                StatusCode::BAD_REQUEST,
                json!({ "error": "missing 'rock_file' part" }),
            ));
        };
        // The packed source rock the client uploads after the rockspec is the
        // `src` arch; record it under that arch's canonical filename.
        let filename = artifact_filename(&r#ref.rock, &r#ref.version, "src");
        let Some(parsed) = parse_artifact_filename(&filename) else {
            return Ok(json_status(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({ "error": "unsupported rock name" }),
            ));
        };

        let result =
            publish_luarocks_artifact(&parsed, &filename, Bytes::from(file.data), &ctx).await?;
        match result {
            LuarocksPublishOutcome::Err { status, error } => {
                Ok(json_status(status, json!({ "error": error })))
            }
            LuarocksPublishOutcome::Ok(success) => {
                Ok(json_status(StatusCode::OK, self.upload_response_body(&success, false, &ctx)))
            }
        }
    }

    /// Read the request body and extract the named multipart part. A malformed
    /// body (bad content type, missing boundary, unreadable body) degrades to
    /// `None`, matching TS `req.formData().catch(() => null)` → "malformed
    /// multipart body".
    async fn multipart_named_part(
        &self,
        req: RegistryRequest,
        ctx: &RequestCtx,
        name: &str,
    ) -> Option<MultipartPart> {
        let content_type = content_type_of(&req);
        let boundary = multipart_boundary(&content_type)?;
        let body =
            axum::body::to_bytes(req.into_body(), (ctx.limits.max_upload_bytes + 1) as usize)
                .await
                .ok()?;
        parse_multipart_parts(&boundary, &body)
            .into_iter()
            .find(|part| part.name.as_deref() == Some(name))
    }

    /// Render a publish outcome into the LuaRocks.org upload-API response body.
    /// The integer `version.id` doubles as the handle the client formats into
    /// the `upload_rock/<id>` path, so we remember its rock+version for that
    /// follow-up.
    fn upload_response_body(
        &self,
        success: &LuarocksPublishSuccess,
        is_new: bool,
        ctx: &RequestCtx,
    ) -> Value {
        let id = upload_api_version_id(&success.version_row_id);
        self.upload_api_versions.remember(
            id,
            UploadApiVersionRef { rock: success.rock.clone(), version: success.version.clone() },
        );
        let module_url = format!("{}/{}", ctx.repo.mount_path, success.rock);
        json!({
            "ok": true,
            "is_new": is_new,
            "module": success.rock,
            "module_url": module_url,
            "manifests": [],
            "version": { "id": id, "version": success.version },
        })
    }

    /// Whether a rock (optionally a specific version) has a live published
    /// record.
    async fn version_exists(
        &self,
        ctx: &RequestCtx,
        rock: &str,
        version: Option<&str>,
    ) -> Result<bool, RegistryError> {
        let Some(pkg) = ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, rock).await?
        else {
            return Ok(false);
        };
        let handle = PackageHandle::from(&pkg);
        match version {
            None => {
                let live = ctx
                    .data
                    .list_live_versions(
                        &handle,
                        ListVersionsOpts { order_created_desc: false, limit: None },
                    )
                    .await?;
                Ok(live.iter().any(|row| parse_luarocks_version_meta(&row.metadata).is_some()))
            }
            Some(version) => {
                let row = ctx.data.find_live_version(&handle, version).await?;
                Ok(row
                    .as_ref()
                    .and_then(|row| parse_luarocks_version_meta(&row.metadata))
                    .is_some())
            }
        }
    }
}

/// `content-type` header as a string (empty when absent).
fn content_type_of(req: &RegistryRequest) -> String {
    req.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

/// `Number(value) && Number.isInteger(value) && value > 0` for a path param.
fn parse_positive_integer(raw: &str) -> Option<u32> {
    let value: f64 = raw.parse().ok()?;
    if !value.is_finite() || value.fract() != 0.0 || value <= 0.0 || value > f64::from(u32::MAX) {
        return None;
    }
    Some(value as u32)
}

/// First value of a query parameter (`URLSearchParams.get`), percent-decoded.
fn query_param(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        let (key, value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        if safe_decode(key) == name {
            return Some(safe_decode_value(value));
        }
    }
    None
}

/// Percent-decode a query value, restoring `+` as space (form encoding).
fn safe_decode_value(value: &str) -> String {
    safe_decode(&value.replace('+', " "))
}

#[async_trait::async_trait]
impl RegistryPlugin for LuarocksAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
            id: "luarocks",
            display_name: "LuaRocks",
            mount_segment: "luarocks",
            aliases: &[],
            // Only `virtualizable` is honest: there is no `proxyIngest` or
            // upstream mirroring implementation for LuaRocks.
            capabilities: Capabilities {
                content_addressable: false,
                resumable_uploads: false,
                proxyable: false,
                virtualizable: true,
            },
            accepts_registry_bearer_token: false,
            api_key_headers: &[],
            error_response_kind: ErrorResponseKind::SingleError,
            compressible_content_types: &[MANIFEST_CONTENT_TYPE],
        };
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        use http::Method;
        vec![
            // Literal manifest routes precede the `:filename` catch-all so
            // they win.
            RouteEntry::new(Method::GET, "/manifest", "manifest"),
            RouteEntry::new(Method::GET, "/manifest-5.1", "manifest"),
            RouteEntry::new(Method::GET, "/manifest-5.2", "manifest"),
            RouteEntry::new(Method::GET, "/manifest-5.3", "manifest"),
            RouteEntry::new(Method::GET, "/manifest-5.4", "manifest"),
            // LuaRocks upload API (`luarocks upload --api-key=<key>`). The
            // literal `/api/1/...` routes precede the `:filename` catch-all so
            // they win.
            RouteEntry::new(Method::GET, "/api/1/:apikey/check_rockspec", "apiCheckRockspec"),
            RouteEntry::new(Method::POST, "/api/1/:apikey/upload", "apiUpload"),
            RouteEntry::new(Method::POST, "/api/1/:apikey/upload_rock/:versionId", "apiUploadRock"),
            RouteEntry::new(Method::GET, "/:filename", "download"),
            RouteEntry::new(Method::PUT, "/:filename", "publish"),
        ]
    }

    fn required_permission(
        &self,
        method: &Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // Direct resolution of the TS `byParams([packageRule({ param:
        // "filename", normalize: (filename) => parseArtifactFilename(filename)
        //   ?.rock ?? null })])` chain: the artifact rule wins when the
        // filename param splits to a valid package name, else the bare
        // read/write permission. Action always derives from the method.
        if let Some(filename) = m.param("filename")
            && let Some(rock) =
                parse_artifact_filename(filename).map(|parsed| parsed.rock().to_string())
            && !rock.is_empty()
        {
            let action = read_write_permission(method).action;
            return Ok(package_permission(action, &rock, None));
        }
        Ok(read_write_permission(method))
    }

    async fn handle(
        &self,
        m: RouteMatch,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let result: Result<RegistryResponse, RegistryError> = match m.entry.handler_id {
            "manifest" => self.manifest(req, ctx).await,
            "apiCheckRockspec" => self.api_check_rockspec(req, ctx).await,
            "apiUpload" => self.api_upload(req, ctx).await,
            "apiUploadRock" => {
                let version_id = m.param("versionId").map(str::to_string).unwrap_or_default();
                self.api_upload_rock(&version_id, req, ctx).await
            }
            "download" => {
                let filename = m.param("filename").map(str::to_string).unwrap_or_default();
                self.download(&filename, ctx).await
            }
            "publish" => {
                let filename = m.param("filename").map(str::to_string).unwrap_or_default();
                self.publish(&filename, req, ctx).await
            }
            _other => Ok(not_found()),
        };
        result.unwrap_or_else(|err| {
            registry_error_to_module_response(ErrorResponseKind::SingleError, &err)
        })
    }

    fn auth_challenge(&self, _perm: &Permission, _ctx: &RequestCtx) -> Option<AuthChallenge> {
        // TS `.basicAuth()`: plain Basic challenge on 401/403.
        Some(basic_auth_challenge())
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            default_osv_ecosystem: None,
            dependency_graph: None,
            referenced_digests: Some(Arc::new(|metadata: &Value| referenced_digests(metadata))),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn entry(
        rock: &str,
        version: &str,
        archs: &[&str],
        dependencies: &[&str],
    ) -> ManifestVersionEntry {
        ManifestVersionEntry {
            rock: rock.to_string(),
            version: version.to_string(),
            archs: archs.iter().map(|arch| arch.to_string()).collect(),
            dependencies: dependencies.iter().map(|dep| dep.to_string()).collect(),
        }
    }

    const ROCKSPEC: &str = "package = \"LPeg\"
version = \"1.0.0-1\"
source = {
   url = \"https://example.test/lpeg-1.0.0.tar.gz\",
}
description = {
   summary = \"Parsing Expression Grammars For Lua\",
   homepage = \"https://example.test/lpeg.html\",
   license = \"MIT/X11\"
}
dependencies = {
   \"lua >= 5.1\",
   \"luafilesystem >= 1.6\"
}
build = { type = \"builtin\" }
";

    // ---- validation (luarocks-validation.test.ts) ---------------------------

    #[test]
    fn accepts_rock_names_with_the_documented_character_set() {
        assert!(is_valid_rock_name("luasocket"));
        assert!(is_valid_rock_name("lua-cjson"));
        assert!(is_valid_rock_name("my.rock_1"));
        assert!(!is_valid_rock_name("bad/name"));
        assert!(!is_valid_rock_name("../escape"));
        assert!(!is_valid_rock_name(""));
    }

    #[test]
    fn accepts_dotted_versions_with_an_optional_numeric_revision() {
        assert!(is_valid_rock_version("1.0.0-1"));
        assert!(is_valid_rock_version("2.1-3"));
        assert!(is_valid_rock_version("scm-1"));
        assert!(is_valid_rock_version("1.0.0"));
        assert!(!is_valid_rock_version("1.0-"));
        assert!(!is_valid_rock_version("1.0-x"));
        assert!(!is_valid_rock_version("1/0"));
    }

    #[test]
    fn accepts_arch_tags_and_rejects_pathy_ones() {
        assert!(is_valid_rock_arch("src"));
        assert!(is_valid_rock_arch("all"));
        assert!(is_valid_rock_arch("linux-x86_64"));
        assert!(is_valid_rock_arch("macosx-arm64"));
        assert!(!is_valid_rock_arch("Linux-X86"));
        assert!(!is_valid_rock_arch("a/b"));
    }

    #[test]
    fn rejects_an_over_long_arch_tag_mirroring_the_schema_max() {
        assert!(is_valid_rock_arch(&"a".repeat(64)));
        assert!(!is_valid_rock_arch(&"a".repeat(65)));
        // The over-long arch also fails the filename parse path.
        assert_eq!(parse_artifact_filename(&format!("demo-1.0.0-1.{}.rock", "a".repeat(65))), None);
    }

    #[test]
    fn parses_a_rockspec_filename() {
        assert_eq!(
            parse_artifact_filename("luasocket-3.1.0-1.rockspec"),
            Some(ParsedArtifactFilename::Rockspec {
                rock: "luasocket".to_string(),
                version: "3.1.0-1".to_string(),
            })
        );
    }

    #[test]
    fn parses_a_rock_filename_with_an_arch() {
        assert_eq!(
            parse_artifact_filename("luasocket-3.1.0-1.linux-x86_64.rock"),
            Some(ParsedArtifactFilename::Rock {
                rock: "luasocket".to_string(),
                version: "3.1.0-1".to_string(),
                arch: "linux-x86_64".to_string(),
            })
        );
    }

    #[test]
    fn handles_rock_names_containing_dashes() {
        assert_eq!(
            parse_artifact_filename("lua-cjson-2.1.0-1.src.rock"),
            Some(ParsedArtifactFilename::Rock {
                rock: "lua-cjson".to_string(),
                version: "2.1.0-1".to_string(),
                arch: "src".to_string(),
            })
        );
        assert_eq!(
            parse_artifact_filename("lua-cjson-2.1.0-1.rockspec"),
            Some(ParsedArtifactFilename::Rockspec {
                rock: "lua-cjson".to_string(),
                version: "2.1.0-1".to_string(),
            })
        );
    }

    #[test]
    fn parses_non_numeric_versions_such_as_scm_1() {
        assert_eq!(
            parse_artifact_filename("lpeg-scm-1.rockspec"),
            Some(ParsedArtifactFilename::Rockspec {
                rock: "lpeg".to_string(),
                version: "scm-1".to_string(),
            })
        );
        assert_eq!(
            parse_artifact_filename("lua-cjson-scm-1.src.rock"),
            Some(ParsedArtifactFilename::Rock {
                rock: "lua-cjson".to_string(),
                version: "scm-1".to_string(),
                arch: "src".to_string(),
            })
        );
    }

    #[test]
    fn rejects_traversal_and_unknown_suffixes() {
        assert_eq!(parse_artifact_filename("sub/x-1.0-1.rockspec"), None);
        assert_eq!(parse_artifact_filename("..\\x-1.0-1.rock"), None);
        assert_eq!(parse_artifact_filename("x-1.0-1.tar.gz"), None);
        assert_eq!(parse_artifact_filename("noversion.rockspec"), None);
    }

    #[test]
    fn artifact_filename_round_trips_arch_back_to_a_name() {
        assert_eq!(
            artifact_filename("luasocket", "3.1.0-1", ROCKSPEC_ARCH),
            "luasocket-3.1.0-1.rockspec"
        );
        assert_eq!(
            artifact_filename("luasocket", "3.1.0-1", "linux-x86_64"),
            "luasocket-3.1.0-1.linux-x86_64.rock"
        );
    }

    #[test]
    fn extracts_package_version_dependencies_and_descriptive_fields() {
        let parsed = parse_rockspec(ROCKSPEC).expect("parses");
        assert_eq!(parsed.package, "LPeg");
        assert_eq!(parsed.version, "1.0.0-1");
        assert_eq!(
            parsed.dependencies,
            vec!["lua >= 5.1".to_string(), "luafilesystem >= 1.6".to_string()]
        );
        assert_eq!(parsed.summary.as_deref(), Some("Parsing Expression Grammars For Lua"));
        assert_eq!(parsed.homepage.as_deref(), Some("https://example.test/lpeg.html"));
        assert_eq!(parsed.license.as_deref(), Some("MIT/X11"));
    }

    #[test]
    fn does_not_pick_up_the_source_url_as_a_top_level_homepage() {
        let parsed = parse_rockspec(ROCKSPEC).expect("parses");
        assert_eq!(parsed.homepage.as_deref(), Some("https://example.test/lpeg.html"));
    }

    #[test]
    fn accepts_a_rockspec_with_no_dependencies_table() {
        let parsed = parse_rockspec("package = \"x\"\nversion = \"1.0-1\"\n").expect("parses");
        assert!(parsed.dependencies.is_empty());
    }

    #[test]
    fn rejects_a_rockspec_missing_package_or_version() {
        assert_eq!(parse_rockspec("version = \"1.0-1\""), None);
        assert_eq!(parse_rockspec("package = \"x\""), None);
        assert_eq!(parse_rockspec("not a rockspec"), None);
    }

    #[test]
    fn rejects_a_rockspec_whose_package_or_version_is_malformed() {
        assert_eq!(parse_rockspec("package = \"bad/name\"\nversion = \"1.0-1\""), None);
        assert_eq!(parse_rockspec("package = \"x\"\nversion = \"1 0\""), None);
    }

    #[test]
    fn parses_well_formed_metadata_and_computes_version_size() {
        let meta = LuarocksVersionMeta {
            rock: "demo".to_string(),
            version: "1.0.0-1".to_string(),
            summary: Some("demo".to_string()),
            homepage: None,
            license: None,
            dependencies: Some(vec!["lua >= 5.1".to_string()]),
            blobs: BTreeMap::from([
                (
                    "rockspec".to_string(),
                    LuarocksBlobRef {
                        digest: DIGEST.to_string(),
                        filename: "demo-1.0.0-1.rockspec".to_string(),
                        size_bytes: 10,
                    },
                ),
                (
                    "src".to_string(),
                    LuarocksBlobRef {
                        digest: DIGEST.to_string(),
                        filename: "demo-1.0.0-1.src.rock".to_string(),
                        size_bytes: 30,
                    },
                ),
            ]),
        };
        assert_eq!(version_size_bytes(&meta), 40);
    }

    #[test]
    fn rejects_malformed_metadata() {
        assert_eq!(parse_luarocks_version_meta(&Value::Null), None);
        assert_eq!(parse_luarocks_version_meta(&json!({ "rock": "demo" })), None);
        assert_eq!(
            parse_luarocks_version_meta(&json!({
                "rock": "demo",
                "version": "1.0.0-1",
                "blobs": { "src": { "digest": "nope", "filename": "x", "sizeBytes": 1 } },
            })),
            None
        );
        // Well-formed camelCase metadata parses (serde rename check).
        assert!(parse_luarocks_version_meta(&json!({
            "rock": "demo",
            "version": "1.0.0-1",
            "blobs": { "rockspec": { "digest": DIGEST, "filename": "demo-1.0.0-1.rockspec", "sizeBytes": 5 } },
        }))
        .is_some());
    }

    // ---- manifest serializer (luarocks-validation.test.ts) ------------------

    #[test]
    fn quotes_lua_strings_escaping_control_characters() {
        assert_eq!(quote_lua_string("simple"), "\"simple\"");
        assert_eq!(quote_lua_string("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(quote_lua_string("line\nbreak\t"), "\"line\\nbreak\\t\"");
        // Control chars use fixed-width 3-digit escapes so a following digit
        // stays a separate character (`\001` + `2`, never the ambiguous `\12`).
        assert_eq!(quote_lua_string("\u{1}"), "\"\\001\"");
        assert_eq!(quote_lua_string("\u{1}2"), "\"\\0012\"");
    }

    #[test]
    fn builds_a_deterministic_repository_modules_commands_table() {
        let entries = vec![
            entry("demo", "1.0.0-1", &["src", "rockspec"], &["lua >= 5.1"]),
            entry("alpha", "2.0.0-1", &["rockspec"], &[]),
        ];
        let manifest = build_luarocks_manifest(&entries);
        // Three required globals are present.
        assert!(manifest.contains("repository = {"));
        // `modules` and `commands` are empty, matching rock-server manifests.
        assert!(manifest.contains("modules = {}"));
        assert!(manifest.contains("commands = {}"));
        // Alphabetical ordering: alpha before demo.
        let alpha_at = manifest.find("alpha = {").expect("alpha key");
        let demo_at = manifest.find("demo = {").expect("demo key");
        assert!(alpha_at < demo_at);
        // Versions are not valid identifiers, so they are bracket-quoted keys.
        assert!(manifest.contains("[\"1.0.0-1\"]"));
        // Each version maps to a list of `{ arch = ... }` entries, archs sorted.
        assert!(manifest.contains("arch = \"rockspec\""));
        assert!(manifest.contains("arch = \"src\""));
        // Dependencies are emitted for the version that has them.
        assert!(manifest.contains("\"lua >= 5.1\""));

        // Deterministic across calls.
        let mut reversed = entries.clone();
        reversed.reverse();
        assert_eq!(build_luarocks_manifest(&reversed), manifest);
    }

    #[test]
    fn an_empty_registry_yields_empty_tables() {
        assert_eq!(build_luarocks_manifest(&[]), "repository = {}\nmodules = {}\ncommands = {}\n");
    }

    #[test]
    fn a_version_with_several_rock_archs_lists_each_arch_once() {
        let manifest = build_luarocks_manifest(&[entry(
            "demo",
            "1.0.0-1",
            &["src", "linux-x86_64", "rockspec"],
            &[],
        )]);
        assert!(manifest.contains("arch = \"src\""));
        assert!(manifest.contains("arch = \"linux-x86_64\""));
        assert!(manifest.contains("arch = \"rockspec\""));
        // modules is empty (no duplicated `<rock>/<version>` provider lines).
        assert!(manifest.contains("modules = {}"));
        assert!(!manifest.contains("demo/1.0.0-1"));
    }

    #[test]
    fn version_entry_from_meta_drops_versions_with_no_stored_blobs() {
        let meta = LuarocksVersionMeta {
            rock: "demo".to_string(),
            version: "1.0.0-1".to_string(),
            ..LuarocksVersionMeta::default()
        };
        assert_eq!(version_entry_from_meta(&meta), None);
        let with_blob = LuarocksVersionMeta {
            rock: "demo".to_string(),
            version: "1.0.0-1".to_string(),
            dependencies: Some(vec!["lua >= 5.1".to_string()]),
            blobs: BTreeMap::from([(
                "rockspec".to_string(),
                LuarocksBlobRef {
                    digest: DIGEST.to_string(),
                    filename: "demo-1.0.0-1.rockspec".to_string(),
                    size_bytes: 5,
                },
            )]),
            ..LuarocksVersionMeta::default()
        };
        assert_eq!(
            version_entry_from_meta(&with_blob),
            Some(ManifestVersionEntry {
                rock: "demo".to_string(),
                version: "1.0.0-1".to_string(),
                archs: vec!["rockspec".to_string()],
                dependencies: vec!["lua >= 5.1".to_string()],
            })
        );
    }

    // ---- upload api (luarocks-upload-api.test.ts) ---------------------------

    #[test]
    fn derives_a_stable_positive_integer_the_client_can_format() {
        let id = upload_api_version_id("ver_abc123");
        assert_eq!(upload_api_version_id("ver_abc123"), id);
        assert!(id > 0);
        // Distinct row ids generally map to distinct ids.
        assert_ne!(upload_api_version_id("ver_other"), id);
    }

    #[test]
    fn never_yields_the_zero_sentinel_the_client_treats_as_no_id() {
        for seed in ["", "0", "a", "ver_", &"x".repeat(40)] {
            assert!(upload_api_version_id(seed) > 0, "seed {seed:?}");
        }
    }

    #[test]
    fn bridges_an_id_to_its_rock_version_for_the_upload_rock_step() {
        let registry = UploadApiVersionRegistry::default();
        let id = upload_api_version_id("ver_1");
        assert_eq!(registry.resolve(id), None);
        registry.remember(
            id,
            UploadApiVersionRef { rock: "demo".to_string(), version: "1.0.0-1".to_string() },
        );
        assert_eq!(
            registry.resolve(id),
            Some(UploadApiVersionRef { rock: "demo".to_string(), version: "1.0.0-1".to_string() })
        );
    }
}
