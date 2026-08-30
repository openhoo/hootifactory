//! RubyGems repository adapter — port of `packages/registry-rubygems/src`.
//!
//! `.gem` push/yank/unyank plus the compact-index protocol (`/versions`,
//! `/names`, `/info/<gem>`) that modern Bundler/`gem` consume. A `.gem` is an
//! uncompressed POSIX tar whose `metadata.gz` member carries the gemspec; the
//! client transmits no metadata alongside an upload, so name/version come from
//! that YAML projection (no Marshal parsing — parity with TS). Pushes are
//! immutable: re-push answers 409.
//!
//! Capabilities: `virtualizable` (descriptor only; no virtual search is
//! implemented, matching the TS adapter).

use std::collections::HashMap;
use std::future::Future;
use std::io::Read as _;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use flate2::read::GzDecoder;
use http::{Method, StatusCode, header};
use serde_json::{Map, Value, json};

/// Resolver mapping an HTTP method + route match to the required permission
/// (`resolve_action` closure shared by the adapter field and its constructor).
type PermissionResolver = Arc<dyn Fn(&Method, &RouteMatch) -> Permission + Send + Sync>;

use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use registry::{
    ArtifactRuleOptions, AssetWriteInput, Capabilities, DependencyScanInput, DependencyScanResult,
    ErrorResponseKind, ModuleDescriptor, NewPackageRef, PackageHandle, PackageParamOptions,
    PackageRow, PackageRuleOptions, Permission, PublishImmutableVersionBlobInput, RegistryPlugin,
    RegistryRequest, RegistryResponse, RequestCtx, RouteEntry, RouteMatch, ScanProvider, ScanTag,
    ServeRegistryBlobOptions, StoreBlobWithRefInput, VersionDigest, artifact_rule, by_params,
    package_rule, publish_immutable_version_blob_response, registry_error_to_module_response,
    response_with_etag, serve_asset_blob, text_response_with_etag,
};

// ---- rubygems-validation.ts ---------------------------------------------------

const TEXT_PLAIN: &str = "text/plain; charset=utf-8";
/// `VERSIONS_CACHE_TTL_MS`.
const VERSIONS_CACHE_TTL: Duration = Duration::from_secs(5);

fn is_gem_name_char(c: char) -> bool {
    c.is_ascii_uppercase()
        || c.is_ascii_lowercase()
        || c.is_ascii_digit()
        || matches!(c, '.' | '_' | '-')
}

/// Gem names: ASCII alnum with internal dot/underscore/hyphen separators.
pub fn is_valid_gem_name(name: &str) -> bool {
    name.len() <= 100
        && !name.is_empty()
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.chars().all(is_gem_name_char)
}

/// RubyGems versions: numeric segments with optional alphanumeric pre-release
/// tokens.
pub fn is_valid_gem_version(version: &str) -> bool {
    if version.is_empty() || version.len() > 256 {
        return false;
    }
    // `^[0-9]+(\.[0-9A-Za-z]+)*$`: all-digit first segment; later segments
    // are alphanumeric.
    let mut parts = version.split('.');
    let Some(first) = parts.next() else { return false };
    !first.is_empty()
        && first.bytes().all(|b| b.is_ascii_digit())
        && parts.all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// Distribution filename: safe `.gem` basename with no path separators.
pub fn is_valid_gem_filename(filename: &str) -> bool {
    filename.len() <= 512
        && filename.ends_with(".gem")
        && filename.len() > ".gem".len()
        && filename.starts_with(|c: char| c.is_ascii_alphanumeric())
        && filename.chars().all(is_gem_name_char)
        && !filename.contains('/')
        && !filename.contains('\\')
}

/// Native gem platform identifier such as `x86_64-linux`; `ruby` is omitted.
pub fn is_valid_gem_platform(platform: &str) -> bool {
    platform.len() <= 100
        && !platform.is_empty()
        && platform.starts_with(|c: char| c.is_ascii_alphanumeric())
        && platform.chars().all(is_gem_name_char)
}

fn name_invalid_error(field: &str, message: &'static str) -> RegistryError {
    RegistryError::new(StatusCode::BAD_REQUEST, RegistryErrorCode::NameInvalid, message)
        .with_detail(json!({
            "formErrors": [],
            "fieldErrors": {},
            "properties": { field: [{ "code": "custom", "path": [], "message": message }] },
        }))
}

/// `GemNameSchema`.
pub fn parse_gem_name(value: &str) -> Result<String, RegistryError> {
    if value.is_empty() || value.len() > 100 || !is_valid_gem_name(value) {
        return Err(name_invalid_error("gem", "invalid gem name"));
    }
    Ok(value.to_string())
}

/// `GemVersionSchema`.
pub fn parse_gem_version(value: &str) -> Result<String, RegistryError> {
    if value.is_empty() || value.len() > 256 || !is_valid_gem_version(value) {
        return Err(name_invalid_error("version", "invalid gem version"));
    }
    Ok(value.to_string())
}

/// `GemFilenameSchema`.
pub fn parse_gem_filename(value: &str) -> Result<String, RegistryError> {
    if value.is_empty() || value.len() > 512 || !is_valid_gem_filename(value) {
        return Err(name_invalid_error("filename", "invalid gem filename"));
    }
    Ok(value.to_string())
}

// ---- MD5 (RFC 1321) — compact-index info checksums ----------------------------
//
// No md5 crate is in this crate's dependency set, so the algorithm lives here
// (same approach as the ivy/cran adapters).

mod md5 {
    const S: [usize; 64] = [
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

    /// Hex MD5 of `data` (`md5Hex`).
    pub fn hex(data: &[u8]) -> String {
        let mut msg = data.to_vec();
        let bit_len = (data.len() as u64).wrapping_mul(8);
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_le_bytes());

        let mut state: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
        for chunk in msg.chunks_exact(64) {
            let mut m = [0u32; 16];
            for (i, word) in m.iter_mut().enumerate() {
                // invariant: slice is exactly 4 bytes by construction
                #[allow(clippy::expect_used)]
                let word_bytes: [u8; 4] = chunk[i * 4..i * 4 + 4].try_into().expect("aligned word");
                *word = u32::from_le_bytes(word_bytes);
            }
            let [mut a, mut b, mut c, mut d] = state;
            for i in 0..64 {
                let (f, g) = match i / 16 {
                    0 => ((b & c) | (!b & d), i),
                    1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                    2 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | !d), (7 * i) % 16),
                };
                let tmp = d;
                d = c;
                c = b;
                let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
                b = b.wrapping_add(sum.rotate_left(S[i] as u32));
                a = tmp;
            }
            state[0] = state[0].wrapping_add(a);
            state[1] = state[1].wrapping_add(b);
            state[2] = state[2].wrapping_add(c);
            state[3] = state[3].wrapping_add(d);
        }
        // RFC 1321: the digest is the four state words in LITTLE-ENDIAN bytes.
        let mut out = String::with_capacity(32);
        for word in state {
            for byte in word.to_le_bytes() {
                out.push_str(&format!("{byte:02x}"));
            }
        }
        out
    }
}

/// Lowercase hex MD5 of a string body (`md5Hex` in rubygems-compact-index.ts).
pub fn md5_hex(body: &str) -> String {
    md5::hex(body.as_bytes())
}

// ---- rubygems-gem.ts ----------------------------------------------------------

const MAX_GEM_METADATA_BYTES: usize = 2 * 1024 * 1024;

/// `GemDependency`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GemDependency {
    pub name: String,
    /// Version constraints joined with `&` (compact-index syntax).
    pub requirements: String,
}

/// `GemMetadata`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GemMetadata {
    pub name: String,
    pub version: String,
    pub platform: Option<String>,
    pub dependencies: Vec<GemDependency>,
}

/// Return the bytes of the first tar entry named `wanted` (or `./wanted`), or
/// `None`. The SDK matcher strips leading `./`, matching both forms.
pub fn read_tar_entry(tar: &[u8], wanted: &str) -> Option<std::ops::Range<usize>> {
    registry::tar::read_tar_entry(
        tar,
        &registry::tar::TarMemberMatcher::from(wanted),
        registry::tar::TarReadOptions { max_entries: Some(registry::tar::MAX_TAR_ENTRIES) },
    )
    .map(|member| member.data)
}

/// Read and inflate the `metadata.gz` member of a `.gem`
/// (`readGemMetadata`). Returns `None` when absent or undecompressable.
pub fn read_gem_metadata(gem: &[u8]) -> Option<GemMetadata> {
    let range = read_tar_entry(gem, "metadata.gz")?;
    let yaml = gunzip_capped(&gem[range])?;
    parse_gemspec_yaml(&yaml)
}

/// `gunzipSync(bytes, { maxOutputLength })`: inflate at most
/// `MAX_GEM_METADATA_BYTES + 1` bytes; oversize/truncated input → `None`.
fn gunzip_capped(data: &[u8]) -> Option<String> {
    let mut decoder = GzDecoder::new(data).take(MAX_GEM_METADATA_BYTES as u64 + 1);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).ok()?;
    if out.len() > MAX_GEM_METADATA_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn unquote(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('\'') && trimmed.ends_with('\''))
            || (trimmed.starts_with('"') && trimmed.ends_with('"')))
    {
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    trimmed.to_string()
}

fn field_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.strip_prefix(key)?.strip_prefix(':').map(str::trim)
}

/// Lines belonging to a top-level `key:` block (everything until the next
/// top-level key).
fn top_level_section(yaml: &str, key: &str) -> Option<String> {
    let mut in_section = false;
    let mut out: Vec<&str> = Vec::new();
    for line in yaml.split('\n') {
        if !in_section {
            if field_value(line, key).is_some() {
                in_section = true;
            }
            continue;
        }
        if let Some(first) = line.chars().next()
            && first != ' '
            && first != '\t'
            && first != '-'
        {
            break;
        }
        out.push(line);
    }
    in_section.then(|| out.join("\n"))
}

/// Compact-index constraint syntax from the YAML requirement pairs
/// (`parseConstraints`): `- - <op>` lines carry operators, `version:` lines
/// carry versions, joined with `&`, defaulting to `>= 0`.
fn parse_constraints(section: &str) -> String {
    let mut operators: Vec<String> = Vec::new();
    let mut versions: Vec<String> = Vec::new();
    for raw_line in section.split('\n') {
        let trimmed = raw_line.trim();
        if let Some(rest) = trimmed.strip_prefix("- - ") {
            let op = unquote(rest);
            if !op.is_empty() && op.chars().all(|c| matches!(c, '>' | '<' | '=' | '~' | '!')) {
                operators.push(op);
            }
            continue;
        }
        if let Some(value) = field_value(trimmed, "version") {
            versions.push(unquote(value));
        }
    }
    if operators.is_empty() {
        return ">= 0".to_string();
    }
    operators
        .iter()
        .enumerate()
        .map(|(i, op)| format!("{op} {}", versions.get(i).map(String::as_str).unwrap_or("0")))
        .collect::<Vec<_>>()
        .join("&")
}

fn chunk_field(chunk: &str, key: &str) -> Option<String> {
    chunk.split('\n').find_map(|line| field_value(line.trim(), key)).map(str::to_string)
}

/// Dependencies from the top-level `dependencies:` block (`parseDependencies`);
/// only `runtime` `Gem::Dependency` chunks contribute.
fn parse_dependencies(yaml: &str) -> Vec<GemDependency> {
    let Some(body) = top_level_section(yaml, "dependencies") else { return Vec::new() };
    let mut deps: Vec<GemDependency> = Vec::new();
    // Split before each list item (`\n(?=- )` lookahead).
    let mut starts: Vec<usize> = Vec::new();
    let bytes = body.as_bytes();
    for (i, window) in bytes.windows(2).enumerate() {
        if window == b"\n-" {
            starts.push(i + 1);
        }
    }
    if body.starts_with('-') {
        starts.insert(0, 0);
    }
    for (idx, start) in starts.iter().enumerate() {
        let end = starts.get(idx + 1).copied().unwrap_or(body.len());
        let chunk = &body[*start..end];
        if !chunk.contains("Gem::Dependency") {
            continue;
        }
        let Some(name) = chunk_field(chunk, "name") else { continue };
        let dep_type = chunk_field(chunk, "type")
            .map(|t| t.trim_start_matches(':').to_string())
            .unwrap_or_else(|| "runtime".to_string());
        if dep_type != "runtime" {
            continue;
        }
        // The `requirement:` block precedes `type:`; `version_requirements:`
        // follows it.
        let mut req_lines: Vec<&str> = Vec::new();
        for line in chunk.split('\n') {
            if field_value(line.trim(), "type").is_some() {
                break;
            }
            req_lines.push(line);
        }
        let req_section = req_lines.join("\n");
        deps.push(GemDependency {
            name: unquote(&name),
            requirements: parse_constraints(&req_section),
        });
    }
    deps
}

/// Parse the gemspec YAML projection (`parseGemspecYaml`) — strictly the
/// line-oriented subset Psych emits for `Gem::Specification#to_yaml`.
pub fn parse_gemspec_yaml(yaml: &str) -> Option<GemMetadata> {
    let mut name = String::new();
    let mut version = String::new();
    let mut platform = String::new();
    let mut saw_top_level_version = false;
    for line in yaml.split('\n') {
        if line.is_empty() {
            continue;
        }
        let first = line.chars().next().unwrap_or(' ');
        let top_level = first != ' ' && first != '\t' && first != '-';
        if top_level {
            saw_top_level_version = field_value(line, "version").is_some();
            if let Some(value) = field_value(line, "name") {
                name = unquote(value);
            }
            if let Some(value) = field_value(line, "platform") {
                platform = unquote(value);
            }
            continue;
        }
        if saw_top_level_version && let Some(value) = field_value(line.trim(), "version") {
            version = unquote(value);
            saw_top_level_version = false;
        }
    }
    if name.is_empty() || version.is_empty() {
        return None;
    }
    Some(GemMetadata {
        name,
        version,
        platform: (!platform.is_empty() && platform != "ruby").then_some(platform),
        dependencies: parse_dependencies(yaml),
    })
}

// ---- rubygems-compact-index.ts -------------------------------------------------

/// One `/info/<gem>` version entry reconstructed from stored metadata
/// (`GemVersionEntry`).
#[derive(Clone, Debug, PartialEq)]
pub struct GemVersionEntry {
    pub version: String,
    pub platform: Option<String>,
    pub deps: Vec<GemDependency>,
    /// Hex sha256 of the `.gem` file (Bundler verifies downloads against it).
    pub sha256: String,
    pub yanked: bool,
    pub created_at: DateTime<Utc>,
}

fn is_safe_info_field(s: &str) -> bool {
    !s.contains(',') && !s.contains(':') && !s.contains('|')
}

fn gem_version_identifier(entry: &GemVersionEntry) -> String {
    match &entry.platform {
        Some(platform) => format!("{}-{}", entry.version, platform),
        None => entry.version.clone(),
    }
}

/// Build the `/info/<gem>` document for one gem's versions (yanked versions
/// omitted).
pub fn build_info_file(versions: &[GemVersionEntry]) -> String {
    let mut lines = vec!["---".to_string()];
    for entry in versions {
        if entry.yanked {
            continue;
        }
        let deps = entry
            .deps
            .iter()
            .filter(|dep| is_safe_info_field(&dep.name) && is_safe_info_field(&dep.requirements))
            .map(|dep| format!("{}:{}", dep.name, dep.requirements))
            .collect::<Vec<_>>()
            .join(",");
        lines.push(format!("{} {}|checksum:{}", gem_version_identifier(entry), deps, entry.sha256));
    }
    format!("{}\n", lines.join("\n"))
}

/// One `/versions` summary line's parts (`GemVersionsSummary`).
#[derive(Debug)]
pub struct GemVersionsSummary {
    pub name: String,
    pub versions: Vec<String>,
    pub info_checksum: String,
}

/// Build the global `/versions` document. `created_at` is the repo's latest
/// change time.
pub fn build_versions_file(created_at: &str, gems: &[GemVersionsSummary]) -> String {
    let mut lines = vec![format!("created_at: {created_at}"), "---".to_string()];
    for gem in gems {
        lines.push(format!("{} {} {}", gem.name, gem.versions.join(","), gem.info_checksum));
    }
    format!("{}\n", lines.join("\n"))
}

/// Reconstruct a compact-index version entry from a stored version-metadata
/// record (`readGemVersionEntry`).
pub fn read_gem_version_entry(
    metadata: &Value,
    created_at: DateTime<Utc>,
) -> Option<GemVersionEntry> {
    let index = metadata.get("index")?;
    let version = index.get("version").and_then(Value::as_str)?;
    let sha256 = metadata.get("sha256").and_then(Value::as_str)?;
    if version.is_empty() || sha256.is_empty() {
        return None;
    }
    let deps = index
        .get("deps")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|dep| {
                    Some(GemDependency {
                        name: dep.get("name")?.as_str()?.to_string(),
                        requirements: dep.get("requirements")?.as_str()?.to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Some(GemVersionEntry {
        version: version.to_string(),
        platform: index.get("platform").and_then(Value::as_str).map(str::to_string),
        sha256: sha256.to_string(),
        yanked: index.get("yanked").and_then(Value::as_bool).unwrap_or(false),
        created_at,
        deps,
    })
}

/// Read the gem name stored in a version-metadata record (`readGemName`).
pub fn read_gem_name(metadata: &Value) -> Option<String> {
    metadata.get("index")?.get("name").and_then(Value::as_str).map(str::to_string)
}

// ---- rubygems-publish-lifecycle.ts ---------------------------------------------

/// Blob/asset kind for stored `.gem` files; the scope is the `.gem` filename.
pub const GEM_KIND: &str = "rubygems_gem";

/// Push stores default-platform ("ruby") gems under the plain version key;
/// sharing that rule keeps yank/unyank lookups from drifting (`gemVersionKey`).
pub fn gem_version_key(version: &str, platform: Option<&str>) -> String {
    match platform {
        Some(platform) if platform != "ruby" => format!("{version}-{platform}"),
        _ => version.to_string(),
    }
}

/// The published distribution filename (`gemFilename`).
pub fn gem_filename(name: &str, version: &str, platform: Option<&str>) -> String {
    format!("{}-{}.gem", name, gem_version_key(version, platform))
}

/// Bare-hex portion of a stored `sha256:<hex>` digest (`digestHex`).
fn digest_bare_hex(digest: &str) -> String {
    digest.strip_prefix("sha256:").unwrap_or(digest).to_string()
}

fn text_response(status: StatusCode, body: String) -> RegistryResponse {
    let mut res = http::Response::new(axum::body::Body::from(body));
    *res.status_mut() = status;
    res.headers_mut().insert(header::CONTENT_TYPE, header::HeaderValue::from_static(TEXT_PLAIN));
    res
}

async fn collect_body(req: &mut RegistryRequest) -> Result<Bytes, RegistryError> {
    let body = std::mem::replace(req.body_mut(), axum::body::Body::empty());
    let bytes = axum::body::to_bytes(body, usize::MAX).await.map_err(|err| {
        RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::Unsupported,
            format!("request body read failed: {err}"),
        )
    })?;
    Ok(bytes)
}

/// Handle `POST /api/v1/gems` (`handleGemPush`): read the `.gem`, extract its
/// gemspec, store immutably, commit the version under
/// `<name>-<versionKey>` coordinates.
#[expect(
    clippy::too_many_lines,
    reason = "linear upload transaction keeps protocol ordering auditable"
)]
pub async fn handle_gem_push(mut req: RegistryRequest, ctx: &RequestCtx) -> RegistryResponse {
    let bytes = match collect_body(&mut req).await {
        Ok(bytes) => bytes,
        Err(err) => return registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
    };
    if bytes.is_empty() {
        return text_response(StatusCode::BAD_REQUEST, "empty request body".to_string());
    }

    let Some(meta) = read_gem_metadata(&bytes) else {
        return text_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "could not parse gem metadata".to_string(),
        );
    };
    if !is_valid_gem_name(&meta.name)
        || !is_valid_gem_version(&meta.version)
        || meta.platform.as_deref().is_some_and(|p| !is_valid_gem_platform(p))
    {
        return text_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "could not parse gem metadata".to_string(),
        );
    }
    let platform = meta.platform.clone();
    let version_key = gem_version_key(&meta.version, platform.as_deref());
    let filename = gem_filename(&meta.name, &meta.version, platform.as_deref());
    let size_bytes = bytes.len() as i64;
    let scope = filename.clone();

    let conflict_ctx = ctx.clone();
    let conflict_version_key = version_key.clone();
    let meta_deps = meta.dependencies.clone();
    let meta_name = meta.name.clone();
    let meta_version = meta.version.clone();
    let meta_platform = platform.clone();
    let asset_scope = scope.clone();
    let asset_name = meta.name.clone();
    let asset_version = meta.version.clone();
    let asset_platform = platform.clone();

    let input = PublishImmutableVersionBlobInput {
        package: NewPackageRef { name: meta.name.clone(), namespace: None },
        version: version_key.clone(),
        blob: StoreBlobWithRefInput {
            data: bytes,
            media_type: Some("application/octet-stream".to_string()),
            kind: GEM_KIND.to_string(),
            scope: scope.clone(),
            asset: None,
        },
        kind: GEM_KIND.to_string(),
        scope,
        metadata_fn: Arc::new(move |stored: &registry::StoredBlob| {
            let mut index = Map::new();
            index.insert("name".to_string(), json!(meta_name));
            index.insert("version".to_string(), json!(meta_version));
            if let Some(platform) = &meta_platform {
                index.insert("platform".to_string(), json!(platform));
            }
            index.insert("deps".to_string(), serde_json::to_value(&meta_deps).unwrap_or(json!([])));
            index.insert("yanked".to_string(), json!(false));
            json!({
                "index": Value::Object(index),
                "gemDigest": stored.digest,
                "sha256": digest_bare_hex(&stored.digest),
            })
        }),
        size_bytes,
        scan: ScanTag {
            name: Some(meta.name.clone()),
            version: Some(version_key),
            media_type: Some("application/x-tar".to_string()),
        },
        asset_fn: Some(Arc::new(move |_stored: &registry::StoredBlob| {
            let mut metadata = Map::new();
            metadata.insert("name".to_string(), json!(asset_name));
            metadata.insert("version".to_string(), json!(asset_version));
            if let Some(platform) = &asset_platform {
                metadata.insert("platform".to_string(), json!(platform));
            }
            Some(AssetWriteInput {
                role: GEM_KIND.to_string(),
                package: None,
                scope: Some(asset_scope.clone()),
                path: Some(asset_scope.clone()),
                media_type: Some("application/octet-stream".to_string()),
                size_bytes: None,
                metadata: Some(Value::Object(metadata)),
            })
        })),
        // Gems are immutable: re-push conflicts even after a yank tombstone.
        version_conflict: Some(Arc::new(move |pkg: &PackageRow| {
            let ctx = conflict_ctx.clone();
            let handle = PackageHandle::from(pkg);
            let version = conflict_version_key.clone();
            Box::pin(async move {
                ctx.data.find_version(&handle, &version).await.ok().flatten().is_some()
            })
        })),
    };

    let success_name = meta.name.clone();
    let success_version = meta.version.clone();
    let success = Arc::new(move |_success: &registry::PublishSuccess| {
        let body = format!("Successfully registered gem: {success_name} ({success_version})");
        Box::pin(async move { text_response(StatusCode::OK, body) })
            as Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
    });
    let conflict = Arc::new(|_pkg: &PackageRow| {
        Box::pin(async move {
            text_response(
                StatusCode::CONFLICT,
                "Repushing of gem versions is not allowed.".to_string(),
            )
        }) as Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
    });

    match publish_immutable_version_blob_response(ctx, input, Some(success), Some(conflict)).await {
        Ok(res) => res,
        Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
    }
}

// ---- adapter (port of rubygems-adapter.ts) --------------------------------------

/// Group every repo version into the compact-index `/versions` document
/// (`buildVersionsBody`).
pub fn build_versions_body(rows: &[VersionDigest]) -> String {
    use std::collections::BTreeMap;
    let mut by_gem: BTreeMap<String, Vec<GemVersionEntry>> = BTreeMap::new();
    let mut latest_ms = 0i64;
    for row in rows {
        let Some(name) = read_gem_name(&row.metadata) else { continue };
        let Some(entry) = read_gem_version_entry(&row.metadata, row.created_at) else { continue };
        latest_ms = latest_ms.max(row.created_at.timestamp_millis());
        by_gem.entry(name).or_default().push(entry);
    }
    let summaries: Vec<GemVersionsSummary> = by_gem
        .into_iter()
        .filter_map(|(name, mut entries)| {
            entries.sort_by_key(|entry| entry.created_at);
            let live: Vec<&GemVersionEntry> =
                entries.iter().filter(|entry| !entry.yanked).collect();
            if live.is_empty() {
                return None;
            }
            Some(GemVersionsSummary {
                name,
                versions: live.iter().map(|entry| gem_version_identifier(entry)).collect(),
                info_checksum: md5_hex(&build_info_file(&entries)),
            })
        })
        .collect();
    let created_at = if latest_ms > 0 {
        DateTime::<Utc>::from_timestamp_millis(latest_ms)
            .unwrap_or(DateTime::<Utc>::UNIX_EPOCH)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    } else {
        "1970-01-01T00:00:00Z".to_string()
    };
    build_versions_file(&created_at, &summaries)
}

/// Yank/unyank parameters arrive as query params or, for `gem yank`,
/// form-encoded in the DELETE/PUT body (`readYankParams`).
struct YankParams {
    gem_name: Option<String>,
    version: Option<String>,
    platform: Option<String>,
}

fn decode_form_pairs(raw: &str) -> Vec<(String, String)> {
    raw.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let decode = |s: &str| {
                percent_encoding::percent_decode_str(&s.replace('+', " "))
                    .decode_utf8_lossy()
                    .into_owned()
            };
            (decode(k), decode(v))
        })
        .collect()
}

fn form_param<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

async fn read_yank_params(req: &mut RegistryRequest) -> Result<YankParams, RegistryError> {
    let query = decode_form_pairs(req.uri().query().unwrap_or(""));
    let mut gem_name = form_param(&query, "gem_name").map(str::to_string);
    let mut version = form_param(&query, "version").map(str::to_string);
    let mut platform = form_param(&query, "platform").map(str::to_string);
    if gem_name.is_none() || version.is_none() || platform.is_none() {
        let body = collect_body(req).await?;
        let text = String::from_utf8_lossy(&body).into_owned();
        let params = decode_form_pairs(&text);
        gem_name = gem_name.or_else(|| form_param(&params, "gem_name").map(str::to_string));
        version = version.or_else(|| form_param(&params, "version").map(str::to_string));
        platform = platform.or_else(|| form_param(&params, "platform").map(str::to_string));
    }
    Ok(YankParams { gem_name, version, platform })
}

/// The RubyGems registry plugin (`RubygemsAdapter` / `rubygemsRegistryPlugin`).
pub struct RubygemsAdapter {
    descriptor: ModuleDescriptor,
    permission: PermissionResolver,
    /// Tiny per-repo TTL cache standing in for TS `repoResponseCache`
    /// (`ttlMs: 5000`): repo id → (stored at, `/versions` body).
    versions_cache: Arc<Mutex<HashMap<String, (Instant, String)>>>,
}

impl std::fmt::Debug for RubygemsAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RubygemsAdapter")
            .field("descriptor", &self.descriptor)
            .finish_non_exhaustive()
    }
}

impl Default for RubygemsAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl RubygemsAdapter {
    pub fn new() -> Self {
        let artifact_rule =
            artifact_rule(ArtifactRuleOptions { param: "filename", ..Default::default() });
        let package_rule =
            package_rule(PackageRuleOptions { param: "gem", base: PackageParamOptions::default() });
        let resolver = by_params(vec![artifact_rule, package_rule]);
        Self {
            descriptor: ModuleDescriptor {
                id: "rubygems",
                display_name: "RubyGems",
                mount_segment: "rubygems",
                aliases: &[],
                capabilities: Capabilities::from_overrides(false, false, false, true),
                accepts_registry_bearer_token: false,
                api_key_headers: &[],
                error_response_kind: ErrorResponseKind::SingleError,
                // TS compressibleHandlers(compactVersions/compactInfo/
                // compactNames) has no content-type equivalent on this seam.
                compressible_content_types: &[],
            },
            permission: Arc::new(move |method, m| resolver.resolve_action(method, m)),
            versions_cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn routes() -> Vec<RouteEntry> {
        vec![
            RouteEntry::new(Method::POST, "/api/v1/gems", "push"),
            RouteEntry::new(Method::DELETE, "/api/v1/gems/yank", "yank"),
            RouteEntry::new(Method::PUT, "/api/v1/gems/unyank", "unyank"),
            RouteEntry::new(Method::GET, "/versions", "compactVersions"),
            RouteEntry::new(Method::GET, "/names", "compactNames"),
            RouteEntry::new(Method::GET, "/info/:gem", "compactInfo"),
            RouteEntry::new(Method::GET, "/gems/:filename", "download"),
        ]
    }

    fn clear_versions_cache(&self, repo_id: &str) {
        self.versions_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(repo_id);
    }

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

    /// Yank or restore one version; the optional `platform` param targets
    /// native builds (`setVersionYanked`).
    async fn set_version_yanked(
        &self,
        mut req: RegistryRequest,
        ctx: &RequestCtx,
        yanked: bool,
    ) -> Result<RegistryResponse, RegistryError> {
        let params = read_yank_params(&mut req).await?;
        let (Some(gem_name), Some(version)) = (params.gem_name, params.version) else {
            return Ok(text_response(
                StatusCode::BAD_REQUEST,
                "gem_name and version are required".to_string(),
            ));
        };
        if params.platform.as_deref().is_some_and(|p| !is_valid_gem_platform(p)) {
            return Ok(text_response(StatusCode::BAD_REQUEST, "invalid gem platform".to_string()));
        }
        let name = parse_gem_name(&gem_name)?;
        let parsed_version = parse_gem_version(&version)?;
        let pkg = self.require_package(ctx, &name).await?;
        let version_key = gem_version_key(&parsed_version, params.platform.as_deref());
        let row = ctx
            .data
            .find_live_version(&PackageHandle::from(&pkg), &version_key)
            .await?
            .ok_or_else(|| Errors::not_found(None))?;
        let mut metadata = row.metadata.as_object().cloned().unwrap_or_default();
        let mut index =
            metadata.get("index").and_then(Value::as_object).cloned().unwrap_or_default();
        index.insert("yanked".to_string(), json!(yanked));
        metadata.insert("index".to_string(), Value::Object(index));
        ctx.data.update_version_metadata(&row.id, Value::Object(metadata), None).await?;
        self.clear_versions_cache(&ctx.repo.id);
        Ok(text_response(
            StatusCode::OK,
            format!(
                "{} gem: {} ({})",
                if yanked { "Yanked" } else { "Unyanked" },
                name,
                version_key
            ),
        ))
    }

    /// `GET /versions`: cached repo-wide compact-index document.
    async fn compact_versions(
        &self,
        headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        if let Some((at, body)) = self
            .versions_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&ctx.repo.id)
            && at.elapsed() < VERSIONS_CACHE_TTL
        {
            let etag = format!("\"{}\"", md5_hex(body));
            return Ok(response_with_etag(
                headers,
                Bytes::from(body.clone()),
                &[("content-type", TEXT_PLAIN)],
                &etag,
            ));
        }
        let rows = ctx.data.list_repository_version_metadata(None, true).await?;
        let body = build_versions_body(&rows);
        self.versions_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(ctx.repo.id.clone(), (Instant::now(), body.clone()));
        let etag = format!("\"{}\"", md5_hex(&body));
        Ok(response_with_etag(headers, Bytes::from(body), &[("content-type", TEXT_PLAIN)], &etag))
    }

    /// `GET /info/<gem>`: per-gem document built from live versions.
    async fn compact_info(
        &self,
        gem: &str,
        headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let pkg = self.require_package(ctx, gem).await?;
        let rows = ctx
            .data
            .list_live_versions(
                &PackageHandle::from(&pkg),
                registry::ListVersionsOpts { order_created_desc: false, limit: None },
            )
            .await?;
        let entries: Vec<GemVersionEntry> = rows
            .iter()
            .filter_map(|row| read_gem_version_entry(&row.metadata, row.created_at))
            .collect();
        Ok(text_response_with_etag(
            headers,
            &build_info_file(&entries),
            &[("content-type", TEXT_PLAIN)],
        ))
    }

    /// `GET /names`: sorted gem-name list.
    async fn compact_names(
        &self,
        headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let mut names: Vec<String> = ctx
            .data
            .list_package_names(&ctx.repo.id, None, None, 0)
            .await?
            .into_iter()
            .map(|row| row.name)
            .collect();
        names.sort();
        let body = format!("---\n{}", names.iter().map(|n| format!("{n}\n")).collect::<String>());
        Ok(text_response_with_etag(headers, &body, &[("content-type", TEXT_PLAIN)]))
    }

    /// `GET /gems/<filename>`: stream the stored `.gem` asset.
    async fn download(
        &self,
        filename: &str,
        headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        serve_asset_blob(
            ctx,
            GEM_KIND,
            filename,
            ServeRegistryBlobOptions {
                digest: String::new(),
                kind: GEM_KIND.to_string(),
                scope: filename.to_string(),
                content_type: "application/octet-stream".to_string(),
                download_filename: None,
                extra_headers: Vec::new(),
                blocked: None,
                req_headers: Some(headers.clone()),
                etag: None,
                missing: None,
            },
        )
        .await
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for RubygemsAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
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
        // Param schema validation runs BEFORE permission resolution.
        if let Some(gem) = m.param("gem") {
            parse_gem_name(gem)?;
        }
        if let Some(filename) = m.param("filename") {
            parse_gem_filename(filename)?;
        }
        Ok((self.permission)(method, m))
    }

    fn auth_challenge(
        &self,
        _perm: &Permission,
        _ctx: &RequestCtx,
    ) -> Option<registry::AuthChallenge> {
        // TS `.basicAuth()`.
        Some(registry::basic_auth_challenge())
    }

    async fn handle(
        &self,
        m: RouteMatch,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let params = |key: &str| m.param(key).map(str::to_string);
        let result: Result<RegistryResponse, RegistryError> = match m.entry.handler_id {
            "push" => {
                let res = handle_gem_push(req, &ctx).await;
                if res.status().is_success() {
                    self.clear_versions_cache(&ctx.repo.id);
                }
                Ok(res)
            }
            "yank" => self.set_version_yanked(req, &ctx, true).await,
            "unyank" => self.set_version_yanked(req, &ctx, false).await,
            "compactVersions" => self.compact_versions(req.headers(), &ctx).await,
            "compactNames" => self.compact_names(req.headers(), &ctx).await,
            "compactInfo" => {
                self.compact_info(&params("gem").unwrap_or_default(), req.headers(), &ctx).await
            }
            "download" => {
                self.download(&params("filename").unwrap_or_default(), req.headers(), &ctx).await
            }
            other => Err(RegistryError::new(
                StatusCode::NOT_IMPLEMENTED,
                RegistryErrorCode::Unsupported,
                format!("registry route handler is not registered: {other}"),
            )),
        };
        match result {
            Ok(response) => response,
            Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
        }
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            default_osv_ecosystem: Some("RubyGems"),
            dependency_graph: Some(Arc::new(|input: &DependencyScanInput| {
                // `gemDependencyGraph`: index.deps → name→requirements.
                let deps: Vec<(String, String)> = input
                    .metadata
                    .get("index")
                    .and_then(|index| index.get("deps"))
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|dep| {
                                Some((
                                    dep.get("name")?.as_str()?.to_string(),
                                    dep.get("requirements")?.as_str()?.to_string(),
                                ))
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                DependencyScanResult {
                    deps,
                    osv_ecosystem: Some("RubyGems"),
                    purl_type: Some("gem"),
                }
            })),
            referenced_digests: Some(Arc::new(|metadata: &Value| {
                metadata
                    .get("gemDigest")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .into_iter()
                    .collect()
            })),
        })
    }
}

// ---- tests (pure cases from the *.test.ts files) --------------------------------

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
    use super::*;

    #[test]
    fn validates_gem_names_versions_filenames_platforms() {
        assert!(is_valid_gem_name("rake"));
        assert!(is_valid_gem_name("my-gem_1.0"));
        assert!(!is_valid_gem_name(""));
        assert!(!is_valid_gem_name("-lead"));
        assert!(!is_valid_gem_name(&"a".repeat(101)));
        assert!(!is_valid_gem_name("has space"));

        assert!(is_valid_gem_version("1.0.0"));
        assert!(is_valid_gem_version("1.0.0.pre"));
        assert!(is_valid_gem_version("2"));
        assert!(!is_valid_gem_version(""));
        assert!(!is_valid_gem_version(".1"));
        assert!(!is_valid_gem_version("1."));
        assert!(!is_valid_gem_version(&"1".repeat(257)));

        assert!(is_valid_gem_filename("rake-13.0.6.gem"));
        assert!(!is_valid_gem_filename(".gem"));
        assert!(!is_valid_gem_filename("sub/dir.gem"));
        assert!(!is_valid_gem_filename("back\\slash.gem"));

        assert!(is_valid_gem_platform("x86_64-linux"));
        assert!(!is_valid_gem_platform("-linux"));
        assert!(!is_valid_gem_platform(""));
    }

    #[test]
    fn md5_known_vectors() {
        assert_eq!(md5_hex(""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex("The quick brown fox jumps over the lazy dog"),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
    }

    /// Build a minimal uncompressed POSIX tar containing one member.
    fn tar_with_member(name: &str, contents: &[u8]) -> Vec<u8> {
        let mut tar = Vec::new();
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size = contents.len();
        header[124..124 + 11].copy_from_slice(format!("{size:011o}").as_bytes());
        header[156] = b'0';
        // Simple checksum: spaces during computation.
        for byte in header.iter_mut().take(512).skip(148).take(8) {
            *byte = b' ';
        }
        let sum: u64 = header.iter().map(|b| u64::from(*b)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        tar.extend_from_slice(&header);
        tar.extend_from_slice(contents);
        let pad = (512 - contents.len() % 512) % 512;
        tar.extend(std::iter::repeat_n(0u8, pad));
        tar.extend_from_slice(&[0u8; 1024]);
        tar
    }

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn parses_gemspec_yaml_projection() {
        let yaml = concat!(
            "--- !ruby/object:Gem::Specification\n",
            "name: rake\n",
            "version: !ruby/object:Gem::Version\n",
            "  version: 13.0.6\n",
            "platform: ruby\n",
            "dependencies:\n",
            "- !ruby/object:Gem::Dependency\n",
            "  name: minitest\n",
            "  requirement: !ruby/object:Gem::Requirement\n",
            "    requirements:\n",
            "    - - \">=\"\n",
            "      - !ruby/object:Gem::Version\n",
            "        version: 5.14.0\n",
            "  type: :runtime\n"
        );
        let meta = parse_gemspec_yaml(yaml).expect("meta");
        assert_eq!(meta.name, "rake");
        assert_eq!(meta.version, "13.0.6");
        // Default-platform gems project no platform.
        assert_eq!(meta.platform, None);
        assert_eq!(
            meta.dependencies,
            vec![GemDependency { name: "minitest".into(), requirements: ">= 5.14.0".into() }]
        );
    }

    #[test]
    fn reads_metadata_gz_member() {
        let yaml = "---\nname: demo\nversion:\n  version: 1.0\nplatform: x86_64-linux\n";
        let gem = tar_with_member("metadata.gz", &gzip_bytes(yaml.as_bytes()));
        let meta = read_gem_metadata(&gem).expect("meta");
        assert_eq!(meta.name, "demo");
        assert_eq!(meta.version, "1.0");
        assert_eq!(meta.platform.as_deref(), Some("x86_64-linux"));

        // Missing member → None.
        let empty = tar_with_member("other.gz", b"x");
        assert!(read_gem_metadata(&empty).is_none());
        // Corrupt gzip → None.
        let bad = tar_with_member("metadata.gz", b"definitely not gzip");
        assert!(read_gem_metadata(&bad).is_none());
    }

    #[test]
    fn builds_compact_index_documents() {
        let t0 = DateTime::<Utc>::UNIX_EPOCH;
        let entry = |version: &str, yanked: bool| GemVersionEntry {
            version: version.to_string(),
            platform: None,
            deps: vec![GemDependency { name: "json".into(), requirements: ">= 2.0".into() }],
            sha256: "ab".repeat(32),
            yanked,
            created_at: t0,
        };
        let info = build_info_file(&[entry("1.0.0", false), entry("1.1.0", true)]);
        // The checksum is emitted verbatim (full hex sha256).
        assert_eq!(info, format!("---\n1.0.0 json:>= 2.0|checksum:{}\n", "ab".repeat(32)));

        // Unsafe fields are dropped from the dep list.
        let hostile = GemVersionEntry {
            version: "2.0.0".into(),
            platform: Some("x86_64-linux".into()),
            deps: vec![GemDependency { name: "a,b".into(), requirements: ">= 0".into() }],
            sha256: "ff".into(),
            yanked: false,
            created_at: t0,
        };
        assert_eq!(build_info_file(&[hostile]), "---\n2.0.0-x86_64-linux |checksum:ff\n");

        let versions = build_versions_file(
            "2026-01-01T00:00:00Z",
            &[GemVersionsSummary {
                name: "rake".into(),
                versions: vec!["13.0.6".into()],
                info_checksum: "deadbeef".into(),
            }],
        );
        assert_eq!(versions, "created_at: 2026-01-01T00:00:00Z\n---\nrake 13.0.6 deadbeef\n");
    }

    #[test]
    fn reconstructs_entries_from_stored_metadata() {
        let metadata = json!({
            "index": {
                "name": "demo",
                "version": "1.0.0",
                "deps": [{ "name": "json", "requirements": ">= 2.0" }, 5],
                "yanked": true,
            },
            "sha256": "ab".repeat(32),
            "gemDigest": "sha256:cd",
        });
        let t0 = DateTime::<Utc>::UNIX_EPOCH;
        let entry = read_gem_version_entry(&metadata, t0).expect("entry");
        assert_eq!(entry.version, "1.0.0");
        assert!(entry.yanked);
        assert_eq!(entry.deps.len(), 1); // non-object entries dropped
        assert_eq!(read_gem_name(&metadata).as_deref(), Some("demo"));
        assert!(read_gem_name(&json!({})).is_none());
    }

    #[test]
    fn groups_versions_into_body() {
        let mk = |name: &str, version: &str, yanked: bool, ms: i64| VersionDigest {
            id: "row".into(),
            version: version.to_string(),
            size_bytes: 0,
            metadata: json!({
                "index": { "name": name, "version": version, "deps": [], "yanked": yanked },
                "sha256": "ab".repeat(32),
            }),
            created_at: DateTime::<Utc>::from_timestamp_millis(ms).unwrap(),
        };
        let rows = vec![
            mk("b-gem", "2.0.0", false, 2_000),
            mk("a-gem", "1.0.0", false, 1_000),
            mk("a-gem", "0.9.0", true, 500),
        ];
        let body = build_versions_body(&rows);
        let lines: Vec<&str> = body.trim_end().split('\n').collect();
        assert_eq!(lines[0], "created_at: 1970-01-01T00:00:02.000Z");
        assert_eq!(lines[1], "---");
        // Sorted by name; fully-yanked gems omitted; info checksum covers all
        // entries of the gem (including yanked).
        assert_eq!(
            lines[2],
            format!(
                "a-gem 1.0.0 {}",
                md5_hex(&build_info_file(&[
                    read_gem_version_entry(&rows[1].metadata, rows[1].created_at).unwrap(),
                    read_gem_version_entry(&rows[2].metadata, rows[2].created_at).unwrap(),
                ]))
            )
        );
        assert_eq!(
            lines[3],
            format!(
                "b-gem 2.0.0 {}",
                md5_hex(&build_info_file(&[read_gem_version_entry(
                    &rows[0].metadata,
                    rows[0].created_at
                )
                .unwrap(),]))
            )
        );
    }

    #[test]
    fn version_keys_and_filenames() {
        assert_eq!(gem_version_key("1.0", Some("ruby")), "1.0");
        assert_eq!(gem_version_key("1.0", Some("x86_64-linux")), "1.0-x86_64-linux");
        assert_eq!(gem_version_key("1.0", None), "1.0");
        assert_eq!(gem_filename("demo", "1.0", Some("x86_64-linux")), "demo-1.0-x86_64-linux.gem");
        assert_eq!(gem_filename("demo", "1.0", None), "demo-1.0.gem");
    }

    #[test]
    fn route_table_shape() {
        let routes = RubygemsAdapter::routes();
        assert_eq!(routes.len(), 7);
        assert_eq!(routes[0].method, Method::POST);
        assert_eq!(routes[0].pattern, "/api/v1/gems");
        assert_eq!(routes[3].handler_id, "compactVersions");
        assert_eq!(routes[5].pattern, "/info/:gem");
    }

    #[test]
    fn descriptor_shape() {
        let d = RubygemsAdapter::new().descriptor;
        assert_eq!(d.id, "rubygems");
        assert_eq!(d.display_name, "RubyGems");
        assert_eq!(d.mount_segment, "rubygems");
        assert!(d.capabilities.virtualizable);
        assert!(!d.capabilities.proxyable);
        assert!(d.api_key_headers.is_empty());
        assert_eq!(d.error_response_kind, ErrorResponseKind::SingleError);
    }

    #[test]
    fn required_permission_scopes_and_validates() {
        use registry::compile_routes;
        let adapter = RubygemsAdapter::new();

        let routes = compile_routes(RubygemsAdapter::routes());
        let route_match = |handler: &str, params: &[(&str, &str)]| {
            let entry = routes
                .iter()
                .find(|r| r.entry.handler_id == handler)
                .unwrap_or_else(|| panic!("route {handler}"))
                .clone();
            RouteMatch {
                entry: entry.entry,
                params: params.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
                path: "/x".to_string(),
            }
        };

        // Download resolves an artifact-scoped permission via the filename rule.
        let m = route_match("download", &[("filename", "rake-13.0.6.gem")]);
        let perm = (adapter.permission)(&Method::GET, &m);
        assert!(matches!(perm.action, types::Action::Read));
        assert!(perm.resource.is_some());

        // Push requires write.
        let push_perm = (adapter.permission)(&Method::POST, &route_match("push", &[]));
        assert!(matches!(push_perm.action, types::Action::Write));

        // Param validation runs before permission resolution.
        let bad = parse_gem_name("../evil").err().expect("reject bad gem");
        assert_eq!(bad.status, StatusCode::BAD_REQUEST);
        assert_eq!(bad.code, RegistryErrorCode::NameInvalid);
    }

    #[test]
    fn scan_provider_extracts_index_deps() {
        let provider = RubygemsAdapter::new().scan_provider().expect("provider");
        let result = (provider.dependency_graph.expect("graph"))(&DependencyScanInput {
            metadata: json!({
                "index": { "deps": [
                    { "name": "json", "requirements": ">= 2.0" },
                    { "nope": true },
                ]},
                "gemDigest": "sha256:aa",
            }),
        });
        assert_eq!(result.deps, vec![("json".to_string(), ">= 2.0".to_string())]);
        assert_eq!(result.osv_ecosystem, Some("RubyGems"));
        assert_eq!(result.purl_type, Some("gem"));

        let digests = (provider.referenced_digests.expect("digests"))(&json!({
            "gemDigest": "sha256:aa",
            "sha256": "bb",
        }));
        assert_eq!(digests, vec!["sha256:aa".to_string()]);
    }
}
