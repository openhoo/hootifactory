//! Composer/Packagist repository adapter — port of
//! `packages/registry-composer/src`.
//!
//! Serves `packages.json` (the v2 root listing available packages), per-package
//! `/p2/<vendor>/<package>[~dev].json` metadata documents and the zip dists at
//! `/dist/<vendor>/<package>/<version>.zip`. Composer itself has no native
//! publish command, so upload is a custom endpoint: a `PUT` of a zip body to
//! `/packages/<vendor>/<package>` with `?version=` (or a `version` field in
//! the archive's shallowest `composer.json`). The shallowest `composer.json`
//! also feeds the published metadata. Dist zips are immutable: re-push answers
//! 409.
//!
//! Capabilities: `virtualizable` (descriptor only; matching the TS adapter).

use std::future::Future;
use std::io::Read as _;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use flate2::read::DeflateDecoder;
use http::{Method, StatusCode, header};
use serde_json::{Map, Value, json};

use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use registry::{
    ArtifactRuleOptions, AssetWriteInput, Capabilities, DependencyScanInput, DependencyScanResult,
    ErrorResponseKind, ModuleDescriptor, NewPackageRef, PackageHandle, PackageParamOptions,
    PackageRow, PackageRuleOptions, Permission, PublishImmutableVersionBlobInput, RegistryPlugin,
    RegistryRequest, RegistryResponse, RequestCtx, RouteEntry, RouteFlags, RouteMatch,
    ScanProvider, ScanTag, ServeRegistryBlobOptions, StoreBlobWithRefInput, VersionRow,
    artifact_rule, by_params, package_rule, publish_immutable_version_blob_response,
    registry_error_to_module_response, serve_registry_blob, sha1_hex_bytes,
    text_response_with_etag,
};

/// Resolver mapping an HTTP method + route match to the required permission
/// (`resolve_action` closure shared by the adapter field and its constructor).
type PermissionResolver = Arc<dyn Fn(&Method, &RouteMatch) -> Permission + Send + Sync>;

// ---- composer-validation.ts ----------------------------------------------------

fn is_ascii_lower_alnum(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

fn has_only_safe_composer_version_chars(value: &str) -> bool {
    value.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | '+'))
}

/// Composer vendor segment (lowercase; dot/underscore/hyphen separators).
pub fn is_valid_composer_vendor(vendor: &str) -> bool {
    if vendor.is_empty() || vendor.len() > 100 {
        return false;
    }
    let mut previous_separator = false;
    for (i, c) in vendor.chars().enumerate() {
        if is_ascii_lower_alnum(c) {
            previous_separator = false;
            continue;
        }
        if !matches!(c, '.' | '_' | '-') {
            return false;
        }
        if i == 0 || previous_separator {
            return false;
        }
        previous_separator = true;
    }
    !previous_separator
}

/// Composer package segment (lowercase; allows up to double hyphens between
/// tokens).
pub fn is_valid_composer_package(pkg: &str) -> bool {
    if pkg.is_empty() || pkg.len() > 100 {
        return false;
    }
    let mut hyphen_run = 0usize;
    let mut previous_separator = false;
    for (i, c) in pkg.chars().enumerate() {
        if is_ascii_lower_alnum(c) {
            hyphen_run = 0;
            previous_separator = false;
            continue;
        }
        if c == '-' {
            hyphen_run += 1;
            if i == 0 || hyphen_run > 2 {
                return false;
            }
            previous_separator = true;
            continue;
        }
        if !matches!(c, '.' | '_') {
            return false;
        }
        if i == 0 || previous_separator {
            return false;
        }
        hyphen_run = 0;
        previous_separator = true;
    }
    !previous_separator
}

/// Composer version: semver-ish tags (optionally `v`-prefixed) or
/// `dev-<branch>`.
pub fn is_valid_composer_version(version: &str) -> bool {
    if version.is_empty() || version.len() > 128 || !has_only_safe_composer_version_chars(version) {
        return false;
    }
    if let Some(branch) = version.strip_prefix("dev-") {
        return !branch.is_empty()
            && !branch.starts_with('/')
            && !branch.ends_with('/')
            && branch
                .split('/')
                .all(|segment| !segment.is_empty() && segment != "." && segment != "..");
    }
    let value = version.strip_prefix('v').unwrap_or(version);
    let plus = value.find('+');
    let hyphen = value.find('-');
    let suffix_index = match (plus, hyphen) {
        (None, None) => None,
        (Some(p), None) => Some(p),
        (None, Some(h)) => Some(h),
        (Some(p), Some(h)) => Some(p.min(h)),
    };
    let numeric = match suffix_index {
        Some(cut) => &value[..cut],
        None => value,
    };
    let parts: Vec<&str> = numeric.split('.').collect();
    !parts.is_empty()
        && parts.len() <= 4
        && parts.iter().all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        && suffix_index.is_none_or(|_| {
            let suffix = &value[suffix_index.unwrap_or(0) + 1..];
            !suffix.is_empty() && !suffix.contains('/')
        })
}

/// Dist path `<vendor>/<package>/<version>.zip`; dev branch versions may
/// contain slashes.
pub fn is_valid_composer_dist_path(path: &str) -> bool {
    if path.len() > 320 || path.contains('\\') || path.starts_with('/') || !path.ends_with(".zip") {
        return false;
    }
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() < 3 || segments.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
        return false;
    }
    let vendor = segments[0];
    let pkg = segments[1];
    let joined = segments[2..].join("/");
    let version = &joined[..joined.len().saturating_sub(".zip".len())];
    is_valid_composer_vendor(vendor)
        && is_valid_composer_package(pkg)
        && is_valid_composer_version(version)
}

fn input_error(field: &str, message: &'static str) -> RegistryError {
    RegistryError::new(StatusCode::BAD_REQUEST, RegistryErrorCode::NameInvalid, message)
        .with_detail(json!({
            "formErrors": [],
            "fieldErrors": {},
            "properties": { field: [{ "code": "custom", "path": [], "message": message }] },
        }))
}

/// `ComposerVendorSchema`.
pub fn parse_composer_vendor(value: &str) -> Result<String, RegistryError> {
    if value.is_empty() || value.len() > 100 || !is_valid_composer_vendor(value) {
        return Err(input_error("vendor", "invalid composer vendor"));
    }
    Ok(value.to_string())
}

/// `ComposerPackageSchema`.
pub fn parse_composer_package(value: &str) -> Result<String, RegistryError> {
    if value.is_empty() || value.len() > 100 || !is_valid_composer_package(value) {
        return Err(input_error("package", "invalid composer package"));
    }
    Ok(value.to_string())
}

/// `ComposerDistPathSchema`.
pub fn parse_composer_dist_path(value: &str) -> Result<String, RegistryError> {
    if value.is_empty() || value.len() > 320 || !is_valid_composer_dist_path(value) {
        return Err(input_error("path", "invalid composer dist path"));
    }
    Ok(value.to_string())
}

/// Strip `.json` plus an optional `~dev` suffix from a `/p2/...` segment
/// (`stripMetadataSuffix`). Returns the bare `<vendor>/<package>` and whether
/// the dev document was requested.
pub fn strip_metadata_suffix(package_param: &str) -> (&str, bool) {
    let mut value = package_param;
    if let Some(stripped) = value.strip_suffix(".json") {
        value = stripped;
    }
    let dev = value.ends_with("~dev");
    if dev {
        value = &value[..value.len() - "~dev".len()];
    }
    (value, dev)
}

// ---- composer-metadata.ts --------------------------------------------------------

/// Composer v2 dist descriptor stored per version (`ComposerDist`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComposerDist {
    pub reference: String,
    pub shasum: String,
}

/// Per-version metadata reconstructed from storage (`ComposerVersionMeta`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComposerVersionMeta {
    pub name: String,
    pub version: String,
    pub kind: String,
    pub require: Option<Vec<(String, String)>>,
    pub dist: ComposerDist,
    pub dist_digest: String,
}

/// Public dist path `<vendor>/<package>/<version>.zip` (also the stored asset
/// scope) for a full `vendor/package` name.
pub fn composer_dist_path(name: &str, version: &str) -> String {
    format!("{name}/{version}.zip")
}

/// The root `packages.json` advertising the v2 metadata + dist URL templates
/// (`buildPackagesRoot`).
pub fn build_packages_root(base: &str, names: &[String]) -> String {
    serde_json::to_string(&json!({
        "metadata-url": format!("{base}/p2/%package%.json"),
        "available-packages": names,
    }))
    .unwrap_or_else(|_| "{}".to_string())
}

/// One entry of a `/p2/...` document (`ComposerVersionEntry`).
#[derive(Clone, Debug)]
pub struct ComposerVersionEntry {
    pub meta: ComposerVersionMeta,
    /// ISO-8601 publication timestamp.
    pub time: String,
}

/// A `/p2/<vendor>/<package>.json` document for one package's versions
/// (`buildPackageMetadata`).
pub fn build_package_metadata(base: &str, name: &str, versions: &[ComposerVersionEntry]) -> String {
    let entries: Vec<Value> = versions
        .iter()
        .map(|entry| {
            let mut mapped = Map::new();
            mapped.insert("name".to_string(), json!(name));
            mapped.insert("version".to_string(), json!(entry.meta.version));
            mapped.insert("type".to_string(), json!(entry.meta.kind));
            if let Some(require) = &entry.meta.require {
                mapped.insert(
                    "require".to_string(),
                    json!(
                        require
                            .iter()
                            .cloned()
                            .collect::<std::collections::BTreeMap<String, String>>()
                    ),
                );
            }
            mapped.insert(
                "dist".to_string(),
                json!({
                    "type": "zip",
                    "url": format!("{base}/dist/{}", composer_dist_path(name, &entry.meta.version)),
                    "reference": entry.meta.dist.reference,
                    "shasum": entry.meta.dist.shasum,
                }),
            );
            mapped.insert("time".to_string(), json!(entry.time));
            Value::Object(mapped)
        })
        .collect();
    serde_json::to_string(&json!({ "packages": { name: entries } }))
        .unwrap_or_else(|_| "{\"packages\":{}}".to_string())
}
fn string_field<'a>(record: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    record.get(key).and_then(Value::as_str)
}

/// Reconstruct a stored Composer version's metadata, or `None` if malformed
/// (`readComposerVersionMeta`; unknown keys ignored).
pub fn read_composer_version_meta(metadata: &Value) -> Option<ComposerVersionMeta> {
    let record = metadata.as_object()?;
    let dist = record.get("dist").and_then(Value::as_object)?;
    let name = string_field(record, "name")?;
    let version = string_field(record, "version")?;
    let reference = string_field(dist, "reference")?;
    let shasum = string_field(dist, "shasum")?;
    let dist_digest = string_field(record, "distDigest")?;
    if name.is_empty()
        || version.is_empty()
        || reference.is_empty()
        || shasum.is_empty()
        || dist_digest.is_empty()
    {
        return None;
    }
    let require: Option<Vec<(String, String)>> =
        record.get("require").and_then(Value::as_object).map(|raw| {
            raw.iter()
                .filter_map(|(k, v)| {
                    v.as_str().map(|constraint| (k.clone(), constraint.to_string()))
                })
                .collect()
        });
    Some(ComposerVersionMeta {
        name: name.to_string(),
        version: version.to_string(),
        kind: string_field(record, "type").unwrap_or("library").to_string(),
        require: require.filter(|r| !r.is_empty()),
        dist: ComposerDist { reference: reference.to_string(), shasum: shasum.to_string() },
        dist_digest: dist_digest.to_string(),
    })
}

// ---- composer-zip.ts --------------------------------------------------------------

const MAX_COMPOSER_JSON_BYTES: usize = 1024 * 1024;

fn u16le(b: &[u8], o: usize) -> u16 {
    u16::from(*b.get(o).unwrap_or(&0)) | (u16::from(*b.get(o + 1).unwrap_or(&0)) << 8)
}

fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from(u16le(b, o)) | (u32::from(u16le(b, o + 2)) << 16)
}

fn inflate_entry(data: &[u8], method: u16, expected_bytes: usize) -> Option<Vec<u8>> {
    if expected_bytes > MAX_COMPOSER_JSON_BYTES {
        return None;
    }
    match method {
        0 => (data.len() == expected_bytes).then(|| data.to_vec()),
        8 => {
            let mut decoder = DeflateDecoder::new(data).take(expected_bytes as u64 + 1);
            let mut raw = Vec::new();
            decoder.read_to_end(&mut raw).ok()?;
            (raw.len() == expected_bytes).then_some(raw)
        }
        _ => None,
    }
}

/// Extract the bytes of the shallowest `composer.json` inside an uploaded zip
/// (`readComposerJsonBytes`): central-directory walk, root level beats a
/// nested copy.
fn read_composer_json_bytes(zip: &[u8]) -> Option<Vec<u8>> {
    let min = zip.len().saturating_sub(22 + 0xffff);
    let start = zip.len().checked_sub(22)?;
    let mut eocd = None;
    let mut i = start;
    loop {
        if u32le(zip, i) == 0x06054b50 {
            eocd = Some(i);
            break;
        }
        if i == min {
            break;
        }
        i -= 1;
    }
    let eocd = eocd?;
    let count = u16le(zip, eocd + 10);
    let mut p = u32le(zip, eocd + 16) as usize;

    struct Best {
        method: u16,
        comp_size: usize,
        uncomp_size: usize,
        local_off: usize,
        depth: usize,
    }
    let mut best: Option<Best> = None;

    for _ in 0..count {
        if u32le(zip, p) != 0x02014b50 {
            break;
        }
        let method = u16le(zip, p + 10);
        let comp_size = u32le(zip, p + 20) as usize;
        let uncomp_size = u32le(zip, p + 24) as usize;
        let name_len = u16le(zip, p + 28) as usize;
        let extra_len = u16le(zip, p + 30) as usize;
        let comment_len = u16le(zip, p + 32) as usize;
        let local_off = u32le(zip, p + 42) as usize;
        if p + 46 + name_len + extra_len + comment_len > zip.len() {
            return None;
        }
        let name = String::from_utf8_lossy(&zip[p + 46..p + 46 + name_len]).into_owned();
        p += 46 + name_len + extra_len + comment_len;
        let is_candidate = (name == "composer.json" || name.ends_with("/composer.json"))
            && comp_size <= MAX_COMPOSER_JSON_BYTES
            && uncomp_size <= MAX_COMPOSER_JSON_BYTES;
        let depth = name.split('/').count();
        if is_candidate && best.as_ref().is_none_or(|b| depth < b.depth) {
            best = Some(Best { method, comp_size, uncomp_size, local_off, depth });
        }
    }
    let best = best?;
    if u32le(zip, best.local_off) != 0x04034b50 {
        return None;
    }
    let data_start = best.local_off
        + 30
        + usize::from(u16le(zip, best.local_off + 26))
        + usize::from(u16le(zip, best.local_off + 28));
    if data_start + best.comp_size > zip.len() {
        return None;
    }
    inflate_entry(&zip[data_start..data_start + best.comp_size], best.method, best.uncomp_size)
}

/// A parsed root `composer.json` projection (`ComposerManifest`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ComposerManifest {
    pub name: Option<String>,
    pub version: Option<String>,
    pub kind: Option<String>,
    pub require: Option<Vec<(String, String)>>,
}

/// Extract the parsed root `composer.json` from a dist zip, or `None`
/// (`readComposerManifest`).
pub fn read_composer_manifest(zip: &[u8]) -> Option<ComposerManifest> {
    let bytes = read_composer_json_bytes(zip)?;
    let parsed: Value = serde_json::from_slice(&bytes).ok()?;
    let record = parsed.as_object()?;
    let require: Option<Vec<(String, String)>> =
        record.get("require").and_then(Value::as_object).map(|raw| {
            raw.iter()
                .filter_map(|(k, v)| {
                    v.as_str().map(|constraint| (k.clone(), constraint.to_string()))
                })
                .collect()
        });
    Some(ComposerManifest {
        name: string_field(record, "name").map(str::to_string),
        version: string_field(record, "version").map(str::to_string),
        kind: string_field(record, "type").map(str::to_string),
        require: require.filter(|r| !r.is_empty()),
    })
}

// ---- composer-publish-lifecycle.ts -------------------------------------------------

/// Blob/asset kind for stored Composer dist zips; the scope is the dist path.
pub const COMPOSER_DIST_KIND: &str = "composer_dist";

fn json_response(status: StatusCode, body: String, json_headers: bool) -> RegistryResponse {
    let mut res = http::Response::new(axum::body::Body::from(body));
    *res.status_mut() = status;
    if json_headers {
        res.headers_mut()
            .insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/json"));
    }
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

fn query_param(query: Option<&str>, name: &str) -> Option<String> {
    query?.split('&').filter_map(|pair| pair.split_once('=')).find(|&(k, _)| k == name).map(
        |(_, v)| {
            percent_encoding::percent_decode_str(&v.replace('+', " "))
                .decode_utf8_lossy()
                .into_owned()
        },
    )
}

/// Handle `PUT /packages/:vendor/:package` (`handleComposerUpload`): a zip
/// body plus `?version=` (or the archive's `composer.json` version field).
/// Returns the rendered HTTP response.
#[expect(
    clippy::too_many_lines,
    reason = "linear upload transaction keeps protocol ordering auditable"
)]
pub async fn handle_composer_upload(
    mut req: RegistryRequest,
    ctx: &RequestCtx,
    name: &str,
) -> RegistryResponse {
    let bytes = match collect_body(&mut req).await {
        Ok(bytes) => bytes,
        Err(err) => return registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
    };
    if bytes.is_empty() {
        return json_response(StatusCode::BAD_REQUEST, "empty request body".to_string(), false);
    }

    let manifest = read_composer_manifest(&bytes);
    let version = query_param(req.uri().query(), "version")
        .or_else(|| manifest.as_ref().and_then(|m| m.version.clone()))
        .unwrap_or_default();
    if !is_valid_composer_version(&version) {
        return json_response(
            StatusCode::BAD_REQUEST,
            "a valid ?version= or composer.json version is required".to_string(),
            false,
        );
    }
    let manifest_name = manifest.as_ref().and_then(|m| m.name.as_deref());
    if manifest_name.is_some_and(|n| n.to_lowercase() != name.to_lowercase()) {
        return json_response(
            StatusCode::BAD_REQUEST,
            format!(
                "composer.json name {} does not match {name}",
                manifest_name.unwrap_or_default()
            ),
            false,
        );
    }

    let vendor = name.split('/').next().unwrap_or(name).to_string();
    let dist_path = composer_dist_path(name, &version);
    let shasum = sha1_hex_bytes(&bytes);
    let size_bytes = bytes.len() as i64;

    let conflict_ctx = ctx.clone();
    let conflict_version = version.clone();
    let meta_manifest = manifest.clone();
    let meta_name = name.to_string();
    let meta_version = version.clone();
    let asset_scope = dist_path.clone();
    let asset_name = name.to_string();
    let asset_version = version.clone();

    let input = PublishImmutableVersionBlobInput {
        package: NewPackageRef { name: name.to_string(), namespace: Some(vendor) },
        version: version.clone(),
        blob: StoreBlobWithRefInput {
            data: bytes,
            media_type: Some("application/zip".to_string()),
            kind: COMPOSER_DIST_KIND.to_string(),
            scope: dist_path.clone(),
            asset: None,
        },
        kind: COMPOSER_DIST_KIND.to_string(),
        scope: dist_path.clone(),
        metadata_fn: Arc::new(move |stored: &registry::StoredBlob| {
            let mut metadata = Map::new();
            metadata.insert("name".to_string(), json!(meta_name));
            metadata.insert("version".to_string(), json!(meta_version));
            metadata.insert(
                "type".to_string(),
                json!(
                    meta_manifest
                        .as_ref()
                        .and_then(|m| m.kind.clone())
                        .unwrap_or_else(|| "library".to_string())
                ),
            );
            if let Some(require) = meta_manifest.as_ref().and_then(|m| m.require.clone()) {
                metadata.insert(
                    "require".to_string(),
                    json!(
                        require.into_iter().collect::<std::collections::BTreeMap<String, String>>()
                    ),
                );
            }
            metadata.insert(
                "dist".to_string(),
                json!({
                    "reference": digest_bare_hex(&stored.digest),
                    "shasum": shasum,
                }),
            );
            metadata.insert("distDigest".to_string(), json!(stored.digest));
            Value::Object(metadata)
        }),
        size_bytes,
        scan: ScanTag {
            name: Some(name.to_string()),
            version: Some(version.clone()),
            media_type: Some("application/zip".to_string()),
        },
        asset_fn: Some(Arc::new(move |_stored: &registry::StoredBlob| {
            Some(AssetWriteInput {
                role: COMPOSER_DIST_KIND.to_string(),
                package: None,
                scope: Some(asset_scope.clone()),
                path: Some(asset_scope.clone()),
                media_type: Some("application/zip".to_string()),
                size_bytes: None,
                metadata: Some(json!({ "name": asset_name, "version": asset_version })),
            })
        })),
        // Dist zips are immutable: re-push conflicts even after tombstones.
        version_conflict: Some(Arc::new(move |pkg: &PackageRow| {
            let ctx = conflict_ctx.clone();
            let handle = PackageHandle::from(pkg);
            let version = conflict_version.clone();
            Box::pin(async move {
                ctx.data.find_version(&handle, &version).await.ok().flatten().is_some()
            })
        })),
    };

    let success_body = json!({ "name": name, "version": version }).to_string();
    let success = Arc::new(move |_success: &registry::PublishSuccess| {
        let body = success_body.clone();
        Box::pin(async move { json_response(StatusCode::CREATED, body, true) })
            as Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
    });
    let conflict_body = format!("{name} {version} already exists");
    let conflict = Arc::new(move |_pkg: &PackageRow| {
        let body = conflict_body.clone();
        Box::pin(async move { json_response(StatusCode::CONFLICT, body, false) })
            as Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
    });

    match publish_immutable_version_blob_response(ctx, input, Some(success), Some(conflict)).await {
        Ok(res) => res,
        Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
    }
}

/// Bare-hex portion of a stored `sha256:<hex>` digest (`digestHex`).
fn digest_bare_hex(digest: &str) -> String {
    digest.strip_prefix("sha256:").unwrap_or(digest).to_string()
}

// ---- adapter (port of composer-adapter.ts) -------------------------------------------

const JSON_HEADERS: [(&str, &str); 1] = [("content-type", "application/json")];

/// The Composer registry plugin (`ComposerAdapter` / `composerRegistryPlugin`).
pub struct ComposerAdapter {
    descriptor: ModuleDescriptor,
    permission: PermissionResolver,
}

impl std::fmt::Debug for ComposerAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ComposerAdapter")
            .field("descriptor", &self.descriptor)
            .finish_non_exhaustive()
    }
}

impl Default for ComposerAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl ComposerAdapter {
    pub fn new() -> Self {
        let artifact_rule =
            artifact_rule(ArtifactRuleOptions { param: "path", ..Default::default() });
        // `packageRule({ param: "package", normalize })`: combine the vendor
        // segment, strip `.json`/`~dev`, and lowercase — so URL suffixes
        // cannot mint a phantom package identity.
        let package_rule = package_rule(PackageRuleOptions {
            param: "package",
            base: PackageParamOptions {
                normalize: Some(Arc::new(|pkg_param: &str, input: &registry::PermissionInput| {
                    let vendor = input.param("vendor")?;
                    let (pkg, _) = strip_metadata_suffix(pkg_param);
                    Some(format!("{vendor}/{pkg}").to_lowercase())
                })),
                ..Default::default()
            },
        });
        let resolver = by_params(vec![artifact_rule, package_rule]);
        Self {
            descriptor: ModuleDescriptor {
                id: "composer",
                display_name: "Composer",
                mount_segment: "composer",
                aliases: &[],
                capabilities: Capabilities::from_overrides(false, false, false, true),
                accepts_registry_bearer_token: false,
                api_key_headers: &[],
                error_response_kind: ErrorResponseKind::SingleError,
                compressible_content_types: &["application/json"],
            },
            permission: Arc::new(move |method, m| resolver.resolve_action(method, m)),
        }
    }

    fn routes() -> Vec<RouteEntry> {
        vec![
            RouteEntry::new(Method::GET, "/packages.json", "root"),
            RouteEntry::with_flags(
                Method::GET,
                "/p2/:vendor/:package",
                "metadata",
                RouteFlags::none(),
            ),
            RouteEntry::new(Method::GET, "/dist/:path+", "download"),
            RouteEntry::new(Method::PUT, "/packages/:vendor/:package", "upload"),
        ]
    }

    fn base(&self, ctx: &RequestCtx) -> String {
        format!("{}/{}", ctx.base_url, ctx.repo.mount_path)
    }

    async fn require_package(
        &self,
        ctx: &RequestCtx,
        name: &str,
    ) -> Result<Option<PackageRow>, RegistryError> {
        ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, name).await
    }

    /// `GET /packages.json`: the v2 root advertising available packages.
    async fn root(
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
        Ok(text_response_with_etag(
            headers,
            &build_packages_root(&self.base(ctx), &names),
            &JSON_HEADERS,
        ))
    }

    /// `GET /p2/:vendor/:package[.json][~dev]`: one package's metadata
    /// document; stable tags and `~dev` branches are separate documents.
    async fn metadata(
        &self,
        vendor: &str,
        package_param: &str,
        headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let (stripped, dev) = strip_metadata_suffix(package_param);
        let vendor_name = parse_composer_vendor(&vendor.to_lowercase())?;
        let pkg_name = parse_composer_package(&stripped.to_lowercase())?;
        let name = format!("{vendor_name}/{pkg_name}");
        let Some(pkg) = self.require_package(ctx, &name).await? else {
            let body = json!({ "packages": { name: [] } }).to_string();
            let mut res = http::Response::new(axum::body::Body::from(body));
            *res.status_mut() = StatusCode::NOT_FOUND;
            res.headers_mut()
                .insert(header::CONTENT_TYPE, header::HeaderValue::from_static("application/json"));
            return Ok(res);
        };
        let rows = ctx
            .data
            .list_live_versions(
                &PackageHandle::from(&pkg),
                registry::ListVersionsOpts { order_created_desc: true, limit: None },
            )
            .await?;
        let entries: Vec<ComposerVersionEntry> = rows
            .iter()
            .filter_map(|row: &VersionRow| {
                let meta = read_composer_version_meta(&row.metadata)?;
                // Composer fetches stable tags and `~dev` branches separately.
                (dev == meta.version.starts_with("dev-")).then(|| ComposerVersionEntry {
                    time: row.created_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                    meta,
                })
            })
            .collect();
        Ok(text_response_with_etag(
            headers,
            &build_package_metadata(&self.base(ctx), &name, &entries),
            &JSON_HEADERS,
        ))
    }

    /// `GET /dist/<path>`: stream the stored dist zip.
    async fn download(
        &self,
        path: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let asset = ctx.data.find_asset_by_scope(COMPOSER_DIST_KIND, path).await?;
        let Some(asset) = asset else { return Err(Errors::not_found(None)) };
        let blocked = registry::registry_error_response_for_kind(
            ErrorResponseKind::SingleError,
            registry::ErrorEnvelope::new(StatusCode::FORBIDDEN, "dist blocked by scan policy"),
        );
        serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest: asset.digest,
                kind: COMPOSER_DIST_KIND.to_string(),
                scope: path.to_string(),
                content_type: "application/zip".to_string(),
                download_filename: None,
                extra_headers: Vec::new(),
                blocked: Some(blocked),
                req_headers: None,
                etag: None,
                missing: None,
            },
        )
        .await
    }

    /// `PUT /packages/:vendor/:package`: custom upload endpoint. Publishes
    /// under the same normalized identity the permission rule authorized.
    async fn upload(
        &self,
        vendor: &str,
        pkg_param: &str,
        req: RegistryRequest,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let vendor_name = parse_composer_vendor(&vendor.to_lowercase())?;
        let (stripped, _) = strip_metadata_suffix(pkg_param);
        let pkg_name = parse_composer_package(&stripped.to_lowercase())?;
        Ok(handle_composer_upload(req, ctx, &format!("{vendor_name}/{pkg_name}")).await)
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for ComposerAdapter {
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
        // Only the download route declares a param schema (ComposerDistPathSchema).
        if let Some(path) = m.param("path") {
            parse_composer_dist_path(path)?;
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
            "root" => self.root(req.headers(), &ctx).await,
            "metadata" => {
                self.metadata(
                    &params("vendor").unwrap_or_default(),
                    &params("package").unwrap_or_default(),
                    req.headers(),
                    &ctx,
                )
                .await
            }
            "download" => self.download(&params("path").unwrap_or_default(), &ctx).await,
            "upload" => {
                self.upload(
                    &params("vendor").unwrap_or_default(),
                    &params("package").unwrap_or_default(),
                    req,
                    &ctx,
                )
                .await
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
            default_osv_ecosystem: Some("Packagist"),
            dependency_graph: Some(Arc::new(|input: &DependencyScanInput| {
                // `composerDependencyGraph`: require map → name→constraint.
                let deps: Vec<(String, String)> = input
                    .metadata
                    .get("require")
                    .and_then(Value::as_object)
                    .map(|raw| {
                        raw.iter()
                            .filter_map(|(k, v)| v.as_str().map(|c| (k.clone(), c.to_string())))
                            .collect()
                    })
                    .unwrap_or_default();
                DependencyScanResult {
                    deps,
                    osv_ecosystem: Some("Packagist"),
                    purl_type: Some("composer"),
                }
            })),
            referenced_digests: Some(Arc::new(|metadata: &Value| {
                metadata
                    .get("distDigest")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .into_iter()
                    .collect()
            })),
        })
    }
}

// ---- tests (pure cases from the *.test.ts files) --------------------------------------

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
    use super::*;

    #[test]
    fn validates_vendors() {
        assert!(is_valid_composer_vendor("acme"));
        assert!(is_valid_composer_vendor("acme.corp-tools"));
        assert!(!is_valid_composer_vendor(""));
        assert!(!is_valid_composer_vendor("Acme"));
        assert!(!is_valid_composer_vendor("-lead"));
        assert!(!is_valid_composer_vendor("trail-"));
        assert!(!is_valid_composer_vendor("dou--ble")); // vendor allows single separators only
        assert!(!is_valid_composer_vendor(&"a".repeat(101)));
    }

    #[test]
    fn validates_packages() {
        assert!(is_valid_composer_package("psr-log"));
        assert!(is_valid_composer_package("dou--ble-ok"));
        assert!(!is_valid_composer_package(""));
        assert!(!is_valid_composer_package("-x"));
        assert!(!is_valid_composer_package("tri---ple"));
        assert!(!is_valid_composer_package("x-"));
        assert!(!is_valid_composer_package("UPPER"));
    }

    #[test]
    fn validates_versions_and_dist_paths() {
        assert!(is_valid_composer_version("1.0.0"));
        assert!(is_valid_composer_version("v1.2.3-beta.1+meta"));
        assert!(is_valid_composer_version("dev-main"));
        assert!(is_valid_composer_version("dev-feat/x"));
        assert!(!is_valid_composer_version("dev-/x"));
        assert!(!is_valid_composer_version("dev-x/"));
        assert!(!is_valid_composer_version("1."));
        assert!(!is_valid_composer_version("v-.1"));
        assert!(!is_valid_composer_version(""));

        assert!(is_valid_composer_dist_path("acme/demo/1.0.0.zip"));
        assert!(is_valid_composer_dist_path("acme/demo/dev-main.zip"));
        assert!(!is_valid_composer_dist_path("/abs/acme/demo/1.0.zip"));
        assert!(!is_valid_composer_dist_path("acme/demo/1.0.rar"));
        assert!(!is_valid_composer_dist_path("Acme/demo/1.0.zip"));
        assert!(!is_valid_composer_dist_path("acme/../demo/1.0.zip"));
    }

    #[test]
    fn strips_metadata_suffixes() {
        assert_eq!(strip_metadata_suffix("acme/demo"), ("acme/demo", false));
        assert_eq!(strip_metadata_suffix("acme/demo.json"), ("acme/demo", false));
        assert_eq!(strip_metadata_suffix("acme/demo~dev"), ("acme/demo", true));
        // TS strips `.json` first in one pass; `.json~dev` only sheds `~dev`.
        assert_eq!(strip_metadata_suffix("acme/demo.json~dev"), ("acme/demo.json", true));
    }

    fn zip_with_member(path: &str, contents: &[u8], deflate: bool) -> Vec<u8> {
        use std::io::Write as _;
        use zip::write::SimpleFileOptions;
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut buf);
            let options = if deflate {
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated)
            } else {
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored)
            };
            writer.start_file(path, options).expect("zip entry");
            writer.write_all(contents).expect("zip write");
            writer.finish().expect("zip finish");
        }
        buf.into_inner()
    }

    #[test]
    fn reads_shallowest_composer_json() {
        let nested = br#"{"name":"wrong/wrong","version":"9.9.9"}"#;
        let root = br#"{"name":"acme/demo","version":"1.2.3","type":"library","require":{"php":">=8.1","ext-json":"*"}}"#;
        // The zip crate writes sequentially, so both members go into one
        // archive; the shallowest entry must win.
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            use std::io::Write as _;
            use zip::write::SimpleFileOptions;
            let mut writer = zip::ZipWriter::new(&mut buf);
            let options = SimpleFileOptions::default();
            writer.start_file("deep/dir/composer.json", options).unwrap();
            writer.write_all(nested).unwrap();
            writer.start_file("composer.json", options).unwrap();
            writer.write_all(root).unwrap();
            writer.finish().unwrap();
        }
        let zip = buf.into_inner();

        let manifest = read_composer_manifest(&zip).expect("manifest");
        assert_eq!(manifest.name.as_deref(), Some("acme/demo"));
        assert_eq!(manifest.version.as_deref(), Some("1.2.3"));
        assert_eq!(manifest.require.as_ref().map(|r| r.len()), Some(2));

        // Stored (non-deflated) archives work too.
        let stored = zip_with_member("composer.json", br#"{"name":"a/b","version":"2.0"}"#, false);
        let manifest = read_composer_manifest(&stored).expect("stored");
        assert_eq!(manifest.name.as_deref(), Some("a/b"));

        // No composer.json / invalid json → None.
        assert!(read_composer_manifest(b"junk").is_none());
        assert!(read_composer_manifest(&zip_with_member("other.txt", b"x", false)).is_none());
        assert!(
            read_composer_manifest(&zip_with_member("composer.json", b"not json", false)).is_none()
        );
    }

    #[test]
    fn reconstructs_stored_metadata() {
        let metadata = json!({
            "name": "acme/demo",
            "version": "1.0.0",
            "type": "library",
            "require": { "php": ">=8.1" },
            "dist": { "reference": "abc123", "shasum": "def456" },
            "distDigest": "sha256:789",
        });
        let meta = read_composer_version_meta(&metadata).expect("meta");
        assert_eq!(meta.name, "acme/demo");
        assert_eq!(meta.kind, "library");
        assert_eq!(meta.require.as_ref().map(|r| r.len()), Some(1));
        assert_eq!(meta.dist.reference, "abc123");

        // Missing fields → None; unknown keys ignored; type defaults.
        assert!(read_composer_version_meta(&json!({ "name": "a/b" })).is_none());
        let minimal = json!({
            "name": "a/b", "version": "1.0",
            "dist": { "reference": "r", "shasum": "s" }, "distDigest": "d",
            "surprise": true,
        });
        let meta = read_composer_version_meta(&minimal).expect("minimal");
        assert_eq!(meta.kind, "library");
        assert_eq!(meta.require, None);
    }

    #[test]
    fn builds_metadata_documents() {
        let root = build_packages_root(
            "https://reg.example/repo",
            &["acme/b".to_string(), "acme/a".to_string()],
        );
        assert!(root.contains("\"metadata-url\":\"https://reg.example/repo/p2/%package%.json\""));
        assert!(root.contains("\"available-packages\":[\"acme/b\",\"acme/a\"]"));

        let meta = ComposerVersionMeta {
            name: "acme/demo".into(),
            version: "1.0.0".into(),
            kind: "library".into(),
            require: Some(vec![("php".into(), ">=8.1".into())]),
            dist: ComposerDist { reference: "ref1".into(), shasum: "sum1".into() },
            dist_digest: "sha256:x".into(),
        };
        let doc = build_package_metadata(
            "https://reg.example/repo",
            "acme/demo",
            &[ComposerVersionEntry { meta, time: "2026-01-01T00:00:00Z".into() }],
        );
        assert!(doc.contains("\"url\":\"https://reg.example/repo/dist/acme/demo/1.0.0.zip\""));
        assert!(doc.contains("\"shasum\":\"sum1\""));
        assert!(doc.contains("\"time\":\"2026-01-01T00:00:00Z\""));

        // Empty version list renders an empty packages array.
        let doc = build_package_metadata("base", "acme/empty", &[]);
        assert!(doc.contains("\"acme/empty\":[]"));
    }

    #[test]
    fn route_table_shape() {
        let routes = ComposerAdapter::routes();
        assert_eq!(routes.len(), 4);
        assert_eq!(routes[0].pattern, "/packages.json");
        assert_eq!(routes[1].pattern, "/p2/:vendor/:package");

        assert_eq!(routes[2].handler_id, "download");
        assert_eq!(routes[3].method, Method::PUT);
        assert_eq!(routes[3].handler_id, "upload");
    }

    #[test]
    fn descriptor_shape() {
        let d = ComposerAdapter::new().descriptor;
        assert_eq!(d.id, "composer");
        assert_eq!(d.display_name, "Composer");
        assert_eq!(d.mount_segment, "composer");
        assert!(d.capabilities.virtualizable);
        assert!(!d.capabilities.proxyable);
        assert_eq!(d.compressible_content_types, ["application/json"]);
        assert_eq!(d.error_response_kind, ErrorResponseKind::SingleError);
    }

    #[test]
    fn required_permission_scopes_and_validates() {
        use registry::compile_routes;
        let adapter = ComposerAdapter::new();
        let routes = compile_routes(ComposerAdapter::routes());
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

        // Dist downloads resolve an artifact-scoped permission via path.
        let m = route_match("download", &[("path", "acme/demo/1.0.0.zip")]);
        let perm = (adapter.permission)(&Method::GET, &m);
        assert!(matches!(perm.action, types::Action::Read));

        // Upload requires write, scoped to the normalized vendor/package.
        let upload_perm = (adapter.permission)(
            &Method::PUT,
            &route_match("upload", &[("vendor", "ACME"), ("package", "Demo.json")]),
        );
        assert!(matches!(upload_perm.action, types::Action::Write));
        let resource = upload_perm.resource.expect("scoped resource");
        let registry::PermissionResource::Package { package_name, .. } = resource else {
            panic!("package-scoped permission");
        };
        assert_eq!(package_name, "acme/demo");

        // Invalid dist paths reject before permission resolution.
        let bad = parse_composer_dist_path("../evil.zip").err().expect("reject bad path");
        assert_eq!(bad.status, StatusCode::BAD_REQUEST);
        assert_eq!(bad.code, RegistryErrorCode::NameInvalid);
    }

    #[test]
    fn scan_provider_extracts_require_map() {
        let provider = ComposerAdapter::new().scan_provider().expect("provider");
        let result = (provider.dependency_graph.expect("graph"))(&DependencyScanInput {
            metadata: json!({ "require": { "php": ">=8.1", "skip": 7 } }),
        });
        assert_eq!(result.deps, vec![("php".to_string(), ">=8.1".to_string())]);
        assert_eq!(result.osv_ecosystem, Some("Packagist"));
        assert_eq!(result.purl_type, Some("composer"));

        let digests =
            (provider.referenced_digests.expect("digests"))(&json!({ "distDigest": "sha256:aa" }));
        assert_eq!(digests, vec!["sha256:aa".to_string()]);
    }

    #[test]
    fn parses_query_version_params() {
        assert_eq!(query_param(Some("version=1.0&x=2"), "version").as_deref(), Some("1.0"));
        assert_eq!(query_param(Some("ver=1"), "version"), None);
        assert_eq!(query_param(None, "version"), None);
        assert_eq!(
            query_param(Some("version=1.0%20beta+x"), "version").as_deref(),
            Some("1.0 beta x")
        );
    }
}
