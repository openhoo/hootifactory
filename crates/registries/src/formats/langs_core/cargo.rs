//! Cargo sparse-index registry adapter — port of `packages/registry-cargo/src`.
//!
//! Implements the crates.io sparse protocol: `config.json`, sharded index
//! paths (`<prefix>/<crate>` rendering stored index entries as JSON lines),
//! publish (`PUT /api/v1/crates/new` with the length-prefixed
//! metadata+`.crate` framing), download, yank/unyank and owners endpoints.
//! Stored versions keep strict `{ index, crateDigest }` metadata where
//! `index` is the exact sparse-index entry.
//!
//! Capabilities: `virtualizable` only — no proxy ingest/fetch-through and no
//! virtual metadata merge are implemented (parity with the TS adapter).

use std::collections::HashSet;
use std::sync::Arc;

use bytes::Bytes;
use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use http::{Method, StatusCode};
use registry::{
    Capabilities, ErrorResponseKind, ModuleDescriptor, NewPackageRef, PackageHandle, Permission,
    PublishImmutableVersionBlobInput, RegistryPlugin, RegistryRequest, RegistryResponse,
    RequestCtx, RouteEntry, RouteMatch, ScanProvider, ScanTag, ServeRegistryBlobOptions,
    StoreBlobWithRefInput, artifact_permission, bearer_auth_challenge, package_permission,
    publish_immutable_version_blob_response, read_write_permission,
    registry_error_to_module_response, serve_registry_blob,
};
use serde_json::{Map, Value, json};

// ---- cargo-validation (port of cargo-validation.ts) -------------------------

/// Cargo sparse-index path sharding for a crate name (`cargoIndexPath`).
pub fn cargo_index_path(name: &str) -> String {
    let n = name.to_lowercase();
    match n.len() {
        0 => n,
        1 => format!("1/{n}"),
        2 => format!("2/{n}"),
        3 => format!("3/{}/{}", &n[..1], n),
        _ => format!("{}/{}/{}", &n[..2], &n[2..4], n),
    }
}

pub fn is_valid_cargo_crate_name(name: &str) -> bool {
    static RE: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| crate::static_regex(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$"));
    RE.is_match(name)
}

pub fn is_valid_cargo_version(version: &str) -> bool {
    static RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        crate::static_regex(
            r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$",
        )
    });
    static NUMERIC_RE: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| crate::static_regex(r"^\d+$"));
    static CANONICAL_NUM_RE: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| crate::static_regex(r"^(0|[1-9]\d*)$"));
    let Some(caps) = RE.captures(version) else { return false };
    // Numeric prerelease identifiers reject leading zeros (`01`).
    match caps.get(4) {
        None => true,
        Some(pre) => pre
            .as_str()
            .split('.')
            .filter(|part| !part.is_empty())
            .all(|part| !NUMERIC_RE.is_match(part) || CANONICAL_NUM_RE.is_match(part)),
    }
}

/// `cargoVersionIdentity`: strip build metadata.
pub fn cargo_version_identity(version: &str) -> String {
    version.split('+').next().unwrap_or(version).to_string()
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// One parsed publish dependency (`CargoDependencySchema` loose shape; unknown
/// keys never reach the index entry so they are dropped here).
#[derive(Clone, Debug, PartialEq)]
pub struct CargoDependency {
    pub name: String,
    pub version_req: String,
    pub features: Vec<String>,
    pub optional: bool,
    pub default_features: bool,
    pub target: Option<String>,
    pub kind: Option<String>,
    pub registry: Option<String>,
    pub explicit_name_in_toml: Option<String>,
}

/// Parsed publish metadata (`CargoPublishMetadataSchema` loose shape).
#[derive(Clone, Debug, PartialEq)]
pub struct CargoPublishMetadata {
    pub name: String,
    pub vers: String,
    pub deps: Option<Vec<CargoDependency>>,
    pub features: Option<Map<String, Value>>,
    pub links: Option<String>,
    pub rust_version: Option<String>,
}

/// Strict index dependency entry (`CargoIndexDependencySchema`).
#[derive(Clone, Debug, PartialEq)]
pub struct CargoIndexDependency {
    pub name: String,
    pub req: String,
    #[allow(dead_code)]
    pub features: Vec<String>,
    #[allow(dead_code)]
    pub optional: bool,
    #[allow(dead_code)]
    pub default_features: bool,
    #[allow(dead_code)]
    pub target: Option<String>,
    #[allow(dead_code)]
    pub kind: String,
    #[allow(dead_code)]
    pub registry: Option<String>,
    pub package: Option<String>,
}

/// Strict sparse index entry (`CargoIndexEntrySchema`).
#[derive(Clone, Debug, PartialEq)]
pub struct CargoIndexEntry {
    pub name: String,
    pub vers: String,
    pub deps: Vec<CargoIndexDependency>,
    #[allow(dead_code)]
    pub cksum: String,
    #[allow(dead_code)]
    pub features: Map<String, Value>,
    #[allow(dead_code)]
    pub yanked: bool,
}

/// Stored version metadata (`CargoVersionMetaSchema`).
#[derive(Clone, Debug, PartialEq)]
pub struct CargoVersionMeta {
    pub index: CargoIndexEntry,
    pub crate_digest: String,
}

const MAX_DEPS: usize = 512;
const MAX_FEATURE_ITEMS: usize = 256;

fn schema_error(code: RegistryErrorCode, message: &str, issue: &str) -> RegistryError {
    RegistryError::new(StatusCode::BAD_REQUEST, code, message).with_detail(json!({
        "formErrors": [],
        "fieldErrors": {},
        "properties": { "input": [{ "code": "custom", "path": [], "message": issue }] },
    }))
}

fn string_in_range(value: &Value, min: usize, max: usize) -> Option<&str> {
    let s = value.as_str()?;
    (s.len() >= min && s.len() <= max).then_some(s)
}

fn validate_feature_list(value: &Value) -> bool {
    value
        .as_array()
        .map(|items| {
            items.len() <= MAX_FEATURE_ITEMS
                && items.iter().all(|item| string_in_range(item, 1, 128).is_some())
        })
        .unwrap_or(false)
}

fn validate_feature_map(value: &Value) -> bool {
    match value.as_object() {
        Some(map) => map.values().all(validate_feature_list),
        None => false,
    }
}

fn parse_dependency(value: &Value) -> Option<CargoDependency> {
    let obj = value.as_object()?;
    let name = string_in_range(obj.get("name")?, 1, 64)?;
    if !is_valid_cargo_crate_name(name) {
        return None;
    }
    let version_req = string_in_range(obj.get("version_req")?, 1, 256)?;
    let features = match obj.get("features") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => {
            let items = v.as_array()?;
            if items.len() > MAX_FEATURE_ITEMS {
                return None;
            }
            let parsed: Option<Vec<String>> = items
                .iter()
                .map(|item| string_in_range(item, 1, 128).map(str::to_string))
                .collect();
            parsed?
        }
    };
    let optional = match obj.get("optional") {
        None | Some(Value::Null) => false,
        Some(v) => v.as_bool()?,
    };
    let default_features = match obj.get("default_features") {
        None | Some(Value::Null) => true,
        Some(v) => v.as_bool()?,
    };
    let target = match obj.get("target") {
        None | Some(Value::Null) => None,
        Some(v) => Some(string_in_range(v, 1, 256)?.to_string()),
    };
    let kind = match obj.get("kind") {
        None | Some(Value::Null) => None,
        Some(v) => Some(string_in_range(v, 1, 32)?.to_string()),
    };
    let registry = match obj.get("registry") {
        None | Some(Value::Null) => None,
        Some(v) => Some(string_in_range(v, 1, 2048)?.to_string()),
    };
    let explicit_name_in_toml = match obj.get("explicit_name_in_toml") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = string_in_range(v, 1, 64)?;
            if !is_valid_cargo_crate_name(s) {
                return None;
            }
            Some(s.to_string())
        }
    };
    Some(CargoDependency {
        name: name.to_string(),
        version_req: version_req.to_string(),
        features,
        optional,
        default_features,
        target,
        kind,
        registry,
        explicit_name_in_toml,
    })
}

/// Validate + parse a publish payload against `CargoPublishMetadataSchema`.
fn parse_publish_metadata(value: &Value) -> Result<CargoPublishMetadata, RegistryError> {
    let fail_error = |issue: &str| {
        schema_error(RegistryErrorCode::ManifestInvalid, "invalid publish metadata", issue)
    };
    let fail = |issue: &str| Err(fail_error(issue));
    let Some(obj) = value.as_object() else { return fail("expected an object") };
    let Some(name) = obj.get("name").and_then(Value::as_str) else {
        return fail("invalid crate name");
    };
    if !(!name.is_empty() && name.len() <= 64 && is_valid_cargo_crate_name(name)) {
        return fail("invalid crate name");
    }
    let Some(vers) = obj.get("vers").and_then(Value::as_str) else { return fail("invalid SemVer") };
    if !(!vers.is_empty() && vers.len() <= 256 && is_valid_cargo_version(vers)) {
        return fail("invalid SemVer");
    }
    let deps = match obj.get("deps") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let items = v.as_array().ok_or_else(|| {
                schema_error(
                    RegistryErrorCode::ManifestInvalid,
                    "invalid publish metadata",
                    "invalid deps",
                )
            })?;
            if items.len() > MAX_DEPS {
                return fail("too many deps");
            }
            let parsed: Option<Vec<CargoDependency>> = items.iter().map(parse_dependency).collect();
            Some(parsed.ok_or_else(|| {
                schema_error(
                    RegistryErrorCode::ManifestInvalid,
                    "invalid publish metadata",
                    "invalid dep",
                )
            })?)
        }
    };
    let features = match obj.get("features") {
        None | Some(Value::Null) => None,
        Some(v) => {
            if !validate_feature_map(v) {
                return fail("invalid features");
            }
            v.as_object().cloned()
        }
    };
    let links = match obj.get("links") {
        None | Some(Value::Null) => None,
        Some(v) => {
            Some(string_in_range(v, 1, 128).ok_or_else(|| fail_error("invalid links"))?.to_string())
        }
    };
    let rust_version = match obj.get("rust_version") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            string_in_range(v, 1, 128)
                .ok_or_else(|| fail_error("invalid rust_version"))?
                .to_string(),
        ),
    };
    Ok(CargoPublishMetadata {
        name: name.to_string(),
        vers: vers.to_string(),
        deps,
        features,
        links,
        rust_version,
    })
}

fn parse_index_dependency(value: &Value) -> Option<CargoIndexDependency> {
    const KEYS: [&str; 9] = [
        "name",
        "req",
        "features",
        "optional",
        "default_features",
        "target",
        "kind",
        "registry",
        "package",
    ];
    let obj = value.as_object()?;
    if obj.len() != KEYS.len() || !obj.keys().all(|k| KEYS.contains(&k.as_str())) {
        return None;
    }
    let name = string_in_range(obj.get("name")?, 1, 64)?;
    if !is_valid_cargo_crate_name(name) {
        return None;
    }
    let req = string_in_range(obj.get("req")?, 1, 256)?;
    let features_value = obj.get("features")?;
    if !validate_feature_list(features_value) {
        return None;
    }
    let features = features_value
        .as_array()?
        .iter()
        .map(|item| item.as_str().unwrap_or_default().to_string())
        .collect();
    let optional = obj.get("optional")?.as_bool()?;
    let default_features = obj.get("default_features")?.as_bool()?;
    let target = match obj.get("target")? {
        Value::Null => None,
        v => Some(string_in_range(v, 1, 256)?.to_string()),
    };
    let kind = string_in_range(obj.get("kind")?, 1, 32)?;
    let registry = match obj.get("registry")? {
        Value::Null => None,
        v => Some(string_in_range(v, 1, 2048)?.to_string()),
    };
    let package = match obj.get("package")? {
        Value::Null => None,
        v => {
            let s = string_in_range(v, 1, 64)?;
            if !is_valid_cargo_crate_name(s) {
                return None;
            }
            Some(s.to_string())
        }
    };
    Some(CargoIndexDependency {
        name: name.to_string(),
        req: req.to_string(),
        features,
        optional,
        default_features,
        target,
        kind: kind.to_string(),
        registry,
        package,
    })
}

fn parse_index_entry(value: &Value) -> Option<CargoIndexEntry> {
    const REQUIRED: [&str; 6] = ["name", "vers", "deps", "cksum", "features", "yanked"];
    const OPTIONAL: [&str; 2] = ["links", "rust_version"];
    let obj = value.as_object()?;
    for key in REQUIRED {
        if !obj.contains_key(key) {
            return None;
        }
    }
    if !obj.keys().all(|k| REQUIRED.contains(&k.as_str()) || OPTIONAL.contains(&k.as_str())) {
        return None;
    }
    let name = string_in_range(obj.get("name")?, 1, 64)?;
    if !is_valid_cargo_crate_name(name) {
        return None;
    }
    let vers = string_in_range(obj.get("vers")?, 1, 256)?;
    if !is_valid_cargo_version(vers) {
        return None;
    }
    let deps_value = obj.get("deps")?;
    let deps_items = deps_value.as_array()?;
    if deps_items.len() > MAX_DEPS {
        return None;
    }
    let deps: Option<Vec<CargoIndexDependency>> =
        deps_items.iter().map(parse_index_dependency).collect();
    let cksum = string_in_range(obj.get("cksum")?, 64, 64)?;
    if !is_sha256_hex(cksum) {
        return None;
    }
    let features = obj.get("features")?;
    if !validate_feature_map(features) {
        return None;
    }
    let yanked = obj.get("yanked")?.as_bool()?;
    for key in OPTIONAL {
        if let Some(v) = obj.get(key) {
            string_in_range(v, 1, 128)?;
        }
    }
    Some(CargoIndexEntry {
        name: name.to_string(),
        vers: vers.to_string(),
        deps: deps?,
        cksum: cksum.to_string(),
        features: features.as_object()?.clone(),
        yanked,
    })
}

/// `parseCargoVersionMeta`: strict `{ index, crateDigest }` object.
pub fn parse_cargo_version_meta(value: &Value) -> Option<CargoVersionMeta> {
    let obj = value.as_object()?;
    if obj.len() != 2 || !obj.contains_key("index") || !obj.contains_key("crateDigest") {
        return None;
    }
    let index = parse_index_entry(&obj["index"])?;
    let crate_digest = obj["crateDigest"].as_str()?;
    if !(crate_digest.len() == 71
        && crate_digest.starts_with("sha256:")
        && is_sha256_hex(&crate_digest[7..]))
    {
        return None;
    }
    Some(CargoVersionMeta { index, crate_digest: crate_digest.to_string() })
}

/// `readCargoIndexEntry`: LOOSE lookup of `metadata.index` as a JSON object —
/// no schema revalidation (the sparse index serves entries verbatim).
pub fn read_cargo_index_entry(value: &Value) -> Option<&Map<String, Value>> {
    value.as_object()?.get("index")?.as_object()
}

// ---- cargo-publish (port of cargo-publish.ts) --------------------------------

/// `parseCargoPublishBody` over the length-prefixed framing:
/// `u32 jsonLen | json | u32 crateLen | crate`.
pub fn parse_cargo_publish_body(
    buf: &[u8],
) -> Result<(CargoPublishMetadata, &[u8]), RegistryError> {
    let manifest_invalid = |reason: &str| {
        RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::ManifestInvalid,
            "manifest invalid",
        )
        .with_detail(json!({ "reason": reason }))
    };
    if buf.len() < 4 {
        return Err(manifest_invalid("truncated publish header"));
    }

    let mut off = 0usize;
    let json_len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    off += 4;
    if off + json_len + 4 > buf.len() {
        return Err(manifest_invalid("truncated publish metadata"));
    }

    let raw_metadata: Value = serde_json::from_slice(&buf[off..off + json_len])
        .map_err(|_| manifest_invalid("invalid publish metadata json"))?;
    off += json_len;

    let crate_len =
        u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
    off += 4;
    if off + crate_len != buf.len() {
        return Err(manifest_invalid("crate length does not match body"));
    }

    let metadata = parse_publish_metadata(&raw_metadata)?;
    Ok((metadata, &buf[off..off + crate_len]))
}

/// `cargoBlobScope`.
pub fn cargo_blob_scope(name: &str, version: &str) -> String {
    format!("{name}@{version}.crate")
}

/// `buildCargoIndexEntry`: render the sparse-index entry, applying renamed
/// dependency semantics (`name` = alias used in Cargo.toml, `package` = real
/// crate).
pub fn build_cargo_index_entry(metadata: &CargoPublishMetadata, checksum: &str) -> Value {
    let deps: Vec<Value> = metadata
        .deps
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|dep| {
            let renamed_name = match &dep.explicit_name_in_toml {
                Some(alias) if *alias != dep.name => Some(alias.clone()),
                _ => None,
            };
            json!({
                "name": renamed_name.clone().unwrap_or_else(|| dep.name.clone()),
                "req": dep.version_req,
                "features": dep.features,
                "optional": dep.optional,
                "default_features": dep.default_features,
                "target": dep.target,
                "kind": dep.kind.clone().unwrap_or_else(|| "normal".to_string()),
                "registry": dep.registry,
                "package": renamed_name.map(|alias| {
                    let _ = alias;
                    dep.name.clone()
                }),
            })
        })
        .collect();
    let mut entry = json!({
        "name": metadata.name,
        "vers": metadata.vers,
        "deps": deps,
        "cksum": checksum,
        "features": metadata.features.clone().unwrap_or_default(),
        "yanked": false,
    });
    if let Some(links) = &metadata.links {
        entry["links"] = json!(links);
    }
    if let Some(rust_version) = &metadata.rust_version {
        entry["rust_version"] = json!(rust_version);
    }
    entry
}

// ---- cargo-owners (port of cargo-owners.ts) ----------------------------------

/// `cargoOwnerId`: first 8 hex chars of the dash-stripped user id, as u32
/// (JS `parseInt(slice, 16)` semantics: longest valid hex prefix).
pub fn cargo_owner_id(user_id: &str) -> u32 {
    let cleaned: String = user_id.chars().filter(|c| *c != '-').collect();
    let prefix: String = cleaned.chars().take(8).collect();
    let hex_end = prefix
        .char_indices()
        .find(|(_, c)| !c.is_ascii_hexdigit())
        .map(|(i, _)| i)
        .unwrap_or(prefix.len());
    u32::from_str_radix(&prefix[..hex_end], 16).unwrap_or(0)
}

/// `buildCargoOwnersBody`: dedupe publishers by id, first occurrence wins.
pub fn build_cargo_owners_body(rows: &[registry::Publisher]) -> Value {
    let mut seen: HashSet<String> = HashSet::new();
    let mut users: Vec<Value> = Vec::new();
    for row in rows {
        if !seen.insert(row.id.clone()) {
            continue;
        }
        users.push(json!({
            "id": cargo_owner_id(&row.id),
            "login": row.login,
            "name": row.name,
        }));
    }
    json!({ "users": users })
}

/// `parseCargoOwnersRequest` over raw body bytes.
pub fn parse_cargo_owners_request(body: &[u8]) -> Result<Vec<String>, RegistryError> {
    let raw: Value = serde_json::from_slice(body).map_err(|_| {
        RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::ManifestInvalid,
            "manifest invalid",
        )
        .with_detail(json!({ "reason": "invalid owners request json" }))
    })?;
    let fail = || {
        Err(schema_error(
            RegistryErrorCode::ManifestInvalid,
            "invalid owners request",
            "invalid owners request",
        ))
    };
    let Some(users) = raw.get("users").and_then(Value::as_array) else { return fail() };
    if users.len() > 100 {
        return fail();
    }
    let mut out = Vec::with_capacity(users.len());
    for user in users {
        match string_in_range(user, 1, 256) {
            Some(s) => out.push(s.to_string()),
            None => return fail(),
        }
    }
    Ok(out)
}

/// `buildCargoOwnersUpdateBody`.
pub fn build_cargo_owners_update_body(user_count: usize, action: &str) -> Value {
    let verb = if action == "add" { "added" } else { "removed" };
    json!({
        "ok": true,
        "msg": format!(
            "{user_count} requested owner(s) {verb}; crate owners are managed through Hootifactory repository permissions"
        ),
    })
}

// ---- cargo-publish-lifecycle (port of cargo-publish-lifecycle.ts) ------------
/// Local JSON response helper (registry's `json_status_response` is private).
fn json_status_response(status: StatusCode, body: &Value) -> RegistryResponse {
    let text = serde_json::to_string(body).unwrap_or_else(|_| "null".to_string());
    let mut res = http::Response::new(axum::body::Body::from(text));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static("application/json"));
    res
}

/// Bare-hex portion of a stored `sha256:<hex>` digest (`digestHex`).
fn digest_hex(digest: &str) -> String {
    digest.strip_prefix("sha256:").unwrap_or(digest).to_string()
}

/// `cargoVersionAlreadyPublished`: build-metadata-insensitive identity match.
pub fn cargo_version_already_published(versions: &[String], candidate: &str) -> bool {
    let identity = cargo_version_identity(candidate);
    versions.iter().any(|version| cargo_version_identity(version) == identity)
}

/// `buildCargoPublishedMetadata`.
pub fn build_cargo_published_metadata(index: Value, digest: &str) -> Value {
    json!({ "index": index, "crateDigest": digest })
}

/// `handleCargoPublish`.
pub async fn handle_cargo_publish(
    body_bytes: &[u8],
    ctx: &RequestCtx,
) -> Result<RegistryResponse, RegistryError> {
    let (meta, crate_bytes) = parse_cargo_publish_body(body_bytes)?;

    let name = meta.name.to_lowercase();
    let scope = cargo_blob_scope(&name, &meta.vers);

    let conflict_ctx = ctx.clone();
    let conflict_vers = meta.vers.clone();
    let entry_meta = meta.clone();
    let asset_name = name.clone();
    let asset_vers = meta.vers.clone();
    let asset_scope = scope.clone();

    let input = PublishImmutableVersionBlobInput {
        package: NewPackageRef { name: name.clone(), namespace: None },
        version: meta.vers.clone(),
        blob: StoreBlobWithRefInput {
            data: Bytes::from(crate_bytes.to_vec()),
            media_type: Some("application/octet-stream".to_string()),
            kind: "generic_file".to_string(),
            scope: scope.clone(),
            asset: None,
        },
        kind: "generic_file".to_string(),
        scope,
        metadata_fn: Arc::new(move |stored: &registry::StoredBlob| {
            let index = build_cargo_index_entry(&entry_meta, &digest_hex(&stored.digest));
            build_cargo_published_metadata(index, &stored.digest)
        }),
        size_bytes: crate_bytes.len() as i64,
        scan: ScanTag {
            name: Some(name.clone()),
            version: Some(meta.vers.clone()),
            media_type: Some("application/octet-stream".to_string()),
        },
        asset_fn: Some(Arc::new(move |stored: &registry::StoredBlob| {
            Some(registry::AssetWriteInput {
                role: "cargo_crate".to_string(),
                package: None,
                scope: Some(asset_scope.clone()),
                path: Some(format!("{asset_name}-{asset_vers}.crate")),
                media_type: Some("application/octet-stream".to_string()),
                size_bytes: None,
                metadata: Some(json!({ "checksum": digest_hex(&stored.digest) })),
            })
        })),
        version_conflict: Some(Arc::new(move |pkg: &registry::PackageRow| {
            let ctx = conflict_ctx.clone();
            let handle = PackageHandle::from(pkg);
            let vers = conflict_vers.clone();
            Box::pin(async move {
                match ctx.data.list_version_names(&handle).await {
                    Ok(names) => cargo_version_already_published(&names, &vers),
                    Err(_) => false,
                }
            })
        })),
    };

    let success = Arc::new(|_success: &registry::PublishSuccess| {
        Box::pin(std::future::ready(cargo_publish_success_response()))
            as std::pin::Pin<Box<dyn std::future::Future<Output = RegistryResponse> + Send>>
    });
    let conflict = Arc::new(|_pkg: &registry::PackageRow| {
        Box::pin(std::future::ready(cargo_error_response(
            StatusCode::CONFLICT,
            "version already exists",
        ))) as std::pin::Pin<Box<dyn std::future::Future<Output = RegistryResponse> + Send>>
    });

    publish_immutable_version_blob_response(ctx, input, Some(success), Some(conflict)).await
}

/// `cargoError`: errorsDetail-shaped manual response.
pub fn cargo_error_response(status: StatusCode, detail: &str) -> RegistryResponse {
    json_status_response(status, &json!({ "errors": [{ "detail": detail }] }))
}

/// `cargoPublishSuccessResponse`.
pub fn cargo_publish_success_response() -> RegistryResponse {
    json_status_response(
        StatusCode::OK,
        &json!({ "warnings": { "invalid_categories": [], "invalid_badges": [], "other": [] } }),
    )
}

async fn collect_body(req: &mut RegistryRequest) -> Result<Vec<u8>, RegistryError> {
    use axum::body::Body;
    use futures::StreamExt;
    let body = std::mem::replace(req.body_mut(), Body::empty());
    let mut stream = body.into_data_stream();
    let mut out: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|err| {
            RegistryError::new(
                StatusCode::BAD_REQUEST,
                RegistryErrorCode::Unsupported,
                format!("request body read failed: {err}"),
            )
        })?;
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

// ---- adapter ----------------------------------------------------------------

fn cargo_dependency_graph(metadata: &Value) -> Vec<(String, String)> {
    let Some(parsed) = parse_cargo_version_meta(metadata) else { return Vec::new() };
    parsed
        .index
        .deps
        .iter()
        .map(|dep| (dep.package.clone().unwrap_or_else(|| dep.name.clone()), dep.req.clone()))
        .collect()
}

/// The Cargo registry adapter (`CargoAdapter`).
#[derive(Debug)]
pub struct CargoAdapter {
    descriptor: ModuleDescriptor,
}

impl Default for CargoAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl CargoAdapter {
    pub fn new() -> Self {
        Self {
            descriptor: ModuleDescriptor {
                id: "cargo",
                display_name: "Cargo",
                mount_segment: "cargo",
                aliases: &[],
                capabilities: Capabilities::from_overrides(false, false, false, true),
                accepts_registry_bearer_token: false,
                api_key_headers: &[],
                error_response_kind: ErrorResponseKind::ErrorsDetail,
                compressible_content_types: &["application/json", "text/plain"],
            },
        }
    }

    fn routes() -> Vec<RouteEntry> {
        vec![
            RouteEntry::new(Method::GET, "/config.json", "config"),
            RouteEntry::new(Method::PUT, "/api/v1/crates/new", "publish"),
            RouteEntry::new(Method::GET, "/api/v1/crates/:crate/:version/download", "download"),
            RouteEntry::new(Method::DELETE, "/api/v1/crates/:crate/:version/yank", "yank"),
            RouteEntry::new(Method::PUT, "/api/v1/crates/:crate/:version/unyank", "unyank"),
            RouteEntry::new(Method::GET, "/api/v1/crates/:crate/owners", "ownersList"),
            RouteEntry::new(Method::PUT, "/api/v1/crates/:crate/owners", "ownersAdd"),
            RouteEntry::new(Method::DELETE, "/api/v1/crates/:crate/owners", "ownersRemove"),
            RouteEntry::new(Method::GET, "/:path+", "index"),
        ]
    }

    /// `findCrate`: packages are stored lowercased at publish time.
    async fn find_crate(
        &self,
        ctx: &RequestCtx,
        name: &str,
    ) -> Result<Option<registry::PackageRow>, RegistryError> {
        ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &name.to_lowercase()).await
    }

    async fn require_crate(
        &self,
        ctx: &RequestCtx,
        name: &str,
    ) -> Result<registry::PackageRow, RegistryError> {
        self.find_crate(ctx, name).await?.ok_or_else(|| Errors::not_found(None))
    }

    /// Test/exact-parity mirror of the TS byParams permission rules. The
    /// artifact rule only fires on the download handler (TS checks
    /// `match.entry.handlerId === "download"`), which the shared resolver DSL
    /// cannot see — so this mirrors `artifactRule(packageRule(...))` by hand.
    fn required_route_permission(&self, method: &Method, m: &RouteMatch) -> Permission {
        let action = read_write_permission(method).action;
        if m.entry.handler_id == "download"
            && let (Some(version), Some(crate_param)) = (m.param("version"), m.param("crate"))
        {
            let lower = crate_param.to_lowercase();
            let artifact_ref = cargo_blob_scope(&lower, version);
            return artifact_permission(action, &artifact_ref, None, Some(&lower));
        }
        if let Some(crate_param) = m.param("crate") {
            let lower = crate_param.to_lowercase();
            if !lower.is_empty() {
                return package_permission(action, &lower, None);
            }
        }
        read_write_permission(method)
    }

    /// Sparse-index document for one sharded crate path.
    async fn index(
        &self,
        path: &str,
        req_headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let name = path.rsplit('/').next().unwrap_or("").to_lowercase();
        // The request path must equal the canonical sparse-index shard.
        if path != cargo_index_path(&name) {
            return Err(Errors::not_found(None));
        }
        let pkg = self.require_crate(ctx, &name).await?;
        let handle = PackageHandle::from(&pkg);
        let vers = ctx.data.list_live_versions(&handle, Default::default()).await?;
        let lines: Vec<String> = vers
            .iter()
            .filter_map(|v| read_cargo_index_entry(&v.metadata))
            .map(|index| Value::Object(index.clone()).to_string())
            .collect();
        let body = format!("{}\n", lines.join("\n"));
        Ok(registry::text_response_with_etag(req_headers, &body, &[("content-type", "text/plain")]))
    }

    async fn download(
        &self,
        crate_param: &str,
        version: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        // The sparse index advertises the original-case crate name, so cargo
        // requests downloads with that casing; canonicalize to the lowercased
        // publish coordinates (#219).
        let lower = crate_param.to_lowercase();
        let pkg = self.require_crate(ctx, &lower).await?;
        let handle = PackageHandle::from(&pkg);
        let v = ctx.data.find_live_version(&handle, version).await?;
        let digest = v
            .as_ref()
            .and_then(|row| parse_cargo_version_meta(&row.metadata))
            .map(|meta| meta.crate_digest);
        let Some(digest) = digest else { return Err(Errors::not_found(None)) };
        serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest,
                kind: "generic_file".to_string(),
                scope: cargo_blob_scope(&lower, version),
                content_type: "application/octet-stream".to_string(),
                download_filename: None,
                extra_headers: vec![],
                blocked: None,
                req_headers: None,
                etag: None,
                missing: None,
            },
        )
        .await
    }

    /// Toggle the yanked flag in a crate version's stored index entry.
    async fn set_yank(
        &self,
        crate_param: &str,
        version: &str,
        yanked: bool,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let pkg = self.require_crate(ctx, crate_param).await?;
        let handle = PackageHandle::from(&pkg);
        let v = ctx
            .data
            .find_live_version(&handle, version)
            .await?
            .ok_or_else(|| Errors::not_found(None))?;
        let mut meta =
            parse_cargo_version_meta(&v.metadata).ok_or_else(|| Errors::not_found(None))?;
        meta.index.yanked = yanked;
        let metadata = json!({
            "index": index_entry_to_value(&meta.index),
            "crateDigest": meta.crate_digest,
        });
        ctx.data.update_version_metadata(&v.id, metadata, None).await?;
        Ok(json_status_response(StatusCode::OK, &json!({ "ok": true })))
    }

    async fn list_owners(
        &self,
        crate_param: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let pkg = self.require_crate(ctx, &crate_param.to_lowercase()).await?;
        let handle = PackageHandle::from(&pkg);
        let rows = ctx.data.list_publishers(&handle).await?;
        Ok(json_status_response(StatusCode::OK, &build_cargo_owners_body(&rows)))
    }

    async fn update_owners(
        &self,
        crate_param: &str,
        action: &str,
        req: &mut RegistryRequest,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        self.require_crate(ctx, &crate_param.to_lowercase()).await?;
        let body = collect_body(req).await?;
        let users = parse_cargo_owners_request(&body)?;
        Ok(json_status_response(
            StatusCode::OK,
            &build_cargo_owners_update_body(users.len(), action),
        ))
    }
}

/// Serialize a strict index entry back to its wire form.
fn index_entry_to_value(entry: &CargoIndexEntry) -> Value {
    let deps: Vec<Value> = entry
        .deps
        .iter()
        .map(|dep| {
            json!({
                "name": dep.name,
                "req": dep.req,
                "features": dep.features,
                "optional": dep.optional,
                "default_features": dep.default_features,
                "target": dep.target,
                "kind": dep.kind,
                "registry": dep.registry,
                "package": dep.package,
            })
        })
        .collect();
    let mut value = json!({
        "name": entry.name,
        "vers": entry.vers,
        "deps": deps,
        "cksum": entry.cksum,
        "features": entry.features,
        "yanked": entry.yanked,
    });
    let _ = &mut value;
    value
}

#[async_trait::async_trait]
impl RegistryPlugin for CargoAdapter {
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
        // Param schemas run BEFORE permission resolution (validateRouteParams in
        // TS raises ahead of the permission resolver).
        if let Some(crate_param) = m.param("crate") {
            let ok = !crate_param.is_empty()
                && crate_param.len() <= 64
                && is_valid_cargo_crate_name(crate_param);
            if !ok {
                return Err(schema_error(
                    RegistryErrorCode::NameInvalid,
                    "invalid crate name",
                    "invalid crate name",
                ));
            }
        }
        if let Some(version) = m.param("version") {
            let ok = !version.is_empty() && version.len() <= 256 && is_valid_cargo_version(version);
            if !ok {
                return Err(schema_error(
                    RegistryErrorCode::ManifestInvalid,
                    "invalid crate version",
                    "invalid crate version",
                ));
            }
        }
        if let Some(path) = m.param("path") {
            let ok = !path.is_empty()
                && path.len() <= 512
                && path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'/' | b'-'));
            if !ok {
                return Err(schema_error(
                    RegistryErrorCode::NameInvalid,
                    "invalid cargo index path",
                    "invalid cargo index path",
                ));
            }
        }
        Ok(self.required_route_permission(method, m))
    }

    fn auth_challenge(
        &self,
        _perm: &Permission,
        _ctx: &RequestCtx,
    ) -> Option<registry::AuthChallenge> {
        Some(bearer_auth_challenge())
    }

    async fn handle(
        &self,
        m: RouteMatch,
        mut req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let kind = ErrorResponseKind::ErrorsDetail;
        let result: Result<RegistryResponse, RegistryError> = match m.entry.handler_id {
            "config" => Ok(json_status_response(
                StatusCode::OK,
                &json!({
                    "dl": format!("{}/{}/api/v1/crates", ctx.base_url, ctx.repo.mount_path),
                    "api": format!("{}/{}", ctx.base_url, ctx.repo.mount_path),
                }),
            )),
            "publish" => {
                let body = collect_body(&mut req).await;
                match body {
                    Ok(body) => handle_cargo_publish(&body, &ctx).await,
                    Err(err) => Err(err),
                }
            }
            "download" => {
                let crate_param = m.param("crate").unwrap_or_default().to_string();
                let version = m.param("version").unwrap_or_default().to_string();
                self.download(&crate_param, &version, &ctx).await
            }
            "yank" => {
                let crate_param = m.param("crate").unwrap_or_default().to_string();
                let version = m.param("version").unwrap_or_default().to_string();
                self.set_yank(&crate_param, &version, true, &ctx).await
            }
            "unyank" => {
                let crate_param = m.param("crate").unwrap_or_default().to_string();
                let version = m.param("version").unwrap_or_default().to_string();
                self.set_yank(&crate_param, &version, false, &ctx).await
            }
            "ownersList" => {
                let crate_param = m.param("crate").unwrap_or_default().to_string();
                self.list_owners(&crate_param, &ctx).await
            }
            handler @ ("ownersAdd" | "ownersRemove") => {
                let crate_param = m.param("crate").unwrap_or_default().to_string();
                let action = if handler == "ownersAdd" { "add" } else { "remove" };
                self.update_owners(&crate_param, action, &mut req, &ctx).await
            }
            "index" => {
                let path = m.param("path").unwrap_or_default().to_string();
                self.index(&path, req.headers(), &ctx).await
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
            default_osv_ecosystem: Some("crates.io"),
            dependency_graph: Some(Arc::new(|input: &registry::DependencyScanInput| {
                registry::DependencyScanResult {
                    deps: cargo_dependency_graph(&input.metadata),
                    osv_ecosystem: Some("crates.io"),
                    purl_type: Some("cargo"),
                }
            })),
            referenced_digests: Some(Arc::new(|metadata: &Value| {
                // referencedDigestPaths("crateDigest")
                metadata
                    .get("crateDigest")
                    .and_then(Value::as_str)
                    .map(|digest| vec![digest.to_string()])
                    .unwrap_or_default()
            })),
        })
    }
}

// ---- tests (ports of the pure *.test.ts cases) ------------------------------

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use registry::PermissionResource;

    fn adapter() -> CargoAdapter {
        CargoAdapter::new()
    }

    fn route_match(handler_id: &str, params: &[(&str, &str)]) -> RouteMatch {
        let compiled = registry::compile_routes(CargoAdapter::routes())
            .into_iter()
            .find(|r| r.entry.handler_id == handler_id)
            .unwrap_or_else(|| panic!("no route for {handler_id}"));
        let entry = compiled.entry;
        RouteMatch {
            path: entry.pattern.to_string(),
            entry,
            params: params.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        }
    }

    // cargo-adapter.test.ts (pure validation helpers)

    #[test]
    fn computes_sparse_index_paths_for_short_and_long_crate_names() {
        assert_eq!(cargo_index_path("a"), "1/a");
        assert_eq!(cargo_index_path("AB"), "2/ab");
        assert_eq!(cargo_index_path("Tok"), "3/t/tok");
        assert_eq!(cargo_index_path("serde_json"), "se/rd/serde_json");
    }

    #[test]
    fn validates_crate_names_before_creating_package_records() {
        assert!(is_valid_cargo_crate_name("serde_json"));
        assert!(!is_valid_cargo_crate_name("bad/name"));
        assert!(!is_valid_cargo_crate_name("../crate"));
        assert!(!is_valid_cargo_crate_name("bad\\name"));
    }

    #[test]
    fn validates_cargo_semver_versions_including_numeric_prerelease_identifiers() {
        assert!(is_valid_cargo_version("1.2.3"));
        assert!(is_valid_cargo_version("1.2.3-alpha.1+build.5"));
        assert!(!is_valid_cargo_version("1.2.3-alpha.01"));
        assert!(!is_valid_cargo_version("01.2.3"));
        assert_eq!(cargo_version_identity("1.2.3+build.5"), "1.2.3");
    }

    // cargo-validation.test.ts

    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const CHECKSUM: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn parses_stored_cargo_version_metadata_through_a_strict_schema() {
        let parsed = parse_cargo_version_meta(&json!({
            "index": {
                "name": "demo_crate",
                "vers": "1.2.3",
                "deps": [{
                    "name": "dep",
                    "req": "^1",
                    "features": ["derive"],
                    "optional": false,
                    "default_features": true,
                    "target": null,
                    "kind": "normal",
                    "registry": null,
                    "package": null,
                }],
                "cksum": CHECKSUM,
                "features": { "default": ["dep/derive"] },
                "yanked": false,
            },
            "crateDigest": DIGEST,
        }))
        .expect("parses");

        assert_eq!(parsed.crate_digest, DIGEST);
        assert_eq!(parsed.index.name, "demo_crate");
        assert_eq!(parsed.index.vers, "1.2.3");
        assert_eq!(parsed.index.cksum, CHECKSUM);
    }

    #[test]
    fn rejects_malformed_stored_cargo_metadata() {
        let bad_cksum = json!({
            "index": {
                "name": "demo_crate",
                "vers": "1.2.3",
                "deps": [],
                "cksum": "not-a-checksum",
                "features": {},
                "yanked": false,
            },
            "crateDigest": DIGEST,
        });
        assert!(parse_cargo_version_meta(&bad_cksum).is_none());

        let extra_key = json!({
            "index": {
                "name": "demo_crate",
                "vers": "1.2.3",
                "deps": [],
                "cksum": CHECKSUM,
                "features": {},
                "yanked": false,
                "extra": true,
            },
            "crateDigest": DIGEST,
        });
        assert!(parse_cargo_version_meta(&extra_key).is_none());
    }

    // cargo-publish.test.ts

    fn cargo_publish_body(metadata: &Value, crate_bytes: &[u8]) -> Vec<u8> {
        let json = serde_json::to_vec(metadata).expect("serialize");
        let mut body = Vec::with_capacity(4 + json.len() + 4 + crate_bytes.len());
        body.extend_from_slice(&(json.len() as u32).to_le_bytes());
        body.extend_from_slice(&json);
        body.extend_from_slice(&(crate_bytes.len() as u32).to_le_bytes());
        body.extend_from_slice(crate_bytes);
        body
    }

    #[test]
    fn parses_cargo_publish_framing_and_validates_metadata() {
        let crate_bytes = b"crate bytes";
        let body = cargo_publish_body(
            &json!({
                "name": "demo_crate",
                "vers": "1.2.3",
                "deps": [],
                "features": {},
                "links": null,
                "rust_version": null,
            }),
            crate_bytes,
        );
        let (metadata, parsed_crate) = parse_cargo_publish_body(&body).expect("parses");

        assert_eq!(metadata.name, "demo_crate");
        assert_eq!(metadata.vers, "1.2.3");
        assert_eq!(parsed_crate, crate_bytes);
    }

    #[test]
    fn rejects_truncated_publish_bodies_before_reading_beyond_bounds() {
        assert!(parse_cargo_publish_body(&[1, 2, 3]).is_err());
        assert!(
            parse_cargo_publish_body(&cargo_publish_body(
                &json!({ "name": "demo_crate" }),
                b"crate"
            ))
            .is_err()
        );
    }

    #[test]
    fn builds_sparse_index_metadata_with_cargo_renamed_dependency_semantics() {
        let metadata = CargoPublishMetadata {
            name: "demo_crate".to_string(),
            vers: "1.2.3".to_string(),
            deps: Some(vec![CargoDependency {
                name: "real_dep".to_string(),
                version_req: "^2.0".to_string(),
                features: vec!["derive".to_string()],
                optional: true,
                default_features: false,
                target: Some("cfg(unix)".to_string()),
                kind: Some("dev".to_string()),
                registry: Some("https://example.test/index".to_string()),
                explicit_name_in_toml: Some("alias_dep".to_string()),
            }]),
            features: Some(json!({ "default": ["alias_dep"] }).as_object().cloned().unwrap()),
            links: Some("native".to_string()),
            rust_version: Some("1.85".to_string()),
        };

        let entry = build_cargo_index_entry(&metadata, "abc123");

        assert_eq!(entry["name"], json!("demo_crate"));
        assert_eq!(entry["vers"], json!("1.2.3"));
        assert_eq!(entry["cksum"], json!("abc123"));
        assert_eq!(entry["features"], json!({ "default": ["alias_dep"] }));
        assert_eq!(entry["yanked"], json!(false));
        assert_eq!(entry["links"], json!("native"));
        assert_eq!(entry["rust_version"], json!("1.85"));
        assert_eq!(
            entry["deps"],
            json!([{
                "name": "alias_dep",
                "req": "^2.0",
                "features": ["derive"],
                "optional": true,
                "default_features": false,
                "target": "cfg(unix)",
                "kind": "dev",
                "registry": "https://example.test/index",
                "package": "real_dep",
            }])
        );
    }

    // cargo-owners.test.ts

    fn publisher(id: &str, login: &str, name: Option<&str>) -> registry::Publisher {
        registry::Publisher {
            id: id.to_string(),
            login: login.to_string(),
            name: name.map(str::to_string),
        }
    }

    #[test]
    fn maps_repository_users_to_stable_cargo_owner_records() {
        assert_eq!(cargo_owner_id("12345678-90ab-cdef-0000-000000000000"), 0x12345678);
        assert_eq!(
            build_cargo_owners_body(&[
                publisher("12345678-90ab-cdef-0000-000000000000", "alice", Some("Alice")),
                publisher("12345678-90ab-cdef-0000-000000000000", "alice", Some("Alice")),
                publisher("abcdef12-0000-0000-0000-000000000000", "bob", None),
            ]),
            json!({
                "users": [
                    { "id": 0x12345678i64, "login": "alice", "name": "Alice" },
                    { "id": 0xabcdef12i64, "login": "bob", "name": null },
                ]
            })
        );
    }

    #[test]
    fn parses_owner_mutation_request_bodies() {
        let body =
            parse_cargo_owners_request(br#"{"users": ["alice", "team:dev"]}"#).expect("parses");
        assert_eq!(body, vec!["alice".to_string(), "team:dev".to_string()]);
    }

    #[test]
    fn rejects_invalid_owner_mutation_request_bodies() {
        let err = parse_cargo_owners_request(b"not json").expect_err("rejected");
        assert_eq!(err.code, RegistryErrorCode::ManifestInvalid);

        let err = parse_cargo_owners_request(br#"{"users": [""]}"#).expect_err("rejected");
        assert_eq!(err.code, RegistryErrorCode::ManifestInvalid);
    }

    #[test]
    fn builds_owner_mutation_acknowledgement_messages() {
        assert_eq!(
            build_cargo_owners_update_body(2, "add"),
            json!({
                "ok": true,
                "msg": "2 requested owner(s) added; crate owners are managed through Hootifactory repository permissions",
            })
        );
        assert_eq!(
            build_cargo_owners_update_body(1, "remove"),
            json!({
                "ok": true,
                "msg": "1 requested owner(s) removed; crate owners are managed through Hootifactory repository permissions",
            })
        );
    }

    // cargo-publish-lifecycle.test.ts (pure parts)

    #[test]
    fn detects_already_published_versions_by_build_metadata_identity() {
        assert!(cargo_version_already_published(&["1.2.3".to_string()], "1.2.3+build.9"));
        assert!(!cargo_version_already_published(&["1.2.4".to_string()], "1.2.3"));
    }

    // cargo-adapter.test.ts (route surface + permission contract)

    #[test]
    fn declares_publish_yank_owner_download_and_index_routes() {
        let routes = adapter().routes();
        let rendered: Vec<(Method, &str, &str)> =
            routes.iter().map(|r| (r.method.clone(), r.pattern, r.handler_id)).collect();
        assert_eq!(
            rendered,
            vec![
                (Method::GET, "/config.json", "config"),
                (Method::PUT, "/api/v1/crates/new", "publish"),
                (Method::GET, "/api/v1/crates/:crate/:version/download", "download"),
                (Method::DELETE, "/api/v1/crates/:crate/:version/yank", "yank"),
                (Method::PUT, "/api/v1/crates/:crate/:version/unyank", "unyank"),
                (Method::GET, "/api/v1/crates/:crate/owners", "ownersList"),
                (Method::PUT, "/api/v1/crates/:crate/owners", "ownersAdd"),
                (Method::DELETE, "/api/v1/crates/:crate/owners", "ownersRemove"),
                (Method::GET, "/:path+", "index"),
            ]
        );
    }

    #[test]
    fn uses_read_permissions_for_reads_and_write_permissions_for_mutations() {
        let adapter = adapter();
        assert_eq!(
            adapter.required_route_permission(&Method::GET, &route_match("config", &[])),
            read_write_permission(&Method::GET)
        );
        assert_eq!(
            adapter.required_route_permission(&Method::PUT, &route_match("publish", &[])),
            read_write_permission(&Method::PUT)
        );
        let challenge = bearer_auth_challenge();
        assert_eq!(challenge.header, "Bearer realm=\"hootifactory\"");
    }

    #[test]
    fn scopes_download_permissions_to_the_artifact_and_other_crate_routes_to_the_package() {
        let adapter = adapter();

        let download = adapter.required_route_permission(
            &Method::GET,
            &route_match("download", &[("crate", "MyCrate"), ("version", "1.2.3")]),
        );
        match download.resource {
            Some(PermissionResource::Artifact { artifact_ref, package_name }) => {
                assert_eq!(artifact_ref, "mycrate@1.2.3.crate");
                assert_eq!(package_name.as_deref(), Some("mycrate"));
            }
            other => panic!("expected artifact resource, got {other:?}"),
        }

        let owners_add = adapter.required_route_permission(
            &Method::PUT,
            &route_match("ownersAdd", &[("crate", "MyCrate")]),
        );
        match owners_add.resource {
            Some(PermissionResource::Package { package_name }) => {
                assert_eq!(package_name, "mycrate");
            }
            other => panic!("expected package resource, got {other:?}"),
        }
    }

    #[test]
    fn scan_config_references_crates_io_ecosystem_and_crate_digests() {
        let scan = adapter().scan_provider().expect("scan provider");
        assert_eq!(scan.default_osv_ecosystem, Some("crates.io"));

        let graph_fn = scan.dependency_graph.clone().expect("graph");
        let result = graph_fn(&registry::DependencyScanInput {
            metadata: json!({
                "index": {
                    "name": "demo_crate",
                    "vers": "1.2.3",
                    "deps": [
                        { "name": "dep", "req": "^1", "features": [], "optional": false,
                          "default_features": true, "target": null, "kind": "normal",
                          "registry": null, "package": null },
                        { "name": "alias", "req": "^2", "features": [], "optional": false,
                          "default_features": true, "target": null, "kind": "normal",
                          "registry": null, "package": "real_dep" },
                    ],
                    "cksum": CHECKSUM,
                    "features": {},
                    "yanked": false,
                },
                "crateDigest": DIGEST,
            }),
        });
        assert_eq!(result.osv_ecosystem, Some("crates.io"));
        assert_eq!(result.purl_type, Some("cargo"));
        assert_eq!(
            result.deps,
            vec![("dep".to_string(), "^1".to_string()), ("real_dep".to_string(), "^2".to_string()),]
        );

        let digests_fn = scan.referenced_digests.clone().expect("digests");
        assert_eq!(digests_fn(&json!({ "crateDigest": DIGEST })), vec![DIGEST.to_string()]);
        assert!(digests_fn(&json!({})).is_empty());
    }
}
