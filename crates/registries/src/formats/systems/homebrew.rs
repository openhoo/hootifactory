//! Homebrew JSON API — port of `packages/registry-homebrew/src`
//! (`homebrew-adapter.ts`, `homebrew-validation.ts`, `homebrew-formula.ts`,
//! `homebrew-publish.ts`, `homebrew-upload-lifecycle.ts`).
//!
//! Clients point `HOMEBREW_API_DOMAIN` + `HOMEBREW_BOTTLE_DOMAIN` at a repo
//! mount: `brew` reads the formula index (`/api/formula.json`), the names
//! listing (`/api/formula_names.txt`), and per-formula objects
//! (`/api/formula/:name.json`), then pours bottles from `/bottles/:file`.
//! `PUT /api/formula/:name/:version/:tag` is a HOOTIFACTORY EXTENSION that
//! publishes an immutable bottle tarball (multipart/form-data with a required
//! `bottle` file part and an optional `formula` JSON metadata part).
//!
//! Deviations from TS (documented):
//! - The bottle upload buffers through `axum::body::to_bytes` capped at
//!   `limits.max_upload_bytes` instead of streaming unbounded
//!   (`storeRegistryBlobStreamWithRef`); digests, statuses, and envelopes are
//!   unchanged.
//! - The duplicate-bottle pre-check uses the seam's live-only
//!   `find_asset_by_scope`; the TS check also sees retention tombstones
//!   (`includeDeleted: true`). A tombstoned tag can therefore be re-published
//!   here; the version-patch tag-uniqueness guard still rejects all live
//!   duplicates.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::Body;
use bytes::Bytes;
use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use http::{HeaderMap, HeaderValue, StatusCode};
use serde::Deserialize;
use serde_json::Value;

use registry::{
    ArtifactParamOptions, ArtifactRuleOptions, AssetUpsertInput, AuthChallenge, Capabilities,
    ErrorResponseKind, ListVersionsOpts, ModuleDescriptor, PackageHandle, PackageRuleOptions,
    PatchDecision, PatchUpdate, Permission, PermissionInput, RegistryPlugin, RegistryRequest,
    RegistryResponse, RequestCtx, RouteEntry, RouteMatch, ScanProvider, ScanTag, ServeBlobRefKey,
    ServeRegistryBlobOptions, StoreBlobWithRefInput, VersionWriteInput, artifact_rule,
    basic_auth_challenge, by_params, json_response_with_etag_and, package_rule,
    registry_error_to_module_response, serve_registry_blob,
};

const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";
const TEXT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";
const FORMULA_INDEX_CACHE_MAX_ENTRIES: usize = 64;

/// Blob-ref kind / asset role under which every bottle blob is stored.
pub const BOTTLE_ASSET_ROLE: &str = "homebrew_bottle";
/// Content type advertised for and stored against every bottle blob.
pub const BOTTLE_MEDIA_TYPE: &str = "application/gzip";

// ---- validation (homebrew-validation.ts) -------------------------------------

/// Homebrew formula names are lowercase tokens.
pub fn is_valid_formula_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'_' | b'+' | b'@' | b'-')
        })
}

/// Bottle versions allow upper/lower alphanumerics plus SemVer-ish punctuation.
pub fn is_valid_formula_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 256
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// Bottle tags (platform identifiers), e.g. `arm64_sonoma`, `x86_64_linux`.
pub fn is_valid_bottle_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 128
        && tag.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn is_lower_hex(value: &str) -> bool {
    value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Canonical `sha256:<64-lower-hex>` digest (`Sha256DigestSchema`).
fn is_sha256_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| hex.len() == 64 && is_lower_hex(hex))
}

/// Bare lowercase-hex sha256 (`Sha256HexSchema`).
fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && is_lower_hex(value)
}

/// Optional descriptive metadata a publisher attaches via the `formula` part.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HomebrewFormulaInfo {
    pub desc: Option<String>,
    pub homepage: Option<String>,
    pub license: Option<String>,
    pub dependencies: Option<Vec<String>>,
}

/// One bottle file (per platform tag) stored under a formula version.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct HomebrewBottleFile {
    #[serde(rename = "blobDigest")]
    pub blob_digest: String,
    pub sha256: String,
    /// Absent for back-compat metadata written before sizes were tracked.
    #[serde(rename = "sizeBytes", skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<i64>,
}

/// The metadata persisted per formula version: one or more platform bottles
/// keyed by tag, plus the optional descriptive fields.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct HomebrewVersionMeta {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dependencies: Option<Vec<String>>,
    /// Keyed by bottle tag; serialized in sorted tag order (stable documents).
    pub bottles: BTreeMap<String, HomebrewBottleFile>,
}

/// Parse stored version metadata strictly (`None` on any violation, mirroring
/// zod `safeParse` over the strict schema).
pub fn parse_homebrew_version_meta(value: Option<&Value>) -> Option<HomebrewVersionMeta> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Raw {
        desc: Option<String>,
        homepage: Option<String>,
        license: Option<String>,
        dependencies: Option<Vec<String>>,
        bottles: HashMap<String, RawBottle>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawBottle {
        #[serde(rename = "blobDigest")]
        blob_digest: String,
        sha256: String,
        #[serde(rename = "sizeBytes")]
        size_bytes: Option<f64>,
    }
    let raw: Raw = serde_json::from_value(value?.clone()).ok()?;
    let bounded = |s: &Option<String>, max: usize| {
        s.as_ref().is_none_or(|text| !text.is_empty() && text.len() <= max)
    };
    let int_ok = |v: f64| v.fract() == 0.0 && (0.0..=9_007_199_254_740_991.0).contains(&v);
    let deps_ok = raw
        .dependencies
        .as_ref()
        .is_none_or(|deps| deps.len() <= 512 && deps.iter().all(|dep| is_valid_formula_name(dep)));
    if !bounded(&raw.desc, 1024)
        || !bounded(&raw.homepage, 2048)
        || !bounded(&raw.license, 256)
        || !deps_ok
        || raw.bottles.is_empty()
    {
        return None;
    }
    let mut bottles = BTreeMap::new();
    for (tag, bottle) in raw.bottles {
        if !is_valid_bottle_tag(&tag)
            || !is_sha256_digest(&bottle.blob_digest)
            || !is_sha256_hex(&bottle.sha256)
            || bottle.size_bytes.as_ref().is_some_and(|s| !int_ok(*s))
        {
            return None;
        }
        bottles.insert(
            tag,
            HomebrewBottleFile {
                blob_digest: bottle.blob_digest,
                sha256: bottle.sha256,
                size_bytes: bottle.size_bytes.map(|s| s as i64),
            },
        );
    }
    Some(HomebrewVersionMeta {
        desc: raw.desc,
        homepage: raw.homepage,
        license: raw.license,
        dependencies: raw.dependencies,
        bottles,
    })
}

/// A version's stored size is the sum of its bottles' blob sizes (known ones).
pub fn version_size_bytes(meta: &HomebrewVersionMeta) -> i64 {
    meta.bottles.values().filter_map(|bottle| bottle.size_bytes).sum()
}

const BOTTLE_FILE_SUFFIX: &str = ".bottle.tar.gz";

/// The canonical bottle filename brew downloads:
/// `<name>-<ver>.<tag>.bottle.tar.gz`.
pub fn bottle_file_name(name: &str, version: &str, tag: &str) -> String {
    format!("{name}-{version}.{tag}{BOTTLE_FILE_SUFFIX}")
}

/// Stable per-bottle blob-ref scope key (one per tag of a formula version).
pub fn bottle_scope(name: &str, version: &str, tag: &str) -> String {
    bottle_file_name(name, version, tag)
}

/// Whether `file` is a syntactically valid bottle filename
/// (`<stem-of-[A-Za-z0-9._+@-]+>.<tag-of-[a-z0-9_]+>.bottle.tar.gz`). Used to
/// screen `/bottles/:file` before it becomes a scope lookup; name/version are
/// deliberately NOT split back out (the stem is ambiguous).
pub fn is_valid_bottle_file_name(file: &str) -> bool {
    if file.len() > 512
        || file.contains('/')
        || file.contains('\\')
        || file.len() <= BOTTLE_FILE_SUFFIX.len()
    {
        return false;
    }
    let Some(rest) = file.strip_suffix(BOTTLE_FILE_SUFFIX) else { return false };
    let Some(dot) = rest.rfind('.') else { return false };
    let (stem, tag) = (&rest[..dot], &rest[dot + 1..]);
    if stem.is_empty() || tag.is_empty() {
        return false;
    }
    stem.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'@' | b'-'))
        && tag.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

// ---- formula JSON (homebrew-formula.ts) --------------------------------------

/// The bottle URL root the JSON API advertises for a repo mount.
pub fn bottle_root_url(base: &str) -> String {
    format!("{base}/bottles")
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
struct HomebrewVersions {
    stable: String,
    head: Option<&'static str>,
    bottle: bool,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
struct HomebrewStableUrl {
    url: String,
    tag: Option<&'static str>,
    revision: Option<&'static str>,
    checksum: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
struct HomebrewBottleStable {
    rebuild: u32,
    root_url: String,
    /// Sorted by tag (deterministic document for caching/ETags).
    files: BTreeMap<String, HomebrewBottleFileJson>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
struct HomebrewBottleFileJson {
    cellar: &'static str,
    url: String,
    sha256: String,
}

/// The full brew JSON-API formula object. Fields hootifactory cannot populate
/// (head builds, caveats, service, …) are present-but-empty so `brew`'s
/// `Formulary.from_api` never hits a missing key.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct HomebrewFormulaJson {
    name: String,
    full_name: String,
    tap: String,
    oldnames: [(); 0],
    aliases: [(); 0],
    versioned_formulae: [(); 0],
    desc: Option<String>,
    license: Option<String>,
    homepage: String,
    versions: HomebrewVersions,
    urls: HomebrewUrls,
    revision: u32,
    version_scheme: u32,
    bottle: HomebrewBottleBlock,
    pour_bottle_only_if: Option<&'static str>,
    keg_only: bool,
    keg_only_reason: Option<&'static str>,
    options: [(); 0],
    build_dependencies: [(); 0],
    dependencies: Vec<String>,
    test_dependencies: [(); 0],
    recommended_dependencies: [(); 0],
    optional_dependencies: [(); 0],
    uses_from_macos: [(); 0],
    uses_from_macos_bounds: [(); 0],
    requirements: [(); 0],
    conflicts_with: [(); 0],
    conflicts_with_reasons: [(); 0],
    link_overwrite: [(); 0],
    caveats: Option<&'static str>,
    installed: [(); 0],
    linked_keg: Option<&'static str>,
    pinned: bool,
    outdated: bool,
    deprecated: bool,
    deprecation_date: Option<&'static str>,
    deprecation_reason: Option<&'static str>,
    disabled: bool,
    disable_date: Option<&'static str>,
    disable_reason: Option<&'static str>,
    post_install_defined: bool,
    service: Option<&'static str>,
    tap_git_head: Option<&'static str>,
    ruby_source_path: String,
    ruby_source_checksum: BTreeMap<String, Value>,
    variations: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
struct HomebrewUrls {
    stable: HomebrewStableUrl,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
struct HomebrewBottleBlock {
    stable: HomebrewBottleStable,
}

/// Build a single `formula/:name.json` object from a stable version's metadata.
pub fn build_homebrew_formula_json(
    name: &str,
    version: &str,
    metadata: &HomebrewVersionMeta,
    base: &str,
    tap: &str,
) -> HomebrewFormulaJson {
    let root_url = bottle_root_url(base);
    let mut files = BTreeMap::new();
    // BTreeMap iteration is sorted-tag order, keeping the document stable.
    for (tag, bottle) in &metadata.bottles {
        files.insert(
            tag.clone(),
            HomebrewBottleFileJson {
                cellar: "any",
                url: format!("{root_url}/{}", bottle_file_name(name, version, tag)),
                sha256: bottle.sha256.clone(),
            },
        );
    }
    HomebrewFormulaJson {
        name: name.to_string(),
        full_name: name.to_string(),
        tap: tap.to_string(),
        oldnames: [],
        aliases: [],
        versioned_formulae: [],
        desc: metadata.desc.clone(),
        license: metadata.license.clone(),
        // We publish bottles, not source builds; default the homepage to this
        // formula's API URL when the publisher supplied none.
        homepage: metadata
            .homepage
            .clone()
            .unwrap_or_else(|| format!("{base}/api/formula/{name}.json")),
        versions: HomebrewVersions { stable: version.to_string(), head: None, bottle: true },
        urls: HomebrewUrls {
            stable: HomebrewStableUrl {
                url: root_url.clone(),
                tag: None,
                revision: None,
                checksum: None,
            },
        },
        revision: 0,
        version_scheme: 0,
        bottle: HomebrewBottleBlock {
            stable: HomebrewBottleStable { rebuild: 0, root_url, files },
        },
        pour_bottle_only_if: None,
        keg_only: false,
        keg_only_reason: None,
        options: [],
        build_dependencies: [],
        dependencies: metadata.dependencies.clone().unwrap_or_default(),
        test_dependencies: [],
        recommended_dependencies: [],
        optional_dependencies: [],
        uses_from_macos: [],
        uses_from_macos_bounds: [],
        requirements: [],
        conflicts_with: [],
        conflicts_with_reasons: [],
        link_overwrite: [],
        caveats: None,
        installed: [],
        linked_keg: None,
        pinned: false,
        outdated: false,
        deprecated: false,
        deprecation_date: None,
        deprecation_reason: None,
        disabled: false,
        disable_date: None,
        disable_reason: None,
        post_install_defined: false,
        service: None,
        tap_git_head: None,
        ruby_source_path: format!("Formula/{name}.rb"),
        ruby_source_checksum: BTreeMap::new(),
        variations: BTreeMap::new(),
    }
}

// ---- publish request parsing (homebrew-publish.ts) -----------------------------

struct HomebrewPublishPlan {
    bottle: Bytes,
    info: HomebrewFormulaInfo,
}

fn bad_publish_request(message: &'static str) -> RegistryError {
    RegistryError::new(StatusCode::BAD_REQUEST, RegistryErrorCode::ManifestInvalid, message)
}

/// Validate the optional `formula` JSON part (strict schema).
fn parse_formula_info(raw: Option<&str>) -> Result<HomebrewFormulaInfo, RegistryError> {
    let Some(raw) = raw else { return Ok(HomebrewFormulaInfo::default()) };
    let value: Value = serde_json::from_str(raw)
        .map_err(|_| bad_publish_request("formula part is not valid JSON"))?;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawInfo {
        desc: Option<String>,
        homepage: Option<String>,
        license: Option<String>,
        dependencies: Option<Vec<String>>,
    }
    let raw_info: RawInfo = serde_json::from_value(value).map_err(|_| {
        RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::ManifestInvalid,
            "invalid formula metadata",
        )
    })?;
    let bounded = |s: &Option<String>, max: usize| {
        s.as_ref().is_none_or(|text| !text.is_empty() && text.len() <= max)
    };
    let deps_ok = raw_info
        .dependencies
        .as_ref()
        .is_none_or(|deps| deps.len() <= 512 && deps.iter().all(|dep| is_valid_formula_name(dep)));
    if !bounded(&raw_info.desc, 1024)
        || !bounded(&raw_info.homepage, 2048)
        || !bounded(&raw_info.license, 256)
        || !deps_ok
    {
        return Err(RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::ManifestInvalid,
            "invalid formula metadata",
        ));
    }
    Ok(HomebrewFormulaInfo {
        desc: raw_info.desc,
        homepage: raw_info.homepage,
        license: raw_info.license,
        dependencies: raw_info.dependencies,
    })
}

// ---- multipart scanning (publish transport) ------------------------------------
//
// Same standard-delimiter framing as the other systems formats; kept local to
// this module because the family shares no multipart dependency.

struct MultipartPart {
    name: Option<String>,
    filename: Option<String>,
    data: Bytes,
}

fn multipart_boundary(content_type: &str) -> Option<String> {
    let idx = content_type.to_ascii_lowercase().find("boundary=")?;
    let rest = content_type[idx + "boundary=".len()..].trim_start();
    let value = if let Some(quoted) = rest.strip_prefix('"') {
        let end = quoted.find('"')?;
        &quoted[..end]
    } else {
        let end = rest.find(';').unwrap_or(rest.len());
        rest[..end].trim_end()
    };
    (!value.is_empty()).then(|| value.to_string())
}

fn find_sub(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() || from >= haystack.len() {
        return None;
    }
    haystack[from..].windows(needle.len()).position(|window| window == needle).map(|pos| pos + from)
}

fn disposition_attr(disposition: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=\"");
    let lowered = disposition.to_ascii_lowercase();
    let mut from = 0usize;
    while let Some(rel) = lowered[from..].find(&needle) {
        let attr_start = from + rel;
        let value_start = attr_start + needle.len();
        let boundary_ok = attr_start == 0
            || disposition[..attr_start]
                .chars()
                .last()
                .is_some_and(|c| c == ';' || c.is_ascii_whitespace());
        if let Some(end_rel) = disposition[value_start..].find('"') {
            if boundary_ok {
                return Some(disposition[value_start..value_start + end_rel].to_string());
            }
            from = value_start + end_rel + 1;
        } else {
            break;
        }
    }
    None
}

fn parse_homebrew_multipart(body: &[u8], boundary: &str) -> Vec<MultipartPart> {
    let mut parts = Vec::new();
    let delimiter = format!("--{boundary}");
    let db = delimiter.as_bytes();
    let len = body.len();
    let mut cursor = match find_sub(body, db, 0) {
        Some(pos) => pos + db.len(),
        None => return parts,
    };
    loop {
        let rest = &body[cursor.min(len)..];
        if rest.starts_with(b"--") {
            break;
        }
        if rest.starts_with(b"\r\n") {
            cursor += 2;
        } else if rest.starts_with(b"\n") {
            cursor += 1;
        }
        let crlf_delim = format!("\r\n{delimiter}");
        let next = find_sub(body, crlf_delim.as_bytes(), cursor);
        match next {
            Some(idx) => {
                let chunk = &body[cursor.min(len)..idx];
                parts.push(parse_part(chunk));
                // db already contains the leading "--".
                let sep_len = if body[idx] == b'\r' { 2 } else { 1 } + db.len();
                cursor = idx + sep_len;
            }
            None => {
                parts.push(parse_part(&body[cursor.min(len)..]));
                break;
            }
        }
        if cursor >= len {
            break;
        }
    }
    parts
}

fn parse_part(chunk: &[u8]) -> MultipartPart {
    let (headers_raw, data) = match find_sub(chunk, b"\r\n\r\n", 0) {
        Some(idx) => (&chunk[..idx], &chunk[idx + 4..]),
        None => match find_sub(chunk, b"\n\n", 0) {
            Some(idx) => (&chunk[..idx], &chunk[idx + 2..]),
            None => (&chunk[..0], chunk),
        },
    };
    let headers = String::from_utf8_lossy(headers_raw);
    let mut disposition = String::new();
    for line in headers.split('\n') {
        let line = line.trim_end_matches('\r');
        let (name, value) = line.split_once(':').unwrap_or(("", ""));
        if name.eq_ignore_ascii_case("content-disposition") {
            disposition.push_str(value.trim());
            disposition.push_str("; ");
        }
    }
    MultipartPart {
        name: disposition_attr(&disposition, "name"),
        filename: disposition_attr(&disposition, "filename"),
        data: Bytes::copy_from_slice(data),
    }
}

/// Parse a bottle-publish body: multipart/form-data with a required `bottle`
/// file part and an optional `formula` JSON-text part. Name/version/tag come
/// from the URL path (validated by the route params before this runs).
fn parse_homebrew_publish_body(
    content_type: Option<&str>,
    body: &[u8],
) -> Result<HomebrewPublishPlan, RegistryError> {
    let is_multipart =
        content_type.unwrap_or("").to_ascii_lowercase().contains("multipart/form-data");
    if !is_multipart {
        return Err(bad_publish_request("expected multipart/form-data"));
    }
    let Some(boundary) = multipart_boundary(content_type.unwrap_or("")) else {
        return Err(bad_publish_request("invalid multipart body"));
    };

    let parts = parse_homebrew_multipart(body, &boundary);

    // A `File` part carries a filename attribute; a bare string value does not.
    let bottle = parts
        .iter()
        .find(|part| part.name.as_deref() == Some("bottle") && part.filename.is_some())
        .ok_or_else(|| bad_publish_request("missing bottle file part"))?;

    let formula_text = parts
        .iter()
        .find(|part| part.name.as_deref() == Some("formula"))
        .map(|part| {
            // The `formula` part must arrive as plain JSON text, not a file.
            if part.filename.is_some() {
                Err(bad_publish_request("formula part must be JSON text"))
            } else {
                Ok(String::from_utf8_lossy(&part.data).to_string())
            }
        })
        .transpose()?;
    let info = parse_formula_info(formula_text.as_deref())?;

    Ok(HomebrewPublishPlan { bottle: bottle.data.clone(), info })
}

// ---- upload lifecycle (homebrew-upload-lifecycle.ts) ---------------------------

/// Combine the stored digest into a per-tag bottle record.
fn build_homebrew_bottle_meta(digest: &str, size_bytes: i64) -> HomebrewBottleFile {
    HomebrewBottleFile {
        blob_digest: digest.to_string(),
        sha256: digest.strip_prefix("sha256:").unwrap_or(digest).to_string(),
        size_bytes: Some(size_bytes),
    }
}

fn descriptive_meta(info: &HomebrewFormulaInfo) -> HomebrewVersionMeta {
    HomebrewVersionMeta {
        desc: info.desc.clone(),
        homepage: info.homepage.clone(),
        license: info.license.clone(),
        dependencies: info.dependencies.clone(),
        bottles: BTreeMap::new(),
    }
}

fn json_response(status: StatusCode, body: &Value) -> RegistryResponse {
    let mut res = RegistryResponse::new(Body::from(serde_json::to_vec(body).unwrap_or_default()));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, HeaderValue::from_static(JSON_CONTENT_TYPE));
    res
}

fn bottle_exists_response() -> RegistryResponse {
    json_response(StatusCode::CONFLICT, &serde_json::json!({ "error": "bottle already exists" }))
}

/// Publish one bottle tag: store the blob, create-or-patch the version, attach
/// the scoped asset + scan tag. `Err` maps to the TS 409 envelope.
async fn handle_homebrew_publish(
    name: &str,
    version: &str,
    tag: &str,
    content_type: Option<&str>,
    body: Bytes,
    ctx: &RequestCtx,
) -> Result<RegistryResponse, RegistryError> {
    let plan = match parse_homebrew_publish_body(content_type, &body) {
        Ok(plan) => plan,
        // Publish-body rejections render `{ "error": ... }` directly (TS
        // Response.json), not the module envelope.
        Err(err) => {
            return Ok(json_response(err.status, &serde_json::json!({ "error": err.message })));
        }
    };
    let scope = bottle_scope(name, version, tag);

    // A bottle file (formula+version+tag) is immutable: reject re-publish.
    if ctx.data.find_asset_by_scope(BOTTLE_ASSET_ROLE, &scope).await?.is_some() {
        return Ok(bottle_exists_response());
    }

    let stored = ctx
        .data
        .store_blob_with_ref(StoreBlobWithRefInput {
            data: plan.bottle.clone(),
            media_type: Some(BOTTLE_MEDIA_TYPE.into()),
            kind: BOTTLE_ASSET_ROLE.into(),
            scope: scope.clone(),
            asset: None,
        })
        .await?;

    let pkg = ctx
        .data
        .find_or_create_package(&registry::FindOrCreatePackageInput {
            name: name.to_string(),
            namespace: None,
        })
        .await?;
    let handle = PackageHandle::from(&pkg);
    let bottle_size = plan.bottle.len() as i64;
    let bottle_meta = build_homebrew_bottle_meta(&stored.digest, bottle_size);

    let added = add_bottle_to_version(ctx, &handle, version, tag, &plan.info, &bottle_meta).await;
    match added {
        Ok(version_id) => {
            upsert_bottle_asset(ctx, &handle, version, tag, &stored, bottle_size, &version_id)
                .await?;
            Ok(json_response(
                StatusCode::CREATED,
                &serde_json::json!({ "ok": true, "name": name, "version": version, "tag": tag }),
            ))
        }
        Err(()) => {
            // Release the freshly-created CAS ref so the rejected blob is not
            // orphaned outside any version.
            if stored.ref_created {
                ctx.data
                    .release_blob_ref(&ServeBlobRefKey {
                        digest: stored.digest.clone(),
                        kind: BOTTLE_ASSET_ROLE.into(),
                        scope: scope.clone(),
                    })
                    .await?;
            }
            Ok(bottle_exists_response())
        }
    }
}

/// Create the version carrying its first bottle, or patch the new tag into the
/// existing one inside the row-locked patch seam (recomputing the version's
/// accounted size from the merged bottle set).
async fn add_bottle_to_version(
    ctx: &RequestCtx,
    package: &PackageHandle,
    version: &str,
    tag: &str,
    info: &HomebrewFormulaInfo,
    bottle_meta: &HomebrewBottleFile,
) -> Result<String, ()> {
    let mut metadata = descriptive_meta(info);
    metadata.bottles.insert(tag.to_string(), bottle_meta.clone());
    let created = ctx
        .data
        .create_package_version(VersionWriteInput {
            package: package.clone(),
            version: version.to_string(),
            metadata: serde_json::to_value(&metadata).unwrap_or(Value::Null),
            size_bytes: version_size_bytes(&metadata),
        })
        .await
        .map_err(|_| ())?;
    if let Some(version_id) = created {
        return Ok(version_id);
    }

    // Version already present: patch in the new tag inside the row-locked
    // patch seam (or reject a duplicate tag / tombstoned version).
    let tag_owned = tag.to_string();
    let bottle_owned = bottle_meta.clone();
    let info_owned = info.clone();
    let decision = ctx
        .data
        .patch_package_version(
            package,
            version,
            Box::new(move |row| {
                match row {
                    Some(row) if row.deleted_at.is_none() => {
                        let existing = parse_homebrew_version_meta(Some(&row.metadata))
                            .unwrap_or_else(empty_version_meta);
                        if existing.bottles.contains_key(tag_owned.as_str()) {
                            PatchDecision {
                                update: None,
                                result: serde_json::json!({
                                    "ok": false, "reason": "tag_exists",
                                }),
                            }
                        } else {
                            let mut merged = existing;
                            let descriptive = descriptive_meta(&info_owned);
                            merged.desc = descriptive.desc;
                            merged.homepage = descriptive.homepage;
                            merged.license = descriptive.license;
                            merged.dependencies = descriptive.dependencies;
                            merged.bottles.insert(tag_owned, bottle_owned);
                            // Recompute the version's accounted size so adding a
                            // platform tag grows it past the first bottle's bytes.
                            PatchDecision {
                                update: Some(PatchUpdate {
                                    metadata: serde_json::to_value(&merged).unwrap_or(Value::Null),
                                    size_bytes: Some(version_size_bytes(&merged)),
                                }),
                                result: serde_json::json!({
                                    "ok": true, "versionId": row.id,
                                }),
                            }
                        }
                    }
                    _ => PatchDecision {
                        update: None,
                        result: serde_json::json!({
                            "ok": false, "reason": "version_exists",
                        }),
                    },
                }
            }),
        )
        .await;
    match decision {
        Ok(value) => {
            if value.get("ok").and_then(Value::as_bool) == Some(true) {
                match value.get("versionId").and_then(Value::as_str) {
                    Some(version_id) => Ok(version_id.to_string()),
                    None => Err(()),
                }
            } else {
                Err(())
            }
        }
        Err(_) => Err(()),
    }
}

fn empty_version_meta() -> HomebrewVersionMeta {
    HomebrewVersionMeta {
        desc: None,
        homepage: None,
        license: None,
        dependencies: None,
        bottles: BTreeMap::new(),
    }
}

/// Attach the scoped bottle asset (`assets.upsert`) with its scan-outbox tag.
async fn upsert_bottle_asset(
    ctx: &RequestCtx,
    package: &PackageHandle,
    version: &str,
    tag: &str,
    stored: &registry::StoredBlob,
    size_bytes: i64,
    version_id: &str,
) -> Result<(), RegistryError> {
    let scope = bottle_scope(&package.name, version, tag);
    ctx.data
        .upsert_asset(AssetUpsertInput {
            digest: stored.digest.clone(),
            role: BOTTLE_ASSET_ROLE.into(),
            package: Some(package.clone()),
            package_version_id: Some(version_id.to_string()),
            scope: Some(scope.clone()),
            path: Some(scope),
            media_type: Some(BOTTLE_MEDIA_TYPE.into()),
            size_bytes: Some(size_bytes),
            metadata: Some(serde_json::json!({ "tag": tag })),
            scan: Some(ScanTag {
                name: Some(package.name.clone()),
                version: Some(version.to_string()),
                media_type: Some(BOTTLE_MEDIA_TYPE.into()),
            }),
        })
        .await
}

// ---- plugin --------------------------------------------------------------------

/// Process-wide formula-index cache (TS keeps the same LRU on adapter state):
/// repo id → rendered body + etag, insertion-ordered eviction past 64 entries.
struct FormulaIndexCache {
    entries: HashMap<String, (String, String)>,
    order: Vec<String>,
}

static FORMULA_INDEX_CACHE: OnceLock<Mutex<FormulaIndexCache>> = OnceLock::new();

fn formula_index_cache() -> &'static Mutex<FormulaIndexCache> {
    FORMULA_INDEX_CACHE.get_or_init(|| {
        Mutex::new(FormulaIndexCache { entries: HashMap::new(), order: Vec::new() })
    })
}

fn cached_formula_index(repo_id: &str) -> Option<(String, String)> {
    let cache = formula_index_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    cache.entries.get(repo_id).cloned()
}

fn remember_formula_index(repo_id: String, body: String, etag: String) {
    let mut cache = formula_index_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if !cache.entries.contains_key(&repo_id) {
        cache.order.push(repo_id.clone());
    }
    cache.entries.insert(repo_id, (body, etag));
    while cache.order.len() > FORMULA_INDEX_CACHE_MAX_ENTRIES {
        let oldest = cache.order.remove(0);
        cache.entries.remove(&oldest);
    }
}

fn clear_formula_index_cache(repo_id: &str) {
    let mut cache = formula_index_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    cache.entries.remove(repo_id);
    cache.order.retain(|key| key != repo_id);
}

/// The Homebrew JSON API adapter.
#[derive(Debug)]
pub struct HomebrewAdapter;

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    id: "homebrew",
    display_name: "Homebrew",
    mount_segment: "homebrew",
    aliases: &[],
    capabilities: Capabilities::from_overrides(false, false, false, true),
    accepts_registry_bearer_token: false,
    api_key_headers: &[],
    error_response_kind: ErrorResponseKind::SingleError,
    compressible_content_types: &[JSON_CONTENT_TYPE],
};

/// A formula route param carries `.json`; strip it for lookups.
fn strip_json_suffix(value: &str) -> Option<&str> {
    value.strip_suffix(".json")
}

impl HomebrewAdapter {
    /// Resolve a package's stable formula object from its newest live bottled
    /// version (versions ordered newest-first; empty-bottle versions skipped).
    async fn resolve_formula(
        &self,
        ctx: &RequestCtx,
        pkg: &PackageHandle,
        name: &str,
    ) -> Result<Option<HomebrewFormulaJson>, RegistryError> {
        let rows = ctx
            .data
            .list_live_versions(
                pkg,
                ListVersionsOpts { order_created_desc: true, ..ListVersionsOpts::default() },
            )
            .await?;
        for row in &rows {
            let Some(metadata) = parse_homebrew_version_meta(Some(&row.metadata)) else {
                continue;
            };
            if metadata.bottles.is_empty() {
                continue;
            }
            let base = format!("{}/{}", ctx.base_url, ctx.repo.mount_path);
            return Ok(Some(build_homebrew_formula_json(
                name,
                &row.version,
                &metadata,
                &base,
                &ctx.repo.mount_path,
            )));
        }
        Ok(None)
    }

    /// `GET /api/formula.json` — every bottled formula, sorted by name, cached
    /// per repo until a publish invalidates it.
    async fn formula_index(
        &self,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        if let Some((body, etag)) = cached_formula_index(&ctx.repo.id) {
            return Ok(registry::response_with_etag(
                req_headers,
                Bytes::from(body),
                &[("content-type", JSON_CONTENT_TYPE)],
                &etag,
            ));
        }

        let handles = ctx.data.list_packages(&ctx.repo.id).await?;
        let mut formulas: Vec<serde_json::Value> = Vec::new();
        for summary in &handles {
            if let Some(formula) = self.resolve_formula(ctx, summary, &summary.name).await? {
                formulas.push(serde_json::to_value(&formula).unwrap_or(Value::Null));
            }
        }
        // Deterministic name ordering keeps the index document ETag-stable.
        formulas.sort_by(|a, b| {
            let key = |value: &Value| {
                value.get("name").and_then(Value::as_str).unwrap_or_default().to_string()
            };
            key(a).cmp(&key(b))
        });
        let text = serde_json::to_string(&formulas).unwrap_or_else(|_| "null".into());
        let etag = registry::text_etag(&text);
        remember_formula_index(ctx.repo.id.clone(), text.clone(), etag.clone());
        Ok(registry::response_with_etag(
            req_headers,
            Bytes::from(text),
            &[("content-type", JSON_CONTENT_TYPE)],
            &etag,
        ))
    }

    /// `GET /api/formula_names.txt` — sorted newline listing.
    async fn formula_names(
        &self,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let rows = ctx.data.list_package_names(&ctx.repo.id, None, None, 0).await?;
        let mut names: Vec<String> = rows.into_iter().map(|row| row.name).collect();
        names.sort();
        let body = if names.is_empty() { String::new() } else { format!("{}\n", names.join("\n")) };
        Ok(registry::text_response_with_etag(
            req_headers,
            &body,
            &[("content-type", TEXT_CONTENT_TYPE)],
        ))
    }

    /// `GET /api/formula/:name` — one formula object (`.json` suffix stripped).
    async fn formula(
        &self,
        name_param: &str,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let stripped = strip_json_suffix(name_param).ok_or_else(not_found_error)?;
        require_formula_name(stripped)?;
        let pkg = ctx
            .data
            .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, stripped)
            .await?
            .ok_or_else(not_found_error)?;
        let formula = self
            .resolve_formula(ctx, &PackageHandle::from(&pkg), stripped)
            .await?
            .ok_or_else(not_found_error)?;
        Ok(json_response_with_etag_and(
            req_headers,
            &serde_json::to_value(&formula).unwrap_or(Value::Null),
            &[("content-type", JSON_CONTENT_TYPE)],
        ))
    }

    /// `GET /bottles/:file` — resolve the blob by the whole filename (the
    /// stored asset/blob-ref scope); never re-parse name/version from the stem.
    async fn download(
        &self,
        file: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        if !is_valid_bottle_file_name(file) {
            return Err(not_found_error());
        }
        let asset = ctx.data.find_asset_by_scope(BOTTLE_ASSET_ROLE, file).await?;
        let asset = asset.ok_or_else(not_found_error)?;
        serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest: asset.digest,
                kind: BOTTLE_ASSET_ROLE.into(),
                scope: file.to_string(),
                content_type: BOTTLE_MEDIA_TYPE.into(),
                download_filename: None,
                extra_headers: vec![],
                blocked: Some({
                    let mut res = RegistryResponse::new(Body::from("blocked by scan policy"));
                    *res.status_mut() = StatusCode::FORBIDDEN;
                    res.headers_mut().insert(
                        http::header::CONTENT_TYPE,
                        HeaderValue::from_static("text/plain; charset=utf-8"),
                    );
                    res
                }),
                req_headers: None,
                etag: None,
                missing: None,
            },
        )
        .await
    }

    async fn dispatch(
        &self,
        m: RouteMatch,
        req: RegistryRequest,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        match m.entry.handler_id {
            "formulaIndex" => {
                let headers = req.headers().clone();
                self.formula_index(&headers, ctx).await
            }
            "formulaNames" => {
                let headers = req.headers().clone();
                self.formula_names(&headers, ctx).await
            }
            "formula" => {
                let headers = req.headers().clone();
                self.formula(m.param("name").unwrap_or_default(), &headers, ctx).await
            }
            "publish" => {
                let name = m.param("name").unwrap_or_default();
                let version_param = m.param("version").unwrap_or_default();
                let tag = m.param("tag").unwrap_or_default();
                require_formula_name(name)?;
                require_formula_version(version_param)?;
                require_bottle_tag(tag)?;
                let content_type = req
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let (_, body) = req.into_parts();
                match axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await {
                    Ok(bytes) => {
                        let response = handle_homebrew_publish(
                            name,
                            version_param,
                            tag,
                            content_type.as_deref(),
                            bytes,
                            ctx,
                        )
                        .await?;
                        // A successful publish invalidates the cached index.
                        if response.status() == StatusCode::CREATED {
                            clear_formula_index_cache(&ctx.repo.id);
                        }
                        Ok(response)
                    }
                    Err(_) => Ok(single_error_status(StatusCode::PAYLOAD_TOO_LARGE)),
                }
            }
            "download" => self.download(m.param("file").unwrap_or_default(), ctx).await,
            other => {
                tracing::warn!(handler = other, "homebrew: unknown handler");
                Err(not_found_error())
            }
        }
    }
}

fn single_error_status(status: StatusCode) -> RegistryResponse {
    json_response(status, &serde_json::json!({ "error": "payload too large" }))
}

fn not_found_error() -> RegistryError {
    Errors::not_found(None)
}

fn invalid_name_error(message: &'static str) -> RegistryError {
    RegistryError::new(StatusCode::BAD_REQUEST, RegistryErrorCode::NameInvalid, message)
}

fn require_formula_name(raw: &str) -> Result<(), RegistryError> {
    if !is_valid_formula_name(raw) {
        return Err(invalid_name_error("invalid formula name"));
    }
    Ok(())
}

fn require_formula_version(raw: &str) -> Result<(), RegistryError> {
    if !is_valid_formula_version(raw) {
        return Err(RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::ManifestInvalid,
            "invalid formula version",
        ));
    }
    Ok(())
}

fn require_bottle_tag(raw: &str) -> Result<(), RegistryError> {
    if !is_valid_bottle_tag(raw) {
        return Err(invalid_name_error("invalid bottle tag"));
    }
    Ok(())
}

#[async_trait::async_trait]
impl RegistryPlugin for HomebrewAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        vec![
            RouteEntry::new(http::Method::GET, "/api/formula.json", "formulaIndex"),
            RouteEntry::new(http::Method::GET, "/api/formula_names.txt", "formulaNames"),
            RouteEntry::new(http::Method::GET, "/api/formula/:name", "formula"),
            RouteEntry::new(http::Method::PUT, "/api/formula/:name/:version/:tag", "publish"),
            RouteEntry::new(http::Method::GET, "/bottles/:file", "download"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // Param schemas reject before permission resolution (mirrors TS).
        if m.entry.handler_id == "publish" {
            require_formula_name(m.param("name").unwrap_or_default())?;
            require_formula_version(m.param("version").unwrap_or_default())?;
            require_bottle_tag(m.param("tag").unwrap_or_default())?;
        }
        let resolver = by_params(vec![
            artifact_rule(ArtifactRuleOptions {
                param: "file",
                base: ArtifactParamOptions {
                    normalize: Some(Arc::new(|file: &str, _: &PermissionInput| {
                        is_valid_bottle_file_name(file).then(|| file.to_string())
                    })),
                    ..ArtifactParamOptions::default()
                },
            }),
            package_rule(PackageRuleOptions {
                param: "name",
                base: registry::PackageParamOptions {
                    normalize: Some(Arc::new(|name: &str, _: &PermissionInput| {
                        Some(strip_json_suffix(name).unwrap_or(name).to_string())
                    })),
                    ..registry::PackageParamOptions::default()
                },
            }),
        ]);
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
        let result: Result<RegistryResponse, RegistryError> = self.dispatch(m, req, &ctx).await;
        match result {
            Ok(res) => res,
            Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
        }
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            default_osv_ecosystem: Some("Homebrew"),
            dependency_graph: Some(std::sync::Arc::new(|input: &registry::DependencyScanInput| {
                let deps = parse_homebrew_version_meta(Some(&input.metadata))
                    .and_then(|meta| meta.dependencies)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|dep| (dep, "*".to_string()))
                    .collect();
                registry::DependencyScanResult {
                    deps,
                    osv_ecosystem: Some("Homebrew"),
                    purl_type: Some("brew"),
                }
            })),
            referenced_digests: Some(std::sync::Arc::new(|metadata: &Value| {
                parse_homebrew_version_meta(Some(metadata))
                    .map(|meta| meta.bottles.values().map(|b| b.blob_digest.clone()).collect())
                    .unwrap_or_default()
            })),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA256: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn stable_meta() -> HomebrewVersionMeta {
        HomebrewVersionMeta {
            desc: Some("A demo CLI".into()),
            homepage: Some("https://example.test/hootcli".into()),
            license: Some("MIT".into()),
            dependencies: None,
            bottles: BTreeMap::from([
                (
                    "arm64_sonoma".to_string(),
                    HomebrewBottleFile {
                        blob_digest: DIGEST.into(),
                        sha256: SHA256.into(),
                        size_bytes: Some(11),
                    },
                ),
                (
                    "x86_64_linux".to_string(),
                    HomebrewBottleFile {
                        blob_digest: DIGEST.into(),
                        sha256: SHA256.into(),
                        size_bytes: Some(22),
                    },
                ),
            ]),
        }
    }

    #[test]
    fn validates_formula_names_versions_and_bottle_tags() {
        assert!(is_valid_formula_name("hootcli"));
        assert!(is_valid_formula_name("foo-bar.baz+1"));
        assert!(is_valid_formula_name("openssl@3"));
        assert!(!is_valid_formula_name("Bad/Name"));
        assert!(!is_valid_formula_name("../escape"));
        assert!(!is_valid_formula_name(""));

        assert!(is_valid_formula_version("1.2.3"));
        assert!(is_valid_formula_version("2.0.0-rc.1+build5"));
        assert!(!is_valid_formula_version("bad version"));

        assert!(is_valid_bottle_tag("arm64_sonoma"));
        assert!(is_valid_bottle_tag("x86_64_linux"));
        assert!(!is_valid_bottle_tag("Ventura"));
    }

    #[test]
    fn derives_canonical_bottle_filenames_and_scope_is_the_filename() {
        let file = bottle_file_name("hootcli", "1.2.3", "arm64_sonoma");
        assert_eq!(file, "hootcli-1.2.3.arm64_sonoma.bottle.tar.gz");
        assert_eq!(bottle_scope("hootcli", "1.2.3", "arm64_sonoma"), file);
    }

    #[test]
    fn derives_unambiguous_filenames_for_hyphenated_versions() {
        // A `-` in the version must not corrupt the filename; downloads resolve
        // by the whole filename so only well-formedness matters.
        let file = bottle_file_name("foo", "2.0.0-rc.1", "ventura");
        assert_eq!(file, "foo-2.0.0-rc.1.ventura.bottle.tar.gz");
        assert_eq!(bottle_scope("foo", "2.0.0-rc.1", "ventura"), file);
        assert!(is_valid_bottle_file_name(&file));
    }

    #[test]
    fn validates_bottle_filenames_and_rejects_traversal_or_wrong_suffixes() {
        assert!(is_valid_bottle_file_name("hootcli-1.2.3.arm64_sonoma.bottle.tar.gz"));
        assert!(is_valid_bottle_file_name("openssl@3-3.2.1.arm64_sonoma.bottle.tar.gz"));
        assert!(is_valid_bottle_file_name("foo-2.0.0-rc.1.ventura.bottle.tar.gz"));
        // Wrong suffix.
        assert!(!is_valid_bottle_file_name("hootcli-1.2.3.tahoe.tar.gz"));
        assert!(!is_valid_bottle_file_name("foo.bottle.tar.gz"));
        // Path traversal / separators.
        assert!(!is_valid_bottle_file_name("../escape.arm64.bottle.tar.gz"));
        assert!(!is_valid_bottle_file_name("a/b.arm64.bottle.tar.gz"));
        assert!(!is_valid_bottle_file_name(r"a\b.arm64.bottle.tar.gz"));
        // Just the suffix, no stem.
        assert!(!is_valid_bottle_file_name(".bottle.tar.gz"));
    }

    #[test]
    fn version_meta_round_trips_and_sums_known_sizes() {
        let value = serde_json::to_value(stable_meta()).unwrap();
        assert_eq!(parse_homebrew_version_meta(Some(&value)), Some(stable_meta()));
        assert_eq!(version_size_bytes(&stable_meta()), 33);

        // Bottles missing a recorded size contribute 0 (back-compat metadata).
        let legacy = serde_json::json!({
            "bottles": { "ventura": { "blobDigest": DIGEST, "sha256": SHA256 } },
        });
        let parsed = parse_homebrew_version_meta(Some(&legacy)).expect("legacy parses");
        assert_eq!(parsed.bottles["ventura"].size_bytes, None);
        assert_eq!(version_size_bytes(&parsed), 0);
    }

    #[test]
    fn version_meta_rejects_bad_shapes_strictly() {
        assert!(parse_homebrew_version_meta(None).is_none());
        assert!(parse_homebrew_version_meta(Some(&serde_json::json!({}))).is_none());
        // Empty bottle map is rejected.
        assert!(parse_homebrew_version_meta(Some(&serde_json::json!({ "bottles": {} }))).is_none());
        // Bad digest / tag / unknown field.
        let bad_digest = serde_json::json!({
            "bottles": { "ventura": { "blobDigest": "nope", "sha256": SHA256 } },
        });
        assert!(parse_homebrew_version_meta(Some(&bad_digest)).is_none());
        let bad_tag = serde_json::json!({
            "bottles": { "Ventura!": { "blobDigest": DIGEST, "sha256": SHA256 } },
        });
        assert!(parse_homebrew_version_meta(Some(&bad_tag)).is_none());
        let unknown = serde_json::json!({
            "surprise": true,
            "bottles": { "ventura": { "blobDigest": DIGEST, "sha256": SHA256 } },
        });
        assert!(parse_homebrew_version_meta(Some(&unknown)).is_none());
    }

    const BASE: &str = "https://registry.example.test/homebrew/private";

    #[test]
    fn formula_json_matches_the_full_brew_api_shape() {
        let meta = stable_meta();
        let formula =
            build_homebrew_formula_json("hootcli", "1.2.3", &meta, BASE, "homebrew/private");
        let json = serde_json::to_value(&formula).unwrap();
        assert_eq!(json["name"], "hootcli");
        assert_eq!(json["full_name"], "hootcli");
        assert_eq!(json["tap"], "homebrew/private");
        assert_eq!(
            json["versions"],
            serde_json::json!({ "stable": "1.2.3", "head": null, "bottle": true })
        );
        assert_eq!(json["desc"], "A demo CLI");
        assert_eq!(json["license"], "MIT");
        assert_eq!(json["homepage"], "https://example.test/hootcli");
        assert_eq!(json["urls"]["stable"]["url"], format!("{BASE}/bottles"));
        assert_eq!(json["revision"], 0);
        assert_eq!(json["ruby_source_path"], "Formula/hootcli.rb");
        // Present-but-empty surfaces brew's from_api dereferences unconditionally.
        assert_eq!(json["ruby_source_checksum"], serde_json::json!({}));
        assert_eq!(json["variations"], serde_json::json!({}));
        assert_eq!(json["service"], Value::Null);
        assert_eq!(json["dependencies"], serde_json::json!([]));
        assert_eq!(json["options"], serde_json::json!([]));
        assert_eq!(
            json["bottle"]["stable"]["files"],
            serde_json::json!({
                "arm64_sonoma": {
                    "cellar": "any",
                    "url": format!("{BASE}/bottles/hootcli-1.2.3.arm64_sonoma.bottle.tar.gz"),
                    "sha256": SHA256,
                },
                "x86_64_linux": {
                    "cellar": "any",
                    "url": format!("{BASE}/bottles/hootcli-1.2.3.x86_64_linux.bottle.tar.gz"),
                    "sha256": SHA256,
                },
            })
        );
        // Deterministic tag ordering inside the serialized document.
        let text = serde_json::to_string(&formula).unwrap();
        let arm = text.find("arm64_sonoma").unwrap();
        let x86 = text.find("x86_64_linux").unwrap();
        assert!(arm < x86);
    }

    #[test]
    fn homepage_defaults_to_the_api_url_when_metadata_omits_it() {
        let mut meta = stable_meta();
        meta.homepage = None;
        let formula =
            build_homebrew_formula_json("hootcli", "1.2.3", &meta, BASE, "homebrew/private");
        assert_eq!(formula.homepage, format!("{BASE}/api/formula/hootcli.json"));
    }

    fn multipart_homebrew_body(formula: Option<&str>) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(b"--B\r\n");
        body.extend_from_slice(
            b"Content-Disposition: form-data; name=\"bottle\"; \
              filename=\"hootcli-1.2.3.arm64_sonoma.bottle.tar.gz\"\r\n\
              Content-Type: application/gzip\r\n\r\n",
        );
        body.extend_from_slice(b"gzip-bytes");
        if let Some(formula) = formula {
            body.extend_from_slice(b"\r\n--B\r\n");
            body.extend_from_slice(b"Content-Disposition: form-data; name=\"formula\"\r\n\r\n");
            body.extend_from_slice(formula.as_bytes());
        }
        body.extend_from_slice(b"\r\n--B--\r\n");
        body
    }

    #[test]
    fn publish_body_parses_bottle_and_formula_parts() {
        let content_type = "multipart/form-data; boundary=B";
        let info = serde_json::json!({
            "desc": "A demo CLI",
            "homepage": "https://example.test",
            "license": "MIT",
            "dependencies": ["wget"],
        });
        let body = multipart_homebrew_body(Some(&serde_json::to_string(&info).unwrap()));
        let plan = parse_homebrew_publish_body(Some(content_type), &body).expect("parses");
        assert_eq!(plan.bottle.as_ref(), b"gzip-bytes");
        assert_eq!(plan.info.desc.as_deref(), Some("A demo CLI"));
        assert_eq!(plan.info.dependencies.as_deref(), Some(&["wget".to_string()][..]));

        let bare = parse_homebrew_publish_body(Some(content_type), &multipart_homebrew_body(None))
            .expect("parses without formula part");
        assert_eq!(bare.info, HomebrewFormulaInfo::default());
    }

    #[test]
    fn publish_body_rejects_each_broken_shape_with_ts_messages() {
        let content_type = "multipart/form-data; boundary=B";
        let err = parse_homebrew_publish_body(Some("application/json"), &[]).err().unwrap();
        assert_eq!(err.message, "expected multipart/form-data");

        let err = parse_homebrew_publish_body(Some("multipart/form-data"), &[]).err().unwrap();
        assert_eq!(err.message, "invalid multipart body");

        let no_bottle = {
            let mut body = Vec::new();
            body.extend_from_slice(b"--B\r\n");
            body.extend_from_slice(
                b"Content-Disposition: form-data; name=\"formula\"\r\n\r\n{}\r\n--B--\r\n",
            );
            body
        };
        let err = parse_homebrew_publish_body(Some(content_type), &no_bottle).err().unwrap();
        assert_eq!(err.message, "missing bottle file part");

        let bad_json = multipart_homebrew_body(Some("{oops"));
        let err = parse_homebrew_publish_body(Some(content_type), &bad_json).err().unwrap();
        assert_eq!(err.message, "formula part is not valid JSON");

        let bad_info = multipart_homebrew_body(Some("{\"desc\":\"\"}"));
        let err = parse_homebrew_publish_body(Some(content_type), &bad_info).err().unwrap();
        assert_eq!(err.message, "invalid formula metadata");

        // Unknown `formula` keys are rejected (strict schema)…
        let unknown_key = multipart_homebrew_body(Some("{\"nope\":true}"));
        let err = parse_homebrew_publish_body(Some(content_type), &unknown_key).err().unwrap();
        assert_eq!(err.message, "invalid formula metadata");

        // …and an uploaded FILE as the formula part is rejected outright.
        let mut file_part = Vec::new();
        file_part.extend_from_slice(b"--B\r\n");
        file_part.extend_from_slice(
            b"Content-Disposition: form-data; name=\"bottle\"; \
             filename=\"x.tar.gz\"\r\n\r\n",
        );
        file_part.extend_from_slice(b"gzip");
        file_part.extend_from_slice(b"\r\n--B\r\n");
        file_part.extend_from_slice(
            b"Content-Disposition: form-data; name=\"formula\"; \
             filename=\"f.json\"\r\n\r\n{}",
        );
        file_part.extend_from_slice(b"\r\n--B--\r\n");
        let err = parse_homebrew_publish_body(Some(content_type), &file_part).err().unwrap();
        assert_eq!(err.message, "formula part must be JSON text");
    }

    #[test]
    fn bottle_meta_strips_the_digest_prefix_into_bare_hex() {
        let meta = build_homebrew_bottle_meta(DIGEST, 4);
        assert_eq!(meta.blob_digest, DIGEST);
        assert_eq!(meta.sha256, SHA256);
        assert_eq!(meta.size_bytes, Some(4));
    }

    #[test]
    fn json_suffix_strip_only_accepts_exact_suffix() {
        assert_eq!(strip_json_suffix("hootcli.json"), Some("hootcli"));
        assert_eq!(strip_json_suffix("hootcli"), None);
        assert_eq!(strip_json_suffix("json"), None);
    }

    #[test]
    fn param_guards_reject_with_ts_codes_and_messages() {
        assert_eq!(
            require_formula_name("Bad/Name").err().map(|e| (e.status, e.code.to_string())),
            Some((StatusCode::BAD_REQUEST, "NAME_INVALID".into()))
        );
        assert_eq!(
            require_formula_version("bad version").err().map(|e| (e.status, e.code.to_string())),
            Some((StatusCode::BAD_REQUEST, "MANIFEST_INVALID".into()))
        );
        assert_eq!(
            require_bottle_tag("Bad-Tag").err().map(|e| (e.status, e.code.to_string())),
            Some((StatusCode::BAD_REQUEST, "NAME_INVALID".into()))
        );
        assert!(require_formula_name("hootcli").is_ok());
        assert!(require_formula_version("1.2.3").is_ok());
        assert!(require_bottle_tag("arm64_sonoma").is_ok());
    }

    #[test]
    fn formula_index_cache_evicts_past_capacity_and_clears_by_repo() {
        clear_formula_index_cache("cache-test-repo");
        for n in 0..(FORMULA_INDEX_CACHE_MAX_ENTRIES + 8) {
            remember_formula_index(
                format!("cache-test-{n}"),
                format!("body{n}"),
                format!("etag{n}"),
            );
        }
        {
            let cache =
                formula_index_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            assert!(cache.entries.len() <= FORMULA_INDEX_CACHE_MAX_ENTRIES);
        }
        // Oldest entries were evicted first.
        assert!(cached_formula_index("cache-test-0").is_none());
        assert!(cached_formula_index("cache-test-1").is_none());
        assert!(
            cached_formula_index(&format!("cache-test-{FORMULA_INDEX_CACHE_MAX_ENTRIES}"))
                .is_some()
        );

        remember_formula_index("cache-test-repo".into(), "before".into(), "\"w\"".to_string());
        assert_eq!(
            cached_formula_index("cache-test-repo"),
            Some(("before".into(), "\"w\"".into()))
        );
        clear_formula_index_cache("cache-test-repo");
        assert_eq!(cached_formula_index("cache-test-repo"), None);

        // Clean up the shared process-wide cache this test polluted.
        for n in 0..(FORMULA_INDEX_CACHE_MAX_ENTRIES + 8) {
            clear_formula_index_cache(&format!("cache-test-{n}"));
        }
    }

    #[test]
    fn route_table_and_descriptor_match_the_ts_declaration() {
        let adapter = HomebrewAdapter;
        let routes: Vec<(String, String, String)> = adapter
            .routes()
            .into_iter()
            .map(|entry| {
                (entry.method.to_string(), entry.pattern.to_string(), entry.handler_id.to_string())
            })
            .collect();
        assert_eq!(
            routes,
            vec![
                ("GET".into(), "/api/formula.json".into(), "formulaIndex".into()),
                ("GET".into(), "/api/formula_names.txt".into(), "formulaNames".into()),
                ("GET".into(), "/api/formula/:name".into(), "formula".into()),
                ("PUT".into(), "/api/formula/:name/:version/:tag".into(), "publish".into()),
                ("GET".into(), "/bottles/:file".into(), "download".into()),
            ]
        );
        assert_eq!(adapter.descriptor().id, "homebrew");
        assert_eq!(adapter.descriptor().display_name, "Homebrew");
        assert_eq!(adapter.descriptor().mount_segment, "homebrew");
        assert!(adapter.descriptor().aliases.is_empty());
        assert!(adapter.descriptor().capabilities.virtualizable);
        assert!(!adapter.descriptor().capabilities.content_addressable);
        assert_eq!(adapter.descriptor().error_response_kind, ErrorResponseKind::SingleError);
        assert_eq!(adapter.descriptor().compressible_content_types, &[JSON_CONTENT_TYPE]);
    }

    #[test]
    fn scan_provider_surfaces_osv_purl_dependencies_and_bottle_digests() {
        let provider = HomebrewAdapter.scan_provider().expect("scan provider");
        assert_eq!(provider.default_osv_ecosystem, Some("Homebrew"));

        let mut with_deps = stable_meta();
        with_deps.dependencies = Some(vec!["dep-a".into(), "dep-b".into()]);
        let input =
            registry::DependencyScanInput { metadata: serde_json::to_value(&with_deps).unwrap() };
        let graph = (provider.dependency_graph.as_ref().unwrap())(&input);
        assert_eq!(graph.osv_ecosystem, Some("Homebrew"));
        assert_eq!(graph.purl_type, Some("brew"));
        graph.deps.iter().all(|(dep, constraint)| {
            assert_eq!(constraint, "*");
            ["dep-a", "dep-b"].contains(&dep.as_str())
        });

        let digests = (provider.referenced_digests.as_ref().unwrap())(
            &serde_json::to_value(stable_meta()).unwrap(),
        );
        assert_eq!(digests.len(), 2);
        assert!(digests.iter().all(|d| d == DIGEST));
        assert!((provider.referenced_digests.as_ref().unwrap())(&serde_json::json!({})).is_empty());
    }
}
