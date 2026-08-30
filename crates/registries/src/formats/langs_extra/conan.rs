//! Conan v2 adapter — port of `packages/registry-conan/src`.
//!
//! Serves the Conan v2 REST API for C/C++ recipes and package binaries.
//! Recipes are addressed by `name/version@user/channel` and carry one or more
//! content-hash recipe revisions (`rrev`); each recipe revision hosts the
//! recipe files (`conanfile.py`, `conanmanifest.txt`, …). Binary packages are
//! addressed by `name/version@user/channel`, `rrev`, a `package_id`, and a
//! package revision (`prev`); each hosts the package payload files.
//!
//! Every transferred file is stored as a CAS blob keyed by
//! reference+revision+filename, modelled as a hootifactory version row: a
//! recipe revision row (`kind: "recipe"`, version key = `rrev`) or a
//! package-binary revision row (`kind: "package"`, version key
//! `pkg:<rrev>:<packageId>#<prev>`), each holding the revision's file map.

use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;

use base64::Engine;
use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderMap, HeaderValue, StatusCode};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use hooti_core::digest::{SHA256_PREFIX, is_valid_digest};
use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use registry::{
    AssetUpsertInput, AuthChallenge, Capabilities, DependencyScanInput, DependencyScanResult,
    ErrorResponseKind, FindOrCreatePackageInput, ListVersionsOpts, ModuleDescriptor, PackageHandle,
    PackageRow, PatchDecision, PatchUpdate, PatchVersionRow, Permission, RegistryPlugin,
    RegistryRequest, RegistryResponse, RequestCtx, RouteEntry, RouteFlags, RouteMatch,
    ScanProvider, ScanTag, ServeBlobDirective, ServeBlobRefKey, ServeRegistryBlobOptions,
    StoreBlobWithRefInput, VersionWriteInput, artifact_permission, package_permission,
    read_write_permission, registry_bearer_auth_challenge, registry_error_to_module_response,
    serve_registry_blob, text_etag,
};

const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";
const OCTET_STREAM_CONTENT_TYPE: &str = "application/octet-stream";

/// Blob/asset kind for stored Conan files; the scope is the revision-qualified
/// path (`CONAN_FILE_KIND`).
pub const CONAN_FILE_KIND: &str = "conan_file";

/// The capabilities banner returned on `GET /v1/ping`. Conan clients read the
/// `X-Conan-Server-Capabilities` header to decide which protocol features to
/// use; advertising `revisions` is what enables the v2 revision-addressed
/// endpoints.
///
/// We advertise only what the route table actually serves:
///   - `revisions`: the v2 revision-addressed recipe/package endpoints.
///   - `complex_search`: the `GET /v2/conans/search` recipe-search endpoint and
///     the per-recipe package-search endpoints.
///
/// `checksum_deploy` is deliberately NOT advertised: we have no SHA1-keyed
/// dedup probe handler, and the client's empty-body `X-Checksum-Deploy` PUT
/// would hit the upload handler's empty-body rejection and fatally abort the
/// upload.
pub const CONAN_SERVER_CAPABILITIES: [&str; 2] = ["complex_search", "revisions"];

// ---------------------------------------------------------------------------
// Validation (port of conan-validation.ts)
// ---------------------------------------------------------------------------

/// Conan recipe-reference name/version/user/channel segments. Conan permits
/// letters, digits, dot, underscore, plus and dash; we cap the length to keep
/// route params and blob scopes bounded.
pub fn is_valid_conan_segment(value: &str) -> bool {
    static RE: LazyLock<Regex> = LazyLock::new(|| crate::static_regex(r"^[A-Za-z0-9._+-]+$"));
    RE.is_match(value)
}

/// `ConanSegmentSchema`.
fn conan_segment_schema(value: &str) -> bool {
    (1..=128).contains(&value.len()) && is_valid_conan_segment(value)
}

/// A revision id is a content hash (Conan uses an md5/sha1-style hex digest) or
/// the literal `0` when revisions are disabled. We accept hex of a bounded
/// length. `ConanRevisionSchema`.
fn conan_revision_schema(value: &str) -> bool {
    static RE: LazyLock<Regex> = LazyLock::new(|| crate::static_regex(r"^[A-Za-z0-9]+$"));
    (1..=128).contains(&value.len()) && RE.is_match(value)
}

/// A Conan package_id is conventionally a 40-char sha1-style hex digest
/// (`0`*40 for header-only), but we accept any bounded alphanumeric string so
/// non-standard or future id shapes still route correctly rather than 400-ing
/// at the boundary. `ConanPackageIdSchema`.
fn conan_package_id_schema(value: &str) -> bool {
    static RE: LazyLock<Regex> = LazyLock::new(|| crate::static_regex(r"^[a-zA-Z0-9]+$"));
    (1..=128).contains(&value.len()) && RE.is_match(value)
}

/// Conan transfers a small, fixed set of files per recipe/package revision
/// (conanfile.py, conanmanifest.txt, conan_export.tgz, conan_sources.tgz,
/// conaninfo.txt, conan_package.tgz). We allow that shape: a single path
/// segment with a known-safe extension, never a traversal. `ConanFilenameSchema`.
fn conan_filename_schema(value: &str) -> bool {
    static RE: LazyLock<Regex> = LazyLock::new(|| crate::static_regex(r"^[A-Za-z0-9._-]+$"));
    (1..=256).contains(&value.len()) && RE.is_match(value)
}

/// A recipe reference `name/version@user/channel` (user/channel optional in
/// Conan, required here).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConanReference {
    pub name: String,
    pub version: String,
    pub user: String,
    pub channel: String,
}

/// Canonical `name/version@user/channel` string used as the hootifactory
/// package name (`referenceToPackageName`).
pub fn reference_to_package_name(reference: &ConanReference) -> String {
    let ConanReference { name, version, user, channel } = reference;
    format!("{name}/{version}@{user}/{channel}")
}

/// Stable blob-ref scope for a stored Conan file under a recipe or package
/// revision (`conanFileScope`).
pub fn conan_file_scope(
    reference: &str,
    rrev: &str,
    package_id: Option<&str>,
    prev: Option<&str>,
    filename: &str,
) -> String {
    let base = match (package_id, prev) {
        (Some(package_id), Some(prev)) => format!("{reference}#{rrev}:{package_id}#{prev}"),
        _ => format!("{reference}#{rrev}"),
    };
    format!("{base}/{filename}")
}

/// One stored file entry: the blob digest plus its byte length
/// (`ConanFileEntrySchema`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConanFileEntry {
    pub blob_digest: String,
    pub size_bytes: i64,
}

impl ConanFileEntry {
    fn to_value(&self) -> Value {
        json!({ "blobDigest": self.blob_digest, "sizeBytes": self.size_bytes })
    }
}

/// The kind of revision a version row models.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConanRevisionKind {
    Recipe,
    Package,
}

/// What we persist per stored "version" row. A version row models either a
/// recipe revision (`kind: "recipe"`) or a package-binary revision
/// (`kind: "package"`), holding the file map (filename -> blob coordinates)
/// for that revision (`ConanRevisionMetaSchema`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConanRevisionMeta {
    pub kind: ConanRevisionKind,
    pub reference: String,
    pub rrev: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<String>,
    pub time: String,
    pub files: BTreeMap<String, ConanFileEntry>,
}

/// `parseConanRevisionMeta`: strict parse of stored revision metadata, or
/// `None`.
pub fn parse_conan_revision_meta(value: &Value) -> Option<ConanRevisionMeta> {
    let meta: ConanRevisionMeta = serde_json::from_value(value.clone()).ok()?;
    if meta.reference.is_empty() || meta.reference.len() > 512 {
        return None;
    }
    if !conan_revision_schema(&meta.rrev) {
        return None;
    }
    if let Some(package_id) = &meta.package_id
        && !conan_package_id_schema(package_id)
    {
        return None;
    }
    if let Some(prev) = &meta.prev
        && !conan_revision_schema(prev)
    {
        return None;
    }
    if meta.time.is_empty() || meta.time.len() > 64 {
        return None;
    }
    for entry in meta.files.values() {
        if !is_valid_digest(&entry.blob_digest) || entry.size_bytes < 0 {
            return None;
        }
    }
    Some(meta)
}

/// The per-version key (a hootifactory "version" string) encoding a recipe
/// revision (`recipeVersionKey`).
pub fn recipe_version_key(rrev: &str) -> String {
    rrev.to_string()
}

/// The per-version key for a package-binary revision (`packageVersionKey`).
pub fn package_version_key(rrev: &str, package_id: &str, prev: &str) -> String {
    format!("pkg:{rrev}:{package_id}#{prev}")
}

/// Collapse a stored file map to the `{files:{name:{}}}` shape Conan expects
/// (`buildConanFilesResponse`).
pub fn build_conan_files_response(files: &BTreeMap<String, ConanFileEntry>) -> Value {
    // Sorted keys; each entry collapses to `{}`.
    let entries: serde_json::Map<String, Value> =
        files.keys().map(|name| (name.clone(), json!({}))).collect();
    json!({ "files": entries })
}

/// Emit a JSON response with an explicit `application/json; charset=utf-8`
/// Content-Type (note the space). The Conan v2 client validates the metadata
/// Content-Type with an exact string compare and accepts ONLY
/// `application/json` or `application/json; charset=utf-8` WITH a space; a
/// bare `application/json;charset=utf-8` (no space) is rejected with
/// `ConanException("Response from remote is not json")`.
///
/// A content-derived ETag is attached so the response-compression middleware
/// (which bails when no ETag is present) can actually gzip these payloads,
/// making the module's compressible-handler declaration real rather than dead.
/// (`conanJsonResponse`; always renders the declared status — no
/// conditional-request handling.)
pub fn conan_json_response(body: Value) -> RegistryResponse {
    conan_json_response_with_status(body, StatusCode::OK)
}

/// `conanJsonResponse(body, { status })`.
pub fn conan_json_response_with_status(body: Value, status: StatusCode) -> RegistryResponse {
    let text = serde_json::to_string(&body).unwrap_or_else(|_| "null".to_string());
    let mut res = http::Response::new(axum::body::Body::from(text.clone()));
    *res.status_mut() = status;
    res.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static(JSON_CONTENT_TYPE));
    if let Ok(etag) = HeaderValue::from_str(&text_etag(&text)) {
        res.headers_mut().insert(http::header::ETAG, etag);
    }
    res
}

/// Translate a Conan search glob (`*`/`?` wildcards) into a `Regex`. Conan's
/// search patterns are shell-style globs over the reference string; we escape
/// every regex metacharacter and map only `*`->`.*` and `?`->`.`. The pattern
/// is anchored, so `zlib/*` matches `zlib/1.2.13@acme/stable` but not
/// `zlibng/...`.
///
/// The pattern is untrusted client input and is tested against every stored
/// package name, so it is bounded before compiling: wildcard runs collapse
/// (`**` behaves exactly like `*`) and over-complex patterns are rejected with
/// a 400 instead of compiling into a catastrophic-backtracking regex
/// (`conanSearchPatternToRegExp`).
pub fn conan_search_pattern_to_regexp(
    pattern: &str,
    ignore_case: bool,
) -> Result<Regex, RegistryError> {
    let too_complex = || {
        RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::NameInvalid,
            "search pattern too complex",
        )
    };
    // Bound untrusted input before compiling; alternating wildcards would
    // otherwise backtrack catastrophically on crafted patterns.
    let mut collapsed = String::with_capacity(pattern.len());
    let mut previous_was_star = false;
    for ch in pattern.chars() {
        if ch == '*' {
            if previous_was_star {
                continue;
            }
            previous_was_star = true;
        } else {
            previous_was_star = false;
        }
        collapsed.push(ch);
    }
    let wildcards = collapsed.chars().filter(|&ch| ch == '*' || ch == '?').count();
    if collapsed.len() > 512 || wildcards > 16 {
        return Err(too_complex());
    }
    let mut body = String::with_capacity(collapsed.len());
    for ch in collapsed.chars() {
        match ch {
            '*' => body.push_str(".*"),
            '?' => body.push('.'),
            _ => body.push_str(&regex::escape(&ch.to_string())),
        }
    }
    let anchored = if ignore_case { format!("(?i)^{body}$") } else { format!("^{body}$") };
    Regex::new(&anchored).map_err(|_| too_complex())
}

/// The relevant `[settings]`, `[options]` and `[requires]` sections of a Conan
/// `conaninfo.txt` (`parseConanInfo`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConanInfo {
    pub settings: BTreeMap<String, String>,
    pub options: BTreeMap<String, String>,
    pub requires: Vec<String>,
}

/// Parse the relevant `[settings]`, `[options]` and `[requires]` sections of a
/// Conan `conaninfo.txt` (an INI-like document). The recipe/package search
/// endpoints return, per package_id, exactly these three sections so a client
/// can pick a binary by its settings/options. We read only the leading
/// (effective) sections and ignore the `full_*` mirrors and the trailing
/// recipe hash.
pub fn parse_conan_info(text: &str) -> ConanInfo {
    let mut info = ConanInfo::default();
    #[derive(PartialEq, Clone, Copy)]
    enum Section {
        Settings,
        Options,
        Requires,
    }
    let mut section: Option<Section> = None;
    for raw_line in text.split(['\n', '\r']) {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = &line[1..line.len() - 1];
            section = match name {
                "settings" => Some(Section::Settings),
                "options" => Some(Section::Options),
                "requires" => Some(Section::Requires),
                _ => None,
            };
            continue;
        }
        match section {
            Some(Section::Requires) => info.requires.push(line.to_string()),
            Some(section @ (Section::Settings | Section::Options)) => {
                let Some((key, value)) = line.split_once('=') else { continue };
                let key = key.trim();
                if key.is_empty() {
                    continue;
                }
                let target = if section == Section::Settings {
                    &mut info.settings
                } else {
                    &mut info.options
                };
                target.insert(key.to_string(), value.trim().to_string());
            }
            None => {}
        }
    }
    info
}

// ---------------------------------------------------------------------------
// Auth (port of conan-auth.ts)
// ---------------------------------------------------------------------------

/// `GET /v1/ping` — liveness + capability advertisement (`conanPing`).
pub fn conan_ping() -> RegistryResponse {
    let mut res = http::Response::new(axum::body::Body::empty());
    *res.status_mut() = StatusCode::OK;
    res.headers_mut().insert(
        http::header::HeaderName::from_static("x-conan-server-capabilities"),
        HeaderValue::from_static("complex_search,revisions"),
    );
    res.headers_mut().insert(
        http::header::HeaderName::from_static("x-conan-server-version"),
        HeaderValue::from_static("1.0.0"),
    );
    res
}

/// A short, opaque label for the authenticated principal (for diagnostics
/// only; `principalLabel`).
fn principal_label(principal: &types::Principal) -> String {
    match principal {
        types::Principal::User { username, .. } => username.clone(),
        types::Principal::RegistryToken { subject, .. } => subject.clone(),
        types::Principal::Token(token) => token
            .owner_username
            .clone()
            .or_else(|| token.name.clone())
            .unwrap_or_else(|| format!("token:{}", token.token_id)),
        types::Principal::Anonymous => "anonymous".to_string(),
    }
}

/// Extract the bearer-able credential the client presented. Conan first calls
/// `authenticate` with HTTP Basic (username + the user's hootifactory token as
/// the password) and expects a token string back, which it then sends as
/// `Bearer` on every subsequent request. hootifactory authenticates the
/// principal before this handler runs and accepts the same credential as a
/// Bearer token, so we echo the presented credential straight back rather than
/// minting a second token format (`presentedCredential`).
fn presented_credential(headers: &HeaderMap) -> Option<String> {
    let header = headers.get(http::header::AUTHORIZATION)?.to_str().ok()?;
    // RFC 9110/7617 allow a run of SP between the auth-scheme and the
    // credentials; the platform auth middleware parses the same shapes, so
    // mirror it instead of splitting on the first space (a second space would
    // leave an empty credential and reject a header the platform accepted).
    let space = header.find(' ')?;
    let scheme = &header[..space];
    let value = header[space..].trim_start_matches(' ');
    if value.is_empty() {
        return None;
    }
    let credential = value.trim();
    if scheme.eq_ignore_ascii_case("bearer") {
        return (!credential.is_empty()).then(|| credential.to_string());
    }
    if scheme.eq_ignore_ascii_case("basic") {
        let decoded = base64::engine::general_purpose::STANDARD.decode(credential).ok()?;
        let decoded = String::from_utf8(decoded).ok()?;
        // Basic is `user:password`; the password carries the bearer-able token.
        let password = match decoded.split_once(':') {
            Some((_, password)) => password,
            None => decoded.as_str(),
        };
        return (!password.is_empty()).then(|| password.to_string());
    }
    None
}

/// `POST /v2/users/authenticate` (and the GET alias) — exchange Basic
/// credentials for a bearer token. The platform has already authenticated the
/// principal; an anonymous principal means the credentials were
/// missing/invalid, so we reject. Otherwise we hand back the same credential
/// for reuse as `Bearer` (`conanAuthenticate`).
fn conan_authenticate(
    headers: &HeaderMap,
    ctx: &RequestCtx,
) -> Result<RegistryResponse, RegistryError> {
    if ctx.principal.is_anonymous() {
        return Err(Errors::unauthorized(None));
    }
    let Some(token) = presented_credential(headers) else {
        return Err(Errors::unauthorized(None));
    };
    let mut res = http::Response::new(axum::body::Body::from(token));
    *res.status_mut() = StatusCode::OK;
    res.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    // The body is a credential; never let intermediaries or clients persist it.
    res.headers_mut().insert(http::header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(res)
}

/// `GET /v2/users/check_credentials` — confirm the bearer token is still
/// valid. Reaching here with a non-anonymous principal means the platform
/// accepted it (`conanCheckCredentials`).
fn conan_check_credentials(ctx: &RequestCtx) -> Result<RegistryResponse, RegistryError> {
    if ctx.principal.is_anonymous() {
        return Err(Errors::unauthorized(None));
    }
    let mut res = http::Response::new(axum::body::Body::from(principal_label(&ctx.principal)));
    *res.status_mut() = StatusCode::OK;
    res.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    Ok(res)
}

// ---------------------------------------------------------------------------
// Publish lifecycle (port of conan-publish-lifecycle.ts)
// ---------------------------------------------------------------------------

/// Coordinates that fully identify a stored Conan file's revision
/// (`ConanFileTarget`).
#[derive(Clone, Debug)]
pub struct ConanFileTarget {
    pub reference: ConanReference,
    pub rrev: String,
    /// Present for a package-binary file; absent for a recipe file.
    pub package_id: Option<String>,
    pub prev: Option<String>,
    pub filename: String,
}

/// The hootifactory version key for the revision a file target belongs to
/// (`versionKeyForTarget`).
pub fn version_key_for_target(target: &ConanFileTarget) -> String {
    match (&target.package_id, &target.prev) {
        (Some(package_id), Some(prev)) => package_version_key(&target.rrev, package_id, prev),
        _ => recipe_version_key(&target.rrev),
    }
}

/// Merge a single file entry into a revision row's `files` map (`mergeFiles`):
/// keep the previously stored, well-formed entries and add or replace
/// `filename`.
fn merge_files(
    metadata: &Value,
    filename: &str,
    entry: &ConanFileEntry,
) -> serde_json::Map<String, Value> {
    let mut out = serde_json::Map::new();
    if let Some(files) = metadata.get("files").and_then(Value::as_object) {
        for (name, value) in files {
            let Some(record) = value.as_object() else { continue };
            let (Some(blob_digest), Some(size_bytes)) = (
                record.get("blobDigest").and_then(Value::as_str),
                record.get("sizeBytes").and_then(Value::as_i64),
            ) else {
                continue;
            };
            out.insert(name.clone(), json!({ "blobDigest": blob_digest, "sizeBytes": size_bytes }));
        }
    }
    out.insert(filename.to_string(), entry.to_value());
    out
}

/// Total bytes across every stored file in a revision row (`totalFileBytes`).
fn total_file_bytes(files: &serde_json::Map<String, Value>) -> i64 {
    files.values().filter_map(|entry| entry.get("sizeBytes").and_then(Value::as_i64)).sum()
}

/// Tarball payloads carry the scannable bytes; text manifests/info files do
/// not (`isScannableConanFile`).
fn is_scannable_conan_file(filename: &str) -> bool {
    filename.ends_with(".tgz") || filename.ends_with(".tar.gz")
}

/// Bare-hex portion of a stored `sha256:<hex>` digest (`digestHex`).
fn digest_hex(digest: &str) -> &str {
    digest.strip_prefix(SHA256_PREFIX).unwrap_or(digest)
}

/// Store one uploaded Conan file and record it on its revision row. Conan
/// uploads each file in its own PUT, so the revision row may not exist yet on
/// the first file: a locked `patch` merges into an existing row, and when none
/// exists we `upsert` the revision with this single file. Scannable payloads
/// (the package tarball / sources / exports) are enqueued for scanning
/// (`handleConanFileUpload`).
#[expect(
    clippy::too_many_lines,
    reason = "linear upload transaction keeps protocol ordering auditable"
)]
async fn handle_conan_file_upload(
    target: &ConanFileTarget,
    body: Bytes,
    ctx: &RequestCtx,
) -> Result<RegistryResponse, RegistryError> {
    if body.is_empty() {
        let mut res = http::Response::new(axum::body::Body::from("empty request body"));
        *res.status_mut() = StatusCode::BAD_REQUEST;
        return Ok(res);
    }
    let reference = reference_to_package_name(&target.reference);
    let scope = conan_file_scope(
        &reference,
        &target.rrev,
        target.package_id.as_deref(),
        target.prev.as_deref(),
        &target.filename,
    );
    let stored = ctx
        .data
        .store_blob_with_ref(StoreBlobWithRefInput {
            data: body.clone(),
            media_type: Some(OCTET_STREAM_CONTENT_TYPE.to_string()),
            kind: CONAN_FILE_KIND.to_string(),
            scope: scope.clone(),
            asset: None,
        })
        .await?;

    let entry =
        ConanFileEntry { blob_digest: stored.digest.clone(), size_bytes: body.len() as i64 };
    let version = version_key_for_target(target);
    let pkg = ctx
        .data
        .find_or_create_package(&FindOrCreatePackageInput {
            name: reference.clone(),
            namespace: None,
        })
        .await?;
    let handle = PackageHandle::from(&pkg);

    let filename = target.filename.clone();
    let merge_patch = |filename: String, entry: ConanFileEntry| {
        Box::new(move |row: Option<&PatchVersionRow>| {
            let Some(row) = row.filter(|row| row.deleted_at.is_none()) else {
                return PatchDecision { update: None, result: json!({ "result": false }) };
            };
            let mut metadata = row.metadata.as_object().cloned().unwrap_or_default();
            let files = merge_files(&row.metadata, &filename, &entry);
            let size = total_file_bytes(&files);
            metadata.insert("files".to_string(), Value::Object(files));
            PatchDecision {
                update: Some(PatchUpdate {
                    metadata: Value::Object(metadata),
                    size_bytes: Some(size),
                }),
                result: json!({ "result": true }),
            }
        }) as Box<dyn for<'a> FnOnce(Option<&'a PatchVersionRow>) -> PatchDecision + Send>
    };

    let patched = ctx
        .data
        .patch_package_version(&handle, &version, merge_patch(filename.clone(), entry.clone()))
        .await?;
    let patched = patched.get("result").and_then(Value::as_bool).unwrap_or(false);

    if !patched {
        let mut metadata = serde_json::Map::new();
        metadata.insert(
            "kind".to_string(),
            json!(if target.package_id.is_some() { "package" } else { "recipe" }),
        );
        metadata.insert("reference".to_string(), json!(reference));
        metadata.insert("rrev".to_string(), json!(target.rrev));
        if let Some(package_id) = &target.package_id {
            metadata.insert("packageId".to_string(), json!(package_id));
        }
        if let Some(prev) = &target.prev {
            metadata.insert("prev".to_string(), json!(prev));
        }
        metadata.insert(
            "time".to_string(),
            json!(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
        );
        let mut files = serde_json::Map::new();
        files.insert(filename.clone(), entry.to_value());
        metadata.insert("files".to_string(), Value::Object(files));

        ctx.data
            .upsert_package_version(VersionWriteInput {
                package: handle.clone(),
                version: version.clone(),
                metadata: Value::Object(metadata),
                size_bytes: body.len() as i64,
            })
            .await?;

        // Serialize with concurrent creators: the fallback upsert replaces
        // metadata wholesale, so two parallel first-uploads into a new
        // revision would converge last-writer-wins on a single-file map.
        // Re-running the locked union merge makes every writer's final write
        // merge its entry into whatever row now exists.
        ctx.data.patch_package_version(&handle, &version, merge_patch(filename, entry)).await?;
    }

    ctx.data
        .upsert_asset(AssetUpsertInput {
            digest: stored.digest.clone(),
            role: CONAN_FILE_KIND.to_string(),
            package: None,
            package_version_id: None,
            scope: Some(scope),
            path: Some(target.filename.clone()),
            media_type: Some(OCTET_STREAM_CONTENT_TYPE.to_string()),
            size_bytes: Some(body.len() as i64),
            metadata: Some(json!({
                "reference": reference,
                "rrev": target.rrev,
                "filename": target.filename,
            })),
            scan: is_scannable_conan_file(&target.filename).then(|| ScanTag {
                name: Some(reference),
                version: Some(version),
                media_type: Some(OCTET_STREAM_CONTENT_TYPE.to_string()),
            }),
        })
        .await?;

    let mut res = http::Response::new(axum::body::Body::empty());
    *res.status_mut() = StatusCode::CREATED;
    if let Ok(checksum) = HeaderValue::from_str(digest_hex(&stored.digest)) {
        res.headers_mut()
            .insert(http::header::HeaderName::from_static("x-checksum-sha256"), checksum);
    }
    Ok(res)
}

// ---------------------------------------------------------------------------
// Adapter (port of conan-adapter.ts)
// ---------------------------------------------------------------------------

/// The Conan registry plugin (`ConanAdapter` / `conanRegistryPlugin`).
#[derive(Debug, Default)]
pub struct ConanAdapter;

fn err_response(err: &RegistryError) -> RegistryResponse {
    registry_error_to_module_response(ErrorResponseKind::SingleError, err)
}

fn not_found() -> RegistryError {
    Errors::not_found(None)
}

fn param_error(code: RegistryErrorCode, message: &str) -> RegistryError {
    RegistryError {
        status: StatusCode::BAD_REQUEST,
        code,
        message: message.to_string(),
        detail: None,
    }
}

/// Validate route params against their schemas (TS `.params({...})`
/// validation runs before permission resolution and fails with the module's
/// envelope).
fn validate_route_params(m: &RouteMatch) -> Result<(), RegistryError> {
    type Validator = fn(&str) -> bool;
    for (param, code, message, valid) in [
        (
            "name",
            RegistryErrorCode::NameInvalid,
            "invalid Conan name",
            conan_segment_schema as Validator,
        ),
        ("version", RegistryErrorCode::NameInvalid, "invalid Conan version", conan_segment_schema),
        ("user", RegistryErrorCode::NameInvalid, "invalid Conan user", conan_segment_schema),
        ("channel", RegistryErrorCode::NameInvalid, "invalid Conan channel", conan_segment_schema),
        (
            "rrev",
            RegistryErrorCode::ManifestInvalid,
            "invalid Conan revision",
            conan_revision_schema,
        ),
        (
            "prev",
            RegistryErrorCode::ManifestInvalid,
            "invalid Conan revision",
            conan_revision_schema,
        ),
        (
            "pkgid",
            RegistryErrorCode::NameInvalid,
            "invalid Conan package id",
            conan_package_id_schema,
        ),
        (
            "filename",
            RegistryErrorCode::NameInvalid,
            "invalid Conan filename",
            conan_filename_schema,
        ),
    ] {
        if let Some(value) = m.param(param)
            && !valid(value)
        {
            return Err(param_error(code, message));
        }
    }
    Ok(())
}

/// Decode one query component (`URLSearchParams` semantics: `+` is space).
fn decode_query_component(raw: &str) -> String {
    let plus_decoded = raw.replace('+', " ");
    let bytes = plus_decoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(byte) = bytes
                .get(i + 1..i + 3)
                .and_then(|pair| std::str::from_utf8(pair).ok())
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        {
            out.push(byte);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse a URL query string into decoded pairs, preserving order.
fn query_pairs(query: Option<&str>) -> Vec<(String, String)> {
    let Some(query) = query else { return Vec::new() };
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => (decode_query_component(key), decode_query_component(value)),
            None => (decode_query_component(pair), String::new()),
        })
        .collect()
}

/// Assemble the recipe reference from already-validated route params
/// (`routeReference`).
fn route_reference(m: &RouteMatch) -> ConanReference {
    let param = |name: &str| m.param(name).unwrap_or_default().to_string();
    ConanReference {
        name: param("name"),
        version: param("version"),
        user: param("user"),
        channel: param("channel"),
    }
}

fn file_target(m: &RouteMatch) -> ConanFileTarget {
    let param = |name: &str| m.param(name).map(str::to_string);
    ConanFileTarget {
        reference: route_reference(m),
        rrev: param("rrev").unwrap_or_default(),
        package_id: param("pkgid"),
        prev: param("prev"),
        filename: param("filename").unwrap_or_default(),
    }
}

/// The revision identity a `field` selector reads (`"rrev"` | `"prev"`).
fn revision_field_id(meta: &ConanRevisionMeta, field: &str) -> String {
    if field == "prev" { meta.prev.clone().unwrap_or_default() } else { meta.rrev.clone() }
}

impl ConanAdapter {
    /// Shared find-or-404 on the package stored under a conan reference
    /// (`requireRecipe`).
    async fn require_recipe(
        &self,
        ctx: &RequestCtx,
        reference: &ConanReference,
    ) -> Result<PackageRow, RegistryError> {
        ctx.data
            .find_package_by_name(
                ctx.repo.org_id.as_str(),
                ctx.repo.id.as_str(),
                reference_to_package_name(reference).as_str(),
            )
            .await?
            .ok_or_else(not_found)
    }

    /// All live revision rows of one kind under a recipe, newest first
    /// (`revisionsOfKind`). Package revisions are scoped to one recipe
    /// revision + package id so a listing never bleeds binaries from other
    /// recipe revisions.
    async fn revisions_of_kind(
        &self,
        ctx: &RequestCtx,
        pkg: &PackageRow,
        kind: ConanRevisionKind,
        pkg_scope: Option<(&str, &str)>,
    ) -> Result<Vec<ConanRevisionMeta>, RegistryError> {
        let rows = ctx
            .data
            .list_live_versions(
                &PackageHandle::from(pkg),
                ListVersionsOpts { order_created_desc: true, limit: None },
            )
            .await?;
        let mut metas = Vec::new();
        for row in rows {
            let Some(meta) = parse_conan_revision_meta(&row.metadata) else { continue };
            if meta.kind != kind {
                continue;
            }
            if let Some((rrev, package_id)) = pkg_scope
                && (meta.rrev != rrev || meta.package_id.as_deref() != Some(package_id))
            {
                continue;
            }
            metas.push(meta);
        }
        Ok(metas)
    }

    /// `GET .../revisions` for either kind — the newest-first revision list
    /// (`revisionList`).
    async fn revision_list(
        &self,
        ctx: &RequestCtx,
        reference: &ConanReference,
        kind: ConanRevisionKind,
        field: &'static str,
        pkg_scope: Option<(&str, &str)>,
    ) -> Result<RegistryResponse, RegistryError> {
        let pkg = self.require_recipe(ctx, reference).await?;
        let metas = self.revisions_of_kind(ctx, &pkg, kind, pkg_scope).await?;
        if metas.is_empty() {
            return Err(not_found());
        }
        let mut revisions = serde_json::Map::new();
        let list: Vec<Value> = metas
            .iter()
            .map(|meta| {
                let mut entry = serde_json::Map::new();
                entry.insert("revision".to_string(), json!(revision_field_id(meta, field)));
                entry.insert("time".to_string(), json!(meta.time));
                Value::Object(entry)
            })
            .collect();
        revisions.insert("revisions".to_string(), Value::Array(list));
        Ok(conan_json_response(Value::Object(revisions)))
    }

    /// `GET .../latest` for either kind — the newest single revision
    /// (`latestRevision`).
    async fn latest_revision(
        &self,
        ctx: &RequestCtx,
        reference: &ConanReference,
        kind: ConanRevisionKind,
        field: &'static str,
        pkg_scope: Option<(&str, &str)>,
    ) -> Result<RegistryResponse, RegistryError> {
        let pkg = self.require_recipe(ctx, reference).await?;
        let metas = self.revisions_of_kind(ctx, &pkg, kind, pkg_scope).await?;
        let Some(latest) = metas.first() else { return Err(not_found()) };
        let mut entry = serde_json::Map::new();
        entry.insert("revision".to_string(), json!(revision_field_id(latest, field)));
        entry.insert("time".to_string(), json!(latest.time));
        Ok(conan_json_response(Value::Object(entry)))
    }

    /// `GET .../revisions/:rrev/files` for either kind — the file map of one
    /// revision (`revisionFiles`).
    async fn revision_files(
        &self,
        ctx: &RequestCtx,
        reference: &ConanReference,
        version: &str,
        kind: ConanRevisionKind,
    ) -> Result<RegistryResponse, RegistryError> {
        let pkg = self.require_recipe(ctx, reference).await?;
        let row = ctx.data.find_live_version(&PackageHandle::from(&pkg), version).await?;
        let meta = row.as_ref().and_then(|row| parse_conan_revision_meta(&row.metadata));
        match meta {
            Some(meta) if meta.kind == kind => {
                Ok(conan_json_response(build_conan_files_response(&meta.files)))
            }
            _ => Err(not_found()),
        }
    }

    /// `GET .../files/:filename` — serve a stored recipe or package file blob
    /// (`fileDownload`).
    async fn file_download(
        &self,
        target: &ConanFileTarget,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let pkg = self.require_recipe(ctx, &target.reference).await?;
        let version = version_key_for_target(target);
        let row = ctx.data.find_live_version(&PackageHandle::from(&pkg), &version).await?;
        let meta = row.as_ref().and_then(|row| parse_conan_revision_meta(&row.metadata));
        let entry = meta.as_ref().and_then(|meta| meta.files.get(&target.filename));
        let Some(entry) = entry else { return Err(not_found()) };
        let reference = reference_to_package_name(&target.reference);
        let scope = conan_file_scope(
            &reference,
            &target.rrev,
            target.package_id.as_deref(),
            target.prev.as_deref(),
            &target.filename,
        );
        serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest: entry.blob_digest.clone(),
                kind: CONAN_FILE_KIND.to_string(),
                scope,
                content_type: OCTET_STREAM_CONTENT_TYPE.to_string(),
                download_filename: None,
                extra_headers: Vec::new(),
                blocked: Some(conan_json_response_with_status(
                    json!({ "error": "artifact blocked by scan policy" }),
                    StatusCode::FORBIDDEN,
                )),
                req_headers: None,
                etag: None,
                missing: None,
            },
        )
        .await
    }

    /// `GET /v2/conans/search?q=<glob>` — recipe search. Returns Conan's
    /// `{ "results": ["name/version@user/channel", ...] }`, honouring the `?q=`
    /// glob (`*`/`?` wildcards) and the optional `?ignorecase=` flag. With no
    /// pattern all recipes are returned. The package names stored in this
    /// module are already the canonical `name/version@user/channel` references
    /// (`recipeSearch`).
    async fn recipe_search(
        &self,
        query: Option<String>,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let pairs = query_pairs(query.as_deref());
        let get = |key: &str| pairs.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.clone());
        let pattern = get("q").or_else(|| get("query")).unwrap_or_else(|| "*".to_string());
        let ignore_case = get("ignorecase").as_deref() != Some("False");
        let matcher = conan_search_pattern_to_regexp(&pattern, ignore_case)?;
        let names = ctx.data.list_package_names(ctx.repo.id.as_str(), None, None, 0).await?;
        let mut results: Vec<String> =
            names.into_iter().map(|name| name.name).filter(|name| matcher.is_match(name)).collect();
        results.sort();
        Ok(conan_json_response(json!({ "results": results })))
    }

    /// Read one stored `conaninfo.txt` blob back through the data seam, or
    /// `None` when the blob ref is missing/blocked. (TS reads
    /// `content.getBlobRef(...).get()`; the Rust seam exposes byte access only
    /// through the serving directive.)
    async fn read_conaninfo(&self, ctx: &RequestCtx, key: &ServeBlobRefKey) -> Option<String> {
        ctx.data.get_blob_ref(key).await.ok()??;
        let response = ctx
            .data
            .serve_blob_if_clean(ServeBlobDirective {
                digest: key.digest.clone(),
                content_type: OCTET_STREAM_CONTENT_TYPE.to_string(),
                download_filename: None,
                byte_range: None,
                extra_headers: Vec::new(),
                blocked_response: conan_json_response_with_status(
                    json!({ "error": "artifact blocked by scan policy" }),
                    StatusCode::FORBIDDEN,
                ),
                not_modified_response: None,
            })
            .await
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        let bytes =
            axum::body::to_bytes(response.into_body(), ctx.limits.max_upload_bytes as usize)
                .await
                .ok()?;
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// `GET .../search` and `GET .../revisions/:rrev/search` —
    /// package-configuration search. Enumerates the binary package_ids under a
    /// recipe revision (the latest recipe revision when no rrev is given),
    /// returning each one's `{ settings, options, requires }` parsed from its
    /// stored `conaninfo.txt`. Shape:
    /// `{ "<package_id>": { settings, options, requires } }`
    /// (`packageConfigSearch`).
    async fn package_config_search(
        &self,
        ctx: &RequestCtx,
        reference: &ConanReference,
        rrev: Option<&str>,
    ) -> Result<RegistryResponse, RegistryError> {
        let pkg = self.require_recipe(ctx, reference).await?;
        let rrev = match rrev {
            Some(rrev) => rrev.to_string(),
            None => {
                let latest =
                    self.revisions_of_kind(ctx, &pkg, ConanRevisionKind::Recipe, None).await?;
                let Some(latest) = latest.first() else { return Err(not_found()) };
                latest.rrev.clone()
            }
        };
        let reference_name = reference_to_package_name(reference);
        // Newest package revision per package_id under this recipe revision.
        let rows = ctx
            .data
            .list_live_versions(
                &PackageHandle::from(&pkg),
                ListVersionsOpts { order_created_desc: true, limit: None },
            )
            .await?;
        let mut seen = HashSet::new();
        let mut out = serde_json::Map::new();
        let empty_info = || json!({ "settings": {}, "options": {}, "requires": [] });
        for row in rows {
            let Some(meta) = parse_conan_revision_meta(&row.metadata) else { continue };
            if meta.kind != ConanRevisionKind::Package || meta.rrev != rrev {
                continue;
            }
            let (Some(package_id), Some(prev)) = (&meta.package_id, &meta.prev) else {
                continue;
            };
            if !seen.insert(package_id.clone()) {
                continue;
            }
            let Some(info) = meta.files.get("conaninfo.txt") else {
                out.insert(package_id.clone(), empty_info());
                continue;
            };
            let key = ServeBlobRefKey {
                digest: info.blob_digest.clone(),
                kind: CONAN_FILE_KIND.to_string(),
                scope: conan_file_scope(
                    &reference_name,
                    &rrev,
                    Some(package_id),
                    Some(prev),
                    "conaninfo.txt",
                ),
            };
            let Some(text) = self.read_conaninfo(ctx, &key).await else {
                out.insert(package_id.clone(), empty_info());
                continue;
            };
            let parsed = parse_conan_info(&text);
            out.insert(
                package_id.clone(),
                json!({
                    "settings": parsed.settings,
                    "options": parsed.options,
                    "requires": parsed.requires,
                }),
            );
        }
        Ok(conan_json_response(Value::Object(out)))
    }

    /// Direct resolution of the TS `byParams([artifactRule(filename),
    /// packageRule(channel)])` chain: the artifact rule wins when the filename
    /// param joins a full recipe reference, else the channel rule, else the
    /// bare read/write permission. Action always derives from the method.
    fn required_permission_for(&self, method: &http::Method, m: &RouteMatch) -> Permission {
        let action = read_write_permission(method).action;
        let param = |name: &str| m.param(name);
        if let (Some(filename), Some(name), Some(version), Some(user), Some(channel), Some(rrev)) = (
            param("filename"),
            param("name"),
            param("version"),
            param("user"),
            param("channel"),
            param("rrev"),
        ) {
            let reference = reference_to_package_name(&ConanReference {
                name: name.to_string(),
                version: version.to_string(),
                user: user.to_string(),
                channel: channel.to_string(),
            });
            let scope = conan_file_scope(&reference, rrev, param("pkgid"), param("prev"), filename);
            return artifact_permission(action, &scope, None, Some(&reference));
        }
        if let (Some(channel), Some(name), Some(version), Some(user)) =
            (param("channel"), param("name"), param("version"), param("user"))
        {
            let reference = reference_to_package_name(&ConanReference {
                name: name.to_string(),
                version: version.to_string(),
                user: user.to_string(),
                channel: channel.to_string(),
            });
            return package_permission(action, &reference, None);
        }
        read_write_permission(method)
    }

    /// Read the uploaded file bytes (capped at the platform upload limit; a
    /// documented deviation from TS, which buffers unbounded — same convention
    /// as the other Rust ports).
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
impl RegistryPlugin for ConanAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
            id: "conan",
            display_name: "Conan",
            mount_segment: "conan",
            aliases: &[],
            // `virtualizable` only: no proxyIngest/upstream mirror is
            // implemented.
            capabilities: Capabilities::from_overrides(false, false, false, true),
            accepts_registry_bearer_token: true,
            api_key_headers: &[],
            error_response_kind: ErrorResponseKind::SingleError,
            compressible_content_types: &["application/json", JSON_CONTENT_TYPE],
        };
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        use http::Method;
        vec![
            // ── prelude ─────────────────────────────────────────────────────
            RouteEntry::new(Method::GET, "/v1/ping", "ping"),
            // Real clients authenticate via GET; POST is a tolerance alias.
            RouteEntry::new(Method::GET, "/v2/users/authenticate", "authenticate"),
            RouteEntry::new(Method::POST, "/v2/users/authenticate", "authenticatePost"),
            RouteEntry::new(Method::GET, "/v2/users/check_credentials", "checkCredentials"),
            // ── recipe search ───────────────────────────────────────────────
            RouteEntry::with_flags(
                Method::GET,
                "/v2/conans/search",
                "recipeSearch",
                RouteFlags { searchable: true, ..RouteFlags::none() },
            ),
            // ── package-binary routes ───────────────────────────────────────
            RouteEntry::new(
                Method::GET,
                "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/packages/:pkgid/revisions/:prev/files",
                "packageFiles",
            ),
            RouteEntry::new(
                Method::GET,
                "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/packages/:pkgid/revisions/:prev/files/:filename",
                "packageFileDownload",
            ),
            RouteEntry::new(
                Method::PUT,
                "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/packages/:pkgid/revisions/:prev/files/:filename",
                "packageFileUpload",
            ),
            RouteEntry::new(
                Method::GET,
                "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/packages/:pkgid/latest",
                "packageLatest",
            ),
            RouteEntry::new(
                Method::GET,
                "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/packages/:pkgid/revisions",
                "packageRevisions",
            ),
            // ── package-configuration search ────────────────────────────────
            RouteEntry::new(
                Method::GET,
                "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/search",
                "packageRevisionSearch",
            ),
            // ── recipe-file routes ──────────────────────────────────────────
            RouteEntry::new(
                Method::GET,
                "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/files",
                "recipeFiles",
            ),
            RouteEntry::new(
                Method::GET,
                "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/files/:filename",
                "recipeFileDownload",
            ),
            RouteEntry::new(
                Method::PUT,
                "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/files/:filename",
                "recipeFileUpload",
            ),
            // ── recipe-revision routes ──────────────────────────────────────
            RouteEntry::new(
                Method::GET,
                "/v2/conans/:name/:version/:user/:channel/latest",
                "recipeLatest",
            ),
            RouteEntry::new(
                Method::GET,
                "/v2/conans/:name/:version/:user/:channel/revisions",
                "recipeRevisions",
            ),
            RouteEntry::new(
                Method::GET,
                "/v2/conans/:name/:version/:user/:channel/search",
                "packageConfigSearch",
            ),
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
        let result = match m.entry.handler_id {
            "ping" => Ok(conan_ping()),
            "authenticate" | "authenticatePost" => conan_authenticate(req.headers(), &ctx),
            "checkCredentials" => conan_check_credentials(&ctx),
            "recipeSearch" => {
                let query = req.uri().query().map(str::to_string);
                self.recipe_search(query, &ctx).await
            }
            "packageFiles" => {
                let target = file_target(&m);
                let version = package_version_key(
                    &target.rrev,
                    &target.package_id.clone().unwrap_or_default(),
                    &target.prev.clone().unwrap_or_default(),
                );
                self.revision_files(&ctx, &target.reference, &version, ConanRevisionKind::Package)
                    .await
            }
            "packageFileDownload" => self.file_download(&file_target(&m), &ctx).await,
            "packageFileUpload" | "recipeFileUpload" => {
                let target = file_target(&m);
                match self.upload_bytes(req, &ctx).await {
                    Ok(bytes) => handle_conan_file_upload(&target, bytes, &ctx).await,
                    Err(err) => Err(err),
                }
            }
            "packageLatest" => {
                let target = file_target(&m);
                let scope = target.package_id.clone().map(|id| (target.rrev.clone(), id));
                self.latest_revision(
                    &ctx,
                    &target.reference,
                    ConanRevisionKind::Package,
                    "prev",
                    scope.as_ref().map(|(rrev, id)| (rrev.as_str(), id.as_str())),
                )
                .await
            }
            "packageRevisions" => {
                let target = file_target(&m);
                let scope = target.package_id.clone().map(|id| (target.rrev.clone(), id));
                self.revision_list(
                    &ctx,
                    &target.reference,
                    ConanRevisionKind::Package,
                    "prev",
                    scope.as_ref().map(|(rrev, id)| (rrev.as_str(), id.as_str())),
                )
                .await
            }
            "packageRevisionSearch" => {
                let target = file_target(&m);
                self.package_config_search(&ctx, &target.reference, Some(&target.rrev)).await
            }
            "recipeFiles" => {
                let target = file_target(&m);
                let version = recipe_version_key(&target.rrev);
                self.revision_files(&ctx, &target.reference, &version, ConanRevisionKind::Recipe)
                    .await
            }
            "recipeFileDownload" => self.file_download(&file_target(&m), &ctx).await,
            "recipeLatest" => {
                let target = file_target(&m);
                self.latest_revision(
                    &ctx,
                    &target.reference,
                    ConanRevisionKind::Recipe,
                    "rrev",
                    None,
                )
                .await
            }
            "recipeRevisions" => {
                let target = file_target(&m);
                self.revision_list(&ctx, &target.reference, ConanRevisionKind::Recipe, "rrev", None)
                    .await
            }
            "packageConfigSearch" => {
                let target = file_target(&m);
                self.package_config_search(&ctx, &target.reference, None).await
            }
            other => Err(Errors::not_found(Some(serde_json::json!({ "handler": other })))),
        };
        match result {
            Ok(response) => response,
            Err(err) => err_response(&err),
        }
    }

    fn auth_challenge(&self, perm: &Permission, ctx: &RequestCtx) -> Option<AuthChallenge> {
        // Conan authenticates with Basic on `authenticate` and a bearer token
        // afterwards; advertise the registry bearer challenge for the 401 path
        // (TS `.registryBearerAuth({ service: "hootifactory" })`).
        Some(registry_bearer_auth_challenge(ctx, perm))
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            default_osv_ecosystem: Some("ConanCenter"),
            dependency_graph: Some(std::sync::Arc::new(|_input: &DependencyScanInput| {
                DependencyScanResult {
                    deps: Vec::new(),
                    osv_ecosystem: None,
                    purl_type: Some("conan"),
                }
            })),
            referenced_digests: Some(std::sync::Arc::new(|metadata: &Value| {
                parse_conan_revision_meta(metadata)
                    .map(|meta| meta.files.values().map(|file| file.blob_digest.clone()).collect())
                    .unwrap_or_default()
            })),
        })
    }

    // No metadata merge hooks, search, virtual_search, proxy_ingest, usage
    // snippets, or app routes: TS declares none for conan (virtualizable only;
    // no proxyIngest/upstream mirror is wired), so the trait defaults apply.
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use registry::PermissionResource;

    const DIGEST: &str =
        concat!("sha256:", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    const REFERENCE: &str = "zlib/1.2.13@acme/stable";

    fn recipe_ref() -> ConanReference {
        ConanReference {
            name: "zlib".to_string(),
            version: "1.2.13".to_string(),
            user: "acme".to_string(),
            channel: "stable".to_string(),
        }
    }

    fn route_match(
        method: &str,
        pattern: &'static str,
        handler: &'static str,
        params: &[(&str, &str)],
    ) -> RouteMatch {
        RouteMatch {
            entry: RouteEntry::new(
                http::Method::from_bytes(method.as_bytes()).expect("method"),
                pattern,
                handler,
            ),
            params: params.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            path: "/v2".to_string(),
        }
    }

    // ---- validation (conan-validation.test.ts) ----------------------------

    #[test]
    fn reference_to_package_name_builds_the_canonical_reference() {
        assert_eq!(reference_to_package_name(&recipe_ref()), REFERENCE);
        assert_eq!(
            reference_to_package_name(&ConanReference {
                name: "zlib".into(),
                version: "1.0".into(),
                user: "_".into(),
                channel: "_".into()
            }),
            "zlib/1.0@_/_"
        );
    }

    #[test]
    fn conan_file_scope_distinguishes_recipe_and_package_files() {
        assert_eq!(
            conan_file_scope(REFERENCE, "r1", None, None, "conanfile.py"),
            "zlib/1.2.13@acme/stable#r1/conanfile.py"
        );
        assert_eq!(
            conan_file_scope(REFERENCE, "r1", Some("p1"), Some("v1"), "conan_package.tgz"),
            "zlib/1.2.13@acme/stable#r1:p1#v1/conan_package.tgz"
        );
    }

    #[test]
    fn version_keys_keep_recipe_and_package_revisions_distinct() {
        assert_eq!(recipe_version_key("r1"), "r1");
        assert_eq!(package_version_key("r1", "p1", "v1"), "pkg:r1:p1#v1");
        // Same package id + package revision under two recipe revisions must
        // not collide.
        assert_ne!(
            package_version_key("rrevA", "p1", "v1"),
            package_version_key("rrevB", "p1", "v1")
        );
    }

    #[test]
    fn segment_schema_accepts_conan_names_and_rejects_spaces_slashes() {
        assert!(conan_segment_schema("zlib"));
        assert!(conan_segment_schema("1.2.13+build"));
        assert!(!conan_segment_schema("bad name"));
        assert!(!conan_segment_schema("a/b"));
        assert!(!is_valid_conan_segment(""));
    }

    #[test]
    fn filename_schema_rejects_traversal_and_path_separators() {
        assert!(conan_filename_schema("conan_package.tgz"));
        assert!(!conan_filename_schema("../etc/passwd"));
        assert!(!conan_filename_schema("a/b.txt"));
    }

    #[test]
    fn parse_conan_revision_meta_validates_the_stored_shape() {
        let meta = parse_conan_revision_meta(&json!({
            "kind": "recipe",
            "reference": REFERENCE,
            "rrev": "r1",
            "time": "2026-01-01T00:00:00.000Z",
            "files": { "conanfile.py": { "blobDigest": DIGEST, "sizeBytes": 4 } },
        }));
        assert_eq!(meta.as_ref().map(|m| m.kind), Some(ConanRevisionKind::Recipe));
        assert_eq!(
            meta.as_ref().and_then(|m| m.files.get("conanfile.py")).map(|f| f.blob_digest.as_str()),
            Some(DIGEST)
        );
        // A missing digest fails validation.
        assert_eq!(
            parse_conan_revision_meta(&json!({
                "kind": "recipe",
                "reference": "x",
                "rrev": "r1",
                "time": "t",
                "files": { "bad": { "sizeBytes": 1 } },
            })),
            None
        );
    }

    #[test]
    fn build_conan_files_response_collapses_to_sorted_empty_entries() {
        let mut files = BTreeMap::new();
        files.insert(
            "conanmanifest.txt".to_string(),
            ConanFileEntry { blob_digest: DIGEST.into(), size_bytes: 2 },
        );
        files.insert(
            "conanfile.py".to_string(),
            ConanFileEntry { blob_digest: DIGEST.into(), size_bytes: 4 },
        );
        assert_eq!(
            build_conan_files_response(&files),
            json!({ "files": { "conanfile.py": {}, "conanmanifest.txt": {} } })
        );
    }

    #[test]
    fn conan_json_response_sets_the_space_separated_json_content_type_and_etag() {
        let res = conan_json_response(json!({ "a": 1 }));
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some("application/json; charset=utf-8")
        );
        assert!(res.headers().get(http::header::ETAG).is_some());
    }

    #[test]
    fn conan_search_pattern_maps_globs_and_escapes_regex_metachars() {
        let re = conan_search_pattern_to_regexp("zlib/*", false).expect("pattern");
        assert!(re.is_match("zlib/1.2.13@acme/stable"));
        assert!(!re.is_match("zlibng/1.0@acme/stable"));
        // The `.` in the pattern is a literal, not a wildcard.
        let dot = conan_search_pattern_to_regexp("a.b", false).expect("pattern");
        assert!(dot.is_match("a.b"));
        assert!(!dot.is_match("axb"));
        // `?` matches exactly one character.
        let q = conan_search_pattern_to_regexp("z?ib", false).expect("pattern");
        assert!(q.is_match("zlib"));
        assert!(!q.is_match("zllib"));
        // ignoreCase honoured.
        assert!(conan_search_pattern_to_regexp("ZLIB", true).expect("pattern").is_match("zlib"));
        assert!(!conan_search_pattern_to_regexp("ZLIB", false).expect("pattern").is_match("zlib"));
        // Over-complex patterns are rejected with a 400.
        let err = conan_search_pattern_to_regexp(&"?".repeat(17), false).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.message, "search pattern too complex");
    }

    #[test]
    fn parse_conan_info_extracts_settings_options_requires_and_ignores_other_sections() {
        let text = [
            "[settings]",
            "    arch=x86_64",
            "    build_type=Release",
            "    compiler.version=11",
            "[requires]",
            "    fmt/9.Y.Z",
            "[options]",
            "    shared=False",
            "[full_settings]",
            "    arch=x86_64",
            "    os=Linux",
            "[recipe_hash]",
            "    abc123",
            "",
        ]
        .join("\n");
        let info = parse_conan_info(&text);
        let mut settings = BTreeMap::new();
        settings.insert("arch".to_string(), "x86_64".to_string());
        settings.insert("build_type".to_string(), "Release".to_string());
        settings.insert("compiler.version".to_string(), "11".to_string());
        let mut options = BTreeMap::new();
        options.insert("shared".to_string(), "False".to_string());
        assert_eq!(info, ConanInfo { settings, options, requires: vec!["fmt/9.Y.Z".to_string()] });
    }

    #[test]
    fn parse_conan_info_returns_empty_sections_for_an_empty_document() {
        assert_eq!(parse_conan_info(""), ConanInfo::default());
    }

    #[test]
    fn revision_schema_rejects_the_separators_that_let_keys_collide() {
        assert!(conan_revision_schema("rrev1"));
        // ':' and '#' are the package-version-key separators; a revision must
        // never contain them, or a recipe key could collide with a package key.
        assert!(!conan_revision_schema("r:1"));
        assert!(!conan_revision_schema("r#1"));
        assert!(!conan_revision_schema("r 1"));
        assert!(!conan_revision_schema(""));
        assert!(!conan_revision_schema(&"a".repeat(129)));
    }

    #[test]
    fn package_id_schema_rejects_separators_spaces_and_empty() {
        assert!(conan_package_id_schema("pkgid01"));
        assert!(!conan_package_id_schema("p:1"));
        assert!(!conan_package_id_schema("p#1"));
        assert!(!conan_package_id_schema("p 1"));
        assert!(!conan_package_id_schema(""));
    }

    // ---- auth (pure parts of conan-auth) -----------------------------------

    #[test]
    fn ping_advertises_the_server_capabilities_header() {
        let res = conan_ping();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers().get("x-conan-server-capabilities").and_then(|v| v.to_str().ok()),
            Some("complex_search,revisions")
        );
        assert_eq!(
            res.headers().get("x-conan-server-version").and_then(|v| v.to_str().ok()),
            Some("1.0.0")
        );
    }

    #[test]
    fn presented_credential_echoes_bearer_and_basic_passwords() {
        let header = |value: &str| {
            let mut headers = HeaderMap::new();
            headers
                .insert(http::header::AUTHORIZATION, HeaderValue::from_str(value).expect("header"));
            headers
        };
        assert_eq!(presented_credential(&header("Bearer tok-1")).as_deref(), Some("tok-1"));
        assert_eq!(presented_credential(&header("Bearer  tok-1")).as_deref(), Some("tok-1"));
        // Basic user:password — the password carries the token.
        assert_eq!(presented_credential(&header("Basic dXNlcjpwYXNz")).as_deref(), Some("pass"));
        // Basic without a colon: the whole credential.
        assert_eq!(presented_credential(&header("Basic dG9r")).as_deref(), Some("tok"));
        // Empty password rejects; missing header and unknown schemes reject.
        assert_eq!(presented_credential(&header("Basic dXNlcjo=")), None);
        assert_eq!(presented_credential(&header("Basic %%%")), None);
        assert_eq!(presented_credential(&header("Digest abc")), None);
        assert_eq!(presented_credential(&HeaderMap::new()), None);
    }

    #[test]
    fn principal_label_prefers_display_names() {
        assert_eq!(
            principal_label(&types::Principal::User {
                user_id: uuid::Uuid::nil(),
                username: "alice".into()
            }),
            "alice"
        );
        assert_eq!(
            principal_label(&types::Principal::RegistryToken {
                subject: "repo:acme/app".into(),
                access: vec![]
            }),
            "repo:acme/app"
        );
    }

    // ---- adapter declaration (pure parts of conan-adapter.test.ts) ---------

    #[test]
    fn declares_the_full_conan_v2_route_table_with_package_routes_first() {
        use http::Method;
        let adapter = ConanAdapter;
        let routes = adapter.routes();
        let expected: Vec<(Method, &str, &str)> = vec![
            (Method::GET, "/v1/ping", "ping"),
            (Method::GET, "/v2/users/authenticate", "authenticate"),
            (Method::POST, "/v2/users/authenticate", "authenticatePost"),
            (Method::GET, "/v2/users/check_credentials", "checkCredentials"),
            (Method::GET, "/v2/conans/search", "recipeSearch"),
            (
                Method::GET,
                "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/packages/:pkgid/revisions/:prev/files",
                "packageFiles",
            ),
            (
                Method::GET,
                "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/packages/:pkgid/revisions/:prev/files/:filename",
                "packageFileDownload",
            ),
            (
                Method::PUT,
                "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/packages/:pkgid/revisions/:prev/files/:filename",
                "packageFileUpload",
            ),
            (
                Method::GET,
                "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/packages/:pkgid/latest",
                "packageLatest",
            ),
            (
                Method::GET,
                "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/packages/:pkgid/revisions",
                "packageRevisions",
            ),
            (
                Method::GET,
                "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/search",
                "packageRevisionSearch",
            ),
            (
                Method::GET,
                "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/files",
                "recipeFiles",
            ),
            (
                Method::GET,
                "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/files/:filename",
                "recipeFileDownload",
            ),
            (
                Method::PUT,
                "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/files/:filename",
                "recipeFileUpload",
            ),
            (Method::GET, "/v2/conans/:name/:version/:user/:channel/latest", "recipeLatest"),
            (Method::GET, "/v2/conans/:name/:version/:user/:channel/revisions", "recipeRevisions"),
            (Method::GET, "/v2/conans/:name/:version/:user/:channel/search", "packageConfigSearch"),
        ];
        assert_eq!(routes.len(), expected.len());
        for (entry, (method, pattern, handler)) in routes.iter().zip(expected) {
            assert_eq!(entry.method, method, "{handler} method");
            assert_eq!(entry.pattern, pattern, "{handler} pattern");
            assert_eq!(entry.handler_id, handler, "{handler} id");
        }
        // The search route carries the virtual fan-out flag.
        assert!(
            routes
                .iter()
                .find(|r| r.handler_id == "recipeSearch")
                .expect("search")
                .flags
                .searchable
        );
    }

    #[test]
    fn declares_virtualizable_but_not_proxyable() {
        let caps = ConanAdapter.descriptor().capabilities;
        assert!(!caps.content_addressable);
        assert!(!caps.resumable_uploads);
        assert!(!caps.proxyable);
        assert!(caps.virtualizable);
    }

    #[test]
    fn uses_read_for_get_and_write_for_put_post() {
        let adapter = ConanAdapter;
        let m = route_match("GET", "/v1/ping", "ping", &[]);
        assert_eq!(
            adapter.required_permission_for(&http::Method::GET, &m).action,
            types::Action::Read
        );
        assert_eq!(
            adapter.required_permission_for(&http::Method::PUT, &m).action,
            types::Action::Write
        );
        assert_eq!(
            adapter.required_permission_for(&http::Method::POST, &m).action,
            types::Action::Write
        );
    }

    #[test]
    fn recipe_revisions_permission_targets_the_recipe_package() {
        let adapter = ConanAdapter;
        let m = route_match(
            "GET",
            "/v2/conans/:name/:version/:user/:channel/revisions",
            "recipeRevisions",
            &[("name", "zlib"), ("version", "1.2.13"), ("user", "acme"), ("channel", "stable")],
        );
        assert_eq!(
            adapter.required_permission_for(&http::Method::GET, &m),
            Permission {
                action: types::Action::Read,
                repository_name: None,
                resource: Some(PermissionResource::Package { package_name: REFERENCE.to_string() }),
            }
        );
    }

    #[test]
    fn package_file_download_permission_targets_the_revision_scoped_artifact() {
        let adapter = ConanAdapter;
        let m = route_match(
            "GET",
            "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/packages/:pkgid/revisions/:prev/files/:filename",
            "packageFileDownload",
            &[
                ("name", "zlib"),
                ("version", "1.2.13"),
                ("user", "acme"),
                ("channel", "stable"),
                ("rrev", "rrev1"),
                ("pkgid", "pkgid01"),
                ("prev", "prev1"),
                ("filename", "conan_package.tgz"),
            ],
        );
        assert_eq!(
            adapter.required_permission_for(&http::Method::GET, &m),
            Permission {
                action: types::Action::Read,
                repository_name: None,
                resource: Some(PermissionResource::Artifact {
                    artifact_ref: "zlib/1.2.13@acme/stable#rrev1:pkgid01#prev1/conan_package.tgz"
                        .to_string(),
                    package_name: Some(REFERENCE.to_string()),
                }),
            }
        );
    }

    #[test]
    fn invalid_route_params_reject_before_permissions() {
        let m = route_match(
            "GET",
            "/v2/conans/:name/:version/:user/:channel/revisions",
            "recipeRevisions",
            &[("name", "bad name"), ("version", "1.2.13"), ("user", "acme"), ("channel", "stable")],
        );
        let err = validate_route_params(&m).expect_err("invalid segment");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, RegistryErrorCode::NameInvalid);
        assert_eq!(err.message, "invalid Conan name");

        let m = route_match(
            "GET",
            "/v2/conans/:name/:version/:user/:channel/revisions/:rrev/files",
            "recipeFiles",
            &[
                ("name", "zlib"),
                ("version", "1.2.13"),
                ("user", "acme"),
                ("channel", "stable"),
                ("rrev", "r:1"),
            ],
        );
        let err = validate_route_params(&m).expect_err("invalid revision");
        assert_eq!(err.code, RegistryErrorCode::ManifestInvalid);
        assert_eq!(err.message, "invalid Conan revision");
    }

    // ---- publish parsing (pure parts of conan-publish-lifecycle) -----------

    #[test]
    fn version_key_for_target_selects_the_revision_shape() {
        let recipe = ConanFileTarget {
            reference: recipe_ref(),
            rrev: "r1".into(),
            package_id: None,
            prev: None,
            filename: "conanfile.py".into(),
        };
        assert_eq!(version_key_for_target(&recipe), "r1");
        let package = ConanFileTarget {
            reference: recipe_ref(),
            rrev: "r1".into(),
            package_id: Some("p1".into()),
            prev: Some("v1".into()),
            filename: "conan_package.tgz".into(),
        };
        assert_eq!(version_key_for_target(&package), "pkg:r1:p1#v1");
    }

    #[test]
    fn merge_files_keeps_wellformed_entries_and_replaces_the_target() {
        let metadata = json!({
            "files": {
                "conanfile.py": { "blobDigest": DIGEST, "sizeBytes": 4 },
                "broken": { "sizeBytes": 1 },
            }
        });
        let entry = ConanFileEntry { blob_digest: DIGEST.into(), size_bytes: 9 };
        let files = merge_files(&metadata, "conanfile.py", &entry);
        assert_eq!(files.len(), 1);
        assert_eq!(files["conanfile.py"], entry.to_value());
        assert!(!files.contains_key("broken"));
        assert_eq!(total_file_bytes(&files), 9);
    }

    #[test]
    fn scannable_files_are_the_tarball_payloads() {
        assert!(is_scannable_conan_file("conan_package.tgz"));
        assert!(is_scannable_conan_file("conan_sources.tar.gz"));
        assert!(!is_scannable_conan_file("conanfile.py"));
        assert!(!is_scannable_conan_file("conaninfo.txt"));
    }

    // ---- scan provider ------------------------------------------------------

    #[test]
    fn scan_referenced_digests_surfaces_every_stored_blob_digest() {
        let provider = ConanAdapter.scan_provider().expect("scan provider");
        let referenced = provider.referenced_digests.clone().expect("digests");
        let digests = referenced(&json!({
            "kind": "recipe",
            "reference": REFERENCE,
            "rrev": "r1",
            "time": "t",
            "files": {
                "conanfile.py": { "blobDigest": DIGEST, "sizeBytes": 4 },
                "conanmanifest.txt": {
                    "blobDigest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "sizeBytes": 2
                },
            },
        }));
        assert_eq!(
            digests,
            vec![
                DIGEST.to_string(),
                "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    .to_string(),
            ]
        );
        // Unparseable metadata surfaces no digests.
        assert!(referenced(&Value::Null).is_empty());
        // The dependency graph reports the conan purl type with no entries.
        let graph =
            (provider.dependency_graph.clone().expect("graph"))(&DependencyScanInput::default());
        assert!(graph.deps.is_empty());
        assert_eq!(graph.purl_type, Some("conan"));
        assert_eq!(provider.default_osv_ecosystem, Some("ConanCenter"));
    }
}
