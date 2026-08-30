//! Hex repository adapter — port of `packages/registry-hex/src`.
//!
//! Serves the repository resources Mix/`mix hex.*` resolve against (`/names`,
//! `/versions`, `/packages/:name`), the HTTP API package/release metadata, the
//! `/tarballs/<name>-<version>.tar` download, and the publish endpoints that
//! accept a raw release tarball.
//!
//! Real Hex serves `/names`/`/versions`/`/packages/:name` as signed protobuf;
//! this hosted impl serves a documented JSON representation of the same data
//! instead of shipping a protobuf signer (see [`build_hex_names_resource`] and
//! friends).

mod erlang_config;

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, StatusCode};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use hooti_core::digest::{SHA256_PREFIX, is_valid_digest};
use hooti_core::errors::{RegistryError, RegistryErrorCode};
use registry::tar::{MAX_TAR_ENTRIES, TarMemberMatcher, TarReadOptions, read_tar_entry_text};
use registry::{
    AssetWriteInput, AuthChallenge, BlobSelector, Capabilities, DataError, DependencyScanInput,
    DependencyScanResult, ErrorEnvelope, ErrorResponseKind, ListVersionsOpts, ModuleDescriptor,
    NewPackageRef, PackageHandle, PackageRow, Permission, PublishImmutableVersionBlobInput,
    PublishSuccess, RegistryPlugin, RegistryRequest, RegistryResponse, RequestCtx, RouteEntry,
    RouteMatch, ScanProvider, ScanTag, ServeBlobCommonOptions, ServeVersionBlobOptions,
    StoreBlobWithRefInput, StoredBlob, artifact_permission, json_response_with_etag_and,
    package_permission, publish_immutable_version_blob_response, read_write_permission,
    registry_bearer_auth_challenge, registry_error_response_for_kind,
    registry_error_to_module_response, serve_version_blob,
};

pub use erlang_config::{ParsedHexMetadataConfig, ParsedHexRequirement};

const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";
const TARBALL_MEDIA_TYPE: &str = "application/octet-stream";

/// Blob-ref kind for a release tarball (`HEX_KIND`).
pub const HEX_KIND: &str = "hex_tarball";

/// `MAX_TARBALL_BYTES`: publish cap of 256 MiB per release tarball.
pub const MAX_TARBALL_BYTES: u64 = 256 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Validation (port of hex-validation.ts)
// ---------------------------------------------------------------------------

/// Hex package names: lowercase letters, digits and underscore with a leading
/// letter; rejects any path-y or uppercase input so a name can never escape
/// its mount segment.
pub fn is_valid_hex_package_name(name: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| crate::static_regex(r"^[a-z][a-z0-9_]*$")).is_match(name)
}

/// SemVer 2.0.0 (Hex uses Elixir's `Version`: numeric core + optional dash
/// prerelease + optional plus build metadata).
pub fn is_valid_hex_version(version: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        crate::static_regex(concat!(
            r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)",
            r"(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?",
            r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
        ))
    })
    .is_match(version)
}

fn valid_otp_app_name(app: &str) -> bool {
    (1..=128).contains(&app.len()) && is_valid_hex_package_name(app)
}

fn bare_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A single dependency requirement (`HexRequirementSchema`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HexRequirement {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optional: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    pub requirement: String,
}

/// The release metadata extracted from a tarball's `metadata.config`
/// (`HexReleaseMetadataSchema`). `name`, `version` and `app` are required
/// (Mix needs `app` to compile a dep).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HexReleaseMetadata {
    pub name: String,
    pub version: String,
    pub app: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub licenses: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_tools: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirements: Option<BTreeMap<String, HexRequirement>>,
}

impl HexReleaseMetadata {
    /// Validate a parsed `metadata.config` against the release-metadata schema
    /// (zod `safeParse` semantics: all-or-nothing).
    pub fn validate(parsed: ParsedHexMetadataConfig) -> Option<Self> {
        let name = parsed.name?;
        if name.is_empty() || name.len() > 64 || !is_valid_hex_package_name(&name) {
            return None;
        }
        let version = parsed.version?;
        if version.is_empty() || version.len() > 256 || !is_valid_hex_version(&version) {
            return None;
        }
        let app = parsed.app?;
        if !valid_otp_app_name(&app) {
            return None;
        }
        if parsed.description.as_ref().is_some_and(|d| d.len() > 8192) {
            return None;
        }
        if let Some(licenses) = &parsed.licenses
            && (licenses.len() > 64 || licenses.iter().any(|l| l.len() > 256))
        {
            return None;
        }
        if let Some(build_tools) = &parsed.build_tools
            && (build_tools.len() > 64 || build_tools.iter().any(|t| t.len() > 128))
        {
            return None;
        }
        let requirements = match parsed.requirements {
            Some(reqs) => {
                if reqs.len() > 512 {
                    return None;
                }
                let mut out = BTreeMap::new();
                for (dep, req) in reqs {
                    if dep.is_empty() || dep.len() > 128 || req.requirement.len() > 256 {
                        return None;
                    }
                    if let Some(app) = &req.app
                        && !valid_otp_app_name(app)
                    {
                        return None;
                    }
                    out.insert(
                        dep,
                        HexRequirement {
                            requirement: req.requirement,
                            optional: req.optional,
                            app: req.app,
                        },
                    );
                }
                Some(out)
            }
            None => None,
        };
        Some(Self {
            name,
            version,
            app,
            description: parsed.description,
            licenses: parsed.licenses,
            build_tools: parsed.build_tools,
            requirements,
        })
    }
}

/// What we persist per release (`HexVersionMetaSchema`): parsed metadata plus
/// the blob coordinates the tarball route resolves against.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HexVersionMeta {
    pub metadata: HexReleaseMetadata,
    pub blob_digest: String,
    pub outer_checksum: String,
    pub inner_checksum: String,
    pub published: String,
}

/// `parseHexVersionMeta`: strict parse of stored version metadata, or `None`.
pub fn parse_hex_version_meta(value: &Value) -> Option<HexVersionMeta> {
    let meta: HexVersionMeta = serde_json::from_value(value.clone()).ok()?;
    if !is_valid_digest(&meta.blob_digest) {
        return None;
    }
    if !bare_sha256_hex(&meta.outer_checksum) || !bare_sha256_hex(&meta.inner_checksum) {
        return None;
    }
    (!meta.published.is_empty() && meta.published.len() <= 64).then_some(meta)
}

/// The tarball filename `<name>-<version>.tar` served by the download route
/// (`HexTarballFilenameSchema`).
pub fn is_valid_hex_tarball_filename(file: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| crate::static_regex(r"^[a-z][a-z0-9_]*-[0-9][A-Za-z0-9._+-]*\.tar$"))
        .is_match(file)
        && !file.is_empty()
        && file.len() <= 512
}

/// Split `<name>-<version>.tar` into a valid package name + version, or `None`.
pub fn split_tarball_file(file: &str) -> Option<(String, String)> {
    let stem = file.strip_suffix(".tar")?;
    let (name, version) = stem.split_once('-')?;
    if !is_valid_hex_package_name(name) || !is_valid_hex_version(version) {
        return None;
    }
    Some((name.to_string(), version.to_string()))
}

/// The canonical `<name>-<version>.tar` download filename for a release.
pub fn hex_tarball_file(name: &str, version: &str) -> String {
    format!("{name}-{version}.tar")
}

/// Build the per-release metadata we persist from the parsed tarball + blob
/// coordinates (`buildHexVersionMeta`).
pub fn build_hex_version_meta(
    metadata: HexReleaseMetadata,
    digest: String,
    outer_checksum: String,
    inner_checksum: String,
) -> HexVersionMeta {
    HexVersionMeta {
        metadata,
        blob_digest: digest,
        outer_checksum,
        inner_checksum,
        published: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    }
}

// ---------------------------------------------------------------------------
// Tarball reader (port of hex-tarball.ts)
// ---------------------------------------------------------------------------

/// Parts extracted from a Hex release tarball (`HexTarballParts`).
#[derive(Debug)]
pub struct HexTarballParts {
    /// The raw `metadata.config` text (an Erlang term config).
    pub metadata_config: String,
    /// The inner checksum recorded in `CHECKSUM` (lowercased hex), if present.
    pub inner_checksum: Option<String>,
}

/// Extract the `metadata.config` text and `CHECKSUM` from a Hex release
/// tarball. A `.tar` produced by `hex_tarball` is an *uncompressed* USTAR tar
/// whose members are `VERSION`, `CHECKSUM`, `metadata.config`, and
/// `contents.tar.gz`; only the middle two are needed here.
pub fn read_hex_tarball(tarball: &[u8]) -> Option<HexTarballParts> {
    let opts = TarReadOptions { max_entries: Some(MAX_TAR_ENTRIES) };
    let metadata = read_tar_entry_text(tarball, &TarMemberMatcher::from("metadata.config"), opts)?;
    // CHECKSUM carries uppercase hex; lowercase it before validating/reading
    // (parity with the TS reader's `.toLowerCase()`).
    let inner_checksum = read_tar_entry_text(tarball, &TarMemberMatcher::from("CHECKSUM"), opts)
        .map(|checksum| checksum.trim().to_lowercase())
        .filter(|inner| bare_sha256_hex(inner));
    Some(HexTarballParts { metadata_config: metadata, inner_checksum })
}

// ---------------------------------------------------------------------------
// Publish parsing (port of hex-publish.ts)
// ---------------------------------------------------------------------------

/// A validated publish plan (`HexPublishPlan`).
#[derive(Debug)]
pub struct HexPublishPlan {
    pub name: String,
    pub version: String,
    pub metadata: HexReleaseMetadata,
    pub tarball: Bytes,
    pub inner_checksum: Option<String>,
    pub scope: String,
}

/// Parse failure carrying the exact TS error text + status (`HexPublishError`).
#[derive(Debug)]
pub struct HexPublishError {
    pub error: String,
    pub status: StatusCode,
}

/// The blob-ref scope for a release tarball: stable and download-route
/// addressable (`hexBlobScope`).
pub fn hex_blob_scope(name: &str, version: &str) -> String {
    format!("{name}@{version}")
}

/// Parse `POST /api/publish`: the body is the raw Hex release tarball (an
/// outer USTAR tar). Reads `metadata.config`, parses its Erlang terms, and
/// validates the required name/version/app.
pub fn parse_hex_publish_request(body: &[u8]) -> Result<HexPublishPlan, HexPublishError> {
    let fail =
        |error: &str, status: StatusCode| HexPublishError { error: error.to_string(), status };
    if body.is_empty() {
        return Err(fail("release tarball is empty", StatusCode::BAD_REQUEST));
    }
    if body.len() as u64 > MAX_TARBALL_BYTES {
        return Err(fail("release tarball is too large", StatusCode::PAYLOAD_TOO_LARGE));
    }

    let Some(parts) = read_hex_tarball(body) else {
        return Err(fail(
            "not a valid Hex release tarball (missing metadata.config)",
            StatusCode::BAD_REQUEST,
        ));
    };

    let parsed = erlang_config::parse_hex_metadata_config(&parts.metadata_config);
    let Some(metadata) = HexReleaseMetadata::validate(parsed) else {
        return Err(fail(
            "release metadata.config is missing a valid name/version/app",
            StatusCode::BAD_REQUEST,
        ));
    };

    Ok(HexPublishPlan {
        scope: hex_blob_scope(&metadata.name, &metadata.version),
        name: metadata.name.clone(),
        version: metadata.version.clone(),
        metadata,
        tarball: Bytes::copy_from_slice(body),
        inner_checksum: parts.inner_checksum,
    })
}

// ---------------------------------------------------------------------------
// Metadata documents (port of hex-metadata.ts)
// ---------------------------------------------------------------------------

/// A stored release row: the version string + its parsed metadata
/// (`HexStoredRelease`).
#[derive(Debug)]
pub struct HexStoredRelease {
    pub version: String,
    pub meta: HexVersionMeta,
}

/// Absolute tarball URL for a release (`hexTarballUrl`).
pub fn hex_tarball_url(base_url: &str, mount_path: &str, name: &str, version: &str) -> String {
    format!("{base_url}/{mount_path}/tarballs/{}", hex_tarball_file(name, version))
}

fn api_release_url(base_url: &str, mount_path: &str, name: &str, version: &str) -> String {
    format!("{base_url}/{mount_path}/api/packages/{name}/releases/{version}")
}

fn pick_descriptive_fields(releases: &[HexStoredRelease]) -> (Option<String>, Option<Vec<String>>) {
    // Pick each descriptive field from the newest release that actually
    // carries it: `releases` is oldest-first, so scan from the end. A later
    // publish that omits `description`/`licenses` must not erase a value an
    // earlier one set.
    let mut description: Option<String> = None;
    let mut licenses: Option<Vec<String>> = None;
    for release in releases.iter().rev() {
        if description.is_none() {
            description = release.meta.metadata.description.clone();
        }
        if licenses.is_none() {
            licenses = release.meta.metadata.licenses.clone();
        }
        if description.is_some() && licenses.is_some() {
            break;
        }
    }
    (description, licenses)
}

/// Build the `GET /api/packages/:name` JSON body (`buildHexApiPackage`).
pub fn build_hex_api_package(
    name: &str,
    releases: &[HexStoredRelease],
    base_url: &str,
    mount_path: &str,
    repo_name: &str,
) -> Value {
    let (description, licenses) = pick_descriptive_fields(releases);
    let mut meta = json!({ "licenses": licenses.unwrap_or_default() });
    if let Some(description) = description {
        meta["description"] = json!(description);
    }
    json!({
        "name": name,
        "repository": repo_name,
        "meta": meta,
        "releases": releases
            .iter()
            .map(|r| json!({
                "version": r.version,
                "url": api_release_url(base_url, mount_path, name, &r.version),
                "has_docs": false,
            }))
            .collect::<Vec<_>>(),
    })
}

/// Build the `GET /api/packages/:name/releases/:version` JSON body
/// (`buildHexApiRelease`).
pub fn build_hex_api_release(
    name: &str,
    version: &str,
    meta: &HexVersionMeta,
    base_url: &str,
    mount_path: &str,
) -> Value {
    let mut requirements = serde_json::Map::new();
    for (dep, req) in meta.metadata.requirements.iter().flatten() {
        requirements.insert(
            dep.clone(),
            json!({
                // `app` defaults to the dependency name and `optional` to
                // false, matching Hex's own defaults when the tarball omits
                // them.
                "app": req.app.clone().unwrap_or_else(|| dep.clone()),
                "optional": req.optional.unwrap_or(false),
                "requirement": req.requirement,
            }),
        );
    }
    json!({
        "version": version,
        "url": api_release_url(base_url, mount_path, name, version),
        "has_docs": false,
        "checksum": meta.outer_checksum,
        "inner_checksum": meta.inner_checksum,
        "meta": {
            "app": meta.metadata.app,
            "build_tools": meta
                .metadata
                .build_tools
                .clone()
                .unwrap_or_else(|| vec!["mix".to_string()]),
        },
        "requirements": requirements,
        "inserted_at": meta.published,
    })
}

/// The repository `/names` resource (`buildHexNamesResource`; documented JSON
/// simplification of Hex's signed protobuf).
pub fn build_hex_names_resource(names: &[String]) -> Value {
    json!({ "packages": names.iter().map(|name| json!({ "name": name })).collect::<Vec<_>>() })
}

/// Build the repository `/packages/:name` resource (`buildHexPackageResource`):
/// a package's release list with outer checksums and dependency requirements
/// so a client could resolve without hitting the HTTP API.
pub fn build_hex_package_resource(
    name: &str,
    releases: &[HexStoredRelease],
    repo_name: &str,
) -> Value {
    json!({
        "name": name,
        "repository": repo_name,
        "releases": releases
            .iter()
            .map(|r| json!({
                "version": r.version,
                "checksum": r.meta.outer_checksum,
                "dependencies": r
                    .meta
                    .metadata
                    .requirements
                    .iter()
                    .flatten()
                    .map(|(dep, req)| json!({
                        "package": dep,
                        "requirement": req.requirement,
                        "optional": req.optional.unwrap_or(false),
                        "app": req.app.clone().unwrap_or_else(|| dep.clone()),
                        "repository": repo_name,
                    }))
                    .collect::<Vec<_>>(),
            }))
            .collect::<Vec<_>>(),
    })
}

// ---------------------------------------------------------------------------
// Adapter (port of hex-adapter.ts)
// ---------------------------------------------------------------------------

/// The Hex registry plugin (`HexAdapter` / `hexRegistryPlugin`).
#[derive(Debug, Default)]
pub struct HexAdapter;

const NAME_INVALID_MESSAGE: &str = "invalid Hex package name";
const VERSION_INVALID_MESSAGE: &str = "invalid release version";
const FILENAME_INVALID_MESSAGE: &str = "invalid tarball filename";

fn param_error(code: RegistryErrorCode, message: &str) -> RegistryError {
    RegistryError {
        status: StatusCode::BAD_REQUEST,
        code,
        message: message.to_string(),
        detail: None,
    }
}

fn not_found(message: &str) -> RegistryResponse {
    // Match the module's `singleError` envelope (`{ error }`) so 404s stay
    // consistent with publish errors and the registry error renderer.
    registry_error_response_for_kind(
        ErrorResponseKind::SingleError,
        ErrorEnvelope::new(StatusCode::NOT_FOUND, message),
    )
}

fn json_body_response(req_headers: &http::HeaderMap, body: Value) -> RegistryResponse {
    json_response_with_etag_and(req_headers, &body, &[("content-type", JSON_CONTENT_TYPE)])
}

fn json_status(status: StatusCode, body: Value) -> RegistryResponse {
    let text = serde_json::to_string(&body).unwrap_or_else(|_| "null".to_string());
    let mut res = http::Response::new(axum::body::Body::from(text));
    *res.status_mut() = status;
    res.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    res
}

/// Bare-hex portion of a stored `sha256:<hex>` digest (`digestHex`).
fn digest_bare_hex(digest: &str) -> String {
    digest.strip_prefix(SHA256_PREFIX).unwrap_or(digest).to_string()
}

impl HexAdapter {
    /// Live releases for a package, oldest-first, with parsed metadata.
    async fn stored_releases(
        &self,
        name: &str,
        ctx: &RequestCtx,
    ) -> Result<Option<Vec<HexStoredRelease>>, DataError> {
        let Some(pkg) = ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, name).await?
        else {
            return Ok(None);
        };
        let rows = ctx
            .data
            .list_live_versions(
                &PackageHandle::from(&pkg),
                ListVersionsOpts { order_created_desc: false, limit: None },
            )
            .await?;
        Ok(Some(
            rows.iter()
                .filter_map(|row| {
                    parse_hex_version_meta(&row.metadata)
                        .map(|meta| HexStoredRelease { version: row.version.clone(), meta })
                })
                .collect(),
        ))
    }

    /// `GET /names` — every live package name (JSON; real Hex signs protobuf).
    async fn names(&self, req: RegistryRequest, ctx: RequestCtx) -> RegistryResponse {
        match ctx.data.list_package_names(&ctx.repo.id, None, None, 0).await {
            Ok(names) => {
                let mut sorted: Vec<String> = names.into_iter().map(|n| n.name).collect();
                sorted.sort();
                json_body_response(req.headers(), build_hex_names_resource(&sorted))
            }
            Err(err) => err_response(&err),
        }
    }

    /// `GET /versions` — every live package's version list (JSON
    /// simplification).
    async fn versions(&self, req: RegistryRequest, ctx: RequestCtx) -> RegistryResponse {
        let names = match ctx.data.list_package_names(&ctx.repo.id, None, None, 0).await {
            Ok(names) => names,
            Err(err) => return err_response(&err),
        };
        let mut sorted: Vec<String> = names.into_iter().map(|n| n.name).collect();
        sorted.sort();
        let mut packages = Vec::new();
        for name in sorted {
            match self.stored_releases(&name, &ctx).await {
                Ok(Some(releases)) if !releases.is_empty() => packages.push(json!({
                    "name": name,
                    "versions": releases.into_iter().map(|r| r.version).collect::<Vec<_>>(),
                })),
                Ok(_) => {}
                Err(err) => return err_response(&err),
            }
        }
        json_body_response(req.headers(), json!({ "packages": packages }))
    }

    /// `GET /packages/:name` — the package's release list (JSON
    /// simplification).
    async fn package_resource(
        &self,
        name: &str,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        match self.stored_releases(name, &ctx).await {
            Ok(Some(releases)) if !releases.is_empty() => json_body_response(
                req.headers(),
                build_hex_package_resource(name, &releases, &ctx.repo.name),
            ),
            Ok(_) => not_found(&format!("package {name} not found")),
            Err(err) => err_response(&err),
        }
    }

    /// `GET /api/packages/:name` — HTTP API package metadata + release refs.
    async fn api_package(
        &self,
        name: &str,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        match self.stored_releases(name, &ctx).await {
            Ok(Some(releases)) if !releases.is_empty() => json_body_response(
                req.headers(),
                build_hex_api_package(
                    name,
                    &releases,
                    &ctx.base_url,
                    &ctx.repo.mount_path,
                    &ctx.repo.name,
                ),
            ),
            Ok(_) => not_found(&format!("package {name} not found")),
            Err(err) => err_response(&err),
        }
    }

    /// `GET /api/packages/:name/releases/:version` — HTTP API single-release
    /// metadata.
    async fn api_release(
        &self,
        name: &str,
        version: &str,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let pkg = match ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, name).await {
            Ok(pkg) => pkg,
            Err(err) => return err_response(&err),
        };
        let Some(pkg) = pkg else {
            return not_found(&format!("package {name} not found"));
        };
        let row = match ctx.data.find_live_version(&PackageHandle::from(&pkg), version).await {
            Ok(row) => row,
            Err(err) => return err_response(&err),
        };
        let Some(meta) = row.as_ref().and_then(|row| parse_hex_version_meta(&row.metadata)) else {
            return not_found(&format!("release {name} {version} not found"));
        };
        json_body_response(
            req.headers(),
            build_hex_api_release(name, version, &meta, &ctx.base_url, &ctx.repo.mount_path),
        )
    }

    /// `GET /tarballs/<name>-<version>.tar` — serve the hosted release tarball
    /// blob.
    async fn download(
        &self,
        filename: &str,
        _req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let Some((name, version)) = split_tarball_file(filename) else {
            return not_found("tarball not found");
        };
        let opts = ServeVersionBlobOptions::<HexVersionMeta> {
            digest: Arc::new(|_pkg, _row, meta: &HexVersionMeta| Some(meta.blob_digest.clone())),
            parse_metadata: Some(Arc::new(|value: Value| parse_hex_version_meta(&value))),
            content_type: BlobSelector::Value(TARBALL_MEDIA_TYPE.to_string()),
            download_filename: None,
            common: ServeBlobCommonOptions {
                kind: HEX_KIND.to_string(),
                scope: hex_blob_scope(&name, &version),
                missing: Some(not_found(&format!("tarball {filename} not found"))),
                ..ServeBlobCommonOptions::default()
            },
            name,
            version,
        };
        match serve_version_blob(&ctx, opts).await {
            Ok(res) => res,
            Err(err) => err_response(&err),
        }
    }

    /// Publish handlers: read the release tarball, parse its metadata, reject
    /// a duplicate release, store the tarball immutably and commit the
    /// version (`handleHexPublish`).
    #[expect(
        clippy::too_many_lines,
        reason = "linear publish transaction keeps protocol ordering auditable"
    )]
    async fn publish(
        &self,
        req: RegistryRequest,
        ctx: RequestCtx,
        url_name: Option<&str>,
    ) -> RegistryResponse {
        // Read at most one byte past the cap so an oversized body is detected
        // locally instead of surfacing as a transport error.
        let body =
            match axum::body::to_bytes(req.into_body(), (MAX_TARBALL_BYTES + 1) as usize).await {
                Ok(bytes) => bytes,
                Err(_) => {
                    return publish_error_response(&HexPublishError {
                        error: "release tarball is too large".to_string(),
                        status: StatusCode::PAYLOAD_TOO_LARGE,
                    });
                }
            };
        let plan = match parse_hex_publish_request(&body) {
            Ok(plan) => plan,
            Err(err) => return publish_error_response(&err),
        };

        // urlName cross-check: the canonical
        // `POST /api/packages/:name/releases` endpoint carries the package
        // name in its path; the tarball must agree.
        if let Some(url_name) = url_name
            && plan.name != url_name
        {
            return publish_error_response(&HexPublishError {
                error: format!(
                    "package name mismatch: tarball says \"{}\" but URL says \"{url_name}\"",
                    plan.name
                ),
                status: StatusCode::BAD_REQUEST,
            });
        }

        let HexPublishPlan { name, version, metadata, tarball, inner_checksum, scope } = plan;
        let size_bytes = tarball.len() as i64;

        let conflict_ctx = ctx.clone();
        let conflict_version = version.clone();
        let blob_metadata = metadata.clone();
        let blob_inner = inner_checksum.clone();
        let asset_scope = scope.clone();
        let asset_name = name.clone();
        let asset_version = version.clone();

        let input = PublishImmutableVersionBlobInput {
            package: NewPackageRef { name: name.clone(), namespace: None },
            version: version.clone(),
            blob: StoreBlobWithRefInput {
                data: tarball,
                media_type: Some(TARBALL_MEDIA_TYPE.to_string()),
                kind: HEX_KIND.to_string(),
                scope: scope.clone(),
                asset: None,
            },
            kind: HEX_KIND.to_string(),
            scope,
            metadata_fn: Arc::new(move |stored: &StoredBlob| {
                // Hex's `outer_checksum` is the SHA256 of the full release
                // `.tar` bytes (`hex_tarball:unpack` computes it from the
                // whole Tarball binary); storage hashes with sha256, so the
                // bare digest hex IS what clients verify against. The inner
                // checksum is recorded verbatim in the CHECKSUM member,
                // falling back to the outer checksum when the tarball omitted
                // it (older format).
                let outer = digest_bare_hex(&stored.digest);
                let inner = blob_inner.clone().unwrap_or_else(|| outer.clone());
                serde_json::to_value(build_hex_version_meta(
                    blob_metadata.clone(),
                    stored.digest.clone(),
                    outer,
                    inner,
                ))
                .unwrap_or(Value::Null)
            }),
            size_bytes,
            scan: ScanTag {
                name: Some(name.clone()),
                version: Some(version.clone()),
                media_type: Some(TARBALL_MEDIA_TYPE.to_string()),
            },
            asset_fn: Some(Arc::new(move |_| {
                Some(AssetWriteInput {
                    role: HEX_KIND.to_string(),
                    package: None,
                    scope: Some(asset_scope.clone()),
                    path: Some(hex_tarball_file(&asset_name, &asset_version)),
                    media_type: Some(TARBALL_MEDIA_TYPE.to_string()),
                    size_bytes: None,
                    metadata: Some(json!({
                        "package": asset_name,
                        "version": asset_version,
                        "app": metadata.app,
                    })),
                })
            })),
            // Hex releases are immutable: a re-publish of an existing version
            // conflicts.
            version_conflict: Some(Arc::new(move |pkg: &PackageRow| {
                let ctx = conflict_ctx.clone();
                let handle = PackageHandle::from(pkg);
                let version = conflict_version.clone();
                Box::pin(async move {
                    ctx.data.version_exists(&handle, &version).await.unwrap_or(false)
                })
            })),
        };

        let base_url = ctx.base_url.clone();
        let mount_path = ctx.repo.mount_path.clone();
        let success_name = name.clone();
        let success_version = version.clone();

        publish_immutable_version_blob_response(
            &ctx,
            input,
            Some(Arc::new(move |result: &PublishSuccess| {
                // Shape the 201 body closer to Hex's release object: `mix
                // hex.publish` gates on the status, but tooling surfaces
                // `checksum`/`html_url`. The checksum is the outer sha256 (=
                // sha256 of the stored tarball), matching what the repository
                // resource and download verify against.
                let url = format!(
                    "{base_url}/{mount_path}/api/packages/{success_name}/releases/{success_version}"
                );
                let html_url =
                    format!("{base_url}/{mount_path}/packages/{success_name}/{success_version}");
                let body = json!({
                    "url": url,
                    "html_url": html_url,
                    "package": success_name,
                    "version": success_version,
                    "has_docs": false,
                    "checksum": digest_bare_hex(&result.stored.digest),
                });
                Box::pin(async move { json_status(StatusCode::CREATED, body) })
                    as Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
            })),
            Some(Arc::new(|_pkg: &PackageRow| {
                Box::pin(async move {
                    json_status(StatusCode::CONFLICT, json!({ "error": "release already exists" }))
                }) as Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
            })),
        )
        .await
        .unwrap_or_else(|err| err_response(&err))
    }

    fn required_permission_for(&self, method: &http::Method, m: &RouteMatch) -> Permission {
        // Direct resolution of the TS `byParams([artifactRule(filename),
        // packageRule(name)])` chain: the artifact rule wins when the
        // filename param splits into a valid tarball name, else the package
        // rule when `name` is a valid package name, else the bare
        // read/write permission. Action always derives from the method.
        let action = read_write_permission(method).action;
        if let Some(filename) = m.param("filename")
            && let Some((name, version)) = split_tarball_file(filename)
        {
            return artifact_permission(
                action,
                &hex_blob_scope(&name, &version),
                None,
                Some(name.as_str()),
            );
        }
        if let Some(name) = m.param("name")
            && !name.is_empty()
            && name.len() <= 64
            && is_valid_hex_package_name(name)
        {
            return package_permission(action, name, None);
        }
        read_write_permission(method)
    }
}

fn publish_error_response(err: &HexPublishError) -> RegistryResponse {
    registry_error_response_for_kind(
        ErrorResponseKind::SingleError,
        ErrorEnvelope::new(err.status, &err.error),
    )
}

fn err_response(err: &RegistryError) -> RegistryResponse {
    registry_error_to_module_response(ErrorResponseKind::SingleError, err)
}

/// Validate route params against their schemas (TS `.params({...})`
/// validation runs before permission resolution and fails with the module's
/// envelope).
fn validate_route_params(m: &RouteMatch) -> Result<(), RegistryError> {
    if let Some(filename) = m.param("filename")
        && !is_valid_hex_tarball_filename(filename)
    {
        return Err(param_error(RegistryErrorCode::NameInvalid, FILENAME_INVALID_MESSAGE));
    }
    if let Some(name) = m.param("name")
        && (name.is_empty() || name.len() > 64 || !is_valid_hex_package_name(name))
    {
        return Err(param_error(RegistryErrorCode::NameInvalid, NAME_INVALID_MESSAGE));
    }
    if let Some(version) = m.param("version")
        && (version.is_empty() || version.len() > 256 || !is_valid_hex_version(version))
    {
        return Err(param_error(RegistryErrorCode::ManifestInvalid, VERSION_INVALID_MESSAGE));
    }
    Ok(())
}

#[async_trait::async_trait]
impl RegistryPlugin for HexAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
            id: "hex",
            display_name: "Hex",
            mount_segment: "hex",
            aliases: &[],
            capabilities: Capabilities {
                content_addressable: false,
                resumable_uploads: false,
                proxyable: false,
                virtualizable: true,
            },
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
            // Publish: static routes declared before the `:name` catch-alls.
            RouteEntry::new(Method::POST, "/api/publish", "publish"),
            RouteEntry::new(Method::POST, "/publish", "publish"),
            // The canonical `mix hex.publish` endpoint: hex_core's
            // `hex_api_release:publish/3` POSTs the raw tarball to the path
            // `packages/<name>/releases` under the API base. The tarball's own
            // metadata.config carries name + version, so the `:name` path
            // param is informational — declared ahead of the GET-only
            // `/api/packages/:name` route (method guard disambiguates).
            RouteEntry::new(Method::POST, "/api/packages/:name/releases", "publish"),
            // Repository resources (literal segments before `/packages/:name`).
            RouteEntry::new(Method::GET, "/names", "names"),
            RouteEntry::new(Method::GET, "/versions", "versions"),
            // HTTP API: the `/releases/:version` route is more specific, so it
            // precedes the `/api/packages/:name` route in the ordered match
            // table.
            RouteEntry::new(Method::GET, "/api/packages/:name/releases/:version", "apiRelease"),
            RouteEntry::new(Method::GET, "/api/packages/:name", "apiPackage"),
            RouteEntry::new(Method::GET, "/tarballs/:filename", "download"),
            RouteEntry::new(Method::GET, "/packages/:name", "packageResource"),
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
        let params = |key: &str| m.param(key).map(str::to_string);
        match m.entry.handler_id {
            "publish" => {
                let url_name = params("name");
                self.publish(req, ctx, url_name.as_deref()).await
            }
            "names" => self.names(req, ctx).await,
            "versions" => self.versions(req, ctx).await,
            "packageResource" => {
                self.package_resource(&params("name").unwrap_or_default(), req, ctx).await
            }
            "apiPackage" => self.api_package(&params("name").unwrap_or_default(), req, ctx).await,
            "apiRelease" => {
                self.api_release(
                    &params("name").unwrap_or_default(),
                    &params("version").unwrap_or_default(),
                    req,
                    ctx,
                )
                .await
            }
            "download" => self.download(&params("filename").unwrap_or_default(), req, ctx).await,
            other => not_found(&format!("no handler for {other}")),
        }
    }

    fn auth_challenge(&self, perm: &Permission, ctx: &RequestCtx) -> Option<AuthChallenge> {
        // Hex authenticates with a bearer/bare token in the `authorization`
        // header, which the platform auth middleware handles directly;
        // advertise a bearer challenge for the 401 path (TS
        // `.registryBearerAuth()`).
        Some(registry_bearer_auth_challenge(ctx, perm))
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            default_osv_ecosystem: Some("Hex"),
            dependency_graph: Some(Arc::new(|input: &DependencyScanInput| {
                let deps: Vec<(String, String)> = parse_hex_version_meta(&input.metadata)
                    .and_then(|meta| meta.metadata.requirements)
                    .map(|reqs| reqs.into_iter().map(|(dep, req)| (dep, req.requirement)).collect())
                    .unwrap_or_default();
                DependencyScanResult { deps, osv_ecosystem: Some("Hex"), purl_type: Some("hex") }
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

    // No metadata merge hooks, search, virtual_search, proxy_ingest, usage
    // snippets, or app routes: TS declares none for hex (virtualizable via
    // resolver-index convention only), so the trait defaults apply.
}

#[cfg(test)]
mod tests;
