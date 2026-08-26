//! Windows Package Manager (winget) REST source — port of
//! `packages/registry-winget/src` (`winget-adapter.ts`, `winget-documents.ts`,
//! `winget-validation.ts`, `winget-publish.ts`,
//! `winget-upload-lifecycle.ts`).
//!
//! The consumption surface speaks the read-only winget REST protocol
//! (WinGet-1.1.0.yaml): source information, `manifestSearch`, per-package
//! manifests wrapped in a `{ "Data": ... }` envelope, and installer downloads.
//! Every protocol error renders as a top-level ARRAY of
//! `{ ErrorCode, ErrorMessage }` — a shape the platform's envelope formatters
//! cannot produce, so this adapter formats every `RegistryError` itself.
//!
//! `PUT /api/packageManifests/:id` is a HOOTIFACTORY EXTENSION: a
//! multipart/form-data body (`manifest` JSON part + `installer` binary part)
//! commits an immutable installer-backed version. The public winget REST API
//! has no write path.
//!
//! Deviations from TS (documented):
//! - Route-param schema rejections run in-handler instead of pre-permission so
//!   their errors surface through this module's array envelope exactly as the
//!   TS adapter's overridden `handle()` produced them (same precedent as
//!   `nix.rs`; `required_permission` still resolves scoped permissions).
//! - The multipart/form-data publish body is parsed by a hand-rolled scanner
//!   (this crate carries no multipart dependency); the accepted grammar is the
//!   standard delimiter framing browsers and bun's FormData emit.
//!
use axum::body::Body;
use bytes::Bytes;
use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use http::{HeaderMap, StatusCode};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use registry::{
    ArtifactParamOptions, ArtifactRuleOptions, AssetWriteInput, AuthChallenge, Capabilities,
    ErrorResponseKind, ListVersionsOpts, ModuleDescriptor, NewPackageRef, PackageHandle,
    PackageRow, PackageRuleOptions, Permission, PermissionInput, PublishImmutableVersionBlobInput,
    RegistryPlugin, RegistryRequest, RegistryResponse, RequestCtx, RouteEntry, RouteFlags,
    RouteMatch, ScanProvider, ScanTag, ServeRegistryBlobOptions, StoreBlobWithRefInput,
    artifact_rule, basic_auth_challenge, by_params, json_response_with_etag, package_rule,
    publish_immutable_version_blob_response, serve_registry_blob,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
const WINGET_SOURCE_SUPPORTED_VERSIONS: [&str; 2] = ["1.0.0", "1.1.0"];
const WINGET_SEARCH_PACKAGE_BATCH_SIZE: i64 = 250;
const WINGET_SEARCH_DEFAULT_LIMIT: usize = 250;

/// Blob-ref kind shared with the platform's generic file storage.
const GENERIC_FILE_KIND: &str = "generic_file";
/// CAS asset role for committed installers.
const WINGET_INSTALLER_ROLE: &str = "winget_installer";
const OCTET_STREAM: &str = "application/octet-stream";
const JSON_CONTENT_TYPE: &str = "application/json";

/// `encodeURIComponent` leaves exactly `A-Za-z0-9 - _ . ! ~ * ' ( )` bare.
const URI_COMPONENT_ENCODE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b'!')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

// ---- documents (winget-documents.ts) -----------------------------------------

/// One entry of the winget REST error body (a top-level ARRAY of these).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct WingetErrorEntry {
    #[serde(rename = "ErrorCode")]
    pub code: u16,
    #[serde(rename = "ErrorMessage")]
    pub message: String,
}

/// Build the winget REST error body for a status/message pair.
pub fn winget_error(status: u16, message: &str) -> Vec<WingetErrorEntry> {
    vec![WingetErrorEntry { code: status, message: message.to_string() }]
}

/// Render a winget REST error `Response`: top-level error array, given status.
fn winget_error_response(status: StatusCode, message: &str) -> RegistryResponse {
    let body = serde_json::to_vec(&winget_error(status.as_u16(), message)).unwrap_or_default();
    let mut res = RegistryResponse::new(Body::from(body));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static(JSON_CONTENT_TYPE));
    res
}

/// The protocol-facing message of a thrown error: a STRING detail is the
/// message (e.g. `Errors.notFound("package not found")`); structured details
/// fall back to the generic message.
fn winget_error_message(err: &RegistryError) -> String {
    match &err.detail {
        Some(Value::String(detail)) => detail.clone(),
        _ => err.message.clone(),
    }
}

/// A 200 JSON response shaped like TS `Response.json` (no ETag machinery).
fn json_ok(body: &Value) -> RegistryResponse {
    let text = serde_json::to_string(body).unwrap_or_else(|_| "null".into());
    let mut res = RegistryResponse::new(Body::from(text.into_bytes()));
    *res.status_mut() = StatusCode::OK;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static(JSON_CONTENT_TYPE));
    res
}

pub const WINGET_DEFAULT_LOCALE: &str = "en-US";
/// Query parameters this source ignores (`Channel`, `Market`) — advertised in
/// every `packageManifests` response sibling array.
pub const WINGET_PACKAGE_MANIFEST_UNSUPPORTED_QUERY_PARAMETERS: [&str; 2] = ["Channel", "Market"];

/// One `Installers[]` entry of a served manifest.
#[derive(Clone, Debug, PartialEq, Serialize)]
struct WingetInstaller<'a> {
    #[serde(rename = "Architecture")]
    architecture: &'a str,
    #[serde(rename = "InstallerType")]
    installer_type: &'a str,
    #[serde(rename = "InstallerUrl")]
    installer_url: String,
    #[serde(rename = "InstallerSha256")]
    installer_sha256: &'a str,
    #[serde(rename = "Scope", skip_serializing_if = "Option::is_none")]
    scope: Option<&'a str>,
}

/// The `DefaultLocale` block of a served manifest version.
#[derive(Clone, Debug, PartialEq, Serialize)]
struct WingetDefaultLocale<'a> {
    #[serde(rename = "PackageLocale")]
    package_locale: &'static str,
    #[serde(rename = "Publisher")]
    publisher: &'a str,
    #[serde(rename = "PackageName")]
    package_name: &'a str,
    #[serde(rename = "ShortDescription")]
    short_description: &'a str,
    #[serde(rename = "License")]
    license: &'a str,
}

/// One `Versions[]` entry of a served manifest.
#[derive(Clone, Debug, PartialEq, Serialize)]
struct WingetManifestVersion<'a> {
    #[serde(rename = "PackageVersion")]
    package_version: &'a str,
    #[serde(rename = "DefaultLocale")]
    default_locale: WingetDefaultLocale<'a>,
    #[serde(rename = "Installers")]
    installers: [WingetInstaller<'a>; 1],
}

/// A full `packageManifests` document.
#[derive(Clone, Debug, PartialEq, Serialize)]
struct WingetPackageManifest<'a> {
    #[serde(rename = "PackageIdentifier")]
    package_identifier: &'a str,
    #[serde(rename = "Versions")]
    versions: Vec<WingetManifestVersion<'a>>,
}

/// The full `packageManifests` GET response: `Data` plus the spec's sibling
/// arrays (`RequiredQueryParameters` is empty — none are required).
#[derive(Serialize)]
struct WingetPackageManifestResponse<'a> {
    #[serde(rename = "Data")]
    data: WingetPackageManifest<'a>,
    #[serde(rename = "RequiredQueryParameters")]
    required_query_parameters: [(); 0],
    #[serde(rename = "UnsupportedQueryParameters")]
    unsupported_query_parameters: [&'static str; 2],
}

/// One `manifestSearch` result row (owned: rows outlive their page batch).
#[derive(Clone, Debug, PartialEq, Serialize)]
struct WingetSearchResult {
    #[serde(rename = "PackageIdentifier")]
    package_identifier: String,
    #[serde(rename = "PackageName")]
    package_name: String,
    #[serde(rename = "Publisher")]
    publisher: String,
    #[serde(rename = "Versions")]
    versions: Vec<WingetSearchVersion>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
struct WingetSearchVersion {
    #[serde(rename = "PackageVersion")]
    package_version: String,
}

/// The full `manifestSearch` response: `Data` plus the spec's (empty) sibling
/// match-field arrays.
#[derive(Serialize)]
struct WingetSearchResponse {
    #[serde(rename = "Data")]
    data: Vec<WingetSearchResult>,
    #[serde(rename = "RequiredPackageMatchFields")]
    required_package_match_fields: [(); 0],
    #[serde(rename = "UnsupportedPackageMatchFields")]
    unsupported_package_match_fields: [(); 0],
}

/// Public download URL for a stored installer blob.
pub fn winget_installer_url(
    base_url: &str,
    mount_path: &str,
    package_identifier: &str,
    version: &str,
    filename: &str,
) -> String {
    let encode = |part: &str| utf8_percent_encode(part, URI_COMPONENT_ENCODE).to_string();
    format!(
        "{base_url}/{mount_path}/api/installers/{}/{}/{}",
        encode(package_identifier),
        encode(version),
        encode(filename),
    )
}

/// Build one manifest `Versions[]` entry from a stored version. WinGet-1.1.0
/// requires `License` and a >=3-char `ShortDescription`; spec-valid
/// placeholders substitute when a stored version omits them.
fn build_winget_manifest_version<'a>(
    base_url: &str,
    mount_path: &str,
    package_identifier: &'a str,
    version: &'a str,
    meta: &'a WingetVersionMeta,
) -> WingetManifestVersion<'a> {
    WingetManifestVersion {
        package_version: version,
        default_locale: WingetDefaultLocale {
            package_locale: WINGET_DEFAULT_LOCALE,
            publisher: &meta.publisher,
            package_name: &meta.package_name,
            short_description: meta.short_description.as_deref().unwrap_or("Not specified"),
            license: meta.license.as_deref().unwrap_or("Unknown"),
        },
        installers: [WingetInstaller {
            architecture: &meta.architecture,
            installer_type: &meta.installer_type,
            installer_url: winget_installer_url(
                base_url,
                mount_path,
                package_identifier,
                version,
                &meta.filename,
            ),
            installer_sha256: &meta.installer_sha256,
            scope: meta.scope.as_deref(),
        }],
    }
}

/// Assemble the full `packageManifests` document from stored versions.
fn build_winget_package_manifest<'a>(
    base_url: &str,
    mount_path: &str,
    package_identifier: &'a str,
    versions: &[(&'a str, &'a WingetVersionMeta)],
) -> WingetPackageManifest<'a> {
    WingetPackageManifest {
        package_identifier,
        versions: versions
            .iter()
            .map(|(version, meta)| {
                build_winget_manifest_version(
                    base_url,
                    mount_path,
                    package_identifier,
                    version,
                    meta,
                )
            })
            .collect(),
    }
}

fn build_winget_package_manifest_response<'a>(
    document: WingetPackageManifest<'a>,
) -> WingetPackageManifestResponse<'a> {
    WingetPackageManifestResponse {
        data: document,
        required_query_parameters: [],
        unsupported_query_parameters: WINGET_PACKAGE_MANIFEST_UNSUPPORTED_QUERY_PARAMETERS,
    }
}

fn build_winget_search_response(results: Vec<WingetSearchResult>) -> WingetSearchResponse {
    WingetSearchResponse {
        data: results,
        required_package_match_fields: [],
        unsupported_package_match_fields: [],
    }
}

/// winget matching over PackageIdentifier + PackageName. An empty needle
/// matches everything (a bare / `FetchAllManifests` request lists the source).
/// `exact` requires full case-insensitive equality (honoring
/// `MatchType: "Exact"`); otherwise the needle is a case-insensitive substring
/// of any haystack.
fn winget_matches(needle: &str, haystacks: &[&str], exact: bool) -> bool {
    if needle.is_empty() {
        return true;
    }
    let lowered = needle.to_lowercase();
    if exact {
        haystacks.iter().any(|value| value.to_lowercase() == lowered)
    } else {
        haystacks.iter().any(|value| value.to_lowercase().contains(&lowered))
    }
}

// ---- validation (winget-validation.ts) ---------------------------------------

/// winget `PackageIdentifier` segments: `[A-Za-z0-9-]+`.
fn is_identifier_segment(segment: &str) -> bool {
    !segment.is_empty() && segment.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// `Publisher.Package` (`Publisher.Sub.Package…`); at least two segments.
pub fn is_valid_winget_package_identifier(identifier: &str) -> bool {
    identifier.split('.').count() >= 2 && identifier.split('.').all(is_identifier_segment)
}

/// winget versions are free-form but filesystem/URL-safe and bounded.
pub fn is_valid_winget_version(version: &str) -> bool {
    let mut bytes = version.as_bytes().iter().copied();
    match bytes.next() {
        Some(first) if first.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'_' | b'-'))
}

/// Installer filenames: `[A-Za-z0-9][A-Za-z0-9._-]*`.
fn is_valid_winget_filename(filename: &str) -> bool {
    let mut bytes = filename.as_bytes().iter().copied();
    match bytes.next() {
        Some(first) if first.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_winget_architecture(value: &str) -> bool {
    matches!(value, "x86" | "x64" | "arm" | "arm64" | "neutral")
}

fn is_valid_winget_installer_type(value: &str) -> bool {
    matches!(
        value,
        "msix"
            | "msi"
            | "appx"
            | "exe"
            | "zip"
            | "inno"
            | "nullsoft"
            | "wix"
            | "burn"
            | "pwa"
            | "portable"
            | "msstore"
    )
}

fn is_valid_winget_scope(value: &str) -> bool {
    matches!(value, "user" | "machine")
}

fn is_lower_hex(value: &str) -> bool {
    value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Canonical `sha256:<64-lower-hex>` digest (`Sha256DigestSchema`).
fn is_sha256_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| hex.len() == 64 && is_lower_hex(hex))
}

/// Uppercase-hex sha256 as winget renders it.
fn is_upper_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

/// The per-version metadata persisted for a winget package version
/// (`WingetVersionMetaSchema`, strict).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WingetVersionMeta {
    #[serde(rename = "installerDigest")]
    pub installer_digest: String,
    #[serde(rename = "installerSha256")]
    pub installer_sha256: String,
    pub architecture: String,
    #[serde(rename = "installerType")]
    pub installer_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    pub publisher: String,
    #[serde(rename = "packageName")]
    pub package_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    pub filename: String,
}

/// Parse stored version metadata strictly (`None` on any violation, mirroring
/// zod `safeParse`).
pub fn parse_winget_version_meta(value: Option<&Value>) -> Option<WingetVersionMeta> {
    let meta: WingetVersionMeta = serde_json::from_value(value?.clone()).ok()?;
    let bounded = |s: &Option<String>, min: usize, max: usize| {
        s.as_ref().is_none_or(|text| text.len() >= min && text.len() <= max)
    };
    let valid = is_sha256_digest(&meta.installer_digest)
        && is_upper_sha256(&meta.installer_sha256)
        && is_valid_winget_architecture(&meta.architecture)
        && is_valid_winget_installer_type(&meta.installer_type)
        && meta.scope.as_ref().is_none_or(|s| is_valid_winget_scope(s))
        && !meta.publisher.is_empty()
        && meta.publisher.len() <= 256
        && !meta.package_name.is_empty()
        && meta.package_name.len() <= 256
        && bounded(&meta.short_description, 3, 256)
        && bounded(&meta.license, 3, 512)
        && !meta.filename.is_empty()
        && meta.filename.len() <= 256
        && is_valid_winget_filename(&meta.filename);
    valid.then_some(meta)
}

/// Route-param validation for `:packageIdentifier` (trimmed, 1..=256).
fn require_package_identifier(raw: &str) -> Result<String, RegistryError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || !is_valid_winget_package_identifier(trimmed) {
        return Err(RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::NameInvalid,
            "invalid PackageIdentifier",
        ));
    }
    Ok(trimmed.to_string())
}

/// Route-param validation for `:version` (trimmed, 1..=128). Rejected with
/// MANIFEST_UNKNOWN/404 like the TS param spec.
fn require_version_param(raw: &str) -> Result<String, RegistryError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || !is_valid_winget_version(trimmed) {
        return Err(RegistryError::new(
            StatusCode::NOT_FOUND,
            RegistryErrorCode::ManifestUnknown,
            "invalid PackageVersion",
        ));
    }
    Ok(trimmed.to_string())
}

/// Route-param validation for `:filename` (1..=256, no trim).
fn require_filename_param(raw: &str) -> Result<String, RegistryError> {
    if raw.is_empty() || raw.len() > 256 || !is_valid_winget_filename(raw) {
        return Err(RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::NameInvalid,
            "invalid installer filename",
        ));
    }
    Ok(raw.to_string())
}

// ---- search request ----------------------------------------------------------

const WINGET_MATCH_TYPES: [&str; 7] =
    ["Exact", "CaseInsensitive", "StartsWith", "Substring", "Wildcard", "Fuzzy", "FuzzySubstring"];

#[derive(Debug, Default, Deserialize)]
struct WingetSearchMatchRaw {
    #[serde(rename = "KeyWord")]
    keyword: Option<String>,
    #[serde(rename = "MatchType")]
    match_type: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct WingetSearchFieldMatchRaw {
    #[serde(rename = "PackageMatchField")]
    package_match_field: Option<String>,
    #[serde(rename = "RequestMatch")]
    request_match: Option<WingetSearchMatchRaw>,
}

/// The `manifestSearch` request body — loose: unknown members are ignored.
#[derive(Debug, Default, Deserialize)]
struct WingetSearchRequestRaw {
    #[serde(rename = "Query")]
    query: Option<WingetSearchMatchRaw>,
    #[serde(rename = "Inclusions")]
    inclusions: Option<Vec<WingetSearchFieldMatchRaw>>,
    #[serde(rename = "Filters")]
    filters: Option<Vec<WingetSearchFieldMatchRaw>>,
    #[serde(rename = "MaximumResults")]
    maximum_results: Option<i64>,
}

/// The parsed, bound-checked search request.
#[derive(Debug)]
struct ParsedSearchRequest {
    needle: String,
    exact: bool,
    limit: usize,
}

fn criteria_from_match(match_raw: &WingetSearchMatchRaw) -> Option<(String, bool)> {
    let keyword = match_raw.keyword.as_deref()?;
    if keyword.trim().is_empty() {
        return None;
    }
    Some((keyword.trim().to_string(), match_raw.match_type.as_deref() == Some("Exact")))
}

fn invalid_search_request_error() -> RegistryError {
    RegistryError::new(
        StatusCode::BAD_REQUEST,
        RegistryErrorCode::ManifestInvalid,
        "invalid manifestSearch request",
    )
}

/// Parse + bound-validate a `manifestSearch` body. The needle comes from
/// `Query.KeyWord`, else the first non-empty `Inclusions`/`Filters` keyword;
/// `MatchType: "Exact"` honors full case-insensitive equality, everything else
/// is a case-insensitive substring (documented behavioral simplification of
/// the spec's match grammar).
fn parse_search_body(raw_text: &str) -> Result<ParsedSearchRequest, RegistryError> {
    // An empty body behaves like `{}` (TS defaults the parsed JSON object).
    let mut json = serde_json::json!({});
    if !raw_text.trim().is_empty() {
        json = serde_json::from_str(raw_text).map_err(|_| {
            Errors::manifest_invalid(Some(serde_json::json!({
                "reason": "invalid manifestSearch body",
            })))
        })?;
    }
    let request: WingetSearchRequestRaw =
        serde_json::from_value(json).map_err(|_| invalid_search_request_error())?;

    let validate_match = |match_raw: &WingetSearchMatchRaw| -> Result<(), RegistryError> {
        if match_raw.keyword.as_ref().is_some_and(|k| k.len() > 1_000)
            || match_raw
                .match_type
                .as_ref()
                .is_some_and(|t| !WINGET_MATCH_TYPES.contains(&t.as_str()))
        {
            return Err(invalid_search_request_error());
        }
        Ok(())
    };
    if let Some(query) = &request.query {
        validate_match(query)?;
    }
    for items in [&request.inclusions, &request.filters].into_iter().flatten() {
        if items.len() > 64 {
            return Err(invalid_search_request_error());
        }
        for item in items {
            if item.package_match_field.as_ref().is_some_and(|f| f.len() > 256) {
                return Err(invalid_search_request_error());
            }
            if let Some(match_raw) = &item.request_match {
                validate_match(match_raw)?;
            }
        }
    }

    let (needle, exact) = request
        .query
        .as_ref()
        .and_then(criteria_from_match)
        .or_else(|| {
            request
                .inclusions
                .iter()
                .flatten()
                .chain(request.filters.iter().flatten())
                .find_map(|item| item.request_match.as_ref().and_then(criteria_from_match))
        })
        .unwrap_or((String::new(), false));

    let limit = match request.maximum_results {
        Some(value) if (0..=10_000).contains(&value) => value as usize,
        Some(_) => return Err(invalid_search_request_error()),
        None => WINGET_SEARCH_DEFAULT_LIMIT,
    };

    Ok(ParsedSearchRequest { needle, exact, limit })
}

// ---- publish (winget-publish.ts) ----------------------------------------------

const DEFAULT_INSTALLER_FILENAME: &str = "installer.bin";

/// The strict JSON `manifest` part of a publish body.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct WingetPublishManifestRaw {
    #[serde(rename = "PackageVersion")]
    package_version: Option<String>,
    #[serde(rename = "Publisher")]
    publisher: Option<String>,
    #[serde(rename = "PackageName")]
    package_name: Option<String>,
    #[serde(rename = "ShortDescription")]
    short_description: Option<String>,
    #[serde(rename = "License")]
    license: Option<String>,
    #[serde(rename = "Architecture")]
    architecture: Option<String>,
    #[serde(rename = "InstallerType")]
    installer_type: Option<String>,
    #[serde(rename = "Scope")]
    scope: Option<String>,
}

/// Validated publish manifest (trimmed identity fields, validated enums).
#[derive(Debug)]
struct WingetPublishManifest {
    package_version: String,
    publisher: String,
    package_name: String,
    short_description: Option<String>,
    license: Option<String>,
    architecture: Option<String>,
    installer_type: Option<String>,
    scope: Option<String>,
}

fn invalid_manifest_error() -> RegistryError {
    RegistryError::new(
        StatusCode::BAD_REQUEST,
        RegistryErrorCode::ManifestInvalid,
        "invalid manifest",
    )
}

fn validate_publish_manifest(
    raw: WingetPublishManifestRaw,
) -> Result<WingetPublishManifest, RegistryError> {
    let segment_field = |value: &Option<String>| -> Result<String, RegistryError> {
        let trimmed = value.as_deref().unwrap_or("").trim();
        if trimmed.is_empty() || trimmed.len() > 256 || !is_identifier_segment(trimmed) {
            return Err(invalid_manifest_error());
        }
        Ok(trimmed.to_string())
    };
    let package_version = {
        let trimmed = raw.package_version.as_deref().unwrap_or("").trim();
        if trimmed.is_empty() || trimmed.len() > 128 || !is_valid_winget_version(trimmed) {
            return Err(invalid_manifest_error());
        }
        trimmed.to_string()
    };
    let optional_bounded =
        |value: &Option<String>, min: usize, max: usize| -> Result<(), RegistryError> {
            if let Some(text) = value
                && (text.len() < min || text.len() > max)
            {
                return Err(invalid_manifest_error());
            }
            Ok(())
        };
    optional_bounded(&raw.short_description, 3, 256)?;
    optional_bounded(&raw.license, 3, 512)?;
    if let Some(architecture) = &raw.architecture
        && !is_valid_winget_architecture(architecture)
    {
        return Err(invalid_manifest_error());
    }
    if let Some(installer_type) = &raw.installer_type
        && !is_valid_winget_installer_type(installer_type)
    {
        return Err(invalid_manifest_error());
    }
    if let Some(scope) = &raw.scope
        && !is_valid_winget_scope(scope)
    {
        return Err(invalid_manifest_error());
    }
    Ok(WingetPublishManifest {
        package_version,
        publisher: segment_field(&raw.publisher)?,
        package_name: segment_field(&raw.package_name)?,
        short_description: raw.short_description.filter(|s| !s.is_empty()),
        license: raw.license.filter(|s| !s.is_empty()),
        architecture: raw.architecture,
        installer_type: raw.installer_type,
        scope: raw.scope,
    })
}

/// Strip directory components and unsafe characters from an upload filename,
/// falling back to [`DEFAULT_INSTALLER_FILENAME`] when nothing usable remains.
pub fn sanitize_filename(name: Option<&str>) -> String {
    let Some(name) = name else {
        return DEFAULT_INSTALLER_FILENAME.into();
    };
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = base
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '_' })
        .collect();
    if cleaned.is_empty() || cleaned.starts_with('.') {
        return DEFAULT_INSTALLER_FILENAME.into();
    }
    let candidate: String = cleaned.chars().take(256).collect();
    if candidate.len() <= 256 && is_valid_winget_filename(&candidate) {
        candidate
    } else {
        DEFAULT_INSTALLER_FILENAME.into()
    }
}

/// winget renders installer hashes as uppercase hex.
pub fn winget_upper_sha256(hex: &str) -> String {
    hex.to_uppercase()
}

/// Stable blob-ref scope key for an installer.
pub fn winget_installer_scope(package_identifier: &str, version: &str, filename: &str) -> String {
    format!("{}@{version}/{filename}", package_identifier.to_lowercase())
}

/// A fully validated publish plan.
struct WingetPublishPlan {
    package_identifier: String,
    version: String,
    filename: String,
    installer_bytes: Bytes,
    /// Metadata minus digest fields, which the lifecycle fills from the stored
    /// blob.
    metadata_base: Value,
}

// ---- multipart/form-data scanning (publish transport) --------------------------

struct MultipartPart {
    name: Option<String>,
    filename: Option<String>,
    data: Bytes,
}

/// Extract the `boundary=` parameter of a `multipart/*` content type (quoted
/// or bare).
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

/// Parse one body section: headers up to the first blank line, then content.
fn parse_multipart_part(chunk: &[u8]) -> MultipartPart {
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

/// Read a quoted `attr="value"` pair out of a flattened Content-Disposition
/// value. Attribute names are matched case-insensitively at `;`/start
/// boundaries so `name` never swallows `filename`.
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

/// Split a multipart/form-data body into its parts using standard delimiter
/// framing (`--boundary` lines, terminal `--boundary--`). Bare-LF delimiters
/// are tolerated on read; emission is always CRLF.
fn parse_multipart(body: &[u8], boundary: &str) -> Vec<MultipartPart> {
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
        let next = find_sub(body, crlf_delim.as_bytes(), cursor).or_else(|| {
            let lf_delim = format!("\n{delimiter}");
            find_sub(body, lf_delim.as_bytes(), cursor)
        });
        match next {
            Some(idx) => {
                parts.push(parse_multipart_part(&body[cursor.min(len)..idx]));
                // Skip past the "\r\n--<boundary>" (or bare-LF) separator;
                // db already contains the leading "--".
                let sep_len = if body[idx] == b'\r' { 2 } else { 1 } + db.len();
                cursor = idx + sep_len;
            }
            None => {
                // No further delimiter: tolerate a missing trailing CRLF on
                // the final part.
                parts.push(parse_multipart_part(&body[cursor.min(len)..]));
                break;
            }
        }
        if cursor >= len {
            break;
        }
    }
    parts
}

/// Parse the `PUT /api/packageManifests/:packageIdentifier` publish body: a
/// multipart/form-data payload with a `manifest` JSON part and an `installer`
/// binary part. Every rejection carries the TS error text and a 400 status.
fn parse_winget_publish_request(
    package_identifier: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> Result<WingetPublishPlan, RegistryError> {
    let bad_request = |message: &'static str| {
        RegistryError::new(StatusCode::BAD_REQUEST, RegistryErrorCode::ManifestInvalid, message)
    };
    let is_multipart =
        content_type.unwrap_or("").to_ascii_lowercase().contains("multipart/form-data");
    if !is_multipart {
        return Err(bad_request("expected multipart/form-data publish body"));
    }

    let boundary = multipart_boundary(content_type.unwrap_or(""))
        .ok_or_else(|| bad_request("invalid multipart/form-data body"))?;
    let parts = parse_multipart(body, &boundary);

    let raw_manifest = parts
        .iter()
        .find(|part| part.name.as_deref() == Some("manifest"))
        .map(|part| String::from_utf8_lossy(&part.data).to_string())
        .ok_or_else(|| bad_request("missing manifest part"))?;

    let manifest_json: Value = serde_json::from_str(&raw_manifest)
        .map_err(|_| bad_request("manifest part is not valid JSON"))?;
    let raw: WingetPublishManifestRaw =
        serde_json::from_value(manifest_json).map_err(|_| invalid_manifest_error())?;
    let manifest = validate_publish_manifest(raw)?;

    // The served PackageIdentifier is reconstructed from `Publisher.PackageName`;
    // reject a publish whose body would yield a different identifier than the
    // URL segment so stored name, DefaultLocale, and read-back stay consistent.
    let body_identifier = format!("{}.{}", manifest.publisher, manifest.package_name);
    if !body_identifier.eq_ignore_ascii_case(package_identifier) {
        return Err(bad_request(
            "PackageIdentifier must equal Publisher.PackageName from the manifest",
        ));
    }

    // A `File` part carries a filename attribute; a bare string value does not.
    let installer = parts
        .iter()
        .find(|part| part.name.as_deref() == Some("installer") && part.filename.is_some())
        .ok_or_else(|| bad_request("missing installer part"))?;
    if installer.data.is_empty() {
        return Err(bad_request("installer part is empty"));
    }

    let fallback_name = format!("{}-{}", manifest.package_name, manifest.package_version);
    let upload_name = installer.filename.as_deref().unwrap_or(fallback_name.as_str());
    let filename = sanitize_filename(Some(upload_name));

    let mut metadata = serde_json::Map::new();
    metadata.insert(
        "architecture".into(),
        Value::String(manifest.architecture.clone().unwrap_or_else(|| "x64".into())),
    );
    metadata.insert(
        "installerType".into(),
        Value::String(manifest.installer_type.clone().unwrap_or_else(|| "exe".into())),
    );
    if let Some(scope) = &manifest.scope {
        metadata.insert("scope".into(), Value::String(scope.clone()));
    }
    metadata.insert("publisher".into(), Value::String(manifest.publisher.clone()));
    metadata.insert("packageName".into(), Value::String(manifest.package_name.clone()));
    if let Some(short_description) = &manifest.short_description {
        metadata.insert("shortDescription".into(), Value::String(short_description.clone()));
    }
    if let Some(license) = &manifest.license {
        metadata.insert("license".into(), Value::String(license.clone()));
    }
    metadata.insert("filename".into(), Value::String(filename.clone()));

    Ok(WingetPublishPlan {
        package_identifier: package_identifier.to_string(),
        version: manifest.package_version,
        filename,
        installer_bytes: installer.data.clone(),
        metadata_base: Value::Object(metadata),
    })
}

// ---- upload lifecycle (winget-upload-lifecycle.ts) -----------------------------

fn winget_version_conflict_response() -> RegistryResponse {
    winget_error_response(StatusCode::CONFLICT, "package version already exists")
}

fn winget_publish_success_response(package_identifier: &str, version: &str) -> RegistryResponse {
    json_ok(&serde_json::json!({
        "Data": {
            "PackageIdentifier": package_identifier,
            "PackageVersion": version,
        },
    }))
}

/// Combine the parsed plan with the stored blob digest into final metadata.
fn build_winget_published_metadata(metadata_base: Value, stored: &registry::StoredBlob) -> Value {
    let mut metadata = match metadata_base {
        Value::Object(map) => map,
        _ => serde_json::Map::new(),
    };
    metadata.insert("installerDigest".into(), Value::String(stored.digest.clone()));
    metadata.insert(
        "installerSha256".into(),
        Value::String(winget_upper_sha256(
            stored.digest.strip_prefix("sha256:").unwrap_or(&stored.digest),
        )),
    );
    Value::Object(metadata)
}

/// Handle `PUT /api/packageManifests/:packageIdentifier` (HOOTIFACTORY
/// EXTENSION). Stores the installer blob, computes its uppercase SHA256, and
/// commits immutable version metadata; any existing version — even a retention
/// tombstone — reserves the version and blocks re-publish.
async fn handle_winget_publish(
    package_identifier: &str,
    content_type: Option<&str>,
    body: Bytes,
    ctx: &RequestCtx,
) -> Result<RegistryResponse, RegistryError> {
    let plan = parse_winget_publish_request(package_identifier, content_type, &body)?;
    let lower_id = plan.package_identifier.to_lowercase();
    let scope = winget_installer_scope(&plan.package_identifier, &plan.version, &plan.filename);
    let size_bytes = plan.installer_bytes.len() as i64;

    // Owned clones captured by the publish closures (the plan stays intact).
    let metadata_base = plan.metadata_base.clone();
    let asset_scope = scope.clone();
    let asset_filename = plan.filename.clone();
    let asset_identifier = plan.package_identifier.clone();
    let asset_version = plan.version.clone();
    let success_identifier = plan.package_identifier.clone();
    let success_version = plan.version.clone();
    let conflict_data = ctx.data.clone();
    let conflict_version = plan.version.clone();

    publish_immutable_version_blob_response(
        ctx,
        PublishImmutableVersionBlobInput {
            package: NewPackageRef { name: lower_id.clone(), namespace: None },
            version: plan.version.clone(),
            blob: StoreBlobWithRefInput {
                data: plan.installer_bytes.clone(),
                media_type: Some(OCTET_STREAM.into()),
                kind: GENERIC_FILE_KIND.into(),
                scope: scope.clone(),
                asset: None,
            },
            kind: GENERIC_FILE_KIND.into(),
            scope,
            metadata_fn: Arc::new(move |stored: &registry::StoredBlob| {
                build_winget_published_metadata(metadata_base.clone(), stored)
            }),
            size_bytes,
            scan: ScanTag {
                name: Some(lower_id),
                version: Some(plan.version.clone()),
                media_type: Some(OCTET_STREAM.into()),
            },
            asset_fn: Some(Arc::new(move |_stored: &registry::StoredBlob| {
                Some(AssetWriteInput {
                    role: WINGET_INSTALLER_ROLE.into(),
                    package: None,
                    scope: Some(asset_scope.clone()),
                    path: Some(asset_filename.clone()),
                    media_type: Some(OCTET_STREAM.into()),
                    size_bytes: None,
                    metadata: Some(serde_json::json!({
                        "packageIdentifier": asset_identifier,
                        "version": asset_version,
                        "filename": asset_filename,
                    })),
                })
            })),
            // winget versions are immutable: any stored row (including a
            // soft-deleted tombstone) conflicts before the blob is stored.
            version_conflict: Some(Arc::new(move |pkg: &PackageRow| {
                let data = conflict_data.clone();
                let package = PackageHandle::from(pkg);
                let version = conflict_version.clone();
                Box::pin(async move {
                    data.find_version(&package, &version)
                        .await
                        .map(|found| found.is_some())
                        .unwrap_or(false)
                })
            })),
        },
        Some(Arc::new(move |_success: &registry::PublishSuccess| {
            let package_identifier = success_identifier.clone();
            let version = success_version.clone();
            Box::pin(async move { winget_publish_success_response(&package_identifier, &version) })
        })),
        Some(Arc::new(|_pkg: &PackageRow| Box::pin(async { winget_version_conflict_response() }))),
    )
    .await
}

// ---- plugin --------------------------------------------------------------------

/// The winget REST source adapter.
#[derive(Debug)]
pub struct WingetAdapter;

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    id: "winget",
    display_name: "winget",
    mount_segment: "winget",
    aliases: &[],
    capabilities: Capabilities::from_overrides(false, false, false, true),
    accepts_registry_bearer_token: false,
    api_key_headers: &[],
    error_response_kind: ErrorResponseKind::SingleError,
    // The TS module declares compressible HANDLERS only; the SDK defaults the
    // compressible content-type list to none.
    compressible_content_types: &[],
};

impl WingetAdapter {
    /// Recover published `Publisher.Package` casing: package rows are stored
    /// lowercased, and the casing is reconstructed from version metadata when
    /// it reproduces the stored name.
    fn identifier_for(stored_name: &str, meta: &WingetVersionMeta) -> String {
        let candidate = format!("{}.{}", meta.publisher, meta.package_name);
        if candidate.to_lowercase() == stored_name.to_lowercase() {
            candidate
        } else {
            stored_name.to_string()
        }
    }

    /// `?Version=` query extraction (the only honored parameter; `Channel` /
    /// `Market` are accepted but ignored).
    fn requested_version(query: Option<&str>) -> Result<Option<String>, RegistryError> {
        let Some(query) = query else { return Ok(None) };
        for pair in query.split('&') {
            if let Some(value) = pair.strip_prefix("Version=") {
                let decoded =
                    percent_encoding::percent_decode_str(value).decode_utf8_lossy().to_string();
                if decoded.is_empty() {
                    return Ok(None);
                }
                return require_version_param(&decoded).map(Some);
            }
        }
        Ok(None)
    }

    /// `GET /api/information` — source id + supported protocol versions.
    fn information(&self, ctx: &RequestCtx) -> RegistryResponse {
        json_ok(&serde_json::json!({
            "Data": {
                "SourceIdentifier": ctx.repo.name,
                "ServerSupportedVersions": WINGET_SOURCE_SUPPORTED_VERSIONS,
            },
        }))
    }

    /// Live versions of one package carrying parseable winget metadata,
    /// oldest-first (created asc) like the TS `orderByCreated: "asc"` read.
    async fn stored_versions(
        &self,
        ctx: &RequestCtx,
        pkg: &PackageRow,
    ) -> Result<Vec<(String, WingetVersionMeta)>, RegistryError> {
        let rows = ctx
            .data
            .list_live_versions(
                &PackageHandle::from(pkg),
                ListVersionsOpts { order_created_desc: false, ..ListVersionsOpts::default() },
            )
            .await?;
        Ok(rows
            .iter()
            .filter_map(|row| {
                parse_winget_version_meta(Some(&row.metadata))
                    .map(|meta| (row.version.clone(), meta))
            })
            .collect())
    }

    /// `GET /api/packageManifests/:packageIdentifier` — the Data-wrapped
    /// manifest document (with spec sibling arrays) for one package.
    async fn package_manifests(
        &self,
        package_identifier: &str,
        query: Option<&str>,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let requested_version = Self::requested_version(query)?;
        let not_found = || Errors::not_found(Some(Value::String("package not found".into())));
        let pkg = ctx
            .data
            .find_package_by_name(
                &ctx.repo.org_id,
                &ctx.repo.id,
                &package_identifier.to_lowercase(),
            )
            .await?
            .ok_or_else(not_found)?;
        let mut versions = self.stored_versions(ctx, &pkg).await?;
        if let Some(requested) = &requested_version {
            versions.retain(|(version, _)| version == requested);
        }
        if versions.is_empty() {
            return Err(not_found());
        }
        // Reads echo `Publisher.Package` as published rather than the
        // URL-segment casing.
        let canonical_identifier = match versions.last() {
            Some((_, meta)) => Self::identifier_for(&pkg.name, meta),
            None => package_identifier.to_string(),
        };
        let borrowed: Vec<(&str, &WingetVersionMeta)> =
            versions.iter().map(|(v, m)| (v.as_str(), m)).collect();
        let document = build_winget_package_manifest(
            &ctx.base_url,
            &ctx.repo.mount_path,
            &canonical_identifier,
            &borrowed,
        );
        Ok(json_response_with_etag(
            req_headers,
            &serde_json::to_value(build_winget_package_manifest_response(document))
                .unwrap_or(Value::Null),
        ))
    }

    /// `POST /api/manifestSearch` — coarse data-layer prefilter paged in
    /// batches, refined by [`winget_matches`] over the reconstructed
    /// identifier + package name. HTTP 204 (no body) when nothing matches.
    async fn manifest_search(
        &self,
        body_text: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let request = parse_search_body(body_text)?;

        let mut results: Vec<WingetSearchResult> = Vec::new();
        let mut offset: i64 = 0;
        loop {
            let page = ctx
                .data
                .search_packages(
                    &ctx.repo.id,
                    &request.needle,
                    offset,
                    WINGET_SEARCH_PACKAGE_BATCH_SIZE,
                )
                .await?;
            let total = page.total;
            // Advance the cursor by exactly the rows consumed; an empty page
            // ends the loop and guarantees termination.
            if page.packages.is_empty() {
                break;
            }
            offset += page.packages.len() as i64;
            let live = ctx.data.list_live_versions_for_packages(&page.packages, false).await?;
            for pkg in &page.packages {
                if results.len() >= request.limit {
                    break;
                }
                let stored: Vec<(String, WingetVersionMeta)> = live
                    .get(&pkg.id)
                    .map(|rows| {
                        rows.iter()
                            .filter_map(|row| {
                                parse_winget_version_meta(Some(&row.metadata))
                                    .map(|meta| (row.version.clone(), meta))
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let Some((_, newest)) = stored.last() else { continue };
                let identifier = Self::identifier_for(&pkg.name, newest);
                let haystacks = [identifier.as_str(), newest.package_name.as_str()];
                if !winget_matches(&request.needle, &haystacks, request.exact) {
                    continue;
                }
                results.push(WingetSearchResult {
                    package_identifier: identifier,
                    package_name: newest.package_name.clone(),
                    publisher: newest.publisher.clone(),
                    versions: stored
                        .iter()
                        .map(|(version, _)| WingetSearchVersion {
                            package_version: version.clone(),
                        })
                        .collect(),
                });
            }
            if !(offset < total && results.len() < request.limit) {
                break;
            }
        }

        if results.is_empty() {
            let mut res = RegistryResponse::new(Body::empty());
            *res.status_mut() = StatusCode::NO_CONTENT;
            return Ok(res);
        }
        Ok(json_ok(
            &serde_json::to_value(build_winget_search_response(results)).unwrap_or(Value::Null),
        ))
    }

    /// `GET /api/installers/:packageIdentifier/:version/:filename` — resolve
    /// the stored installer digest and serve its blob.
    async fn download(
        &self,
        package_identifier: &str,
        version: &str,
        filename: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let package_identifier = require_package_identifier(package_identifier)?;
        let version = require_version_param(version)?;
        let filename = require_filename_param(filename)?;
        let not_found = || Errors::not_found(Some(Value::String("package not found".into())));
        let pkg = ctx
            .data
            .find_package_by_name(
                &ctx.repo.org_id,
                &ctx.repo.id,
                &package_identifier.to_lowercase(),
            )
            .await?
            .ok_or_else(not_found)?;
        let row = ctx
            .data
            .find_live_version(&PackageHandle::from(&pkg), &version)
            .await?
            .ok_or_else(not_found)?;
        let meta = parse_winget_version_meta(Some(&row.metadata)).ok_or_else(not_found)?;
        if meta.filename != filename {
            return Err(not_found());
        }
        serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest: meta.installer_digest.clone(),
                kind: GENERIC_FILE_KIND.into(),
                scope: winget_installer_scope(&package_identifier, &version, &filename),
                content_type: OCTET_STREAM.into(),
                download_filename: None,
                extra_headers: vec![],
                blocked: Some({
                    let mut res = RegistryResponse::new(Body::from("blocked by scan policy"));
                    *res.status_mut() = StatusCode::FORBIDDEN;
                    res.headers_mut().insert(
                        http::header::CONTENT_TYPE,
                        http::HeaderValue::from_static("text/plain; charset=utf-8"),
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
            "information" => Ok(self.information(ctx)),
            "search" => {
                let (_, body) = req.into_parts();
                match axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await {
                    Ok(bytes) => {
                        let text = String::from_utf8_lossy(&bytes).to_string();
                        self.manifest_search(&text, ctx).await
                    }
                    // The bounded read crossed maxUploadBytes.
                    Err(_) => Ok(winget_error_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "payload too large",
                    )),
                }
            }
            "packageManifests" => {
                let package_identifier =
                    require_package_identifier(m.param("packageIdentifier").unwrap_or_default())?;
                let query = req.uri().query().map(str::to_string);
                let headers = req.headers().clone();
                self.package_manifests(&package_identifier, query.as_deref(), &headers, ctx).await
            }
            "publish" => {
                let package_identifier =
                    require_package_identifier(m.param("packageIdentifier").unwrap_or_default())?;
                let content_type = req
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let (_, body) = req.into_parts();
                match axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await {
                    Ok(bytes) => {
                        handle_winget_publish(
                            &package_identifier,
                            content_type.as_deref(),
                            bytes,
                            ctx,
                        )
                        .await
                    }
                    Err(_) => Ok(winget_error_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "payload too large",
                    )),
                }
            }
            "download" => {
                self.download(
                    m.param("packageIdentifier").unwrap_or_default(),
                    m.param("version").unwrap_or_default(),
                    m.param("filename").unwrap_or_default(),
                    ctx,
                )
                .await
            }
            other => {
                tracing::warn!(handler = other, "winget: unknown handler");
                Err(Errors::not_found(None))
            }
        }
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for WingetAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        vec![
            RouteEntry::new(http::Method::GET, "/api/information", "information"),
            RouteEntry::with_flags(
                http::Method::POST,
                "/api/manifestSearch",
                "search",
                RouteFlags { searchable: true, ..RouteFlags::none() },
            ),
            RouteEntry::new(
                http::Method::GET,
                "/api/packageManifests/:packageIdentifier",
                "packageManifests",
            ),
            RouteEntry::new(
                http::Method::PUT,
                "/api/packageManifests/:packageIdentifier",
                "publish",
            ),
            RouteEntry::new(
                http::Method::GET,
                "/api/installers/:packageIdentifier/:version/:filename",
                "download",
            ),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // Installer downloads scope to the installer artifact (only when the
        // full triple is present); manifest routes scope to their package.
        // Strict param rejection happens in-handler so the errors surface in
        // the winget array envelope.
        let resolver = by_params(vec![
            artifact_rule(ArtifactRuleOptions {
                param: "filename",
                base: ArtifactParamOptions {
                    normalize: Some(Arc::new(|filename: &str, input: &PermissionInput| {
                        match (input.param("packageIdentifier"), input.param("version")) {
                            (Some(id), Some(version)) if !id.is_empty() && !version.is_empty() => {
                                Some(winget_installer_scope(id, version, filename))
                            }
                            _ => None,
                        }
                    })),
                    package_name: Some(Arc::new(|input: &PermissionInput| {
                        input.param("packageIdentifier").map(str::to_lowercase)
                    })),
                    artifact_ref: Some(Arc::new(|filename: &str, input: &PermissionInput| match (
                        input.param("packageIdentifier"),
                        input.param("version"),
                    ) {
                        (Some(id), Some(version)) if !id.is_empty() && !version.is_empty() => {
                            Some(winget_installer_scope(id, version, filename))
                        }
                        _ => None,
                    })),
                    ..ArtifactParamOptions::default()
                },
            }),
            package_rule(PackageRuleOptions {
                param: "packageIdentifier",
                base: registry::PackageParamOptions {
                    normalize: Some(Arc::new(|identifier: &str, _: &PermissionInput| {
                        Some(identifier.to_lowercase())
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
            // winget renders error bodies as a top-level array of
            // `{ ErrorCode, ErrorMessage }` (WinGet-1.1.0.yaml).
            Err(err) => winget_error_response(err.status, &winget_error_message(&err)),
        }
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        // Referenced digests: each version pins its installer blob via the
        // `installerDigest` metadata path.
        Some(ScanProvider {
            default_osv_ecosystem: Some("winget"),
            referenced_digests: Some(Arc::new(|metadata: &Value| {
                metadata
                    .get("installerDigest")
                    .and_then(Value::as_str)
                    .map(|d| vec![d.to_string()])
                    .unwrap_or_default()
            })),
            ..ScanProvider::default()
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn meta() -> WingetVersionMeta {
        WingetVersionMeta {
            installer_digest: concat!(
                "sha256:",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            )
            .into(),
            installer_sha256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                .into(),
            architecture: "x64".into(),
            installer_type: "exe".into(),
            scope: Some("machine".into()),
            publisher: "Acme".into(),
            package_name: "Widget".into(),
            short_description: Some("A widget".into()),
            license: Some("MIT".into()),
            filename: "widget-1.0.0.exe".into(),
        }
    }

    /// Patch the canonical metadata JSON; `null` values delete the key.
    fn meta_json(patch: Value) -> Value {
        let mut base = serde_json::to_value(meta()).unwrap();
        if let (Some(map), Some(patch)) = (base.as_object_mut(), patch.as_object()) {
            for (key, value) in patch {
                if value.is_null() {
                    map.remove(key);
                } else {
                    map.insert(key.clone(), value.clone());
                }
            }
        }
        base
    }

    #[test]
    fn package_identifier_requires_two_segments_of_allowed_chars() {
        assert!(is_valid_winget_package_identifier("Acme.Widget"));
        assert!(is_valid_winget_package_identifier("Microsoft.PowerToys"));
        assert!(is_valid_winget_package_identifier("Acme.Sub.Widget"));
        assert!(is_valid_winget_package_identifier("vendor-x.tool-y"));
        assert!(!is_valid_winget_package_identifier("NoDot"));
        assert!(!is_valid_winget_package_identifier("Acme."));
        assert!(!is_valid_winget_package_identifier("Acme.Wid get"));
        assert!(!is_valid_winget_package_identifier("../etc"));
        assert!(!is_valid_winget_package_identifier("Acme.Wid/get"));
    }

    #[test]
    fn versions_are_bounded_url_safe_strings() {
        assert!(is_valid_winget_version("1.0.0"));
        assert!(is_valid_winget_version("2024.03.1-beta"));
        assert!(is_valid_winget_version("v1.2.3+build"));
        assert!(!is_valid_winget_version("bad version"));
        assert!(!is_valid_winget_version("../1.0"));
        assert!(!is_valid_winget_version(""));
        assert!(!is_valid_winget_version("-leading"));
    }

    #[test]
    fn version_meta_round_trips_and_rejects_bad_shapes() {
        let value = serde_json::to_value(meta()).unwrap();
        assert_eq!(parse_winget_version_meta(Some(&value)), Some(meta()));

        let lowercase_hash = meta_json(serde_json::json!({ "installerSha256": "lowercasehex" }));
        assert!(parse_winget_version_meta(Some(&lowercase_hash)).is_none());

        assert!(parse_winget_version_meta(Some(&serde_json::json!({}))).is_none());
        assert!(parse_winget_version_meta(None).is_none());
        assert!(parse_winget_version_meta(Some(&Value::Null)).is_none());

        // Unknown fields are rejected (strictObject).
        let mut extra = value.clone();
        extra["surprise"] = Value::Bool(true);
        assert!(parse_winget_version_meta(Some(&extra)).is_none());

        // Portable installer types round-trip alongside msstore.
        let portable = meta_json(serde_json::json!({ "installerType": "portable" }));
        assert_eq!(parse_winget_version_meta(Some(&portable)).unwrap().installer_type, "portable");
    }

    fn search_request(json: Value) -> ParsedSearchRequest {
        parse_search_body(&serde_json::to_string(&json).unwrap()).expect("valid search body")
    }

    #[test]
    fn search_criteria_reads_query_then_inclusions_then_filters() {
        let from_query = search_request(
            serde_json::json!({ "Query": { "KeyWord": "widget", "MatchType": "Substring" } }),
        );
        assert_eq!((from_query.needle.as_str(), from_query.exact), ("widget", false));

        let exact_query = search_request(
            serde_json::json!({ "Query": { "KeyWord": "widget", "MatchType": "Exact" } }),
        );
        assert_eq!((exact_query.needle.as_str(), exact_query.exact), ("widget", true));

        let from_inclusions = search_request(serde_json::json!({
            "Inclusions": [
                { "PackageMatchField": "PackageName", "RequestMatch": { "KeyWord": "acme" } },
            ],
        }));
        assert_eq!((from_inclusions.needle.as_str(), from_inclusions.exact), ("acme", false));

        // A keyword carried in Filters (not just Inclusions) is picked up.
        let from_filters = search_request(serde_json::json!({
            "Filters": [
                { "PackageMatchField": "PackageName", "RequestMatch": { "KeyWord": "acme" } },
            ],
        }));
        assert_eq!((from_filters.needle.as_str(), from_filters.exact), ("acme", false));

        let empty = search_request(serde_json::json!({}));
        assert_eq!((empty.needle.as_str(), empty.exact), ("", false));
        assert_eq!(empty.limit, WINGET_SEARCH_DEFAULT_LIMIT);

        assert_eq!(search_request(serde_json::json!({ "MaximumResults": 1 })).limit, 1);
    }

    #[test]
    fn search_request_rejects_out_of_schema_shapes() {
        assert_eq!(parse_search_body("{not json").err().unwrap().message, "manifest invalid");

        for broken in [
            serde_json::json!({ "MaximumResults": 10_001 }),
            serde_json::json!({ "MaximumResults": -1 }),
            serde_json::json!({ "Query": { "KeyWord": "x", "MatchType": "Nope" } }),
            serde_json::json!({ "Inclusions": [{ "PackageMatchField": "x".repeat(257) }] }),
            serde_json::json!({
                "Inclusions": std::iter::repeat_n(
                    serde_json::json!({ "PackageMatchField": "f" }),
                    65,
                )
                .collect::<Vec<_>>(),
            }),
        ] {
            let text = serde_json::to_string(&broken).unwrap();
            let err = parse_search_body(&text).err().unwrap();
            assert_eq!(err.message, "invalid manifestSearch request", "{broken:?}");
        }
    }

    #[test]
    fn matches_honors_substring_exact_and_empty_needle() {
        assert!(winget_matches("widget", &["Acme.Widget", "Widget"], false));
        assert!(winget_matches("ACME", &["Acme.Widget"], false));
        assert!(!winget_matches("nope", &["Acme.Widget", "Widget"], false));
        assert!(winget_matches("", &["anything"], false));
        assert!(winget_matches("widget", &["Acme.Widget", "Widget"], true));
        assert!(!winget_matches("wid", &["Acme.Widget", "Widget"], true));
        assert!(winget_matches("acme.widget", &["Acme.Widget"], true));
    }

    fn parse_publish_manifest(value: Value) -> Result<WingetPublishManifest, RegistryError> {
        let raw: WingetPublishManifestRaw = serde_json::from_value(value).unwrap();
        validate_publish_manifest(raw)
    }

    #[test]
    fn publish_manifest_rejects_non_segment_publisher_fields() {
        assert!(
            parse_publish_manifest(serde_json::json!({
                "PackageVersion": "1.0.0", "Publisher": "Acme", "PackageName": "Widget",
            }))
            .is_ok()
        );
        // A dot would make the reconstructed identifier ambiguous; spaces/paths too.
        assert!(
            parse_publish_manifest(serde_json::json!({
                "PackageVersion": "1.0.0", "Publisher": "Acme.Corp", "PackageName": "Widget",
            }))
            .is_err()
        );
        assert!(
            parse_publish_manifest(serde_json::json!({
                "PackageVersion": "1.0.0", "Publisher": "Acme", "PackageName": "Wid get",
            }))
            .is_err()
        );
    }

    #[test]
    fn installer_types_portable_and_msstore_accepted_unknown_fails() {
        let parse = |installer_type: &str| {
            parse_publish_manifest(serde_json::json!({
                "PackageVersion": "1.0.0", "Publisher": "Acme", "PackageName": "Widget",
                "InstallerType": installer_type,
            }))
        };
        assert!(parse("portable").is_ok());
        assert!(parse("msstore").is_ok());
        assert!(parse("notatype").is_err());
    }

    #[test]
    fn installer_url_points_at_the_hosted_installers_route() {
        assert_eq!(
            winget_installer_url(
                "https://reg.test",
                "winget/private",
                "Acme.Widget",
                "1.0.0",
                "widget.exe"
            ),
            "https://reg.test/winget/private/api/installers/Acme.Widget/1.0.0/widget.exe"
        );
    }

    #[test]
    fn manifest_version_maps_stored_metadata_to_the_wire_entry() {
        let m = meta();
        let version = build_winget_manifest_version(
            "https://reg.test",
            "winget/private",
            "Acme.Widget",
            "1.0.0",
            &m,
        );
        assert_eq!(
            serde_json::to_value(&version).unwrap(),
            serde_json::json!({
                "PackageVersion": "1.0.0",
                "DefaultLocale": {
                    "PackageLocale": "en-US",
                    "Publisher": "Acme",
                    "PackageName": "Widget",
                    "ShortDescription": "A widget",
                    "License": "MIT",
                },
                "Installers": [{
                    "Architecture": "x64",
                    "InstallerType": "exe",
                    "InstallerUrl":
                        "https://reg.test/winget/private/api/installers/Acme.Widget/1.0.0/widget-1.0.0.exe",
                    "InstallerSha256": m.installer_sha256,
                    "Scope": "machine",
                }],
            })
        );
    }

    #[test]
    fn package_manifest_wraps_versions_and_serves_spec_placeholders() {
        let mut sparse = meta();
        sparse.scope = None;
        sparse.license = None;
        sparse.short_description = None;
        let versions = vec![("1.0.0", &sparse)];
        let manifest = build_winget_package_manifest(
            "https://reg.test",
            "winget/private",
            "Acme.Widget",
            &versions,
        );
        assert_eq!(manifest.package_identifier, "Acme.Widget");
        let json = serde_json::to_value(&manifest).unwrap();
        let installer = &json["Versions"][0]["Installers"][0];
        assert!(installer.get("Scope").is_none());
        assert_eq!(json["Versions"][0]["DefaultLocale"]["ShortDescription"], "Not specified");
        assert_eq!(json["Versions"][0]["DefaultLocale"]["License"], "Unknown");
    }

    #[test]
    fn manifest_response_carries_required_and_unsupported_siblings() {
        let manifest = build_winget_package_manifest("https://r", "m", "Acme.Widget", &[]);
        let json = serde_json::to_value(build_winget_package_manifest_response(manifest)).unwrap();
        assert_eq!(json["RequiredQueryParameters"], serde_json::json!([]));
        assert_eq!(json["UnsupportedQueryParameters"], serde_json::json!(["Channel", "Market"]));
        assert_eq!(json["Data"]["PackageIdentifier"], "Acme.Widget");
    }

    #[test]
    fn search_result_groups_versions() {
        let json = serde_json::to_value(build_winget_search_response(vec![WingetSearchResult {
            package_identifier: "Acme.Widget".into(),
            package_name: "Widget".into(),
            publisher: "Acme".into(),
            versions: vec![
                WingetSearchVersion { package_version: "1.0.0".into() },
                WingetSearchVersion { package_version: "1.1.0".into() },
            ],
        }]))
        .unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "Data": [{
                    "PackageIdentifier": "Acme.Widget",
                    "PackageName": "Widget",
                    "Publisher": "Acme",
                    "Versions": [
                        { "PackageVersion": "1.0.0" },
                        { "PackageVersion": "1.1.0" },
                    ],
                }],
                "RequiredPackageMatchFields": [],
                "UnsupportedPackageMatchFields": [],
            })
        );
    }

    #[test]
    fn error_entries_carry_status_and_message() {
        assert_eq!(
            serde_json::to_value(winget_error(404, "package not found")).unwrap(),
            serde_json::json!([{ "ErrorCode": 404, "ErrorMessage": "package not found" }])
        );
    }

    #[test]
    fn error_message_prefers_string_details_over_generic_message() {
        let detailed = Errors::not_found(Some(Value::String("package not found".into())));
        assert_eq!(winget_error_message(&detailed), "package not found");
        let structured = Errors::manifest_invalid(Some(serde_json::json!({ "reason": "x" })));
        assert_eq!(winget_error_message(&structured), structured.message);
        let plain = RegistryError::new(
            StatusCode::BAD_REQUEST,
            RegistryErrorCode::NameInvalid,
            "invalid PackageIdentifier",
        );
        assert_eq!(winget_error_message(&plain), "invalid PackageIdentifier");
    }

    #[test]
    fn sanitize_filenames_strip_paths_and_unsafe_bytes() {
        assert_eq!(sanitize_filename(Some("widget-1.0.0.exe")), "widget-1.0.0.exe");
        assert_eq!(sanitize_filename(Some("_widget.exe")), DEFAULT_INSTALLER_FILENAME);
        assert_eq!(sanitize_filename(Some("dir/sub tool.exe")), "sub_tool.exe");
        assert_eq!(sanitize_filename(Some(r"dir\win\pkg.bin")), "pkg.bin");
        assert_eq!(sanitize_filename(Some(".hidden")), DEFAULT_INSTALLER_FILENAME);
        assert_eq!(sanitize_filename(None), DEFAULT_INSTALLER_FILENAME);
        assert_eq!(sanitize_filename(Some("")), DEFAULT_INSTALLER_FILENAME);
        let long = "a".repeat(300);
        assert_eq!(sanitize_filename(Some(&long)), "a".repeat(256));
    }

    #[test]
    fn upper_sha256_and_scope_format() {
        assert_eq!(winget_upper_sha256("abc123"), "ABC123");
        assert_eq!(
            winget_installer_scope("Acme.Widget", "1.0.0", "widget.exe"),
            "acme.widget@1.0.0/widget.exe"
        );
    }

    // ---- multipart scanning -------------------------------------------------

    const TEST_BOUNDARY: &str = "testboundary7381cd9a";

    fn multipart_body(manifest: &str, installer: &[u8], filename: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(format!("--{TEST_BOUNDARY}\r\n").as_bytes());
        body.extend_from_slice(
            b"Content-Disposition: form-data; name=\"manifest\"\r\n\
              Content-Type: application/json\r\n\r\n",
        );
        body.extend_from_slice(manifest.as_bytes());
        body.extend_from_slice(format!("\r\n--{TEST_BOUNDARY}\r\n").as_bytes());
        body.extend_from_slice(
            format!(
                "Content-Disposition: form-data; name=\"installer\"; \
                 filename=\"{filename}\"\r\n\
                 Content-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(installer);
        body.extend_from_slice(format!("\r\n--{TEST_BOUNDARY}--\r\n").as_bytes());
        body
    }

    #[test]
    fn boundary_extraction_handles_quoted_and_bare_values() {
        assert_eq!(
            multipart_boundary("multipart/form-data; boundary=Xyz123"),
            Some("Xyz123".into())
        );
        assert_eq!(
            multipart_boundary("multipart/form-data; boundary=\"Quoted Boundary\"; charset=utf-8"),
            Some("Quoted Boundary".into())
        );
        assert_eq!(multipart_boundary("application/json"), None);
        assert_eq!(multipart_boundary("multipart/form-data; boundary="), None);
    }

    #[test]
    fn multipart_scan_extracts_named_parts_and_file_metadata() {
        let body = multipart_body(
            "{\"PackageVersion\":\"1.0.0\",\"Publisher\":\"Acme\",\"PackageName\":\"Widget\"}",
            &[1, 2, 3, 4],
            "widget-1.0.0.exe",
        );
        let parts = parse_multipart(&body, TEST_BOUNDARY);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].name.as_deref(), Some("manifest"));
        assert!(parts[0].filename.is_none());
        assert!(parts[0].data.starts_with(b"{\"PackageVersion\""));
        assert_eq!(parts[1].name.as_deref(), Some("installer"));
        assert_eq!(parts[1].filename.as_deref(), Some("widget-1.0.0.exe"));
        assert_eq!(parts[1].data.as_ref(), &[1, 2, 3, 4]);
    }

    #[test]
    fn multipart_scan_tolerates_missing_trailing_crlf_and_crlf_in_content() {
        let mut body = multipart_body("{}", &[0, 13, 10, 255], "a.bin");
        // Strip the final CRLF so the terminal delimiter lacks its preamble.
        assert!(body.ends_with(b"\r\n"));
        body.truncate(body.len() - 2);
        let parts = parse_multipart(&body, TEST_BOUNDARY);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[1].data.as_ref(), &[0, 13, 10, 255]);
    }

    #[test]
    fn disposition_attr_never_confuses_name_with_filename() {
        let disposition = "form-data; name=\"installer\"; filename=\"setup.bin\"";
        assert_eq!(disposition_attr(disposition, "name"), Some("installer".into()));
        assert_eq!(disposition_attr(disposition, "filename"), Some("setup.bin".into()));
        assert_eq!(disposition_attr("form-data", "name"), None);
        // Attribute names must sit on `;` boundaries: "xname=" is not "name=".
        let tricky = "form-data; xname=\"decoy\"; name=\"real\"";
        assert_eq!(disposition_attr(tricky, "name"), Some("real".into()));
    }

    #[test]
    fn publish_plan_parses_a_full_valid_body() {
        let manifest = serde_json::json!({
            "PackageVersion": "1.0.0",
            "Publisher": "Acme",
            "PackageName": "Widget",
            "ShortDescription": "A widget",
            "License": "MIT",
            "Architecture": "x64",
            "InstallerType": "exe",
            "Scope": "machine",
        });
        let content_type = format!("multipart/form-data; boundary={TEST_BOUNDARY}");
        let body = multipart_body(
            &serde_json::to_string(&manifest).unwrap(),
            &[9, 9, 9],
            "widget-1.0.0.exe",
        );
        let plan = parse_winget_publish_request("Acme.Widget", Some(&content_type), &body)
            .expect("parses");
        assert_eq!(plan.package_identifier, "Acme.Widget");
        assert_eq!(plan.version, "1.0.0");
        assert_eq!(plan.filename, "widget-1.0.0.exe");
        assert_eq!(plan.installer_bytes.as_ref(), &[9, 9, 9]);
        assert_eq!(plan.metadata_base["architecture"], "x64");
        assert_eq!(plan.metadata_base["scope"], "machine");
        assert_eq!(plan.metadata_base["publisher"], "Acme");
        assert_eq!(plan.metadata_base["packageName"], "Widget");
        assert_eq!(plan.metadata_base["filename"], "widget-1.0.0.exe");

        // Sanitized fallback when the upload filename is unusable.
        let body =
            multipart_body(&serde_json::to_string(&manifest).unwrap(), &[1, 2, 3], "_widget.exe");
        let plan = parse_winget_publish_request("Acme.Widget", Some(&content_type), &body)
            .expect("parses");
        assert_eq!(plan.filename, DEFAULT_INSTALLER_FILENAME);
    }

    #[test]
    fn publish_plan_rejects_each_broken_shape_with_ts_messages() {
        let mismatched_manifest = serde_json::json!({
            "PackageVersion": "1.0.0", "Publisher": "Acme", "PackageName": "Gadget",
        });
        let content_type = format!("multipart/form-data; boundary={TEST_BOUNDARY}");

        let mismatched =
            multipart_body(&serde_json::to_string(&mismatched_manifest).unwrap(), &[1], "a.bin");
        let err = parse_winget_publish_request("Acme.Widget", Some(&content_type), &mismatched)
            .err()
            .unwrap();
        assert_eq!(
            err.message,
            "PackageIdentifier must equal Publisher.PackageName from the manifest"
        );
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        let err = parse_winget_publish_request("Acme.Widget", Some("application/json"), &[])
            .err()
            .unwrap();
        assert_eq!(err.message, "expected multipart/form-data publish body");

        let no_manifest = {
            let mut body = Vec::new();
            body.extend_from_slice(format!("--{TEST_BOUNDARY}\r\n").as_bytes());
            body.extend_from_slice(
                b"Content-Disposition: form-data; name=\"installer\"; \
                  filename=\"a.bin\"\r\n\r\n",
            );
            body.extend_from_slice(&[1]);
            body.extend_from_slice(format!("\r\n--{TEST_BOUNDARY}--\r\n").as_bytes());
            body
        };
        let err = parse_winget_publish_request("Acme.Widget", Some(&content_type), &no_manifest)
            .err()
            .unwrap();
        assert_eq!(err.message, "missing manifest part");

        let bad_json = multipart_body("{oops", &[1], "a.bin");
        let err = parse_winget_publish_request("Acme.Widget", Some(&content_type), &bad_json)
            .err()
            .unwrap();
        assert_eq!(err.message, "manifest part is not valid JSON");

        let minimal_manifest = serde_json::json!({
            "PackageVersion": "1", "Publisher": "Acme", "PackageName": "W",
        });
        // No `installer` field at all.
        let manifest_only = {
            let mut body = Vec::new();
            body.extend_from_slice(format!("--{TEST_BOUNDARY}\r\n").as_bytes());
            body.extend_from_slice(b"Content-Disposition: form-data; name=\"manifest\"\r\n\r\n");
            body.extend_from_slice(serde_json::to_string(&minimal_manifest).unwrap().as_bytes());
            body.extend_from_slice(format!("\r\n--{TEST_BOUNDARY}--\r\n").as_bytes());
            body
        };
        let err = parse_winget_publish_request("Acme.W", Some(&content_type), &manifest_only)
            .err()
            .unwrap();
        assert_eq!(err.message, "missing installer part");

        // An empty installer File is rejected separately.
        let empty_installer =
            multipart_body(&serde_json::to_string(&minimal_manifest).unwrap(), &[], "a.bin");
        let err = parse_winget_publish_request("Acme.W", Some(&content_type), &empty_installer)
            .err()
            .unwrap();
        assert_eq!(err.message, "installer part is empty");
    }

    #[test]
    fn published_metadata_joins_plan_and_stored_digest() {
        let stored = registry::StoredBlob {
            digest: concat!(
                "sha256:",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            )
            .into(),
            size: 4,
            deduped: false,
            ref_created: true,
            blob_ref_id: "ref_1".into(),
        };
        let base = serde_json::json!({ "publisher": "Acme", "filename": "widget.exe" });
        let merged = build_winget_published_metadata(base, &stored);
        assert_eq!(merged["installerDigest"], stored.digest);
        assert_eq!(
            merged["installerSha256"],
            "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
        );
        assert_eq!(merged["publisher"], "Acme");
    }

    #[test]
    fn requested_version_extracts_and_rejects_via_param_rules() {
        assert_eq!(WingetAdapter::requested_version(None).unwrap(), None);
        assert_eq!(
            WingetAdapter::requested_version(Some("Version=2.0.0")).unwrap().as_deref(),
            Some("2.0.0")
        );
        assert_eq!(WingetAdapter::requested_version(Some("Version=")).unwrap(), None);
        assert_eq!(WingetAdapter::requested_version(Some("other=1")).unwrap(), None);
        let err = WingetAdapter::requested_version(Some("Version=bad%20version")).err().unwrap();
        assert_eq!(err.status, StatusCode::NOT_FOUND);
        assert_eq!(err.code, RegistryErrorCode::ManifestUnknown);
        assert_eq!(err.message, "invalid PackageVersion");
    }

    #[test]
    fn identifier_recovery_prefers_publisher_package_casing() {
        assert_eq!(WingetAdapter::identifier_for("acme.widget", &meta()), "Acme.Widget");
        let drifted = meta_json(serde_json::json!({ "publisher": "Other" }));
        let parsed = parse_winget_version_meta(Some(&drifted)).unwrap();
        assert_eq!(WingetAdapter::identifier_for("acme.widget", &parsed), "acme.widget");
    }

    #[test]
    fn route_table_and_descriptor_match_the_ts_declaration() {
        let adapter = WingetAdapter;
        let routes: Vec<(String, String, String, bool)> = adapter
            .routes()
            .into_iter()
            .map(|entry| {
                (
                    entry.method.to_string(),
                    entry.pattern.to_string(),
                    entry.handler_id.to_string(),
                    entry.flags.searchable,
                )
            })
            .collect();
        assert_eq!(
            routes,
            vec![
                ("GET".into(), "/api/information".into(), "information".into(), false),
                ("POST".into(), "/api/manifestSearch".into(), "search".into(), true),
                (
                    "GET".into(),
                    "/api/packageManifests/:packageIdentifier".into(),
                    "packageManifests".into(),
                    false
                ),
                (
                    "PUT".into(),
                    "/api/packageManifests/:packageIdentifier".into(),
                    "publish".into(),
                    false
                ),
                (
                    "GET".into(),
                    "/api/installers/:packageIdentifier/:version/:filename".into(),
                    "download".into(),
                    false
                ),
            ]
        );
        assert_eq!(adapter.descriptor().id, "winget");
        assert_eq!(adapter.descriptor().display_name, "winget");
        assert_eq!(adapter.descriptor().mount_segment, "winget");
        assert!(adapter.descriptor().aliases.is_empty());
        assert!(adapter.descriptor().capabilities.virtualizable);
        assert!(!adapter.descriptor().capabilities.content_addressable);
        assert!(!adapter.descriptor().capabilities.proxyable);
        assert!(!adapter.descriptor().capabilities.resumable_uploads);
        assert_eq!(adapter.descriptor().error_response_kind, ErrorResponseKind::SingleError);
        assert!(adapter.descriptor().compressible_content_types.is_empty());
    }
}
