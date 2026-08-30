//! Terraform registry — port of `packages/registry-terraform/src`
//! (`terraform-adapter.ts`, `terraform-validation.ts`, `terraform-modules.ts`,
//! `terraform-providers.ts`, `terraform-publish.ts`).
//!
//! Serves the Module Registry Protocol (`/v1/modules/...`), the Provider
//! Registry Protocol (`/v1/providers/...`), a hootifactory multipart publish
//! extension (`PUT`), and the service-discovery document
//! (`/.well-known/terraform.json`) both repo-mounted and as an app-level route.
//!
//! Deviations from TS (documented):
//! - Publish bodies buffer through `axum::body::to_bytes` capped at
//!   `limits.max_upload_bytes` (413 beyond) instead of streaming; parsing and
//!   status codes are unchanged.
//! - The provider publish's `extraScans` per-platform zip scan intents have no
use std::future::Future;
use std::sync::Arc;

use axum::body::Body;
use bytes::Bytes;
use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use http::{HeaderMap, HeaderValue, StatusCode};
use percent_encoding::AsciiSet;
use registry::{
    AppRoute, AssetWriteInput, AuthChallenge, Capabilities, CommitOutcome, CommitVersionBlobInput,
    ErrorResponseKind, FindOrCreatePackageInput, ModuleDescriptor, NewPackageRef, PackageHandle,
    PackageParamOptions, PackageRow, PackageRuleOptions, Permission, PermissionInput,
    PublishImmutableVersionBlobInput, RegistryPlugin, RegistryRequest, RegistryResponse,
    RequestCtx, RouteEntry, RouteMatch, ScanProvider, ScanTag, ServeBlobRefKey,
    ServeRegistryBlobOptions, StoreBlobWithRefInput, StoredBlob, basic_auth_challenge, by_params,
    package_rule, publish_immutable_version_blob_response, registry_error_to_module_response,
    serve_registry_blob, text_response_with_etag,
};
use serde::Deserialize;

const MOUNT_SEGMENT: &str = "terraform";
const MODULE_BLOB_KIND: &str = "terraform_module";
const PROVIDER_ZIP_KIND: &str = "terraform_provider";
const PROVIDER_SHASUMS_KIND: &str = "terraform_provider_shasums";
const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";
const ARCHIVE_MEDIA_TYPE: &str = "application/gzip";
const ZIP_MEDIA_TYPE: &str = "application/zip";
const SHASUMS_MEDIA_TYPE: &str = "text/plain; charset=utf-8";

/// Async success-hook closure passed to publish-response builders.
type PublishHook = Arc<
    dyn Fn(
            &registry::PublishSuccess,
        ) -> std::pin::Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
        + Send
        + Sync,
>;

/// `encodeURIComponent`: everything except `A-Z a-z 0-9 - _ . ! ~ * ' ( )`.
fn component_set() -> &'static AsciiSet {
    use percent_encoding::NON_ALPHANUMERIC;
    static SET: std::sync::LazyLock<&'static AsciiSet> = std::sync::LazyLock::new(|| {
        let set = NON_ALPHANUMERIC
            .remove(b'-')
            .remove(b'_')
            .remove(b'.')
            .remove(b'!')
            .remove(b'~')
            .remove(b'*')
            .remove(b'\'')
            .remove(b'(')
            .remove(b')');
        Box::leak(Box::new(set))
    });
    &SET
}

fn encode_component(value: &str) -> String {
    percent_encoding::utf8_percent_encode(value, component_set()).to_string()
}

// ---- validation (terraform-validation.ts) -------------------------------------

/// Terraform namespace/name/system/type identifiers: letters, digits, dashes,
/// underscores; must start with an alphanumeric. 1..=128 chars.
pub fn is_valid_terraform_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Terraform versions: `MAJOR.MINOR.PATCH` with optional `-prerelease` and
/// `+build` metadata, no leading `v`. 1..=256 chars.
pub fn is_valid_terraform_version(value: &str) -> bool {
    fn digits_run(rest: &[u8]) -> Option<usize> {
        let end = rest.iter().position(|b| !b.is_ascii_digit()).unwrap_or(rest.len());
        (end > 0).then_some(end)
    }
    fn meta_run(rest: &[u8]) -> Option<usize> {
        let end = rest
            .iter()
            .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')))
            .unwrap_or(rest.len());
        (end > 0).then_some(end)
    }
    if value.is_empty() || value.len() > 256 {
        return false;
    }
    let bytes = value.as_bytes();
    // Three dot-separated numeric components.
    let mut pos = 0;
    for component in 0..3 {
        if component > 0 {
            if bytes.get(pos) != Some(&b'.') {
                return false;
            }
            pos += 1;
        }
        match digits_run(&bytes[pos..]) {
            Some(len) => pos += len,
            None => return false,
        }
    }
    // Optional `-prerelease`.
    if bytes.get(pos) == Some(&b'-') {
        pos += 1;
        match meta_run(&bytes[pos..]) {
            Some(len) => pos += len,
            None => return false,
        }
    }
    // Optional `+build`.
    if bytes.get(pos) == Some(&b'+') {
        pos += 1;
        match meta_run(&bytes[pos..]) {
            Some(len) => pos += len,
            None => return false,
        }
    }
    pos == bytes.len()
}

/// OS/arch keywords (`linux`, `amd64`): lowercase letters/digits/underscore,
/// 1..=64 chars.
pub fn is_valid_platform_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Provider wire protocol versions `MAJOR.MINOR`, 1..=16 chars.
pub fn is_valid_protocol(value: &str) -> bool {
    fn digits(bytes: &[u8]) -> bool {
        !bytes.is_empty() && bytes.iter().all(|b| b.is_ascii_digit())
    }
    value.len() >= 3
        && value.len() <= 16
        && value
            .split_once('.')
            .is_some_and(|(major, minor)| digits(major.as_bytes()) && digits(minor.as_bytes()))
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_sha256_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| is_lower_hex(hex, 64))
}

/// Published artifact filenames echo verbatim into download descriptors and
/// metadata: no path separators, 1..=512 chars.
pub fn is_valid_artifact_filename(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.contains('/') && !value.contains('\\')
}

/// Per-version metadata stored for a published module (loose read schema).
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct TerraformModuleVersionMeta {
    pub kind: &'static str,
    pub namespace: String,
    pub name: String,
    pub system: String,
    pub version: String,
    #[serde(rename = "blobDigest")]
    pub blob_digest: String,
    pub sha256: String,
    pub filename: String,
}

/// One published platform binary of a provider version (strict inner schema).
#[derive(Clone, Debug, PartialEq, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerraformProviderPlatform {
    pub os: String,
    pub arch: String,
    pub filename: String,
    #[serde(rename = "blobDigest")]
    pub blob_digest: String,
    pub shasum: String,
}

/// A GPG signing key advertised in a provider download response.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct TerraformSigningKey {
    #[serde(rename = "keyId")]
    pub key_id: String,
    #[serde(rename = "asciiArmor")]
    pub ascii_armor: String,
}

/// Per-version metadata stored for a published provider (loose read schema).
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct TerraformProviderVersionMeta {
    pub kind: &'static str,
    pub namespace: String,
    #[serde(rename = "type")]
    pub provider_type: String,
    pub version: String,
    pub protocols: Vec<String>,
    pub platforms: Vec<TerraformProviderPlatform>,
    #[serde(rename = "shasumsDigest")]
    pub shasums_digest: String,
    #[serde(rename = "shasumsFilename")]
    pub shasums_filename: String,
    #[serde(rename = "shasumsSignatureDigest", skip_serializing_if = "Option::is_none")]
    pub shasums_signature_digest: Option<String>,
    #[serde(rename = "shasumsSignatureFilename", skip_serializing_if = "Option::is_none")]
    pub shasums_signature_filename: Option<String>,
    #[serde(rename = "signingKeys", skip_serializing_if = "Option::is_none")]
    pub signing_keys: Option<Vec<TerraformSigningKey>>,
}

/// Parse stored module metadata (`None` on any shape violation).
pub fn parse_terraform_module_version_meta(
    value: Option<&serde_json::Value>,
) -> Option<TerraformModuleVersionMeta> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Raw {
        kind: String,
        namespace: String,
        name: String,
        system: String,
        version: String,
        blob_digest: String,
        sha256: String,
        filename: String,
    }
    let raw: Raw = serde_json::from_value(value?.clone()).ok()?;
    let valid = raw.kind == "module"
        && is_valid_terraform_identifier(&raw.namespace)
        && is_valid_terraform_identifier(&raw.name)
        && is_valid_terraform_identifier(&raw.system)
        && is_valid_terraform_version(&raw.version)
        && is_sha256_digest(&raw.blob_digest)
        && is_lower_hex(&raw.sha256, 64)
        && is_valid_artifact_filename(&raw.filename);
    valid.then_some(TerraformModuleVersionMeta {
        kind: "module",
        namespace: raw.namespace,
        name: raw.name,
        system: raw.system,
        version: raw.version,
        blob_digest: raw.blob_digest,
        sha256: raw.sha256,
        filename: raw.filename,
    })
}

/// Parse stored provider metadata (`None` on any shape violation).
pub fn parse_terraform_provider_version_meta(
    value: Option<&serde_json::Value>,
) -> Option<TerraformProviderVersionMeta> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Raw {
        kind: String,
        namespace: String,
        #[serde(rename = "type")]
        provider_type: String,
        version: String,
        protocols: Vec<String>,
        platforms: Vec<TerraformProviderPlatform>,
        shasums_digest: String,
        shasums_filename: String,
        shasums_signature_digest: Option<String>,
        shasums_signature_filename: Option<String>,
        signing_keys: Option<Vec<SigningKeyRaw>>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct SigningKeyRaw {
        key_id: String,
        ascii_armor: String,
    }
    let raw: Raw = serde_json::from_value(value?.clone()).ok()?;
    let platforms_ok = !raw.platforms.is_empty()
        && raw.platforms.len() <= 256
        && raw.platforms.iter().all(|p| {
            is_valid_platform_token(&p.os)
                && is_valid_platform_token(&p.arch)
                && is_valid_artifact_filename(&p.filename)
                && is_sha256_digest(&p.blob_digest)
                && is_lower_hex(&p.shasum, 64)
        });
    let keys_ok = raw.signing_keys.as_ref().is_none_or(|keys| {
        keys.len() <= 32
            && keys.iter().all(|k| {
                !k.key_id.is_empty()
                    && k.key_id.len() <= 64
                    && !k.ascii_armor.is_empty()
                    && k.ascii_armor.len() <= 100_000
            })
    });
    let optional_file =
        |o: &Option<String>| o.as_ref().is_none_or(|s| is_valid_artifact_filename(s));
    let valid = raw.kind == "provider"
        && is_valid_terraform_identifier(&raw.namespace)
        && is_valid_terraform_identifier(&raw.provider_type)
        && is_valid_terraform_version(&raw.version)
        && !raw.protocols.is_empty()
        && raw.protocols.len() <= 32
        && raw.protocols.iter().all(|p| is_valid_protocol(p))
        && platforms_ok
        && is_sha256_digest(&raw.shasums_digest)
        && is_valid_artifact_filename(&raw.shasums_filename)
        && raw.shasums_signature_digest.as_ref().is_none_or(|d| is_sha256_digest(d))
        && optional_file(&raw.shasums_signature_filename)
        && keys_ok;
    valid.then_some(TerraformProviderVersionMeta {
        kind: "provider",
        namespace: raw.namespace,
        provider_type: raw.provider_type,
        version: raw.version,
        protocols: raw.protocols,
        platforms: raw.platforms,
        shasums_digest: raw.shasums_digest,
        shasums_filename: raw.shasums_filename,
        shasums_signature_digest: raw.shasums_signature_digest,
        shasums_signature_filename: raw.shasums_signature_filename,
        signing_keys: raw.signing_keys.map(|keys| {
            keys.into_iter()
                .map(|k| TerraformSigningKey { key_id: k.key_id, ascii_armor: k.ascii_armor })
                .collect()
        }),
    })
}

/// Build the service-discovery document text for a mount path, byte-exact with
/// the TS `JSON.stringify` output. The bases MUST include the full repository
/// mount path because terraform resolves them relative to the host-level
/// discovery URL and appends `<namespace>/<name>/<system>` directly.
pub fn build_terraform_discovery_doc(mount_path: &str) -> String {
    // Trim leading/trailing slashes linearly (no anchored regex over
    // caller-supplied input).
    let start = mount_path.bytes().take_while(|&b| b == b'/').count();
    let trimmed_end = mount_path.trim_end_matches('/');
    let base = &mount_path[start.min(trimmed_end.len())..trimmed_end.len()];
    format!("{{\"modules.v1\":\"/{base}/v1/modules/\",\"providers.v1\":\"/{base}/v1/providers/\"}}")
}

// ---- packages/scopes (terraform-modules.ts / terraform-providers.ts) ----------

/// Package name a module is stored under: `module/<namespace>/<name>/<system>`.
pub fn module_package_name(namespace: &str, name: &str, system: &str) -> String {
    format!("module/{namespace}/{name}/{system}")
}

/// Stable blob-ref scope for a published module archive.
pub fn module_blob_scope(namespace: &str, name: &str, system: &str, version: &str) -> String {
    format!("{namespace}/{name}/{system}@{version}")
}

/// Package name a provider is stored under: `provider/<namespace>/<type>`.
pub fn provider_package_name(namespace: &str, provider_type: &str) -> String {
    format!("provider/{namespace}/{provider_type}")
}

/// Blob-ref scope for one published provider platform zip.
pub fn provider_zip_scope(
    namespace: &str,
    provider_type: &str,
    version: &str,
    os: &str,
    arch: &str,
) -> String {
    format!("{namespace}/{provider_type}@{version}/{os}_{arch}")
}

/// Blob-ref scope for a provider version's SHASUMS (or its signature) file.
pub fn provider_shasums_scope(
    namespace: &str,
    provider_type: &str,
    version: &str,
    suffix: &str,
) -> String {
    format!("{namespace}/{provider_type}@{version}/{suffix}")
}

/// Every CAS digest a stored provider version references, de-duplicated in
/// first-seen order (shasums, platforms, signature).
pub fn provider_referenced_digests(meta: &TerraformProviderVersionMeta) -> Vec<String> {
    let mut out = vec![meta.shasums_digest.clone()];
    for platform in &meta.platforms {
        if !out.contains(&platform.blob_digest) {
            out.push(platform.blob_digest.clone());
        }
    }
    if let Some(sig) = &meta.shasums_signature_digest
        && !out.contains(sig)
    {
        out.push(sig.clone());
    }
    out
}

// ---- publish parsing (terraform-publish.ts) ------------------------------------

struct MultipartPart {
    name: Option<String>,
    filename: Option<String>,
    data: Bytes,
}

/// Extract the multipart boundary from a content-type header value
/// (`(?:^|;)\s*boundary=(?:"([^"]+)"|([^;]+))`, case-insensitive).
pub fn multipart_boundary(content_type: &str) -> Option<String> {
    for segment in content_type.split(';') {
        let segment = segment.trim_start();
        let rest = if segment.len() >= 9 && segment[..9].eq_ignore_ascii_case("boundary=") {
            &segment[9..]
        } else {
            continue;
        };
        let rest = rest.trim();
        if let Some(quoted) = rest.strip_prefix('"') {
            let end = quoted.find('"')?;
            return Some(quoted[..end].to_string());
        }
        return Some(rest.trim_end().to_string());
    }
    None
}

/// A `Content-Disposition` header parameter (`name=` / `filename=`), matching
/// the TS regex `(?:^|;)\s*param=(?:"([^"]*)"|([^;]+))` case-insensitively.
fn disposition_param(headers: &str, param: &str) -> Option<String> {
    for line in headers.split("\r\n") {
        if !line.to_ascii_lowercase().starts_with("content-disposition:") {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let mut from = 0usize;
        while let Some(rel) = lower[from..].find(param) {
            let at = from + rel;
            // The parameter must start a segment: line start or `;`, with only
            // whitespace between that delimiter and the parameter name.
            let segment_start = lower[..at].rfind(';').map_or(0, |i| i + 1);
            if lower[segment_start..at].bytes().all(|b| b.is_ascii_whitespace()) {
                let after = &line[at + param.len()..];
                if let Some(value) = after.strip_prefix('=') {
                    let value = value.trim_start();
                    if let Some(quoted) = value.strip_prefix('"') {
                        if let Some(end) = quoted.find('"') {
                            return Some(quoted[..end].to_string());
                        }
                    } else {
                        let end = value.find(';').unwrap_or(value.len());
                        let candidate = value[..end].trim();
                        if !candidate.is_empty() {
                            return Some(candidate.to_string());
                        }
                    }
                }
            }
            from = at + param.len();
        }
    }
    None
}

/// Split a multipart/form-data body into its named parts, mirroring the TS
/// byte-level scanner exactly (marker → CRLF → headers → data until
/// `\r\n--boundary`; closing `--` terminates).
fn parse_multipart_parts(boundary: &str, body: &[u8]) -> Vec<MultipartPart> {
    let marker = format!("--{boundary}").into_bytes();
    let delimiter = format!("\r\n--{boundary}").into_bytes();
    let crlf = b"\r\n";
    let mut parts = Vec::new();

    let find = |haystack: &[u8], needle: &[u8], from: usize| {
        haystack[from..].windows(needle.len()).position(|w| w == needle).map(|rel| rel + from)
    };

    // `cursor` always sits at the START of a `--boundary` marker when the loop
    // body begins; the first statement consumes it (TS: `cursor += marker.length`).
    let mut cursor = match find(body, &marker, 0) {
        Some(at) => at,
        None => return parts,
    };
    loop {
        cursor += marker.len();
        // A trailing `--` marks the closing boundary.
        if body.get(cursor) == Some(&b'-') && body.get(cursor + 1) == Some(&b'-') {
            break;
        }
        if find(body, crlf, cursor) != Some(cursor) {
            break;
        }
        cursor += crlf.len();
        let header_end = match find(body, b"\r\n\r\n", cursor) {
            Some(at) => at,
            None => break,
        };
        let headers = String::from_utf8_lossy(&body[cursor..header_end]).to_string();
        let data_start = header_end + 4;
        let next = match find(body, &delimiter, data_start) {
            Some(at) => at,
            None => break,
        };
        parts.push(MultipartPart {
            name: disposition_param(&headers, "name"),
            filename: disposition_param(&headers, "filename"),
            data: Bytes::copy_from_slice(&body[data_start..next]),
        });
        cursor = next + crlf.len();
    }
    parts
}

/// `{ error: <msg>, status }` shaped publish failure.
#[derive(Debug)]
struct PublishError {
    error: String,
    status: StatusCode,
}

fn error_json(err: &PublishError) -> RegistryResponse {
    json_status(err.status, serde_json::json!({ "error": err.error }))
}

fn json_status(status: StatusCode, body: serde_json::Value) -> RegistryResponse {
    let mut res = RegistryResponse::new(Body::from(serde_json::to_vec(&body).unwrap_or_default()));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, HeaderValue::from_static(JSON_CONTENT_TYPE));
    res
}

/// Locate a part by its form field name, falling back to its filename (the
/// `partName(part)` union of TS).
fn part_by_name<'a>(parts: &'a [MultipartPart], wanted: &str) -> Option<&'a MultipartPart> {
    parts.iter().find(|p| p.name.as_deref() == Some(wanted))
}

#[derive(Debug)]
struct ModulePublishPlan {
    version: String,
    archive: Bytes,
    filename: String,
}

/// Validate+resolve the module archive filename: uploaded name when present,
/// else `<namespace>-<name>-<system>-<version>.tar.gz`. Fails as a 400
/// NAME_INVALID-shaped error when neither passes the filename schema.
fn resolve_module_filename(
    uploaded: Option<&str>,
    fallback: String,
) -> Result<String, PublishError> {
    let raw = uploaded.filter(|s| !s.is_empty()).unwrap_or(&fallback);
    if is_valid_artifact_filename(raw) {
        Ok(raw.to_string())
    } else {
        Err(PublishError {
            error: "invalid artifact filename".into(),
            status: StatusCode::BAD_REQUEST,
        })
    }
}

/// Parse a module publish: multipart `manifest` (`{"version"}`) + `archive`
/// (tar.gz) part. Mirrors `parseTerraformModulePublishRequest`.
fn parse_module_publish_request(
    namespace: &str,
    name: &str,
    system: &str,
    content_type: Option<&str>,
    body: Bytes,
) -> Result<ModulePublishPlan, PublishError> {
    let bad_content = || PublishError {
        error: "expected multipart/form-data body".into(),
        status: StatusCode::BAD_REQUEST,
    };
    let content_type = content_type.unwrap_or_default();
    if content_type.is_empty() || content_type.len() > 512 {
        return Err(bad_content());
    }
    let boundary = multipart_boundary(content_type).ok_or_else(bad_content)?;

    let parts = parse_multipart_parts(&boundary, &body);
    let manifest_part =
        parts.iter().find(|p| p.name.as_deref() == Some("manifest")).ok_or_else(|| {
            PublishError {
                error: "missing 'manifest' part".into(),
                status: StatusCode::BAD_REQUEST,
            }
        })?;
    let manifest_json: serde_json::Value =
        serde_json::from_slice(&manifest_part.data).map_err(|_| PublishError {
            error: "'manifest' part is not valid JSON".into(),
            status: StatusCode::BAD_REQUEST,
        })?;
    let version = manifest_json
        .get("version")
        .and_then(serde_json::Value::as_str)
        .filter(|v| is_valid_terraform_version(v))
        .ok_or_else(|| PublishError {
            error: "invalid Terraform manifest".into(),
            status: StatusCode::BAD_REQUEST,
        })?
        .to_string();

    let archive_part =
        parts.iter().find(|p| p.name.as_deref() == Some("archive")).ok_or_else(|| {
            PublishError { error: "missing 'archive' part".into(), status: StatusCode::BAD_REQUEST }
        })?;
    let filename = resolve_module_filename(
        archive_part.filename.as_deref(),
        format!("{namespace}-{name}-{system}-{version}.tar.gz"),
    )?;
    Ok(ModulePublishPlan { version, archive: archive_part.data.clone(), filename })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SigningKeyManifestRaw {
    key_id: String,
    ascii_armor: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlatformManifestRaw {
    os: String,
    arch: String,
    filename: String,
    shasum: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
struct ProviderManifestRaw {
    version: String,
    protocols: Vec<String>,
    platforms: Vec<PlatformManifestRaw>,
    shasums: String,
    shasums_signature: Option<String>,
    signing_keys: Option<Vec<SigningKeyManifestRaw>>,
}

#[derive(Debug)]
struct ProviderPublishPlan {
    version: String,
    protocols: Vec<String>,
    platforms: Vec<ProviderPlatformUpload>,
    shasums_filename: String,
    shasums_data: Bytes,
    shasums_signature: Option<(String, Bytes)>,
    signing_keys: Vec<TerraformSigningKey>,
}

#[derive(Debug)]
struct ProviderPlatformUpload {
    os: String,
    arch: String,
    filename: String,
    shasum: String,
    zip: Bytes,
}

/// Parse a provider publish: multipart `manifest` describing version +
/// protocols + per-platform builds, one zip part per platform named by its
/// filename, a `SHASUMS` part, and an optional `SHASUMS.sig` part.
fn parse_provider_publish_request(
    content_type: Option<&str>,
    body: Bytes,
) -> Result<ProviderPublishPlan, PublishError> {
    let invalid_manifest = || PublishError {
        error: "invalid Terraform manifest".into(),
        status: StatusCode::BAD_REQUEST,
    };
    let bad_content = || PublishError {
        error: "expected multipart/form-data body".into(),
        status: StatusCode::BAD_REQUEST,
    };
    let content_type = content_type.unwrap_or_default();
    if content_type.is_empty() || content_type.len() > 512 {
        return Err(bad_content());
    }
    let boundary = multipart_boundary(content_type).ok_or_else(bad_content)?;
    let parts = parse_multipart_parts(&boundary, &body);

    let manifest_part =
        parts.iter().find(|p| p.name.as_deref() == Some("manifest")).ok_or_else(|| {
            PublishError {
                error: "missing 'manifest' part".into(),
                status: StatusCode::BAD_REQUEST,
            }
        })?;
    let manifest_json: serde_json::Value =
        serde_json::from_slice(&manifest_part.data).map_err(|_| PublishError {
            error: "'manifest' part is not valid JSON".into(),
            status: StatusCode::BAD_REQUEST,
        })?;
    let raw: ProviderManifestRaw =
        serde_json::from_value(manifest_json).map_err(|_| invalid_manifest())?;

    let valid = is_valid_terraform_version(&raw.version)
        && !raw.protocols.is_empty()
        && raw.protocols.len() <= 32
        && raw.protocols.iter().all(|p| is_valid_protocol(p))
        && !raw.platforms.is_empty()
        && raw.platforms.len() <= 256
        && raw.platforms.iter().all(|p| {
            is_valid_platform_token(&p.os)
                && is_valid_platform_token(&p.arch)
                && is_valid_artifact_filename(&p.filename)
                && is_lower_hex(&p.shasum, 64)
        })
        && is_valid_artifact_filename(&raw.shasums)
        && raw.shasums_signature.as_ref().is_none_or(|f| is_valid_artifact_filename(f))
        && raw.signing_keys.as_ref().is_none_or(|keys| {
            keys.len() <= 32
                && keys.iter().all(|k| {
                    !k.key_id.is_empty()
                        && k.key_id.len() <= 64
                        && !k.ascii_armor.is_empty()
                        && k.ascii_armor.len() <= 100_000
                })
        });
    if !valid {
        return Err(invalid_manifest());
    }

    let mut platforms = Vec::with_capacity(raw.platforms.len());
    for platform in &raw.platforms {
        let zip_part = part_by_name(&parts, &platform.filename).ok_or_else(|| PublishError {
            error: format!("missing zip part '{}'", platform.filename),
            status: StatusCode::BAD_REQUEST,
        })?;
        platforms.push(ProviderPlatformUpload {
            os: platform.os.clone(),
            arch: platform.arch.clone(),
            filename: platform.filename.clone(),
            shasum: platform.shasum.clone(),
            zip: zip_part.data.clone(),
        });
    }

    let shasums_part = part_by_name(&parts, &raw.shasums).ok_or_else(|| PublishError {
        error: format!("missing SHASUMS part '{}'", raw.shasums),
        status: StatusCode::BAD_REQUEST,
    })?;

    let shasums_signature = match &raw.shasums_signature {
        Some(sig_name) => {
            let sig_part = part_by_name(&parts, sig_name).ok_or_else(|| PublishError {
                error: format!("missing SHASUMS signature part '{sig_name}'"),
                status: StatusCode::BAD_REQUEST,
            })?;
            Some((sig_name.clone(), sig_part.data.clone()))
        }
        None => None,
    };

    Ok(ProviderPublishPlan {
        version: raw.version,
        protocols: raw.protocols,
        platforms,
        shasums_filename: raw.shasums,
        shasums_data: shasums_part.data.clone(),
        shasums_signature,
        signing_keys: raw
            .signing_keys
            .unwrap_or_default()
            .into_iter()
            .map(|k| TerraformSigningKey { key_id: k.key_id, ascii_armor: k.ascii_armor })
            .collect(),
    })
}

// ---- read side (terraform-modules.ts / terraform-providers.ts) -----------------

async fn live_metas<T>(
    ctx: &RequestCtx,
    pkg: &PackageHandle,
    parse: impl Fn(Option<&serde_json::Value>) -> Option<T>,
) -> Result<Vec<T>, RegistryError> {
    let rows = ctx.data.list_live_versions(pkg, registry::ListVersionsOpts::default()).await?;
    Ok(rows.into_iter().filter_map(|row| parse(Some(&row.metadata))).collect())
}

fn not_found() -> RegistryError {
    Errors::not_found(None)
}

fn hex_of_digest(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}

// ---- plugin --------------------------------------------------------------------

/// The Terraform registry adapter.
#[derive(Debug)]
pub struct TerraformAdapter;

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    id: "terraform",
    display_name: "Terraform",
    mount_segment: MOUNT_SEGMENT,
    aliases: &[],
    // Virtualizable only: no proxyIngest/upstream mirror exists to back a
    // proxyable claim.
    capabilities: Capabilities::from_overrides(false, false, false, true),
    accepts_registry_bearer_token: false,
    api_key_headers: &[],
    error_response_kind: ErrorResponseKind::SingleError,
    // TS declares compressibleHandlers (handler ids) without content types;
    // the Rust descriptor carries content types only.
    compressible_content_types: &[],
};

impl TerraformAdapter {
    async fn require_package(
        &self,
        ctx: &RequestCtx,
        name: &str,
    ) -> Result<PackageRow, RegistryError> {
        ctx.data
            .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, name)
            .await?
            .ok_or_else(not_found)
    }

    /// `GET /.well-known/terraform.json` — the authoritative per-repo discovery
    /// document built from `ctx.repo.mount_path`.
    fn discovery(&self, req_headers: &HeaderMap, ctx: &RequestCtx) -> RegistryResponse {
        let doc = build_terraform_discovery_doc(&ctx.repo.mount_path);
        text_response_with_etag(req_headers, &doc, &[("content-type", JSON_CONTENT_TYPE)])
    }

    async fn module_versions(
        &self,
        namespace: &str,
        name: &str,
        system: &str,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let pkg = self.require_package(ctx, &module_package_name(namespace, name, system)).await?;
        let metas =
            live_metas(ctx, &PackageHandle::from(&pkg), parse_terraform_module_version_meta)
                .await?;
        if metas.is_empty() {
            return Err(not_found());
        }
        let versions: Vec<serde_json::Value> =
            metas.iter().map(|meta| serde_json::json!({ "version": meta.version })).collect();
        Ok(registry::json_response_with_etag(
            req_headers,
            &serde_json::json!({ "modules": [{ "versions": versions }] }),
        ))
    }

    async fn find_live_module(
        &self,
        ctx: &RequestCtx,
        namespace: &str,
        name: &str,
        system: &str,
        version: &str,
    ) -> Result<Option<TerraformModuleVersionMeta>, RegistryError> {
        let pkg_name = module_package_name(namespace, name, system);
        let Some(pkg) =
            ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &pkg_name).await?
        else {
            return Ok(None);
        };
        let row = ctx.data.find_live_version(&PackageHandle::from(&pkg), version).await?;
        Ok(row.and_then(|row| parse_terraform_module_version_meta(Some(&row.metadata))))
    }

    /// `GET .../:version/download` — 204 redirecting go-getter at the hosted
    /// archive URL via `X-Terraform-Get` (the `?archive=tar.gz` hint is what
    /// makes go-getter extract the gzip tarball).
    async fn module_download_redirect(
        &self,
        namespace: &str,
        name: &str,
        system: &str,
        version: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let meta = self
            .find_live_module(ctx, namespace, name, system, version)
            .await?
            .ok_or_else(not_found)?;
        let archive_url = format!(
            "{}/{}/v1/modules/{}/{}/{}/{}/archive?archive=tar.gz",
            ctx.base_url,
            ctx.repo.mount_path,
            encode_component(namespace),
            encode_component(name),
            encode_component(system),
            encode_component(&meta.version),
        );
        let mut res = RegistryResponse::new(Body::empty());
        *res.status_mut() = StatusCode::NO_CONTENT;
        res.headers_mut().insert(
            http::HeaderName::from_static("x-terraform-get"),
            HeaderValue::from_str(&archive_url).map_err(|_| Errors::not_found(None))?,
        );
        Ok(res)
    }

    /// `GET .../:version/archive` — serve the module archive blob.
    async fn module_archive(
        &self,
        namespace: &str,
        name: &str,
        system: &str,
        version: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let meta = self
            .find_live_module(ctx, namespace, name, system, version)
            .await?
            .ok_or_else(not_found)?;
        serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest: meta.blob_digest,
                kind: MODULE_BLOB_KIND.into(),
                scope: module_blob_scope(namespace, name, system, version),
                content_type: ARCHIVE_MEDIA_TYPE.into(),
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

    /// `PUT /v1/modules/:namespace/:name/:system` — publish a module version
    /// archive (multipart manifest + archive).
    #[expect(
        clippy::too_many_lines,
        reason = "linear publish transaction keeps protocol ordering auditable"
    )]
    async fn module_publish(
        &self,
        namespace: &str,
        name: &str,
        system: &str,
        content_type: Option<&str>,
        body: Body,
        ctx: RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let data = match axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await {
            Ok(data) => data,
            Err(_) => {
                return Ok(error_json(&PublishError {
                    error: "payload too large".into(),
                    status: StatusCode::PAYLOAD_TOO_LARGE,
                }));
            }
        };
        let plan = match parse_module_publish_request(namespace, name, system, content_type, data) {
            Ok(plan) => plan,
            Err(err) => return Ok(error_json(&err)),
        };
        let package_name = module_package_name(namespace, name, system);
        let scope = module_blob_scope(namespace, name, system, &plan.version);

        let success_ns = namespace.to_string();
        let success_name = name.to_string();
        let success_system = system.to_string();
        let success_version = plan.version.clone();
        let success_fn: PublishHook = Arc::new(move |_success| {
            let body = serde_json::json!({
                "ok": true,
                "namespace": success_ns,
                "name": success_name,
                "system": success_system,
                "version": success_version,
            });
            Box::pin(async move { json_status(StatusCode::CREATED, body) })
        });

        let metadata_ns = namespace.to_string();
        let metadata_name = name.to_string();
        let metadata_system = system.to_string();
        let metadata_version = plan.version.clone();
        let metadata_filename = plan.filename.clone();
        publish_immutable_version_blob_response(
            &ctx,
            PublishImmutableVersionBlobInput {
                package: NewPackageRef { name: package_name.clone(), namespace: None },
                version: plan.version.clone(),
                blob: StoreBlobWithRefInput {
                    data: plan.archive.clone(),
                    media_type: Some(ARCHIVE_MEDIA_TYPE.into()),
                    kind: MODULE_BLOB_KIND.into(),
                    scope: scope.clone(),
                    asset: None,
                },
                kind: MODULE_BLOB_KIND.into(),
                scope: scope.clone(),
                metadata_fn: Arc::new(move |stored: &StoredBlob| {
                    serde_json::to_value(TerraformModuleVersionMeta {
                        kind: "module",
                        namespace: metadata_ns.clone(),
                        name: metadata_name.clone(),
                        system: metadata_system.clone(),
                        version: metadata_version.clone(),
                        blob_digest: stored.digest.clone(),
                        sha256: hex_of_digest(&stored.digest).to_string(),
                        filename: metadata_filename.clone(),
                    })
                    .unwrap_or(serde_json::Value::Null)
                }),
                size_bytes: plan.archive.len() as i64,
                scan: ScanTag {
                    name: Some(package_name),
                    version: Some(plan.version.clone()),
                    media_type: Some(ARCHIVE_MEDIA_TYPE.into()),
                },
                asset_fn: Some({
                    let asset_scope = scope.clone();
                    let asset_filename = plan.filename.clone();
                    let asset_ns = namespace.to_string();
                    let asset_name = name.to_string();
                    let asset_system = system.to_string();
                    let asset_version = plan.version.clone();
                    Arc::new(move |stored: &StoredBlob| {
                        Some(AssetWriteInput {
                            role: MODULE_BLOB_KIND.into(),
                            package: None,
                            scope: Some(asset_scope.clone()),
                            path: Some(asset_filename.clone()),
                            media_type: Some(ARCHIVE_MEDIA_TYPE.into()),
                            size_bytes: None,
                            metadata: Some(serde_json::json!({
                                "namespace": asset_ns,
                                "name": asset_name,
                                "system": asset_system,
                                "version": asset_version,
                                "sha256": hex_of_digest(&stored.digest),
                            })),
                        })
                    })
                }),
                version_conflict: Some({
                    let conflict_ctx = ctx.clone();
                    let conflict_version = plan.version.clone();
                    Arc::new(move |pkg: &PackageRow| {
                        let ctx = conflict_ctx.clone();
                        let handle = PackageHandle::from(pkg);
                        let version = conflict_version.clone();
                        Box::pin(async move {
                            ctx.data.version_exists(&handle, &version).await.unwrap_or(false)
                        })
                            as std::pin::Pin<Box<dyn Future<Output = bool> + Send>>
                    })
                }),
            },
            Some(success_fn),
            // Conflict renders the default 409 {"error":"version already exists"}.
            None,
        )
        .await
    }

    async fn find_live_provider(
        &self,
        ctx: &RequestCtx,
        namespace: &str,
        provider_type: &str,
        version: &str,
    ) -> Result<Option<TerraformProviderVersionMeta>, RegistryError> {
        let pkg_name = provider_package_name(namespace, provider_type);
        let Some(pkg) =
            ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &pkg_name).await?
        else {
            return Ok(None);
        };
        let row = ctx.data.find_live_version(&PackageHandle::from(&pkg), version).await?;
        Ok(row.and_then(|row| parse_terraform_provider_version_meta(Some(&row.metadata))))
    }

    async fn provider_versions(
        &self,
        namespace: &str,
        provider_type: &str,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let pkg =
            self.require_package(ctx, &provider_package_name(namespace, provider_type)).await?;
        let metas = live_metas(ctx, &PackageHandle::from(&pkg), |v| {
            parse_terraform_provider_version_meta(v)
        })
        .await?;
        if metas.is_empty() {
            return Err(not_found());
        }
        let versions: Vec<serde_json::Value> = metas
            .iter()
            .map(|meta| {
                serde_json::json!({
                    "version": meta.version,
                    "protocols": meta.protocols,
                    "platforms": meta.platforms.iter()
                        .map(|p| serde_json::json!({ "os": p.os, "arch": p.arch }))
                        .collect::<Vec<_>>(),
                })
            })
            .collect();
        Ok(registry::json_response_with_etag(
            req_headers,
            &serde_json::json!({ "versions": versions }),
        ))
    }

    #[allow(clippy::too_many_arguments)] // port parity: TS signature
    async fn provider_download_info(
        &self,
        namespace: &str,
        provider_type: &str,
        version: &str,
        os: &str,
        arch: &str,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let meta = self
            .find_live_provider(ctx, namespace, provider_type, version)
            .await?
            .ok_or_else(not_found)?;
        let platform =
            meta.platforms.iter().find(|p| p.os == os && p.arch == arch).ok_or_else(not_found)?;

        let base = format!(
            "{}/{}/v1/providers/{}/{}/{}",
            ctx.base_url,
            ctx.repo.mount_path,
            encode_component(namespace),
            encode_component(provider_type),
            encode_component(version),
        );
        let mut doc = serde_json::json!({
            "protocols": meta.protocols,
            "os": platform.os,
            "arch": platform.arch,
            "filename": platform.filename,
            "download_url":
                format!("{base}/download/{}/{}/zip", encode_component(os), encode_component(arch)),
            "shasums_url": format!("{base}/shasums"),
            "shasum": platform.shasum,
        });
        if meta.shasums_signature_digest.is_some() {
            doc["shasums_signature_url"] = serde_json::json!(format!("{base}/shasums.sig"));
        }
        if let Some(keys) = &meta.signing_keys
            && !keys.is_empty()
        {
            doc["signing_keys"] = serde_json::json!({
                "gpg_public_keys": keys.iter()
                    .map(|k| serde_json::json!({
                        "key_id": k.key_id,
                        "ascii_armor": k.ascii_armor,
                    }))
                    .collect::<Vec<_>>(),
            });
        }
        Ok(registry::json_response_with_etag(req_headers, &doc))
    }

    async fn serve_provider_blob(
        &self,
        digest: String,
        kind: &str,
        scope: String,
        content_type: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest,
                kind: kind.into(),
                scope,
                content_type: content_type.into(),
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

    async fn provider_zip(
        &self,
        namespace: &str,
        provider_type: &str,
        version: &str,
        os: &str,
        arch: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let meta = self
            .find_live_provider(ctx, namespace, provider_type, version)
            .await?
            .ok_or_else(not_found)?;
        let platform = meta
            .platforms
            .iter()
            .find(|p| p.os == os && p.arch == arch)
            .cloned()
            .ok_or_else(not_found)?;
        self.serve_provider_blob(
            platform.blob_digest,
            PROVIDER_ZIP_KIND,
            provider_zip_scope(namespace, provider_type, version, os, arch),
            ZIP_MEDIA_TYPE,
            ctx,
        )
        .await
    }

    async fn provider_shasums(
        &self,
        namespace: &str,
        provider_type: &str,
        version: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let meta = self
            .find_live_provider(ctx, namespace, provider_type, version)
            .await?
            .ok_or_else(not_found)?;
        self.serve_provider_blob(
            meta.shasums_digest,
            PROVIDER_SHASUMS_KIND,
            provider_shasums_scope(namespace, provider_type, version, "SHASUMS"),
            SHASUMS_MEDIA_TYPE,
            ctx,
        )
        .await
    }

    async fn provider_shasums_sig(
        &self,
        namespace: &str,
        provider_type: &str,
        version: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let meta = self
            .find_live_provider(ctx, namespace, provider_type, version)
            .await?
            .filter(|meta| meta.shasums_signature_digest.is_some())
            .ok_or_else(not_found)?;
        self.serve_provider_blob(
            meta.shasums_signature_digest.clone().unwrap_or_default(),
            PROVIDER_SHASUMS_KIND,
            provider_shasums_scope(namespace, provider_type, version, "SHASUMS.sig"),
            "application/octet-stream",
            ctx,
        )
        .await
    }

    /// `PUT /v1/providers/:namespace/:type` — publish a provider version:
    /// platform zips plus a SHASUMS file (and optional signature). Every blob
    /// is stored with a ref before the authoritative commit so a rejected
    /// publish releases its orphans instead of leaking refs.
    #[expect(
        clippy::too_many_lines,
        reason = "linear publish transaction keeps protocol ordering auditable"
    )]
    async fn provider_publish(
        &self,
        namespace: &str,
        provider_type: &str,
        content_type: Option<&str>,
        body: Body,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let conflict_body = || {
            json_status(
                StatusCode::CONFLICT,
                serde_json::json!({ "error": "version already exists" }),
            )
        };
        let data = match axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await {
            Ok(data) => data,
            Err(_) => {
                return Ok(error_json(&PublishError {
                    error: "payload too large".into(),
                    status: StatusCode::PAYLOAD_TOO_LARGE,
                }));
            }
        };
        let plan = match parse_provider_publish_request(content_type, data) {
            Ok(plan) => plan,
            Err(err) => return Ok(error_json(&err)),
        };

        let package_name = provider_package_name(namespace, provider_type);
        let pkg = ctx
            .data
            .find_or_create_package(&FindOrCreatePackageInput {
                name: package_name.clone(),
                namespace: None,
            })
            .await?;
        let handle = PackageHandle::from(&pkg);
        if ctx.data.version_exists(&handle, &plan.version).await? {
            return Ok(conflict_body());
        }

        struct OrphanRef {
            digest: String,
            kind: &'static str,
            scope: String,
        }
        let mut orphans: Vec<OrphanRef> = Vec::new();

        // Release every orphaned ref collected before a rejection.
        macro_rules! release_orphans {
            () => {
                for r in &orphans {
                    let _ = ctx
                        .data
                        .release_blob_ref(&ServeBlobRefKey {
                            digest: r.digest.clone(),
                            kind: r.kind.into(),
                            scope: r.scope.clone(),
                        })
                        .await;
                }
            };
        }

        let mut total_bytes = 0i64;
        let mut platforms = Vec::with_capacity(plan.platforms.len());
        for platform in &plan.platforms {
            let scope = provider_zip_scope(
                namespace,
                provider_type,
                &plan.version,
                &platform.os,
                &platform.arch,
            );
            let stored = ctx
                .data
                .store_blob_with_ref(StoreBlobWithRefInput {
                    data: platform.zip.clone(),
                    media_type: Some(ZIP_MEDIA_TYPE.into()),
                    kind: PROVIDER_ZIP_KIND.into(),
                    scope: scope.clone(),
                    asset: None,
                })
                .await?;
            orphans.push(OrphanRef {
                digest: stored.digest.clone(),
                kind: PROVIDER_ZIP_KIND,
                scope,
            });
            // Verify the stored digest matches the manifest shasum so the served
            // descriptor can never disagree with the zip bytes.
            if hex_of_digest(&stored.digest) != platform.shasum {
                release_orphans!();
                return Ok(error_json(&PublishError {
                    error: format!(
                        "shasum mismatch for {}_{}: manifest declares {} but the uploaded zip hashes to {}",
                        platform.os,
                        platform.arch,
                        platform.shasum,
                        hex_of_digest(&stored.digest),
                    ),
                    status: StatusCode::BAD_REQUEST,
                }));
            }
            total_bytes += platform.zip.len() as i64;
            platforms.push(TerraformProviderPlatform {
                os: platform.os.clone(),
                arch: platform.arch.clone(),
                filename: platform.filename.clone(),
                blob_digest: stored.digest,
                shasum: platform.shasum.clone(),
            });
        }

        // Store the SHASUMS file — the committed primary blob.
        let shasums_scope =
            provider_shasums_scope(namespace, provider_type, &plan.version, "SHASUMS");
        let shasums_stored = ctx
            .data
            .store_blob_with_ref(StoreBlobWithRefInput {
                data: plan.shasums_data.clone(),
                media_type: Some(SHASUMS_MEDIA_TYPE.into()),
                kind: PROVIDER_SHASUMS_KIND.into(),
                scope: shasums_scope.clone(),
                asset: None,
            })
            .await?;
        total_bytes += plan.shasums_data.len() as i64;

        let mut shasums_signature_digest: Option<String> = None;
        if let Some((_sig_name, sig_data)) = &plan.shasums_signature {
            let sig_scope =
                provider_shasums_scope(namespace, provider_type, &plan.version, "SHASUMS.sig");
            let sig_stored = ctx
                .data
                .store_blob_with_ref(StoreBlobWithRefInput {
                    data: sig_data.clone(),
                    media_type: Some("application/octet-stream".into()),
                    kind: PROVIDER_SHASUMS_KIND.into(),
                    scope: sig_scope.clone(),
                    asset: None,
                })
                .await?;
            orphans.push(OrphanRef {
                digest: sig_stored.digest.clone(),
                kind: PROVIDER_SHASUMS_KIND,
                scope: sig_scope,
            });
            shasums_signature_digest = Some(sig_stored.digest);
            total_bytes += sig_data.len() as i64;
        }

        let metadata = TerraformProviderVersionMeta {
            kind: "provider",
            namespace: namespace.to_string(),
            provider_type: provider_type.to_string(),
            version: plan.version.clone(),
            protocols: plan.protocols.clone(),
            platforms,
            shasums_digest: shasums_stored.digest.clone(),
            shasums_filename: plan.shasums_filename.clone(),
            shasums_signature_digest: shasums_signature_digest.clone(),
            shasums_signature_filename: plan
                .shasums_signature
                .as_ref()
                .map(|(name, _)| name.clone()),
            signing_keys: if plan.signing_keys.is_empty() {
                None
            } else {
                Some(plan.signing_keys.clone())
            },
        };

        let outcome = ctx
            .data
            .commit_or_release_blob(CommitVersionBlobInput {
                stored: shasums_stored,
                kind: PROVIDER_SHASUMS_KIND.into(),
                scope: shasums_scope,
                package: handle,
                version: plan.version.clone(),
                metadata: serde_json::to_value(&metadata).unwrap_or(serde_json::Value::Null),
                size_bytes: total_bytes,
                // The committed blob is the SHASUMS text; per-platform zips ride
                // along in the same transaction's blob refs. (extraScans has no
                // counterpart on this seam.)
                scan: ScanTag {
                    name: Some(package_name),
                    version: Some(plan.version.clone()),
                    media_type: Some(SHASUMS_MEDIA_TYPE.into()),
                },
                asset: None,
            })
            .await?;
        if matches!(outcome, CommitOutcome::Conflict) {
            release_orphans!();
            return Ok(conflict_body());
        }

        Ok(json_status(
            StatusCode::CREATED,
            serde_json::json!({
                "ok": true,
                "namespace": namespace,
                "type": provider_type,
                "version": plan.version,
            }),
        ))
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for TerraformAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        // Literal/static segments before the catch-alls, matching the TS table.
        vec![
            RouteEntry::new(http::Method::GET, "/.well-known/terraform.json", "discovery"),
            RouteEntry::new(
                http::Method::GET,
                "/v1/modules/:namespace/:name/:system/versions",
                "moduleVersions",
            ),
            RouteEntry::new(
                http::Method::GET,
                "/v1/modules/:namespace/:name/:system/:version/archive",
                "moduleArchive",
            ),
            RouteEntry::new(
                http::Method::GET,
                "/v1/modules/:namespace/:name/:system/:version/download",
                "moduleDownload",
            ),
            RouteEntry::new(
                http::Method::PUT,
                "/v1/modules/:namespace/:name/:system",
                "modulePublish",
            ),
            RouteEntry::new(
                http::Method::GET,
                "/v1/providers/:namespace/:type/versions",
                "providerVersions",
            ),
            RouteEntry::new(
                http::Method::GET,
                "/v1/providers/:namespace/:type/:version/download/:os/:arch/zip",
                "providerZip",
            ),
            RouteEntry::new(
                http::Method::GET,
                "/v1/providers/:namespace/:type/:version/download/:os/:arch",
                "providerDownload",
            ),
            RouteEntry::new(
                http::Method::GET,
                "/v1/providers/:namespace/:type/:version/shasums",
                "providerShasums",
            ),
            RouteEntry::new(
                http::Method::GET,
                "/v1/providers/:namespace/:type/:version/shasums.sig",
                "providerShasumsSig",
            ),
            RouteEntry::new(http::Method::PUT, "/v1/providers/:namespace/:type", "providerPublish"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // Param schemas reject before permission resolution, mirroring the TS
        // `.params({...})` specs (NAME_INVALID / MANIFEST_INVALID codes).
        for (param, value) in &m.params {
            let valid = match param.as_str() {
                "namespace" | "name" | "system" | "type" => is_valid_terraform_identifier(value),
                "version" => is_valid_terraform_version(value),
                "os" | "arch" => is_valid_platform_token(value),
                _ => true,
            };
            if !valid {
                let (code, message): (RegistryErrorCode, &str) = match param.as_str() {
                    "version" => (RegistryErrorCode::ManifestInvalid, "invalid Terraform version"),
                    "os" | "arch" => (RegistryErrorCode::NameInvalid, "invalid platform token"),
                    _ => (RegistryErrorCode::NameInvalid, "invalid Terraform identifier"),
                };
                return Err(RegistryError::new(StatusCode::BAD_REQUEST, code, message));
            }
        }
        let resolver = by_params(vec![
            package_rule(PackageRuleOptions {
                param: "name",
                base: PackageParamOptions {
                    normalize: Some(Arc::new(|name: &str, input: &PermissionInput| {
                        let namespace = input.param("namespace")?;
                        let system = input.param("system")?;
                        (is_valid_terraform_identifier(namespace)
                            && is_valid_terraform_identifier(name)
                            && is_valid_terraform_identifier(system))
                        .then(|| module_package_name(namespace, name, system))
                    })),
                    ..PackageParamOptions::default()
                },
            }),
            package_rule(PackageRuleOptions {
                param: "type",
                base: PackageParamOptions {
                    normalize: Some(Arc::new(|provider_type: &str, input: &PermissionInput| {
                        let namespace = input.param("namespace")?;
                        (is_valid_terraform_identifier(namespace)
                            && is_valid_terraform_identifier(provider_type))
                        .then(|| provider_package_name(namespace, provider_type))
                    })),
                    ..PackageParamOptions::default()
                },
            }),
        ]);
        Ok(resolver.resolve_action(method, m))
    }

    fn auth_challenge(&self, _perm: &Permission, _ctx: &RequestCtx) -> Option<AuthChallenge> {
        Some(basic_auth_challenge())
    }

    /// Host-level service discovery: resolve the concrete repository from the
    /// request path and advertise its real mount path; fall back to the bare
    /// mount segment when nothing resolves.
    fn app_routes(&self) -> Vec<AppRoute> {
        let make = |method| AppRoute {
            method,
            pattern: "/.well-known/terraform.json",
            handler: Arc::new(|ctx: registry::AppRouteCtx| {
                Box::pin(async move {
                    let resolved = (ctx.resolve_repository)(ctx.path.clone()).await;
                    let mount_path = resolved
                        .filter(|repo| repo.module_id == MOUNT_SEGMENT)
                        .map(|repo| repo.mount_path)
                        .unwrap_or_else(|| MOUNT_SEGMENT.to_string());
                    let doc = build_terraform_discovery_doc(&mount_path);
                    let mut res = RegistryResponse::new(Body::from(doc));
                    *res.status_mut() = StatusCode::OK;
                    res.headers_mut().insert(
                        http::header::CONTENT_TYPE,
                        HeaderValue::from_static(JSON_CONTENT_TYPE),
                    );
                    res
                })
                    as std::pin::Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
            }),
        };
        vec![make(http::Method::GET), make(http::Method::HEAD)]
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive protocol route dispatch is clearer as one match"
    )]
    async fn handle(
        &self,
        m: RouteMatch,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let handler_id = m.entry.handler_id;
        // Collect request-derived inputs BEFORE consuming the body.
        let content_type = req
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let result: Result<RegistryResponse, RegistryError> = match handler_id {
            "discovery" => Ok(self.discovery(req.headers(), &ctx)),
            "moduleVersions" => {
                self.module_versions(
                    m.param("namespace").unwrap_or_default(),
                    m.param("name").unwrap_or_default(),
                    m.param("system").unwrap_or_default(),
                    req.headers(),
                    &ctx,
                )
                .await
            }
            "moduleArchive" => {
                self.module_archive(
                    m.param("namespace").unwrap_or_default(),
                    m.param("name").unwrap_or_default(),
                    m.param("system").unwrap_or_default(),
                    m.param("version").unwrap_or_default(),
                    &ctx,
                )
                .await
            }
            "moduleDownload" => {
                self.module_download_redirect(
                    m.param("namespace").unwrap_or_default(),
                    m.param("name").unwrap_or_default(),
                    m.param("system").unwrap_or_default(),
                    m.param("version").unwrap_or_default(),
                    &ctx,
                )
                .await
            }
            "modulePublish" => {
                let (_, body) = req.into_parts();
                self.module_publish(
                    m.param("namespace").unwrap_or_default(),
                    m.param("name").unwrap_or_default(),
                    m.param("system").unwrap_or_default(),
                    content_type.as_deref(),
                    body,
                    ctx,
                )
                .await
            }
            "providerVersions" => {
                self.provider_versions(
                    m.param("namespace").unwrap_or_default(),
                    m.param("type").unwrap_or_default(),
                    req.headers(),
                    &ctx,
                )
                .await
            }
            "providerDownload" => {
                self.provider_download_info(
                    m.param("namespace").unwrap_or_default(),
                    m.param("type").unwrap_or_default(),
                    m.param("version").unwrap_or_default(),
                    m.param("os").unwrap_or_default(),
                    m.param("arch").unwrap_or_default(),
                    req.headers(),
                    &ctx,
                )
                .await
            }
            "providerZip" => {
                self.provider_zip(
                    m.param("namespace").unwrap_or_default(),
                    m.param("type").unwrap_or_default(),
                    m.param("version").unwrap_or_default(),
                    m.param("os").unwrap_or_default(),
                    m.param("arch").unwrap_or_default(),
                    &ctx,
                )
                .await
            }
            "providerShasums" => {
                self.provider_shasums(
                    m.param("namespace").unwrap_or_default(),
                    m.param("type").unwrap_or_default(),
                    m.param("version").unwrap_or_default(),
                    &ctx,
                )
                .await
            }
            "providerShasumsSig" => {
                self.provider_shasums_sig(
                    m.param("namespace").unwrap_or_default(),
                    m.param("type").unwrap_or_default(),
                    m.param("version").unwrap_or_default(),
                    &ctx,
                )
                .await
            }
            "providerPublish" => {
                let (_, body) = req.into_parts();
                self.provider_publish(
                    m.param("namespace").unwrap_or_default(),
                    m.param("type").unwrap_or_default(),
                    content_type.as_deref(),
                    body,
                    &ctx,
                )
                .await
            }
            other => {
                tracing::warn!(handler = other, "terraform: unknown handler");
                Err(Errors::not_found(None))
            }
        };
        match result {
            Ok(res) => res,
            Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
        }
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        Some(ScanProvider {
            referenced_digests: Some(Arc::new(|metadata: &serde_json::Value| {
                if let Some(module) = parse_terraform_module_version_meta(Some(metadata)) {
                    return vec![module.blob_digest];
                }
                if let Some(provider) = parse_terraform_provider_version_meta(Some(metadata)) {
                    return provider_referenced_digests(&provider);
                }
                Vec::new()
            })),
            ..ScanProvider::default()
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    const DIGEST: &str =
        concat!("sha256:", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    const HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn identifier_validation_accepts_and_rejects() {
        assert!(is_valid_terraform_identifier("hashicorp"));
        assert!(is_valid_terraform_identifier("aws-vpc"));
        assert!(is_valid_terraform_identifier("a.b_c-1"));
        assert!(is_valid_terraform_identifier(&"a".repeat(128)));
        assert!(!is_valid_terraform_identifier(""));
        assert!(!is_valid_terraform_identifier("bad name"));
        assert!(!is_valid_terraform_identifier("../etc"));
        assert!(!is_valid_terraform_identifier(".hidden"));
        assert!(!is_valid_terraform_identifier("-lead"));
        assert!(!is_valid_terraform_identifier(&"a".repeat(129)));
    }

    #[test]
    fn version_validation_accepts_semver_and_rejects_loose() {
        assert!(is_valid_terraform_version("1.2.3"));
        assert!(is_valid_terraform_version("0.0.1-rc.1"));
        assert!(is_valid_terraform_version("2.0.0+build.5"));
        assert!(is_valid_terraform_version("1.2.3-rc"));
        assert!(!is_valid_terraform_version("v1.2.3"));
        assert!(!is_valid_terraform_version("1.2"));
        assert!(!is_valid_terraform_version("latest"));
        assert!(!is_valid_terraform_version(""));
        assert!(!is_valid_terraform_version(&"1".repeat(257)));
    }

    #[test]
    fn platform_token_validation() {
        assert!(is_valid_platform_token("linux"));
        assert!(is_valid_platform_token("amd64"));
        assert!(is_valid_platform_token("darwin_arm64"));
        assert!(!is_valid_platform_token(""));
        assert!(!is_valid_platform_token("Linux"));
        assert!(!is_valid_platform_token("linux/amd64"));
        assert!(!is_valid_platform_token(&"a".repeat(65)));
    }

    #[test]
    fn protocol_validation_requires_major_minor() {
        assert!(is_valid_protocol("5.0"));
        assert!(is_valid_protocol("6.1"));
        assert!(!is_valid_protocol("5"));
        assert!(!is_valid_protocol("v5.0"));
        assert!(!is_valid_protocol("05.a"));
        assert!(!is_valid_protocol(&"1.2.3.4".repeat(4)));
    }

    #[test]
    fn discovery_doc_points_at_the_full_mount_path() {
        assert_eq!(
            build_terraform_discovery_doc("terraform"),
            "{\"modules.v1\":\"/terraform/v1/modules/\",\"providers.v1\":\"/terraform/v1/providers/\"}"
        );
        assert_eq!(
            build_terraform_discovery_doc("terraform/acme/private"),
            "{\"modules.v1\":\"/terraform/acme/private/v1/modules/\",\"providers.v1\":\"/terraform/acme/private/v1/providers/\"}"
        );
        // Leading/trailing slashes normalize away.
        assert_eq!(
            build_terraform_discovery_doc("/terraform/acme/private/"),
            build_terraform_discovery_doc("terraform/acme/private")
        );
    }

    #[test]
    fn module_meta_roundtrip_and_rejections() {
        let meta = serde_json::json!({
            "kind": "module",
            "namespace": "hashicorp",
            "name": "consul",
            "system": "aws",
            "version": "1.2.3",
            "blobDigest": DIGEST,
            "sha256": HEX,
            "filename": "hashicorp-consul-aws-1.2.3.tar.gz",
            "unknownExtra": true,
        });
        let parsed = parse_terraform_module_version_meta(Some(&meta)).expect("parses");
        assert_eq!(parsed.kind, "module");
        assert_eq!(parsed.version, "1.2.3");

        let mut bad = meta.clone();
        bad["blobDigest"] = serde_json::Value::String("nope".into());
        assert!(parse_terraform_module_version_meta(Some(&bad)).is_none());

        assert!(
            parse_terraform_module_version_meta(Some(&serde_json::json!({ "kind": "provider" })))
                .is_none()
        );
        assert!(parse_terraform_module_version_meta(None).is_none());
    }

    #[test]
    fn provider_meta_roundtrip_rejects_empty_lists() {
        let meta = serde_json::json!({
            "kind": "provider",
            "namespace": "hashicorp",
            "type": "random",
            "version": "2.0.0",
            "protocols": ["5.0"],
            "platforms": [
                { "os": "linux", "arch": "amd64", "filename": "p.zip",
                  "blobDigest": DIGEST, "shasum": HEX },
            ],
            "shasumsDigest": DIGEST,
            "shasumsFilename": "SHASUMS",
        });
        let parsed = parse_terraform_provider_version_meta(Some(&meta)).expect("parses");
        assert_eq!(parsed.protocols, ["5.0"]);

        let mut empty_platforms = meta.clone();
        empty_platforms["platforms"] = serde_json::json!([]);
        assert!(parse_terraform_provider_version_meta(Some(&empty_platforms)).is_none());

        let mut empty_protocols = meta;
        empty_protocols["protocols"] = serde_json::json!([]);
        assert!(parse_terraform_provider_version_meta(Some(&empty_protocols)).is_none());
    }

    #[test]
    fn provider_meta_strict_platform_schema_rejects_unknown_fields() {
        let meta = serde_json::json!({
            "kind": "provider",
            "namespace": "hashicorp",
            "type": "random",
            "version": "2.0.0",
            "protocols": ["5.0"],
            "platforms": [
                { "os": "linux", "arch": "amd64", "filename": "p.zip",
                  "blobDigest": DIGEST, "shasum": HEX, "evil": true },
            ],
            "shasumsDigest": DIGEST,
            "shasumsFilename": "SHASUMS",
        });
        assert!(parse_terraform_provider_version_meta(Some(&meta)).is_none());
    }

    #[test]
    fn referenced_digests_surface_every_cas_coordinate() {
        let zip =
            concat!("sha256:", "1111111111111111111111111111111111111111111111111111111111111111");
        let shasums =
            concat!("sha256:", "2222222222222222222222222222222222222222222222222222222222222222");
        let sig =
            concat!("sha256:", "3333333333333333333333333333333333333333333333333333333333333333");
        let meta = TerraformProviderVersionMeta {
            kind: "provider",
            namespace: "hashicorp".into(),
            provider_type: "random".into(),
            version: "2.0.0".into(),
            protocols: vec!["5.0".into()],
            platforms: vec![TerraformProviderPlatform {
                os: "linux".into(),
                arch: "amd64".into(),
                filename: "p.zip".into(),
                blob_digest: zip.into(),
                shasum: HEX.into(),
            }],
            shasums_digest: shasums.into(),
            shasums_filename: "SHASUMS".into(),
            shasums_signature_digest: Some(sig.into()),
            shasums_signature_filename: Some("SHASUMS.sig".into()),
            signing_keys: None,
        };
        let mut digests = provider_referenced_digests(&meta);
        digests.sort();
        let mut expected = vec![zip.to_string(), shasums.to_string(), sig.to_string()];
        expected.sort();
        assert_eq!(digests, expected);

        // No signature published → omitted.
        let mut no_sig = meta.clone();
        no_sig.shasums_signature_digest = None;
        assert_eq!(provider_referenced_digests(&no_sig).len(), 2);
    }

    #[test]
    fn package_names_and_scopes_are_prefixed_coordinates() {
        assert_eq!(
            module_package_name("hashicorp", "consul", "aws"),
            "module/hashicorp/consul/aws"
        );
        assert_eq!(
            module_blob_scope("hashicorp", "consul", "aws", "1.2.3"),
            "hashicorp/consul/aws@1.2.3"
        );
        assert_eq!(provider_package_name("hashicorp", "random"), "provider/hashicorp/random");
        assert_eq!(
            provider_zip_scope("hashicorp", "random", "2.0.0", "linux", "amd64"),
            "hashicorp/random@2.0.0/linux_amd64"
        );
        assert_eq!(
            provider_shasums_scope("hashicorp", "random", "2.0.0", "SHASUMS.sig"),
            "hashicorp/random@2.0.0/SHASUMS.sig"
        );
    }

    #[test]
    fn boundary_extraction_handles_quoted_and_unquoted() {
        assert_eq!(multipart_boundary("multipart/form-data; boundary=BOUND"), Some("BOUND".into()));
        assert_eq!(
            multipart_boundary("multipart/form-data; boundary=\"quoted bound\""),
            Some("quoted bound".into())
        );
        assert_eq!(multipart_boundary("application/json"), None);
        assert_eq!(multipart_boundary(""), None);
    }

    fn build_multipart_body(boundary: &str, fields: &[(&str, Option<&str>, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, filename, data) in fields {
            let disposition = match filename {
                Some(file) => {
                    format!("Content-Disposition: form-data; name=\"{name}\"; filename=\"{file}\"")
                }
                None => format!("Content-Disposition: form-data; name=\"{name}\""),
            };
            out.extend_from_slice(format!("--{boundary}\r\n{disposition}\r\n\r\n").as_bytes());
            out.extend_from_slice(data);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        out
    }

    #[test]
    fn multipart_split_extracts_names_filenames_and_bytes() {
        let body = build_multipart_body(
            "BOUND",
            &[
                ("manifest", None, b"{\"version\":\"1.0.0\"}".as_slice()),
                ("archive", Some("a.tar.gz"), &[1u8, 2, 3]),
            ],
        );
        let parts = parse_multipart_parts("BOUND", &body);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].name.as_deref(), Some("manifest"));
        assert_eq!(parts[0].filename, None);
        assert_eq!(parts[1].filename.as_deref(), Some("a.tar.gz"));
        assert_eq!(parts[1].data.as_ref(), [1u8, 2, 3]);
    }

    #[test]
    fn module_publish_parses_manifest_and_derives_filename() {
        let body = build_multipart_body(
            "BOUND",
            &[
                ("manifest", None, b"{\"version\":\"1.0.0\"}".as_slice()),
                ("archive", Some("consul.tar.gz"), &[1u8]),
            ],
        );
        let plan = parse_module_publish_request(
            "hashicorp",
            "consul",
            "aws",
            Some("multipart/form-data; boundary=BOUND"),
            Bytes::from(body),
        )
        .expect("parses");
        assert_eq!(plan.version, "1.0.0");
        assert_eq!(plan.filename, "consul.tar.gz");

        // Without an uploaded filename the canonical name is derived.
        let body = build_multipart_body(
            "BOUND",
            &[("manifest", None, b"{\"version\":\"1.0.0\"}".as_slice()), ("archive", None, &[1u8])],
        );
        let plan = parse_module_publish_request(
            "hashicorp",
            "consul",
            "aws",
            Some("multipart/form-data; boundary=BOUND"),
            Bytes::from(body),
        )
        .expect("parses");
        assert_eq!(plan.filename, "hashicorp-consul-aws-1.0.0.tar.gz");
    }

    #[test]
    fn module_publish_rejects_missing_parts_and_bad_content_types() {
        let manifest_only =
            build_multipart_body("BOUND", &[("manifest", None, b"{\"version\":\"1.0.0\"}")]);
        let err = parse_module_publish_request(
            "h",
            "c",
            "aws",
            Some("multipart/form-data; boundary=BOUND"),
            Bytes::from(manifest_only),
        )
        .unwrap_err();
        assert_eq!(err.error, "missing 'archive' part");

        let err = parse_module_publish_request(
            "h",
            "c",
            "aws",
            Some("application/json"),
            Bytes::from_static(b"{}"),
        )
        .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.error, "expected multipart/form-data body");
    }

    #[test]
    fn provider_manifest_collects_platforms_and_rejects_corrupting_tokens() {
        let shasum = HEX;
        let manifest = serde_json::json!({
            "version": "2.0.0",
            "protocols": ["5.0", "4.0"],
            "platforms": [
                { "os": "linux", "arch": "amd64", "filename": "p_linux.zip", "shasum": shasum },
                { "os": "darwin", "arch": "arm64", "filename": "p_darwin.zip", "shasum": shasum },
            ],
            "shasums": "SHASUMS",
            "shasums_signature": "SHASUMS.sig",
            "signing_keys": [{ "keyId": "ABC", "asciiArmor": "armor" }],
        });
        let body = build_multipart_body(
            "BOUND",
            &[
                ("manifest", None, manifest.to_string().as_bytes()),
                ("p_linux.zip", Some("p_linux.zip"), &[1u8]),
                ("p_darwin.zip", Some("p_darwin.zip"), &[2u8]),
                ("SHASUMS", Some("SHASUMS"), &[3u8]),
                ("SHASUMS.sig", Some("SHASUMS.sig"), &[4u8]),
            ],
        );
        let plan = parse_provider_publish_request(
            Some("multipart/form-data; boundary=BOUND"),
            Bytes::from(body),
        )
        .expect("parses");
        assert_eq!(plan.version, "2.0.0");
        assert_eq!(plan.protocols, ["5.0", "4.0"]);
        let pairs: Vec<String> =
            plan.platforms.iter().map(|p| format!("{}_{}", p.os, p.arch)).collect();
        assert_eq!(pairs, ["linux_amd64", "darwin_arm64"]);
        assert_eq!(plan.shasums_signature.as_ref().map(|(n, _)| n.as_str()), Some("SHASUMS.sig"));
        assert_eq!(plan.signing_keys[0].key_id, "ABC");

        // An os token that would corrupt the blob-ref scope rejects.
        let evil = serde_json::json!({
            "version": "2.0.0",
            "protocols": ["5.0"],
            "platforms": [
                { "os": "linux/evil", "arch": "amd64", "filename": "p.zip", "shasum": shasum },
            ],
            "shasums": "SHASUMS",
        });
        let body = build_multipart_body(
            "BOUND",
            &[
                ("manifest", None, evil.to_string().as_bytes()),
                ("p.zip", Some("p.zip"), &[1u8]),
                ("SHASUMS", Some("SHASUMS"), &[2u8]),
            ],
        );
        let err = parse_provider_publish_request(
            Some("multipart/form-data; boundary=BOUND"),
            Bytes::from(body),
        )
        .unwrap_err();
        assert_eq!(err.error, "invalid Terraform manifest");

        // Missing SHASUMS part rejects with the part name in the message.
        let no_shasums = serde_json::json!({
            "version": "2.0.0",
            "protocols": ["5.0"],
            "platforms": [
                { "os": "linux", "arch": "amd64", "filename": "p.zip", "shasum": shasum },
            ],
            "shasums": "SHASUMS",
        });
        let body = build_multipart_body(
            "BOUND",
            &[
                ("manifest", None, no_shasums.to_string().as_bytes()),
                ("p.zip", Some("p.zip"), &[1u8]),
            ],
        );
        let err = parse_provider_publish_request(
            Some("multipart/form-data; boundary=BOUND"),
            Bytes::from(body),
        )
        .unwrap_err();
        assert_eq!(err.error, "missing SHASUMS part 'SHASUMS'");
    }

    #[test]
    fn route_table_orders_literals_before_catch_alls() {
        let adapter = TerraformAdapter;
        let ids: Vec<(&'static str, &'static str)> =
            adapter.routes().iter().map(|r| (r.handler_id, r.pattern)).collect();
        assert_eq!(
            ids,
            [
                ("discovery", "/.well-known/terraform.json"),
                ("moduleVersions", "/v1/modules/:namespace/:name/:system/versions"),
                ("moduleArchive", "/v1/modules/:namespace/:name/:system/:version/archive"),
                ("moduleDownload", "/v1/modules/:namespace/:name/:system/:version/download"),
                ("modulePublish", "/v1/modules/:namespace/:name/:system"),
                ("providerVersions", "/v1/providers/:namespace/:type/versions"),
                ("providerZip", "/v1/providers/:namespace/:type/:version/download/:os/:arch/zip"),
                ("providerDownload", "/v1/providers/:namespace/:type/:version/download/:os/:arch"),
                ("providerShasums", "/v1/providers/:namespace/:type/:version/shasums"),
                ("providerShasumsSig", "/v1/providers/:namespace/:type/:version/shasums.sig"),
                ("providerPublish", "/v1/providers/:namespace/:type"),
            ]
        );
        // Match resolution: literals win and longer patterns precede prefixes.
        let compiled = registry::compile_routes(adapter.routes());
        let handler_for = |method: &http::Method, path: &str| {
            registry::match_route(&compiled, method, path).map(|m| m.entry.handler_id)
        };
        assert_eq!(
            handler_for(&http::Method::GET, "/v1/modules/hashicorp/consul/aws/versions"),
            Some("moduleVersions")
        );
        assert_eq!(
            handler_for(&http::Method::GET, "/v1/modules/h/c/s/1.2.3/archive"),
            Some("moduleArchive")
        );
        assert_eq!(
            handler_for(&http::Method::PUT, "/v1/providers/hashicorp/random"),
            Some("providerPublish")
        );
        assert_eq!(
            handler_for(&http::Method::GET, "/v1/providers/h/r/2.0.0/download/linux/amd64/zip"),
            Some("providerZip")
        );
    }

    #[test]
    fn descriptor_declares_virtualizable_only_single_error_basic_auth() {
        let caps = DESCRIPTOR.capabilities;
        assert!(!caps.content_addressable);
        assert!(!caps.resumable_uploads);
        assert!(!caps.proxyable);
        assert!(caps.virtualizable);
        assert_eq!(DESCRIPTOR.error_response_kind, ErrorResponseKind::SingleError);
        assert_eq!(DESCRIPTOR.aliases, &[] as &[&str]);
        let challenge = basic_auth_challenge();
        assert_eq!(challenge.header, "Basic realm=\"hootifactory\"");
    }
}
