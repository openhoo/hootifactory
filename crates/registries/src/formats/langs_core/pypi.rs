//! PyPI registry adapter — port of `packages/registry-pypi/src`.
//!
//! Python packaging speaks two protocols here: the PEP 503 "simple" index
//! (`/simple/` root, `/simple/<project>/` pages rendered from live version
//! metadata as JSON or HTML per `Accept`) and the legacy `/legacy/` upload
//! endpoint (multipart form posts of distribution files). Uploaded files are
//! immutable path-addressed assets (`pypi_file` scoped by filename); version
//! metadata accumulates `{ name, requiresPython, files[] }` under a row-locked
//! patch so concurrent uploads append safely.
//!
//! Capabilities: `virtualizable` only — no proxy ingest/fetch-through and no
//! virtual metadata merge are implemented (parity with the TS adapter).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use bytes::Bytes;
use chrono::{DateTime, SecondsFormat, Utc};
use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use http::{Method, StatusCode};
use registry::{
    ArtifactParamOptions, ArtifactRuleOptions, AssetUpsertInput, Capabilities, ErrorResponseKind,
    FindOrCreatePackageInput, ModuleDescriptor, PackageHandle, PackageParamOptions,
    PackageRuleOptions, PatchDecision, PatchUpdate, Permission, RegistryPlugin, RegistryRequest,
    RegistryResponse, RequestCtx, RouteEntry, RouteMatch, ScanProvider, ServeRegistryBlobOptions,
    StoreBlobStreamWithRefInput, VersionWriteInput, artifact_rule, basic_auth_challenge, by_params,
    package_rule, registry_error_to_module_response, serve_asset_blob, text_response_with_etag,
};
use serde_json::{Map, Value, json};

/// Resolver mapping an HTTP method + route match to the required permission
/// (`resolve_action` closure shared by the adapter field and its constructor).
type PermissionResolver = Arc<dyn Fn(&Method, &RouteMatch) -> Permission + Send + Sync>;

/// Plain-JSON response with the standard `application/json` content type.
fn json_response(status: StatusCode, value: &Value) -> RegistryResponse {
    let body = serde_json::to_vec(value).unwrap_or_default();
    let mut res = RegistryResponse::new(Body::from(body));
    *res.status_mut() = status;
    res.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::header::HeaderValue::from_static("application/json; charset=utf-8"),
    );
    res
}

// ---- pypi-validation (port of pypi-validation.ts) ---------------------------

const SIMPLE_JSON_CONTENT_TYPE: &str = "application/vnd.pypi.simple.v1+json";
const SIMPLE_HTML_CONTENT_TYPE: &str = "application/vnd.pypi.simple.v1+html; charset=utf-8";
const LEGACY_HTML_CONTENT_TYPE: &str = "text/html; charset=utf-8";

/// Stored distribution-file coordinates (`PypiFileMeta`).
#[derive(Clone, Debug, PartialEq)]
pub struct PypiFileMeta {
    pub filename: String,
    pub blob_digest: String,
    pub sha256: String,
    pub requires_python: Option<String>,
    pub size: i64,
    pub filetype: Option<String>,
}

impl PypiFileMeta {
    fn to_value(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("filename".into(), Value::String(self.filename.clone()));
        obj.insert("blobDigest".into(), Value::String(self.blob_digest.clone()));
        obj.insert("sha256".into(), Value::String(self.sha256.clone()));
        if let Some(rp) = &self.requires_python {
            obj.insert("requiresPython".into(), Value::String(rp.clone()));
        }
        obj.insert("size".into(), json!(self.size));
        if let Some(ft) = &self.filetype {
            obj.insert("filetype".into(), Value::String(ft.clone()));
        }
        Value::Object(obj)
    }
}

fn is_sha256_hex64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b: u8| b.is_ascii_hexdigit())
}

/// Core Metadata project names: ASCII alnum with internal dot/underscore/hyphen
/// separators.
pub fn is_valid_project_name(name: &str) -> bool {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| crate::static_regex(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$"));
    re.is_match(name)
}

/// Distribution filenames: conservative `[A-Za-z0-9._+!-]` charset, no path
/// separators (the `/` `\` checks are implied by the charset but kept for
/// clarity/parity).
pub fn is_safe_distribution_filename(filename: &str) -> bool {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| crate::static_regex(r"^[A-Za-z0-9][A-Za-z0-9._+!-]*$"));
    !filename.is_empty()
        && re.is_match(filename)
        && !filename.contains('/')
        && !filename.contains('\\')
}

/// `PypiProjectParamSchema`: 1..=256 chars + project-name shape.
pub fn parse_project_param(project: &str) -> Result<(), RegistryError> {
    if !project.is_empty() && project.len() <= 256 && is_valid_project_name(project) {
        Ok(())
    } else {
        Err(schema_error(
            RegistryErrorCode::NameInvalid,
            "invalid project name",
            "invalid project name",
        ))
    }
}

/// `PypiFilenameSchema`: 1..=512 chars + safe-filename shape.
pub fn parse_distribution_filename(filename: &str) -> Result<(), RegistryError> {
    if !filename.is_empty() && filename.len() <= 512 && is_safe_distribution_filename(filename) {
        Ok(())
    } else {
        Err(schema_error(
            RegistryErrorCode::NameInvalid,
            "invalid distribution filename",
            "invalid distribution filename",
        ))
    }
}

fn schema_error(code: RegistryErrorCode, message: &str, issue: &str) -> RegistryError {
    RegistryError::new(StatusCode::BAD_REQUEST, code, message).with_detail(json!({
        "formErrors": [],
        "fieldErrors": {},
        "properties": { "input": [{ "code": "custom", "path": [], "message": issue }] },
    }))
}

/// PEP 503 name normalization: lowercase, `[-_.]+` runs collapse to `-`.
pub fn normalize_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut in_sep = false;
    for ch in name.chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !in_sep && !out.is_empty() {
                out.push('-');
            }
            in_sep = true;
        } else {
            out.extend(ch.to_lowercase());
            in_sep = false;
        }
    }
    out
}

fn normalize_filename_version_token(version: &str) -> String {
    let mut out = String::with_capacity(version.len());
    let mut in_sep = false;
    for ch in version.chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !in_sep {
                out.push('_');
            }
            in_sep = true;
        } else {
            out.push(ch.to_ascii_lowercase());
            in_sep = false;
        }
    }
    out
}

/// Declared version matches the filename-derived version verbatim or under
/// PEP 440 separator normalization.
pub fn filename_version_matches(declared: &str, from_filename: &str) -> bool {
    declared.eq_ignore_ascii_case(from_filename)
        || normalize_filename_version_token(declared)
            == normalize_filename_version_token(from_filename)
}

/// Extract `{name, version}` from a wheel or sdist filename.
pub fn parse_pypi_filename(filename: &str) -> Option<(String, String)> {
    if let Some(stem) = filename.strip_suffix(".whl") {
        let parts: Vec<&str> = stem.split('-').collect();
        if parts.len() < 5 || parts[0].is_empty() || parts[1].is_empty() {
            return None;
        }
        return Some((parts[0].to_string(), parts[1].to_string()));
    }

    let source_base = filename.strip_suffix(".tar.gz").or_else(|| filename.strip_suffix(".zip"))?;
    let sep = source_base.rfind('-')?;
    if sep == 0 || sep == source_base.len() - 1 {
        return None;
    }
    Some((source_base[..sep].to_string(), source_base[sep + 1..].to_string()))
}

/// Defensively normalized stored version metadata (`normalizePypiVersionMetadata`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PypiVersionMetadata {
    pub name: Option<String>,
    pub requires_python: Option<String>,
    pub files: Vec<PypiFileMeta>,
}

/// `normalizePypiVersionMetadata`.
pub fn normalize_pypi_version_metadata(value: &Value) -> PypiVersionMetadata {
    let Some(metadata) = value.as_object() else {
        return PypiVersionMetadata::default();
    };
    PypiVersionMetadata {
        name: metadata.get("name").and_then(Value::as_str).map(str::to_string),
        requires_python: metadata.get("requiresPython").and_then(Value::as_str).map(str::to_string),
        files: match metadata.get("files") {
            Some(files) => read_pypi_file_metadata_list(files),
            None => Vec::new(),
        },
    }
}

/// `readPypiVersionFileMetadata`: the `files` list of a stored metadata record.
pub fn read_pypi_version_file_metadata(value: &Value) -> Vec<PypiFileMeta> {
    match value.as_object() {
        Some(metadata) => {
            metadata.get("files").map(read_pypi_file_metadata_list).unwrap_or_default()
        }
        None => Vec::new(),
    }
}

/// `readPypiFileMetadataList`.
pub fn read_pypi_file_metadata_list(value: &Value) -> Vec<PypiFileMeta> {
    let Some(files) = value.as_array() else { return Vec::new() };
    files.iter().filter_map(pypi_file_meta_from_stored_record).collect()
}

fn pypi_file_meta_from_stored_record(value: &Value) -> Option<PypiFileMeta> {
    // Legacy rows may carry extra keys (e.g. `storedAtPublishTime`); they are
    // ignored rather than rejected.
    let file = value.as_object()?;
    let filename = file.get("filename")?.as_str()?;
    if !is_safe_distribution_filename(filename) {
        return None;
    }
    let blob_digest = file.get("blobDigest")?.as_str()?;
    let sha256 = file.get("sha256")?.as_str()?;
    let size = file.get("size")?;
    if blob_digest.is_empty() || sha256.is_empty() {
        return None;
    }
    let size = size.as_i64().filter(|s| *s >= 0)?;
    let requires_python = match file.get("requiresPython") {
        None | Some(Value::Null) => None,
        Some(Value::String(v)) => Some(v.clone()),
        Some(_) => return None,
    };
    let filetype = match file.get("filetype") {
        None | Some(Value::Null) => None,
        Some(v @ Value::String(_)) => v.as_str().map(str::to_string),
        Some(_) => return None,
    };
    Some(PypiFileMeta {
        filename: filename.to_string(),
        blob_digest: blob_digest.to_string(),
        sha256: sha256.to_string(),
        requires_python,
        size,
        filetype,
    })
}

// ---- simple (port of simple.ts) ---------------------------------------------

/// Rendered file link in a PEP 503 project page (`SimpleFile`).
#[derive(Clone, Debug, PartialEq)]
pub struct SimpleFile {
    pub filename: String,
    pub url: String,
    pub sha256: String,
    pub requires_python: Option<String>,
    pub size: Option<i64>,
    pub upload_time: Option<String>,
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// PEP 503 project page.
pub fn render_project_html(project: &str, files: &[SimpleFile]) -> String {
    let links = files
        .iter()
        .map(|f| {
            let rp = f
                .requires_python
                .as_ref()
                .map(|rp| format!(" data-requires-python=\"{}\"", escape_html(rp)))
                .unwrap_or_default();
            format!(
                "    <a href=\"{}#sha256={}\"{}>{}</a><br/>",
                escape_html(&f.url),
                f.sha256,
                rp,
                escape_html(&f.filename)
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "<!DOCTYPE html>\n<html>\n  <head>\n    <meta name=\"pypi:repository-version\" content=\"1.0\" />\n    <title>Links for {}</title>\n  </head>\n  <body>\n    <h1>Links for {}</h1>\n{}\n  </body>\n</html>\n",
        escape_html(project),
        escape_html(project),
        links
    )
}

/// PEP 503 root index.
pub fn render_root_html(projects: &[String]) -> String {
    let links = projects
        .iter()
        .map(|p| format!("    <a href=\"{}/\">{}</a><br/>", escape_html(p), escape_html(p)))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "<!DOCTYPE html>\n<html>\n  <head>\n    <meta name=\"pypi:repository-version\" content=\"1.0\" />\n    <title>Simple index</title>\n  </head>\n  <body>\n{}\n  </body>\n</html>\n",
        links
    )
}

/// `buildSimpleRootJson`.
pub fn build_simple_root_json(projects: &[String]) -> Value {
    json!({
        "meta": { "api-version": "1.1" },
        "projects": projects.iter().map(|name| json!({ "name": name })).collect::<Vec<_>>(),
    })
}

/// Input row for [`build_simple_project_files`].
#[derive(Debug)]
pub struct SimpleVersionRow<'a> {
    pub version: &'a str,
    pub metadata: &'a Value,
    pub created_at: DateTime<Utc>,
}

/// `buildSimpleProjectFiles`.
pub fn build_simple_project_files(
    versions: &[SimpleVersionRow<'_>],
    base_url: &str,
    mount_path: &str,
) -> Vec<SimpleFile> {
    let mut files = Vec::new();
    for version in versions {
        for file in read_pypi_version_file_metadata(version.metadata) {
            files.push(SimpleFile {
                filename: file.filename.clone(),
                url: format!(
                    "{base_url}/{mount_path}/files/{}",
                    crate::formats::langs_core::npm::package_path(&file.filename)
                ),
                sha256: file.sha256,
                requires_python: file.requires_python,
                size: Some(file.size),
                upload_time: Some(version.created_at.to_rfc3339_opts(SecondsFormat::Millis, true)),
            });
        }
    }
    files
}

/// `buildSimpleProjectJson`.
pub fn build_simple_project_json(name: &str, versions: &[&str], files: &[SimpleFile]) -> Value {
    let mut sorted_versions: Vec<&str> = versions.to_vec();
    sorted_versions.sort_unstable();
    json!({
        "meta": { "api-version": "1.1" },
        "name": name,
        "versions": sorted_versions,
        "files": files.iter().map(|file| {
            let mut obj = Map::new();
            obj.insert("filename".into(), Value::String(file.filename.clone()));
            obj.insert("url".into(), Value::String(file.url.clone()));
            obj.insert("hashes".into(), json!({ "sha256": file.sha256 }));
            if let Some(rp) = &file.requires_python {
                obj.insert("requires-python".into(), Value::String(rp.clone()));
            }
            obj.insert("size".into(), file.size.map(|s| json!(s)).unwrap_or(Value::Null));
            obj.insert("upload-time".into(), file.upload_time.clone().map(Value::String).unwrap_or(Value::Null));
            Value::Object(obj)
        }).collect::<Vec<_>>(),
    })
}

/// One parsed Accept media-range with its quality weight.
struct WeightedMedia {
    media: String,
    q: f32,
}

fn parse_accept(accept_header: Option<&str>) -> Vec<WeightedMedia> {
    let accept = accept_header.unwrap_or("");
    accept
        .split(',')
        .map(|part| {
            let mut segments = part.trim().split(';');
            let media = segments.next().unwrap_or("").trim().to_lowercase();
            let q = segments
                .find_map(|param| param.trim().strip_prefix("q="))
                .and_then(|q| q.parse::<f32>().ok())
                .unwrap_or(1.0);
            WeightedMedia { media, q: if q.is_finite() { q } else { 0.0 } }
        })
        .collect()
}

/// `preferredSimpleResponse`: JSON wins only when its weight is positive and at
/// least the best HTML-family weight.
pub fn preferred_simple_response(accept_header: Option<&str>) -> &'static str {
    let weighted = parse_accept(accept_header);
    let q_of = |media: &str| weighted.iter().find(|w| w.media == media).map(|w| w.q).unwrap_or(0.0);
    let json_q = if q_of(SIMPLE_JSON_CONTENT_TYPE) > 0.0 {
        q_of(SIMPLE_JSON_CONTENT_TYPE)
    } else {
        q_of("application/json")
    };
    let html_q = weighted
        .iter()
        .filter(|w| {
            matches!(w.media.as_str(), "text/html" | "application/vnd.pypi.simple.v1+html" | "*/*")
        })
        .map(|w| w.q)
        .fold(0.0_f32, f32::max);
    let html_q = if accept_header.is_some_and(|a| !a.is_empty()) { html_q } else { 1.0 };
    if json_q > 0.0 && json_q >= html_q { "json" } else { "html" }
}

/// `simpleHtmlContentType`.
pub fn simple_html_content_type(accept_header: Option<&str>) -> &'static str {
    if accept_header.unwrap_or("").to_lowercase().contains("application/vnd.pypi.simple") {
        SIMPLE_HTML_CONTENT_TYPE
    } else {
        LEGACY_HTML_CONTENT_TYPE
    }
}

// ---- pypi-upload (port of pypi-upload.ts) -----------------------------------

/// Validated upload plan (`PypiUploadPlan`); the file content is buffered.
#[derive(Debug)]
pub struct PypiUploadPlan {
    pub raw_name: String,
    pub name: String,
    pub version: String,
    pub filename: String,
    pub content: Vec<u8>,
    pub size: i64,
    pub expected_digest: Option<String>,
    pub requires_python: Option<String>,
    pub filetype: Option<String>,
}

#[derive(Debug)]
enum UploadParseError {
    /// `{ error: ... }` envelope.
    Error(&'static str),
    /// `{ message: ... }` envelope.
    Message(&'static str),
}

/// `parsePypiUploadRequest` over an already-extracted multipart form.
fn parse_pypi_upload_form(
    form: &HashMap<String, UploadField>,
    limits_max_bytes: u64,
) -> Result<PypiUploadPlan, UploadParseError> {
    let Some(UploadField::File { filename, data }) = form.get("content") else {
        return Err(UploadParseError::Error("missing file content"));
    };
    if data.len() as u64 > limits_max_bytes {
        return Err(UploadParseError::Message("uploaded file exceeds the size limit"));
    }

    let get_text = |key: &str| form.get(key).and_then(|f| f.as_text());
    let raw_name = get_text("name").ok_or(UploadParseError::Error("invalid upload metadata"))?;
    if !is_valid_project_name(raw_name) || raw_name.len() > 256 || raw_name.is_empty() {
        return Err(UploadParseError::Error("invalid upload metadata"));
    }
    let version = get_text("version").ok_or(UploadParseError::Error("invalid upload metadata"))?;
    if version.is_empty() || version.len() > 256 {
        return Err(UploadParseError::Error("invalid upload metadata"));
    }
    let optional_bounded = |key: &str, max: usize| -> Result<Option<String>, UploadParseError> {
        match get_text(key) {
            None | Some("") => Ok(None),
            Some(value) if value.len() <= max => Ok(Some(value.to_string())),
            Some(_) => Err(UploadParseError::Error("invalid upload metadata")),
        }
    };
    let sha256_digest = optional_bounded("sha256_digest", 64)?;
    if let Some(digest) = &sha256_digest
        && !is_sha256_hex64(digest)
    {
        return Err(UploadParseError::Error("invalid upload metadata"));
    }
    let requires_python = optional_bounded("requires_python", 256)?;
    let filetype = optional_bounded("filetype", 64)?;

    let name = normalize_name(raw_name);
    let filename = filename.clone();
    parse_distribution_filename(&filename)
        .map_err(|_| UploadParseError::Error("invalid distribution filename"))?;
    let Some((file_name, file_version)) = parse_pypi_filename(&filename) else {
        return Err(UploadParseError::Message(
            "filename does not match submitted package name and version",
        ));
    };
    if normalize_name(&file_name) != name || !filename_version_matches(version, &file_version) {
        return Err(UploadParseError::Message(
            "filename does not match submitted package name and version",
        ));
    }

    Ok(PypiUploadPlan {
        raw_name: raw_name.to_string(),
        name,
        version: version.to_string(),
        filename,
        size: data.len() as i64,
        content: data.clone(),
        expected_digest: sha256_digest.map(|digest| format!("sha256:{}", digest.to_lowercase())),
        requires_python,
        filetype,
    })
}

enum UploadField {
    Text(String),
    File { filename: String, data: Vec<u8> },
}

impl UploadField {
    fn as_text(&self) -> Option<&str> {
        match self {
            UploadField::Text(text) => Some(text),
            UploadField::File { .. } => None,
        }
    }
}

// ---- pypi-upload-lifecycle (port of pypi-upload-lifecycle.ts) ---------------

/// `buildPypiFileMetadata`.
pub fn build_pypi_file_metadata(
    filename: &str,
    filetype: Option<&str>,
    requires_python: Option<&str>,
    size: i64,
    digest: &str,
) -> PypiFileMeta {
    PypiFileMeta {
        filename: filename.to_string(),
        blob_digest: digest.to_string(),
        sha256: digest.trim_start_matches("sha256:").to_string(),
        requires_python: requires_python.map(str::to_string),
        size,
        filetype: filetype.map(str::to_string),
    }
}

/// `pypiScanMediaType`.
pub fn pypi_scan_media_type(filetype: Option<&str>) -> &'static str {
    if filetype == Some("bdist_wheel") { "application/zip" } else { "application/x-tar" }
}

fn message_response(status: StatusCode, message: &str) -> RegistryResponse {
    json_response(status, &json!({ "message": message }))
}

fn wrap_stream(bytes: Vec<u8>) -> registry::ByteStream {
    Box::pin(futures::stream::once(std::future::ready(Ok(Bytes::from(bytes)))))
}

enum AddFileResult {
    Ok,
    FileExists,
    VersionExists,
}

/// `handlePypiUpload`.
pub async fn handle_pypi_upload(
    req_body: Body,
    content_type: Option<http::HeaderValue>,
    ctx: &RequestCtx,
) -> Result<RegistryResponse, RegistryError> {
    let plan =
        match extract_and_parse_upload(req_body, content_type, ctx.limits.max_upload_bytes).await {
            Ok(plan) => plan,
            Err(UploadParseError::Error(error)) => {
                return Ok(json_response(StatusCode::BAD_REQUEST, &json!({ "error": error })));
            }
            Err(UploadParseError::Message(message)) => {
                return Ok(message_response(StatusCode::BAD_REQUEST, message));
            }
        };

    // PyPI files are immutable: reject a re-upload of an existing filename,
    // including files hidden by retention.
    if ctx.data.find_asset_by_scope("pypi_file", &plan.filename).await?.is_some() {
        return Ok(message_response(StatusCode::CONFLICT, "File already exists."));
    }

    let existing_pkg =
        ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &plan.name).await?;
    let existing = match &existing_pkg {
        Some(pkg) => ctx.data.find_version(&PackageHandle::from(pkg), &plan.version).await?,
        None => None,
    };
    if existing.as_ref().map(|row| row.deleted_at.is_some()).unwrap_or(false) {
        return Ok(message_response(StatusCode::CONFLICT, "Release version already exists."));
    }

    if let Some(expected) = &plan.expected_digest
        && hooti_core::compute_digest(&plan.content).as_str() != expected
    {
        return Ok(message_response(
            StatusCode::BAD_REQUEST,
            "sha256_digest does not match uploaded content",
        ));
    }

    let stored = match ctx
        .data
        .store_blob_stream_with_ref(StoreBlobStreamWithRefInput {
            stream: wrap_stream(plan.content.clone()),
            expected_digest: plan.expected_digest.clone(),
            media_type: Some("application/octet-stream".to_string()),
            kind: "pypi_file".to_string(),
            scope: plan.filename.clone(),
            asset: None,
        })
        .await
    {
        Ok(stored) => stored,
        Err(err) => {
            if plan.expected_digest.is_some() && err.message.contains("digest") {
                return Ok(message_response(
                    StatusCode::BAD_REQUEST,
                    "sha256_digest does not match uploaded content",
                ));
            }
            return Err(err);
        }
    };

    let pkg = match existing_pkg {
        Some(pkg) => pkg,
        None => {
            ctx.data
                .find_or_create_package(&FindOrCreatePackageInput {
                    name: plan.name.clone(),
                    namespace: None,
                })
                .await?
        }
    };
    let handle = PackageHandle::from(&pkg);
    let file_meta = build_pypi_file_metadata(
        &plan.filename,
        plan.filetype.as_deref(),
        plan.requires_python.as_deref(),
        plan.size,
        &stored.digest,
    );

    match add_file_to_version(ctx, &handle, &plan, &file_meta, &stored).await? {
        AddFileResult::Ok => Ok(empty_status_response(StatusCode::OK)),
        reason => {
            if stored.ref_created {
                ctx.data
                    .release_blob_ref(&registry::ServeBlobRefKey {
                        digest: stored.digest.clone(),
                        kind: "pypi_file".to_string(),
                        scope: plan.filename.clone(),
                    })
                    .await?;
            }
            let message = match reason {
                AddFileResult::FileExists => "File already exists.",
                _ => "Release version already exists.",
            };
            Ok(message_response(StatusCode::CONFLICT, message))
        }
    }
}

fn empty_status_response(status: StatusCode) -> RegistryResponse {
    let mut res = RegistryResponse::new(Body::empty());
    *res.status_mut() = status;
    res
}

async fn add_file_to_version(
    ctx: &RequestCtx,
    handle: &PackageHandle,
    plan: &PypiUploadPlan,
    file_meta: &PypiFileMeta,
    stored: &registry::StoredBlob,
) -> Result<AddFileResult, RegistryError> {
    let created = ctx
        .data
        .create_package_version(VersionWriteInput {
            package: handle.clone(),
            version: plan.version.clone(),
            metadata: json!({
                "name": plan.raw_name,
                "requiresPython": plan.requires_python,
                "files": [file_meta.to_value()],
            }),
            size_bytes: file_meta.size,
        })
        .await?;
    let version_id = match created {
        Some(id) => id,
        None => {
            // Append under the row lock: reject tombstones and duplicate
            // filenames, otherwise extend the file list.
            let raw_name = plan.raw_name.clone();
            let requires_python_value =
                plan.requires_python.clone().map(Value::String).unwrap_or(Value::Null);
            let file_meta = file_meta.clone();
            let decision = ctx
                .data
                .patch_package_version(
                    handle,
                    &plan.version,
                    Box::new(move |row| {
                        let Some(row) = row.filter(|row| row.deleted_at.is_none()) else {
                            return PatchDecision {
                                update: None,
                                result: json!({ "ok": false, "reason": "version_exists" }),
                            };
                        };
                        let metadata = normalize_pypi_version_metadata(&row.metadata);
                        if metadata.files.iter().any(|f| f.filename == file_meta.filename) {
                            return PatchDecision {
                                update: None,
                                result: json!({ "ok": false, "reason": "file_exists" }),
                            };
                        }
                        let mut files = metadata.files.clone();
                        files.push(file_meta.clone());
                        let total_size: i64 = files.iter().map(|f| f.size).sum();
                        let mut updated = metadata_to_value(&metadata);
                        if let Some(obj) = updated.as_object_mut() {
                            obj.entry("name").or_insert_with(|| Value::String(raw_name.clone()));
                            obj.entry("requiresPython")
                                .or_insert_with(|| requires_python_value.clone());
                            obj.insert(
                                "files".into(),
                                Value::Array(files.into_iter().map(|f| f.to_value()).collect()),
                            );
                        }
                        PatchDecision {
                            update: Some(PatchUpdate {
                                metadata: updated,
                                size_bytes: Some(total_size),
                            }),
                            result: json!({ "ok": true, "versionId": row.id }),
                        }
                    }),
                )
                .await?;
            let ok = decision.get("ok").and_then(Value::as_bool).unwrap_or(false);
            if !ok {
                return Ok(match decision.get("reason").and_then(Value::as_str) {
                    Some("file_exists") => AddFileResult::FileExists,
                    _ => AddFileResult::VersionExists,
                });
            }
            decision.get("versionId").and_then(Value::as_str).unwrap_or_default().to_string()
        }
    };

    ctx.data
        .upsert_asset(AssetUpsertInput {
            digest: stored.digest.clone(),
            role: "pypi_file".to_string(),
            package: Some(handle.clone()),
            package_version_id: Some(version_id.clone()),
            scope: Some(file_meta.filename.clone()),
            path: Some(file_meta.filename.clone()),
            media_type: Some("application/octet-stream".to_string()),
            size_bytes: Some(file_meta.size),
            metadata: Some(json!({ "filetype": file_meta.filetype })),
            scan: Some(ScanTag {
                name: Some(plan.name.clone()),
                version: Some(plan.version.clone()),
                media_type: Some(pypi_scan_media_type(plan.filetype.as_deref()).to_string()),
            }),
        })
        .await?;
    Ok(AddFileResult::Ok)
}

use registry::ScanTag;

fn metadata_to_value(metadata: &PypiVersionMetadata) -> Value {
    let mut obj = Map::new();
    if let Some(name) = &metadata.name {
        obj.insert("name".into(), Value::String(name.clone()));
    }
    if let Some(rp) = &metadata.requires_python {
        obj.insert("requiresPython".into(), Value::String(rp.clone()));
    }
    obj.insert("files".into(), Value::Array(metadata.files.iter().map(|f| f.to_value()).collect()));
    Value::Object(obj)
}

/// Extract the multipart form and validate the upload payload.
async fn extract_and_parse_upload(
    req_body: Body,
    content_type: Option<http::HeaderValue>,
    max_bytes: u64,
) -> Result<PypiUploadPlan, UploadParseError> {
    use axum::extract::FromRequest;
    use axum::extract::multipart::Multipart;

    let mut builder = http::Request::builder().method(Method::POST).uri("/");
    if let Some(content_type) = content_type {
        builder = builder.header(http::header::CONTENT_TYPE, content_type);
    }
    let request =
        builder.body(req_body).map_err(|_| UploadParseError::Error("invalid multipart upload"))?;
    let mut multipart = Multipart::from_request(request, &())
        .await
        .map_err(|_| UploadParseError::Error("invalid multipart upload"))?;

    let mut form: HashMap<String, UploadField> = HashMap::new();
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|_| UploadParseError::Error("invalid multipart upload"))?
    {
        let name = match field.name() {
            Some(name) => name.to_string(),
            None => continue,
        };
        if name == "content" {
            let filename = field.file_name().unwrap_or_default().to_string();
            let data = field
                .bytes()
                .await
                .map_err(|_| UploadParseError::Error("invalid multipart upload"))?;
            form.insert(name, UploadField::File { filename, data: data.to_vec() });
        } else {
            let text = field
                .text()
                .await
                .map_err(|_| UploadParseError::Error("invalid multipart upload"))?;
            form.insert(name, UploadField::Text(text));
        }
    }
    let _ = max_bytes;
    parse_pypi_upload_form(&form, max_bytes)
}

// ---- simple-root cache (repoResponseCache with a 5s TTL) --------------------

const SIMPLE_ROOT_CACHE_TTL: Duration = Duration::from_secs(5);

#[derive(Default)]
struct SimpleRootCache(Mutex<HashMap<String, (String, String, Instant)>>);

impl SimpleRootCache {
    fn get(&self, key: &str) -> Option<(String, String)> {
        let mut guard = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let fresh = guard.get(key).filter(|(_, _, expires)| *expires > Instant::now()).cloned();
        if fresh.is_none() {
            guard.remove(key);
        }
        fresh.map(|(body, etag, _)| (body, etag))
    }

    fn put(&self, key: String, body: String, etag: String) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, (body, etag, Instant::now() + SIMPLE_ROOT_CACHE_TTL));
    }

    fn clear_prefix(&self, prefix: &str) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|key, _| !key.starts_with(prefix));
    }
}

// ---- adapter ----------------------------------------------------------------

/// The PyPI registry adapter (`PypiAdapter`).
pub struct PypiAdapter {
    descriptor: ModuleDescriptor,
    permission: PermissionResolver,
    simple_root_cache: SimpleRootCache,
}

impl std::fmt::Debug for PypiAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PypiAdapter").field("descriptor", &self.descriptor).finish_non_exhaustive()
    }
}

impl Default for PypiAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl PypiAdapter {
    pub fn new() -> Self {
        let artifact_rule = artifact_rule(ArtifactRuleOptions {
            param: "filename",
            base: ArtifactParamOptions::default(),
        });
        let package_rule = package_rule(PackageRuleOptions {
            param: "project",
            base: PackageParamOptions {
                normalize: Some(Arc::new(|project, _input| Some(normalize_name(project)))),
                ..PackageParamOptions::default()
            },
        });
        let resolver = by_params(vec![artifact_rule, package_rule]);
        Self {
            descriptor: ModuleDescriptor {
                id: "pypi",
                display_name: "PyPI",
                mount_segment: "pypi",
                aliases: &[],
                capabilities: Capabilities::from_overrides(false, false, false, true),
                accepts_registry_bearer_token: false,
                api_key_headers: &[],
                error_response_kind: ErrorResponseKind::SingleError,
                compressible_content_types: &[SIMPLE_JSON_CONTENT_TYPE],
            },
            permission: Arc::new(move |method, m| resolver.resolve_action(method, m)),
            simple_root_cache: SimpleRootCache::default(),
        }
    }

    fn routes() -> Vec<RouteEntry> {
        vec![
            RouteEntry::new(Method::GET, "/simple/", "simpleRoot"),
            RouteEntry::new(Method::GET, "/simple/:project/", "simpleProject"),
            RouteEntry::new(Method::GET, "/files/:filename", "download"),
            RouteEntry::new(Method::POST, "/", "upload"),
            RouteEntry::new(Method::POST, "/legacy/", "upload"),
        ]
    }

    /// 308 redirect appending the trailing slash (PEP 503 clients expect it).
    // invariant: location derives from validated route/repo path segments
    #[allow(clippy::expect_used)]
    fn redirect_to_slash(&self, request_path: &str) -> Option<RegistryResponse> {
        if request_path.ends_with('/') {
            return None;
        }
        Some(
            http::Response::builder()
                .status(StatusCode::PERMANENT_REDIRECT)
                .header(http::header::LOCATION, format!("{request_path}/"))
                .body(Body::empty())
                .expect("redirect response"),
        )
    }

    async fn simple_root(
        &self,
        req_headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let variant = preferred_simple_response(
            req_headers.get(http::header::ACCEPT).and_then(|v| v.to_str().ok()),
        );
        let key = format!("{}:{variant}", ctx.repo.id);
        let (body, etag) = match self.simple_root_cache.get(&key) {
            Some(cached) => cached,
            None => {
                let rows = ctx.data.list_package_names(&ctx.repo.id, None, None, 0).await?;
                let projects: Vec<String> = rows.into_iter().map(|r| r.name).collect();
                let body = match variant {
                    "json" => build_simple_root_json(&projects).to_string(),
                    _ => render_root_html(&projects),
                };
                let etag = registry::text_etag(&body);
                self.simple_root_cache.put(key, body.clone(), etag.clone());
                (body, etag)
            }
        };
        Ok(registry::response_with_etag(
            req_headers,
            Bytes::from(body),
            &[
                (
                    "content-type",
                    if variant == "json" {
                        SIMPLE_JSON_CONTENT_TYPE
                    } else {
                        simple_html_content_type(
                            req_headers.get(http::header::ACCEPT).and_then(|v| v.to_str().ok()),
                        )
                    },
                ),
                ("vary", "Accept"),
            ],
            &etag,
        ))
    }

    async fn simple_project(
        &self,
        project_raw: &str,
        req_headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        parse_project_param(project_raw)?;
        let name = normalize_name(project_raw);
        let pkg = ctx
            .data
            .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &name)
            .await?
            .ok_or_else(|| Errors::not_found(None))?;
        let handle = PackageHandle::from(&pkg);
        // Live versions only — pruned releases must drop out of the PEP 503 index.
        let versions = ctx.data.list_live_versions(&handle, Default::default()).await?;
        let rows: Vec<SimpleVersionRow<'_>> = versions
            .iter()
            .map(|row| SimpleVersionRow {
                version: &row.version,
                metadata: &row.metadata,
                created_at: row.created_at,
            })
            .collect();
        let files = build_simple_project_files(&rows, &ctx.base_url, &ctx.repo.mount_path);
        let accept = req_headers.get(http::header::ACCEPT).and_then(|v| v.to_str().ok());
        if preferred_simple_response(accept) == "json" {
            let version_refs: Vec<&str> = versions.iter().map(|row| row.version.as_str()).collect();
            let body = build_simple_project_json(&name, &version_refs, &files).to_string();
            let etag = registry::text_etag(&body);
            Ok(registry::response_with_etag(
                req_headers,
                Bytes::from(body),
                &[("content-type", SIMPLE_JSON_CONTENT_TYPE), ("vary", "Accept")],
                &etag,
            ))
        } else {
            Ok(text_response_with_etag(
                req_headers,
                &render_project_html(&name, &files),
                &[("content-type", simple_html_content_type(accept)), ("vary", "Accept")],
            ))
        }
    }

    async fn download(
        &self,
        filename: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        serve_asset_blob(
            ctx,
            "pypi_file",
            filename,
            ServeRegistryBlobOptions {
                digest: String::new(),
                kind: "pypi_file".to_string(),
                scope: filename.to_string(),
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
}

impl PypiAdapter {
    /// Test/exact-parity accessor over the by-params permission resolver.
    pub fn required_route_permission(&self, method: &Method, m: &RouteMatch) -> Permission {
        (self.permission)(method, m)
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for PypiAdapter {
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
        // TS raises ahead of the permission resolver); only the filename param
        // declares a schema in the TS route table.
        if let Some(filename) = m.param("filename") {
            parse_distribution_filename(filename)?;
        }
        Ok((self.permission)(method, m))
    }

    fn auth_challenge(
        &self,
        _perm: &Permission,
        _ctx: &RequestCtx,
    ) -> Option<registry::AuthChallenge> {
        Some(basic_auth_challenge())
    }

    async fn handle(
        &self,
        m: RouteMatch,
        mut req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let kind = ErrorResponseKind::SingleError;
        let result: Result<RegistryResponse, RegistryError> = match m.entry.handler_id {
            "simpleRoot" => match self.redirect_to_slash(req.uri().path()) {
                Some(response) => Ok(response),
                None => self.simple_root(req.headers(), &ctx).await,
            },
            "simpleProject" => {
                if let Some(response) = self.redirect_to_slash(req.uri().path()) {
                    return response;
                }
                let project = m.param("project").unwrap_or_default().to_string();
                self.simple_project(&project, req.headers(), &ctx).await
            }
            "download" => {
                let filename = m.param("filename").unwrap_or_default().to_string();
                self.download(&filename, &ctx).await
            }
            "upload" => {
                let content_type = req.headers().get(http::header::CONTENT_TYPE).cloned();
                let body = std::mem::replace(req.body_mut(), Body::empty());
                let response = handle_pypi_upload(body, content_type, &ctx).await;
                let succeeded =
                    response.as_ref().map(|res| res.status().is_success()).unwrap_or(false);
                if succeeded {
                    self.simple_root_cache.clear_prefix(&format!("{}:", ctx.repo.id));
                }
                response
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
            default_osv_ecosystem: Some("PyPI"),
            dependency_graph: None,
            referenced_digests: Some(Arc::new(|metadata: &Value| {
                metadata
                    .get("files")
                    .and_then(Value::as_array)
                    .map(|files| {
                        files
                            .iter()
                            .filter_map(|file| file.get("blobDigest"))
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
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

    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA256_HEX: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    // pypi-validation.test.ts

    #[test]
    fn extracts_identity_from_wheel_and_sdist_filenames() {
        assert_eq!(
            parse_pypi_filename("Example_Pkg-1.2.3-py3-none-any.whl"),
            Some(("Example_Pkg".into(), "1.2.3".into()))
        );
        assert_eq!(
            parse_pypi_filename("example-pkg-1.2.3.tar.gz"),
            Some(("example-pkg".into(), "1.2.3".into()))
        );
        assert_eq!(
            parse_pypi_filename("example-pkg-1.2.3.zip"),
            Some(("example-pkg".into(), "1.2.3".into()))
        );
        assert_eq!(parse_pypi_filename("bad.whl"), None);
        assert_eq!(parse_pypi_filename("bad.txt"), None);
    }

    #[test]
    fn matches_declared_versions_against_normalized_tokens() {
        assert!(filename_version_matches("1.0.0-rc.1", "1.0.0_rc_1"));
        assert!(!filename_version_matches("1.0.0", "1.0.1"));
    }

    #[test]
    fn normalizes_stored_metadata_defensively() {
        assert_eq!(normalize_pypi_version_metadata(&Value::Null), PypiVersionMetadata::default());

        let bad_files =
            normalize_pypi_version_metadata(&json!({ "name": "Example", "files": "bad" }));
        assert_eq!(bad_files.name.as_deref(), Some("Example"));
        assert!(bad_files.files.is_empty());

        let good = json!({
            "filename": "pkg-1.0.0.tar.gz",
            "blobDigest": DIGEST,
            "sha256": SHA256_HEX,
            "size": 3,
        });
        let parsed = normalize_pypi_version_metadata(&json!({ "files": [good] }));
        assert_eq!(parsed.files.len(), 1);
        assert_eq!(parsed.files[0].filename, "pkg-1.0.0.tar.gz");

        let with_extra = normalize_pypi_version_metadata(&json!({ "files": [
            { "filename": "pkg-1.0.0.tar.gz", "blobDigest": DIGEST, "sha256": SHA256_HEX, "size": 3, "storedAtPublishTime": true }
        ]}));
        assert_eq!(with_extra.files.len(), 1);

        let unsafe_name = normalize_pypi_version_metadata(&json!({ "files": [
            { "filename": "../pkg-1.0.0.tar.gz", "blobDigest": "not-a-digest", "sha256": SHA256_HEX, "size": 3 }
        ]}));
        assert!(unsafe_name.files.is_empty());
    }

    // simple.test.ts

    #[test]
    fn normalizes_project_names_according_to_pep_503() {
        assert_eq!(normalize_name("My_Pkg.Name"), "my-pkg-name");
        assert_eq!(normalize_name("already-normal"), "already-normal");
    }

    #[test]
    fn validates_project_names_and_filenames_before_storage() {
        assert!(is_valid_project_name("My_Pkg.Name"));
        assert!(!is_valid_project_name("bad/name"));
        assert!(!is_valid_project_name("../pkg"));
        assert!(is_safe_distribution_filename("pkg-1.0.0-py3-none-any.whl"));
        assert!(!is_safe_distribution_filename("pkg/1.0.0.whl"));
        assert!(!is_safe_distribution_filename("pkg\\1.0.0.whl"));
    }

    #[test]
    fn escapes_project_page_filenames_urls_and_requirements() {
        let html = render_project_html(
            "pkg<name>",
            &[SimpleFile {
                filename: "pkg<name>-1.0.0.tar.gz".into(),
                url: "https://repo.test/files/pkg?x=<tag>&y=1".into(),
                sha256: "abc123".into(),
                requires_python: Some(">=3.11,<4".into()),
                size: None,
                upload_time: None,
            }],
        );
        assert!(html.contains("<title>Links for pkg&lt;name&gt;</title>"));
        assert!(html.contains(
            r#"<a href="https://repo.test/files/pkg?x=&lt;tag&gt;&amp;y=1#sha256=abc123" data-requires-python="&gt;=3.11,&lt;4">pkg&lt;name&gt;-1.0.0.tar.gz</a>"#
        ));
    }

    #[test]
    fn renders_a_sorted_root_index_supplied_by_the_caller() {
        let html = render_root_html(&["alpha".into(), "beta".into()]);
        assert!(html.contains(r#"<a href="alpha/">alpha</a>"#));
        assert!(html.contains(r#"<a href="beta/">beta</a>"#));
        assert!(html.contains(r#"content="1.0""#));
    }

    #[test]
    fn builds_simple_root_json_from_supplied_order() {
        assert_eq!(
            build_simple_root_json(&["beta".into(), "alpha".into()]),
            json!({
                "meta": { "api-version": "1.1" },
                "projects": [ { "name": "beta" }, { "name": "alpha" } ],
            })
        );
    }

    #[test]
    fn builds_simple_project_files_from_stored_metadata() {
        let ts = |s: &str| DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc);
        let empty = json!({});
        let with_file = json!({ "files": [{
            "filename": "pkg-name-1.0.0.tar.gz",
            "blobDigest": DIGEST,
            "sha256": SHA256_HEX,
            "requiresPython": ">=3.11",
            "size": 7,
            "storedAtPublishTime": true,
        }]});
        let files = build_simple_project_files(
            &[
                SimpleVersionRow {
                    version: "1.0.0",
                    metadata: &with_file,
                    created_at: ts("2026-01-02T03:04:05Z"),
                },
                SimpleVersionRow {
                    version: "2.0.0",
                    metadata: &empty,
                    created_at: ts("2026-01-03T03:04:05Z"),
                },
            ],
            "https://repo.test",
            "org/pypi",
        );
        assert_eq!(
            files,
            vec![SimpleFile {
                filename: "pkg-name-1.0.0.tar.gz".into(),
                url: "https://repo.test/org/pypi/files/pkg-name-1.0.0.tar.gz".into(),
                sha256: SHA256_HEX.into(),
                requires_python: Some(">=3.11".into()),
                size: Some(7),
                upload_time: Some("2026-01-02T03:04:05.000Z".into()),
            }]
        );
    }

    #[test]
    fn builds_simple_project_json_with_sorted_versions_and_optional_metadata() {
        let doc = build_simple_project_json(
            "pkg",
            &["2.0.0", "1.0.0"],
            &[
                SimpleFile {
                    filename: "pkg-1.0.0.tar.gz".into(),
                    url: "https://repo.test/pkg-1.0.0.tar.gz".into(),
                    sha256: "abc123".into(),
                    requires_python: Some(">=3.11".into()),
                    size: Some(7),
                    upload_time: Some("2026-01-02T03:04:05.000Z".into()),
                },
                SimpleFile {
                    filename: "pkg-2.0.0.tar.gz".into(),
                    url: "https://repo.test/pkg-2.0.0.tar.gz".into(),
                    sha256: "def456".into(),
                    requires_python: None,
                    size: None,
                    upload_time: None,
                },
            ],
        );
        assert_eq!(
            doc,
            json!({
                "meta": { "api-version": "1.1" },
                "name": "pkg",
                "versions": ["1.0.0", "2.0.0"],
                "files": [
                    {
                        "filename": "pkg-1.0.0.tar.gz",
                        "url": "https://repo.test/pkg-1.0.0.tar.gz",
                        "hashes": { "sha256": "abc123" },
                        "requires-python": ">=3.11",
                        "size": 7,
                        "upload-time": "2026-01-02T03:04:05.000Z",
                    },
                    {
                        "filename": "pkg-2.0.0.tar.gz",
                        "url": "https://repo.test/pkg-2.0.0.tar.gz",
                        "hashes": { "sha256": "def456" },
                        "size": null,
                        "upload-time": null,
                    },
                ],
            })
        );
    }

    #[test]
    fn selects_simple_json_only_when_accept_weight_wins() {
        assert_eq!(preferred_simple_response(None), "html");
        assert_eq!(
            preferred_simple_response(Some(&format!(
                "{SIMPLE_JSON_CONTENT_TYPE}; q=0.5, text/html; q=0.4"
            ))),
            "json"
        );
        assert_eq!(preferred_simple_response(Some("application/json, text/html")), "json");
        assert_eq!(
            preferred_simple_response(Some(&format!(
                "{SIMPLE_JSON_CONTENT_TYPE}; q=0, text/html; q=1"
            ))),
            "html"
        );
        assert_eq!(
            preferred_simple_response(Some(&format!(
                "{SIMPLE_JSON_CONTENT_TYPE}; q=0.2, */*; q=0.9"
            ))),
            "html"
        );
    }

    #[test]
    fn keeps_vendor_html_content_type_for_simple_api_accept_headers() {
        assert_eq!(
            simple_html_content_type(Some(&format!("{SIMPLE_JSON_CONTENT_TYPE}; q=0"))),
            SIMPLE_HTML_CONTENT_TYPE
        );
        assert_eq!(simple_html_content_type(Some("text/html")), LEGACY_HTML_CONTENT_TYPE);
    }

    // pypi-upload-lifecycle.test.ts (pure parts)

    #[test]
    fn builds_file_metadata_from_stored_digest_and_plan() {
        assert_eq!(
            build_pypi_file_metadata(
                "hoot_lib-1.2.3-py3-none-any.whl",
                Some("bdist_wheel"),
                Some(">=3.11"),
                4,
                DIGEST
            ),
            PypiFileMeta {
                filename: "hoot_lib-1.2.3-py3-none-any.whl".into(),
                blob_digest: DIGEST.into(),
                sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                requires_python: Some(">=3.11".into()),
                size: 4,
                filetype: Some("bdist_wheel".into()),
            }
        );
    }

    #[test]
    fn keeps_the_existing_scan_media_type_split() {
        assert_eq!(pypi_scan_media_type(Some("bdist_wheel")), "application/zip");
        assert_eq!(pypi_scan_media_type(Some("sdist")), "application/x-tar");
        assert_eq!(pypi_scan_media_type(None), "application/x-tar");
    }

    #[test]
    fn parses_valid_upload_forms_into_plans() {
        let mut form = HashMap::new();
        form.insert("name".into(), UploadField::Text("hoot_lib".into()));
        form.insert("version".into(), UploadField::Text("1.2.3".into()));
        form.insert("sha256_digest".into(), UploadField::Text("0".repeat(64)));
        form.insert(
            "content".into(),
            UploadField::File {
                filename: "hoot_lib-1.2.3-py3-none-any.whl".into(),
                data: b"wheel-bytes".to_vec(),
            },
        );
        let plan = parse_pypi_upload_form(&form, 1024).unwrap();
        assert_eq!(plan.raw_name, "hoot_lib");
        assert_eq!(plan.name, "hoot-lib");
        assert_eq!(plan.version, "1.2.3");
        assert_eq!(plan.filename, "hoot_lib-1.2.3-py3-none-any.whl");
        assert_eq!(plan.expected_digest, Some(format!("sha256:{}", "0".repeat(64))));
        assert_eq!(plan.content, b"wheel-bytes");

        // Filename identity mismatch rejects with the message envelope.
        form.insert("version".into(), UploadField::Text("9.9.9".into()));
        match parse_pypi_upload_form(&form, 1024) {
            Err(UploadParseError::Message(msg)) => {
                assert_eq!(msg, "filename does not match submitted package name and version");
            }
            other => panic!("expected message error, got {other:?}"),
        }
    }

    // pypi-adapter.test.ts (permission + scan)

    fn adapter() -> PypiAdapter {
        PypiAdapter::new()
    }

    fn route_match(handler_id: &str, params: &[(&str, &str)]) -> RouteMatch {
        let compiled = registry::compile_routes(PypiAdapter::routes())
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

    #[test]
    fn maps_permissions_by_artifact_package_or_repo() {
        let adapter = adapter();

        let download = adapter.required_route_permission(
            &Method::GET,
            &route_match("download", &[("filename", "demo_pkg-1.0.0-py3-none-any.whl")]),
        );
        match download.resource {
            Some(PermissionResource::Artifact { artifact_ref, .. }) => {
                assert_eq!(artifact_ref, "demo_pkg-1.0.0-py3-none-any.whl");
            }
            other => panic!("expected artifact resource, got {other:?}"),
        }

        let project = adapter.required_route_permission(
            &Method::GET,
            &route_match("simpleProject", &[("project", "Demo_Pkg")]),
        );
        match project.resource {
            Some(PermissionResource::Package { package_name }) => {
                // The package rule normalizes the project name.
                assert_eq!(package_name, "demo-pkg");
            }
            other => panic!("expected package resource, got {other:?}"),
        }

        let root =
            adapter.required_route_permission(&Method::POST, &route_match("simpleRoot", &[]));
        assert!(root.resource.is_none());
    }

    #[test]
    fn scan_config_references_pypi_ecosystem_and_stored_file_digests() {
        let scan = adapter().scan_provider().expect("scan provider");
        assert_eq!(scan.default_osv_ecosystem, Some("PyPI"));
        assert!(scan.dependency_graph.is_none());
        let digests_fn = scan.referenced_digests.clone().expect("digests");
        let digests = digests_fn(&json!({
            "files": [
                { "blobDigest": "sha256:a" },
                { "blobDigest": 123 },
                null,
                { "filename": "no-digest.whl" },
            ]
        }));
        assert_eq!(digests, vec!["sha256:a".to_string()]);
        let digests_fn2 = scan.referenced_digests.expect("digests");
        let empty = digests_fn2(&json!({ "files": "not-an-array" }));
        assert!(empty.is_empty());
    }
}
