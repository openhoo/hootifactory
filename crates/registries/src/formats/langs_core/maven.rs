//! Maven repository adapter — port of `packages/registry-maven/src`.
//!
//! A coordinate-addressed file store: every PUT (`<group path>/<artifactId>/<version>/<file>`:
//! jars, poms, checksum sidecars, `maven-metadata.xml`) is stored as a
//! path-scoped asset. The primary `<artifactId>-<version>.pom` additionally
//! projects a package/version whose metadata carries the parsed POM
//! dependencies and the POM digest; content-bearing binaries append their
//! digest to that version for retention under a row-locked patch.
//!
//! Capabilities: `virtualizable` only — no proxy ingest/fetch-through and no
//! virtual metadata merge are implemented (parity with the TS adapter).

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use bytes::Bytes;
use hooti_core::errors::{RegistryError, RegistryErrorCode};
use http::{Method, StatusCode};
use registry::{
    ArtifactRuleOptions, Capabilities, ErrorResponseKind, FindOrCreatePackageInput,
    ModuleDescriptor, PackageHandle, PackageRuleOptions, PatchDecision, PatchUpdate, Permission,
    RegistryPlugin, RegistryRequest, RegistryResponse, RequestCtx, RouteEntry, RouteMatch,
    ScanProvider, ServeRegistryBlobOptions, StoreBlobStreamWithRefInput, VersionWriteInput,
    artifact_rule, basic_auth_challenge, by_params, package_rule,
    registry_error_to_module_response, serve_asset_blob,
};
use serde_json::{Map, Value, json};

/// Resolver mapping an HTTP method + route match to the required permission
/// (`resolve_action` closure shared by the adapter field and its constructor).
type PermissionResolver = Arc<dyn Fn(&Method, &RouteMatch) -> Permission + Send + Sync>;

// ---- maven-validation (port of maven-validation.ts) --------------------------

/// Repository path safety: no traversal, no absolute/empty/dir paths.
pub fn is_safe_maven_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 1024 || path.starts_with('/') || path.ends_with('/') {
        return false;
    }
    path.split('/').all(|segment| {
        !(segment.is_empty() || segment == "." || segment == "..")
            && segment.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    })
}

/// Validate a route `path` param (`MavenPathSchema`): 1..=1024 chars + safety.
pub fn parse_maven_path(path: &str) -> Result<(), RegistryError> {
    if !path.is_empty() && path.len() <= 1024 && is_safe_maven_path(path) {
        Ok(())
    } else {
        Err(schema_error(
            RegistryErrorCode::NameInvalid,
            "invalid maven path",
            "invalid maven path",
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

const CONTENT_TYPES: &[(&str, &str)] = &[
    ("pom", "application/xml"),
    ("xml", "application/xml"),
    ("jar", "application/java-archive"),
    ("war", "application/java-archive"),
    ("ear", "application/java-archive"),
    ("aar", "application/java-archive"),
    ("module", "application/json"),
    ("sha1", "text/plain"),
    ("md5", "text/plain"),
    ("sha256", "text/plain"),
    ("sha512", "text/plain"),
    ("asc", "text/plain"),
];

pub fn content_type_for_path(path: &str) -> String {
    let ext = path.rsplit('.').next().unwrap_or("").to_lowercase();
    CONTENT_TYPES
        .iter()
        .find(|(known, _)| *known == ext)
        .map(|(_, ct)| ct.to_string())
        .unwrap_or_else(|| "application/octet-stream".to_string())
}

/// File extensions carrying scannable bytes (the executable/code artifacts).
fn is_scannable_extension(ext: &str) -> bool {
    matches!(ext, "jar" | "war" | "ear" | "aar" | "module")
}

/// True when the path is a content-bearing Maven artifact whose bytes should
/// be scanned; checksum/signature sidecars and metadata files are excluded.
pub fn is_scannable_maven_artifact(path: &str) -> bool {
    let ext = path.rsplit('.').next().unwrap_or("").to_lowercase();
    is_scannable_extension(&ext)
}

/// Parsed Maven coordinates (`MavenCoordinates`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MavenCoordinates {
    pub group_id: String,
    pub artifact_id: String,
    pub version: String,
    pub file: String,
}

/// Parse `<groupId-with-slashes>/<artifactId>/<version>/<file>` coordinates.
/// Returns None for paths too short to be a versioned artifact.
pub fn parse_maven_coordinates(path: &str) -> Option<MavenCoordinates> {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() < 4 {
        return None;
    }
    let file = segments[segments.len() - 1].to_string();
    let version = segments[segments.len() - 2].to_string();
    let artifact_id = segments[segments.len() - 3].to_string();
    let group_id = segments[..segments.len() - 3].join(".");
    if group_id.is_empty() || artifact_id.is_empty() || version.is_empty() || file.is_empty() {
        return None;
    }
    Some(MavenCoordinates { group_id, artifact_id, version, file })
}

/// `groupId:artifactId` when the path is a real versioned artifact file.
pub fn maven_package_for_path(path: &str) -> Option<String> {
    let coords = parse_maven_coordinates(path)?;
    if coords.file.starts_with(&format!("{}-{}", coords.artifact_id, coords.version)) {
        Some(format!("{}:{}", coords.group_id, coords.artifact_id))
    } else {
        None
    }
}

/// True when the path is the primary `<artifactId>-<version>.pom` (no classifier).
pub fn is_primary_pom(coords: &MavenCoordinates) -> bool {
    coords.file == format!("{}-{}.pom", coords.artifact_id, coords.version)
}

// ---- maven-pom (port of maven-pom.ts) ----------------------------------------
//
// The TS reader is explicitly regex-based ("mirroring the NuGet .nuspec
// reader"); this port reproduces its exact regex semantics rather than a
// real XML parse so edge-case behavior stays identical.

const MAX_POM_CHARS: usize = 4 * 1024 * 1024;
const MAX_DEPENDENCIES: usize = 1000;

/// First `<tag>value</tag>` occurrence inside a dependency block, trimmed.
fn tag_value(block: &str, tag: &str) -> Option<String> {
    static CACHE: std::sync::Mutex<Option<HashMap<String, regex::Regex>>> =
        std::sync::Mutex::new(None);
    let mut cache = CACHE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let re = cache.get_or_insert_with(HashMap::new).entry(tag.to_string()).or_insert_with(|| {
        // Tags are caller-fixed literals ("groupId", ...), so the
        // interpolated pattern cannot fail to compile in practice.
        #[allow(clippy::expect_used)]
        regex::Regex::new(&format!(r"<{tag}>\s*([^<]+?)\s*</{tag}>")).expect("valid tag regex")
    });
    re.captures(block).and_then(|caps| caps.get(1)).map(|m| m.as_str().trim().to_string())
}

/// Map of `groupId:artifactId` -> version constraint (empty string when
/// inherited).
pub fn parse_pom_dependencies(xml: &str) -> Vec<(String, String)> {
    // JS `xml.length` counts UTF-16 code units; chars() is the closest cheap
    // approximation (diverges only on astral-plane poms past the cap).
    if xml.chars().count() > MAX_POM_CHARS {
        return Vec::new();
    }
    static DEP_RE: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| crate::static_regex(r"(?s)<dependency>(.*?)</dependency>"));
    let mut out: Vec<(String, String)> = Vec::new();
    for caps in DEP_RE.captures_iter(xml).take(MAX_DEPENDENCIES) {
        let block = &caps[1];
        let group_id = tag_value(block, "groupId");
        let artifact_id = tag_value(block, "artifactId");
        if let (Some(group_id), Some(artifact_id)) = (group_id, artifact_id) {
            let version = tag_value(block, "version").unwrap_or_default();
            out.push((format!("{group_id}:{artifact_id}"), version));
        }
    }
    out
}

// ---- maven-upload-lifecycle (port of maven-upload-lifecycle.ts) --------------

/// Blob/asset kind for stored Maven files; the scope is the repository path.
pub const MAVEN_FILE_KIND: &str = "maven_file";

/// Append `digest` to an existing (possibly malformed) binaryDigests list,
/// deduped.
fn merge_binary_digest(existing: &Value, digest: &str) -> Vec<String> {
    let mut out: Vec<String> = existing
        .as_array()
        .map(|items| items.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default();
    if !out.iter().any(|d| d == digest) {
        out.push(digest.to_string());
    }
    out
}

/// Record a content-bearing binary's digest on its version metadata so
/// retention treats it as part of the version. Runs under a row-locked patch;
/// a missing or soft-deleted version is left untouched.
async fn reference_binary_digest(
    ctx: &RequestCtx,
    coords: &MavenCoordinates,
    digest: &str,
) -> Result<(), RegistryError> {
    let name = format!("{}:{}", coords.group_id, coords.artifact_id);
    let Some(pkg) = ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &name).await?
    else {
        return Ok(());
    };
    let digest = digest.to_string();
    ctx.data
        .patch_package_version(
            &PackageHandle::from(&pkg),
            &coords.version,
            Box::new(move |row| {
                let Some(row) = row else {
                    return PatchDecision { update: None, result: Value::Null };
                };
                if row.deleted_at.is_some() {
                    return PatchDecision { update: None, result: Value::Null };
                }
                let mut metadata = row.metadata.as_object().cloned().unwrap_or_default();
                let merged = merge_binary_digest(
                    metadata.get("binaryDigests").unwrap_or(&Value::Null),
                    &digest,
                );
                metadata.insert("binaryDigests".to_string(), json!(merged));
                PatchDecision {
                    update: Some(PatchUpdate {
                        metadata: Value::Object(metadata),
                        size_bytes: None,
                    }),
                    result: Value::Null,
                }
            }),
        )
        .await?;
    Ok(())
}

async fn collect_body(req: &mut RegistryRequest) -> Result<Vec<u8>, RegistryError> {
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

fn empty_body_response(status: StatusCode) -> RegistryResponse {
    let mut response = RegistryResponse::new(Body::empty());
    *response.status_mut() = status;
    response
}

fn stream_bytes(bytes: Vec<u8>) -> registry::ByteStream {
    Box::pin(futures::stream::once(std::future::ready(Ok(Bytes::from(bytes)))))
}

/// Maven upload handler (`handleMavenUpload`): every PUT is stored as a
/// path-scoped asset; the primary `.pom` additionally projects a
/// package/version with parsed deps.
#[expect(
    clippy::too_many_lines,
    reason = "linear upload transaction keeps protocol ordering auditable"
)]
async fn handle_maven_upload(
    path: &str,
    req: &mut RegistryRequest,
    ctx: &RequestCtx,
) -> Result<RegistryResponse, RegistryError> {
    let media_type = content_type_for_path(path);
    let coords = parse_maven_coordinates(path);
    let primary_pom = coords.as_ref().filter(|c| is_primary_pom(c)).cloned();

    if primary_pom.is_none() {
        // TS rejects a structurally absent body; HTTP always provides a
        // stream, so empty bodies stay storable (parity with ivy).
        let bytes = collect_body(req).await?;
        let stored = ctx
            .data
            .store_blob_stream_with_ref(StoreBlobStreamWithRefInput {
                stream: stream_bytes(bytes.clone()),
                expected_digest: None,
                media_type: Some(media_type.clone()),
                kind: MAVEN_FILE_KIND.to_string(),
                scope: path.to_string(),
                asset: None,
            })
            .await?;

        let scannable = coords.as_ref().is_some_and(|_| is_scannable_maven_artifact(path));
        let scan = match (&coords, scannable) {
            (Some(coords), true) => Some(registry::ScanTag {
                name: Some(format!("{}:{}", coords.group_id, coords.artifact_id)),
                version: Some(coords.version.clone()),
                media_type: Some(media_type.clone()),
            }),
            _ => None,
        };
        ctx.data
            .upsert_asset(registry::AssetUpsertInput {
                digest: stored.digest.clone(),
                role: MAVEN_FILE_KIND.to_string(),
                package: None,
                package_version_id: None,
                scope: Some(path.to_string()),
                path: Some(path.to_string()),
                media_type: Some(media_type.clone()),
                size_bytes: Some(stored.size),
                metadata: None,
                scan,
            })
            .await?;

        // Scan the bytes that actually carry executable code; record their
        // digest on the version for retention.
        if let Some(coords) = &coords
            && is_scannable_maven_artifact(path)
        {
            reference_binary_digest(ctx, coords, &stored.digest).await?;
        }
        return Ok(empty_body_response(StatusCode::CREATED));
    }

    // The primary pom is buffered so its package/version can be projected.
    // Invariant: the `primary_pom.is_none()` branch above returned early.
    let Some(primary_pom) = primary_pom else { unreachable!("primary pom checked") };
    let bytes = collect_body(req).await?;
    let stored = ctx
        .data
        .store_blob_with_ref(registry::StoreBlobWithRefInput {
            data: Bytes::from(bytes.clone()),
            media_type: Some(media_type.clone()),
            kind: MAVEN_FILE_KIND.to_string(),
            scope: path.to_string(),
            asset: None,
        })
        .await?;
    ctx.data
        .upsert_asset(registry::AssetUpsertInput {
            digest: stored.digest.clone(),
            role: MAVEN_FILE_KIND.to_string(),
            package: None,
            package_version_id: None,
            scope: Some(path.to_string()),
            path: Some(path.to_string()),
            media_type: Some(media_type.clone()),
            size_bytes: Some(bytes.len() as i64),
            metadata: None,
            scan: Some(registry::ScanTag {
                name: Some(format!("{}:{}", primary_pom.group_id, primary_pom.artifact_id)),
                version: Some(primary_pom.version.clone()),
                media_type: Some("application/xml".to_string()),
            }),
        })
        .await?;

    let name = format!("{}:{}", primary_pom.group_id, primary_pom.artifact_id);
    let pkg = ctx
        .data
        .find_or_create_package(&FindOrCreatePackageInput {
            name: name.clone(),
            namespace: Some(primary_pom.group_id.clone()),
        })
        .await?;
    ctx.data
        .upsert_package_version(VersionWriteInput {
            package: PackageHandle::from(&pkg),
            version: primary_pom.version.clone(),
            metadata: json!({
                "groupId": primary_pom.group_id,
                "artifactId": primary_pom.artifact_id,
                "version": primary_pom.version,
                "deps": pom_deps_to_value(&parse_pom_dependencies(
                    &String::from_utf8_lossy(&bytes),
                )),
                "pomDigest": stored.digest,
            }),
            size_bytes: bytes.len() as i64,
        })
        .await?;

    Ok(empty_body_response(StatusCode::CREATED))
}

/// Serialize the parsed dep list as a JSON object (`{ name: constraint }`).
fn pom_deps_to_value(deps: &[(String, String)]) -> Value {
    let mut map = Map::new();
    for (name, version) in deps {
        map.insert(name.clone(), json!(version));
    }
    Value::Object(map)
}

// ---- adapter ----------------------------------------------------------------

/// Parse the artifact-level groupId/artifactId out of a `maven-metadata.xml`
/// path (`parseMavenMetadataPath`). Returns None when the path can't carry a
/// valid group + artifact pair.
fn parse_maven_metadata_path(path: &str) -> Option<(String, String)> {
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() < 3 {
        return None;
    }
    let artifact_id = segments[segments.len() - 2];
    let group_id = segments[..segments.len() - 2].join(".");
    if group_id.is_empty() || artifact_id.is_empty() {
        return None;
    }
    Some((group_id, artifact_id.to_string()))
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// UTC `yyyyMMddHHmmss` timestamp stamping generated metadata documents.
fn format_maven_timestamp(date: chrono::DateTime<chrono::Utc>) -> String {
    date.format("%Y%m%d%H%M%S").to_string()
}

fn build_maven_metadata_xml(params: GroupArtifactLatestVersions<'_>) -> String {
    let versions_xml = params
        .versions
        .iter()
        .map(|v| format!("      <version>{}</version>", escape_xml(v)))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>{}</groupId>
  <artifactId>{}</artifactId>
  <versioning>
    <latest>{}</latest>
    <release>{}</release>
    <versions>
{}
    </versions>
    <lastUpdated>{}</lastUpdated>
  </versioning>
</metadata>
"#,
        escape_xml(params.group_id),
        escape_xml(params.artifact_id),
        escape_xml(params.latest),
        escape_xml(params.release),
        versions_xml,
        params.last_updated,
    )
}

struct GroupArtifactLatestVersions<'a> {
    group_id: &'a str,
    artifact_id: &'a str,
    latest: &'a str,
    release: &'a str,
    versions: &'a [String],
    last_updated: String,
}

/// CAS blob digests a version owns: the POM plus every content-bearing binary
/// (`mavenReferencedDigests`), deduped in insertion order.
pub fn maven_referenced_digests(metadata: &Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(pom_digest) = metadata.get("pomDigest").and_then(Value::as_str) {
        out.push(pom_digest.to_string());
    }
    if let Some(binaries) = metadata.get("binaryDigests").and_then(Value::as_array) {
        for d in binaries {
            if let Some(d) = d.as_str()
                && !out.iter().any(|existing| existing == d)
            {
                out.push(d.to_string());
            }
        }
    }
    out
}

fn maven_dependency_graph(metadata: &Value) -> Vec<(String, String)> {
    let Some(deps) = metadata.get("deps").and_then(Value::as_object) else { return Vec::new() };
    deps.iter()
        .filter_map(|(name, constraint)| constraint.as_str().map(|c| (name.clone(), c.to_string())))
        .collect()
}

/// The Maven registry adapter (`MavenAdapter`).
pub struct MavenAdapter {
    descriptor: ModuleDescriptor,
    permission: PermissionResolver,
}

impl std::fmt::Debug for MavenAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MavenAdapter").field("descriptor", &self.descriptor).finish_non_exhaustive()
    }
}

impl Default for MavenAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl MavenAdapter {
    pub fn new() -> Self {
        // TS rule order: packageRule first, then the bare artifactRule — the
        // first matching rule wins inside byParams.
        let package_rule = package_rule(PackageRuleOptions {
            param: "path",
            base: registry::PackageParamOptions {
                normalize: Some(Arc::new(|path, _input| maven_package_for_path(path))),
                ..Default::default()
            },
        });
        let artifact_rule =
            artifact_rule(ArtifactRuleOptions { param: "path", ..Default::default() });
        let resolver = by_params(vec![package_rule, artifact_rule]);
        Self {
            descriptor: ModuleDescriptor {
                id: "maven",
                display_name: "Maven",
                mount_segment: "maven",
                aliases: &[],
                capabilities: Capabilities::from_overrides(false, false, false, true),
                accepts_registry_bearer_token: false,
                api_key_headers: &[],
                error_response_kind: ErrorResponseKind::SingleError,
                compressible_content_types: &[],
            },
            permission: Arc::new(move |method, m| resolver.resolve_action(method, m)),
        }
    }

    fn routes() -> Vec<RouteEntry> {
        vec![
            RouteEntry::new(Method::PUT, "/:path+", "upload"),
            RouteEntry::new(Method::GET, "/:path+", "download"),
        ]
    }

    /// Test/exact-parity accessor over the by-params permission resolver.
    fn required_route_permission(&self, method: &Method, m: &RouteMatch) -> Permission {
        (self.permission)(method, m)
    }

    /// Try to generate maven-metadata.xml from projected version rows.
    /// `Ok(None)` when the package is unknown → fall back to the stored blob.
    async fn generate_maven_metadata_response(
        &self,
        path: &str,
        ctx: &RequestCtx,
    ) -> Result<Option<RegistryResponse>, RegistryError> {
        let Some((group_id, artifact_id)) = parse_maven_metadata_path(path) else {
            return Ok(None);
        };
        let name = format!("{group_id}:{artifact_id}");
        let Some(pkg) =
            ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, &name).await?
        else {
            return Ok(None);
        };
        let handle = PackageHandle::from(&pkg);
        let version_names = ctx.data.list_live_version_names(&handle, true).await?;
        let versions: Vec<String> = version_names;
        let latest = versions.first().cloned().unwrap_or_default();
        let release = versions
            .iter()
            .find(|v| !v.to_uppercase().contains("SNAPSHOT"))
            .cloned()
            .unwrap_or_default();
        let xml = build_maven_metadata_xml(GroupArtifactLatestVersions {
            group_id: &group_id,
            artifact_id: &artifact_id,
            latest: &latest,
            release: &release,
            versions: &versions,
            last_updated: format_maven_timestamp(chrono::Utc::now()),
        });
        let mut response = http::Response::new(Body::from(xml));
        response
            .headers_mut()
            .insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static("application/xml"));
        Ok(Some(response))
    }

    /// Serve a stored Maven file via its path-scoped asset (`download`).
    async fn download(
        &self,
        path: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        if path.ends_with("/maven-metadata.xml")
            && let Some(generated) = self.generate_maven_metadata_response(path, ctx).await?
        {
            return Ok(generated);
        }
        serve_asset_blob(
            ctx,
            MAVEN_FILE_KIND,
            path,
            ServeRegistryBlobOptions {
                digest: String::new(),
                kind: MAVEN_FILE_KIND.to_string(),
                scope: path.to_string(),
                content_type: content_type_for_path(path),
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

#[async_trait::async_trait]
impl RegistryPlugin for MavenAdapter {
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
        // Param schema validation runs BEFORE permission resolution
        // (validateRouteParams in TS raises ahead of the permission resolver).
        if let Some(path) = m.param("path") {
            parse_maven_path(path)?;
        }
        Ok(self.required_route_permission(method, m))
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
            "upload" => {
                let path = m.param("path").unwrap_or_default().to_string();
                handle_maven_upload(&path, &mut req, &ctx).await
            }
            "download" => {
                let path = m.param("path").unwrap_or_default().to_string();
                self.download(&path, &ctx).await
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
            default_osv_ecosystem: Some("Maven"),
            dependency_graph: Some(Arc::new(|input: &registry::DependencyScanInput| {
                registry::DependencyScanResult {
                    deps: maven_dependency_graph(&input.metadata),
                    osv_ecosystem: Some("Maven"),
                    purl_type: Some("maven"),
                }
            })),
            referenced_digests: Some(Arc::new(|metadata: &Value| {
                maven_referenced_digests(metadata)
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

    fn adapter() -> MavenAdapter {
        MavenAdapter::new()
    }

    fn route_match(handler_id: &str, path_param: &str) -> RouteMatch {
        let compiled = registry::compile_routes(MavenAdapter::routes())
            .into_iter()
            .find(|r| r.entry.handler_id == handler_id)
            .unwrap_or_else(|| panic!("no route for {handler_id}"));
        let entry = compiled.entry;
        RouteMatch {
            path: format!("/{path_param}"),
            entry,
            params: vec![("path".to_string(), path_param.to_string())],
        }
    }

    // maven-validation.test.ts

    #[test]
    fn accepts_coordinate_paths_and_rejects_traversal() {
        assert!(is_safe_maven_path("com/example/app/1.0.0/app-1.0.0.jar"));
        assert!(is_safe_maven_path("com/example/app/maven-metadata.xml"));
        assert!(!is_safe_maven_path("com/./app/1.0.0/app-1.0.0.jar"));
        assert!(!is_safe_maven_path("../secret"));
        assert!(!is_safe_maven_path("a//b"));
        assert!(!is_safe_maven_path("a/b/"));
        assert!(!is_safe_maven_path("/abs"));
    }

    #[test]
    fn maps_extensions_to_content_types() {
        assert_eq!(content_type_for_path("a/b-1.0.jar"), "application/java-archive");
        assert_eq!(content_type_for_path("a/b-1.0.pom"), "application/xml");
        assert_eq!(content_type_for_path("a/b-1.0.jar.sha1"), "text/plain");
        assert_eq!(content_type_for_path("a/b-1.0.unknown"), "application/octet-stream");
    }

    #[test]
    fn flags_content_bearing_artifacts_as_scannable_excludes_sidecars() {
        for ext in ["jar", "war", "ear", "aar", "module"] {
            assert!(
                is_scannable_maven_artifact(&format!("com/example/app/1.0.0/app-1.0.0.{ext}")),
                "{ext} should be scannable"
            );
        }
        for path in [
            "com/example/app/1.0.0/app-1.0.0.pom",
            "com/example/app/1.0.0/app-1.0.0.jar.sha1",
            "com/example/app/1.0.0/app-1.0.0.jar.md5",
            "com/example/app/1.0.0/app-1.0.0.jar.sha256",
            "com/example/app/1.0.0/app-1.0.0.jar.asc",
            "com/example/app/maven-metadata.xml",
        ] {
            assert!(!is_scannable_maven_artifact(path), "{path} should not be scanned");
        }
    }

    #[test]
    fn parses_group_artifact_version_file_coordinates() {
        assert_eq!(
            parse_maven_coordinates("com/example/app/1.0.0/app-1.0.0.jar"),
            Some(MavenCoordinates {
                group_id: "com.example".to_string(),
                artifact_id: "app".to_string(),
                version: "1.0.0".to_string(),
                file: "app-1.0.0.jar".to_string(),
            })
        );
        assert_eq!(parse_maven_coordinates("too/short"), None);
    }

    #[test]
    fn identifies_the_primary_pom() {
        let coords =
            parse_maven_coordinates("com/example/app/1.0.0/app-1.0.0.pom").expect("coords");
        assert!(is_primary_pom(&coords));
        let sources =
            parse_maven_coordinates("com/example/app/1.0.0/app-1.0.0-sources.jar").expect("coords");
        assert!(!is_primary_pom(&sources));
    }

    #[test]
    fn derives_the_package_only_for_real_artifact_files() {
        assert_eq!(
            maven_package_for_path("com/example/app/1.0.0/app-1.0.0.jar"),
            Some("com.example:app".to_string())
        );
        // maven-metadata.xml lives one level up and must not be mis-scoped.
        assert_eq!(maven_package_for_path("com/example/app/maven-metadata.xml"), None);
    }

    // maven-pom.test.ts

    const POM: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>app</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>com.google.guava</groupId>
      <artifactId>guava</artifactId>
      <version>33.0.0-jre</version>
    </dependency>
    <dependency>
      <groupId>org.junit.jupiter</groupId>
      <artifactId>junit-jupiter</artifactId>
      <version>5.10.0</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
</project>
"#;

    #[test]
    fn extracts_group_artifact_version_pairs_from_a_pom() {
        assert_eq!(
            parse_pom_dependencies(POM),
            vec![
                ("com.google.guava:guava".to_string(), "33.0.0-jre".to_string()),
                ("org.junit.jupiter:junit-jupiter".to_string(), "5.10.0".to_string()),
            ]
        );
    }

    #[test]
    fn returns_empty_for_a_pom_without_dependencies() {
        assert!(parse_pom_dependencies("<project><artifactId>x</artifactId></project>").is_empty());
    }

    // maven-adapter.test.ts (route surface + permission + scan contract)

    #[test]
    fn declares_upload_and_download_routes() {
        let routes = adapter().routes();
        let rendered: Vec<(Method, &str, &str)> =
            routes.iter().map(|r| (r.method.clone(), r.pattern, r.handler_id)).collect();
        assert_eq!(
            rendered,
            vec![(Method::PUT, "/:path+", "upload"), (Method::GET, "/:path+", "download"),]
        );
    }

    #[test]
    fn scopes_write_permission_to_the_package_for_artifact_files() {
        let perm = adapter().required_route_permission(
            &Method::PUT,
            &route_match("upload", "com/example/app/1.0.0/app-1.0.0.jar"),
        );
        match perm.resource {
            Some(PermissionResource::Package { package_name }) => {
                assert_eq!(package_name, "com.example:app");
            }
            other => panic!("expected package resource, got {other:?}"),
        }
        assert_eq!(perm.action, types::Action::Write);
    }

    #[test]
    fn scopes_metadata_files_to_the_artifact_path() {
        let perm = adapter().required_route_permission(
            &Method::GET,
            &route_match("download", "com/example/app/maven-metadata.xml"),
        );
        match perm.resource {
            Some(PermissionResource::Artifact { artifact_ref, package_name }) => {
                assert_eq!(artifact_ref, "com/example/app/maven-metadata.xml");
                assert_eq!(package_name, None);
            }
            other => panic!("expected artifact resource, got {other:?}"),
        }
        assert_eq!(perm.action, types::Action::Read);
    }

    #[test]
    fn references_the_pom_and_every_binary_digest_a_version_owns() {
        assert!(maven_referenced_digests(&json!({})).is_empty());
        assert_eq!(
            maven_referenced_digests(&json!({ "pomDigest": "sha256:pom" })),
            vec!["sha256:pom".to_string()]
        );
        assert_eq!(
            maven_referenced_digests(&json!({
                "pomDigest": "sha256:pom",
                "binaryDigests": ["sha256:jar", "sha256:war", "sha256:jar", 42],
            })),
            vec!["sha256:pom".to_string(), "sha256:jar".to_string(), "sha256:war".to_string()]
        );
    }

    #[test]
    fn generates_metadata_documents_with_escaped_fields_and_release_selection() {
        let xml = build_maven_metadata_xml(GroupArtifactLatestVersions {
            group_id: "com.example",
            artifact_id: "app",
            latest: "2.0.0-SNAPSHOT",
            release: "1.1.0",
            versions: &["2.0.0-SNAPSHOT".to_string(), "1.1.0".to_string()],
            last_updated: "20260102030405".to_string(),
        });
        assert!(xml.contains("<groupId>com.example</groupId>"));
        assert!(xml.contains("<artifactId>app</artifactId>"));
        assert!(xml.contains("<latest>2.0.0-SNAPSHOT</latest>"));
        assert!(xml.contains("<release>1.1.0</release>"));
        assert!(xml.contains("<version>2.0.0-SNAPSHOT</version>"));
        assert!(xml.contains("<version>1.1.0</version>"));
        assert!(xml.contains("<lastUpdated>20260102030405</lastUpdated>"));

        let escaped = build_maven_metadata_xml(GroupArtifactLatestVersions {
            group_id: "a&b<c>",
            artifact_id: "app",
            latest: "",
            release: "",
            versions: &[],
            last_updated: "20260102030405".to_string(),
        });
        assert!(escaped.contains("<groupId>a&amp;b&lt;c&gt;</groupId>"));
    }

    #[test]
    fn formats_utc_timestamps_as_compact_digits() {
        let ts = chrono::DateTime::parse_from_rfc3339("2026-01-02T03:04:05Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert_eq!(format_maven_timestamp(ts), "20260102030405");
    }

    #[test]
    fn parses_metadata_paths_into_group_artifact_pairs() {
        assert_eq!(
            parse_maven_metadata_path("com/example/app/maven-metadata.xml"),
            Some(("com.example".to_string(), "app".to_string()))
        );
        assert_eq!(
            parse_maven_metadata_path(
                "org/springframework/boot/spring-boot-starter/maven-metadata.xml"
            ),
            Some(("org.springframework.boot".to_string(), "spring-boot-starter".to_string()))
        );
        assert_eq!(parse_maven_metadata_path("short/metadata.xml"), None);
    }

    #[test]
    fn scans_metadata_dep_objects_into_dependency_graphs() {
        let graph_fn =
            adapter().scan_provider().expect("scan provider").dependency_graph.expect("graph");
        let result = graph_fn(&registry::DependencyScanInput {
            metadata: json!({ "deps": { "com.google.guava:guava": "33.0.0-jre", "bad": 42 } }),
        });
        assert_eq!(result.osv_ecosystem, Some("Maven"));
        assert_eq!(result.purl_type, Some("maven"));
        assert_eq!(
            result.deps,
            vec![("com.google.guava:guava".to_string(), "33.0.0-jre".to_string())]
        );
    }
}
