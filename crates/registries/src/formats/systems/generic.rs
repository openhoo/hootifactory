//! Generic / raw registry — port of `packages/registry-generic/src`
//! (`generic-adapter.ts`, `generic-validation.ts`,
//! `generic-store-lifecycle.ts`, `generic-proxy-lifecycle.ts`).
//!
//! An arbitrary path-addressed blob store: `PUT /<path>` uploads a raw file at
//! a repo-relative path (paths are mutable addresses, not digests),
//! `GET`/`HEAD /<path>` serve it back with checksum sidecar headers,
//! `DELETE /<path>` removes it, and `GET /` returns a directory listing
//! (optionally filtered by a `?prefix=` query). Proxyable and virtualizable.
//!
//! The TS publish already buffers under `limits.maxUploadBytes`
//! (`readBoundedStream`, 413 beyond), so the Rust bounded read through
//! `axum::body::to_bytes` is wire-parity exact.

use std::sync::Arc;

use axum::body::Body;
use bytes::Bytes;
use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use http::{HeaderMap, StatusCode};
use sha2::{Digest as ShaDigest, Sha512};

use registry::{
    ArtifactParamOptions, ArtifactRuleOptions, AuthChallenge, Capabilities, ErrorEnvelope,
    ErrorResponseKind, FindOrCreatePackageInput, ModuleDescriptor, PackageHandle, PackageRow,
    Permission, PermissionInput, RegistryPlugin, RegistryRequest, RegistryResponse, RequestCtx,
    RouteEntry, RouteFlags, RouteMatch, ScanProvider, ScanTag, ServeBlobRefKey,
    ServeRegistryBlobOptions, UpsertVersionBlobInput, VersionBlobInput, artifact_rule,
    basic_auth_challenge, by_params, registry_error_response_for_kind,
    registry_error_to_module_response, response_with_etag, serve_registry_blob, text_etag,
};

// ---- validation (generic-validation.ts) -------------------------------------

/// The single version holding the live blob for a stored path.
pub const GENERIC_VERSION: &str = "current";
/// Default media type when an uploader supplies none.
pub const DEFAULT_GENERIC_CONTENT_TYPE: &str = "application/octet-stream";

const GENERIC_BLOB_KIND: &str = "generic_blob";
const INDEX_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Stable blob-ref scope for a stored generic path.
pub fn generic_blob_scope(path: &str) -> String {
    format!("generic/{path}")
}

/// Validate a generic path: repo-relative, slash-separated, no control bytes,
/// no backslashes, no empty/`.`/`..` segments (path-escape guards).
pub fn is_valid_generic_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 1024 {
        return false;
    }
    if path.starts_with('/') || path.ends_with('/') || path.contains('\\') {
        return false;
    }
    // Reject ASCII control bytes (NUL..US and DEL) in a stored path.
    if path.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return false;
    }
    !path.split('/').any(|segment| segment.is_empty() || segment == "." || segment == "..")
}

/// A directory prefix for the index listing: same rules as a path but may be
/// empty (the repository root).
pub fn is_valid_generic_prefix(prefix: &str) -> bool {
    prefix.is_empty() || is_valid_generic_path(prefix)
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '!' | '#' | '$' | '&' | '^' | '_' | '.' | '+' | '-')
}

/// Normalize an uploader-supplied content-type, falling back to the default.
/// A media type must be a sane `type/subtype` token pair.
pub fn normalize_generic_content_type(raw: Option<&str>) -> String {
    let Some(raw) = raw else {
        return DEFAULT_GENERIC_CONTENT_TYPE.into();
    };
    let trimmed = raw.split(';').next().unwrap_or("").trim();
    let valid = |t: &str| {
        !t.is_empty()
            && t.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
            && t.chars().all(is_token_char)
    };
    match trimmed.split_once('/') {
        Some((ty, sub)) if valid(ty) && valid(sub) && !sub.contains('/') => trimmed.to_string(),
        _ => DEFAULT_GENERIC_CONTENT_TYPE.into(),
    }
}

/// What we persist per stored path (`GenericVersionMeta`). The blob lives in
/// CAS keyed by `blob_digest`; checksums are served as sidecar headers. `md5`
/// is optional so metadata persisted before md5 was tracked still parses.
#[derive(Clone, Debug, PartialEq)]
pub struct GenericVersionMeta {
    pub path: String,
    pub blob_digest: String,
    pub md5: Option<String>,
    pub sha256: String,
    pub sha512: String,
    pub size: i64,
    pub content_type: String,
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parse stored version metadata into [`GenericVersionMeta`] (`None` on shape
/// mismatch, mirroring zod `safeParse`).
pub fn parse_generic_version_meta(value: Option<&serde_json::Value>) -> Option<GenericVersionMeta> {
    #[derive(serde::Deserialize)]
    struct Raw {
        path: String,
        #[serde(rename = "blobDigest")]
        blob_digest: String,
        md5: Option<String>,
        sha256: String,
        sha512: String,
        size: i64,
        #[serde(rename = "contentType")]
        content_type: String,
    }
    let raw: Raw = serde_json::from_value(value?.clone()).ok()?;
    if !is_valid_generic_path(&raw.path)
        || !is_lower_hex(raw.blob_digest.strip_prefix("sha256:")?, 64)
        || !is_lower_hex(&raw.sha256, 64)
        || !is_lower_hex(&raw.sha512, 128)
        || raw.md5.as_ref().is_some_and(|m| !is_lower_hex(m, 32))
        || raw.size < 0
        || raw.content_type.is_empty()
        || raw.content_type.len() > 256
    {
        return None;
    }
    Some(GenericVersionMeta {
        path: raw.path,
        blob_digest: raw.blob_digest,
        md5: raw.md5,
        sha256: raw.sha256,
        sha512: raw.sha512,
        size: raw.size,
        content_type: raw.content_type,
    })
}

/// One row of the index listing; `md5` omitted for legacy metas so the body —
/// and its ETag — stays stable.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct GenericIndexEntry {
    pub path: String,
    pub size: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub md5: Option<String>,
    pub sha256: String,
    #[serde(rename = "contentType")]
    pub content_type: String,
}

/// Build the directory/index listing rows: filter by prefix, then sort by
/// codepoint ordering (not locale collation) so the listing — and its ETag —
/// is byte-stable across runtimes.
pub fn build_generic_index_entries(
    metas: &[GenericVersionMeta],
    prefix: &str,
) -> Vec<GenericIndexEntry> {
    let normalized_prefix = if prefix.is_empty() {
        String::new()
    } else {
        format!("{}/", prefix.strip_suffix('/').unwrap_or(prefix))
    };
    let mut entries: Vec<GenericIndexEntry> = metas
        .iter()
        .filter(|meta| normalized_prefix.is_empty() || meta.path.starts_with(&normalized_prefix))
        .map(|meta| GenericIndexEntry {
            path: meta.path.clone(),
            size: meta.size,
            md5: meta.md5.clone(),
            sha256: meta.sha256.clone(),
            content_type: meta.content_type.clone(),
        })
        .collect();
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    entries
}

/// Serialize metadata exactly like the TS object spread (camelCase keys, md5
/// present whenever known).
fn meta_to_json(meta: &GenericVersionMeta) -> serde_json::Value {
    let mut obj = serde_json::json!({
        "path": meta.path,
        "blobDigest": meta.blob_digest,
        "sha256": meta.sha256,
        "sha512": meta.sha512,
        "size": meta.size,
        "contentType": meta.content_type,
    });
    if let Some(md5) = &meta.md5 {
        obj["md5"] = serde_json::Value::String(md5.clone());
    }
    obj
}

// ---- store lifecycle (generic-store-lifecycle.ts) -----------------------------

struct GenericStoreResult {
    path: String,
    size: i64,
    sha256: String,
    sha512: String,
    created: bool,
}

fn package_handle(pkg: &PackageRow) -> PackageHandle {
    PackageHandle::from(pkg)
}

/// Upload a raw blob at `path`. Paths are *mutable* addresses, so a re-`PUT`
/// overwrites the live blob: the existing live version's blob digest rides
/// along as `previous_digest` so the old CAS ref is released, then the single
/// `current` version is upserted with derived sha256/sha512/md5 metadata.
///
/// Concurrency note: TS additionally serializes same-path PUTs per process so
/// a stale previous-digest read cannot leak the losing writer's fresh CAS ref.
/// Here the platform's row-locked upsert releases exactly the passed digest;
/// worst case in a same-path race is one leaked ref that retention GC
/// reclaims — never a correctness break.
async fn handle_generic_store(
    path: &str,
    data: Bytes,
    content_type: Option<&str>,
    ctx: &RequestCtx,
) -> Result<GenericStoreResult, RegistryError> {
    let scope = generic_blob_scope(path);
    let media_type = normalize_generic_content_type(content_type);

    // Content hashes derive from the bytes, so compute them up front and assert
    // the store agrees on the sha256 digest below.
    let digest = hooti_core::compute_digest(&data);
    let blob_digest = digest.as_str().to_string();
    let sha256 = digest.hex().to_string();
    let sha512 = hex_sha512(&data);
    let size = data.len() as i64;
    let meta = GenericVersionMeta {
        path: path.to_string(),
        blob_digest: blob_digest.clone(),
        md5: Some(crate::formats::systems::support::md5_hex(&data)),
        sha256: sha256.clone(),
        sha512: sha512.clone(),
        size,
        content_type: media_type.clone(),
    };

    let pkg = ctx
        .data
        .find_or_create_package(&FindOrCreatePackageInput {
            name: path.to_string(),
            namespace: None,
        })
        .await?;
    let existing = ctx.data.find_live_version(&package_handle(&pkg), GENERIC_VERSION).await?;
    let previous_digest = existing
        .as_ref()
        .and_then(|row| parse_generic_version_meta(Some(&row.metadata)))
        .map(|m| m.blob_digest);

    let outcome = ctx
        .data
        .upsert_package_version_with_blob_ref(UpsertVersionBlobInput {
            package: package_handle(&pkg),
            version: GENERIC_VERSION.into(),
            metadata: meta_to_json(&meta),
            size_bytes: size,
            scan: Some(ScanTag {
                name: Some(path.to_string()),
                version: Some(GENERIC_VERSION.into()),
                media_type: Some(media_type),
            }),
            blob: VersionBlobInput {
                data,
                media_type: None,
                kind: GENERIC_BLOB_KIND.into(),
                scope,
                previous_digest,
                asset: None,
            },
        })
        .await?;
    if outcome.stored.digest != blob_digest {
        return Err(RegistryError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            RegistryErrorCode::NotFound,
            "stored generic blob digest mismatch",
        ));
    }

    Ok(GenericStoreResult {
        path: path.to_string(),
        size,
        sha256,
        sha512,
        created: existing.is_none(),
    })
}

// ---- proxy lifecycle (generic-proxy-lifecycle.ts) ------------------------------

/// Build the upstream URL for a path against the configured base. A generic
/// path permits URL-significant bytes (`?`, `#`, `%`, spaces), so each segment
/// is percent-encoded to keep them from turning into a query string / fragment
/// and fetching the wrong upstream resource. (Over-encoding relative to JS
/// `encodeURIComponent` is equivalent on the wire: servers decode `%XX`
/// identically.)
pub fn generic_upstream_url(upstream_base: &str, path: &str) -> String {
    let encoded: Vec<String> = path
        .split('/')
        .map(|segment| {
            percent_encoding::utf8_percent_encode(segment, percent_encoding::NON_ALPHANUMERIC)
                .to_string()
        })
        .collect();
    format!("{}/{}", upstream_base.trim_end_matches('/'), encoded.join("/"))
}

/// Host of an upstream base URL (host includes port), or `None`. Hand-rolled
/// because this crate carries no URL-parser dependency; upstream bases are
/// always absolute `http(s)` URLs.
fn upstream_host(upstream_base: &str) -> Option<String> {
    let rest =
        upstream_base.strip_prefix("https://").or_else(|| upstream_base.strip_prefix("http://"))?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let mut authority = &rest[..authority_end];
    if let Some(at) = authority.rfind('@') {
        // Userinfo credentials never participate in host matching.
        authority = &authority[at + 1..];
    }
    if authority.is_empty() || (!authority.contains('.') && authority != "localhost") {
        return None;
    }
    Some(authority.to_string())
}

/// Pull-through: fetch the blob at `path` from the upstream base URL and mirror
/// it into this proxy repo's CAS as a stored generic path. `true` on success.
async fn handle_generic_proxy_ingest(path: &str, upstream_base: &str, ctx: &RequestCtx) -> bool {
    if !is_valid_generic_path(path) {
        return false;
    }
    let Some(host) = upstream_host(upstream_base) else {
        return false;
    };
    let url = generic_upstream_url(upstream_base, path);
    let client = match crate::formats::systems::support::safe_client() {
        Some(client) => client,
        None => return false,
    };
    let response = hooti_core::safe_fetch(
        client,
        &url,
        hooti_core::SafeFetchOptions {
            allowed_hosts: Some(vec![host]),
            enforce_public_network: ctx.limits.enforce_public_network,
            ..hooti_core::SafeFetchOptions::default()
        },
    )
    .await
    .ok();
    let Some(response) = response else { return false };
    if !response.status().is_success() {
        return false;
    }
    // Bounded read: an oversized upstream blob mirrors nothing.
    let content_type = response
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let Ok(bytes) = response.bytes().await else {
        return false;
    };
    if bytes.len() as u64 > ctx.limits.max_upload_bytes {
        return false;
    }
    handle_generic_store(path, bytes, content_type.as_deref(), ctx).await.is_ok()
}

// ---- plugin --------------------------------------------------------------------

/// The generic/raw registry adapter.
#[derive(Debug)]
pub struct GenericAdapter;

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    id: "generic",
    display_name: "Generic",
    mount_segment: "generic",
    aliases: &["raw"],
    capabilities: Capabilities::from_overrides(false, false, true, true),
    accepts_registry_bearer_token: false,
    api_key_headers: &[],
    error_response_kind: ErrorResponseKind::SingleError,
    compressible_content_types: &[INDEX_CONTENT_TYPE],
};

impl GenericAdapter {
    fn resolve_permission(&self, method: &http::Method, m: &RouteMatch) -> Permission {
        by_params(vec![artifact_rule(ArtifactRuleOptions {
            param: "path",
            base: ArtifactParamOptions {
                package_name: Some(Arc::new(|input: &PermissionInput| {
                    input.param("path").map(str::to_string)
                })),
                artifact_ref: Some(Arc::new(|path: &str, _: &PermissionInput| {
                    Some(generic_blob_scope(path))
                })),
                ..ArtifactParamOptions::default()
            },
        })])
        .resolve_action(method, m)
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

    /// `GET`/`HEAD /<path>` — serve the stored blob with checksum sidecars.
    async fn download(
        &self,
        m: &RouteMatch,
        req_headers: &HeaderMap,
        method: &http::Method,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let path = m.param("path").unwrap_or_default();
        let pkg = self.require_package(ctx, path).await?;
        let row = ctx.data.find_live_version(&package_handle(&pkg), GENERIC_VERSION).await?;
        let meta = parse_generic_version_meta(row.as_ref().map(|r| &r.metadata))
            .ok_or_else(|| Errors::not_found(None))?;
        let etag = format!("\"{}\"", meta.sha256);
        // Checksum sidecars; `x-checksum-md5` omitted for legacy blobs that
        // predate md5 tracking. Paths are mutable addresses, so caches must
        // revalidate against the sha256 ETag rather than cache immutably.
        let mut extra_headers = vec![
            ("x-checksum-sha256".into(), meta.sha256.clone()),
            ("x-checksum-sha512".into(), meta.sha512.clone()),
            ("cache-control".into(), "no-cache".into()),
        ];
        if let Some(md5) = &meta.md5 {
            extra_headers.push(("x-checksum-md5".into(), md5.clone()));
        }
        // HEAD carries no body, so surface the exact size there — letting a
        // client size the artifact before issuing the GET.
        if *method == http::Method::HEAD {
            extra_headers.push(("content-length".into(), meta.size.to_string()));
        }
        serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest: meta.blob_digest.clone(),
                kind: GENERIC_BLOB_KIND.into(),
                scope: generic_blob_scope(path),
                content_type: meta.content_type.clone(),
                download_filename: None,
                extra_headers,
                blocked: None,
                req_headers: Some(req_headers.clone()),
                etag: Some(etag),
                missing: None,
            },
        )
        .await
    }

    /// `GET /` — deterministic JSON listing filtered by `?prefix=`.
    async fn index(
        &self,
        query: Option<&str>,
        req_headers: &HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let prefix_raw = extract_prefix_query(query);
        // `docs` and `docs/` are the same directory: strip one trailing slash
        // from the query before validating (a stored path forbids it).
        let normalized = prefix_raw.strip_suffix('/').unwrap_or(&prefix_raw);
        if !is_valid_generic_prefix(normalized) {
            return Err(RegistryError::new(
                StatusCode::BAD_REQUEST,
                RegistryErrorCode::NameInvalid,
                "invalid generic prefix",
            ));
        }
        let metas = self.list_metas(ctx).await?;
        let entries = build_generic_index_entries(&metas, normalized);
        let body = serde_json::json!({ "prefix": normalized, "entries": entries });
        let text = serde_json::to_string(&body).unwrap_or_else(|_| "null".into());
        Ok(response_with_etag(
            req_headers,
            Bytes::copy_from_slice(text.as_bytes()),
            &[("content-type", INDEX_CONTENT_TYPE)],
            &text_etag(&text),
        ))
    }

    /// Every live path's stored metadata across the repo, batched over all
    /// packages instead of a per-package lookup so the index scales with repo
    /// size.
    async fn list_metas(&self, ctx: &RequestCtx) -> Result<Vec<GenericVersionMeta>, RegistryError> {
        let pkgs = ctx.data.list_packages(&ctx.repo.id).await?;
        let live_by_package = ctx.data.list_live_versions_for_packages(&pkgs, false).await?;
        let mut metas = Vec::new();
        for pkg in &pkgs {
            if let Some(rows) = live_by_package.get(&pkg.id)
                && let Some(row) = rows.iter().find(|r| r.version == GENERIC_VERSION)
                && let Some(meta) = parse_generic_version_meta(Some(&row.metadata))
            {
                metas.push(meta);
            }
        }
        Ok(metas)
    }

    /// `DELETE /<path>` — tombstone versions referencing the blob (so reads
    /// stop resolving the path) and release its CAS ref so retention can GC
    /// the bytes.
    async fn remove(
        &self,
        m: &RouteMatch,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let path = m.param("path").unwrap_or_default();
        let pkg = self.require_package(ctx, path).await?;
        let row = ctx.data.find_live_version(&package_handle(&pkg), GENERIC_VERSION).await?;
        let meta = parse_generic_version_meta(row.as_ref().map(|r| &r.metadata))
            .ok_or_else(|| Errors::not_found(None))?;
        ctx.data
            .mark_package_versions_deleted_by_digest(&package_handle(&pkg), &meta.blob_digest)
            .await?;
        ctx.data
            .release_blob_ref(&ServeBlobRefKey {
                digest: meta.blob_digest,
                kind: GENERIC_BLOB_KIND.into(),
                scope: generic_blob_scope(path),
            })
            .await?;
        let mut res = RegistryResponse::new(Body::empty());
        *res.status_mut() = StatusCode::NO_CONTENT;
        Ok(res)
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for GenericAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        // The bare-root listing is declared before the `:path+` catch-alls; a
        // proxy-repo GET miss mirrors the upstream blob by `params.path`.
        vec![
            RouteEntry::new(http::Method::GET, "/", "index"),
            RouteEntry::with_flags(
                http::Method::GET,
                "/:path+",
                "download",
                RouteFlags {
                    proxy_refresh_trigger: true,
                    package_param: Some("path"),
                    ..RouteFlags::none()
                },
            ),
            RouteEntry::new(http::Method::HEAD, "/:path+", "head"),
            RouteEntry::new(http::Method::PUT, "/:path+", "publish"),
            RouteEntry::new(http::Method::DELETE, "/:path+", "remove"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // Param schemas reject before permission resolution (invalid generic
        // path → NAME_INVALID 400 rendered in this module's envelope).
        if let Some(path) = m.param("path")
            && !is_valid_generic_path(path)
        {
            return Err(RegistryError::new(
                StatusCode::BAD_REQUEST,
                RegistryErrorCode::NameInvalid,
                "invalid generic path",
            ));
        }
        Ok(self.resolve_permission(method, m))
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
        let handler_id = m.entry.handler_id;
        let result: Result<RegistryResponse, RegistryError> = match handler_id {
            "index" => self.index(req.uri().query(), req.headers(), &ctx).await,
            "download" | "head" => self.download(&m, req.headers(), req.method(), &ctx).await,
            "publish" => {
                let content_type = req
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let (_, body) = req.into_parts();
                match axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await {
                    Ok(data) => {
                        let path = m.param("path").unwrap_or_default().to_string();
                        match handle_generic_store(&path, data, content_type.as_deref(), &ctx).await
                        {
                            Ok(result) => Ok(json_status_response(
                                serde_json::json!({
                                    "ok": true,
                                    "path": result.path,
                                    "size": result.size,
                                    "sha256": result.sha256,
                                    "sha512": result.sha512,
                                }),
                                if result.created { StatusCode::CREATED } else { StatusCode::OK },
                            )),
                            Err(err) => Err(err),
                        }
                    }
                    // The bounded read crossed maxUploadBytes.
                    Err(_) => {
                        Ok(single_error_json(StatusCode::PAYLOAD_TOO_LARGE, "payload too large"))
                    }
                }
            }
            "remove" => self.remove(&m, &ctx).await,
            other => {
                tracing::warn!(handler = other, "generic: unknown handler");
                Err(Errors::not_found(None))
            }
        };
        match result {
            Ok(res) => res,
            Err(err) => registry_error_to_module_response(ErrorResponseKind::SingleError, &err),
        }
    }

    async fn proxy_ingest(&self, name: &str, upstream_base: &str, ctx: &RequestCtx) -> bool {
        handle_generic_proxy_ingest(name, upstream_base, ctx).await
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        // Referenced digests: the CAS blob backing each stored path.
        Some(ScanProvider {
            referenced_digests: Some(Arc::new(|metadata: &serde_json::Value| {
                metadata
                    .get("blobDigest")
                    .and_then(serde_json::Value::as_str)
                    .map(|d| vec![d.to_string()])
                    .unwrap_or_default()
            })),
            ..ScanProvider::default()
        })
    }
}

// ---- small response/query helpers -----------------------------------------------

fn extract_prefix_query(query: Option<&str>) -> String {
    let Some(query) = query else { return String::new() };
    for pair in query.split('&') {
        if let Some(value) = pair.strip_prefix("prefix=") {
            return percent_encoding::percent_decode_str(value).decode_utf8_lossy().to_string();
        }
    }
    String::new()
}

fn single_error_json(status: StatusCode, message: &str) -> RegistryResponse {
    registry_error_response_for_kind(
        ErrorResponseKind::SingleError,
        ErrorEnvelope::new(status, message),
    )
}

fn json_status_response(body: serde_json::Value, status: StatusCode) -> RegistryResponse {
    let mut res = RegistryResponse::new(Body::from(serde_json::to_vec(&body).unwrap_or_default()));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static(INDEX_CONTENT_TYPE));
    res
}

fn hex_sha512(data: &[u8]) -> String {
    let mut hasher = Sha512::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    // Pure-logic ports of the generic-validation rules exercised across
    // generic-adapter.test.ts fixtures plus the zod schema constraints.

    #[test]
    fn valid_paths_accepted() {
        assert!(is_valid_generic_path("file.tar.gz"));
        assert!(is_valid_generic_path("a/b/c/d.txt"));
        assert!(is_valid_generic_path("v1.0/pkg~name+build.bin"));
        assert!(is_valid_generic_path("a".repeat(1024).as_str()));
    }

    #[test]
    fn invalid_paths_rejected_traversal_guards() {
        assert!(!is_valid_generic_path(""));
        assert!(!is_valid_generic_path(&"a".repeat(1025)));
        assert!(!is_valid_generic_path("/leading"));
        assert!(!is_valid_generic_path("trailing/"));
        assert!(!is_valid_generic_path("back\\slash"));
        assert!(!is_valid_generic_path("dou//ble"));
        assert!(!is_valid_generic_path("./dot"));
        assert!(!is_valid_generic_path("../escape"));
        assert!(!is_valid_generic_path("ok/../escape"));
        assert!(!is_valid_generic_path("nul\u{0}byte"));
        assert!(!is_valid_generic_path("del\u{7f}byte"));
        assert!(!is_valid_generic_path("ctrl\u{1f}byte"));
    }

    #[test]
    fn prefixes_allow_empty_reject_bad_shapes() {
        assert!(is_valid_generic_prefix(""));
        assert!(is_valid_generic_prefix("docs"));
        // Trailing slash is stripped by the route layer before validation, so
        // the raw validator rejects it like any path would.
        assert!(!is_valid_generic_prefix("docs/"));
        assert!(!is_valid_generic_prefix(".."));
    }

    #[test]
    fn content_type_normalization_falls_back_to_default() {
        assert_eq!(normalize_generic_content_type(Some("text/plain; charset=utf-8")), "text/plain");
        assert_eq!(normalize_generic_content_type(None), DEFAULT_GENERIC_CONTENT_TYPE);
        assert_eq!(normalize_generic_content_type(Some("")), DEFAULT_GENERIC_CONTENT_TYPE);
        assert_eq!(normalize_generic_content_type(Some("   ")), DEFAULT_GENERIC_CONTENT_TYPE);
        assert_eq!(
            normalize_generic_content_type(Some(&"x".repeat(257))),
            DEFAULT_GENERIC_CONTENT_TYPE
        );
        for bad in ["noslash", "/leading", "trailing/", "a/b/c", "-lead/sub"] {
            assert_eq!(
                normalize_generic_content_type(Some(bad)),
                DEFAULT_GENERIC_CONTENT_TYPE,
                "{bad}"
            );
        }
        assert_eq!(
            normalize_generic_content_type(Some("application/vnd+vendor.json")),
            "application/vnd+vendor.json"
        );
    }

    #[test]
    fn meta_roundtrip_and_legacy_without_md5() {
        let value = serde_json::json!({
            "path": "dir/file.bin",
            "blobDigest": concat!("sha256:", "9f64a747e1b97f131fabb6b447296c9b6f0201e79fb3c5356e6c77e89b6a806a"),
            "md5": "bf13e4b836ad6ff5c1cb0a2e57a6a5d4",
            "sha256": "9f64a747e1b97f131fabb6b447296c9b6f0201e79fb3c5356e6c77e89b6a806a",
            "sha512": "0".repeat(128),
            "size": 4,
            "contentType": "application/octet-stream",
        });
        let meta = parse_generic_version_meta(Some(&value)).expect("parses");
        assert_eq!(meta.path, "dir/file.bin");

        let mut legacy = value.clone();
        legacy["md5"] = serde_json::Value::Null;
        let meta = parse_generic_version_meta(Some(&legacy)).expect("legacy parses");
        assert_eq!(meta.md5, None);

        assert!(parse_generic_version_meta(None).is_none());
        assert!(parse_generic_version_meta(Some(&serde_json::Value::Null)).is_none());

        let mut bad_digest = value.clone();
        bad_digest["sha256"] = serde_json::Value::String("XYZ".into());
        assert!(parse_generic_version_meta(Some(&bad_digest)).is_none());

        let mut traversal = value;
        traversal["path"] = serde_json::Value::String("../escape".into());
        assert!(parse_generic_version_meta(Some(&traversal)).is_none());
    }

    #[test]
    fn index_entries_filter_prefix_sort_stable_omit_legacy_md5() {
        let mk_meta = |path: &str, size: i64, md5: Option<&str>| GenericVersionMeta {
            path: path.into(),
            blob_digest: format!("sha256:{}", "0".repeat(64)),
            md5: md5.map(str::to_string),
            sha256: "0".repeat(64),
            sha512: "0".repeat(128),
            size,
            content_type: "application/octet-stream".into(),
        };
        let metas = vec![
            mk_meta("b/file2", 2, Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")),
            mk_meta("a/file1", 1, None),
            mk_meta("other/file3", 3, Some("cccccccccccccccccccccccccccccccc")),
        ];
        let root = build_generic_index_entries(&metas, "");
        assert_eq!(
            root.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(),
            ["a/file1", "b/file2", "other/file3"]
        );
        // Legacy meta omits md5 from serialization entirely (stable ETag).
        assert_eq!(
            serde_json::to_value(&root[0]).unwrap(),
            serde_json::json!({
                "path": "a/file1", "size": 1,
                "sha256": "0".repeat(64),
                "contentType": "application/octet-stream",
            })
        );
        assert_eq!(build_generic_index_entries(&metas, "b/").len(), 1);
        assert_eq!(build_generic_index_entries(&metas, "b").len(), 1);
        assert!(build_generic_index_entries(&metas, "zzz").is_empty());
    }

    #[test]
    fn upstream_urls_encode_each_segment() {
        assert_eq!(
            generic_upstream_url("https://up.example/base/", "a b/q?h#x"),
            "https://up.example/base/a%20b/q%3Fh%23x"
        );
        assert_eq!(generic_upstream_url("https://up.example", "p"), "https://up.example/p");
    }

    #[test]
    fn prefix_query_extraction_decodes_percent_escapes() {
        assert_eq!(extract_prefix_query(None), "");
        assert_eq!(extract_prefix_query(Some("")), "");
        assert_eq!(extract_prefix_query(Some("prefix=docs")), "docs");
        assert_eq!(extract_prefix_query(Some("other=1&prefix=a%2Fb")), "a/b");
        assert_eq!(extract_prefix_query(Some("prefix=")), "");
        assert_eq!(extract_prefix_query(Some("aprefix=x")), "");
    }
}
