//! Vagrant box registry — port of `packages/registry-vagrant/src`
//! (`vagrant-adapter.ts`, `vagrant-validation.ts`, `vagrant-publish.ts`,
//! `vagrant-publish-lifecycle.ts`).
//!
//! The client reads box metadata from `GET /:user/:box` (a JSON catalog listing
//! every live version and its providers, each pointing at a hosted download
//! endpoint) and pulls a provider's `.box` from
//! `GET /:user/:box/:version/:provider`. Short box names resolved against
//! `VAGRANT_SERVER_URL` (`config.vm.box = "user/box"`) are served from the
//! Vagrant-Cloud-compatible read alias `GET /api/v1/box/:user/:box`. Publish is
//! a hootifactory extension: `PUT /:user/:box/:version/:provider` uploads a
//! `.box` for a (version, provider) pair, and the catalog is regenerated from
//! the live versions on read.
//!
//! Deviations from TS (documented):
//! - `.box` bodies buffer through `axum::body::to_bytes` capped at
//!   `limits.max_upload_bytes` (413 beyond) instead of streaming unbounded into
//!   storage; the empty-artifact rejection, ref release on failure, and all
//!   status codes/envelopes are unchanged.
//! - The immutable (version, provider) guard uses the seam's live-asset lookup;
//!   the TS query also sees retention-tombstoned assets (`includeDeleted`).
//!   A re-publish after a tombstone is therefore accepted here instead of 409.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use hooti_core::errors::{Errors, RegistryError, RegistryErrorCode};
use http::StatusCode;
use serde::{Deserialize, Serialize};

use registry::{
    AssetUpsertInput, AuthChallenge, Capabilities, ErrorResponseKind, FindOrCreatePackageInput,
    ListVersionsOpts, ModuleDescriptor, PackageHandle, PackageParamOptions, PackageRuleOptions,
    PatchDecision, PatchUpdate, Permission, PermissionInput, RegistryPlugin, RegistryRequest,
    RegistryResponse, RequestCtx, RouteEntry, RouteMatch, ScanProvider, ScanTag, ServeBlobRefKey,
    ServeRegistryBlobOptions, StoreBlobWithRefInput, StoredBlob, VersionWriteInput, artifact_rule,
    basic_auth_challenge, by_params, json_response_with_etag_and, package_rule,
    registry_error_to_module_response, serve_registry_blob,
};

const BOX_ASSET_ROLE: &str = "vagrant_box";
/// Content type advertised for and stored against every `.box` blob.
pub const BOX_MEDIA_TYPE: &str = "application/octet-stream";
/// Vagrant Cloud reports box checksums as sha256; we mirror that constant.
pub const CHECKSUM_TYPE: &str = "sha256";
const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";

// ---- validation (vagrant-validation.ts) ---------------------------------------

fn excluded_proto_key(value: &str) -> bool {
    matches!(value, "__proto__" | "constructor" | "prototype")
}

/// Box name segments and provider names: letters (either case), digits, dot,
/// underscore, dash; JS prototype key names excluded. 1..=128 chars.
pub fn is_valid_vagrant_name_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !excluded_proto_key(value)
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Provider names share the segment grammar.
pub fn is_valid_vagrant_provider(value: &str) -> bool {
    is_valid_vagrant_name_segment(value)
}

/// Box versions must stay parseable by Ruby's `Gem::Version.new`: digits-led,
/// dot-separated alphanumeric components plus an optional `-prerelease`.
/// 1..=128 chars.
pub fn is_valid_vagrant_version(version: &str) -> bool {
    fn component(bytes: &[u8]) -> Option<usize> {
        let end = bytes.iter().position(|b| !(b.is_ascii_alphanumeric())).unwrap_or(bytes.len());
        (end > 0).then_some(end)
    }
    if version.is_empty() || version.len() > 128 {
        return false;
    }
    let bytes = version.as_bytes();
    let mut pos = match component(bytes) {
        Some(len) => len,
        None => return false,
    };
    // `(\.[0-9A-Za-z]+)*`
    while bytes.get(pos) == Some(&b'.') {
        pos += 1;
        match component(&bytes[pos..]) {
            Some(len) => pos += len,
            None => return false,
        }
    }
    // Optional `(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?`
    if bytes.get(pos) == Some(&b'-') {
        pos += 1;
        let end = bytes[pos..]
            .iter()
            .position(|b| !(b.is_ascii_alphanumeric() || *b == b'-'))
            .unwrap_or(bytes.len() - pos);
        if end == 0 {
            return false;
        }
        pos += end;
        while bytes.get(pos) == Some(&b'.') {
            pos += 1;
            let end = bytes[pos..]
                .iter()
                .position(|b| !(b.is_ascii_alphanumeric() || *b == b'-'))
                .unwrap_or(bytes.len() - pos);
            if end == 0 {
                return false;
            }
            pos += end;
        }
    }
    pos == bytes.len()
}

fn is_sha256_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// One provider's `.box` artifact stored under a box version (strict schema;
/// `sizeBytes` optional for metadata written before sizes were tracked).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VagrantProviderFile {
    #[serde(rename = "blobDigest")]
    pub blob_digest: String,
    pub sha256: String,
    #[serde(rename = "sizeBytes", skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<i64>,
}

/// The metadata persisted per box version (strict schema). Providers are keyed
/// by provider name; a BTreeMap keeps iteration deterministic.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VagrantVersionMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub providers: BTreeMap<String, VagrantProviderFile>,
}

/// Parse stored version metadata (`None` on any shape violation).
pub fn parse_vagrant_version_meta(value: Option<&serde_json::Value>) -> Option<VagrantVersionMeta> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Raw {
        #[serde(default)]
        description: Option<String>,
        providers: BTreeMap<String, ProviderRaw>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ProviderRaw {
        #[serde(rename = "blobDigest")]
        blob_digest: String,
        sha256: String,
        #[serde(rename = "sizeBytes")]
        size_bytes: Option<i64>,
    }
    let raw: Raw = serde_json::from_value(value?.clone()).ok()?;
    // zod record keys must be valid provider names; values strictly shaped.
    if raw.providers.keys().any(|k| !is_valid_vagrant_provider(k)) {
        return None;
    }
    for file in raw.providers.values() {
        if !is_sha256_digest(&file.blob_digest) || !is_sha256_hex(&file.sha256) {
            return None;
        }
        if let Some(size) = file.size_bytes
            && size < 0
        {
            return None;
        }
    }
    if let Some(description) = &raw.description
        && description.len() > 2048
    {
        return None;
    }
    Some(VagrantVersionMeta {
        description: raw.description,
        providers: raw
            .providers
            .into_iter()
            .map(|(k, v)| {
                (
                    k,
                    VagrantProviderFile {
                        blob_digest: v.blob_digest,
                        sha256: v.sha256,
                        size_bytes: v.size_bytes,
                    },
                )
            })
            .collect(),
    })
}

/// A version's stored size is the sum of its providers' known blob sizes.
pub fn version_size_bytes(meta: &VagrantVersionMeta) -> i64 {
    meta.providers.values().filter_map(|p| p.size_bytes).sum()
}

/// Stable per-provider blob-ref / asset scope (one per provider of a box
/// version): `<user>/<box>@<version>/<provider>`.
pub fn box_scope(name: &str, version: &str, provider: &str) -> String {
    format!("{name}@{version}/{provider}")
}

/// The logical box package name (`:user/:box`) used as the package key.
pub fn box_name(user: &str, box_name_raw: &str) -> String {
    format!("{user}/{box_name_raw}")
}

/// Build `buildVagrantProviderFile`: digest + bare hex + size.
pub fn build_vagrant_provider_file(digest: &str, size_bytes: i64) -> VagrantProviderFile {
    VagrantProviderFile {
        blob_digest: digest.to_string(),
        sha256: digest.strip_prefix("sha256:").unwrap_or(digest).to_string(),
        size_bytes: Some(size_bytes),
    }
}

// ---- served documents ----------------------------------------------------------

/// Build one version block of the box-catalog document from its stored
/// providers. Provider ordering is sorted so the document — and its ETag — is
/// byte-stable across reads.
pub fn build_vagrant_metadata_version(
    version: &str,
    meta: &VagrantVersionMeta,
    download_url: impl Fn(&str) -> String,
) -> serde_json::Value {
    let providers: Vec<serde_json::Value> = meta
        .providers
        .iter()
        .map(|(provider, file)| {
            serde_json::json!({
                "name": provider,
                "url": download_url(provider),
                "checksum_type": CHECKSUM_TYPE,
                "checksum": file.sha256,
            })
        })
        .collect();
    serde_json::json!({ "version": version, "providers": providers })
}

/// Build one version block of the Vagrant Cloud box-read response, re-keying
/// the catalog `url` field to the Cloud `download_url` (the URL itself is
/// identical). Ordering matches the catalog document.
pub fn build_vagrant_cloud_version(
    version: &str,
    meta: &VagrantVersionMeta,
    download_url: impl Fn(&str) -> String,
) -> serde_json::Value {
    let providers: Vec<serde_json::Value> = meta
        .providers
        .iter()
        .map(|(provider, file)| {
            serde_json::json!({
                "name": provider,
                "download_url": download_url(provider),
                "checksum_type": CHECKSUM_TYPE,
                "checksum": file.sha256,
            })
        })
        .collect();
    serde_json::json!({ "version": version, "providers": providers })
}

// ---- publish lifecycle (vagrant-publish-lifecycle.ts) ---------------------------

/// Result of adding one provider to a box version, serialized through the
/// patch seam as JSON (`{ok:true,versionId}` | `{ok:false,reason}`). The shape
/// mirrors the TS `AddProviderResult` union.
#[derive(Debug, PartialEq)]
enum AddProviderResult {
    Ok { version_id: String },
    Failed { reason: &'static str },
}

impl AddProviderResult {
    #[cfg(test)]
    fn to_json(&self) -> serde_json::Value {
        match self {
            AddProviderResult::Ok { version_id } => {
                serde_json::json!({ "ok": true, "versionId": version_id })
            }
            AddProviderResult::Failed { reason } => {
                serde_json::json!({ "ok": false, "reason": reason })
            }
        }
    }

    fn from_json(value: &serde_json::Value) -> Self {
        if value.get("ok").and_then(serde_json::Value::as_bool) == Some(true) {
            AddProviderResult::Ok {
                version_id: value
                    .get("versionId")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
            }
        } else {
            AddProviderResult::Failed {
                reason: match value.get("reason").and_then(serde_json::Value::as_str) {
                    Some("version_exists") => "version_exists",
                    _ => "provider_exists",
                },
            }
        }
    }
}

fn error_json(status: StatusCode, message: &str) -> RegistryResponse {
    let mut res = RegistryResponse::new(Body::from(
        serde_json::to_vec(&serde_json::json!({ "error": message })).unwrap_or_default(),
    ));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static(JSON_CONTENT_TYPE));
    res
}

async fn upsert_provider_asset(
    ctx: &RequestCtx,
    pkg: &PackageHandle,
    version: &str,
    provider: &str,
    stored: &StoredBlob,
    scope: &str,
    version_id: &str,
) -> Result<(), RegistryError> {
    ctx.data
        .upsert_asset(AssetUpsertInput {
            digest: stored.digest.clone(),
            role: BOX_ASSET_ROLE.into(),
            package: Some(pkg.clone()),
            package_version_id: Some(version_id.to_string()),
            scope: Some(scope.to_string()),
            path: Some(scope.to_string()),
            media_type: Some(BOX_MEDIA_TYPE.into()),
            size_bytes: Some(stored.size),
            metadata: Some(serde_json::json!({ "provider": provider })),
            scan: Some(ScanTag {
                name: Some(pkg.name.clone()),
                version: Some(version.to_string()),
                media_type: Some(BOX_MEDIA_TYPE.into()),
            }),
        })
        .await
}

/// Handle `PUT /:user/:box/:version/:provider`: store the `.box` content-
/// addressably, create-or-patch the box version with the new provider entry,
/// attach the asset + scan intent, and reject duplicates/empties with the
/// exact TS status codes and bodies.
#[expect(
    clippy::too_many_lines,
    reason = "linear publish transaction keeps protocol ordering auditable"
)]
async fn handle_vagrant_publish(
    user: &str,
    box_param: &str,
    version: &str,
    provider: &str,
    body: Body,
    ctx: &RequestCtx,
) -> Result<RegistryResponse, RegistryError> {
    // The path params were already validated by required_permission; the body
    // buffers here (bounded read stands in for the TS stream).
    let data = match axum::body::to_bytes(body, ctx.limits.max_upload_bytes as usize).await {
        Ok(data) => data,
        Err(_) => return Ok(error_json(StatusCode::PAYLOAD_TOO_LARGE, "payload too large")),
    };

    let name = box_name(user, box_param);
    let scope = box_scope(&name, version, provider);

    // A (version, provider) box file is immutable: reject re-publish.
    if ctx.data.find_asset_by_scope(BOX_ASSET_ROLE, &scope).await?.is_some() {
        return Ok(error_json(StatusCode::CONFLICT, "box provider already exists"));
    }

    let stored = ctx
        .data
        .store_blob_with_ref(StoreBlobWithRefInput {
            data,
            media_type: Some(BOX_MEDIA_TYPE.into()),
            kind: BOX_ASSET_ROLE.into(),
            scope: scope.clone(),
            asset: None,
        })
        .await?;

    // A box must carry bytes; an empty body is only knowable once drained.
    if stored.size == 0 {
        if stored.ref_created {
            ctx.data
                .release_blob_ref(&ServeBlobRefKey {
                    digest: stored.digest.clone(),
                    kind: BOX_ASSET_ROLE.into(),
                    scope: scope.clone(),
                })
                .await?;
        }
        return Ok(error_json(StatusCode::BAD_REQUEST, "empty box artifact"));
    }

    let pkg = ctx
        .data
        .find_or_create_package(&FindOrCreatePackageInput { name: name.clone(), namespace: None })
        .await?;
    let handle = PackageHandle::from(&pkg);
    let provider_file = build_vagrant_provider_file(&stored.digest, stored.size);

    // Try creating the version; when it already exists, patch the new provider
    // in under the row lock (or reject a duplicate provider).
    let created = ctx
        .data
        .create_package_version(VersionWriteInput {
            package: handle.clone(),
            version: version.to_string(),
            metadata: serde_json::json!({
                "providers": { provider: serde_json::to_value(&provider_file).unwrap_or_default() },
            }),
            size_bytes: provider_file.size_bytes.unwrap_or(0),
        })
        .await?;

    let result = match created {
        Some(version_id) => AddProviderResult::Ok { version_id },
        None => {
            // The patch closure runs inside the implementation's transaction
            // and must own its state: the new provider file (and the provider
            // key) move in as clones.
            let patch_provider = provider.to_string();
            let patch_file = provider_file.clone();
            let decision = ctx
                .data
                .patch_package_version(
                    &handle,
                    version,
                    Box::new(move |row: Option<&registry::PatchVersionRow>| {
                        let Some(row) = row else {
                            return PatchDecision {
                                update: None,
                                result: serde_json::json!(
                                    { "ok": false, "reason": "version_exists" }
                                ),
                            };
                        };
                        if row.deleted_at.is_some() {
                            return PatchDecision {
                                update: None,
                                result: serde_json::json!(
                                    { "ok": false, "reason": "version_exists" }
                                ),
                            };
                        }
                        let existing = parse_vagrant_version_meta(Some(&row.metadata)).unwrap_or(
                            VagrantVersionMeta { description: None, providers: BTreeMap::new() },
                        );
                        if existing.providers.contains_key(&patch_provider) {
                            return PatchDecision {
                                update: None,
                                result: serde_json::json!(
                                    { "ok": false, "reason": "provider_exists" }
                                ),
                            };
                        }
                        let mut merged = existing;
                        merged.providers.insert(patch_provider, patch_file);
                        // Recompute the total size from the merged set so
                        // adding a provider grows the accounted size.
                        PatchDecision {
                            update: Some(PatchUpdate {
                                metadata: serde_json::to_value(&merged).unwrap_or_default(),
                                size_bytes: Some(version_size_bytes(&merged)),
                            }),
                            result: serde_json::json!({ "ok": true, "versionId": row.id }),
                        }
                    }),
                )
                .await?;
            AddProviderResult::from_json(&decision)
        }
    };

    match result {
        AddProviderResult::Ok { version_id } => {
            upsert_provider_asset(ctx, &handle, version, provider, &stored, &scope, &version_id)
                .await?;
            Ok(error_json_status_created(&name, version, provider))
        }
        AddProviderResult::Failed { .. } => {
            if stored.ref_created {
                ctx.data
                    .release_blob_ref(&ServeBlobRefKey {
                        digest: stored.digest.clone(),
                        kind: BOX_ASSET_ROLE.into(),
                        scope,
                    })
                    .await?;
            }
            Ok(error_json(StatusCode::CONFLICT, "box provider already exists"))
        }
    }
}

fn error_json_status_created(name: &str, version: &str, provider: &str) -> RegistryResponse {
    let mut res = RegistryResponse::new(Body::from(
        serde_json::to_vec(&serde_json::json!({
            "ok": true,
            "name": name,
            "version": version,
            "provider": provider,
        }))
        .unwrap_or_default(),
    ));
    *res.status_mut() = StatusCode::CREATED;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static(JSON_CONTENT_TYPE));
    res
}

// ---- plugin --------------------------------------------------------------------

/// The Vagrant registry adapter.
#[derive(Debug)]
pub struct VagrantAdapter;

static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    id: "vagrant",
    display_name: "Vagrant",
    mount_segment: "vagrant",
    aliases: &[],
    // Only `virtualizable` is honest: there is no proxyIngest handler.
    capabilities: Capabilities::from_overrides(false, false, false, true),
    accepts_registry_bearer_token: false,
    api_key_headers: &[],
    error_response_kind: ErrorResponseKind::SingleError,
    compressible_content_types: &[JSON_CONTENT_TYPE],
};

struct CollectedVersions {
    rows: Vec<(String, VagrantVersionMeta)>,
}

impl VagrantAdapter {
    async fn require_package(
        &self,
        ctx: &RequestCtx,
        name: &str,
    ) -> Result<PackageHandle, RegistryError> {
        ctx.data
            .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, name)
            .await?
            .map(|pkg| PackageHandle::from(&pkg))
            .ok_or_else(|| Errors::not_found(None))
    }

    /// Load every live version of a box that carries at least one provider,
    /// newest first. Errors with 404 when the package is unknown or no live
    /// version has a provider (both 404 to the client).
    async fn collect_live_versions(
        &self,
        user: &str,
        box_param: &str,
        ctx: &RequestCtx,
    ) -> Result<CollectedVersions, RegistryError> {
        let name = box_name(user, box_param);
        let handle = self.require_package(ctx, &name).await?;
        let rows = ctx
            .data
            .list_live_versions(&handle, ListVersionsOpts { order_created_desc: true, limit: None })
            .await?;
        let mut collected = CollectedVersions { rows: Vec::new() };
        for row in rows {
            let Some(meta) = parse_vagrant_version_meta(Some(&row.metadata)) else {
                continue;
            };
            if meta.providers.is_empty() {
                continue;
            }
            collected.rows.push((row.version, meta));
        }
        if collected.rows.is_empty() {
            return Err(Errors::not_found(None));
        }
        Ok(collected)
    }

    fn download_url(
        &self,
        ctx: &RequestCtx,
        user: &str,
        box_param: &str,
        version: &str,
        provider: &str,
    ) -> String {
        let enc = |s: &str| {
            percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
        };
        format!(
            "{}/{}/{}/{}/{}/{}",
            ctx.base_url,
            ctx.repo.mount_path,
            enc(user),
            enc(box_param),
            enc(version),
            enc(provider),
        )
    }

    /// `GET /:user/:box` — box metadata aggregated over every live version.
    async fn metadata(
        &self,
        user: &str,
        box_param: &str,
        req_headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let collected = self.collect_live_versions(user, box_param, ctx).await?;
        let mut versions = Vec::with_capacity(collected.rows.len());
        // The newest version carrying a description wins (rows newest-first).
        let mut description: Option<String> = None;
        for (version, meta) in &collected.rows {
            if description.is_none() {
                description.clone_from(&meta.description);
            }
            versions.push(build_vagrant_metadata_version(version, meta, |provider| {
                self.download_url(ctx, user, box_param, version, provider)
            }));
        }
        let mut body = serde_json::Map::new();
        body.insert("name".into(), serde_json::Value::String(box_name(user, box_param)));
        if let Some(description) = description {
            body.insert("description".into(), serde_json::Value::String(description));
        }
        body.insert("versions".into(), serde_json::Value::Array(versions));
        Ok(json_response_with_etag_and(
            req_headers,
            &serde_json::Value::Object(body),
            &[("content-type", JSON_CONTENT_TYPE)],
        ))
    }

    /// `GET /api/v1/box/:user/:box` — the Vagrant-Cloud-compatible box-read
    /// alias used to resolve short box names, emitted in the Cloud field shape
    /// (`tag`, `download_url`).
    async fn cloud_metadata(
        &self,
        user: &str,
        box_param: &str,
        req_headers: &http::HeaderMap,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let collected = self.collect_live_versions(user, box_param, ctx).await?;
        let name = box_name(user, box_param);
        let mut description: Option<String> = None;
        let mut versions = Vec::with_capacity(collected.rows.len());
        for (version, meta) in &collected.rows {
            if description.is_none() {
                description.clone_from(&meta.description);
            }
            versions.push(build_vagrant_cloud_version(version, meta, |provider| {
                self.download_url(ctx, user, box_param, version, provider)
            }));
        }
        let mut body = serde_json::Map::new();
        body.insert("tag".into(), serde_json::Value::String(name.clone()));
        body.insert("name".into(), serde_json::Value::String(name));
        if let Some(description) = description {
            body.insert("description".into(), serde_json::Value::String(description));
        }
        body.insert("versions".into(), serde_json::Value::Array(versions));
        Ok(json_response_with_etag_and(
            req_headers,
            &serde_json::Value::Object(body),
            &[("content-type", JSON_CONTENT_TYPE)],
        ))
    }

    /// `GET /:user/:box/:version/:provider` — serve the hosted `.box` blob.
    async fn download(
        &self,
        user: &str,
        box_param: &str,
        version: &str,
        provider: &str,
        ctx: &RequestCtx,
    ) -> Result<RegistryResponse, RegistryError> {
        let name = box_name(user, box_param);
        let handle = self.require_package(ctx, &name).await?;
        let row = ctx.data.find_live_version(&handle, version).await?;
        let meta = parse_vagrant_version_meta(row.as_ref().map(|r| &r.metadata));
        let provider_file = meta.and_then(|m| m.providers.get(provider).cloned());
        let Some(provider_file) = provider_file else {
            return Err(Errors::not_found(None));
        };
        serve_registry_blob(
            ctx,
            ServeRegistryBlobOptions {
                digest: provider_file.blob_digest,
                kind: BOX_ASSET_ROLE.into(),
                scope: box_scope(&name, version, provider),
                content_type: BOX_MEDIA_TYPE.into(),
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
impl RegistryPlugin for VagrantAdapter {
    fn descriptor(&self) -> &ModuleDescriptor {
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        // The Cloud alias is declared first (its literal `/api/v1/box` prefix
        // can never be shadowed), then the 4-segment routes before the
        // 2-segment catalog route — the matcher tries routes in order.
        vec![
            RouteEntry::new(http::Method::GET, "/api/v1/box/:user/:box", "cloudMetadata"),
            RouteEntry::new(http::Method::GET, "/:user/:box/:version/:provider", "download"),
            RouteEntry::new(http::Method::PUT, "/:user/:box/:version/:provider", "publish"),
            RouteEntry::new(http::Method::GET, "/:user/:box", "metadata"),
        ]
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &RouteMatch,
        _ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        // Param schemas reject before permission resolution (NAME_INVALID /
        // MANIFEST_INVALID codes per the TS param specs).
        for (param, value) in &m.params {
            let valid = match param.as_str() {
                "user" | "box" => is_valid_vagrant_name_segment(value),
                "version" => is_valid_vagrant_version(value),
                "provider" => is_valid_vagrant_provider(value),
                _ => true,
            };
            if !valid {
                let (code, message): (RegistryErrorCode, &str) = match param.as_str() {
                    "version" => {
                        (RegistryErrorCode::ManifestInvalid, "invalid Vagrant box version")
                    }
                    "provider" => (RegistryErrorCode::NameInvalid, "invalid Vagrant provider name"),
                    "box" => (RegistryErrorCode::NameInvalid, "invalid Vagrant box name"),
                    _ => (RegistryErrorCode::NameInvalid, "invalid Vagrant box user"),
                };
                return Err(RegistryError::new(StatusCode::BAD_REQUEST, code, message));
            }
        }
        let resolver = by_params(vec![
            artifact_rule(registry::ArtifactRuleOptions {
                param: "provider",
                base: registry::ArtifactParamOptions {
                    normalize: Some(Arc::new(
                        |provider: &str, input: &registry::PermissionInput| {
                            let user = input.param("user")?;
                            let box_param = input.param("box")?;
                            let version = input.param("version")?;
                            (is_valid_vagrant_name_segment(user)
                                && is_valid_vagrant_name_segment(box_param)
                                && is_valid_vagrant_provider(provider))
                            .then(|| box_scope(&box_name(user, box_param), version, provider))
                        },
                    )),
                    package_name: Some(Arc::new(|input: &registry::PermissionInput| {
                        let user = input.param("user")?;
                        let box_param = input.param("box")?;
                        (is_valid_vagrant_name_segment(user)
                            && is_valid_vagrant_name_segment(box_param))
                        .then(|| box_name(user, box_param))
                    })),
                    ..registry::ArtifactParamOptions::default()
                },
            }),
            package_rule(PackageRuleOptions {
                param: "box",
                base: PackageParamOptions {
                    normalize: Some(Arc::new(|box_param: &str, input: &PermissionInput| {
                        let user = input.param("user")?;
                        (is_valid_vagrant_name_segment(user)
                            && is_valid_vagrant_name_segment(box_param))
                        .then(|| box_name(user, box_param))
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

    async fn handle(
        &self,
        m: RouteMatch,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse {
        let handler_id = m.entry.handler_id;
        let result: Result<RegistryResponse, RegistryError> = match handler_id {
            "metadata" => {
                self.metadata(
                    m.param("user").unwrap_or_default(),
                    m.param("box").unwrap_or_default(),
                    req.headers(),
                    &ctx,
                )
                .await
            }
            "cloudMetadata" => {
                self.cloud_metadata(
                    m.param("user").unwrap_or_default(),
                    m.param("box").unwrap_or_default(),
                    req.headers(),
                    &ctx,
                )
                .await
            }
            "download" => {
                self.download(
                    m.param("user").unwrap_or_default(),
                    m.param("box").unwrap_or_default(),
                    m.param("version").unwrap_or_default(),
                    m.param("provider").unwrap_or_default(),
                    &ctx,
                )
                .await
            }
            "publish" => {
                let (_, body) = req.into_parts();
                handle_vagrant_publish(
                    m.param("user").unwrap_or_default(),
                    m.param("box").unwrap_or_default(),
                    m.param("version").unwrap_or_default(),
                    m.param("provider").unwrap_or_default(),
                    body,
                    &ctx,
                )
                .await
            }
            other => {
                tracing::warn!(handler = other, "vagrant: unknown handler");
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
                parse_vagrant_version_meta(Some(metadata))
                    .map(|meta| meta.providers.values().map(|p| p.blob_digest.clone()).collect())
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

    const DIGEST: &str =
        concat!("sha256:", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    const HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn provider_file(size: i64) -> VagrantProviderFile {
        VagrantProviderFile {
            blob_digest: DIGEST.into(),
            sha256: HEX.into(),
            size_bytes: Some(size),
        }
    }

    #[test]
    fn validates_name_segments_versions_providers() {
        assert!(is_valid_vagrant_name_segment("hashicorp"));
        assert!(is_valid_vagrant_name_segment("bionic64"));
        assert!(is_valid_vagrant_name_segment("my.box_name-1"));
        assert!(!is_valid_vagrant_name_segment("bad/name"));
        assert!(!is_valid_vagrant_name_segment("../escape"));
        assert!(!is_valid_vagrant_name_segment("bad name"));
        assert!(!is_valid_vagrant_name_segment(""));
        assert!(!is_valid_vagrant_name_segment("__proto__"));
        assert!(!is_valid_vagrant_name_segment("constructor"));
        assert!(!is_valid_vagrant_name_segment("prototype"));

        assert!(is_valid_vagrant_version("1.2.3"));
        assert!(is_valid_vagrant_version("20240101.0.0"));
        // NOTE: upstream's own test asserts `"1.0-rc.1+build"` is valid, but the
        // upstream regex rejects it ('+' is outside every character class); the
        // regex behavior is authoritative here.
        assert!(is_valid_vagrant_version("1.0-rc.1"));
        assert!(!is_valid_vagrant_version("1.0-rc.1+build"));
        assert!(!is_valid_vagrant_version("1/2"));
        assert!(!is_valid_vagrant_version("1 2"));

        assert!(is_valid_vagrant_provider("virtualbox"));
        assert!(is_valid_vagrant_provider("vmware_desktop"));
        assert!(is_valid_vagrant_provider("libvirt"));
        assert!(!is_valid_vagrant_provider("bad/provider"));
        assert!(!is_valid_vagrant_provider("__proto__"));
    }

    #[test]
    fn box_scope_is_a_stable_per_provider_key() {
        assert_eq!(
            box_scope("hashicorp/bionic64", "1.2.3", "virtualbox"),
            "hashicorp/bionic64@1.2.3/virtualbox"
        );
        assert_eq!(box_name("hashicorp", "bionic64"), "hashicorp/bionic64");
    }

    #[test]
    fn provider_file_requires_digest_and_hex_checksum() {
        let ok = VagrantProviderFile {
            blob_digest: DIGEST.into(),
            sha256: HEX.into(),
            size_bytes: Some(10),
        };
        assert_eq!(ok.size_bytes, Some(10));

        let bad_digest = VagrantProviderFile {
            blob_digest: "nope".into(),
            sha256: HEX.into(),
            size_bytes: None,
        };
        let json = serde_json::to_value(&bad_digest).unwrap();
        assert!(
            parse_vagrant_version_meta(Some(&serde_json::json!({
                "providers": { "vb": json },
            })))
            .is_none()
        );

        let short = VagrantProviderFile {
            blob_digest: DIGEST.into(),
            sha256: "short".into(),
            size_bytes: None,
        };
        assert!(
            parse_vagrant_version_meta(Some(&serde_json::json!({
                "providers": { "vb": serde_json::to_value(&short).unwrap() },
            })))
            .is_none()
        );
    }

    #[test]
    fn version_meta_requires_providers_map_rejects_unknown_keys() {
        assert!(
            parse_vagrant_version_meta(Some(&serde_json::json!({
                "description": "demo box",
                "providers": { "virtualbox": serde_json::to_value(provider_file(4)).unwrap() },
            })))
            .is_some()
        );
        assert!(parse_vagrant_version_meta(Some(&serde_json::json!({}))).is_none());
        // Unknown top-level keys rejected (strict object).
        assert!(
            parse_vagrant_version_meta(Some(&serde_json::json!({
                "providers": {},
                "evil": true,
            })))
            .is_none()
        );
        assert!(parse_vagrant_version_meta(None).is_none());
    }

    #[test]
    fn version_size_sums_known_provider_blobs() {
        let mut meta = VagrantVersionMeta { description: None, providers: BTreeMap::new() };
        meta.providers.insert("virtualbox".into(), provider_file(11));
        meta.providers.insert("libvirt".into(), provider_file(22));
        assert_eq!(version_size_bytes(&meta), 33);
        // Sizes optional for legacy metadata; missing ones count as zero.
        let legacy = VagrantVersionFileFixtures::legacy();
        assert_eq!(version_size_bytes(&legacy), 0);
    }

    /// Fixture helper keeping the legacy-size test close to its assertion.
    struct VagrantVersionFileFixtures;
    impl VagrantVersionFileFixtures {
        fn legacy() -> VagrantVersionMeta {
            let mut meta = VagrantVersionMeta { description: None, providers: BTreeMap::new() };
            meta.providers.insert(
                "virtualbox".into(),
                VagrantProviderFile {
                    blob_digest: DIGEST.into(),
                    sha256: HEX.into(),
                    size_bytes: None,
                },
            );
            meta
        }
    }

    #[test]
    fn metadata_version_sorts_providers_and_wires_urls_checksums() {
        let mut meta = VagrantVersionMeta { description: None, providers: BTreeMap::new() };
        meta.providers.insert("virtualbox".into(), provider_file(4));
        meta.providers.insert(
            "libvirt".into(),
            VagrantProviderFile {
                blob_digest: DIGEST.into(),
                sha256: "b".repeat(64),
                size_bytes: Some(4),
            },
        );
        let block = build_vagrant_metadata_version("1.2.3", &meta, |provider| {
            format!("https://reg.test/vagrant/hashicorp/bionic64/1.2.3/{provider}")
        });
        assert_eq!(
            block,
            serde_json::json!({
                "version": "1.2.3",
                "providers": [
                    {
                        "name": "libvirt",
                        "url": "https://reg.test/vagrant/hashicorp/bionic64/1.2.3/libvirt",
                        "checksum_type": "sha256",
                        "checksum": "b".repeat(64),
                    },
                    {
                        "name": "virtualbox",
                        "url": "https://reg.test/vagrant/hashicorp/bionic64/1.2.3/virtualbox",
                        "checksum_type": "sha256",
                        "checksum": HEX,
                    },
                ],
            })
        );

        // The Cloud variant re-keys url → download_url, same address + order.
        let url_of = |provider: &str| {
            format!("https://reg.test/vagrant/hashicorp/bionic64/1.2.3/{provider}")
        };
        let cloud = build_vagrant_cloud_version("1.2.3", &meta, url_of);
        assert_eq!(cloud["providers"][0]["download_url"], url_of("libvirt"));
        assert!(cloud["providers"][0].get("url").is_none());
    }

    #[test]
    fn add_provider_result_round_trips_through_patch_seam_json() {
        let ok = AddProviderResult::Ok { version_id: "ver_1".into() };
        assert_eq!(AddProviderResult::from_json(&ok.to_json()), ok,);
        let failed = AddProviderResult::Failed { reason: "provider_exists" };
        assert_eq!(AddProviderResult::from_json(&failed.to_json()), failed);
        let version_exists = AddProviderResult::Failed { reason: "version_exists" };
        assert_eq!(AddProviderResult::from_json(&version_exists.to_json()), version_exists);
    }

    #[test]
    fn provider_file_builder_derives_hex_from_stored_digest() {
        let file = build_vagrant_provider_file(DIGEST, 42);
        assert_eq!(file.blob_digest, DIGEST);
        assert_eq!(file.sha256, HEX);
        assert_eq!(file.size_bytes, Some(42));
    }

    #[test]
    fn descriptor_declares_virtualizable_only_single_error_basic_auth() {
        let caps = DESCRIPTOR.capabilities;
        assert!(caps.virtualizable);
        // proxyable must stay false: there is no proxyIngest handler to back it.
        assert!(!caps.proxyable);
        assert!(!caps.content_addressable);
        assert!(!caps.resumable_uploads);
        assert_eq!(DESCRIPTOR.error_response_kind, ErrorResponseKind::SingleError);
        assert_eq!(DESCRIPTOR.compressible_content_types, &["application/json; charset=utf-8"]);
        assert_eq!(basic_auth_challenge().header, "Basic realm=\"hootifactory\"");
    }

    #[test]
    fn route_table_orders_alias_download_publish_metadata() {
        let adapter = VagrantAdapter;
        let ids: Vec<(&'static str, &'static str)> =
            adapter.routes().iter().map(|r| (r.handler_id, r.pattern)).collect();
        assert_eq!(
            ids,
            [
                ("cloudMetadata", "/api/v1/box/:user/:box"),
                ("download", "/:user/:box/:version/:provider"),
                ("publish", "/:user/:box/:version/:provider"),
                ("metadata", "/:user/:box"),
            ]
        );
        let compiled = registry::compile_routes(adapter.routes());
        let handler_for = |method: &http::Method, path: &str| {
            registry::match_route(&compiled, method, path).map(|m| m.entry.handler_id)
        };
        assert_eq!(
            handler_for(&http::Method::GET, "/api/v1/box/hashicorp/bionic64"),
            Some("cloudMetadata")
        );
        assert_eq!(
            handler_for(&http::Method::GET, "/hashicorp/bionic64/1.2.3/virtualbox"),
            Some("download")
        );
        assert_eq!(handler_for(&http::Method::GET, "/hashicorp/bionic64"), Some("metadata"));
    }
}
