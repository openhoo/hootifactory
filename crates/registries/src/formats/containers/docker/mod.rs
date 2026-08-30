//! OCI Distribution `/v2` protocol plugin — port of
//! `packages/registry-oci/src/docker-adapter.ts` on top of the submodule
//! handlers of this directory.
//!
//! - Manifest/blob serving lives in [`manifests`] / [`blobs`]; GET blob bytes
//!   delegate to the platform via `serve_blob_if_clean`, so proxy-vs-redirect
//!   stays a data-service decision (TS presign usage).
//! - `beforeHandle` name validation runs inside [`RegistryPlugin::
//!   required_permission`], which is the SDK's validation-before-permission
//!   seam (`Result<_, RegistryError>`).
//! - Aliases (`oci`, `helm`) are bound by the static plugin manifest
//!   (`crate::manifest`), not by this descriptor.

pub mod app_routes;
pub mod blobs;
pub mod manifest_graph;
pub mod manifests;
pub mod media_types;
pub mod referrers;
pub mod scopes;
pub mod tags;
pub mod upload_responses;
pub mod uploads;
pub mod validation;

use std::sync::Arc;

use async_trait::async_trait;
use hooti_core::errors::{Errors, RegistryError};
use http::Method;
use registry::{
    AppRoute, Capabilities, ContentTagListOptions, DependencyScanInput, DependencyScanResult,
    ErrorResponseKind, ModuleDescriptor, PackageHandle, Permission, PermissionResource,
    RegistryPlugin, RequestCtx, RouteEntry, RouteMatch, ScanProvider,
};
use serde_json::json;

/// `REGISTRY_TOKEN_SERVICE`.
const REGISTRY_TOKEN_SERVICE: &str = "hootifactory";

/// Handlers whose success path mutates upload state; TS maps them to `write`
/// regardless of the HTTP verb.
const UPLOAD_CONTROL_HANDLERS: &[&str] =
    &["startUpload", "uploadStatus", "patchUpload", "putUpload", "cancelUpload"];

/// `DockerAdapterState.fullName`: full docker name `org/repo/image` for scope
/// matching against the JWT.
fn full_name(ctx: &RequestCtx, image: &str) -> String {
    let mount = ctx.repo.mount_path.strip_prefix("v2/").unwrap_or(&ctx.repo.mount_path);
    format!("{mount}/{image}")
}

/// `DockerAdapter.routePermission` action half: upload-control handlers are
/// writes; otherwise the verb decides.
fn permission_action(method: &Method, handler_id: &str) -> types::Action {
    if UPLOAD_CONTROL_HANDLERS.contains(&handler_id) {
        return types::Action::Write;
    }
    if *method == Method::GET || *method == Method::HEAD {
        types::Action::Read
    } else if *method == Method::DELETE {
        types::Action::Delete
    } else {
        types::Action::Write
    }
}

/// Repo-relative query string split into decoded `(key, value)` pairs,
/// matching `URLSearchParams` semantics from the TypeScript runtime.
fn query_pairs(req: &registry::RegistryRequest) -> Vec<(String, String)> {
    let Some(query) = req.uri().query() else { return Vec::new() };
    let decode = |value: &str| {
        percent_encoding::percent_decode_str(value)
            .decode_utf8()
            .map(|decoded| decoded.replace('+', " "))
            .unwrap_or_else(|_| value.replace('+', " "))
    };
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => (decode(key), decode(value)),
            None => (decode(pair), String::new()),
        })
        .collect()
}

/// The OCI Distribution plugin (`dockerRegistryPlugin`).
#[derive(Debug)]
pub struct DockerPlugin;

impl DockerPlugin {
    /// `DockerAdapterState.fullName` exposed for scope/challenge parity.
    pub fn full_name(&self, ctx: &RequestCtx, image: &str) -> String {
        full_name(ctx, image)
    }
}

#[async_trait]
impl RegistryPlugin for DockerPlugin {
    fn descriptor(&self) -> &ModuleDescriptor {
        static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
            id: "docker",
            display_name: "OCI",
            mount_segment: "v2",
            // Alias registration (`oci`, `helm`) happens in the static plugin
            // manifest during the registry-format wave.
            aliases: &[],
            // TS `.capabilities("contentAddressable", "resumableUploads",
            // "virtualizable")`; proxying is upstream configuration, not a
            // module capability in the TS adapter.
            capabilities: Capabilities {
                content_addressable: true,
                resumable_uploads: true,
                proxyable: false,
                virtualizable: true,
            },
            accepts_registry_bearer_token: true,
            api_key_headers: &[],
            error_response_kind: ErrorResponseKind::Registry,
            // The TS adapter never declares compressible content types.
            compressible_content_types: &[],
        };
        &DESCRIPTOR
    }

    fn routes(&self) -> Vec<RouteEntry> {
        vec![
            RouteEntry::new(Method::GET, "/:name+/tags/list", "tagsList"),
            RouteEntry::new(Method::GET, "/:name+/referrers/:digest", "referrers"),
            RouteEntry::new(Method::HEAD, "/:name+/manifests/:reference", "headManifest"),
            RouteEntry::new(Method::GET, "/:name+/manifests/:reference", "getManifest"),
            RouteEntry::new(Method::PUT, "/:name+/manifests/:reference", "putManifest"),
            RouteEntry::new(Method::DELETE, "/:name+/manifests/:reference", "deleteManifest"),
            RouteEntry::new(Method::POST, "/:name+/blobs/uploads", "startUpload"),
            RouteEntry::new(Method::GET, "/:name+/blobs/uploads/:uuid", "uploadStatus"),
            RouteEntry::new(Method::PATCH, "/:name+/blobs/uploads/:uuid", "patchUpload"),
            RouteEntry::new(Method::PUT, "/:name+/blobs/uploads/:uuid", "putUpload"),
            RouteEntry::new(Method::DELETE, "/:name+/blobs/uploads/:uuid", "cancelUpload"),
            RouteEntry::new(Method::HEAD, "/:name+/blobs/:digest", "headBlob"),
            // TS `.immutableGet`: long-cacheable content-addressed bytes.
            RouteEntry::immutable_content_addressed(
                Method::GET,
                "/:name+/blobs/:digest",
                "getBlob",
            ),
            RouteEntry::new(Method::DELETE, "/:name+/blobs/:digest", "deleteBlob"),
        ]
    }

    fn required_permission(
        &self,
        method: &Method,
        m: &RouteMatch,
        ctx: &RequestCtx,
    ) -> Result<Permission, RegistryError> {
        let image = m.param("name").unwrap_or_default();
        // TS `beforeHandle`: reject invalid image names before authorization.
        validation::assert_image_name(&full_name(ctx, image))?;

        let action = permission_action(method, m.entry.handler_id);
        let artifact_ref = m.param("digest").or(m.param("reference"));
        let resource = match artifact_ref {
            Some(reference) => PermissionResource::Artifact {
                artifact_ref: reference.to_string(),
                package_name: Some(image.to_string()),
            },
            None => PermissionResource::Package { package_name: image.to_string() },
        };
        Ok(Permission {
            action,
            repository_name: Some(full_name(ctx, image)),
            resource: Some(resource),
        })
    }

    fn auth_challenge(
        &self,
        perm: &Permission,
        ctx: &RequestCtx,
    ) -> Option<registry::AuthChallenge> {
        Some(registry::registry_bearer_auth_challenge_with_service(
            ctx,
            perm,
            REGISTRY_TOKEN_SERVICE,
            "/token",
        ))
    }

    async fn handle(
        &self,
        m: RouteMatch,
        mut req: registry::RegistryRequest,
        ctx: RequestCtx,
    ) -> registry::RegistryResponse {
        let render = |err: RegistryError| {
            registry::registry_error_to_module_response(ErrorResponseKind::Registry, &err)
        };
        let result = match m.entry.handler_id {
            "tagsList" => {
                let image = m.param("name").unwrap_or_default().to_string();
                tags_list(&ctx, &image, &query_pairs(&req)).await
            }
            "referrers" => {
                let image = m.param("name").unwrap_or_default().to_string();
                let digest = m.param("digest").unwrap_or_default().to_string();
                referrers_list(&ctx, &image, &digest, &query_pairs(&req)).await
            }
            "headManifest" => {
                let image = m.param("name").unwrap_or_default().to_string();
                let reference = m.param("reference").unwrap_or_default().to_string();
                manifests::get_manifest(&ctx, &image, &reference, req.headers(), true).await
            }
            "getManifest" => {
                let image = m.param("name").unwrap_or_default().to_string();
                let reference = m.param("reference").unwrap_or_default().to_string();
                manifests::get_manifest(&ctx, &image, &reference, req.headers(), false).await
            }
            "putManifest" => {
                let image = m.param("name").unwrap_or_default().to_string();
                let reference = m.param("reference").unwrap_or_default().to_string();
                manifests::put_manifest(&ctx, &image, &reference, &mut req).await
            }
            "deleteManifest" => {
                let image = m.param("name").unwrap_or_default().to_string();
                let reference = m.param("reference").unwrap_or_default().to_string();
                manifests::delete_manifest(&ctx, &image, &reference).await
            }
            "headBlob" => {
                let image = m.param("name").unwrap_or_default().to_string();
                let digest = m.param("digest").unwrap_or_default().to_string();
                blobs::head_blob(&ctx, &image, &digest).await
            }
            "getBlob" => {
                let image = m.param("name").unwrap_or_default().to_string();
                let digest = m.param("digest").unwrap_or_default().to_string();
                blobs::get_blob(&ctx, &image, &digest, req.headers()).await
            }
            "deleteBlob" => {
                let image = m.param("name").unwrap_or_default().to_string();
                let digest = m.param("digest").unwrap_or_default().to_string();
                blobs::delete_blob(&ctx, &image, &digest).await
            }
            "startUpload" => {
                let image = m.param("name").unwrap_or_default().to_string();
                uploads::start_upload(&ctx, &image, &mut req).await
            }
            "uploadStatus" => {
                let image = m.param("name").unwrap_or_default().to_string();
                let uuid = m.param("uuid").unwrap_or_default().to_string();
                uploads::upload_status(&ctx, &image, &uuid).await
            }
            "patchUpload" => {
                let image = m.param("name").unwrap_or_default().to_string();
                let uuid = m.param("uuid").unwrap_or_default().to_string();
                uploads::patch_upload(&ctx, &image, &uuid, &mut req).await
            }
            "putUpload" => {
                let image = m.param("name").unwrap_or_default().to_string();
                let uuid = m.param("uuid").unwrap_or_default().to_string();
                uploads::put_upload(&ctx, &image, &uuid, &mut req).await
            }
            "cancelUpload" => {
                let image = m.param("name").unwrap_or_default().to_string();
                let uuid = m.param("uuid").unwrap_or_default().to_string();
                uploads::cancel_upload(&ctx, &image, &uuid).await
            }
            unknown => Err(Errors::not_found(Some(json!({
                "reason": format!("no docker handler '{unknown}'"),
            })))),
        };
        match result {
            Ok(response) => response,
            Err(err) => render(err),
        }
    }

    // No `generate_metadata`/`merge_metadata` hooks: the TS docker adapter
    // never registers metadata generation (virtual repos merge member repos,
    // which the platform drives without a docker-specific document).

    fn app_routes(&self) -> Vec<AppRoute> {
        app_routes::oci_app_routes()
    }

    fn scan_provider(&self) -> Option<ScanProvider> {
        // TS `scan.contentAddressableManifestGraph`: manifests reference CAS
        // blobs and sub-manifests; there is no OSV dependency map.
        Some(ScanProvider {
            default_osv_ecosystem: None,
            dependency_graph: Some(Arc::new(|_: &DependencyScanInput| DependencyScanResult {
                deps: Vec::new(),
                osv_ecosystem: None,
                purl_type: None,
            })),
            referenced_digests: Some(Arc::new(|metadata: &serde_json::Value| {
                let references = manifest_graph::oci_manifest_references_from_value(metadata);
                references.blobs.into_iter().chain(references.manifests).collect()
            })),
        })
    }
}

/// `DockerAdapterState.tagsList`.
async fn tags_list(
    ctx: &RequestCtx,
    image: &str,
    pairs: &[(String, String)],
) -> Result<registry::RegistryResponse, RegistryError> {
    let pkg = require_package(ctx, image).await?;
    let query = tags::parse_oci_tags_list_query(pairs)?;
    let page = ctx
        .content
        .list_content_tags(
            &package_handle(ctx, &pkg),
            ContentTagListOptions { last: query.last.clone(), page_size: query.page_size },
        )
        .await?;
    Ok(tags::build_oci_tags_list_response(
        &ctx.base_url,
        &ctx.repo.mount_path,
        image,
        &full_name(ctx, image),
        &page.tags,
        page.truncated,
        &query,
    ))
}

/// `DockerAdapterState.referrers`.
async fn referrers_list(
    ctx: &RequestCtx,
    image: &str,
    digest: &str,
    pairs: &[(String, String)],
) -> Result<registry::RegistryResponse, RegistryError> {
    let artifact_type_filter = referrers::parse_oci_referrers_query(pairs)?;
    let Some(pkg) = ctx.data.find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, image).await?
    else {
        return Ok(referrers::build_oci_referrers_response(
            Vec::new(),
            artifact_type_filter.as_deref(),
        ));
    };

    let rows = ctx.content.list_subject_manifests(digest).await?;
    let mut referrer_digests: Vec<String> = Vec::new();
    for row in &rows {
        if !referrer_digests.iter().any(|d| d == &row.digest) {
            referrer_digests.push(row.digest.clone());
        }
    }
    let associated: std::collections::HashSet<String> = if referrer_digests.is_empty() {
        std::collections::HashSet::new()
    } else {
        ctx.content
            .list_existing_manifest_digests(&package_handle(ctx, &pkg), &referrer_digests)
            .await?
            .into_iter()
            .collect()
    };

    let mut manifests = Vec::new();
    for row in &rows {
        if !associated.contains(&row.digest) {
            continue;
        }
        let descriptor = referrers::build_oci_referrer_descriptor(row);
        if let Some(filter) = &artifact_type_filter
            && descriptor.get("artifactType").and_then(|v| v.as_str()) != Some(filter.as_str())
        {
            continue;
        }
        manifests.push(descriptor);
    }
    Ok(referrers::build_oci_referrers_response(manifests, artifact_type_filter.as_deref()))
}

async fn require_package(
    ctx: &RequestCtx,
    image: &str,
) -> Result<registry::PackageRow, RegistryError> {
    ctx.data
        .find_package_by_name(&ctx.repo.org_id, &ctx.repo.id, image)
        .await?
        .ok_or_else(|| Errors::name_unknown(Some(json!({ "image": image }))))
}

fn package_handle(_ctx: &RequestCtx, pkg: &registry::PackageRow) -> PackageHandle {
    PackageHandle::from(pkg)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use registry::RouteFlags;

    #[test]
    fn route_table_matches_ts_declaration_order() {
        let routes = DockerPlugin.routes();
        let declared: Vec<(&str, &str, &str)> =
            routes.iter().map(|r| (r.method.as_str(), r.pattern, r.handler_id)).collect();
        assert_eq!(
            declared,
            vec![
                ("GET", "/:name+/tags/list", "tagsList"),
                ("GET", "/:name+/referrers/:digest", "referrers"),
                ("HEAD", "/:name+/manifests/:reference", "headManifest"),
                ("GET", "/:name+/manifests/:reference", "getManifest"),
                ("PUT", "/:name+/manifests/:reference", "putManifest"),
                ("DELETE", "/:name+/manifests/:reference", "deleteManifest"),
                ("POST", "/:name+/blobs/uploads", "startUpload"),
                ("GET", "/:name+/blobs/uploads/:uuid", "uploadStatus"),
                ("PATCH", "/:name+/blobs/uploads/:uuid", "patchUpload"),
                ("PUT", "/:name+/blobs/uploads/:uuid", "putUpload"),
                ("DELETE", "/:name+/blobs/uploads/:uuid", "cancelUpload"),
                ("HEAD", "/:name+/blobs/:digest", "headBlob"),
                ("GET", "/:name+/blobs/:digest", "getBlob"),
                ("DELETE", "/:name+/blobs/:digest", "deleteBlob"),
            ]
        );
    }

    #[test]
    fn descriptor_mirrors_ts_module_options() {
        let descriptor = DockerPlugin.descriptor();
        assert_eq!(descriptor.id, "docker");
        assert_eq!(descriptor.display_name, "OCI");
        assert_eq!(descriptor.mount_segment, "v2");
        assert!(descriptor.accepts_registry_bearer_token);
        assert!(descriptor.capabilities.content_addressable);
        assert!(descriptor.capabilities.resumable_uploads);
        assert!(descriptor.capabilities.virtualizable);
        assert!(!descriptor.capabilities.proxyable);
        assert_eq!(descriptor.error_response_kind, ErrorResponseKind::Registry);
        assert!(descriptor.compressible_content_types.is_empty());
    }

    #[test]
    fn upload_control_handlers_require_write_regardless_of_verb() {
        assert_eq!(permission_action(&Method::GET, "startUpload"), types::Action::Write);
        assert_eq!(permission_action(&Method::GET, "tagsList"), types::Action::Read);
        // TS maps every UPLOAD_CONTROL_HANDLERS entry (incl. uploadStatus)
        // to `write` regardless of the verb.
        assert_eq!(permission_action(&Method::HEAD, "uploadStatus"), types::Action::Write);
        assert_eq!(permission_action(&Method::DELETE, "cancelUpload"), types::Action::Write);
        assert_eq!(permission_action(&Method::PUT, "unknownHandler"), types::Action::Write);
    }

    /// Flags mirror the TS declaration: only the immutable blob GET is
    /// flagged; everything else stays plain.
    #[test]
    fn route_flags_mirror_ts_declaration() {
        let mut flagged = 0;
        for entry in DockerPlugin.routes() {
            if entry.handler_id == "getBlob" {
                assert!(entry.flags.immutable_content_addressed);
                assert_eq!(entry.method, Method::GET);
                flagged += 1;
            } else {
                assert_eq!(entry.flags, RouteFlags::none());
            }
            assert_eq!(entry.package_param(), "pkg");
        }
        assert_eq!(flagged, 1);
    }

    #[test]
    fn scan_provider_exposes_manifest_reference_hooks() {
        let provider = DockerPlugin.scan_provider().expect("scan provider");
        assert!(provider.dependency_graph.is_some());
        let digests = provider.referenced_digests.expect("referenced digests")(&json!({
            "config": { "digest": "sha256:config" },
            "layers": [{ "digest": "sha256:layer" }],
            "manifests": [{ "digest": "sha256:child" }]
        }));
        assert_eq!(digests, vec!["sha256:config", "sha256:layer", "sha256:child"]);
    }
}
