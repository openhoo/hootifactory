//! Repo-kind dispatch — port of
//! `packages/registry-platform/src/runtime/dispatch.ts` and the `virtual*`
//! modules (member fan-out, metadata merge, search, body rewriting).
//!
//! - **Hosted**: direct adapter call.
//! - **Proxy**: never transparent passthrough. GETs flagged
//!   `proxy_refresh_trigger` refresh through the module's `proxy_ingest`
//!   (deduped in-flight + TTL-LRU keyed `repoId:pkg`, TTL from the upstream's
//!   `cache_ttl_seconds`); on a local read miss the mirror runs once more and
//!   the handler retries locally.
//! - **Virtual**: read-only; `service_index` routes directly, `searchable`
//!   fans out search, `metadata_mergeable` generates + merges member docs,
//!   otherwise every member authorizes separately and the FIRST <400 response
//!   wins — JSON/HTML bodies rewrite member-mount → virtual-mount UNLESS the
//!   response is digest-pinned (`docker-content-digest` header or a
//!   `shaN:`-style etag), with content-length dropped and the etag recomputed.

use std::future::Future;
use std::sync::{Arc, LazyLock};

use bytes::Bytes;
use futures::StreamExt;
use hooti_core::RegistryError;
use hooti_core::runtime::{BoundedLruCache, InFlightDeduper};
use http_body_util::BodyExt;
use registry::{
    MetadataBody, RegistryPlugin, RegistryRequest, RegistryResponse, RequestCtx, RouteMatch,
    VirtualMemberResponse, VirtualSearchInput,
};
use types::Principal;

use crate::content::blobs::internal;
use crate::repositories::upstreams::{load_upstream, upstream_fetch_url_of};
use crate::repositories::virtual_members::load_virtual_members;
use crate::routing::resolve_repository::ResolvedRepo;
use crate::runtime::request_context::{PlatformServices, build_request_context};

const PROXY_REFRESH_FRESHNESS_CACHE_LIMIT: usize = 2048;

/// Fresh-until timestamps per `repoId:pkg` (`proxyRefreshFreshUntil`).
// Infallible: the limit is a positive constant and static initializers cannot
// propagate errors.
#[allow(clippy::expect_used)]
static PROXY_REFRESH_FRESH_UNTIL: LazyLock<BoundedLruCache<String, i64>> = LazyLock::new(|| {
    BoundedLruCache::try_new(PROXY_REFRESH_FRESHNESS_CACHE_LIMIT).expect("constant limit positive")
});

/// In-flight dedupe so concurrent misses share one upstream ingest
/// (`proxyRefreshInFlight`).
static PROXY_REFRESH_IN_FLIGHT: LazyLock<InFlightDeduper<String, bool>> =
    LazyLock::new(InFlightDeduper::new);

pub fn is_read_method(method: &http::Method) -> bool {
    method == http::Method::GET || method == http::Method::HEAD
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

async fn body_bytes(body: axum::body::Body) -> Result<Bytes, RegistryError> {
    BodyExt::collect(body)
        .await
        .map(|collected| collected.to_bytes())
        .map_err(|e| internal("body read", e))
}

/// Rebuild a request from header metadata plus fresh body bytes
/// (`RegistryRequest` bodies are not Clone; fan-out replays buffer once).
fn request_from_parts(parts: http::request::Parts, body: Bytes) -> RegistryRequest {
    let mut builder =
        http::Request::builder().method(parts.method).uri(parts.uri).version(parts.version);
    for (name, value) in parts.headers.iter() {
        builder = builder.header(name.clone(), value.clone());
    }
    builder
        .body(axum::body::Body::from(body))
        .unwrap_or_else(|_| unreachable!("request rebuild from cloned parts cannot fail"))
}

/// Rebuild a request with the same method/URI/headers and an empty body for a
/// second handler pass. Safe here because proxy retries only happen on
/// idempotent GET/HEAD reads whose first pass returned without usable output;
/// no body bytes need replaying.
fn request_without_body(req: &RegistryRequest) -> RegistryRequest {
    let mut builder = http::Request::builder()
        .method(req.method().clone())
        .uri(req.uri().clone())
        .version(req.version());
    for (name, value) in req.headers() {
        builder = builder.header(name.clone(), value.clone());
    }
    builder
        .body(axum::body::Body::empty())
        .unwrap_or_else(|_| unreachable!("request rebuild from cloned parts cannot fail"))
}

fn response_with_status(
    status: http::StatusCode,
    body: impl Into<axum::body::Body>,
) -> RegistryResponse {
    let mut res = http::Response::new(body.into());
    *res.status_mut() = status;
    res
}

/// Module-envelope rendering for platform-raised errors
/// (`registryErrorToModuleResponse`).
pub(crate) fn module_error(adapter: &dyn RegistryPlugin, err: &RegistryError) -> RegistryResponse {
    registry::registry_error_to_module_response(adapter.error_response_kind(), err)
}

fn uuid_of(s: &str) -> uuid::Uuid {
    uuid::Uuid::parse_str(s).unwrap_or(uuid::Uuid::nil())
}

// ---- adapter call -----------------------------------------------------------

/// Invoke the adapter handler for a matched route (`adapterResponse`).
pub async fn adapter_response(
    adapter: Arc<dyn RegistryPlugin>,
    m: RouteMatch,
    req: RegistryRequest,
    ctx: RequestCtx,
) -> RegistryResponse {
    adapter.handle(m, req, ctx).await
}

// ---- proxy ------------------------------------------------------------------

fn proxy_refresh_key(ctx: &RequestCtx, package_name: &str) -> String {
    format!("{}:{package_name}", ctx.repo.id)
}

fn is_proxy_refresh_fresh(ctx: &RequestCtx, package_name: &str) -> bool {
    PROXY_REFRESH_FRESH_UNTIL.get(&proxy_refresh_key(ctx, package_name)).unwrap_or(0) > now_ms()
}

/// Mirror one package through the module hook, deduping concurrent callers on
/// the same key (`refreshProxyPackage`). Only success arms the freshness cache.
async fn refresh_proxy_package(
    adapter: Arc<dyn RegistryPlugin>,
    package_name: String,
    upstream_fetch_url: String,
    cache_ttl_seconds: i64,
    ctx: &RequestCtx,
) -> bool {
    let key = proxy_refresh_key(ctx, &package_name);
    let ctx = ctx.clone();
    let shared = PROXY_REFRESH_IN_FLIGHT.run(&key.clone(), move || async move {
        // The ingest URL carries stored credentials as userinfo; safeFetch turns
        // them into an origin-pinned Basic header inside the module. Logs only
        // ever see hooti_core::redact_url_credentials output.
        let ok = adapter.proxy_ingest(&package_name, &upstream_fetch_url, &ctx).await;
        if ok {
            PROXY_REFRESH_FRESH_UNTIL.set(key.clone(), now_ms() + cache_ttl_seconds.max(0) * 1000);
        }
        ok
    });
    shared.await
}

/// Plain-text error passthrough preserving status (`proxyError`) — NOT the
/// upstream response verbatim, which would bypass scan policy and quotas.
async fn proxy_error(response: RegistryResponse) -> RegistryResponse {
    let status = response.status();
    let text = String::from_utf8_lossy(&body_bytes(response.into_body()).await.unwrap_or_default())
        .into_owned();
    let mut res = response_with_status(status, text);
    res.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    res
}

fn read_only_error(adapter: &dyn RegistryPlugin, kind: &str) -> RegistryResponse {
    module_error(
        adapter,
        &hooti_core::Errors::unsupported(Some(serde_json::json!({
            "reason": format!("writes are not allowed on {kind} repositories")
        }))),
    )
}

async fn proxy_upstream(
    services: &PlatformServices,
    ctx: &RequestCtx,
) -> Option<registry::Upstream> {
    match load_upstream(&services.db, uuid_of(&ctx.repo.id)).await {
        Ok(upstream) => upstream,
        Err(err) => {
            tracing::error!(error = %err, repo = %ctx.repo.name, "upstream load failed");
            None
        }
    }
}

async fn refresh_proxy_if_stale(
    adapter: Arc<dyn RegistryPlugin>,
    m: &RouteMatch,
    method: &http::Method,
    ctx: &RequestCtx,
    package_name: &str,
    upstream: Option<&registry::Upstream>,
) -> bool {
    let Some(upstream) = upstream else { return false };
    if !m.entry.flags.proxy_refresh_trigger
        || method != http::Method::GET
        || is_proxy_refresh_fresh(ctx, package_name)
    {
        return false;
    }
    tracing::debug!(
        repo = %ctx.repo.name,
        package = %package_name,
        upstream = %hooti_core::redact_url_credentials(&upstream.url),
        "proxy refresh attempted"
    );
    refresh_proxy_package(
        adapter,
        package_name.to_owned(),
        upstream_fetch_url_of(upstream),
        upstream.cache_ttl_seconds,
        ctx,
    )
    .await
}

/// Proxy repo dispatch (`dispatchProxy`): serve locally; on a read miss,
/// mirror from the upstream via the module hook and retry — never passthrough.
pub async fn dispatch_proxy(
    services: PlatformServices,
    adapter: Arc<dyn RegistryPlugin>,
    m: RouteMatch,
    req: RegistryRequest,
    ctx: RequestCtx,
) -> RegistryResponse {
    if !is_read_method(req.method()) {
        return read_only_error(adapter.as_ref(), "proxy");
    }

    let upstream = proxy_upstream(&services, &ctx).await;
    let package_name = package_param_value(&m).unwrap_or_default();
    let refreshed = refresh_proxy_if_stale(
        adapter.clone(),
        &m,
        req.method(),
        &ctx,
        &package_name,
        upstream.as_ref(),
    )
    .await;

    let local =
        adapter_response(adapter.clone(), m.clone(), request_without_body(&req), ctx.clone()).await;
    if local.status().as_u16() < 400 {
        return local;
    }
    let Some(upstream) = upstream else { return proxy_error(local).await };

    // Module-aware mirror, then retry locally. Never transparent passthrough:
    // returning upstream bytes directly would bypass artifact records, scan
    // policy, quotas, and retention semantics (TS comment preserved).
    if !refreshed && m.entry.flags.proxy_refresh_trigger {
        let url = upstream_fetch_url_of(&upstream);
        let ok = refresh_proxy_package(
            adapter.clone(),
            package_name.clone(),
            url,
            upstream.cache_ttl_seconds,
            &ctx,
        )
        .await;
        if ok {
            return adapter_response(adapter, m, request_without_body(&req), ctx).await;
        }
    }
    proxy_error(local).await
}

// ---- virtual ----------------------------------------------------------------

/// Per-member authorization outcome. `member_ctx` absent ⇒ skipped like a
/// denial (context assembly failure).
struct VirtualMemberAuthorization {
    member: ResolvedRepo,
    allowed: bool,
    member_ctx: Option<RequestCtx>,
}

impl VirtualMemberAuthorization {
    fn skip_reason(&self) -> String {
        "denied".to_owned()
    }
}

/// Authorize each member against its own org/visibility/name because the
/// request was only authorized against the virtual repo
/// (`authorizeVirtualMembers`). Order-preserving bounded concurrency keeps
/// first-<400-wins in resolution order.
#[allow(clippy::too_many_arguments)]
async fn authorize_virtual_members(
    services: PlatformServices,
    adapter: Arc<dyn RegistryPlugin>,
    m: RouteMatch,
    method: http::Method,
    members: Vec<ResolvedRepo>,
    parent_principal: Arc<Principal>,
) -> Vec<VirtualMemberAuthorization> {
    let concurrency = services.virtual_member_concurrency.max(1);
    futures::stream::iter(members)
        .map(|member| {
            let principal = parent_principal.clone();
            let adapter = adapter.clone();
            let m = m.clone();
            let services = &services;
            let method = method.clone();
            async move {
                // Convert up front; a conversion failure skips the member
                // without inventing a fake repo row.
                let Ok(seam_member) = registry::ResolvedRepo::try_from(&member) else {
                    return VirtualMemberAuthorization { member, allowed: false, member_ctx: None };
                };
                let member_ctx = build_request_context(services, &seam_member, principal).ok();
                match &member_ctx {
                    Some(ctx) => {
                        let permission = match adapter.required_permission(&method, &m, ctx) {
                            Ok(p) => p,
                            Err(err) => {
                                tracing::debug!(
                                    error = %err,
                                    member = %member.name,
                                    "virtual member permission mapping failed"
                                );
                                return VirtualMemberAuthorization {
                                    member,
                                    allowed: false,
                                    member_ctx,
                                };
                            }
                        };
                        let mut resource = permission
                            .resource
                            .as_ref()
                            .map(|r| r.to_resource_ref(Some(&member.name)))
                            .unwrap_or_else(types::ResourceRef::system);
                        resource.r#type = types::ResourceType::Repository;
                        resource.org_id.get_or_insert_with(|| member.org_id.to_string());
                        resource.repository_id.get_or_insert_with(|| member.id.to_string());
                        resource.repository_name.get_or_insert_with(|| member.name.clone());
                        resource.visibility = Some(member.visibility);
                        let decision =
                            ctx.authorize_decision(permission.action, Some(resource)).await;
                        VirtualMemberAuthorization { member, allowed: decision.allowed, member_ctx }
                    }
                    None => VirtualMemberAuthorization { member, allowed: false, member_ctx: None },
                }
            }
        })
        .buffered(concurrency)
        .collect::<Vec<_>>()
        .await
}

fn virtual_not_found(adapter: &dyn RegistryPlugin) -> RegistryResponse {
    module_error(adapter, &hooti_core::Errors::not_found(None))
}

/// A member raised an UNEXPECTED failure (transient DB/network fault):
/// synthesized 5xx fallback (`virtualMemberUnavailable`) so every-member
/// failure surfaces as a server error rather than a misleading 404.
fn virtual_member_unavailable(adapter: &dyn RegistryPlugin) -> RegistryResponse {
    module_error(
        adapter,
        &RegistryError::new(
            http::StatusCode::BAD_GATEWAY,
            hooti_core::RegistryErrorCode::Unsupported,
            "virtual repository member unavailable",
        ),
    )
}

// ---- body rewriting ---------------------------------------------------------

/// `shouldRewriteVirtualBody`: JSON-ish or HTML bodies only.
pub fn should_rewrite_virtual_body(content_type: &str) -> bool {
    let normalized = content_type.to_lowercase();
    normalized.contains("json") || normalized.contains("text/html")
}

/// Digest-pinned responses must pass through BYTE-EXACT: clients verify the
/// carried digest against the raw bytes (OCI/Docker manifests are all
/// `...+json`, hence the content-type gate alone is insufficient).
pub fn is_digest_pinned(headers: &http::HeaderMap) -> bool {
    if headers.contains_key("docker-content-digest") {
        return true;
    }
    headers.get(http::header::ETAG).and_then(|v| v.to_str().ok()).is_some_and(|etag| {
        let lower = etag.to_lowercase();
        lower.contains("sha256:") || lower.contains("sha512:") || lower.contains("sha1:")
    })
}

/// Replace every member mount occurrence with the virtual mount
/// (`rewriteMountPathInText`).
pub fn rewrite_mount_path_in_text(
    body: &str,
    member_mount_path: &str,
    virtual_mount_path: &str,
) -> String {
    body.replace(&format!("/{member_mount_path}/"), &format!("/{virtual_mount_path}/"))
}

/// Rewrite a member response's body to route follow-ups through the virtual
/// repo (`rewriteVirtualBody`): content-length dropped, etag recomputed over
/// the NEW bytes; digest-pinned responses skip rewriting entirely.
pub async fn rewrite_virtual_body(
    res: RegistryResponse,
    member_mount_path: &str,
    virtual_mount_path: &str,
) -> Result<RegistryResponse, RegistryError> {
    if is_digest_pinned(res.headers()) {
        return Ok(res);
    }
    let (parts, body) = res.into_parts();
    let bytes = body_bytes(body).await?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let rewritten = rewrite_mount_path_in_text(&text, member_mount_path, virtual_mount_path);
    let mut builder = http::Response::builder().status(parts.status);
    for (name, value) in parts.headers.iter() {
        if name == http::header::CONTENT_LENGTH {
            continue;
        }
        builder = builder.header(name.clone(), value.clone());
    }
    builder = builder.header(http::header::ETAG, registry::text_etag(&rewritten));
    builder.body(axum::body::Body::from(rewritten)).map_err(|e| internal("virtual rewrite", e))
}

fn metadata_body_text(part: &registry::RegistryMetadata) -> String {
    match &part.body {
        MetadataBody::Text(t) => t.clone(),
        MetadataBody::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
    }
}

/// Metadata-part variant (`rewriteVirtualMetadata`): same rules before merging.
fn rewrite_virtual_metadata(
    part: registry::RegistryMetadata,
    member_mount_path: &str,
    virtual_mount_path: &str,
) -> registry::RegistryMetadata {
    if member_mount_path == virtual_mount_path || !should_rewrite_virtual_body(&part.content_type) {
        return part;
    }
    let body_text = metadata_body_text(&part);
    let headers = part
        .headers
        .iter()
        .filter(|(name, _)| !name.eq_ignore_ascii_case("content-length"))
        .cloned()
        .collect();
    registry::RegistryMetadata {
        content_type: part.content_type,
        body: MetadataBody::Text(rewrite_mount_path_in_text(
            &body_text,
            member_mount_path,
            virtual_mount_path,
        )),
        headers,
    }
}

// ---- dispatch entry points --------------------------------------------------

fn package_param_value(m: &RouteMatch) -> Option<String> {
    let name = m.entry.package_param();
    m.params.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone())
}

async fn successful_virtual_response(
    adapter: &dyn RegistryPlugin,
    response: RegistryResponse,
    member: &ResolvedRepo,
    virtual_ctx: &RequestCtx,
) -> RegistryResponse {
    let content_type = response
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if !should_rewrite_virtual_body(content_type)
        || member.mount_path == virtual_ctx.repo.mount_path
    {
        return response;
    }
    rewrite_virtual_body(response, &member.mount_path, &virtual_ctx.repo.mount_path)
        .await
        .unwrap_or_else(|err| module_error(adapter, &err))
}

async fn dispatch_virtual_members(
    adapter: Arc<dyn RegistryPlugin>,
    m: RouteMatch,
    req: RegistryRequest,
    ctx: &RequestCtx,
    authorizations: Vec<VirtualMemberAuthorization>,
) -> RegistryResponse {
    let (request_parts, _) = req.into_parts();
    let mut last = None;
    for authorization in authorizations {
        if !authorization.allowed {
            tracing::debug!(
                virtual_repo = %ctx.repo.name,
                member = %authorization.member.name,
                reason = %authorization.skip_reason(),
                "virtual member skipped by authorization"
            );
            continue;
        }
        let Some(member_ctx) = authorization.member_ctx else {
            last = last.or_else(|| Some(virtual_member_unavailable(adapter.as_ref())));
            continue;
        };
        let response = adapter_response(
            adapter.clone(),
            m.clone(),
            request_from_parts(request_parts.clone(), Bytes::new()),
            member_ctx,
        )
        .await;
        if response.status().as_u16() < 400 {
            return successful_virtual_response(
                adapter.as_ref(),
                response,
                &authorization.member,
                ctx,
            )
            .await;
        }
        last = Some(response);
    }
    last.unwrap_or_else(|| virtual_not_found(adapter.as_ref()))
}

/// Hosted repos bypass kind-specific behavior entirely (`dispatchByRepoKind`).
pub async fn dispatch_hosted(
    adapter: Arc<dyn RegistryPlugin>,
    m: RouteMatch,
    req: RegistryRequest,
    ctx: RequestCtx,
) -> RegistryResponse {
    adapter_response(adapter, m, req, ctx).await
}

/// Route a matched request by repo kind (`dispatchByRepoKind`).
pub async fn dispatch_by_repo_kind(
    services: PlatformServices,
    kind: types::RepoKind,
    adapter: Arc<dyn RegistryPlugin>,
    m: RouteMatch,
    req: RegistryRequest,
    ctx: RequestCtx,
) -> RegistryResponse {
    match kind {
        types::RepoKind::Virtual => dispatch_virtual(services, adapter, m, req, ctx).await,
        types::RepoKind::Proxy => dispatch_proxy(services, adapter, m, req, ctx).await,
        types::RepoKind::Hosted => dispatch_hosted(adapter, m, req, ctx).await,
    }
}

/// Virtual repo dispatch (`dispatchVirtual`): try each member in order; the
/// first non-error response wins.
pub async fn dispatch_virtual(
    services: PlatformServices,
    adapter: Arc<dyn RegistryPlugin>,
    m: RouteMatch,
    req: RegistryRequest,
    ctx: RequestCtx,
) -> RegistryResponse {
    if !is_read_method(req.method()) {
        return read_only_error(adapter.as_ref(), "virtual");
    }
    if m.entry.flags.service_index {
        // Service-index documents come from the virtual repo itself.
        return adapter_response(adapter, m, req, ctx).await;
    }
    if m.entry.flags.searchable {
        return dispatch_virtual_search(services, adapter, m, req, ctx).await;
    }
    if m.entry.flags.metadata_mergeable
        && let Some(name) = package_param_value(&m)
    {
        return dispatch_virtual_metadata(services, adapter, m, name, req, ctx).await;
    }

    let Ok(virtual_repo_id) = uuid::Uuid::parse_str(&ctx.repo.id) else {
        return virtual_not_found(adapter.as_ref());
    };
    let members = match load_virtual_members(&services.db, virtual_repo_id).await {
        Ok(members) => members,
        Err(err) => {
            tracing::error!(error = %err, "virtual member load failed");
            return virtual_member_unavailable(adapter.as_ref());
        }
    };

    let authorizations = authorize_virtual_members(
        services,
        adapter.clone(),
        m.clone(),
        req.method().clone(),
        members,
        ctx.principal.clone(),
    )
    .await;

    dispatch_virtual_members(adapter, m, req, &ctx, authorizations).await
}

/// Mergeable-metadata path (`dispatchVirtualMetadata`): generate each allowed
/// member's document, rewrite mounts, merge through the module hook, serve
/// with a recomputed etag.
async fn dispatch_virtual_metadata(
    services: PlatformServices,
    adapter: Arc<dyn RegistryPlugin>,
    m: RouteMatch,
    name: String,
    _req: RegistryRequest,
    ctx: RequestCtx,
) -> RegistryResponse {
    let Ok(virtual_repo_id) = uuid::Uuid::parse_str(&ctx.repo.id) else {
        return virtual_not_found(adapter.as_ref());
    };
    let members = match load_virtual_members(&services.db, virtual_repo_id).await {
        Ok(members) => members,
        Err(err) => {
            tracing::error!(error = %err, "virtual metadata member load failed");
            return virtual_member_unavailable(adapter.as_ref());
        }
    };
    let authorizations = authorize_virtual_members(
        services,
        adapter.clone(),
        m,
        http::Method::GET,
        members,
        ctx.principal.clone(),
    )
    .await;

    let mut parts: Vec<registry::RegistryMetadata> = Vec::new();
    for authorization in &authorizations {
        if !authorization.allowed {
            continue;
        }
        let Some(member_ctx) = &authorization.member_ctx else { continue };
        if let Some(part) = adapter.generate_metadata(&name, member_ctx).await {
            parts.push(rewrite_virtual_metadata(
                part,
                &authorization.member.mount_path,
                &ctx.repo.mount_path,
            ));
        }
    }
    if parts.is_empty() {
        return virtual_not_found(adapter.as_ref());
    }
    match adapter.merge_metadata(parts, &ctx).await {
        Some(merged) => {
            let mut res = response_with_status(http::StatusCode::OK, metadata_body_text(&merged));
            if let Ok(v) = http::HeaderValue::from_str(&merged.content_type) {
                res.headers_mut().insert(http::header::CONTENT_TYPE, v);
            }
            let etag = registry::text_etag(&metadata_body_text(&merged));
            if let Ok(v) = http::HeaderValue::from_str(&etag) {
                res.headers_mut().insert(http::header::ETAG, v);
            }
            for (name, value) in &merged.headers {
                if let (Ok(n), Ok(v)) =
                    (name.parse::<http::HeaderName>(), http::HeaderValue::from_str(value))
                {
                    res.headers_mut().insert(n, v);
                }
            }
            res
        }
        None => module_error(
            adapter.as_ref(),
            &hooti_core::Errors::unsupported(Some(serde_json::json!(
                { "reason": "metadata merge is not supported" }
            ))),
        ),
    }
}

/// Search fan-out path (`dispatchVirtualSearch`): hand the module a collector
/// that replays its per-member request across AUTHORIZED members only;
/// unexpected member faults drop that member from the merge instead of failing
/// the whole search.
async fn dispatch_virtual_search(
    services: PlatformServices,
    adapter: Arc<dyn RegistryPlugin>,
    m: RouteMatch,
    req: RegistryRequest,
    ctx: RequestCtx,
) -> RegistryResponse {
    let Ok(virtual_repo_id) = uuid::Uuid::parse_str(&ctx.repo.id) else {
        return virtual_not_found(adapter.as_ref());
    };
    let members = match load_virtual_members(&services.db, virtual_repo_id).await {
        Ok(members) => members,
        Err(err) => {
            tracing::error!(error = %err, "virtual search member load failed");
            return virtual_member_unavailable(adapter.as_ref());
        }
    };
    let authorizations = authorize_virtual_members(
        services.clone(),
        adapter.clone(),
        m.clone(),
        req.method().clone(),
        members,
        ctx.principal.clone(),
    )
    .await;

    // Authorized member contexts captured for the 'static collector seam.
    let authorized: Arc<Vec<(uuid::Uuid, RequestCtx)>> = Arc::new(
        authorizations
            .into_iter()
            .filter_map(|a| a.member_ctx.map(|c| (uuid_of(&c.repo.id), c)))
            .collect(),
    );
    let concurrency = services.virtual_member_concurrency.max(1);

    type CollectorFn = Arc<
        dyn Fn(
                RegistryRequest,
                registry::ResolvedRepo,
            ) -> std::pin::Pin<
                Box<dyn Future<Output = Vec<registry::VirtualMemberResponse>> + Send>,
            > + Send
            + Sync,
    >;
    let collector: CollectorFn = {
        let adapter = adapter.clone();
        let m = m.clone();
        Arc::new(move |member_request: RegistryRequest, member: registry::ResolvedRepo| {
            let authorized = authorized.clone();
            let m = m.clone();
            let adapter = adapter.clone();
            Box::pin(async move {
                // Buffer the module-provided request once so every member gets
                // an identical copy (search payloads are small documents).
                let (parts, body) = member_request.into_parts();
                let bytes = match body_bytes(body).await {
                    Ok(bytes) => bytes,
                    Err(_) => Bytes::new(),
                };

                let targets: Vec<&RequestCtx> = authorized
                    .iter()
                    .filter(|(repo_id, _)| repo_id == &uuid_of(&member.id))
                    .map(|(_, ctx)| ctx)
                    .collect();
                let targets: Vec<RequestCtx> = if targets.is_empty() {
                    // No specific member requested → fan out to all authorized.
                    authorized.iter().map(|(_, ctx)| ctx.clone()).collect()
                } else {
                    targets.into_iter().cloned().collect()
                };

                futures::stream::iter(targets)
                    .map(|member_ctx| {
                        let request = request_from_parts(parts.clone(), bytes.clone());
                        let m = m.clone();
                        let adapter = adapter.clone();
                        async move {
                            VirtualMemberResponse {
                                member: member_ctx.repo.clone(),
                                response: adapter_response(adapter, m, request, member_ctx).await,
                            }
                        }
                    })
                    .buffered(concurrency)
                    .collect::<Vec<_>>()
                    .await
            })
        })
    };

    match adapter
        .virtual_search(VirtualSearchInput { req, ctx, collect_member_responses: collector })
        .await
    {
        Some(response) => response,
        None => module_error(
            adapter.as_ref(),
            &hooti_core::Errors::unsupported(Some(serde_json::json!(
                { "reason": "virtual search is not supported for this registry module" }
            ))),
        ),
    }
}
