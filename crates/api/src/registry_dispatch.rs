//! Registry catch-all dispatch. Port of `apps/api/src/registry.ts` +
//! `registry-app-routes.ts` + the route-auth helpers from
//! `packages/registry-platform/src/runtime/route-auth.ts` (composed here from
//! SDK seams because the Rust platform crate does not export them yet).

use std::sync::Arc;

use axum::extract::State;
use axum::http::{Method, StatusCode};
use axum::response::IntoResponse;
use axum::response::Response;
use hooti_core::{Errors, RegistryError, RegistryErrorCode};
use observability::RegistryOutcome;
use registry::{IssueBearerTokenFn, ResolveRepositoryFn};
use std::future::Future;
use std::pin::Pin;
use types::{Action, DenialCode, Principal};

use crate::compression;
use crate::error_response::ApiError;
use crate::middleware::authenticate::{AuthContext, RegistryAuthFailure};
use crate::state::AppState;

/// Whether an absolute path is served by some module's app-level route table
/// (`isRegistryAppPath`).
pub fn is_registry_app_path(pathname: &str, registry: &registry::RegistryPluginRegistry) -> bool {
    registry.all().iter().flat_map(|p| p.app_routes()).any(|r| r.pattern == pathname)
}

/// The module app-route owning `method + pathname` (`appRouteMap` lookup).
#[must_use]
fn app_route_handler(
    state: &AppState,
    method: &Method,
    pathname: &str,
) -> Option<registry::AppRoute> {
    state.plugins.all().into_iter().find_map(|plugin| {
        plugin.app_routes().into_iter().find(|r| r.method == *method && r.pattern == pathname)
    })
}

fn strip_body_for_fallback_head(
    original: &Method,
    fell_back_to_get: bool,
    response: Response,
) -> Response {
    if original == Method::HEAD && fell_back_to_get {
        let (parts, _) = response.into_parts();
        return axum::response::Response::from_parts(parts, axum::body::Body::empty());
    }
    response
}

/// Compression principal scope key (`compressionPrincipalScope`).
#[must_use]
pub fn compression_principal_scope(principal: &Principal) -> String {
    match principal {
        Principal::User { user_id, .. } => format!("user:{user_id}"),
        Principal::Token(token) => format!(
            "token:{}:{}",
            token.token_id,
            token.owner_user_id.as_deref().unwrap_or_default()
        ),
        Principal::RegistryToken { subject, .. } => format!("registry:{subject}"),
        Principal::Anonymous => "anonymous".to_owned(),
    }
}

fn auth_status_for_denial(code: Option<DenialCode>) -> u16 {
    if code == Some(DenialCode::Unauthenticated) { 401 } else { 403 }
}

fn challenge_header(base: &str, error: Option<&str>) -> String {
    error.map_or_else(|| base.to_owned(), |error| format!(r#"{base},error="{error}""#))
}

fn module_envelope_response(
    adapter: &dyn registry::RegistryPlugin,
    err: &RegistryError,
) -> Response {
    let raw = registry::registry_error_to_module_response(adapter.error_response_kind(), err);
    let status = raw.status();
    let (parts, body) = raw.into_parts();
    let mut builder = Response::builder().status(status);
    for (name, value) in parts.headers.iter() {
        builder = builder.header(name, value);
    }
    builder.body(body).unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Build the [`registry::RequestCtx`] for a matched repo request via the
/// platform seam (`buildRegistryRequestContext`).
fn build_ctx(
    state: &AppState,
    repo: &registry_platform::ResolvedRepo,
    principal: Arc<Principal>,
) -> Result<registry::RequestCtx, RegistryError> {
    registry_platform::build_request_context(
        &state.services,
        &registry::ResolvedRepo {
            id: repo.id.to_string(),
            org_id: repo.org_id.to_string(),
            name: repo.name.clone(),
            module_id: repo.module_id.clone(),
            kind: repo.kind,
            visibility: repo.visibility,
            mount_path: repo.mount_path.clone(),
            storage_prefix: repo.storage_prefix.clone(),
            description: repo.description.clone(),
            config: repo.config.clone(),
            created_at: repo.created_at,
            updated_at: repo.updated_at,
        },
        principal,
    )
}

/// Locally-nameable alias for the registry SDK's private `AppAuthorizeFn`
/// (same structural type; the SDK does not re-export the alias).
type AppAuthorizeFn = Arc<
    dyn Fn(Arc<Principal>, Action, registry::AppRouteResource) -> AppAuthorizeFuture + Send + Sync,
>;
type AppAuthorizeFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = types::Decision> + Send>>;

/// App-route context assembly (`tryHandleAppRoute`): platform services +
/// bearer minting + repo resolution injected as boxed closures.
fn build_app_route_ctx(state: &AppState, auth: &AuthContext) -> registry::AppRouteCtx {
    let resolve_db = state.db.clone();
    let resolve_repository: ResolveRepositoryFn = Arc::new(move |pathname: String| {
        let db = resolve_db.clone();
        Box::pin(async move {
            match registry_platform::resolve_repository(&db, &pathname).await {
                Ok(Some(resolution)) => Some(registry::ResolvedRepo {
                    id: resolution.repo.id.to_string(),
                    org_id: resolution.repo.org_id.to_string(),
                    name: resolution.repo.name.clone(),
                    module_id: resolution.repo.module_id.clone(),
                    kind: resolution.repo.kind,
                    visibility: resolution.repo.visibility,
                    mount_path: resolution.repo.mount_path.clone(),
                    storage_prefix: resolution.repo.storage_prefix.clone(),
                    description: resolution.repo.description.clone(),
                    config: resolution.repo.config.clone(),
                    created_at: resolution.repo.created_at,
                    updated_at: resolution.repo.updated_at,
                }),
                _ => None,
            }
        })
    });

    let authz_db = state.db.clone();
    let authorize: AppAuthorizeFn = Arc::new(
        move |principal: Arc<Principal>, action: Action, resource: registry::AppRouteResource| {
            let db = authz_db.clone();
            Box::pin(async move {
                let resource_ref = types::ResourceRef {
                    r#type: types::ResourceType::Repository,
                    org_id: Some(resource.org_id),
                    repository_id: Some(resource.repository_id),
                    repository_name: Some(resource.repository_name),
                    visibility: Some(resource.visibility),
                    ..types::ResourceRef::system()
                };
                match auth::authorize(&db, &principal, action, &resource_ref).await {
                    Ok(decision) => decision,
                    Err(err) => {
                        tracing::error!(error = %err, "app-route authorization failed");
                        types::Decision::deny(DenialCode::Forbidden, "authorization failed")
                    }
                }
            })
        },
    );

    let env = state.env.clone();
    let issue_bearer_token: IssueBearerTokenFn =
        Arc::new(move |input: registry::IssueBearerTokenInput| {
            let env = env.clone();
            Box::pin(async move {
                let access = input
                    .access
                    .iter()
                    .map(|a| auth::RegistryAccessClaim {
                        r#type: a.r#type.clone(),
                        name: a.name.clone(),
                        actions: a.actions.clone(),
                    })
                    .collect();
                auth::issue_registry_token(
                    &env,
                    auth::IssueTokenOptions {
                        subject: input.subject,
                        access,
                        audience: input.audience,
                        ttl_seconds: input.ttl_seconds,
                    },
                )
                .await
                .unwrap_or_default()
            })
        });

    registry::AppRouteCtx {
        // The caller overwrites `req`/`path`/`query` with the real request;
        // the placeholder satisfies struct construction.
        req: http::Request::new(axum::body::Body::empty()),
        path: String::new(),
        query: None,
        principal: auth.principal.clone(),
        base_url: state.services.base_url.clone(),
        registry_service_name: auth::REGISTRY_TOKEN_SERVICE.to_owned(),
        bearer_token_ttl_seconds: state.env.registry.jwt_ttl_seconds,
        resolve_repository,
        authorize,
        issue_bearer_token,
        log: tracing::Span::current(),
    }
}

/// Boxed so the router's `Send` bound is checked against a concrete future
/// (works around rustc's higher-ranked inference limitation on this body).
pub fn handle_registry_request(
    State(state): State<AppState>,
    request: axum::http::Request<axum::body::Body>,
) -> Pin<Box<dyn Future<Output = Result<Response, ApiError>> + Send>> {
    Box::pin(handle_registry_request_inner(state, request))
}

struct DispatchTarget {
    repo: registry_platform::ResolvedRepo,
    adapter: Arc<dyn registry::RegistryPlugin>,
    matched: registry::RouteMatch,
    fell_back_to_get: bool,
}

async fn resolve_dispatch_target(
    state: &AppState,
    path: &str,
    method: &Method,
) -> Result<DispatchTarget, ApiError> {
    let Some(resolution) = registry_platform::resolve_repository(&state.db, path).await? else {
        tracing::debug!(%path, %method, "registry repository not found");
        return Err(ApiError::from(Errors::name_unknown(Some(
            serde_json::json!({ "path": path }),
        ))));
    };
    let repo = resolution.repo;
    let Some(adapter) = state.plugins.lookup(&repo.module_id) else {
        return Err(ApiError::from(Errors::unsupported(Some(serde_json::json!({
            "moduleId": repo.module_id,
        })))));
    };
    let routes = state.plugins.routes_for(&repo.module_id);
    let (matched, fell_back_to_get) = match registry::match_route(&routes, method, &resolution.rest)
    {
        Some(matched) => (Some(matched), false),
        None if method == Method::HEAD => {
            (registry::match_route(&routes, &Method::GET, &resolution.rest), true)
        }
        None => (None, false),
    };
    let Some(matched) = matched else {
        let error = if adapter.capabilities().content_addressable {
            Errors::name_unknown(None)
        } else {
            RegistryError::new(
                StatusCode::NOT_FOUND,
                RegistryErrorCode::NotFound,
                "no matching registry route",
            )
        };
        return Err(ApiError::from(error));
    };
    Ok(DispatchTarget { repo, adapter, matched, fell_back_to_get })
}

fn record_dispatch_outcome(
    method: &Method,
    target: &DispatchTarget,
    status_code: u16,
    outcome: RegistryOutcome,
) {
    observability::record_registry_request(observability::RegistryRequestAttrs {
        method: method.as_str().to_owned(),
        module_id: target.repo.module_id.clone(),
        repo_kind: target.repo.kind.to_string(),
        handler: Some(target.matched.entry.handler_id.to_owned()),
        route: Some(target.matched.entry.pattern.to_owned()),
        status_code,
        outcome,
    });
}

async fn authorize_dispatch(
    auth: &AuthContext,
    principal: Arc<Principal>,
    method: &Method,
    target: &DispatchTarget,
    ctx: registry::RequestCtx,
) -> Result<registry::RequestCtx, (Response, RegistryOutcome)> {
    let permission =
        target.adapter.required_permission(method, &target.matched, &ctx).map_err(|err| {
            (module_envelope_response(target.adapter.as_ref(), &err), RegistryOutcome::Error)
        })?;
    let resource = permission.to_resource_ref(Some(target.repo.name.as_str()));
    let decision = (ctx.authorize)(permission.action, Some(resource)).await;
    if decision.allowed {
        return Ok(ctx);
    }
    let status_num = auth_status_for_denial(decision.code);
    let bearer_error = auth.registry_auth_failure.map(RegistryAuthFailure::as_str).or_else(|| {
        (matches!(principal.as_ref(), Principal::RegistryToken { .. })
            && decision.code == Some(DenialCode::InsufficientScope))
        .then_some("insufficient_scope")
    });
    tracing::debug!(
        repository = %target.repo.name,
        module_id = %target.repo.module_id,
        action = %permission.action,
        status = status_num,
        denial_code = ?decision.code,
        reason = decision.reason.as_deref().unwrap_or_default(),
        "registry authorization denied"
    );
    if (status_num == 401 || bearer_error == Some("insufficient_scope"))
        && let Some(challenge) = target.adapter.auth_challenge(&permission, &ctx)
    {
        let error = RegistryError::new(
            StatusCode::from_u16(challenge.status).unwrap_or(StatusCode::UNAUTHORIZED),
            RegistryErrorCode::Unauthorized,
            decision.reason.unwrap_or_else(|| "authentication required".to_owned()),
        );
        let mut response = module_envelope_response(target.adapter.as_ref(), &error);
        if let Ok(value) =
            http::HeaderValue::from_str(&challenge_header(&challenge.header, bearer_error))
        {
            response.headers_mut().insert(http::header::WWW_AUTHENTICATE, value);
        }
        return Err((response, RegistryOutcome::Denied));
    }
    let (code, default_message) = if status_num == 401 {
        (RegistryErrorCode::Unauthorized, "authentication required")
    } else {
        (RegistryErrorCode::Denied, "access denied")
    };
    let error = RegistryError::new(
        StatusCode::from_u16(status_num).unwrap_or(StatusCode::FORBIDDEN),
        code,
        decision.reason.unwrap_or_else(|| default_message.to_owned()),
    );
    Err((module_envelope_response(target.adapter.as_ref(), &error), RegistryOutcome::Denied))
}

async fn compress_dispatch_response(
    state: &AppState,
    method: &Method,
    principal: &Principal,
    target: &DispatchTarget,
    response: http::Response<axum::body::Body>,
) -> Response {
    let stripped =
        strip_body_for_fallback_head(method, target.fell_back_to_get, into_axum(response));
    let cache_scope = [
        target.repo.id.to_string(),
        target.repo.mount_path.clone(),
        target.matched.entry.pattern.to_owned(),
        compression_principal_scope(principal),
    ]
    .join("\n");
    let (parts, body) = stripped.into_parts();
    let limit =
        usize::try_from(state.env.registry.max_upload_bytes.max(64 * 1024)).unwrap_or(usize::MAX);
    let bytes = axum::body::to_bytes(body, limit).await.unwrap_or_default();
    compression::compress_registry_response(
        method,
        parts.status,
        &parts.headers,
        bytes,
        target.adapter.as_ref(),
        target.matched.entry.handler_id,
        &cache_scope,
        &state.compression_cache,
    )
    .await
}

async fn handle_registry_request_inner(
    state: AppState,
    request: axum::http::Request<axum::body::Body>,
) -> Result<Response, ApiError> {
    let path = request.uri().path().to_owned();
    let query = request.uri().query().map(str::to_owned);
    let method = request.method().clone();
    let auth = request.extensions().get::<AuthContext>().cloned().unwrap_or(AuthContext {
        principal: Arc::new(Principal::Anonymous),
        auth_source: crate::middleware::authenticate::AuthSource::Anonymous,
        registry_auth_failure: None,
    });
    let principal = auth.principal.clone();

    if let Some(route) = app_route_handler(&state, &method, &path) {
        let mut ctx = build_app_route_ctx(&state, &auth);
        ctx.req = request;
        ctx.path = path.clone();
        ctx.query = query;
        return Ok((route.handler)(ctx).await);
    }

    let target = resolve_dispatch_target(&state, &path, &method).await?;
    let ctx = build_ctx(&state, &target.repo, principal.clone())?;
    let ctx = match authorize_dispatch(&auth, principal.clone(), &method, &target, ctx).await {
        Ok(ctx) => ctx,
        Err((response, outcome)) => {
            let status = response.status().as_u16();
            record_dispatch_outcome(&method, &target, status, outcome);
            return Ok(response);
        }
    };
    let dispatched = {
        let future: Pin<Box<dyn Future<Output = http::Response<axum::body::Body>> + Send>> =
            Box::pin(registry_platform::dispatch_by_repo_kind(
                state.services.clone(),
                target.repo.kind,
                Arc::clone(&target.adapter),
                target.matched.clone(),
                request,
                ctx,
            ));
        future.await
    };
    let status = dispatched.status().as_u16();
    let outcome = if status < 400 { RegistryOutcome::Ok } else { RegistryOutcome::Error };
    record_dispatch_outcome(&method, &target, status, outcome);
    Ok(compress_dispatch_response(&state, &method, principal.as_ref(), &target, dispatched).await)
}
fn into_axum(response: http::Response<axum::body::Body>) -> Response {
    response
}

#[cfg(test)]
mod tests {
    use super::challenge_header;

    #[test]
    fn bearer_challenge_preserves_realm_and_appends_protocol_error() {
        let base = r#"Bearer realm="https://registry.test/token",service="hootifactory""#;
        assert_eq!(challenge_header(base, None), base);
        assert_eq!(
            challenge_header(base, Some("insufficient_scope")),
            format!(r#"{base},error="insufficient_scope""#)
        );
    }
}
