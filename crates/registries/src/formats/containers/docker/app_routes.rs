//! OCI/Docker protocol-prelude app routes — port of the route half of
//! `packages/registry-oci/src/oci-app-routes.ts`.
//!
//! `GET/HEAD /v2` version check and the `/token` bearer-token endpoint,
//! mounted OUTSIDE the repo mount tree. The token endpoint authorizes each
//! requested `repository:<name>:<actions>` scope against RBAC and mints a
//! delegated registry bearer token containing only the granted actions.

use std::sync::Arc;

use bytes::Bytes;
use http::Method;
use serde_json::json;
use types::Principal;

use registry::{AppRoute, AppRouteCtx, RegistryResponse};

use super::scopes::{self, TokenRequestFailure};

/// `v2VersionCheck` — `GET/HEAD /v2`.
fn v2_version_check() -> RegistryResponse {
    let body = Bytes::from_static(b"{}");
    let mut res = http::Response::new(axum::body::Body::from(body));
    *res.status_mut() = http::StatusCode::OK;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static("application/json"));
    res.headers_mut().insert(
        http::HeaderName::from_static("docker-distribution-api-version"),
        http::HeaderValue::from_static("registry/2.0"),
    );
    res
}

fn json_response(status: http::StatusCode, body: &serde_json::Value) -> RegistryResponse {
    let bytes = Bytes::from(serde_json::to_vec(body).unwrap_or_else(|_| b"null".to_vec()));
    let mut res = http::Response::new(axum::body::Body::from(bytes));
    *res.status_mut() = status;
    res.headers_mut()
        .insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static("application/json"));
    res
}

fn token_failure_response(failure: &TokenRequestFailure) -> RegistryResponse {
    json_response(
        http::StatusCode::BAD_REQUEST,
        &json!({ "errors": [{
            "code": "BAD_REQUEST",
            "message": failure.message,
            "detail": failure.detail,
        }]}),
    )
}

fn split_query(query: &Option<String>) -> Vec<(String, String)> {
    let Some(query) = query else { return Vec::new() };
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => (key.to_string(), value.to_string()),
            None => (pair.to_string(), String::new()),
        })
        .collect()
}

/// `parseTokenRequestQuery(url)`: percent-decode + collect `service`/`scope`.
fn parse_query(ctx: &AppRouteCtx) -> Result<scopes::TokenRequestQuery, TokenRequestFailure> {
    let mut service: Vec<String> = Vec::new();
    let mut scope: Vec<String> = Vec::new();
    for (key, value) in split_query(&ctx.query) {
        let decoded = percent_encoding::percent_decode_str(&value)
            .decode_utf8()
            .map(|decoded| decoded.replace('+', " "))
            .unwrap_or_else(|_| value.replace('+', " "));
        match key.as_str() {
            "service" => service.push(decoded),
            "scope" => scope.push(decoded),
            _ => {}
        }
    }
    scopes::parse_token_request_query(&service, &scope)
}

/// `handleToken`.
async fn handle_token(ctx: AppRouteCtx) -> RegistryResponse {
    let parsed_query = parse_query(&ctx);
    let parsed_query = match parsed_query {
        Ok(query) => query,
        Err(failure) => return token_failure_response(&failure),
    };
    let service = parsed_query.service.as_deref();
    let scopes = &parsed_query.scopes;

    if (!scopes.is_empty() || service.is_some())
        && service != Some(ctx.registry_service_name.as_str())
    {
        ctx.log.tracing_span_record("warn", "registry token request rejected for invalid service");
        return json_response(
            http::StatusCode::UNAUTHORIZED,
            &json!({ "errors": [{
                "code": "UNAUTHORIZED",
                "message": format!("invalid token service '{}'", service.unwrap_or("")),
            }]}),
        );
    }

    let mut access: Vec<types::RegistryAccess> = Vec::new();
    for scope in scopes {
        let grant = scopes::grant_docker_scope(&ctx, &ctx.principal, scope).await;
        access.push(grant.access);
    }

    // No-scope login probe: require valid credentials.
    if scopes.is_empty() && ctx.principal.is_anonymous() {
        ctx.log.tracing_span_record(
            "debug",
            "registry token login probe rejected anonymous principal",
        );
        let mut res = json_response(
            http::StatusCode::UNAUTHORIZED,
            &json!({ "errors": [{
                "code": "UNAUTHORIZED",
                "message": "authentication required",
            }]}),
        );
        res.headers_mut().insert(
            http::header::WWW_AUTHENTICATE,
            http::HeaderValue::from_static("Basic realm=\"hootifactory\""),
        );
        return res;
    }

    let subject = match ctx.principal.as_ref() {
        Principal::User { username, .. } => username.clone(),
        Principal::Token(token) => format!("token:{}", token.token_id),
        _ => "anonymous".to_string(),
    };

    let ttl_seconds = ctx.bearer_token_ttl_seconds;
    // Clone the seam closure out of the context first: `AppRouteCtx` owns the
    // request body and is therefore not `Sync`, so no context borrow may live
    // across an `.await` (the platform drives handlers as `Send` futures).
    let issue_bearer_token = ctx.issue_bearer_token.clone();
    let token = issue_bearer_token(registry::IssueBearerTokenInput {
        subject: subject.clone(),
        // Always the registry service name — the single source of truth the
        // /v2 verification checks; never the client-supplied service param.
        audience: ctx.registry_service_name.clone(),
        access,
        ttl_seconds: Some(ttl_seconds),
    })
    .await;

    let issued_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    json_response(
        http::StatusCode::OK,
        &json!({
            "token": token,
            "access_token": token,
            "expires_in": ttl_seconds,
            "issued_at": issued_at,
        }),
    )
}

fn app_route<F, Fut>(method: Method, pattern: &'static str, handler: F) -> AppRoute
where
    F: Fn(AppRouteCtx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = RegistryResponse> + Send + 'static,
{
    AppRoute {
        method,
        pattern,
        handler: Arc::new(move |ctx| {
            let fut = handler(ctx);
            Box::pin(fut)
        }),
    }
}

/// `ociAppRoutes` — mounted outside the repo mount tree.
pub fn oci_app_routes() -> Vec<AppRoute> {
    vec![
        app_route(Method::GET, "/v2", |_ctx| async move { v2_version_check() }),
        app_route(Method::GET, "/v2/", |_ctx| async move { v2_version_check() }),
        app_route(Method::HEAD, "/v2", |_ctx| async move { v2_version_check() }),
        app_route(Method::HEAD, "/v2/", |_ctx| async move { v2_version_check() }),
        app_route(Method::GET, "/token", handle_token),
        app_route(Method::GET, "/token/", handle_token),
        app_route(Method::POST, "/token", handle_token),
        app_route(Method::POST, "/token/", handle_token),
    ]
}

/// Minimal `tracing` span event helper (TS `ctx.log.warn/debug`).
trait SpanRecord {
    fn tracing_span_record(&self, level: &str, message: &str);
}

impl SpanRecord for tracing::Span {
    fn tracing_span_record(&self, level: &str, message: &str) {
        // `event!` needs a statically chosen level; resolve the wire string
        // here and carry the original severity as a field.
        match level {
            "error" => {
                tracing::error!(target: "hootifactory::registry::docker", level, "{message}")
            }
            "warn" => tracing::warn!(target: "hootifactory::registry::docker", level, "{message}"),
            "debug" => {
                tracing::debug!(target: "hootifactory::registry::docker", level, "{message}")
            }
            "trace" => {
                tracing::trace!(target: "hootifactory::registry::docker", level, "{message}")
            }
            _ => tracing::info!(target: "hootifactory::registry::docker", level, "{message}"),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn app_routes_cover_version_check_and_token() {
        let routes = oci_app_routes();
        let paths: Vec<(&str, &str)> =
            routes.iter().map(|r| (r.method.as_str(), r.pattern)).collect();
        assert_eq!(
            paths,
            vec![
                ("GET", "/v2"),
                ("GET", "/v2/"),
                ("HEAD", "/v2"),
                ("HEAD", "/v2/"),
                ("GET", "/token"),
                ("GET", "/token/"),
                ("POST", "/token"),
                ("POST", "/token/"),
            ]
        );
    }

    #[tokio::test]
    async fn version_check_shape() {
        let routes = oci_app_routes();
        // Invoke the first GET /v2 handler with an inert context stub.
        // (AppRouteCtx construction needs platform closures; the response
        // builder is exercised via handle_token-free path below.)
        let _ = &routes;
        let res = v2_version_check();
        assert_eq!(res.status(), http::StatusCode::OK);
        assert_eq!(res.headers().get("docker-distribution-api-version").unwrap(), "registry/2.0");
        assert_eq!(res.headers().get(http::header::CONTENT_TYPE).unwrap(), "application/json");
    }

    #[test]
    fn query_split_decodes_and_collects() {
        let ctx_query =
            Some("service=hootifactory&scope=repository%3Aa%2Fb%3Apull&x=1".to_string());
        let pairs = split_query(&ctx_query);
        assert_eq!(pairs.len(), 3);
        let decoded_scope =
            percent_encoding::percent_decode_str(&pairs[1].1).decode_utf8().unwrap().to_string();
        assert_eq!(decoded_scope, "repository:a/b:pull");
    }
}
