//! Docker token scope grammar — port of the scope half of
//! `packages/registry-oci/src/oci-app-routes.ts`.
//!
//! `repository:<name>:<actions>` parsing, docker→RBAC action translation,
//! and scope granting against the app-route authorize/resolve seams.

use serde_json::Value;
use std::future::Future;

use types::{Action, Principal, RegistryAccess};

/// Boxed futures returned by the cloned [`AppRouteCtx`] seam closures.
type ResolveFuture =
    std::pin::Pin<Box<dyn Future<Output = Option<registry::ResolvedRepo>> + Send + 'static>>;
type AuthorizeFuture = std::pin::Pin<Box<dyn Future<Output = types::Decision> + Send + 'static>>;

use registry::{AppRouteCtx, AppRouteResource};

const MAX_SCOPE_LEN: usize = 4096;
const MAX_SCOPE_NAME_LEN: usize = 512;
const MAX_SCOPES: usize = 100;
const MAX_SCOPES_PER_PARAM: usize = 4;

/// A validated docker scope (`DockerScope`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockerScope {
    pub name: String,
    /// Requested docker actions, e.g. `["pull", "push"]` or `["*"]`.
    pub requested: Vec<String>,
}

fn scope_issue<T>(message: &str) -> Result<T, RegistryScopeError> {
    Err(RegistryScopeError(message.to_string()))
}

/// Opaque parse failure carrying a human-readable reason.
#[derive(Debug)]
pub struct RegistryScopeError(String);

/// `DockerScopeSchema` transform: `type:name:actions` with repository type,
/// bounded name, and 1–4 actions from {pull, push, delete, *}.
pub fn parse_docker_scope(raw: &str) -> Result<DockerScope, RegistryScopeError> {
    if raw.is_empty() || raw.len() > MAX_SCOPE_LEN {
        return scope_issue("scope must be type:name:actions");
    }
    let first_colon = raw.find(':');
    let last_colon = raw.rfind(':');
    let (Some(first), Some(last)) = (first_colon, last_colon) else {
        return scope_issue("scope must be type:name:actions");
    };
    if last <= first {
        return scope_issue("scope must be type:name:actions");
    }
    let scope_type = &raw[..first];
    let name = &raw[first + 1..last];
    let requested: Vec<String> =
        raw[last + 1..].split(',').filter(|s| !s.is_empty()).map(str::to_string).collect();
    if scope_type != "repository" {
        return scope_issue("scope type must be repository");
    }
    if name.is_empty()
        || name.len() > MAX_SCOPE_NAME_LEN
        || name.contains("..")
        || name.starts_with('/')
    {
        return scope_issue("scope repository name is invalid");
    }
    if requested.is_empty() || requested.len() > MAX_SCOPES_PER_PARAM {
        return scope_issue("scope actions are invalid");
    }
    for action in &requested {
        if !matches!(action.as_str(), "pull" | "push" | "delete" | "*") {
            return scope_issue(&format!("unsupported scope action '{action}'"));
        }
    }
    Ok(DockerScope { name: name.to_string(), requested })
}

/// `parseDockerScopes`: each `scope` query param may carry space-separated
/// scopes; the whole list must validate.
pub fn parse_docker_scopes(raw_scopes: &[String]) -> Result<Vec<DockerScope>, RegistryScopeError> {
    let mut out = Vec::new();
    for raw in raw_scopes {
        for part in raw.split(' ').filter(|s| !s.is_empty()) {
            if out.len() >= MAX_SCOPES {
                return scope_issue("invalid token scope");
            }
            out.push(parse_docker_scope(part)?);
        }
    }
    Ok(out)
}

/// `dockerToRbac`: pull→read, push→write, delete→delete; `*` has no direct
/// RBAC mapping (it expands first).
pub fn docker_to_rbac(action: &str) -> Option<Action> {
    match action {
        "pull" => Some(Action::Read),
        "push" => Some(Action::Write),
        "delete" => Some(Action::Delete),
        _ => None,
    }
}

/// `requestedDockerActions`: `*` expands to pull+push+delete.
pub fn requested_docker_actions(scope: &DockerScope) -> Vec<&str> {
    scope
        .requested
        .iter()
        .flat_map(|action| match action.as_str() {
            "*" => vec!["pull", "push", "delete"],
            other => vec![other],
        })
        .collect()
}

/// `DockerScopeGrant`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockerScopeGrant {
    pub access: RegistryAccess,
    pub repository_resolved: bool,
}

pub fn grant_docker_scope<'a>(
    ctx: &'a AppRouteCtx,
    principal: &'a Principal,
    scope: &'a DockerScope,
) -> impl Future<Output = DockerScopeGrant> + Send + 'a {
    // `AppRouteCtx` owns the request body and is not `Sync`; clone the seam
    // closures out synchronously so no context borrow ever crosses an await.
    let resolve_repository = ctx.resolve_repository.clone();
    let authorize = ctx.authorize.clone();
    let principal = std::sync::Arc::new(principal.clone());
    async move { grant_docker_scope_with(resolve_repository, authorize, principal, scope).await }
}

/// Owned-seam core of [`grant_docker_scope`].
async fn grant_docker_scope_with(
    resolve_repository: std::sync::Arc<dyn Fn(String) -> ResolveFuture + Send + Sync>,
    authorize: std::sync::Arc<
        dyn Fn(std::sync::Arc<Principal>, Action, AppRouteResource) -> AuthorizeFuture
            + Send
            + Sync,
    >,
    principal: std::sync::Arc<Principal>,
    scope: &DockerScope,
) -> DockerScopeGrant {
    let access = RegistryAccess {
        r#type: "repository".to_string(),
        name: scope.name.clone(),
        actions: Vec::new(),
    };
    let Some(repo) = resolve_repository(format!("/v2/{}", scope.name)).await else {
        return DockerScopeGrant { access, repository_resolved: false };
    };
    let resource = AppRouteResource::from(&repo);
    let mut granted = access;
    for docker_action in requested_docker_actions(scope) {
        let Some(rbac) = docker_to_rbac(docker_action) else { continue };
        let decision = authorize(principal.clone(), rbac, resource.clone()).await;
        if decision.allowed && !granted.actions.contains(&rbac.as_str().to_string()) {
            granted.actions.push(rbac.as_str().to_string());
        }
    }
    DockerScopeGrant { access: granted, repository_resolved: true }
}

/// The token-request query (`TokenRequestQuery`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TokenRequestQuery {
    pub service: Option<String>,
    pub scopes: Vec<DockerScope>,
}

/// `parseTokenRequestQuery` failure: 400 with the registry error envelope.
#[derive(Clone, Debug, PartialEq)]
pub struct TokenRequestFailure {
    pub message: String,
    pub detail: Option<Value>,
}

/// `parseTokenRequestQuery` over already-split query parameters.
pub fn parse_token_request_query(
    service_params: &[String],
    scope_params: &[String],
) -> Result<TokenRequestQuery, TokenRequestFailure> {
    let bad = |message: &str, detail: Option<Value>| TokenRequestFailure {
        message: message.to_string(),
        detail,
    };
    if service_params.len() > 1 {
        return Err(bad("service may only be supplied once", None));
    }
    let service = service_params.first().cloned().filter(|s| !s.is_empty());
    if let Some(service) = &service
        && (service.is_empty() || service.len() > 512)
    {
        return Err(bad("invalid token query", Some(serde_json::json!([]))));
    }
    for scope in scope_params {
        if scope.is_empty() || scope.len() > MAX_SCOPE_LEN {
            return Err(bad("invalid token query", Some(serde_json::json!([]))));
        }
    }
    if scope_params.len() > MAX_SCOPES {
        return Err(bad("invalid token query", Some(serde_json::json!([]))));
    }
    let scopes = parse_docker_scopes(scope_params).map_err(|err| {
        bad("invalid token scope", Some(serde_json::json!([{ "message": err.0 }])))
    })?;
    Ok(TokenRequestQuery { service, scopes })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn ok(raw: &str) -> DockerScope {
        parse_docker_scope(raw).unwrap_or_else(|e| panic!("scope {raw} rejected: {}", e.0))
    }

    #[test]
    fn parses_repository_scopes() {
        let scope = ok("repository:acme/app:pull,push");
        assert_eq!(scope.name, "acme/app");
        assert_eq!(scope.requested, vec!["pull", "push"]);
    }

    #[test]
    fn name_may_contain_colons_via_first_last_split() {
        let scope = ok("repository:registry.example.test/acme/app:pull");
        assert_eq!(scope.name, "registry.example.test/acme/app");
    }

    #[test]
    fn rejects_malformed_scopes() {
        for raw in [
            "repository:acme/app",                            // no actions
            "acme/app:pull",                                  // single colon
            "noscope",                                        // no colon
            "registry:acme/app:pull",                         // wrong type
            "repository::pull",                               // empty name
            "repository:../evil:pull",                        // traversal
            "repository:acme/app:",                           // no actions
            "repository:acme/app:pull,admin",                 // unsupported action
            "repository:acme/app:pull,push,delete,read,pull", // > 4 actions
        ] {
            assert!(parse_docker_scope(raw).is_err(), "expected reject: {raw}");
        }
    }

    #[test]
    fn wildcard_expands_to_all_actions() {
        let scope = ok("repository:acme/app:*");
        assert_eq!(requested_docker_actions(&scope), vec!["pull", "push", "delete"]);
    }

    #[test]
    fn rbac_translation() {
        assert_eq!(docker_to_rbac("pull"), Some(Action::Read));
        assert_eq!(docker_to_rbac("push"), Some(Action::Write));
        assert_eq!(docker_to_rbac("delete"), Some(Action::Delete));
        assert_eq!(docker_to_rbac("*"), None);
    }

    #[test]
    fn space_separated_scope_params_split() {
        let scopes = parse_docker_scopes(&["repository:a/b:pull repository:c/d:push".to_string()])
            .unwrap_or_else(|e| panic!("scopes rejected: {}", e.0));
        assert_eq!(scopes.len(), 2);
        assert_eq!(scopes[0].name, "a/b");
        assert_eq!(scopes[1].name, "c/d");
    }

    #[test]
    fn token_query_rejects_duplicate_service() {
        let err = parse_token_request_query(&["a".to_string(), "b".to_string()], &[]).unwrap_err();
        assert_eq!(err.message, "service may only be supplied once");
    }

    #[test]
    fn token_query_rejects_invalid_scope() {
        let err = parse_token_request_query(
            &["hootifactory".to_string()],
            &["repository:acme/app:fly".to_string()],
        )
        .unwrap_err();
        assert_eq!(err.message, "invalid token scope");
    }

    #[test]
    fn token_query_accepts_service_and_scopes() {
        let query = parse_token_request_query(
            &["hootifactory".to_string()],
            &["repository:acme/app:pull".to_string()],
        )
        .unwrap_or_else(|e| panic!("query rejected: {}", e.message));
        assert_eq!(query.service.as_deref(), Some("hootifactory"));
        assert_eq!(query.scopes.len(), 1);
    }
}
