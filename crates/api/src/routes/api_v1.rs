//! `/api/v1` management API. Port of `apps/api/src/routes/api-v1*.ts`:
//! seven route groups (access-management, organizations, registry-modules,
//! content, policy, repository-config, tokens) with contracts-validated
//! bodies, Authorizer-gated access, pagination envelopes, audit writes, plus
//! the docs page + OpenAPI document.
//!
//! Documented deviation: `/openapi.json` is the hand-maintained compiled-in
//! asset in [`openapi_document`] instead of a hono-openapi zod generation —
//! paths/operation ids/summaries mirror `doc()` metadata in the TS handlers.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;
use serde_json::json;
use std::sync::Arc;
use types::Principal;

use crate::platform_bridge as bridge;
use crate::routes::validation::{
    data_response, error_response, list_response, validate_json_body, validate_query,
};
use crate::state::AppState;

// ---- shared helpers ---------------------------------------------------------

/// Extract + parse the query string from request headers/URI.
fn query_pairs(request: &axum::http::Request<axum::body::Body>) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    if let Some(query) = request.uri().query() {
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                pairs.push((urldecode(k), urldecode(v)));
            } else if !pair.is_empty() {
                pairs.push((urldecode(pair), String::new()));
            }
        }
    }
    pairs
}

fn urldecode(value: &str) -> String {
    percent_encoding::percent_decode_str(value.replace('+', " ").as_str())
        .decode_utf8_lossy()
        .to_string()
}

async fn json_body<T: DeserializeOwned>(
    request: &mut axum::http::Request<axum::body::Body>,
    message: &str,
) -> Result<T, Response> {
    let headers = HeaderMap::clone(request.headers());
    let body = std::mem::replace(request.body_mut(), axum::body::Body::empty());
    validate_json_body::<T>(&headers, body, message).await
}

fn principal_of(request: &axum::http::Request<axum::body::Body>) -> Arc<Principal> {
    request
        .extensions()
        .get::<Arc<Principal>>()
        .cloned()
        .unwrap_or_else(|| Arc::new(Principal::Anonymous))
}

/// `requireUserPrincipal`: 401 unless the caller is a user.
// Error paths carry pre-rendered axum Responses by design; boxing them would
// add an allocation to every rejection without changing behavior.
#[allow(clippy::result_large_err)]
fn require_user(principal: &Principal) -> Result<uuid::Uuid, Response> {
    match principal {
        Principal::User { user_id, .. } => Ok(*user_id),
        _ => Err(error_response(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED", "login required")),
    }
}

/// `requirePermission`: authorize a raw permission key against a resource.
async fn require_permission(
    state: &AppState,
    principal: &Principal,
    permission: types::PermissionKey,
    resource: &types::ResourceRef,
) -> Result<(), Response> {
    match auth::authorize_permission(&state.db, principal, permission, resource).await {
        Ok(decision) if decision.allowed => Ok(()),
        Ok(decision) => Err(denied_response(&decision)),
        Err(err) => {
            tracing::error!(error = %err, "v1 authorization failed");
            Err(error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL",
                "internal server error",
            ))
        }
    }
}

/// `authorize(action, resource)` decision → response or unit.
async fn require_action(
    state: &AppState,
    principal: &Principal,
    action: types::Action,
    resource: &types::ResourceRef,
) -> Result<(), Response> {
    match auth::authorize(&state.db, principal, action, resource).await {
        Ok(decision) if decision.allowed => Ok(()),
        Ok(decision) => Err(denied_response(&decision)),
        Err(err) => {
            tracing::error!(error = %err, "v1 authorization failed");
            Err(error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL",
                "internal server error",
            ))
        }
    }
}

fn denied_response(decision: &types::Decision) -> Response {
    let status_num = auth::http_status_for_denial(decision);
    let status = StatusCode::from_u16(status_num).unwrap_or(StatusCode::FORBIDDEN);
    error_response(
        status,
        if status == StatusCode::UNAUTHORIZED { "UNAUTHENTICATED" } else { "FORBIDDEN" },
        decision.reason.as_deref().unwrap_or(if status == StatusCode::UNAUTHORIZED {
            "authentication required"
        } else {
            "access denied"
        }),
    )
}

#[allow(clippy::result_large_err)]
fn pagination_from(pairs: &[(String, String)]) -> Result<(i64, i64), Response> {
    let parsed: contracts::V1PaginationQuery = validate_query(pairs, "invalid pagination query")?;
    Ok((i64::try_from(parsed.limit).unwrap_or(100), i64::try_from(parsed.offset).unwrap_or(0)))
}

fn page_meta(limit: i64, offset: i64, total: usize) -> contracts::V1PaginationMeta {
    contracts::V1PaginationMeta {
        limit: u64::try_from(limit).unwrap_or(0),
        offset: u64::try_from(offset).unwrap_or(0),
        total: u64::try_from(total).unwrap_or(0),
    }
}

// ---- DTO mappers (api-v1-dto.ts) -------------------------------------------

#[allow(clippy::result_large_err)]
pub(crate) fn repository_dto(
    repo: &db::RepositoryRow,
) -> Result<contracts::V1Repository, Response> {
    let module_id = contracts::V1RegistryModuleId::try_from(repo.module_id.as_str()).map_err(|err| {
        tracing::error!(module_id = %repo.module_id, error = %err, "repository row has invalid module id");
        error_response(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL", "internal server error")
    })?;
    Ok(contracts::V1Repository {
        id: repo.id.into(),
        org_id: Some(repo.org_id.into()),
        name: repo.name.clone(),
        module_id,
        kind: bridge::wire_kind(repo.kind),
        visibility: bridge::wire_visibility(repo.visibility),
        mount_path: repo.mount_path.clone(),
        description: repo.description.clone(),
        created_at: Some(repo.created_at.into()),
        updated_at: Some(repo.updated_at.into()),
    })
}

// ---- OpenAPI asset ----------------------------------------------------------

/// Hand-maintained OpenAPI 3.1 document (`openapi.json`). Documented deviation:
/// TS generates from zod at request time; this asset lists every v1 path with
/// operation ids/summaries identical to the `doc()` metadata. Colocated tests
/// assert the operation-id table stays in sync.
pub fn openapi_document() -> serde_json::Value {
    serde_json::json!({
        "openapi": "3.1.0",
        "info": { "title": "Hootifactory External API", "version": "1.0.0" },
        "servers": [{ "url": "/api/v1" }],
        "security": [{ "bearerAuth": [] }],
        "components": {
            "securitySchemes": { "bearerAuth": { "type": "http", "scheme": "bearer" } }
        },
        "paths": openapi_paths()
    })
}

fn op(id: &str, method: &str, summary: &str, tag: &str) -> serde_json::Value {
    serde_json::json!({ method: { "operationId": id, "summary": summary, "tags": [tag] } })
}

#[expect(
    clippy::too_many_lines,
    reason = "declarative OpenAPI path catalog is clearer as one ordered object"
)]
fn openapi_paths() -> serde_json::Value {
    let mut paths = serde_json::Map::new();
    let mut add = |path: &str, value: serde_json::Value| {
        paths.insert(path.to_owned(), value);
    };
    add("/me", op("getCurrentPrincipal", "get", "Inspect the current principal", "Identity"));
    add("/permissions", op("listPermissionCatalog", "get", "List permission catalog", "Access"));
    add("/users", {
        let mut v = op("listUsers", "get", "List users", "Access");
        if let Some(obj) = v.as_object_mut() {
            obj.insert(
                "post".into(),
                json!({"operationId":"createUser","summary":"Create user","tags":["Access"]}),
            );
        }
        v
    });
    add(
        "/users/{userId}",
        json!({
            "patch": {"operationId":"updateUser","summary":"Update user","tags":["Access"]},
            "parameters": [{"name":"userId","in":"path","required":true,"schema":{"type":"string","format":"uuid"}}]
        }),
    );
    add(
        "/users/{userId}/active",
        op("setUserActive", "post", "Activate or deactivate user", "Access"),
    );
    add(
        "/users/{userId}/password",
        op("adminResetUserPassword", "post", "Admin password reset", "Access"),
    );
    add(
        "/orgs",
        json!({
            "get": {"operationId":"listAccessibleOrganizations","summary":"List accessible organizations","tags":["Organizations"]},
            "post": {"operationId":"createOrganization","summary":"Create an organization","tags":["Organizations"]}
        }),
    );
    add("/orgs/{orgId}", op("getOrganization", "get", "Get an organization", "Organizations"));
    add(
        "/orgs/{orgId}/memberships",
        json!({
            "get": {"operationId":"listOrganizationMembers","summary":"List organization members","tags":["Access"]},
            "post": {"operationId":"addOrganizationMember","summary":"Add organization member","tags":["Access"]}
        }),
    );
    add(
        "/orgs/{orgId}/memberships/{userId}",
        op("removeOrganizationMember", "delete", "Remove organization member", "Access"),
    );
    add(
        "/orgs/{orgId}/groups",
        json!({
            "get": {"operationId":"listGroups","summary":"List groups","tags":["Access"]},
            "post": {"operationId":"createGroup","summary":"Create group","tags":["Access"]}
        }),
    );
    add(
        "/orgs/{orgId}/groups/{groupId}",
        json!({
            "patch": {"operationId":"updateGroup","summary":"Update group","tags":["Access"]},
            "delete": {"operationId":"deleteGroup","summary":"Delete group","tags":["Access"]}
        }),
    );
    add(
        "/orgs/{orgId}/groups/{groupId}/members",
        json!({
            "get": {"operationId":"listGroupMembers","summary":"List group members","tags":["Access"]},
            "post": {"operationId":"addGroupMember","summary":"Add group member","tags":["Access"]}
        }),
    );
    add(
        "/orgs/{orgId}/groups/{groupId}/members/{userId}",
        op("removeGroupMember", "delete", "Remove group member", "Access"),
    );
    add(
        "/orgs/{orgId}/groups/{groupId}/permissions",
        json!({
            "get": {"operationId":"listGroupPermissions","summary":"List group permissions","tags":["Access"]},
            "put": {"operationId":"replaceGroupPermissions","summary":"Replace group permissions","tags":["Access"]}
        }),
    );
    add(
        "/orgs/{orgId}/repositories",
        json!({
            "get": {"operationId":"listOrganizationRepositories","summary":"List repositories","tags":["Repositories"]},
            "post": {"operationId":"createRepository","summary":"Create a repository","tags":["Repositories"]}
        }),
    );
    add(
        "/orgs/{orgId}/tokens",
        json!({
            "get": {"operationId":"listOrganizationTokens","summary":"List tokens","tags":["Tokens"]},
            "post": {"operationId":"createOrganizationToken","summary":"Create a grants-based token","tags":["Tokens"]}
        }),
    );
    add(
        "/orgs/{orgId}/scan-policies",
        op("upsertScanPolicy", "post", "Upsert a scan policy", "Policies"),
    );
    add(
        "/orgs/{orgId}/quota",
        json!({
            "get": {"operationId":"getOrganizationQuota","summary":"Get org quota","tags":["Policies"]},
            "post": {"operationId":"setOrganizationQuota","summary":"Set org quota","tags":["Policies"]}
        }),
    );
    add("/repositories/{repoId}", op("getRepository", "get", "Get a repository", "Repositories"));
    add(
        "/repositories/{repoId}/packages",
        op("listRepositoryPackages", "get", "List packages", "Packages"),
    );
    add(
        "/repositories/{repoId}/artifacts",
        op("listRepositoryArtifacts", "get", "List artifacts", "Artifacts"),
    );
    add(
        "/repositories/{repoId}/assets",
        op("listRepositoryAssets", "get", "List registry assets", "Assets"),
    );
    add(
        "/repositories/{repoId}/upstreams",
        op("addRepositoryUpstream", "post", "Add a proxy upstream", "Repositories"),
    );
    add(
        "/repositories/{repoId}/members",
        op("addVirtualRepositoryMember", "post", "Add a virtual repository member", "Repositories"),
    );
    add(
        "/repositories/{repoId}/retention/apply",
        op("applyRepositoryRetention", "post", "Apply retention", "Policies"),
    );
    add(
        "/packages/{packageId}/versions",
        op("listPackageVersions", "get", "List package versions", "Packages"),
    );
    add(
        "/packages/{packageId}/versions/{version}",
        op("getPackageVersion", "get", "Get a package version", "Packages"),
    );
    add(
        "/artifacts/{artifactId}/findings",
        op("listArtifactFindings", "get", "List artifact findings", "Artifacts"),
    );
    add(
        "/registry-modules",
        op("listRegistryModules", "get", "List registry modules", "Registry modules"),
    );
    serde_json::Value::Object(paths)
}

// ---- router -----------------------------------------------------------------

/// Assemble the `/api/v1` route group (`registerApiV1*Routes`).
pub fn api_v1_router() -> axum::Router<AppState> {
    use axum::routing::{delete, get as r_get, patch, post};
    axum::Router::new()
        .route("/me", r_get(me_handler))
        .route("/permissions", r_get(permissions))
        .route("/users", r_get(users_list).post(users_create))
        .route("/users/{userId}", patch(users_update))
        .route("/users/{userId}/active", post(users_active))
        .route("/users/{userId}/password", post(users_password))
        .route("/orgs", r_get(orgs_list).post(orgs_create))
        .route("/orgs/{orgId}", r_get(orgs_get))
        .route("/orgs/{orgId}/repositories", r_get(org_repos_list).post(org_repos_create))
        .route("/orgs/{orgId}/memberships", r_get(memberships_list).post(memberships_add))
        .route("/orgs/{orgId}/memberships/{userId}", delete(memberships_remove))
        .route("/orgs/{orgId}/groups", r_get(groups_list).post(groups_create))
        .route("/orgs/{orgId}/groups/{groupId}", patch(groups_update).delete(groups_delete))
        .route(
            "/orgs/{orgId}/groups/{groupId}/members",
            r_get(group_members_list).post(group_members_add),
        )
        .route("/orgs/{orgId}/groups/{groupId}/members/{userId}", delete(group_members_remove))
        .route(
            "/orgs/{orgId}/groups/{groupId}/permissions",
            r_get(group_permissions_list).put(group_permissions_replace),
        )
        .route("/orgs/{orgId}/tokens", r_get(tokens_list).post(tokens_create))
        .route("/orgs/{orgId}/tokens/{tokenId}", delete(tokens_revoke))
        .route("/tokens/{tokenId}", r_get(tokens_get))
        .route("/tokens/{tokenId}/rotate", post(tokens_rotate))
        .route("/orgs/{orgId}/scan-policies", post(scan_policies_upsert))
        .route("/orgs/{orgId}/quota", r_get(quota_get).post(quota_set))
        .route("/repositories/{repoId}", r_get(repo_detail))
        .route("/repositories/{repoId}/packages", r_get(repo_packages))
        .route("/repositories/{repoId}/artifacts", r_get(repo_artifacts))
        .route("/repositories/{repoId}/assets", r_get(repo_assets))
        .route("/repositories/{repoId}/upstreams", post(repo_upstreams_add))
        .route("/repositories/{repoId}/members", post(repo_members_add))
        .route("/repositories/{repoId}/retention/apply", post(repo_retention_apply))
        .route("/packages/{packageId}/versions", r_get(package_versions))
        .route("/packages/{packageId}/versions/{version}", r_get(package_version_detail))
        .route("/artifacts/{artifactId}/findings", r_get(artifact_findings))
        .route("/registry-modules", r_get(registry_modules))
        .route("/openapi.json", r_get(openapi_json))
        .route("/docs", r_get(docs_page))
}

// ---- identity ---------------------------------------------------------------

async fn me_handler(
    State(state): State<AppState>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let principal = principal_of(&request);
    if principal.is_anonymous() {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "UNAUTHENTICATED",
            "authentication required",
        );
    }
    let _ = &state;
    data_response(&json!({ "authenticated": true, "principal": principal }), StatusCode::OK)
}

// ---- registry modules -------------------------------------------------------

async fn registry_modules(
    State(state): State<AppState>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    if require_user(&principal_of(&request)).is_err() {
        return error_response(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED", "login required");
    }
    let modules: Vec<serde_json::Value> = state
        .plugins
        .all()
        .iter()
        .map(|m| {
            let d = m.descriptor();
            json!({
                "id": m.id(),
                "displayName": m.display_name(),
                "mountSegment": d.mount_segment,
                "capabilities": d.capabilities,
            })
        })
        .collect();
    data_response(&json!({ "modules": modules }), StatusCode::OK)
}

// ---- organizations ----------------------------------------------------------

async fn orgs_list(
    State(state): State<AppState>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let principal = principal_of(&request);
    match &*principal {
        Principal::User { user_id, .. } => {
            match auth::list_accessible_orgs(&state.db, *user_id).await {
                Ok(orgs) => data_response(
                    &orgs
                        .iter()
                        .map(|org| {
                            json!({
                                "id": org.id, "slug": org.slug, "displayName": org.display_name,
                                "permissions": org.permissions,
                            })
                        })
                        .collect::<Vec<serde_json::Value>>(),
                    StatusCode::OK,
                ),
                Err(err) => internal(err),
            }
        }
        Principal::Token(token) => {
            let Ok(org_id) = uuid::Uuid::parse_str(&token.org_id) else {
                return data_response(&Vec::<serde_json::Value>::new(), StatusCode::OK);
            };
            let resource = types::ResourceRef {
                r#type: types::ResourceType::Org,
                org_id: Some(token.org_id.clone()),
                ..types::ResourceRef::system()
            };
            match auth::get_organization_by_id(&state.db, org_id).await {
                Ok(Some(_)) => {
                    if let Err(response) =
                        require_action(&state, &principal, types::Action::Read, &resource).await
                    {
                        return response;
                    }
                    match auth::get_organization_by_id(&state.db, org_id).await {
                        Ok(Some(org)) => data_response(&vec![org], StatusCode::OK),
                        Ok(None) => data_response(&Vec::<serde_json::Value>::new(), StatusCode::OK),
                        Err(err) => internal(err),
                    }
                }
                Ok(None) => data_response(&Vec::<serde_json::Value>::new(), StatusCode::OK),
                Err(err) => internal(err),
            }
        }
        _ => error_response(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED", "authentication required"),
    }
}

fn internal(err: impl std::fmt::Display) -> Response {
    tracing::error!(error = %err, "v1 handler failed");
    error_response(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL", "internal server error")
}

#[allow(clippy::result_large_err)]
fn parse_uuid(value: &str) -> Result<uuid::Uuid, Response> {
    uuid::Uuid::parse_str(value).map_err(|_| {
        error_response(StatusCode::BAD_REQUEST, "BAD_REQUEST", "invalid path parameters")
    })
}

fn org_ref(org_id: uuid::Uuid) -> types::ResourceRef {
    types::ResourceRef {
        r#type: types::ResourceType::Org,
        org_id: Some(org_id.to_string()),
        ..types::ResourceRef::system()
    }
}

async fn orgs_create(
    State(state): State<AppState>,
    mut request: axum::http::Request<axum::body::Body>,
) -> Response {
    let principal = principal_of(&request);
    let user = match require_user(&principal) {
        Ok(user) => user,
        Err(response) => return response,
    };
    if !state.env.auth.allow_org_creation {
        return error_response(StatusCode::FORBIDDEN, "FORBIDDEN", "org creation is disabled");
    }
    let body: contracts::V1CreateOrgRequest =
        match json_body(&mut request, "invalid org request").await {
            Ok(b) => b,
            Err(response) => return response,
        };
    match auth::create_organization_with_owner(
        &state.db,
        &auth::CreateOrganizationInput {
            slug: body.slug.as_str().to_owned(),
            display_name: body.display_name.as_str().to_owned(),
            description: body.description.as_ref().map(|d| d.as_str().to_owned()),
            owner_user_id: user,
        },
    )
    .await
    {
        Ok(org) => {
            audit_success_here(
                &state,
                &principal,
                Some(org.id),
                "org.create",
                "org",
                Some(org.id.to_string()),
                json!({ "slug": org.slug }),
            );
            data_response(&org, StatusCode::CREATED)
        }
        Err(auth::AuthError::Db(ref err)) if hooti_core::is_unique_violation(err) => {
            error_response(
                StatusCode::CONFLICT,
                "CONFLICT",
                &format!("org slug '{}' already taken", body.slug.as_str()),
            )
        }
        Err(err) => internal(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn audit_success_here(
    state: &AppState,
    principal: &Principal,
    org_id: Option<uuid::Uuid>,
    action: &str,
    resource_type: &str,
    resource_id: Option<String>,
    detail: serde_json::Value,
) {
    crate::routes::audit::audit(
        state,
        None,
        None,
        crate::routes::audit::AuditEntry {
            org_id,
            action: action.to_owned(),
            result: Some(crate::routes::audit::AUDIT_SUCCESS),
            resource_type: Some(resource_type.to_owned()),
            resource_id,
            detail: Some(detail),
            principal: Some(principal.clone()),
            ..crate::routes::audit::AuditEntry::default()
        },
    );
}

async fn orgs_get(
    State(state): State<AppState>,
    axum::extract::Path(org_id): axum::extract::Path<String>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let org_uuid = match parse_uuid(&org_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    if let Err(response) =
        require_action(&state, &principal, types::Action::Read, &org_ref(org_uuid)).await
    {
        return response;
    }
    match auth::get_organization_by_id(&state.db, org_uuid).await {
        Ok(Some(org)) => data_response(&org, StatusCode::OK),
        Ok(None) => error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "organization not found"),
        Err(err) => internal(err),
    }
}

// ---- organization repositories ---------------------------------------------

async fn org_repos_list(
    State(state): State<AppState>,
    axum::extract::Path(org_id): axum::extract::Path<String>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let Ok(org_uuid) = parse_uuid(&org_id) else {
        return error_response(StatusCode::BAD_REQUEST, "BAD_REQUEST", "invalid path parameters");
    };
    let pairs = query_pairs(&request);
    let (limit, offset) = match pagination_from(&pairs) {
        Ok(p) => p,
        Err(response) => return response,
    };
    // listAccessibleRepositories: org-read shortcut, else per-repo authorize.
    let principal = principal_of(&request);
    let authorizer_db = state.db.clone();
    let org_read =
        auth::authorize(&authorizer_db, &principal, types::Action::Read, &org_ref(org_uuid)).await;
    let rows = match org_read {
        Ok(decision) if decision.allowed => {
            let total = bridge::count_repositories_for_org(&state.db, org_uuid).await;
            let page =
                bridge::list_repositories_for_org(&state.db, org_uuid, Some((limit, offset))).await;
            match (total, page) {
                (Ok(total), Ok(rows)) => return paged_repos(&rows, limit, offset, total as usize),
                (Err(e), _) | (_, Err(e)) => return internal(e),
            }
        }
        Ok(_) => bridge::list_repositories_for_org(&state.db, org_uuid, None).await,
        Err(err) => return internal(err),
    };
    let rows = match rows {
        Ok(rows) => rows,
        Err(err) => return internal(err),
    };
    let mut accessible = Vec::new();
    for repo in rows {
        let resource = types::ResourceRef {
            r#type: types::ResourceType::Repository,
            org_id: Some(repo.org_id.to_string()),
            repository_id: Some(repo.id.to_string()),
            repository_name: Some(repo.name.clone()),
            visibility: Some(bridge::wire_visibility(repo.visibility)),
            ..types::ResourceRef::system()
        };
        if matches!(
            auth::authorize(&state.db, &principal, types::Action::Read, &resource).await,
            Ok(d) if d.allowed
        ) {
            accessible.push(repo);
        }
    }
    let total = accessible.len();
    let page: Vec<db::RepositoryRow> =
        accessible.into_iter().skip(offset.max(0) as usize).take(limit.max(0) as usize).collect();
    paged_repos(&page, limit, offset, total)
}

fn paged_repos(rows: &[db::RepositoryRow], limit: i64, offset: i64, total: usize) -> Response {
    let mut dtos = Vec::with_capacity(rows.len());
    for row in rows {
        match repository_dto(row) {
            Ok(dto) => dtos.push(dto),
            Err(response) => return response,
        }
    }
    list_response(&dtos, page_meta(limit, offset, total))
}

// ---- remaining v1 endpoints (orgs create-repo, tokens, policies, content,
// access management). Each follows the TS handler: validate → authorize →
// domain call → audit → envelope. Shared error paths keep the wire shapes.

use axum::extract::Path as AxPath;

async fn org_repos_create(
    State(state): State<AppState>,
    AxPath(org_id): AxPath<String>,
    mut request: axum::http::Request<axum::body::Body>,
) -> Response {
    let Ok(org_uuid) = parse_uuid(&org_id) else {
        return error_response(StatusCode::BAD_REQUEST, "BAD_REQUEST", "invalid path parameters");
    };
    let principal = principal_of(&request);
    let body: contracts::V1CreateRepositoryRequest =
        match json_body(&mut request, "invalid repository request").await {
            Ok(b) => b,
            Err(response) => return response,
        };
    match bridge::create_repository_for_principal(&state, &principal, org_uuid, &body).await {
        bridge::CreateRepoOutcome::Created(repo) => {
            audit_success_here(
                &state,
                &principal,
                Some(org_uuid),
                "repository.create",
                "repository",
                Some(repo.id.to_string()),
                json!({ "name": repo.name, "moduleId": repo.module_id, "kind": repo.kind }),
            );
            match repository_dto(&repo) {
                Ok(dto) => data_response(&dto, StatusCode::CREATED),
                Err(response) => response,
            }
        }
        bridge::CreateRepoOutcome::Rejected { status, code, error } => {
            let code_static: &'static str = match code {
                "UNAUTHENTICATED" => "UNAUTHENTICATED",
                "FORBIDDEN" => "FORBIDDEN",
                "NOT_FOUND" => "NOT_FOUND",
                "CONFLICT" => "CONFLICT",
                _ => "BAD_REQUEST",
            };
            error_response(status, code_static, &error)
        }
    }
}

async fn permissions(
    State(state): State<AppState>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let principal = principal_of(&request);
    if let Err(response) = require_permission(
        &state,
        &principal,
        types::PermissionKey::PermissionRead,
        &types::ResourceRef::system(),
    )
    .await
    {
        return response;
    }
    let catalog: Vec<contracts::V1PermissionCatalogEntry> = auth::permission_catalog()
        .into_iter()
        .map(|entry| contracts::V1PermissionCatalogEntry {
            key: entry.key,
            description: entry.description.to_owned(),
        })
        .collect();
    data_response(&json!({ "permissions": catalog }), StatusCode::OK)
}

async fn users_list(
    State(state): State<AppState>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let principal = principal_of(&request);
    if let Err(response) = require_permission(
        &state,
        &principal,
        types::PermissionKey::UserRead,
        &types::ResourceRef::system(),
    )
    .await
    {
        return response;
    }
    let pairs = query_pairs(&request);
    let query = pairs.iter().find(|(k, _)| k == "q").map(|(_, v)| v.clone());
    let (limit, offset) = match pagination_from(&pairs) {
        Ok(p) => p,
        Err(r) => return r,
    };
    match tokio::try_join!(
        auth::count_users(&state.db, query.as_deref()),
        auth::list_users(&state.db, query.as_deref(), limit, offset)
    ) {
        Ok((total, rows)) => {
            let users: Vec<serde_json::Value> = rows.iter().map(user_dto_json).collect();
            list_response(&users, page_meta(limit, offset, total as usize))
        }
        Err(err) => internal(err),
    }
}

fn user_dto_json(u: &db::UserRow) -> serde_json::Value {
    json!({
        "id": u.id, "username": u.username, "email": u.email,
        "displayName": u.display_name, "isSystem": u.is_system, "isActive": u.is_active,
        "createdAt": u.created_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "updatedAt": u.updated_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    })
}

fn group_dto_json(g: &db::GroupRow) -> serde_json::Value {
    json!({
        "id": g.id, "orgId": g.org_id, "slug": g.slug, "displayName": g.display_name,
        "description": g.description, "managedBy": g.managed_by, "externalKey": g.external_key,
        "createdAt": g.created_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "updatedAt": g.updated_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    })
}

/// `grantDto` — absent optional patterns are omitted, not null (TS `?? undefined`).
fn grant_dto_json(grant: &db::PermissionGrantRow) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("permission".into(), json!(grant.permission));
    for (key, value) in [
        ("repository", &grant.repository_pattern),
        ("package", &grant.package_pattern),
        ("artifact", &grant.artifact_pattern),
        ("policy", &grant.policy),
        ("tokenTarget", &grant.token_target),
    ] {
        if let Some(value) = value {
            map.insert(key.into(), json!(value));
        }
    }
    if let Some(token_id) = grant.target_token_id {
        map.insert("tokenId".into(), json!(token_id));
    }
    serde_json::Value::Object(map)
}

/// `tokenDto` (api-v1-dto.ts): system.admin grants can never occur on tokens.
// The fallback permission is guaranteed grantable by the types crate; the
// expect documents that invariant and cannot fire.
#[allow(clippy::expect_used)]
fn token_dto(
    token: &db::ApiTokenRow,
    owner_username: Option<&str>,
    grants: Vec<types::TokenGrant>,
) -> contracts::V1ApiToken {
    let wire_grants = grants
        .into_iter()
        .filter(|grant| grant.permission != types::PermissionKey::SystemAdmin)
        .map(|grant| contracts::V1TokenGrant {
            permission: contracts::GrantPermission::from_key(grant.permission).unwrap_or_else(
                |_| {
                    contracts::GrantPermission::from_key(types::PermissionKey::OrgRead)
                        .expect("org.read is grantable")
                },
            ),
            repository: grant.repository.map(contracts::TrimmedString),
            package: grant.package.map(contracts::TrimmedString),
            artifact: grant.artifact.map(contracts::TrimmedString),
            policy: grant.policy,
            token_target: grant.token_target,
            token_id: grant.token_id.and_then(|id| uuid::Uuid::parse_str(&id).ok()).map(Into::into),
        })
        .collect();
    let ts =
        |value: Option<chrono::DateTime<chrono::Utc>>| value.map(contracts::V1WireTimestamp::from);
    contracts::V1ApiToken {
        id: token.id.into(),
        owner_user_id: token.owner_user_id.map(Into::into),
        owner_username: owner_username.map(str::to_owned),
        name: token.name.clone(),
        prefix: token.token_prefix.clone(),
        r#type: match token.r#type {
            db::TokenType::Personal => types::TokenType::Personal,
            db::TokenType::Robot => types::TokenType::Robot,
        },
        grants: wire_grants,
        expires_at: ts(token.expires_at),
        revoked_at: ts(token.revoked_at),
        revoked_by_user_id: token.revoked_by_user_id.map(Into::into),
        revoked_by_token_id: token.revoked_by_token_id.map(Into::into),
        revocation_reason: token.revocation_reason.clone(),
        rotated_at: ts(token.rotated_at),
        rotated_by_user_id: token.rotated_by_user_id.map(Into::into),
        rotated_by_token_id: token.rotated_by_token_id.map(Into::into),
        last_used_at: ts(token.last_used_at),
        created_at: contracts::V1WireTimestamp::from(token.created_at),
    }
}

fn ok_response(
    state: &AppState,
    principal: &Principal,
    org_id: Option<uuid::Uuid>,
    action: &str,
    resource_type: &str,
    resource_id: Option<String>,
    detail: serde_json::Value,
) -> Response {
    audit_success_here(state, principal, org_id, action, resource_type, resource_id, detail);
    data_response(&json!({ "ok": true }), StatusCode::OK)
}

async fn users_create(
    State(state): State<AppState>,
    mut request: axum::http::Request<axum::body::Body>,
) -> Response {
    let principal = principal_of(&request);
    if let Err(response) = require_permission(
        &state,
        &principal,
        types::PermissionKey::UserCreate,
        &types::ResourceRef::system(),
    )
    .await
    {
        return response;
    }
    let body: contracts::V1CreateUserRequest =
        match json_body(&mut request, "invalid user request").await {
            Ok(b) => b,
            Err(response) => return response,
        };
    let input = auth::CreateAdminUserInput {
        username: body.username.as_str().to_owned(),
        email: body.email.as_str().to_owned(),
        display_name: body.display_name.as_ref().map(|d| d.as_str().to_owned()),
        password_mode: match body.password_mode {
            contracts::PasswordMode::None => auth::access_users::PasswordMode::None,
            contracts::PasswordMode::Temporary => auth::access_users::PasswordMode::Temporary,
        },
    };
    match auth::create_admin_user(&state.db, &input).await {
        Ok(created) => {
            audit_success_here(
                &state,
                &principal,
                None,
                "user.create",
                "user",
                Some(created.user.id.to_string()),
                json!({ "username": created.user.username }),
            );
            data_response(
                &json!({ "user": user_dto_json(&created.user), "temporaryPassword": created.temporary_password }),
                StatusCode::CREATED,
            )
        }
        Err(auth::AuthError::Db(ref err)) if hooti_core::is_unique_violation(err) => {
            error_response(StatusCode::CONFLICT, "CONFLICT", "user exists")
        }
        Err(err) => internal(err),
    }
}

async fn users_update(
    State(state): State<AppState>,
    axum::extract::Path(user_id): axum::extract::Path<String>,
    mut request: axum::http::Request<axum::body::Body>,
) -> Response {
    let principal = principal_of(&request);
    if let Err(response) = require_permission(
        &state,
        &principal,
        types::PermissionKey::UserUpdate,
        &types::ResourceRef::system(),
    )
    .await
    {
        return response;
    }
    let user_id = match parse_uuid(&user_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let body: contracts::V1UpdateUserRequest =
        match json_body(&mut request, "invalid user request").await {
            Ok(b) => b,
            Err(response) => return response,
        };
    let display_name = match &body.display_name {
        contracts::Nullish(value) => value.as_ref().map(|v| v.as_str()),
    };
    match auth::update_user_profile(
        &state.db,
        user_id,
        body.username.as_ref().map(|v| v.as_str()),
        Some(display_name),
    )
    .await
    {
        Ok(Some(user)) => {
            audit_success_here(
                &state,
                &principal,
                None,
                "user.update",
                "user",
                Some(user.id.to_string()),
                json!({}),
            );
            data_response(&user_dto_json(&user), StatusCode::OK)
        }
        Ok(None) => error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "user not found"),
        Err(err) => internal(err),
    }
}

async fn users_active(
    State(state): State<AppState>,
    axum::extract::Path(user_id): axum::extract::Path<String>,
    mut request: axum::http::Request<axum::body::Body>,
) -> Response {
    let principal = principal_of(&request);
    if let Err(response) = require_permission(
        &state,
        &principal,
        types::PermissionKey::UserDeactivate,
        &types::ResourceRef::system(),
    )
    .await
    {
        return response;
    }
    let user_id = match parse_uuid(&user_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let body: contracts::V1SetUserActiveRequest =
        match json_body(&mut request, "invalid user request").await {
            Ok(b) => b,
            Err(response) => return response,
        };
    if body.active
        && let Err(response) = require_permission(
            &state,
            &principal,
            types::PermissionKey::PermissionGrant,
            &types::ResourceRef::system(),
        )
        .await
    {
        return response;
    }
    match auth::set_user_active(&state.db, user_id, body.active).await {
        Ok(Some(user)) => {
            let action = if body.active { "user.reactivate" } else { "user.deactivate" };
            audit_success_here(
                &state,
                &principal,
                None,
                action,
                "user",
                Some(user.id.to_string()),
                json!({}),
            );
            data_response(&user_dto_json(&user), StatusCode::OK)
        }
        Ok(None) => error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "user not found"),
        Err(err) => internal(err),
    }
}

async fn users_password(
    State(state): State<AppState>,
    axum::extract::Path(user_id): axum::extract::Path<String>,
    mut request: axum::http::Request<axum::body::Body>,
) -> Response {
    let principal = principal_of(&request);
    if let Err(response) = require_permission(
        &state,
        &principal,
        types::PermissionKey::UserResetPassword,
        &types::ResourceRef::system(),
    )
    .await
    {
        return response;
    }
    let user_id = match parse_uuid(&user_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let body: contracts::V1AdminPasswordRequest =
        match json_body(&mut request, "invalid password request").await {
            Ok(b) => b,
            Err(response) => return response,
        };
    let user = match auth::get_user_by_id(&state.db, user_id).await {
        Ok(Some(user)) => user,
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "user not found"),
        Err(err) => return internal(err),
    };
    if body.mode == contracts::AdminResetMode::Temporary {
        return match auth::set_temporary_password(&state.db, user.id).await {
            Ok(temporary_password) => {
                audit_success_here(
                    &state,
                    &principal,
                    None,
                    "user.password_reset_temporary",
                    "user",
                    Some(user.id.to_string()),
                    json!({}),
                );
                data_response(
                    &json!({ "ok": true, "temporaryPassword": temporary_password }),
                    StatusCode::OK,
                )
            }
            Err(err) => internal(err),
        };
    }
    if !state.env.email.enabled {
        return error_response(StatusCode::CONFLICT, "EMAIL_DISABLED", "email is disabled");
    }
    match crate::routes::auth_password_reset::create_password_reset_email(
        &state,
        user.id,
        &user.email,
    )
    .await
    {
        Ok(job) => {
            if let Err(err) = crate::routes::auth_helpers::enqueue_email(&state, &job).await {
                return internal(err);
            }
            audit_success_here(
                &state,
                &principal,
                None,
                "user.password_reset_email",
                "user",
                Some(user.id.to_string()),
                json!({}),
            );
            data_response(&json!({ "ok": true, "temporaryPassword": null }), StatusCode::OK)
        }
        Err(err) => internal(err),
    }
}

async fn memberships_list(
    State(state): State<AppState>,
    axum::extract::Path(org_id): axum::extract::Path<String>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let org_id = match parse_uuid(&org_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    if let Err(response) = require_permission(
        &state,
        &principal,
        types::PermissionKey::OrgMemberRead,
        &org_ref(org_id),
    )
    .await
    {
        return response;
    }
    let (limit, offset) = match pagination_from(&query_pairs(&request)) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match auth::list_org_members(&state.db, org_id).await {
        Ok(rows) => {
            let total = rows.len();
            let users: Vec<serde_json::Value> = rows
                .into_iter()
                .skip(usize::try_from(offset.max(0)).unwrap_or(0))
                .take(usize::try_from(limit.max(0)).unwrap_or(0))
                .map(|(_, user)| user_dto_json(&user))
                .collect();
            list_response(&users, page_meta(limit, offset, total))
        }
        Err(err) => internal(err),
    }
}

async fn memberships_add(
    State(state): State<AppState>,
    axum::extract::Path(org_id): axum::extract::Path<String>,
    mut request: axum::http::Request<axum::body::Body>,
) -> Response {
    let org_id = match parse_uuid(&org_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    if let Err(response) = require_permission(
        &state,
        &principal,
        types::PermissionKey::OrgMemberManage,
        &org_ref(org_id),
    )
    .await
    {
        return response;
    }
    let body: contracts::V1AddOrgMemberRequest =
        match json_body(&mut request, "invalid member request").await {
            Ok(b) => b,
            Err(response) => return response,
        };
    if let Err(err) = auth::get_user_by_id(&state.db, body.user_id.into()).await {
        return internal(err);
    }
    let user_id: uuid::Uuid = body.user_id.into();
    match auth::get_user_by_id(&state.db, user_id).await {
        Ok(Some(_)) => {}
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "user not found"),
        Err(err) => return internal(err),
    }
    match auth::add_org_member(&state.db, org_id, user_id).await {
        Ok(()) => ok_response(
            &state,
            &principal,
            Some(org_id),
            "org.member.add",
            "org",
            Some(org_id.to_string()),
            json!({ "userId": user_id }),
        ),
        Err(err) => internal(err),
    }
}

async fn memberships_remove(
    State(state): State<AppState>,
    axum::extract::Path((org_id, user_id)): axum::extract::Path<(String, String)>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let org_id = match parse_uuid(&org_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let user_id = match parse_uuid(&user_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    if let Err(response) = require_permission(
        &state,
        &principal,
        types::PermissionKey::OrgMemberManage,
        &org_ref(org_id),
    )
    .await
    {
        return response;
    }
    match auth::remove_org_member(&state.db, org_id, user_id).await {
        Ok(()) => ok_response(
            &state,
            &principal,
            Some(org_id),
            "org.member.remove",
            "org",
            Some(org_id.to_string()),
            json!({ "userId": user_id }),
        ),
        Err(err) => internal(err),
    }
}

async fn groups_list(
    State(state): State<AppState>,
    axum::extract::Path(org_id): axum::extract::Path<String>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let org_id = match parse_uuid(&org_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    if let Err(response) =
        require_permission(&state, &principal, types::PermissionKey::GroupRead, &org_ref(org_id))
            .await
    {
        return response;
    }
    let (limit, offset) = match pagination_from(&query_pairs(&request)) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match auth::list_groups(&state.db, org_id).await {
        Ok(rows) => {
            let total = rows.len();
            let page: Vec<serde_json::Value> = rows
                .iter()
                .skip(usize::try_from(offset.max(0)).unwrap_or(0))
                .take(usize::try_from(limit.max(0)).unwrap_or(0))
                .map(group_dto_json)
                .collect();
            list_response(&page, page_meta(limit, offset, total))
        }
        Err(err) => internal(err),
    }
}

async fn groups_create(
    State(state): State<AppState>,
    axum::extract::Path(org_id): axum::extract::Path<String>,
    mut request: axum::http::Request<axum::body::Body>,
) -> Response {
    let org_id = match parse_uuid(&org_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    if let Err(response) =
        require_permission(&state, &principal, types::PermissionKey::GroupCreate, &org_ref(org_id))
            .await
    {
        return response;
    }
    let body: contracts::V1CreateGroupRequest =
        match json_body(&mut request, "invalid group request").await {
            Ok(b) => b,
            Err(response) => return response,
        };
    let input = auth::access_groups::CreateGroupInput {
        org_id,
        slug: body.slug.as_str().to_owned(),
        display_name: body.display_name.as_str().to_owned(),
        description: match &body.description {
            contracts::Nullish(value) => value.as_ref().map(|v| v.as_str()).map(str::to_owned),
        },
    };
    match auth::create_group(&state.db, &input).await {
        Ok(group) => {
            audit_success_here(
                &state,
                &principal,
                Some(org_id),
                "group.create",
                "group",
                Some(group.id.to_string()),
                json!({}),
            );
            data_response(&group_dto_json(&group), StatusCode::CREATED)
        }
        Err(err) => internal(err),
    }
}

async fn groups_update(
    State(state): State<AppState>,
    axum::extract::Path((org_id, group_id)): axum::extract::Path<(String, String)>,
    mut request: axum::http::Request<axum::body::Body>,
) -> Response {
    let org_id = match parse_uuid(&org_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let group_id = match parse_uuid(&group_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    if let Err(response) =
        require_permission(&state, &principal, types::PermissionKey::GroupUpdate, &org_ref(org_id))
            .await
    {
        return response;
    }
    let body: contracts::V1UpdateGroupRequest =
        match json_body(&mut request, "invalid group request").await {
            Ok(b) => b,
            Err(response) => return response,
        };
    let description = match &body.description {
        contracts::Nullish(value) => value.as_ref().map(|v| v.as_str()),
    };
    match auth::update_group(
        &state.db,
        org_id,
        group_id,
        body.slug.as_ref().map(|v| v.as_str()),
        body.display_name.as_ref().map(|v| v.as_str()),
        Some(description),
    )
    .await
    {
        Ok(Some(group)) => {
            audit_success_here(
                &state,
                &principal,
                Some(org_id),
                "group.update",
                "group",
                Some(group.id.to_string()),
                json!({}),
            );
            data_response(&group_dto_json(&group), StatusCode::OK)
        }
        Ok(None) => error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "group not found"),
        Err(err) => internal(err),
    }
}

async fn groups_delete(
    State(state): State<AppState>,
    axum::extract::Path((org_id, group_id)): axum::extract::Path<(String, String)>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let org_id = match parse_uuid(&org_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let group_id = match parse_uuid(&group_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    if let Err(response) =
        require_permission(&state, &principal, types::PermissionKey::GroupDelete, &org_ref(org_id))
            .await
    {
        return response;
    }
    match auth::delete_group(&state.db, org_id, group_id).await {
        Ok(true) => ok_response(
            &state,
            &principal,
            Some(org_id),
            "group.delete",
            "group",
            Some(group_id.to_string()),
            json!({}),
        ),
        Ok(false) => error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "group not found"),
        Err(err) => internal(err),
    }
}

async fn group_members_list(
    State(state): State<AppState>,
    axum::extract::Path((org_id, group_id)): axum::extract::Path<(String, String)>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let org_id = match parse_uuid(&org_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let group_id = match parse_uuid(&group_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    if let Err(response) =
        require_permission(&state, &principal, types::PermissionKey::GroupRead, &org_ref(org_id))
            .await
    {
        return response;
    }
    let (limit, offset) = match pagination_from(&query_pairs(&request)) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match auth::get_group_in_org(&state.db, org_id, group_id).await {
        Ok(Some(_)) => {}
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "group not found"),
        Err(err) => return internal(err),
    }
    match auth::list_group_members(&state.db, org_id, group_id).await {
        Ok(rows) => {
            let total = rows.len();
            let users: Vec<serde_json::Value> = rows
                .into_iter()
                .skip(usize::try_from(offset.max(0)).unwrap_or(0))
                .take(usize::try_from(limit.max(0)).unwrap_or(0))
                .map(|(_, user)| user_dto_json(&user))
                .collect();
            list_response(&users, page_meta(limit, offset, total))
        }
        Err(err) => internal(err),
    }
}

async fn group_members_add(
    State(state): State<AppState>,
    axum::extract::Path((org_id, group_id)): axum::extract::Path<(String, String)>,
    mut request: axum::http::Request<axum::body::Body>,
) -> Response {
    let org_id = match parse_uuid(&org_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let group_id = match parse_uuid(&group_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    if let Err(response) = require_permission(
        &state,
        &principal,
        types::PermissionKey::GroupMemberManage,
        &org_ref(org_id),
    )
    .await
    {
        return response;
    }
    let body: contracts::V1AddGroupMemberRequest =
        match json_body(&mut request, "invalid group member request").await {
            Ok(b) => b,
            Err(response) => return response,
        };
    let user_id: uuid::Uuid = body.user_id.into();
    match auth::add_group_member(&state.db, org_id, group_id, user_id, &principal).await {
        Ok(Ok(())) => ok_response(
            &state,
            &principal,
            Some(org_id),
            "group.member.add",
            "group",
            Some(group_id.to_string()),
            json!({ "userId": user_id }),
        ),
        Ok(Err(auth::AddGroupMemberError::GroupNotFound)) => {
            error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "group not found")
        }
        Ok(Err(auth::AddGroupMemberError::UserNotMember)) => error_response(
            StatusCode::CONFLICT,
            "USER_NOT_MEMBER",
            "user is not a member of this organization",
        ),
        Ok(Err(auth::AddGroupMemberError::GrantEscalation(detail))) => {
            error_response(StatusCode::FORBIDDEN, "FORBIDDEN", &detail)
        }
        Err(err) => internal(err),
    }
}

async fn group_members_remove(
    State(state): State<AppState>,
    axum::extract::Path((org_id, group_id, user_id)): axum::extract::Path<(String, String, String)>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let org_id = match parse_uuid(&org_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let group_id = match parse_uuid(&group_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let user_id = match parse_uuid(&user_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    if let Err(response) = require_permission(
        &state,
        &principal,
        types::PermissionKey::GroupMemberManage,
        &org_ref(org_id),
    )
    .await
    {
        return response;
    }
    match auth::get_group_in_org(&state.db, org_id, group_id).await {
        Ok(Some(_)) => {}
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "group not found"),
        Err(err) => return internal(err),
    }
    match auth::remove_group_member(&state.db, org_id, group_id, user_id).await {
        Ok(()) => ok_response(
            &state,
            &principal,
            Some(org_id),
            "group.member.remove",
            "group",
            Some(group_id.to_string()),
            json!({ "userId": user_id }),
        ),
        Err(err) => internal(err),
    }
}

async fn group_permissions_list(
    State(state): State<AppState>,
    axum::extract::Path((org_id, group_id)): axum::extract::Path<(String, String)>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let org_id = match parse_uuid(&org_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let group_id = match parse_uuid(&group_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    if let Err(response) = require_permission(
        &state,
        &principal,
        types::PermissionKey::PermissionRead,
        &org_ref(org_id),
    )
    .await
    {
        return response;
    }
    let (limit, offset) = match pagination_from(&query_pairs(&request)) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match auth::get_group_in_org(&state.db, org_id, group_id).await {
        Ok(Some(_)) => {}
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "group not found"),
        Err(err) => return internal(err),
    }
    match auth::grants_for_group(&state.db, org_id, group_id).await {
        Ok(grants) => {
            let total = grants.len();
            let page: Vec<serde_json::Value> = grants
                .iter()
                .skip(usize::try_from(offset.max(0)).unwrap_or(0))
                .take(usize::try_from(limit.max(0)).unwrap_or(0))
                .map(grant_dto_json)
                .collect();
            list_response(&page, page_meta(limit, offset, total))
        }
        Err(err) => internal(err),
    }
}

async fn group_permissions_replace(
    State(state): State<AppState>,
    axum::extract::Path((org_id, group_id)): axum::extract::Path<(String, String)>,
    mut request: axum::http::Request<axum::body::Body>,
) -> Response {
    let org_id = match parse_uuid(&org_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let group_id = match parse_uuid(&group_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    if let Err(response) = require_permission(
        &state,
        &principal,
        types::PermissionKey::GroupPermissionManage,
        &org_ref(org_id),
    )
    .await
    {
        return response;
    }
    let body: contracts::V1ReplaceGroupPermissionsRequest =
        match json_body(&mut request, "invalid permission request").await {
            Ok(b) => b,
            Err(response) => return response,
        };
    let granted_by = require_user(&principal).ok();
    let grants: Vec<types::TokenGrant> = body
        .grants
        .0
        .iter()
        .map(|grant| types::TokenGrant {
            permission: grant.permission.to_key(),
            repository: grant.repository.as_ref().map(|v| v.as_str().to_owned()),
            package: grant.package.as_ref().map(|v| v.as_str().to_owned()),
            artifact: grant.artifact.as_ref().map(|v| v.as_str().to_owned()),
            policy: grant.policy,
            token_target: grant.token_target,
            token_id: grant.token_id.map(|id| id.to_string()),
        })
        .collect();
    match auth::replace_group_grants(&state.db, org_id, group_id, &principal, &grants, granted_by)
        .await
    {
        Ok(Ok(())) => ok_response(
            &state,
            &principal,
            Some(org_id),
            "group.permission.replace",
            "group",
            Some(group_id.to_string()),
            json!({}),
        ),
        Ok(Err(auth::access_permissions::ReplaceGroupGrantsError::GroupNotFound)) => {
            error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "group not found")
        }
        Ok(Err(auth::access_permissions::ReplaceGroupGrantsError::InvalidGrant(detail))) => {
            error_response(StatusCode::FORBIDDEN, "FORBIDDEN", &detail)
        }
        Err(err) => internal(err),
    }
}

async fn tokens_list(
    State(state): State<AppState>,
    axum::extract::Path(org_id): axum::extract::Path<String>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let org_id = match parse_uuid(&org_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    let (limit, offset) = match pagination_from(&query_pairs(&request)) {
        Ok(value) => value,
        Err(response) => return response,
    };
    match auth::visible_tokens_for_principal(&state.db, &principal, org_id).await {
        Ok(auth::TokenManagementResult::Ok(rows)) => {
            let total = rows.len();
            let page: Vec<contracts::V1ApiToken> = rows
                .iter()
                .skip(usize::try_from(offset.max(0)).unwrap_or(0))
                .take(usize::try_from(limit.max(0)).unwrap_or(0))
                .map(|row| token_dto(&row.token, row.owner_username.as_deref(), row.grants.clone()))
                .collect();
            list_response(&page, page_meta(limit, offset, total))
        }
        Ok(auth::TokenManagementResult::Denied(decision)) => denied_response(&decision),
        Err(err) => internal(err),
    }
}

async fn tokens_create(
    State(state): State<AppState>,
    axum::extract::Path(org_id): axum::extract::Path<String>,
    mut request: axum::http::Request<axum::body::Body>,
) -> Response {
    let org_id = match parse_uuid(&org_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    let user_id = match require_user(&principal) {
        Ok(user) => user,
        Err(response) => return response,
    };
    let decision = match auth::authorize_token_creation(&state.db, &principal, org_id).await {
        Ok(decision) => decision,
        Err(err) => return internal(err),
    };
    if !decision.allowed {
        return denied_response(&decision);
    }
    let body: contracts::V1CreateTokenRequest =
        match json_body(&mut request, "invalid token request").await {
            Ok(b) => b,
            Err(response) => return response,
        };
    let expires_at = match &body.expires_at {
        contracts::Nullish(Some(ts)) => Some(chrono::DateTime::<chrono::Utc>::from(*ts)),
        contracts::Nullish(None) => {
            Some(chrono::Utc::now() + chrono::Duration::milliseconds(auth::DEFAULT_TOKEN_TTL_MS))
        }
    };
    let grants: Vec<types::TokenGrant> = body
        .grants
        .0
        .iter()
        .map(|grant| types::TokenGrant {
            permission: grant.permission.to_key(),
            repository: grant.repository.as_ref().map(|v| v.as_str().to_owned()),
            package: grant.package.as_ref().map(|v| v.as_str().to_owned()),
            artifact: grant.artifact.as_ref().map(|v| v.as_str().to_owned()),
            policy: grant.policy,
            token_target: grant.token_target,
            token_id: grant.token_id.map(|id| id.to_string()),
        })
        .collect();
    let grant_check =
        match auth::validate_created_token_grant(&state.db, &principal, org_id, &grants).await {
            Ok(check) => check,
            Err(err) => return internal(err),
        };
    let grants = match grant_check {
        auth::TokenManagementResult::Ok(()) => grants,
        auth::TokenManagementResult::Denied(decision) => return denied_response(&decision),
    };
    let input = auth::CreateTokenInput {
        org_id,
        owner_user_id: Some(user_id),
        name: body.name.as_str().to_owned(),
        token_type: Some(body.r#type),
        grants,
        expires_at,
    };
    match auth::create_api_token(&state.db, &input).await {
        Ok((token, secret)) => {
            let username = match &*principal {
                Principal::User { username, .. } => Some(username.as_str()),
                _ => None,
            };
            let wire_token = token_dto(&token, username, input.grants);
            audit_success_here(
                &state,
                &principal,
                Some(org_id),
                "token.create",
                "token",
                Some(token.id.to_string()),
                json!({ "name": token.name, "type": token.r#type }),
            );
            data_response(&json!({ "token": wire_token, "secret": secret }), StatusCode::CREATED)
        }
        Err(err) => internal(err),
    }
}

async fn tokens_get(
    State(state): State<AppState>,
    axum::extract::Path(token_id): axum::extract::Path<String>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let token_id = match parse_uuid(&token_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    let row = match auth::get_api_token_with_owner(&state.db, token_id).await {
        Ok(Some(row)) => row,
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "token not found"),
        Err(err) => return internal(err),
    };
    match auth::token_resource_decision(&state.db, &principal, &row.token, types::Action::Read)
        .await
    {
        Ok(decision) if decision.allowed => data_response(
            &token_dto(&row.token, row.owner_username.as_deref(), row.grants),
            StatusCode::OK,
        ),
        Ok(decision) => denied_response(&decision),
        Err(err) => internal(err),
    }
}

async fn tokens_rotate(
    State(state): State<AppState>,
    axum::extract::Path(token_id): axum::extract::Path<String>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let token_id = match parse_uuid(&token_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    let token = match auth::get_api_token_by_id(&state.db, token_id).await {
        Ok(Some(token)) => token,
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "token not found"),
        Err(err) => return internal(err),
    };
    match auth::token_resource_decision(&state.db, &principal, &token, types::Action::Write).await {
        Ok(decision) if !decision.allowed => return denied_response(&decision),
        Ok(_) => {}
        Err(err) => return internal(err),
    }
    let actor = auth::principal_actor(&principal);
    match auth::rotate_token(
        &state.db,
        token.id,
        auth::TokenActor { user_id: actor.user_id, token_id: actor.token_id },
    )
    .await
    {
        Ok(Some((rotated, secret))) => {
            audit_success_here(
                &state,
                &principal,
                Some(rotated.org_id),
                "token.rotate",
                "token",
                Some(rotated.id.to_string()),
                json!({}),
            );
            match auth::get_token_grants(&state.db, rotated.id).await {
                Ok(grants) => data_response(
                    &json!({ "token": token_dto(&rotated, None, grants), "secret": secret }),
                    StatusCode::OK,
                ),
                Err(err) => internal(err),
            }
        }
        Ok(None) => error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "token not found"),
        Err(err) => internal(err),
    }
}

async fn tokens_revoke(
    State(state): State<AppState>,
    axum::extract::Path((org_id, token_id)): axum::extract::Path<(String, String)>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let org_id = match parse_uuid(&org_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let token_id = match parse_uuid(&token_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    let token = match auth::get_api_token_by_id(&state.db, token_id).await {
        Ok(Some(token)) if token.org_id == org_id => token,
        Ok(Some(_)) | Ok(None) => {
            return error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "token not found");
        }
        Err(err) => return internal(err),
    };
    match auth::token_resource_decision(&state.db, &principal, &token, types::Action::Delete).await
    {
        Ok(decision) if !decision.allowed => return denied_response(&decision),
        Ok(_) => {}
        Err(err) => return internal(err),
    }
    let actor = auth::principal_actor(&principal);
    match auth::revoke_token(
        &state.db,
        token.id,
        auth::TokenActor { user_id: actor.user_id, token_id: actor.token_id },
        Some("revoked via api v1"),
    )
    .await
    {
        Ok(()) => ok_response(
            &state,
            &principal,
            Some(token.org_id),
            "token.revoke",
            "token",
            Some(token.id.to_string()),
            json!({}),
        ),
        Err(err) => internal(err),
    }
}

/// `authorizePolicy` (api-v1-access.ts): authorize an Action on a policy resource.
async fn require_policy(
    state: &AppState,
    principal: &Principal,
    org_id: uuid::Uuid,
    policy: types::PolicyName,
    action: types::Action,
) -> Result<(), Response> {
    let resource = types::ResourceRef {
        r#type: types::ResourceType::Policy,
        org_id: Some(org_id.to_string()),
        policy: Some(policy),
        ..types::ResourceRef::system()
    };
    require_action(state, principal, action, &resource).await
}

async fn scan_policies_upsert(
    State(state): State<AppState>,
    axum::extract::Path(org_id): axum::extract::Path<String>,
    mut request: axum::http::Request<axum::body::Body>,
) -> Response {
    let org_id = match parse_uuid(&org_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    if let Err(response) =
        require_policy(&state, &principal, org_id, types::PolicyName::Scan, types::Action::Admin)
            .await
    {
        return response;
    }
    let body: contracts::V1ScanPolicyRequest =
        match json_body(&mut request, "invalid scan policy request").await {
            Ok(b) => b,
            Err(response) => return response,
        };
    let repository_pattern = match &body.repository_pattern {
        Some(pattern) => pattern.as_str().to_owned(),
        None => "*".to_owned(),
    };
    if !scan_core::is_valid_repository_pattern(&repository_pattern) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "repository pattern must use repository-name characters plus '*' wildcards, or '*' for all repositories",
        );
    }
    match bridge::upsert_scan_policy(
        &state.db,
        org_id,
        &repository_pattern,
        bridge::db_policy_mode(body.mode),
        body.block_on_severity.0.map(bridge::db_severity),
    )
    .await
    {
        Ok(row) => {
            audit_success_here(
                &state,
                &principal,
                Some(org_id),
                "scan_policy.create",
                "scan_policy",
                Some(row.id.to_string()),
                json!({ "repositoryPattern": repository_pattern, "mode": body.mode }),
            );
            data_response(
                &json!({
                    "id": row.id, "orgId": row.org_id, "repositoryPattern": row.repository_pattern,
                    "mode": row.mode, "blockOnSeverity": row.block_on_severity,
                    "blockOnMalware": row.block_on_malware, "denyLicenses": row.deny_licenses,
                    "maxCvss": row.max_cvss,
                    "createdAt": row.created_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                    "updatedAt": row.updated_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                }),
                StatusCode::CREATED,
            )
        }
        Err(err) => internal(err),
    }
}

async fn quota_get(
    State(state): State<AppState>,
    axum::extract::Path(org_id): axum::extract::Path<String>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let org_id = match parse_uuid(&org_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    if let Err(response) =
        require_policy(&state, &principal, org_id, types::PolicyName::Quota, types::Action::Read)
            .await
    {
        return response;
    }
    match bridge::get_org_quota(&state.db, org_id).await {
        Ok(quota) => data_response(&quota, StatusCode::OK),
        Err(err) => internal(err),
    }
}

async fn quota_set(
    State(state): State<AppState>,
    axum::extract::Path(org_id): axum::extract::Path<String>,
    mut request: axum::http::Request<axum::body::Body>,
) -> Response {
    let org_id = match parse_uuid(&org_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    if let Err(response) =
        require_policy(&state, &principal, org_id, types::PolicyName::Quota, types::Action::Admin)
            .await
    {
        return response;
    }
    let body: contracts::V1QuotaRequest =
        match json_body(&mut request, "invalid quota request").await {
            Ok(b) => b,
            Err(response) => return response,
        };
    let to_i64 = |value: &contracts::Nullish<contracts::SafeJsonInteger>| {
        value.0.and_then(|v| i64::try_from(v.0).ok())
    };
    match bridge::set_org_quota(
        &state.db,
        org_id,
        to_i64(&body.max_storage_bytes),
        to_i64(&body.max_artifacts),
    )
    .await
    {
        Ok(()) => {
            ok_response(&state, &principal, Some(org_id), "quota.set", "quota", None, json!({}))
        }
        Err(err) => internal(err),
    }
}

/// `requireRepository` (api-v1-access.ts): 404 + authorize in one step.
async fn require_repository(
    state: &AppState,
    principal: &Principal,
    repo_id: uuid::Uuid,
    action: types::Action,
) -> Result<db::RepositoryRow, Response> {
    let Some(repo) = bridge::get_repository_by_id(&state.db, repo_id).await.map_err(internal)?
    else {
        return Err(error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "repository not found"));
    };
    let resource = types::ResourceRef {
        r#type: types::ResourceType::Repository,
        org_id: Some(repo.org_id.to_string()),
        repository_id: Some(repo.id.to_string()),
        repository_name: Some(repo.name.clone()),
        visibility: Some(bridge::wire_visibility(repo.visibility)),
        ..types::ResourceRef::system()
    };
    require_action(state, principal, action, &resource).await?;
    Ok(repo)
}

async fn repo_detail(
    State(state): State<AppState>,
    axum::extract::Path(repo_id): axum::extract::Path<String>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let repo_id = match parse_uuid(&repo_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    let repo = match require_repository(&state, &principal, repo_id, types::Action::Read).await {
        Ok(repo) => repo,
        Err(response) => return response,
    };
    match bridge::count_repository_packages(&state.db, repo.id).await {
        Ok(count) => match repository_dto(&repo) {
            Ok(dto) => {
                data_response(&json!({ "repository": dto, "packageCount": count }), StatusCode::OK)
            }
            Err(response) => response,
        },
        Err(err) => internal(err),
    }
}

async fn repo_packages(
    State(state): State<AppState>,
    axum::extract::Path(repo_id): axum::extract::Path<String>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let repo_id = match parse_uuid(&repo_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    let (limit, offset) = match pagination_from(&query_pairs(&request)) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let repo = match require_repository(&state, &principal, repo_id, types::Action::Read).await {
        Ok(repo) => repo,
        Err(response) => return response,
    };
    let total = match bridge::count_repository_packages(&state.db, repo.id).await {
        Ok(total) => total,
        Err(err) => return internal(err),
    };
    match bridge::list_repository_package_summaries(&state.db, repo.id, limit, offset).await {
        Ok(rows) => {
            let dtos: Vec<contracts::V1PackageSummary> = rows
                .into_iter()
                .map(|row| contracts::V1PackageSummary {
                    id: row.id.into(),
                    name: row.name,
                    latest_version: row.latest_version,
                })
                .collect();
            list_response(&dtos, page_meta(limit, offset, usize::try_from(total).unwrap_or(0)))
        }
        Err(err) => internal(err),
    }
}

// DTO closures return pre-rendered Response errors by design (see top of file).
#[allow(clippy::result_large_err)]
async fn repo_artifacts(
    State(state): State<AppState>,
    axum::extract::Path(repo_id): axum::extract::Path<String>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let repo_id = match parse_uuid(&repo_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    let (limit, offset) = match pagination_from(&query_pairs(&request)) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let repo = match require_repository(&state, &principal, repo_id, types::Action::Read).await {
        Ok(repo) => repo,
        Err(response) => return response,
    };
    let total = match bridge::count_repository_artifacts(&state.db, repo.id).await {
        Ok(total) => total,
        Err(err) => return internal(err),
    };
    match bridge::list_repository_artifact_summaries(&state.db, repo.id, limit, offset).await {
        Ok(rows) => {
            let dtos_result: Result<Vec<serde_json::Value>, Response> = rows
                .iter()
                .map(|row| {
                    Ok(json!({
                        "id": row.id,
                        "digest": contracts::V1Digest::try_from(row.digest.clone()).map_err(internal)?,
                        "name": row.name, "version": row.version,
                        "state": bridge::wire_artifact_state(row.state),
                        "policyDecision": row.policy_decision.as_ref().and_then(|v| contracts::V1JsonObject::try_from(v.clone()).ok()),
                        "createdAt": row.created_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                    }))
                })
                .collect::<Result<Vec<_>, Response>>();
            let dtos: Vec<serde_json::Value> = match dtos_result {
                Ok(dtos) => dtos,
                Err(response) => return response,
            };
            list_response(&dtos, page_meta(limit, offset, usize::try_from(total).unwrap_or(0)))
        }
        Err(err) => internal(err),
    }
}

#[allow(clippy::result_large_err)]
async fn repo_assets(
    State(state): State<AppState>,
    axum::extract::Path(repo_id): axum::extract::Path<String>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let repo_id = match parse_uuid(&repo_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    let query: contracts::V1AssetListQuery =
        match validate_query(&query_pairs(&request), "invalid asset query") {
            Ok(query) => query,
            Err(response) => return response,
        };
    let repo = match require_repository(&state, &principal, repo_id, types::Action::Read).await {
        Ok(repo) => repo,
        Err(response) => return response,
    };
    let (limit, offset) =
        (i64::try_from(query.limit).unwrap_or(100), i64::try_from(query.offset).unwrap_or(0));
    match bridge::list_registry_assets_for_repository(
        &state.db,
        repo.id,
        query.package_id.map(Into::into),
        query.digest.as_ref().map(|d| d.as_str()),
        limit,
        offset,
    )
    .await
    {
        Ok((assets, total)) => {
            let dtos_result: Result<Vec<serde_json::Value>, Response> = assets
                .iter()
                .map(|asset| {
                    Ok(json!({
                        "id": asset.id, "orgId": asset.org_id, "repositoryId": asset.repository_id,
                        "packageId": asset.package_id, "packageVersionId": asset.package_version_id,
                        "blobRefId": asset.blob_ref_id,
                        "digest": contracts::V1Digest::try_from(asset.digest.clone()).map_err(internal)?,
                        "role": asset.role, "scope": asset.scope, "path": asset.path,
                        "mediaType": asset.media_type, "sizeBytes": asset.size_bytes,
                        "metadata": asset.metadata,
                        "createdAt": asset.created_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                        "updatedAt": asset.updated_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                    }))
                })
                .collect::<Result<Vec<_>, Response>>();
            let dtos: Vec<serde_json::Value> = match dtos_result {
                Ok(dtos) => dtos,
                Err(response) => return response,
            };
            list_response(&dtos, page_meta(limit, offset, usize::try_from(total).unwrap_or(0)))
        }
        Err(err) => internal(err),
    }
}

async fn repo_upstreams_add(
    State(state): State<AppState>,
    axum::extract::Path(repo_id): axum::extract::Path<String>,
    mut request: axum::http::Request<axum::body::Body>,
) -> Response {
    let repo_id = match parse_uuid(&repo_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    let repo = match require_repository(&state, &principal, repo_id, types::Action::Admin).await {
        Ok(repo) => repo,
        Err(response) => return response,
    };
    if repo.kind != db::RepoKind::Proxy {
        return error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "upstreams can only be added to proxy repositories",
        );
    }
    let body: contracts::V1AddUpstreamRequest =
        match json_body(&mut request, "invalid upstream request").await {
            Ok(b) => b,
            Err(response) => return response,
        };
    let priority = i32::try_from(body.priority.map_or(0, |p| p.0)).unwrap_or(0);
    if let Err(err) = hooti_core::net::assert_public_http_url(
        body.url.as_str(),
        hooti_core::net::PublicUrlOptions {
            enforce_public_network: !state.env.registry.allow_private_upstreams,
        },
    ) {
        return error_response(StatusCode::BAD_REQUEST, "BAD_REQUEST", &err.to_string());
    }
    match bridge::add_upstream(&state.db, repo.id, body.url.as_str(), priority).await {
        Ok(()) => {
            audit_success_here(
                &state,
                &principal,
                Some(repo.org_id),
                "repository.upstream.add",
                "repository",
                Some(repo.id.to_string()),
                json!({ "url": hooti_core::net::redact_url_credentials(body.url.as_str()), "priority": priority }),
            );
            data_response(&json!({ "ok": true }), StatusCode::CREATED)
        }
        Err(err) => internal(err),
    }
}

async fn repo_members_add(
    State(state): State<AppState>,
    axum::extract::Path(repo_id): axum::extract::Path<String>,
    mut request: axum::http::Request<axum::body::Body>,
) -> Response {
    let repo_id = match parse_uuid(&repo_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    let repo = match require_repository(&state, &principal, repo_id, types::Action::Admin).await {
        Ok(repo) => repo,
        Err(response) => return response,
    };
    if repo.kind != db::RepoKind::Virtual {
        return error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "members can only be added to virtual repositories",
        );
    }
    let body: contracts::V1AddVirtualMemberRequest =
        match json_body(&mut request, "invalid member request").await {
            Ok(b) => b,
            Err(response) => return response,
        };
    let member_repo_id: uuid::Uuid = body.member_repo_id.into();
    // Read-authorize the candidate BEFORE attribute validation so the endpoint
    // cannot act as an existence/module/kind oracle (missing == unreadable, 404).
    let member = match bridge::get_repository_by_id(&state.db, member_repo_id).await {
        Ok(Some(member)) => member,
        Ok(None) => {
            return error_response(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "member repository not found",
            );
        }
        Err(err) => return internal(err),
    };
    let member_resource = types::ResourceRef {
        r#type: types::ResourceType::Repository,
        org_id: Some(member.org_id.to_string()),
        repository_id: Some(member.id.to_string()),
        repository_name: Some(member.name.clone()),
        visibility: Some(bridge::wire_visibility(member.visibility)),
        ..types::ResourceRef::system()
    };
    if let Err(_response) =
        require_action(&state, &principal, types::Action::Read, &member_resource).await
    {
        return error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "member repository not found");
    }
    if let Some(message) = invalid_virtual_member(&repo, &member) {
        return error_response(StatusCode::BAD_REQUEST, "BAD_REQUEST", message);
    }
    let position = i32::try_from(body.position.map_or(0, |p| p.0)).unwrap_or(0);
    match bridge::add_virtual_member(
        &state.db,
        repo.id,
        member_repo_id,
        position,
        state.env.registry.max_virtual_members,
    )
    .await
    {
        Ok(()) => {
            audit_success_here(
                &state,
                &principal,
                Some(repo.org_id),
                "repository.member.add",
                "repository",
                Some(repo.id.to_string()),
                json!({ "memberRepoId": member_repo_id, "position": position }),
            );
            data_response(&json!({ "ok": true }), StatusCode::CREATED)
        }
        Err(bridge::VirtualMemberError::LimitExceeded) => error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "virtual repository member limit exceeded",
        ),
        Err(bridge::VirtualMemberError::OrgMismatch) => error_response(
            StatusCode::BAD_REQUEST,
            "BAD_REQUEST",
            "virtual repository member must belong to the same organization and module",
        ),
        Err(bridge::VirtualMemberError::Db(err)) => internal(err),
    }
}

fn invalid_virtual_member(
    virtual_repo: &db::RepositoryRow,
    member: &db::RepositoryRow,
) -> Option<&'static str> {
    if member.id == virtual_repo.id {
        Some("virtual repositories cannot include themselves")
    } else if member.org_id != virtual_repo.org_id {
        Some("virtual repository members must belong to the same organization")
    } else if member.module_id != virtual_repo.module_id {
        Some("virtual repository members must use the same registry module")
    } else if member.kind != db::RepoKind::Hosted {
        Some("virtual repository members must be hosted repositories")
    } else {
        None
    }
}

async fn repo_retention_apply(
    State(state): State<AppState>,
    axum::extract::Path(repo_id): axum::extract::Path<String>,
    mut request: axum::http::Request<axum::body::Body>,
) -> Response {
    let repo_id = match parse_uuid(&repo_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    let repo = match require_repository(&state, &principal, repo_id, types::Action::Read).await {
        Ok(repo) => repo,
        Err(response) => return response,
    };
    let policy_resource = types::ResourceRef {
        r#type: types::ResourceType::Policy,
        org_id: Some(repo.org_id.to_string()),
        repository_id: Some(repo.id.to_string()),
        repository_name: Some(repo.name.clone()),
        policy: Some(types::PolicyName::Retention),
        visibility: Some(bridge::wire_visibility(repo.visibility)),
        ..types::ResourceRef::system()
    };
    if let Err(response) =
        require_action(&state, &principal, types::Action::Admin, &policy_resource).await
    {
        return response;
    }
    let body: contracts::V1RetentionRequest =
        match json_body(&mut request, "invalid retention request").await {
            Ok(b) => b,
            Err(response) => return response,
        };
    let keep_last_n = i64::try_from(body.keep_last_n.0).unwrap_or(10);
    let digests_fn = |_metadata: &serde_json::Value| Vec::<String>::new();
    let grace = i64::try_from(state.env.workers.blob_gc_grace_seconds).unwrap_or(3_600);
    match registry_platform::apply_retention(
        &state.db,
        state.storage.as_ref(),
        repo.id,
        keep_last_n,
        &digests_fn,
        grace,
    )
    .await
    {
        Ok(pruned) => {
            audit_success_here(
                &state,
                &principal,
                Some(repo.org_id),
                "retention.apply",
                "repository",
                Some(repo.id.to_string()),
                json!({ "keepLastN": keep_last_n, "pruned": pruned }),
            );
            data_response(&json!({ "pruned": pruned }), StatusCode::OK)
        }
        Err(err) => internal(err),
    }
}

async fn package_versions(
    State(state): State<AppState>,
    axum::extract::Path(package_id): axum::extract::Path<String>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let package_id = match parse_uuid(&package_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    let (limit, offset) = match pagination_from(&query_pairs(&request)) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let row = match bridge::get_package_with_repository(&state.db, package_id).await {
        Ok(Some(row)) => row,
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "package not found"),
        Err(err) => return internal(err),
    };
    let resource = types::ResourceRef {
        r#type: types::ResourceType::Package,
        org_id: Some(row.repo.org_id.to_string()),
        repository_id: Some(row.repo.id.to_string()),
        repository_name: Some(row.repo.name.clone()),
        package_name: Some(row.pkg_name.clone()),
        visibility: Some(bridge::wire_visibility(row.repo.visibility)),
        ..types::ResourceRef::system()
    };
    if let Err(response) = require_action(&state, &principal, types::Action::Read, &resource).await
    {
        return response;
    }
    let total = match bridge::count_live_package_versions(&state.db, row.pkg_id).await {
        Ok(total) => total,
        Err(err) => return internal(err),
    };
    match bridge::list_live_package_version_summaries(&state.db, row.pkg_id, limit, offset).await {
        Ok(rows) => {
            let versions: Vec<serde_json::Value> = rows
                .iter()
                .map(|version| json!({
                    "version": version.version, "sizeBytes": version.size_bytes,
                    "createdAt": version.created_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                }))
                .collect();
            let body = json!({
                "data": { "package": { "id": row.pkg_id, "name": row.pkg_name }, "versions": versions },
                "pagination": page_meta(limit, offset, usize::try_from(total).unwrap_or(0)),
            });
            (StatusCode::OK, axum::Json(body)).into_response()
        }
        Err(err) => internal(err),
    }
}

#[allow(clippy::result_large_err)]
async fn package_version_detail(
    State(state): State<AppState>,
    axum::extract::Path((package_id, version)): axum::extract::Path<(String, String)>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let package_id = match parse_uuid(&package_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    let row = match bridge::get_package_with_repository(&state.db, package_id).await {
        Ok(Some(row)) => row,
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "package not found"),
        Err(err) => return internal(err),
    };
    let resource = types::ResourceRef {
        r#type: types::ResourceType::Package,
        org_id: Some(row.repo.org_id.to_string()),
        repository_id: Some(row.repo.id.to_string()),
        repository_name: Some(row.repo.name.clone()),
        package_name: Some(row.pkg_name.clone()),
        visibility: Some(bridge::wire_visibility(row.repo.visibility)),
        ..types::ResourceRef::system()
    };
    if let Err(response) = require_action(&state, &principal, types::Action::Read, &resource).await
    {
        return response;
    }
    let live = match registry_platform::find_live_version(&state.db, row.pkg_id, &version).await {
        Ok(Some(live)) => live,
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "version not found"),
        Err(err) => return internal(err),
    };
    let assets = match bridge::list_registry_assets_for_repository(
        &state.db,
        row.repo.id,
        Some(row.pkg_id),
        None,
        10_000,
        0,
    )
    .await
    {
        Ok((assets, _)) => assets,
        Err(err) => return internal(err),
    };
    let asset_dtos_result: Result<Vec<serde_json::Value>, Response> = assets
        .iter()
        .map(|asset| {
            Ok(json!({
                "id": asset.id, "orgId": asset.org_id, "repositoryId": asset.repository_id,
                "packageId": asset.package_id, "packageVersionId": asset.package_version_id,
                "blobRefId": asset.blob_ref_id,
                "digest": contracts::V1Digest::try_from(asset.digest.clone()).map_err(internal)?,
                "role": asset.role, "scope": asset.scope, "path": asset.path,
                "mediaType": asset.media_type, "sizeBytes": asset.size_bytes,
                "metadata": asset.metadata,
                "createdAt": asset.created_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                "updatedAt": asset.updated_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            }))
        })
        .collect::<Result<Vec<_>, Response>>();
    let asset_dtos = match asset_dtos_result {
        Ok(dtos) => dtos,
        Err(response) => return response,
    };
    data_response(
        &json!({
            "package": { "id": row.pkg_id, "name": row.pkg_name },
            "version": {
                "id": live.id, "version": live.version,
                "metadata": live.metadata, "sizeBytes": live.size_bytes,
                "createdAt": live.created_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            },
            "assets": asset_dtos,
        }),
        StatusCode::OK,
    )
}

async fn artifact_findings(
    State(state): State<AppState>,
    axum::extract::Path(artifact_id): axum::extract::Path<String>,
    request: axum::http::Request<axum::body::Body>,
) -> Response {
    let artifact_id = match parse_uuid(&artifact_id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let principal = principal_of(&request);
    if principal.is_anonymous() {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "UNAUTHENTICATED",
            "authentication required",
        );
    }
    let row = match bridge::get_artifact_with_repository(&state.db, artifact_id).await {
        Ok(Some(row)) => row,
        Ok(None) => {
            return error_response(StatusCode::NOT_FOUND, "NOT_FOUND", "artifact not found");
        }
        Err(err) => return internal(err),
    };
    let resource = types::ResourceRef {
        r#type: types::ResourceType::Artifact,
        org_id: Some(row.repo.org_id.to_string()),
        repository_id: Some(row.repo.id.to_string()),
        repository_name: Some(row.repo.name.clone()),
        artifact_ref: Some(row.art_digest.clone()),
        visibility: Some(bridge::wire_visibility(row.repo.visibility)),
        ..types::ResourceRef::system()
    };
    if let Err(response) = require_action(&state, &principal, types::Action::Read, &resource).await
    {
        return response;
    }
    let query: contracts::V1ArtifactFindingsQuery =
        match validate_query(&query_pairs(&request), "invalid query") {
            Ok(query) => query,
            Err(response) => return response,
        };
    let severity = query.severity.map(bridge::db_severity);
    let severity_str = severity.map(|s| s.as_str().to_owned());
    let (limit, offset) =
        (i64::try_from(query.limit).unwrap_or(100), i64::try_from(query.offset).unwrap_or(0));
    let total =
        match bridge::count_artifact_findings(&state.db, row.art_id, severity_str.as_deref()).await
        {
            Ok(total) => total,
            Err(err) => return internal(err),
        };
    match bridge::list_artifact_findings(
        &state.db,
        row.art_id,
        severity_str.as_deref(),
        limit,
        offset,
    )
    .await
    {
        Ok(rows) => {
            let findings: Vec<contracts::V1ArtifactFinding> = rows
                .into_iter()
                .map(|finding| contracts::V1ArtifactFinding {
                    vuln_id: finding.vuln_id,
                    finding_type: bridge::wire_finding_type(finding.r#type),
                    severity: bridge::wire_severity(finding.severity),
                    package_name: finding.package_name,
                    package_version: finding.package_version,
                    fixed_version: finding.fixed_version,
                    title: finding.title,
                })
                .collect();
            list_response(&findings, page_meta(limit, offset, usize::try_from(total).unwrap_or(0)))
        }
        Err(err) => internal(err),
    }
}

async fn openapi_json() -> Response {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/json"),
        )],
        openapi_document().to_string(),
    )
        .into_response()
}

async fn docs_page() -> Response {
    let mut rows = String::new();
    if let Some(paths) = openapi_document()["paths"].as_object() {
        for (path, methods) in paths {
            if let Some(methods) = methods.as_object() {
                for (method, op) in methods {
                    let summary = op["summary"].as_str().unwrap_or_default();
                    rows.push_str(&format!(
                        "<li><span class=\"method\">{}</span> <code>{}</code> {}</li>",
                        escape_html(&method.to_uppercase()),
                        escape_html(path),
                        escape_html(summary),
                    ));
                }
            }
        }
    }
    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Hootifactory API v1</title></head>\
         <body><h1>Hootifactory API v1</h1>\
         <p>Use <code>Authorization: Bearer &lt;token&gt;</code>. Schema at <a href=\"/api/v1/openapi.json\">/api/v1/openapi.json</a>.</p>\
         <ul id=\"paths\">{rows}</ul></body></html>"
    );
    (
        [(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("text/html; charset=utf-8"),
        )],
        html,
    )
        .into_response()
}

/// Canonical HTML escaping (`lib/escape-html.ts`).
#[must_use]
pub fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}
