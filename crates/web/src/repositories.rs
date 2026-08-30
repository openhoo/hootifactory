//! Repository pages: searchable list, single-form create wizard, and the
//! detail page with packages, artifacts, settings, upstreams, virtual
//! members, retention and quotas. Authorization mirrors the `/api/v1`
//! handlers; every mutation writes an audit row.

use axum::extract::{Path, RawForm, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};

use crate::context::AppContext;
use crate::context::permission;
use crate::csrf;
use crate::dashboard::repo_resource;
use crate::error::{self, render_with_cookies};
use crate::forms;
use crate::queries;
use crate::state::WebState;
use crate::templates::{
    ArtifactView, MemberView, ModuleOption, NewRepositoryTemplate, PackageView, RepoLite,
    RepositoryDetailTemplate, RetentionView, ShellView, kind_label, parse_kind, parse_visibility,
    type_kind_label, type_visibility_label, visibility_label,
};

const PAGE_SIZE: i64 = 50;

fn audit(
    state: &WebState,
    principal: &types::Principal,
    org_id: Option<uuid::Uuid>,
    action: &str,
    resource_type: &str,
    resource_id: Option<String>,
    detail: serde_json::Value,
) {
    let entry = auth::AuditEntry {
        org_id,
        action: action.to_owned(),
        result: types::AuditResult::Success,
        resource_type: Some(resource_type.to_owned()),
        resource_id,
        ip: None,
        detail: Some(detail),
        principal: Some(principal.clone()),
    };
    let db = state.db.clone();
    tokio::spawn(async move {
        if let Err(err) = auth::write_audit(&db, &entry).await {
            tracing::warn!(error = %err, "audit write failed");
        }
    });
}

async fn require_repo(
    state: &WebState,
    ctx: &AppContext,
    repo_id: uuid::Uuid,
    action: types::Action,
) -> Result<db::RepositoryRow, Response> {
    let repo = queries::get_repository_by_id(&state.db, repo_id)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "repo lookup failed");
            error::internal()
        })?
        .ok_or_else(|| error::not_found("repository not found"))?;
    let principal = ctx.user.principal();
    match auth::authorize(&state.db, &principal, action, &repo_resource(&repo)).await {
        Ok(decision) if decision.allowed => Ok(repo),
        Ok(_) => Err(error::forbidden("You do not have access to this repository.")),
        Err(err) => {
            tracing::error!(error = %err, "repo authorize failed");
            Err(error::internal())
        }
    }
}

async fn authorize_permission(
    state: &WebState,
    ctx: &AppContext,
    permission: types::PermissionKey,
    resource: &types::ResourceRef,
) -> Result<(), Response> {
    let principal = ctx.user.principal();
    match auth::authorize_permission(&state.db, &principal, permission, resource).await {
        Ok(decision) if decision.allowed => Ok(()),
        Ok(_) => Err(error::forbidden("You lack the required permission.")),
        Err(err) => {
            tracing::error!(error = %err, "permission authorize failed");
            Err(error::internal())
        }
    }
}

async fn visible_repositories(
    state: &WebState,
    principal: &types::Principal,
    org_id: uuid::Uuid,
    search_pattern: Option<&str>,
    page: i64,
) -> Result<(Vec<db::RepositoryRow>, i64), Response> {
    let resource = types::ResourceRef {
        r#type: types::ResourceType::Org,
        org_id: Some(org_id.to_string()),
        ..types::ResourceRef::system()
    };
    let can_read_org = matches!(
        auth::authorize(&state.db, principal, types::Action::Read, &resource).await,
        Ok(decision) if decision.allowed
    );
    if can_read_org {
        let total = queries::count_repositories_for_org(&state.db, org_id, search_pattern)
            .await
            .map_err(db_error)?;
        let rows = queries::list_repositories_for_org(
            &state.db,
            org_id,
            search_pattern,
            Some((PAGE_SIZE, page * PAGE_SIZE)),
        )
        .await
        .map_err(db_error)?;
        return Ok((rows, total));
    }
    let all = queries::list_repositories_for_org(&state.db, org_id, None, None)
        .await
        .map_err(db_error)?;
    let needle = search_pattern.map(|pattern| pattern.trim_matches('%'));
    let mut accessible = Vec::new();
    for repo in all {
        let readable = matches!(
            auth::authorize(&state.db, principal, types::Action::Read, &repo_resource(&repo)).await,
            Ok(decision) if decision.allowed
        );
        if readable && needle.is_none_or(|text| repo.name.to_lowercase().contains(text)) {
            accessible.push(repo);
        }
    }
    let total = i64::try_from(accessible.len()).unwrap_or(i64::MAX);
    let start = usize::try_from(page * PAGE_SIZE).unwrap_or(0);
    let rows = accessible.into_iter().skip(start).take(PAGE_SIZE as usize).collect();
    Ok((rows, total))
}

// ---- GET /repositories ----------------------------------------------------------

pub async fn repositories_list(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let ctx = match crate::context::resolve(&state, &headers, "/repositories").await {
        Ok(ctx) => ctx,
        Err(response) => return response,
    };
    if ctx.selected.is_none() {
        return Redirect::to("/").into_response();
    }
    let Some(selected_org) = ctx.selected.clone() else {
        return Redirect::to("/").into_response();
    };
    let org_id = selected_org.id;

    let pairs = forms::raw_urlencoded_pairs(query.as_deref().unwrap_or(""));
    let q_raw = forms::first(&pairs, "q").unwrap_or("").trim().to_owned();
    let page = forms::first(&pairs, "page").and_then(|p| p.parse::<i64>().ok()).unwrap_or(0).max(0);
    // Server-side search: ILIKE pattern only when a query is present.
    let search_pattern = (!q_raw.is_empty()).then(|| format!("%{}%", q_raw.replace('%', "\\%")));

    let (rows, total) = match visible_repositories(
        &state,
        &ctx.user.principal(),
        org_id,
        search_pattern.as_deref(),
        page,
    )
    .await
    {
        Ok(result) => result,
        Err(response) => return response,
    };

    let shown = rows.len();
    let total_pages = (total + PAGE_SIZE - 1) / PAGE_SIZE;
    let base = |p: i64| {
        let mut url = format!("/repositories?page={p}");
        if !q_raw.is_empty() {
            url.push_str("&q=");
            url.push_str(
                &percent_encoding::utf8_percent_encode(&q_raw, percent_encoding::NON_ALPHANUMERIC)
                    .to_string(),
            );
        }
        url
    };

    let (flash_error, flash_notice) = error::flash_from_query(query.as_deref());
    let (csrf_token, cookie) = csrf::issue(&headers);
    let template = crate::templates::RepositoriesTemplate {
        shell: ShellView::new(
            "Repositories",
            "/repositories",
            &ctx.orgs,
            &ctx.selected_id(),
            &ctx.user,
            csrf_token,
            error::theme_preference(&headers),
            flash_error,
            flash_notice,
        ),
        repos: rows.iter().map(RepoLite::from).collect(),
        total,
        shown,
        page,
        has_prev: page > 0,
        has_next: page + 1 < total_pages,
        prev_url: base(page.saturating_sub(1)),
        next_url: base(page + 1),
        q: q_raw,
    };
    render_with_cookies(&template, cookie.into_iter().collect())
}

fn db_error(err: sqlx::Error) -> Response {
    tracing::error!(error = %err, "repository query failed");
    error::internal()
}

// ---- POST /repositories/new ------------------------------------------------------

fn module_options(state: &WebState) -> Vec<ModuleOption> {
    state
        .plugins
        .all()
        .iter()
        .map(|plugin| {
            let descriptor = plugin.descriptor();
            ModuleOption {
                id: descriptor.id.to_owned(),
                display_name: descriptor.display_name.to_owned(),
                mount_segment: descriptor.mount_segment.to_owned(),
                proxyable: descriptor.capabilities.proxyable,
                virtualizable: descriptor.capabilities.virtualizable,
            }
        })
        .collect()
}
/// GET /repositories/new — the empty create form.
pub async fn repository_new_page(State(state): State<WebState>, headers: HeaderMap) -> Response {
    let ctx = match crate::context::resolve(&state, &headers, "/repositories/new").await {
        Ok(ctx) => ctx,
        Err(response) => return response,
    };
    if ctx.selected.is_none() {
        return Redirect::to("/").into_response();
    }
    let (csrf_token, cookie) = csrf::issue(&headers);
    let template = NewRepositoryTemplate {
        shell: ShellView::new(
            "New repository",
            "/repositories",
            &ctx.orgs,
            &ctx.selected_id(),
            &ctx.user,
            csrf_token,
            error::theme_preference(&headers),
            None,
            None,
        ),
        modules: module_options(&state),
        module_value: String::new(),
        kind_value: "hosted",
        visibility_value: "private",
        name_value: String::new(),
        description_value: String::new(),
        error_module: None,
        error_name: None,
        error_description: None,
        error_general: None,
    };
    render_with_cookies(&template, cookie.into_iter().collect())
}

struct NewRepositoryValues {
    module_id: String,
    kind: String,
    visibility: String,
    name: String,
    description: String,
}

type NewRepositoryErrors = (Option<String>, Option<String>, Option<String>, Option<String>);

fn new_repository_values(pairs: &[(String, String)]) -> NewRepositoryValues {
    NewRepositoryValues {
        module_id: forms::first(pairs, "module_id").unwrap_or("").trim().to_owned(),
        kind: forms::first(pairs, "kind").unwrap_or("hosted").to_owned(),
        visibility: forms::first(pairs, "visibility").unwrap_or("private").to_owned(),
        name: forms::first(pairs, "name").unwrap_or("").to_owned(),
        description: forms::first(pairs, "description").unwrap_or("").to_owned(),
    }
}

fn render_new_repository_error(
    state: &WebState,
    headers: &HeaderMap,
    ctx: &AppContext,
    values: &NewRepositoryValues,
    errors: NewRepositoryErrors,
    status: StatusCode,
) -> Response {
    let (csrf_token, cookie) = csrf::issue(headers);
    let template = NewRepositoryTemplate {
        shell: ShellView::new(
            "New repository",
            "/repositories",
            &ctx.orgs,
            &ctx.selected_id(),
            &ctx.user,
            csrf_token,
            error::theme_preference(headers),
            None,
            None,
        ),
        modules: module_options(state),
        module_value: values.module_id.clone(),
        kind_value: type_kind_label(&parse_kind(&values.kind)),
        visibility_value: type_visibility_label(&parse_visibility(&values.visibility)),
        name_value: values.name.clone(),
        description_value: values.description.clone(),
        error_module: errors.0,
        error_name: errors.1,
        error_description: errors.2,
        error_general: errors.3,
    };
    let mut response = render_with_cookies(&template, cookie.into_iter().collect());
    *response.status_mut() = status;
    response
}

fn validate_new_repository(
    state: &WebState,
    values: &NewRepositoryValues,
) -> Result<String, NewRepositoryErrors> {
    let Some(plugin) = state.plugins.lookup(&values.module_id) else {
        return Err((Some("Choose a format to continue.".to_owned()), None, None, None));
    };
    let capabilities = plugin.descriptor().capabilities;
    let kind_error = match parse_kind(&values.kind) {
        types::RepoKind::Proxy if !capabilities.proxyable => {
            Some("This format doesn’t support proxy (pull-through) repositories.".to_owned())
        }
        types::RepoKind::Virtual if !capabilities.virtualizable => {
            Some("This format doesn’t support virtual (aggregated) repositories.".to_owned())
        }
        _ => None,
    };
    let name_error = forms::validate_repository_name(&values.name);
    let description_error = forms::validate_description(&values.description);
    if kind_error.is_some() || name_error.is_some() || description_error.is_some() {
        return Err((None, name_error, description_error, kind_error));
    }
    Ok(plugin.descriptor().mount_segment.to_owned())
}

/// POST /repositories/new — create, then redirect to the detail page.
pub async fn repository_create(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    let pairs = forms::parse_pairs(&form);
    if !csrf::verify_request(&headers, &pairs) {
        return error::csrf_rejected();
    }
    let ctx = match crate::context::resolve(&state, &headers, "/repositories/new").await {
        Ok(ctx) => ctx,
        Err(response) => return response,
    };
    let Some(selected) = ctx.selected.clone() else {
        return Redirect::to("/").into_response();
    };
    let values = new_repository_values(&pairs);
    let mount_segment = match validate_new_repository(&state, &values) {
        Ok(segment) => segment,
        Err(errors) => {
            return render_new_repository_error(
                &state,
                &headers,
                &ctx,
                &values,
                errors,
                StatusCode::BAD_REQUEST,
            );
        }
    };
    let resource = types::ResourceRef {
        r#type: types::ResourceType::Org,
        org_id: Some(selected.id.to_string()),
        ..types::ResourceRef::system()
    };
    if let Err(response) =
        authorize_permission(&state, &ctx, permission("repository.create"), &resource).await
    {
        return response;
    }

    let name = values.name.trim();
    let description = values.description.trim();
    match queries::create_repository(
        &state.db,
        selected.id,
        &selected.slug,
        name,
        &values.module_id,
        &mount_segment,
        parse_kind(&values.kind),
        parse_visibility(&values.visibility),
        (!description.is_empty()).then_some(description),
    )
    .await
    {
        Ok(repo) => {
            audit(
                &state,
                &ctx.user.principal(),
                Some(selected.id),
                "repository.create",
                "repository",
                Some(repo.id.to_string()),
                serde_json::json!({
                    "name": repo.name,
                    "moduleId": repo.module_id,
                    "kind": repo.kind
                }),
            );
            Redirect::to(&format!("/repositories/{}", repo.id)).into_response()
        }
        Err(err) if is_unique_violation(&err) => render_new_repository_error(
            &state,
            &headers,
            &ctx,
            &values,
            (
                None,
                None,
                None,
                Some("A repository with that name already exists in this organization.".to_owned()),
            ),
            StatusCode::CONFLICT,
        ),
        Err(err) => db_error(err),
    }
}
fn is_unique_violation(err: &sqlx::Error) -> bool {
    hooti_core::is_unique_violation(err)
}

struct RepositoryInventory {
    package_total: i64,
    packages: Vec<PackageView>,
    artifact_total: i64,
    artifacts: Vec<ArtifactView>,
}

async fn repository_inventory(state: &WebState, repo_id: uuid::Uuid) -> RepositoryInventory {
    let package_total = queries::count_repository_packages(&state.db, repo_id).await.unwrap_or(0);
    let packages = queries::list_repository_package_ui_rows(&state.db, repo_id, 50, 0)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|row| PackageView {
            name: row.name,
            latest_version: row.latest_version,
            version_count: row.version_count,
            size_label: crate::context::format_bytes(u64::try_from(row.size_bytes).unwrap_or(0)),
            updated_label: row.updated_at.format("%Y-%m-%d").to_string(),
        })
        .collect();
    let artifact_total = queries::count_repository_artifacts(&state.db, repo_id).await.unwrap_or(0);
    let artifacts = queries::list_repository_artifact_summaries(&state.db, repo_id, 10, 0)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|row| ArtifactView {
            digest_short: row.digest.chars().take(19).collect(),
            name_label: row.name.unwrap_or_default(),
            version_label: row.version.unwrap_or_default(),
            state: row.state.as_str().to_owned(),
            created_label: row.created_at.format("%Y-%m-%d %H:%M UTC").to_string(),
        })
        .collect();
    RepositoryInventory { package_total, packages, artifact_total, artifacts }
}

async fn repository_upstreams(
    state: &WebState,
    repo: &db::RepositoryRow,
    enabled: bool,
) -> Vec<crate::templates::UpstreamView> {
    if !enabled {
        return Vec::new();
    }
    queries::list_upstreams(&state.db, repo.id)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|upstream| crate::templates::UpstreamView {
            url: hooti_core::net::redact_url_credentials(&upstream.url),
            priority: upstream.priority,
        })
        .collect()
}

async fn repository_members(
    state: &WebState,
    repo_id: uuid::Uuid,
    enabled: bool,
) -> Vec<MemberView> {
    if !enabled {
        return Vec::new();
    }
    queries::list_virtual_members(&state.db, repo_id)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|member| MemberView {
            member_repo_id: member.member_repo_id.to_string(),
            member_name: member.member_name,
            position: member.position,
        })
        .collect()
}

async fn repository_member_candidates(
    state: &WebState,
    principal: &types::Principal,
    repo: &db::RepositoryRow,
    enabled: bool,
) -> Vec<RepoLite> {
    if !enabled {
        return Vec::new();
    }
    let Ok(candidates) =
        queries::list_repositories_for_org(&state.db, repo.org_id, None, None).await
    else {
        return Vec::new();
    };
    let mut visible = Vec::new();
    for candidate in candidates {
        if candidate.id == repo.id
            || candidate.module_id != repo.module_id
            || candidate.kind != db::RepoKind::Hosted
        {
            continue;
        }
        if matches!(
            auth::authorize(&state.db, principal, types::Action::Read, &repo_resource(&candidate))
                .await,
            Ok(decision) if decision.allowed
        ) {
            visible.push(RepoLite::from(&candidate));
        }
    }
    visible
}

// ---- GET /repositories/{repo_id} --------------------------------------------------

pub async fn repository_detail(
    State(state): State<WebState>,
    headers: HeaderMap,
    Path(repo_id): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let path = format!("/repositories/{repo_id}");
    let ctx = match crate::context::resolve(&state, &headers, &path).await {
        Ok(ctx) => ctx,
        Err(response) => return response,
    };
    let Ok(repo_uuid) = uuid::Uuid::parse_str(&repo_id) else {
        return error::not_found("repository not found");
    };
    let repo = match require_repo(&state, &ctx, repo_uuid, types::Action::Read).await {
        Ok(repo) => repo,
        Err(response) => return response,
    };

    let principal = ctx.user.principal();

    // Edit affordance gates (rendered AND enforced on POST).
    let can_manage = matches!(
        auth::authorize_permission(
            &state.db,
            &principal,
            permission("repository.update"),
            &repo_resource(&repo),
        )
        .await,
        Ok(decision) if decision.allowed
    ) || matches!(
        auth::authorize(&state.db, &principal, types::Action::Admin, &repo_resource(&repo)).await,
        Ok(decision) if decision.allowed
    );
    let can_retention = can_retention_apply(&state, &ctx, &repo).await;

    let plugin = state.plugins.lookup(&repo.module_id);
    let (proxyable_cap, virtualizable_cap) = plugin.as_ref().map_or((false, false), |p| {
        let capabilities = p.descriptor().capabilities;
        (capabilities.proxyable, capabilities.virtualizable)
    });

    let inventory = repository_inventory(&state, repo.id).await;
    let is_proxyable = repo.kind == db::RepoKind::Proxy && proxyable_cap;
    let is_virtualizable = repo.kind == db::RepoKind::Virtual && virtualizable_cap;
    let upstreams = repository_upstreams(&state, &repo, is_proxyable && can_manage).await;
    let members = repository_members(&state, repo.id, is_virtualizable).await;
    let member_candidates =
        repository_member_candidates(&state, &principal, &repo, is_virtualizable && can_manage)
            .await;

    let retention =
        queries::get_repository_retention(&state.db, repo.id).await.ok().flatten().map(|policy| {
            RetentionView {
                keep_last_n: policy.keep_last_n,
                max_age_days: policy.max_age_days,
                tag_pattern: policy.tag_pattern,
            }
        });

    let quota = match crate::context::quota_view(&state, repo.org_id).await {
        Ok(quota) => quota,
        Err(err) => return db_error(err),
    };

    // Settings form re-render values from ?saved=1 style flashes are not
    // needed; values always come from the stored row.
    let (flash_error, flash_notice) = error::flash_from_query(query.as_deref());
    let (csrf_token, cookie) = csrf::issue(&headers);
    let template = RepositoryDetailTemplate {
        shell: ShellView::new(
            &repo.name,
            "/repositories",
            &ctx.orgs,
            &ctx.selected_id(),
            &ctx.user,
            csrf_token,
            error::theme_preference(&headers),
            flash_error,
            flash_notice,
        ),
        repo: RepoLite {
            id: repo.id.to_string(),
            name: repo.name.clone(),
            module_id: repo.module_id.clone(),
            kind: kind_label(&repo.kind),
            visibility: visibility_label(&repo.visibility),
        },
        description: repo.description.clone().unwrap_or_default(),
        mount_path: repo.mount_path.clone(),
        package_total: inventory.package_total,
        packages: inventory.packages,
        artifact_total: inventory.artifact_total,
        artifacts: inventory.artifacts,
        snippets: crate::context::snippets_for(&repo.name, &repo.mount_path),
        can_manage,
        can_retention,
        is_proxyable,
        is_virtualizable,
        upstreams,
        members,
        retention,
        quota,
        member_candidates,
        settings_name: repo.name.clone(),
        settings_description: repo.description.clone().unwrap_or_default(),
        settings_visibility: visibility_label(&repo.visibility),
        settings_error: None,
    };
    render_with_cookies(&template, cookie.into_iter().collect())
}

async fn can_retention_apply(state: &WebState, ctx: &AppContext, repo: &db::RepositoryRow) -> bool {
    let policy_resource = types::ResourceRef {
        r#type: types::ResourceType::Policy,
        org_id: Some(repo.org_id.to_string()),
        repository_id: Some(repo.id.to_string()),
        repository_name: Some(repo.name.clone()),
        policy: Some(types::PolicyName::Retention),
        visibility: Some(match repo.visibility {
            db::Visibility::Private => types::Visibility::Private,
            db::Visibility::Public => types::Visibility::Public,
        }),
        ..types::ResourceRef::system()
    };
    matches!(
        auth::authorize(&state.db, &ctx.user.principal(), types::Action::Admin, &policy_resource)
            .await,
        Ok(decision) if decision.allowed
    )
}

// ---- POST mutations ---------------------------------------------------------------

/// Shared mutation preamble: CSRF + context + repo authorization.
async fn mutation_prelude(
    state: &WebState,
    headers: &HeaderMap,
    form: &[u8],
    repo_id: &str,
    action: types::Action,
) -> Result<(AppContext, Vec<(String, String)>, db::RepositoryRow), Response> {
    let pairs = forms::parse_pairs(form);
    if !csrf::verify_request(headers, &pairs) {
        return Err(error::csrf_rejected());
    }
    let ctx = crate::context::resolve(state, headers, "/repositories").await?;
    let repo_uuid =
        uuid::Uuid::parse_str(repo_id).map_err(|_| error::not_found("repository not found"))?;
    let repo = require_repo(state, &ctx, repo_uuid, action).await?;
    Ok((ctx, pairs, repo))
}

/// POST /repositories/{id}/settings
pub async fn repository_settings_update(
    State(state): State<WebState>,
    headers: HeaderMap,
    Path(repo_id): Path<String>,
    RawForm(form): RawForm,
) -> Response {
    let (ctx, pairs, repo) =
        match mutation_prelude(&state, &headers, &form, &repo_id, types::Action::Admin).await {
            Ok(result) => result,
            Err(response) => return response,
        };
    let name = forms::first(&pairs, "name").unwrap_or("").trim().to_owned();
    let description = forms::first(&pairs, "description").unwrap_or("").trim().to_owned();
    let visibility = parse_visibility(forms::first(&pairs, "visibility").unwrap_or("private"));

    let re_render = |message: String, status: StatusCode| {
        let (csrf_token, cookie) = csrf::issue(&headers);
        let lite = RepoLite::from(&repo);
        let template = RepositoryDetailTemplate {
            shell: ShellView::new(
                &lite.name,
                "/repositories",
                &ctx.orgs,
                &ctx.selected_id(),
                &ctx.user,
                csrf_token,
                error::theme_preference(&headers),
                None,
                None,
            ),
            repo: lite,
            description: description.clone(),
            mount_path: repo.mount_path.clone(),
            package_total: 0,
            packages: Vec::new(),
            artifact_total: 0,
            artifacts: Vec::new(),
            snippets: Vec::new(),
            can_manage: true,
            can_retention: false,
            is_proxyable: false,
            is_virtualizable: false,
            upstreams: Vec::new(),
            members: Vec::new(),
            retention: None,
            quota: crate::templates::QuotaView {
                storage_used: String::new(),
                storage_max: String::new(),
                artifacts_used: 0,
                artifacts_max: String::new(),
            },
            member_candidates: Vec::new(),
            settings_name: name.clone(),
            settings_description: description.clone(),
            settings_visibility: type_visibility_label(&visibility),
            settings_error: Some(message),
        };
        let mut response = render_with_cookies(&template, cookie.into_iter().collect());
        *response.status_mut() = status;
        response
    };

    if let Some(issue) = forms::validate_repository_name(&name) {
        return re_render(issue, StatusCode::BAD_REQUEST);
    }

    match queries::update_repository_settings(
        &state.db,
        repo.id,
        &name,
        (!description.is_empty()).then_some(description.as_str()),
        visibility,
    )
    .await
    {
        Ok(updated) => {
            audit(
                &state,
                &ctx.user.principal(),
                Some(repo.org_id),
                "repository.update",
                "repository",
                Some(updated.id.to_string()),
                serde_json::json!({
                    "name": updated.name,
                    "visibility": updated.visibility,
                }),
            );
            Redirect::to(&format!("/repositories/{}", repo.id)).into_response()
        }
        Err(err) if is_unique_violation(&err) => re_render(
            "A repository with that name already exists in this organization.".to_owned(),
            StatusCode::CONFLICT,
        ),
        Err(err) => db_error(err),
    }
}

/// POST /repositories/{id}/upstreams
pub async fn upstream_add(
    State(state): State<WebState>,
    headers: HeaderMap,
    Path(repo_id): Path<String>,
    RawForm(form): RawForm,
) -> Response {
    let (ctx, pairs, repo) =
        match mutation_prelude(&state, &headers, &form, &repo_id, types::Action::Admin).await {
            Ok(result) => result,
            Err(response) => return response,
        };
    if repo.kind != db::RepoKind::Proxy {
        return error::bad_request_banner("upstreams can only be added to proxy repositories");
    }
    let url = forms::first(&pairs, "url").unwrap_or("").trim().to_owned();
    let priority =
        forms::first(&pairs, "priority").and_then(|p| p.trim().parse::<i32>().ok()).unwrap_or(0);
    if let Err(err) = hooti_core::net::assert_public_http_url(
        &url,
        hooti_core::net::PublicUrlOptions {
            enforce_public_network: !state.env.registry.allow_private_upstreams,
        },
    ) {
        return error::bad_request_banner(&err.to_string());
    }
    match queries::add_upstream(&state.db, repo.id, &url, priority).await {
        Ok(()) => {
            audit(
                &state,
                &ctx.user.principal(),
                Some(repo.org_id),
                "repository.upstream.add",
                "repository",
                Some(repo.id.to_string()),
                serde_json::json!({
                    "url": hooti_core::net::redact_url_credentials(&url),
                    "priority": priority
                }),
            );
            back_to_repo(repo.id)
        }
        Err(err) => db_error(err),
    }
}

/// POST /repositories/{id}/upstreams/delete
pub async fn upstream_remove(
    State(state): State<WebState>,
    headers: HeaderMap,
    Path(repo_id): Path<String>,
    RawForm(form): RawForm,
) -> Response {
    let (ctx, _pairs, repo) =
        match mutation_prelude(&state, &headers, &form, &repo_id, types::Action::Admin).await {
            Ok(result) => result,
            Err(response) => return response,
        };
    // The remove form posts the redacted URL as identity; resolve by URL.
    // Upstream ids are never rendered, so removal keys off the (unique-enough)
    // redacted URL within this repo's upstream set.
    let target = forms::first(&_pairs, "url").unwrap_or("");
    let existing = match queries::list_upstreams(&state.db, repo.id).await {
        Ok(existing) => existing,
        Err(err) => return db_error(err),
    };
    let Some(upstream) = existing
        .iter()
        .find(|upstream| hooti_core::net::redact_url_credentials(&upstream.url) == target)
    else {
        return error::not_found("upstream not found");
    };
    match queries::remove_upstream(&state.db, repo.id, upstream.id).await {
        Ok(true) => {
            audit(
                &state,
                &ctx.user.principal(),
                Some(repo.org_id),
                "repository.upstream.remove",
                "repository",
                Some(repo.id.to_string()),
                serde_json::json!({ "url": target }),
            );
            back_to_repo(repo.id)
        }
        Ok(false) => error::not_found("upstream not found"),
        Err(err) => db_error(err),
    }
}

/// POST /repositories/{id}/members — v1 validation chain mirrored exactly.
pub async fn member_add(
    State(state): State<WebState>,
    headers: HeaderMap,
    Path(repo_id): Path<String>,
    RawForm(form): RawForm,
) -> Response {
    let (ctx, pairs, repo) =
        match mutation_prelude(&state, &headers, &form, &repo_id, types::Action::Admin).await {
            Ok(result) => result,
            Err(response) => return response,
        };
    if repo.kind != db::RepoKind::Virtual {
        return error::bad_request_banner("members can only be added to virtual repositories");
    }
    let member_raw = forms::first(&pairs, "member_repo_id").unwrap_or("");
    let Ok(member_repo_id) = uuid::Uuid::parse_str(member_raw) else {
        return error::bad_request_banner("invalid member repository");
    };
    // Read-authorize the candidate BEFORE attribute validation so the endpoint
    // cannot act as an existence/module/kind oracle (v1 parity).
    let member = match queries::get_repository_by_id(&state.db, member_repo_id).await {
        Ok(Some(member)) => member,
        Ok(None) => return error::not_found("member repository not found"),
        Err(err) => return db_error(err),
    };
    if !matches!(
        auth::authorize(&state.db, &ctx.user.principal(), types::Action::Read, &repo_resource(&member))
            .await,
        Ok(decision) if decision.allowed
    ) {
        return error::not_found("member repository not found");
    }
    for (condition, message) in [
        (member.id == repo.id, "virtual repositories cannot include themselves"),
        (
            member.org_id != repo.org_id,
            "virtual repository members must belong to the same organization",
        ),
        (
            member.module_id != repo.module_id,
            "virtual repository members must use the same registry module",
        ),
        (
            member.kind != db::RepoKind::Hosted,
            "virtual repository members must be hosted repositories",
        ),
    ] {
        if condition {
            return error::bad_request_banner(message);
        }
    }
    let position =
        forms::first(&pairs, "position").and_then(|p| p.trim().parse::<i32>().ok()).unwrap_or(0);
    match queries::add_virtual_member(
        &state.db,
        repo.id,
        member_repo_id,
        position,
        state.env.registry.max_virtual_members,
    )
    .await
    {
        Ok(()) => {
            audit(
                &state,
                &ctx.user.principal(),
                Some(repo.org_id),
                "repository.member.add",
                "repository",
                Some(repo.id.to_string()),
                serde_json::json!({ "memberRepoId": member_repo_id, "position": position }),
            );
            back_to_repo(repo.id)
        }
        Err(queries::VirtualMemberError::LimitExceeded) => {
            error::bad_request_banner("virtual repository member limit exceeded")
        }
        Err(queries::VirtualMemberError::OrgMismatch) => error::bad_request_banner(
            "virtual repository member must belong to the same organization",
        ),
        Err(queries::VirtualMemberError::Db(err)) => db_error(err),
    }
}

/// POST /repositories/{id}/members/delete
pub async fn member_remove(
    State(state): State<WebState>,
    headers: HeaderMap,
    Path(repo_id): Path<String>,
    RawForm(form): RawForm,
) -> Response {
    let (ctx, pairs, repo) =
        match mutation_prelude(&state, &headers, &form, &repo_id, types::Action::Admin).await {
            Ok(result) => result,
            Err(response) => return response,
        };
    let member_raw = forms::first(&pairs, "member_repo_id").unwrap_or("");
    let Ok(member_repo_id) = uuid::Uuid::parse_str(member_raw) else {
        return error::not_found("member repository not found");
    };
    match queries::remove_virtual_member(&state.db, repo.id, member_repo_id).await {
        Ok(true) => {
            audit(
                &state,
                &ctx.user.principal(),
                Some(repo.org_id),
                "repository.member.remove",
                "repository",
                Some(repo.id.to_string()),
                serde_json::json!({ "memberRepoId": member_repo_id }),
            );
            back_to_repo(repo.id)
        }
        Ok(false) => error::not_found("member repository not found"),
        Err(err) => db_error(err),
    }
}

/// POST /repositories/{id}/retention/apply — v1 semantics: read-authorized on
/// the repo, admin on the retention POLICY resource, then apply.
pub async fn retention_apply(
    State(state): State<WebState>,
    headers: HeaderMap,
    Path(repo_id): Path<String>,
    RawForm(form): RawForm,
) -> Response {
    let pairs_probe = forms::parse_pairs(&form);
    if !csrf::verify_request(&headers, &pairs_probe) {
        return error::csrf_rejected();
    }
    let ctx = match crate::context::resolve(&state, &headers, "/repositories").await {
        Ok(ctx) => ctx,
        Err(response) => return response,
    };
    let repo_uuid = match uuid::Uuid::parse_str(&repo_id) {
        Ok(id) => id,
        Err(_) => return error::not_found("repository not found"),
    };
    let repo = match require_repo(&state, &ctx, repo_uuid, types::Action::Read).await {
        Ok(repo) => repo,
        Err(response) => return response,
    };
    if !can_retention_apply(&state, &ctx, &repo).await {
        return error::forbidden("retention administration requires elevated access");
    }

    let keep_last_n =
        forms::first(&pairs_probe, "keep_last_n").and_then(optional_positive).unwrap_or(10);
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
            audit(
                &state,
                &ctx.user.principal(),
                Some(repo.org_id),
                "retention.apply",
                "repository",
                Some(repo.id.to_string()),
                serde_json::json!({ "keepLastN": keep_last_n, "pruned": pruned }),
            );
            back_to_repo(repo.id)
        }
        Err(err) => {
            tracing::error!(error = %err, "retention apply failed");
            error::internal()
        }
    }
}

fn optional_positive(raw: &str) -> Option<i64> {
    raw.trim().parse::<i64>().ok().filter(|v| *v > 0)
}

fn back_to_repo(repo_id: uuid::Uuid) -> Response {
    Redirect::to(&format!("/repositories/{repo_id}")).into_response()
}
