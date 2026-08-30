//! GET / — the dashboard. Zero-org users get the CreateFirstOrg interstitial;
//! everyone else sees stat cards for the active org plus quick links.

use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::http::Uri;
use axum::response::Response;

use crate::context::AppContext;
use crate::error::{self, render_with_cookies};
use crate::queries;
use crate::state::WebState;
use crate::templates::{DashboardTemplate, ModuleCount, QuickLink, ShellView};

/// GET /
pub async fn dashboard(
    State(state): State<WebState>,
    headers: HeaderMap,
    _uri: Uri,
    RawQuery(query): RawQuery,
) -> Response {
    let ctx = match crate::context::resolve(&state, &headers, "/").await {
        Ok(ctx) => ctx,
        Err(response) => return response,
    };
    if ctx.selected.is_none() {
        return first_org_interstitial(&state);
    }
    let Some(selected_org) = ctx.selected.clone() else {
        return first_org_interstitial(&state);
    };
    let org_id = selected_org.id;

    // Repo stats for the active org: the caller can always read their own
    // accessible set; use the org-read shortcut when it applies (parity with
    // the v1 list endpoint), otherwise count what is readable.
    let principal = ctx.user.principal();
    let org_resource = types::ResourceRef {
        r#type: types::ResourceType::Org,
        org_id: Some(org_id.to_string()),
        ..types::ResourceRef::system()
    };
    let can_read_org = matches!(
        auth::authorize(&state.db, &principal, types::Action::Read, &org_resource).await,
        Ok(decision) if decision.allowed
    );
    let rows = match queries::list_repositories_for_org(&state.db, org_id, None, None).await {
        Ok(rows) if can_read_org => rows,
        Ok(all) => filter_readable(&state, &ctx, all).await,
        Err(err) => {
            tracing::error!(error = %err, "dashboard repo list failed");
            return error::internal();
        }
    };

    let repo_count = i64::try_from(rows.len()).unwrap_or(i64::MAX);
    let mut by_module: Vec<(String, u64)> = Vec::new();
    for repo in &rows {
        by_module_entry(&mut by_module, &repo.module_id);
    }
    by_module.sort();
    let module_counts: Vec<ModuleCount> =
        by_module.into_iter().map(|(module_id, count)| ModuleCount { module_id, count }).collect();

    let recent_repos: Vec<_> = rows.iter().take(6).map(crate::templates::RepoLite::from).collect();

    let (flash_error, flash_notice) = error::flash_from_query(query.as_deref());
    let (csrf_token, cookie) = crate::csrf::issue(&headers);
    let theme = error::theme_preference(&headers);
    let template = DashboardTemplate {
        shell: ShellView::new(
            "Dashboard",
            "/",
            &ctx.orgs,
            &ctx.selected_id(),
            &ctx.user,
            csrf_token,
            theme,
            flash_error,
            flash_notice,
        ),
        repo_count,
        module_counts,
        org_display_name: ctx.selected_display_name(),
        permissions_count: ctx.permissions().len(),
        recent_repos,
        quick_links: vec![
            QuickLink { href: "/repositories".to_owned(), label: "New repository".to_owned() },
            QuickLink { href: "/tokens".to_owned(), label: "Create API token".to_owned() },
            QuickLink { href: "/access".to_owned(), label: "Manage access".to_owned() },
        ],
    };
    render_with_cookies(&template, cookie.into_iter().collect())
}

fn by_module_entry(entries: &mut Vec<(String, u64)>, module_id: &str) {
    if let Some(entry) = entries.iter_mut().find(|(id, _)| id == module_id) {
        entry.1 += 1;
    } else {
        entries.push((module_id.to_owned(), 1));
    }
}

/// Keep only repositories the caller may read (v1 per-repo fallback parity).
async fn filter_readable(
    state: &WebState,
    ctx: &AppContext,
    rows: Vec<db::RepositoryRow>,
) -> Vec<db::RepositoryRow> {
    let principal = ctx.user.principal();
    let mut readable = Vec::with_capacity(rows.len());
    for repo in rows {
        let resource = repo_resource(&repo);
        if matches!(
            auth::authorize(&state.db, &principal, types::Action::Read, &resource).await,
            Ok(decision) if decision.allowed
        ) {
            readable.push(repo);
        }
    }
    readable
}

/// `ResourceRef` for one repository row (same shape as the v1 handlers).
pub fn repo_resource(repo: &db::RepositoryRow) -> types::ResourceRef {
    types::ResourceRef {
        r#type: types::ResourceType::Repository,
        org_id: Some(repo.org_id.to_string()),
        repository_id: Some(repo.id.to_string()),
        repository_name: Some(repo.name.clone()),
        visibility: Some(match repo.visibility {
            db::Visibility::Private => types::Visibility::Private,
            db::Visibility::Public => types::Visibility::Public,
        }),
        ..types::ResourceRef::system()
    }
}

/// CreateFirstOrg interstitial (AuthShell variant without a signed-in chrome).
fn first_org_interstitial(state: &WebState) -> Response {
    let headers = HeaderMap::new();
    let (token, cookie) = crate::csrf::issue(&headers);
    let template = crate::templates::FirstOrgTemplate {
        auth: crate::templates::AuthView {
            title: "Create your organization",
            subtitle: "",
            heading: "Create your organization",
            submit_label: "Create organization",
            csrf_token: token,
            theme_label: "\u{25D0} System",
            error: None,
            notice: None,
            registration_allowed: state.env.auth.allow_registration,
            oidc_enabled: false,
            oidc_name: state.env.oidc.name.clone(),
            return_to: "/".to_owned(),
        },
        slug_value: String::new(),
        display_name_value: String::new(),
    };
    render_with_cookies(&template, cookie.into_iter().collect())
}
