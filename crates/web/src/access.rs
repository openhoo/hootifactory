//! Access page: user directory, org membership and group permission
//! management. Authorization mirrors `/api/v1` access routes; the grant editor
//! uses replace-all semantics via repeated form fields (`perm_key[]`, …).

use axum::extract::{RawForm, RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};

use crate::context::AppContext;
use crate::csrf;
use crate::error::{self, render_with_cookies};
use crate::forms::{self, FieldErrors};
use crate::state::WebState;
use crate::templates::{
    AccessTemplate, GrantRowView, GroupDetail, GroupRowView, ShellView, UserRowView,
};

/// How many blank grant rows the replace-all editor renders for additions.
const BLANK_GRANT_ROWS: usize = 3;

#[must_use]
fn permission(key: &'static str) -> types::PermissionKey {
    use std::str::FromStr;
    // Callers pass literal keys only; the fallback can never fire for them.
    types::PermissionKey::from_str(key).unwrap_or(types::PermissionKey::SystemAdmin)
}

fn org_resource(org_id: uuid::Uuid) -> types::ResourceRef {
    types::ResourceRef {
        r#type: types::ResourceType::Org,
        org_id: Some(org_id.to_string()),
        ..types::ResourceRef::system()
    }
}

async fn authorize_org(
    state: &WebState,
    ctx: &AppContext,
    permission: types::PermissionKey,
    org_id: uuid::Uuid,
) -> Result<(), Response> {
    let principal = ctx.user.principal();
    match auth::authorize_permission(&state.db, &principal, permission, &org_resource(org_id)).await
    {
        Ok(decision) if decision.allowed => Ok(()),
        Ok(_) => Err(error::forbidden("You lack the required permission.")),
        Err(err) => {
            tracing::error!(error = %err, "access authorize failed");
            Err(error::internal())
        }
    }
}

fn audit(
    state: &WebState,
    ctx: &AppContext,
    org_id: Option<uuid::Uuid>,
    action: &str,
    resource_type: &str,
    resource_id: Option<String>,
) {
    let entry = auth::AuditEntry {
        org_id,
        action: action.to_owned(),
        result: types::AuditResult::Success,
        resource_type: Some(resource_type.to_owned()),
        resource_id,
        ip: None,
        detail: Some(serde_json::json!({})),
        principal: Some(ctx.user.principal()),
    };
    let db = state.db.clone();
    tokio::spawn(async move {
        if let Err(err) = auth::write_audit(&db, &entry).await {
            tracing::warn!(error = %err, "audit write failed");
        }
    });
}

/// One-time temporary-password flash cookie (never a query string).
const TEMP_PASSWORD_COOKIE: &str = "hoot_flash_pw";

fn temp_password_cookie(value: &str) -> String {
    format!("{TEMP_PASSWORD_COOKIE}={value}; Path=/; Max-Age=60; HttpOnly; SameSite=Lax")
}

fn clear_temp_password_cookie() -> String {
    format!(
        "{TEMP_PASSWORD_COOKIE}=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; \
         SameSite=Lax"
    )
}

// ---- GET /access ----------------------------------------------------------------

pub async fn access_page(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    access_page_inner(state, headers, query, None, None).await
}

async fn selected_group_detail(
    state: &WebState,
    org_id: uuid::Uuid,
    selected_group_id: Option<uuid::Uuid>,
    can_read_groups: bool,
    has_groups: bool,
) -> Option<GroupDetail> {
    let group_id = selected_group_id.filter(|_| can_read_groups && has_groups)?;
    let group =
        auth::access_groups::get_group_in_org(&state.db, org_id, group_id).await.ok().flatten()?;
    let members = auth::access_groups::list_group_members(&state.db, org_id, group_id)
        .await
        .unwrap_or_default();
    let grants = auth::access_groups::grants_for_group(&state.db, org_id, group_id)
        .await
        .unwrap_or_default();
    Some(GroupDetail {
        id: group.id.to_string(),
        slug: group.slug,
        display_name: group.display_name,
        members: members.iter().map(|(_, user)| user_row_view(user)).collect(),
        grants: grants.iter().map(grant_row_view).collect(),
        blank_rows: vec![blank_grant_row(); BLANK_GRANT_ROWS],
    })
}

async fn access_lists(
    state: &WebState,
    org_id: uuid::Uuid,
    read_users: bool,
    read_members: bool,
    read_groups: bool,
) -> (Vec<db::UserRow>, Vec<db::UserRow>, Vec<db::GroupRow>) {
    let users = if read_users {
        auth::access_users::list_users(&state.db, None, 200, 0).await.unwrap_or_default()
    } else {
        Vec::new()
    };
    let members = if read_members {
        auth::access_users::list_org_members(&state.db, org_id)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|(_, user)| user)
            .collect()
    } else {
        Vec::new()
    };
    let groups = if read_groups {
        auth::access_groups::list_groups(&state.db, org_id).await.unwrap_or_default()
    } else {
        Vec::new()
    };
    (users, members, groups)
}

/// Shared render used by GET and POST re-renders.
#[allow(clippy::too_many_arguments)]
async fn access_page_inner(
    state: WebState,
    headers: HeaderMap,
    query: Option<String>,
    error_message: Option<String>,
    values: Option<(String, String, String)>,
) -> Response {
    let ctx = match crate::context::resolve(&state, &headers, "/access").await {
        Ok(ctx) => ctx,
        Err(response) => return response,
    };
    let Some(selected) = ctx.selected.clone() else {
        return Redirect::to("/").into_response();
    };

    let can_read_users = ctx.has("user.read");
    let can_create_users = ctx.has("user.create");
    let can_reset_passwords = ctx.has("user.reset_password");
    let can_deactivate_users = ctx.has("user.deactivate");
    let can_read_members = ctx.has("org.member.read");
    let can_manage_members = ctx.has("org.member.manage");
    let can_read_groups = ctx.has("group.read");
    let can_create_groups = ctx.has("group.create");
    let can_manage_group_members = ctx.has("group.member.manage");
    let can_manage_group_permissions = ctx.has("group.permission.manage");

    let (users, members, groups) =
        access_lists(&state, selected.id, can_read_users, can_read_members, can_read_groups).await;

    // Selected group detail (?group=<id>).
    let selected_group_id =
        forms::first(&forms::raw_urlencoded_pairs(query.as_deref().unwrap_or("")), "group")
            .and_then(|g| uuid::Uuid::parse_str(g).ok());
    let group_detail = selected_group_detail(
        &state,
        selected.id,
        selected_group_id,
        can_read_groups,
        !groups.is_empty(),
    )
    .await;

    // Assignable permissions: everything held except system.admin.
    let assignable: Vec<&'static str> = types::PERMISSION_KEYS
        .iter()
        .copied()
        .filter(|key| *key != "system.admin" && ctx.has(key))
        .collect();

    // One-time temporary-password flash cookie.
    let temp_password = crate::session::read_named_cookie(&headers, TEMP_PASSWORD_COOKIE);

    let (flash_error, flash_notice) = error::flash_from_query(query.as_deref());
    let flash_notice = flash_notice.filter(|n| n != "temp_password");
    let (csrf_token, cookie) = csrf::issue(&headers);
    let mut cookies = cookie.into_iter().collect::<Vec<_>>();
    if temp_password.is_some() {
        cookies.push(clear_temp_password_cookie());
    }

    let (new_username, new_email, new_display_name) = values.unwrap_or_default();
    let template = AccessTemplate {
        shell: ShellView::new(
            "Access",
            "/access",
            &ctx.orgs,
            &ctx.selected_id(),
            &ctx.user,
            csrf_token,
            error::theme_preference(&headers),
            error_message.or(flash_error),
            flash_notice,
        ),
        can_read_users,
        can_create_users,
        can_reset_passwords,
        can_deactivate_users,
        users: users.iter().map(user_row_view).collect(),
        can_read_members,
        can_manage_members,
        members: members.iter().map(user_row_view).collect(),
        can_read_groups,
        can_create_groups,
        groups: groups
            .iter()
            .map(|group| GroupRowView {
                id: group.id.to_string(),
                slug: group.slug.clone(),
                display_name: group.display_name.clone(),
                selected: Some(group.id) == selected_group_id,
            })
            .collect(),
        group: group_detail,
        can_manage_group_members,
        can_manage_group_permissions,
        assignable_permissions: assignable,
        temp_password,
        error: None,
        new_username,
        new_email,
        new_display_name,
    };
    render_with_cookies(&template, cookies)
}

fn user_row_view(user: &db::UserRow) -> UserRowView {
    UserRowView {
        id: user.id.to_string(),
        label: user.display_name.clone().unwrap_or_else(|| user.username.clone()),
        email: user.email.clone(),
        is_active: user.is_active,
    }
}

fn grant_row_view(grant: &db::PermissionGrantRow) -> GrantRowView {
    GrantRowView {
        permission: grant.permission.clone(),
        repository: grant.repository_pattern.clone().unwrap_or_default(),
        package: grant.package_pattern.clone().unwrap_or_default(),
        artifact: grant.artifact_pattern.clone().unwrap_or_default(),
        policy: grant.policy.clone().unwrap_or_default(),
    }
}

fn blank_grant_row() -> GrantRowView {
    GrantRowView {
        permission: String::new(),
        repository: String::new(),
        package: String::new(),
        artifact: String::new(),
        policy: String::new(),
    }
}

// ---- shared mutation preamble ------------------------------------------------------

async fn preamble(
    state: &WebState,
    headers: &HeaderMap,
    form: &[u8],
) -> Result<(AppContext, Vec<(String, String)>), Response> {
    let pairs = forms::parse_pairs(form);
    if !csrf::verify_request(headers, &pairs) {
        return Err(error::csrf_rejected());
    }
    let ctx = crate::context::resolve(state, headers, "/access").await?;
    if ctx.selected.is_none() {
        return Err(Redirect::to("/").into_response());
    }
    Ok((ctx, pairs))
}

#[allow(clippy::result_large_err)]
fn parse_user_id(pairs: &[(String, String)]) -> Result<uuid::Uuid, Response> {
    let raw = forms::first(pairs, "user_id").unwrap_or("");
    uuid::Uuid::parse_str(raw).map_err(|_| error::not_found("user not found"))
}

#[allow(clippy::result_large_err)]
fn parse_group_id(pairs: &[(String, String)]) -> Result<uuid::Uuid, Response> {
    let raw = forms::first(pairs, "group_id").unwrap_or("");
    uuid::Uuid::parse_str(raw).map_err(|_| error::not_found("group not found"))
}

// ---- users -------------------------------------------------------------------------

pub async fn user_create(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    let (ctx, pairs) = match preamble(&state, &headers, &form).await {
        Ok(result) => result,
        Err(response) => return response,
    };
    let Some(org) = ctx.selected.clone() else {
        return error::internal();
    };
    let org = &org;
    if let Err(response) = authorize_org(&state, &ctx, permission("user.create"), org.id).await {
        return response;
    }

    let username = forms::first(&pairs, "username").unwrap_or("").trim().to_owned();
    let email_addr = forms::first(&pairs, "email").unwrap_or("").trim().to_lowercase();
    let display_name_raw = forms::first(&pairs, "display_name").unwrap_or("").trim().to_owned();
    let password_mode = forms::first(&pairs, "password_mode").unwrap_or("none");

    let mut field_errors: FieldErrors = FieldErrors::new();
    if !(3..=64).contains(&username.len()) {
        field_errors.insert("username", "Username must be between 3 and 64 characters.".into());
    }
    if email_addr.len() < 5 || !email_addr.contains('@') {
        field_errors.insert("email", "Enter a valid email address.".into());
    }

    if !field_errors.is_empty() {
        return access_page_inner(
            state.clone(),
            headers,
            None,
            Some(field_errors.values().next().cloned().unwrap_or_default()),
            Some((username, email_addr, display_name_raw)),
        )
        .await;
    }

    match auth::access_users::create_admin_user(
        &state.db,
        &auth::access_users::CreateAdminUserInput {
            username,
            email: email_addr,
            display_name: (!display_name_raw.is_empty()).then_some(display_name_raw),
            password_mode: if password_mode == "temporary" {
                auth::access_users::PasswordMode::Temporary
            } else {
                auth::access_users::PasswordMode::None
            },
        },
    )
    .await
    {
        Ok(outcome) => {
            audit(&state, &ctx, None, "user.create", "user", Some(outcome.user.id.to_string()));
            let mut cookies = Vec::new();
            if let Some(temp) = outcome.temporary_password {
                cookies.push(temp_password_cookie(&temp));
            }
            error::redirect_with_cookies("/access", cookies)
        }
        Err(auth::AuthError::Db(err)) if hooti_core::is_unique_violation(&err) => {
            access_page_inner(
                state,
                headers,
                None,
                Some("Username or email already taken.".to_owned()),
                None,
            )
            .await
        }
        Err(err) => {
            tracing::error!(error = %err, "admin user create failed");
            error::internal()
        }
    }
}

pub async fn user_active(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    let (ctx, pairs) = match preamble(&state, &headers, &form).await {
        Ok(result) => result,
        Err(response) => return response,
    };
    let Some(org) = ctx.selected.clone() else {
        return error::internal();
    };
    let org = &org;
    if let Err(response) = authorize_org(&state, &ctx, permission("user.deactivate"), org.id).await
    {
        return response;
    }
    let user_id = match parse_user_id(&pairs) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let active = forms::first(&pairs, "active").unwrap_or("false") == "true";
    match auth::access_users::set_user_active(&state.db, user_id, active).await {
        Ok(Some(_)) => {
            audit(
                &state,
                &ctx,
                None,
                if active { "user.reactivate" } else { "user.deactivate" },
                "user",
                Some(user_id.to_string()),
            );
            Redirect::to("/access").into_response()
        }
        Ok(None) => error::not_found("user not found"),
        Err(err) => {
            tracing::error!(error = %err, "set user active failed");
            error::internal()
        }
    }
}

pub async fn user_password_reset(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    let (ctx, pairs) = match preamble(&state, &headers, &form).await {
        Ok(result) => result,
        Err(response) => return response,
    };
    let Some(org) = ctx.selected.clone() else {
        return error::internal();
    };
    let org = &org;
    if let Err(response) =
        authorize_org(&state, &ctx, permission("user.reset_password"), org.id).await
    {
        return response;
    }
    let user_id = match parse_user_id(&pairs) {
        Ok(id) => id,
        Err(response) => return response,
    };
    match auth::access_users::set_temporary_password(&state.db, user_id).await {
        Ok(Some(temp)) => {
            audit(
                &state,
                &ctx,
                None,
                "user.password_reset_temporary",
                "user",
                Some(user_id.to_string()),
            );
            error::redirect_with_cookies("/access", vec![temp_password_cookie(&temp)])
        }
        Ok(None) => error::not_found("user not found"),
        Err(err) => {
            tracing::error!(error = %err, "temp password issue failed");
            error::internal()
        }
    }
}

// ---- org membership ------------------------------------------------------------------

pub async fn member_add(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    let (ctx, pairs) = match preamble(&state, &headers, &form).await {
        Ok(result) => result,
        Err(response) => return response,
    };
    let Some(org) = ctx.selected.clone() else {
        return error::internal();
    };
    let org = &org;
    if let Err(response) =
        authorize_org(&state, &ctx, permission("org.member.manage"), org.id).await
    {
        return response;
    }
    let user_id = match parse_user_id(&pairs) {
        Ok(id) => id,
        Err(response) => return response,
    };
    match auth::access_users::add_org_member(&state.db, org.id, user_id).await {
        Ok(()) => {
            audit(&state, &ctx, Some(org.id), "org.member.add", "org", Some(org.id.to_string()));
            Redirect::to("/access").into_response()
        }
        Err(err) => {
            tracing::error!(error = %err, "org member add failed");
            error::internal()
        }
    }
}

pub async fn member_remove(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    let (ctx, pairs) = match preamble(&state, &headers, &form).await {
        Ok(result) => result,
        Err(response) => return response,
    };
    let Some(org) = ctx.selected.clone() else {
        return error::internal();
    };
    let org = &org;
    if let Err(response) =
        authorize_org(&state, &ctx, permission("org.member.manage"), org.id).await
    {
        return response;
    }
    let user_id = match parse_user_id(&pairs) {
        Ok(id) => id,
        Err(response) => return response,
    };
    match auth::access_users::remove_org_member(&state.db, org.id, user_id).await {
        Ok(()) => {
            audit(&state, &ctx, Some(org.id), "org.member.remove", "org", Some(org.id.to_string()));
            Redirect::to("/access").into_response()
        }
        Err(err) => {
            tracing::error!(error = %err, "org member remove failed");
            error::internal()
        }
    }
}

// ---- groups --------------------------------------------------------------------------

pub async fn group_create(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    let (ctx, pairs) = match preamble(&state, &headers, &form).await {
        Ok(result) => result,
        Err(response) => return response,
    };
    let Some(org) = ctx.selected.clone() else {
        return error::internal();
    };
    let org = &org;
    if let Err(response) = authorize_org(&state, &ctx, permission("group.create"), org.id).await {
        return response;
    }
    let slug = forms::first(&pairs, "slug").unwrap_or("").trim().to_owned();
    let display_name = forms::first(&pairs, "display_name").unwrap_or("").trim().to_owned();
    if let Some(issue) = forms::validate_slug(&slug) {
        return access_page_inner(state.clone(), headers, None, Some(issue), None).await;
    }
    if display_name.is_empty() || display_name.len() > 128 {
        return access_page_inner(
            state.clone(),
            headers,
            None,
            Some("Display name must be between 1 and 128 characters.".to_owned()),
            None,
        )
        .await;
    }
    match auth::access_groups::create_group(
        &state.db,
        &auth::access_groups::CreateGroupInput {
            org_id: org.id,
            slug,
            display_name,
            description: None,
        },
    )
    .await
    {
        Ok(group) => {
            audit(&state, &ctx, Some(org.id), "group.create", "group", Some(group.id.to_string()));
            Redirect::to(&format!("/access?group={}", group.id)).into_response()
        }
        Err(auth::AuthError::Db(err)) if hooti_core::is_unique_violation(&err) => {
            access_page_inner(
                state,
                headers,
                None,
                Some("That group slug is already taken.".to_owned()),
                None,
            )
            .await
        }
        Err(err) => {
            tracing::error!(error = %err, "group create failed");
            error::internal()
        }
    }
}

pub async fn group_delete(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    let (ctx, pairs) = match preamble(&state, &headers, &form).await {
        Ok(result) => result,
        Err(response) => return response,
    };
    let Some(org) = ctx.selected.clone() else {
        return error::internal();
    };
    let org = &org;
    if let Err(response) = authorize_org(&state, &ctx, permission("group.delete"), org.id).await {
        return response;
    }
    let group_id = match parse_group_id(&pairs) {
        Ok(id) => id,
        Err(response) => return response,
    };
    match auth::access_groups::delete_group(&state.db, org.id, group_id).await {
        Ok(true) => {
            audit(&state, &ctx, Some(org.id), "group.delete", "group", Some(group_id.to_string()));
            Redirect::to("/access").into_response()
        }
        Ok(false) => error::not_found("group not found"),
        Err(err) => {
            tracing::error!(error = %err, "group delete failed");
            error::internal()
        }
    }
}

async fn group_in_org(
    state: &WebState,
    org_id: uuid::Uuid,
    group_id: uuid::Uuid,
) -> Result<db::GroupRow, Response> {
    auth::access_groups::get_group_in_org(&state.db, org_id, group_id)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "group lookup failed");
            error::internal()
        })?
        .ok_or_else(|| error::not_found("group not found"))
}

pub async fn group_member_add(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    let (ctx, pairs) = match preamble(&state, &headers, &form).await {
        Ok(result) => result,
        Err(response) => return response,
    };
    let Some(org) = ctx.selected.clone() else {
        return error::internal();
    };
    let org = &org;
    if let Err(response) =
        authorize_org(&state, &ctx, permission("group.member.manage"), org.id).await
    {
        return response;
    }
    let group_id = match parse_group_id(&pairs) {
        Ok(id) => id,
        Err(response) => return response,
    };
    if let Err(response) = group_in_org(&state, org.id, group_id).await {
        return response;
    }
    let user_id = match parse_user_id(&pairs) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let principal = ctx.user.principal();
    match auth::access_groups::add_group_member(&state.db, org.id, group_id, user_id, &principal)
        .await
    {
        Ok(Ok(())) => {
            audit(
                &state,
                &ctx,
                Some(org.id),
                "group.member.add",
                "group",
                Some(group_id.to_string()),
            );
            Redirect::to(&format!("/access?group={group_id}")).into_response()
        }
        Ok(Err(err)) => error::bad_request_banner(&err.to_string()),
        Err(err) => {
            tracing::error!(error = %err, "group member add failed");
            error::internal()
        }
    }
}

pub async fn group_member_remove(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    let (ctx, pairs) = match preamble(&state, &headers, &form).await {
        Ok(result) => result,
        Err(response) => return response,
    };
    let Some(org) = ctx.selected.clone() else {
        return error::internal();
    };
    let org = &org;
    if let Err(response) =
        authorize_org(&state, &ctx, permission("group.member.manage"), org.id).await
    {
        return response;
    }
    let group_id = match parse_group_id(&pairs) {
        Ok(id) => id,
        Err(response) => return response,
    };
    if let Err(response) = group_in_org(&state, org.id, group_id).await {
        return response;
    }
    let user_id = match parse_user_id(&pairs) {
        Ok(id) => id,
        Err(response) => return response,
    };
    match auth::access_groups::remove_group_member(&state.db, org.id, group_id, user_id).await {
        Ok(()) => {
            audit(
                &state,
                &ctx,
                Some(org.id),
                "group.member.remove",
                "group",
                Some(group_id.to_string()),
            );
            Redirect::to(&format!("/access?group={group_id}")).into_response()
        }
        Err(err) => {
            tracing::error!(error = %err, "group member remove failed");
            error::internal()
        }
    }
}

/// Parse the parallel-array grant editor into typed inputs. Rows with an empty
/// permission are removals (skipped); rows with an unknown permission are
/// validation errors.
pub fn parse_grant_rows(pairs: &[(String, String)]) -> Result<Vec<ParsedGrantRow>, String> {
    let perms = forms::array_values(pairs, "perm_key");
    let repos = forms::array_values(pairs, "repo_pattern");
    let pkgs = forms::array_values(pairs, "package_pattern");
    let arts = forms::array_values(pairs, "artifact_pattern");
    let pols = forms::array_values(pairs, "policy_pattern");

    let mut rows = Vec::new();
    for (index, perm_raw) in perms.iter().enumerate() {
        let perm = perm_raw.trim();
        if perm.is_empty() {
            continue; // row removed in the editor
        }
        let pattern = |values: &[&str]| -> Option<String> {
            values.get(index).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
        };
        rows.push(ParsedGrantRow {
            permission: std::str::FromStr::from_str(perm)
                .map_err(|_| format!("Unknown permission '{perm}'."))?,
            repository: pattern(&repos),
            package: pattern(&pkgs),
            artifact: pattern(&arts),
            policy: pattern(&pols),
        });
    }
    Ok(rows)
}

#[derive(Debug, Clone)]
pub struct ParsedGrantRow {
    pub permission: types::PermissionKey,
    pub repository: Option<String>,
    pub package: Option<String>,
    pub artifact: Option<String>,
    pub policy: Option<String>,
}

pub async fn group_permissions_replace(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    let (ctx, pairs) = match preamble(&state, &headers, &form).await {
        Ok(result) => result,
        Err(response) => return response,
    };
    let Some(org) = ctx.selected.clone() else {
        return error::internal();
    };
    let org = &org;
    if let Err(response) =
        authorize_org(&state, &ctx, permission("group.permission.manage"), org.id).await
    {
        return response;
    }
    let group_id = match parse_group_id(&pairs) {
        Ok(id) => id,
        Err(response) => return response,
    };
    if let Err(response) = group_in_org(&state, org.id, group_id).await {
        return response;
    }

    let rows = match parse_grant_rows(&pairs) {
        Ok(rows) => rows,
        Err(message) => {
            return access_page_inner(
                state.clone(),
                headers,
                Some(format!("group={group_id}")),
                Some(message),
                None,
            )
            .await;
        }
    };

    // Assignable check: every granted key minus system.admin must be held by
    // the caller (TS assignablePermissions semantics).
    for row in &rows {
        if row.permission.as_str() == "system.admin" {
            return access_page_inner(
                state.clone(),
                headers,
                Some(format!("group={group_id}")),
                Some("system.admin cannot be assigned.".to_owned()),
                None,
            )
            .await;
        }
        if !ctx.has(row.permission.as_str()) {
            return access_page_inner(
                state.clone(),
                headers,
                Some(format!("group={group_id}")),
                Some(format!("You cannot assign '{}'.", row.permission)),
                None,
            )
            .await;
        }
    }

    let inputs: Vec<auth::permission_grants::CreatePermissionGrantInput> = rows
        .iter()
        .map(|row| auth::permission_grants::CreatePermissionGrantInput {
            org_id: Some(org.id),
            user_id: None,
            group_id: Some(group_id),
            token_id: None,
            permission: row.permission.as_str().to_owned(),
            repository_id: None,
            repository_pattern: row.repository.clone(),
            package_pattern: row.package.clone(),
            artifact_pattern: row.artifact.clone(),
            policy: row.policy.clone(),
            token_target: None,
            target_token_id: None,
            granted_by_user_id: Some(ctx.user.user_id),
            source: Some("ui".to_owned()),
        })
        .collect();

    match auth::permission_grants::replace_subject_permission_grants(
        &state.db,
        auth::permission_grants::GrantSubject::Group(group_id),
        auth::permission_grants::OrgFilter::Org(org.id),
        &inputs,
    )
    .await
    {
        Ok(()) => {
            audit(
                &state,
                &ctx,
                Some(org.id),
                "group.permission.replace",
                "group",
                Some(group_id.to_string()),
            );
            Redirect::to(&format!("/access?group={group_id}")).into_response()
        }
        Err(err) => {
            tracing::error!(error = %err, "grant replacement failed");
            error::internal()
        }
    }
}
