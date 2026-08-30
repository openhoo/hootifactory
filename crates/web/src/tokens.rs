//! API-token management page: list, create (with one-time secret banner) and
//! revoke. Authorization mirrors `/api/v1` token routes (`token.read`,
//! `token.create`, `token.revoke` on the organization resource).

use axum::extract::{RawForm, RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};

use crate::context::AppContext;
use crate::csrf;
use crate::error::{self, render_with_cookies};
use crate::forms;
use crate::grants::{grant_needs_repository, grant_options_for};
use crate::state::WebState;
use crate::templates::{ShellView, TokenRowView, TokensTemplate};

fn org_resource(org_id: uuid::Uuid) -> types::ResourceRef {
    types::ResourceRef {
        r#type: types::ResourceType::Org,
        org_id: Some(org_id.to_string()),
        ..types::ResourceRef::system()
    }
}

async fn authorize(
    state: &WebState,
    ctx: &AppContext,
    permission: types::PermissionKey,
    org_id: uuid::Uuid,
) -> Result<(), Response> {
    let principal = ctx.user.principal();
    match auth::authorize_permission(&state.db, &principal, permission, &org_resource(org_id)).await
    {
        Ok(decision) if decision.allowed => Ok(()),
        Ok(_) => Err(error::forbidden("You lack the required token permission.")),
        Err(err) => {
            tracing::error!(error = %err, "token authorize failed");
            Err(error::internal())
        }
    }
}

/// Serialize a wire grant into its display summary (TS `grantsSummary` over
/// camelCase scopes).
#[must_use]
pub fn token_grants_summary(grants: &[types::TokenGrant]) -> String {
    if grants.is_empty() {
        return "no grants".to_owned();
    }
    grants
        .iter()
        .map(|grant| {
            let mut label = grant.permission.as_str().to_owned();
            let scopes_json = serde_json::to_value(grant).unwrap_or(serde_json::Value::Null);
            let mut scopes: Vec<String> = Vec::new();
            for key in ["repository", "package", "artifact", "policy", "tokenTarget", "tokenId"] {
                if let Some(value) = scopes_json.get(key).and_then(|v| v.as_str())
                    && !value.is_empty()
                {
                    scopes.push(value.to_owned());
                }
            }
            if !scopes.is_empty() {
                label.push_str(&format!(" ({})", scopes.join(", ")));
            }
            label
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn page(view: TokensTemplate, cookie: Option<String>) -> Response {
    render_with_cookies(&view, cookie.into_iter().collect())
}

fn build_shell(headers: &HeaderMap, ctx: &AppContext) -> (ShellView, Option<String>) {
    let (csrf_token, cookie) = csrf::issue(headers);
    (
        ShellView::new(
            "API Tokens",
            "/tokens",
            &ctx.orgs,
            &ctx.selected_id(),
            &ctx.user,
            csrf_token,
            error::theme_preference(headers),
            None,
            None,
        ),
        cookie,
    )
}

// ---- GET /tokens ----------------------------------------------------------------

pub async fn tokens_page(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let ctx = match crate::context::resolve(&state, &headers, "/tokens").await {
        Ok(ctx) => ctx,
        Err(response) => return response,
    };
    let Some(selected) = ctx.selected.clone() else {
        return Redirect::to("/").into_response();
    };
    if let Err(response) = authorize(&state, &ctx, permission("token.read"), selected.id).await {
        return response;
    }

    let tokens = auth::tokens::list_org_tokens(&state.db, selected.id).await.unwrap_or_default();
    let can_see_owners = ctx.has("token.read");
    let options: Vec<String> =
        grant_options_for(ctx.permissions()).into_iter().map(str::to_owned).collect();

    let (flash_error, flash_notice) = error::flash_from_query(query.as_deref());
    let (shell, cookie) = build_shell(&headers, &ctx);
    let _ = (flash_error, flash_notice);
    let template = TokensTemplate {
        shell,
        tokens: tokens
            .iter()
            .map(|entry| TokenRowView {
                id: entry.token.id.to_string(),
                name: entry.token.name.clone(),
                owner_label: entry
                    .owner_username
                    .clone()
                    .or_else(|| entry.token.owner_user_id.map(|id| id.to_string()))
                    .unwrap_or_else(|| "system".to_owned()),
                prefix: entry.token.token_prefix.clone(),
                type_label: entry.token.r#type.as_str().to_owned(),
                grants_summary: token_grants_summary(&entry.grants),
                expires_label: entry
                    .token
                    .expires_at
                    .map(|expiry| expiry.format("%Y-%m-%d").to_string())
                    .unwrap_or_else(|| "never".to_owned()),
                revoked: entry.token.revoked_at.is_some(),
            })
            .collect(),
        can_see_owners,
        grant_options: options.clone(),
        selected_permission: options.first().cloned().unwrap_or_default(),
        name_value: String::new(),
        pattern_value: String::new(),
        expiry_days_value: String::new(),
        secret: None,
        error: None,
        show_pattern_field: true,
    };
    page(template, cookie)
}

#[must_use]
fn permission(key: &'static str) -> types::PermissionKey {
    use std::str::FromStr;
    types::PermissionKey::from_str(key).unwrap_or(types::PermissionKey::SystemAdmin)
}

// ---- POST /tokens/create ---------------------------------------------------------

struct TokenCreateValues {
    name: String,
    permission: String,
    pattern: String,
    expiry_days: String,
}

fn token_create_values(pairs: &[(String, String)]) -> TokenCreateValues {
    TokenCreateValues {
        name: forms::first(pairs, "name").unwrap_or("").trim().to_owned(),
        permission: forms::first(pairs, "permission").unwrap_or("").trim().to_owned(),
        pattern: forms::first(pairs, "repository_pattern").unwrap_or("").trim().to_owned(),
        expiry_days: forms::first(pairs, "expiry_days").unwrap_or("").trim().to_owned(),
    }
}

fn validate_token_create(
    values: &TokenCreateValues,
    options: &[String],
) -> Result<(types::TokenGrant, Option<chrono::DateTime<chrono::Utc>>), String> {
    if values.name.is_empty() {
        return Err("Token name is required.".to_owned());
    }
    if values.name.len() > 256 {
        return Err("Token name must be 256 characters or fewer.".to_owned());
    }
    if !options.iter().any(|option| option == &values.permission) {
        return Err("Choose one of your grantable permissions.".to_owned());
    }
    if grant_needs_repository(&values.permission) && values.pattern.is_empty() {
        return Err("Repository pattern is required for scoped permissions.".to_owned());
    }
    let days = forms::optional_positive_int(&values.expiry_days)?;
    let grant_json = if grant_needs_repository(&values.permission) {
        serde_json::json!({ "permission": values.permission, "repository": values.pattern })
    } else {
        serde_json::json!({ "permission": values.permission })
    };
    let grant = serde_json::from_value(grant_json).map_err(|err| {
        tracing::error!(error = %err, "grant encode failed");
        "Token grant is invalid.".to_owned()
    })?;
    let expires_at = days.map(|days| chrono::Utc::now() + chrono::Duration::days(days));
    Ok((grant, expires_at))
}

async fn render_created_token(
    state: &WebState,
    headers: &HeaderMap,
    ctx: &AppContext,
    org_id: uuid::Uuid,
    options: Vec<String>,
    token: &db::ApiTokenRow,
    secret: String,
) -> Response {
    let entry = auth::AuditEntry {
        org_id: Some(org_id),
        action: "token.create".to_owned(),
        result: types::AuditResult::Success,
        resource_type: Some("token".to_owned()),
        resource_id: Some(token.id.to_string()),
        ip: None,
        detail: Some(serde_json::json!({ "name": token.name })),
        principal: Some(ctx.user.principal()),
    };
    if let Err(err) = auth::write_audit(&state.db, &entry).await {
        tracing::warn!(error = %err, "token audit failed");
    }
    let tokens = auth::tokens::list_org_tokens(&state.db, org_id).await.unwrap_or_default();
    let (shell, cookie) = build_shell(headers, ctx);
    page(
        TokensTemplate {
            shell,
            tokens: tokens.iter().map(token_row_view).collect(),
            can_see_owners: ctx.has("token.read"),
            grant_options: options.clone(),
            selected_permission: options.first().cloned().unwrap_or_default(),
            name_value: String::new(),
            pattern_value: String::new(),
            expiry_days_value: String::new(),
            secret: Some(secret),
            error: None,
            show_pattern_field: true,
        },
        cookie,
    )
}

pub async fn token_create(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    let pairs = forms::parse_pairs(&form);
    if !csrf::verify_request(&headers, &pairs) {
        return error::csrf_rejected();
    }
    let ctx = match crate::context::resolve(&state, &headers, "/tokens").await {
        Ok(ctx) => ctx,
        Err(response) => return response,
    };
    let Some(selected) = ctx.selected.clone() else {
        return Redirect::to("/").into_response();
    };
    if let Err(response) = authorize(&state, &ctx, permission("token.create"), selected.id).await {
        return response;
    }

    let options: Vec<String> =
        grant_options_for(ctx.permissions()).into_iter().map(str::to_owned).collect();
    let values = token_create_values(&pairs);
    let (grant, expires_at) = match validate_token_create(&values, &options) {
        Ok(validated) => validated,
        Err(message) => {
            return render_tokens_with_error(
                &state,
                &headers,
                &ctx,
                &options,
                message,
                values.name,
                values.pattern,
                values.expiry_days,
            )
            .await;
        }
    };

    let input = auth::tokens::CreateTokenInput {
        org_id: selected.id,
        owner_user_id: Some(ctx.user.user_id),
        name: values.name.clone(),
        token_type: None,
        grants: vec![grant],
        expires_at,
    };
    match auth::tokens::create_api_token(&state.db, &input).await {
        Ok((token, secret)) => {
            render_created_token(&state, &headers, &ctx, selected.id, options, &token, secret).await
        }
        Err(err) => {
            tracing::error!(error = %err, "token creation failed");
            render_tokens_with_error(
                &state,
                &headers,
                &ctx,
                &options,
                "Token creation failed; please try again.".to_owned(),
                values.name,
                values.pattern,
                values.expiry_days,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn render_tokens_with_error(
    state: &WebState,
    headers: &HeaderMap,
    ctx: &AppContext,
    options: &[String],
    message: String,
    name_value: String,
    pattern_value: String,
    expiry_days_value: String,
) -> Response {
    let tokens = match ctx.selected.as_ref() {
        Some(org) => auth::tokens::list_org_tokens(&state.db, org.id).await.unwrap_or_default(),
        None => Vec::new(),
    };
    let (shell, cookie) = build_shell(headers, ctx);
    let template = TokensTemplate {
        shell,
        tokens: tokens.iter().map(token_row_view).collect(),
        can_see_owners: ctx.has("token.read"),
        grant_options: options.to_vec(),
        selected_permission: options.first().cloned().unwrap_or_default(),
        name_value,
        pattern_value,
        expiry_days_value,
        secret: None,
        error: Some(message),
        show_pattern_field: true,
    };
    page(template, cookie)
}

fn token_row_view(entry: &auth::tokens::ApiTokenWithOwner) -> TokenRowView {
    TokenRowView {
        id: entry.token.id.to_string(),
        name: entry.token.name.clone(),
        owner_label: entry
            .owner_username
            .clone()
            .or_else(|| entry.token.owner_user_id.map(|id| id.to_string()))
            .unwrap_or_else(|| "system".to_owned()),
        prefix: entry.token.token_prefix.clone(),
        type_label: entry.token.r#type.as_str().to_owned(),
        grants_summary: token_grants_summary(&entry.grants),
        expires_label: entry
            .token
            .expires_at
            .map(|expiry| expiry.format("%Y-%m-%d").to_string())
            .unwrap_or_else(|| "never".to_owned()),
        revoked: entry.token.revoked_at.is_some(),
    }
}

// ---- POST /tokens/revoke ----------------------------------------------------------

async fn owned_token(
    state: &WebState,
    token_id: uuid::Uuid,
    org_id: uuid::Uuid,
) -> Result<db::ApiTokenRow, Response> {
    let token = match auth::tokens::get_api_token_by_id(&state.db, token_id).await {
        Ok(Some(token)) => token,
        Ok(None) => return Err(error::not_found("token not found")),
        Err(err) => {
            tracing::error!(error = %err, "token lookup failed");
            return Err(error::internal());
        }
    };
    if token.org_id != org_id {
        return Err(error::not_found("token not found"));
    }
    Ok(token)
}

async fn revoke_token_for_user(
    state: &WebState,
    ctx: &AppContext,
    org_id: uuid::Uuid,
    token_id: uuid::Uuid,
) -> Response {
    let actor = auth::tokens::TokenActor { user_id: Some(ctx.user.user_id), ..Default::default() };
    if let Err(err) = auth::tokens::revoke_token(&state.db, token_id, actor, None).await {
        tracing::error!(error = %err, "token revocation failed");
        return error::internal();
    }
    let entry = auth::AuditEntry {
        org_id: Some(org_id),
        action: "token.revoke".to_owned(),
        result: types::AuditResult::Success,
        resource_type: Some("token".to_owned()),
        resource_id: Some(token_id.to_string()),
        ip: None,
        detail: Some(serde_json::json!({})),
        principal: Some(ctx.user.principal()),
    };
    if let Err(err) = auth::write_audit(&state.db, &entry).await {
        tracing::warn!(error = %err, "revoke audit failed");
    }
    Redirect::to("/tokens").into_response()
}

pub async fn token_revoke(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    let pairs = forms::parse_pairs(&form);
    if !csrf::verify_request(&headers, &pairs) {
        return error::csrf_rejected();
    }
    let ctx = match crate::context::resolve(&state, &headers, "/tokens").await {
        Ok(ctx) => ctx,
        Err(response) => return response,
    };
    let Some(selected) = ctx.selected.clone() else {
        return Redirect::to("/").into_response();
    };
    if let Err(response) = authorize(&state, &ctx, permission("token.revoke"), selected.id).await {
        return response;
    }
    let raw = forms::first(&pairs, "token_id").unwrap_or("");
    let Ok(token_id) = uuid::Uuid::parse_str(raw) else {
        return error::not_found("token not found");
    };
    if let Err(response) = owned_token(&state, token_id, selected.id).await {
        return response;
    }
    revoke_token_for_user(&state, &ctx, selected.id, token_id).await
}
