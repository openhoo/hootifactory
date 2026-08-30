//! Header controls: organization switcher + theme cycle endpoints. The theme
//! itself is client-side (theme.js); this endpoint just persists the cookie
//! for no-FOUC server rendering.

use axum::extract::{RawForm, State};
use axum::http::HeaderMap;
use axum::response::Response;

use crate::csrf;
use crate::error::{self, render_with_cookies};
use crate::forms;
use crate::state::WebState;

/// POST /ui/org-switch — validate membership, set `hoot_org`, redirect back.
pub async fn org_switch(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    let pairs = forms::parse_pairs(&form);
    if !csrf::verify_request(&headers, &pairs) {
        return error::csrf_rejected();
    }
    let ctx = match crate::context::resolve(&state, &headers, "/").await {
        Ok(ctx) => ctx,
        Err(response) => return response,
    };
    let requested = forms::first(&pairs, "org").unwrap_or("");
    let valid = ctx.orgs.iter().any(|org| org.id.to_string() == requested);
    let back = session_safe(forms::first(&pairs, "returnTo"));

    let mut cookies = Vec::new();
    if valid {
        cookies.push(org_cookie(requested));
    }
    error::redirect_with_cookies(&back, cookies)
}

/// POST /ui/theme — persist `hoot_theme` for server-side no-FOUC rendering.
pub async fn theme_switch(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    let _ = &state;
    let pairs = forms::parse_pairs(&form);
    if !csrf::verify_request(&headers, &pairs) {
        return error::csrf_rejected();
    }
    let preference = match forms::first(&pairs, "theme") {
        Some("light") => "light",
        Some("dark") => "dark",
        _ => "system",
    };
    let back = session_safe(forms::first(&pairs, "returnTo"));
    let cookie = format!("hoot_theme={preference}; Path=/; Max-Age=31536000; SameSite=Lax");
    error::redirect_with_cookies(&back, vec![cookie])
}

fn session_safe(raw: Option<&str>) -> String {
    crate::session::safe_return_to(raw)
}

fn org_cookie(id: &str) -> String {
    format!("hoot_org={id}; Path=/; Max-Age=31536000; SameSite=Lax")
}

/// POST /ui/first-org — CreateFirstOrg interstitial submit.
pub async fn first_org(
    State(state): State<WebState>,
    headers: HeaderMap,
    RawForm(form): RawForm,
) -> Response {
    if !state.env.auth.allow_org_creation {
        return error::forbidden("organization creation is disabled");
    }
    let pairs = forms::parse_pairs(&form);
    if !csrf::verify_request(&headers, &pairs) {
        return error::csrf_rejected();
    }
    let user = match crate::session::require_user(&state, &headers, "/").await {
        Ok(user) => user,
        Err(response) => return response,
    };
    // Zero-org users only: anyone with an existing org never sees this form.
    let orgs = auth::organizations::list_accessible_orgs(&state.db, user.user_id)
        .await
        .unwrap_or_default();
    if !orgs.is_empty() {
        return error::redirect_with_cookies("/", Vec::new());
    }

    let slug_raw = forms::first(&pairs, "slug").unwrap_or("").trim().to_owned();
    let display_name_raw = forms::first(&pairs, "display_name").unwrap_or("").trim().to_owned();

    let display_name_for_err = display_name_raw.clone();
    let re_render = |message: String| {
        first_org_page(&state, &user, message, slug_raw.clone(), display_name_for_err.clone())
    };

    if let Some(issue) = crate::forms::validate_slug(&slug_raw) {
        return re_render(issue);
    }
    if display_name_raw.is_empty() || display_name_raw.len() > 128 {
        return re_render("Display name must be between 1 and 128 characters.".to_owned());
    }

    match auth::create_organization_with_owner(
        &state.db,
        &auth::organizations::CreateOrganizationInput {
            slug: slug_raw.clone(),
            display_name: display_name_raw,
            description: None,
            owner_user_id: user.user_id,
        },
    )
    .await
    {
        Ok(org) => {
            tracing::info!(org_id = %org.id, "first organization created");
            let cookie = format!("hoot_org={}; Path=/; Max-Age=31536000; SameSite=Lax", org.id);
            error::redirect_with_cookies("/", vec![cookie])
        }
        Err(auth::AuthError::Db(err)) if hooti_core::is_unique_violation(&err) => {
            re_render("That slug is already taken.".to_owned())
        }
        Err(err) => {
            tracing::error!(error = %err, "first org creation failed");
            error::internal()
        }
    }
}

fn first_org_page(
    state: &WebState,
    user: &crate::state::UserCtx,
    message: String,
    slug_value: String,
    display_name_value: String,
) -> Response {
    let _ = user;
    let headers = HeaderMap::new();
    let (token, cookie) = csrf::issue(&headers);
    let template = crate::templates::FirstOrgTemplate {
        auth: crate::templates::AuthView {
            title: "Create your organization",
            subtitle: "",
            heading: "Create your organization",
            submit_label: "Create organization",
            csrf_token: token,
            theme_label: "\u{25D0} System",
            error: Some(message),
            notice: None,
            registration_allowed: state.env.auth.allow_registration,
            oidc_enabled: false,
            oidc_name: state.env.oidc.name.clone(),
            return_to: "/".to_owned(),
        },
        slug_value,
        display_name_value,
    };
    let mut response = render_with_cookies(&template, cookie.into_iter().collect());
    *response.status_mut() = axum::http::StatusCode::BAD_REQUEST;
    response
}
