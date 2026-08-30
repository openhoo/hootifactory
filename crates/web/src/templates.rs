//! Askama view models. Every app page embeds [`ShellView`] (the AppShell
//! chrome renders from it); auth pages embed [`AuthView`]. All dates and
//! labels are pre-formatted here so templates stay logic-free.

use askama::Template;

use crate::state::UserCtx;

/// One sidebar entry (`NAV` in TS app-shell).
#[derive(Debug, Clone)]
pub struct NavItem {
    pub href: &'static str,
    pub label: &'static str,
    pub active: bool,
}

/// Org switcher option: `DisplayName (n)` label parity.
#[derive(Debug, Clone)]
pub struct OrgOption {
    pub id: String,
    pub label: String,
    pub selected: bool,
}

impl OrgOption {
    #[must_use]
    pub fn from_accessible(org: &auth::organizations::AccessibleOrg, selected_id: &str) -> Self {
        Self {
            id: org.id.to_string(),
            label: format!("{} ({})", org.display_name, org.permissions.len()),
            selected: org.id.to_string() == selected_id,
        }
    }
}

/// AppShell chrome data shared by every authenticated page.
#[derive(Debug)]
pub struct ShellView {
    pub title: String,
    pub nav: Vec<NavItem>,
    pub orgs: Vec<OrgOption>,
    pub selected_org_id: String,
    pub user_label: String,
    pub csrf_token: String,
    pub theme_label: &'static str,
    pub flash_error: Option<String>,
    pub flash_notice: Option<String>,
}

impl ShellView {
    /// Build the chrome for one page.
    /// Build the chrome for one page. `active` picks the highlighted nav item.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        title: &str,
        active: &str,
        orgs: &[auth::organizations::AccessibleOrg],
        selected_org_id: &str,
        user: &UserCtx,
        csrf_token: String,
        theme: &'static str,
        flash_error: Option<String>,
        flash_notice: Option<String>,
    ) -> Self {
        let entries: [(&'static str, &'static str); 4] = [
            ("/", "Dashboard"),
            ("/repositories", "Repositories"),
            ("/tokens", "API Tokens"),
            ("/access", "Access"),
        ];
        Self {
            title: format!("{title} — Hootifactory"),
            nav: entries
                .into_iter()
                .map(|(href, label)| NavItem { href, label, active: href == active })
                .collect(),
            orgs: orgs.iter().map(|org| OrgOption::from_accessible(org, selected_org_id)).collect(),
            selected_org_id: selected_org_id.to_owned(),
            user_label: user.label().to_owned(),
            csrf_token,
            theme_label: match theme {
                "light" => "\u{2600} Light",
                "dark" => "\u{263E} Dark",
                _ => "\u{25D0} System",
            },
            flash_error,
            flash_notice,
        }
    }
}

/// Centered-card shell data for auth pages.
#[derive(Debug)]
pub struct AuthView {
    pub title: &'static str,
    pub subtitle: &'static str,
    pub heading: &'static str,
    pub submit_label: &'static str,
    pub csrf_token: String,
    pub theme_label: &'static str,
    pub error: Option<String>,
    pub notice: Option<String>,
    pub registration_allowed: bool,
    pub oidc_enabled: bool,
    pub oidc_name: String,
    pub return_to: String,
}

impl AuthView {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        state: &crate::state::WebState,
        csrf_token: String,
        title: &'static str,
        subtitle: &'static str,
        heading: &'static str,
        submit_label: &'static str,
        error: Option<String>,
        notice: Option<String>,
        return_to: String,
    ) -> Self {
        let oidc_enabled = auth::oidc::provider_config_from_env(&state.env).is_some();
        Self {
            title,
            subtitle,
            heading,
            submit_label,
            csrf_token,
            theme_label: "\u{25D0} System",
            error,
            notice,
            registration_allowed: state.env.auth.allow_registration,
            oidc_enabled,
            oidc_name: state.env.oidc.name.clone(),
            return_to,
        }
    }
}

// ---- shared row views ---------------------------------------------------------

#[derive(Debug, Clone)]
pub struct RepoLite {
    pub id: String,
    pub name: String,
    pub module_id: String,
    pub kind: &'static str,
    pub visibility: &'static str,
}

impl From<&db::RepositoryRow> for RepoLite {
    fn from(row: &db::RepositoryRow) -> Self {
        Self {
            id: row.id.to_string(),
            name: row.name.clone(),
            module_id: row.module_id.clone(),
            kind: kind_label(&row.kind),
            visibility: visibility_label(&row.visibility),
        }
    }
}

#[must_use]
pub fn kind_label(kind: &db::RepoKind) -> &'static str {
    match kind {
        db::RepoKind::Hosted => "hosted",
        db::RepoKind::Proxy => "proxy",
        db::RepoKind::Virtual => "virtual",
    }
}

#[must_use]
pub fn visibility_label(visibility: &db::Visibility) -> &'static str {
    match visibility {
        db::Visibility::Private => "private",
        db::Visibility::Public => "public",
    }
}

#[must_use]
pub fn parse_visibility(raw: &str) -> types::Visibility {
    if raw.eq_ignore_ascii_case("public") {
        types::Visibility::Public
    } else {
        types::Visibility::Private
    }
}

#[must_use]
pub fn parse_kind(raw: &str) -> types::RepoKind {
    match raw {
        "proxy" | "Proxy" => types::RepoKind::Proxy,
        "virtual" | "Virtual" => types::RepoKind::Virtual,
        _ => types::RepoKind::Hosted,
    }
}

// ---- pages ---------------------------------------------------------------------

#[derive(Template)]
#[template(path = "login.html")]
#[derive(Debug)]
pub struct LoginTemplate {
    pub auth: AuthView,
    pub username_value: String,
}

#[derive(Template)]
#[template(path = "register.html")]
#[derive(Debug)]
pub struct RegisterTemplate {
    pub auth: AuthView,
    pub username_value: String,
    pub email_value: String,
}

#[derive(Template)]
#[template(path = "forgot_password.html")]
#[derive(Debug)]
pub struct ForgotPasswordTemplate {
    pub auth: AuthView,
    pub sent: bool,
    pub email_value: String,
}

#[derive(Template)]
#[template(path = "reset_password.html")]
#[derive(Debug)]
pub struct ResetPasswordTemplate {
    pub auth: AuthView,
    pub token_present: bool,
    pub token_value: String,
}

#[derive(Template)]
#[template(path = "first_org.html")]
#[derive(Debug)]
pub struct FirstOrgTemplate {
    pub auth: AuthView,
    pub slug_value: String,
    pub display_name_value: String,
}

/// Stat card: modules-in-use chips.
#[derive(Debug, Clone)]
pub struct ModuleCount {
    pub module_id: String,
    pub count: u64,
}

#[derive(Debug, Clone)]
pub struct QuickLink {
    pub href: String,
    pub label: String,
}

#[derive(Template)]
#[template(path = "dashboard.html")]
#[derive(Debug)]
pub struct DashboardTemplate {
    pub shell: ShellView,
    pub repo_count: i64,
    pub module_counts: Vec<ModuleCount>,
    pub org_display_name: String,
    pub permissions_count: usize,
    pub recent_repos: Vec<RepoLite>,
    pub quick_links: Vec<QuickLink>,
}

#[derive(Template)]
#[template(path = "repositories.html")]
#[derive(Debug)]
pub struct RepositoriesTemplate {
    pub shell: ShellView,
    pub repos: Vec<RepoLite>,
    pub total: i64,
    pub shown: usize,
    pub page: i64,
    pub has_prev: bool,
    pub has_next: bool,
    pub prev_url: String,
    pub next_url: String,
    pub q: String,
}

/// Format dropdown option derived from a registered plugin descriptor.
#[derive(Debug)]
pub struct ModuleOption {
    pub id: String,
    pub display_name: String,
    pub mount_segment: String,
    pub proxyable: bool,
    pub virtualizable: bool,
}

#[derive(Template)]
#[template(path = "repository_new.html")]
#[derive(Debug)]
pub struct NewRepositoryTemplate {
    pub shell: ShellView,
    pub modules: Vec<ModuleOption>,
    pub module_value: String,
    pub kind_value: &'static str,
    pub visibility_value: &'static str,
    pub name_value: String,
    pub description_value: String,
    pub error_module: Option<String>,
    pub error_name: Option<String>,
    pub error_description: Option<String>,
    pub error_general: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PackageView {
    pub name: String,
    pub latest_version: Option<String>,
    pub version_count: i64,
    pub size_label: String,
    pub updated_label: String,
}

#[derive(Debug, Clone)]
pub struct ArtifactView {
    pub digest_short: String,
    pub name_label: String,
    pub version_label: String,
    pub state: String,
    pub created_label: String,
}

#[derive(Debug, Clone)]
pub struct UpstreamView {
    pub url: String,
    pub priority: i32,
}

#[derive(Debug, Clone)]
pub struct MemberView {
    pub member_repo_id: String,
    pub member_name: String,
    pub position: i32,
}

#[derive(Debug)]
pub struct RetentionView {
    pub keep_last_n: Option<i64>,
    pub max_age_days: Option<i64>,
    pub tag_pattern: Option<String>,
}

#[derive(Debug)]
pub struct QuotaView {
    pub storage_used: String,
    pub storage_max: String,
    pub artifacts_used: u64,
    pub artifacts_max: String,
}

#[derive(Debug, Clone)]
pub struct Snippet {
    pub title: String,
    pub code: String,
}

#[derive(Template)]
#[template(path = "repository_detail.html")]
#[derive(Debug)]
pub struct RepositoryDetailTemplate {
    pub shell: ShellView,
    pub repo: RepoLite,
    pub description: String,
    pub mount_path: String,
    pub package_total: i64,
    pub packages: Vec<PackageView>,
    pub artifact_total: i64,
    pub artifacts: Vec<ArtifactView>,
    pub snippets: Vec<Snippet>,
    pub can_manage: bool,
    pub can_retention: bool,
    pub is_proxyable: bool,
    pub is_virtualizable: bool,
    pub upstreams: Vec<UpstreamView>,
    pub members: Vec<MemberView>,
    pub retention: Option<RetentionView>,
    pub quota: QuotaView,
    /// Same-org hosted repos of the same module, for the member picker.
    pub member_candidates: Vec<RepoLite>,
    // Settings form re-render values/errors.
    pub settings_name: String,
    pub settings_description: String,
    pub settings_visibility: &'static str,
    pub settings_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TokenRowView {
    pub id: String,
    pub name: String,
    pub owner_label: String,
    pub prefix: String,
    pub type_label: String,
    pub grants_summary: String,
    pub expires_label: String,
    pub revoked: bool,
}

#[derive(Template)]
#[template(path = "tokens.html")]
#[derive(Debug)]
pub struct TokensTemplate {
    pub shell: ShellView,
    pub tokens: Vec<TokenRowView>,
    pub can_see_owners: bool,
    pub grant_options: Vec<String>,
    pub selected_permission: String,
    pub name_value: String,
    pub pattern_value: String,
    pub expiry_days_value: String,
    pub secret: Option<String>,
    pub error: Option<String>,
    pub show_pattern_field: bool,
}

#[derive(Debug, Clone)]
pub struct UserRowView {
    pub id: String,
    pub label: String,
    pub email: String,
    pub is_active: bool,
}

#[derive(Debug, Clone)]
pub struct GroupRowView {
    pub id: String,
    pub slug: String,
    pub display_name: String,
    pub selected: bool,
}

/// Editable grant row for the replace-all editor.
#[derive(Debug, Clone)]
pub struct GrantRowView {
    pub permission: String,
    pub repository: String,
    pub package: String,
    pub artifact: String,
    pub policy: String,
}

#[derive(Debug)]
pub struct GroupDetail {
    pub id: String,
    pub slug: String,
    pub display_name: String,
    pub members: Vec<UserRowView>,
    pub grants: Vec<GrantRowView>,
    /// Three blank rows for new grants (no-JS friendly editing).
    pub blank_rows: Vec<GrantRowView>,
}

#[derive(Template)]
#[template(path = "access.html")]
#[derive(Debug)]
pub struct AccessTemplate {
    pub shell: ShellView,
    pub can_read_users: bool,
    pub can_create_users: bool,
    pub can_reset_passwords: bool,
    pub can_deactivate_users: bool,
    pub users: Vec<UserRowView>,
    pub can_read_members: bool,
    pub can_manage_members: bool,
    pub members: Vec<UserRowView>,
    pub can_read_groups: bool,
    pub can_create_groups: bool,
    pub groups: Vec<GroupRowView>,
    pub group: Option<GroupDetail>,
    pub can_manage_group_members: bool,
    pub can_manage_group_permissions: bool,
    pub assignable_permissions: Vec<&'static str>,
    pub temp_password: Option<String>,
    pub error: Option<String>,
    // Re-render values.
    pub new_username: String,
    pub new_email: String,
    pub new_display_name: String,
}

/// Labels for wire (types-crate) enum values used by form re-renders.
#[must_use]
pub fn type_kind_label(kind: &types::RepoKind) -> &'static str {
    match kind {
        types::RepoKind::Hosted => "hosted",
        types::RepoKind::Proxy => "proxy",
        types::RepoKind::Virtual => "virtual",
    }
}

#[must_use]
pub fn type_visibility_label(visibility: &types::Visibility) -> &'static str {
    match visibility {
        types::Visibility::Private => "private",
        types::Visibility::Public => "public",
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn auth_view() -> AuthView {
        AuthView {
            title: "Sign in",
            subtitle: "The self-hosted artifact foundry",
            heading: "Sign in to continue",
            submit_label: "Sign in",
            csrf_token: "csrf-token".to_owned(),
            theme_label: "\u{25D0} System",
            error: Some("Invalid username or password.".to_owned()),
            notice: None,
            registration_allowed: true,
            oidc_enabled: false,
            oidc_name: "SSO".to_owned(),
            return_to: "/".to_owned(),
        }
    }

    fn shell() -> ShellView {
        ShellView {
            title: "API Tokens \u{2014} Hootifactory".to_owned(),
            nav: Vec::new(),
            orgs: Vec::new(),
            selected_org_id: String::new(),
            user_label: "u".to_owned(),
            csrf_token: "c".to_owned(),
            theme_label: "\u{25D0} System",
            flash_error: None,
            flash_notice: None,
        }
    }

    #[test]
    fn login_template_golden() {
        let html = LoginTemplate { auth: auth_view(), username_value: "ci-bot".to_owned() }
            .render()
            .expect("render");
        assert!(html.contains("Hootifactory"));
        assert!(html.contains("Sign in to continue"));
        assert!(html.contains("Invalid username or password."));
        assert!(html.contains("Forgot password?"));
        assert!(html.contains("Need an account? Register"));
        assert!(html.contains("value=\"ci-bot\""));
        assert!(html.contains("name=\"_csrf\" value=\"csrf-token\""));
        assert!(html.contains("action=\"/login\""));
        // Theme bootstrap script is inline (no-FOUC) and stylesheet linked.
        assert!(html.contains("hoot_theme="));
        assert!(html.contains("/static/styles.css"));
        assert!(html.contains("/static/theme.js"));
    }

    #[test]
    fn login_template_oidc_button_when_enabled() {
        let mut view = auth_view();
        view.oidc_enabled = true;
        view.oidc_name = "Corp SSO".to_owned();
        let html =
            LoginTemplate { auth: view, username_value: String::new() }.render().expect("render");
        assert!(html.contains("/api/auth/oidc/start?returnTo=%2F"));
        assert!(html.contains("Corp SSO"));
    }

    #[test]
    fn reset_password_invalid_link_golden() {
        let html = ResetPasswordTemplate {
            auth: auth_view(),
            token_present: false,
            token_value: String::new(),
        }
        .render()
        .expect("render");
        assert!(html.contains("This reset link is invalid."));
        assert!(html.contains("Request a new link"));
    }

    #[test]
    fn tokens_template_renders_rows_and_secret_banner() {
        let html = TokensTemplate {
            shell: shell(),
            tokens: vec![TokenRowView {
                id: "id1".to_owned(),
                name: "ci".to_owned(),
                owner_label: "alice".to_owned(),
                prefix: "hoot_abcd".to_owned(),
                type_label: "personal".to_owned(),
                grants_summary: "repository.read (team/*)".to_owned(),
                expires_label: "never".to_owned(),
                revoked: false,
            }],
            can_see_owners: true,
            grant_options: vec!["org.read".to_owned()],
            selected_permission: "org.read".to_owned(),
            name_value: String::new(),
            pattern_value: String::new(),
            expiry_days_value: String::new(),
            secret: Some("hoot_secret_once".to_owned()),
            error: None,
            show_pattern_field: true,
        }
        .render()
        .expect("render");
        assert!(html.contains("Copy this now \u{2014} it won't be shown again."));
        assert!(html.contains("<code>hoot_secret_once</code>"));
        assert!(html.contains("hoot_abcd\u{2026}"));
        assert!(html.contains("repository.read (team/*)"));
        assert!(html.contains(">Revoke</button>"));
        assert!(html.contains("data-testid=\"token-secret\""));
    }

    #[test]
    fn access_grant_editor_rows_render_replace_all_semantics() {
        let row = |perm: &str| GrantRowView {
            permission: perm.to_owned(),
            repository: "team/*".to_owned(),
            package: String::new(),
            artifact: String::new(),
            policy: String::new(),
        };
        let blank_row = || GrantRowView {
            permission: String::new(),
            repository: String::new(),
            package: String::new(),
            artifact: String::new(),
            policy: String::new(),
        };
        let html = AccessTemplate {
            shell: shell(),
            can_read_users: false,
            can_create_users: false,
            can_reset_passwords: false,
            can_deactivate_users: false,
            users: Vec::new(),
            can_read_members: false,
            can_manage_members: false,
            members: Vec::new(),
            can_read_groups: true,
            can_create_groups: false,
            groups: Vec::new(),
            group: Some(GroupDetail {
                id: "g1".to_owned(),
                slug: "release".to_owned(),
                display_name: "Release".to_owned(),
                members: Vec::new(),
                grants: vec![row("package.write")],
                blank_rows: vec![blank_row(), blank_row(), blank_row()],
            }),
            can_manage_group_members: false,
            can_manage_group_permissions: true,
            assignable_permissions: vec!["package.write"],
            temp_password: None,
            error: None,
            new_username: String::new(),
            new_email: String::new(),
            new_display_name: String::new(),
        }
        .render()
        .expect("render");
        // Existing grant pre-selected plus three blank add-rows.
        assert_eq!(html.matches("name=\"perm_key[]\"").count(), 4);
        assert!(html.contains("<option value=\"package.write\" selected>"));
        assert!(html.contains("\u{2014} remove \u{2014}"));
        assert!(html.contains("Saving replaces the entire grant set"));
    }
}
