//! Org-context resolution shared by every authenticated page: the caller's
//! accessible orgs plus the active selection from the `hoot_org` cookie.

use crate::state::{UserCtx, WebState};
use crate::templates::{QuotaView, Snippet};
use auth::organizations::AccessibleOrg;
use axum::http::HeaderMap;
use axum::response::Response;

/// Resolved per-request page context.
#[derive(Debug)]
pub struct AppContext {
    pub user: UserCtx,
    pub orgs: Vec<AccessibleOrg>,
    /// The active org, or `None` when the user belongs to none (first-org
    /// interstitial).
    pub selected: Option<AccessibleOrg>,
}

impl AppContext {
    #[must_use]
    pub fn selected_id(&self) -> String {
        self.selected.as_ref().map(|o| o.id.to_string()).unwrap_or_default()
    }

    #[must_use]
    pub fn selected_display_name(&self) -> String {
        self.selected.as_ref().map(|o| o.display_name.clone()).unwrap_or_default()
    }

    /// Effective permission keys of the active org (`[]` without one).
    #[must_use]
    pub fn permissions(&self) -> &[types::PermissionKey] {
        self.selected.as_ref().map_or(&[], |org| &org.permissions)
    }

    /// TS `has()` semantics: `system.admin` is the wildcard.
    #[must_use]
    pub fn has(&self, permission: &str) -> bool {
        let perms = self.permissions();
        perms.iter().any(|p| p.as_str() == "system.admin" || p.as_str() == permission)
    }
}

/// Resolve user + org context; anonymous callers get a `/login?returnTo`
/// redirect error.
pub async fn resolve(
    state: &WebState,
    headers: &HeaderMap,
    current_path: &str,
) -> Result<AppContext, Response> {
    let user = crate::session::require_user(state, headers, current_path).await?;
    let orgs = auth::organizations::list_accessible_orgs(&state.db, user.user_id).await.map_err(
        |err| {
            tracing::error!(error = %err, "accessible org lookup failed");
            crate::error::internal()
        },
    )?;
    let cookie_org = crate::session::read_named_cookie(headers, "hoot_org");
    let selected = cookie_org
        .as_deref()
        .and_then(|id| uuid::Uuid::parse_str(id).ok())
        .and_then(|id| orgs.iter().find(|org| org.id == id).cloned())
        .or_else(|| orgs.first().cloned());
    Ok(AppContext { user, orgs, selected })
}

/// Human-readable byte sizes for quota display.
#[must_use]
pub fn format_bytes(value: u64) -> String {
    const KIB: u64 = 1_024;
    const MIB: u64 = 1_024 * KIB;
    const GIB: u64 = 1_024 * MIB;
    match value {
        v if v >= GIB => format!("{:.1} GiB", v as f64 / GIB as f64),
        v if v >= MIB => format!("{:.1} MiB", v as f64 / MIB as f64),
        v if v >= KIB => format!("{:.1} KiB", v as f64 / KIB as f64),
        v => format!("{v} B"),
    }
}

/// Quota banner view from the org-level row.
pub async fn quota_view(state: &WebState, org_id: uuid::Uuid) -> Result<QuotaView, sqlx::Error> {
    let quota = crate::queries::get_org_quota(&state.db, org_id).await?;
    Ok(QuotaView {
        storage_used: format_bytes(quota.used_storage_bytes),
        storage_max: quota
            .max_storage_bytes
            .map(format_bytes)
            .unwrap_or_else(|| "unlimited".to_owned()),
        artifacts_used: quota.used_artifacts,
        artifacts_max: quota
            .max_artifacts
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unlimited".to_owned()),
    })
}

/// Copy-paste snippets for a repository's mount path (TS `snippetsFor`
/// simplified to module-agnostic publish/pull examples).
#[must_use]
pub fn snippets_for(repo_name: &str, mount_path: &str) -> Vec<Snippet> {
    vec![
        Snippet {
            title: "Publish".to_owned(),
            code: format!(
                "# Publish to {repo_name} using your registry client\n# mount path: {mount_path}"
            ),
        },
        Snippet { title: "Pull".to_owned(), code: format!("# Pull from {mount_path}") },
    ]
}

/// Parse a compile-time-literal permission key. The `system.admin` fallback
/// can never fire for the literal keys used in this crate.
#[must_use]
pub fn permission(key: &'static str) -> types::PermissionKey {
    use std::str::FromStr as _;
    types::PermissionKey::from_str(key).unwrap_or(types::PermissionKey::SystemAdmin)
}
