//! `WWW-Authenticate` challenge builders.
//!
//! Port of `plugin/auth.ts` + `basicAuthChallenge` from `plugin/adapter.ts`.

use types::Action;

use crate::context::RequestCtx;
use crate::permissions::Permission;

/// A challenge to emit on an authentication/authorization failure:
/// the raw header value plus the response status (401 or 403).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthChallenge {
    pub header: String,
    pub status: u16,
}

impl AuthChallenge {
    pub const fn new(header: String) -> Self {
        Self { header, status: 401 }
    }

    pub fn with_status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }
}

/// The shared HTTP-Basic challenge (`realm "hootifactory"`, 401).
pub fn basic_auth_challenge() -> AuthChallenge {
    AuthChallenge { header: "Basic realm=\"hootifactory\"".to_string(), status: 401 }
}

/// `bearerAuthChallenge()` default realm.
pub fn bearer_auth_challenge() -> AuthChallenge {
    bearer_auth_challenge_for_realm("hootifactory")
}

/// `bearerAuthChallenge(realm)`.
pub fn bearer_auth_challenge_for_realm(realm: &str) -> AuthChallenge {
    AuthChallenge { header: format!("Bearer realm=\"{realm}\""), status: 401 }
}

/// Docker scope actions derived from the permission action: read → `pull`,
/// delete → `delete,pull`, everything else → `push,pull`.
pub fn docker_scope_actions(action: Action) -> &'static str {
    match action {
        Action::Read => "pull",
        Action::Delete => "delete,pull",
        _ => "push,pull",
    }
}

/// Escape a value for inclusion in an HTTP `WWW-Authenticate` quoted-string
/// directive (RFC 7235 / RFC 7230 `quoted-string`). Values are interpolated
/// from unvalidated, URL-decoded request input, so a crafted name could
/// otherwise inject extra `"`/`,`-delimited challenge directives. Per the
/// grammar, `"` and `\` are backslash-escaped. Control characters (including
/// CR/LF, e.g. from a `%0d%0a` route param) are not valid quoted-string
/// content and are not escapable, so they are stripped rather than emitted
/// into the header value.
pub fn escape_quoted_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7f {
            continue;
        }
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn registry_bearer_challenge(
    base_url: &str,
    repository_name: &str,
    action: Action,
    service: &str,
    realm_path: &str,
) -> AuthChallenge {
    let actions = docker_scope_actions(action);
    let realm = escape_quoted_string(&format!("{base_url}{realm_path}"));
    let scope = escape_quoted_string(&format!("repository:{repository_name}:{actions}"));
    AuthChallenge {
        header: format!(
            "Bearer realm=\"{realm}\",service=\"{}\",scope=\"{scope}\"",
            escape_quoted_string(service)
        ),
        status: 401,
    }
}

/// `registryBearerAuthChallenge({ ctx, permission })` with the default
/// service `"hootifactory"` and realm path `"/token"`.
pub fn registry_bearer_auth_challenge(ctx: &RequestCtx, permission: &Permission) -> AuthChallenge {
    registry_bearer_auth_challenge_with_service(ctx, permission, "hootifactory", "/token")
}

/// `registryBearerAuthChallenge` with explicit `service`/`realmPath`.
///
/// The repository name comes from the permission, falling back to the current
/// repo — exactly like TS `permission.repositoryName ?? ctx.repo.name`.
pub fn registry_bearer_auth_challenge_with_service(
    ctx: &RequestCtx,
    permission: &Permission,
    service: &str,
    realm_path: &str,
) -> AuthChallenge {
    let repository_name = permission.repository_name.as_deref().unwrap_or(ctx.repo.name.as_str());
    registry_bearer_challenge(
        &ctx.base_url,
        repository_name,
        permission.action,
        service,
        realm_path,
    )
}

#[cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{ResolvedRepo, UploadLimits};
    use crate::permissions::{PermissionResource, package_permission};
    use std::sync::Arc;
    use types::Principal;

    /// Minimal context carrying only what challenge building reads
    /// (`base_url`, `repo.name`) — the closure/data fields stay inert.
    fn ctx_with(base_url: &str, repo_name: &str) -> RequestCtx {
        RequestCtx {
            repo: ResolvedRepo { name: repo_name.to_string(), ..crate::context::test_repo() },
            principal: Arc::new(Principal::Anonymous),
            data: crate::context::test_data_handle(),
            content: crate::context::test_content_handle(),
            limits: UploadLimits::default(),
            base_url: base_url.to_string(),
            authorize: Arc::new(|_action, _resource| Box::pin(async { types::Decision::ALLOW })),
            enqueue_scan: Arc::new(|_input| Box::pin(async {})),
            log: tracing::Span::none(),
        }
    }

    #[test]
    fn builds_simple_bearer_challenge() {
        assert_eq!(
            bearer_auth_challenge(),
            AuthChallenge { header: "Bearer realm=\"hootifactory\"".into(), status: 401 }
        );
        assert_eq!(basic_auth_challenge().header, "Basic realm=\"hootifactory\"");
        assert_eq!(basic_auth_challenge().status, 401);
        assert_eq!(bearer_auth_challenge_for_realm("other").header, "Bearer realm=\"other\"");
    }

    #[test]
    fn docker_scope_actions_map() {
        assert_eq!(docker_scope_actions(Action::Read), "pull");
        assert_eq!(docker_scope_actions(Action::Delete), "delete,pull");
        assert_eq!(docker_scope_actions(Action::Write), "push,pull");
        assert_eq!(docker_scope_actions(Action::Admin), "push,pull");
    }

    #[test]
    fn builds_oci_registry_bearer_challenge_from_permission() {
        let ctx = ctx_with("https://registry.example.test", "repo");
        let perm = Permission {
            action: Action::Write,
            repository_name: Some("acme/images/api".into()),
            resource: None,
        };
        let challenge = registry_bearer_auth_challenge(&ctx, &perm);
        assert_eq!(
            challenge.header,
            "Bearer realm=\"https://registry.example.test/token\",service=\"hootifactory\",scope=\"repository:acme/images/api:push,pull\""
        );
        assert_eq!(challenge.status, 401);
    }

    #[test]
    fn falls_back_to_ctx_repo_name_and_read_scope() {
        let ctx = ctx_with("https://registry.example.test", "acme/default");
        let perm = package_permission(Action::Read, "left-pad", None);
        // package_permission sets a resource but no repository name → ctx repo.
        assert!(matches!(perm.resource, Some(PermissionResource::Package { .. })));
        let challenge =
            registry_bearer_auth_challenge_with_service(&ctx, &perm, "custom-service", "/v2/token");
        assert_eq!(
            challenge.header,
            "Bearer realm=\"https://registry.example.test/v2/token\",service=\"custom-service\",scope=\"repository:acme/default:pull\""
        );
    }

    #[test]
    fn escapes_quote_injection_in_repository_name() {
        let ctx = ctx_with("https://registry.example.test", "repo");
        let perm = Permission {
            action: Action::Read,
            repository_name: Some("evil\",scope=\"repository:victim/secret:pull".into()),
            resource: None,
        };
        let challenge = registry_bearer_auth_challenge(&ctx, &perm);
        assert_eq!(
            challenge.header,
            "Bearer realm=\"https://registry.example.test/token\",service=\"hootifactory\",scope=\"repository:evil\\\",scope=\\\"repository:victim/secret:pull:pull\""
        );
        // After removing backslash-escaped quotes, only the three directive-
        // delimiting pairs (6 quotes) remain — no forged scope directive.
        let delimiter_quotes = challenge.header.replace("\\\"", "").matches('"').count();
        assert_eq!(delimiter_quotes, 6);
    }

    #[test]
    fn strips_control_characters_from_repository_name() {
        let ctx = ctx_with("https://registry.example.test", "repo");
        let perm = Permission {
            action: Action::Read,
            repository_name: Some("evil\r\nX-Injected: 1".into()),
            resource: None,
        };
        let challenge = registry_bearer_auth_challenge(&ctx, &perm);
        assert_eq!(
            challenge.header,
            "Bearer realm=\"https://registry.example.test/token\",service=\"hootifactory\",scope=\"repository:evilX-Injected: 1:pull\""
        );
        assert!(!challenge.header.chars().any(|c| c.is_control()));
    }

    #[test]
    fn leaves_normal_repository_names_unchanged() {
        let ctx = ctx_with("https://registry.example.test", "repo");
        let perm = Permission {
            action: Action::Read,
            repository_name: Some("acme/images/api".into()),
            resource: None,
        };
        assert_eq!(
            registry_bearer_auth_challenge(&ctx, &perm).header,
            "Bearer realm=\"https://registry.example.test/token\",service=\"hootifactory\",scope=\"repository:acme/images/api:pull\""
        );
    }
}
