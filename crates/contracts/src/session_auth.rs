//! Session-auth endpoints under `/api/auth` — the browser login surface.
//!
//! Rust port of `packages/contracts/src/auth.ts`. These are not part of the
//! versioned external API, but the web client still validates their
//! responses at runtime.

use serde::{Deserialize, Serialize};

use crate::common::{JsonFalse, JsonTrue};

/// Successful session-auth mutation (`{ ok: true }`) — same wire shape as the
/// API v1 [`crate::V1Ok`].
pub type AuthOkResponse = crate::common::V1Ok;

/// OIDC single sign-on disabled (`{ enabled: false }`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcDisabled {
    pub enabled: JsonFalse,
}

/// OIDC single sign-on enabled (`{ enabled: true, name, startUrl }`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OidcEnabled {
    pub enabled: JsonTrue,
    /// Display name of the OIDC provider.
    pub name: String,
    /// URL that starts the OIDC flow.
    pub start_url: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OidcMethods {
    Disabled(OidcDisabled),
    Enabled(OidcEnabled),
}

impl Default for OidcMethods {
    fn default() -> Self {
        Self::Disabled(OidcDisabled { enabled: JsonFalse })
    }
}

/// Available authentication methods.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthMethodsResponse {
    /// Whether password login is enabled.
    pub password: bool,
    /// Whether self-service registration is enabled.
    pub registration: bool,
    pub oidc: OidcMethods,
}

/// Session user established by login or registration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionUser {
    pub id: String,
    pub username: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::common::serde_opts::optional_only"
    )]
    pub email: Option<String>,
}

/// Session user response envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSessionUserResponse {
    pub user: SessionUser,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use serde_json::json;

    fn parse<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> Result<T, String> {
        serde_json::from_value(value).map_err(|err| err.to_string())
    }

    #[test]
    fn auth_methods_parses_disabled_oidc() {
        let methods: AuthMethodsResponse = parse(json!({
            "password": true,
            "registration": false,
            "oidc": { "enabled": false },
        }))
        .unwrap();
        assert_eq!(methods.oidc, OidcMethods::Disabled(OidcDisabled { enabled: JsonFalse }));
    }

    #[test]
    fn auth_methods_parses_enabled_oidc_and_rejects_mixed_shapes() {
        let methods: AuthMethodsResponse = parse(json!({
            "password": true,
            "registration": true,
            "oidc": { "enabled": true, "name": "Corp SSO", "startUrl": "/api/auth/oidc/start" },
        }))
        .unwrap();
        match methods.oidc {
            OidcMethods::Enabled(inner) => assert_eq!(inner.name, "Corp SSO"),
            OidcMethods::Disabled(_) => panic!("expected enabled"),
        }
        // Extra keys inside a union member are rejected by strictness.
        assert!(
            parse::<AuthMethodsResponse>(json!({
                "password": true,
                "registration": true,
                "oidc": { "enabled": true, "name": "x" },
            }))
            .is_err()
        );
        // A wrong literal matches neither member.
        assert!(
            parse::<AuthMethodsResponse>(json!({
                "password": true,
                "registration": true,
                "oidc": { "enabled": "yes" },
            }))
            .is_err()
        );
    }

    #[test]
    fn auth_ok_pins_ok_true() {
        let ok: AuthOkResponse = parse(json!({ "ok": true })).unwrap();
        assert_eq!(ok.ok, JsonTrue);
        assert!(parse::<AuthOkResponse>(json!({ "ok": false })).is_err());
    }

    #[test]
    fn session_user_email_is_optional_only() {
        let with_email: AuthSessionUserResponse = parse(
            json!({ "user": { "id": "u1", "username": "alice", "email": "a@example.test" } }),
        )
        .unwrap();
        assert_eq!(with_email.user.email.as_deref(), Some("a@example.test"));
        let without_email: AuthSessionUserResponse =
            parse(json!({ "user": { "id": "u1", "username": "alice" } })).unwrap();
        assert_eq!(without_email.user.email, None);
        // Optional-only: explicit null is rejected.
        assert!(
            parse::<AuthSessionUserResponse>(
                json!({ "user": { "id": "u1", "username": "alice", "email": null } })
            )
            .is_err()
        );
    }
}
