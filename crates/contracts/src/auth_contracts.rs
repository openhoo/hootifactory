//! Token, principal, and grant contracts.
//!
//! Rust port of `packages/contracts/src/api-v1-auth.ts`.

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize};

use crate::common::{
    BoundedVec, JsonTrue, Nullish, TrimmedString, V1DataResponse, V1ListResponse, V1Uuid,
    V1WireTimestamp,
};
use crate::validation::ContractError;
use crate::{PolicyName, TokenTarget, TokenType};

/// Repository, package, or artifact scope pattern
/// (`trim`, 1..=512; `*` wildcards supported).
pub type V1ScopePattern = TrimmedString<1, 512>;

// ---------------------------------------------------------------------------
// Grant permission (system.admin excluded)
// ---------------------------------------------------------------------------

const SYSTEM_ADMIN_ERR: &str = "system.admin cannot be granted through scoped grant payloads";

/// A [`crate::PermissionKey`] that may appear in a grant payload — every key
/// except `system.admin`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct GrantPermission(crate::PermissionKey);

impl GrantPermission {
    #[must_use]
    pub const fn to_key(self) -> crate::PermissionKey {
        self.0
    }

    /// Builds from a raw wire string without the serde bridge.
    ///
    /// # Errors
    /// Fails for unknown keys and for `system.admin`.
    pub fn parse(raw: &str) -> Result<Self, ContractError> {
        let key: crate::PermissionKey =
            raw.parse().map_err(|_| ContractError::new("permission", "Invalid permission key"))?;
        Self::from_key(key)
    }

    /// # Errors
    /// Fails only for `system.admin`.
    pub fn from_key(key: crate::PermissionKey) -> Result<Self, ContractError> {
        if key == crate::PermissionKey::SystemAdmin {
            Err(ContractError::new("permission", SYSTEM_ADMIN_ERR))
        } else {
            Ok(Self(key))
        }
    }
}

impl Serialize for GrantPermission {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for GrantPermission {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let key = crate::PermissionKey::deserialize(deserializer)?;
        Self::from_key(key).map_err(de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// Grants + token requests
// ---------------------------------------------------------------------------

/// Fine-grained token grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1TokenGrant {
    pub permission: GrantPermission,
    /// Optional repository name or wildcard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<V1ScopePattern>,
    /// Optional package name or wildcard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<V1ScopePattern>,
    /// Optional artifact digest, ref, or wildcard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<V1ScopePattern>,
    /// Optional policy family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyName>,
    /// Optional token target, self or org.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_target: Option<TokenTarget>,
    /// Optional target token identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_id: Option<V1Uuid>,
}

impl V1TokenGrant {
    /// Builds a bare grant whose permission is given as its wire string.
    ///
    /// # Errors
    /// See [`GrantPermission::parse`].
    pub fn from_raw_permission(raw: &str) -> Result<Self, ContractError> {
        Ok(Self {
            permission: GrantPermission::parse(raw)?,
            repository: None,
            package: None,
            artifact: None,
            policy: None,
            token_target: None,
            token_id: None,
        })
    }
}
/// TS alias kept for parity with `ParsedTokenGrant`.
pub type ParsedTokenGrant = V1TokenGrant;

fn personal_token_type() -> TokenType {
    TokenType::Personal
}

/// Grants-based API token creation request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1CreateTokenRequest {
    pub name: TrimmedString<1, 256>,
    #[serde(rename = "type", default = "personal_token_type")]
    pub r#type: TokenType,
    pub grants: BoundedVec<V1TokenGrant, 1, 100>,
    /// Optional expiration. Omit to use the default TTL; null disables expiry.
    #[serde(default, skip_serializing_if = "Nullish::is_absent")]
    pub expires_at: Nullish<V1WireTimestamp>,
}

// ---------------------------------------------------------------------------
// API token view
// ---------------------------------------------------------------------------

/// API token metadata. The secret is returned only at creation or rotation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1ApiToken {
    pub id: V1Uuid,
    /// Owning user identifier, if any.
    #[serde(deserialize_with = "crate::common::serde_opts::required_nullable")]
    pub owner_user_id: Option<V1Uuid>,
    /// Owning username, if known.
    #[serde(deserialize_with = "crate::common::serde_opts::required_nullable")]
    pub owner_username: Option<String>,
    pub name: String,
    /// Non-secret token prefix for display and lookup.
    pub prefix: String,
    #[serde(rename = "type")]
    pub r#type: TokenType,
    pub grants: Vec<V1TokenGrant>,
    #[serde(deserialize_with = "crate::common::serde_opts::required_nullable")]
    pub expires_at: Option<V1WireTimestamp>,
    #[serde(deserialize_with = "crate::common::serde_opts::required_nullable")]
    pub revoked_at: Option<V1WireTimestamp>,
    #[serde(deserialize_with = "crate::common::serde_opts::required_nullable")]
    pub revoked_by_user_id: Option<V1Uuid>,
    #[serde(deserialize_with = "crate::common::serde_opts::required_nullable")]
    pub revoked_by_token_id: Option<V1Uuid>,
    #[serde(deserialize_with = "crate::common::serde_opts::required_nullable")]
    pub revocation_reason: Option<String>,
    #[serde(deserialize_with = "crate::common::serde_opts::required_nullable")]
    pub rotated_at: Option<V1WireTimestamp>,
    #[serde(deserialize_with = "crate::common::serde_opts::required_nullable")]
    pub rotated_by_user_id: Option<V1Uuid>,
    #[serde(deserialize_with = "crate::common::serde_opts::required_nullable")]
    pub rotated_by_token_id: Option<V1Uuid>,
    #[serde(deserialize_with = "crate::common::serde_opts::required_nullable")]
    pub last_used_at: Option<V1WireTimestamp>,
    pub created_at: V1WireTimestamp,
}

// ---------------------------------------------------------------------------
// Principal union (tagged by `kind`; hand-rolled because serde's internally
// tagged enums cannot combine the tag with per-variant strictness).
// ---------------------------------------------------------------------------

macro_rules! kind_tag {
    ($name:ident, $wire:literal) => {
        #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
        pub struct $name;

        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str($wire)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                if raw == $wire {
                    Ok(Self)
                } else {
                    Err(de::Error::custom(concat!("expected kind `", $wire, "`")))
                }
            }
        }
    };
}

kind_tag!(UserKindTag, "user");
kind_tag!(TokenKindTag, "token");
kind_tag!(RegistryTokenKindTag, "registryToken");

/// Authenticated user principal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1UserPrincipal {
    pub kind: UserKindTag,
    pub user_id: V1Uuid,
    pub username: String,
}

/// Authorized registry access claim (`{ type, name, actions[] }`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1RegistryAccess {
    #[serde(rename = "type")]
    pub r#type: String,
    pub name: String,
    pub actions: Vec<String>,
}

/// Authenticated API token principal.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1TokenPrincipalWire {
    pub kind: TokenKindTag,
    pub token_id: V1Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_name: Option<String>,
    pub org_id: V1Uuid,
    pub owner_user_id: Option<V1Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_username: Option<String>,
    pub grants: Vec<V1TokenGrant>,
    pub is_robot: bool,
}

/// Short-lived registry bearer principal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1RegistryTokenPrincipal {
    pub kind: RegistryTokenKindTag,
    pub subject: String,
    pub access: Vec<V1RegistryAccess>,
}

/// Authenticated request principal (`user | token | registryToken`).
#[derive(Clone, Debug, PartialEq)]
pub enum V1Principal {
    User(V1UserPrincipal),
    Token(V1TokenPrincipalWire),
    RegistryToken(V1RegistryTokenPrincipal),
}

impl Serialize for V1Principal {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::User(inner) => inner.serialize(serializer),
            Self::Token(inner) => inner.serialize(serializer),
            Self::RegistryToken(inner) => inner.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for V1Principal {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        let kind = value.get("kind").and_then(serde_json::Value::as_str);
        match kind {
            Some("user") => {
                let inner = V1UserPrincipal::deserialize(value).map_err(de::Error::custom)?;
                Ok(Self::User(inner))
            }
            Some("token") => {
                let inner = V1TokenPrincipalWire::deserialize(value).map_err(de::Error::custom)?;
                Ok(Self::Token(inner))
            }
            Some("registryToken") => {
                let inner =
                    V1RegistryTokenPrincipal::deserialize(value).map_err(de::Error::custom)?;
                Ok(Self::RegistryToken(inner))
            }
            _ => Err(de::Error::custom("principal must be user, token, or registryToken")),
        }
    }
}

// ---------------------------------------------------------------------------
// Data payloads + envelopes
// ---------------------------------------------------------------------------

/// Current principal inspection data.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1MeData {
    pub authenticated: JsonTrue,
    pub principal: V1Principal,
}

/// Token metadata with one-time secret.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1TokenSecretData {
    pub token: V1ApiToken,
    /// Token secret. Store it immediately; it is not returned later.
    pub secret: String,
}

/// Current-principal response envelope.
pub type V1MeResponse = V1DataResponse<V1MeData>;
/// Paginated token list response envelope.
pub type V1TokenListResponse = V1ListResponse<V1ApiToken>;
/// Single-token response envelope.
pub type V1TokenResponse = V1DataResponse<V1ApiToken>;
/// Token-with-secret response envelope.
pub type V1TokenSecretResponse = V1DataResponse<V1TokenSecretData>;
/// Paginated grant list response envelope.
pub type V1PermissionGrantListResponse = V1ListResponse<V1TokenGrant>;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::TokenType as TT;
    use serde_json::json;

    const UUID: &str = "123e4567-e89b-12d3-a456-426614174000";
    const UUID2: &str = "00000000-0000-4000-8000-000000000000";
    const TS: &str = "2024-01-01T00:00:00.000Z";

    fn parse<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> Result<T, String> {
        serde_json::from_value(value).map_err(|err| err.to_string())
    }

    fn bare_token() -> serde_json::Value {
        json!({
            "id": UUID,
            "ownerUserId": null,
            "ownerUsername": null,
            "name": "ci",
            "prefix": "hf_",
            "type": "personal",
            "grants": [],
            "expiresAt": null,
            "revokedAt": null,
            "revokedByUserId": null,
            "revokedByTokenId": null,
            "revocationReason": null,
            "rotatedAt": null,
            "rotatedByUserId": null,
            "rotatedByTokenId": null,
            "lastUsedAt": null,
            "createdAt": TS,
        })
    }

    // -- grants ---------------------------------------------------------------

    #[test]
    fn token_grant_accepts_fine_grained_permission_grants() {
        let grant: V1TokenGrant = parse(json!({ "permission": "org.read" })).unwrap();
        assert_eq!(grant.permission.to_key(), crate::PermissionKey::OrgRead);

        let repo_scoped: V1TokenGrant =
            parse(json!({ "permission": "repository.write", "repository": "lib/*" })).unwrap();
        assert_eq!(repo_scoped.repository.unwrap().as_str(), "lib/*");

        let pkg_scoped: V1TokenGrant = parse(json!({
            "permission": "package.read",
            "repository": "lib",
            "package": "left-pad",
        }))
        .unwrap();
        assert_eq!(pkg_scoped.package.unwrap().as_str(), "left-pad");

        let artifact_scoped: V1TokenGrant = parse(json!({
            "permission": "artifact.read",
            "repository": "imgs",
            "artifact": "*",
        }))
        .unwrap();
        assert_eq!(artifact_scoped.artifact.unwrap().as_str(), "*");

        let policy_scoped: V1TokenGrant =
            parse(json!({ "permission": "policy.write", "policy": "scan" })).unwrap();
        assert_eq!(policy_scoped.policy, Some(PolicyName::Scan));

        let target_scoped: V1TokenGrant =
            parse(json!({ "permission": "token.create", "tokenTarget": "org" })).unwrap();
        assert_eq!(target_scoped.token_target, Some(TokenTarget::Org));
    }

    #[test]
    fn token_grant_rejects_unknown_permissions_and_bad_members() {
        assert!(parse::<V1TokenGrant>(json!({ "permission": "galaxy.read" })).is_err());
        assert!(
            parse::<V1TokenGrant>(json!({ "permission": "policy.read", "policy": "nope" }))
                .is_err()
        );
        assert!(
            parse::<V1TokenGrant>(json!({ "permission": "token.read", "tokenTarget": "everyone" }))
                .is_err()
        );
        assert!(
            parse::<V1TokenGrant>(json!({ "permission": "org.read", "unexpected": true })).is_err()
        );
    }

    #[test]
    fn token_grant_rejects_system_admin_with_the_embedded_message() {
        let err = parse::<V1TokenGrant>(json!({ "permission": "system.admin" })).unwrap_err();
        assert!(err.contains(SYSTEM_ADMIN_ERR), "got: {err}");
    }

    // -- create token request ---------------------------------------------------

    #[test]
    fn create_token_request_defaults_type_and_parses_expiry() {
        let request: V1CreateTokenRequest = parse(json!({
            "name": "ci",
            "grants": [{ "permission": "org.read" }],
            "expiresAt": TS,
        }))
        .unwrap();
        assert_eq!(request.r#type, TT::Personal);
        assert_eq!(
            request.expires_at.into_option().unwrap().as_datetime().to_rfc3339(),
            "2024-01-01T00:00:00+00:00"
        );

        let robot: V1CreateTokenRequest = parse(json!({
            "name": "ci",
            "grants": [{ "permission": "org.read" }],
            "type": "robot",
        }))
        .unwrap();
        assert_eq!(robot.r#type, TT::Robot);
    }

    #[test]
    fn create_token_request_accepts_null_expiry_and_rejects_empty_names() {
        let request: V1CreateTokenRequest = parse(json!({
            "name": "ci",
            "grants": [{ "permission": "org.read" }],
            "expiresAt": null,
        }))
        .unwrap();
        assert!(request.expires_at.is_absent());
        assert!(
            parse::<V1CreateTokenRequest>(
                json!({ "name": "", "grants": [{ "permission": "org.read" }] })
            )
            .is_err()
        );
        // Boundary matrix: grants must be 1..=100.
        assert!(parse::<V1CreateTokenRequest>(json!({ "name": "ci", "grants": [] })).is_err());
        let hundred: Vec<serde_json::Value> =
            std::iter::repeat_n(json!({ "permission": "org.read" }), 100).collect();
        assert!(parse::<V1CreateTokenRequest>(json!({ "name": "ci", "grants": hundred })).is_ok());
        let hundred_one: Vec<serde_json::Value> =
            std::iter::repeat_n(json!({ "permission": "org.read" }), 101).collect();
        assert!(
            parse::<V1CreateTokenRequest>(json!({ "name": "ci", "grants": hundred_one })).is_err()
        );
    }

    // -- api token view ----------------------------------------------------------

    #[test]
    fn api_token_parses_a_fully_populated_token() {
        let mut full = bare_token();
        full["type"] = json!("robot");
        full["grants"] = json!([{ "permission": "org.read" }]);
        let token: V1ApiToken = parse(full).unwrap();
        assert_eq!(token.name, "ci");
        assert_eq!(token.r#type, TT::Robot);
        assert_eq!(token.revocation_reason, None);
    }

    #[test]
    fn api_token_requires_every_lifecycle_key() {
        let mut missing = bare_token();
        missing.as_object_mut().unwrap().remove("rotatedAt");
        assert!(parse::<V1ApiToken>(missing).is_err());
    }

    // -- principals --------------------------------------------------------------

    #[test]
    fn principal_discriminates_user_token_and_registry_token() {
        let user: V1Principal =
            parse(json!({ "kind": "user", "userId": UUID, "username": "alice" })).unwrap();
        match user {
            V1Principal::User(inner) => assert_eq!(inner.username, "alice"),
            _ => panic!("expected user"),
        }

        let token: V1Principal = parse(json!({
            "kind": "token",
            "tokenId": UUID,
            "orgId": UUID2,
            "ownerUserId": null,
            "grants": [{ "permission": "org.read" }],
            "isRobot": true,
        }))
        .unwrap();
        match token {
            V1Principal::Token(inner) => assert!(inner.is_robot),
            _ => panic!("expected token"),
        }

        let registry: V1Principal = parse(json!({
            "kind": "registryToken",
            "subject": "robot",
            "access": [{ "type": "repository", "name": "lib", "actions": ["pull"] }],
        }))
        .unwrap();
        match registry {
            V1Principal::RegistryToken(inner) => {
                assert_eq!(inner.access[0].actions, vec!["pull".to_owned()]);
            }
            _ => panic!("expected registryToken"),
        }

        assert!(parse::<V1Principal>(json!({ "kind": "ghost" })).is_err());
        // Unknown fields inside a variant are rejected.
        assert!(
            parse::<V1Principal>(
                json!({ "kind": "user", "userId": UUID, "username": "a", "extra": 1 })
            )
            .is_err()
        );
    }

    #[test]
    fn me_data_pins_authenticated_true() {
        let me: V1MeData = parse(json!({
            "authenticated": true,
            "principal": { "kind": "user", "userId": UUID, "username": "a" },
        }))
        .unwrap();
        assert_eq!(me.authenticated, JsonTrue);
        assert!(
            parse::<V1MeData>(json!({
                "authenticated": false,
                "principal": { "kind": "user", "userId": UUID, "username": "a" },
            }))
            .is_err()
        );
    }

    // -- envelopes ----------------------------------------------------------------

    #[test]
    fn token_secret_data_wraps_token_with_secret() {
        let data: V1TokenSecretData =
            parse(json!({ "token": bare_token(), "secret": "s3cret" })).unwrap();
        assert_eq!(data.secret, "s3cret");
        let list: V1PermissionGrantListResponse = parse(json!({
            "data": [{ "permission": "org.read" }],
            "pagination": { "limit": 10, "offset": 0, "total": 1 },
        }))
        .unwrap();
        assert_eq!(list.data.len(), 1);
    }
}
