//! Auth vocabulary per ARCHITECTURE-RUST.md §4.1: `Principal`, `RegistryAccess`,
//! `ResourceRef`, `Decision`, `DenialCode`. Wire shapes mirror the TS tagged
//! unions (`kind` discriminator, camelCase fields).

use std::sync::Arc;

use uuid::Uuid;

use crate::enums::{DenialCode, PolicyName, ResourceType, TokenTarget, Visibility};
use crate::permissions::TokenGrant;

/// A delegated registry bearer-token access claim authorized at token-issue
/// time (`RegistryAccess`). The `type`/`name`/`actions` trio is the Docker
/// registry auth scope shape.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RegistryAccess {
    /// Scope type (e.g. `"repository"`); serialized as `type`.
    pub r#type: String,
    /// Scope name (e.g. `"acme/app"`).
    pub name: String,
    /// Requested actions (e.g. `["pull"]`).
    pub actions: Vec<String>,
}

/// Fields of [`Principal::Token`] — a persisted API token identity.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenPrincipal {
    pub token_id: String,
    /// Org the token belongs to.
    pub org_id: String,
    /// Owning user id; `null` for org-scoped robot tokens.
    pub owner_user_id: Option<String>,
    /// Optional display name of the owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_username: Option<String>,
    /// Optional token display name (`tokenName`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub grants: Vec<TokenGrant>,
    pub is_robot: bool,
}

/// Normalized identity after authentication; every delivery adapter converges
/// here (`Principal`). Internally tagged with `kind`, matching the TS union.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Principal {
    Anonymous,
    User { user_id: Uuid, username: String },
    Token(Arc<TokenPrincipal>),
    RegistryToken { subject: String, access: Vec<RegistryAccess> },
}

impl Principal {
    /// The authenticated user id, if this principal is a plain user.
    pub const fn user_id(&self) -> Option<Uuid> {
        match self {
            Principal::User { user_id, .. } => Some(*user_id),
            _ => None,
        }
    }

    /// True when no credentials were presented.
    pub const fn is_anonymous(&self) -> bool {
        matches!(self, Principal::Anonymous)
    }
}

/// Resource addressed by an authorization check (`ResourceRef`).
/// Ids are resolved from the DB, never trusted from a request path.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceRef {
    /// Serialized as `type`.
    pub r#type: ResourceType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_id: Option<String>,
    /// Used for token-grant matching, e.g. `"acme/app"` or `"@scope/pkg"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_target: Option<TokenTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<Visibility>,
}

impl ResourceRef {
    /// System-level resource ref (`{ type: "system" }`).
    pub const fn system() -> Self {
        Self {
            r#type: ResourceType::System,
            org_id: None,
            repository_id: None,
            repository_name: None,
            package_name: None,
            artifact_ref: None,
            policy: None,
            token_target: None,
            token_id: None,
            visibility: None,
        }
    }
}

/// Result of an authorization check (`Decision`).
#[derive(Clone, Debug, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Decision {
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<DenialCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Decision {
    /// An allow decision with no extra detail.
    pub const ALLOW: Decision = Decision { allowed: true, code: None, reason: None };

    /// A deny decision with a machine-readable code.
    pub fn deny(code: DenialCode, reason: impl Into<String>) -> Self {
        Decision { allowed: false, code: Some(code), reason: Some(reason.into()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principal_wire_shape_matches_ts_union() -> Result<(), Box<dyn std::error::Error>> {
        let anon = serde_json::to_value(Principal::Anonymous)?;
        assert_eq!(anon, serde_json::json!({ "kind": "anonymous" }));

        let user = Principal::User {
            user_id: Uuid::parse_str("11111111-1111-4111-8111-111111111111")?,
            username: "alice".to_owned(),
        };
        let v = serde_json::to_value(&user)?;
        assert_eq!(
            v,
            serde_json::json!({
                "kind": "user",
                "userId": "11111111-1111-4111-8111-111111111111",
                "username": "alice"
            })
        );

        let token = Principal::Token(Arc::new(TokenPrincipal {
            token_id: "tok_1".to_owned(),
            org_id: "org_1".to_owned(),
            owner_user_id: None,
            owner_username: Some("bob".to_owned()),
            name: None,
            grants: Vec::new(),
            is_robot: true,
        }));
        let v = serde_json::to_value(&token)?;
        assert_eq!(
            v,
            serde_json::json!({
                "kind": "token",
                "tokenId": "tok_1",
                "orgId": "org_1",
                "ownerUserId": null,
                "ownerUsername": "bob",
                "grants": [],
                "isRobot": true
            })
        );

        let reg = Principal::RegistryToken {
            subject: "acct=acme/alice".to_owned(),
            access: vec![RegistryAccess {
                r#type: "repository".to_owned(),
                name: "acme/app".to_owned(),
                actions: vec!["pull".to_owned()],
            }],
        };
        let v = serde_json::to_value(&reg)?;
        assert_eq!(
            v,
            serde_json::json!({
                "kind": "registryToken",
                "subject": "acct=acme/alice",
                "access": [{ "type": "repository", "name": "acme/app", "actions": ["pull"] }]
            })
        );
        // Deserialization converges back on the same variant.
        assert_eq!(serde_json::from_value::<Principal>(v)?, reg);
        Ok(())
    }

    #[test]
    fn decision_and_resource_ref_wire_shapes() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(serde_json::to_value(Decision::ALLOW)?, serde_json::json!({ "allowed": true }));

        let deny = Decision::deny(DenialCode::CrossOrg, "nope");
        let v = serde_json::to_value(&deny)?;
        assert_eq!(
            v,
            serde_json::json!({
                "allowed": false,
                "code": "cross_org",
                "reason": "nope"
            })
        );
        assert_eq!(serde_json::from_value::<Decision>(v)?, deny);

        let mut r = ResourceRef::system();
        r.repository_name = Some("acme/app".to_owned());
        r.visibility = Some(Visibility::Private);
        let v = serde_json::to_value(&r)?;
        assert_eq!(
            v,
            serde_json::json!({
                "type": "system",
                "repositoryName": "acme/app",
                "visibility": "private"
            })
        );
        Ok(())
    }
}
