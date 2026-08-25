//! Organization, user, group, and permission contracts.
//!
//! Rust port of `packages/contracts/src/api-v1-org.ts`.

use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};

use std::fmt;

use crate::PermissionKey;
use crate::auth_contracts::V1TokenGrant;
use crate::common::{
    BoundedVec, JsonTrue, Nullish, RawPagination, TrimmedString, TrimmedText, V1DataResponse,
    V1ListResponse, V1PaginationQuery, V1Uuid, visit_query_map,
};
use crate::validation::{ContractError, utf16_len};

// ---------------------------------------------------------------------------
// Validated scalars
// ---------------------------------------------------------------------------

/// Organization URL slug (`trim` + `^[a-z0-9][a-z0-9-]{1,62}$`).
///
/// The embedded TS message is mirrored verbatim.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OrgSlug(String);

pub const ORG_SLUG_ERR: &str = "slug must be lowercase alphanumeric/dashes (2-63 chars)";

impl OrgSlug {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for OrgSlug {
    type Error = ContractError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        let trimmed = value.trim();
        let valid_len = (2..=63).contains(&utf16_len(trimmed));
        let mut chars = trimmed.chars();
        let pattern_ok = match chars.next() {
            Some(first) if first.is_ascii_lowercase() || first.is_ascii_digit() => {
                chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            }
            Some(_) => false,
            None => false,
        };
        if valid_len && pattern_ok {
            Ok(Self(trimmed.to_owned()))
        } else {
            Err(ContractError::new("slug", ORG_SLUG_ERR))
        }
    }
}

impl TryFrom<String> for OrgSlug {
    type Error = ContractError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let trimmed = value.trim().to_owned();
        Self::try_from(trimmed.as_str()).map(|_| Self(trimmed))
    }
}

impl Serialize for OrgSlug {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for OrgSlug {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::try_from(raw).map_err(de::Error::custom)
    }
}

/// Group slug unique within the organization
/// (`trim`, 2..=128, `^[a-z0-9][a-z0-9._-]*$`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GroupSlug(String);

pub const GROUP_SLUG_ERR: &str = "Invalid group slug";

impl GroupSlug {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for GroupSlug {
    type Error = ContractError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        let trimmed = value.trim();
        let len_ok = (2..=128).contains(&utf16_len(trimmed));
        let mut chars = trimmed.chars();
        let pattern_ok = match chars.next() {
            Some(first) if first.is_ascii_lowercase() || first.is_ascii_digit() => chars.all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-')
            }),
            Some(_) => false,
            None => false,
        };
        if len_ok && pattern_ok {
            Ok(Self(trimmed.to_owned()))
        } else {
            Err(ContractError::new("slug", GROUP_SLUG_ERR))
        }
    }
}

impl TryFrom<String> for GroupSlug {
    type Error = ContractError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let trimmed = value.trim().to_owned();
        Self::try_from(trimmed.as_str()).map(|_| Self(trimmed))
    }
}

impl Serialize for GroupSlug {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for GroupSlug {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::try_from(raw).map_err(de::Error::custom)
    }
}

/// Unique username (`trim`, 1..=128).
pub type Username = TrimmedString<1, 128>;

/// Unique email address (`trim`, max 320 UTF-16 units, then email format).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EmailAddress(String);

pub const EMAIL_ERR: &str = "Invalid email address";

impl EmailAddress {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Pragmatic mirror of zod's default e-mail check: exactly one `@`,
    /// non-empty local part and domain, no whitespace or control characters.
    pub fn validate(raw: &str) -> Result<(), ContractError> {
        let malformed = raw.contains(|c: char| c.is_whitespace() || c.is_control())
            || raw.match_indices('@').count() != 1;
        let parts: Option<(&str, &str)> = raw.split_once('@');
        let shape_ok =
            matches!(parts, Some((local, domain)) if !local.is_empty() && !domain.is_empty());
        if malformed || !shape_ok { Err(ContractError::new("email", EMAIL_ERR)) } else { Ok(()) }
    }
}

impl TryFrom<&str> for EmailAddress {
    type Error = ContractError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        let trimmed = value.trim();
        if utf16_len(trimmed) > 320 {
            return Err(ContractError::new(
                "email",
                "String must contain at most 320 character(s)",
            ));
        }
        Self::validate(trimmed)?;
        Ok(Self(trimmed.to_owned()))
    }
}

impl TryFrom<String> for EmailAddress {
    type Error = ContractError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let trimmed = value.trim().to_owned();
        Self::try_from(trimmed.as_str()).map(|_| Self(trimmed))
    }
}

impl Serialize for EmailAddress {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for EmailAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::try_from(raw).map_err(de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// Enums local to this surface
// ---------------------------------------------------------------------------

/// Password issuance mode for admin user creation (`none` | `temporary`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PasswordMode {
    #[default]
    None,
    Temporary,
}

/// Admin password reset delivery mode (`email` | `temporary`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AdminResetMode {
    Email,
    Temporary,
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

/// User listing filters (pagination + optional search term).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct V1UserListQuery {
    pub limit: u64,
    pub offset: u64,
    /// Optional username, email, or display-name search.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub q: Option<TrimmedString<1, 128>>,
}

struct UserListQueryVisitor;

impl<'a> Visitor<'a> for UserListQueryVisitor {
    type Value = V1UserListQuery;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a user list query object")
    }

    fn visit_map<A: MapAccess<'a>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut raw = RawPagination::default();
        let mut q: Option<TrimmedString<1, 128>> = None;
        visit_query_map(&mut map, &mut raw, |key, m| {
            if key == "q" {
                q = Some(m.next_value()?);
                Ok(true)
            } else {
                Ok(false)
            }
        })?;
        let pagination = raw.finish().map_err(de::Error::custom)?;
        Ok(Self::Value { limit: pagination.limit, offset: pagination.offset, q })
    }
}

impl<'de> Deserialize<'de> for V1UserListQuery {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(UserListQueryVisitor)
    }
}

impl From<V1UserListQuery> for V1PaginationQuery {
    fn from(value: V1UserListQuery) -> Self {
        Self { limit: value.limit, offset: value.offset }
    }
}

/// Admin user creation request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1CreateUserRequest {
    pub username: Username,
    pub email: EmailAddress,
    #[serde(default, skip_serializing_if = "Nullish::is_absent")]
    pub display_name: Nullish<TrimmedString<1, 256>>,
    #[serde(default)]
    pub password_mode: PasswordMode,
}

/// Admin user update request — deliberately cannot change the email address.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1UpdateUserRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<Username>,
    #[serde(default, skip_serializing_if = "Nullish::is_absent")]
    pub display_name: Nullish<TrimmedString<1, 256>>,
}

/// User activation request.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1SetUserActiveRequest {
    pub active: bool,
}

/// Admin password reset request.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1AdminPasswordRequest {
    pub mode: AdminResetMode,
}

/// Organization member addition request.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1AddOrgMemberRequest {
    pub user_id: V1Uuid,
}

/// Group creation request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1CreateGroupRequest {
    pub slug: GroupSlug,
    pub display_name: TrimmedString<1, 256>,
    #[serde(default, skip_serializing_if = "Nullish::is_absent")]
    pub description: Nullish<TrimmedString<0, 2048>>,
}

/// Group update request (all fields optional; description stays nullish).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1UpdateGroupRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<GroupSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<TrimmedString<1, 256>>,
    #[serde(default, skip_serializing_if = "Nullish::is_absent")]
    pub description: Nullish<TrimmedString<0, 2048>>,
}

/// Group member addition request.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1AddGroupMemberRequest {
    pub user_id: V1Uuid,
}

/// Group permission replacement request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1ReplaceGroupPermissionsRequest {
    pub grants: BoundedVec<V1TokenGrant, 0, 500>,
}

/// Organization creation request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1CreateOrgRequest {
    pub slug: OrgSlug,
    pub display_name: TrimmedString<1, 256>,
    /// Optional organization description (absent-or-string only; NOT nullable).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::common::serde_opts::optional_only"
    )]
    pub description: Option<TrimmedText<2048>>,
}

// ---------------------------------------------------------------------------
// Views
// ---------------------------------------------------------------------------

/// Organization visible to the caller.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1Organization {
    pub id: V1Uuid,
    pub slug: String,
    pub display_name: String,
    /// Caller permissions in the organization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<PermissionKey>>,
    #[serde(default, skip_serializing_if = "Nullish::is_absent")]
    pub description: Nullish<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<crate::common::V1WireTimestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<crate::common::V1WireTimestamp>,
}

/// Permission catalog entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1PermissionCatalogEntry {
    pub key: PermissionKey,
    pub description: String,
}

/// User metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1User {
    pub id: V1Uuid,
    pub username: String,
    pub email: String,
    #[serde(deserialize_with = "crate::common::serde_opts::required_nullable")]
    pub display_name: Option<String>,
    pub is_system: bool,
    pub is_active: bool,
    pub created_at: crate::common::V1WireTimestamp,
    pub updated_at: crate::common::V1WireTimestamp,
}

/// Created-user response payload (`data` body of [`V1UserCreateResponse`]).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1UserCreateData {
    pub user: V1User,
    /// One-time temporary password, if issued.
    pub temporary_password: Option<String>,
}

/// Admin password reset response payload (`data` body of
/// [`V1AdminPasswordResponse`]).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1AdminPasswordData {
    pub ok: JsonTrue,
    /// Temporary password, if issued.
    pub temporary_password: Option<String>,
}

/// Admin password reset response envelope.
pub type V1AdminPasswordResponse = V1DataResponse<V1AdminPasswordData>;

/// Group metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct V1Group {
    pub id: V1Uuid,
    pub org_id: V1Uuid,
    pub slug: String,
    pub display_name: String,
    pub description: Option<String>,
    /// External manager, if any.
    pub managed_by: Option<String>,
    /// External group key, if any.
    pub external_key: Option<String>,
    pub created_at: crate::common::V1WireTimestamp,
    pub updated_at: crate::common::V1WireTimestamp,
}

/// Permission catalog data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1PermissionCatalogData {
    pub permissions: Vec<V1PermissionCatalogEntry>,
}

// ---------------------------------------------------------------------------
// Response envelopes
// ---------------------------------------------------------------------------

/// Organization response envelope.
pub type V1OrganizationResponse = V1DataResponse<V1Organization>;
/// Organization list response envelope (plain data array, no pagination).
pub type V1OrganizationListResponse = V1DataResponse<Vec<V1Organization>>;
/// Permission catalog response envelope.
pub type V1PermissionCatalogResponse = V1DataResponse<V1PermissionCatalogData>;
/// User response envelope.
pub type V1UserResponse = V1DataResponse<V1User>;
/// Paginated user list response envelope.
pub type V1UserListResponse = V1ListResponse<V1User>;
/// Created-user response envelope.
pub type V1UserCreateResponse = V1DataResponse<V1UserCreateData>;
/// Group response envelope.
pub type V1GroupResponse = V1DataResponse<V1Group>;
/// Paginated group list response envelope.
pub type V1GroupListResponse = V1ListResponse<V1Group>;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use serde_json::json;

    const UUID: &str = "123e4567-e89b-12d3-a456-426614174000";
    const UUID2: &str = "00000000-0000-4000-8000-000000000000";
    const TS: &str = "2024-01-01T00:00:00.000Z";

    fn parse<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> Result<T, String> {
        serde_json::from_value(value).map_err(|err| err.to_string())
    }

    // -- org slugs ------------------------------------------------------------

    #[test]
    fn org_slug_validates_the_embedded_message_pattern() {
        assert_eq!(OrgSlug::try_from("acme").unwrap().as_str(), "acme");
        // Trimming precedes validation like the zod transform chain.
        assert_eq!(OrgSlug::try_from("  acme ").unwrap().as_str(), "acme");
        let too_short = OrgSlug::try_from("a").unwrap_err();
        assert_eq!(too_short.issues[0].message, ORG_SLUG_ERR);
        assert!(OrgSlug::try_from("A-bad").is_err());
        assert!(OrgSlug::try_from("-bad").is_err());
        assert!(OrgSlug::try_from("bad slug").is_err());
        // Boundary matrix: length 2..=63 inclusive.
        assert!(OrgSlug::try_from("ab").is_ok());
        assert!(OrgSlug::try_from("a".repeat(63).as_str()).is_ok());
        assert!(OrgSlug::try_from("a".repeat(64).as_str()).is_err());
    }

    #[test]
    fn group_slug_validates_the_pattern_and_bounds() {
        assert_eq!(GroupSlug::try_from("dev.team_2-x").unwrap().as_str(), "dev.team_2-x");
        assert!(GroupSlug::try_from(".lead").is_err()); // first char must be alnum
        assert!(GroupSlug::try_from("a").is_err()); // min length 2
        assert!(GroupSlug::try_from("a".repeat(129).as_str()).is_err());
        assert!(GroupSlug::try_from("a".repeat(128).as_str()).is_ok());
    }

    #[test]
    fn email_addresses_are_trimmed_and_format_checked() {
        assert_eq!(
            EmailAddress::try_from(" alice@example.test ").unwrap().as_str(),
            "alice@example.test"
        );
        assert!(EmailAddress::try_from("no-at-sign").is_err());
        assert!(EmailAddress::try_from("two@@at.test").is_err());
        assert!(EmailAddress::try_from("sp ace@example.test").is_err());
        assert!(
            EmailAddress::try_from(format!("{}\u{0040}example.test", "a".repeat(320))).is_err()
        );
    }

    // -- requests -------------------------------------------------------------

    #[test]
    fn update_user_request_rejects_email_changes() {
        // Ported assertion: generic profile updates must not accept emails.
        let update: V1UpdateUserRequest = parse(json!({ "displayName": "Alice" })).unwrap();
        assert_eq!(update.display_name.into_option().unwrap().as_str(), "Alice");
        assert!(parse::<V1UpdateUserRequest>(json!({ "email": "attacker@example.test" })).is_err());
    }

    #[test]
    fn create_user_request_applies_defaults_and_trims() {
        let created: V1CreateUserRequest = parse(json!({
            "username": " alice ",
            "email": "alice@example.test",
            "displayName": null,
        }))
        .unwrap();
        assert_eq!(created.username.as_str(), "alice");
        assert_eq!(created.email.as_str(), "alice@example.test");
        assert_eq!(created.password_mode, PasswordMode::None);
        assert!(created.display_name.is_absent());
        assert!(
            parse::<V1CreateUserRequest>(
                json!({ "username": "alice", "email": "alice@example.test", "extra": 1 })
            )
            .is_err()
        );
    }

    #[test]
    fn replace_group_permissions_caps_grants_at_500() {
        let grants: Vec<serde_json::Value> =
            std::iter::repeat_n(json!({ "permission": "org.read" }), 500).collect();
        let request: V1ReplaceGroupPermissionsRequest = parse(json!({ "grants": grants })).unwrap();
        assert_eq!(request.grants.0.len(), 500);
        let over: Vec<serde_json::Value> =
            std::iter::repeat_n(json!({ "permission": "org.read" }), 501).collect();
        assert!(parse::<V1ReplaceGroupPermissionsRequest>(json!({ "grants": over })).is_err());
    }

    #[test]
    fn create_org_request_requires_a_valid_slug() {
        let created: V1CreateOrgRequest =
            parse(json!({ "slug": "acme", "displayName": "Acme" })).unwrap();
        assert_eq!(created.slug.as_str(), "acme");
        assert_eq!(created.display_name.as_str(), "Acme");
        assert!(created.description.is_none());
        // Description is optional-only: explicit null is rejected (not nullable).
        assert!(
            parse::<V1CreateOrgRequest>(
                json!({ "slug": "acme", "displayName": "Acme", "description": null })
            )
            .is_err()
        );
    }

    #[test]
    fn create_group_request_accepts_null_descriptions() {
        let created: V1CreateGroupRequest =
            parse(json!({ "slug": "devs", "displayName": "Devs", "description": null })).unwrap();
        assert!(created.description.is_absent());
    }

    // -- views ----------------------------------------------------------------

    #[test]
    fn organization_view_parses_representative_rows() {
        let org: V1Organization = parse(json!({
            "id": UUID,
            "slug": "acme",
            "displayName": "Acme",
            "permissions": ["org.read"],
            "description": null,
            "createdAt": TS,
        }))
        .unwrap();
        assert_eq!(org.slug, "acme");
        assert_eq!(org.created_at.unwrap().to_string(), TS);
        // Unknown fields rejected on view schemas as well.
        assert!(
            parse::<V1Organization>(
                json!({ "id": UUID, "slug": "a", "displayName": "a", "bogus": 1 })
            )
            .is_err()
        );
    }

    #[test]
    fn user_view_requires_nullable_display_name_key() {
        let user: V1User = parse(json!({
            "id": UUID,
            "username": "alice",
            "email": "alice@example.test",
            "displayName": null,
            "isSystem": false,
            "isActive": true,
            "createdAt": TS,
            "updatedAt": TS,
        }))
        .unwrap();
        assert_eq!(user.display_name, None);
        // displayName key is required (nullable but not optional).
        assert!(
            parse::<V1User>(json!({
                "id": UUID,
                "username": "alice",
                "email": "alice@example.test",
                "isSystem": false,
                "isActive": true,
                "createdAt": TS,
                "updatedAt": TS,
            }))
            .is_err()
        );
    }

    #[test]
    fn group_view_parses_nullable_metadata() {
        let group: V1Group = parse(json!({
            "id": UUID,
            "orgId": UUID2,
            "slug": "devs",
            "displayName": "Devs",
            "description": null,
            "managedBy": null,
            "externalKey": null,
            "createdAt": TS,
            "updatedAt": TS,
        }))
        .unwrap();
        assert_eq!(group.org_id.to_string(), UUID2);
    }

    // -- envelopes ------------------------------------------------------------

    #[test]
    fn user_create_response_wraps_payload_with_one_time_secret() {
        let payload: V1UserCreateResponse = parse(json!({
            "data": {
                "user": {
                    "id": UUID,
                    "username": "alice",
                    "email": "alice@example.test",
                    "displayName": null,
                    "isSystem": false,
                    "isActive": true,
                    "createdAt": TS,
                    "updatedAt": TS,
                },
                "temporaryPassword": "one-time",
            }
        }))
        .unwrap();
        assert_eq!(payload.data.temporary_password.as_deref(), Some("one-time"));
    }

    #[test]
    fn admin_password_response_pins_ok_true() {
        let payload: V1AdminPasswordResponse = parse(json!({
            "data": { "ok": true, "temporaryPassword": null }
        }))
        .unwrap();
        assert_eq!(payload.data.ok, JsonTrue);
        assert!(
            parse::<V1AdminPasswordResponse>(
                json!({ "data": { "ok": false, "temporaryPassword": null } })
            )
            .is_err()
        );
    }

    #[test]
    fn paginated_list_envelopes_parse_representative_payloads() {
        let users: V1UserListResponse = parse(json!({
            "data": [],
            "pagination": { "limit": 10, "offset": 0, "total": 0 },
        }))
        .unwrap();
        assert_eq!(users.pagination.total, 0);
        let groups: V1GroupListResponse = parse(json!({
            "data": [{
                "id": UUID,
                "orgId": UUID2,
                "slug": "devs",
                "displayName": "Devs",
                "description": null,
                "managedBy": null,
                "externalKey": null,
                "createdAt": TS,
                "updatedAt": TS,
            }],
            "pagination": { "limit": 10, "offset": 0, "total": 1 },
        }))
        .unwrap();
        assert_eq!(groups.data.len(), 1);
    }

    #[test]
    fn user_list_query_supports_optional_search_term() {
        let bare: V1UserListQuery = parse(json!({})).unwrap();
        assert_eq!((bare.limit, bare.offset), (100, 0));
        assert!(bare.q.is_none());
        let searched: V1UserListQuery = parse(json!({ "q": " ali ", "limit": 25 })).unwrap();
        assert_eq!(searched.q.unwrap().as_str(), "ali");
        assert!(parse::<V1UserListQuery>(json!({ "q": "" })).is_err());
        assert!(parse::<V1UserListQuery>(json!({ "unknown": true })).is_err());
    }
}
