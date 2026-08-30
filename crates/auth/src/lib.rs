//! Authentication & authorization domain crate — full port of
//! `packages/auth/src` (see docs/ARCHITECTURE-RUST.md §4.5). Public surface
//! mirrors the TS `index.ts` / `access-management.ts` re-export graph.

mod error;

pub mod access_groups;
pub mod access_permissions;
pub mod access_users;
pub mod audit;
pub mod authorize;
pub mod breached_password;
pub mod can;
pub mod create_token_request;
pub mod email_tokens;
pub mod oidc;
pub mod organizations;
pub mod password;
pub mod permission_grants;
pub mod permissions;
pub mod principal;
pub mod registry_jwt;
pub mod scope;
pub mod secret;
pub mod sessions;
pub mod throttle;
pub mod token_grants;
pub mod token_management;
pub mod tokens;
pub mod users;

pub use error::{AuthError, AuthResult};

// ---- index.ts parity -------------------------------------------------------
pub use types::TokenGrant;

// password
pub use password::{hash_password, verify_password};
// secret
pub use secret::{random_secret, sha256_hex};
// permissions
pub use permissions::{
    PERMISSIONS, permission_description, permission_for_action, permission_implies,
};
// scope
pub use scope::{TokenScopeRepository, pattern_matches, scope_may_target_repo};
// principal
pub use principal::{Decision, DenialCode, Principal, RegistryAccess, ResourceRef, ResourceType};
pub use principal::{http_status_for_denial, is_anonymous};
// can
pub use can::{CanInput, can};
// authorize
pub use authorize::{Authorizer, authorize, authorize_permission, effective_permission_grants_for};
// sessions
pub use sessions::{
    CreateSessionOptions, create_session, resolve_session, revoke_session, revoke_sessions_for_user,
};
// tokens
pub use tokens::{
    ApiTokenWithOwner, CreateTokenInput, GeneratedToken, TOKEN_PREFIX, TokenActor,
    create_api_token, generate_token_secret, get_api_token_by_id, get_api_token_with_owner,
    get_token_grants, hash_token, list_org_tokens, list_org_tokens_owned_by,
    permission_grant_to_token_grant, record_token_last_used, resolve_token, revoke_token,
    rotate_token, sort_token_grants,
};
// permission-grants (re-exported under their TS names)
pub use permission_grants::{
    CreatePermissionGrantInput, GrantSubject, OrgFilter, PermissionGrantRow,
    create_permission_grant, permission_grant_allows, permission_grants_allow,
    permission_grants_for_token, permission_grants_for_user, replace_subject_permission_grants,
};
// token-grants
pub use token_grants::{
    can_grant_permission, resource_for_grant, validate_assignable_permission_grants,
    validate_token_grant,
};
// create-token-request
pub use create_token_request::{
    CreateApiTokenRequestInput, DEFAULT_TOKEN_TTL_MS, ResolvedCreateApiTokenRequest,
    resolve_create_api_token_request,
};
// audit
pub use audit::{AuditActor, AuditEntry, audit_actor, write_audit};
// registry-jwt
pub use registry_jwt::{
    IssueTokenOptions, REGISTRY_TOKEN_SERVICE, RegistryAccessClaim,
    initialize_registry_signing_keys, issue_registry_token, registry_jwks, verify_registry_token,
};
// breached-password
pub use breached_password::{
    BREACHED_PASSWORD_MESSAGE, BreachedPasswordCheckDeps, is_breached_password,
};
// users
pub use users::{
    CreateLocalUserInput, PasswordResetUser, authenticate_user_password, create_local_user,
    dummy_password_reset_work, find_password_reset_user, user_principal_by_id,
};
// organizations
pub use organizations::{
    AccessibleOrg, CreateOrganizationInput, ORG_OWNER_PERMISSIONS, create_organization_with_owner,
    get_organization_by_id, list_accessible_orgs,
};
// access-management re-exports (access-users / access-groups / access-permissions)
pub use access_groups::{
    AddGroupMemberError, add_group_member, create_group, delete_group, get_group_by_id,
    get_group_in_org, grants_for_group, list_group_members, list_groups, remove_group_member,
    update_group,
};
pub type GroupRow = db::GroupRow;
pub type GroupMembershipRow = db::GroupMembershipRow;
pub use access_permissions::{
    SYSTEM_ADMIN_BOOTSTRAP_SOURCE, bootstrap_system_admins, permission_catalog,
    replace_group_grants, token_grant_values,
};
pub use access_users::{
    AdminUserOutcome, CreateAdminUserInput, PasswordMode, add_org_member, count_users,
    create_admin_user, get_user_by_id, list_org_members, list_users, remove_org_member,
    set_temporary_password, set_user_active, update_user_profile,
};
pub type UserRow = db::UserRow;
// email-tokens
pub use email_tokens::{
    CreateAuthEmailTokenInput, consume_auth_email_token, create_auth_email_token,
    generate_auth_email_token_secret, hash_auth_email_token, reset_password_with_token,
};
// throttle
pub use throttle::{
    ConsumeThrottleInput, SharedAuthThrottleBucket, SharedAuthThrottleResult,
    clear_shared_auth_throttle_bucket, consume_shared_auth_throttle_bucket, retry_after_seconds,
    sweep_expired_auth_throttle_buckets,
};
// token-management
pub use token_management::{
    PrincipalActor, TokenManagementResult, authorize_token_creation, principal_actor,
    token_resource_decision, validate_created_token_grant, visible_tokens_for_principal,
};

/// Re-exported row type used across the auth surface (`PermissionGrantRow`
/// in the TS was defined here; the Rust one lives in `db`).
pub use db::PermissionGrantRow as AuthPermissionGrantRow;
