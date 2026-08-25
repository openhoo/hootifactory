//! OIDC single sign-on. Port of `packages/auth/src/oidc*.ts`, split by
//! concern: vocabulary (`types`), claim extraction (`claim_path`), signed
//! state cookies (`state`), IdP-group mapping (`claims`), discovery/PKCE
//! client plumbing (`client`), and user/group sync (`sync`).

pub mod claim_path;
pub mod claims;
pub mod client;
pub mod state;
#[allow(clippy::module_inception)]
pub mod sync;
pub mod types;

pub use claim_path::{extract_groups, extract_string_claim};
pub use claims::map_groups_to_org_groups;
pub use client::{create_oidc_authorization_request, resolve_oidc_callback_claims};
pub use state::{
    safe_oidc_return_to, sign_hmac_payload, sign_oidc_state, verify_hmac_payload, verify_oidc_state,
};
pub use sync::{
    OidcEmailLinkRequiredError, oidc_identity_belongs_to_another_user, provider_config_from_env,
    sync_oidc_user,
};
pub use types::{
    OIDC_PROVIDER, OidcCallbackClaims, OidcGroupGrant, OidcGroupMappingTarget, OidcGroupMappings,
    OidcProviderConfig, SignedOidcState, SyncOidcUserInput, SyncOidcUserOptions, SyncedOidcUser,
};
