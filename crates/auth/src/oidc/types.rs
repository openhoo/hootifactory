//! OIDC vocabulary shared by the oidc submodules. Port of
//! `packages/auth/src/oidc-types.ts`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The external-identity provider discriminator for OIDC links.
pub const OIDC_PROVIDER: &str = "oidc";

/// Provider configuration resolved from `AUTH_OIDC_*`
/// (`OidcProviderConfig`).
#[derive(Debug, Clone)]
pub struct OidcProviderConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub scopes: Vec<String>,
    /// Dotted claim path carrying the group list (e.g. `"groups"` or
    /// `"realm.roles"`).
    pub group_claim: String,
    pub group_mappings: OidcGroupMappings,
    pub email_claim: Option<String>,
    pub username_claim: Option<String>,
}

/// One IdP group → local org/group target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcGroupMappingTarget {
    pub org: String,
    pub group: String,
}

/// `Record<string, {org, group}[]>` (`OidcGroupMappings`).
pub type OidcGroupMappings = BTreeMap<String, Vec<OidcGroupMappingTarget>>;

/// A mapped grant contributing to one local group
/// (`OidcGroupGrant`). `groups` lists the IdP groups that contributed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcGroupGrant {
    pub org: String,
    pub group: String,
    pub groups: Vec<String>,
}

/// The HMAC-signed login state carried in the browser cookie
/// (`SignedOidcState`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOidcState {
    #[serde(default = "missing_field_string")]
    pub state: String,
    #[serde(default = "missing_field_string")]
    pub nonce: String,
    #[serde(default = "missing_field_string")]
    pub code_verifier: String,
    #[serde(default = "missing_field_string")]
    pub return_to: String,
    pub expires_at: i64,
}

fn missing_field_string() -> String {
    // Strict-schema parity: zod rejects missing fields; deny_unknown_fields
    // covers extras, and this default keeps serde from erroring with a less
    // precise message. Validation below re-checks non-empty bounds.
    String::new()
}

impl SignedOidcState {
    /// Field-level constraints mirroring the TS zod schema (lengths + the
    /// safe-returnTo refine). Expiry is checked separately against `now`.
    pub fn validate_schema(&self) -> bool {
        fn bounded(value: &str, max: usize) -> bool {
            !value.is_empty() && value.len() <= max
        }
        bounded(&self.state, 512)
            && bounded(&self.nonce, 512)
            && bounded(&self.code_verifier, 512)
            && bounded(&self.return_to, 2048)
            && super::state::safe_oidc_return_to(Some(&self.return_to)) == self.return_to
            && self.expires_at >= 0
    }
}

/// Claims resolved from an OIDC callback (`OidcCallbackClaims`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcCallbackClaims {
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub groups: Vec<String>,
    pub grants: Vec<OidcGroupGrant>,
}

/// Input to [`crate::oidc::sync::sync_oidc_user`] (`SyncOidcUserInput`).
pub type SyncOidcUserInput = OidcCallbackClaims;

/// The linked/created user (`SyncedOidcUser`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncedOidcUser {
    pub id: Uuid,
    pub username: String,
}

/// Options for [`crate::oidc::sync::sync_oidc_user`] (`SyncOidcUserOptions`).
#[derive(Debug, Clone, Default)]
pub struct SyncOidcUserOptions {
    pub allow_existing_email_link: bool,
    pub target_user_id: Option<Uuid>,
}
