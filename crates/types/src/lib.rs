//! Shared vocabulary for Hootifactory — Rust port of `packages/types`.
//!
//! Wire compatibility is non-negotiable: every enum serializes to the exact
//! TS string union value, `PERMISSION_KEYS` keeps the exact 38-key order.

pub mod enums;
pub mod permissions;
pub mod principal;

pub use enums::{
    ACTIONS, AUDIT_RESULTS, AUTH_EMAIL_TOKEN_PURPOSES, Action, AuditResult, AuthEmailTokenPurpose,
    BLOB_STATES, BlobState, DenialCode, EMAIL_TEMPLATES, EmailTemplate, LOG_LEVELS, LogLevel,
    POLICY_NAMES, ParseEnumError, PolicyName, REPO_KINDS, RepoKind, ResourceType,
    SCANNER_CLI_RUNTIMES, ScannerCliRuntime, TOKEN_TARGETS, TOKEN_TYPES, TokenTarget, TokenType,
    UPLOAD_STATES, UploadState, VISIBILITIES, Visibility,
};
pub use permissions::{PERMISSION_KEYS, PermissionGrant, PermissionKey, TokenAction, TokenGrant};
pub use principal::{Decision, Principal, RegistryAccess, ResourceRef, TokenPrincipal};

/// Identifier of a registry module (`RegistryModuleId = string` in TS).
pub type RegistryModuleId = String;

#[cfg(test)]
mod tests {
    #[test]
    fn registry_module_ids_are_plain_strings() -> Result<(), Box<dyn std::error::Error>> {
        let module_id: crate::RegistryModuleId = "cargo".to_owned();
        assert_eq!(module_id, "cargo");
        Ok(())
    }
}
