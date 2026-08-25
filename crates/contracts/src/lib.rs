//! `/api/v1` + `/api/auth` wire contracts — Rust port of
//! `packages/contracts/src` (`api-v1-*.ts`, `auth.ts`; `client.ts` is
//! intentionally not ported: the SSR web layer calls services directly).
//!
//! Wire-compatibility invariants (architecture contract §3.1):
//! * every TS `strictObject` maps to `#[serde(deny_unknown_fields)]`;
//! * camelCase keys everywhere via explicit serde attributes;
//! * nullable-vs-optional distinctions are preserved exactly:
//!   - required-nullable  => `Option<T>` without defaults,
//!   - optional-only      => `Option<T>` with `default` +
//!     `skip_serializing_if`,
//!   - nullish            => [`common::Nullish`] (absent | value | null);
//! * timestamps round-trip as RFC 3339 UTC with millisecond precision
//!   (`Date.toISOString()` parity).
//!
//! Pure crate: only `serde`, `serde_json`, `chrono`, `uuid`, `types`, and
//! `scan-core` — no framework or backend dependencies.
#![forbid(unsafe_code)]

pub mod auth_contracts;
pub mod common;
pub mod org;
pub mod repo;
pub mod session_auth;
pub mod validation;

// Flat barrel surface, mirroring packages/contracts/src/api-v1.ts + index.ts
// (`client.ts` intentionally not ported: SSR calls services directly).
pub use auth_contracts::*;
pub use common::*;
pub use org::*;
pub use repo::*;
pub use session_auth::*;
// Enum passthroughs: the wire vocabularies live once, in their foundation
// crates; the contracts crate never redefines them.
pub use scan_core::{ArtifactState, FindingType, PolicyMode, Severity};
pub use types::{
    PermissionKey, PolicyName, RegistryModuleId, RepoKind, TokenTarget, TokenType, Visibility,
};

pub use validation::{ContractError, FieldIssue};

#[cfg(test)]
mod barrel_tests {
    #![allow(clippy::unwrap_used)]
    use crate::{TokenType, V1CreateTokenRequest, V1ListResponse, V1TokenGrant, V1Uuid};

    #[test]
    fn re_exports_the_api_v1_schema_surface() {
        let uuid = V1Uuid::try_from("123e4567-e89b-12d3-a456-426614174000").unwrap();
        assert_eq!(uuid.as_uuid().to_string(), "123e4567-e89b-12d3-a456-426614174000");
        let grant = V1TokenGrant::from_raw_permission("org.read").unwrap();
        assert_eq!(grant.permission.to_key(), types::PermissionKey::OrgRead);
        let _ = std::mem::size_of::<V1ListResponse<crate::repo::V1PackageSummary>>();
        let request: V1CreateTokenRequest = serde_json::from_value(serde_json::json!({
            "name": "ci",
            "grants": [{ "permission": "org.read" }],
        }))
        .unwrap();
        assert_eq!(request.r#type, TokenType::Personal);
    }
}
