//! Principal/decision helpers. Port of `packages/auth/src/principal.ts`; the
//! vocabulary types themselves live in the `types` crate (contract §4.1).

pub use types::{Decision, DenialCode, Principal, RegistryAccess, ResourceRef, ResourceType};

/// True when no credentials were presented.
pub fn is_anonymous(p: &Principal) -> bool {
    p.is_anonymous()
}

/// 401 for unauthenticated (triggers client re-auth), 403 otherwise.
pub fn http_status_for_denial(d: &Decision) -> u16 {
    if d.code == Some(DenialCode::Unauthenticated) { 401 } else { 403 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denial_status_mapping() {
        let unauth = Decision::deny(DenialCode::Unauthenticated, "authentication required");
        assert_eq!(http_status_for_denial(&unauth), 401);
        let forbidden = Decision::deny(DenialCode::InsufficientScope, "nope");
        assert_eq!(http_status_for_denial(&forbidden), 403);
    }

    #[test]
    fn anonymous_detection() {
        assert!(is_anonymous(&Principal::Anonymous));
        assert!(!is_anonymous(&Principal::RegistryToken { subject: "s".into(), access: vec![] }));
    }
}
