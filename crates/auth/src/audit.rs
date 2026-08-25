//! Append-only audit trail. Port of `packages/auth/src/audit.ts`: actor
//! fields are derived from the Principal, never trusted from the request.

use serde_json::Value;
use uuid::Uuid;

use db::Db;
use types::{AuditResult, Principal};

use crate::error::AuthResult;

fn to_db_result(result: AuditResult) -> db::AuditResult {
    match result {
        AuditResult::Allow => db::AuditResult::Allow,
        AuditResult::Deny => db::AuditResult::Deny,
        AuditResult::Success => db::AuditResult::Success,
        AuditResult::Failure => db::AuditResult::Failure,
    }
}

/// One audit entry (`AuditEntry`).
#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub org_id: Option<Uuid>,
    pub action: String,
    pub result: AuditResult,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub ip: Option<String>,
    pub detail: Option<Value>,
    pub principal: Option<Principal>,
}

/// Derived actor columns (`actorUserId`, `actorTokenId`, `actorLabel`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditActor {
    pub actor_user_id: Option<Uuid>,
    pub actor_token_id: Option<Uuid>,
    pub actor_label: String,
}

/// Derive actor fields from a Principal exactly like the TS `writeAudit`.
pub fn audit_actor(principal: Option<&Principal>) -> AuditActor {
    match principal {
        Some(Principal::User { user_id, username }) => AuditActor {
            actor_user_id: Some(*user_id),
            actor_token_id: None,
            actor_label: username.clone(),
        },
        Some(Principal::Token(token)) => {
            let owner = token.owner_user_id.as_deref().and_then(|s| s.parse().ok());
            AuditActor {
                actor_user_id: owner,
                actor_token_id: token.token_id.parse().ok(),
                actor_label: format!("token:{}", token.token_id),
            }
        }
        Some(Principal::RegistryToken { subject, .. }) => AuditActor {
            actor_user_id: None,
            actor_token_id: None,
            actor_label: format!("registry:{subject}"),
        },
        Some(Principal::Anonymous) | None => AuditActor {
            actor_user_id: None,
            actor_token_id: None,
            actor_label: "anonymous".to_owned(),
        },
    }
}

/// Insert an audit row (`writeAudit`).
pub async fn write_audit(db: &Db, entry: &AuditEntry) -> AuthResult<()> {
    let actor = audit_actor(entry.principal.as_ref());
    sqlx::query(
        "INSERT INTO audit_log \
         (org_id, actor_user_id, actor_token_id, actor_label, action, resource_type, resource_id, \
          result, ip, detail) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(entry.org_id)
    .bind(actor.actor_user_id)
    .bind(actor.actor_token_id)
    .bind(actor.actor_label)
    .bind(&entry.action)
    .bind(entry.resource_type.clone())
    .bind(entry.resource_id.clone())
    .bind(to_db_result(entry.result))
    .bind(entry.ip.clone())
    .bind(entry.detail.clone())
    .execute(db.pool())
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use types::TokenPrincipal;

    #[test]
    fn user_principals_record_the_user_id_and_username_label() {
        // Port of packages/auth/src/audit.test.ts (derivation only; the
        // insert itself is exercised by the DATABASE_URL-gated suite).
        let p = Principal::User { user_id: Uuid::nil(), username: "alice".to_owned() };
        let actor = audit_actor(Some(&p));
        assert_eq!(actor.actor_user_id, Some(Uuid::nil()));
        assert_eq!(actor.actor_token_id, None);
        assert_eq!(actor.actor_label, "alice");
    }

    #[test]
    fn token_principals_record_owner_token_and_label() {
        let token_id = Uuid::new_v4();
        let owner_user_id = Uuid::new_v4();
        let p = Principal::Token(Arc::new(TokenPrincipal {
            token_id: token_id.to_string(),
            org_id: "org-1".to_owned(),
            owner_user_id: Some(owner_user_id.to_string()),
            owner_username: None,
            name: None,
            grants: vec![],
            is_robot: false,
        }));
        let actor = audit_actor(Some(&p));
        assert_eq!(actor.actor_token_id, Some(token_id));
        assert_eq!(actor.actor_user_id, Some(owner_user_id));
        assert_eq!(actor.actor_label, format!("token:{token_id}"));
    }

    #[test]
    fn registry_tokens_record_a_registry_label() {
        let p = Principal::RegistryToken { subject: "svc".to_owned(), access: vec![] };
        let actor = audit_actor(Some(&p));
        assert_eq!(actor.actor_user_id, None);
        assert_eq!(actor.actor_token_id, None);
        assert_eq!(actor.actor_label, "registry:svc");
    }

    #[test]
    fn missing_principal_records_anonymous() {
        let actor = audit_actor(None);
        assert_eq!(actor.actor_user_id, None);
        assert_eq!(actor.actor_token_id, None);
        assert_eq!(actor.actor_label, "anonymous");
    }
}
