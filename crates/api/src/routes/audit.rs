//! Fire-and-forget audit writes. Port of `apps/api/src/routes/http.ts` +
//! `lib/audit-success.ts`: auditing must never fail a request, so the write is
//! spawned and failures logged best-effort.

use types::Principal;

use crate::request_ip;
use crate::state::AppState;

/// An audit entry under construction (`AuditEntry` minus derived fields).
#[derive(Debug, Clone, Default)]
pub struct AuditEntry {
    pub org_id: Option<uuid::Uuid>,
    pub action: String,
    pub result: Option<types::AuditResult>,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub ip: Option<String>,
    pub detail: Option<serde_json::Value>,
    pub principal: Option<Principal>,
}

/// Wire value for success outcomes (`AUDIT_RESULT.success`).
pub const AUDIT_SUCCESS: types::AuditResult = types::AuditResult::Success;

/// Wire value for failure outcomes (`AUDIT_RESULT.failure`).
pub const AUDIT_FAILURE: types::AuditResult = types::AuditResult::Failure;

/// Enqueue an audit write, deriving the client IP unless already set
/// (`audit`). Spawned: never awaited by the handler.
pub fn audit(
    state: &AppState,
    peer_address: Option<&str>,
    forwarded_for: Option<&str>,
    mut entry: AuditEntry,
) {
    if entry.ip.is_none() {
        entry.ip = request_ip::client_ip_or_none(&state.env, peer_address, forwarded_for);
    }
    let db = state.db.clone();
    let converted = to_auth_entry(entry);
    tokio::spawn(async move {
        if let Err(err) = auth::write_audit(&db, &converted).await {
            tracing::warn!(error = %err, action = %converted.action, "audit write failed");
        }
    });
}

fn to_auth_entry(entry: AuditEntry) -> auth::AuditEntry {
    auth::AuditEntry {
        org_id: entry.org_id,
        action: entry.action,
        result: entry.result.unwrap_or(AUDIT_FAILURE),
        resource_type: entry.resource_type,
        resource_id: entry.resource_id,
        ip: entry.ip,
        detail: entry.detail,
        principal: entry.principal,
    }
}

/// Success-path shorthand filling result + principal (`auditSuccess`).
pub fn audit_success(state: &AppState, principal: &Principal, entry: AuditEntry) {
    let mut full = entry;
    full.result = Some(AUDIT_SUCCESS);
    full.principal = Some(principal.clone());
    audit(state, None, None, full);
}
