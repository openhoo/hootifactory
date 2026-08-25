//! Row structs for quotas / retention / audit log.

use super::tenancy::row;
use crate::enums::AuditResult;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

row! {
    /// Storage/artifact quota per org or per repository.
    QuotaRow {
        id: Uuid,
        org_id: Uuid,
        repository_id: Option<Uuid>,
        max_storage_bytes: Option<i64>,
        used_storage_bytes: i64,
        max_artifacts: Option<i64>,
        used_artifacts: i64,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

/// Typed `retention_policies.rules` jsonb payload (`RetentionRule` in TS).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RetentionRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_last_n: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age_days: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag_pattern: Option<String>,
}

row! {
    RetentionPolicyRow {
        id: Uuid,
        org_id: Uuid,
        repository_id: Option<Uuid>,
        #[sqlx(json)]
        rules: RetentionRule,
        action: String,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// Append-only audit trail entry. No `updated_at` — insert-only rows.
    AuditLogRow {
        id: Uuid,
        org_id: Option<Uuid>,
        actor_user_id: Option<Uuid>,
        actor_token_id: Option<Uuid>,
        actor_label: Option<String>,
        action: String,
        resource_type: Option<String>,
        resource_id: Option<String>,
        #[sqlx(json)]
        result: AuditResult,
        ip: Option<String>,
        detail: Option<serde_json::Value>,
        created_at: DateTime<Utc>,
    }
}
