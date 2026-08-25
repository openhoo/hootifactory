//! Row structs for tokens / grants / sessions / email auth / throttle /
//! delivery ledger / external identities / deactivation snapshots.

use super::tenancy::row;
use crate::enums::{AuthEmailTokenPurpose, TokenType};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

row! {
    /// Opaque API token. Only the SHA-256 `token_hash` is stored.
    ApiTokenRow {
        id: Uuid,
        org_id: Uuid,
        owner_user_id: Option<Uuid>,
        #[sqlx(json)]
        r#type: TokenType,
        name: String,
        token_hash: String,
        token_prefix: String,
        expires_at: Option<DateTime<Utc>>,
        revoked_at: Option<DateTime<Utc>>,
        revoked_by_user_id: Option<Uuid>,
        revoked_by_token_id: Option<Uuid>,
        revocation_reason: Option<String>,
        rotated_at: Option<DateTime<Utc>>,
        rotated_by_user_id: Option<Uuid>,
        rotated_by_token_id: Option<Uuid>,
        last_used_at: Option<DateTime<Utc>>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// User/group/token-subject permission grant.
    PermissionGrantRow {
        id: Uuid,
        org_id: Option<Uuid>,
        user_id: Option<Uuid>,
        group_id: Option<Uuid>,
        token_id: Option<Uuid>,
        permission: String,
        repository_id: Option<Uuid>,
        repository_pattern: Option<String>,
        package_pattern: Option<String>,
        artifact_pattern: Option<String>,
        policy: Option<String>,
        token_target: Option<String>,
        target_token_id: Option<Uuid>,
        granted_by_user_id: Option<Uuid>,
        source: Option<String>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// Server-side UI session (revocable).
    SessionRow {
        id: Uuid,
        user_id: Uuid,
        token_hash: String,
        expires_at: DateTime<Utc>,
        revoked_at: Option<DateTime<Utc>>,
        ip: Option<String>,
        user_agent: Option<String>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

/// Free-form metadata jsonb payload on `auth_email_tokens`.
pub type AuthEmailTokenMetadata = serde_json::Value;

row! {
    /// One-time, email-delivered auth token (SHA-256 hash stored).
    AuthEmailTokenRow {
        id: Uuid,
        #[sqlx(json)]
        purpose: AuthEmailTokenPurpose,
        user_id: Uuid,
        email: String,
        token_hash: String,
        expires_at: DateTime<Utc>,
        consumed_at: Option<DateTime<Utc>>,
        metadata: AuthEmailTokenMetadata,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// Rate-limit bucket keyed by hash; CASE-upsert target of the throttle code.
    AuthThrottleBucketRow {
        bucket_hash: String,
        scope: String,
        count: i32,
        reset_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// Durable idempotency claim for queued email delivery; `sent_at` is the
    /// post-SMTP confirmation and stays NULL while the send is in flight.
    EmailDeliveryRow {
        id: Uuid,
        delivery_key: String,
        template: String,
        recipient: String,
        sent_at: Option<DateTime<Utc>>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// External identity link for SSO providers.
    ExternalIdentityRow {
        id: Uuid,
        provider: String,
        issuer: String,
        subject: String,
        user_id: Uuid,
        email: Option<String>,
        last_login_at: Option<DateTime<Utc>>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

/// Serialized org membership captured on deactivation (`DeactivatedMembershipSnapshot`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeactivatedMembershipSnapshot {
    pub org_id: Uuid,
}

/// Serialized group membership captured on deactivation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeactivatedGroupMembershipSnapshot {
    pub org_id: Uuid,
    pub group_id: Uuid,
    pub source: String,
    pub provider: Option<String>,
    pub external_key: Option<String>,
}

/// Serialized user-subject permission grant captured on deactivation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeactivatedPermissionGrantSnapshot {
    pub org_id: Option<Uuid>,
    pub permission: String,
    pub repository_id: Option<Uuid>,
    pub repository_pattern: Option<String>,
    pub package_pattern: Option<String>,
    pub artifact_pattern: Option<String>,
    pub policy: Option<String>,
    pub token_target: Option<String>,
    pub target_token_id: Option<Uuid>,
    pub granted_by_user_id: Option<Uuid>,
    pub source: Option<String>,
}

row! {
    /// What deactivating a user removed; consumed (deleted) on reactivation.
    /// One row per deactivated user — PK is `user_id`, no timestamps.
    UserDeactivationSnapshotRow {
        user_id: Uuid,
        #[sqlx(json)]
        memberships: Vec<DeactivatedMembershipSnapshot>,
        #[sqlx(json)]
        group_memberships: Vec<DeactivatedGroupMembershipSnapshot>,
        #[sqlx(json)]
        permission_grants: Vec<DeactivatedPermissionGrantSnapshot>,
        deactivated_at: DateTime<Utc>,
    }
}
