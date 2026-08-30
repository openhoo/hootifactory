//! Row structs for organizations / users / memberships / groups.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

macro_rules! row {
    (
        $(#[$meta:meta])*
        $name:ident { $( $(#[$fmeta:meta])* $field:ident : $ty:ty ),* $(,)? }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, sqlx::FromRow)]
        pub struct $name {
            $( $(#[$fmeta])* pub $field: $ty, )*
        }
    };
}

pub(crate) use row;

row! {
    /// Tenant root. Everything tenant-scoped carries `org_id`.
    OrganizationRow {
        id: Uuid,
        slug: String,
        display_name: String,
        description: Option<String>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

/// `{ issuer, subject }` jsonb payload on `users.external_idp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserExternalIdp {
    pub issuer: String,
    pub subject: String,
}

row! {
    UserRow {
        id: Uuid,
        email: String,
        username: String,
        display_name: Option<String>,
        /// Null for SSO-only or system identities (argon2id PHC string).
        password_hash: Option<String>,
        is_system: bool,
        is_active: bool,
        #[sqlx(json(nullable))]
        external_idp: Option<UserExternalIdp>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// A user's organization membership.
    MembershipRow {
        id: Uuid,
        org_id: Uuid,
        user_id: Uuid,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    GroupRow {
        id: Uuid,
        org_id: Uuid,
        slug: String,
        display_name: String,
        description: Option<String>,
        /// Groups owned by an external provider are membership-synced at login.
        managed_by: Option<String>,
        external_key: Option<String>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    GroupMembershipRow {
        id: Uuid,
        org_id: Uuid,
        group_id: Uuid,
        user_id: Uuid,
        source: String,
        provider: Option<String>,
        external_key: Option<String>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}
