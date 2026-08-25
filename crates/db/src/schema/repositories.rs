//! Row structs for repositories / upstreams / virtual members.

use super::tenancy::row;
use crate::enums::{RepoKind, Visibility};
use chrono::{DateTime, Utc};
use uuid::Uuid;

row! {
    /// Org + registry module + kind binding; `mount_path` is globally unique.
    RepositoryRow {
        id: Uuid,
        org_id: Uuid,
        name: String,
        module_id: String,
        #[sqlx(json)]
        kind: RepoKind,
        #[sqlx(json)]
        visibility: Visibility,
        mount_path: String,
        storage_prefix: String,
        description: Option<String>,
        config: serde_json::Value,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// Upstream source for proxy/remote repos.
    RepositoryUpstreamRow {
        id: Uuid,
        repository_id: Uuid,
        url: String,
        priority: i32,
        cache_ttl_seconds: i32,
        credentials: Option<serde_json::Value>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// Virtual repo member in resolution order.
    VirtualRepoMemberRow {
        id: Uuid,
        virtual_repo_id: Uuid,
        member_repo_id: Uuid,
        position: i32,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}
