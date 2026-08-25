//! Row structs for packages / versions / tags.

use super::tenancy::row;
use chrono::{DateTime, Utc};
use uuid::Uuid;

row! {
    /// Module-agnostic package identity.
    PackageRow {
        id: Uuid,
        org_id: Uuid,
        repository_id: Uuid,
        name: String,
        namespace: Option<String>,
        metadata: serde_json::Value,
        latest_version: Option<String>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// One published version. `metadata` is SINGLE-encoded jsonb in this
    /// baseline (ARCHITECTURE-RUST.md §5 decision).
    PackageVersionRow {
        id: Uuid,
        org_id: Uuid,
        package_id: Uuid,
        version: String,
        metadata: serde_json::Value,
        size_bytes: i64,
        published_by_user_id: Option<Uuid>,
        published_by_token_id: Option<Uuid>,
        deleted_at: Option<DateTime<Utc>>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// Mutable named pointer to a version (npm dist-tag, release channel…).
    VersionTagRow {
        id: Uuid,
        package_id: Uuid,
        tag: String,
        version_id: Uuid,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}
