//! Row structs for the content-addressable storage tables.

use super::tenancy::row;
use crate::enums::{BlobState, UploadState};
use chrono::{DateTime, Utc};
use uuid::Uuid;

row! {
    /// Global CAS blob row keyed by `sha256:<hex>` digest.
    BlobRow {
        digest: String,
        size_bytes: i64,
        storage_key: String,
        media_type: Option<String>,
        ref_count: i32,
        #[sqlx(json)]
        state: BlobState,
        pending_since: Option<DateTime<Utc>>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// Logical reference to a blob from a repo; refcounts are trigger-owned.
    BlobRefRow {
        id: Uuid,
        digest: String,
        kind: String,
        repository_id: Uuid,
        scope: String,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// Content-addressable manifest; `raw` keeps EXACT original bytes.
    ContentManifestRow {
        id: Uuid,
        repository_id: Uuid,
        digest: String,
        media_type: String,
        artifact_type: Option<String>,
        subject_digest: Option<String>,
        raw: String,
        size_bytes: i64,
        config_digest: Option<String>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// Mutable tag -> manifest pointer.
    ContentTagRow {
        id: Uuid,
        repository_id: Uuid,
        package_id: Uuid,
        tag: String,
        manifest_id: Uuid,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// Manifest-to-layer reference for blob policy checks.
    ContentBlobRefRow {
        id: Uuid,
        repository_id: Uuid,
        package_id: Uuid,
        manifest_id: Uuid,
        blob_digest: String,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// Normalized registry asset catalog row.
    RegistryAssetRow {
        id: Uuid,
        org_id: Uuid,
        repository_id: Uuid,
        package_id: Option<Uuid>,
        package_version_id: Option<Uuid>,
        blob_ref_id: Option<Uuid>,
        digest: String,
        role: String,
        scope: String,
        path: Option<String>,
        media_type: Option<String>,
        size_bytes: i64,
        metadata: serde_json::Value,
        deleted_at: Option<DateTime<Utc>>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}

row! {
    /// Resumable upload session; the id IS the Docker-Upload-UUID.
    UploadSessionRow {
        id: Uuid,
        repository_id: Uuid,
        scope: String,
        storage_key: String,
        offset_bytes: i64,
        #[sqlx(json)]
        state: UploadState,
        multipart: Option<String>,
        expires_at: DateTime<Utc>,
        created_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    }
}
