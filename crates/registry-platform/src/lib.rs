//! `registry-platform` — the concrete registry platform: request context, data
//! service (the real [`registry::RegistryData`] / [`registry::OciContentStore`]
//! behind `REGISTRY_DATA_V1` + `REGISTRY_CONTENT_V1`), hosted/proxy/virtual
//! dispatch, content lifecycle (blobs / OCI manifests / resumable uploads),
//! retention sweeps, quota governance, and repository resolution.
//!
//! Port of `packages/registry-platform/src` (ARCHITECTURE-RUST.md §2, §5).

pub mod content;
pub mod governance;
pub mod repositories;
pub mod routing;
pub mod runtime;

pub use content::artifacts::{are_all_artifacts_blocked, is_artifact_blocked};
pub use content::blobs::{
    commit_uploaded_blob_ref_tx, delete_unreferenced_cas_blob, discard_uncommitted_blob_put,
    ensure_active_blob_tx, ensure_blob_ref, increment_blob_ref_count_tx, insert_blob_ref_tx,
    lock_digest_tx, lock_digests_tx, release_blob_ref, store_blob_stream_with_ref,
    store_blob_with_ref, upload_blob_stream,
};
pub use content::upload_sessions::{
    create_upload_session, load_upload_session, mark_upload_session_aborted,
    reap_expired_content_upload_sessions, upload_session_complete_chunked, upload_session_resume,
};
pub use governance::quota::{
    adjust_artifacts_used_tx, adjust_storage_used_tx, assert_artifact_quota_row_allows,
    assert_storage_quota, assert_storage_quota_row_allows, lock_org_quota_tx,
    org_already_references_digest_tx,
};
pub use repositories::packages::{
    find_live_version, find_or_create_package, find_package_by_name, find_version,
};
pub use repositories::retention::{apply_retention, version_blob_digests};
pub use repositories::upstreams::{load_upstream, parse_upstream_credentials, upstream_fetch_url};
pub use repositories::virtual_members::load_virtual_members;
pub use routing::resolve_repository::{RepoResolution, ResolvedRepo, resolve_repository};
pub use runtime::data_service::DataService;
pub use runtime::dispatch::{
    dispatch_by_repo_kind, dispatch_hosted, dispatch_proxy, dispatch_virtual, is_read_method,
    rewrite_mount_path_in_text, rewrite_virtual_body, should_rewrite_virtual_body,
};
pub use runtime::request_context::{PlatformServices, build_request_context};
pub use runtime::scan_outbox::{
    SCAN_OUTBOX_RESET_GUARD_SQL, record_artifact_scan_outbox, record_artifact_scan_outbox_tx,
};
