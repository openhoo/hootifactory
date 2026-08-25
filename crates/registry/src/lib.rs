//! The registry plugin SDK (`crates/registry`): module descriptors, the
//! declarative route matcher, permission/auth DSL, error-envelope rendering,
//! and response/tar helpers.
//!
//! Port of `packages/registry/src` (see `docs/ARCHITECTURE-RUST.md` §4.7).
//! The SDK stays infrastructure-free: no db/storage/tokio-fs imports —
//! concrete IO happens in `registry-platform` behind the [`context::DataHandle`]
//! and closure seams defined here.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod auth;
mod context;
mod descriptor;
mod errors;
mod helpers;
mod permissions;
mod plugin;
mod registry;
mod routes;

pub use auth::{
    AuthChallenge, basic_auth_challenge, bearer_auth_challenge, bearer_auth_challenge_for_realm,
    docker_scope_actions, escape_quoted_string, registry_bearer_auth_challenge,
    registry_bearer_auth_challenge_with_service,
};
pub use context::{
    AppRouteCtx, AppRouteResource, AssetSummary, AuthorizeFn, CommitOutcome,
    CommitVersionBlobInput, DataHandle, EnqueueScanFn, EnqueueScanInput, FindOrCreatePackageInput,
    IssueBearerTokenFn, IssueBearerTokenInput, PackageHandle, PackageRow, RequestCtx,
    ResolveRepositoryFn, ResolvedRepo, ScanTag, ServeBlobDirective, ServeBlobRefKey,
    StoreBlobWithRefInput, StoredBlob, UploadLimits, VersionRow,
};
pub use descriptor::{Capabilities, CapabilityFlag, ErrorResponseKind, ModuleDescriptor};
pub use errors::{
    ErrorEnvelope, registry_error_response_for_kind, registry_error_to_module_response,
};
pub use helpers::tar;
pub use helpers::{
    BlobSelector, NewPackageRef, PublishImmutableVersionBlobInput, PublishSuccess,
    PublishVersionBlobOutcome, ServeBlobCommonOptions, ServeRegistryBlobOptions,
    ServeVersionBlobOptions, blocked_by_scan_policy, bytes_etag, bytes_response_with_etag,
    if_none_match, immutable_registry_blob_cache_control, json_response_with_etag,
    json_response_with_etag_and, publish_immutable_version_blob,
    publish_immutable_version_blob_response, response_with_etag, serve_asset_blob,
    serve_registry_blob, serve_version_blob, sha1_hex_bytes, sha1_hex_text, text_etag,
    text_response_with_etag,
};
pub use permissions::{
    ArtifactParamOptions, PackageParamOptions, Permission, PermissionResource,
    RegistryPermissionRule, artifact_param_resolver, artifact_permission, artifact_rule, by_params,
    package_param_resolver, package_permission, package_rule, read_only_permission,
    read_write_input, read_write_permission, route_permission, write_permission,
};
pub use plugin::{
    AppRoute, DependencyScanInput, DependencyScanResult, MetadataBody, RegistryMetadata,
    RegistryPlugin, ScanProvider, SearchQuery, SearchResult, SearchResultItem, UsageSnippet,
    UsageSnippetInput, VirtualMemberResponse, VirtualSearchInput,
};
pub use registry::{
    AliasPlugin, RegistryPluginRegistry, is_immutable_content_path, is_registry_mount_path,
    registry_plugins,
};
pub use routes::{
    CompiledRoute, CompiledRouteParam, RouteEntry, RouteFlags, RouteMatch, compile_route,
    compile_routes, match_route, match_route_with_head_fallback, safe_decode,
};

/// A request whose path is already repo-relative (§4.7).
pub type RegistryRequest = http::Request<axum::body::Body>;
/// A response returned by a registry plugin handler (§4.7).
pub type RegistryResponse = http::Response<axum::body::Body>;
