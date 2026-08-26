//! The `RegistryPlugin` trait — the seam between protocol modules and the
//! agnostic platform (§4.7).
//!
//! Port of `RegistryPlugin` from `plugin/adapter.ts`. The platform owns HTTP,
//! route resolution, auth decisions, CAS lifecycle, and scan execution;
//! module implementations provide all protocol-specific behavior behind this
//! interface. Optional TS methods become default-no-op trait hooks.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use http::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::AuthChallenge;
use crate::context::{AppRouteResource, RequestCtx, ResolvedRepo};
use crate::descriptor::ModuleDescriptor;
use crate::permissions::Permission;
use crate::routes::RouteMatch;
use crate::{RegistryRequest, RegistryResponse};

/// Body of a metadata document: text or raw bytes (`body: string | Uint8Array`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetadataBody {
    Text(String),
    Bytes(Vec<u8>),
}

/// `RegistryMetadata`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryMetadata {
    pub content_type: String,
    pub body: MetadataBody,
    pub headers: Vec<(String, String)>,
}

/// `SearchQuery`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchQuery {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// `SearchResultItem`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchResultItem {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// `SearchResult`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchResult {
    pub items: Vec<SearchResultItem>,
    pub total: i64,
}

/// `RegistryUsageSnippetInput`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsageSnippetInput {
    pub base_url: String,
    pub host: String,
    pub mount_path: String,
    pub package_name: Option<String>,
    pub version: Option<String>,
}

/// `RegistryUsageSnippet`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageSnippet {
    pub title: String,
    pub code: String,
}

/// A member repo's response collected during virtual dispatch.
#[derive(Debug)]
pub struct VirtualMemberResponse {
    pub member: ResolvedRepo,
    pub response: RegistryResponse,
}

/// Collector supplied by the virtual-dispatch layer: given a per-member
/// request + member repo, fans out and returns all member responses.
/// (First <400 wins / body rewriting happen in the platform, not here.)
pub type CollectMemberResponsesFn = Arc<
    dyn Fn(
            RegistryRequest,
            ResolvedRepo,
        ) -> Pin<Box<dyn Future<Output = Vec<VirtualMemberResponse>> + Send>>
        + Send
        + Sync,
>;

/// `RegistryVirtualSearchInput`.
pub struct VirtualSearchInput {
    pub req: RegistryRequest,
    pub ctx: RequestCtx,
    pub collect_member_responses: CollectMemberResponsesFn,
}

impl std::fmt::Debug for VirtualSearchInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualSearchInput").field("ctx", &self.ctx).finish_non_exhaustive()
    }
}

/// `RegistryDependencyScanInput`.
#[derive(Clone, Debug, Default)]
pub struct DependencyScanInput {
    pub metadata: Value,
}

/// `RegistryDependencyScanResult` (deps map → OSV ecosystem/purl type).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DependencyScanResult {
    pub deps: Vec<(String, String)>,
    pub osv_ecosystem: Option<&'static str>,
    pub purl_type: Option<&'static str>,
}

/// Dependency-graph derivation hook shared by [`ScanProvider`].
type DependencyGraphFn = Arc<dyn Fn(&DependencyScanInput) -> DependencyScanResult + Send + Sync>;

/// Referenced-CAS-digest extraction hook shared by [`ScanProvider`].
type ReferencedDigestsFn = Arc<dyn Fn(&Value) -> Vec<String> + Send + Sync>;

/// Scan-provider hooks a module can expose to the scan worker
/// (`RegistryScanProvider`). Every hook is optional; absent hooks simply
/// disable the corresponding scan capability for the module.
#[derive(Clone, Default)]
pub struct ScanProvider {
    pub default_osv_ecosystem: Option<&'static str>,
    /// Derive a dependency graph from a stored version's metadata.
    pub dependency_graph: Option<DependencyGraphFn>,
    /// Candidate CAS blob digests referenced by a version's metadata — used
    /// by retention/GC. The caller validates returned strings, so modules own
    /// their metadata shape without knowing the digest format.
    pub referenced_digests: Option<ReferencedDigestsFn>,
}

impl std::fmt::Debug for ScanProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScanProvider")
            .field("default_osv_ecosystem", &self.default_osv_ecosystem)
            .field("dependency_graph", &self.dependency_graph.is_some())
            .field("referenced_digests", &self.referenced_digests.is_some())
            .finish()
    }
}

/// An app-level route mounted at an absolute path, outside the repo mount
/// tree (`RegistryAppRoute`).
#[derive(Clone)]
pub struct AppRoute {
    pub method: Method,
    /// Absolute request path of the module app-level route.
    pub pattern: &'static str,
    pub handler: AppRouteHandler,
}

/// Handler future type for [`AppRoute`].
pub type AppRouteHandler = Arc<
    dyn Fn(crate::context::AppRouteCtx) -> Pin<Box<dyn Future<Output = RegistryResponse> + Send>>
        + Send
        + Sync,
>;

impl std::fmt::Debug for AppRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppRoute")
            .field("method", &self.method)
            .field("pattern", &self.pattern)
            .finish_non_exhaustive()
    }
}

/// A registry module (§4.7). The platform owns HTTP, route resolution, auth
/// decisions, CAS lifecycle, and scan execution; module implementations
/// provide all protocol-specific behavior behind this interface.
///
/// Deviations from §4.7, deliberate and documented:
/// - `routes()` returns owned entries (cheap clones of `'static`-string
///   data) and compiled tables live per-module as `Arc<[CompiledRoute]>`
///   with owned `RouteEntry` values — `Box::leak` is forbidden by project
///   rule rs-box-leak, so `RouteMatch.entry` is an owned clone instead of
///   the sketched `&'static RouteEntry`. Every observable property (stable
///   handler ids, flags, patterns) is preserved by value semantics.
/// - [`Self::required_permission`] returns
///   `Result<Permission, RegistryError>` because TS may THROW a parse error
///   before permission resolution when param schemas reject; hosts must
///   surface that error with the module's envelope instead of proceeding to
///   authorization, and `Result` carries that path without panics.
/// - optional TS members become explicit `Option`-returning or no-op defaults
///   instead of undefined checks at call sites.
#[async_trait]
pub trait RegistryPlugin: Send + Sync {
    fn descriptor(&self) -> &ModuleDescriptor;

    /// Module identity used for registry keys and dispatch. Defaults to
    /// `descriptor().id`; alias registrations override this (and
    /// [`Self::display_name`]) without wrapping the whole descriptor.
    fn id(&self) -> &str {
        self.descriptor().id
    }

    /// Display identity shown in the web UI; aliases override it.
    fn display_name(&self) -> &str {
        self.descriptor().display_name
    }

    fn capabilities(&self) -> crate::descriptor::Capabilities {
        self.descriptor().capabilities
    }

    fn error_response_kind(&self) -> crate::descriptor::ErrorResponseKind {
        self.descriptor().error_response_kind
    }

    /// Declarative routes, mounted under the repo's mount path.
    fn routes(&self) -> Vec<crate::routes::RouteEntry>;

    /// Pure mapping (method, match) → required permission. May fail with a
    /// `RegistryError` when param schemas reject: validation runs before
    /// permission resolution, so hosts surface that error with the module's
    /// envelope instead of proceeding to authorization.
    fn required_permission(
        &self,
        method: &Method,
        m: &RouteMatch,
        ctx: &RequestCtx,
    ) -> Result<Permission, hooti_core::errors::RegistryError>;

    /// Handle a matched request (dispatch by `match.entry.handler_id`).
    async fn handle(
        &self,
        m: RouteMatch,
        req: RegistryRequest,
        ctx: RequestCtx,
    ) -> RegistryResponse;

    /// The WWW-Authenticate challenge on 401/403 (npm/pypi: Basic, docker:
    /// Bearer). `None` means "no challenge" — plain status only.
    fn auth_challenge(&self, _perm: &Permission, _ctx: &RequestCtx) -> Option<AuthChallenge> {
        None
    }

    // ── optional, for virtual repos ─────────────────────────────────────────

    /// Produce the merged metadata document for a package, if supported.
    async fn generate_metadata(&self, _pkg: &str, _ctx: &RequestCtx) -> Option<RegistryMetadata> {
        None
    }

    /// Merge member metadata parts into one document, if supported.
    async fn merge_metadata(
        &self,
        _parts: Vec<RegistryMetadata>,
        _ctx: &RequestCtx,
    ) -> Option<RegistryMetadata> {
        None
    }

    /// Repo-scoped search, if supported (empty result otherwise).
    async fn search(&self, _query: &SearchQuery, _ctx: &RequestCtx) -> SearchResult {
        SearchResult::default()
    }

    /// Fan-out search across virtual members, if supported.
    async fn virtual_search(&self, _input: VirtualSearchInput) -> Option<RegistryResponse> {
        None
    }

    // ── optional, for proxy repos ────────────────────────────────────────────

    /// Mirror an item from an upstream into this repo's CAS; true on success.
    async fn proxy_ingest(&self, _name: &str, _upstream_base: &str, _ctx: &RequestCtx) -> bool {
        false
    }

    // ── optional presentation / app-level surface ────────────────────────────

    /// Client usage snippets rendered in the web UI.
    fn usage_snippets(&self, _input: &UsageSnippetInput) -> Vec<UsageSnippet> {
        Vec::new()
    }

    /// Absolute-path routes this module serves outside the repo mount tree.
    fn app_routes(&self) -> Vec<AppRoute> {
        Vec::new()
    }

    /// Scan-provider hooks (dependency graph, referenced digests), if any.
    fn scan_provider(&self) -> Option<ScanProvider> {
        None
    }

    /// Authorize an app-route resource through the platform seam (convenience
    /// mirroring the TS app-route context usage inside modules).
    fn authorize_app_resource(
        &self,
        ctx: &crate::context::AppRouteCtx,
        principal: Arc<types::Principal>,
        action: Action_,
        resource: AppRouteResource,
    ) -> Pin<Box<dyn Future<Output = types::Decision> + Send + '_>> {
        let fut = (ctx.authorize)(principal, action, resource);
        Box::pin(fut)
    }
}

// Alias kept private-friendly: avoids importing types::Action twice in the
// trait signature above while staying readable.
type Action_ = types::Action;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::{Capabilities, ErrorResponseKind, ModuleDescriptor};
    use crate::permissions::read_write_permission;

    struct NoopModule;

    #[async_trait]
    impl RegistryPlugin for NoopModule {
        fn descriptor(&self) -> &ModuleDescriptor {
            static DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
                id: "noop",
                display_name: "Noop",
                mount_segment: "noop",
                aliases: &[],
                capabilities: Capabilities::from_overrides(false, false, true, false),
                accepts_registry_bearer_token: false,
                api_key_headers: &[],
                error_response_kind: ErrorResponseKind::Registry,
                compressible_content_types: &[],
            };
            &DESCRIPTOR
        }

        fn routes(&self) -> Vec<crate::routes::RouteEntry> {
            vec![crate::routes::RouteEntry::new(Method::GET, "/ping", "ping")]
        }

        fn required_permission(
            &self,
            method: &Method,
            _m: &RouteMatch,
            _ctx: &RequestCtx,
        ) -> Result<Permission, hooti_core::errors::RegistryError> {
            Ok(read_write_permission(method))
        }

        async fn handle(
            &self,
            _m: RouteMatch,
            _req: RegistryRequest,
            _ctx: RequestCtx,
        ) -> RegistryResponse {
            http::Response::new(axum::body::Body::empty())
        }
    }

    #[test]
    fn descriptor_accessors_delegate() {
        let plugin = NoopModule;
        assert_eq!(plugin.descriptor().id, "noop");
        assert!(plugin.capabilities().proxyable);
        assert!(!plugin.capabilities().content_addressable);
        assert_eq!(plugin.error_response_kind(), ErrorResponseKind::Registry);
    }

    #[test]
    fn default_hooks_are_noops() {
        let plugin = NoopModule;
        assert!(
            plugin
                .auth_challenge(
                    &Permission::new(types::Action::Read),
                    &crate::context::test_support::test_ctx()
                )
                .is_none()
        );
        assert!(plugin.scan_provider().is_none());
        assert!(plugin.app_routes().is_empty());
        assert!(plugin.usage_snippets(&UsageSnippetInput::default()).is_empty());
    }
}
