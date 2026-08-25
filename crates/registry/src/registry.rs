//! Plugin registry: holds registry plugins with their pre-compiled route
//! tables, plus the derived immutable-content/mount-prefix predicates.
//!
//! Port of `plugin/registry.ts`. The TS Proxy-based alias becomes an explicit
//! [`AliasPlugin`] wrapper overriding `id`/`display_name`; the process-wide
//! `registryPlugins` singleton is available via [`registry_plugins()`].

use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};

use crate::plugin::RegistryPlugin;
use crate::routes::{CompiledRoute, compile_routes};

/// A plugin registered under a different module key (e.g. Helm reusing the
/// OCI plugin): every trait method delegates to the inner plugin except
/// `id`/`display_name`, which become the alias id — exactly what the TS
/// `aliasRegistryPlugin` Proxy returned. The descriptor itself still reports
/// the inner module's static declaration; identity flows through the trait's
/// `id()`/`display_name()` accessors.
pub struct AliasPlugin {
    id: Arc<str>,
    inner: Arc<dyn RegistryPlugin>,
}

impl AliasPlugin {
    pub fn new(inner: Arc<dyn RegistryPlugin>, id: &str) -> Self {
        Self { id: Arc::from(id), inner }
    }
}

impl std::fmt::Debug for AliasPlugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AliasPlugin")
            .field("id", &self.id)
            .field("inner_id", &self.inner.descriptor().id)
            .finish()
    }
}

#[async_trait::async_trait]
impl RegistryPlugin for AliasPlugin {
    fn id(&self) -> &str {
        &self.id
    }

    // TS proxy also mapped displayName to the alias id.
    fn display_name(&self) -> &str {
        &self.id
    }

    fn descriptor(&self) -> &crate::descriptor::ModuleDescriptor {
        self.inner.descriptor()
    }

    fn routes(&self) -> Vec<crate::routes::RouteEntry> {
        self.inner.routes()
    }

    fn required_permission(
        &self,
        method: &http::Method,
        m: &crate::routes::RouteMatch,
        ctx: &crate::context::RequestCtx,
    ) -> Result<crate::permissions::Permission, hooti_core::errors::RegistryError> {
        self.inner.required_permission(method, m, ctx)
    }

    async fn handle(
        &self,
        m: crate::routes::RouteMatch,
        req: crate::RegistryRequest,
        ctx: crate::context::RequestCtx,
    ) -> crate::RegistryResponse {
        self.inner.handle(m, req, ctx).await
    }

    fn auth_challenge(
        &self,
        perm: &crate::permissions::Permission,
        ctx: &crate::context::RequestCtx,
    ) -> Option<crate::auth::AuthChallenge> {
        self.inner.auth_challenge(perm, ctx)
    }

    async fn generate_metadata(
        &self,
        pkg: &str,
        ctx: &crate::context::RequestCtx,
    ) -> Option<crate::plugin::RegistryMetadata> {
        self.inner.generate_metadata(pkg, ctx).await
    }

    async fn merge_metadata(
        &self,
        parts: Vec<crate::plugin::RegistryMetadata>,
        ctx: &crate::context::RequestCtx,
    ) -> Option<crate::plugin::RegistryMetadata> {
        self.inner.merge_metadata(parts, ctx).await
    }

    async fn search(
        &self,
        query: &crate::plugin::SearchQuery,
        ctx: &crate::context::RequestCtx,
    ) -> crate::plugin::SearchResult {
        self.inner.search(query, ctx).await
    }

    async fn virtual_search(
        &self,
        input: crate::plugin::VirtualSearchInput,
    ) -> Option<crate::RegistryResponse> {
        self.inner.virtual_search(input).await
    }

    async fn proxy_ingest(
        &self,
        name: &str,
        upstream_base: &str,
        ctx: &crate::context::RequestCtx,
    ) -> bool {
        self.inner.proxy_ingest(name, upstream_base, ctx).await
    }

    fn usage_snippets(
        &self,
        input: &crate::plugin::UsageSnippetInput,
    ) -> Vec<crate::plugin::UsageSnippet> {
        self.inner.usage_snippets(input)
    }

    fn app_routes(&self) -> Vec<crate::plugin::AppRoute> {
        self.inner.app_routes()
    }

    fn scan_provider(&self) -> Option<crate::plugin::ScanProvider> {
        self.inner.scan_provider()
    }
}

type CompiledTable = Arc<[CompiledRoute]>;

/// Holds registry plugins and their pre-compiled route tables.
#[derive(Default)]
pub struct RegistryPluginRegistry {
    /// Insertion-ordered module ids (`Map` iteration order in TS).
    order: Mutex<Vec<String>>,
    adapters: Mutex<HashMap<String, Arc<dyn RegistryPlugin>>>,
    compiled: Mutex<HashMap<String, CompiledTable>>,
    derived: Mutex<HashMap<String, Arc<dyn Any + Send + Sync>>>,
}

impl std::fmt::Debug for RegistryPluginRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let order = self.order.lock().map(|o| o.len()).unwrap_or(0);
        f.debug_struct("RegistryPluginRegistry").field("modules", &order).finish_non_exhaustive()
    }
}

// A poisoned lock means a sibling panicked mid-mutation; the registry's
// invariants are unrecoverable at that point, so expect() is the honest
// behavior (same rationale as std's own global registries).
#[allow(clippy::expect_used)]
impl RegistryPluginRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register under the plugin's own module id.
    pub fn register(&self, plugin: Arc<dyn RegistryPlugin>) {
        let id = plugin.id().to_string();
        self.register_as(&id, plugin);
    }

    /// Register a plugin under a different module key.
    ///
    /// Re-registering an existing key replaces the adapter and its compiled
    /// table and invalidates derived memoization; insertion order keeps the
    /// original position (TS `Map.set` semantics).
    pub fn register_as(&self, module_id: &str, plugin: Arc<dyn RegistryPlugin>) {
        // Same-id registration stores the plugin itself, no wrapper.
        let stored: Arc<dyn RegistryPlugin> = if plugin.id() == module_id {
            plugin
        } else {
            Arc::new(AliasPlugin::new(plugin, module_id))
        };
        let compiled: CompiledTable = compile_routes(stored.routes()).into();
        let mut adapters = self.adapters.lock().expect("registry lock");
        if !adapters.contains_key(module_id) {
            self.order.lock().expect("registry lock").push(module_id.to_string());
        }
        adapters.insert(module_id.to_string(), stored);
        drop(adapters);
        self.compiled.lock().expect("registry lock").insert(module_id.to_string(), compiled);
        self.derived.lock().expect("registry lock").clear();
    }

    pub fn lookup(&self, module_id: &str) -> Option<Arc<dyn RegistryPlugin>> {
        self.adapters.lock().expect("registry lock").get(module_id).cloned()
    }

    pub fn routes_for(&self, module_id: &str) -> CompiledTable {
        self.compiled
            .lock()
            .expect("registry lock")
            .get(module_id)
            .cloned()
            .unwrap_or_else(|| Arc::from(Vec::new().into_boxed_slice()))
    }

    pub fn has(&self, module_id: &str) -> bool {
        self.adapters.lock().expect("registry lock").contains_key(module_id)
    }

    /// All plugins in registration order.
    pub fn all(&self) -> Vec<Arc<dyn RegistryPlugin>> {
        let adapters = self.adapters.lock().expect("registry lock");
        let order = self.order.lock().expect("registry lock");
        order.iter().filter_map(|id| adapters.get(id).cloned()).collect()
    }

    /// Memoize data derived from the registered plugin set, which is
    /// immutable after bootstrap; invalidated whenever a plugin is
    /// (re)registered so hot-path consumers avoid rescanning plugins per
    /// request.
    pub fn derive<T: Any + Send + Sync>(&self, key: &str, build: impl FnOnce() -> T) -> Arc<T> {
        let mut derived = self.derived.lock().expect("registry lock");
        if let Some(existing) = derived.get(key)
            && let Ok(value) = Arc::clone(existing).downcast::<T>()
        {
            return value;
        }
        let value: Arc<dyn Any + Send + Sync> = Arc::new(build());
        let cast = Arc::clone(&value)
            .downcast::<T>()
            .unwrap_or_else(|_| unreachable!("derive value just built as T"));
        derived.insert(key.to_string(), value);
        cast
    }
}

/// Process-wide plugin registry (`registryPlugins`).
pub fn registry_plugins() -> &'static RegistryPluginRegistry {
    static REGISTRY: LazyLock<RegistryPluginRegistry> = LazyLock::new(RegistryPluginRegistry::new);
    &REGISTRY
}

#[derive(Default)]
struct ImmutableContentMatchers {
    matchers: Vec<(String, Vec<CompiledRoute>)>,
}

/// Whether an absolute request path serves immutable, content-addressed
/// bytes, derived from registered content-addressable modules' route tables
/// (routes flagged `immutable_content_addressed`). Lets agnostic middleware
/// long-cache such responses without knowing any module's URL grammar.
///
/// Invariant: the path is matched against each route's regex after stripping
/// only the leading `/<mountSegment>`, so the org/name segments remain in the
/// tested string; an immutable route must therefore begin with a greedy param
/// (e.g. OCI's `/:name+/blobs/:digest`).
pub fn is_immutable_content_path(pathname: &str, registry: &RegistryPluginRegistry) -> bool {
    let matchers = registry.derive("immutableContentMatchers", || {
        let mut built = Vec::new();
        for plugin in registry.all() {
            if !plugin.capabilities().content_addressable {
                continue;
            }
            let flagged: Vec<CompiledRoute> = registry
                .routes_for(plugin.id())
                .iter()
                .filter(|r| r.entry.flags.immutable_content_addressed)
                .cloned()
                .collect();
            if !flagged.is_empty() {
                built.push((format!("/{}", plugin.descriptor().mount_segment), flagged));
            }
        }
        ImmutableContentMatchers { matchers: built }
    });

    for (prefix, routes) in &matchers.matchers {
        let with_slash = format!("{prefix}/");
        if !pathname.starts_with(with_slash.as_str()) {
            continue;
        }
        let relative = &pathname[prefix.len()..];
        for route in routes {
            if route.regex.is_match(relative) {
                return true;
            }
        }
    }
    false
}

/// Whether an absolute path addresses some registered module's mount tree
/// (deeper than the bare segment root).
pub fn is_registry_mount_path(pathname: &str, registry: &RegistryPluginRegistry) -> bool {
    let prefixes = registry.derive("mountPrefixes", || {
        registry
            .all()
            .iter()
            .map(|p| format!("/{}/", p.descriptor().mount_segment))
            .collect::<HashSet<_>>()
    });
    prefixes.iter().any(|prefix| pathname.starts_with(prefix.as_str()) && pathname != prefix)
}

#[cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::test_ctx;
    use crate::descriptor::{Capabilities, CapabilityFlag, ErrorResponseKind, ModuleDescriptor};
    use crate::permissions::read_write_permission;
    use crate::plugin::RegistryPlugin;
    use crate::routes::{RouteEntry, match_route};
    use std::sync::OnceLock;

    struct TestModule {
        docker: bool,
        immutable_routes: bool,
    }

    impl TestModule {
        fn npm() -> Arc<Self> {
            Arc::new(Self { docker: false, immutable_routes: false })
        }

        fn docker_with_immutable() -> Arc<Self> {
            Arc::new(Self { docker: true, immutable_routes: true })
        }
    }

    fn npm_descriptor() -> &'static ModuleDescriptor {
        static NPM: OnceLock<ModuleDescriptor> = OnceLock::new();
        NPM.get_or_init(|| ModuleDescriptor {
            id: "npm",
            display_name: "npm",
            mount_segment: "npm",
            aliases: &[],
            capabilities: Capabilities::from_flags(&[
                CapabilityFlag::Proxyable,
                CapabilityFlag::Virtualizable,
            ]),
            accepts_registry_bearer_token: false,
            api_key_headers: &[],
            error_response_kind: ErrorResponseKind::SingleError,
            compressible_content_types: &[],
        })
    }

    fn docker_descriptor() -> &'static ModuleDescriptor {
        static DOCKER: OnceLock<ModuleDescriptor> = OnceLock::new();
        DOCKER.get_or_init(|| ModuleDescriptor {
            id: "docker",
            display_name: "OCI",
            mount_segment: "v2",
            aliases: &[],
            capabilities: Capabilities::from_flags(&[
                CapabilityFlag::ContentAddressable,
                CapabilityFlag::ResumableUploads,
                CapabilityFlag::Virtualizable,
            ]),
            accepts_registry_bearer_token: true,
            api_key_headers: &[],
            error_response_kind: ErrorResponseKind::Registry,
            compressible_content_types: &[],
        })
    }

    #[async_trait::async_trait]
    impl RegistryPlugin for TestModule {
        fn descriptor(&self) -> &ModuleDescriptor {
            if self.docker { docker_descriptor() } else { npm_descriptor() }
        }

        fn routes(&self) -> Vec<RouteEntry> {
            if self.docker {
                let mut routes = vec![RouteEntry::new(
                    http::Method::GET,
                    "/:name+/manifests/:reference",
                    "getManifest",
                )];
                if self.immutable_routes {
                    routes.push(RouteEntry::immutable_content_addressed(
                        http::Method::GET,
                        "/:name+/blobs/:digest",
                        "getBlob",
                    ));
                }
                routes.push(RouteEntry::new(
                    http::Method::PUT,
                    "/:name+/manifests/:reference",
                    "putManifest",
                ));
                routes
            } else {
                vec![RouteEntry::new(http::Method::GET, "/:pkg+", "packument")]
            }
        }

        fn required_permission(
            &self,
            method: &http::Method,
            _m: &crate::routes::RouteMatch,
            _ctx: &crate::context::RequestCtx,
        ) -> Result<crate::permissions::Permission, hooti_core::errors::RegistryError> {
            Ok(read_write_permission(method))
        }

        async fn handle(
            &self,
            _m: crate::routes::RouteMatch,
            _req: crate::RegistryRequest,
            _ctx: crate::context::RequestCtx,
        ) -> crate::RegistryResponse {
            http::Response::new(axum::body::Body::empty())
        }
    }

    #[test]
    fn registers_adapters_and_compiles_route_tables() {
        let registry = RegistryPluginRegistry::new();
        let npm: Arc<dyn RegistryPlugin> = TestModule::npm();
        registry.register(npm.clone());

        assert!(registry.has("npm"));
        assert!(Arc::ptr_eq(&registry.lookup("npm").unwrap(), &npm));
        assert_eq!(registry.routes_for("npm").len(), 1);
        assert_eq!(registry.all().len(), 1);
    }

    #[test]
    fn same_id_register_as_returns_plugin_itself_no_wrapper() {
        let registry = RegistryPluginRegistry::new();
        let npm: Arc<dyn RegistryPlugin> = TestModule::npm();
        registry.register_as("npm", npm.clone());
        assert!(Arc::ptr_eq(&registry.lookup("npm").unwrap(), &npm));
    }

    #[test]
    fn registers_one_adapter_under_an_alias_module_id() {
        let registry = RegistryPluginRegistry::new();
        let oci: Arc<dyn RegistryPlugin> = TestModule::docker_with_immutable();
        registry.register_as("helm", oci.clone());

        let aliased = registry.lookup("helm").unwrap();
        assert_eq!(aliased.id(), "helm");
        // TS proxy also maps displayName to the alias id.
        assert_eq!(aliased.display_name(), "helm");
        // Routes are identical to the wrapped plugin's.
        assert_eq!(aliased.routes(), oci.routes());
        // Original id stays unregistered.
        assert!(!registry.has("docker"));
        // Descriptor delegates through the wrapper.
        assert_eq!(aliased.descriptor().id, "docker");
        assert_eq!(aliased.descriptor().mount_segment, "v2");
        assert!(aliased.capabilities().content_addressable);
    }

    #[test]
    fn routes_for_unknown_module_is_empty() {
        let registry = RegistryPluginRegistry::new();
        assert!(registry.routes_for("npm").is_empty());
    }

    #[test]
    fn derive_memoizes_and_invalidates_on_register() {
        let registry = RegistryPluginRegistry::new();

        let first = registry.derive("count", || registry.all().len());
        assert_eq!(*first, 0);
        let again = registry.derive("count", || registry.all().len());
        assert_eq!(*again, 0);

        registry.register(TestModule::npm());
        let after = registry.derive("count", || registry.all().len());
        assert_eq!(*after, 1);
    }

    #[test]
    fn re_register_keeps_insertion_position_and_replaces_adapter() {
        let registry = RegistryPluginRegistry::new();
        registry.register(TestModule::npm());
        registry.register(TestModule::docker_with_immutable());
        let ids_before: Vec<String> = registry.all().iter().map(|p| p.id().to_string()).collect();
        assert_eq!(ids_before, ["npm", "docker"]);

        // Re-registering npm must keep its original position.
        registry.register(TestModule::npm());
        let ids_after: Vec<String> = registry.all().iter().map(|p| p.id().to_string()).collect();
        assert_eq!(ids_after, ["npm", "docker"]);
    }

    #[test]
    fn immutable_content_path_detection() {
        let registry = RegistryPluginRegistry::new();
        registry.register(TestModule::docker_with_immutable());
        registry.register(TestModule::npm());

        // Flagged immutable route under a content-addressable mount.
        assert!(is_immutable_content_path("/v2/acme/app/blobs/sha256:abcd", &registry));
        // Content-addressable route NOT flagged immutable.
        assert!(!is_immutable_content_path("/v2/acme/app/manifests/latest", &registry));
        // Non-content-addressable module's path.
        assert!(!is_immutable_content_path("/npm/acme/left-pad/blobs/sha256:abcd", &registry));
        // Outside any module mount segment.
        assert!(!is_immutable_content_path("/api/v1/anything", &registry));
    }

    #[test]
    fn memoized_matchers_rebuild_after_new_plugin_registers() {
        let registry = RegistryPluginRegistry::new();
        assert!(!is_immutable_content_path("/v2/acme/app/blobs/sha256:abcd", &registry));
        registry.register(TestModule::docker_with_immutable());
        assert!(is_immutable_content_path("/v2/acme/app/blobs/sha256:abcd", &registry));
    }

    #[test]
    fn ca_module_without_immutable_routes_is_false() {
        let registry = RegistryPluginRegistry::new();
        // CA module whose table only declares manifests (no blob route).
        registry.register(Arc::new(TestModule { docker: true, immutable_routes: false }));
        assert!(!is_immutable_content_path("/v2/acme/app/blobs/sha256:abcd", &registry));
        assert!(!is_immutable_content_path("/v2/acme/app/manifests/latest", &registry));
    }

    #[test]
    fn registry_mount_path_detection() {
        let registry = RegistryPluginRegistry::new();
        registry.register(TestModule::npm());

        assert!(is_registry_mount_path("/npm/acme/left-pad", &registry));
        // Bare mount prefix itself is NOT a mount path.
        assert!(!is_registry_mount_path("/npm/", &registry));
        assert!(!is_registry_mount_path("/api/v1/health", &registry));

        let fresh = RegistryPluginRegistry::new();
        assert!(!is_registry_mount_path("/npm/acme/left-pad", &fresh));
        fresh.register(TestModule::npm());
        assert!(is_registry_mount_path("/npm/acme/left-pad", &fresh));
    }

    #[test]
    fn compiled_tables_are_usable_by_the_matcher() {
        let registry = RegistryPluginRegistry::new();
        registry.register(TestModule::docker_with_immutable());
        let compiled = registry.routes_for("docker");
        let m = match_route(&compiled, &http::Method::GET, "/acme/app/blobs/sha256:aa").unwrap();
        assert_eq!(m.entry.handler_id, "getBlob");
    }

    #[tokio::test]
    async fn alias_delegates_handle_and_permissions() {
        let registry = RegistryPluginRegistry::new();
        registry.register_as("helm", TestModule::docker_with_immutable());
        let helm = registry.lookup("helm").unwrap();
        let compiled = registry.routes_for("helm");
        let m = match_route(&compiled, &http::Method::PUT, "/acme/app/manifests/latest").unwrap();

        let ctx = test_ctx();
        let perm = helm.required_permission(&http::Method::PUT, &m, &ctx).unwrap();
        assert_eq!(perm.action, types::Action::Write);

        let res = helm.handle(m, http::Request::new(axum::body::Body::empty()), ctx).await;
        assert_eq!(res.status(), http::StatusCode::OK);
    }

    #[test]
    fn process_wide_singleton_is_a_registry() {
        // Just touches the global accessor; per-test mutation of a process
        // singleton would race parallel tests, so only existence is checked.
        let _ = registry_plugins();
    }
}
