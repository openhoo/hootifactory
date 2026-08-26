//! Allowlist-driven registration of built-in registry plugins.
//!
//! Port of `packages/registry-runtime/src/loader.ts` with two documented
//! deviations:
//!
//! 1. The TypeScript loader statically imports every format adapter into
//!    `REGISTRY_PLUGIN_MANIFEST`; here the manifest is plain data
//!    ([`PluginEntry`]) supplied by the caller
//!    (`registries::manifest::builtin()`), keeping this crate free of
//!    concrete formats. Plugin instances are built lazily via
//!    [`PluginEntry::build`] — at most once per entry per call — so
//!    allowlisting never constructs unused adapters.
//! 2. A manifest declaring the same module id twice (primary or alias) is a
//!    hard [`DuplicateModuleId`] error instead of the TS suite's test-only
//!    "unique module ids" canary; the check runs before any mutation.
//!
//! Everything else is TS parity:
//!
//! - an unset allowlist registers every manifest module id (identical to the
//!   previous always-register behavior, so existing deployments are
//!   unaffected); an empty allowlist registers nothing;
//! - allowlist entries match primary ids AND aliases (`oci`, `helm` can be
//!   enabled independently of their plugin's primary id);
//! - primaries register first, then aliases (`register_as`), so the
//!   registry's insertion order — which the user-facing module list reflects
//!   — groups the primary formats ahead of alias module ids;
//! - module ids already present in the registry are skipped silently (TS
//!   `registry.has` parity), including pre-registered external entries;
//! - allowlist entries matching no manifest id are reported as `unknown`
//!   operator typos, deduplicated in first-seen order.

use std::collections::HashSet;
use std::sync::Arc;

use registry::RegistryPluginRegistry;

/// A built-in registry plugin plus the extra module ids it serves
/// (`RegistryPluginEntry` in `packages/registry-runtime/src/manifest.ts`).
pub struct PluginEntry {
    /// Primary module id (`entry.plugin.id`).
    pub id: &'static str,
    /// Additional module ids backed by the same plugin (e.g. OCI also serves
    /// Helm); registered via [`RegistryPluginRegistry::register_as`].
    pub aliases: &'static [&'static str],
    /// Builds the plugin instance shared by the primary id and all aliases.
    pub build: fn() -> Arc<dyn registry::RegistryPlugin>,
}

impl std::fmt::Debug for PluginEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginEntry")
            .field("id", &self.id)
            .field("aliases", &self.aliases)
            .finish_non_exhaustive()
    }
}

/// Outcome of [`load_configured`] (`LoadRegistryPluginsResult`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoadResult {
    /// Module ids registered into the registry, in registration order
    /// (primaries first, then aliases).
    pub registered: Vec<String>,
    /// Allowlist entries that matched no manifest module id (operator
    /// typos), deduplicated in first-seen order.
    pub unknown: Vec<String>,
}

/// The manifest declares the same module id twice (deviation #2 above).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("duplicate registry module id `{id}` in plugin manifest")]
pub struct DuplicateModuleId {
    /// The conflicting module id.
    pub id: String,
}

/// Register the built-in registry plugins into `registry`, filtered by the
/// operator allowlist (`REGISTRY_PLUGINS`). An unset allowlist registers
/// every manifest module id — identical to the previous always-register
/// behavior — so existing deployments are unaffected;
/// `REGISTRY_PLUGINS=npm,oci` narrows the set.
///
/// Returns the module ids registered (primaries and aliases, in registration
/// order) plus the unknown allowlist entries. Errors before any mutation if
/// the manifest itself declares duplicate module ids.
pub fn load_configured(
    registry: &mut RegistryPluginRegistry,
    manifest: &[PluginEntry],
    enabled: Option<&[String]>,
) -> Result<LoadResult, DuplicateModuleId> {
    // Whole-manifest uniqueness across primaries and aliases, checked before
    // any mutation so a bad manifest fails fast without partial state.
    let mut manifest_ids: HashSet<&str> = HashSet::new();
    for entry in manifest {
        for id in std::iter::once(entry.id).chain(entry.aliases.iter().copied()) {
            if !manifest_ids.insert(id) {
                return Err(DuplicateModuleId { id: id.to_string() });
            }
        }
    }
    let allowed: Option<HashSet<&str>> =
        enabled.map(|list| list.iter().map(String::as_str).collect());
    let wanted = |module_id: &str| allowed.as_ref().is_none_or(|set| set.contains(module_id));

    let mut result = LoadResult::default();
    // Lazily built plugin instances, aligned with `manifest`: each entry's
    // instance is constructed at most once and shared by its id + aliases.
    let mut built: Vec<Option<Arc<dyn registry::RegistryPlugin>>> = vec![None; manifest.len()];

    // Primaries first, then aliases, so the registry's insertion order —
    // which the user-facing module list reflects — groups the primary formats
    // ahead of alias module ids, matching the pre-plugin registration order
    // the UI depends on (parity with the TS two-pass loop).
    for (index, entry) in manifest.iter().enumerate() {
        if !wanted(entry.id) || registry.has(entry.id) {
            continue;
        }
        let plugin = built[index].get_or_insert_with(|| (entry.build)()).clone();
        registry.register_as(entry.id, plugin);
        result.registered.push(entry.id.to_string());
    }
    for (index, entry) in manifest.iter().enumerate() {
        for alias in entry.aliases {
            if !wanted(alias) || registry.has(alias) {
                continue;
            }
            let plugin = built[index].get_or_insert_with(|| (entry.build)()).clone();
            registry.register_as(alias, plugin);
            result.registered.push((*alias).to_string());
        }
    }

    // Unknown allowlist entries: operator typos, deduped in first-seen order
    // (TS `[...allowed].filter(...)` over an insertion-ordered Set).
    if let Some(list) = enabled {
        let mut reported: HashSet<&str> = HashSet::new();
        for id in list {
            if !manifest_ids.contains(id.as_str()) && reported.insert(id.as_str()) {
                result.unknown.push(id.clone());
            }
        }
    }

    Ok(result)
}

#[cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::sync::LazyLock;

    use registry::{
        Capabilities, ErrorResponseKind, ModuleDescriptor, RegistryPlugin, RouteEntry,
        read_write_permission,
    };

    /// Minimal stand-in plugin: identity comes from a static descriptor.
    struct FakePlugin {
        descriptor: &'static ModuleDescriptor,
    }

    fn make_descriptor(id: &'static str) -> ModuleDescriptor {
        ModuleDescriptor {
            id,
            display_name: id,
            mount_segment: id,
            aliases: &[],
            capabilities: Capabilities::from_flags(&[]),
            accepts_registry_bearer_token: false,
            api_key_headers: &[],
            error_response_kind: ErrorResponseKind::SingleError,
            compressible_content_types: &[],
        }
    }

    fn descriptor(id: &'static str) -> &'static ModuleDescriptor {
        static DESCRIPTORS: LazyLock<HashMap<&'static str, ModuleDescriptor>> =
            LazyLock::new(|| {
                ["npm", "docker", "pypi", "rpm"]
                    .into_iter()
                    .map(|id| (id, make_descriptor(id)))
                    .collect()
            });
        DESCRIPTORS.get(id).expect("unknown fake descriptor id")
    }

    // Per-test-thread construction counter: tests run in parallel and each
    // build fn pointer is invoked on its caller's thread.
    thread_local! {
        static BUILDS: Cell<usize> = const { Cell::new(0) };
    }

    fn builds() -> usize {
        BUILDS.with(Cell::get)
    }

    fn reset_builds() {
        BUILDS.with(|c| c.set(0));
    }

    macro_rules! fake_build {
        ($name:ident, $id:literal) => {
            fn $name() -> Arc<dyn RegistryPlugin> {
                BUILDS.with(|c| c.set(c.get() + 1));
                Arc::new(FakePlugin { descriptor: descriptor($id) })
            }
        };
    }

    fake_build!(build_npm, "npm");
    fake_build!(build_docker, "docker");
    fake_build!(build_pypi, "pypi");
    fake_build!(build_rpm, "rpm");

    #[async_trait::async_trait]
    impl RegistryPlugin for FakePlugin {
        fn descriptor(&self) -> &ModuleDescriptor {
            self.descriptor
        }

        fn routes(&self) -> Vec<RouteEntry> {
            vec![RouteEntry::new(http::Method::GET, "/:pkg+", "packument")]
        }

        fn required_permission(
            &self,
            method: &http::Method,
            _m: &registry::RouteMatch,
            _ctx: &registry::RequestCtx,
        ) -> Result<registry::Permission, registry::DataError> {
            Ok(read_write_permission(method))
        }

        async fn handle(
            &self,
            _m: registry::RouteMatch,
            _req: registry::RegistryRequest,
            _ctx: registry::RequestCtx,
        ) -> registry::RegistryResponse {
            http::Response::new(axum::body::Body::empty())
        }
    }

    /// Mirrors the shape of `REGISTRY_PLUGIN_MANIFEST` (npm, docker with
    /// oci/helm aliases, pypi) without importing concrete formats.
    fn sample_manifest() -> Vec<PluginEntry> {
        vec![
            PluginEntry { id: "npm", aliases: &[], build: build_npm },
            PluginEntry { id: "docker", aliases: &["oci", "helm"], build: build_docker },
            PluginEntry { id: "pypi", aliases: &[], build: build_pypi },
        ]
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn registers_primaries_then_aliases_in_order() {
        let mut reg = RegistryPluginRegistry::new();
        let res = load_configured(&mut reg, &sample_manifest(), None).unwrap();

        assert_eq!(res.registered, ["npm", "docker", "pypi", "oci", "helm"]);
        assert!(res.unknown.is_empty());
        // The registry preserves registration order (UI module list): every
        // primary id precedes every alias module id.
        let ids: Vec<String> = reg.all().iter().map(|p| p.id().to_string()).collect();
        assert_eq!(ids, ["npm", "docker", "pypi", "oci", "helm"]);
        assert_eq!(builds(), 3);
    }

    #[test]
    fn allowlist_matches_ids_and_aliases() {
        let mut reg = RegistryPluginRegistry::new();
        let enabled = strings(&["npm", "oci", "bogus"]);
        let res = load_configured(&mut reg, &sample_manifest(), Some(&enabled)).unwrap();

        assert!(reg.has("npm"));
        // An alias enables the plugin under the alias key only.
        assert!(reg.has("oci"));
        assert!(!reg.has("docker"));
        assert!(!reg.has("helm"));
        assert!(!reg.has("pypi"));
        assert_eq!(res.registered, ["npm", "oci"]);
        assert_eq!(res.unknown, ["bogus"]);
    }

    #[test]
    fn unknown_entries_are_deduped_in_first_seen_order() {
        let mut reg = RegistryPluginRegistry::new();
        let enabled = strings(&["typo", "npm", "zzz", "typo", "other"]);
        let res = load_configured(&mut reg, &sample_manifest(), Some(&enabled)).unwrap();

        assert_eq!(res.registered, ["npm"]);
        assert_eq!(res.unknown, ["typo", "zzz", "other"]);
    }

    #[test]
    fn duplicate_manifest_ids_are_hard_errors_before_any_mutation() {
        // Duplicate primary id.
        let dup_primaries = vec![
            PluginEntry { id: "npm", aliases: &[], build: build_npm },
            PluginEntry { id: "npm", aliases: &[], build: build_npm },
        ];
        let mut reg = RegistryPluginRegistry::new();
        let err = load_configured(&mut reg, &dup_primaries, None).unwrap_err();
        assert_eq!(err, DuplicateModuleId { id: "npm".to_string() });
        // Fail-fast: nothing was registered before the error surfaced.
        assert!(!reg.has("npm"));

        // Alias colliding with another entry's primary id.
        let colliding = vec![
            PluginEntry { id: "docker", aliases: &["oci", "helm"], build: build_docker },
            PluginEntry { id: "pypi", aliases: &[], build: build_pypi },
            PluginEntry { id: "helm", aliases: &[], build: build_pypi },
        ];
        let mut reg = RegistryPluginRegistry::new();
        let err = load_configured(&mut reg, &colliding, None).unwrap_err();
        assert_eq!(err.id, "helm");
        assert!(!reg.has("docker"));

        // Duplicate alias within one entry.
        let dup_alias = vec![PluginEntry { id: "rpm", aliases: &["yum", "yum"], build: build_rpm }];
        let mut reg = RegistryPluginRegistry::new();
        let err = load_configured(&mut reg, &dup_alias, None).unwrap_err();
        assert_eq!(err.id, "yum");

        // Uniqueness is a whole-manifest invariant: it fires even when the
        // duplicated ids would not be registered (not allowlisted).
        let mut reg = RegistryPluginRegistry::new();
        let enabled = strings(&["pypi"]);
        assert!(load_configured(&mut reg, &dup_primaries, Some(&enabled)).is_err());
        assert!(!reg.has("pypi"));
    }

    #[test]
    fn preexisting_registration_is_skipped_silently() {
        // TS parity: `if (registry.has(moduleId)) return;` — externally
        // pre-registered ids keep their original instance and are not added
        // to `registered`.
        let mut reg = RegistryPluginRegistry::new();
        let external = build_npm();
        reg.register_as("npm", external.clone());

        let res = load_configured(&mut reg, &sample_manifest(), None).unwrap();
        assert_eq!(res.registered, ["docker", "pypi", "oci", "helm"]);
        assert!(Arc::ptr_eq(&external, &reg.lookup("npm").expect("npm still registered")));
    }

    #[test]
    fn alias_only_allowlist_shares_one_plugin_instance() {
        let mut reg = RegistryPluginRegistry::new();
        let enabled = strings(&["oci", "helm"]);
        reset_builds();
        let res = load_configured(&mut reg, &sample_manifest(), Some(&enabled)).unwrap();

        assert_eq!(res.registered, ["oci", "helm"]);
        assert!(!reg.has("docker"));
        // One construction serves both alias keys (same underlying plugin as
        // TS passes one object to both registerAs calls).
        assert_eq!(builds(), 1);
        assert_eq!(reg.lookup("helm").as_ref().map(|p| p.id()), Some("helm"));
    }

    #[test]
    fn empty_allowlist_registers_nothing() {
        let mut reg = RegistryPluginRegistry::new();
        let res = load_configured(&mut reg, &sample_manifest(), Some(&[])).unwrap();

        assert!(res.registered.is_empty());
        assert!(res.unknown.is_empty());
        assert!(reg.all().is_empty());
        assert_eq!(builds(), 0);
    }
}
