//! Holds the registered scanner plugins and answers queries over the set.
//!
//! Port of `packages/scanner/src/registry.ts`. The process-wide registry is a
//! `std::sync::LazyLock`-wrapped [`RwLock`] (TS: a plain module singleton);
//! registration happens at bootstrap and reads are lock-guarded snapshots.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, RwLock};

use crate::types::{InputKind, ScannerPlugin};

/// Register-time validation failure (`registry.ts` throws plain `Error`s with
/// these exact messages).
#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    /// A plugin with this id is already registered.
    #[error("scanner plugin already registered: {0}")]
    Duplicate(String),
    /// The declared input kind has no matching entry-point implementation.
    #[error("scanner plugin {id} declares inputKind '{kind}' but does not implement {entry_point}")]
    MissingEntryPoint { id: String, kind: InputKind, entry_point: &'static str },
}

/// Holds the registered scanner plugins and answers queries over the set.
///
/// TS memoized `forInputKind` through a `derived` map; the plugin set here is
/// equally small and immutable after bootstrap, so the filter runs per call.
#[derive(Default)]
pub struct ScannerPluginRegistry {
    plugins: HashMap<String, Arc<dyn ScannerPlugin>>,
    order: Vec<String>,
}

impl std::fmt::Debug for ScannerPluginRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScannerPluginRegistry").field("ids", &self.order).finish()
    }
}

impl ScannerPluginRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a scanner plugin under its `id`.
    ///
    /// # Errors
    /// [`RegistryError::Duplicate`] on duplicate ids or
    /// [`RegistryError::MissingEntryPoint`] when the declared input kind's
    /// entry point is not implemented (the plugin must override
    /// [`ScannerPlugin::implements_entry_point`]).
    pub fn register(&mut self, plugin: Arc<dyn ScannerPlugin>) -> Result<(), RegistryError> {
        let id = plugin.id();
        if self.plugins.contains_key(id) {
            return Err(RegistryError::Duplicate(id.to_owned()));
        }
        let kind = plugin.capabilities().input_kind;
        if !plugin.implements_entry_point() {
            return Err(RegistryError::MissingEntryPoint {
                id: id.to_owned(),
                kind,
                entry_point: kind.entry_point_name(),
            });
        }
        self.order.push(id.to_owned());
        self.plugins.insert(id.to_owned(), plugin);
        Ok(())
    }

    /// The plugin registered under `id`, if any.
    #[must_use]
    pub fn lookup(&self, id: &str) -> Option<Arc<dyn ScannerPlugin>> {
        self.plugins.get(id).cloned()
    }

    /// Whether a plugin is registered under `id`.
    #[must_use]
    pub fn has(&self, id: &str) -> bool {
        self.plugins.contains_key(id)
    }

    /// Every registered plugin in registration order.
    #[must_use]
    pub fn all(&self) -> Vec<Arc<dyn ScannerPlugin>> {
        self.order.iter().filter_map(|id| self.plugins.get(id).cloned()).collect()
    }

    /// The registered plugins that consume a given input kind.
    #[must_use]
    pub fn for_input_kind(&self, kind: InputKind) -> Vec<Arc<dyn ScannerPlugin>> {
        self.all().into_iter().filter(|plugin| plugin.capabilities().input_kind == kind).collect()
    }
}

/// Process-wide scanner plugin registry (`scannerPlugins`).
pub static SCANNER_PLUGINS: LazyLock<RwLock<ScannerPluginRegistry>> =
    LazyLock::new(|| RwLock::new(ScannerPluginRegistry::new()));

/// Lock the global registry for reading/mutation; poisoned locks recover the
/// inner guard rather than panicking mid-scan.
pub fn scanner_plugins() -> std::sync::RwLockReadGuard<'static, ScannerPluginRegistry> {
    SCANNER_PLUGINS.read().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Lock the global registry for mutation (bootstrap registration).
pub fn scanner_plugins_mut() -> std::sync::RwLockWriteGuard<'static, ScannerPluginRegistry> {
    SCANNER_PLUGINS.write().unwrap_or_else(std::sync::PoisonError::into_inner)
}
