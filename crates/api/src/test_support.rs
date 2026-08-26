//! Test fixtures shared across the api crate's unit tests: an empty plugin
//! registry and a validated `Env` built from an explicit source (no process
//! env access).

/// An empty `RegistryPluginRegistry` for tests that need the registry seam but
/// no concrete plugins.
#[must_use]
pub fn empty_registry() -> registry::RegistryPluginRegistry {
    registry::RegistryPluginRegistry::new()
}
