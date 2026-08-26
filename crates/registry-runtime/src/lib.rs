//! Generic bootstrap loader for built-in registry plugins
//! (`packages/registry-runtime/src/loader.ts`).
//!
//! Unlike the TypeScript original — whose `REGISTRY_PLUGIN_MANIFEST`
//! statically imports every format adapter package — this crate is
//! deliberately format-free: [`load_configured`] receives the manifest as
//! plain data ([`PluginEntry`] slices), so it depends only on the `registry`
//! SDK and never on concrete formats. The concrete manifest lives in the
//! `registries` crate (`registries::manifest::builtin()`, port of
//! `REGISTRY_PLUGIN_MANIFEST`) and feeds [`load_configured`] at application
//! bootstrap.
//!
//! Registration semantics are TS parity; see [`loader`] for the two
//! documented deviations (data-driven manifest, duplicate-id hard error).

mod loader;

pub use loader::{DuplicateModuleId, LoadResult, PluginEntry, load_configured};
