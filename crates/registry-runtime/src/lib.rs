//! Generic bootstrap loader for built-in registry plugins
//! (`packages/registry-runtime/src/loader.ts`).
//!
//! This crate owns the static built-in manifest and is the only application
//! dependency that imports concrete registry adapters. [`load_configured`]
//! still accepts explicit [`PluginEntry`] slices for focused tests and custom
//! bootstrap flows.
//!
//! Registration semantics are TS parity; see [`loader`] for the two
//! documented deviations (data-driven manifest, duplicate-id hard error).

mod loader;
pub mod manifest;

pub use loader::{DuplicateModuleId, LoadResult, PluginEntry, load_configured};
pub use manifest::BUILTIN_MANIFEST;
