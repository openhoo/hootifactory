//! Format adapters of the `langs_core` family. One submodule per registry format;
//! see docs/ARCHITECTURE-RUST.md §4.7 and REGISTRY_DATA_V1 in crates/registry.

pub mod cargo;
pub mod composer;
pub mod go;
pub mod ivy;
pub mod maven;
pub mod npm;
pub mod nuget;
pub mod pypi;
pub mod rubygems;
