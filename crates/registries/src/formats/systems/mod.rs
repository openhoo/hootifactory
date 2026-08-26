//! Format adapters of the `systems` family. One submodule per registry format;
//! see docs/ARCHITECTURE-RUST.md §4.7 and REGISTRY_DATA_V1 in crates/registry.

pub mod alpine;
pub mod ansible;
pub mod apt;
pub mod arch;
pub mod chef;
pub mod chocolatey;
pub mod generic;
pub mod gitlfs;
pub mod homebrew;
pub mod nix;
pub mod p2;
pub mod puppet;
pub mod rpm;
pub mod scoop;
pub(crate) mod support;
pub mod terraform;
pub mod vagrant;
pub mod winget;
