//! Format adapters of the `langs_extra` family. One submodule per registry format;
//! see docs/ARCHITECTURE-RUST.md §4.7 and REGISTRY_DATA_V1 in crates/registry.
pub mod cocoapods;
pub mod conan;
pub mod conda;
pub mod cran;
pub mod hackage;
pub mod hex;
pub mod luarocks;
pub mod opam;
#[path = "pub.rs"]
pub mod pub_;
pub mod swift;
