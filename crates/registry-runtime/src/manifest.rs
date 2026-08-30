//! Static built-in plugin manifest (`REGISTRY_PLUGIN_MANIFEST`).
//!
//! This is the only crate that imports concrete registry adapters. Registration
//! order matters: primaries are registered before aliases, preserving the
//! user-facing module order.

use std::sync::Arc;

use registries::formats::{
    containers::docker::DockerPlugin,
    langs_core::{
        cargo::CargoAdapter, composer::ComposerAdapter, go::GoAdapter, ivy::IvyAdapter,
        maven::MavenAdapter, npm::NpmAdapter, nuget::NugetAdapter, pypi::PypiAdapter,
        rubygems::RubygemsAdapter,
    },
    langs_extra::{
        cocoapods::CocoapodsAdapter, conan::ConanAdapter, conda::CondaAdapter, cran::CranAdapter,
        hackage::HackageAdapter, hex::HexAdapter, luarocks::LuarocksAdapter, opam::OpamAdapter,
        pub_::PubAdapter, swift::SwiftAdapter,
    },
    systems::{
        alpine::AlpineAdapter, ansible::AnsibleAdapter, apt::AptAdapter, arch::ArchAdapter,
        chef::ChefAdapter, chocolatey::ChocolateyAdapter, generic::GenericAdapter,
        gitlfs::GitLfsAdapter, homebrew::HomebrewAdapter, nix::NixAdapter, p2::P2Adapter,
        puppet::PuppetAdapter, rpm::RpmAdapter, scoop::ScoopAdapter, terraform::TerraformAdapter,
        vagrant::VagrantAdapter, winget::WingetAdapter,
    },
};

use crate::PluginEntry;

/// The 37 built-in registry formats with their alias ids.
pub static BUILTIN_MANIFEST: &[PluginEntry] = &[
    PluginEntry { id: "npm", aliases: &[], build: || Arc::new(NpmAdapter::new()) },
    PluginEntry { id: "docker", aliases: &["oci", "helm"], build: || Arc::new(DockerPlugin) },
    PluginEntry { id: "pypi", aliases: &[], build: || Arc::new(PypiAdapter::new()) },
    PluginEntry { id: "go", aliases: &[], build: || Arc::new(GoAdapter::new()) },
    PluginEntry { id: "cargo", aliases: &[], build: || Arc::new(CargoAdapter::new()) },
    PluginEntry { id: "nuget", aliases: &[], build: || Arc::new(NugetAdapter::new()) },
    PluginEntry { id: "rubygems", aliases: &[], build: || Arc::new(RubygemsAdapter::new()) },
    PluginEntry { id: "composer", aliases: &[], build: || Arc::new(ComposerAdapter::new()) },
    PluginEntry { id: "cran", aliases: &[], build: || Arc::new(CranAdapter::default()) },
    PluginEntry { id: "maven", aliases: &[], build: || Arc::new(MavenAdapter::new()) },
    PluginEntry { id: "ivy", aliases: &[], build: || Arc::new(IvyAdapter::new()) },
    PluginEntry { id: "p2", aliases: &[], build: || Arc::new(P2Adapter) },
    PluginEntry { id: "apt", aliases: &[], build: || Arc::new(AptAdapter) },
    PluginEntry { id: "rpm", aliases: &["yum", "dnf"], build: || Arc::new(RpmAdapter) },
    PluginEntry { id: "alpine", aliases: &["apk"], build: || Arc::new(AlpineAdapter) },
    PluginEntry { id: "arch", aliases: &["pacman"], build: || Arc::new(ArchAdapter) },
    PluginEntry { id: "nix", aliases: &[], build: || Arc::new(NixAdapter) },
    PluginEntry { id: "pub", aliases: &[], build: || Arc::new(PubAdapter) },
    PluginEntry { id: "swift", aliases: &[], build: || Arc::new(SwiftAdapter) },
    PluginEntry { id: "chocolatey", aliases: &[], build: || Arc::new(ChocolateyAdapter) },
    PluginEntry { id: "winget", aliases: &[], build: || Arc::new(WingetAdapter) },
    PluginEntry { id: "homebrew", aliases: &[], build: || Arc::new(HomebrewAdapter) },
    PluginEntry { id: "scoop", aliases: &[], build: || Arc::new(ScoopAdapter) },
    PluginEntry { id: "cocoapods", aliases: &[], build: || Arc::new(CocoapodsAdapter) },
    PluginEntry { id: "hex", aliases: &[], build: || Arc::new(HexAdapter) },
    PluginEntry { id: "hackage", aliases: &[], build: || Arc::new(HackageAdapter::default()) },
    PluginEntry { id: "opam", aliases: &[], build: || Arc::new(OpamAdapter) },
    PluginEntry { id: "luarocks", aliases: &[], build: || Arc::new(LuarocksAdapter::default()) },
    PluginEntry { id: "conan", aliases: &[], build: || Arc::new(ConanAdapter) },
    PluginEntry { id: "conda", aliases: &[], build: || Arc::new(CondaAdapter) },
    PluginEntry { id: "terraform", aliases: &[], build: || Arc::new(TerraformAdapter) },
    PluginEntry { id: "vagrant", aliases: &[], build: || Arc::new(VagrantAdapter) },
    PluginEntry { id: "ansible", aliases: &["galaxy"], build: || Arc::new(AnsibleAdapter) },
    PluginEntry { id: "gitlfs", aliases: &["lfs"], build: || Arc::new(GitLfsAdapter) },
    PluginEntry { id: "generic", aliases: &["raw"], build: || Arc::new(GenericAdapter) },
    PluginEntry { id: "puppet", aliases: &["forge"], build: || Arc::new(PuppetAdapter) },
    PluginEntry { id: "chef", aliases: &["supermarket"], build: || Arc::new(ChefAdapter) },
];

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn manifest_registers_thirty_seven_formats() {
        assert_eq!(BUILTIN_MANIFEST.len(), 37);
    }

    #[test]
    fn ids_and_aliases_are_globally_unique() {
        let all: Vec<&str> = BUILTIN_MANIFEST
            .iter()
            .flat_map(|entry| std::iter::once(entry.id).chain(entry.aliases.iter().copied()))
            .collect();
        let mut unique = all.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), all.len(), "duplicate id/alias: {all:?}");
    }

    #[test]
    fn descriptors_match_primary_ids() {
        for entry in BUILTIN_MANIFEST {
            assert_eq!((entry.build)().descriptor().id, entry.id, "id mismatch for {}", entry.id);
        }
    }
}
