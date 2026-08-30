//! Workspace dependency-edge checker.
//!
//! Replacement for `scripts/check-boundaries.ts` on the Rust side: instead of
//! scanning TS import statements, it parses every member manifest under
//! `crates/*/Cargo.toml` and enforces the dependency directions pinned in
//! `docs/ARCHITECTURE-RUST.md` §2:
//!
//! - `types` and `config`/`core` layering (`types ← config ← core`),
//! - `core` stays pure: no DB, no S3, no HTTP framework,
//! - SDK crates (`registry`, `scanner`) stay infrastructure-free; `registry`
//!   permits only the `axum::body::Body` transport type pinned by its public
//!   request/response aliases,
//! - registry apps resolve concrete format implementations only through the
//!   `registry-runtime` manifest; the scan worker uses the `scanners` manifest,
//! - `contracts` are pure wire types: no framework or backend crates,
//! - no crate depends on a binary-only crate.
//!
//! `[dev-dependencies]` are intentionally unchecked: tests and benches may
//! legally pull tokio/axum/etc.; the boundary rules govern shipped dependency
//! edges (`[dependencies]` + `[target.*.dependencies]`). Workspace-inherited
//! deps (`foo.workspace = true`) still name their dependency key, so plain
//! key-level scanning covers them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Binary-only workspace crates: nothing may depend on them.
const BIN_ONLY_CRATES: [&str; 4] = ["xtask", "scan-worker", "mail-worker", "web"];

#[derive(Debug)]
struct CrateDeps {
    name: String,
    manifest_path: PathBuf,
    deps: BTreeSet<String>,
}

#[derive(Debug)]
struct Violation {
    crate_name: String,
    dep: String,
    manifest_path: PathBuf,
}

/// Entry point for `xtask boundaries`; returns the process exit code.
pub fn run() -> i32 {
    let Some(root) = find_workspace_root() else {
        eprintln!(
            "boundaries: could not locate a workspace root ([workspace] Cargo.toml in ancestors of cwd)"
        );
        return 1;
    };

    let crates = match collect_crates(&root.join("crates")) {
        Ok(crates) => crates,
        Err(err) => {
            eprintln!("boundaries: {err}");
            return 1;
        }
    };

    let violations = evaluate(&crates);
    if violations.is_empty() {
        println!("Architecture boundaries OK");
        return 0;
    }

    eprintln!("✖ Architecture boundaries: {} violation(s) found.\n", violations.len());
    // Deterministic crate-by-crate grouping (crates arrive sorted already).
    let mut grouped: BTreeMap<&str, Vec<&Violation>> = BTreeMap::new();
    for violation in &violations {
        grouped.entry(violation.crate_name.as_str()).or_default().push(violation);
    }
    for (crate_name, crate_violations) in &grouped {
        eprintln!("  {crate_name}:");
        for violation in crate_violations {
            eprintln!(
                "    └─ dependency \"{}\" is not allowed ({})",
                violation.dep,
                violation.manifest_path.display()
            );
        }
    }
    eprintln!("\nSee docs/ARCHITECTURE-RUST.md §2 for the allowed dependency directions.");
    1
}

fn evaluate(crates: &[CrateDeps]) -> Vec<Violation> {
    let mut violations = Vec::new();
    for crt in crates {
        // Dev tooling is exempt from the architecture rules it enforces.
        if crt.name == "xtask" {
            continue;
        }
        let deny = deny_list(&crt.name);
        for dep in &crt.deps {
            if deny.contains(&dep.as_str()) {
                violations.push(Violation {
                    crate_name: crt.name.clone(),
                    dep: dep.clone(),
                    manifest_path: crt.manifest_path.clone(),
                });
            }
        }
    }
    violations
}

/// Crates forbidden as direct dependencies of `crate_name`.
///
/// Everything not listed here (and not covered by the global bin-only rule,
/// which is folded into every list) is allowed. Unknown future crates default
/// to the bin-only rule only, so adding a member never requires editing this
/// checker unless it violates an existing direction.
#[expect(
    clippy::too_many_lines,
    reason = "declarative crate dependency matrix is clearer as one exhaustive match"
)]
fn deny_list(crate_name: &str) -> &'static [&'static str] {
    match crate_name {
        // Root vocabulary: depends on nothing internal.
        "types" => &[
            "config",
            "core",
            "db",
            "storage",
            "observability",
            "auth",
            "queue",
            "email",
            "scan-core",
            "scanner",
            "scanners",
            "registry",
            "registry-runtime",
            "registries",
            "registry-platform",
            "contracts",
            "api",
            "xtask",
            "scan-worker",
            "mail-worker",
            "web",
        ],
        // Env struct + validation: may use types only.
        "config" => &[
            "core",
            "db",
            "storage",
            "observability",
            "auth",
            "queue",
            "email",
            "scan-core",
            "scanner",
            "scanners",
            "registry",
            "registry-runtime",
            "registries",
            "registry-platform",
            "contracts",
            "api",
            "xtask",
            "scan-worker",
            "mail-worker",
            "web",
        ],
        // Pure utilities: no DB, no S3, no HTTP framework (§2 hard rule).
        "core" => &[
            "db",
            "storage",
            "observability",
            "auth",
            "queue",
            "email",
            "scan-core",
            "scanner",
            "scanners",
            "registry",
            "registry-runtime",
            "registries",
            "registry-platform",
            "contracts",
            "api",
            "xtask",
            "scan-worker",
            "mail-worker",
            "web",
            "sqlx",
            "aws-sdk-s3",
            "axum",
        ],
        // sqlx pool factory + migrations: below the domain layers.
        "db" => &[
            "auth",
            "queue",
            "email",
            "scan-core",
            "scanner",
            "scanners",
            "registry",
            "registry-runtime",
            "registries",
            "registry-platform",
            "contracts",
            "api",
            "xtask",
            "scan-worker",
            "mail-worker",
            "web",
        ],
        // Blob store trait + S3 impl: below the domain layers.
        "storage" => &[
            "db",
            "auth",
            "queue",
            "email",
            "scan-core",
            "scanner",
            "scanners",
            "registry",
            "registry-runtime",
            "registries",
            "registry-platform",
            "contracts",
            "api",
            "xtask",
            "scan-worker",
            "mail-worker",
            "web",
        ],
        // Tracing init + middleware: leaf infrastructure.
        "observability" => &[
            "db",
            "storage",
            "auth",
            "queue",
            "email",
            "scan-core",
            "scanner",
            "scanners",
            "registry",
            "registry-runtime",
            "registries",
            "registry-platform",
            "contracts",
            "api",
            "xtask",
            "scan-worker",
            "mail-worker",
            "web",
        ],
        // §2: auth ← {db, core, types, config, observability} — nothing else.
        "auth" => &[
            "storage",
            "queue",
            "email",
            "scan-core",
            "scanner",
            "scanners",
            "registry",
            "registry-runtime",
            "registries",
            "registry-platform",
            "contracts",
            "api",
            "xtask",
            "scan-worker",
            "mail-worker",
            "web",
        ],
        // Postgres-backed queue: sits directly on db/core.
        "queue" => &[
            "storage",
            "auth",
            "email",
            "scan-core",
            "scanner",
            "scanners",
            "registry",
            "registry-runtime",
            "registries",
            "registry-platform",
            "contracts",
            "api",
            "xtask",
            "scan-worker",
            "mail-worker",
            "web",
        ],
        // Email model/templates/renderer/delivery.
        "email" => &[
            "auth",
            "scan-core",
            "scanner",
            "scanners",
            "registry",
            "registry-runtime",
            "registries",
            "registry-platform",
            "contracts",
            "api",
            "xtask",
            "scan-worker",
            "mail-worker",
            "web",
        ],
        // Pure severity taxonomy + policy resolution.
        "scan-core" => &[
            "config",
            "core",
            "db",
            "storage",
            "observability",
            "auth",
            "queue",
            "email",
            "scanner",
            "scanners",
            "registry",
            "registry-runtime",
            "registries",
            "registry-platform",
            "contracts",
            "api",
            "xtask",
            "scan-worker",
            "mail-worker",
            "web",
        ],
        // Scanner SDK: infrastructure-free like the registry SDK; docker/CLI
        // runtime keeps tokio for process handling.
        "scanner" => &[
            "db",
            "storage",
            "auth",
            "queue",
            "email",
            "observability",
            "registry",
            "scanners",
            "registries",
            "registry-runtime",
            "registry-platform",
            "contracts",
            "api",
            "xtask",
            "scan-worker",
            "mail-worker",
            "web",
            "axum",
            "sqlx",
            "aws-sdk-s3",
        ],
        // Engine aggregator: consumes the scanner SDK + manifests only.
        "scanners" => &[
            "db",
            "storage",
            "auth",
            "queue",
            "email",
            "observability",
            "registry",
            "registries",
            "registry-runtime",
            "registry-platform",
            "contracts",
            "api",
            "xtask",
            "scan-worker",
            "mail-worker",
            "web",
        ],
        // Registry SDK stays infrastructure-free. Axum is limited to the Body
        // type pinned by the public RegistryRequest/RegistryResponse aliases.
        "registry" => &[
            "db",
            "storage",
            "queue",
            "email",
            "observability",
            "scan-core",
            "scanner",
            "scanners",
            "registries",
            "registry-runtime",
            "registry-platform",
            "contracts",
            "api",
            "xtask",
            "scan-worker",
            "mail-worker",
            "web",
            "tokio",
            "sqlx",
            "aws-sdk-s3",
        ],
        // Manifest loader for registry formats.
        "registry-runtime" => &[
            "db",
            "storage",
            "auth",
            "queue",
            "email",
            "observability",
            "scan-core",
            "scanner",
            "scanners",
            "registry-platform",
            "contracts",
            "api",
            "xtask",
            "scan-worker",
            "mail-worker",
            "web",
        ],
        // Format adapters: protocol logic over the registry SDK.
        "registries" => &[
            "db",
            "storage",
            "auth",
            "queue",
            "email",
            "observability",
            "scan-core",
            "scanner",
            "scanners",
            "registry-runtime",
            "registry-platform",
            "contracts",
            "api",
            "xtask",
            "scan-worker",
            "mail-worker",
            "web",
        ],
        // Integration layer: everything below EXCEPT concrete plugin
        // implementations — apps go through registry-runtime/scanners manifests.
        "registry-platform" => {
            &["registries", "scanners", "xtask", "scan-worker", "mail-worker", "web"]
        }
        // Pure wire types for /api/v1 + /api/auth. scan-core contributes
        // shared serde enums without importing an execution engine.
        "contracts" => &[
            "config",
            "core",
            "db",
            "storage",
            "observability",
            "auth",
            "queue",
            "email",
            "scanner",
            "scanners",
            "registry",
            "registry-runtime",
            "registries",
            "registry-platform",
            "api",
            "xtask",
            "scan-worker",
            "mail-worker",
            "web",
            "axum",
            "tokio",
            "sqlx",
            "aws-sdk-s3",
            "reqwest",
        ],
        // Apps consume implementations only through their owning manifests.
        "scan-worker" => &["registries", "xtask"],
        "api" | "mail-worker" | "web" => &["registries", "scanners", "xtask"],
        _ => &BIN_ONLY_CRATES,
    }
}

// --- workspace discovery -------------------------------------------------

fn find_workspace_root() -> Option<PathBuf> {
    let mut dir = std::env::current_dir().ok()?;
    loop {
        if let Ok(content) = std::fs::read_to_string(dir.join("Cargo.toml"))
            && content.lines().any(|line| line.trim_start().starts_with("[workspace]"))
        {
            return Some(dir);
        }
        if !dir.pop() {
            return None;
        }
    }
}

fn collect_crates(crates_dir: &Path) -> Result<Vec<CrateDeps>, String> {
    let entries = std::fs::read_dir(crates_dir)
        .map_err(|err| format!("cannot read {}: {err}", crates_dir.display()))?;
    let mut dirs: Vec<PathBuf> =
        entries.flatten().map(|entry| entry.path()).filter(|path| path.is_dir()).collect();
    dirs.sort();

    let mut out = Vec::new();
    for dir in dirs {
        let manifest_path = dir.join("Cargo.toml");
        if !manifest_path.is_file() {
            continue;
        }
        let content = std::fs::read_to_string(&manifest_path)
            .map_err(|err| format!("cannot read {}: {err}", manifest_path.display()))?;
        let value: toml::Value = toml::from_str(&content)
            .map_err(|err| format!("invalid TOML in {}: {err}", manifest_path.display()))?;
        let name = value
            .get("package")
            .and_then(|package| package.get("name"))
            .and_then(|name| name.as_str())
            .ok_or_else(|| format!("missing package.name in {}", manifest_path.display()))?;
        let mut deps = BTreeSet::new();
        collect_dep_keys(&value, &mut deps);
        out.push(CrateDeps { name: name.to_string(), manifest_path: manifest_path.clone(), deps });
    }
    Ok(out)
}

/// Collects dependency keys from `[dependencies]` and every
/// `[target.<cfg>.dependencies]` table. Covers all declaration forms
/// (`foo = "1"`, `foo.workspace = true`, `foo = { workspace = true,
/// optional = true }`) because the key name is what matters.
fn collect_dep_keys(value: &toml::Value, deps: &mut BTreeSet<String>) {
    if let Some(table) = value.get("dependencies").and_then(|deps| deps.as_table()) {
        for key in table.keys() {
            deps.insert(key.clone());
        }
    }
    if let Some(targets) = value.get("target").and_then(|target| target.as_table()) {
        for target in targets.values() {
            if let Some(table) = target.get("dependencies").and_then(|deps| deps.as_table()) {
                for key in table.keys() {
                    deps.insert(key.clone());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn crt(name: &str, deps: &[&str]) -> CrateDeps {
        CrateDeps {
            name: name.to_string(),
            manifest_path: PathBuf::from(format!("crates/{name}/Cargo.toml")),
            deps: deps.iter().map(|dep| dep.to_string()).collect(),
        }
    }

    fn violation_deps(violations: &[Violation]) -> Vec<(String, String)> {
        violations
            .iter()
            .map(|violation| (violation.crate_name.clone(), violation.dep.clone()))
            .collect()
    }

    #[test]
    fn clean_workspace_passes() {
        let crates = vec![
            crt("types", &[]),
            crt("config", &["serde"]),
            crt("core", &["types", "config", "serde", "reqwest"]),
            crt("db", &["core", "config", "sqlx"]),
            crt("storage", &["core", "aws-sdk-s3"]),
            crt("observability", &["tracing"]),
            crt("auth", &["db", "core", "types", "config", "observability"]),
            crt("queue", &["db", "core"]),
            crt("email", &["queue", "lettre"]),
            crt("scan-core", &["serde"]),
            crt("scanner", &["scan-core", "core", "config", "tokio"]),
            crt("scanners", &["scanner", "scan-core"]),
            crt("registry", &["core", "types", "auth", "http", "axum", "async-trait"]),
            crt("registry-runtime", &["registry", "registries", "core"]),
            crt("registries", &["registry", "core"]),
            crt(
                "registry-platform",
                &["db", "storage", "auth", "registry", "queue", "scan-core", "contracts"],
            ),
            crt("contracts", &["serde", "serde_json", "uuid", "chrono", "scan-core"]),
            crt("api", &["registry-platform", "registry-runtime", "contracts", "axum", "tokio"]),
            crt("scan-worker", &["registry-platform", "registry-runtime", "scan-core", "scanners"]),
            crt("mail-worker", &["queue", "email"]),
            crt("web", &[]),
            // Dev tooling itself is exempt even from absurd edges.
            crt("xtask", &["db", "tokio", "axum"]),
        ];
        assert!(evaluate(&crates).is_empty(), "fixture must be clean");
    }

    #[test]
    fn core_stays_pure() {
        let violations = evaluate(&[crt("core", &["db", "sqlx"])]);
        assert_eq!(
            violation_deps(&violations),
            vec![("core".to_string(), "db".to_string()), ("core".to_string(), "sqlx".to_string())]
        );
        // reqwest is fine: core owns the SSRF-safe fetch wrapper.
        assert!(evaluate(&[crt("core", &["reqwest"])]).is_empty());
    }

    #[test]
    fn types_and_config_are_roots() {
        assert_eq!(
            violation_deps(&evaluate(&[crt("types", &["config", "serde_json"])])),
            vec![("types".to_string(), "config".to_string())]
        );
        assert_eq!(
            violation_deps(&evaluate(&[crt("config", &["core"])])),
            vec![("config".to_string(), "core".to_string())]
        );
    }

    #[test]
    fn registry_sdk_is_infrastructure_free() {
        let violations = evaluate(&[crt("registry", &["db", "storage", "tokio", "axum", "auth"])]);
        let flagged: Vec<String> = violations.iter().map(|v| v.dep.clone()).collect();
        // Deps iterate in sorted (BTreeSet) order; compare likewise.
        assert_eq!(flagged, vec!["db", "storage", "tokio"]);
    }

    #[test]
    fn apps_must_not_depend_on_plugin_implementations() {
        let violations = evaluate(&[
            crt("api", &["registries"]),
            crt("scan-worker", &["registries"]),
            crt("registry-platform", &["scanners"]),
        ]);
        let flagged: Vec<(String, String)> = violation_deps(&violations);
        assert!(flagged.contains(&("api".to_string(), "registries".to_string())));
        assert!(flagged.contains(&("scan-worker".to_string(), "registries".to_string())));
        assert!(flagged.contains(&("registry-platform".to_string(), "scanners".to_string())));
    }

    #[test]
    fn contracts_forbid_framework_and_backend_crates() {
        let violations =
            evaluate(&[crt("contracts", &["axum", "tokio", "sqlx", "reqwest", "db", "types"])]);
        let flagged: Vec<String> = violations.iter().map(|v| v.dep.clone()).collect();
        assert_eq!(flagged, vec!["axum", "db", "reqwest", "sqlx", "tokio"]);
    }

    #[test]
    fn no_crate_depends_on_binaries() {
        let violations = evaluate(&[crt("db", &["web"]), crt("core", &["xtask"])]);
        assert_eq!(violations.len(), 2);
    }

    #[test]
    fn unknown_crates_only_get_the_bin_only_rule() {
        let violations = evaluate(&[crt("some-future-crate", &["tokio", "web", "api"])]);
        let flagged: Vec<String> = violations.iter().map(|v| v.dep.clone()).collect();
        assert_eq!(flagged, vec!["web"]);
    }

    #[test]
    fn manifest_parsing_covers_declaration_forms() {
        let manifest = r#"
[package]
name = "demo"

[dependencies]
regex.workspace = true
serde = { workspace = true, features = ["derive"] }

[target.'cfg(unix)'.dependencies]
libc = "0.2"

[dev-dependencies]
tokio = { workspace = true, features = ["full"] }
"#;
        let value: toml::Value = toml::from_str(manifest).unwrap();
        let mut deps = BTreeSet::new();
        collect_dep_keys(&value, &mut deps);
        // dev-dependencies deliberately excluded from boundary checks.
        assert_eq!(deps.iter().cloned().collect::<Vec<_>>(), vec!["libc", "regex", "serde"]);
    }

    #[test]
    fn collect_crates_reports_invalid_manifests() {
        let temp =
            std::env::temp_dir().join(format!("xtask-boundaries-test-{}", std::process::id()));
        let demo = temp.join("broken-crate");
        std::fs::create_dir_all(&demo).unwrap();
        std::fs::write(demo.join("Cargo.toml"), "[package]\nname = ").unwrap();

        let err = collect_crates(&temp).unwrap_err();
        assert!(err.contains("invalid TOML"), "unexpected error: {err}");
        defer_remove(&temp);
    }

    /// Best-effort cleanup without panicking in tests.
    fn defer_remove(path: &Path) {
        let _ = std::fs::remove_dir_all(path);
    }
}
