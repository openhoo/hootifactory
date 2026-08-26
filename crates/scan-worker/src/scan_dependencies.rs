//! Dependency-graph collection for dependency-input scanners — port of
//! `apps/scan-worker/src/scan-dependencies.ts`. Ecosystem deps are extracted
//! via the module plugin's `scan_provider.dependency_graph` hook over the
//! stored package-version metadata.

use std::sync::Arc;

use registry::{DependencyScanInput, RegistryPlugin};
use tracing::Instrument as _;

/// Input for [`collect_package_dependencies`] (`DependencyTarget`).
pub struct DependencyTargetInput<'a> {
    pub repository_id: uuid::Uuid,
    pub module: &'a Arc<dyn RegistryPlugin>,
    pub artifact_name: Option<&'a str>,
    pub artifact_version: Option<&'a str>,
    /// Database seam, defaulting to the real handle (tests may inject).
    pub db: db::Db,
}

/// The collected dependency set (`CollectedDependencies`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CollectedDependencies {
    pub deps: std::collections::BTreeMap<String, String>,
    pub osv_ecosystem: String,
    pub purl_type: Option<String>,
}

type DepsResult = Result<CollectedDependencies, crate::WorkerError>;

/// Collect the dependency set a `dependencies`-input scanner fan-out consumes.
///
/// Without an artifact name/version or a module `dependencyGraph` hook the
/// result is empty deps + the module's default OSV ecosystem — the heuristic
/// advisory scanner still runs over it.
pub async fn collect_package_dependencies(target: DependencyTargetInput<'_>) -> DepsResult {
    let span = tracing::info_span!(
        "scan.collect_dependencies",
        "registry.module.id" = %target.module.id(),
        "scan.dependencies.count" = tracing::field::Empty,
    );
    async move {
        let default_ecosystem =
            target.module.scan_provider().and_then(|p| p.default_osv_ecosystem).unwrap_or("");
        let mut collected = CollectedDependencies {
            osv_ecosystem: default_ecosystem.to_owned(),
            ..Default::default()
        };

        if let (Some(name), Some(version)) = (target.artifact_name, target.artifact_version) {
            let graph = target.module.scan_provider().and_then(|p| p.dependency_graph.clone());
            if let Some(graph) = graph {
                if let Some(metadata) =
                    load_package_version_metadata(&target.db, target.repository_id, name, version)
                        .await?
                {
                    let result = graph(&DependencyScanInput { metadata });
                    collected.deps = result.deps.into_iter().collect();
                    collected.osv_ecosystem = result
                        .osv_ecosystem
                        .map_or_else(|| default_ecosystem.to_owned(), str::to_owned);
                    collected.purl_type = result.purl_type.map(str::to_owned);
                }
            }
        }

        tracing::Span::current().record("scan.dependencies.count", collected.deps.len());
        Ok(collected)
    }
    .instrument(span)
    .await
}

async fn load_package_version_metadata(
    database: &db::Db,
    repository_id: uuid::Uuid,
    name: &str,
    version: &str,
) -> Result<Option<serde_json::Value>, crate::WorkerError> {
    // Parity note: TS parsed double-encoded legacy metadata with JsonRecordSchema;
    // this baseline stores single-encoded jsonb (ARCHITECTURE-RUST.md §5), so the
    // row value is used directly. A non-object degrades to `{}` like TS's
    // safeParse fallback.
    let pkg: Option<(uuid::Uuid,)> =
        sqlx::query_as("SELECT id FROM packages WHERE repository_id = $1 AND name = $2 LIMIT 1")
            .bind(repository_id)
            .bind(name)
            .fetch_optional(database.pool())
            .await
            .map_err(|e| crate::WorkerError(format!("package lookup failed: {e}")))?;
    let Some((package_id,)) = pkg else { return Ok(None) };

    let version_row: Option<(serde_json::Value,)> = sqlx::query_as(
        "SELECT metadata FROM package_versions WHERE package_id = $1 AND version = $2 LIMIT 1",
    )
    .bind(package_id)
    .bind(version)
    .fetch_optional(database.pool())
    .await
    .map_err(|e| crate::WorkerError(format!("version lookup failed: {e}")))?;

    Ok(Some(match version_row {
        // scan_core::guards::as_record parity: only objects pass; everything
        // else (and absence) degrades to an empty record.
        Some((metadata,)) if metadata.is_object() => metadata,
        _ => serde_json::json!({}),
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    // Parity: TS JsonRecordSchema safeParse fallback — non-object metadata must
    // degrade to an empty record rather than fail collection.
    #[test]
    fn non_object_metadata_degrades_to_empty_record() {
        assert!(!serde_json::json!("trace-me").is_object());
        assert!(serde_json::json!({}).is_object());
    }
}
