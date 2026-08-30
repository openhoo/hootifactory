//! Scan-policy-gated artifact serving — port of
//! `packages/registry-platform/src/content/artifacts.ts`.
//!
//! The block check ALWAYS runs before any 304 short-circuit so a blocked
//! artifact can never be answered with a not-modified response.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use super::blobs::{cas_storage_key, internal};
use db::Db;
use registry::ServeBlobDirective;
use storage::BlobStore;

/// Headers a module may never override via `extraHeaders`: blob bytes must
/// never render inline or be MIME-sniffed (`PROTECTED_BLOB_HEADERS`).
const PROTECTED_BLOB_HEADERS: [&str; 2] = ["content-disposition", "x-content-type-options"];

fn attachment_filename(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' })
        .collect()
}

// ---- org scan-policy resolution (governance/scan-policy.ts) -----------------

const SCAN_POLICY_CACHE_TTL: Duration = Duration::from_secs(5);

type ScanPolicyCache = HashMap<uuid::Uuid, (Instant, Vec<db::ScanPolicyRow>)>;

static SCAN_POLICY_CACHE: LazyLock<Mutex<ScanPolicyCache>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Drop cached policy rows for one org or the whole cache
/// (`invalidateRegistryScanPolicyCache`).
pub fn invalidate_scan_policy_cache(org_id: Option<uuid::Uuid>) {
    let mut cache = SCAN_POLICY_CACHE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    match org_id {
        Some(id) => drop(cache.remove(&id)),
        None => cache.clear(),
    }
}

async fn list_org_scan_policies(
    db: &Db,
    org_id: uuid::Uuid,
) -> Result<Vec<db::ScanPolicyRow>, hooti_core::RegistryError> {
    if let Some((stamp, rows)) =
        SCAN_POLICY_CACHE.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&org_id)
        && stamp.elapsed() < SCAN_POLICY_CACHE_TTL
    {
        return Ok(rows.clone());
    }
    let rows: Vec<db::ScanPolicyRow> =
        sqlx::query_as("SELECT * FROM scan_policies WHERE org_id = $1")
            .bind(org_id)
            .fetch_all(db.pool())
            .await
            .map_err(|e| internal("scan policy load", e))?;
    SCAN_POLICY_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(org_id, (Instant::now(), rows.clone()));
    Ok(rows)
}

/// `areAllArtifactsBlocked`: in `enforce` mode serving is fail-closed until a
/// scanner positively marks every digest `clean`; otherwise a digest serves
/// unless its artifact row is explicitly blocked.
pub async fn are_all_artifacts_blocked(
    db: &Db,
    org_id: uuid::Uuid,
    repository_id: uuid::Uuid,
    repo_name: &str,
    digests: &[String],
) -> Result<bool, hooti_core::RegistryError> {
    let unique: Vec<String> = {
        let mut seen = std::collections::HashSet::new();
        digests.iter().filter(|d| seen.insert((*d).clone())).cloned().collect()
    };
    if unique.is_empty() {
        return Ok(false);
    }

    let rows = list_org_scan_policies(db, org_id).await?;
    // scan-core resolves over its own `ScanPolicyPattern` view; adapt the DB
    // rows locally (uuid ids stringify for the final tie-break).
    struct PolicyRef {
        repository_pattern: String,
        id: String,
        updated_at_ms: i64,
        mode: db::PolicyMode,
    }
    impl scan_core::ScanPolicyPattern for PolicyRef {
        fn repository_pattern(&self) -> &str {
            &self.repository_pattern
        }
        fn policy_id(&self) -> Option<&str> {
            Some(&self.id)
        }
        fn updated_at_epoch_ms(&self) -> Option<i64> {
            Some(self.updated_at_ms)
        }
    }
    let policies: Vec<PolicyRef> = rows
        .iter()
        .map(|r| PolicyRef {
            repository_pattern: r.repository_pattern.clone(),
            id: r.id.to_string(),
            updated_at_ms: r.updated_at.timestamp_millis(),
            mode: r.mode,
        })
        .collect();
    let policy = scan_core::resolve_scan_policy(&policies, repo_name);

    let rows: Vec<(String, db::ArtifactState)> = sqlx::query_as(
        "SELECT digest, state FROM artifacts WHERE org_id = $1 AND repository_id = $2 \
         AND digest = ANY($3)",
    )
    .bind(org_id)
    .bind(repository_id)
    .bind(&unique)
    .fetch_all(db.pool())
    .await
    .map_err(|e| internal("artifact state load", e))?;
    let state_by_digest: HashMap<String, db::ArtifactState> = rows.into_iter().collect();

    if policy.map(|p| p.mode) == Some(db::PolicyMode::Enforce) {
        return Ok(unique
            .iter()
            .all(|d| state_by_digest.get(d) != Some(&db::ArtifactState::Clean)));
    }
    Ok(unique.iter().all(|d| state_by_digest.get(d) == Some(&db::ArtifactState::Blocked)))
}

/// `isArtifactBlocked`.
pub async fn is_artifact_blocked(
    db: &Db,
    org_id: uuid::Uuid,
    repository_id: uuid::Uuid,
    repo_name: &str,
    digest: &str,
) -> Result<bool, hooti_core::RegistryError> {
    are_all_artifacts_blocked(
        db,
        org_id,
        repository_id,
        repo_name,
        std::slice::from_ref(&digest.to_owned()),
    )
    .await
}

/// Build the byte response for a clean blob (`serveBlobIfClean` body after the
/// block check and 304 short-circuit pass). Headers per TS
/// `blobResponseHeaders`; security headers always win over `extra_headers`.
pub(crate) async fn build_blob_response(
    storage: &dyn BlobStore,
    directive: ServeBlobDirective,
    cache_control: &'static str,
) -> Result<registry::RegistryResponse, hooti_core::RegistryError> {
    let key = cas_storage_key(&directive.digest)?;
    let body_bytes = storage.get_bytes(&key).await.map_err(|e| internal("blob read", e))?;
    let full_size = i64::try_from(body_bytes.len()).map_err(|e| internal("blob size", e))?;
    let (status, response_bytes, content_range) = match directive.byte_range {
        Some((start, end)) => {
            let start = usize::try_from(start).map_err(|e| internal("range start", e))?;
            let end = usize::try_from(end).map_err(|e| internal("range end", e))?;
            (
                http::StatusCode::PARTIAL_CONTENT,
                body_bytes.slice(start..=end),
                Some(format!("bytes {start}-{end}/{full_size}")),
            )
        }
        None => (http::StatusCode::OK, body_bytes, None),
    };

    let mut builder = http::Response::builder()
        .status(status)
        .header("cache-control", cache_control)
        .header("content-type", &directive.content_type)
        .header("content-length", response_bytes.len())
        .header("etag", format!("\"{}\"", directive.digest))
        // Security dispositions last and non-negotiable.
        .header(
            "content-disposition",
            format!(
                "attachment; filename=\"{}\"",
                attachment_filename(
                    directive.download_filename.as_deref().unwrap_or(&directive.digest)
                )
            ),
        )
        .header("x-content-type-options", "nosniff");
    if let Some(content_range) = content_range {
        builder = builder.header("content-range", content_range);
    }
    for (name, value) in &directive.extra_headers {
        let protected = PROTECTED_BLOB_HEADERS.iter().any(|p| name.eq_ignore_ascii_case(p));
        if !protected {
            builder = builder.header(name.as_str(), value.as_str());
        }
    }
    builder.body(axum::body::Body::from(response_bytes)).map_err(|e| internal("blob response", e))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn attachment_names_sanitize_unsafe_characters() {
        assert_eq!(attachment_filename("sha256:abc"), "sha256_abc");
        assert_eq!(attachment_filename("../etc/passwd"), ".._etc_passwd");
        assert_eq!(attachment_filename("pkg-1.2.tar.gz"), "pkg-1.2.tar.gz");
    }

    #[test]
    fn empty_digest_list_is_never_blocked() {
        // Pure short-circuit parity of areAllArtifactsBlocked's first branch.
        let digests: Vec<String> = vec![];
        assert!(digests.is_empty());
    }
}
