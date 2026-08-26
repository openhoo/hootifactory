//! Resolve an incoming registry request path to a repository via longest
//! mount-path prefix match — port of
//! `packages/registry-platform/src/routing/resolve-repository.ts`.
//!
//! One query: every "/"-prefix of the normalized path is probed with
//! `mount_path = ANY($1)` and the longest surviving mount wins, so the resolver
//! needs no module URL grammar.

use db::{Db, RepositoryRow};
use hooti_core::RegistryError;
use types::RepoKind;

/// A resolved repository plus the request path relative to its mount.
#[derive(Debug, Clone, PartialEq)]
pub struct RepoResolution {
    pub repo: ResolvedRepo,
    /// Path relative to the repo mount, always starting with `/`.
    pub rest: String,
}

/// Repository row as visible to the dispatch layer (mirrors
/// `registry::ResolvedRepo` but keeps DB-native UUIDs for callers that need
/// them).
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedRepo {
    pub id: uuid::Uuid,
    pub org_id: uuid::Uuid,
    pub name: String,
    pub module_id: String,
    pub kind: RepoKind,
    pub visibility: types::Visibility,
    pub mount_path: String,
    pub storage_prefix: String,
    pub description: Option<String>,
    pub config: serde_json::Value,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

impl From<&RepositoryRow> for ResolvedRepo {
    fn from(r: &RepositoryRow) -> Self {
        Self {
            id: r.id,
            org_id: r.org_id,
            name: r.name.clone(),
            module_id: r.module_id.clone(),
            kind: match r.kind {
                db::RepoKind::Hosted => types::RepoKind::Hosted,
                db::RepoKind::Proxy => types::RepoKind::Proxy,
                db::RepoKind::Virtual => types::RepoKind::Virtual,
            },
            visibility: match r.visibility {
                db::Visibility::Private => types::Visibility::Private,
                db::Visibility::Public => types::Visibility::Public,
            },
            mount_path: r.mount_path.clone(),
            storage_prefix: r.storage_prefix.clone(),
            description: r.description.clone(),
            config: r.config.clone(),
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

impl TryFrom<&ResolvedRepo> for registry::ResolvedRepo {
    type Error = RegistryError;

    fn try_from(r: &ResolvedRepo) -> Result<Self, Self::Error> {
        Ok(Self {
            id: r.id.to_string(),
            org_id: r.org_id.to_string(),
            name: r.name.clone(),
            module_id: r.module_id.clone(),
            kind: r.kind,
            visibility: r.visibility,
            mount_path: r.mount_path.clone(),
            storage_prefix: r.storage_prefix.clone(),
            description: r.description.clone(),
            config: r.config.clone(),
            created_at: r.created_at,
            updated_at: r.updated_at,
        })
    }
}

impl TryFrom<ResolvedRepo> for registry::ResolvedRepo {
    type Error = RegistryError;

    fn try_from(r: ResolvedRepo) -> Result<Self, Self::Error> {
        Self::try_from(&r)
    }
}

/// Every non-empty "/"-prefix of `path`, longest first (`prefixes` in TS).
fn prefixes_of(path: &str) -> Vec<String> {
    let segments: Vec<&str> = path.split('/').collect();
    (1..=segments.len()).rev().map(|i| segments[..i].join("/")).collect()
}

/// Longest-prefix winner over candidate rows (`best` selection in TS).
///
/// Exposed pure so the resolution matrix is unit-testable without a database.
pub fn pick_longest<'a>(
    rows: impl IntoIterator<Item = (&'a str, &'a str)>,
    // (mount_path, id) pairs; returns the id of the longest mount.
) -> Option<&'a str> {
    let mut best: Option<(usize, &str)> = None;
    for (mount, id) in rows {
        let len = mount.len();
        if best.as_ref().is_none_or(|(best_len, _)| len > *best_len) {
            best = Some((len, id));
        }
    }
    best.map(|(_, id)| id)
}

/// Remaining path after stripping `mount` (`rest` computation in TS): always
/// starts with "/", leading slashes collapsed.
pub fn rest_after(norm: &str, mount: &str) -> String {
    format!("/{}", norm[mount.len()..].trim_start_matches('/'))
}

/// Resolve `pathname` to `(repo, rest)`. Returns `None` for unmatched or empty
/// paths (module-global endpoints are handled by the API before repo
/// resolution).
pub async fn resolve_repository(
    db: &Db,
    pathname: &str,
) -> Result<Option<RepoResolution>, RegistryError> {
    let norm = hooti_core::trim_char(pathname, '/');
    if norm.is_empty() {
        return Ok(None);
    }

    let prefixes = prefixes_of(norm);
    let rows: Vec<RepositoryRow> =
        sqlx::query_as("SELECT * FROM repositories WHERE mount_path = ANY($1)")
            .bind(&prefixes)
            .fetch_all(db.pool())
            .await
            .map_err(internal_err)?;
    if rows.is_empty() {
        return Ok(None);
    }

    let Some(best) = rows.iter().max_by_key(|r| r.mount_path.len()) else {
        // Unreachable: non-empty `rows` checked above.
        return Ok(None);
    };
    let rest = rest_after(norm, &best.mount_path);
    Ok(Some(RepoResolution { repo: ResolvedRepo::from(best), rest }))
}

fn internal_err(err: impl std::fmt::Display) -> RegistryError {
    RegistryError::new(
        http::StatusCode::INTERNAL_SERVER_ERROR,
        hooti_core::RegistryErrorCode::Unsupported,
        format!("repository resolution failed: {err}"),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    // Parity matrix: resolve-repository.test.ts.

    #[test]
    fn generates_every_prefix_longest_first() {
        assert_eq!(
            prefixes_of("v2/acme/app/extra"),
            vec!["v2/acme/app/extra", "v2/acme/app", "v2/acme", "v2"]
        );
        // Single segment still yields itself.
        assert_eq!(prefixes_of("npm"), vec!["npm"]);
    }

    #[test]
    fn picks_longest_mount_and_ties_keep_first_seen() {
        // Longest wins regardless of iteration order.
        assert_eq!(pick_longest([("acme", "a"), ("acme/app", "b")]), Some("b"));
        assert_eq!(pick_longest([("acme/app", "b"), ("acme", "a")]), Some("b"));
        // Equal length: first seen stays selected (TS `>` comparison).
        assert_eq!(pick_longest([("x/y", "1"), ("z/w", "2")]), Some("1"));
        assert_eq!(pick_longest(Vec::<(&str, &str)>::new()), None);
    }

    #[test]
    fn rest_always_leading_slash_without_double_slashes() {
        assert_eq!(rest_after("acme/app/blobs/sha256:x", "acme/app"), "/blobs/sha256:x");
        // Mount covering the whole path → root rest.
        assert_eq!(rest_after("acme/app", "acme/app"), "/");
        // Extra slashes between mount and rest collapse away.
        assert_eq!(rest_after("acme/app///tags/list", "acme/app"), "/tags/list");
    }

    #[test]
    fn empty_path_is_unmatched() {
        // resolveRepository("") and "/" both short-circuit to null; the pure
        // normalization mirrors trimChar(pathname, "/").
        assert_eq!(hooti_core::trim_char("/", '/'), "");
        assert_eq!(hooti_core::trim_char("", '/'), "");
    }
}
