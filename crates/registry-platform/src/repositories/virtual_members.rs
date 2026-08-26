//! Virtual-repository membership — port of
//! `packages/registry-platform/src/repositories/virtual.ts` (read side used by
//! dispatch; the mutation guards belong to the management API).

use db::Db;

use crate::content::blobs::{DataResult, internal};
use crate::routing::resolve_repository::ResolvedRepo;

/// Member repos of a virtual repo in resolution order (`loadVirtualMembers`).
pub async fn load_virtual_members(
    db: &Db,
    virtual_repo_id: uuid::Uuid,
) -> DataResult<Vec<ResolvedRepo>> {
    let rows: Vec<db::RepositoryRow> = sqlx::query_as(
        "SELECT r.* FROM virtual_repo_members m \
         INNER JOIN repositories r ON r.id = m.member_repo_id \
         WHERE m.virtual_repo_id = $1 ORDER BY m.position ASC",
    )
    .bind(virtual_repo_id)
    .fetch_all(db.pool())
    .await
    .map_err(|e| internal("virtual members", e))?;
    Ok(rows.iter().map(ResolvedRepo::from).collect())
}
