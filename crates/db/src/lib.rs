//! Postgres access layer: pooled client factory, migration runner, and shared
//! row structs. Contract seam: ARCHITECTURE-RUST.md §4.4.

mod enums;
mod schema;

use std::time::Duration;

use config::DatabaseConfig;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

pub use enums::*;
pub use schema::*;

/// Pooled Postgres handle. Clone-cheap (pool is internally Arc'd).
#[derive(Debug, Clone)]
pub struct Db(PgPool);

/// Errors surfaced by [`Db`] operations.
#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error(transparent)]
    Sql(#[from] sqlx::Error),
    #[error(transparent)]
    Migrate(#[from] sqlx::migrate::MigrateError),
}

impl Db {
    /// Build a pool from configuration, mirroring
    /// `packages/db/src/client.ts`: pool sizing/timeouts from the
    /// `DATABASE_POOL_*` values plus per-connection statement timeouts.
    pub async fn connect(cfg: &DatabaseConfig) -> Result<Self, DbError> {
        let statement_timeout_ms = cfg.statement_timeout_ms;
        let idle_in_transaction_session_timeout_ms = cfg.idle_in_transaction_session_timeout_ms;
        let pool = PgPoolOptions::new()
            .max_connections(cfg.pool_max)
            .idle_timeout(Duration::from_secs(cfg.idle_timeout_seconds))
            .max_lifetime(Duration::from_secs(cfg.max_lifetime_seconds))
            .acquire_timeout(Duration::from_secs(cfg.connection_timeout_seconds))
            .after_connect(move |conn, _meta| {
                Box::pin(async move {
                    // Config values are validated integers, safe to inline into SET.
                    let sql = format!("SET statement_timeout = {statement_timeout_ms}");
                    sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).execute(&mut *conn).await?;
                    let sql = format!(
                        "SET idle_in_transaction_session_timeout = \
                         {idle_in_transaction_session_timeout_ms}"
                    );
                    sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).execute(&mut *conn).await?;
                    Ok(())
                })
            })
            .connect(&cfg.url)
            .await?;
        Ok(Self(pool))
    }

    /// Underlying pool for hand-written SQL (query_as / SKIP LOCKED loops…).
    pub fn pool(&self) -> &PgPool {
        &self.0
    }

    /// Apply pending migrations. On a fresh database every baseline statement
    /// runs inside one transaction; on an existing database applied versions
    /// are skipped via `_sqlx_migrations`, so this is idempotent and safe to
    /// call at startup.
    pub async fn run_migrations(&self) -> Result<(), DbError> {
        sqlx::migrate!("./migrations").run(self.pool()).await?;
        Ok(())
    }
}
