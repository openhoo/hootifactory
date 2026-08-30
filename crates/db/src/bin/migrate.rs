//! `hooti-migrate` — standalone database migration runner.
//!
//! Loads the validated environment (`DATABASE_URL`, pool settings), connects
//! one pool, and applies every pending migration from the chain embedded by
//! [`db::Db::run_migrations`] (`crates/db/migrations`). Applied versions are
//! recorded in `_sqlx_migrations`, so re-running is a no-op — safe at container
//! start before the API and workers come up. Any environment-validation,
//! connection, or migration failure exits non-zero.

use std::process::ExitCode;

use anyhow::Context;

#[tokio::main]
async fn main() -> ExitCode {
    let env = match config::Env::from_env() {
        Ok(env) => env,
        Err(error) => {
            eprintln!("hooti-migrate: {error}");
            return ExitCode::FAILURE;
        }
    };
    match run(&env).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("hooti-migrate: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(env: &config::Env) -> anyhow::Result<()> {
    let db = db::Db::connect(&env.db).await.context("connect to database")?;
    db.run_migrations().await.context("apply migrations")?;
    println!("database migrations up to date");
    Ok(())
}
