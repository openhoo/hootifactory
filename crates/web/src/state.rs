//! Web UI application state: constructed from the shared handles the api
//! bootstrap already owns (Db, blob store, plugin registry, env, queue) — no
//! dependency on the api crate's own `AppState`.

use std::sync::Arc;

use config::Env;
use db::Db;
use queue::Queue;
use registry::RegistryPluginRegistry;
use storage::BlobStore;

/// Clone-cheap state for every SSR handler.
#[derive(Clone)]
pub struct WebState {
    pub env: Arc<Env>,
    pub db: Db,
    pub storage: Arc<dyn BlobStore>,
    /// Registered registry plugins (format list for the create wizard,
    /// capability checks, mount segments).
    pub plugins: Arc<RegistryPluginRegistry>,
    /// Durable queue for email jobs (password-reset mail). `None` only in
    /// unit tests; the reset flow then performs its timing-equalizer work and
    /// logs instead of enqueuing.
    pub queue: Option<Queue>,
}

impl std::fmt::Debug for WebState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebState")
            .field("env", &self.env)
            .field("plugins", &self.plugins)
            .field("queue", &self.queue.is_some())
            .finish_non_exhaustive()
    }
}

impl WebState {
    #[must_use]
    pub fn new(
        env: Env,
        db: Db,
        storage: Arc<dyn BlobStore>,
        plugins: Arc<RegistryPluginRegistry>,
        queue: Option<Queue>,
    ) -> Self {
        Self { env: Arc::new(env), db, storage, plugins, queue }
    }
}

/// The authenticated caller of an app page (always a user principal; token and
/// anonymous principals never see the UI).
#[derive(Debug, Clone)]
pub struct UserCtx {
    pub user_id: uuid::Uuid,
    pub username: String,
    pub display_name: Option<String>,
}

impl UserCtx {
    /// Sidebar/header label parity with TS `displayUser`.
    #[must_use]
    pub fn label(&self) -> &str {
        self.display_name.as_deref().unwrap_or(&self.username)
    }

    /// A `Principal::User` for authorization calls.
    #[must_use]
    pub fn principal(&self) -> types::Principal {
        types::Principal::User { user_id: self.user_id, username: self.username.clone() }
    }
}

impl From<&db::UserRow> for UserCtx {
    fn from(row: &db::UserRow) -> Self {
        Self {
            user_id: row.id,
            username: row.username.clone(),
            display_name: row.display_name.clone(),
        }
    }
}
