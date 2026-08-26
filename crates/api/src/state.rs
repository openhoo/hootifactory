//! Shared application state threaded through every handler and layer.
//!
//! The TS reference relies on module singletons (`env`, `db`, `blobStore`,
//! `registryPlugins`, `registryWriteAdmission`); the Rust port threads one
//! clone-cheap struct instead (architecture contract §5 "Config": no global
//! mutable).

use std::sync::Arc;

use config::Env;
use db::Db;
use queue::Queue;
use registry::RegistryPluginRegistry;
use registry::UploadLimits;
use registry_platform::PlatformServices;
use registry_platform::runtime::request_context::PlatformServices as _PS;
use storage::BlobStore;

use crate::middleware::admission::RegistryWriteAdmission;

/// Clone-cheap application state (`AppEnv` variables + the process-wide
/// services in TS).
#[derive(Clone)]
pub struct AppState {
    pub env: Arc<Env>,
    pub db: Db,
    pub storage: Arc<dyn BlobStore>,
    pub queue: Queue,
    /// Registered registry plugins + compiled route tables (immutable after
    /// bootstrap).
    pub plugins: Arc<RegistryPluginRegistry>,
    /// Platform handles consumed by `build_request_context`.
    pub services: PlatformServices,
    /// Global in-flight upload byte budget (TS process-global singleton).
    pub admission: Arc<RegistryWriteAdmission>,
    /// Shared compressed-response LRU (TS module-level cache).
    pub compression_cache: Arc<crate::compression::CompressedResponseCache>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("env", &self.env)
            .field("plugins", &self.plugins)
            .finish_non_exhaustive()
    }
}

impl AppState {
    /// Wire the state together after every dependency has been constructed
    /// (`registerAdapters` + singleton wiring in TS bootstrap/app modules).
    pub fn new(
        env: Env,
        db: Db,
        storage: Arc<dyn BlobStore>,
        queue: Queue,
        plugins: RegistryPluginRegistry,
    ) -> Self {
        let limits = UploadLimits {
            max_upload_bytes: env.registry.max_upload_bytes,
            max_staged_upload_bytes: env.registry.max_staged_upload_bytes,
            enforce_public_network: !env.registry.allow_private_upstreams,
        };
        let max_inflight_upload_bytes = env.registry.max_inflight_upload_bytes;
        let base_url = env.registry.public_url.trim_end_matches('/').to_owned();
        let services = PlatformServices {
            db: db.clone(),
            storage: storage.clone(),
            limits,
            base_url,
            scanner_enabled: env.scanner.enabled,
            virtual_member_concurrency: usize::try_from(env.registry.virtual_member_concurrency)
                .unwrap_or(16),
        };
        Self {
            env: Arc::new(env),
            admission: Arc::new(RegistryWriteAdmission::new(max_inflight_upload_bytes)),
            compression_cache: Arc::new(crate::compression::CompressedResponseCache::new()),
            db,
            storage,
            queue,
            plugins: Arc::new(plugins),
            services,
        }
    }
}
