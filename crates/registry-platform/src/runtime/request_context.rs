//! Per-request context assembly — port of
//! `packages/registry-platform/src/runtime/request-context.ts`.
//!
//! [`build_request_context`] wires the DB-backed [`auth::Authorizer`]
//! equivalent (owned, `'static`, memoized), the lazily-shared
//! [`registry::RegistryData`] + [`registry::OciContentStore`] services, env
//! limits, and the scan-enqueue seam (no-op unless scanning is enabled) into a
//! clone-cheap [`registry::RequestCtx`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use db::Db;
use registry::{
    AuthorizeFn, EnqueueScanFn, OciContentStore, RegistryData, RequestCtx,
    ResolvedRepo as SeamRepo, UploadLimits,
};
use storage::BlobStore;
use types::{Action, DenialCode, Principal, ResourceRef};

use crate::runtime::data_service::DataService;
use crate::runtime::scan_outbox::record_artifact_scan_outbox;

/// Process-wide platform handles shared by every request.
#[derive(Clone)]
pub struct PlatformServices {
    pub db: Db,
    pub storage: Arc<dyn BlobStore>,
    /// `env.registry.*` limits.
    pub limits: UploadLimits,
    /// Absolute public registry base URL (no trailing slash).
    pub base_url: String,
    /// `env.scanner.enabled`.
    pub scanner_enabled: bool,
    /// `env.registry.virtual_member_concurrency` for virtual fan-out.
    pub virtual_member_concurrency: usize,
}

impl std::fmt::Debug for PlatformServices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlatformServices")
            .field("db", &self.db)
            .field("storage", &"Arc<dyn BlobStore>")
            .field("limits", &self.limits)
            .field("base_url", &self.base_url)
            .field("scanner_enabled", &self.scanner_enabled)
            .field("virtual_member_concurrency", &self.virtual_member_concurrency)
            .finish()
    }
}

/// Owned per-request authorizer (`createRequestAuthorizer`): memoizes
/// `(action, resource)` decisions for the request's lifetime so repeated
/// checks skip the database. The auth crate's `Authorizer<'a>` borrows, which
/// cannot cross into the `'static` closure seam, so this mirrors it.
struct RequestAuthorizer {
    db: Db,
    principal: Arc<Principal>,
    memo: Mutex<HashMap<(u8, String), types::Decision>>,
}

fn resource_key(resource: &ResourceRef) -> String {
    serde_json::to_string(resource).unwrap_or_default()
}

impl RequestAuthorizer {
    async fn decide(&self, action: Action, resource: &ResourceRef) -> types::Decision {
        let key = (action as u8, resource_key(resource));
        if let Some(decision) =
            self.memo.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&key)
        {
            return decision.clone();
        }
        let decision = match auth::authorize(&self.db, &self.principal, action, resource).await {
            Ok(decision) => decision,
            Err(err) => {
                tracing::error!(error = %err, "request authorization failed");
                // Fail closed on infrastructure faults.
                types::Decision::deny(DenialCode::Forbidden, "authorization failed")
            }
        };
        self.memo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, decision.clone());
        decision
    }
}

/// Repository-scoped base resource; optional caller overrides merge over it
/// (`{ type: "repository", orgId, repositoryId, repositoryName, visibility,
/// ...resource }`).
fn repo_resource(repo: &SeamRepo, overrides: Option<&ResourceRef>) -> ResourceRef {
    let mut r = ResourceRef {
        r#type: types::ResourceType::Repository,
        org_id: Some(repo.org_id.clone()),
        repository_id: Some(repo.id.clone()),
        repository_name: Some(repo.name.clone()),
        package_name: None,
        artifact_ref: None,
        policy: None,
        token_target: None,
        token_id: None,
        visibility: Some(repo.visibility),
    };
    if let Some(o) = overrides {
        if o.package_name.is_some() {
            r.package_name = o.package_name.clone();
        }
        if o.artifact_ref.is_some() {
            r.artifact_ref = o.artifact_ref.clone();
        }
        if o.policy.is_some() {
            r.policy = o.policy;
        }
        if o.token_target.is_some() {
            r.token_target = o.token_target;
        }
        if o.token_id.is_some() {
            r.token_id = o.token_id.clone();
        }
        if o.repository_name.is_some() {
            r.repository_name = o.repository_name.clone();
        }
    }
    r
}

/// Assemble the per-request [`RequestCtx`] injected into a registry module
/// (`buildRegistryRequestContext`).
pub fn build_request_context(
    services: &PlatformServices,
    repo: &SeamRepo,
    principal: Arc<Principal>,
) -> Result<RequestCtx, hooti_core::RegistryError> {
    // One service instance serves BOTH frozen seams (REGISTRY_DATA_V1 +
    // REGISTRY_CONTENT_V1); cheap Arc clones keep them independently usable.
    let svc = Arc::new(DataService::new(services, repo.clone(), principal.clone())?);
    let data: Arc<dyn RegistryData> = svc.clone();
    let content: Arc<dyn OciContentStore> = svc;

    // authorize seam: memoized, scoped to this repo with field-level merges.
    let authorizer = Arc::new(RequestAuthorizer {
        db: services.db.clone(),
        principal: principal.clone(),
        memo: Mutex::new(HashMap::new()),
    });
    let base_repo = repo.clone();
    let authorize: AuthorizeFn = Arc::new(move |action, resource| {
        let authorizer = authorizer.clone();
        let base_repo = base_repo.clone();
        Box::pin(async move {
            let merged = repo_resource(&base_repo, resource.as_ref());
            authorizer.decide(action, &merged).await
        })
    });

    // enqueue_scan seam: gated by env.scanner.enabled.
    let enqueue_db = services.db.clone();
    let enqueue_repo = repo.clone();
    let scanner_enabled = services.scanner_enabled;
    let enqueue_scan: EnqueueScanFn = Arc::new(move |input| {
        let db = enqueue_db.clone();
        let repo = enqueue_repo.clone();
        Box::pin(async move {
            if !scanner_enabled {
                return;
            }
            let captured = observability::capture_telemetry_context();
            // Convert to the db-crate carrier (structural mirror).
            let carrier = db::TelemetryContextCarrier {
                trace: captured.trace.map(|m| m.into_iter().collect()),
                request_id: captured.request_id,
                correlation_id: captured.correlation_id,
            };
            let telemetry = (carrier.trace.as_ref().is_some()
                || carrier.request_id.is_some()
                || carrier.correlation_id.is_some())
            .then_some(carrier);
            match record_artifact_scan_outbox(&db, &repo, &input, telemetry.as_ref()).await {
                Ok(artifact_id) => {
                    tracing::debug!(artifact_id = %artifact_id, digest = %input.digest,
                        repo = %repo.name, "scan artifact outbox recorded");
                }
                Err(err) => {
                    tracing::warn!(error = %err, digest = %input.digest,
                        "scan enqueue failed to record artifact/outbox row");
                }
            }
        })
    });

    Ok(RequestCtx {
        repo: repo.clone(),
        principal,
        data,
        content,
        limits: services.limits,
        base_url: services.base_url.clone(),
        authorize,
        enqueue_scan,
        log: tracing::Span::current(),
    })
}
