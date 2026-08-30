//! Bootstrap: the ordered startup of `apps/api/src/server.ts` +
//! `registerAdapters`. Order is contractual:
//! env → observability → db + migrations → storage → registry plugins →
//! system-admin bootstrap → throttle sweep → serve (SIGTERM/SIGINT graceful).

use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::routing::get as r_get;
use config::Env;

/// Run the API service to completion. Errors are startup failures.
pub async fn run() -> Result<(), String> {
    // 1. Validated environment, constructed exactly once and threaded through
    //    state (no global mutable).
    let env = Env::from_env().map_err(|err| format!("Invalid environment configuration: {err}"))?;

    // 2. Observability init (JSON logs + optional OTLP), role `api`.
    let _runtime = observability::init(observability::ServiceRole::from("api"), None, &env);
    auth::initialize_registry_signing_keys(&env)
        .map_err(|error| format!("registry JWT signing key initialization failed: {error}"))?;
    tracing::info!(
        url = %format!("http://{}:{}", env.api.host, env.api.port),
        publicUrl = %env.registry.public_url,
        "hootifactory api starting"
    );

    let state = initialize_state(env).await?;
    reconcile_system_admins(&state).await?;
    let sweep_task = spawn_throttle_sweep(state.clone());
    serve(state.clone(), build_router(&state), sweep_task).await
}

async fn initialize_state(env: Env) -> Result<Arc<crate::AppState>, String> {
    // Database pool + baseline migrations.
    let db = db::Db::connect(&env.db).await.map_err(|e| e.to_string())?;
    db.run_migrations().await.map_err(|e| e.to_string())?;

    // Object storage factory.
    let storage: Arc<dyn storage::BlobStore> =
        Arc::new(storage::BlobStoreFactory::from_env(&env).map_err(|e| e.to_string())?);

    // Registry plugins: built-in manifest filtered by the allowlist.
    let mut plugins = registry::RegistryPluginRegistry::new();
    let enabled: Option<Vec<String>> = env.plugins.registries.clone();
    registry_runtime::load_configured(
        &mut plugins,
        registry_runtime::BUILTIN_MANIFEST,
        enabled.as_deref(),
    )
    .map_err(|e| format!("registry adapter registration failed: {e}"))?;

    // Durable queue handle (self-migrating).
    let queue = queue::Queue::new(db.clone()).await.map_err(|e| e.to_string())?;
    Ok(Arc::new(crate::AppState::new(env, db, storage, queue, plugins)))
}

async fn reconcile_system_admins(state: &crate::AppState) -> Result<(), String> {
    match auth::bootstrap_system_admins(&state.db, &state.env.auth.system_admin_user_ids).await {
        Ok(outcome) => {
            if !outcome.granted.is_empty() || !outcome.revoked.is_empty() {
                tracing::info!(
                    granted = outcome.granted.len(),
                    revoked = outcome.revoked.len(),
                    "system admin bootstrap reconciled"
                );
            }
            if !outcome.missing.is_empty() {
                tracing::warn!(
                    missing = ?outcome.missing,
                    "system admin bootstrap references unknown user ids"
                );
            }
            Ok(())
        }
        Err(err) => Err(format!("system admin bootstrap failed: {err}")),
    }
}

fn spawn_throttle_sweep(state: Arc<crate::AppState>) -> tokio::task::JoinHandle<()> {
    let sweep_seconds = state.env.auth.throttle_sweep_interval_seconds;
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(sweep_seconds));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            match auth::sweep_expired_auth_throttle_buckets(&state.db, None).await {
                Ok(0) => {}
                Ok(deleted) => tracing::debug!(deleted, "expired auth throttle buckets swept"),
                Err(err) => {
                    tracing::warn!(error = %err, "expired auth throttle bucket sweep failed");
                }
            }
        }
    })
}

/// Router construction (`app` in TS): middleware stack + explicit routes +
/// registry catch-all fallback. Axum applies layers last-added-first, so the
/// frozen request order security-headers → telemetry → body-limit →
/// authenticate → csrf → admission is registered in reverse.
pub fn build_router(state: &crate::AppState) -> axum::Router<()> {
    use axum::middleware;

    let api_auth = axum::Router::new()
        .route("/methods", r_get(crate::routes::auth_local::methods))
        .route("/register", axum::routing::post(crate::routes::auth_local::register))
        .route("/login", axum::routing::post(crate::routes::auth_local::login))
        .route("/logout", axum::routing::post(crate::routes::auth_local::logout))
        .route("/me", r_get(crate::routes::auth_local::me))
        .route(
            "/password-reset/request",
            axum::routing::post(crate::routes::auth_password_reset::request_reset),
        )
        .route(
            "/password-reset/confirm",
            axum::routing::post(crate::routes::auth_password_reset::confirm_reset),
        )
        .route("/oidc/start", r_get(crate::routes::auth_oidc::start))
        .route("/oidc/callback", r_get(crate::routes::auth_oidc::callback));

    let api_router = axum::Router::new()
        .route("/healthz", r_get(crate::routes::health::healthz))
        .route("/readyz", r_get(crate::routes::health::readyz))
        .nest("/api/auth", api_auth)
        .nest("/api/v1", crate::routes::api_v1::api_v1_router())
        .fallback(crate::registry_dispatch::handle_registry_request)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::admission::enforce_registry_write_admission,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::csrf::reject_cross_origin_session_writes,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::authenticate::authenticate,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::middleware::body_limit::enforce_body_limits,
        ))
        .layer(observability::InstrumentLayer)
        .layer(middleware::from_fn_with_state(state.clone(), security_headers_layer))
        .with_state(state.clone());

    // SSR management UI (crates/web): explicit page routes (`/`, `/login`,
    // `/register`, `/forgot-password`, `/reset-password`, `/ui/*`,
    // `/repositories*`, `/tokens*`, `/access*`) take precedence over the
    // registry catch-all fallback above. `/api`, `/v2`, `/token` and the
    // mount segments are untouched. The former GET / placeholder index
    // (health.rs `index`) is replaced by the dashboard, restoring TS parity.
    let web_state = web::state::WebState::new(
        (*state.env).clone(),
        state.db.clone(),
        state.storage.clone(),
        state.plugins.clone(),
        Some(state.queue.clone()),
    );
    api_router.merge(web::router(web_state))
}

async fn security_headers_layer(
    State(state): State<crate::AppState>,
    request: axum::http::Request<Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let path = request.uri().path().to_owned();
    let has_credentials = request.headers().contains_key("authorization")
        || request.headers().contains_key("cookie")
        || crate::middleware::authenticate::registry_api_key_headers(&state)
            .iter()
            .any(|header| request.headers().contains_key(*header));
    let immutable_path = registry::is_immutable_content_path(&path, &state.plugins);
    let computed = crate::middleware::security_headers::security_headers_for_request(
        state.env.node_env,
        &path,
        has_credentials,
        immutable_path,
        &state.plugins,
    );
    let mut response = next.run(request).await;
    crate::middleware::security_headers::apply_security_headers(response.headers_mut(), &computed);
    response
}

/// Serve with SIGTERM/SIGINT graceful shutdown: stop accepting, drain
/// in-flight requests, abort the sweep task, then shut down observability.
///
/// Documented deviation: Bun's `idleTimeout: 120` socket-idle knob has no
/// direct equivalent on `axum::serve`; parity is approximated by
/// hyper-util defaults plus the request-body cap. A hyper-util manual serve
/// loop with `read_timeout(120s)` replaces this when the worker wave lands.
async fn serve(
    state: std::sync::Arc<crate::AppState>,
    router: axum::Router,
    sweep_task: tokio::task::JoinHandle<()>,
) -> Result<(), String> {
    let addr = format!("{}:{}", state.env.api.host, state.env.api.port);
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|e| format!("failed to bind {addr}: {e}"))?;
    tracing::info!(%addr, "hootifactory api listening");

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| format!("signal handler setup failed: {e}"))?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|e| format!("signal handler setup failed: {e}"))?;
    let shutdown = async move {
        tokio::select! {
            _ = sigterm.recv() => tracing::info!("shutting down"),
            _ = sigint.recv() => tracing::info!("shutting down"),
        }
    };

    let result =
        axum::serve(listener, router.into_make_service_with_connect_info::<std::net::SocketAddr>())
            .with_graceful_shutdown(shutdown)
            .await
            .map_err(|e| e.to_string());

    sweep_task.abort();
    observability::shutdown_observability().await;
    result
}
