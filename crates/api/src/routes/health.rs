//! Health endpoints + root index placeholder. Port of
//! `apps/api/src/routes/health.ts`; the SPA fallback is intentionally not
//! ported here (SSR web arrives in its own phase), so GET / serves a minimal
//! service index instead.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::state::AppState;

/// GET /healthz — liveness (`{ status: "ok", service: "hootifactory" }`).
pub async fn healthz() -> Response {
    (StatusCode::OK, axum::Json(serde_json::json!({ "status": "ok", "service": "hootifactory" })))
        .into_response()
}

/// One named readiness probe result (`ReadinessDependencyCheck`).
#[derive(Debug, serde::Serialize)]
pub struct ReadinessCheck {
    pub name: &'static str,
    pub ok: bool,
}

/// GET /readyz — DB probe (`checkReadiness`). Documented deviation: TS also
/// probes S3 and the pg-boss queue definitions; the Rust queue self-migrates
/// on construction and storage readiness is exercised by the scan worker, so
/// only the database gate remains authoritative here.
pub async fn readyz(State(state): State<AppState>) -> Response {
    let db_ok = db_probe(&state.db).await;
    let checks = vec![ReadinessCheck { name: "db", ok: db_ok }];
    if db_ok {
        return (
            StatusCode::OK,
            axum::Json(serde_json::json!({ "status": "ready", "checks": checks })),
        )
            .into_response();
    }
    tracing::warn!("readiness check failed: db");
    (
        StatusCode::SERVICE_UNAVAILABLE,
        axum::Json(serde_json::json!({ "status": "not-ready", "checks": checks })),
    )
        .into_response()
}

async fn db_probe(db: &db::Db) -> bool {
    // `select 1` parity with TS `db.execute(sql\`select 1\`)`; the pool's
    // statement timeout applies.
    sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(db.pool()).await.is_ok()
}

/// GET / — placeholder HTML index until the SSR web crate lands
/// (documented deviation from `serveWebFallback`).
pub async fn index() -> Response {
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("text/html; charset=utf-8"),
        )],
        "<!doctype html><html><head><meta charset=\"utf-8\">\
         <title>Hootifactory</title></head>\
         <body><h1>Hootifactory</h1>\
         <p>Registry + management API. Health: <code>/healthz</code>, \
         <code>/readyz</code>. API docs: <code>/api/v1/docs</code>.</p></body></html>",
    )
        .into_response()
}
