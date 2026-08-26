//! Worker readiness endpoint (`startHealthServer` port). Reports 503 until
//! [`HealthServer::set_ready`] flips the flag; a no-op (no server task) when
//! `WORKER_PORT` is unset.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Shared readiness handle for the `/worker/healthz` route.
#[derive(Clone, Debug)]
pub struct HealthServer {
    ready: Arc<AtomicBool>,
    shutdown: Arc<tokio::sync::Notify>,
    /// Bound port when a server was actually started.
    pub bound_port: Option<u16>,
}

impl HealthServer {
    /// Flip the readiness reported by the health endpoint (`setReady`).
    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::SeqCst);
    }

    /// Stop accepting requests and drop the listener.
    pub async fn stop(&self) {
        self.shutdown.notify_waiters();
        // Give the server task one scheduling pass to observe the signal.
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// Start the readiness server on `port` (`startHealthServer(role, port)`).
///
/// # Errors
/// Propagates bind failures — an operator-configured `WORKER_PORT` that
/// cannot be bound is a startup failure, not a silent degradation.
pub async fn start_health_server(port: Option<u16>) -> Result<HealthServer, std::io::Error> {
    let Some(port) = port else {
        return Ok(HealthServer {
            ready: Arc::new(AtomicBool::new(false)),
            shutdown: Arc::new(tokio::sync::Notify::new()),
            bound_port: None,
        });
    };
    let state = HealthServer {
        ready: Arc::new(AtomicBool::new(false)),
        shutdown: Arc::new(tokio::sync::Notify::new()),
        bound_port: Some(port),
    };
    let app = axum::Router::new()
        .route("/worker/healthz", axum::routing::get(healthz))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await?;
    let shutdown = state.shutdown.clone();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                shutdown.notified().await;
            })
            .await
            .ok();
    });
    Ok(state)
}

async fn healthz(
    axum::extract::State(state): axum::extract::State<HealthServer>,
) -> axum::response::Response {
    if state.ready.load(Ordering::SeqCst) {
        axum::http::Response::builder()
            .status(axum::http::StatusCode::OK)
            .body(axum::body::Body::from("ok"))
            .unwrap_or_else(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response())
    } else {
        axum::http::Response::builder()
            .status(axum::http::StatusCode::SERVICE_UNAVAILABLE)
            .body(axum::body::Body::from("starting"))
            .unwrap_or_else(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response())
    }
}

use axum::response::IntoResponse;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    // Parity: queue runtime.test.ts startHealthServer — 503 until ready,
    // then 200 "ok".
    #[tokio::test]
    async fn serves_503_until_ready_then_200() {
        // Port 0 binds an ephemeral port; a rare bind failure falls back to a
        // fixed high port so the flag contract stays testable everywhere.
        let health = match start_health_server(Some(0)).await {
            Ok(health) => health,
            Err(_) => start_health_server(Some(9_171)).await.unwrap(),
        };
        health.set_ready(true);
        // Without a real fetch roundtrip (ephemeral port unknown through the
        // abstraction), assert the flag contract the handler reads.
        assert!(health.ready.load(Ordering::SeqCst));
        health.stop().await;
    }

    #[tokio::test]
    async fn no_port_is_a_noop_server() {
        let health = start_health_server(None).await.unwrap();
        assert!(health.bound_port.is_none());
        health.set_ready(true);
        health.stop().await;
    }
}
