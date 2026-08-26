//! `hooti-api` binary entry point: run the bootstrap and exit non-zero on
//! startup failure (parity with the top-level awaits in
//! `apps/api/src/server.ts`).

#[tokio::main]
async fn main() {
    if let Err(err) = api::bootstrap::run().await {
        tracing::error!(error = %err, "hootifactory api failed to start");
        std::process::exit(1);
    }
}
