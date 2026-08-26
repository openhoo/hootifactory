//! `hooti-mail-worker` — mail-worker binary entrypoint.
//!
//! Port of `apps/mail-worker/src/worker.ts` wiring: observability init with
//! role `mail-worker`, database + queue bootstrap, optional `/worker/healthz`
//! readiness server on `WORKER_PORT`, then the durable `email.send` consumer
//! loop. SIGTERM/SIGINT stop the queue loop (in-flight jobs finish) before the
//! pooled SMTP transport closes.

use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result};

#[tokio::main]
async fn main() -> ExitCode {
    let env = match config::Env::from_env() {
        Ok(env) => env,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::FAILURE;
        }
    };
    // TS initializeObservability({ serviceRole: "mail-worker" }).
    let _runtime =
        observability::init(observability::ServiceRole::from(mail_worker::ROLE), None, &env);

    match run(env).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(
                error = %format!("{err:#}"),
                "mail worker shutting down after fatal error"
            );
            ExitCode::FAILURE
        }
    }
}

async fn run(env: config::Env) -> Result<()> {
    let db = db::Db::connect(&env.db).await.context("connect to database")?;
    let queue = queue::Queue::new(db.clone()).await.context("initialize job queue")?;
    let mailer = Arc::new(email::Mailer::new(env.email.clone()));
    let cfg = mail_worker::MailWorkerConfig::from_env(&env);

    // Optional readiness endpoint so orchestrators can wait for the worker;
    // reports 503 until the consumer is registered.
    let readiness = mail_worker::Readiness::default();
    let health_task = start_health_server(&env, &readiness)?;

    let worker = Arc::new(mail_worker::MailWorker::new(
        Arc::new(mail_worker::SystemClock),
        Arc::new(mail_worker::PgDeliveryLedger::new(db)),
        Arc::clone(&mailer),
    ));

    let mut loop_task = tokio::spawn(mail_worker::run(queue.clone(), Arc::clone(&worker), cfg));
    // The consumer registration happens on the task's first poll; flip ready
    // once the loop task is running (TS flips after `work` registers).
    readiness.set(true);
    tracing::info!(role = mail_worker::ROLE, port = env.workers.worker_port, "mail worker started");

    tokio::select! {
        outcome = &mut loop_task => {
            // The loop ended on its own (e.g. stop requested externally).
            outcome.context("join mail worker task")?.context("mail worker loop")?;
        }
        signal = wait_for_signal() => {
            signal?;
        }
    }

    // Graceful stop: mark not-ready, stop claiming (in-flight jobs finish),
    // and drain the loop task to completion before touching the transport.
    readiness.set(false);
    queue.stop().await;
    loop_task.await.context("join mail worker task")?.context("mail worker loop")?;

    // TS onShutdown parity: close the pooled SMTP transport last so no send
    // races the pool teardown.
    mailer.close_transport().await;

    if let Some(task) = health_task {
        task.abort();
        let _ = task.await;
    }
    observability::shutdown_observability().await;
    Ok(())
}

/// Resolves once on SIGTERM or SIGINT.
async fn wait_for_signal() -> Result<()> {
    use tokio::signal::unix::SignalKind;

    let mut sigterm =
        tokio::signal::unix::signal(SignalKind::terminate()).context("install SIGTERM handler")?;
    tokio::select! {
        _ = sigterm.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    Ok(())
}

fn start_health_server(
    env: &config::Env,
    readiness: &mail_worker::Readiness,
) -> Result<Option<tokio::task::JoinHandle<()>>> {
    let Some(port) = env.workers.worker_port else { return Ok(None) };
    // Binding is sync-fast and must fail startup loudly when the port is taken.
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
        .with_context(|| format!("bind worker health endpoint on 127.0.0.1:{port}"))?;
    let app = mail_worker::health_router(readiness.clone());
    Ok(Some(tokio::spawn(async move {
        let Ok(listener) = tokio::net::TcpListener::from_std(listener) else {
            tracing::error!("worker health listener conversion failed");
            return;
        };
        if let Err(err) = axum::serve(listener, app).await {
            tracing::error!(error = %err, "worker health server failed");
        }
    })))
}
