//! Retention maintenance worker composition root.
//!
//! Several workers may run at once. Only one cleans up at a time: it holds the
//! retention turn for its cycle (`RetentionTurn`), and the others skip theirs.

mod maintenance;

use anyhow::Context as _;
use tokio::{
    sync::watch,
    time::{Instant, MissedTickBehavior, interval},
};

use crate::{
    config::{MaintenanceSettings, WorkerProcessSettings},
    health::{self, LoginRule, Readiness},
    infrastructure::postgres::{PostgresStore, RuntimeDatabaseRole, connect},
    shutdown::StopSignal,
};

const MAX_MAINTENANCE_BATCH_SIZE: usize = 10_000;
const MAX_MAINTENANCE_BATCHES_PER_CYCLE: u16 = 1_000;

/// Runs the maintenance loop until graceful shutdown (the `hook-worker` program).
///
/// # Errors
///
/// Returns an error when PostgreSQL cannot start or is not ready for the worker,
/// the loop terminates unexpectedly, or graceful shutdown exceeds its deadline.
pub async fn run(settings: WorkerProcessSettings) -> anyhow::Result<()> {
    let stop = StopSignal::listen().context("failed to listen for the stop signal")?;
    let store = open(&settings).await?;
    let readiness = Readiness::new(store.clone(), RuntimeDatabaseRole::Worker, LoginRule::Warn);
    if let Err(reason) = readiness.check().await {
        anyhow::bail!("worker PostgreSQL readiness check failed: {reason}");
    }
    work(settings, store, readiness, stop).await
}

/// Runs the maintenance loop and answers `/healthz` and `/readyz` on
/// `HOOK_BIND_ADDR` (`hook-server worker`). It cleans up nothing until it is
/// ready, and says in the log why it is not.
///
/// # Errors
///
/// Returns an error when PostgreSQL or the health listener cannot start, the loop
/// terminates unexpectedly, or graceful shutdown exceeds its deadline.
pub async fn serve(settings: WorkerProcessSettings, login: LoginRule) -> anyhow::Result<()> {
    let stop = StopSignal::listen().context("failed to listen for the stop signal")?;
    let store = open(&settings).await?;
    let readiness = Readiness::new(store.clone(), RuntimeDatabaseRole::Worker, login);
    let listener = health::listen(settings.bind_addr, readiness.clone()).await?;
    tracing::info!(address = %settings.bind_addr, "health addresses listening");
    let result = work(settings, store, readiness, stop).await;
    listener.abort();
    result
}

async fn open(settings: &WorkerProcessSettings) -> anyhow::Result<PostgresStore> {
    anyhow::ensure!(
        settings.maintenance.batch_size.get() <= MAX_MAINTENANCE_BATCH_SIZE,
        "maintenance batch size must not exceed {MAX_MAINTENANCE_BATCH_SIZE}"
    );
    anyhow::ensure!(
        settings.maintenance.batches_per_cycle.get() <= MAX_MAINTENANCE_BATCHES_PER_CYCLE,
        "maintenance batches per cycle must not exceed {MAX_MAINTENANCE_BATCHES_PER_CYCLE}"
    );
    anyhow::ensure!(
        !settings.maintenance.interval.is_zero(),
        "maintenance interval must be greater than zero"
    );
    let pool = connect(&settings.database, "silicon-hook-worker")
        .await
        .context("failed to connect worker to PostgreSQL")?;
    Ok(PostgresStore::new(pool))
}

async fn work(
    settings: WorkerProcessSettings,
    store: PostgresStore,
    readiness: Readiness,
    mut stop: StopSignal,
) -> anyhow::Result<()> {
    tracing::info!(
        maintenance_batch_size = settings.maintenance.batch_size.get(),
        maintenance_batches_per_cycle = settings.maintenance.batches_per_cycle.get(),
        maintenance_interval_seconds = settings.maintenance.interval.as_secs(),
        "Silicon Hook worker started"
    );

    let (stopping, watch_stopping) = watch::channel(false);
    let mut task = tokio::spawn(maintenance_loop(
        store.clone(),
        settings.maintenance.clone(),
        readiness.clone(),
        watch_stopping,
    ));

    let result = tokio::select! {
        () = stop.wait() => {
            // Not ready from here on. The batch that runs is finished, the next
            // one is not started.
            let deadline = Instant::now() + settings.shutdown.timeout;
            readiness.stop();
            let _receiver_was_alive = stopping.send(true).is_ok();
            match tokio::time::timeout_at(deadline, &mut task).await {
                Ok(result) => result.context("maintenance loop panicked during shutdown"),
                Err(_elapsed) => {
                    task.abort();
                    let _aborted = (&mut task).await;
                    Err(anyhow::anyhow!("worker graceful shutdown deadline elapsed"))
                }
            }
        }
        result = &mut task => match result {
            Ok(()) => Err(anyhow::anyhow!("maintenance loop stopped unexpectedly")),
            Err(error) => Err(anyhow::Error::new(error).context("maintenance loop panicked")),
        },
    };
    store.pool().close().await;
    result?;
    tracing::info!("Silicon Hook worker stopped");
    Ok(())
}

async fn maintenance_loop(
    store: PostgresStore,
    settings: MaintenanceSettings,
    readiness: Readiness,
    mut stopping: watch::Receiver<bool>,
) {
    let mut schedule = interval(settings.interval);
    schedule.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            changed = stopping.changed() => {
                if changed.is_err() || *stopping.borrow() {
                    return;
                }
            }
            _instant = schedule.tick() => {
                if !readiness.is_proven() && let Err(reason) = readiness.check().await {
                    tracing::warn!(%reason, "nothing is cleaned up: not ready");
                    continue;
                }
                maintenance::run_maintenance_cycle(&store, &settings, &stopping).await;
            }
        }
    }
}
