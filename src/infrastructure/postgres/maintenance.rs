//! Bounded, fair retention and permanent-purge operations.

use sqlx::{PgConnection, PgExecutor, Postgres, pool::PoolConnection};

use super::{
    MaintenanceBatch, MaintenanceTask, PostgresStore, StoreError, types::MaintenanceResult,
};

/// Inactive temporary blocks are forgotten after this many days without a
/// new strike, so a provider that fixed its configuration starts clean.
const STALE_IP_BLOCK_DAYS: i64 = 30;

impl PostgresStore {
    /// Runs one independently committed batch for every maintenance class.
    ///
    /// The tasks do not share a transaction. All are started before any error
    /// is returned, so a failing or contended retention class cannot roll back
    /// successful work from another class.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid batch size or when any PostgreSQL task
    /// fails. Successful sibling tasks remain committed.
    pub async fn run_maintenance_pass(
        &self,
        batch_size: u32,
    ) -> Result<MaintenanceResult, StoreError> {
        let (events, blocked, hooks, idempotency, ip_blocks, accounts_events) = tokio::join!(
            Box::pin(self.run_maintenance_task(MaintenanceTask::ExpiredEvents, batch_size)),
            Box::pin(
                self.run_maintenance_task(MaintenanceTask::ExpiredBlockedRequests, batch_size)
            ),
            Box::pin(self.run_maintenance_task(MaintenanceTask::ExpiredHooks, batch_size)),
            Box::pin(self.run_maintenance_task(MaintenanceTask::ExpiredIdempotency, batch_size)),
            Box::pin(self.run_maintenance_task(MaintenanceTask::StaleIpBlocks, batch_size)),
            Box::pin(self.run_maintenance_task(MaintenanceTask::ExpiredAccountsEvents, batch_size)),
        );

        Ok(MaintenanceResult {
            events_purged: events?.rows_affected,
            blocked_requests_purged: blocked?.rows_affected,
            hooks_purged: hooks?.rows_affected,
            idempotency_rows_purged: idempotency?.rows_affected,
            ip_blocks_purged: ip_blocks?.rows_affected,
            accounts_events_purged: accounts_events?.rows_affected,
        })
    }

    /// Runs one short transaction for one maintenance class.
    ///
    /// # Errors
    ///
    /// Returns an error for a batch size outside `1..=10_000` or a PostgreSQL
    /// failure.
    pub(crate) async fn run_maintenance_task(
        &self,
        task: MaintenanceTask,
        batch_size: u32,
    ) -> Result<MaintenanceBatch, StoreError> {
        purge(&self.pool, task, batch_size).await
    }

    /// Takes the turn to clean up, or returns `None` while another worker has it.
    ///
    /// # Errors
    ///
    /// Returns a PostgreSQL failure.
    pub(crate) async fn take_retention_turn(&self) -> Result<Option<RetentionTurn>, StoreError> {
        let mut turn = RetentionTurn {
            connection: self.pool.acquire().await?,
            given_back: false,
        };
        let taken: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(RETENTION_LOCK)
            .fetch_one(&mut *turn.connection)
            .await?;
        if taken {
            return Ok(Some(turn));
        }
        turn.given_back = true;
        Ok(None)
    }
}

/// Names the turn to clean up among PostgreSQL's advisory locks.
const RETENTION_LOCK: i64 = 5_210_201_711_171_122;

/// The turn to clean up, held by one worker for one cycle.
///
/// The lock and all work use the same connection. When a worker dies, PostgreSQL
/// ends that connection and frees the lock with it, so a dead worker cannot keep
/// the turn, and a worker that lost the lock cannot go on cleaning.
pub(crate) struct RetentionTurn {
    connection: PoolConnection<Postgres>,
    given_back: bool,
}

impl RetentionTurn {
    /// The connection that holds the lock.
    pub(crate) fn connection(&mut self) -> &mut PgConnection {
        &mut self.connection
    }

    /// Runs one short transaction for one maintenance class.
    pub(crate) async fn run(
        &mut self,
        task: MaintenanceTask,
        batch_size: u32,
    ) -> Result<MaintenanceBatch, StoreError> {
        purge(&mut *self.connection, task, batch_size).await
    }

    /// Lets another worker take the next turn.
    pub(crate) async fn give_back(mut self) -> Result<(), StoreError> {
        let freed: bool = sqlx::query_scalar("SELECT pg_advisory_unlock($1)")
            .bind(RETENTION_LOCK)
            .fetch_one(&mut *self.connection)
            .await?;
        self.given_back = freed;
        Ok(())
    }
}

impl Drop for RetentionTurn {
    fn drop(&mut self) {
        // The lock belongs to the connection: one that may still hold it must
        // not return to the pool.
        if !self.given_back {
            self.connection.close_on_drop();
        }
    }
}

async fn purge<'e>(
    executor: impl PgExecutor<'e>,
    task: MaintenanceTask,
    batch_size: u32,
) -> Result<MaintenanceBatch, StoreError> {
    if batch_size == 0 || batch_size > 10_000 {
        return Err(StoreError::InvalidArgument {
            field: "batch_size",
            reason: "must be between 1 and 10000",
        });
    }
    let batch_size = i64::from(batch_size);
    let sql = match task {
        MaintenanceTask::ExpiredEvents => PURGE_EXPIRED_EVENTS_SQL,
        MaintenanceTask::ExpiredBlockedRequests => PURGE_EXPIRED_BLOCKED_SQL,
        MaintenanceTask::ExpiredHooks => PURGE_EXPIRED_HOOKS_SQL,
        MaintenanceTask::ExpiredIdempotency => PURGE_EXPIRED_IDEMPOTENCY_SQL,
        MaintenanceTask::StaleIpBlocks => PURGE_STALE_IP_BLOCKS_SQL,
        MaintenanceTask::ExpiredAccountsEvents => PURGE_ACCOUNTS_EVENTS_SQL,
    };
    let result = sqlx::query(sql)
        .bind(batch_size)
        .bind(STALE_IP_BLOCK_DAYS)
        .execute(executor)
        .await?;
    let rows_affected = result.rows_affected();
    Ok(MaintenanceBatch {
        rows_affected,
        more_work: rows_affected == batch_size.cast_unsigned(),
    })
}

// The victim CTEs deliberately carry no row-locking clause. PostgreSQL
// requires the UPDATE privilege for FOR UPDATE / FOR SHARE, and the worker
// role holds only SELECT and DELETE by design (deploy/postgres/README.md).
// Deleting a row another worker already removed affects zero rows, so
// concurrent workers stay correct; they merely share the same batch.
const PURGE_EXPIRED_EVENTS_SQL: &str = "
    WITH maintenance_clock AS MATERIALIZED (SELECT clock_timestamp() AS now),
    victims AS (
        SELECT id FROM hook.events, maintenance_clock
        WHERE expires_at <= maintenance_clock.now
        ORDER BY expires_at, id
        LIMIT $1
    )
    DELETE FROM hook.events AS event USING victims
    WHERE event.id = victims.id AND $2::bigint IS NOT NULL
";

const PURGE_EXPIRED_BLOCKED_SQL: &str = "
    WITH maintenance_clock AS MATERIALIZED (SELECT clock_timestamp() AS now),
    victims AS (
        SELECT id FROM hook.blocked_requests, maintenance_clock
        WHERE expires_at <= maintenance_clock.now
        ORDER BY expires_at, id
        LIMIT $1
    )
    DELETE FROM hook.blocked_requests AS blocked USING victims
    WHERE blocked.id = victims.id AND $2::bigint IS NOT NULL
";

const PURGE_EXPIRED_HOOKS_SQL: &str = "
    WITH maintenance_clock AS MATERIALIZED (SELECT clock_timestamp() AS now),
    victims AS (
        SELECT id FROM hook.hooks, maintenance_clock
        WHERE deleted_at < maintenance_clock.now - INTERVAL '45 days'
        ORDER BY deleted_at, id
        LIMIT $1
    )
    DELETE FROM hook.hooks AS hook USING victims
    WHERE hook.id = victims.id AND $2::bigint IS NOT NULL
";

const PURGE_EXPIRED_IDEMPOTENCY_SQL: &str = "
    WITH maintenance_clock AS MATERIALIZED (SELECT clock_timestamp() AS now),
    victims AS (
        SELECT tableoid, ctid FROM hook_private.management_idempotency, maintenance_clock
        WHERE expires_at <= maintenance_clock.now
        ORDER BY expires_at
        LIMIT $1
    )
    DELETE FROM hook_private.management_idempotency AS record USING victims
    WHERE record.tableoid = victims.tableoid AND record.ctid = victims.ctid
      AND $2::bigint IS NOT NULL
";

const PURGE_STALE_IP_BLOCKS_SQL: &str = "
    WITH maintenance_clock AS MATERIALIZED (SELECT clock_timestamp() AS now),
    victims AS (
        SELECT hook_id, remote_ip FROM hook_private.ip_blocks, maintenance_clock
        WHERE (blocked_until IS NULL OR blocked_until <= maintenance_clock.now)
          AND updated_at < maintenance_clock.now - ($2 * INTERVAL '1 day')
        ORDER BY updated_at
        LIMIT $1
    )
    DELETE FROM hook_private.ip_blocks AS block USING victims
    WHERE block.hook_id = victims.hook_id AND block.remote_ip = victims.remote_ip
";

// Accounts retries a delivery for 72 hours and replays keep its event id; a
// month is ample for deduplication, and every handler is idempotent anyway.
const PURGE_ACCOUNTS_EVENTS_SQL: &str = "
    WITH maintenance_clock AS MATERIALIZED (SELECT clock_timestamp() AS now),
    victims AS (
        SELECT event_id FROM hook_private.accounts_events, maintenance_clock
        WHERE received_at < maintenance_clock.now - INTERVAL '30 days'
        ORDER BY received_at
        LIMIT $1
    )
    DELETE FROM hook_private.accounts_events AS record USING victims
    WHERE record.event_id = victims.event_id AND $2::bigint IS NOT NULL
";

#[cfg(test)]
mod tests {
    use anyhow::{Context as _, Result};

    use super::{MaintenanceTask, PostgresStore, RETENTION_LOCK};
    use crate::test_postgres::TestDatabase;

    async fn wait_until_free(store: &PostgresStore) -> Result<()> {
        for _attempt in 0..100 {
            if let Some(turn) = store.take_retention_turn().await? {
                turn.give_back().await?;
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        anyhow::bail!("the retention turn stayed taken")
    }

    #[tokio::test]
    async fn one_worker_cleans_up_at_a_time_and_a_dead_one_frees_the_turn() -> Result<()> {
        let Some(database) = TestDatabase::create().await? else {
            return Ok(());
        };
        let first = PostgresStore::new(database.connect(2).await?);
        let second = PostgresStore::new(database.connect(2).await?);
        crate::infrastructure::postgres::migrate(first.pool()).await?;

        let mut turn = first.take_retention_turn().await?.context("a free turn")?;
        assert!(second.take_retention_turn().await?.is_none());
        assert!(first.take_retention_turn().await?.is_none());
        for task in MaintenanceTask::ALL {
            assert_eq!(turn.run(task, 10).await?.rows_affected, 0);
        }
        turn.give_back().await?;
        let turn = second
            .take_retention_turn()
            .await?
            .context("given back, so free")?;

        // Cut off in the middle: the connection is closed and not used again.
        drop(turn);
        wait_until_free(&first).await?;

        // The worker is gone: PostgreSQL ends its connection.
        let mut dead = first.take_retention_turn().await?.context("a free turn")?;
        let ended: bool = sqlx::query_scalar(
            "SELECT pg_terminate_backend(pid) FROM pg_locks
             WHERE locktype = 'advisory' AND ((classid::bigint << 32) | objid::bigint) = $1",
        )
        .bind(RETENTION_LOCK)
        .fetch_one(second.pool())
        .await?;
        assert!(ended);
        wait_until_free(&second).await?;
        assert!(
            dead.run(MaintenanceTask::ExpiredEvents, 10).await.is_err(),
            "without the turn it cannot go on"
        );
        Ok(())
    }
}
