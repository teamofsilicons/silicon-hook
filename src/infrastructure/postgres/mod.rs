//! PostgreSQL persistence and durable coordination.
//!
//! Every cross-table invariant is committed in one transaction. Queries use
//! runtime-checked `SQLx` APIs so builds never require a live database or an
//! offline query cache.

mod access;
mod accounts;
mod accounts_events;
mod error;
mod events;
mod grants;
mod hooks;
mod idempotency;
pub mod identity_links;
mod lookup_budget;
mod maintenance;
mod models;
mod readiness;
mod safety;
mod schema_contract;
mod ting;
mod types;
pub use accounts::{AccountRecord, AccountView, AllowRecord, GrantRecord};
pub use accounts_events::{AccountsChange, AccountsEvent, EventOutcome};
pub(crate) use ting::enqueue_ting;
pub use ting::{TingOutboxClaim, TingOutboxStatus, TingSendFailure};

use std::str::FromStr as _;

use secrecy::ExposeSecret as _;
use sqlx::{
    ConnectOptions as _, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};

use crate::config::DatabaseSettings;
use crate::domain::ActorKind;

pub use error::{Result, StoreError};
pub use grants::{MigrationOutcome, migrate_and_grant};
pub use readiness::RuntimeDatabaseRole;
pub use types::{
    AcceptEvent, AuditAction, AuditContext, BatchHookActivation, CreateHook, CreateHookOutcome,
    EndpointResolution, EventDelivery, HistoryPage, HistoryPageRequest, HookMutation,
    IdempotencyScope, MaintenanceResult, PersistedResponse, RecordBlockedRequest, RestoreHook,
    RestoreHookOutcome, RotateEndpoint, RotateEndpointOutcome, RotateSecret, RotateSecretOutcome,
    UpdateHook,
};
pub(crate) use types::{MaintenanceBatch, MaintenanceTask};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Value of the legacy organization column on rows written since Silicon
/// Accounts (the column is no longer read; see migration 0019).
pub(crate) const ACCOUNTS_ERA_ORG: &str = "accounts";

/// Maximum interval in which an encrypted one-time secret may be replayed.
pub const SECRET_REPLAY_WINDOW: time::Duration = time::Duration::minutes(10);
/// Maximum size of one history page as JSON.
///
/// A single record is always returned even if it exceeds this budget. The
/// ingress limit keeps that exceptional case bounded, while the continuation
/// cursor prevents a caller-selected item limit from multiplying memory use.
pub const HISTORY_PAGE_BYTE_BUDGET: usize = 4 * 1024 * 1024;
/// Largest number of history records one request may ask for.
pub const MAX_HISTORY_LIMIT: u32 = 10_000;

/// A cheap, cloneable handle to the PostgreSQL persistence adapter.
#[derive(Clone, Debug)]
pub struct PostgresStore {
    pool: PgPool,
    pub(crate) publications: std::sync::Arc<tokio::sync::Notify>,
}

impl PostgresStore {
    /// Wraps an existing pool.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            publications: std::sync::Arc::default(),
        }
    }

    /// Returns the underlying pool for composition-level health checks.
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }
}

/// Opens a bounded PostgreSQL connection pool.
///
/// Each acquired connection uses UTC and a server-side statement timeout. The
/// application name makes individual Silicon Hook processes identifiable in
/// PostgreSQL activity and logs.
///
/// # Errors
///
/// Returns an error for an invalid URL, a failed connection, or an invalid
/// session setting.
pub async fn connect(
    settings: &DatabaseSettings,
    application_name: &str,
) -> anyhow::Result<PgPool> {
    let options = connect_options(settings, application_name)?;
    let statement_timeout_ms = settings.statement_timeout.as_millis().to_string();

    let pool = PgPoolOptions::new()
        .min_connections(settings.min_connections)
        .max_connections(settings.max_connections.get())
        .acquire_timeout(settings.acquire_timeout)
        .after_connect(move |connection, _metadata| {
            let statement_timeout_ms = statement_timeout_ms.clone();
            Box::pin(async move {
                sqlx::query("SET TIME ZONE 'UTC'")
                    .execute(&mut *connection)
                    .await?;
                sqlx::query("SELECT set_config('statement_timeout', $1, false)")
                    .bind(statement_timeout_ms)
                    .execute(&mut *connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(options)
        .await?;

    Ok(pool)
}

/// Builds connection options for a dedicated (non-pooled) connection.
///
/// # Errors
///
/// Returns an error for an invalid URL.
pub fn connect_options(
    settings: &DatabaseSettings,
    application_name: &str,
) -> anyhow::Result<PgConnectOptions> {
    Ok(PgConnectOptions::from_str(settings.url.expose_secret())?
        .application_name(application_name)
        .options([
            ("timezone", "UTC".to_owned()),
            (
                "statement_timeout",
                settings.statement_timeout.as_millis().to_string(),
            ),
            // When a copy vanishes with its server, PostgreSQL notices after a
            // minute and frees what that copy had locked.
            ("tcp_keepalives_idle", "30".to_owned()),
            ("tcp_keepalives_interval", "10".to_owned()),
            ("tcp_keepalives_count", "3".to_owned()),
        ])
        .disable_statement_logging())
}

/// Applies all embedded migrations under an advisory lock managed by `SQLx`.
///
/// # Errors
///
/// Returns an error when migration metadata cannot be read or a migration
/// statement fails.
pub async fn migrate(pool: &PgPool) -> Result<()> {
    MIGRATOR.run(pool).await.map_err(StoreError::from)
}

const fn actor_kind_as_str(kind: ActorKind) -> &'static str {
    match kind {
        ActorKind::Carbon => "carbon",
        ActorKind::Silicon => "silicon",
    }
}

fn parse_actor_kind(value: &str) -> Result<ActorKind> {
    match value {
        "carbon" => Ok(ActorKind::Carbon),
        "silicon" => Ok(ActorKind::Silicon),
        _ => Err(StoreError::corrupt("actor", "unknown actor kind")),
    }
}
