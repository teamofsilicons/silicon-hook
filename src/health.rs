//! What `/healthz` and `/readyz` answer.
//!
//! `/healthz` says that the program runs and asks nobody. `/readyz` says that it
//! can do its work: its database answers, has the schema this build needs, and
//! gave it the right login. It never asks Silicon Accounts or Ting, because a
//! slow neighbour would then stop every copy at once.

use std::{
    collections::BTreeMap,
    fmt, fs,
    net::SocketAddr,
    process::Command,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::{MatchedPath, Request, State},
    http::StatusCode,
    middleware::Next,
    response::IntoResponse,
    routing::get,
};
use serde_json::{Value, json};

use crate::infrastructure::postgres::{PostgresStore, RuntimeDatabaseRole, StoreError};

static STARTED: OnceLock<Instant> = OnceLock::new();
static REQUESTS_TOTAL: AtomicU64 = AtomicU64::new(0);
static REQUESTS_BY_ENDPOINT: OnceLock<Mutex<BTreeMap<String, u64>>> = OnceLock::new();

/// Counts HTTP requests for the operator snapshot, excluding `/health` itself.
pub(crate) async fn count_requests(request: Request, next: Next) -> axum::response::Response {
    STARTED.get_or_init(Instant::now);
    let endpoint = request
        .extensions()
        .get::<MatchedPath>()
        .map(|matched| matched.as_str().to_owned())
        .unwrap_or_else(|| "<unmatched>".to_owned());
    if !matches!(endpoint.as_str(), "/health" | "/healthz" | "/readyz") {
        REQUESTS_TOTAL.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut by_endpoint) = REQUESTS_BY_ENDPOINT
            .get_or_init(|| Mutex::new(BTreeMap::new()))
            .lock()
        {
            *by_endpoint.entry(endpoint).or_default() += 1;
        }
    }
    next.run(request).await
}

/// Returns the process and request counters used by `/health`.
pub(crate) async fn metrics() -> impl IntoResponse {
    Json(snapshot())
}

fn snapshot() -> Value {
    let by_endpoint = REQUESTS_BY_ENDPOINT
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
        .map(|values| values.clone())
        .unwrap_or_default();
    let (memory_used, memory_total) = memory();
    let (storage_used, storage_total) = storage();
    json!({
        "status": "ok", "service": "silicon-hook",
        "uptime_seconds": STARTED.get_or_init(Instant::now).elapsed().as_secs(),
        "memory": {"used_bytes": memory_used, "total_bytes": memory_total},
        "storage": {"used_bytes": storage_used, "total_bytes": storage_total},
        "requests_total": REQUESTS_TOTAL.load(Ordering::Relaxed),
        "requests_by_endpoint": by_endpoint,
        "process": {"pid": std::process::id()}
    })
}

fn memory() -> (Option<u64>, Option<u64>) {
    let used = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("VmRSS:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
                    .map(|kb| kb * 1024)
            })
        });
    let total = fs::read_to_string("/proc/meminfo").ok().and_then(|info| {
        info.lines().find_map(|line| {
            line.strip_prefix("MemTotal:")?
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()
                .map(|kb| kb * 1024)
        })
    });
    (used, total)
}

fn storage() -> (Option<u64>, Option<u64>) {
    let Ok(output) = Command::new("df").args(["-kP", "/"]).output() else {
        return (None, None);
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let Some(line) = stdout.lines().nth(1) else {
        return (None, None);
    };
    let mut fields = line.split_whitespace();
    let total = fields
        .nth(1)
        .and_then(|value| value.parse::<u64>().ok())
        .map(|kb| kb * 1024);
    let used = fields
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .map(|kb| kb * 1024);
    (used, total)
}

#[cfg(test)]
mod metrics_tests {
    #[test]
    fn health_snapshot_has_stable_fields() {
        let value = super::snapshot();
        for key in [
            "status",
            "service",
            "uptime_seconds",
            "memory",
            "storage",
            "requests_total",
            "requests_by_endpoint",
            "process",
        ] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
    }
}

/// How long the short question to the database may take.
const PROBE_TIMEOUT: Duration = Duration::from_secs(1);
/// A copy whose connections are all busy stays ready this long after the last
/// answer: taking it away would only give the other copies more to do.
const BUSY_GRACE: Duration = Duration::from_secs(30);

/// What to do when the database login could skip the row rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoginRule {
    /// Say so in the log and work on (development, and the older programs).
    Warn,
    /// Never become ready (`hook-server` in production).
    Refuse,
}

/// Why a process is not ready.
#[derive(Debug)]
pub enum NotReady {
    /// It is stopping.
    Stopping,
    /// Its database does not answer or is not as this build needs it.
    Database(StoreError),
    /// Its database did not answer in time.
    Slow,
    /// Its database login has rights it must not have.
    Login(String),
}

impl fmt::Display for NotReady {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopping => formatter.write_str("the process is stopping"),
            Self::Database(StoreError::Database(source)) => {
                // The kind of failure helps; its text could quote a value.
                let kind = match source {
                    sqlx::Error::PoolTimedOut => "no connection became free in time",
                    sqlx::Error::Io(_) => "the connection failed",
                    sqlx::Error::Tls(_) => "the encrypted connection failed",
                    sqlx::Error::Database(_) => "the database refused the question",
                    _ => "the question failed",
                };
                write!(formatter, "the database is not available: {kind}")
            }
            Self::Database(error) => error.fmt(formatter),
            Self::Slow => formatter.write_str("the database did not answer in time"),
            Self::Login(reason) => write!(
                formatter,
                "{reason}; use a plain login that owns nothing (deploy/postgres/README.md)"
            ),
        }
    }
}

/// Whether this process can work, shared by the probe and the work itself.
#[derive(Clone)]
pub struct Readiness {
    inner: Arc<Inner>,
}

struct Inner {
    store: PostgresStore,
    role: RuntimeDatabaseRole,
    login: LoginRule,
    stopping: AtomicBool,
    /// When the database last answered, once the full check passed.
    answered: Mutex<Option<Instant>>,
}

impl fmt::Debug for Readiness {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Readiness")
            .field("role", &self.inner.role)
            .field("login", &self.inner.login)
            .finish_non_exhaustive()
    }
}

impl Readiness {
    /// Describes a process that uses `store` with the rights of `role`.
    #[must_use]
    pub fn new(store: PostgresStore, role: RuntimeDatabaseRole, login: LoginRule) -> Self {
        Self {
            inner: Arc::new(Inner {
                store,
                role,
                login,
                stopping: AtomicBool::new(false),
                answered: Mutex::new(None),
            }),
        }
    }

    /// From now on the process is not ready: it is stopping.
    pub fn stop(&self) {
        self.inner.stopping.store(true, Ordering::SeqCst);
    }

    /// Whether the process is stopping.
    #[must_use]
    pub fn is_stopping(&self) -> bool {
        self.inner.stopping.load(Ordering::SeqCst)
    }

    /// Whether the full check passed once.
    #[must_use]
    pub fn is_proven(&self) -> bool {
        self.last_answer().is_some()
    }

    /// Checks everything until it is right once, and after that only whether the
    /// database answers.
    ///
    /// # Errors
    ///
    /// Returns why the process cannot work.
    pub async fn check(&self) -> Result<(), NotReady> {
        if self.is_stopping() {
            return Err(NotReady::Stopping);
        }
        if let Some(answered) = self.last_answer() {
            self.probe(answered).await?;
        } else {
            self.prove().await?;
        }
        if let Ok(mut answer) = self.inner.answered.lock() {
            *answer = Some(Instant::now());
        }
        Ok(())
    }

    async fn prove(&self) -> Result<(), NotReady> {
        let store = &self.inner.store;
        if let Some(reason) = store
            .excess_login_rights()
            .await
            .map_err(NotReady::Database)?
        {
            if self.inner.login == LoginRule::Refuse {
                return Err(NotReady::Login(reason));
            }
            tracing::warn!("{reason}: fine for development, wrong for production");
        }
        store
            .ready_for(self.inner.role)
            .await
            .map_err(NotReady::Database)
    }

    async fn probe(&self, answered: Instant) -> Result<(), NotReady> {
        let pool = self.inner.store.pool();
        let question = sqlx::query("SELECT 1").execute(pool);
        match tokio::time::timeout(PROBE_TIMEOUT, question).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(error)) => Err(NotReady::Database(error.into())),
            Err(_elapsed) => {
                let busy =
                    pool.num_idle() == 0 && pool.size() >= pool.options().get_max_connections();
                if busy && answered.elapsed() < BUSY_GRACE {
                    return Ok(());
                }
                Err(NotReady::Slow)
            }
        }
    }

    fn last_answer(&self) -> Option<Instant> {
        self.inner.answered.lock().ok().and_then(|answer| *answer)
    }
}

/// Serves only the two health addresses, for a process without an API.
///
/// # Errors
///
/// Returns an error when the address cannot be used.
pub(crate) async fn listen(
    address: SocketAddr,
    readiness: Readiness,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    use anyhow::Context as _;

    let listener = tokio::net::TcpListener::bind(address)
        .await
        .with_context(|| format!("failed to bind the health listener at {address}"))?;
    let app = Router::new()
        .route("/health", get(metrics))
        .route("/healthz", get(|| async { Json(json!({"status": "ok"})) }))
        .layer(axum::middleware::from_fn(count_requests))
        .route("/readyz", get(ready))
        .with_state(readiness);
    Ok(tokio::spawn(async move {
        if let Err(error) = axum::serve(listener, app).await {
            tracing::error!(%error, "the health listener stopped");
        }
    }))
}

async fn ready(State(readiness): State<Readiness>) -> (StatusCode, Json<Value>) {
    match readiness.check().await {
        Ok(()) => (StatusCode::OK, Json(json!({"status": "ready"}))),
        Err(reason) => {
            tracing::warn!(%reason, "not ready");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"status": "not ready"})),
            )
        }
    }
}
