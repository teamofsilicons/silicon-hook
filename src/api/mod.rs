//! HTTP API composition root: management, ingress, history, and realtime.

mod accounts;
mod auth;
mod contracts;
mod delivery;
mod dto;
mod extractors;
mod handlers;
mod middleware;
mod pages;
mod places;
mod routes;
mod scope;
mod state;
mod subscriptions;
mod version;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Context as _;
use secrecy::ExposeSecret as _;
use tokio::{sync::watch, time::Instant};

use self::state::ApiState;
use crate::{
    application::{HookApplication, SystemClock},
    config::{ApiSettings, CryptoSettings},
    delivery::adapter::TingAdapter,
    domain::EncryptionKeyId,
    health::{LoginRule, Readiness},
    infrastructure::{
        accounts::AccountsGateway,
        crypto::{CursorCodec, SecretCipher, SecretKey, SecretKeyring},
        postgres::{PostgresStore, RuntimeDatabaseRole, connect},
        ting::TingClient,
    },
    shutdown::StopSignal,
};

pub use dto::{CapturedRequestResponse, EventResponse};
pub use version::{API_VERSION_HEADER, SUPPORTED_API_VERSIONS, SUPPORTED_API_VERSIONS_HEADER};

use crate::config::{ServerSettings, TrustedProxies};

/// Everything the HTTP router needs, so embedders and end-to-end tests can
/// build it without a running process.
#[derive(Clone, Debug)]
pub struct ApiDependencies {
    /// Application services over PostgreSQL, Silicon Accounts and (optionally) Ting.
    pub application: HookApplication,
    /// Trusted reverse-proxy hops for client address resolution.
    pub trusted_proxies: TrustedProxies,
    /// What `/readyz` answers.
    pub readiness: Readiness,
}

/// Builds the complete HTTP router.
pub fn router(dependencies: ApiDependencies, server: &ServerSettings) -> axum::Router {
    routes::router(
        ApiState {
            application: dependencies.application,
            trusted_proxies: dependencies.trusted_proxies,
            readiness: dependencies.readiness,
            pages: Arc::default(),
        },
        server,
    )
}

/// Connects dependencies and serves HTTP until graceful shutdown.
///
/// Stopping has one deadline for everything (`HOOK_SHUTDOWN_TIMEOUT_SECONDS`),
/// counted from the signal, and this order:
///
/// 1. `/readyz` says 503 at once, while requests are still accepted for
///    `HOOK_SHUTDOWN_DRAIN_SECONDS`, so the load balancer turns away first.
/// 2. No new connections; running requests finish.
/// 3. Ting publication stops last, so an event accepted in the last seconds is
///    still sent by this copy. What is left waits in PostgreSQL for another one.
///
/// # Errors
///
/// Returns an error when a required dependency or listener cannot start, or when
/// running requests had to be cut off at the deadline.
pub async fn serve(settings: ApiSettings, login: LoginRule) -> anyhow::Result<()> {
    let mut stop = StopSignal::listen().context("failed to listen for the stop signal")?;
    for warning in &settings.obsolete_variables {
        tracing::warn!("{warning}");
    }
    let pool = connect(&settings.database, "silicon-hook-api")
        .await
        .context("failed to connect API database pool")?;
    let store = PostgresStore::new(pool.clone());
    let readiness = Readiness::new(store.clone(), RuntimeDatabaseRole::Api, login);
    let dependencies = build_dependencies(&settings, store.clone(), readiness.clone())?;
    let publisher = dependencies
        .application
        .delivery()
        .cloned()
        .map(|ting| crate::delivery::publisher::Publisher::new(store, ting));
    log_what_is_off(&dependencies.application);
    let accounts = dependencies.application.accounts().clone();
    let webhook_url = settings
        .server
        .public_base_url
        .join("webhook")
        .map_or_else(|_| String::new(), String::from);
    tokio::spawn(async move { check_webhook_settings(&accounts, &webhook_url).await });
    let app = router(dependencies, &settings.server);
    let listener = tokio::net::TcpListener::bind(settings.server.bind_addr)
        .await
        .with_context(|| {
            format!(
                "failed to bind HTTP listener at {}",
                settings.server.bind_addr
            )
        })?;
    let local_addr = listener
        .local_addr()
        .context("failed to read HTTP listener address")?;
    tracing::info!(%local_addr, "Silicon Hook API listening");

    let (close_listener, listener_closing) = watch::channel(false);
    let (stop_publisher, publisher_stopping) = watch::channel(None);
    let publisher_task = publisher.map(|publisher| {
        tokio::spawn(crate::delivery::publisher::run(
            publisher,
            settings.ting.poll_interval,
            readiness.clone(),
            publisher_stopping,
        ))
    });
    let mut server_task = spawn_server(listener, app, listener_closing);

    let (result, deadline) = tokio::select! {
        result = &mut server_task => (
            flatten_server_result(result, "HTTP server failed"),
            Instant::now() + settings.shutdown.timeout,
        ),
        () = stop.wait() => {
            let deadline = Instant::now() + settings.shutdown.timeout;
            readiness.stop();
            let result = close_server(
                &mut server_task,
                &close_listener,
                settings.shutdown.drain,
                deadline,
            )
            .await;
            (result, deadline)
        }
    };
    readiness.stop();

    // A send takes at most this long, so one that starts before then also ends
    // before the deadline.
    let last_start = deadline
        .checked_sub(
            settings.accounts.request_timeout + settings.ting.request_timeout + SEND_MARGIN,
        )
        .unwrap_or_else(Instant::now);
    let _receiver_was_alive = stop_publisher.send(Some(last_start)).is_ok();
    if let Some(mut task) = publisher_task
        && tokio::time::timeout_at(deadline, &mut task).await.is_err()
    {
        task.abort();
        let _aborted = task.await;
        tracing::warn!(
            "a send to Ting was cut off at the deadline; another copy sends it again with the same key"
        );
    }
    let closed =
        tokio::time::timeout_at(deadline.max(Instant::now() + POOL_CLOSE_TIME), pool.close()).await;
    tracing::info!(
        connections_closed = closed.is_ok(),
        "Silicon Hook API stopped"
    );
    result
}

/// Says what does not work because its setting is missing.
fn log_what_is_off(application: &HookApplication) {
    if application.delivery().is_some() {
        tracing::info!("delivery through Ting is enabled");
    } else {
        tracing::warn!(
            "SILICON_TING_BACKEND_URL is not set: delivery through Ting is disabled. Hook still receives, verifies and stores every event, and queues nothing for Ting."
        );
    }
    if !application.accounts().webhook_configured() {
        tracing::warn!(
            "HOOK_ACCOUNTS_WEBHOOK_SECRET is not set: Silicon Accounts webhook deliveries will be refused"
        );
    }
}

/// What a send needs besides its proof from Accounts and the call to Ting: two
/// short writes.
const SEND_MARGIN: Duration = Duration::from_secs(2);
/// Closing idle connections takes a moment, also when the deadline has passed.
const POOL_CLOSE_TIME: Duration = Duration::from_millis(500);

/// Accepts requests until `drain` is over, then finishes the running ones.
async fn close_server(
    server: &mut tokio::task::JoinHandle<std::io::Result<()>>,
    close_listener: &watch::Sender<bool>,
    drain: Duration,
    deadline: Instant,
) -> anyhow::Result<()> {
    tokio::select! {
        result = &mut *server => return flatten_server_result(result, "HTTP server failed"),
        () = tokio::time::sleep(drain) => {}
    }
    let _receiver_was_alive = close_listener.send(true).is_ok();
    if let Ok(result) = tokio::time::timeout_at(deadline, &mut *server).await {
        return flatten_server_result(result, "HTTP server failed during graceful shutdown");
    }
    server.abort();
    let _aborted = server.await;
    Err(anyhow::anyhow!(
        "requests were still running at the shutdown deadline and were cut off"
    ))
}

/// Says once, at startup, whether Silicon Accounts delivers every account
/// event Hook acts on to this Hook. Never blocks startup.
async fn check_webhook_settings(accounts: &AccountsGateway, webhook_url: &str) {
    match accounts.webhook_settings().await {
        Ok(settings) => {
            let found = crate::infrastructure::webhook_settings::findings(&settings, webhook_url);
            if found.is_empty() {
                tracing::info!(
                    url = webhook_url,
                    "Silicon Accounts delivers every account event Hook acts on to this Hook"
                );
            }
            for finding in found {
                tracing::warn!("{finding}");
            }
        }
        Err(error) => tracing::warn!(
            %error,
            "could not read Hook's webhook settings at Silicon Accounts; check that account events reach {webhook_url}"
        ),
    }
}

fn spawn_server(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<std::io::Result<()>> {
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            while !*shutdown.borrow_and_update() {
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
    })
}

fn flatten_server_result(
    result: Result<std::io::Result<()>, tokio::task::JoinError>,
    context: &'static str,
) -> anyhow::Result<()> {
    match result {
        Ok(result) => result.context(context),
        Err(error) => Err(anyhow::Error::new(error).context(context)),
    }
}

fn build_dependencies(
    settings: &ApiSettings,
    store: PostgresStore,
    readiness: Readiness,
) -> anyhow::Result<ApiDependencies> {
    let cipher = Arc::new(build_secret_cipher(&settings.crypto)?);
    let accounts = AccountsGateway::new(&settings.accounts)
        .map_err(|error| anyhow::anyhow!("failed to configure Silicon Accounts: {error}"))?;
    let mut application = HookApplication::new(
        store,
        cipher,
        Arc::new(CursorCodec::new(SecretKey::from_base64url(
            settings.crypto.cursor_signing_key.expose_secret(),
        )?)),
        Arc::new(SystemClock),
        settings.server.public_base_url.clone(),
        accounts.clone(),
    );
    if let Some(origin) = &settings.ting.base_url {
        let client = TingClient::new(origin.as_str(), settings.ting.request_timeout)
            .map_err(|error| anyhow::anyhow!("failed to configure Ting delivery: {error}"))?;
        application = application.with_delivery(TingAdapter::new(
            client,
            accounts,
            settings.ting.app_id.clone(),
        ));
    }
    Ok(ApiDependencies {
        application,
        trusted_proxies: settings.server.trusted_proxies.clone(),
        readiness,
    })
}

fn build_secret_cipher(settings: &CryptoSettings) -> anyhow::Result<SecretCipher> {
    let current_key_id =
        EncryptionKeyId::new(settings.current_encryption_version.get().to_string())?;
    let entries = settings
        .encryption_keys
        .iter()
        .map(|(version, encoded)| {
            Ok((
                EncryptionKeyId::new(version.get().to_string())?,
                SecretKey::from_base64url(encoded.expose_secret())?,
            ))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let keyring = SecretKeyring::new(current_key_id, entries)?;
    Ok(SecretCipher::new(keyring))
}
