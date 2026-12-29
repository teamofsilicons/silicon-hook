//! Request-local correlation data shared across transport-independent errors.

use std::future::Future;

tokio::task_local! {
    static REQUEST_ID: String;
    static PROVIDER: bool;
}

/// Runs a request future with its validated correlation identifier.
pub async fn scope<T>(request_id: String, provider: bool, future: impl Future<Output = T>) -> T {
    REQUEST_ID
        .scope(request_id, PROVIDER.scope(provider, future))
        .await
}

pub(crate) fn provider() -> bool {
    PROVIDER.try_with(|provider| *provider).unwrap_or(false)
}

/// Returns the current correlation identifier when called inside a request.
#[must_use]
pub fn current_request_id() -> Option<String> {
    REQUEST_ID.try_with(Clone::clone).ok()
}
