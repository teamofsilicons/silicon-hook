//! Background publication of committed Hook events through Ting.

use std::time::Duration;

use time::OffsetDateTime;
use tokio::{sync::watch, time::Instant};

use super::adapter::{DeliveryError, FIRST_PROOF_PAUSE, TingAdapter};
use crate::health::Readiness;
use crate::infrastructure::{
    postgres::{PostgresStore, StoreError, TingOutboxClaim, TingSendFailure},
    ting::TingError,
};

/// Claims queued sends and publishes them. Claims and progress are durable
/// across restarts.
#[derive(Clone, Debug)]
pub struct Publisher {
    store: PostgresStore,
    ting: TingAdapter,
}

impl Publisher {
    /// Composes a sender from trusted service configuration, never caller URLs.
    #[must_use]
    pub const fn new(store: PostgresStore, ting: TingAdapter) -> Self {
        Self { store, ting }
    }

    /// Publishes at most one claim, with no database transaction across network I/O.
    ///
    /// # Errors
    /// Returns storage failures. Uncertain external outcomes stay retryable
    /// with the same persisted bytes and producer key.
    pub async fn publish_one(&self) -> Result<bool, StoreError> {
        let claims = self.store.claim_ting(1, LEASE).await?;
        if claims.is_empty() {
            return Ok(false);
        }
        self.publish(claims).await?;
        Ok(true)
    }

    async fn publish(&self, mut claims: Vec<TingOutboxClaim>) -> Result<(), StoreError> {
        self.store.current_claims(&mut claims).await?;
        if claims.is_empty() {
            return Ok(());
        }
        let bodies = claims
            .iter()
            .map(|c| c.request_body.as_slice())
            .collect::<Vec<_>>();
        let result = tokio::time::timeout(Duration::from_secs(60), self.ting.send_many(&bodies))
            .await
            .unwrap_or(Err(DeliveryError::Ting(TingError::Transport)));
        let mut accepted = Vec::new();
        let mut refused = Vec::new();
        for (index, claim) in claims.iter().enumerate() {
            let (reason, delay) = match &result {
                Ok(entries) => match &entries[index] {
                    Ok(answer) => {
                        accepted.push((claim.id, claim.lease_id, answer.id.clone(), answer.silent));
                        continue;
                    }
                    Err(error) => retry_policy(claim, error),
                },
                Err(DeliveryError::Proof(_)) => {
                    (TingSendFailure::ProofUnavailable, FIRST_PROOF_PAUSE)
                }
                Err(DeliveryError::ProofPaused { retry_in, .. }) => (
                    TingSendFailure::ProofUnavailable,
                    (*retry_in).max(FIRST_PROOF_PAUSE),
                ),
                Err(DeliveryError::Ting(error)) => retry_policy(claim, error),
            };
            refused.push((claim, reason, delay));
        }
        // Acceptances first: a failed write for a refused entry must not make
        // the accepted ones go out again.
        self.store.confirm_sends(&accepted).await?;
        for (claim, reason, delay) in refused {
            self.retry(claim, reason, delay).await?;
        }
        Ok(())
    }

    async fn retry(
        &self,
        claim: &TingOutboxClaim,
        failure: TingSendFailure,
        delay: Duration,
    ) -> Result<(), StoreError> {
        let delay =
            time::Duration::seconds(i64::try_from(delay.as_secs().min(3_600)).unwrap_or(3_600));
        self.store
            .retry_ting(claim, failure, OffsetDateTime::now_utc() + delay)
            .await?;
        Ok(())
    }
}

fn retry_policy(claim: &TingOutboxClaim, error: &TingError) -> (TingSendFailure, Duration) {
    let delay = error
        .retry_after()
        .unwrap_or_else(|| retry_delay(claim.attempts, error.retryable()));
    (failure(error), delay.max(Duration::from_secs(1)))
}

fn retry_delay(attempts: i64, transient: bool) -> Duration {
    let exponent = u32::try_from(attempts.saturating_sub(1).clamp(0, 8)).unwrap_or(8);
    if !transient {
        // Only someone acting (an opt-in, a consent) changes the answer: slow to hourly.
        return Duration::from_secs((300_u64 << exponent).min(3_600));
    }
    Duration::from_secs((2_u64 << exponent).min(300))
}

fn failure(error: &TingError) -> TingSendFailure {
    match error {
        TingError::Transport => TingSendFailure::TransportUnavailable,
        TingError::InvalidResponse | TingError::ResponseTooLarge => {
            TingSendFailure::InvalidResponse
        }
        TingError::Rejected { status: 429, .. } => TingSendFailure::RateLimited,
        TingError::Rejected {
            status: 500..=599, ..
        } => TingSendFailure::TingUnavailable,
        TingError::Rejected {
            code: "recipient_not_registered",
            ..
        } => TingSendFailure::RecipientNotRegistered,
        TingError::Rejected {
            code: "required_delivery_not_enabled",
            ..
        } => TingSendFailure::RequiredDeliveryNotEnabled,
        TingError::Rejected {
            code: "idempotency_conflict",
            ..
        } => TingSendFailure::IdempotencyConflict,
        TingError::Rejected {
            code: "permission_denied",
            ..
        } => TingSendFailure::ConsentRequired,
        TingError::Rejected {
            status: 401 | 403, ..
        } => TingSendFailure::TingUnauthorized,
        TingError::Rejected { status: 404, .. } => TingSendFailure::TypeNotRegistered,
        _ => TingSendFailure::RequestRejected,
    }
}

/// Runs the queue until `stop` holds a moment. From then on it no longer waits
/// for the next interval, sends what is queued, and starts no send after that
/// moment. A send that has started is always finished: cutting it off between
/// Ting's answer and the record of it would send the event a second time.
///
/// Nothing is sent before `readiness` has proven the database once.
pub async fn run(
    publisher: Publisher,
    interval: Duration,
    readiness: Readiness,
    mut stop: watch::Receiver<Option<Instant>>,
) {
    // A scan waiting on PostgreSQL must not stop an in-flight request from
    // reading Ting's answer and recording it before its timeout.
    let mut sends = tokio::task::JoinSet::new();
    let mut wake = Instant::now();
    let mut draining = false;
    loop {
        if draining && stop.borrow().is_none_or(|end| Instant::now() >= end) {
            break;
        }
        tokio::select! {
            biased;
            () = stopped(&mut stop), if !draining => {
                draining = true;
                wake = Instant::now();
                continue;
            }
            Some(result) = sends.join_next(), if !sends.is_empty() => finished(result),
            () = publisher.store.publications.notified(), if sends.len() < 4 => (),
            () = tokio::time::sleep_until(wake), if sends.len() < 4 => (),
        }
        if !readiness.is_proven() && (draining || readiness.check().await.is_err()) {
            if draining {
                break;
            }
            wake = Instant::now() + interval;
            continue;
        }
        match publisher.store.claim_ting(100, LEASE).await {
            Ok(claims) if !claims.is_empty() => {
                let sender = publisher.clone();
                sends.spawn(async move { sender.publish(claims).await });
                wake = Instant::now();
            }
            Ok(_) if draining && sends.is_empty() => break,
            Ok(_) => {
                let retry = publisher
                    .store
                    .next_retry()
                    .await
                    .unwrap_or_default()
                    .map(|at| {
                        Duration::try_from(at - OffsetDateTime::now_utc()).unwrap_or_default()
                    });
                wake = Instant::now() + retry.unwrap_or(interval).min(interval);
            }
            Err(error) => {
                log_error(Err(error));
                if draining {
                    break;
                }
                wake = Instant::now() + interval;
            }
        }
    }
    while let Some(result) = sends.join_next().await {
        finished(result);
    }
}

const LEASE: Duration = Duration::from_secs(90);

fn finished(result: Result<Result<(), StoreError>, tokio::task::JoinError>) {
    if let Ok(outcome) = result {
        log_error(outcome);
    } else {
        tracing::warn!("Ting publication interrupted; its lease will expire");
    }
}

fn log_error(result: Result<(), StoreError>) {
    if let Err(error) = result {
        tracing::warn!(
            error_code = error.diagnostic_code(),
            "Ting publication storage unavailable"
        );
    }
}

async fn stopped(stop: &mut watch::Receiver<Option<Instant>>) {
    while stop.borrow_and_update().is_none() {
        if stop.changed().await.is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{TingSendFailure, failure, retry_delay};
    use crate::infrastructure::ting::TingError;

    #[test]
    fn failures_map_to_bounded_diagnostics_and_backoff() {
        assert_eq!(
            failure(&TingError::Rejected {
                status: 409,
                code: "idempotency_conflict",
                retryable: false,
                retry_after: None
            }),
            TingSendFailure::IdempotencyConflict
        );
        assert_eq!(
            failure(&TingError::Transport),
            TingSendFailure::TransportUnavailable
        );
        assert_eq!(retry_delay(1, true).as_secs(), 2);
        assert_eq!(retry_delay(20, true).as_secs(), 300);
        assert_eq!(retry_delay(1, false).as_secs(), 300);
        assert_eq!(retry_delay(3, false).as_secs(), 1_200);
        assert_eq!(retry_delay(113, false).as_secs(), 3_600);
    }
}
