//! Cross-platform graceful-shutdown coordination.

#[cfg(unix)]
use tokio::signal::unix::{Signal, SignalKind, signal};

/// The signals that ask a process to stop.
///
/// They count from the moment this value exists. A process that is the first in
/// its container ignores `SIGTERM` until somebody listens for it, so create this
/// before the first connection is opened.
#[derive(Debug)]
pub struct StopSignal {
    #[cfg(unix)]
    interrupt: Signal,
    #[cfg(unix)]
    terminate: Signal,
}

impl StopSignal {
    /// Starts listening for `SIGINT` and `SIGTERM`.
    ///
    /// # Errors
    ///
    /// Returns an error when the operating system refuses the listener.
    pub fn listen() -> std::io::Result<Self> {
        #[cfg(unix)]
        return Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
        });
        #[cfg(not(unix))]
        return Ok(Self {});
    }

    /// Waits until the process is asked to stop.
    pub async fn wait(&mut self) {
        #[cfg(unix)]
        tokio::select! {
            _ = self.interrupt.recv() => {},
            _ = self.terminate.recv() => {},
        }
        #[cfg(not(unix))]
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(?error, "failed to listen for the stop signal");
        }
        tracing::info!("shutdown signal received");
    }
}
