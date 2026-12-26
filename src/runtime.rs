//! The threads one Hook process works with.

/// Threads for the few calls that block, such as looking up a host name.
const BLOCKING_THREADS: usize = 4;

/// Builds the runtime with a fixed number of threads. A container sees every
/// processor of its host, so the usual default would start far too many.
///
/// # Errors
///
/// Returns an error when the operating system refuses the threads.
pub fn build(threads: usize) -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads.max(1))
        .max_blocking_threads(BLOCKING_THREADS)
        .thread_name("hook")
        .enable_all()
        .build()
}
