use std::future::Future;
use std::num::NonZeroUsize;
use std::sync::OnceLock;

use tokio::runtime::{Builder, Runtime};
use tokio::task::JoinHandle;

use crate::WholanError;

pub const MIN_WORKER_THREADS: usize = 2;
pub const MAX_WORKER_THREADS: usize = 4;

static SHARED_RUNTIME: OnceLock<Result<Runtime, String>> = OnceLock::new();

/// Clamps requested worker thread count strictly into `[2, 4]`.
#[inline]
pub const fn clamp_worker_threads(available_cores: usize) -> usize {
    if available_cores < MIN_WORKER_THREADS {
        MIN_WORKER_THREADS
    } else if available_cores > MAX_WORKER_THREADS {
        MAX_WORKER_THREADS
    } else {
        available_cores
    }
}

/// Returns the clamped worker thread count selected for this device.
pub fn worker_thread_count() -> usize {
    let available = std::thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(MIN_WORKER_THREADS);
    clamp_worker_threads(available)
}

/// Returns a reference to the shared multi-thread Tokio runtime (2–4 workers).
pub fn shared_runtime() -> Result<&'static Runtime, WholanError> {
    let init = SHARED_RUNTIME.get_or_init(|| {
        let workers = worker_thread_count();
        Builder::new_multi_thread()
            .worker_threads(workers)
            .thread_name("wholan-net")
            .enable_io()
            .enable_time()
            .build()
            .map_err(|err| err.to_string())
    });

    match init {
        Ok(rt) => Ok(rt),
        Err(detail) => Err(WholanError::Runtime {
            detail: detail.clone(),
        }),
    }
}

/// Runs a future to completion on the shared clamped Tokio runtime.
pub fn block_on<F: Future>(future: F) -> Result<F::Output, WholanError> {
    let rt = shared_runtime()?;
    Ok(rt.block_on(future))
}

/// Spawns a background task onto the shared clamped Tokio runtime.
pub fn spawn<F>(future: F) -> Result<JoinHandle<F::Output>, WholanError>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    let rt = shared_runtime()?;
    Ok(rt.spawn(future))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_thread_count_is_clamped_between_two_and_four() {
        assert_eq!(clamp_worker_threads(0), 2);
        assert_eq!(clamp_worker_threads(1), 2);
        assert_eq!(clamp_worker_threads(2), 2);
        assert_eq!(clamp_worker_threads(3), 3);
        assert_eq!(clamp_worker_threads(4), 4);
        assert_eq!(clamp_worker_threads(8), 4);
        assert_eq!(clamp_worker_threads(64), 4);

        let selected = worker_thread_count();
        assert!((MIN_WORKER_THREADS..=MAX_WORKER_THREADS).contains(&selected));
    }

    #[test]
    fn shared_runtime_is_singleton_and_executes_tasks() {
        let rt1 = shared_runtime().expect("shared runtime init");
        let rt2 = shared_runtime().expect("shared runtime reuse");
        assert!(std::ptr::eq(rt1, rt2));

        let thread_name = block_on(async {
            tokio::spawn(async {
                std::thread::current()
                    .name()
                    .unwrap_or_default()
                    .to_string()
            })
            .await
            .expect("spawned task must succeed")
        })
        .expect("block_on must succeed");

        assert_eq!(thread_name, "wholan-net");
    }
}
