// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/threads/debounce.rs`; its test's wait bound one
//! of the Shell's named test bounds, its abandonment test without a pause; and
//! its names, errors, documentation and tests by atomos's rules.
//!
//! Support for debounced background execution of functions.

use std::fmt;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::ThreadPool;
use crate::fd_monitor::FdEventSignaller;
use crate::fd_readable_set;

/// A debounced function to execute.
type WorkItem = Box<dyn FnOnce() + 'static + Send>;

/// `Debounce` is a simple struct which executes one function on a background thread while enqueuing
/// at most one more. Subsequent execution requests overwrite the enqueued one. It takes an optional
/// timeout; if a handler does not finish within the timeout then a new thread is spawned to service
/// the remaining request.
///
/// Debounce implementation note: we would like to enqueue at most one request, except if a thread
/// hangs (e.g. on fs access) then we do not want to block indefinitely - such threads are called
/// "abandoned". This is implemented via a monotone uint64 counter, called a token. Every time we
/// spawn a thread, we increment the token. When the thread has completed running a work item, it
/// compares its token to the active token; if they differ then this thread was abandoned.
#[derive(Clone)]
pub struct Debounce<R> {
    /// The thread pool to use for background execution.
    pool: Arc<ThreadPool>,
    /// The timeout after which a running thread is considered abandoned.
    timeout: Duration,
    /// The data shared between a [`Debounce`] instance and its thread.
    data: Arc<Mutex<DebounceData<R>>>,
    /// An event signaller used to indicate that a result has arrived.
    /// Note the usage order here matters:
    ///   1. To enqueue a result, first store it, then post to the event signaller.
    ///   2. To service a result, first consume the event signaller, then process the result.
    event_signaller: Arc<FdEventSignaller>,
}

impl<R> fmt::Debug for Debounce<R> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Debounce")
            .field("pool", &self.pool)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// The data shared between a [`Debounce`] and its thread.
struct DebounceData<R> {
    /// The (one or none) next enqueued request, overwritten each time a new call to
    /// [`Debounce::perform()`] is made.
    next_request: Option<WorkItem>,
    /// The non-zero token of the current non-abandoned thread or `None` if no thread is running.
    active_token: Option<NonZeroU64>,
    /// The next token to use when spawning a thread.
    next_token: NonZeroU64,
    /// The start time of the most recently spawned thread or request (if any).
    start_time: Instant,
    /// The most recent result, at most one. This is overwritten by the most recent completing request.
    result: Option<R>,
}

impl<R: Send + 'static> Debounce<R> {
    /// A debouncer that runs its requests on `pool`, posts `event_signaller` when a result is
    /// there, and gives up a thread that has run a request for longer than `timeout` (never,
    /// for a zero `timeout`).
    pub fn new(
        pool: &Arc<ThreadPool>,
        event_signaller: &Arc<FdEventSignaller>,
        timeout: Duration,
    ) -> Self {
        Self {
            pool: Arc::clone(pool),
            timeout,
            event_signaller: Arc::clone(event_signaller),
            data: Arc::new(Mutex::new(DebounceData {
                next_request: None,
                active_token: None,
                next_token: NonZeroU64::MIN,
                start_time: Instant::now(),
                result: None,
            })),
        }
    }

    /// Run an iteration in the background with the given thread token. Returns `true` if we handled
    /// a request or `false` if there were no requests to handle (in which case the debounce thread
    /// exits).
    ///
    /// Note that this method is called from a background thread.
    fn run_next(data: &Mutex<DebounceData<R>>, token: NonZeroU64) -> bool {
        let request = {
            let mut data = data.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(request) = data.next_request.take() {
                data.start_time = Instant::now();
                request
            } else {
                // There is no pending request. Mark this token as no longer running.
                if Some(token) == data.active_token {
                    data.active_token = None;
                }
                return false;
            }
        };

        // Execute request after unlocking the mutex.
        (request)();
        true
    }

    /// Enqueue `handler` to be performed on a background thread. If another function is already
    /// enqueued, this overwrites it and that function will not be executed.
    ///
    /// The result is a token which is only of interest to the test suite.
    #[cfg(test)]
    fn perform_void(&self, handler: impl FnOnce() + 'static + Send) -> NonZeroU64 {
        self.perform_inner(Box::new(handler))
    }

    /// Enqueue `handler` to be performed on a background thread, its result kept for
    /// [`take_result`](Self::take_result) and announced by the event signaller.
    /// If a function is already enqueued, this overwrites it and that function
    /// will not be executed.
    ///
    /// The result is a token which is only of interest to the test suite.
    ///
    /// # Panics
    ///
    /// When the debouncer has spawned 2^64 - 1 threads already, which no process lives to see.
    pub fn perform<Handler>(&self, handler: Handler) -> NonZeroU64
    where
        Handler: FnOnce() -> R + 'static + Send,
    {
        let data = Arc::clone(&self.data);
        let event_signaller = Arc::clone(&self.event_signaller);
        let work_item = Box::new(move || {
            let result = handler();
            // Store the result and signal its availability.
            data.lock().unwrap_or_else(PoisonError::into_inner).result = Some(result);
            event_signaller.post();
        });
        self.perform_inner(work_item)
    }

    /// Enqueues `work_item`, spawning a thread for it when none runs or the running one has
    /// been given up; returns the token of the thread that will run it.
    fn perform_inner(&self, work_item: WorkItem) -> NonZeroU64 {
        let (active_token, spawn) = {
            let mut data = self.data.lock().unwrap_or_else(PoisonError::into_inner);
            data.next_request = Some(work_item);
            // A running thread keeps the request unless we have a timeout and it has exceeded
            // it: then it is abandoned, its token dissociated from this [`Debounce`] instance.
            if let Some(token) = data.active_token
                && (self.timeout.is_zero() || data.start_time.elapsed() <= self.timeout)
            {
                (token, false)
            } else {
                // We need to spawn a new thread. Mark the current time so that a new request won't
                // immediately abandon us and start a new thread too.
                let token = data.next_token;
                let Some(next_token) = token.checked_add(1) else {
                    panic!("a debouncer spawns fewer than 2^64 - 1 threads in a process's life");
                };
                data.active_token = Some(token);
                data.next_token = next_token;
                data.start_time = Instant::now();
                (token, true)
            }
        };

        // Spawn after unlocking the mutex above.
        if spawn {
            // We need to clone the Arc to get it to last for the duration of the 'static lifetime.
            let data = Arc::clone(&self.data);
            self.pool.perform(move || {
                while Self::run_next(&data, active_token) {
                    // Keep thread alive/busy.
                }
            });
        }

        active_token
    }

    /// Take the result if available.
    pub fn take_result(&mut self) -> Option<R> {
        self.data
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .result
            .take()
    }

    /// Take the result, waiting up to `timeout` for a result to be available.
    pub fn take_result_with_timeout(&mut self, timeout: Duration) -> Option<R> {
        let timeout = fd_readable_set::Timeout::Duration(timeout);
        if fd_readable_set::is_fd_readable(self.event_signaller.read_fd_raw(), timeout) {
            self.take_result()
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;

    use super::{Debounce, ThreadPool};
    use crate::fd_monitor::FdEventSignaller;
    use crate::global_safety::RelaxedAtomicBool;
    use crate::timeout::Timeout;

    #[test]
    fn of_requests_queued_behind_a_running_one_only_the_last_runs_after_it() {
        const COUNT: usize = 8;

        struct Context {
            handler_ran: [RelaxedAtomicBool; COUNT],
            ready_to_go: Mutex<bool>,
            ready: Condvar,
        }

        let pool = ThreadPool::new(1, 16);
        let event_signaller = Arc::new(FdEventSignaller::new());
        // Run 8 functions using a condition variable.
        // Only the first and last should run.
        // A zero timeout: no running thread is ever abandoned, which is no wait of the test's.
        let mut debounce = Debounce::new(&pool, &event_signaller, Duration::ZERO);

        let mut result_ready: [bool; COUNT] = Default::default();

        let context = Arc::new(Context {
            handler_ran: std::array::from_fn(|_| RelaxedAtomicBool::new(false)),
            ready_to_go: Mutex::new(false),
            ready: Condvar::new(),
        });

        // "Enqueue" all functions. Each one waits until ready_to_go.
        for (index, handler_ran) in context.handler_ran.iter().enumerate() {
            assert!(!handler_ran.load());
            let performer = {
                let context = context.clone();
                move || {
                    let guard = context.ready_to_go.lock().unwrap();
                    let _guard = context.ready.wait_while(guard, |ready| !*ready).unwrap();
                    context.handler_ran[index].store(true);
                    index
                }
            };
            debounce.perform(performer);
        }

        // We're ready to go.
        *context.ready_to_go.lock().unwrap() = true;
        context.ready.notify_all();

        // Wait until the last result is ready.
        while !result_ready.last().unwrap() {
            if let Some(result_index) = debounce.take_result() {
                result_ready[result_index] = true;
            }
        }

        // Each perform() call may displace an existing queued operation.
        // Each operation waits until all are queued.
        // Therefore we expect the last perform() to have run, and at most one more.
        assert!(context.handler_ran.last().unwrap().load());
        assert!(result_ready.last().unwrap());

        let total_ran = context
            .handler_ran
            .iter()
            .filter(|handler_ran| handler_ran.load())
            .count();
        assert!(total_ran <= 2);
    }

    #[test]
    fn a_request_past_the_timeout_abandons_the_running_thread_for_a_new_one() {
        struct Shared {
            debounce: Debounce<usize>,
            exit_ok: Mutex<bool>,
            exit_allowed: Condvar,
            running: Mutex<u32>,
            started: Condvar,
        }

        // Verify that debounce doesn't wait forever.
        let pool = ThreadPool::new(1, 16);
        let event_signaller = Arc::new(FdEventSignaller::new());
        let timeout = Timeout::Abandon.duration();
        let debounce = Debounce::new(&pool, &event_signaller, timeout);

        let shared = Arc::new(Shared {
            debounce,
            exit_ok: Mutex::new(false),
            exit_allowed: Condvar::new(),
            running: Mutex::new(0),
            started: Condvar::new(),
        });

        // Our background handler: it says it started, then blocks until exit_ok is set.
        let handler = {
            let shared = shared.clone();
            move || {
                *shared.running.lock().unwrap() += 1;
                shared.started.notify_all();
                let guard = shared.exit_ok.lock().unwrap();
                let _guard = shared.exit_allowed.wait_while(guard, |exit_ok| !*exit_ok);
            }
        };

        // Spawn the handler twice. This should not modify the thread token.
        let token1 = shared.debounce.perform_void(handler.clone());
        let token2 = shared.debounce.perform_void(handler.clone());
        assert_eq!(token1, token2);

        // The first handler runs on the one thread and holds it.
        let running = shared.running.lock().unwrap();
        let (running, waited) = shared
            .started
            .wait_timeout_while(running, Timeout::Answer.duration(), |running| *running == 0)
            .unwrap();
        assert!(!waited.timed_out(), "the first handler starts");
        assert_eq!(*running, 1);
        drop(running);

        // The running thread started longer ago than the timeout: its start is moved back past
        // it, as the clock would have moved, so that the next request finds it overdue.
        {
            let mut data = shared.debounce.data.lock().unwrap();
            data.start_time = data
                .start_time
                .checked_sub(timeout * 2)
                .expect("the monotonic clock reaches back past twice the timeout");
        }

        // Enqueue something else; this should abandon the running thread and spawn a new one.
        let token3 = shared.debounce.perform_void(handler);
        assert!(token3 > token2);

        // Release all the threads.
        let mut exit_ok = shared.exit_ok.lock().unwrap();
        *exit_ok = true;
        shared.exit_allowed.notify_all();
    }
}
