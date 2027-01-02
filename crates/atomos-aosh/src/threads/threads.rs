// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/threads/threads.rs`; its test's wait bound one of
//! the Shell's named test bounds; and its names, errors, documentation and
//! tests by atomos's rules.
//!
//! Support for thread pools and thread management.

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use nix::errno::Errno;
use nix::sys::signal::{SigSet, SigmaskHow, Signal};

use crate::eprintf;
use crate::flog::{FloggableDebug, flog};

/// The Shell's own number for a thread, handed out in the order threads first
/// ask for it: cheaper to read than Rust's `std::thread::ThreadId`, and used by
/// this module alone to tell the main thread from the others.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThreadId(usize);

impl FloggableDebug for ThreadId {}
impl FloggableDebug for std::thread::ThreadId {}

/// The thread id of the main thread, as set by [`init()`] at startup.
static MAIN_THREAD_ID: OnceLock<ThreadId> = OnceLock::new();
/// Whether the checks of which thread runs a function are bypassed: in the
/// tests, whose harness runs every test on a thread of its own.
const THREAD_ASSERTIONS_BYPASSED: bool = cfg!(test);
/// This allows us to notice when we've forked.
static IS_FORKED_PROC: AtomicBool = AtomicBool::new(false);

/// How long an idle [`ThreadPool`] thread will wait for work (against the condition variable)
/// before exiting.
const IO_WAIT_FOR_WORK_DURATION: Duration = Duration::from_millis(500);

/// A [`ThreadPool`] work request.
type WorkItem = Box<dyn FnOnce() + 'static + Send>;

/// Marks the process a forked child; registered by [`init()`] with `pthread_atfork`.
extern "C" fn child_post_fork() {
    IS_FORKED_PROC.store(true, Ordering::Relaxed);
}

/// Initialise some global static variables. Must be called at startup from the main thread.
///
/// # Panics
///
/// When called a second time, and when `pthread_atfork` refuses the handler.
pub fn init() {
    let Ok(()) = MAIN_THREAD_ID.set(thread_id()) else {
        panic!("threads::init() must only be called once (at startup)!");
    };

    unsafe {
        let result = libc::pthread_atfork(None, None, Some(child_post_fork));
        assert_eq!(result, 0, "pthread_atfork() failure: {}", Errno::last());
    }
}

#[inline]
fn main_thread_id() -> ThreadId {
    #[cold]
    fn init_not_called() -> ! {
        panic!("threads::init() was not called at startup!");
    }

    match MAIN_THREAD_ID.get() {
        None => init_not_called(),
        Some(id) => *id,
    }
}

/// Get the calling thread's Shell-specific thread id.
///
/// This thread id is internal to the `threads` module for low-level purposes and should not be
/// leaked to other modules; general purpose code that needs a thread id should use rust's native
/// thread id functionality.
///
/// We use our own implementation because Rust's own `Thread::id()` allocates via `Arc`, is fairly
/// slow, and uses a `Mutex` on 32-bit platforms (or anywhere without an atomic 64-bit CAS).
#[inline]
fn thread_id() -> ThreadId {
    static THREAD_COUNTER: AtomicUsize = AtomicUsize::new(1);
    // It would be faster and much nicer to use #[thread_local] here, but that's nightly only.
    // This is still faster than going through Thread::thread_id(); it's something like 15ns
    // for each `Thread::thread_id()` call vs 1-2 ns with `#[thread_local]` and 2-4ns with
    // `thread_local!`.
    thread_local! {
        static THREAD_ID: ThreadId = ThreadId(THREAD_COUNTER.fetch_add(1, Ordering::Relaxed));
    }
    let id = THREAD_ID.with(|id| *id);
    // This assertion is only here to reduce hair loss in case someone runs into a known linker bug;
    // as it's not here to catch logic errors in our own code, it can be elided in release mode.
    debug_assert_ne!(id, ThreadId(0), "TLS storage not initialised!");
    id
}

/// Whether the calling thread is the main thread, the one that called [`init()`].
///
/// # Panics
///
/// When [`init()`] was not called.
#[inline]
#[must_use]
pub fn is_main_thread() -> bool {
    thread_id() == main_thread_id()
}

/// Panics unless the calling thread is the main thread (but in the tests): for the functions
/// that touch state only the main thread may touch.
///
/// # Panics
///
/// On any other thread, outside the tests, and when [`init()`] was not called.
#[inline]
pub fn assert_is_main_thread() {
    #[cold]
    fn not_main_thread() -> ! {
        panic!("Function is not running on the main thread!");
    }

    if !is_main_thread() && !THREAD_ASSERTIONS_BYPASSED {
        not_main_thread();
    }
}

/// Panics if the calling thread is the main thread (but in the tests): for the functions
/// that block, and so must run in the background.
///
/// # Panics
///
/// On the main thread, outside the tests, and when [`init()`] was not called.
#[inline]
pub fn assert_is_background_thread() {
    #[cold]
    fn not_background_thread() -> ! {
        panic!("Function is not allowed to be called on the main thread!");
    }

    if is_main_thread() && !THREAD_ASSERTIONS_BYPASSED {
        not_background_thread();
    }
}

/// Whether this process is a child the Shell forked, which has not yet executed its program.
#[must_use]
pub fn is_forked_child() -> bool {
    IS_FORKED_PROC.load(Ordering::Relaxed)
}

/// Panics in a forked child: for the functions a child must not call between its fork and
/// its exec.
///
/// # Panics
///
/// In a child the Shell forked.
#[inline]
pub fn assert_is_not_forked_child() {
    #[cold]
    fn panic_is_forked_child() {
        panic!("Function called from forked child!");
    }

    if is_forked_child() {
        panic_is_forked_child();
    }
}

/// Spawn a new thread to run the given callback.
/// Returns a boolean indicating whether or not the thread was successfully launched. Failure here
/// is not dependent on the passed callback and implies a system error (likely insufficient
/// resources).
///
/// # Panics
///
/// When the thread's signal mask cannot be set or restored, which `pthread_sigmask` refuses only
/// for an invalid way of changing it.
pub fn spawn<F: FnOnce() + Send + 'static>(callback: F) -> bool {
    // The spawned thread inherits our signal mask. Temporarily block signals, spawn the thread, and
    // then restore it. But we must not block SIGBUS, SIGFPE, SIGILL, or SIGSEGV; that's undefined
    // (fish-shell issue 7837). Conservatively don't try to mask SIGKILL or SIGSTOP either; that's
    // ignored on Linux but maybe has an effect elsewhere.
    let mut new_set = SigSet::all();
    new_set.remove(Signal::SIGILL); // bad jump
    new_set.remove(Signal::SIGFPE); // divide-by-zero
    new_set.remove(Signal::SIGBUS); // unaligned memory access
    new_set.remove(Signal::SIGSEGV); // bad memory access
    new_set.remove(Signal::SIGSTOP); // unblockable
    new_set.remove(Signal::SIGKILL); // unblockable
    let Ok(saved_set) = new_set.thread_swap_mask(SigmaskHow::SIG_BLOCK) else {
        panic!(
            "pthread_sigmask refused to block signals, which SIG_BLOCK and a full set never are"
        );
    };

    // Spawn a thread. If this fails, it means there's already a bunch of threads; it is very
    // unlikely that they are all on the verge of exiting, so one is likely to be ready to handle
    // extant requests. So we can ignore failure with some confidence.
    // We don't have to port the PTHREAD_CREATE_DETACHED logic. Rust threads are detached
    // automatically if the returned join handle is dropped.
    let result = match std::thread::Builder::new().spawn(callback) {
        Ok(handle) => {
            let thread_id = thread_id();
            flog!(iothread, "rust thread", thread_id, "spawned");
            // Drop the handle to detach the thread
            drop(handle);
            true
        }
        Err(error) => {
            eprintf!("rust thread spawn failure: %s\n", error);
            false
        }
    };

    // Restore our sigmask
    let Ok(()) = saved_set.thread_set_mask() else {
        panic!(
            "pthread_sigmask refused to restore the mask it gave out, which SIG_SETMASK never is"
        );
    };

    result
}

/// Data shared between the thread pool [`ThreadPool`] and its worker threads.
#[derive(Default)]
struct ThreadPoolProtected {
    /// The queue of outstanding, unclaimed work requests
    pub request_queue: VecDeque<WorkItem>,
    /// The number of threads that exist in the pool
    pub total_threads: usize,
    /// The number of threads waiting for more work (i.e. idle threads)
    pub waiting_threads: usize,
}

/// What [`ThreadPool::perform`] does once it has queued a work item and let go of its lock.
enum ThreadAction {
    /// Nothing: the pool has as many threads as it may.
    None,
    /// Wake a waiting thread.
    Wake,
    /// Spawn a new thread.
    Spawn,
}

/// A pool of background threads that run the work items handed to it, at most `max_threads`
/// of them at a time, keeping `soft_min_threads` waiting for work while idle.
pub struct ThreadPool {
    /// The mutex to access shared state between the [`ThreadPool`] and its worker threads. This
    /// is accessed both standalone and via [`cond_var`](Self::cond_var).
    shared: Mutex<ThreadPoolProtected>,
    /// The condition variable used to wake up waiting threads. This is tied to [`shared`](Self::shared).
    cond_var: Condvar,
    /// The minimum number of threads that will be kept waiting even when idle in the pool.
    soft_min_threads: usize,
    /// The maximum number of threads that will be created to service outstanding work requests, by
    /// default. This may be bypassed.
    max_threads: usize,
}

impl fmt::Debug for ThreadPool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ThreadPool")
            .field("soft_min_threads", &self.soft_min_threads)
            .field("max_threads", &self.max_threads)
            .finish_non_exhaustive()
    }
}

impl ThreadPool {
    /// Construct a new `ThreadPool` instance with the specified min and max num of threads.
    #[must_use]
    pub fn new(soft_min_threads: usize, max_threads: usize) -> Arc<Self> {
        Arc::new(ThreadPool {
            shared: Mutex::default(),
            cond_var: Condvar::default(),
            soft_min_threads,
            max_threads,
        })
    }

    /// Enqueue a new work item onto the thread pool.
    ///
    /// The function `func` will execute on one of the pool's background threads.
    ///
    /// Returns the number of threads that were alive when the work item was enqueued.
    pub fn perform<F: FnOnce() + 'static + Send>(self: &Arc<Self>, func: F) -> usize {
        let work_item = Box::new(func);
        let local_thread_count;
        let thread_action = {
            let mut data = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
            local_thread_count = data.total_threads;
            data.request_queue.push_back(work_item);
            flog!(
                iothread,
                "enqueuing work item (count is ",
                data.request_queue.len(),
                ")"
            );
            if data.waiting_threads >= data.request_queue.len() {
                // There are enough waiting threads, wake one up.
                ThreadAction::Wake
            } else if data.total_threads < self.max_threads {
                // No threads are idle waiting but we can or must spawn a new thread to service the
                // request.
                data.total_threads += 1;
                ThreadAction::Spawn
            } else {
                // There is no need to do anything because we've reached the max number of threads.
                ThreadAction::None
            }
        };

        // Act only after unlocking the mutex.
        match thread_action {
            ThreadAction::None => (),
            ThreadAction::Wake => {
                // Wake a thread if we decided to do so.
                flog!(iothread, "notifying thread ", std::thread::current().id());
                self.cond_var.notify_one();
            }
            ThreadAction::Spawn => {
                // Spawn a thread. If this fails, it means there are already a bunch of worker
                // threads and it is very unlikely that they are all about to exit so one is likely
                // able to handle the incoming request. This means we can ignore the failure with
                // some degree of confidence. (This is also not an error we expect to routinely run
                // into under normal, non-resource-starved circumstances.)
                if self.spawn_thread() {
                    flog!(iothread, "pthread spawned");
                } else {
                    // We failed to spawn a thread; decrement the thread count.
                    self.shared
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .total_threads -= 1;
                }
            }
        }

        local_thread_count
    }

    /// Attempt to spawn a new worker thread.
    fn spawn_thread(self: &Arc<Self>) -> bool {
        let pool = Arc::clone(self);
        self::spawn(move || {
            pool.run_worker();
        })
    }
}

/// A `Sync` wrapper for non-`Sync` types.
/// Only allows access from the main thread.
pub struct MainThread<T> {
    data: T,
}

// Manually implement Sync for MainThread<T> to ensure it can be shared across threads as long
// as T is 'static.
unsafe impl<T: Send + 'static> Sync for MainThread<T> {}

impl<T> fmt::Debug for MainThread<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("MainThread").finish_non_exhaustive()
    }
}

impl<T> MainThread<T> {
    /// Wraps `value`, to be reached from the main thread alone.
    pub const fn new(value: T) -> Self {
        Self { data: value }
    }

    /// The wrapped value.
    ///
    /// # Panics
    ///
    /// On any thread but the main one, outside the tests.
    pub fn get(&self) -> &T {
        assert_is_main_thread();
        &self.data
    }
}

impl ThreadPool {
    /// The worker loop entry point for this thread.
    /// This is run in a background thread.
    fn run_worker(&self) {
        while let Some(work_item) = self.dequeue_work_or_commit_to_exit() {
            flog!(
                iothread,
                "pthread ",
                std::thread::current().id(),
                " got work"
            );

            // Perform the work
            work_item();
        }

        flog!(
            iothread,
            "pthread ",
            std::thread::current().id(),
            " exiting"
        );
    }

    /// Dequeue a work item (perhaps waiting on the condition variable) or commit to exiting by
    /// reducing the active thread count.
    fn dequeue_work_or_commit_to_exit(&self) -> Option<WorkItem> {
        let mut data = self.shared.lock().unwrap_or_else(PoisonError::into_inner);

        // If the queue is empty, check to see if we should wait. We should wait if our exiting
        // would drop us below our soft thread count minimum.
        if data.request_queue.is_empty()
            && data.total_threads == self.soft_min_threads
            && IO_WAIT_FOR_WORK_DURATION > Duration::ZERO
        {
            data.waiting_threads += 1;
            data = self
                .cond_var
                .wait_timeout(data, IO_WAIT_FOR_WORK_DURATION)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            data.waiting_threads -= 1;
        }

        // Now that we've (perhaps) waited, see if there's something on the queue.
        let result = data.request_queue.pop_front();

        // If we are returning None then ensure we balance the thread count increment from when we
        // were created. This has to be done here in this awkward place because we've already
        // committed to exiting - we will never pick up more work. So we need to make sure to
        // decrement the thread count while holding the lock as we have effectively already exited.
        if result.is_none() {
            data.total_threads -= 1;
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::sync::{Arc, Condvar, Mutex};

    use nix::sys::signal::{SigSet, SigmaskHow, Signal};

    use super::{spawn, thread_id};
    use crate::timeout::Timeout;

    #[test]
    fn each_thread_has_an_identifier_of_its_own() {
        let start_thread_id = thread_id();
        assert_eq!(start_thread_id, thread_id());
        let spawned_thread_id = std::thread::spawn(thread_id).join();
        assert_ne!(start_thread_id, spawned_thread_id.unwrap());
    }

    /// Verify that spawning a thread normally via [`std::thread::spawn()`] causes the calling thread's
    /// sigmask to be inherited by the newly spawned thread.
    #[test]
    fn a_thread_spawned_by_std_inherits_its_parents_signal_mask() {
        // First change our own thread mask
        let (saved_set, t1_set) = {
            let saved_set = {
                let new_set = {
                    let mut set = SigSet::empty();
                    set.add(Signal::SIGILL); // mask bad jump
                    set
                };

                new_set
                    .thread_swap_mask(SigmaskHow::SIG_BLOCK)
                    .expect("Failed to set thread mask!")
            };

            // Now get the current set that includes the masked SIGILL
            let t1_set = SigSet::empty()
                .thread_swap_mask(SigmaskHow::SIG_UNBLOCK)
                .expect("Failed to get own altered thread mask!");

            (saved_set, t1_set)
        };

        // Launch a new thread that can access existing variables
        let t2_set = std::thread::scope(|_| {
            // Set a new thread sigmask and verify that the old one is what we expect it to be
            SigSet::empty()
                .thread_swap_mask(SigmaskHow::SIG_BLOCK)
                .expect("Failed to get existing sigmask for new thread")
        });

        assert_eq!(t1_set, t2_set);

        // Restore the thread sigset so we don't affect `cargo test`'s multithreaded test harnesses
        saved_set
            .thread_set_mask()
            .expect("Failed to restore sigmask!");
    }

    #[test]
    fn a_spawned_thread_runs_its_callback_and_its_notification_is_seen() {
        struct Context {
            value: AtomicI32,
            condvar: Condvar,
        }
        let context = Arc::new(Context {
            value: AtomicI32::new(3),
            condvar: Condvar::new(),
        });
        let mutex = Mutex::new(());
        let for_thread = context.clone();
        let made = spawn(move || {
            for_thread.value.fetch_add(2, Ordering::Release);
            for_thread.condvar.notify_one();
            println!("condvar signalled");
        });
        assert!(made);

        let lock = mutex.lock().unwrap();
        let (_lock, timeout) = context
            .condvar
            .wait_timeout_while(lock, Timeout::Answer.duration(), |()| {
                println!("looping with lock held");
                if context.value.load(Ordering::Acquire) != 5 {
                    println!("a_spawned_thread_runs_its_callback: value did not yet reach goal");
                    return true;
                }
                false
            })
            .unwrap();
        assert!(
            !timeout.timed_out(),
            concat!(
                "Timeout waiting for condition variable to be notified! ",
                "Does the platform support signalling a condvar without the mutex held?"
            )
        );
    }
}
