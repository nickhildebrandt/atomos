// SPDX-License-Identifier: Apache-2.0

//! The workers: threads that run the work a handler hands off the loop's
//! thread ([`WriteContext::compute`](crate::WriteContext::compute)), and
//! tell the loop by a ping as each work ends.
//!
//! A worker is started only as work waits that no idle worker could take,
//! at most one for each processor, and parks on the queue of work while it
//! has none: no timer, no linger -- GLib's pool keeps an idle thread half a
//! second for another task and wakes once more for each (the library's
//! design §2.4) --, so that a worker that waits costs no wakeup. A work's
//! end is told on every way out of it, its value written or not: a work
//! that panicked in a build that unwinds is told as ended with no value,
//! and the loop takes the crash path with it; a release build aborts at the
//! panic.

use std::cell::Cell;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use atomos_event_loop::Ping;

use super::schedule::{Cancelled, Run};

/// A work as a worker runs it.
pub(crate) type Job = Box<dyn FnOnce() + Send>;

/// How a worker is started: a thread of its own, running `work` -- or, in
/// a test, a refusal.
pub(crate) type Spawn = fn(Job) -> Result<(), io::Error>;

/// A worker started on a thread of its own, named for what it is.
pub(crate) fn on_thread(work: Job) -> Result<(), io::Error> {
    thread::Builder::new()
        .name("worker".to_owned())
        .spawn(work)
        .map(drop)
}

/// What the workers and the pool share.
#[derive(Debug, Default)]
struct Counts {
    /// Workers parked on the queue.
    idle: AtomicUsize,
    /// Work queued that no worker took yet.
    queued: AtomicUsize,
}

/// The pool of a window's workers.
pub(crate) struct Workers {
    /// Where work is queued.
    jobs: Sender<Job>,
    /// The queue, which each worker parks on.
    queue: Arc<Mutex<Receiver<Job>>>,
    /// The workers' counts.
    counts: Arc<Counts>,
    /// How many workers were started.
    started: Cell<usize>,
    /// How many may be.
    limit: usize,
    /// Where an ended work's number is told, and whether it ended with its
    /// value written.
    ended: Sender<(u64, bool)>,
    /// What wakes the loop to read it.
    ping: Ping,
    /// How a worker is started.
    spawn: Spawn,
}

impl fmt::Debug for Workers {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Workers")
            .field("started", &self.started.get())
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

/// Tells the loop that a work ended, as it is dropped: on every way out of
/// the work, whether it ran to its end -- its value written -- or not.
struct Told {
    number: u64,
    /// Whether the work ran to its end: set by the work, read at the drop.
    finished: Cell<bool>,
    ended: Sender<(u64, bool)>,
    ping: Ping,
}

impl Drop for Told {
    fn drop(&mut self) {
        // The loop gone, nothing awaits it: the send fails, and so may.
        let _ = self.ended.send((self.number, self.finished.get()));
        self.ping.ping();
    }
}

impl Workers {
    /// A pool of at most `limit` workers -- one at the least --, each
    /// started by `spawn`, which tells each work's end through `ended` and
    /// wakes the loop by `ping`.
    pub(crate) fn new(limit: usize, ended: Sender<(u64, bool)>, ping: Ping, spawn: Spawn) -> Self {
        let (jobs, queue) = mpsc::channel();
        Self {
            jobs,
            queue: Arc::new(Mutex::new(queue)),
            counts: Arc::default(),
            started: Cell::new(0),
            limit: limit.max(1),
            ended,
            ping,
            spawn,
        }
    }

    /// As many workers as the machine has processors.
    pub(crate) fn processors() -> usize {
        thread::available_parallelism().map_or(1, std::num::NonZero::get)
    }

    /// `run`, the work numbered `number`, queued for a worker, told
    /// `cancelled`; a worker started for it where none is idle and the
    /// limit allows.
    ///
    /// # Errors
    ///
    /// Where a worker that was needed could not be started; the work is
    /// queued all the same, for a worker that runs.
    pub(crate) fn start(
        &self,
        number: u64,
        run: Run,
        cancelled: Cancelled,
    ) -> Result<(), io::Error> {
        let told = Told {
            number,
            finished: Cell::new(false),
            ended: self.ended.clone(),
            ping: self.ping.clone(),
        };
        let job: Job = Box::new(move || {
            run(&cancelled);
            told.finished.set(true);
        });
        let queued = self.counts.queued.fetch_add(1, Ordering::SeqCst) + 1;
        // The queue's end is held by the pool itself: the send cannot fail.
        let _ = self.jobs.send(job);
        if queued > self.counts.idle.load(Ordering::SeqCst) && self.started.get() < self.limit {
            let queue = Arc::clone(&self.queue);
            let counts = Arc::clone(&self.counts);
            (self.spawn)(Box::new(move || work(&queue, &counts)))?;
            self.started.set(self.started.get() + 1);
        }
        Ok(())
    }

    /// How many workers were started.
    pub(crate) fn started(&self) -> usize {
        self.started.get()
    }
}

/// A worker: parked on `queue` until work comes, run, and parked again,
/// until the pool is dropped.
fn work(queue: &Mutex<Receiver<Job>>, counts: &Counts) {
    while let Some(job) = next(queue, counts) {
        counts.queued.fetch_sub(1, Ordering::SeqCst);
        job();
    }
}

/// The next work of `queue`, parked idle until it comes; none once the
/// pool is dropped.
fn next(queue: &Mutex<Receiver<Job>>, counts: &Counts) -> Option<Job> {
    counts.idle.fetch_add(1, Ordering::SeqCst);
    let job = queue
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .recv()
        .ok();
    counts.idle.fetch_sub(1, Ordering::SeqCst);
    job
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use atomos_event_loop::make_ping;
    use atomos_testkit::timeout::Timeout;

    use super::{Cancelled, Workers, on_thread};

    /// Verifies: R12.1. Technique: boundary. Oracle: specification.
    ///
    /// Work beyond the limit waits for the workers there are: one worker
    /// runs three works one after another, each told as it ends, in order;
    /// a limit of nought is one.
    #[test]
    fn work_beyond_the_limit_waits_for_the_workers_started() {
        let (ended, told) = mpsc::channel();
        let (ping, _source) = make_ping().expect("a ping");
        let workers = Workers::new(0, ended, ping, on_thread);
        let (values, ran) = mpsc::channel();
        for number in 0..3_u64 {
            let values = values.clone();
            workers
                .start(
                    number,
                    Box::new(move |_| values.send(number).expect("the test reads")),
                    Cancelled::default(),
                )
                .expect("started");
        }
        let within = Timeout::Answer.duration();
        let order: Vec<u64> = (0..3)
            .map(|_| ran.recv_timeout(within).expect("ran"))
            .collect();
        assert_eq!(order, [0, 1, 2]);
        let ends: Vec<(u64, bool)> = (0..3)
            .map(|_| told.recv_timeout(within).expect("told"))
            .collect();
        assert_eq!(ends, [(0, true), (1, true), (2, true)]);
        assert_eq!(workers.started(), 1);
        assert!(format!("{workers:?}").contains("limit: 1"));
        assert!(Workers::processors() >= 1);
    }

    /// It holds R16 of the user interface library's plan, by fault injection,
    /// against its specification.
    ///
    /// A work that panics is told as ended unfinished all the same, so that
    /// the loop is not left waiting for it and takes the crash path.
    #[test]
    fn a_work_that_panics_is_told_as_ended_unfinished() {
        let (ended, told) = mpsc::channel();
        let (ping, _source) = make_ping().expect("a ping");
        let workers = Workers::new(1, ended, ping, on_thread);
        workers
            .start(
                7,
                Box::new(|_| panic!("the work fails")),
                Cancelled::default(),
            )
            .expect("started");
        assert_eq!(
            told.recv_timeout(Timeout::Answer.duration()),
            Ok((7, false))
        );
    }

    /// Verifies: R12.1. Technique: fault-injection. Oracle: specification.
    ///
    /// A worker that cannot be started is said; its work waits queued.
    #[test]
    fn a_worker_that_cannot_be_started_is_said() {
        let (ended, _told) = mpsc::channel();
        let (ping, _source) = make_ping().expect("a ping");
        let workers = Workers::new(1, ended, ping, |_| {
            Err(std::io::Error::other("no thread left"))
        });
        let refused = workers.start(1, Box::new(|_| ()), Cancelled::default());
        assert_eq!(
            refused.map_err(|refused| refused.to_string()),
            Err("no thread left".to_owned())
        );
        assert_eq!(workers.started(), 0);
    }
}
