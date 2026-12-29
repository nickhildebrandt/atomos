// SPDX-License-Identifier: Apache-2.0

//! The time a test's work took on its own thread: the clock's span less
//! what the thread waited for a processor meanwhile (§5d rule 45).
//!
//! A build machine runs several gates at once, and the wall clock counts
//! every wait of their run queue: a call that returns at once on a quiet
//! machine is set aside for a slice, or for many, on a loaded one, and a
//! test that holds it to "at once" on the clock fails for the machine, not
//! for the code. The own time counts what the code does and what it waits
//! for by its own call -- a timer, a lock, an answer -- and leaves out the
//! run queue: the kernel counts the queue's wait of each thread
//! (`/proc/thread-self/schedstat`, its second field) each time the thread is
//! given a processor, so for the thread that reads it the count is whole.
//! A wait between a reading and the clock's start or end counts as queued,
//! never as its own: the own time is never more than the truth, which is
//! what a bound on it needs.
//!
//! What it does not leave out: a wait for another thread or process that
//! is itself kept from its processor -- the own time of a call that waits
//! for a reply holds the replier's queue. A test whose work waits for
//! another thread holds the other's own time too, or bounds the wait as
//! the liveness it is (rule 35).
//! A test that bounds what another process did by its clock holds the
//! other's queue as [`longest_queued_of`] reads it.

use std::time::{Duration, Instant};

use crate::run::{ceiling, waited_for_a_processor};
use crate::timeout::Timeout;

/// What `work` returned, and its own time on the calling thread: the
/// clock's span less what the thread waited for a processor meanwhile.
///
/// # Panics
///
/// Where the kernel keeps no `schedstat` for the thread (a kernel without
/// `CONFIG_SCHED_INFO`): a test that counts own time cannot run there, and
/// says so rather than count the clock.
pub fn own_time<T>(work: impl FnOnce() -> T) -> (T, Duration) {
    let before = queued();
    let started = Instant::now();
    let value = work();
    let took = started.elapsed();
    (value, own(took, before, queued()))
}

/// A bound on a wait for an event, counted on the process's own time from
/// the moment it is made: the clock's span less what any thread of the
/// process waited for a processor meanwhile. The wait ends the moment the
/// event comes, and the bound ends it only where it never does -- a
/// liveness bound (§5d rules 35 and 45). An event a test waits for is most
/// often made on another thread than the one that waits -- a worker, a
/// stream's thread, the main loop's own -- and the waiting thread sleeps
/// meanwhile, which is its own time: so every thread's wait in the run
/// queue is left out, and a loaded machine lengthens the wait's span on
/// the clock and not the bound (2026-12-23: a recording's frames, an
/// extraction's worker). Waits of threads at once are each left out, so
/// the bound may stretch past the span's own share; the clock still ends
/// the wait, at [`ceiling`] of the bound, so that work kept from its
/// processor for good, or a wait for an event that never comes on a loaded
/// machine, does not wait for ever. What it does not count: another
/// process's waits -- a program the test started is waited for as its own
/// (`crate::run::ended`).
#[derive(Debug, Clone)]
pub struct Within {
    /// When it was made.
    started: Instant,
    /// What each thread of the process had waited for a processor then.
    queued: Threads,
    /// The own time it allows.
    bound: Duration,
}

impl Within {
    /// A bound of `bound` of the process's own time, from now.
    ///
    /// Its bound is a category, never a bare duration (CONTRIBUTING.md
    /// §5d rule 35): this compiles,
    ///
    /// ```
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::own_time::Within;
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = || Within::new(Timeout::Answer);
    /// ```
    ///
    /// and the same with a bare duration in its place does not:
    ///
    /// ```compile_fail
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::own_time::Within;
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = || Within::new(Duration::ZERO);
    /// ```
    ///
    /// # Panics
    ///
    /// Where the kernel keeps no `schedstat` for the process's threads, as
    /// [`own_time`].
    #[must_use]
    pub fn new(bound: Timeout) -> Self {
        Self::new_by(bound.duration())
    }

    /// A requirement's own bound -- a time the code under test is to keep,
    /// as SC-8's two seconds for a scanner made ready -- counted as
    /// [`Within::new`] counts a category, for a verdict on that time and
    /// never as a wait's bound, which takes a category. It is for a bound
    /// the test's subject sets (SC-8's own time), never a clock of the
    /// test's own.
    ///
    /// # Panics
    ///
    /// As [`Within::new`].
    #[must_use]
    pub fn required(bound: Duration) -> Self {
        Self::new_by(bound)
    }

    /// [`Within::new`] with a bound of any length: its tests show a bound
    /// of none and short ones, which no category is.
    ///
    /// # Panics
    ///
    /// As [`Within::new`].
    #[must_use]
    pub(crate) fn new_by(bound: Duration) -> Self {
        Self {
            queued: threads_queued(),
            started: Instant::now(),
            bound,
        }
    }

    /// Whether the wait is to end: the process's own time since the bound
    /// was made has reached it, or the clock its ceiling. The own time is
    /// never more than the clock's span, so the threads are read only once
    /// the clock has reached the bound: a wait looks at its bound at each
    /// turn of a main loop.
    #[must_use]
    pub fn passed(&self) -> bool {
        let took = self.started.elapsed();
        if took < self.bound {
            return false;
        }
        let waited = waited_since(&self.queued, &threads_queued());
        reached(self.bound, took, took.saturating_sub(waited))
    }

    /// The own time it allows.
    #[must_use]
    pub const fn bound(&self) -> Duration {
        self.bound
    }
}

/// Whether a wait bounded by `bound` of its own time is to end, its span
/// `took` on the clock and `own` its own.
fn reached(bound: Duration, took: Duration, own: Duration) -> bool {
    own >= bound || took >= ceiling(bound)
}

/// What the calling thread has waited for a processor since it began.
pub(crate) fn queued() -> Duration {
    counted(
        std::fs::read_to_string("/proc/thread-self/schedstat")
            .ok()
            .as_deref(),
    )
}

/// What each thread of the process has waited for a processor so far, by
/// its id.
type Threads = Vec<(u32, Duration)>;

/// [`Threads`] now, read from `/proc/self/task`: a thread that ends while
/// it is read is left out.
///
/// # Panics
///
/// Where the kernel lists no threads of the process, or keeps no
/// `schedstat` for the thread that reads them (see [`own_time`]).
fn threads_queued() -> Threads {
    let threads = queued_by_thread("/proc/self/task");
    assert!(
        !threads.is_empty(),
        "the kernel says nothing of what the threads of this process waited for a processor \
         (/proc/self/task/*/schedstat): their own time cannot be counted"
    );
    threads
}

/// The longest any one thread of the process `pid` has waited for a
/// processor since it began, as the threads' `schedstat`s say it: at least
/// what the thread that does a piece of the process's work waited within
/// it, wherever that work ran, and never the sum of waits that overlapped,
/// so that a bound held to the process's own time by it loosens on a
/// loaded machine by one thread's waits, not by all of theirs. A thread
/// that ended takes its waits with it; a process that is not there, or of
/// whose threads the kernel says nothing, has waited nothing.
#[must_use]
pub fn longest_queued_of(pid: u32) -> Duration {
    queued_by_thread(&format!("/proc/{pid}/task"))
        .into_iter()
        .map(|(_, waited)| waited)
        .max()
        .unwrap_or_default()
}

/// [`Threads`] of the process whose threads the directory `tasks` lists, as
/// `/proc` does: a thread that ends while it is read, or whose wait is not
/// said, is left out.
fn queued_by_thread(tasks: &str) -> Threads {
    std::fs::read_dir(tasks)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|task| {
            let id = task.file_name().to_str()?.parse().ok()?;
            let schedstat = std::fs::read_to_string(task.path().join("schedstat")).ok()?;
            Some((id, waited_for_a_processor(&schedstat)?))
        })
        .collect()
}

/// What the threads of `after` waited for a processor since `before`: a
/// thread new since then, all it waited; one that ended, nothing more.
fn waited_since(before: &[(u32, Duration)], after: &[(u32, Duration)]) -> Duration {
    after
        .iter()
        .map(|(id, now)| {
            let then = before
                .iter()
                .find(|(known, _)| known == id)
                .map_or(Duration::ZERO, |(_, then)| *then);
            now.saturating_sub(then)
        })
        .sum()
}

/// The run queue's wait a thread's `schedstat` says, where it was read.
fn counted(schedstat: Option<&str>) -> Duration {
    let waited = schedstat.and_then(waited_for_a_processor);
    waited.expect(
        "the kernel says nothing of what this thread waited for a processor \
         (/proc/thread-self/schedstat): its own time cannot be counted",
    )
}

/// The own time of a span that took `took` on the clock, the thread having
/// waited `before` for a processor at its start and `after` at its end.
fn own(took: Duration, before: Duration, after: Duration) -> Duration {
    took.saturating_sub(after.saturating_sub(before))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{
        Within, counted, longest_queued_of, own, own_time, queued, reached, threads_queued,
        waited_since,
    };
    use crate::run::ceiling;
    use crate::timeout::Timeout;

    /// The unit the tests' spans are counted in.
    const MILLISECOND: Duration = Duration::from_millis(1);

    #[test]
    fn the_run_queue_s_wait_is_left_out_and_never_more_than_the_clock() {
        // 30 ms on the clock, 20 of them on a run queue: 10 its own.
        assert_eq!(
            own(MILLISECOND * 30, MILLISECOND * 5, MILLISECOND * 25),
            MILLISECOND * 10
        );
        // A wait counted between a reading and the clock's start is no more
        // than the span: none of it its own, never less than nothing.
        assert_eq!(
            own(MILLISECOND, Duration::ZERO, MILLISECOND * 3),
            Duration::ZERO
        );
        // A count that went back, which the kernel never says, takes
        // nothing away.
        assert_eq!(
            own(MILLISECOND * 7, MILLISECOND * 9, MILLISECOND * 4),
            MILLISECOND * 7
        );
    }

    #[test]
    #[should_panic(expected = "its own time cannot be counted")]
    fn a_thread_whose_wait_the_kernel_does_not_say_is_refused() {
        // A kernel without CONFIG_SCHED_INFO: no file, or none readable.
        assert_eq!(counted(Some("1 2 3\n")).as_nanos(), 2);
        let _ = counted(None);
    }

    #[test]
    fn a_process_s_longest_wait_is_at_least_any_one_thread_s_and_none_of_one_not_there() {
        // Oracle: the kernel's count of the calling thread, read by its own
        // path (/proc/thread-self) -- a count that only grows, of a thread
        // of the process alive throughout: the longest of the process's
        // threads read after it holds it at least, whatever other threads
        // of the harness ended meanwhile.
        let before = queued();
        let longest = longest_queued_of(std::process::id());
        assert!(longest >= before, "{before:?} then {longest:?}");
        assert_eq!(longest_queued_of(u32::MAX), Duration::ZERO);
    }

    #[test]
    fn a_wait_of_the_thread_s_own_is_its_own_time() {
        // A pause that is the subject: a wait on a timer, the thread's own.
        // Around the call, this test's own readings of the clock and of the
        // run queue: the own time is never more than the clock's span, and
        // with all the run queue's wait the test saw added back it holds the
        // whole pause -- a wait the thread made, never left out as the
        // queue's. Nothing more is promised: a queue's wait between a
        // reading and the clock's start is counted as queued, so the own
        // time alone may fall short of the pause.
        let pause = MILLISECOND * 50;
        let queued_before = queued();
        let started = Instant::now();
        #[expect(
            clippy::disallowed_methods,
            reason = "the case's subject: a pause, whose thread waits for no processor, so that its own time is the clock's"
        )]
        let ((), took) = own_time(|| std::thread::sleep(pause));
        let span = started.elapsed();
        let queued_around = queued().saturating_sub(queued_before);
        assert!(took <= span, "{took:?} of {span:?}");
        assert!(
            took + queued_around >= pause,
            "{took:?} and {queued_around:?} queued"
        );
        let (value, took) = own_time(|| 7);
        assert_eq!(value, 7);
        assert!(took < pause, "{took:?}");
    }

    #[test]
    fn a_bound_is_reached_by_its_own_time_or_by_the_clock_s_ceiling() {
        let bound = MILLISECOND * 100;
        // Ten times the bound on the clock, nearly all of it queued: not
        // the code's, and the wait goes on.
        assert!(!reached(bound, MILLISECOND * 999, MILLISECOND * 99));
        // Its own time at the bound ends it, whatever the clock says.
        assert!(reached(bound, MILLISECOND * 100, MILLISECOND * 100));
        // The clock's ceiling ends it, whatever the run queue took.
        assert!(reached(bound, ceiling(bound), Duration::ZERO));
    }

    #[test]
    fn every_thread_s_wait_since_is_counted_a_new_one_s_whole() {
        let before = [(1, MILLISECOND * 5), (2, MILLISECOND * 7), (3, MILLISECOND)];
        // Thread 1 waited 4 ms more, 2 nothing, 3 ended, 4 is new.
        let after = [
            (1, MILLISECOND * 9),
            (2, MILLISECOND * 7),
            (4, MILLISECOND * 2),
        ];
        assert_eq!(waited_since(&before, &after), MILLISECOND * 6);
        assert_eq!(waited_since(&after, &after), Duration::ZERO);
    }

    #[test]
    fn the_threads_of_the_process_are_read_the_reading_one_among_them() {
        let (told, end) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || end.recv().is_err());
        let threads = threads_queued();
        drop(told);
        assert!(threads.len() >= 2, "{threads:?}");
        assert!(
            worker.join().unwrap_or_else(|_| panic!("the worker")),
            "the worker was told to end only by its channel's close"
        );
    }

    #[test]
    fn a_bound_made_now_has_not_passed_and_a_spent_one_has() {
        let open = Within::new(Timeout::Answer);
        assert_eq!(open.bound(), Timeout::Answer.duration());
        assert!(!open.passed());
        let spent = Within::new_by(Duration::ZERO);
        assert!(spent.passed());
        // A wait of the thread's own counts towards it, and the bound is
        // never reached before its span on the clock: the other tests'
        // threads of this process wait for processors too, which is left
        // out, so how much later it passes is the machine's -- the clock's
        // ceiling at the latest.
        let started = Instant::now();
        let short = Within::new_by(MILLISECOND * 20);
        while !short.passed() {
            #[expect(
                clippy::disallowed_methods,
                reason = "the case's subject: time the thread waits for no processor, which counts towards its own bound"
            )]
            std::thread::sleep(MILLISECOND * 5);
        }
        assert!(started.elapsed() >= MILLISECOND * 20);
    }
}
