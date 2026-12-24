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

use std::time::{Duration, Instant};

use crate::run::waited_for_a_processor;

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

/// What the calling thread has waited for a processor since it began.
pub(crate) fn queued() -> Duration {
    counted(
        std::fs::read_to_string("/proc/thread-self/schedstat")
            .ok()
            .as_deref(),
    )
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

    use super::{counted, own, own_time, queued};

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
}
