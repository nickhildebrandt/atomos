// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! One call of the display measured on the thread that makes it: a
//! dispatch of a client's requests ([`Call::dispatch`]), or the clean-up
//! after clients gone ([`Call::clean_up`]) -- the processor time it used,
//! the part of it the client dispatched is charged, and where its account
//! by kind of message begins ([`super::account`]).
//!
//! A dispatch is bounded by what it reads: the display reads a client once
//! a dispatch (`atomos_wayland_server::bounds::READS`), so that a call
//! hands on the requests one read of 4 KiB brings and no more, and a client
//! that writes without end is served in turns, every other client and
//! every other source of the compositor's loop between. What a dispatch
//! used is judged at its end, against its holder's window
//! ([`crate::quota::DISPATCH_WINDOW`]); so no thread watches a call under
//! way. Until 2026-12-30 a deadline thread of its own did -- the backend
//! then read a client until its socket was empty -- and shut a flooding
//! client's socket for reading once a dispatch used
//! [`crate::quota::DISPATCH_TIME`]; it could stop no more than the reads
//! after the shut, the requests of the one read already taken in being
//! handed on all the same, which is the read bound's whole effect now
//! (block dispatchperholder; the porting record's F-14).
//!
//! The processor time is the dispatching thread's, as the kernel keeps it
//! (`clock_gettime(2)` of the thread's clock), read through a
//! [`ProcessorClock`] -- the kernel's, [`ThreadClocks`], in the compositor;
//! a test's own, which moves by what its requests cost, in a test
//! ([`super::Clients::on`]). It is read as a call begins and as it ends:
//! two system calls a call, and the thread's number asked once.
//!
//! **Where the account begins.** A call's handlers are counted by kind once
//! the call used [`crate::quota::ACCOUNTED_TIME`] ([`Call::mark_due`]), or
//! from its start for a holder whose window is watched. The thread's clock
//! is a system call (`CLOCK_THREAD_CPUTIME_ID` has no vDSO path), too dear
//! to read at every handler; so each handler's end first bounds the time
//! the call used from above without one -- a thread uses no more processor
//! time than passes, which `CLOCK_MONOTONIC` says through the vDSO
//! ([`ProcessorClock::used_at_most`]) -- and reads the thread's clock only
//! where that bound has reached the account's point: a call that ends in
//! less time than that, every call of a client that keeps to the protocol,
//! reads no clock but its two.

use std::cell::Cell;
use std::fmt::Debug;
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_syscall::time::{self, ClockId};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

/// A clock of the processor time a thread used: what a call's time is
/// measured on, and what the clients' windows add up.
pub trait ProcessorClock: Debug + Send + Sync {
    /// The processor time the thread whose clock is `clock` used.
    ///
    /// # Errors
    ///
    /// What the clock answered where it could not be read: the kernel's of
    /// a thread that ended.
    fn used(&self, clock: ClockId) -> Result<Duration, Errno>;

    /// At least the processor time the thread whose clock is `clock` used,
    /// its clock having read `began` at `since`: read without a system call
    /// where the clock allows it. A clock that cannot bound it so reads it
    /// ([`ProcessorClock::used`]).
    ///
    /// # Errors
    ///
    /// As [`ProcessorClock::used`].
    fn used_at_most(
        &self,
        clock: ClockId,
        _since: Instant,
        _began: Duration,
    ) -> Result<Duration, Errno> {
        self.used(clock)
    }
}

/// The kernel's clock of each thread, `CLOCK_THREAD_CPUTIME_ID` as
/// `clock_gettime(2)` reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ThreadClocks;

impl ProcessorClock for ThreadClocks {
    fn used(&self, clock: ClockId) -> Result<Duration, Errno> {
        used(clock)
    }

    /// What the thread used at `since` and all the time that passed since:
    /// a thread is on one processor at a time, so its clock gains no more
    /// than the monotonic clock does.
    fn used_at_most(&self, _: ClockId, since: Instant, began: Duration) -> Result<Duration, Errno> {
        Ok(began.saturating_add(since.elapsed()))
    }
}

/// The processor time `clock` counted.
pub(crate) fn used(clock: ClockId) -> Result<Duration, Errno> {
    let read = time::clock_gettime(clock)?;
    // A processor clock is never negative, nor its nanoseconds a second.
    Ok(Duration::from_secs(read.tv_sec.unsigned_abs())
        + Duration::from_nanos(read.tv_nsec.unsigned_abs()))
}

/// One call of the display under way on the calling thread.
#[derive(Debug)]
pub(crate) struct Call {
    /// The thread that makes it.
    pub(crate) thread: Pid,
    /// Its processor clock.
    clock: ClockId,
    /// Where that clock is read.
    processor: Arc<dyn ProcessorClock>,
    /// That clock when the call began.
    began: Duration,
    /// The monotonic clock then: what bounds the processor time since.
    began_at: Instant,
    /// The processor time the call uses before its account is kept.
    accounted: Duration,
    /// Where the account begins, once it is kept.
    mark: Cell<Option<Duration>>,
    /// That clock where what the client is charged ended: at the release
    /// ([`Call::release`]), or at the start of a call no client is charged.
    released: Cell<Option<Duration>>,
}

/// What a call used, on the processor clock of its thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Measured {
    /// What the client dispatched is charged: the call's time up to its
    /// release.
    pub(crate) used: Duration,
    /// The whole call's, the clean-up after the release among it.
    pub(crate) whole: Duration,
}

impl Call {
    /// A dispatch of a client's requests begins on the calling thread, its
    /// time read on `processor`, its account kept from its start where
    /// `kept`, otherwise once it used `accounted`.
    ///
    /// # Errors
    ///
    /// What the kernel answered for the calling thread's number or clock,
    /// neither of which it is known to refuse.
    pub(crate) fn dispatch(
        processor: &Arc<dyn ProcessorClock>,
        accounted: Duration,
        kept: bool,
    ) -> Result<Self, Errno> {
        Self::begin(processor, accounted, true, kept)
    }

    /// A call that destroys the objects of clients gone begins on the
    /// calling thread: no client is charged, and its account is kept once
    /// it used `accounted`.
    ///
    /// # Errors
    ///
    /// As [`Call::dispatch`].
    pub(crate) fn clean_up(
        processor: &Arc<dyn ProcessorClock>,
        accounted: Duration,
    ) -> Result<Self, Errno> {
        Self::begin(processor, accounted, false, false)
    }

    /// A call begins, charged to the client dispatched where `charged`.
    fn begin(
        processor: &Arc<dyn ProcessorClock>,
        accounted: Duration,
        charged: bool,
        kept: bool,
    ) -> Result<Self, Errno> {
        let thread = atomos_syscall::thread::gettid()?;
        let clock = ClockId::ThreadCpuTime(thread);
        let began = processor.used(clock)?;
        Ok(Self {
            thread,
            clock,
            processor: Arc::clone(processor),
            began,
            began_at: Instant::now(),
            accounted,
            mark: Cell::new(kept.then_some(began)),
            // A call no client is charged is released from its start.
            released: Cell::new((!charged).then_some(began)),
        })
    }

    /// Where the call's account begins, once it is kept.
    pub(crate) fn mark(&self) -> Option<Duration> {
        self.mark.get()
    }

    /// Where the call's account begins: set now where it is not yet and
    /// the call used its part of the processor -- the thread's clock read
    /// only where the time that passed says it may have.
    pub(crate) fn mark_due(&self) -> Option<Duration> {
        if let Some(mark) = self.mark.get() {
            return Some(mark);
        }
        let most = self
            .processor
            .used_at_most(self.clock, self.began_at, self.began)
            .ok()?;
        if most.saturating_sub(self.began) < self.accounted {
            return None;
        }
        let now = self.used().ok()?;
        let due = now.saturating_sub(self.began) >= self.accounted;
        due.then(|| {
            self.mark.set(Some(now));
            now
        })
    }

    /// The dispatching thread's processor clock, which the tests read on
    /// their own: the clients read it through [`Call::used`].
    #[cfg(test)]
    pub(crate) fn clock(&self) -> ClockId {
        self.clock
    }

    /// The account kept from `at` on, as [`Call::mark_due`] keeps it once
    /// the call used its part: what the accounts' tests set where they
    /// say.
    #[cfg(test)]
    pub(crate) fn keep_from(&self, at: Duration) {
        self.mark.set(Some(at));
    }

    /// The processor time the calling thread used, read on the call's
    /// clock.
    ///
    /// # Errors
    ///
    /// What the clock answered where it could not be read.
    pub(crate) fn used(&self) -> Result<Duration, Errno> {
        self.processor.used(self.clock)
    }

    /// What the client is charged ends here: the call goes on with work
    /// that is not the client's -- the clean-up after clients gone. The
    /// thread's clock now, once; what it read at the first release after.
    pub(crate) fn release(&self) -> Duration {
        if let Some(released) = self.released.get() {
            return released;
        }
        let now = self.used().unwrap_or(self.began);
        self.released.set(Some(now));
        now
    }

    /// The call ended: the processor time it used, and the part of it the
    /// client dispatched is charged.
    pub(crate) fn end(&self) -> Measured {
        // The calling thread's own clock, which it read at the start:
        // there to be read again.
        let now = self.used().unwrap_or(self.began);
        let charged = self.released.get().unwrap_or(now);
        Measured {
            used: charged.saturating_sub(self.began),
            whole: now.saturating_sub(self.began),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use atomos_syscall::time::ClockId;
    use atomos_syscall_process::Errno;

    use super::{Call, Measured, ProcessorClock, ThreadClocks};

    /// A processor clock that moves only as the test moves it, and counts
    /// how often it was read.
    #[derive(Debug, Default)]
    struct Stepped {
        used: Mutex<Duration>,
        reads: Mutex<usize>,
    }

    impl Stepped {
        fn passes(&self, time: Duration) {
            *self.used.lock().expect("the clock") += time;
        }

        fn reads(&self) -> usize {
            *self.reads.lock().expect("the count")
        }
    }

    impl ProcessorClock for Stepped {
        fn used(&self, _: ClockId) -> Result<Duration, Errno> {
            *self.reads.lock().expect("the count") += 1;
            Ok(*self.used.lock().expect("the clock"))
        }
    }

    /// A clock of a thread that ended, as the kernel answers it.
    #[derive(Debug)]
    struct Ended;

    impl ProcessorClock for Ended {
        fn used(&self, _: ClockId) -> Result<Duration, Errno> {
            Err(Errno::SRCH)
        }
    }

    /// The part of a call after which its account is kept, as the clients
    /// hand it; every time the tests pass is a share or a multiple of it.
    const PART: Duration = crate::quota::ACCOUNTED_TIME;

    fn stepped() -> (Arc<Stepped>, Arc<dyn ProcessorClock>) {
        let clock = Arc::new(Stepped::default());
        let processor: Arc<dyn ProcessorClock> = Arc::<Stepped>::clone(&clock);
        (clock, processor)
    }

    /// Verifies: R22.33. Technique: boundary. Oracle: specification -- a
    /// call's account is kept once it used its part, from where the clock
    /// read it, and from its start where it is kept so.
    #[test]
    fn a_call_s_account_begins_once_it_used_its_part_and_at_its_start_where_kept() {
        let (clock, processor) = stepped();
        // Where the thread's clock stands as the call begins.
        let start = PART * 50;
        clock.passes(start);
        let call = Call::dispatch(&processor, PART, false).expect("begun");
        assert_eq!(call.mark(), None);
        clock.passes(
            PART.checked_sub(Duration::from_nanos(1))
                .expect("a part longer than a nanosecond"),
        );
        assert_eq!(call.mark_due(), None);
        clock.passes(Duration::from_nanos(1));
        let at = start + PART;
        assert_eq!(call.mark_due(), Some(at));
        // Set once: later handlers find it where it was set.
        clock.passes(PART);
        assert_eq!(call.mark_due(), Some(at));
        assert_eq!(call.mark(), Some(at));
        let kept = Call::dispatch(&processor, PART, true).expect("begun");
        assert_eq!(kept.mark(), Some(start + PART * 2));
    }

    /// Verifies: R22.33 (what the account costs a call that keeps to the
    /// protocol). Technique: state-transition. Oracle: the count of the
    /// thread clock's reads -- none at a handler's end while the time that
    /// passed bounds the call's below its part.
    #[test]
    fn the_thread_s_clock_is_read_at_a_handler_s_end_only_where_the_time_passed_reaches_the_part() {
        let call = Call::dispatch(
            &(Arc::new(ThreadClocks) as Arc<dyn ProcessorClock>),
            PART,
            false,
        )
        .expect("begun");
        // The kernel's clock: the call has used less than the time passed,
        // and none of it was its part yet.
        assert_eq!(call.mark_due(), None);
        let (clock, processor) = stepped();
        let call = Call::dispatch(&processor, PART, false).expect("begun");
        let reads = clock.reads();
        // A clock that cannot bound itself is read at each look.
        assert_eq!(call.mark_due(), None);
        assert_eq!(clock.reads(), reads + 1);
        // The kernel's bound: the time that passed since the start, no less
        // than what the thread used.
        let since = Instant::now();
        let began = PART * 100;
        let most = ThreadClocks
            .used_at_most(ClockId::Monotonic, since, began)
            .expect("bounded");
        let passed = since.elapsed();
        assert!(most >= began && most <= began + passed, "{most:?}");
    }

    /// Verifies: R22.33 (the clean-up after a dispatch is no client's).
    /// Technique: state-transition. Oracle: specification -- a dispatch is
    /// charged up to its release, a clean-up alone nothing; the whole call
    /// measured either way.
    #[test]
    fn a_dispatch_is_charged_to_its_release_and_a_clean_up_alone_nothing() {
        let (clock, processor) = stepped();
        // The dispatch's own time, then the clean-up's after its release,
        // each short of the part: no account is kept.
        let dispatched = PART / 20;
        let cleaned = PART / 12;
        let call = Call::dispatch(&processor, PART, false).expect("begun");
        clock.passes(dispatched);
        assert_eq!(call.release(), dispatched);
        clock.passes(cleaned);
        // A second release is the first's.
        assert_eq!(call.release(), dispatched);
        assert_eq!(
            call.end(),
            Measured {
                used: dispatched,
                whole: dispatched + cleaned,
            }
        );
        let unreleased = Call::dispatch(&processor, PART, false).expect("begun");
        let whole = PART / 30;
        clock.passes(whole);
        assert_eq!(unreleased.end(), Measured { used: whole, whole });
        let alone = Call::clean_up(&processor, PART).expect("begun");
        clock.passes(cleaned);
        assert_eq!(
            alone.end(),
            Measured {
                used: Duration::ZERO,
                whole: cleaned,
            }
        );
    }

    /// Verifies: R22.33. Technique: error guessing -- a thread's clock the
    /// kernel no longer reads. Oracle: specification -- such a call is
    /// counted as having used nothing, and its account never begins.
    #[test]
    fn a_call_whose_clock_cannot_be_read_used_nothing_and_is_never_accounted() {
        let processor: Arc<dyn ProcessorClock> = Arc::new(Ended);
        assert_eq!(
            Call::dispatch(&processor, PART, false).expect_err("unread"),
            Errno::SRCH
        );
        // A clock that ends under way: read as the call began.
        let (clock, stepped) = stepped();
        let call = Call::dispatch(&stepped, Duration::ZERO, false).expect("begun");
        let call = Call {
            processor: Arc::new(Ended),
            ..call
        };
        clock.passes(PART);
        assert_eq!(call.mark_due(), None);
        assert_eq!(call.release(), Duration::ZERO);
        assert_eq!(
            call.end(),
            Measured {
                used: Duration::ZERO,
                whole: Duration::ZERO,
            }
        );
    }
}
