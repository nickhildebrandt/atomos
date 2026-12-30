// SPDX-License-Identifier: MIT OR Apache-2.0

//! The one reading of now (§5d rule 28): the kernel's clocks of elapsed
//! time, read through one seam, and the pauses a wait takes.
//!
//! Whatever counts time that passes -- a wait that asks again until a bound
//! it keeps, a loop's timers, a screen's vertical blanks -- reads it from a
//! [`Now`]: in a program the kernel's clocks, [`Monotonic`]; in a test a
//! clock that only the test moves, [`Moved`]. A wait that also pauses
//! between its questions takes its pauses through the same seam, a
//! [`Clock`], so that a test's clock moves by the pauses as by the asking.
//! So a test holds a bound to the question it falls on, however loaded the
//! machine it runs on is (§5d rule 45): a bound the code keeps is held by
//! its cause, never by the run queue of a shared machine.
//!
//! One reading has three forms, which a moved clock moves together:
//!
//! - [`Now::now`], the monotonic clock as [`Instant`], which the standard
//!   library's waits and channels take;
//! - [`Now::monotonic`], the same clock as the kernel says it: the time
//!   since its start, to the nanosecond, which a page flip, an input event
//!   and a timer descriptor are stamped in and an [`Instant`] hides;
//! - [`Now::boot`], `CLOCK_BOOTTIME`, the time since the machine booted,
//!   which counts the time it was suspended as well: what a timer reads
//!   that must expire across a suspend -- a lease, a protocol's idle
//!   timeout.
//!
//! A caller chooses the clock by the reading it asks for: the time the
//! machine was awake by [`Now::now`] or [`Now::monotonic`], the time since
//! it booted by [`Now::boot`]. A [`Deadline`] is reckoned on the first.
//!
//! A wait written over the seam, asking every second for at most a minute:
//! a program hands it [`Monotonic`], and a test a [`Moved`] clock, on which
//! the minute passes without a second slept:
//!
//! ```
//! use std::time::Duration;
//!
//! use atomos_monotonic::{Clock, Deadline, Moved, Pausing};
//!
//! /// Whether `ready` held within a minute, asked every second on `clock`.
//! fn settled(clock: &dyn Clock, mut ready: impl FnMut() -> bool) -> bool {
//!     let deadline = Deadline::after(clock, Duration::from_secs(60));
//!     while !ready() {
//!         if deadline.passed() {
//!             return false;
//!         }
//!         clock.pause(Duration::from_secs(1), Pausing::RemoteBackoff);
//!     }
//!     true
//! }
//!
//! let clock = Moved::new();
//! let mut asked = 0;
//! assert!(settled(&clock, || {
//!     asked += 1;
//!     asked == 3
//! }));
//! assert_eq!(clock.passed(), Duration::from_secs(2));
//! assert!(!settled(&clock, || false));
//! assert_eq!(clock.passed(), Duration::from_secs(62));
//! ```

#![forbid(unsafe_code)]

use std::fmt::Debug;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use atomos_syscall::time::{ClockId, Timespec, clock_gettime};
use atomos_syscall_process::Errno;

/// The time now, on the kernel's clocks of elapsed time: one seam for each
/// of their readings, so that a test's clock moves them all together.
///
/// A reading in the kernel's form is compared with what the kernel stamps:
///
/// ```
/// use std::time::Duration;
///
/// use atomos_monotonic::{Moved, Now};
///
/// /// How long ago the kernel stamped an event at `stamp`, on `clock`.
/// fn age(clock: &dyn Now, stamp: Duration) -> Result<Duration, atomos_syscall_process::Errno> {
///     Ok(clock.monotonic()?.saturating_sub(stamp))
/// }
///
/// let clock = Moved::new();
/// let stamp = clock.monotonic().expect("a moved clock");
/// clock.advance(Duration::from_micros(7));
/// assert_eq!(age(&clock, stamp), Ok(Duration::from_micros(7)));
/// ```
pub trait Now: Debug {
    /// The monotonic clock now, `CLOCK_MONOTONIC` as [`Instant`] reads it:
    /// never earlier than an earlier reading, the time suspended left out.
    fn now(&self) -> Instant;

    /// The same clock now as the kernel says it, the time since its start:
    /// the value the kernel stamps a page flip, an input event and a
    /// timer's expiry with.
    ///
    /// # Errors
    ///
    /// Where the kernel would not say it.
    fn monotonic(&self) -> Result<Duration, Errno>;

    /// The boot clock now, `CLOCK_BOOTTIME`: the time since the machine
    /// booted, the time it was suspended included.
    ///
    /// # Errors
    ///
    /// Where the kernel would not say it.
    fn boot(&self) -> Result<Duration, Errno>;
}

/// What a pause taken on a [`Clock`] is, as §5d rule 44 names its class:
/// the seam's own sleep says each at a statement of its own, so the
/// caller's class is the one the rules read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pausing {
    /// A peer across a network or a bus -- a machine, a member of a
    /// cluster, a TPM -- asked again after the pause: it says nothing when
    /// it is ready.
    RemoteBackoff,
    /// The time is a test's subject: a window in which nothing is to
    /// happen, a slow peer, a load.
    TestSubject,
}

/// The time a wait is counted in: the clock it reads, and the pause between
/// two of its questions. One seam for both, so that a test's clock moves by
/// the pauses as by the asking.
pub trait Clock: Now {
    /// Wait for `pause`, a pause of the class `pausing`.
    fn pause(&self, pause: Duration, pausing: Pausing);
}

/// The machine's own clocks: the kernel's `CLOCK_MONOTONIC` and
/// `CLOCK_BOOTTIME`, and a sleep of the thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Monotonic;

impl Now for Monotonic {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn monotonic(&self) -> Result<Duration, Errno> {
        clock_gettime(ClockId::Monotonic).and_then(elapsed)
    }

    fn boot(&self) -> Result<Duration, Errno> {
        clock_gettime(ClockId::Boottime).and_then(elapsed)
    }
}

/// `time`, read of a clock of elapsed time, as the time since its start.
///
/// # Errors
///
/// [`Errno::RANGE`] for a value that is no such time -- seconds below
/// nought, nanoseconds outside 0 to 10^9 - 1 --, which no such clock of the
/// kernel's reads.
fn elapsed(time: Timespec) -> Result<Duration, Errno> {
    match (u64::try_from(time.tv_sec), u32::try_from(time.tv_nsec)) {
        (Ok(seconds), Ok(nanoseconds)) if nanoseconds < NANOSECONDS_PER_SECOND => {
            Ok(Duration::new(seconds, nanoseconds))
        }
        _ => Err(Errno::RANGE),
    }
}

/// Nanoseconds in a second: the first a reading's nanoseconds may not be.
const NANOSECONDS_PER_SECOND: u32 = 1_000_000_000;

impl Clock for Monotonic {
    fn pause(&self, pause: Duration, pausing: Pausing) {
        match pausing {
            Pausing::RemoteBackoff => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "remote backoff: a peer across a network or a bus asked again after \
                              the pause its caller names, which says nothing when it is ready"
                )]
                std::thread::sleep(pause);
            }
            Pausing::TestSubject => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "test subject: the window, the slow peer or the load its caller's \
                              test makes of this time"
                )]
                std::thread::sleep(pause);
            }
        }
    }
}

/// A clock that moves only when it is told to: by a pause, by whatever a
/// test says took time ([`Moved::advance`]), and, its boot clock alone, by
/// a suspend ([`Moved::suspend`]). It never sleeps.
///
/// Its [`Instant`] starts at the moment it was made; its readings in the
/// kernel's form start at [`Moved::ORIGIN`]. It counts at most `u64::MAX`
/// nanoseconds, some 584 years, and stands there. It may be shared between
/// threads, behind an [`Arc`], one moving it while another reads it: each
/// reading is of one count, never earlier than one before it, and a boot
/// reading taken while another thread moves the clock adds two counts read
/// one after the other.
#[derive(Debug)]
pub struct Moved {
    /// Where its [`Instant`] started.
    origin: Instant,
    /// How far it has moved, in nanoseconds, the machine awake: every
    /// reading.
    awake: AtomicU64,
    /// How far the boot clock alone has moved besides, in nanoseconds, the
    /// machine suspended.
    asleep: AtomicU64,
}

impl Moved {
    /// Where a moved clock's readings in the kernel's form start, the
    /// monotonic and the boot clock's alike: a thousand seconds, so that no
    /// time a test reads is near nought, where a wrong subtraction would
    /// hide.
    pub const ORIGIN: Duration = Duration::from_secs(1000);

    /// The least step a clock tells, one nanosecond: how far short of a
    /// deadline a test stands its moved clock, and the step that then
    /// reaches the deadline -- a deadline is exact to the nanosecond, and
    /// nothing fires a step before it.
    pub const LEAST_STEP: Duration = Duration::from_nanos(1);

    /// A clock at an instant of its own, its kernel readings at
    /// [`Moved::ORIGIN`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
            awake: AtomicU64::new(0),
            asleep: AtomicU64::new(0),
        }
    }

    /// Every reading of the clock `by` later, as if something took that
    /// long.
    pub fn advance(&self, by: Duration) {
        moved_on(&self.awake, by);
    }

    /// The machine suspended for `by`: the boot clock `by` later, the
    /// monotonic clock where it was, as the kernel counts a suspend.
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use atomos_monotonic::{Moved, Now};
    ///
    /// let clock = Moved::new();
    /// clock.suspend(Duration::from_secs(600));
    /// assert_eq!(clock.monotonic(), Ok(Moved::ORIGIN));
    /// assert_eq!(clock.boot(), Ok(Moved::ORIGIN + Duration::from_secs(600)));
    /// assert_eq!(clock.passed(), Duration::ZERO);
    /// ```
    pub fn suspend(&self, by: Duration) {
        moved_on(&self.asleep, by);
    }

    /// How far its monotonic clock has moved since it started.
    #[must_use]
    pub fn passed(&self) -> Duration {
        // Ordering: Relaxed -- a test clock's count, read alone; no other
        // memory is published through it.
        Duration::from_nanos(self.awake.load(Ordering::Relaxed))
    }
}

/// `counter`, in nanoseconds, moved on by `by`, standing at its end where
/// it would count further.
fn moved_on(counter: &AtomicU64, by: Duration) {
    let by = u64::try_from(by.as_nanos()).unwrap_or(u64::MAX);
    // Ordering: Relaxed -- a test clock's count; the read-modify-write
    // alone keeps every move, and no other memory is published through it.
    counter.update(Ordering::Relaxed, Ordering::Relaxed, |was| {
        was.saturating_add(by)
    });
}

impl Default for Moved {
    fn default() -> Self {
        Self::new()
    }
}

impl Now for Moved {
    fn now(&self) -> Instant {
        // At most u64::MAX nanoseconds past a reading of the kernel's: an
        // `Instant` counts seconds in an i64, which that never reaches.
        self.origin + self.passed()
    }

    fn monotonic(&self) -> Result<Duration, Errno> {
        // Nought and u64::MAX nanoseconds past a thousand seconds: within
        // what a `Duration` counts.
        Ok(Self::ORIGIN + self.passed())
    }

    fn boot(&self) -> Result<Duration, Errno> {
        // Ordering: Relaxed -- a test clock's count, read alone; no other
        // memory is published through it.
        let asleep = Duration::from_nanos(self.asleep.load(Ordering::Relaxed));
        // Twice that at most: within it too.
        Ok(Self::ORIGIN + self.passed() + asleep)
    }
}

impl Clock for Moved {
    fn pause(&self, pause: Duration, _: Pausing) {
        self.advance(pause);
    }
}

/// A clock shared on one thread is the clock it shares.
impl<C: Now + ?Sized> Now for Rc<C> {
    fn now(&self) -> Instant {
        (**self).now()
    }

    fn monotonic(&self) -> Result<Duration, Errno> {
        (**self).monotonic()
    }

    fn boot(&self) -> Result<Duration, Errno> {
        (**self).boot()
    }
}

/// A clock shared between threads is the clock it shares.
impl<C: Now + ?Sized> Now for Arc<C> {
    fn now(&self) -> Instant {
        (**self).now()
    }

    fn monotonic(&self) -> Result<Duration, Errno> {
        (**self).monotonic()
    }

    fn boot(&self) -> Result<Duration, Errno> {
        (**self).boot()
    }
}

/// The moment a wait ends, on a clock: what is left of it, and whether it
/// has passed, as that clock reads now.
///
/// ```
/// use std::time::Duration;
///
/// use atomos_monotonic::{Deadline, Moved};
///
/// let clock = Moved::new();
/// let deadline = Deadline::after(&clock, Duration::from_secs(5));
/// clock.advance(Duration::from_secs(2));
/// assert_eq!(deadline.left(), Duration::from_secs(3));
/// assert!(!deadline.passed());
/// clock.advance(Duration::from_secs(3));
/// assert!(deadline.passed());
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Deadline<'clock> {
    /// The clock it is reckoned on.
    clock: &'clock dyn Now,
    /// The moment, on that clock; none where it lies beyond what an
    /// [`Instant`] counts, and never comes.
    at: Option<Instant>,
}

impl<'clock> Deadline<'clock> {
    /// The moment `within` from now on `clock`.
    #[must_use]
    pub fn after(clock: &'clock dyn Now, within: Duration) -> Self {
        Self {
            clock,
            at: clock.now().checked_add(within),
        }
    }

    /// The moment `at`, an instant of `clock`'s: a deadline another
    /// interface hands over as an [`Instant`].
    #[must_use]
    pub fn at(clock: &'clock dyn Now, at: Instant) -> Self {
        Self {
            clock,
            at: Some(at),
        }
    }

    /// What is left of it now: nought once it has passed, and
    /// [`Duration::MAX`] where it never comes.
    #[must_use]
    pub fn left(self) -> Duration {
        self.at.map_or(Duration::MAX, |at| {
            at.saturating_duration_since(self.clock.now())
        })
    }

    /// Whether it has come: nothing is left of it.
    #[must_use]
    pub fn passed(self) -> bool {
        self.left().is_zero()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_syscall::time::{ClockId, Timespec, clock_gettime};
    use atomos_syscall_process::Errno;
    use proptest::prelude::*;

    use super::{Clock, Deadline, Monotonic, Moved, Now, Pausing};

    /// A pause the machine's own clock is made to take, brief so that the
    /// test is.
    const BRIEF: Duration = Duration::from_millis(5);

    /// A moved clock's `reading` past its origin.
    fn past_origin(reading: Result<Duration, Errno>) -> Duration {
        reading
            .expect("a moved clock")
            .checked_sub(Moved::ORIGIN)
            .expect("at its origin or past it")
    }

    /// The moved clock's kernel readings, monotonic and boot, past its
    /// origin.
    fn kernel_past_origin(clock: &dyn Now) -> (Duration, Duration) {
        (past_origin(clock.monotonic()), past_origin(clock.boot()))
    }

    mod machine {
        use std::time::Duration;

        use super::{
            BRIEF, Clock, ClockId, Errno, Monotonic, Now, Pausing, Timespec, clock_gettime,
        };
        use crate::elapsed;

        /// Verifies: M0.217. Technique: boundary. Oracle: specification (`clock_nanosleep(2)`).
        #[test]
        fn the_machine_s_clock_moves_by_at_least_its_pause() {
            let before = Monotonic.now();
            let kernel_before = Monotonic.monotonic().expect("the clock");
            Monotonic.pause(BRIEF, Pausing::TestSubject);
            assert!(Monotonic.now().duration_since(before) >= BRIEF);
            let kernel_after = Monotonic.monotonic().expect("the clock");
            assert!(kernel_after.saturating_sub(kernel_before) >= BRIEF);
        }

        /// A reading of the machine's clock.
        type Reading = fn() -> Result<Duration, Errno>;

        /// Verifies: M0.217. Technique: partition. Oracle: specification (`clock_gettime(2)`).
        #[test]
        fn the_machine_s_readings_are_the_kernel_s_clocks() {
            let readings: [(ClockId, Reading); 2] = [
                (ClockId::Monotonic, || Monotonic.monotonic()),
                (ClockId::Boottime, || Monotonic.boot()),
            ];
            for (clock, read) in readings {
                let kernel = || {
                    let time = clock_gettime(clock).expect("the clock");
                    Duration::new(
                        u64::try_from(time.tv_sec).expect("seconds since the start"),
                        u32::try_from(time.tv_nsec).expect("nanoseconds below a second"),
                    )
                };
                let before = kernel();
                let read = read().expect("the clock");
                let after = kernel();
                assert!((before..=after).contains(&read), "{clock:?}");
            }
        }

        /// Verifies: M0.217. Technique: boundary. Oracle: specification (`clock_gettime(2)`: `CLOCK_BOOTTIME` counts a suspend).
        #[test]
        fn the_boot_clock_is_never_behind_the_monotonic_one() {
            let monotonic = Monotonic.monotonic().expect("the clock");
            let boot = Monotonic.boot().expect("the clock");
            assert!(boot >= monotonic, "{boot:?} {monotonic:?}");
        }

        /// Verifies: M0.217. Technique: boundary. Oracle: specification.
        #[test]
        fn a_reading_is_the_time_since_its_clock_s_start_or_none() {
            let at = |tv_sec, tv_nsec| elapsed(Timespec { tv_sec, tv_nsec });
            assert_eq!(at(0, 0), Ok(Duration::ZERO));
            assert_eq!(at(3, 999_999_999), Ok(Duration::new(3, 999_999_999)));
            assert_eq!(
                at(i64::MAX, 0),
                Ok(Duration::from_secs(i64::MAX.unsigned_abs()))
            );
            // Before the start, or nanoseconds a second or more, or below
            // nought: no time since the start.
            assert_eq!(at(-1, 0), Err(Errno::RANGE));
            assert_eq!(at(0, 1_000_000_000), Err(Errno::RANGE));
            assert_eq!(at(0, -1), Err(Errno::RANGE));
        }
    }

    mod moved {
        use std::rc::Rc;
        use std::sync::Arc;
        use std::time::Duration;

        use super::{Clock, Moved, Now, Pausing, kernel_past_origin};

        /// Verifies: M0.217. Technique: state-transition. Oracle: specification.
        #[test]
        fn a_moved_clock_moves_every_reading_by_its_pauses_and_advances_alone() {
            let clock = Moved::default();
            let started = clock.now();
            assert_eq!(clock.passed(), Duration::ZERO);
            assert_eq!(kernel_past_origin(&clock), (Duration::ZERO, Duration::ZERO));
            clock.pause(Duration::from_secs(15), Pausing::TestSubject);
            clock.advance(Duration::from_secs(45));
            clock.pause(Duration::from_nanos(1), Pausing::TestSubject);
            let moved = Duration::from_secs(60) + Duration::from_nanos(1);
            assert_eq!(clock.now().duration_since(started), moved);
            assert_eq!(clock.passed(), moved);
            assert_eq!(kernel_past_origin(&clock), (moved, moved));
            // Read again, it has not moved by itself.
            assert_eq!(clock.now().duration_since(started), moved);
            assert_eq!(kernel_past_origin(&clock), (moved, moved));
        }

        /// Verifies: M0.217. Technique: partition. Oracle: specification.
        #[test]
        fn a_suspend_moves_the_boot_clock_alone() {
            let clock = Moved::new();
            let started = clock.now();
            clock.advance(Duration::from_secs(1));
            clock.suspend(Duration::from_mins(10));
            clock.advance(Duration::from_secs(1));
            assert_eq!(clock.now().duration_since(started), Duration::from_secs(2));
            assert_eq!(clock.passed(), Duration::from_secs(2));
            assert_eq!(
                kernel_past_origin(&clock),
                (Duration::from_secs(2), Duration::from_secs(602))
            );
        }

        /// Verifies: M0.217. Technique: boundary. Oracle: specification.
        #[test]
        fn a_moved_clock_stands_at_the_end_of_its_count() {
            let clock = Moved::new();
            let started = clock.now();
            let end = Duration::from_nanos(u64::MAX);
            clock.advance(Duration::MAX);
            clock.pause(Duration::from_secs(1), Pausing::TestSubject);
            clock.suspend(Duration::MAX);
            clock.suspend(Duration::from_secs(1));
            assert_eq!(clock.passed(), end);
            assert_eq!(clock.now().duration_since(started), end);
            assert_eq!(kernel_past_origin(&clock), (end, end + end));
        }

        /// Verifies: M0.217. Technique: partition. Oracle: specification.
        #[test]
        fn a_shared_clock_is_the_clock_it_shares() {
            let on_one_thread = Rc::new(Moved::new());
            let shared: Rc<dyn Now> = on_one_thread.clone();
            on_one_thread.advance(Duration::from_secs(3));
            on_one_thread.suspend(Duration::from_secs(4));
            assert_eq!(shared.now(), on_one_thread.now());
            assert_eq!(
                kernel_past_origin(&shared),
                kernel_past_origin(&*on_one_thread)
            );
            // Between threads, moved by one and read by another.
            let between = Arc::new(Moved::new());
            let mover = Arc::clone(&between);
            std::thread::spawn(move || {
                mover.advance(Duration::from_secs(5));
                mover.suspend(Duration::from_secs(6));
            })
            .join()
            .expect("the thread that moved it");
            assert_eq!(
                kernel_past_origin(&between),
                (Duration::from_secs(5), Duration::from_secs(11))
            );
            assert_eq!(between.now(), Moved::now(&between));
        }
    }

    mod deadline {
        use std::time::{Duration, Instant};

        use super::{Deadline, Monotonic, Moved, Now};

        /// Verifies: M0.217. Technique: boundary. Oracle: specification.
        #[test]
        fn a_deadline_counts_down_to_nought_and_has_passed_from_its_moment_on() {
            let clock = Moved::new();
            let deadline = Deadline::after(&clock, Duration::from_secs(10));
            assert_eq!(deadline.left(), Duration::from_secs(10));
            clock.advance(Duration::new(9, 999_999_999));
            assert_eq!(deadline.left(), Duration::from_nanos(1));
            assert!(!deadline.passed());
            clock.advance(Duration::from_nanos(1));
            assert_eq!(deadline.left(), Duration::ZERO);
            assert!(deadline.passed());
            clock.advance(Duration::from_secs(1));
            assert_eq!(deadline.left(), Duration::ZERO);
            assert!(deadline.passed());
        }

        /// Verifies: M0.217. Technique: boundary. Oracle: specification.
        #[test]
        fn a_deadline_of_nought_has_passed_at_once() {
            let clock = Moved::new();
            let deadline = Deadline::after(&clock, Duration::ZERO);
            assert_eq!(deadline.left(), Duration::ZERO);
            assert!(deadline.passed());
        }

        /// Verifies: M0.217. Technique: boundary. Oracle: specification.
        #[test]
        fn a_deadline_beyond_the_clock_never_comes() {
            let clock = Moved::new();
            let deadline = Deadline::after(&clock, Duration::MAX);
            clock.advance(Duration::MAX);
            assert_eq!(deadline.left(), Duration::MAX);
            assert!(!deadline.passed());
        }

        /// Verifies: M0.217. Technique: partition. Oracle: specification.
        #[test]
        fn a_deadline_handed_over_as_an_instant_is_reckoned_on_its_clock() {
            let clock = Moved::new();
            let ahead = Deadline::at(&clock, clock.now() + Duration::from_secs(3));
            let behind = Deadline::at(&clock, clock.now());
            clock.advance(Duration::from_secs(1));
            assert_eq!(ahead.left(), Duration::from_secs(2));
            assert!(behind.passed());
            // On the machine's clock, an instant gone by has passed.
            assert!(Deadline::at(&Monotonic, Instant::now()).passed());
            assert!(!Deadline::after(&Monotonic, Duration::from_hours(1)).passed());
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: M0.217. Technique: property. Oracle: specification.
        ///
        /// Whatever moves a moved clock moves its readings by as much: its
        /// pauses and advances every reading, its suspends the boot clock
        /// alone, each sum standing at the end of the count.
        #[test]
        fn every_reading_of_a_moved_clock_moves_by_what_moved_it(
            moves in proptest::collection::vec((0..3_u8, any::<u64>()), 0..16)
        ) {
            let clock = Moved::new();
            let started = clock.now();
            let (mut moved, mut suspended) = (0_u64, 0_u64);
            for (how, nanoseconds) in moves {
                let by = Duration::from_nanos(nanoseconds);
                match how {
                    0 => clock.advance(by),
                    1 => clock.pause(by, Pausing::TestSubject),
                    _ => clock.suspend(by),
                }
                if how == 2 {
                    suspended = suspended.saturating_add(nanoseconds);
                } else {
                    moved = moved.saturating_add(nanoseconds);
                }
            }
            let moved = Duration::from_nanos(moved);
            let suspended = Duration::from_nanos(suspended);
            prop_assert_eq!(clock.passed(), moved);
            prop_assert_eq!(clock.now().duration_since(started), moved);
            prop_assert_eq!(kernel_past_origin(&clock), (moved, moved + suspended));
        }

        /// Verifies: M0.217. Technique: property. Oracle: specification.
        ///
        /// What is left of a deadline is what it was given less what has
        /// passed, nought at least; it has passed once that is nought.
        #[test]
        fn what_is_left_of_a_deadline_is_its_time_less_what_passed(
            within in any::<u64>(),
            passing in any::<u64>(),
        ) {
            let clock = Moved::new();
            let deadline = Deadline::after(&clock, Duration::from_nanos(within));
            clock.advance(Duration::from_nanos(passing));
            prop_assert_eq!(
                deadline.left(),
                Duration::from_nanos(within.saturating_sub(passing))
            );
            prop_assert_eq!(deadline.passed(), passing >= within);
        }
    }
}
