// SPDX-License-Identifier: Apache-2.0

//! The machine's clocks as the atomos Desktop watches them, rather than
//! polls them (the rulebook's R21.1, R22.4 and R22.5; [decision
//! 0331](../../../docs/decisions/0331-the-desktop-s-one-system-clock-and-the-locale-s-conventions.md)):
//!
//! - **the wall clock** by a `timerfd` on `CLOCK_REALTIME`, set absolute
//!   with `TFD_TIMER_CANCEL_ON_SET` ([`Wall`]): to the next whole minute or
//!   second, so that a clock face wakes its process once a period, as
//!   gnome-desktop's `GnomeWallClock` did, or to one instant, as the alarm
//!   service's next change of state; either way the kernel wakes the
//!   process at once when the time is set (`ECANCELED`);
//! - **the time since boot** by a `timerfd` on `CLOCK_BOOTTIME` for each
//!   [`Deadline`]: it counts the time the machine slept, so a timer that
//!   ended during sleep rings on resume;
//! - **the zone** by a file monitor on `/etc/localtime`, which every change
//!   of zone replaces, read again off the main thread (R12.4).
//!
//! What happens is told to the one listener the owner gives the clock, as
//! an [`Event`]; what could not be done is told the same way, as a
//! [`Fault`], which the owner says where it says things -- the clock writes
//! nothing itself. A fixed clock ([`SystemClock::fixed`]) stands at an
//! instant until a test moves it ([`SystemClock::pass`]), meets what is
//! armed as it moves, and is set and changes its zone as the system's
//! would, so that a test sees the same time on every run.
//!
//! The clock is GLib's and GIO's, never GTK's: the alarm service, which
//! links no GTK (decision 0138), watches the same clocks as the shell's top
//! bar and the Clocks.
//!
//! A test's fixed clock, an hour after boot, with a deadline a minute
//! later, met as the test moves the clock on:
//!
//! ```
//! use std::cell::Cell;
//! use std::rc::Rc;
//! use std::time::Duration;
//!
//! use atomos_system_clock::SystemClock;
//! use jiff::Timestamp;
//! use jiff::tz::TimeZone;
//!
//! let booted = Duration::from_secs(3_600);
//! let clock = SystemClock::fixed(Timestamp::UNIX_EPOCH, booted, TimeZone::UTC, |_| {});
//! let rung = Rc::new(Cell::new(false));
//! let ringing = Rc::clone(&rung);
//! let _deadline = clock
//!     .deadline(Some(booted + Duration::from_secs(60)), move || ringing.set(true))
//!     .expect("a fixed clock's deadline");
//! clock.pass(Duration::from_secs(59));
//! assert!(!rung.get());
//! clock.pass(Duration::from_secs(1));
//! assert!(rung.get());
//! ```

#![forbid(unsafe_code)]

mod timer;
mod zone;

use std::cell::{Cell, RefCell};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::rc::{Rc, Weak};
use std::time::Duration;

use atomos_syscall::time::{ClockId, TimerfdClockId};
use gio::prelude::*;
use jiff::tz::TimeZone;
use jiff::{Timestamp, ZonedDateTime};

/// How often a wall clock that ticks ticks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Period {
    /// On every whole second: a face that shows seconds.
    Second,
    /// On every whole minute.
    Minute,
}

impl Period {
    /// The period that shows `seconds`: every second where they are shown,
    /// else every minute.
    #[must_use]
    pub const fn showing(seconds: bool) -> Self {
        if seconds { Self::Second } else { Self::Minute }
    }

    /// The period's length in seconds.
    #[must_use]
    pub const fn seconds(self) -> i64 {
        match self {
            Self::Second => 1,
            Self::Minute => 60,
        }
    }

    /// The first whole period after `now`, in seconds since the epoch:
    /// where a tick is due.
    #[must_use]
    pub const fn after(self, now: i64) -> i64 {
        let length = self.seconds();
        (now.div_euclid(length) + 1) * length
    }
}

/// What the wall clock's timer is set to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Wall {
    /// Nothing: the timer is disarmed, though a setting of the time is
    /// still told.
    #[default]
    Off,
    /// Every whole period, set again each time it comes and each time the
    /// time is set.
    Every(Period),
    /// One instant, once: an instant already past comes at once, as the
    /// kernel's absolute timer does -- also where the time is set past it.
    At(Timestamp),
}

/// The line an owner says in its journal when the zone changed
/// ([`Event::Zone`]): the zone by its name in the time zone database, as
/// the zone's file names it, so that one change reads the same in every
/// program that follows it.
#[must_use]
pub fn zone_change_said(zone: &TimeZone) -> String {
    format!(
        "the machine's zone is now {}",
        zone.iana_name().unwrap_or("a zone of no name")
    )
}

/// What a clock tells its listener.
#[derive(Debug)]
pub enum Event {
    /// The wall clock's timer came: a tick of [`Wall::Every`], or the
    /// instant of [`Wall::At`].
    Wall,
    /// The wall clock was set: by a person, an administrator or the time
    /// service's step.
    WallSet,
    /// The zone changed; [`SystemClock::zone`] holds the new one.
    Zone,
    /// Something could not be done, which the owner says.
    Fault(Fault),
}

atomos_error::error! {
    /// What a clock could not do; it goes on without it.
    #[derive(Debug)]
    pub enum Fault {
        /// A timer could not be set: what it was set for does not come until
        /// it is set again.
        #[error("a clock's timer could not be set")]
        Arm(#[source] std::io::Error),
        /// A timer's read failed; it is taken for the time having come, so that
        /// nothing waits for a timer that will not fire.
        #[error("a clock's timer could not be read")]
        Read(#[source] std::io::Error),
        /// The zone's file is not watched: the zone stays as it is.
        #[error("the zone of the machine is not watched")]
        Unwatched(#[source] glib::Error),
        /// The zone could not be read: the zone stays as it is.
        #[error("the zone of the machine could not be read")]
        Zone(#[source] jiff::Error),
        /// The zone's reader panicked: the zone stays as it is.
        #[error("the zone of the machine could not be read: its reader panicked")]
        Panicked,
    }
}

atomos_error::error! {
    /// Why a clock could not be made or read.
    #[derive(Debug)]
    pub enum Error {
        /// The kernel refused a timer.
        #[error("a timer of the kernel could not be made")]
        Timer(#[source] std::io::Error),
        /// The kernel would not say the time since boot.
        #[error("the time since boot could not be read")]
        Boot(#[source] std::io::Error),
    }
}

/// What is told when something happens.
type Listener = Box<dyn Fn(Event)>;

/// What a deadline does when it comes.
type Then = Rc<dyn Fn()>;

/// A deadline of a fixed clock's.
struct Pending {
    /// Which deadline it is, so that its handle can set it and take it
    /// back.
    identifier: u64,
    /// The time since boot it is due at; none while it is disarmed.
    at: Option<Duration>,
    /// What it does when it is.
    then: Then,
}

/// A clock that stands until a test moves it.
struct Fixed {
    /// The wall clock.
    wall: Cell<Timestamp>,
    /// The time since boot.
    since_boot: Cell<Duration>,
    /// Whether the time since boot is refused, as a kernel that would not
    /// say it refuses it.
    refused: Cell<bool>,
    /// The deadlines, in the order they were made.
    pending: RefCell<Vec<Pending>>,
    /// The identifier of the next deadline.
    next_identifier: Cell<u64>,
}

/// Where a clock's time comes from.
enum Source {
    /// The kernel's clocks: the wall clock's timer, which the clock sets.
    System(OwnedFd),
    /// A test's.
    Fixed(Fixed),
}

/// The state a clock and the main loop's watches share.
struct Inner {
    /// How many reads of the zone were begun: a read applies only where no
    /// later one was begun, so that reads that end out of order do not set
    /// back the zone.
    zone_reads: Cell<u64>,
    /// Where the time comes from.
    source: Source,
    /// The machine's zone, as last read or set.
    zone: RefCell<TimeZone>,
    /// What the wall clock's timer is set to.
    wall: Cell<Wall>,
    /// Who is told.
    listener: Listener,
    /// The main loop's watch on the wall clock's timer, while it lasts.
    watch: RefCell<Option<glib::SourceId>>,
    /// The watch on the zone's file, while it lasts.
    monitor: RefCell<Option<gio::FileMonitor>>,
}

impl Inner {
    /// Tells the listener `event`, outside every borrow of the state, so
    /// that it may set the clock again.
    fn tell(&self, event: Event) {
        (self.listener)(event);
    }

    /// Sets the system's wall clock's timer to what [`Inner::wall`] holds,
    /// from `now` on; a failure is told.
    fn arm(&self, timer: &OwnedFd, now: i64) {
        if let Err(fault) = timer::arm_wall(timer, self.wall.get(), now) {
            self.tell(Event::Fault(fault));
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Some(watch) = self.watch.take() {
            timer::ended(&watch);
        }
        if let Some(monitor) = self.monitor.take() {
            monitor.cancel();
        }
    }
}

/// The machine's clocks, watched; cloned, the same clocks.
#[derive(Clone)]
pub struct SystemClock {
    /// The state, shared with the main loop's watches.
    inner: Rc<Inner>,
}

impl std::fmt::Debug for SystemClock {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let source = match &self.inner.source {
            Source::System(_) => "system",
            Source::Fixed(_) => "fixed",
        };
        formatter
            .debug_struct("SystemClock")
            .field("source", &source)
            .field("zone", &self.inner.zone.borrow().iana_name())
            .field("wall", &self.inner.wall.get())
            .finish_non_exhaustive()
    }
}

impl SystemClock {
    /// The system's clocks, in `zone` until the zone's file says another,
    /// telling `listener` what happens: the wall clock's timer made and
    /// [`Wall::Off`], and the zone's file watched. A caller that cannot
    /// read the zone where it starts -- on a main loop that draws -- starts
    /// in UTC and has it read ([`SystemClock::reread_zone`]).
    ///
    /// # Errors
    ///
    /// [`Error::Timer`] where the kernel refuses the wall clock's timer.
    pub fn system(zone: TimeZone, listener: impl Fn(Event) + 'static) -> Result<Self, Error> {
        let timer = timer::made(TimerfdClockId::Realtime)?;
        // Disarmed, the timer still tells a setting of the time.
        timer::set_wall(&timer, None).map_err(|errno| Error::Timer(errno.into()))?;
        // The watch reads a descriptor of its own, which it closes with
        // itself and sets the timer by; the clock keeps the other.
        let read = timer.try_clone().map_err(Error::Timer)?;
        let inner = Rc::new(Inner {
            zone_reads: Cell::new(0),
            source: Source::System(timer),
            zone: RefCell::new(zone),
            wall: Cell::new(Wall::Off),
            listener: Box::new(listener),
            watch: RefCell::new(None),
            monitor: RefCell::new(None),
        });
        let weak = Rc::downgrade(&inner);
        let watch =
            glib_unix::unix_fd_add_local(read.as_raw_fd(), glib::IOCondition::IN, move |_, _| {
                weak.upgrade().map_or(glib::ControlFlow::Break, |inner| {
                    wall_fired(&inner, &read, timer::read(&read));
                    glib::ControlFlow::Continue
                })
            });
        inner.watch.replace(Some(watch));
        let monitor = zone::monitored(&inner, zone::file_monitor(zone::LOCALTIME));
        inner.monitor.replace(monitor);
        Ok(Self { inner })
    }

    /// A fixed clock at `wall` and `since_boot`, in `zone`, telling
    /// `listener` what happens as a test moves it.
    #[must_use]
    pub fn fixed(
        wall: Timestamp,
        since_boot: Duration,
        zone: TimeZone,
        listener: impl Fn(Event) + 'static,
    ) -> Self {
        Self {
            inner: Rc::new(Inner {
                zone_reads: Cell::new(0),
                source: Source::Fixed(Fixed {
                    wall: Cell::new(wall),
                    since_boot: Cell::new(since_boot),
                    refused: Cell::new(false),
                    pending: RefCell::new(Vec::new()),
                    next_identifier: Cell::new(0),
                }),
                zone: RefCell::new(zone),
                wall: Cell::new(Wall::Off),
                listener: Box::new(listener),
                watch: RefCell::new(None),
                monitor: RefCell::new(None),
            }),
        }
    }

    /// Whether the clock is a fixed one, which a test moves.
    #[must_use]
    pub fn is_fixed(&self) -> bool {
        matches!(self.inner.source, Source::Fixed(_))
    }

    /// The wall clock's instant now.
    #[must_use]
    pub fn now(&self) -> Timestamp {
        match &self.inner.source {
            Source::System(_) => Timestamp::now(),
            Source::Fixed(fixed) => fixed.wall.get(),
        }
    }

    /// The machine's zone.
    #[must_use]
    pub fn zone(&self) -> TimeZone {
        self.inner.zone.borrow().clone()
    }

    /// The wall clock's time now in the machine's zone.
    #[must_use]
    pub fn zoned(&self) -> ZonedDateTime {
        self.now().to_zoned_datetime(self.zone())
    }

    /// The time since the machine booted, sleep included.
    ///
    /// # Errors
    ///
    /// [`Error::Boot`] where the kernel will not say it, or a fixed clock
    /// refuses it ([`SystemClock::refuse`]).
    pub fn since_boot(&self) -> Result<Duration, Error> {
        match &self.inner.source {
            Source::System(_) => {
                timer::since_boot(atomos_syscall::time::clock_gettime(ClockId::Boottime))
            }
            Source::Fixed(fixed) if fixed.refused.get() => {
                Err(Error::Boot(atomos_syscall_process::Errno::INVAL.into()))
            }
            Source::Fixed(fixed) => Ok(fixed.since_boot.get()),
        }
    }

    /// What the wall clock's timer is set to.
    #[must_use]
    pub fn wall(&self) -> Wall {
        self.inner.wall.get()
    }

    /// Sets the wall clock's timer to `wall`, in place of what it was set
    /// to; a failure is told as [`Fault::Arm`].
    pub fn set_wall(&self, wall: Wall) {
        self.inner.wall.set(wall);
        if let Source::System(timer) = &self.inner.source {
            self.inner.arm(timer, self.now().as_second());
        }
    }

    /// A deadline on the time since boot, which calls `then` once `at` has
    /// come -- at once where it has -- and is then disarmed until it is set
    /// again ([`Deadline::set`]); none disarms it from the start. Dropped,
    /// it is cancelled.
    ///
    /// # Errors
    ///
    /// [`Error::Timer`] where the kernel refuses the system's timer.
    pub fn deadline(
        &self,
        at: Option<Duration>,
        then: impl Fn() + 'static,
    ) -> Result<Deadline, Error> {
        let clock = Rc::downgrade(&self.inner);
        match &self.inner.source {
            Source::System(_) => {
                let told = clock.clone();
                let (timer, watch) = timer::deadline(at, move |read| came(&told, read, &then))?;
                Ok(Deadline {
                    kind: Kind::Timer {
                        timer,
                        watch,
                        clock,
                    },
                })
            }
            Source::Fixed(fixed) => {
                let identifier = fixed.next_identifier.get();
                fixed.next_identifier.set(identifier + 1);
                fixed.pending.borrow_mut().push(Pending {
                    identifier,
                    at,
                    then: Rc::new(then),
                });
                Ok(Deadline {
                    kind: Kind::Pending { identifier, clock },
                })
            }
        }
    }

    /// Reads the machine's zone again, off the main thread; where it
    /// changed, the clock moves to it and tells [`Event::Zone`]. The
    /// system's clock does it whenever the zone's file changes. The task's
    /// handle, which a test awaits; the task goes on without it.
    #[must_use = "the task goes on without its handle, which a caller that does not await it drops"]
    pub fn reread_zone(&self) -> glib::JoinHandle<()> {
        zone::reread(&self.inner)
    }

    /// Moves the clock to `zone`, and tells [`Event::Zone`] where it
    /// changed. The system's clock moves again with the next change of the
    /// zone's file.
    pub fn set_zone(&self, zone: TimeZone) {
        zone::moved(&self.inner, zone);
    }

    /// Stops watching: the wall clock's timer and the zone's file are no
    /// longer watched, and nothing more is told of them. A deadline still
    /// comes until it is dropped. Stopped again, it does nothing.
    pub fn stop(&self) {
        if let Some(watch) = self.inner.watch.take() {
            timer::ended(&watch);
        }
        if let Some(monitor) = self.inner.monitor.take() {
            monitor.cancel();
        }
    }

    /// A fixed clock moves on by `span`, its wall clock and its time since
    /// boot alike: the wall clock's instant ([`Wall::At`]) and the
    /// deadlines within it come, the earliest at its own instant first --
    /// the wall clock's instant before a deadline due at the same moment,
    /// and deadlines in the order they were made. Its ticks
    /// ([`Wall::Every`]) do not come: a test that wants one tells it. The
    /// system's clock does nothing.
    pub fn pass(&self, span: Duration) {
        let Source::Fixed(fixed) = &self.inner.source else {
            return;
        };
        let end = fixed.since_boot.get().saturating_add(span);
        loop {
            let now = fixed.since_boot.get();
            let by_wall = match self.inner.wall.get() {
                Wall::At(at) => Some(
                    Duration::try_from(at.duration_since(fixed.wall.get())).unwrap_or_default(),
                ),
                Wall::Off | Wall::Every(_) => None,
            };
            let deadline = earliest(fixed).map(|(at, identifier, then)| {
                (at.saturating_sub(now), Next::Deadline(identifier, then))
            });
            let next = by_wall
                .map(|step| (step, Next::Wall))
                .into_iter()
                .chain(deadline)
                .min_by_key(|(step, next)| (*step, matches!(next, Next::Deadline(..))));
            match next {
                Some((step, next)) if now.saturating_add(step) <= end => {
                    moved(fixed, step);
                    match next {
                        Next::Wall => {
                            self.inner.wall.set(Wall::Off);
                            self.inner.tell(Event::Wall);
                        }
                        Next::Deadline(identifier, then) => {
                            disarmed(fixed, identifier);
                            then();
                        }
                    }
                }
                _ => {
                    moved(fixed, end.saturating_sub(now));
                    return;
                }
            }
        }
    }

    /// A fixed clock's wall clock is set to `wall`, as a person or the time
    /// service sets it, and [`Event::WallSet`] is told; its time since boot
    /// stays. An instant the wall clock was set to and is now past then
    /// comes, as the kernel's timer set again comes at once. The system's
    /// clock does nothing.
    pub fn set(&self, wall: Timestamp) {
        let Source::Fixed(fixed) = &self.inner.source else {
            return;
        };
        fixed.wall.set(wall);
        self.inner.tell(Event::WallSet);
        if matches!(self.inner.wall.get(), Wall::At(at) if at <= fixed.wall.get()) {
            self.inner.wall.set(Wall::Off);
            self.inner.tell(Event::Wall);
        }
    }

    /// A fixed clock refuses its time since boot while `refused`, as a
    /// kernel that would not say it; the system's is read as ever.
    pub fn refuse(&self, refused: bool) {
        if let Source::Fixed(fixed) = &self.inner.source {
            fixed.refused.set(refused);
        }
    }
}

/// The system's wall clock's `timer` was read with `read`: set again where
/// it ticks or where the time was set under its instant, disarmed where its
/// one instant came, and what it says told. A read that found nothing tells
/// nothing.
fn wall_fired(inner: &Inner, timer: &OwnedFd, read: Result<Option<timer::Fired>, Fault>) {
    let fired = match read {
        Ok(None) => return,
        Ok(Some(fired)) => fired,
        Err(fault) => {
            inner.tell(Event::Fault(fault));
            timer::Fired::Time
        }
    };
    match (inner.wall.get(), fired) {
        // The kernel took the instant's expiry with the setting's read, so
        // it is set again: where it is now past, it comes at once.
        (Wall::Every(_), _) | (Wall::At(_), timer::Fired::Set) => {
            inner.arm(timer, Timestamp::now().as_second());
        }
        (Wall::At(_), timer::Fired::Time) => inner.wall.set(Wall::Off),
        (Wall::Off, _) => {}
    }
    inner.tell(match fired {
        timer::Fired::Time => Event::Wall,
        timer::Fired::Set => Event::WallSet,
    });
}

/// Moves a fixed clock's both clocks on by `span`; its wall clock stops at
/// the end of jiff's range.
fn moved(fixed: &Fixed, span: Duration) {
    fixed
        .since_boot
        .set(fixed.since_boot.get().saturating_add(span));
    let wall = jiff::SignedDuration::try_from(span)
        .ok()
        .and_then(|span| fixed.wall.get().checked_add(span).ok())
        .unwrap_or(Timestamp::MAX);
    fixed.wall.set(wall);
}

/// What comes next as a fixed clock moves.
enum Next {
    /// The wall clock's instant.
    Wall,
    /// The deadline of this identifier, and what it does.
    Deadline(u64, Then),
}

/// The armed deadline of a fixed clock that is due first -- the earliest,
/// and of two at once the one made first: its moment, its identifier and
/// what it does.
fn earliest(fixed: &Fixed) -> Option<(Duration, u64, Then)> {
    fixed
        .pending
        .borrow()
        .iter()
        .filter_map(|deadline| Some((deadline.at?, deadline.identifier, &deadline.then)))
        .min_by_key(|(at, identifier, _)| (*at, *identifier))
        .map(|(at, identifier, then)| (at, identifier, Rc::clone(then)))
}

/// Disarms the fixed clock's deadline `identifier`, which came.
fn disarmed(fixed: &Fixed, identifier: u64) {
    for deadline in fixed.pending.borrow_mut().iter_mut() {
        if deadline.identifier == identifier {
            deadline.at = None;
        }
    }
}

/// A deadline's timer was read with `read`: where its time came, `then`
/// is called; where the read found nothing, it is not; where the read
/// failed, the deadline is taken to have come, so that nothing waits for a
/// timer that will not fire, and the fault is told to the clock behind
/// `clock`, where it still lives.
fn came(clock: &Weak<Inner>, read: Result<Option<timer::Fired>, Fault>, then: &dyn Fn()) {
    match read {
        Ok(None) => {}
        Ok(Some(_)) => then(),
        Err(fault) => {
            if let Some(inner) = clock.upgrade() {
                inner.tell(Event::Fault(fault));
            }
            then();
        }
    }
}

/// A deadline on the time since boot; dropped, it is cancelled.
#[derive(Debug)]
pub struct Deadline {
    /// Whose deadline it is.
    kind: Kind,
}

/// Whose deadline a [`Deadline`] is.
#[derive(Debug)]
enum Kind {
    /// The system's: a timer the main loop watches.
    Timer {
        /// The timer, which the deadline sets.
        timer: OwnedFd,
        /// The main loop's watch on it.
        watch: glib::SourceId,
        /// The clock's state, which a fault is told to.
        clock: Weak<Inner>,
    },
    /// A fixed clock's: a moment it meets when it is moved.
    Pending {
        /// Which of the clock's deadlines it is.
        identifier: u64,
        /// The clock's state.
        clock: Weak<Inner>,
    },
}

impl Deadline {
    /// Sets the deadline to `at`, in place of what it was set to; none
    /// disarms it. A failure is told as [`Fault::Arm`].
    pub fn set(&self, at: Option<Duration>) {
        match &self.kind {
            Kind::Timer { timer, clock, .. } => {
                if let (Err(errno), Some(inner)) = (timer::set_boot(timer, at), clock.upgrade()) {
                    inner.tell(Event::Fault(Fault::Arm(errno.into())));
                }
            }
            Kind::Pending { identifier, clock } => {
                pending(clock, *identifier, |pending| pending.at = at);
            }
        }
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        match &self.kind {
            Kind::Timer { watch, .. } => timer::ended(watch),
            Kind::Pending { identifier, clock } => {
                if let Some(inner) = clock.upgrade()
                    && let Source::Fixed(fixed) = &inner.source
                {
                    fixed
                        .pending
                        .borrow_mut()
                        .retain(|pending| pending.identifier != *identifier);
                }
            }
        }
    }
}

/// Changes the fixed clock's deadline `identifier` by `change`, where the
/// clock still lives.
fn pending(clock: &Weak<Inner>, identifier: u64, change: impl FnOnce(&mut Pending)) {
    if let Some(inner) = clock.upgrade()
        && let Source::Fixed(fixed) = &inner.source
        && let Some(found) = fixed
            .pending
            .borrow_mut()
            .iter_mut()
            .find(|pending| pending.identifier == identifier)
    {
        change(found);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::time::Duration;

    use atomos_testkit::timeout::Timeout;
    use gio::prelude::*;
    use jiff::Timestamp;
    use jiff::tz::TimeZone;

    use super::{Event, Fault, Period, SystemClock, Wall, came, timer, wall_fired, zone};

    /// What a clock told, each event by its name.
    type Told = Rc<RefCell<Vec<String>>>;

    /// A listener that keeps what it is told, and what it keeps.
    fn listener() -> (impl Fn(Event) + 'static, Told) {
        let told: Told = Rc::default();
        let kept = Rc::clone(&told);
        let listener = move |event: Event| {
            kept.borrow_mut().push(match event {
                Event::Wall => "wall".to_owned(),
                Event::WallSet => "set".to_owned(),
                Event::Zone => "zone".to_owned(),
                Event::Fault(fault) => atomos_error::said(&fault),
            });
        };
        (listener, told)
    }

    /// The default main context, which the system's clocks are watched on,
    /// held by one test at a time: the tests run side by side, and a
    /// context is iterated, and a source added to it, by one thread alone.
    static DEFAULT_CONTEXT: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// The default main context, held until the guard is dropped.
    fn default_context() -> std::sync::MutexGuard<'static, ()> {
        DEFAULT_CONTEXT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The system's clocks in UTC, and what they told.
    fn system() -> (SystemClock, Told) {
        let (listener, told) = listener();
        let clock = SystemClock::system(TimeZone::UTC, listener)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (clock, told)
    }

    /// Runs the default main context until `done`, within the bound a test
    /// waits for an answer.
    fn until(done: impl Fn() -> bool) {
        let context = glib::MainContext::default();
        let began = std::time::Instant::now();
        while !done() {
            assert!(
                began.elapsed() < Timeout::Answer.duration(),
                "it never came"
            );
            context.iteration(true);
        }
    }

    #[test]
    fn a_change_of_zone_is_said_by_the_zone_s_name() {
        let berlin = TimeZone::get("Europe/Berlin")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            super::zone_change_said(&berlin),
            "the machine's zone is now Europe/Berlin"
        );
        assert_eq!(
            super::zone_change_said(&TimeZone::fixed(jiff::tz::offset(13))),
            "the machine's zone is now a zone of no name"
        );
    }

    #[test]
    fn a_period_ticks_on_its_next_whole_boundary() {
        assert_eq!(Period::showing(true), Period::Second);
        assert_eq!(Period::showing(false), Period::Minute);
        assert_eq!(Period::Minute.after(0), 60);
        assert_eq!(Period::Minute.after(59), 60);
        assert_eq!(Period::Minute.after(60), 120);
        assert_eq!(Period::Minute.after(-1), 0);
        assert_eq!(Period::Second.after(41), 42);
    }

    #[test]
    fn the_system_s_wall_clock_tells_its_instant_and_disarms() {
        let _context = default_context();
        let (clock, told) = system();
        assert!(format!("{clock:?}").starts_with("SystemClock { source: \"system\""));
        assert!(!clock.is_fixed());
        // An instant already past comes at once, as the kernel's absolute
        // timer does, and is then off.
        clock.set_wall(Wall::At(Timestamp::UNIX_EPOCH));
        until(|| !told.borrow().is_empty());
        assert_eq!(*told.borrow(), ["wall"]);
        assert_eq!(clock.wall(), Wall::Off);
        // A tick re-arms itself; the next is at most a second away.
        clock.set_wall(Wall::Every(Period::Second));
        until(|| told.borrow().len() > 1);
        assert_eq!(told.borrow()[1], "wall");
        assert_eq!(clock.wall(), Wall::Every(Period::Second));
        clock.set_wall(Wall::Off);
        clock.stop();
        clock.stop();
    }

    #[test]
    fn a_read_of_the_wall_clock_s_timer_is_told_by_what_the_timer_was_set_to() {
        let _context = default_context();
        let (clock, told) = system();
        // A timer of the test's own, which the reads set again.
        let timer = timer::made(atomos_syscall::time::TimerfdClockId::Realtime)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for (wall, fired, after) in [
            (
                Wall::At(Timestamp::MAX),
                Ok(timer::Fired::Set),
                Wall::At(Timestamp::MAX),
            ),
            (Wall::At(Timestamp::MAX), Ok(timer::Fired::Time), Wall::Off),
            (Wall::Off, Ok(timer::Fired::Set), Wall::Off),
            (Wall::Off, Ok(timer::Fired::Time), Wall::Off),
            (
                Wall::Every(Period::Minute),
                Ok(timer::Fired::Set),
                Wall::Every(Period::Minute),
            ),
            (
                Wall::Every(Period::Minute),
                Err(Fault::Read(std::io::Error::other("lost"))),
                Wall::Every(Period::Minute),
            ),
        ] {
            clock.inner.wall.set(wall);
            wall_fired(&clock.inner, &timer, fired.map(Some));
            assert_eq!(clock.wall(), after, "{wall:?}");
        }
        // A read that found nothing tells nothing and changes nothing.
        clock.inner.wall.set(Wall::At(Timestamp::MAX));
        wall_fired(&clock.inner, &timer, Ok(None));
        assert_eq!(clock.wall(), Wall::At(Timestamp::MAX));
        assert_eq!(
            *told.borrow(),
            [
                "set",
                "wall",
                "set",
                "wall",
                "set",
                "a clock's timer could not be read: lost",
                "wall"
            ]
        );
    }

    #[test]
    fn a_system_deadline_comes_on_the_boot_clock_and_a_dropped_one_never() {
        let _context = default_context();
        let (clock, told) = system();
        let since_boot = clock
            .since_boot()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(since_boot > Duration::ZERO);
        let came = Rc::new(RefCell::new(Vec::new()));
        let deadline = |name: &'static str, at: Duration| {
            let came = Rc::clone(&came);
            clock
                .deadline(Some(at), move || came.borrow_mut().push(name))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        let dropped = deadline("dropped", since_boot);
        drop(dropped);
        let soon = deadline("soon", since_boot + Duration::from_millis(10));
        until(|| !came.borrow().is_empty());
        // A deadline that came is disarmed, and its watch lasts until it is
        // dropped.
        drop(soon);
        assert_eq!(*came.borrow(), ["soon"]);
        // A deadline set again comes again, and one disarmed does not.
        let twice = deadline("twice", since_boot);
        until(|| came.borrow().len() == 2);
        twice.set(Some(since_boot + Duration::from_millis(5)));
        until(|| came.borrow().len() == 3);
        twice.set(Some(since_boot + Duration::from_secs(3_600)));
        twice.set(None);
        assert_eq!(*came.borrow(), ["soon", "twice", "twice"]);
        assert!(told.borrow().is_empty());
    }

    #[test]
    fn a_deadline_comes_by_its_read_and_a_failed_read_is_told_where_its_clock_lives() {
        let (listener, told) = listener();
        let clock = SystemClock::fixed(
            Timestamp::UNIX_EPOCH,
            Duration::ZERO,
            TimeZone::UTC,
            listener,
        );
        let weak = Rc::downgrade(&clock.inner);
        let comings = std::cell::Cell::new(0);
        let then = || comings.set(comings.get() + 1);
        came(&weak, Ok(Some(timer::Fired::Time)), &then);
        came(&weak, Ok(None), &then);
        assert_eq!(comings.get(), 1, "a read that found nothing");
        came(&weak, Err(Fault::Panicked), &then);
        drop(clock);
        came(&weak, Err(Fault::Panicked), &then);
        assert_eq!(comings.get(), 3);
        assert_eq!(
            *told.borrow(),
            ["the zone of the machine could not be read: its reader panicked"]
        );
    }

    #[test]
    fn a_wall_timer_the_kernel_will_not_set_is_a_fault_told() {
        let (listener, told) = listener();
        let clock = SystemClock::fixed(
            Timestamp::UNIX_EPOCH,
            Duration::ZERO,
            TimeZone::UTC,
            listener,
        );
        let no_timer: std::os::fd::OwnedFd = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .into();
        clock.inner.wall.set(Wall::Every(Period::Minute));
        clock.inner.arm(&no_timer, 0);
        assert_eq!(
            *told.borrow(),
            ["a clock's timer could not be set: Invalid argument (os error 22)"]
        );
    }

    #[test]
    fn a_deadline_the_kernel_will_not_set_is_a_fault_told() {
        let _context = default_context();
        let (clock, told) = system();
        let timer: std::os::fd::OwnedFd = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .into();
        let deadline = super::Deadline {
            kind: super::Kind::Timer {
                timer,
                watch: glib::idle_add_local_once(|| ()),
                clock: Rc::downgrade(&clock.inner),
            },
        };
        deadline.set(None);
        assert_eq!(
            *told.borrow(),
            ["a clock's timer could not be set: Invalid argument (os error 22)"]
        );
        drop(deadline);
    }

    #[test]
    fn a_dropped_clock_ends_its_watches_and_a_dropped_deadline_its_own() {
        let _context = default_context();
        let (clock, _told) = system();
        let source = |watch: &glib::SourceId| {
            glib::MainContext::default()
                .find_source_by_id(watch)
                .unwrap_or_else(|| panic!("the watch is not on the main loop"))
        };
        let wall = clock
            .inner
            .watch
            .borrow()
            .as_ref()
            .map_or_else(|| panic!("the clock watches no timer"), source);
        let monitor = clock
            .inner
            .monitor
            .borrow()
            .clone()
            .unwrap_or_else(|| panic!("the clock watches no zone file"));
        let deadline = clock
            .deadline(None, || ())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let super::Kind::Timer { watch, .. } = &deadline.kind else {
            panic!("a system clock's deadline is a timer");
        };
        let comes = source(watch);
        assert!(!wall.is_destroyed() && !monitor.is_cancelled() && !comes.is_destroyed());
        // With the wall clock off, its watch would wait for a setting of the
        // time and never find the clock gone: the clock ends it as it goes.
        drop(clock);
        assert!(
            wall.is_destroyed(),
            "the wall clock's watch outlived its clock"
        );
        assert!(
            monitor.is_cancelled(),
            "the zone's monitor outlived its clock"
        );
        assert!(
            !comes.is_destroyed(),
            "a deadline lasts until it is dropped"
        );
        drop(deadline);
        assert!(comes.is_destroyed(), "the deadline's watch outlived it");
    }

    #[test]
    fn a_watch_that_ended_already_is_not_ended_again() {
        let _context = default_context();
        let gone = glib::idle_add_local_once(|| ());
        until(|| {
            glib::MainContext::default()
                .find_source_by_id(&gone)
                .is_none()
        });
        timer::ended(&gone);
        assert!(
            glib::MainContext::default()
                .find_source_by_id(&gone)
                .is_none()
        );
    }

    #[test]
    fn a_changed_zone_file_has_the_zone_read_again_and_told() {
        // A context of the test's own: the tests run side by side, and the
        // reread's task runs on the thread's default context.
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let directory = tempfile::tempdir()
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let path = directory.path().join("localtime");
                // A zone of a fixed offset, which no zone file names.
                let start = TimeZone::fixed(jiff::tz::offset(13));
                let (listener, told) = listener();
                let clock = SystemClock::fixed(
                    Timestamp::UNIX_EPOCH,
                    Duration::ZERO,
                    start.clone(),
                    listener,
                );
                let monitor =
                    zone::monitored(&clock.inner, zone::file_monitor(&path.to_string_lossy()))
                        .unwrap_or_else(|| panic!("the file is not watched"));
                let expected = TimeZone::try_system()
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let file = gio::File::for_path(&path);
                monitor.emit_event(&file, None::<&gio::File>, gio::FileMonitorEvent::Changed);
                let began = std::time::Instant::now();
                while told.borrow().is_empty() {
                    assert!(
                        began.elapsed() < Timeout::Answer.duration(),
                        "the zone never came"
                    );
                    context.iteration(true);
                }
                assert_eq!(*told.borrow(), ["zone"]);
                assert_eq!(clock.zone(), expected);
                // A change after the clock is gone reads nothing.
                drop(clock);
                monitor.emit_event(&file, None::<&gio::File>, gio::FileMonitorEvent::Changed);
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    #[test]
    fn a_zone_read_for_a_clock_that_is_gone_is_dropped() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let (listener, told) = listener();
                let clock = SystemClock::fixed(
                    Timestamp::UNIX_EPOCH,
                    Duration::ZERO,
                    TimeZone::UTC,
                    listener,
                );
                let read = clock.reread_zone();
                drop(clock);
                assert!(context.block_on(read).is_ok());
                assert!(told.borrow().is_empty());
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    #[test]
    fn of_two_zone_reads_only_the_one_begun_last_applies() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let (listener, told) = listener();
                // A zone of a fixed offset, which no system's zone is.
                let clock = SystemClock::fixed(
                    Timestamp::UNIX_EPOCH,
                    Duration::ZERO,
                    TimeZone::fixed(jiff::tz::offset(13)),
                    listener,
                );
                let first = clock.reread_zone();
                let last = clock.reread_zone();
                assert!(context.block_on(first).is_ok());
                assert!(context.block_on(last).is_ok());
                assert_eq!(clock.inner.zone_reads.get(), 2);
                assert_eq!(*told.borrow(), ["zone"]);
                // A read overtaken by a later one is dropped, whatever it
                // read; the newest is applied.
                let berlin = TimeZone::get("Europe/Berlin")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                zone::newest_into(&clock.inner, 1, Ok(Ok(berlin.clone())));
                assert_eq!(told.borrow().len(), 1, "the overtaken read");
                zone::newest_into(&clock.inner, 2, Ok(Ok(berlin.clone())));
                assert_eq!(clock.zone(), berlin);
                assert_eq!(*told.borrow(), ["zone", "zone"]);
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    #[test]
    fn a_zone_is_read_three_ways_and_an_unwatched_file_is_told() {
        let (listener, told) = listener();
        let clock = SystemClock::fixed(
            Timestamp::UNIX_EPOCH,
            Duration::ZERO,
            TimeZone::UTC,
            listener,
        );
        let berlin = TimeZone::get("Europe/Berlin")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        zone::read_into(&clock.inner, Ok(Ok(berlin.clone())));
        // The same zone again changes nothing, and tells nothing.
        zone::read_into(&clock.inner, Ok(Ok(berlin.clone())));
        let unknown = TimeZone::get("Nowhere/Atlantis").map(|_| ());
        let error = unknown
            .err()
            .unwrap_or_else(|| panic!("Atlantis has a zone"));
        zone::read_into(&clock.inner, Ok(Err(error)));
        zone::read_into(&clock.inner, Err(Box::new("lost")));
        let refused = glib::Error::new(gio::IOErrorEnum::NotSupported, "no inotify");
        assert!(zone::monitored(&clock.inner, Err(refused)).is_none());
        assert_eq!(clock.zone(), berlin, "a failed read keeps the zone");
        let told = told.borrow();
        assert_eq!(told[0], "zone");
        assert!(
            told[1].starts_with("the zone of the machine could not be read: "),
            "{}",
            told[1]
        );
        assert_eq!(
            told[2..],
            [
                "the zone of the machine could not be read: its reader panicked",
                "the zone of the machine is not watched: no inotify"
            ]
        );
    }

    #[test]
    fn a_system_clock_watches_the_machine_s_zone_file() {
        let _context = default_context();
        let (clock, told) = system();
        assert!(clock.inner.monitor.borrow().is_some(), "{told:?}");
        assert!(clock.inner.watch.borrow().is_some());
        clock.stop();
        assert!(clock.inner.monitor.borrow().is_none());
        assert!(clock.inner.watch.borrow().is_none());
        // The system's clock is not moved, set or refused by a test.
        let before = clock.zone();
        clock.pass(Duration::from_secs(60));
        clock.set(Timestamp::UNIX_EPOCH);
        clock.refuse(true);
        assert!(clock.since_boot().is_ok());
        assert_eq!(clock.zone(), before);
        assert!(told.borrow().is_empty());
    }
}
