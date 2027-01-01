// SPDX-License-Identifier: GPL-3.0-or-later

//! The service's clocks (decision 0110 for the service, rules R22.4 and
//! R22.5): the desktop's one system clock (`atomos-system-clock`, decision
//! 0331), which the shell's top bar and the Clocks watch the machine by
//! too, with what the service adds -- the boot's identity, which a moment
//! is kept with, and one wall-clock instant and one deadline on the time
//! since boot armed at a time:
//!
//! - **the wall clock's instant**, the next one at which an alarm's state
//!   changes: it wakes the service then, and at once when the time is set;
//! - **the boot clock's deadline**, the next timer's end: it counts the
//!   time the machine slept, so a timer that ended during sleep rings on
//!   resume (F7);
//! - **the zone**, watched by its file and read again off the main thread
//!   (R12.4).
//!
//! With nothing armed, the service sleeps. A fixed clock stands at an
//! instant until a test moves it, meets what is armed as it moves, and
//! says a setting of the time and a change of zone as the system's would.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use atomos_clocks_interface::files;
use atomos_clocks_model::moment::Moment;
use atomos_clocks_model::schedule::Reading;
use atomos_journal::message::clocks_alarms::{ALARMS_CLOCKS_REFUSED, ALARMS_ZONE_NOT_FOLLOWED};
use atomos_journal::message::desktop::APP_WORK_PANICKED;
use atomos_journal::{Journal, Priority};
use atomos_system_clock::{Deadline, Event, Fault, SystemClock, Wall};
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};

atomos_error::error! {
    /// Why the clocks could not be watched or read.
    #[derive(Debug)]
    pub enum Error {
        /// The system's clock could not be watched or read.
        #[error("the system's clock could not be used")]
        Clock(#[source] atomos_system_clock::Error),
        /// The boot's identity could not be read.
        #[error("the boot's identity could not be read from {BOOT_ID}", BOOT_ID = files::BOOT_ID)]
        Boot(#[source] std::io::Error),
        /// What the kernel says of the boot is no identity.
        #[error("{BOOT_ID} holds no boot's identity", BOOT_ID = files::BOOT_ID)]
        NotBoot,
    }
}

/// What woke the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fired {
    /// An instant armed came, on either clock.
    Time,
    /// The wall clock was set.
    WallSet,
    /// The zone changed.
    Zone,
}

/// Who is told what fired; shared with the system clock and the
/// deadline, which tell it.
type Listener = Rc<RefCell<Option<Rc<dyn Fn(Fired)>>>>;

/// The shared state of the clocks.
struct Inner {
    /// The boot's identity.
    boot: String,
    /// The system's clock, or a test's.
    clock: SystemClock,
    /// Who is told what fired.
    listener: Listener,
    /// The boot clock's deadline, armed and disarmed.
    deadline: Deadline,
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Inner")
            .field("boot", &self.boot)
            .field("clock", &self.clock)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

/// The service's clocks.
#[derive(Debug, Clone)]
pub struct Clocks {
    /// Their state.
    inner: Rc<Inner>,
}

impl Clocks {
    /// The system's clocks, in the boot `boot` and the zone `zone`, nothing
    /// armed.
    ///
    /// # Errors
    ///
    /// [`Error::Clock`] where the kernel refuses a timer.
    pub fn system(boot: String, zone: TimeZone) -> Result<Self, Error> {
        let listener = Listener::default();
        let clock = SystemClock::system(zone, told(&listener)).map_err(Error::Clock)?;
        Self::of(boot, clock, listener).map_err(Error::Clock)
    }

    /// A fixed clock at `wall` and `since_boot` of the boot `boot`, in the
    /// zone `zone`.
    ///
    /// # Errors
    ///
    /// [`Error::Clock`] as the system's clocks; a fixed clock's deadline is
    /// no timer of the kernel's, so none comes.
    pub fn fixed(
        boot: &str,
        wall: Timestamp,
        since_boot: Duration,
        zone: TimeZone,
    ) -> Result<Self, Error> {
        let listener = Listener::default();
        let clock = SystemClock::fixed(wall, since_boot, zone, told(&listener));
        Self::of(boot.to_owned(), clock, listener).map_err(Error::Clock)
    }

    /// The clocks of `boot` on `clock`, which tells `listener`, with their
    /// deadline disarmed.
    fn of(
        boot: String,
        clock: SystemClock,
        listener: Listener,
    ) -> Result<Self, atomos_system_clock::Error> {
        let told = Rc::clone(&listener);
        let deadline = clock.deadline(None, move || tell(&told, Fired::Time))?;
        Ok(Self {
            inner: Rc::new(Inner {
                boot,
                clock,
                listener,
                deadline,
            }),
        })
    }

    /// Calls `then` whenever something fires, in place of what was called
    /// before.
    pub fn connect(&self, then: impl Fn(Fired) + 'static) {
        self.inner.listener.replace(Some(Rc::new(then)));
    }

    /// The clocks read now.
    ///
    /// # Errors
    ///
    /// [`Error::Clock`] where the kernel will not say the time since boot.
    pub fn reading(&self) -> Result<Reading, Error> {
        let clock = &self.inner.clock;
        Ok(Reading {
            moment: Moment {
                boot: self.inner.boot.clone(),
                since_boot: clock.since_boot().map_err(Error::Clock)?,
                wall: clock.now(),
            },
            zone: clock.zone(),
        })
    }

    /// Arms the wall clock for `wall` and the boot clock for `boot`, each
    /// disarmed where it is none.
    pub fn arm(&self, wall: Option<Timestamp>, boot: Option<Duration>) {
        self.inner.clock.set_wall(wall.map_or(Wall::Off, Wall::At));
        self.inner.deadline.set(boot);
    }

    /// A fixed clock moves on by `span`, both clocks; what is armed within
    /// it fires, the earliest at its own instant first. The system's does
    /// nothing.
    pub fn pass(&self, span: Duration) {
        self.inner.clock.pass(span);
    }

    /// A fixed clock's wall clock is set by `by`, and says so; the
    /// system's does nothing.
    pub fn set_wall(&self, by: SignedDuration) {
        let clock = &self.inner.clock;
        clock.set(clock.now().checked_add(by).unwrap_or(clock.now()));
    }

    /// A fixed clock refuses to be read while `refused`, as a kernel that
    /// will not say a clock; the system's is read as ever.
    pub fn refuse(&self, refused: bool) {
        self.inner.clock.refuse(refused);
    }

    /// The zone is now `zone`, and that is said where it changed.
    pub fn set_zone(&self, zone: TimeZone) {
        self.inner.clock.set_zone(zone);
    }

    /// Stops watching: the wall clock and the zone are no longer watched,
    /// and the deadline is disarmed.
    pub fn stop(&self) {
        self.inner.clock.stop();
        self.inner.deadline.set(None);
    }
}

/// What the system clock tells, told to `listener` as what fired; a fault
/// said to the journal ([`fault_said`]).
fn told(listener: &Listener) -> impl Fn(Event) + 'static {
    let listener = Rc::clone(listener);
    move |event| match event {
        Event::Wall => tell(&listener, Fired::Time),
        Event::WallSet => tell(&listener, Fired::WallSet),
        Event::Zone => tell(&listener, Fired::Zone),
        Event::Fault(fault) => fault_said(&mut atomos_journal::Process, &fault),
    }
}

/// Says the system clock's `fault` to `journal`, as the message of what
/// failed: a timer the kernel refused, the zone not followed, or the zone's
/// reader's panic, as every app's work's.
fn fault_said(journal: &mut dyn Journal, fault: &Fault) {
    let (priority, message) = match fault {
        Fault::Arm(_) | Fault::Read(_) => (Priority::Warning, &ALARMS_CLOCKS_REFUSED),
        Fault::Unwatched(_) | Fault::Zone(_) => (Priority::Warning, &ALARMS_ZONE_NOT_FOLLOWED),
        Fault::Panicked => (Priority::Error, &APP_WORK_PANICKED),
    };
    journal.say(priority, message, atomos_gstreamer::said(fault));
}

/// Tells `listener` what fired, outside any borrow of it.
fn tell(listener: &Listener, fired: Fired) {
    let then = listener.borrow().clone();
    if let Some(then) = then {
        then(fired);
    }
}

/// The boot's identity, as the kernel says it.
///
/// # Errors
///
/// [`Error::Boot`] where it cannot be read, and [`Error::NotBoot`] where
/// what is read is none.
pub fn boot() -> Result<String, Error> {
    let text = std::fs::read(files::BOOT_ID).map_err(Error::Boot)?;
    files::boot(&text).ok_or(Error::NotBoot)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::time::Duration;

    use atomos_desktop_testkit::wait::until;
    use atomos_journal::message::clocks_alarms::{ALARMS_CLOCKS_REFUSED, ALARMS_ZONE_NOT_FOLLOWED};
    use atomos_journal::message::desktop::APP_WORK_PANICKED;
    use atomos_journal::{Priority, Recording};
    use atomos_system_clock::{Event, Fault};
    use jiff::tz::TimeZone;
    use jiff::{SignedDuration, Timestamp};

    use super::{Clocks, Error, Fired, Listener, boot, fault_said, told};

    /// A second, the unit the tests move their clocks and spans by.
    const SECOND: Duration = Duration::from_secs(1);

    /// A millisecond, the unit of the spans the tests read a clock in.
    const MILLISECOND: Duration = Duration::from_millis(1);

    /// A boot's identity.
    const BOOT: &str = "6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b";

    /// A fixed clock at the epoch and an hour since boot, and what it told.
    fn fixed() -> (Clocks, Rc<RefCell<Vec<Fired>>>) {
        let clocks = Clocks::fixed(BOOT, Timestamp::UNIX_EPOCH, 3_600 * SECOND, TimeZone::UTC)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let told = Rc::new(RefCell::new(Vec::new()));
        let kept = told.clone();
        clocks.connect(move |fired| kept.borrow_mut().push(fired));
        (clocks, told)
    }

    #[test]
    fn a_fixed_clock_fires_what_is_armed_at_its_instant_and_stands_otherwise() {
        let (clocks, told) = fixed();
        let shown = format!("{clocks:?}");
        assert!(
            shown.starts_with("Clocks { inner: Inner { boot: "),
            "{shown}"
        );
        clocks.arm(
            Some(Timestamp::from_second(60).unwrap_or(Timestamp::UNIX_EPOCH)),
            Some(3_630 * SECOND),
        );
        clocks.pass(10 * SECOND);
        assert_eq!(*told.borrow(), []);
        clocks.pass(25 * SECOND);
        assert_eq!(
            *told.borrow(),
            [Fired::Time],
            "the boot clock's 3,630 s came"
        );
        let reading = clocks
            .reading()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(reading.moment.since_boot, 3_635 * SECOND);
        assert_eq!(reading.moment.wall.as_second(), 35);
        assert_eq!(reading.moment.boot, BOOT);
        // The wall clock's 60 s came too; each comes once.
        clocks.pass(60 * SECOND);
        assert_eq!(*told.borrow(), [Fired::Time, Fired::Time]);
        clocks.arm(
            Some(Timestamp::from_second(100).unwrap_or(Timestamp::UNIX_EPOCH)),
            None,
        );
        clocks.pass(10 * SECOND);
        assert_eq!(told.borrow().len(), 3, "the wall clock's 100 s came");
        clocks.set_wall(SignedDuration::from_hours(-1));
        clocks.set_zone(TimeZone::fixed(jiff::tz::offset(2)));
        assert_eq!(told.borrow()[3..], [Fired::WallSet, Fired::Zone]);
        let reading = clocks
            .reading()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(reading.moment.wall.as_second(), 105 - 3_600);
        assert_eq!(reading.zone, TimeZone::fixed(jiff::tz::offset(2)));
        // An instant of the wall clock's already past fires at once, as the
        // kernel's timer does.
        clocks.arm(
            Some(Timestamp::from_second(-4_000).unwrap_or(Timestamp::UNIX_EPOCH)),
            None,
        );
        clocks.pass(Duration::ZERO);
        assert_eq!(told.borrow()[5..], [Fired::Time], "a past instant came");
        // A setting beyond the end of time leaves the clock where it is.
        let before = clocks.inner.clock.now();
        clocks.set_wall(SignedDuration::MAX);
        assert_eq!(clocks.inner.clock.now(), before);
        clocks.stop();
    }

    #[test]
    fn the_system_s_clocks_read_the_kernel_and_fire_what_is_armed() {
        let clocks = Clocks::system(BOOT.to_owned(), TimeZone::UTC)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let told = Rc::new(RefCell::new(Vec::new()));
        let kept = told.clone();
        clocks.connect(move |fired| kept.borrow_mut().push(fired));
        let reading = clocks
            .reading()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(reading.moment.since_boot > Duration::ZERO);
        // The boot clock's deadline, a hundredth of a second from now.
        clocks.arm(None, Some(reading.moment.since_boot + 10 * MILLISECOND));
        // Each timer's expiry is a dispatch of its watch on the main
        // context, which tells it.
        until("the boot clock's timer to fire", || {
            !told.borrow().is_empty()
        });
        assert_eq!(*told.borrow(), [Fired::Time]);
        // The wall clock's, at an instant already past: it fires at once.
        clocks.arm(Some(reading.moment.wall), None);
        until("the wall clock's timer to fire", || {
            told.borrow().len() >= 2
        });
        assert_eq!(*told.borrow(), [Fired::Time, Fired::Time]);
        // Passing and setting do nothing to the system's.
        clocks.pass(60 * SECOND);
        clocks.set_wall(SignedDuration::from_secs(-1));
        assert_eq!(told.borrow().len(), 2);
        // Nor does refusing: the kernel is read as ever.
        clocks.refuse(true);
        assert!(clocks.reading().is_ok());
        clocks.arm(None, None);
        clocks.stop();
        clocks.stop();
    }

    #[test]
    fn what_the_system_clock_tells_is_what_fired_and_a_fault_is_said() {
        let listener = Listener::default();
        let told_events = Rc::new(RefCell::new(Vec::new()));
        let kept = told_events.clone();
        let tell = told(&listener);
        // Nobody listens yet: nothing is told.
        tell(Event::Wall);
        listener.replace(Some(Rc::new(move |fired| kept.borrow_mut().push(fired))));
        tell(Event::Wall);
        tell(Event::WallSet);
        tell(Event::Zone);
        tell(Event::Fault(Fault::Panicked));
        assert_eq!(
            *told_events.borrow(),
            [Fired::Time, Fired::WallSet, Fired::Zone]
        );
    }

    /// Requirement: each fault of the system clock is said as the message
    /// of what failed, with its cause: a timer refused and the zone not
    /// followed at a warning, the zone's reader's panic as every app's
    /// work's, at an error. Technique: one fault of each kind said to a
    /// recording. Oracle: the service's catalogue.
    #[test]
    fn each_fault_of_the_clock_is_said_as_the_message_of_what_failed() {
        let refused = || std::io::Error::from_raw_os_error(22);
        let unread = || "no zone".parse::<Timestamp>().expect_err("no instant");
        let mut journal = Recording::default();
        for fault in [
            Fault::Arm(refused()),
            Fault::Read(refused()),
            Fault::Zone(unread()),
            Fault::Panicked,
        ] {
            fault_said(&mut journal, &fault);
        }
        assert_eq!(
            journal.said(),
            [
                ALARMS_CLOCKS_REFUSED.name,
                ALARMS_CLOCKS_REFUSED.name,
                ALARMS_ZONE_NOT_FOLLOWED.name,
                APP_WORK_PANICKED.name
            ]
        );
        let cause = refused().to_string();
        for entry in journal.of(&ALARMS_CLOCKS_REFUSED) {
            assert_eq!(entry.priority, Priority::Warning);
            assert!(entry.text.contains(&cause), "{}", entry.text);
        }
        let zone = &journal.of(&ALARMS_ZONE_NOT_FOLLOWED)[0];
        assert_eq!(zone.priority, Priority::Warning);
        assert!(zone.text.contains(&unread().to_string()), "{}", zone.text);
        assert_eq!(journal.of(&APP_WORK_PANICKED)[0].priority, Priority::Error);
    }

    #[test]
    fn a_refused_clock_is_no_reading() {
        let (clocks, _told) = fixed();
        clocks.refuse(true);
        let refused = clocks.reading().map(|_| ()).err();
        assert_eq!(
            refused
                .as_ref()
                .map(|error| atomos_error::said(error))
                .as_deref(),
            Some(
                "the system's clock could not be used: the time since boot could not be read: \
                 Invalid argument (os error 22)"
            )
        );
    }

    #[test]
    fn the_boot_s_identity_is_read_from_the_kernel() {
        let identity = boot().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(
            atomos_clocks_model::moment::is_boot(&identity),
            "{identity:?}"
        );
        assert_eq!(
            Error::NotBoot.to_string(),
            "/proc/sys/kernel/random/boot_id holds no boot's identity"
        );
    }
}
