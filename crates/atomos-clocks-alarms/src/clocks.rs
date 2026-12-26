// SPDX-License-Identifier: GPL-3.0-or-later

//! The service's clocks, watched rather than polled (decision 0110 for the
//! service, rules R22.4 and R22.5):
//!
//! - **the wall clock** by a `timerfd` on `CLOCK_REALTIME`, set absolute to
//!   the next instant an alarm's state changes, with
//!   `TFD_TIMER_CANCEL_ON_SET`: it wakes the service then, and at once when
//!   the time is set (`ECANCELED`);
//! - **the boot clock** by a `timerfd` on `CLOCK_BOOTTIME`, set absolute to
//!   the next timer's end: it counts the time the machine slept, so a timer
//!   that ended during sleep rings on resume (F7);
//! - **the zone** by a file monitor on `/etc/localtime`, which every change
//!   of zone replaces, read again off the main thread (R12.4).
//!
//! With nothing set, both timers are disarmed and the service sleeps. A
//! fixed clock stands at an instant until a test moves it, meets what is
//! armed as it moves, and says a setting of the time and a change of zone
//! as the system's would.

use std::cell::{Cell, RefCell};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::rc::Rc;
use std::time::Duration;

use atomos_clocks_interface::files;
use atomos_clocks_model::moment::Moment;
use atomos_clocks_model::schedule::Reading;
use atomos_journal::message::clocks_alarms::{ALARMS_CLOCKS_REFUSED, ALARMS_ZONE_NOT_FOLLOWED};
use atomos_journal::message::desktop::APP_WORK_PANICKED;
use atomos_journal::{Journal, Priority};
use atomos_syscall::time::{
    ClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
};
use atomos_syscall_process::Errno;
use gio::prelude::*;
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};

/// Where the machine's zone is configured.
const LOCALTIME: &str = "/etc/localtime";

/// Why the clocks could not be watched or read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The kernel refused a timer or a reading of a clock.
    #[error("the kernel's clock could not be used")]
    Kernel(#[source] std::io::Error),
    /// The boot's identity could not be read.
    #[error("the boot's identity could not be read from {BOOT_ID}", BOOT_ID = files::BOOT_ID)]
    Boot(#[source] std::io::Error),
    /// What the kernel says of the boot is no identity.
    #[error("{BOOT_ID} holds no boot's identity", BOOT_ID = files::BOOT_ID)]
    NotBoot,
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

/// The kernel's timers, each shared with the main loop's watch on it.
#[derive(Debug)]
struct System {
    /// The wall clock's timer.
    wall: Rc<OwnedFd>,
    /// The boot clock's timer.
    boot: Rc<OwnedFd>,
}

/// A clock that stands until a test moves it.
#[derive(Debug)]
struct Fixed {
    /// The wall clock.
    wall: Cell<Timestamp>,
    /// The time since boot.
    since_boot: Cell<Duration>,
    /// What is armed on the wall clock.
    wall_at: Cell<Option<Timestamp>>,
    /// What is armed on the boot clock.
    boot_at: Cell<Option<Duration>>,
    /// Whether it refuses to be read, as a kernel that will not say a clock.
    refused: Cell<bool>,
}

/// Where the time comes from.
#[derive(Debug)]
enum Source {
    /// The kernel's clocks.
    System(System),
    /// A test's.
    Fixed(Fixed),
}

/// What is told when something fires.
type Listener = Rc<dyn Fn(Fired)>;

/// The shared state of the clocks.
struct Inner {
    /// The boot's identity.
    boot: String,
    /// The machine's zone, as last read.
    zone: RefCell<TimeZone>,
    /// Where the time comes from.
    source: Source,
    /// What is told when something fires.
    fired: RefCell<Option<Listener>>,
    /// The main loop's watches on the system's timers.
    watches: RefCell<Vec<glib::SourceId>>,
    /// The watch on the zone's file, while it lasts.
    monitor: RefCell<Option<gio::FileMonitor>>,
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Inner")
            .field("boot", &self.boot)
            .field("zone", &self.zone)
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

/// The service's clocks.
#[derive(Debug, Clone)]
pub struct Clocks {
    /// Their state, shared with the main loop's watches.
    inner: Rc<Inner>,
}

impl Clocks {
    /// The system's clocks, in the boot `boot` and the zone `zone`, both
    /// timers disarmed.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] where the kernel refuses a timer.
    pub fn system(boot: String, zone: TimeZone) -> Result<Self, Error> {
        let timer = |clock| {
            atomos_syscall::time::timerfd_create(
                clock,
                TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
            )
            .map_err(kernel)
        };
        let wall = Rc::new(timer(TimerfdClockId::Realtime)?);
        let boot_timer = Rc::new(timer(TimerfdClockId::Boottime)?);
        let inner = Rc::new(Inner {
            boot,
            zone: RefCell::new(zone),
            source: Source::System(System {
                wall: Rc::clone(&wall),
                boot: Rc::clone(&boot_timer),
            }),
            fired: RefCell::new(None),
            watches: RefCell::new(Vec::new()),
            monitor: RefCell::new(None),
        });
        inner
            .watches
            .replace(vec![watched(&inner, wall), watched(&inner, boot_timer)]);
        inner.monitor.replace(monitored(
            gio::File::for_path(LOCALTIME)
                .monitor_file(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE),
            &inner,
        ));
        Ok(Self { inner })
    }

    /// A fixed clock at `wall` and `since_boot` of the boot `boot`, in the
    /// zone `zone`.
    #[must_use]
    pub fn fixed(boot: &str, wall: Timestamp, since_boot: Duration, zone: TimeZone) -> Self {
        Self {
            inner: Rc::new(Inner {
                boot: boot.to_owned(),
                zone: RefCell::new(zone),
                source: Source::Fixed(Fixed {
                    wall: Cell::new(wall),
                    since_boot: Cell::new(since_boot),
                    wall_at: Cell::new(None),
                    boot_at: Cell::new(None),
                    refused: Cell::new(false),
                }),
                fired: RefCell::new(None),
                watches: RefCell::new(Vec::new()),
                monitor: RefCell::new(None),
            }),
        }
    }

    /// Calls `then` whenever something fires, in place of what was called
    /// before.
    pub fn connect(&self, then: impl Fn(Fired) + 'static) {
        self.inner.fired.replace(Some(Rc::new(then)));
    }

    /// The clocks read now.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] where the kernel will not say a clock.
    pub fn reading(&self) -> Result<Reading, Error> {
        let (wall, since_boot) = match &self.inner.source {
            Source::System(_) => (
                instant(&atomos_syscall::time::clock_gettime(ClockId::Realtime).map_err(kernel)?),
                duration(&atomos_syscall::time::clock_gettime(ClockId::Boottime).map_err(kernel)?),
            ),
            Source::Fixed(fixed) if fixed.refused.get() => return Err(kernel(Errno::INVAL)),
            Source::Fixed(fixed) => (fixed.wall.get(), fixed.since_boot.get()),
        };
        Ok(Reading {
            moment: Moment {
                boot: self.inner.boot.clone(),
                since_boot,
                wall,
            },
            zone: self.inner.zone.borrow().clone(),
        })
    }

    /// Arms the wall clock's timer for `wall` and the boot clock's for
    /// `boot`, each disarmed where it is none.
    pub fn arm(&self, wall: Option<Timestamp>, boot: Option<Duration>) {
        match &self.inner.source {
            Source::System(system) => {
                let setting = |at: Option<Timespec>| Itimerspec {
                    it_interval: Timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    },
                    it_value: at.unwrap_or(Timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    }),
                };
                said(
                    &mut atomos_journal::Process,
                    atomos_syscall::time::timerfd_settime(
                        &system.wall,
                        TimerfdTimerFlags::ABSTIME | TimerfdTimerFlags::CANCEL_ON_SET,
                        &setting(wall.map(wall_timespec)),
                    ),
                    "the wall clock's timer could not be set",
                );
                said(
                    &mut atomos_journal::Process,
                    atomos_syscall::time::timerfd_settime(
                        &system.boot,
                        TimerfdTimerFlags::ABSTIME,
                        &setting(boot.map(boot_timespec)),
                    ),
                    "the boot clock's timer could not be set",
                );
            }
            Source::Fixed(fixed) => {
                fixed.wall_at.set(wall);
                fixed.boot_at.set(boot);
            }
        }
    }

    /// A fixed clock moves on by `span`, both clocks; what is armed within
    /// it fires, the earliest at its own instant first. The system's does
    /// nothing.
    pub fn pass(&self, span: Duration) {
        let Source::Fixed(fixed) = &self.inner.source else {
            return;
        };
        let end_boot = fixed.since_boot.get().saturating_add(span);
        loop {
            let now_wall = fixed.wall.get();
            let now_boot = fixed.since_boot.get();
            let by_wall = fixed
                .wall_at
                .get()
                .map(|at| Duration::try_from(at.duration_since(now_wall)).unwrap_or_default());
            let by_boot = fixed.boot_at.get().map(|at| at.saturating_sub(now_boot));
            let next = by_wall.into_iter().chain(by_boot).min();
            match next {
                Some(step) if now_boot.saturating_add(step) <= end_boot => {
                    move_fixed(fixed, step);
                    fixed.wall_at.set(None);
                    fixed.boot_at.set(None);
                    tell(&self.inner, Fired::Time);
                }
                _ => {
                    move_fixed(fixed, end_boot.saturating_sub(now_boot));
                    return;
                }
            }
        }
    }

    /// A fixed clock's wall clock is set by `by`, and says so; the
    /// system's does nothing.
    pub fn set_wall(&self, by: SignedDuration) {
        if let Source::Fixed(fixed) = &self.inner.source {
            fixed
                .wall
                .set(fixed.wall.get().checked_add(by).unwrap_or(fixed.wall.get()));
            tell(&self.inner, Fired::WallSet);
        }
    }

    /// A fixed clock refuses to be read while `refused`, as a kernel that
    /// will not say a clock; the system's is read as ever.
    pub fn refuse(&self, refused: bool) {
        if let Source::Fixed(fixed) = &self.inner.source {
            fixed.refused.set(refused);
        }
    }

    /// The zone is now `zone`, and that is said.
    pub fn set_zone(&self, zone: TimeZone) {
        self.inner.zone.replace(zone);
        tell(&self.inner, Fired::Zone);
    }

    /// Stops watching: the timers' watches end, and so does the zone's.
    pub fn stop(&self) {
        for source in self.inner.watches.take() {
            source.remove();
        }
        if let Some(monitor) = self.inner.monitor.take() {
            monitor.cancel();
        }
    }
}

/// Moves a fixed clock's both clocks on by `span`.
fn move_fixed(fixed: &Fixed, span: Duration) {
    fixed
        .since_boot
        .set(fixed.since_boot.get().saturating_add(span));
    fixed.wall.set(
        SignedDuration::try_from(span)
            .ok()
            .and_then(|span| fixed.wall.get().checked_add(span).ok())
            .unwrap_or(Timestamp::MAX),
    );
}

/// Tells what fired to whoever listens, outside any borrow of the state.
fn tell(inner: &Inner, fired: Fired) {
    let then = inner.fired.borrow().clone();
    if let Some(then) = then {
        then(fired);
    }
}

/// The main loop's watch on `timer`, which tells `inner` what fired for as
/// long as it lasts, and ends with it.
fn watched(inner: &Rc<Inner>, timer: Rc<OwnedFd>) -> glib::SourceId {
    glib_unix::unix_fd_add_local(
        timer.as_raw_fd(),
        glib::IOCondition::IN,
        glib::clone!(
            #[weak]
            inner,
            #[upgrade_or]
            glib::ControlFlow::Break,
            move |_, _| {
                tell(&inner, expired(&timer));
                glib::ControlFlow::Continue
            }
        ),
    )
}

/// Reads a timer that woke the main loop ([`fired_by`]).
fn expired(timer: &OwnedFd) -> Fired {
    let mut count = [0_u8; 8];
    fired_by(atomos_syscall::io::read(timer, &mut count))
}

/// What a timer's read says fired: it expired, or the wall clock was set
/// (`ECANCELED`); another reader took it (`EAGAIN`) or the read failed
/// otherwise -- said to the journal -- and it is taken for the time having
/// come, so that nothing waits for a timer that will not fire.
fn fired_by(read: Result<usize, Errno>) -> Fired {
    match read {
        Ok(_) | Err(Errno::AGAIN) => Fired::Time,
        Err(Errno::CANCELED) => Fired::WallSet,
        Err(errno) => {
            atomos_journal::say(
                Priority::Warning,
                &ALARMS_CLOCKS_REFUSED,
                format_args!(
                    "a clock's timer could not be read: {}",
                    atomos_error::said(&std::io::Error::from(errno))
                ),
            );
            Fired::Time
        }
    }
}

/// The `monitor` on the zone's file, made: every change has the zone read
/// again and said, for as long as `inner` lasts. Without one -- said to the
/// journal -- the zone stays.
fn monitored(
    monitor: Result<gio::FileMonitor, glib::Error>,
    inner: &Rc<Inner>,
) -> Option<gio::FileMonitor> {
    match monitor {
        Ok(monitor) => {
            monitor.connect_changed(glib::clone!(
                #[weak]
                inner,
                move |_, _, _, _| reread_zone(inner)
            ));
            Some(monitor)
        }
        Err(error) => {
            atomos_journal::say(
                Priority::Warning,
                &ALARMS_ZONE_NOT_FOLLOWED,
                format_args!(
                    "the machine's zone is not watched: {}",
                    atomos_error::said(&error)
                ),
            );
            None
        }
    }
}

/// Reads the machine's zone again, off the main thread, and says it.
fn reread_zone(inner: Rc<Inner>) {
    let handle = gio::spawn_blocking(|| {
        jiff::tz::reset_system_time_zone_cache();
        TimeZone::try_system()
    });
    glib::spawn_future_local(async move {
        let read = handle.await;
        zone_read(&Clocks { inner }, read);
    });
}

/// Hands the clocks the zone read: matched three ways (R12.2), the zone,
/// the reader's error and its panic, each a failure the journal says.
pub fn zone_read(
    clocks: &Clocks,
    read: Result<Result<TimeZone, jiff::Error>, Box<dyn std::any::Any + Send>>,
) {
    match read {
        Ok(Ok(zone)) => clocks.set_zone(zone),
        Ok(Err(error)) => atomos_journal::say(
            Priority::Warning,
            &ALARMS_ZONE_NOT_FOLLOWED,
            format_args!(
                "the machine's zone could not be read again: {}",
                atomos_error::said(&error)
            ),
        ),
        Err(_) => atomos_journal::say(
            Priority::Error,
            &APP_WORK_PANICKED,
            "the machine's zone was not read again: its reader panicked",
        ),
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

/// The kernel's refusal.
fn kernel(errno: Errno) -> Error {
    Error::Kernel(errno.into())
}

/// Says a failure of the kernel's to `journal`, after `what`.
fn said(journal: &mut dyn Journal, result: Result<(), Errno>, what: &str) {
    if let Err(errno) = result {
        journal.say(
            Priority::Warning,
            &ALARMS_CLOCKS_REFUSED,
            format_args!(
                "{what}: {}",
                atomos_error::said(&std::io::Error::from(errno))
            ),
        );
    }
}

/// The wall clock's reading as an instant; the epoch where it is out of
/// range, which no kernel says.
fn instant(time: &Timespec) -> Timestamp {
    Timestamp::new(time.tv_sec, i32::try_from(time.tv_nsec).unwrap_or(0))
        .unwrap_or(Timestamp::UNIX_EPOCH)
}

/// The boot clock's reading as a duration; zero before its epoch.
fn duration(time: &Timespec) -> Duration {
    Duration::new(
        u64::try_from(time.tv_sec).unwrap_or(0),
        u32::try_from(time.tv_nsec).unwrap_or(0),
    )
}

/// An instant as the wall clock's timer is set to it; a nanosecond after
/// the epoch at the earliest, which is long past -- the epoch itself, nought,
/// would disarm it.
fn wall_timespec(at: Timestamp) -> Timespec {
    let at = at.max(Timestamp::UNIX_EPOCH);
    let tv_sec = at.as_second();
    Timespec {
        tv_sec,
        tv_nsec: i64::from(at.subsec_nanosecond()).max(i64::from(tv_sec == 0)),
    }
}

/// A time since boot as the boot clock's timer is set to it; at least a
/// nanosecond, as nought disarms it.
fn boot_timespec(at: Duration) -> Timespec {
    Timespec {
        tv_sec: i64::try_from(at.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(at.subsec_nanos().max(u32::from(at.is_zero()))),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    use std::time::Duration;

    use atomos_journal::Recording;
    use atomos_journal::message::clocks_alarms::ALARMS_CLOCKS_REFUSED;
    use atomos_syscall::time::Timespec;
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;
    use gio::prelude::*;
    use jiff::tz::TimeZone;
    use jiff::{SignedDuration, Timestamp};

    use super::{
        Clocks, Error, Fired, boot, boot_timespec, duration, fired_by, instant, kernel, monitored,
        said, wall_timespec, zone_read,
    };

    /// A second, the unit the tests move their clocks and spans by.
    const SECOND: Duration = Duration::from_secs(1);

    /// A millisecond, the unit of the spans the tests read a clock in.
    const MILLISECOND: Duration = Duration::from_millis(1);

    /// A boot's identity.
    const BOOT: &str = "6f1a2b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b";

    /// A fixed clock at the epoch and an hour since boot, and what it told.
    fn fixed() -> (Clocks, Rc<RefCell<Vec<Fired>>>) {
        let clocks = Clocks::fixed(BOOT, Timestamp::UNIX_EPOCH, 3_600 * SECOND, TimeZone::UTC);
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
        // Fired, it is disarmed: the service arms it again.
        clocks.pass(60 * SECOND);
        assert_eq!(told.borrow().len(), 1);
        clocks.arm(
            Some(Timestamp::from_second(100).unwrap_or(Timestamp::UNIX_EPOCH)),
            None,
        );
        clocks.pass(10 * SECOND);
        assert_eq!(told.borrow().len(), 2, "the wall clock's 100 s came");
        clocks.set_wall(SignedDuration::from_hours(-1));
        clocks.set_zone(TimeZone::fixed(jiff::tz::offset(2)));
        assert_eq!(told.borrow()[2..], [Fired::WallSet, Fired::Zone]);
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
        assert_eq!(told.borrow()[4..], [Fired::Time], "a past instant came");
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
        // The boot clock's timer, a hundredth of a second from now.
        clocks.arm(None, Some(reading.moment.since_boot + 10 * MILLISECOND));
        let context = glib::MainContext::default();
        let started = std::time::Instant::now();
        while told.borrow().is_empty()
            && started.elapsed() < atomos_testkit::timeout::Timeout::Answer.duration()
        {
            context.iteration(true);
        }
        assert_eq!(*told.borrow(), [Fired::Time]);
        // The wall clock's, at an instant already past: it fires at once.
        clocks.arm(Some(reading.moment.wall), None);
        while told.borrow().len() < 2
            && started.elapsed() < atomos_testkit::timeout::Timeout::Answer.duration()
        {
            context.iteration(true);
        }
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
    fn a_zone_read_is_said_and_one_that_could_not_be_is_not() {
        let (clocks, told) = fixed();
        zone_read(&clocks, Ok(Ok(TimeZone::fixed(jiff::tz::offset(-5)))));
        assert_eq!(*told.borrow(), [Fired::Zone]);
        zone_read(&clocks, Ok(jiff::tz::db().get("Nowhere/Never")));
        zone_read(&clocks, Err(Box::new("the reader panicked")));
        assert_eq!(told.borrow().len(), 1);
    }

    #[test]
    fn a_timer_s_read_says_what_fired_and_a_failed_one_is_the_time() {
        assert_eq!(fired_by(Ok(8)), Fired::Time);
        assert_eq!(fired_by(Err(Errno::AGAIN)), Fired::Time, "another took it");
        assert_eq!(fired_by(Err(Errno::CANCELED)), Fired::WallSet);
        assert_eq!(
            fired_by(Err(Errno::BADF)),
            Fired::Time,
            "said, and taken as come"
        );
        assert_eq!(
            atomos_error::said(&kernel(Errno::INVAL)),
            "the kernel's clock could not be used: Invalid argument (os error 22)"
        );
        let mut journal = Recording::default();
        said(&mut journal, Ok(()), "nothing to say");
        assert_eq!(journal.said(), Vec::<&str>::new());
        said(&mut journal, Err(Errno::INVAL), "a timer could not be set");
        assert_eq!(journal.said(), [ALARMS_CLOCKS_REFUSED.name]);
        let text = &journal.entries[0].text;
        assert!(text.starts_with("a timer could not be set"), "{text}");
        assert!(text.ends_with("(os error 22)"), "{text}");
    }

    #[test]
    fn a_clock_with_nothing_to_tell_moves_all_the_same() {
        let clocks = Clocks::fixed(BOOT, Timestamp::UNIX_EPOCH, SECOND, TimeZone::UTC);
        clocks.arm(None, Some(2 * SECOND));
        clocks.pass(5 * SECOND);
        clocks.set_wall(SignedDuration::from_secs(-1));
        let reading = clocks
            .reading()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(reading.moment.since_boot, 6 * SECOND);
        assert_eq!(reading.moment.wall.as_second(), 4);
    }

    #[test]
    fn a_change_of_the_zone_s_file_reads_the_zone_again_and_says_it() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let (clocks, told) = fixed();
                let directory = tempfile::TempDir::new()
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let path = directory.path().join("localtime");
                std::fs::write(&path, b"zone")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let monitor = monitored(
                    gio::File::for_path(&path)
                        .monitor_file(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE),
                    &clocks.inner,
                );
                let monitor = monitor.unwrap_or_else(|| panic!("the zone's file is not watched"));
                // Each change the monitor says starts one read of the zone:
                // counted by a handler of the test's own, called after the
                // clocks' in the same emission.
                let changes = Rc::new(Cell::new(0_usize));
                monitor.connect_changed({
                    let changes = Rc::clone(&changes);
                    move |_, _, _, _| changes.set(changes.get() + 1)
                });
                std::fs::write(&path, b"another zone")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                // One write is two changes, "changed" and "changes done".
                // The context is let go only once every read they started
                // has said the zone: a read still waiting there when its
                // last reference -- the reader's task, on GIO's thread --
                // goes is dropped on that thread, which aborts the process
                // (glib's ThreadGuard).
                let began = std::time::Instant::now();
                let zones_said = || {
                    told.borrow()
                        .iter()
                        .filter(|fired| **fired == Fired::Zone)
                        .count()
                };
                while changes.get() == 0 || zones_said() < changes.get() {
                    assert!(
                        began.elapsed() < Timeout::Answer.duration(),
                        "the zone said again"
                    );
                    context.iteration(true);
                }
                assert_eq!(zones_said(), changes.get(), "a read said the zone twice");
                // A file that cannot be watched leaves the zone as it is.
                let refused = glib::Error::new(gio::IOErrorEnum::NotSupported, "no monitor");
                assert!(monitored(Err(refused), &clocks.inner).is_none());
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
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

    #[test]
    fn the_kernel_s_times_are_turned_into_the_model_s_and_back() {
        let time = Timespec {
            tv_sec: 1_800_000_000,
            tv_nsec: 5,
        };
        assert_eq!(wall_timespec(instant(&time)), time);
        assert_eq!(duration(&time), Duration::new(1_800_000_000, 5));
        assert_eq!(boot_timespec(Duration::new(1_800_000_000, 5)), time);
        assert_eq!(
            boot_timespec(Duration::ZERO),
            Timespec {
                tv_sec: 0,
                tv_nsec: 1
            },
            "nought would disarm the timer"
        );
        for before in [
            Timestamp::from_second(-5).unwrap_or(Timestamp::UNIX_EPOCH),
            Timestamp::UNIX_EPOCH,
        ] {
            assert_eq!(
                wall_timespec(before),
                Timespec {
                    tv_sec: 0,
                    tv_nsec: 1
                },
                "the epoch or before is long past, and nought would disarm the timer"
            );
        }
        assert_eq!(
            duration(&Timespec {
                tv_sec: -1,
                tv_nsec: -1
            }),
            Duration::ZERO
        );
        assert_eq!(
            instant(&Timespec {
                tv_sec: i64::MAX,
                tv_nsec: 0
            }),
            Timestamp::UNIX_EPOCH
        );
    }
}
