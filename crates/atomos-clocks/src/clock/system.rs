// SPDX-License-Identifier: GPL-3.0-or-later

//! The system's clocks, watched rather than polled (rules R21.1, R22.4):
//!
//! - the wall clock by a `timerfd` on `CLOCK_REALTIME`, set to the next
//!   minute (or second) with `TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET`,
//!   so that it wakes the program once a minute and at once when the time
//!   is set -- what GNOME's `GnomeWallClock` did for upstream;
//! - the machine's zone by a file monitor on `/etc/localtime`, which every
//!   change of zone replaces, read again off the main thread (R12.4);
//! - a deadline by a `timerfd` on `CLOCK_BOOTTIME`, which counts the time the
//!   machine slept, so that a timer that ended during sleep rings on resume
//!   (F7).

use std::cell::RefCell;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::time::Duration;

use atomos_journal::message::clocks::{CLOCKS_KERNEL_CLOCK_REFUSED, CLOCKS_ZONE_NOT_FOLLOWED};
use atomos_journal::message::desktop::APP_WORK_PANICKED;
use atomos_journal::{Journal, Priority};
use atomos_syscall::time::{
    ClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
};
use atomos_syscall_process::Errno;
use gio::prelude::*;

/// Where the machine's zone is configured.
const LOCALTIME: &str = "/etc/localtime";

/// Why the system's clocks could not be watched.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The kernel refused a timer.
    #[error("a timer of the kernel could not be made")]
    Timer(#[source] std::io::Error),
}

/// The watch on the wall clock and on the zone.
#[derive(Debug)]
pub(crate) struct Watch {
    /// The wall clock's timer.
    timer: OwnedFd,
    /// The main loop's watch on the timer, until it ends.
    source: glib::SourceId,
    /// The watch on the zone's file, until it is cancelled; none where it
    /// could not be made.
    monitor: RefCell<Option<gio::FileMonitor>>,
}

impl Watch {
    /// Watches the wall clock and the zone for `clock`, ticking every
    /// minute.
    pub(crate) fn start(clock: &super::Clock) -> Result<Self, Error> {
        let timer = atomos_syscall::time::timerfd_create(
            TimerfdClockId::Realtime,
            TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
        )
        .map_err(refused)?;
        let weak = clock.downgrade();
        // The source reads its own descriptor of the timer, which it owns and
        // closes with itself; the watch keeps the other to set the timer.
        let read = timer.try_clone().map_err(Error::Timer)?;
        let source =
            glib_unix::unix_fd_add_local(read.as_raw_fd(), glib::IOCondition::IN, move |_, _| {
                fired(&read, &weak)
            });
        let monitor = monitored(
            gio::File::for_path(LOCALTIME)
                .monitor_file(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE),
            clock,
        );
        let watch = Self {
            timer,
            source,
            monitor: RefCell::new(monitor),
        };
        watch.arm(false);
        Ok(watch)
    }

    /// Sets the wall clock's timer to the next whole second where `seconds`,
    /// else to the next whole minute, cancelled where the time is set.
    pub(crate) fn arm(&self, seconds: bool) {
        let period = if seconds { 1 } else { 60 };
        let set = atomos_syscall::time::clock_gettime(ClockId::Realtime).and_then(|now| {
            let next = (now.tv_sec.div_euclid(period) + 1) * period;
            let setting = Itimerspec {
                it_interval: Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
                it_value: Timespec {
                    tv_sec: next,
                    tv_nsec: 0,
                },
            };
            atomos_syscall::time::timerfd_settime(
                &self.timer,
                TimerfdTimerFlags::ABSTIME | TimerfdTimerFlags::CANCEL_ON_SET,
                &setting,
            )
        });
        said(
            &mut atomos_journal::Process,
            set,
            "the wall clock's timer could not be set",
        );
    }

    /// Stops watching; stopped again, it does nothing.
    pub(crate) fn stop(&self) {
        ended(&self.source);
        if let Some(monitor) = self.monitor.take() {
            monitor.cancel();
        }
    }
}

/// The wall clock's timer fired: it is read and set for the next tick,
/// and the clock ticks; the watch ends with a clock that is gone.
fn fired(timer: &OwnedFd, clock: &glib::WeakRef<super::Clock>) -> glib::ControlFlow {
    expired(timer);
    let Some(clock) = clock.upgrade() else {
        return glib::ControlFlow::Break;
    };
    if let Some(super::imp::Source::System(watch)) = clock.imp_source() {
        watch.arm(clock.seconds());
    }
    clock.tick();
    glib::ControlFlow::Continue
}

/// Reads a timer that woke the main loop: it expired, or the time was set
/// (`ECANCELED`) -- both a reason to tick -- or another reader took it
/// (`EAGAIN`); whether the read failed otherwise, and the journal was told.
fn expired(timer: &OwnedFd) -> bool {
    let mut count = [0_u8; 8];
    said(
        &mut atomos_journal::Process,
        match atomos_syscall::io::read(timer, &mut count) {
            Ok(_) | Err(Errno::CANCELED | Errno::AGAIN) => Ok(()),
            Err(errno) => Err(errno),
        },
        "a clock's timer could not be read",
    )
}

/// Ends a source of the main loop's that has not ended yet: a source whose
/// callback returned `Break` is gone already, and is not removed again.
fn ended(source: &glib::SourceId) {
    if let Some(source) = glib::MainContext::default().find_source_by_id(source) {
        source.destroy();
    }
}

/// The kernel's refusal of a timer.
fn refused(errno: Errno) -> Error {
    Error::Timer(errno.into())
}

/// Says a failure of the kernel's to `journal`, after `what`; whether
/// there was one.
fn said(journal: &mut dyn Journal, result: Result<(), Errno>, what: &str) -> bool {
    if let Err(errno) = result {
        refusal_said(journal, errno, what);
    }
    result.is_err()
}

/// Says the kernel's refusal `errno` to `journal`, after `what`.
fn refusal_said(journal: &mut dyn Journal, errno: Errno, what: &str) {
    journal.say(
        Priority::Warning,
        &CLOCKS_KERNEL_CLOCK_REFUSED,
        format_args!(
            "{what}: {}",
            atomos_error::said(&std::io::Error::from(errno))
        ),
    );
}

/// The monitor on the zone's file, watched for `clock`: every change makes
/// the clock read its zone again. Without one -- said to the journal --
/// the clock keeps the zone it started in.
fn monitored(
    monitor: Result<gio::FileMonitor, glib::Error>,
    clock: &super::Clock,
) -> Option<gio::FileMonitor> {
    match monitor {
        Ok(monitor) => {
            let weak = clock.downgrade();
            monitor.connect_changed(move |_, _, _, _| {
                if let Some(clock) = weak.upgrade() {
                    clock.reread_zone();
                }
            });
            Some(monitor)
        }
        Err(error) => {
            atomos_journal::say(
                Priority::Warning,
                &CLOCKS_ZONE_NOT_FOLLOWED,
                format_args!(
                    "the machine's zone is not watched: {}",
                    atomos_error::said(&error)
                ),
            );
            None
        }
    }
}

/// Reads the machine's zone again, off the main thread, and hands it to
/// `clock` where it changed; the task's handle, which a test awaits.
pub(crate) fn reread_zone(clock: &super::Clock) -> glib::JoinHandle<()> {
    let handle = gio::spawn_blocking(|| {
        jiff::tz::reset_system_time_zone_cache();
        jiff::tz::TimeZone::try_system()
    });
    let weak = clock.downgrade();
    glib::spawn_future_local(async move {
        let read = handle.await;
        if let Some(clock) = weak.upgrade() {
            zone_read(&clock, read);
        }
    })
}

/// Hands `clock` the zone read for it: matched three ways (R12.2), the
/// zone, the reader's error and its panic, each a failure the journal says.
pub(crate) fn zone_read(
    clock: &super::Clock,
    read: Result<Result<jiff::tz::TimeZone, jiff::Error>, Box<dyn std::any::Any + Send>>,
) {
    match read {
        Ok(Ok(zone)) => clock.set_zone(zone),
        Ok(Err(error)) => atomos_journal::say(
            Priority::Warning,
            &CLOCKS_ZONE_NOT_FOLLOWED,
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

/// The time since the machine booted, sleep included; none where the
/// kernel would not say it, which is said to the journal.
#[must_use]
pub(crate) fn since_boot() -> Option<Duration> {
    known(
        &mut atomos_journal::Process,
        atomos_syscall::time::clock_gettime(ClockId::Boottime),
        "the time since boot could not be read",
    )
}

/// `time` as a duration where the kernel said it; else none, and its
/// failure said to `journal` after `what`.
fn known(journal: &mut dyn Journal, time: Result<Timespec, Errno>, what: &str) -> Option<Duration> {
    time.map(|time| duration(&time))
        .inspect_err(|errno| refusal_said(journal, *errno, what))
        .ok()
}

/// A time of the kernel's as a duration; zero before the clock's epoch.
fn duration(time: &Timespec) -> Duration {
    let seconds = u64::try_from(time.tv_sec).unwrap_or(0);
    let nanoseconds = u32::try_from(time.tv_nsec).unwrap_or(0);
    Duration::new(seconds, nanoseconds)
}

/// A one-time timer on the time since boot, which calls its closure when
/// the moment comes, on the main loop. The timer is the watch's own, and
/// closed with it.
#[derive(Debug)]
pub(crate) struct Deadline {
    /// The main loop's watch on the timer, which ends once it fired.
    source: glib::SourceId,
}

impl Deadline {
    /// A timer for `at`, the time since boot, calling `then` when it comes.
    pub(crate) fn new(at: Duration, then: Box<dyn Fn()>) -> Result<Self, Error> {
        let timer = atomos_syscall::time::timerfd_create(
            TimerfdClockId::Boottime,
            TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
        )
        .map_err(refused)?;
        let setting = Itimerspec {
            it_interval: Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value: Timespec::from(at),
        };
        atomos_syscall::time::timerfd_settime(&timer, TimerfdTimerFlags::ABSTIME, &setting)
            .map_err(refused)?;
        let fd = timer.as_raw_fd();
        let source = glib_unix::unix_fd_add_local(fd, glib::IOCondition::IN, move |_, _| {
            expired(&timer);
            then();
            glib::ControlFlow::Break
        });
        Ok(Self { source })
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        ended(&self.source);
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::time::Duration;

    use atomos_clocks_model::locale::Words;
    use atomos_journal::Recording;
    use atomos_journal::message::clocks::CLOCKS_KERNEL_CLOCK_REFUSED;
    use atomos_syscall::time::Timespec;
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;
    use gio::prelude::*;
    use jiff::tz::TimeZone;

    use super::{Watch, duration, expired, fired, known, monitored, reread_zone, said, zone_read};
    use crate::clock::Clock;

    /// A descriptor that is no timer: `/dev/null`, opened for writing.
    fn no_timer() -> OwnedFd {
        std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .into()
    }

    fn clock() -> Clock {
        Clock::fixed(
            jiff::Timestamp::UNIX_EPOCH,
            TimeZone::UTC,
            Duration::ZERO,
            Words::english(),
        )
    }

    #[test]
    fn a_time_the_kernel_would_not_say_is_none() {
        let said = Timespec {
            tv_sec: 3,
            tv_nsec: 5,
        };
        let mut journal = Recording::default();
        assert_eq!(
            known(
                &mut journal,
                Ok(said),
                "the time since boot could not be read"
            ),
            Some(Duration::new(3, 5))
        );
        assert_eq!(journal.said(), Vec::<&str>::new());
        assert_eq!(
            known(
                &mut journal,
                Err(Errno::INVAL),
                "the time since boot could not be read"
            ),
            None
        );
        assert_eq!(journal.said(), [CLOCKS_KERNEL_CLOCK_REFUSED.name]);
    }

    #[test]
    fn a_timer_of_a_clock_that_is_gone_ends_its_watch() {
        let gone = glib::WeakRef::<Clock>::new();
        assert_eq!(fired(&no_timer(), &gone), glib::ControlFlow::Break);
        let clock = clock();
        let ticks = std::rc::Rc::new(std::cell::Cell::new(0));
        let counted = ticks.clone();
        clock.connect_tick(move |_| counted.set(counted.get() + 1));
        assert_eq!(
            fired(&no_timer(), &clock.downgrade()),
            glib::ControlFlow::Continue
        );
        assert_eq!(ticks.get(), 1, "a fixed clock ticks, its timer untouched");
    }

    #[test]
    fn a_descriptor_that_reads_nothing_is_said_and_survived() {
        // A write-only descriptor refuses the read with EBADF, which the
        // journal is told of; the clock goes on.
        assert!(expired(&no_timer()));
        let mut journal = Recording::default();
        assert!(!said(&mut journal, Ok(()), "nothing"));
        assert_eq!(journal.said(), Vec::<&str>::new());
        assert!(said(
            &mut journal,
            Err(Errno::INVAL),
            "a test's timer could not be set"
        ));
        assert_eq!(journal.said(), [CLOCKS_KERNEL_CLOCK_REFUSED.name]);
        assert!(
            journal.entries[0]
                .text
                .starts_with("a test's timer could not be set: ")
        );
        assert!(journal.entries[0].text.ends_with("(os error 22)"));
    }

    #[test]
    fn a_zone_read_three_ways() {
        let clock = clock();
        let changed = std::rc::Rc::new(std::cell::Cell::new(0));
        clock.connect_zone_changed({
            let changed = changed.clone();
            move |_| changed.set(changed.get() + 1)
        });
        let berlin = TimeZone::get("Europe/Berlin")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        zone_read(&clock, Ok(Ok(berlin.clone())));
        assert_eq!(clock.zone(), berlin);
        assert_eq!(changed.get(), 1);
        // The same zone again changes nothing.
        zone_read(&clock, Ok(Ok(berlin.clone())));
        assert_eq!(changed.get(), 1);
        let unknown = TimeZone::get("Nowhere/Atlantis").map(|_| ());
        let error = unknown
            .err()
            .unwrap_or_else(|| panic!("Atlantis has a zone"));
        zone_read(&clock, Ok(Err(error.clone())));
        zone_read(&clock, Err(Box::new("lost")));
        assert_eq!(clock.zone(), berlin);
    }

    /// The zone the machine is in, or `otherwise` where it cannot be read.
    fn system_zone_or(otherwise: &TimeZone) -> TimeZone {
        TimeZone::try_system().unwrap_or_else(|_| otherwise.clone())
    }

    #[test]
    fn a_changed_zone_file_has_the_zone_read_again() {
        // A context of the test's own: the tests run side by side, and the
        // reread's task runs on the thread's default context.
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let directory = tempfile::tempdir()
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let file = gio::File::for_path(directory.path().join("localtime"));
                let monitor = file
                    .monitor_file(gio::FileMonitorFlags::NONE, gio::Cancellable::NONE)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let chatham = TimeZone::get("Pacific/Chatham")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                let clock = clock();
                clock.set_zone(chatham.clone());
                let expected = system_zone_or(&chatham);
                assert!(monitored(Ok(monitor.clone()), &clock).is_some());
                monitor.emit_event(&file, None::<&gio::File>, gio::FileMonitorEvent::Changed);
                let deadline = std::time::Instant::now() + Timeout::Answer.duration();
                while clock.zone() != expected && std::time::Instant::now() < deadline {
                    context.iteration(true);
                }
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
                let clock = clock();
                let read = reread_zone(&clock);
                drop(clock);
                assert!(context.block_on(read).is_ok());
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    #[test]
    fn a_watch_stopped_twice_stops_once() {
        let clock = clock();
        let watch =
            Watch::start(&clock).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(
            watch.monitor.borrow().is_some(),
            "the zone's file is watched"
        );
        watch.stop();
        assert!(
            glib::MainContext::default()
                .find_source_by_id(&watch.source)
                .is_none()
        );
        assert!(watch.monitor.borrow().is_none());
        watch.stop();
        assert!(watch.monitor.borrow().is_none());
    }

    #[test]
    fn without_a_monitor_the_zone_is_kept() {
        let refused = glib::Error::new(gio::IOErrorEnum::NotSupported, "no inotify");
        assert!(monitored(Err(refused), &clock()).is_none());
    }

    #[test]
    fn kernel_times_become_durations() {
        assert_eq!(
            duration(&Timespec {
                tv_sec: 3,
                tv_nsec: 500,
            }),
            Duration::new(3, 500)
        );
        assert_eq!(
            duration(&Timespec {
                tv_sec: -1,
                tv_nsec: -1,
            }),
            Duration::ZERO
        );
    }
}
