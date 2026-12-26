// SPDX-License-Identifier: GPL-3.0-or-later

//! The system's wall clock and zone, watched rather than polled (rules
//! R21.1, R22.4): a `timerfd` on `CLOCK_REALTIME`, set to the next minute
//! (or second) with `TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET`, so that
//! it wakes the process once a period and at once when the time is set --
//! what `GnomeWallClock` did -- and a file monitor on `/etc/localtime`,
//! which every change of zone replaces, read again off the main thread
//! (R12.4). The same watch as the Clocks' (`atomos-clocks`' `clock::system`).

use std::os::fd::{AsRawFd as _, OwnedFd};

use atomos_journal::message::desktop::APP_WORK_PANICKED;
use atomos_journal::message::shell::{SHELL_CLOCK_TIMER_FAILED, SHELL_ZONE_NOT_FOLLOWED};
use atomos_journal::{Journal, Priority};
use atomos_syscall::time::{
    ClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
};
use atomos_syscall_process::Errno;
use gio::prelude::*;

/// Where the machine's zone is configured.
const LOCALTIME: &str = "/etc/localtime";

/// Why the clock could not be watched.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The kernel refused a timer.
    #[error("a timer of the kernel could not be made")]
    Timer(#[source] std::io::Error),
}

/// The watch on the wall clock and the zone.
#[derive(Debug)]
pub(crate) struct Watch {
    /// The timer.
    timer: OwnedFd,
    /// The zone file's monitor, kept while the clock lives; none where it
    /// could not be made.
    _monitor: Option<gio::FileMonitor>,
}

impl Watch {
    /// Watches the wall clock and the zone for `clock`.
    pub(crate) fn start(clock: &super::WallClock) -> Result<Self, Error> {
        let timer = atomos_syscall::time::timerfd_create(
            TimerfdClockId::Realtime,
            TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
        )
        .map_err(refused)?;
        let read = timer.try_clone().map_err(Error::Timer)?;
        let weak = clock.downgrade();
        let _source =
            glib_unix::unix_fd_add_local(read.as_raw_fd(), glib::IOCondition::IN, move |_, _| {
                fired(&read, &weak, &mut atomos_journal::Process)
            });
        let monitor = monitored(
            gio::File::for_path(LOCALTIME)
                .monitor_file(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE),
            clock,
            &mut atomos_journal::Process,
        );
        let watch = Self {
            timer,
            _monitor: monitor,
        };
        watch.arm(clock.format().period(), &mut atomos_journal::Process);
        Ok(watch)
    }

    /// Sets the timer to the next whole `period` of seconds, cancelled
    /// where the time is set; where the kernel refuses, said to `journal`.
    pub(crate) fn arm(&self, period: i64, journal: &mut dyn Journal) {
        let set = atomos_syscall::time::clock_gettime(ClockId::Realtime).and_then(|now| {
            let setting = Itimerspec {
                it_interval: Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
                it_value: Timespec {
                    tv_sec: (now.tv_sec.div_euclid(period) + 1) * period,
                    tv_nsec: 0,
                },
            };
            atomos_syscall::time::timerfd_settime(
                &self.timer,
                TimerfdTimerFlags::ABSTIME | TimerfdTimerFlags::CANCEL_ON_SET,
                &setting,
            )
        });
        if let Err(errno) = set {
            journal.say(
                Priority::Warning,
                &SHELL_CLOCK_TIMER_FAILED,
                format_args!(
                    "the clock's timer could not be set: {}",
                    atomos_error::said(&std::io::Error::from(errno))
                ),
            );
        }
    }
}

/// The timer fired, or the time was set: it is read and set again, and the
/// clock ticks; the watch ends with a clock that is gone. What the kernel
/// refuses is said to `journal`.
fn fired(
    timer: &OwnedFd,
    clock: &glib::WeakRef<super::WallClock>,
    journal: &mut dyn Journal,
) -> glib::ControlFlow {
    let mut count = [0_u8; 8];
    match atomos_syscall::io::read(timer, &mut count) {
        Ok(_) | Err(Errno::CANCELED | Errno::AGAIN) => {}
        Err(errno) => journal.say(
            Priority::Warning,
            &SHELL_CLOCK_TIMER_FAILED,
            format_args!(
                "the clock's timer could not be read: {}",
                atomos_error::said(&std::io::Error::from(errno))
            ),
        ),
    }
    let Some(clock) = clock.upgrade() else {
        return glib::ControlFlow::Break;
    };
    if let Some(super::imp::Source::System(watch)) = clock.imp_source() {
        watch.arm(clock.format().period(), journal);
    }
    clock.tick();
    glib::ControlFlow::Continue
}

/// The kernel's refusal of a timer.
fn refused(errno: Errno) -> Error {
    Error::Timer(errno.into())
}

/// The zone file's monitor, which makes `clock` read its zone again on
/// every change; none, said to `journal`, where it cannot be made.
fn monitored(
    monitor: Result<gio::FileMonitor, glib::Error>,
    clock: &super::WallClock,
    journal: &mut dyn Journal,
) -> Option<gio::FileMonitor> {
    match monitor {
        Ok(monitor) => {
            monitor.connect_changed(glib::clone!(
                #[weak]
                clock,
                move |_, _, _, _| {
                    reread_zone(&clock);
                }
            ));
            Some(monitor)
        }
        Err(error) => {
            journal.say(
                Priority::Warning,
                &SHELL_ZONE_NOT_FOLLOWED,
                format_args!(
                    "the zone of the machine is not watched: {}",
                    atomos_error::said(&error)
                ),
            );
            None
        }
    }
}

/// Reads the machine's zone off the main thread and hands it to `clock`;
/// the task's handle.
pub(crate) fn reread_zone(clock: &super::WallClock) -> glib::JoinHandle<()> {
    let handle = gio::spawn_blocking(|| {
        jiff::tz::reset_system_time_zone_cache();
        jiff::tz::TimeZone::try_system()
    });
    glib::spawn_future_local(glib::clone!(
        #[weak]
        clock,
        async move { zone_read(&clock, handle.await, &mut atomos_journal::Process) }
    ))
}

/// Hands `clock` the zone read: matched three ways (R12.2), a failure said
/// to `journal`.
pub(crate) fn zone_read(
    clock: &super::WallClock,
    read: Result<Result<jiff::tz::TimeZone, jiff::Error>, Box<dyn std::any::Any + Send>>,
    journal: &mut dyn Journal,
) {
    match read {
        Ok(Ok(zone)) => clock.set_zone(zone),
        Ok(Err(error)) => journal.say(
            Priority::Warning,
            &SHELL_ZONE_NOT_FOLLOWED,
            format_args!(
                "the zone of the machine could not be read: {}",
                atomos_error::said(&error)
            ),
        ),
        Err(_) => journal.say(
            Priority::Error,
            &APP_WORK_PANICKED,
            "the zone of the machine could not be read: its reader panicked",
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;

    use atomos_journal::message::desktop::APP_WORK_PANICKED;
    use atomos_journal::message::shell::{SHELL_CLOCK_TIMER_FAILED, SHELL_ZONE_NOT_FOLLOWED};
    use atomos_journal::{Priority, Recording};
    use atomos_shell_model::clock::Format;
    use atomos_syscall_process::Errno;
    use atomos_testkit::timeout::Timeout;
    use gio::prelude::*;
    use jiff::tz::TimeZone;

    use super::{Watch, fired, monitored, refused, reread_zone, zone_read};
    use crate::wall_clock::WallClock;

    /// A descriptor that is no timer: `/dev/null`, opened for writing.
    fn no_timer() -> OwnedFd {
        std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .into()
    }

    fn clock() -> WallClock {
        WallClock::fixed(
            jiff::Timestamp::UNIX_EPOCH,
            TimeZone::UTC,
            Format::default(),
        )
    }

    /// Holds `journal` to have said, alone, `count` entries of the clock's
    /// timer refused at a warning, each naming what was refused and the
    /// kernel's `errno`.
    #[track_caller]
    fn timer_refused(journal: &Recording, count: usize, what: &str, errno: Errno) {
        assert_eq!(
            journal.said(),
            vec!["shell-clock-timer-failed"; count],
            "{journal:?}"
        );
        let cause = std::io::Error::from(errno).to_string();
        for entry in journal.of(&SHELL_CLOCK_TIMER_FAILED) {
            assert_eq!(entry.priority, Priority::Warning);
            assert!(
                entry.text.contains(what) && entry.text.contains(&cause),
                "{}",
                entry.text
            );
        }
    }

    #[test]
    fn a_timer_of_a_clock_that_is_gone_ends_its_watch() {
        // The write-only descriptor refuses the read with EBADF, which the
        // journal is told of; the watch goes on as long as the clock lives.
        let gone = glib::WeakRef::<WallClock>::new();
        let mut journal = Recording::default();
        assert_eq!(
            fired(&no_timer(), &gone, &mut journal),
            glib::ControlFlow::Break
        );
        timer_refused(&journal, 1, "read", Errno::BADF);
        let clock = clock();
        let notified = std::rc::Rc::new(std::cell::Cell::new(0));
        clock.connect_text_notify({
            let notified = notified.clone();
            move |_| notified.set(notified.get() + 1)
        });
        let mut journal = Recording::default();
        assert_eq!(
            fired(&no_timer(), &clock.downgrade(), &mut journal),
            glib::ControlFlow::Continue
        );
        // A fixed clock has no timer to set again.
        timer_refused(&journal, 1, "read", Errno::BADF);
        assert_eq!(
            notified.get(),
            0,
            "a fixed clock ticks at the same time: its text stays"
        );
    }

    #[test]
    fn a_timer_the_kernel_will_not_set_is_said() {
        let watch = Watch {
            timer: no_timer(),
            _monitor: None,
        };
        // EINVAL from timerfd_settime, which the journal is told of.
        let mut journal = Recording::default();
        watch.arm(60, &mut journal);
        timer_refused(&journal, 1, "set", Errno::INVAL);
        let error = refused(Errno::INVAL);
        let said = atomos_error::said(&error);
        assert!(
            said.starts_with("a timer of the kernel could not be made: "),
            "{said}"
        );
    }

    #[test]
    fn a_zone_read_three_ways() {
        let clock = clock();
        let berlin = TimeZone::get("Europe/Berlin")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut journal = Recording::default();
        zone_read(&clock, Ok(Ok(berlin.clone())), &mut journal);
        assert_eq!(clock.zone(), berlin);
        let unknown = TimeZone::get("Nowhere/Atlantis").map(|_| ());
        let error = unknown
            .err()
            .unwrap_or_else(|| panic!("Atlantis has a zone"));
        let cause = atomos_error::said(&error);
        zone_read(&clock, Ok(Err(error)), &mut journal);
        zone_read(&clock, Err(Box::new("lost")), &mut journal);
        assert_eq!(clock.zone(), berlin, "a failed read keeps the zone");
        // Read, nothing is said; a zone not read is said with why, and a
        // reader's panic as every app's work's.
        assert_eq!(
            journal.said(),
            ["shell-zone-not-followed", "app-work-panicked"]
        );
        let unread = &journal.of(&SHELL_ZONE_NOT_FOLLOWED)[0];
        assert_eq!(unread.priority, Priority::Warning);
        assert!(unread.text.contains(&cause), "{}", unread.text);
        assert_eq!(journal.of(&APP_WORK_PANICKED)[0].priority, Priority::Error);
    }

    #[test]
    fn without_a_monitor_the_zone_is_kept() {
        let refused = glib::Error::new(gio::IOErrorEnum::NotSupported, "no inotify");
        let mut journal = Recording::default();
        assert!(monitored(Err(refused), &clock(), &mut journal).is_none());
        assert_eq!(journal.said(), ["shell-zone-not-followed"]);
        let unwatched = &journal.of(&SHELL_ZONE_NOT_FOLLOWED)[0];
        assert_eq!(unwatched.priority, Priority::Warning);
        assert!(unwatched.text.contains("no inotify"), "{}", unwatched.text);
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
                let expected = TimeZone::try_system().unwrap_or_else(|_| chatham.clone());
                let mut journal = Recording::default();
                assert!(monitored(Ok(monitor.clone()), &clock, &mut journal).is_some());
                assert_eq!(journal, Recording::default(), "a monitor made says nothing");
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
}
