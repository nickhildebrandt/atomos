// SPDX-License-Identifier: Apache-2.0

//! The kernel's timers: a `timerfd` made, set absolute and read, and the
//! times the kernel speaks in turned into the instants and spans the clock
//! speaks in.

use std::os::fd::{AsRawFd as _, OwnedFd};
use std::time::Duration;

use atomos_syscall::time::{Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec};
use atomos_syscall_process::Errno;
use jiff::Timestamp;

use crate::{Error, Fault, Wall};

/// What a timer's read says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fired {
    /// Its time came.
    Time,
    /// The wall clock was set (`ECANCELED`).
    Set,
}

/// A timer on `clock`, which does not block and is not inherited.
pub(crate) fn made(clock: TimerfdClockId) -> Result<OwnedFd, Error> {
    atomos_syscall::time::timerfd_create(clock, TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC)
        .map_err(|errno| Error::Timer(errno.into()))
}

/// Reads a timer that woke the main loop: what it says, or nothing.
pub(crate) fn read(timer: &OwnedFd) -> Result<Option<Fired>, Fault> {
    let mut count = [0_u8; 8];
    fired_by(atomos_syscall::io::read(timer, &mut count))
}

/// What a timer's read ending with `read` says: nothing where it had
/// nothing to read (`EAGAIN`), as where the timer was set again between
/// the main loop's poll and its read -- the expiry the poll saw is gone.
pub(crate) fn fired_by(read: Result<usize, Errno>) -> Result<Option<Fired>, Fault> {
    match read {
        Ok(_) => Ok(Some(Fired::Time)),
        Err(Errno::AGAIN) => Ok(None),
        Err(Errno::CANCELED) => Ok(Some(Fired::Set)),
        Err(errno) => Err(Fault::Read(errno.into())),
    }
}

/// Sets the wall clock's `timer` to `wall`, `now` seconds after the epoch;
/// disarmed for [`Wall::Off`] ([`set_wall`]).
pub(crate) fn arm_wall(timer: &OwnedFd, wall: Wall, now: i64) -> Result<(), Fault> {
    let at = match wall {
        Wall::Off => None,
        Wall::Every(period) => Some(Timespec {
            tv_sec: period.after(now),
            tv_nsec: 0,
        }),
        Wall::At(at) => Some(wall_timespec(at)),
    };
    set_wall(timer, at).map_err(|errno| Fault::Arm(errno.into()))
}

/// Sets the wall clock's `timer` to `at`, absolute, or disarms it where it
/// is none -- and either way has the kernel cancel its read where the time
/// is set: a disarmed timer still tells a setting of the time.
pub(crate) fn set_wall(timer: &OwnedFd, at: Option<Timespec>) -> Result<(), Errno> {
    atomos_syscall::time::timerfd_settime(
        timer,
        TimerfdTimerFlags::ABSTIME | TimerfdTimerFlags::CANCEL_ON_SET,
        &once(at),
    )
}

/// A one-time setting at `at`; disarmed where it is none.
fn once(at: Option<Timespec>) -> Itimerspec {
    let nought = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    Itimerspec {
        it_interval: nought,
        it_value: at.unwrap_or(nought),
    }
}

/// A timer on the time since boot, set to `at` or disarmed, which the main
/// loop watches and which calls `then` with what its read said each time
/// it wakes the loop: the timer, which the caller sets again, and the watch, which
/// reads a descriptor of its own and closes it with itself.
pub(crate) fn deadline(
    at: Option<Duration>,
    then: impl Fn(Result<Option<Fired>, Fault>) + 'static,
) -> Result<(OwnedFd, glib::SourceId), Error> {
    let timer = made(TimerfdClockId::Boottime)?;
    let read_by = timer.try_clone().map_err(Error::Timer)?;
    set_boot(&timer, at).map_err(|errno| Error::Timer(errno.into()))?;
    let watch =
        glib_unix::unix_fd_add_local(read_by.as_raw_fd(), glib::IOCondition::IN, move |_, _| {
            then(read(&read_by));
            glib::ControlFlow::Continue
        });
    Ok((timer, watch))
}

/// Sets the boot clock's `timer` to `at`, absolute; disarmed where it is
/// none.
pub(crate) fn set_boot(timer: &OwnedFd, at: Option<Duration>) -> Result<(), Errno> {
    atomos_syscall::time::timerfd_settime(
        timer,
        TimerfdTimerFlags::ABSTIME,
        &once(at.map(boot_timespec)),
    )
}

/// Ends a watch of the main loop's that has not ended yet: one whose
/// callback returned `Break` is gone already, and is not removed again.
pub(crate) fn ended(watch: &glib::SourceId) {
    if let Some(source) = glib::MainContext::default().find_source_by_id(watch) {
        source.destroy();
    }
}

/// The time since boot the kernel's `read` of its clock says.
pub(crate) fn since_boot(read: Result<Timespec, Errno>) -> Result<Duration, Error> {
    read.map(|time| duration(&time))
        .map_err(|errno| Error::Boot(errno.into()))
}

/// A time of the kernel's as a span; nought before the clock's epoch.
pub(crate) fn duration(time: &Timespec) -> Duration {
    Duration::new(
        u64::try_from(time.tv_sec).unwrap_or(0),
        u32::try_from(time.tv_nsec).unwrap_or(0),
    )
}

/// An instant as the wall clock's timer is set to it; a nanosecond after
/// the epoch at the earliest, which is long past -- the epoch itself,
/// nought, would disarm it.
pub(crate) fn wall_timespec(at: Timestamp) -> Timespec {
    let at = at.max(Timestamp::UNIX_EPOCH);
    let tv_sec = at.as_second();
    Timespec {
        tv_sec,
        tv_nsec: i64::from(at.subsec_nanosecond()).max(i64::from(tv_sec == 0)),
    }
}

/// A time since boot as the boot clock's timer is set to it; at least a
/// nanosecond, as nought disarms it.
pub(crate) fn boot_timespec(at: Duration) -> Timespec {
    Timespec {
        tv_sec: i64::try_from(at.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(at.subsec_nanos().max(u32::from(at.is_zero()))),
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::time::Duration;

    use atomos_syscall::time::{TimerfdClockId, Timespec};
    use atomos_syscall_process::Errno;
    use jiff::Timestamp;

    use super::{
        Fired, arm_wall, boot_timespec, duration, fired_by, made, read, set_boot, since_boot,
        wall_timespec,
    };
    use crate::{Fault, Period, Wall};

    /// A descriptor that is no timer: `/dev/null`, opened for writing.
    fn no_timer() -> OwnedFd {
        std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .into()
    }

    #[test]
    fn a_timer_s_read_says_its_time_a_setting_of_the_clock_or_a_fault() {
        // timerfd_create(2): a read gives the expiries, EAGAIN where none is
        // left, ECANCELED where the clock was set under TFD_TIMER_CANCEL_ON_SET.
        assert_eq!(fired_by(Ok(8)).ok(), Some(Some(Fired::Time)));
        assert_eq!(fired_by(Err(Errno::AGAIN)).ok(), Some(None));
        assert_eq!(fired_by(Err(Errno::CANCELED)).ok(), Some(Some(Fired::Set)));
        let fault = fired_by(Err(Errno::BADF)).err();
        assert!(matches!(fault, Some(Fault::Read(_))), "{fault:?}");
        // A write-only descriptor refuses the read with EBADF; a timer that
        // has not come has nothing to read.
        assert!(matches!(read(&no_timer()), Err(Fault::Read(_))));
        let timer = made(TimerfdClockId::Realtime)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(read(&timer).ok(), Some(None));
    }

    #[test]
    fn a_timer_the_kernel_will_not_set_is_a_fault() {
        let fault = arm_wall(&no_timer(), Wall::Every(Period::Minute), 0).err();
        let said = fault.as_ref().map(|fault| atomos_error::said(fault));
        assert_eq!(
            said.as_deref(),
            Some("a clock's timer could not be set: Invalid argument (os error 22)")
        );
    }

    #[test]
    fn a_boot_timer_is_set_or_disarmed_and_no_timer_is_refused() {
        let timer = made(TimerfdClockId::Boottime)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(set_boot(&timer, Some(Duration::from_secs(1))), Ok(()));
        assert_eq!(set_boot(&timer, None), Ok(()));
        assert_eq!(set_boot(&no_timer(), None), Err(Errno::INVAL));
    }

    #[test]
    fn a_wall_timer_is_disarmed_set_to_a_tick_or_set_to_an_instant() {
        let timer = made(TimerfdClockId::Realtime)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for wall in [
            Wall::Off,
            Wall::Every(Period::Second),
            Wall::At(Timestamp::UNIX_EPOCH),
        ] {
            assert!(arm_wall(&timer, wall, 1_800_000_000).is_ok(), "{wall:?}");
        }
    }

    #[test]
    fn the_time_since_boot_is_the_kernel_s_or_its_refusal() {
        let time = Timespec {
            tv_sec: 7,
            tv_nsec: 0,
        };
        assert_eq!(since_boot(Ok(time)).ok(), Some(Duration::from_secs(7)));
        let refused = since_boot(Err(Errno::INVAL)).err();
        assert_eq!(
            refused
                .as_ref()
                .map(|error| atomos_error::said(error))
                .as_deref(),
            Some("the time since boot could not be read: Invalid argument (os error 22)")
        );
    }

    #[test]
    fn the_kernel_s_times_are_turned_into_the_clock_s_and_back() {
        let time = Timespec {
            tv_sec: 1_800_000_000,
            tv_nsec: 5,
        };
        assert_eq!(duration(&time), Duration::new(1_800_000_000, 5));
        assert_eq!(boot_timespec(Duration::new(1_800_000_000, 5)), time);
        let instant = Timestamp::new(1_800_000_000, 5)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(wall_timespec(instant), time);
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
    }
}
