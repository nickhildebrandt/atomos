// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `time` by Dan Gohman and the rustix
// contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! The kernel's clocks, and timers that a descriptor becomes readable at:
//! `clock_gettime(2)` and `timerfd_create(2)`.

use std::os::fd::{AsFd, OwnedFd};

use bitflags::bitflags;

use crate::process::Pid;
use crate::{Errno, raw};

/// A moment or a length of time, `struct timespec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timespec {
    /// Whole seconds.
    pub tv_sec: i64,
    /// Nanoseconds past them, below 10^9.
    pub tv_nsec: i64,
}

impl Timespec {
    /// The value as the C library takes it.
    pub(crate) const fn raw(self) -> libc::timespec {
        libc::timespec {
            tv_sec: self.tv_sec,
            tv_nsec: self.tv_nsec,
        }
    }

    /// The value the C library wrote.
    const fn of(raw: libc::timespec) -> Self {
        Self {
            tv_sec: raw.tv_sec,
            tv_nsec: raw.tv_nsec,
        }
    }
}

/// A timer's setting, `struct itimerspec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Itimerspec {
    /// How often it expires again after the first; nought for once.
    pub it_interval: Timespec,
    /// When it first expires; nought disarms it.
    pub it_value: Timespec,
}

/// A clock [`clock_gettime`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClockId {
    /// `CLOCK_REALTIME`: the wall clock, which may be set.
    Realtime,
    /// `CLOCK_MONOTONIC`: time since an unspecified start, never set, the
    /// time suspended left out.
    Monotonic,
    /// `CLOCK_BOOTTIME`: time since the boot, the time suspended included.
    Boottime,
    /// The processor time one thread of this process has used, read from
    /// any of its threads: the clock `pthread_getcpuclockid(3)` names, the
    /// kernel's `MAKE_THREAD_CPUCLOCK(tid, CPUCLOCK_SCHED)`. A thread of
    /// another process has none here (`EINVAL`).
    ThreadCputime(Pid),
}

/// A clock a timer of [`timerfd_create`] counts by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimerfdClockId {
    /// `CLOCK_REALTIME`.
    Realtime,
    /// `CLOCK_BOOTTIME`.
    Boottime,
    /// `CLOCK_BOOTTIME_ALARM`: the boot clock, and the machine woken from
    /// suspend for the timer's expiry -- the kernel's `alarmtimer` sets the
    /// real-time clock to the earliest such timer as the machine suspends.
    /// Made only with `CAP_WAKE_ALARM`.
    BoottimeAlarm,
}

bitflags! {
    /// `TFD_*` of timerfd_create(2): how the descriptor is made.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct TimerfdFlags: u32 {
        /// `TFD_NONBLOCK`: a read waits for nothing.
        const NONBLOCK = libc::TFD_NONBLOCK as u32;
        /// `TFD_CLOEXEC`: closed when the process executes a program.
        const CLOEXEC = libc::TFD_CLOEXEC as u32;
    }
}

bitflags! {
    /// `TFD_TIMER_*` of timerfd_settime(2): how a setting is read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct TimerfdTimerFlags: u32 {
        /// `TFD_TIMER_ABSTIME`: the first expiry is a moment of the clock,
        /// not a length from now.
        const ABSTIME = libc::TFD_TIMER_ABSTIME as u32;
        /// `TFD_TIMER_CANCEL_ON_SET`: a read fails with `ECANCELED` once the
        /// wall clock is set.
        const CANCEL_ON_SET = libc::TFD_TIMER_CANCEL_ON_SET as u32;
    }
}

/// `clock_gettime(2)`: what a clock says now.
///
/// # Errors
///
/// What the kernel answered -- for the realtime, monotonic and boot
/// clocks, there on every kernel atomos runs on (Linux 2.6.39 and later),
/// nothing it is known to answer; said rather than taken for the epoch.
/// [`Errno::INVAL`] for [`ClockId::ThreadCputime`] of a thread that is not
/// one of this process's, or has ended.
pub fn clock_gettime(clock: ClockId) -> Result<Timespec, Errno> {
    let clock = match clock {
        ClockId::Realtime => libc::CLOCK_REALTIME,
        ClockId::Monotonic => libc::CLOCK_MONOTONIC,
        ClockId::Boottime => libc::CLOCK_BOOTTIME,
        // The thread's number inverted, above the clock's kind and the
        // bit that says it is a thread's, as glibc encodes it.
        ClockId::ThreadCputime(thread) => (!thread.as_raw_nonzero().get() << 3) | 6,
    };
    raw::time::clock_gettime(clock).map(Timespec::of)
}

/// `timerfd_create(2)`: a timer on a descriptor, readable once it expired.
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] for
/// [`TimerfdClockId::BoottimeAlarm`] without `CAP_WAKE_ALARM`.
pub fn timerfd_create(clock: TimerfdClockId, flags: TimerfdFlags) -> Result<OwnedFd, Errno> {
    let clock = match clock {
        TimerfdClockId::Realtime => libc::CLOCK_REALTIME,
        TimerfdClockId::Boottime => libc::CLOCK_BOOTTIME,
        TimerfdClockId::BoottimeAlarm => libc::CLOCK_BOOTTIME_ALARM,
    };
    raw::time::timerfd_create(clock, flags.bits().cast_signed())
}

/// `timerfd_settime(2)`: a timer set, or disarmed by a value of nought.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for nanoseconds out of range.
pub fn timerfd_settime(
    timer: impl AsFd,
    flags: TimerfdTimerFlags,
    setting: &Itimerspec,
) -> Result<(), Errno> {
    let setting = libc::itimerspec {
        it_interval: setting.it_interval.raw(),
        it_value: setting.it_value.raw(),
    };
    raw::time::timerfd_settime(timer.as_fd(), flags.bits().cast_signed(), &setting)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::{ClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec};
    use crate::Errno;

    #[test]
    fn the_wall_clock_is_the_standard_library_s_and_the_boot_clock_runs() {
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970");
        let now = super::clock_gettime(ClockId::Realtime).expect("read");
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970");
        let now = Duration::new(
            now.tv_sec.cast_unsigned(),
            u32::try_from(now.tv_nsec).expect("below a second"),
        );
        assert!(
            before <= now && now <= after,
            "{before:?} {now:?} {after:?}"
        );
        let boot = super::clock_gettime(ClockId::Boottime).expect("read");
        assert!(boot.tv_sec > 0 || boot.tv_nsec > 0);
        assert!(super::clock_gettime(ClockId::Boottime).expect("read") >= boot);
        let monotonic = super::clock_gettime(ClockId::Monotonic).expect("read");
        assert!(super::clock_gettime(ClockId::Monotonic).expect("read") >= monotonic);
        // Suspended or not, the boot's clock runs at least as far.
        assert!(super::clock_gettime(ClockId::Boottime).expect("read") >= monotonic);
    }

    /// What a clock reads, as a span from its zero.
    fn read(clock: ClockId) -> Duration {
        let now = super::clock_gettime(clock).expect("read");
        Duration::new(
            now.tv_sec.cast_unsigned(),
            u32::try_from(now.tv_nsec).expect("below a second"),
        )
    }

    #[test]
    fn a_thread_s_processor_clock_runs_while_it_works_and_only_for_its_process() {
        // Another thread reads the worker's clock, and sees it run as the
        // worker spins.
        let stop = std::sync::atomic::AtomicBool::new(false);
        let (told, tid) = std::sync::mpsc::channel();
        let ended = std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                told.send(crate::thread::gettid().expect("own"))
                    .expect("sent");
                let mut spun = 0_u64;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    spun = std::hint::black_box(spun + 1);
                }
                spun
            });
            let worker_id = tid.recv().expect("told");
            let clock = ClockId::ThreadCputime(worker_id);
            let start = read(clock);
            while read(clock).saturating_sub(start) < Duration::from_millis(1) {
                std::hint::spin_loop();
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            assert!(worker.join().expect("worked") > 0);
            worker_id
        });
        // A thread's clock stands still while it sleeps; a thread that has
        // ended has none.
        let own = ClockId::ThreadCputime(crate::thread::gettid().expect("own"));
        let before = read(own);
        let resting = std::time::Instant::now();
        std::thread::sleep(Duration::from_millis(20));
        let rested = resting.elapsed();
        let used = read(own).saturating_sub(before);
        assert!(used < rested, "{used:?} of {rested:?} asleep");
        assert_eq!(
            super::clock_gettime(ClockId::ThreadCputime(ended)),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn a_timer_s_descriptor_is_readable_once_it_expired() {
        for clock in [TimerfdClockId::Realtime, TimerfdClockId::Boottime] {
            let timer =
                super::timerfd_create(clock, TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC)
                    .expect("made");
            let mut expiries = [0_u8; 8];
            assert_eq!(crate::io::read(&timer, &mut expiries), Err(Errno::AGAIN));
            let once = Itimerspec {
                it_interval: Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
                it_value: Timespec {
                    tv_sec: 0,
                    tv_nsec: 1,
                },
            };
            super::timerfd_settime(&timer, TimerfdTimerFlags::empty(), &once).expect("set");
            // A nanosecond from now: expired before a poll returns.
            let mut watched = [crate::event::PollFd::new(
                &timer,
                crate::event::PollFlags::IN,
            )];
            crate::event::poll(&mut watched, None).expect("readable");
            assert_eq!(crate::io::read(&timer, &mut expiries), Ok(8));
            assert_eq!(u64::from_ne_bytes(expiries), 1);
        }
    }

    #[test]
    fn a_moment_of_the_clock_is_set_and_nanoseconds_out_of_range_refused() {
        let timer =
            super::timerfd_create(TimerfdClockId::Realtime, TimerfdFlags::CLOEXEC).expect("made");
        let past = Itimerspec {
            it_interval: Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value: Timespec {
                tv_sec: 1,
                tv_nsec: 0,
            },
        };
        super::timerfd_settime(
            &timer,
            TimerfdTimerFlags::ABSTIME | TimerfdTimerFlags::CANCEL_ON_SET,
            &past,
        )
        .expect("set");
        let wrong = Itimerspec {
            it_interval: Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value: Timespec {
                tv_sec: 0,
                tv_nsec: 1_000_000_000,
            },
        };
        assert_eq!(
            super::timerfd_settime(&timer, TimerfdTimerFlags::empty(), &wrong),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn a_timer_that_wakes_the_machine_needs_the_capability_to_wake_it() {
        // The tests run without CAP_WAKE_ALARM, as every atomos program but
        // the wake broker does: the kernel refuses the clock. Where a run
        // holds it -- root in a test machine -- the timer is made and set.
        match super::timerfd_create(
            TimerfdClockId::BoottimeAlarm,
            TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
        ) {
            Err(errno) => assert_eq!(errno, Errno::PERM),
            Ok(timer) => {
                let now = super::clock_gettime(ClockId::Boottime).expect("read");
                let later = Itimerspec {
                    it_interval: Timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    },
                    it_value: Timespec {
                        tv_sec: now.tv_sec + 3600,
                        tv_nsec: 0,
                    },
                };
                super::timerfd_settime(&timer, TimerfdTimerFlags::ABSTIME, &later).expect("set");
            }
        }
    }

    #[test]
    fn every_constant_is_the_kernel_s() {
        use linux_raw_sys::general as kernel;
        assert_eq!(
            libc::CLOCK_BOOTTIME_ALARM.cast_unsigned(),
            kernel::CLOCK_BOOTTIME_ALARM
        );
        assert_eq!(TimerfdFlags::NONBLOCK.bits(), kernel::O_NONBLOCK);
        assert_eq!(TimerfdFlags::CLOEXEC.bits(), kernel::O_CLOEXEC);
        assert_eq!(TimerfdTimerFlags::ABSTIME.bits(), 1);
        assert_eq!(TimerfdTimerFlags::CANCEL_ON_SET.bits(), 2);
        assert_eq!(
            std::mem::size_of::<libc::timespec>(),
            std::mem::size_of::<kernel::__kernel_timespec>()
        );
        assert_eq!(
            std::mem::size_of::<libc::itimerspec>(),
            std::mem::size_of::<kernel::__kernel_itimerspec>()
        );
    }
}
