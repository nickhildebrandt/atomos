// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `time` by Dan Gohman and the rustix
// contributors, under the Apache License 2.0 (ATTRIBUTION.md); the wall
// clock's steering, `clock_adjtime`, is atomos's own (decision 0125).

//! The kernel's clocks, timers that a descriptor becomes readable at, and
//! the wall clock steered: `clock_gettime(2)`, `timerfd_create(2)` and
//! `clock_adjtime(2)`.
//!
//! The kernel keeps the wall clock's discipline itself -- the frequency it
//! runs at, the error it is said to have, whether it is synchronised and a
//! leap second announced -- in what `clock_adjtime(2)` reads and writes,
//! the record [`Timex`]. Whoever sets it needs `CAP_SYS_TIME` of the
//! initial user namespace; anybody may read it, and `timedatectl` and
//! `systemd-time-wait-sync` read whether it is synchronised there.

use std::os::fd::{AsFd, OwnedFd};

use bitflags::bitflags;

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

bitflags! {
    /// `ADJ_*` of `clock_adjtime(2)`: which fields of a [`Timex`] a call
    /// writes. None of them is a read alone.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct TimexModes: u32 {
        /// `ADJ_OFFSET`: [`Timex::offset`], what the kernel's phase-locked
        /// loop is to correct -- taken only while `STA_PLL` is set.
        const OFFSET = libc::ADJ_OFFSET;
        /// `ADJ_FREQUENCY`: [`Timex::freq`], how much faster than its
        /// oscillator the clock runs.
        const FREQUENCY = libc::ADJ_FREQUENCY;
        /// `ADJ_MAXERROR`: [`Timex::maxerror`].
        const MAXERROR = libc::ADJ_MAXERROR;
        /// `ADJ_ESTERROR`: [`Timex::esterror`].
        const ESTERROR = libc::ADJ_ESTERROR;
        /// `ADJ_STATUS`: [`Timex::status`], its bits the kernel lets be
        /// written.
        const STATUS = libc::ADJ_STATUS;
        /// `ADJ_SETOFFSET`: the clock stepped by [`Timex::time`], a length
        /// of either sign.
        const SETOFFSET = libc::ADJ_SETOFFSET;
    }
}

bitflags! {
    /// `STA_*` of `clock_adjtime(2)`: the clock's status, as [`Timex::status`]
    /// holds it. The bits the kernel alone writes are read and never
    /// written; a bit this list does not name is kept as the kernel said it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct TimexStatus: i32 {
        /// `STA_PLL`: the kernel's phase-locked loop steers the clock.
        const PLL = libc::STA_PLL;
        /// `STA_PPSFREQ`: a pulse per second steers the frequency.
        const PPSFREQ = libc::STA_PPSFREQ;
        /// `STA_PPSTIME`: a pulse per second steers the time.
        const PPSTIME = libc::STA_PPSTIME;
        /// `STA_FLL`: the loop locks the frequency rather than the phase.
        const FLL = libc::STA_FLL;
        /// `STA_INS`: a leap second is inserted at the end of the day.
        const INS = libc::STA_INS;
        /// `STA_DEL`: a second is deleted at the end of the day.
        const DEL = libc::STA_DEL;
        /// `STA_UNSYNC`: the clock is not synchronised.
        const UNSYNC = libc::STA_UNSYNC;
        /// `STA_FREQHOLD`: the frequency is held.
        const FREQHOLD = libc::STA_FREQHOLD;
        /// `STA_PPSSIGNAL`: a pulse per second is present (read alone).
        const PPSSIGNAL = libc::STA_PPSSIGNAL;
        /// `STA_PPSJITTER`: the pulse jitters too much (read alone).
        const PPSJITTER = libc::STA_PPSJITTER;
        /// `STA_PPSWANDER`: the pulse wanders too much (read alone).
        const PPSWANDER = libc::STA_PPSWANDER;
        /// `STA_PPSERROR`: the pulse is calibrated wrongly (read alone).
        const PPSERROR = libc::STA_PPSERROR;
        /// `STA_CLOCKERR`: the clock's hardware failed (read alone).
        const CLOCKERR = libc::STA_CLOCKERR;
        /// `STA_NANO`: the record's lengths are in nanoseconds, not
        /// microseconds (read alone).
        const NANO = libc::STA_NANO;
        /// `STA_MODE`: the loop's mode is the frequency's (read alone).
        const MODE = libc::STA_MODE;
        /// `STA_CLK`: the clock's source (read alone).
        const CLK = libc::STA_CLK;
    }
}

/// The wall clock's discipline, `struct timex` of `clock_adjtime(2)`: what a
/// call writes ([`Timex::modes`] names which fields) and what it reads
/// back, every field of it.
///
/// Its lengths are in nanoseconds whichever unit the kernel keeps: a call
/// that writes is made in nanoseconds (`ADJ_NANO`), and one that only
/// reads converts what a kernel in microseconds says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Timex {
    /// Which fields a call writes; empty for a read.
    pub modes: TimexModes,
    /// What the kernel's phase-locked loop still has to correct, in
    /// nanoseconds; written with [`TimexModes::OFFSET`].
    pub offset: i64,
    /// How much faster than its oscillator the clock runs, in parts per
    /// million scaled by 2^16: within the kernel's 500 ppm.
    pub freq: i64,
    /// The most the clock is said to be off, in microseconds; the kernel
    /// adds 500 ppm of it every second, and calls the clock unsynchronised
    /// from 16 s on.
    pub maxerror: i64,
    /// The error the clock is estimated to have, in microseconds.
    pub esterror: i64,
    /// The clock's status.
    pub status: TimexStatus,
    /// The phase-locked loop's time constant (read alone).
    pub constant: i64,
    /// The clock's precision, in microseconds (read alone).
    pub precision: i64,
    /// The most frequency the kernel takes, in parts per million scaled by
    /// 2^16 (read alone).
    pub tolerance: i64,
    /// Read: the clock's time. Written with [`TimexModes::SETOFFSET`]: the
    /// length it is stepped by, of either sign -- the crate makes it the
    /// form the kernel takes, its nanoseconds in `[0, 10^9)`.
    pub time: Timespec,
    /// The length of a tick, in microseconds (read alone).
    pub tick: i64,
    /// The offset of International Atomic Time from the clock, in seconds
    /// (read alone).
    pub tai: i32,
}

impl Timex {
    /// A record that writes nothing: [`clock_adjtime`] with it reads.
    pub const READ: Self = Self {
        modes: TimexModes::empty(),
        offset: 0,
        freq: 0,
        maxerror: 0,
        esterror: 0,
        status: TimexStatus::empty(),
        constant: 0,
        precision: 0,
        tolerance: 0,
        time: Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        },
        tick: 0,
        tai: 0,
    };

    /// The record as the kernel reads it: in nanoseconds where it writes,
    /// its step made the kernel's form.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] for a mode or a status bit this crate does not
    /// name -- the kernel would keep a status bit it has no meaning for --
    /// and for a step of more seconds than a `time_t` holds.
    fn raw(&self) -> Result<libc::timex, Errno> {
        if !TimexModes::all().contains(self.modes) || !TimexStatus::all().contains(self.status) {
            return Err(Errno::INVAL);
        }
        let mut raw = raw::time::timex();
        if !self.modes.is_empty() {
            raw.modes = self.modes.bits() | libc::ADJ_NANO;
        }
        raw.offset = self.offset;
        raw.freq = self.freq;
        raw.maxerror = self.maxerror;
        raw.esterror = self.esterror;
        raw.status = self.status.bits();
        if self.modes.contains(TimexModes::SETOFFSET) {
            raw.time = stepped_by(self.time)?;
        }
        Ok(raw)
    }

    /// The record the kernel wrote, its lengths made nanoseconds.
    fn of(raw: &libc::timex) -> Self {
        let status = TimexStatus::from_bits_retain(raw.status);
        let scale = if status.contains(TimexStatus::NANO) {
            1
        } else {
            1000
        };
        Self {
            modes: TimexModes::empty(),
            offset: raw.offset.saturating_mul(scale),
            freq: raw.freq,
            maxerror: raw.maxerror,
            esterror: raw.esterror,
            status,
            constant: raw.constant,
            precision: raw.precision,
            tolerance: raw.tolerance,
            time: Timespec {
                tv_sec: raw.time.tv_sec,
                tv_nsec: raw.time.tv_usec.saturating_mul(scale),
            },
            tick: raw.tick,
            tai: raw.tai,
        }
    }
}

/// A step of the clock as `ADJ_SETOFFSET` with `ADJ_NANO` takes it: whole
/// seconds of either sign, and nanoseconds in `[0, 10^9)` after them -- so
/// that half a second back is a second back and half a second forward.
///
/// # Errors
///
/// [`Errno::INVAL`] for a length of more seconds than a `time_t` holds.
fn stepped_by(step: Timespec) -> Result<libc::timeval, Errno> {
    const NANOSECONDS: i128 = 1_000_000_000;
    let total = i128::from(step.tv_sec) * NANOSECONDS + i128::from(step.tv_nsec);
    Ok(libc::timeval {
        tv_sec: i64::try_from(total.div_euclid(NANOSECONDS)).map_err(|_| Errno::INVAL)?,
        tv_usec: i64::try_from(total.rem_euclid(NANOSECONDS)).map_err(|_| Errno::INVAL)?,
    })
}

/// The clock's state, as `clock_adjtime(2)` returns it: whether a leap
/// second is due, and whether the clock is synchronised at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClockState {
    /// `TIME_OK`: synchronised, no leap second due.
    Ok,
    /// `TIME_INS`: a leap second is inserted at the end of the day.
    Insert,
    /// `TIME_DEL`: a second is deleted at the end of the day.
    Delete,
    /// `TIME_OOP`: a leap second is being inserted now.
    InProgress,
    /// `TIME_WAIT`: a leap second has just been inserted or deleted.
    Wait,
    /// `TIME_ERROR`: the clock is not synchronised.
    Error,
}

impl ClockState {
    /// The state of the number the call returned.
    ///
    /// # Errors
    ///
    /// [`Errno::INVAL`] for a number that is no state of `time(7)`'s.
    const fn of(state: libc::c_int) -> Result<Self, Errno> {
        Ok(match state {
            libc::TIME_OK => Self::Ok,
            libc::TIME_INS => Self::Insert,
            libc::TIME_DEL => Self::Delete,
            libc::TIME_OOP => Self::InProgress,
            libc::TIME_WAIT => Self::Wait,
            libc::TIME_ERROR => Self::Error,
            _ => return Err(Errno::INVAL),
        })
    }
}

/// `clock_adjtime(2)` of the wall clock: the fields `timex.modes` names
/// written -- nothing where it names none -- and the clock's state and
/// discipline read back.
///
/// # Errors
///
/// [`Errno::INVAL`] before any call for a mode or a status bit this crate
/// does not name, or a step of more seconds than a `time_t` holds; what
/// the kernel answered: [`Errno::PERM`] for a write without `CAP_SYS_TIME`
/// of the initial user namespace.
pub fn clock_adjtime(timex: &Timex) -> Result<(ClockState, Timex), Errno> {
    let mut raw = timex.raw()?;
    let state = raw::time::clock_adjtime(libc::CLOCK_REALTIME, &mut raw)?;
    Ok((ClockState::of(state)?, Timex::of(&raw)))
}

/// `clock_gettime(2)`: what a clock says now.
///
/// # Errors
///
/// What the kernel answered -- for these three clocks, there on every
/// kernel atomos runs on (Linux 2.6.39 and later), nothing it is known to
/// answer; said rather than taken for the epoch.
pub fn clock_gettime(clock: ClockId) -> Result<Timespec, Errno> {
    let clock = match clock {
        ClockId::Realtime => libc::CLOCK_REALTIME,
        ClockId::Monotonic => libc::CLOCK_MONOTONIC,
        ClockId::Boottime => libc::CLOCK_BOOTTIME,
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

    use super::{
        ClockId, ClockState, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
        Timex, TimexModes, TimexStatus,
    };
    use crate::Errno;
    use crate::raw::process::forked;

    /// A length of `seconds` and `nanoseconds`.
    fn length(seconds: i64, nanoseconds: i64) -> Timespec {
        Timespec {
            tv_sec: seconds,
            tv_nsec: nanoseconds,
        }
    }

    #[test]
    fn the_wall_clock_s_discipline_is_read_by_anybody_and_is_the_kernel_s() {
        let before = super::clock_gettime(ClockId::Realtime).expect("read");
        let (state, read) = super::clock_adjtime(&Timex::READ).expect("anybody reads");
        let after = super::clock_gettime(ClockId::Realtime).expect("read");
        // A read writes nothing, and says so.
        assert_eq!(read.modes, TimexModes::empty());
        // The clock's time, in nanoseconds whichever unit the kernel keeps.
        assert!(before <= read.time && read.time <= after, "{read:?}");
        assert!((0..1_000_000_000).contains(&read.time.tv_nsec), "{read:?}");
        // Within what the kernel lets a clock run at, 500 ppm, and that
        // limit said as the kernel says it (`MAXFREQ_SCALED`).
        assert_eq!(read.tolerance, 500 << 16);
        assert!(read.freq.abs() <= read.tolerance, "{read:?}");
        // A tick of the user's 100 Hz, `USER_HZ`, in microseconds.
        assert_eq!(read.tick, 10_000);
        assert!(read.maxerror >= 0 && read.esterror >= 0 && read.precision >= 1);
        // Synchronised or not, as the status says (`is_error_status` of
        // the kernel's `ntp.c`, with no pulse per second).
        assert_eq!(
            state == ClockState::Error,
            read.status
                .intersects(TimexStatus::UNSYNC | TimexStatus::CLOCKERR),
            "{state:?} {read:?}"
        );
    }

    #[test]
    fn a_write_without_the_capability_to_set_the_clock_is_refused() {
        // In a child of the test's with every capability dropped -- so that
        // a test run as root still sets nothing -- each write the time
        // service makes is refused before it changes anything.
        let writes = [
            TimexModes::FREQUENCY,
            TimexModes::MAXERROR | TimexModes::ESTERROR | TimexModes::STATUS,
            TimexModes::SETOFFSET,
            TimexModes::OFFSET | TimexModes::STATUS,
        ];
        let status = forked(|| {
            crate::thread::without_capabilities()
                && writes.iter().all(|&modes| {
                    let timex = Timex {
                        modes,
                        time: length(0, -1),
                        ..Timex::READ
                    };
                    super::clock_adjtime(&timex) == Err(Errno::PERM)
                })
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn the_clock_is_the_initial_namespace_s_even_to_root_with_every_capability() {
        // Root of a user namespace of its own holds CAP_SYS_TIME there, and
        // the wall clock is not the namespace's: still refused.
        let status = forked(|| {
            crate::thread::in_namespaces()
                && super::clock_adjtime(&Timex {
                    modes: TimexModes::FREQUENCY,
                    ..Timex::READ
                }) == Err(Errno::PERM)
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn a_step_back_is_whole_seconds_back_and_nanoseconds_forward() {
        for (step, seconds, nanoseconds) in [
            (length(0, 0), 0, 0),
            (length(2, 5), 2, 5),
            (length(0, -1), -1, 999_999_999),
            (length(0, -500_000_000), -1, 500_000_000),
            (length(-1, 500_000_000), -1, 500_000_000),
            (length(-3, 0), -3, 0),
            (length(1, -1), 0, 999_999_999),
            (length(0, 2_500_000_000), 2, 500_000_000),
        ] {
            let kernel = super::stepped_by(step).expect("in range");
            assert_eq!(
                (kernel.tv_sec, kernel.tv_usec),
                (seconds, nanoseconds),
                "{step:?}"
            );
        }
        // More seconds than a `time_t` holds are none the kernel takes.
        assert_eq!(
            super::stepped_by(length(i64::MAX, 1_000_000_000)).map(drop),
            Err(Errno::INVAL)
        );
        assert_eq!(
            super::stepped_by(length(i64::MIN, -1)).map(drop),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn a_write_is_made_in_nanoseconds_and_a_read_writes_nothing() {
        let read = Timex::READ.raw().expect("made");
        assert_eq!(read.modes, 0);
        let step = Timex {
            modes: TimexModes::SETOFFSET,
            time: length(0, -250_000_000),
            ..Timex::READ
        }
        .raw()
        .expect("made");
        assert_eq!(step.modes, libc::ADJ_SETOFFSET | libc::ADJ_NANO);
        assert_eq!((step.time.tv_sec, step.time.tv_usec), (-1, 750_000_000));
        let dropped = Timex {
            modes: TimexModes::OFFSET,
            offset: -40,
            ..Timex::READ
        }
        .raw()
        .expect("made");
        assert_eq!(dropped.modes, libc::ADJ_OFFSET | libc::ADJ_NANO);
        assert_eq!(dropped.offset, -40);
        let discipline = Timex {
            modes: TimexModes::FREQUENCY | TimexModes::MAXERROR | TimexModes::ESTERROR,
            freq: -3 << 16,
            maxerror: 1500,
            esterror: 20,
            status: TimexStatus::INS,
            time: length(9, 9),
            ..Timex::READ
        }
        .raw()
        .expect("made");
        assert_eq!(
            (
                discipline.freq,
                discipline.maxerror,
                discipline.esterror,
                discipline.status
            ),
            (-3 << 16, 1500, 20, libc::STA_INS)
        );
        // A time is the kernel's only where the clock is stepped by it.
        assert_eq!((discipline.time.tv_sec, discipline.time.tv_usec), (0, 0));
        assert_eq!(
            Timex {
                modes: TimexModes::SETOFFSET,
                time: length(i64::MAX, 1_000_000_000),
                ..Timex::READ
            }
            .raw()
            .map(drop),
            Err(Errno::INVAL)
        );
        // A bit this crate does not name is refused before any call, never
        // masked (SC-8): `ADJ_TICK` among the modes, a status bit the
        // kernel has no meaning for.
        for timex in [
            Timex {
                modes: TimexModes::from_bits_retain(libc::ADJ_TICK),
                ..Timex::READ
            },
            Timex {
                modes: TimexModes::STATUS,
                status: TimexStatus::from_bits_retain(1 << 20),
                ..Timex::READ
            },
        ] {
            assert_eq!(timex.raw().map(drop), Err(Errno::INVAL), "{timex:?}");
            assert_eq!(super::clock_adjtime(&timex).map(drop), Err(Errno::INVAL));
        }
    }

    #[test]
    fn a_kernel_in_microseconds_is_read_in_nanoseconds() {
        let mut raw = crate::raw::time::timex();
        raw.offset = 7;
        raw.time.tv_sec = 1_700_000_000;
        raw.time.tv_usec = 250;
        raw.status = libc::STA_PLL;
        raw.freq = 1 << 16;
        raw.maxerror = 16;
        raw.esterror = 4;
        raw.constant = 2;
        raw.precision = 1;
        raw.tolerance = 500 << 16;
        raw.tick = 10_000;
        raw.tai = 37;
        let micro = Timex::of(&raw);
        assert_eq!(micro.offset, 7_000);
        assert_eq!(micro.time, length(1_700_000_000, 250_000));
        assert_eq!(
            (
                micro.freq,
                micro.maxerror,
                micro.esterror,
                micro.constant,
                micro.precision,
                micro.tolerance,
                micro.tick,
                micro.tai
            ),
            (1 << 16, 16, 4, 2, 1, 500 << 16, 10_000, 37)
        );
        raw.status = libc::STA_PLL | libc::STA_NANO;
        let nano = Timex::of(&raw);
        assert_eq!((nano.offset, nano.time), (7, length(1_700_000_000, 250)));
        assert_eq!(nano.status, TimexStatus::PLL | TimexStatus::NANO);
        // A bit no name of this crate's is kept as the kernel said it.
        raw.status = 1 << 20;
        assert_eq!(Timex::of(&raw).status.bits(), 1 << 20);
    }

    #[test]
    fn every_state_of_the_clock_is_one_of_time_7_s() {
        for (number, state) in [
            (0, ClockState::Ok),
            (1, ClockState::Insert),
            (2, ClockState::Delete),
            (3, ClockState::InProgress),
            (4, ClockState::Wait),
            (5, ClockState::Error),
        ] {
            assert_eq!(ClockState::of(number), Ok(state));
        }
        assert_eq!(ClockState::of(6), Err(Errno::INVAL));
        assert_eq!(ClockState::of(-1), Err(Errno::INVAL));
    }

    #[test]
    fn the_discipline_s_constants_and_record_are_the_kernel_s() {
        // As `linux/timex.h` defines them (Linux 6.12): the modes, the
        // status bits and the record's size -- glibc's `struct timex` is the
        // kernel's `__kernel_timex` on x86-64, 208 bytes.
        for (ours, header) in [
            (TimexModes::OFFSET.bits(), 0x0001),
            (TimexModes::FREQUENCY.bits(), 0x0002),
            (TimexModes::MAXERROR.bits(), 0x0004),
            (TimexModes::ESTERROR.bits(), 0x0008),
            (TimexModes::STATUS.bits(), 0x0010),
            (TimexModes::SETOFFSET.bits(), 0x0100),
            (libc::ADJ_NANO, 0x2000),
        ] {
            assert_eq!(ours, header);
        }
        for (ours, header) in [
            (TimexStatus::PLL, 0x0001),
            (TimexStatus::PPSFREQ, 0x0002),
            (TimexStatus::PPSTIME, 0x0004),
            (TimexStatus::FLL, 0x0008),
            (TimexStatus::INS, 0x0010),
            (TimexStatus::DEL, 0x0020),
            (TimexStatus::UNSYNC, 0x0040),
            (TimexStatus::FREQHOLD, 0x0080),
            (TimexStatus::PPSSIGNAL, 0x0100),
            (TimexStatus::PPSJITTER, 0x0200),
            (TimexStatus::PPSWANDER, 0x0400),
            (TimexStatus::PPSERROR, 0x0800),
            (TimexStatus::CLOCKERR, 0x1000),
            (TimexStatus::NANO, 0x2000),
            (TimexStatus::MODE, 0x4000),
            (TimexStatus::CLK, 0x8000),
        ] {
            assert_eq!(ours.bits(), header, "{ours:?}");
        }
        assert_eq!(std::mem::size_of::<libc::timex>(), 208);
    }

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
