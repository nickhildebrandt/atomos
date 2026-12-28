// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `time` by Dan Gohman and the rustix
// contributors, under the Apache License 2.0 (ATTRIBUTION.md); the wall
// clock's steering, `clock_adjtime`, is atomos's own (decision 0125).

//! The kernel's clocks, timers that a descriptor becomes readable at, and
//! the wall clock steered: `clock_gettime(2)`, `clock_settime(2)`,
//! `timerfd_create(2)` and `clock_adjtime(2)`.
//!
//! The kernel keeps the wall clock's discipline itself -- the frequency it
//! runs at, the error it is said to have, whether it is synchronised and a
//! leap second announced -- in what `clock_adjtime(2)` reads and writes,
//! the record [`Timex`]. Whoever sets it needs `CAP_SYS_TIME` of the
//! initial user namespace; anybody may read it, and `timedatectl` and
//! `systemd-time-wait-sync` read whether it is synchronised there.

use std::os::fd::{AsFd, OwnedFd};
use std::time::Duration;

use atomos_syscall_process::Errno;
use bitflags::bitflags;

use crate::raw;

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

    /// What is left of this length once `passed` has passed, nought at
    /// least. A value that is no length -- seconds below nought,
    /// nanoseconds outside 0 to 10^9 - 1 -- is left as it is, for the
    /// kernel to refuse (`EINVAL`).
    pub(crate) fn left_after(self, passed: Duration) -> Self {
        match (u64::try_from(self.tv_sec), u32::try_from(self.tv_nsec)) {
            (Ok(seconds), Ok(nanoseconds)) if nanoseconds < NANOSECONDS_PER_SECOND => {
                Self::from(Duration::new(seconds, nanoseconds).saturating_sub(passed))
            }
            _ => self,
        }
    }
}

/// Nanoseconds in a second: the first a `timespec`'s nanoseconds may not be.
const NANOSECONDS_PER_SECOND: u32 = 1_000_000_000;

/// A length of time as the kernel takes one: at most `i64::MAX` seconds,
/// which no wait or timer of atomos's comes near.
impl From<Duration> for Timespec {
    fn from(length: Duration) -> Self {
        Self {
            tv_sec: i64::try_from(length.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(length.subsec_nanos()),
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
    /// The calling process's processor time as the kernel's limits count
    /// it: user and system time -- on a kernel that accounts by the tick,
    /// as Debian's does on a processor not given `nohz_full=`, charged a
    /// tick at a time to the thread a tick finds running -- the clock
    /// `RLIMIT_CPU` and `ITIMER_PROF` are checked against
    /// (`CPUCLOCK_PROF`). Not [`ClockId::ProcessCpuTime`], the scheduler's
    /// exact count, which `/proc/<pid>/stat` and `getrusage(2)` follow
    /// too: a process that runs between ticks runs on that clock and not
    /// on this one, and so past its limit by it.
    ProcessProfiling,
    /// `CLOCK_PROCESS_CPUTIME_ID` of the process `Pid`, the calling one's
    /// by its own ID: the processor time its threads ran, as the scheduler
    /// counts it to the nanosecond (`CPUCLOCK_SCHED`). The calling thread's
    /// share is brought up to date as it reads; another thread that runs as
    /// it is read is counted to its last tick or switch, as
    /// `/proc/<pid>/schedstat` says it -- a reader that needs all of it
    /// reads once the thread has left its processor. Work moves it; a wait
    /// for a processor, a timer or an event does not. Any process's is read
    /// without a permission of its own: a parent reads what its helper did,
    /// which the helper's filter keeps it from saying itself.
    ProcessCpuTime(atomos_syscall_process::process::Pid),
    /// The processor time one thread of this process has used, read from
    /// any of its threads: the clock `pthread_getcpuclockid(3)` names, the
    /// kernel's `MAKE_THREAD_CPUCLOCK(tid, CPUCLOCK_SCHED)`, counted to the
    /// nanosecond as [`ClockId::ProcessCpuTime`] is. A thread of another
    /// process has none here (`EINVAL`).
    ThreadCpuTime(atomos_syscall_process::process::Pid),
}

/// The clock of the process `pid` that `clock` names, as the kernel
/// encodes it (`MAKE_PROCESS_CPUCLOCK` of include/linux/posix-timers_types.h,
/// which glibc's kernel-posix-cpu-timers.h repeats): the process's ID
/// inverted above three bits (all of them set for ID 0, the calling
/// process), bit 2 clear for the whole process, and the clock in bits 0
/// and 1.
const fn process_clock(pid: libc::pid_t, clock: libc::clockid_t) -> libc::clockid_t {
    (!pid << 3) | clock
}

/// The clock of the thread `tid` of the calling process that `clock`
/// names, as the kernel encodes it (`MAKE_THREAD_CPUCLOCK`): as
/// [`process_clock`], with bit 2, `CPUCLOCK_PERTHREAD_MASK`, set.
const fn thread_clock(tid: libc::pid_t, clock: libc::clockid_t) -> libc::clockid_t {
    process_clock(tid, clock) | CPUCLOCK_PERTHREAD
}

/// The bit that makes a clock of [`process_clock`] a thread's,
/// `CPUCLOCK_PERTHREAD_MASK`.
const CPUCLOCK_PERTHREAD: libc::clockid_t = 4;

/// The profiling clock, `CPUCLOCK_PROF`.
const CPUCLOCK_PROF: libc::clockid_t = 0;

/// The scheduler's clock, `CPUCLOCK_SCHED`.
const CPUCLOCK_SCHED: libc::clockid_t = 2;

/// The clock identifier of [`ClockId::ProcessProfiling`]: the calling
/// process's profiling clock.
const PROCESS_PROFILING: libc::clockid_t = process_clock(0, CPUCLOCK_PROF);

/// A clock a timer of [`timerfd_create`] counts by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimerfdClockId {
    /// `CLOCK_REALTIME`.
    Realtime,
    /// `CLOCK_MONOTONIC`: the clock `std::time::Instant` reads.
    Monotonic,
    /// `CLOCK_BOOTTIME`.
    Boottime,
    /// `CLOCK_BOOTTIME_ALARM`: the boot clock, and the machine woken from
    /// suspend for the timer's expiry -- the kernel's `alarmtimer` sets the
    /// real-time clock to the earliest such timer as the machine suspends.
    /// Made only with `CAP_WAKE_ALARM`.
    BoottimeAlarm,
}

bitflags! {
    /// `TFD_*` of `timerfd_create(2)`: how the descriptor is made.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct TimerfdFlags: u32 {
        /// `TFD_NONBLOCK`: a read waits for nothing.
        const NONBLOCK = libc::TFD_NONBLOCK as u32;
    }
}

bitflags! {
    /// `TFD_TIMER_*` of `timerfd_settime(2)`: how a setting is read.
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

/// The largest maximum error, in microseconds as the kernel keeps it
/// ([`Timex::maxerror`]), at which the clock counts as set: a second, what
/// was left to correct when `chronyc waitsync` was asked before. One bound
/// for every program that asks whether the clock is set -- the time
/// service's wait and the updater, which judges a version's day by the
/// clock (§5d rule 28).
pub const MOST_ERROR: i64 = 1_000_000;

/// Whether a reading of the clock's discipline says it is set: not marked
/// unsynchronised (`STA_UNSYNC`), and its maximum error, in microseconds,
/// within [`MOST_ERROR`]. The kernel's standard word, which `timedatectl`
/// and `systemd-time-wait-sync` read too; in atomos the time service's
/// steerer and chrony each mark it only from a source that proved who it
/// is.
#[must_use]
pub const fn synchronised(unsynchronised: bool, maximum_error: i64) -> bool {
    !unsynchronised && maximum_error >= 0 && maximum_error <= MOST_ERROR
}

impl Timex {
    /// Whether this reading says the clock is set ([`synchronised`]).
    #[must_use]
    pub const fn synchronised(&self) -> bool {
        synchronised(self.status.contains(TimexStatus::UNSYNC), self.maxerror)
    }

    /// The write that marks the clock whose status word reads `status`
    /// with `mark` -- none (synchronised, no leap second ahead), `STA_INS`,
    /// `STA_DEL` or `STA_UNSYNC`: the word alone (`ADJ_STATUS`), the bits a
    /// mark says ([`TimexStatus::MARKS`]) replaced by `mark` and every other
    /// bit as read -- the kernel's own discipline among them. A clock
    /// marked unsynchronised announces no leap second. The one way the
    /// clock is marked (§5d rule 28): by the time service's steerer, and by
    /// the test daemon for a claim that needs the clock not set.
    #[must_use]
    pub const fn marking(status: TimexStatus, mark: TimexStatus) -> Self {
        Self {
            modes: TimexModes::STATUS,
            status: status.difference(TimexStatus::MARKS).union(mark),
            ..Self::READ
        }
    }
}

impl TimexStatus {
    /// The bits that mark the clock's synchronisation and a leap second
    /// ahead -- `STA_UNSYNC`, `STA_INS`, `STA_DEL` -- which a mark
    /// ([`Timex::marking`]) replaces.
    pub const MARKS: Self = Self::UNSYNC.union(Self::INS).union(Self::DEL);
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
/// What the kernel answered: [`Errno::INVAL`] for
/// [`ClockId::ProcessCpuTime`] of a process that is gone (reaped), and for
/// [`ClockId::ThreadCpuTime`] of a thread that is not one of this
/// process's, or has ended; for the other clocks, there on every kernel
/// atomos runs on (Linux 2.6.39 and later), nothing it is known to answer
/// -- said rather than taken for the epoch.
pub fn clock_gettime(clock: ClockId) -> Result<Timespec, Errno> {
    raw::time::clock_gettime(clockid(clock)).map(Timespec::of)
}

/// What `clock` has counted since its zero, as a length: the one way a
/// clock is read as a [`Duration`] -- a process's or a thread's processor
/// time, the time since the machine started.
///
/// # Errors
///
/// What [`clock_gettime`] answers; [`Errno::INVAL`] where the clock says
/// a time before its zero, or nanoseconds of a second or more, which no
/// clock is to say.
pub fn clock_elapsed(clock: ClockId) -> Result<Duration, Errno> {
    length_of(clock_gettime(clock)?).ok_or(Errno::INVAL)
}

/// `read` as a length from its clock's zero: none before it, or with
/// nanoseconds of a second or more.
fn length_of(read: Timespec) -> Option<Duration> {
    let seconds = u64::try_from(read.tv_sec).ok();
    let nanoseconds = u32::try_from(read.tv_nsec)
        .ok()
        .filter(|nanoseconds| *nanoseconds < 1_000_000_000);
    Some(Duration::new(seconds?, nanoseconds?))
}

/// `clock_settime(2)`: `clock` set to `time` -- of the four, only
/// [`ClockId::Realtime`] may be.
///
/// # Errors
///
/// What the kernel answered: [`Errno::INVAL`] for the monotonic and boot
/// clocks, which are never set, or nanoseconds out of range;
/// [`Errno::PERM`] for a process's processor time, which no call resets,
/// and without `CAP_SYS_TIME` in the initial user namespace -- the wall
/// clock is the machine's, never a namespace's.
pub fn clock_settime(clock: ClockId, time: Timespec) -> Result<(), Errno> {
    raw::time::clock_settime(clockid(clock), &time.raw())
}

/// The C library's number for `clock`.
const fn clockid(clock: ClockId) -> libc::clockid_t {
    match clock {
        ClockId::Realtime => libc::CLOCK_REALTIME,
        ClockId::Monotonic => libc::CLOCK_MONOTONIC,
        ClockId::Boottime => libc::CLOCK_BOOTTIME,
        ClockId::ProcessProfiling => PROCESS_PROFILING,
        ClockId::ProcessCpuTime(pid) => process_clock(pid.as_raw_nonzero().get(), CPUCLOCK_SCHED),
        ClockId::ThreadCpuTime(thread) => {
            thread_clock(thread.as_raw_nonzero().get(), CPUCLOCK_SCHED)
        }
    }
}

/// `timerfd_create(2)`: a timer on a descriptor, readable once it expired,
/// closed when the process executes a program, whatever `flags` say (`TFD_CLOEXEC`).
///
/// # Errors
///
/// What the kernel answered: [`Errno::PERM`] for
/// [`TimerfdClockId::BoottimeAlarm`] without `CAP_WAKE_ALARM`.
pub fn timerfd_create(clock: TimerfdClockId, flags: TimerfdFlags) -> Result<OwnedFd, Errno> {
    let clock = match clock {
        TimerfdClockId::Realtime => libc::CLOCK_REALTIME,
        TimerfdClockId::Monotonic => libc::CLOCK_MONOTONIC,
        TimerfdClockId::Boottime => libc::CLOCK_BOOTTIME,
        TimerfdClockId::BoottimeAlarm => libc::CLOCK_BOOTTIME_ALARM,
    };
    raw::time::timerfd_create(clock, flags.bits().cast_signed() | libc::TFD_CLOEXEC)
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
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::{Pid, Signal};
    use atomos_testkit::timeout::Timeout;

    use super::{
        ClockId, ClockState, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
        Timex, TimexModes, TimexStatus,
    };

    /// A length of `seconds` and `nanoseconds`.
    fn length(seconds: i64, nanoseconds: i64) -> Timespec {
        Timespec {
            tv_sec: seconds,
            tv_nsec: nanoseconds,
        }
    }

    /// Requirement: decision 0207 -- the clock counts as set where the
    /// kernel does not mark it unsynchronised and its maximum error is a
    /// second at most. Technique: boundary values of the error, and each
    /// status. Oracle: the decision's rule.
    #[test]
    fn the_clock_is_set_where_it_is_not_marked_unsynchronised_within_a_second() {
        use super::{MOST_ERROR, synchronised};
        assert!(synchronised(false, 0));
        assert!(synchronised(false, MOST_ERROR));
        assert!(!synchronised(false, MOST_ERROR + 1));
        assert!(!synchronised(false, -1));
        assert!(!synchronised(true, 0));
        let read = |status, maxerror| Timex {
            maxerror,
            status,
            ..Timex::READ
        };
        assert!(read(TimexStatus::PLL, MOST_ERROR).synchronised());
        assert!(!read(TimexStatus::PLL | TimexStatus::UNSYNC, 0).synchronised());
        assert!(!read(TimexStatus::empty(), MOST_ERROR + 1).synchronised());
    }

    /// Requirement: one way the clock is marked (§5d rule 28) -- the
    /// status word alone written, its mark replaced and every other bit
    /// kept; a clock marked unsynchronised announces no leap second.
    /// Technique: equivalence partitioning over the marks and the words
    /// read. Oracle: `clock_adjtime(2)` -- `ADJ_STATUS` writes the word.
    #[test]
    fn a_mark_replaces_the_marks_of_the_word_read_and_keeps_every_other_bit() {
        let read = TimexStatus::PLL | TimexStatus::INS | TimexStatus::NANO;
        for (mark, written) in [
            (TimexStatus::empty(), TimexStatus::PLL | TimexStatus::NANO),
            (TimexStatus::INS, read),
            (
                TimexStatus::DEL,
                TimexStatus::PLL | TimexStatus::DEL | TimexStatus::NANO,
            ),
            (
                TimexStatus::UNSYNC,
                TimexStatus::PLL | TimexStatus::UNSYNC | TimexStatus::NANO,
            ),
        ] {
            assert_eq!(
                Timex::marking(read, mark),
                Timex {
                    modes: TimexModes::STATUS,
                    status: written,
                    ..Timex::READ
                },
                "{mark:?}"
            );
        }
        assert_eq!(
            Timex::marking(TimexStatus::UNSYNC | TimexStatus::DEL, TimexStatus::empty()).status,
            TimexStatus::empty()
        );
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
        // A tick of the user's 100 Hz, `USER_HZ`, in microseconds: 10 000,
        // or within the tenth either side a discipline may move it to
        // (`ntp_validate_timex` of the kernel's `ntp.c`) -- a build
        // machine's own time daemon may have.
        assert!((9_000..=11_000).contains(&read.tick), "{read:?}");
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
        let now = read(ClockId::Realtime);
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970");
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
        super::clock_elapsed(clock).expect("read")
    }

    #[test]
    fn a_clock_read_as_a_length_is_its_seconds_and_nanoseconds_or_refused() {
        // Technique: example and boundary values -- every clock read as a
        // length, and the readings no clock is to give. Oracle:
        // clock_gettime(2)'s own reading, which the length never falls
        // short of, and timespec's range (nanoseconds below 10^9).
        for clock in [ClockId::Monotonic, ClockId::Boottime, ClockId::Realtime] {
            let before = super::clock_gettime(clock).expect("read");
            let length = super::clock_elapsed(clock).expect("read");
            assert!(
                length.as_secs() >= before.tv_sec.cast_unsigned(),
                "{length:?} {before:?}"
            );
        }
        let own = ClockId::ThreadCpuTime(crate::thread::gettid().expect("own"));
        assert!(super::clock_elapsed(own).expect("read") > Duration::ZERO);
        // Boundaries: a time before the zero, and nanoseconds of a whole
        // second or more, are no length; the last nanosecond below one is.
        assert_eq!(super::length_of(length(-1, 0)), None);
        assert_eq!(super::length_of(length(0, -1)), None);
        assert_eq!(super::length_of(length(3, 1_000_000_000)), None);
        assert_eq!(
            super::length_of(length(3, 999_999_999)),
            Some(Duration::new(3, 999_999_999))
        );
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
                // Ordering: Relaxed -- a stop flag the worker only polls; what follows
                // reads nothing the other thread wrote before setting it.
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    spun = std::hint::black_box(spun + 1);
                }
                spun
            });
            let worker_id = tid.recv().expect("told");
            let named = crate::process::pidfd_open(worker_id, crate::process::PidfdFlags::THREAD)
                .expect("the worker's pidfd");
            let clock = ClockId::ThreadCpuTime(worker_id);
            let start = read(clock);
            while read(clock).saturating_sub(start) < Duration::from_millis(1) {
                std::hint::spin_loop();
            }
            // Ordering: Relaxed -- the flag publishes nothing; `join` orders the
            // worker's count before it is read.
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            assert!(worker.join().expect("worked") > 0);
            (worker_id, named)
        });
        // A thread's clock stands still while it sleeps; a thread that has
        // ended has none.
        let own = ClockId::ThreadCpuTime(crate::thread::gettid().expect("own"));
        let before = read(own);
        let resting = std::time::Instant::now();
        #[expect(
            clippy::disallowed_methods,
            reason = "the case's subject: a thread's processor clock standing still while it sleeps"
        )]
        std::thread::sleep(Duration::from_millis(20));
        let rested = resting.elapsed();
        let used = read(own).saturating_sub(before);
        assert!(used < rested, "{used:?} of {rested:?} asleep");
        // The join ends as the thread leaves its code; the kernel lets the
        // thread go a moment after, and only then its number names no
        // thread: its pidfd hangs up as it does -- `__change_pid` wakes the
        // pidfd's waiters as the thread's ID is detached (Linux 6.9,
        // "pidfd_poll: report POLLHUP when pid_task() == NULL") -- which is
        // waited for.
        let (ended, named) = ended;
        let mut gone = [crate::event::PollFd::new(
            &named,
            crate::event::PollFlags::empty(),
        )];
        let within = Timespec::from(atomos_testkit::timeout::Timeout::Answer.duration());
        assert_eq!(crate::event::poll(&mut gone, Some(&within)), Ok(1));
        assert!(gone[0].revents().contains(crate::event::PollFlags::HUP));
        assert_eq!(
            super::clock_gettime(ClockId::ThreadCpuTime(ended)),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn the_profiling_clock_is_the_calling_process_s() {
        // The encoding names the calling process: its scheduler clock
        // (bits 0 and 1 at 2) reads between two readings of
        // CLOCK_PROCESS_CPUTIME_ID, the kernel's alias of that clock. That
        // work moves the profiling clock is held where it is used: the
        // confinement tests' probe works until it reads three seconds.
        let exact = || {
            let now =
                crate::raw::time::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID).expect("read");
            Timespec::of(now)
        };
        let before = exact();
        let encoded = Timespec::of(
            crate::raw::time::clock_gettime(super::process_clock(0, super::CPUCLOCK_SCHED))
                .expect("read"),
        );
        assert!(before <= encoded && encoded <= exact(), "{encoded:?}");
        assert_eq!(super::PROCESS_PROFILING, -8);
        let profiled = super::clock_gettime(ClockId::ProcessProfiling).expect("read");
        assert!(super::clock_gettime(ClockId::ProcessProfiling).expect("read") >= profiled);
    }

    /// The processor time of the process `pid`, in nanoseconds.
    fn processor_time(pid: Pid) -> i64 {
        let time = super::clock_gettime(ClockId::ProcessCpuTime(pid)).expect("read");
        time.tv_sec * 1_000_000_000 + time.tv_nsec
    }

    /// The child `process` names, its ID `pid`, stopped and off its
    /// processor once this returns. The kernel tells the stop to the
    /// parent's wait (`waitid(2)`'s `WSTOPPED`), bounded by the test kit's
    /// [`Timeout::Start`](atomos_testkit::timeout::Timeout::Start); and it
    /// names the call a task is in (`/proc/<pid>/syscall`) only once the
    /// task is off its processor: a task that runs reads `running`
    /// (proc(5)), and of a stopped one the kernel waits until it has been
    /// switched out before it reads its registers (`task_current_syscall`,
    /// lib/syscall.c). The kernel counts a task's processor time as it
    /// takes it off its processor, and a stopped task runs no more until
    /// it is continued: its clock stands still from then.
    fn stopped_off_its_processor(process: &OwnedFd, pid: Pid) {
        crate::process::pidfd_send_signal(process, Signal::STOP).expect("stopped");
        let stop = atomos_testkit::run::watched(
            process.as_fd(),
            atomos_testkit::timeout::Timeout::Start,
            || crate::process::waitid_pidfd_stopped(process),
        )
        .expect("watched");
        assert_eq!(stop, Ok(Some(Signal::STOP)), "the stop is said");
        let call = std::fs::read_to_string(format!("/proc/{}/syscall", pid.as_raw_nonzero()))
            .expect("the call it is in");
        assert!(
            call.split_whitespace()
                .next()
                .is_some_and(|number| number.parse::<i64>().is_ok()),
            "a call's number, read off its processor: {call}"
        );
    }

    #[test]
    fn a_process_s_processor_time_is_read_by_its_id_moved_by_work_and_not_by_a_wait() {
        // This process's by its own ID: the kernel's own clock of it,
        // CLOCK_PROCESS_CPUTIME_ID, reads around it.
        let own = crate::process::getpid().expect("its ID");
        let exact = || {
            Timespec::of(
                crate::raw::time::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID).expect("read"),
            )
        };
        let before = exact();
        let encoded = super::clock_gettime(ClockId::ProcessCpuTime(own)).expect("read");
        assert!(before <= encoded && encoded <= exact(), "{encoded:?}");
        // Another process's: a child stopped, its clock still across a wait
        // of this thread's once it has left its processor.
        let mut waiting = atomos_testkit::run::command("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let waiting_pid = Pid::from_child(waiting.id()).expect("its ID");
        let named = crate::process::pidfd_open(waiting_pid, crate::process::PidfdFlags::empty())
            .expect("its pidfd");
        stopped_off_its_processor(&named, waiting_pid);
        let slept = processor_time(waiting_pid);
        // A pause that is the subject: time the stopped child does not run
        // in.
        #[expect(
            clippy::disallowed_methods,
            reason = "the case's subject: a window of 50 ms the stopped child does not run in, its processor clock not to move within it"
        )]
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(processor_time(waiting_pid), slept);
        waiting.kill().expect("killed");
        atomos_testkit::run::reaped(&mut waiting, Timeout::Answer).expect("reaped");
        // And one that works and ends by itself: its clock, read once it has
        // ended and before it is reaped, holds its work -- a hundred thousand
        // rounds of a shell's loop, well past a millisecond.
        let mut working = atomos_testkit::run::command("/bin/sh")
            .args(["-c", "i=0; while [ $i -lt 100000 ]; do i=$((i + 1)); done"])
            .spawn()
            .expect("started");
        let working_pid = Pid::from_child(working.id()).expect("its ID");
        atomos_syscall_process::process::waitid(
            atomos_syscall_process::process::WaitId::Pid(working_pid),
            atomos_syscall_process::process::WaitIdOptions::EXITED
                | atomos_syscall_process::process::WaitIdOptions::NOWAIT,
        )
        .expect("ended");
        let worked = processor_time(working_pid);
        assert!(worked > 1_000_000, "{worked} ns");
        assert!(
            atomos_testkit::run::reaped(&mut working, Timeout::Answer)
                .expect("reaped")
                .success()
        );
        // A process that is gone has no clock.
        assert_eq!(
            super::clock_gettime(ClockId::ProcessCpuTime(working_pid)),
            Err(Errno::INVAL)
        );
    }

    #[test]
    fn a_length_is_whole_seconds_and_nanoseconds_and_saturates() {
        assert_eq!(
            Timespec::from(Duration::new(3, 250_000_000)),
            Timespec {
                tv_sec: 3,
                tv_nsec: 250_000_000,
            }
        );
        assert_eq!(
            Timespec::from(Duration::new(u64::MAX, 999_999_999)),
            Timespec {
                tv_sec: i64::MAX,
                tv_nsec: 999_999_999,
            }
        );
    }

    /// Boundary values of what is left of a length (timespec(3type): a
    /// length is whole seconds from nought and nanoseconds below 10^9):
    /// less, exactly and more than it passed, the longest a `timespec`
    /// holds, and each side of each field's range, which is no length and
    /// stays for the kernel to refuse.
    #[test]
    fn what_is_left_of_a_length_is_nought_at_least_and_no_length_stays_as_it_is() {
        let length = |tv_sec, tv_nsec| Timespec { tv_sec, tv_nsec };
        let asked = length(2, 500_000_000);
        assert_eq!(
            asked.left_after(Duration::from_millis(700)),
            length(1, 800_000_000)
        );
        assert_eq!(
            asked.left_after(Duration::new(2, 500_000_000)),
            length(0, 0)
        );
        assert_eq!(asked.left_after(Duration::from_secs(60)), length(0, 0));
        assert_eq!(asked.left_after(Duration::ZERO), asked);
        assert_eq!(
            length(i64::MAX, 999_999_999).left_after(Duration::from_nanos(1)),
            length(i64::MAX, 999_999_998)
        );
        for wrong in [
            length(-1, 0),
            length(0, -1),
            length(0, 1_000_000_000),
            length(i64::MIN, 0),
            length(0, i64::MAX),
        ] {
            assert_eq!(wrong.left_after(Duration::from_secs(1)), wrong);
        }
        assert_eq!(
            length(0, 999_999_999).left_after(Duration::ZERO),
            length(0, 999_999_999)
        );
    }

    #[test]
    fn a_timer_s_descriptor_is_readable_once_it_expired() {
        for clock in [
            TimerfdClockId::Realtime,
            TimerfdClockId::Monotonic,
            TimerfdClockId::Boottime,
        ] {
            let timer = super::timerfd_create(clock, TimerfdFlags::NONBLOCK).expect("made");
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

    /// A setting that fires once, `value` from its clock's start or from
    /// now.
    fn once(value: Timespec) -> Itimerspec {
        Itimerspec {
            it_interval: length(0, 0),
            it_value: value,
        }
    }

    /// Verifies: REQ-SYSCALL-86. Technique: partition. Oracle: observation (the
    /// kernel's count of expiries read from the descriptor, and the clock read
    /// once it expired).
    ///
    /// The partition: a moment far ahead, which has not come; a moment just
    /// ahead, which comes and expires the timer then, not before; a moment
    /// passed, which expires it at once. The moments far ahead and passed are
    /// of the wall clock, where read as lengths from now the same numbers
    /// would be decades ahead; the moment just ahead is of the monotonic
    /// clock, which no adjustment of the time steps. The waits are deadlines
    /// the expiry ends, not pauses.
    #[test]
    fn a_timer_set_to_a_moment_of_its_clock_expires_then_at_once_where_it_has_passed() {
        let expired = |timer: &std::os::fd::OwnedFd| {
            let mut watched = [crate::event::PollFd::new(
                timer,
                crate::event::PollFlags::IN,
            )];
            let ready = crate::event::poll(&mut watched, Some(&length(60, 0)));
            let mut expiries = [0_u8; 8];
            let read = crate::io::read(timer, &mut expiries);
            (ready, read, u64::from_ne_bytes(expiries))
        };
        let wall =
            super::timerfd_create(TimerfdClockId::Realtime, TimerfdFlags::NONBLOCK).expect("made");
        let now = super::clock_gettime(ClockId::Realtime).expect("read");
        let mut expiries = [0_u8; 8];
        super::timerfd_settime(
            &wall,
            TimerfdTimerFlags::ABSTIME,
            &once(length(now.tv_sec + 3600, 0)),
        )
        .expect("set");
        assert_eq!(
            crate::io::read(&wall, &mut expiries),
            Err(Errno::AGAIN),
            "an hour ahead has not come"
        );
        super::timerfd_settime(
            &wall,
            TimerfdTimerFlags::ABSTIME,
            &once(length(now.tv_sec - 1, 0)),
        )
        .expect("set");
        assert_eq!(
            expired(&wall),
            (Ok(1), Ok(8), 1),
            "a moment passed expires it at once"
        );
        let steady =
            super::timerfd_create(TimerfdClockId::Monotonic, TimerfdFlags::NONBLOCK).expect("made");
        let now = super::clock_gettime(ClockId::Monotonic).expect("read");
        let (seconds, nanoseconds) = if now.tv_nsec < 800_000_000 {
            (now.tv_sec, now.tv_nsec + 200_000_000)
        } else {
            (now.tv_sec + 1, now.tv_nsec - 800_000_000)
        };
        super::timerfd_settime(
            &steady,
            TimerfdTimerFlags::ABSTIME,
            &once(length(seconds, nanoseconds)),
        )
        .expect("set");
        assert_eq!(
            expired(&steady),
            (Ok(1), Ok(8), 1),
            "a moment just ahead comes"
        );
        let then = super::clock_gettime(ClockId::Monotonic).expect("read");
        assert!(
            (then.tv_sec, then.tv_nsec) >= (seconds, nanoseconds),
            "expired at {then:?}, before {seconds} s {nanoseconds} ns"
        );
    }

    /// Verifies: REQ-SYSCALL-87. Technique: boundary. Oracle: specification
    /// (`timerfd_settime(2)`: nanoseconds from 0 to 999,999,999).
    #[test]
    fn a_setting_whose_nanoseconds_lie_outside_a_second_is_refused() {
        let timer =
            super::timerfd_create(TimerfdClockId::Monotonic, TimerfdFlags::empty()).expect("made");
        let set = |nanoseconds| {
            super::timerfd_settime(
                &timer,
                TimerfdTimerFlags::empty(),
                &once(length(3600, nanoseconds)),
            )
        };
        assert_eq!(set(999_999_999), Ok(()), "the last nanosecond of a second");
        assert_eq!(set(1_000_000_000), Err(Errno::INVAL), "a whole second");
        assert_eq!(set(0), Ok(()), "the first");
        assert_eq!(set(-1), Err(Errno::INVAL), "before the first");
    }

    #[test]
    fn a_timer_that_wakes_the_machine_needs_the_capability_to_wake_it() {
        // The tests run without CAP_WAKE_ALARM, as every atomos program but
        // the wake broker does: the kernel refuses the clock. Where a run
        // holds it -- root in a test machine -- the timer is made and set.
        match super::timerfd_create(TimerfdClockId::BoottimeAlarm, TimerfdFlags::NONBLOCK) {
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
        assert_eq!(libc::TFD_CLOEXEC.cast_unsigned(), kernel::O_CLOEXEC);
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
