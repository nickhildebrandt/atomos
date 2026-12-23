// SPDX-License-Identifier: Apache-2.0
//
// The interface follows rustix 1.1.6's `time` by Dan Gohman and the rustix
// contributors, under the Apache License 2.0 (ATTRIBUTION.md).

//! The kernel's clocks, and timers that a descriptor becomes readable at:
//! `clock_gettime(2)`, `clock_settime(2)` and `timerfd_create(2)`.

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
}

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
        /// `TFD_CLOEXEC`: closed when the process executes a program.
        const CLOEXEC = libc::TFD_CLOEXEC as u32;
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

/// `timerfd_create(2)`: a timer on a descriptor, readable once it expired.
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

    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Pid;

    use super::{ClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec};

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
            let clock = ClockId::ThreadCpuTime(worker_id);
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

    /// Whether the process `pid` has come to sleep in `clock_nanosleep(2)`,
    /// once it has or a minute is gone: the kernel names the call a task
    /// is blocked in (`/proc/<pid>/syscall`), and it counts the task's
    /// processor time as it takes it off its processor. Not its wait
    /// channel, which any wait sets -- a page fault of its loader's among
    /// them, while it still has work to do. A minute in looks of ten
    /// milliseconds: this crate cannot reach atomos-testkit's categories,
    /// which depend on it (§5d rule 35).
    fn off_its_processor(pid: Pid) -> bool {
        let asleep = libc::SYS_clock_nanosleep.to_string();
        (0..6000).any(|_| {
            let call = std::fs::read_to_string(format!("/proc/{}/syscall", pid.as_raw_nonzero()))
                .expect("the call it is in");
            let sleeping = call.split_whitespace().next() == Some(asleep.as_str());
            if !sleeping {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt (ci/pauses.tsv): the sleeper's entry into clock_nanosleep(2) is \
                              looked for every 10 ms; the event it should wait on instead: its entry into \
                              the call, which a ptrace(2) PTRACE_SYSCALL stop says"
                )]
                std::thread::sleep(Duration::from_millis(10));
            }
            sleeping
        })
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
        // Another process's: a child that waits on a timer, its clock still
        // across a wait of this thread's once it has left its processor.
        let mut waiting = atomos_testkit::run::command("/bin/sleep")
            .arg("60")
            .spawn()
            .expect("started");
        let waiting_pid = Pid::from_child(waiting.id()).expect("its ID");
        assert!(off_its_processor(waiting_pid), "the sleeper never slept");
        let slept = processor_time(waiting_pid);
        // A pause that is the subject: time the sleeper does not run in.
        #[expect(
            clippy::disallowed_methods,
            reason = "the case's subject: a window of 50 ms the sleeper does not run in, its processor clock not to move within it"
        )]
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(processor_time(waiting_pid), slept);
        waiting.kill().expect("killed");
        waiting.wait().expect("reaped");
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
        assert!(working.wait().expect("reaped").success());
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

    #[test]
    fn only_the_wall_clock_is_set_and_only_by_the_initial_namespace() {
        let now = super::clock_gettime(ClockId::Realtime).expect("read");
        for clock in [ClockId::Monotonic, ClockId::Boottime] {
            assert_eq!(super::clock_settime(clock, now), Err(Errno::INVAL));
        }
        let spent = super::clock_gettime(ClockId::ProcessProfiling).expect("read");
        assert_eq!(
            super::clock_settime(ClockId::ProcessProfiling, spent),
            Err(Errno::PERM)
        );
        let wrong = Timespec {
            tv_sec: now.tv_sec,
            tv_nsec: 1_000_000_000,
        };
        assert_eq!(
            super::clock_settime(ClockId::Realtime, wrong),
            Err(Errno::INVAL)
        );
        // Root of a user namespace of its own, with `CAP_SYS_TIME` there,
        // a process may still not set the machine's clock -- to the time it
        // already says, were it allowed.
        let status = crate::raw::process::forked(|| {
            crate::thread::in_namespaces()
                && crate::thread::capabilities().is_ok_and(|held| {
                    held.effective
                        .contains(crate::thread::CapabilitySet::SYS_TIME)
                })
                && super::clock_gettime(ClockId::Realtime).is_ok_and(|now| {
                    super::clock_settime(ClockId::Realtime, now) == Err(Errno::PERM)
                })
        });
        assert_eq!(status, 0);
    }

    #[test]
    fn a_timer_s_descriptor_is_readable_once_it_expired() {
        for clock in [
            TimerfdClockId::Realtime,
            TimerfdClockId::Monotonic,
            TimerfdClockId::Boottime,
        ] {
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
