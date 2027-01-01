// SPDX-License-Identifier: Apache-2.0

//! The grant itself, once the caller is known to be one that may ask
//! ([`crate::caller`]): a thread of the caller's own set to `SCHED_RR` at a
//! bounded priority, `SCHED_RESET_ON_FORK` with it, for a process that has
//! bounded its own realtime time -- RealtimeKit's contract, and R22.47's.
//!
//! **The bounds** are RealtimeKit's defaults, which PipeWire and Mutter are
//! written against: a priority of 1 to [`MOST_PRIORITY`], above no thread
//! of the kernel's own (its interrupt threads run at 50), and a hard
//! `RLIMIT_RTTIME` of at most [`MOST_REALTIME_TIME`] microseconds already
//! set by the process itself -- RealtimeKit says the bound as its property
//! `RTTimeUSecMax`, and the process sets its limit to it before it asks. A
//! thread that then spins without blocking is sent `SIGKILL` within that
//! time, and `SCHED_RESET_ON_FORK` keeps any child it starts out of the
//! grant. Nothing here raises a limit: the process's own word is read and
//! judged.
//!
//! **The thread is named by its pidfd** (`PIDFD_THREAD`), opened before it
//! is judged and asked after every check and after the scheduling is set.
//! A thread's number is the kernel's to hand out again once the thread has
//! ended; while its pidfd says it runs, the number is that thread's, so
//! that what was read of `/proc/<pid>/task/<tid>` was read of it, and the
//! scheduling set on the number was set on it. A thread that ended between
//! the last check and the call may have left its number to another before
//! the call: then the scheduling read of the number just before the call
//! is set back on it, and the grant refused -- what was given in error is
//! taken back, and nothing else changed. The caller's own pidfd, the
//! bus's, is asked as well: `/proc/<pid>` was the caller's only while it is
//! there.
//!
//! A grant hands back the thread's pidfd, which the service keeps to count
//! the threads a person holds ([`crate::held`]) and by which the canary's
//! watchdog demotes them ([`crate::canary`]), through the same step that
//! set them ([`set_running`]).

use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use atomos_syscall::process::{PidfdFlags, Scheduling, SchedulingPolicy};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

use crate::limits::{self, RealtimeTimeout};

/// The highest realtime priority granted, RealtimeKit's
/// `MaxRealtimePriority`.
pub const MOST_PRIORITY: u32 = 20;

/// The longest hard `RLIMIT_RTTIME` a process may hold to be granted, in
/// microseconds, RealtimeKit's `RTTimeUSecMax`: 200 ms.
pub const MOST_REALTIME_TIME: u64 = 200_000;

/// The scheduling a grant at `priority` gives: round robin, which shares
/// the processor between threads of one priority where first-in, first-out
/// would let one keep it, and lost by every child the thread starts.
#[must_use]
pub const fn granted(priority: u32) -> Scheduling {
    Scheduling {
        policy: SchedulingPolicy::RoundRobin,
        priority,
        reset_on_fork: true,
    }
}

/// The nice value of the starvation canary ([`crate::canary`]): the top
/// of ordinary scheduling.
pub const CANARY_NICE: i32 = -20;

/// The scheduling of the canary's watchdog: realtime above every thread
/// granted, so that the threads it watches do not keep it from running.
#[must_use]
pub const fn watching() -> Scheduling {
    Scheduling {
        policy: SchedulingPolicy::Fifo,
        priority: MOST_PRIORITY + 1,
        reset_on_fork: true,
    }
}

/// The scheduling a thread is demoted to: ordinary.
pub const ORDINARY: Scheduling = Scheduling {
    policy: SchedulingPolicy::Other,
    priority: 0,
    reset_on_fork: false,
};

/// What the grant asks the kernel to do, beside what it reads. The
/// machine's is [`Machine`]; a test's stands in for it, as no test holds
/// `CAP_SYS_NICE`. The canary's thread and its watchdog's set their own
/// scheduling through it, each from its own thread.
pub trait Scheduler: std::fmt::Debug + Sync {
    /// The scheduling of `thread`.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    fn get(&self, thread: Pid) -> Result<Scheduling, Errno>;

    /// The scheduling of `thread` set to `scheduling`.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    fn set(&self, thread: Pid, scheduling: Scheduling) -> Result<(), Errno>;

    /// The calling thread made the canary: nice [`CANARY_NICE`].
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    fn canary(&self) -> Result<(), Errno>;

    /// The calling thread made the watchdog: scheduled as [`watching`]
    /// says.
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    fn watchdog(&self) -> Result<(), Errno>;
}

/// The kernel itself: `sched_setscheduler(2)` and `setpriority(2)`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Machine;

impl Scheduler for Machine {
    fn get(&self, thread: Pid) -> Result<Scheduling, Errno> {
        atomos_syscall::process::sched_getscheduler(thread)
    }

    fn set(&self, thread: Pid, scheduling: Scheduling) -> Result<(), Errno> {
        atomos_syscall::process::sched_setscheduler(thread, scheduling)
    }

    fn canary(&self) -> Result<(), Errno> {
        atomos_syscall::process::set_nice(atomos_syscall::thread::gettid()?, CANARY_NICE)
    }

    fn watchdog(&self) -> Result<(), Errno> {
        self.set(atomos_syscall::thread::gettid()?, watching())
    }
}

atomos_error::error! {
    /// Why a thread is not granted realtime scheduling, once its caller was
    /// found to be one that may ask.
    #[derive(Debug)]
    pub enum Refusal {
        /// A priority outside the bounds.
        #[error("priority {asked} is outside 1 to {MOST_PRIORITY}")]
        Priority {
            /// The priority asked for.
            asked: u32,
        },
        /// A number that no thread can have.
        #[error("{asked} is no thread's number")]
        Unnumbered {
            /// The number asked for.
            asked: u64,
        },
        /// The call names a process other than the caller's own.
        #[error("the call names process {named}, not the caller's own, {caller}")]
        AnotherProcess {
            /// The process the call names.
            named: u64,
            /// The caller's.
            caller: u32,
        },
        /// No thread has the number.
        #[error("there is no thread {thread}")]
        NoThread {
            /// The thread.
            thread: u32,
        },
        /// The thread is not one of the caller's.
        #[error("thread {thread} is not one of process {process}'s")]
        NotOwn {
            /// The thread.
            thread: u32,
            /// The caller's process.
            process: u32,
        },
        /// The process has not limited its realtime time.
        #[error(
            "process {process} has set no hard RLIMIT_RTTIME: it must be at most \
             {MOST_REALTIME_TIME} us before it asks"
        )]
        Unlimited {
            /// The caller's process.
            process: u32,
        },
        /// The process has limited its realtime time above the bound.
        #[error("process {process}'s hard RLIMIT_RTTIME of {hard} us is above {MOST_REALTIME_TIME} us")]
        TooLong {
            /// The caller's process.
            process: u32,
            /// Its hard limit.
            hard: u64,
        },
        /// A file the kernel keeps of the process could not be read.
        #[error("{path} could not be read", path = path.display())]
        Unreadable {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The process's limits do not read.
        #[error("the limits of process {process} do not read")]
        Limits {
            /// The caller's process.
            process: u32,
            /// Why.
            #[source]
            source: limits::Error,
        },
        /// The caller or its thread ended while it was judged or granted.
        #[error("the caller or its thread ended while it was judged")]
        Gone,
        /// The kernel refused.
        #[error("the kernel refused to {what}")]
        Kernel {
            /// What it was asked.
            what: &'static str,
            /// What it answered.
            #[source]
            source: std::io::Error,
        },
    }
}

/// What the kernel answered to `what`.
fn kernel(what: &'static str) -> impl FnOnce(Errno) -> Refusal {
    move |errno| Refusal::Kernel {
        what,
        source: errno.into(),
    }
}

/// The thread a call names, `asked`, as the kernel numbers threads: one of
/// 1 to `i32::MAX`.
///
/// # Errors
///
/// [`Refusal::Unnumbered`] for nought, or a number beyond.
pub fn thread_of(asked: u64) -> Result<Pid, Refusal> {
    i32::try_from(asked)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or(Refusal::Unnumbered { asked })
}

/// Whether `asked` is a priority granted: 1 to [`MOST_PRIORITY`].
///
/// # Errors
///
/// [`Refusal::Priority`] for any other.
pub fn bounded(asked: u32) -> Result<u32, Refusal> {
    (1..=MOST_PRIORITY)
        .contains(&asked)
        .then_some(asked)
        .ok_or(Refusal::Priority { asked })
}

/// Whether the process `process`, whose realtime time is limited as
/// `timeout` says, has bounded it within [`MOST_REALTIME_TIME`]: its hard
/// limit, the most it may raise its soft one to.
///
/// # Errors
///
/// [`Refusal::Unlimited`] for no hard limit, [`Refusal::TooLong`] for one
/// above the bound.
pub fn timed(process: u32, timeout: RealtimeTimeout) -> Result<(), Refusal> {
    match timeout.hard {
        None => Err(Refusal::Unlimited { process }),
        Some(hard) if hard > MOST_REALTIME_TIME => Err(Refusal::TooLong { process, hard }),
        Some(_) => Ok(()),
    }
}

/// The caller, as the bus named it: its pidfd and the process it names.
#[derive(Debug)]
pub struct Caller<'a> {
    /// The bus's pidfd of it (`GetConnectionCredentials`' `ProcessFD`).
    pub pidfd: &'a OwnedFd,
    /// The process the pidfd names, as its `fdinfo` says.
    pub process: u32,
}

/// `thread` of `caller` granted realtime scheduling at `priority`, already
/// [`bounded`], by `scheduler`: the thread the caller's own, the caller's
/// realtime time bounded, as the kernel's files under `proc` -- `/proc` on
/// a machine -- say, and both still there after the checks and after the
/// call. What is handed back is the thread's pidfd.
///
/// # Errors
///
/// [`Refusal`] for a thread that is no thread, not the caller's, or that
/// ended; a caller whose realtime time is not bounded, or that ended; a
/// file that cannot be read; and what the kernel refused.
pub fn grant(
    proc: &Path,
    scheduler: &dyn Scheduler,
    caller: &Caller<'_>,
    thread: Pid,
    priority: u32,
) -> Result<OwnedFd, Refusal> {
    let number = thread.as_raw_nonzero().get().cast_unsigned();
    let named = atomos_syscall::process::pidfd_open(thread, PidfdFlags::THREAD)
        .map_err(|errno| unnamed(number, errno))?;
    let process = proc.join(caller.process.to_string());
    let task = process.join("task").join(number.to_string());
    match std::fs::symlink_metadata(&task) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Refusal::NotOwn {
                thread: number,
                process: caller.process,
            });
        }
        Err(source) => return Err(Refusal::Unreadable { path: task, source }),
    }
    let path = process.join("limits");
    let text =
        std::fs::read_to_string(&path).map_err(|source| Refusal::Unreadable { path, source })?;
    let timeout = limits::read(&text).map_err(|source| Refusal::Limits {
        process: caller.process,
        source,
    })?;
    timed(caller.process, timeout)?;
    if ended(caller.pidfd)? || !set_running(scheduler, thread, &named, granted(priority))? {
        return Err(Refusal::Gone);
    }
    Ok(named)
}

/// `thread`, named by `named`, its pidfd, set to `scheduling` by
/// `scheduler` while it runs: whether it was. A thread that ended before
/// the call is left alone; one that ended after it may have left its
/// number to another before the call, so the scheduling read of the
/// number just before is set back on it -- what was given in error is
/// taken back, and nothing else changed.
///
/// # Errors
///
/// [`Refusal::Kernel`] for what the kernel refused.
pub fn set_running(
    scheduler: &dyn Scheduler,
    thread: Pid,
    named: &OwnedFd,
    scheduling: Scheduling,
) -> Result<bool, Refusal> {
    if ended(named)? {
        return Ok(false);
    }
    let before = scheduler
        .get(thread)
        .map_err(kernel("read the thread's scheduling"))?;
    scheduler
        .set(thread, scheduling)
        .map_err(kernel("set the thread's scheduling"))?;
    if !ended(named)? {
        return Ok(true);
    }
    // The number may be another thread's by now: whatever has it is given
    // back what it had, and where nothing has it, nothing is to be.
    match scheduler.set(thread, before) {
        Ok(()) | Err(Errno::SRCH) => Ok(false),
        Err(errno) => Err(kernel("set back the scheduling of a thread that ended")(
            errno,
        )),
    }
}

/// Why the thread `number` could not be named, as the kernel's `errno`
/// says: no thread has the number, or the kernel refused. A thread that
/// ended keeps its number a moment, while the kernel releases it: its
/// pidfd is refused as `EINVAL` then -- the number is there, and no task
/// on it (`pidfd_prepare`) -- and as `ESRCH` once it is gone. Either is a
/// number no thread has. That reading holds from Linux 6.9, which knows
/// `PIDFD_THREAD`; a kernel before it refuses the flag itself as
/// `EINVAL`, every thread alike, and would be misread as "no thread".
/// atomos runs on no such kernel: an image's is atomos's own, the newest
/// longterm series OpenZFS builds for (Q-368, amended 2026-12-23 by
/// decision 0300), and was Debian 13's 6.12 before it.
fn unnamed(number: u32, errno: Errno) -> Refusal {
    match errno {
        Errno::SRCH | Errno::INVAL => Refusal::NoThread { thread: number },
        errno => kernel("name the thread")(errno),
    }
}

/// Whether the process or thread `pidfd` names has ended.
fn ended(pidfd: &impl AsFd) -> Result<bool, Refusal> {
    atomos_syscall::process::pidfd_ended(pidfd).map_err(kernel("say whether a thread ended"))
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::unnamed;

    #[test]
    fn a_thread_the_kernel_will_not_name_is_said_apart_from_one_that_is_not() {
        assert_eq!(
            atomos_error::said(&unnamed(7, Errno::SRCH)),
            "there is no thread 7"
        );
        // A number the kernel is releasing: no thread's either.
        assert_eq!(
            atomos_error::said(&unnamed(7, Errno::INVAL)),
            "there is no thread 7"
        );
        // Out of descriptors: the kernel's refusal, not the thread's absence.
        assert_eq!(
            atomos_error::said(&unnamed(7, Errno::MFILE)),
            format!(
                "the kernel refused to name the thread: {}",
                std::io::Error::from_raw_os_error(Errno::MFILE.raw_os_error())
            )
        );
    }
}
