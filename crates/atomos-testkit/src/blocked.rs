// SPDX-License-Identifier: Apache-2.0

//! Whether a thread sleeps in a system call, as `/proc` says it: the
//! kernel tells no one that a thread entered a call and is asleep in it --
//! not `flock(2)`'s waiter, `connect(2)`'s on a full queue nor a condition
//! variable's in `futex(2)` -- but `proc_pid_syscall(5)`. A test whose
//! oracle is that a waiter is woken by its event, and not by a look again,
//! acts only once its waiter sleeps in the call that event ends: a waiter
//! that looks again after a pause sleeps in another call, and is never
//! seen in that one.
//!
//! The file is read again without a pause until it says so or the bound
//! is over (CONTRIBUTING.md §5d rule 44): nothing else announces it. That
//! spin is acceptable only until callerasleep's form of this file follows,
//! which gives the processor up between two looks, as measured, and reads
//! the kernel's line whole (D-20261226-2153; the coordinator's ruling of
//! 2026-12-30). Its names are already the ones here: [`Task`],
//! [`Task::current`], [`Task::asleep_in`] and atomos-syscall's
//! [`SystemCall`].

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_syscall::seccomp::SystemCall;

use crate::timeout::{Deadline, Timeout};

/// A thread of this process, as another thread of it reads its directory
/// in `/proc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    /// Its directory, `/proc/<pid>/task/<tid>`.
    directory: PathBuf,
}

impl Task {
    /// The calling thread.
    ///
    /// # Panics
    ///
    /// Where `/proc/thread-self` cannot be read: no procfs is mounted.
    #[must_use]
    pub fn current() -> Self {
        let link = std::fs::read_link("/proc/thread-self").expect("procfs names this thread");
        Self {
            directory: Path::new("/proc").join(link),
        }
    }

    /// Until the thread sleeps in `call`, or `within` is over: whether it
    /// did.
    ///
    /// Its bound is a category, never a bare duration (CONTRIBUTING.md
    /// §5d rule 35): this compiles,
    ///
    /// ```
    /// # use std::time::Duration;
    /// # use atomos_syscall::seccomp::SystemCall;
    /// # use atomos_testkit::blocked::Task;
    /// # use atomos_testkit::timeout::Timeout;
    /// let _waited = |task: &Task, call: SystemCall| task.asleep_in(call, Timeout::Answer);
    /// ```
    ///
    /// and the same with a bare duration in its place does not:
    ///
    /// ```compile_fail
    /// # use std::time::Duration;
    /// # use atomos_syscall::seccomp::SystemCall;
    /// # use atomos_testkit::blocked::Task;
    /// # use atomos_testkit::timeout::Timeout;
    /// let _waited = |task: &Task, call: SystemCall| task.asleep_in(call, Duration::ZERO);
    /// ```
    #[must_use]
    pub fn asleep_in(&self, call: SystemCall, within: Timeout) -> bool {
        self.asleep_in_by(call, within.duration())
    }

    /// [`Task::asleep_in`] with a bound of any length: its tests show the
    /// answer at a short bound, which no category is.
    #[must_use]
    pub(crate) fn asleep_in_by(&self, call: SystemCall, within: Duration) -> bool {
        let deadline = Deadline::after_by(within);
        let file = self.directory.join("syscall");
        loop {
            if in_call(&std::fs::read_to_string(&file).unwrap_or_default())
                == Some(u64::from(call.number()))
            {
                return true;
            }
            if deadline.passed() {
                return false;
            }
            std::hint::spin_loop();
        }
    }
}

/// The number of the call `said` -- what `proc_pid_syscall(5)` reads --
/// says its thread sleeps in: none where it runs, or sleeps outside one.
fn in_call(said: &str) -> Option<u64> {
    said.split_whitespace().next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use atomos_syscall::seccomp::SystemCall;

    use super::{Task, in_call};
    use crate::timeout::Timeout;

    /// A call of the kernel's table, by its name.
    fn call(name: &str) -> SystemCall {
        name.parse().expect("a call of the kernel's table")
    }

    /// Equivalence partitioning of `proc_pid_syscall(5)`'s first field:
    /// a call's number, a thread running, one asleep outside a call.
    #[test]
    fn a_thread_s_call_is_its_first_number_and_none_otherwise() {
        assert_eq!(
            in_call("73 0x3 0x2 0x0 0x0 0x0 0x0 0x7ffd 0x7f12\n"),
            Some(73)
        );
        assert_eq!(in_call("running\n"), None);
        assert_eq!(in_call("-1 0x7ffd 0x7f12\n"), None);
        assert_eq!(in_call(""), None);
    }

    /// State transition, oracle `proc_pid_syscall(5)` and `futex(2)`: a
    /// thread waiting for a channel's message is seen in `futex(2)`, and
    /// one that never waits in `flock(2)` is not seen there within the
    /// bound -- the answer at its end.
    #[test]
    fn a_thread_is_seen_in_the_call_it_waits_in_and_in_no_other() {
        let (named, name) = std::sync::mpsc::channel();
        let (go, gone) = std::sync::mpsc::channel::<()>();
        let waiter = std::thread::spawn(move || {
            named.send(Task::current()).expect("the test listens");
            gone.recv().expect("let go");
        });
        let task = name.recv().expect("named");
        assert!(task.asleep_in(call("futex"), Timeout::Answer));
        let short = Duration::from_millis(20);
        let began = Instant::now();
        assert!(!task.asleep_in_by(call("flock"), short));
        assert!(began.elapsed() >= short);
        go.send(()).expect("the waiter listens");
        waiter.join().expect("ended");
    }
}
