// SPDX-License-Identifier: Apache-2.0

//! Whether a thread waits in a system call, as `/proc` says it: the kernel
//! tells no one that a thread entered a call and is blocked in it -- not
//! `flock(2)`'s waiter, `connect(2)`'s on a full queue nor a condition
//! variable's in `futex(2)` -- but `proc_pid_syscall(5)`. A test whose
//! oracle is that a waiter is woken by its event, and not by a look again,
//! acts only once its waiter waits in the call that event ends: a waiter
//! that looks again after a pause sleeps in another call, and is never
//! seen in that one.
//!
//! The file is read again without a pause until it says so or the bound
//! is over (CONTRIBUTING.md §5d rule 44): nothing else announces it.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::timeout::{Deadline, Timeout};

/// A system call a thread can be blocked in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Call {
    /// `connect(2)`.
    Connect,
    /// `flock(2)`.
    Flock,
    /// `futex(2)`: a condition variable's wait, among others.
    Futex,
}

impl Call {
    /// Its number on x86_64 (`asm/unistd_64.h`), as `proc_pid_syscall(5)`
    /// says it first.
    #[must_use]
    pub const fn number(self) -> u64 {
        match self {
            Self::Connect => 42,
            Self::Flock => 73,
            Self::Futex => 202,
        }
    }
}

/// The calling thread's directory in `/proc`, as another thread of its
/// process reads it.
///
/// # Panics
///
/// Where `/proc/thread-self` cannot be read: no procfs is mounted.
#[must_use]
pub fn this_thread() -> PathBuf {
    let link = std::fs::read_link("/proc/thread-self").expect("procfs names this thread");
    Path::new("/proc").join(link)
}

/// Until `thread`, as [`this_thread`] named it, is blocked in `call`, or
/// `within` is over: whether it was.
///
/// Its bound is a category, never a bare duration (CONTRIBUTING.md
/// §5d rule 35): this compiles,
///
/// ```
/// # use std::time::{Duration, Instant};
/// # use std::path::Path;
/// # use atomos_testkit::blocked::{Call, blocked_in};
/// # use atomos_testkit::timeout::{Deadline, Timeout};
/// let _waited = |thread: &Path| blocked_in(thread, Call::Flock, Timeout::Answer);
/// ```
///
/// and the same with a bare duration in its place does not:
///
/// ```compile_fail
/// # use std::time::{Duration, Instant};
/// # use std::path::Path;
/// # use atomos_testkit::blocked::{Call, blocked_in};
/// # use atomos_testkit::timeout::{Deadline, Timeout};
/// let _waited = |thread: &Path| blocked_in(thread, Call::Flock, Duration::ZERO);
/// ```
#[must_use]
pub fn blocked_in(thread: &Path, call: Call, within: Timeout) -> bool {
    blocked_in_by(thread, call, within.duration())
}

/// [`blocked_in`] with a bound of any length: its tests show the answer at
/// a short bound, which no category is.
#[must_use]
pub(crate) fn blocked_in_by(thread: &Path, call: Call, within: Duration) -> bool {
    let deadline = Deadline::after_by(within);
    let file = thread.join("syscall");
    loop {
        if in_call(&std::fs::read_to_string(&file).unwrap_or_default()) == Some(call.number()) {
            return true;
        }
        if deadline.passed() {
            return false;
        }
        std::hint::spin_loop();
    }
}

/// The number of the call `said` -- what `proc_pid_syscall(5)` reads --
/// says its thread is blocked in: none where it runs, or is blocked
/// outside one.
fn in_call(said: &str) -> Option<u64> {
    said.split_whitespace().next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{Call, blocked_in, blocked_in_by, in_call, this_thread};
    use crate::timeout::Timeout;

    /// Equivalence partitioning of `proc_pid_syscall(5)`'s first field:
    /// a call's number, a thread running, one blocked outside a call.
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
            named.send(this_thread()).expect("the test listens");
            gone.recv().expect("let go");
        });
        let thread = name.recv().expect("named");
        assert!(blocked_in(&thread, Call::Futex, Timeout::Answer));
        let short = Duration::from_millis(20);
        let began = Instant::now();
        assert!(!blocked_in_by(&thread, Call::Flock, short));
        assert!(began.elapsed() >= short);
        go.send(()).expect("the waiter listens");
        waiter.join().expect("ended");
    }
}
