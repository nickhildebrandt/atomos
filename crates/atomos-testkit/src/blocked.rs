// SPDX-License-Identifier: Apache-2.0

//! The system call a thread sleeps in, as the kernel says it
//! (`/proc/<pid>/task/<tid>/syscall`, proc(5)), and a wait until it says
//! what a test waits for.
//!
//! **What one look says.** The kernel names the call of a task that is off
//! its processor: the call's number and its six arguments for one asleep in
//! a call, `-1` for one asleep outside any, and `running` for one on its
//! processor or on a run queue waiting for one -- and for one whose state
//! changed while it was read (`fs/proc/base.c:684-694@v7.3.10`,
//! `lib/syscall.c:74-87@v7.3.10`). A thread that reads its own is in the
//! `read(2)` that reads it.
//!
//! **Which kernel.** The lines named here are Linux 7.3.10's, the kernel
//! atomos ships (its recipe's release, held to the recipe's pin). The build
//! machines the tests run on have Linux 6.12.122. The two read the same,
//! except for who owns an ending thread's files (below). Both kernels'
//! lines are in [measurement 0545].
//!
//! **Why a test waits, and never judges one look.** A thread that has
//! entered a call is `running` until it sleeps in it, and the call may have
//! told another thread before then. A seccomp filter's listener is handed
//! a call as soon as the caller has queued it and let go of the filter's
//! lock, and the caller goes to sleep for its answer only after that
//! (`kernel/seccomp.c:1184-1203@v7.3.10`): a caller set aside between the
//! two was `running` to a listener that looked once, in 6 runs of 1,000 on
//! an unloaded build machine and 29 under load ([measurement 0545]).
//! [`Task::until`] and [`all_until`] look again until the kernel says what
//! the test waits for, within the test's bound.
//!
//! **Why it yields between two looks.** The kernel says nothing when a
//! task goes to sleep: no descriptor turns readable, ptrace(2)'s stop at a
//! call's entry comes before the call sleeps and is refused between two
//! threads of one process, and the scheduler's trace points ask for
//! privileges a test lacks. So the wait looks, and gives its processor up
//! (`sched_yield(2)`) before it looks again: a wait that spun would keep
//! the thread it waits for from the processor it needs to go to sleep,
//! where the two share one, and a pause on the clock is no wait (§5d rule
//! 44) -- the yield lets each thread that can run run first, and takes no
//! longer than they do. A thread asleep already is seen at the first look,
//! with no yield.
//!
//! **A thread on its way out.** On the build machines' Linux 6.12.122, a
//! thread's files become root's once it has let go of its memory, and its
//! `syscall`, which only its owner may read, is then refused. So a refused
//! look is read as the thread's end where its `stat` says it has begun to
//! end -- `PF_EXITING`, set before the thread lets go of its memory
//! (`kernel/exit.c:928,974@v7.3.10`) -- or where the thread is gone
//! ([measurement 0545]). Linux 7.3.10 makes the files root's only where the
//! process's exec state says it is not dumpable by its owner
//! (`fs/proc/base.c:1892-1905@v7.3.10`), and the thread holds that state
//! until the thread itself is freed (`kernel/fork.c:561@v7.3.10`): there the
//! look is not refused for the thread's ending, and says a line until the
//! thread is gone.
//!
//! [measurement 0545]: ../../../docs/measurements/0545-a-caller-s-call-while-its-listener-answers-it.md

use std::io::ErrorKind;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_syscall::seccomp::SystemCall;
use atomos_syscall_process::Errno;
use atomos_syscall_process::proc_pid::{self, Stat, ThreadFile};
use atomos_syscall_process::process::Pid;

use crate::timeout::Timeout;

/// A thread, as the kernel lists it under `/proc` (read through
/// atomos-syscall-process's `proc_pid`).
#[derive(Debug)]
pub struct Task {
    /// The process tree's root: `/proc`.
    root: PathBuf,
    /// Its process.
    process: u32,
    /// Its own ID.
    thread: u32,
}

impl Task {
    /// The thread `thread` of this process.
    #[must_use]
    pub fn of_this_process(thread: Pid) -> Self {
        Self::of(
            std::process::id(),
            thread.as_raw_nonzero().get().cast_unsigned(),
        )
    }

    /// The thread that asks.
    ///
    /// # Panics
    ///
    /// Where the kernel gives the thread no ID, which it never does.
    #[must_use]
    pub fn current() -> Self {
        Self::of_this_process(atomos_syscall::thread::gettid().expect("the thread's ID"))
    }

    /// The first thread of the process `process` -- a program a test
    /// started -- whose ID is the process's.
    #[must_use]
    pub fn first_of(process: u32) -> Self {
        Self::of(process, process)
    }

    /// What the kernel says of its call once `holds` holds of it: looked
    /// at now, and again after each yield between two looks (the module's
    /// words), within `within`.
    ///
    /// Its bound is a category, never a bare duration (CONTRIBUTING.md
    /// §5d rule 35): this compiles,
    ///
    /// ```
    /// # use std::time::Duration;
    /// # use atomos_testkit::blocked::{Call, Task};
    /// # use atomos_testkit::timeout::Timeout;
    /// let _waited = |task: &Task| task.until(Timeout::Answer, |now| now == Call::Running);
    /// ```
    ///
    /// and the same with a bare duration in its place does not:
    ///
    /// ```compile_fail
    /// # use std::time::Duration;
    /// # use atomos_testkit::blocked::{Call, Task};
    /// # use atomos_testkit::timeout::Timeout;
    /// let _waited = |task: &Task| task.until(Duration::ZERO, |now| now == Call::Running);
    /// ```
    ///
    /// # Errors
    ///
    /// Where `holds` did not hold within `within`: what the last look said.
    ///
    /// # Panics
    ///
    /// As [`Task::call`].
    pub fn until(&self, within: Timeout, holds: impl FnMut(Call) -> bool) -> Result<Call, Unseen> {
        self.until_by(within.duration(), holds)
    }

    /// [`Task::until`] with a bound of any length: its tests show the
    /// answer at a bound of none, which no category is.
    ///
    /// # Errors
    ///
    /// As [`Task::until`].
    pub(crate) fn until_by(
        &self,
        within: Duration,
        mut holds: impl FnMut(Call) -> bool,
    ) -> Result<Call, Unseen> {
        let mut last = Call::Running;
        bounded(within, || {
            last = self.call();
            holds(last).then_some(last)
        })
        .ok_or_else(|| Unseen {
            last: vec![last],
            within,
        })
    }

    /// Waits until it sleeps in `call`, looked at as [`Task::until`] looks.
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
    ///
    /// # Errors
    ///
    /// Where it did not within `within`: what the last look said.
    ///
    /// # Panics
    ///
    /// As [`Task::call`].
    pub fn asleep_in(&self, call: SystemCall, within: Timeout) -> Result<(), Unseen> {
        self.asleep_in_by(call, within.duration())
    }

    /// [`Task::asleep_in`] with a bound of any length: its tests show the
    /// answer at a bound of none, which no category is.
    ///
    /// # Errors
    ///
    /// As [`Task::asleep_in`].
    pub(crate) fn asleep_in_by(&self, call: SystemCall, within: Duration) -> Result<(), Unseen> {
        self.until_by(within, |now| now.is(call)).map(|_| ())
    }

    /// The thread `thread` of the process `process`.
    fn of(process: u32, thread: u32) -> Self {
        Self {
            root: PathBuf::from("/proc"),
            process,
            thread,
        }
    }

    /// Its file `file`, as the kernel wrote it (`proc_pid::thread_file`).
    ///
    /// # Errors
    ///
    /// What the kernel answered.
    fn file(&self, file: ThreadFile) -> Result<String, std::io::Error> {
        proc_pid::thread_file(&self.root, self.process, self.thread, file)
    }

    /// What the kernel says of its call now: [`Call::Ended`] where it lists
    /// the thread no more, or where it refuses the look of a thread that has
    /// begun to end -- as the build machines' kernel does once the thread
    /// has let go of its memory (the module's words).
    ///
    /// # Panics
    ///
    /// Where the kernel refuses the look otherwise -- a thread of another
    /// user's, or of a process that is not dumpable, a `/proc` that is not
    /// the kernel's -- or says a line of no form proc(5) gives: what a test
    /// cannot go on from.
    #[must_use]
    pub fn call(&self) -> Call {
        self.judged(self.file(ThreadFile::Syscall))
            .unwrap_or_else(|why| {
                panic!(
                    "the syscall of thread {} of process {}: {}",
                    self.thread,
                    self.process,
                    atomos_error::said(&why)
                )
            })
    }

    /// What a look at its `syscall` says, the file read as `read`:
    /// [`Call::Ended`] for a thread the kernel lists no more, and for one
    /// whose file is refused where it has begun to end ([`Task::leaving`]).
    ///
    /// # Errors
    ///
    /// Why it says nothing a test can go on from.
    fn judged(&self, read: Result<String, std::io::Error>) -> Result<Call, Unread> {
        match read {
            Ok(said) => Call::read(&said).ok_or(Unread::Unknown { said }),
            Err(error) if ended(&error) => Ok(Call::Ended),
            Err(error) if error.kind() == ErrorKind::PermissionDenied && self.leaving() => {
                Ok(Call::Ended)
            }
            Err(error) => Err(Unread::Refused(error)),
        }
    }

    /// Whether it has begun to end -- `PF_EXITING` among the flags its
    /// `stat` says (`proc_pid_stat(5)`), set as the thread begins to end,
    /// before it lets go of its memory -- or has ended.
    fn leaving(&self) -> bool {
        match self.file(ThreadFile::Stat) {
            Ok(stat) => Stat::read(&stat).is_some_and(|stat| stat.flags & EXITING != 0),
            Err(error) => ended(&error),
        }
    }
}

/// `PF_EXITING`, the flag of a task that has begun to end
/// (`include/linux/sched.h:1800@v7.3.10`).
const EXITING: u64 = 0x4;

/// Whether a refused look at a thread says it ended: its directory gone
/// (`ENOENT`), or the thread gone while its file was open (`ESRCH`).
fn ended(error: &std::io::Error) -> bool {
    error.kind() == ErrorKind::NotFound || error.raw_os_error() == Some(Errno::SRCH.raw_os_error())
}

/// Why a look at a thread's call says nothing a test can go on from.
#[derive(Debug, thiserror::Error)]
enum Unread {
    /// The kernel refused the look.
    #[error("the kernel refused the look")]
    Refused(#[source] std::io::Error),
    /// It said a line of no form proc(5) gives.
    #[error("{said:?} is no call proc(5) names")]
    Unknown {
        /// The line.
        said: String,
    },
}

/// What the kernel says of a thread's call at one look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Call {
    /// Asleep in the call numbered `number`, handed `arguments`.
    In {
        /// The call's number, as x86-64 numbers it.
        number: u32,
        /// Its six arguments, as the kernel holds them.
        arguments: [u64; 6],
    },
    /// Asleep outside any call: stopped in its own code, or ending.
    Outside,
    /// On its processor, or waiting for one, or changing its state as it
    /// was looked at.
    Running,
    /// Ended, or ending: the kernel lists it no more, or it has begun to
    /// end and the kernel refuses the look (the module's words).
    Ended,
}

impl Call {
    /// Whether it is `call`, the thread asleep in it.
    #[must_use]
    pub fn is(self, call: SystemCall) -> bool {
        self.arguments_in(call).is_some()
    }

    /// The arguments the thread handed `call`, where it is asleep in it.
    #[must_use]
    pub fn arguments_in(self, call: SystemCall) -> Option<[u64; 6]> {
        match self {
            Self::In { number, arguments } if number == call.number() => Some(arguments),
            _ => None,
        }
    }

    /// What proc(5)'s line `said` says: `running`; a negative number, the
    /// stack pointer and the instruction pointer; or the call's number, its
    /// six arguments and both pointers, each but the number in hexadecimal.
    /// None for a line of no such form.
    fn read(said: &str) -> Option<Self> {
        let said = said.strip_suffix('\n').unwrap_or(said);
        if said == "running" {
            return Some(Self::Running);
        }
        let fields: Vec<&str> = said.split(' ').collect();
        let (number, rest) = fields.split_first()?;
        let number: i64 = number.parse().ok()?;
        let values = rest
            .iter()
            .map(|field| u64::from_str_radix(field.strip_prefix("0x")?, 16).ok())
            .collect::<Option<Vec<u64>>>()?;
        match (u32::try_from(number), values.as_slice()) {
            (Err(_), [_, _]) if number < 0 => Some(Self::Outside),
            (Ok(number), [arguments @ .., _, _]) => Some(Self::In {
                number,
                arguments: arguments.try_into().ok()?,
            }),
            _ => None,
        }
    }
}

/// Why a wait for what the kernel says of threads ended at its bound.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("not said within {within:?}; the last look said {last:?}")]
pub struct Unseen {
    /// What the kernel said of each thread waited for, at the last look.
    pub last: Vec<Call>,
    /// The bound.
    pub within: Duration,
}

/// What the kernel says of each of `tasks`, in their order, once `holds`
/// holds of them together: looked at now, and again after each yield
/// between two looks (the module's words), within `within`.
///
/// Its bound is a category, never a bare duration (CONTRIBUTING.md
/// §5d rule 35): this compiles,
///
/// ```
/// # use std::time::Duration;
/// # use atomos_testkit::blocked::{Task, all_until};
/// # use atomos_testkit::timeout::Timeout;
/// let _waited = |tasks: &[Task]| all_until(tasks, Timeout::Answer, |calls| !calls.is_empty());
/// ```
///
/// and the same with a bare duration in its place does not:
///
/// ```compile_fail
/// # use std::time::Duration;
/// # use atomos_testkit::blocked::{Task, all_until};
/// # use atomos_testkit::timeout::Timeout;
/// let _waited = |tasks: &[Task]| all_until(tasks, Duration::ZERO, |calls| !calls.is_empty());
/// ```
///
/// # Errors
///
/// Where `holds` did not hold within `within`: what the last look said.
///
/// # Panics
///
/// As [`Task::call`].
pub fn all_until(
    tasks: &[Task],
    within: Timeout,
    holds: impl FnMut(&[Call]) -> bool,
) -> Result<Vec<Call>, Unseen> {
    all_until_by(tasks, within.duration(), holds)
}

/// [`all_until`] with a bound of any length: its tests show the answer at
/// a bound of none, which no category is.
///
/// # Errors
///
/// As [`all_until`].
pub(crate) fn all_until_by(
    tasks: &[Task],
    within: Duration,
    mut holds: impl FnMut(&[Call]) -> bool,
) -> Result<Vec<Call>, Unseen> {
    let mut last = Vec::new();
    bounded(within, || {
        last = tasks.iter().map(Task::call).collect();
        holds(&last).then(|| last.clone())
    })
    .ok_or(Unseen { last, within })
}

/// What `look` finds, looked for now and again after each yield between
/// two looks, until it finds something or `within` has passed: nothing
/// then.
fn bounded<T>(within: Duration, mut look: impl FnMut() -> Option<T>) -> Option<T> {
    let deadline = Instant::now() + within;
    loop {
        if let Some(found) = look() {
            return Some(found);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::yield_now();
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Error, ErrorKind};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use atomos_syscall::seccomp::SystemCall;
    use atomos_syscall_process::Errno;

    use super::{Call, Task, Unread, Unseen, all_until, all_until_by, bounded};
    use crate::timeout::Timeout;

    /// A call of the kernel's table, by its name.
    fn call(name: &str) -> SystemCall {
        name.parse().expect("a call of the kernel's table")
    }

    /// Equivalence partitioning of proc(5)'s lines, worked by hand from
    /// `proc_pid_syscall`'s formats: a call with its arguments, none, and
    /// `running`; and lines of no such form, each refused.
    #[test]
    fn each_form_of_the_kernel_s_line_is_read_and_no_other() {
        assert_eq!(
            Call::read("202 0x7f3a2c000b70 0x80 0x0 0x0 0x0 0xffffffff 0x7ffd1b2c 0x7f3a2d\n"),
            Some(Call::In {
                number: 202,
                arguments: [0x7f3a_2c00_0b70, 0x80, 0, 0, 0, 0xffff_ffff],
            })
        );
        assert_eq!(Call::read("-1 0x7ffd1b2c 0x7f3a2d\n"), Some(Call::Outside));
        assert_eq!(Call::read("running\n"), Some(Call::Running));
        assert_eq!(Call::read("running"), Some(Call::Running));
        for refused in [
            "",
            "\n",
            "walking\n",
            "202 0x1 0x2\n",
            "202 0x0 0x0 0x0 0x0 0x0 0x0 0x0\n",
            "202 0x0 0x0 0x0 0x0 0x0 0x0 0x0 0x0 0x0\n",
            "-1 0x7ffd1b2c 0x7f3a2d 0x0\n",
            "-1 0x7ffd1b2c\n",
            "x 0x0 0x0\n",
            "4294967296 0x0 0x0 0x0 0x0 0x0 0x0 0x0 0x0\n",
            "4294967296 0x0 0x0\n",
            "202 0x0 0x0 0x0 0x0 0x0 0x0 0x0 7f\n",
            "202 0x0 0x0 0x0 0x0 0x0 0x0 0x0 0xg\n",
            "202  0x0 0x0 0x0 0x0 0x0 0x0 0x0 0x0\n",
        ] {
            assert_eq!(Call::read(refused), None, "{refused:?}");
        }
        let futex = Call::read("202 0x7f 0x80 0x0 0x0 0x0 0x0 0x7ffd 0x7f3a\n").expect("read");
        assert_eq!(
            futex.arguments_in(call("futex")),
            Some([0x7f, 0x80, 0, 0, 0, 0])
        );
        assert_eq!(futex.arguments_in(call("read")), None);
        assert!(!Call::Ended.is(call("read")));
    }

    /// State transition of a thread, oracle proc(5): one that reads its own
    /// call is in that `read(2)`; one busy in its own code is `running`;
    /// one waiting on a channel is asleep in `futex(2)` once it sleeps, which
    /// the wait sees, and one that does not sleep in it is said as the last
    /// look saw it; and one no process has has ended.
    #[test]
    fn a_thread_is_seen_in_its_read_running_asleep_in_its_wait_and_ended() {
        let own = Task::current().call();
        assert!(own.is(call("read")), "{own:?}");
        assert!(!own.is(call("futex")), "{own:?}");
        let busy = AtomicBool::new(true);
        let (told, heard) = std::sync::mpsc::channel();
        let (asleep, at_work) = std::thread::scope(|scope| {
            let (named, its_id) = std::sync::mpsc::channel();
            let busy = &busy;
            let worker = scope.spawn(move || {
                named
                    .send(atomos_syscall::thread::gettid().expect("its ID"))
                    .expect("said");
                loop {
                    std::hint::spin_loop();
                    // Ordering: Relaxed -- a flag alone, publishing no data:
                    // what the worker hears comes by the channel, which
                    // orders it.
                    if !busy.load(Ordering::Relaxed) {
                        break;
                    }
                }
                heard.recv_timeout(Timeout::Answer.duration())
            });
            let worker_task = Task::of_this_process(
                its_id
                    .recv_timeout(Timeout::Answer.duration())
                    .expect("the worker's ID"),
            );
            // Busy until let go: on a processor or waiting for one -- but
            // for a moment a fault of its may take it off.
            let at_work = worker_task.until(Timeout::Answer, |now| now == Call::Running);
            // Ordering: Relaxed -- the worker's stop alone, publishing no
            // data; the channel orders what it hears after.
            busy.store(false, Ordering::Relaxed);
            let asleep = worker_task.asleep_in(call("futex"), Timeout::Answer);
            told.send(()).expect("told");
            assert_eq!(worker.join().expect("joined"), Ok(()));
            (asleep, at_work)
        });
        assert_eq!(at_work, Ok(Call::Running));
        assert_eq!(asleep, Ok(()));
        // A thread that does not sleep in the call within the bound: what
        // the last look said, this thread in its own read.
        let Unseen { last, within } = Task::current()
            .asleep_in_by(call("futex"), Duration::ZERO)
            .expect_err("asleep in futex(2) while it reads");
        assert_eq!(within, Duration::ZERO);
        assert!(
            matches!(last.as_slice(), [own] if own.is(call("read"))),
            "{last:?}"
        );
        // Past pid_max's limit, 2^22: no process's.
        assert_eq!(Task::first_of(u32::MAX).call(), Call::Ended);
    }

    /// State transition of several threads looked at together, oracle
    /// proc(5): this one in its read beside one that ended, found at once;
    /// and a state they never reach, said with what each was in at the
    /// last look.
    #[test]
    fn threads_looked_at_together_are_said_in_their_order() {
        let tasks = [Task::current(), Task::first_of(u32::MAX)];
        let found = all_until(
            &tasks,
            Timeout::Answer,
            |calls| matches!(calls, [own, Call::Ended] if own.is(call("read"))),
        );
        assert!(
            found
                .as_ref()
                .is_ok_and(|calls| calls.len() == 2 && calls.ends_with(&[Call::Ended])),
            "{found:?}"
        );
        let unseen = all_until_by(&tasks, Duration::ZERO, <[Call]>::is_empty)
            .expect_err("two threads looked at as none");
        assert_ne!(
            unseen,
            Unseen {
                last: Vec::new(),
                within: Duration::ZERO,
            }
        );
        assert!(
            matches!(unseen.last.as_slice(), [_, Call::Ended]),
            "{unseen:?}"
        );
        assert!(
            atomos_error::said(&unseen).starts_with("not said within 0ns; the last look said ["),
            "{unseen:?}"
        );
    }

    /// The wait's boundaries: what the first look finds is the wait's,
    /// with no yield; a look that finds nothing is asked again until one
    /// does; and a bound passed leaves one look, and nothing found.
    #[test]
    fn a_wait_ends_at_its_first_find_and_at_its_bound_with_nothing() {
        let mut looks = 0;
        assert_eq!(
            bounded(Timeout::Answer.duration(), || {
                looks += 1;
                Some(looks)
            }),
            Some(1)
        );
        let mut looks = 0;
        assert_eq!(
            bounded(Timeout::Answer.duration(), || {
                looks += 1;
                (looks == 3).then_some(looks)
            }),
            Some(3)
        );
        let mut looks = 0;
        assert_eq!(
            bounded(Duration::ZERO, || {
                looks += 1;
                None::<()>
            }),
            None
        );
        assert_eq!(looks, 1);
    }

    /// Equivalence partitioning of a look's answers: a line read, and one
    /// of no form; a thread gone, by either refusal; a refusal of a thread
    /// on its way out -- its `stat` saying `PF_EXITING` -- and of one that
    /// is not; and any other refusal.
    #[test]
    fn a_look_s_refusals_are_ended_only_for_a_thread_gone_or_on_its_way_out() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (task, files) = laid(directory.path());
        let stat = |line: &str| std::fs::write(files.join("stat"), line).expect("written");
        stat("812 (worker) S 1 812 812 0 -1 4194368 90 0 0 0\n");
        assert!(matches!(
            task.judged(Ok("running\n".to_owned())),
            Ok(Call::Running)
        ));
        assert!(matches!(
            task.judged(Ok("walking\n".to_owned())),
            Err(Unread::Unknown { said }) if said == "walking\n"
        ));
        assert!(matches!(
            task.judged(Err(Error::from(ErrorKind::NotFound))),
            Ok(Call::Ended)
        ));
        let gone = Error::from_raw_os_error(Errno::SRCH.raw_os_error());
        assert!(matches!(task.judged(Err(gone)), Ok(Call::Ended)));
        assert!(matches!(
            task.judged(Err(Error::from(ErrorKind::InvalidData))),
            Err(Unread::Refused(error)) if error.kind() == ErrorKind::InvalidData
        ));
        let refused = || Err(Error::from(ErrorKind::PermissionDenied));
        assert!(matches!(
            task.judged(refused()),
            Err(Unread::Refused(error)) if error.kind() == ErrorKind::PermissionDenied
        ));
        stat("812 (worker) R 1 812 812 0 -1 4194372 90 0 0 0\n");
        assert!(matches!(task.judged(refused()), Ok(Call::Ended)));
    }

    /// Equivalence partitioning of a thread's `stat`, worked by hand from
    /// `proc_pid_stat(5)`: its flags with `PF_EXITING` and without, a name
    /// that holds `) `, a line cut short, no file -- a thread gone -- and a
    /// thread that runs, this one.
    #[test]
    fn a_thread_is_leaving_where_its_flags_say_it_began_to_end_or_it_is_gone() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (task, files) = laid(directory.path());
        let stat = |line: &str| std::fs::write(files.join("stat"), line).expect("written");
        stat("812 (a) b) R 1 812 812 0 -1 4194372 90 0 0 0\n");
        assert!(task.leaving());
        stat("812 (worker) S 1 812 812 0 -1 4194368 90 0 0 0\n");
        assert!(!task.leaving());
        stat("812 (worker) S 1 812\n");
        assert!(!task.leaving());
        std::fs::remove_file(files.join("stat")).expect("removed");
        assert!(task.leaving());
        assert!(!Task::current().leaving());
    }

    /// Error guessing: a look the kernel refuses for another reason than
    /// an ended thread's -- here a `syscall` that is a directory -- is said
    /// with its thread, and so is a line of no form proc(5) gives.
    #[test]
    fn a_refused_look_and_a_line_of_no_form_are_said_with_their_thread() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (task, files) = laid(directory.path());
        let file = files.join("syscall");
        std::fs::create_dir(&file).expect("made");
        let refused = std::panic::catch_unwind(|| task.call()).expect_err("refused");
        let said = refused.downcast_ref::<String>().expect("said");
        assert!(
            said.starts_with(
                "the syscall of thread 813 of process 812: the kernel refused the look: "
            ),
            "{said}"
        );
        std::fs::remove_dir(&file).expect("removed");
        std::fs::write(&file, "walking\n").expect("written");
        let unread = std::panic::catch_unwind(|| task.call()).expect_err("unread");
        let said = unread.downcast_ref::<String>().expect("said");
        assert_eq!(
            said,
            "the syscall of thread 813 of process 812: \"walking\\n\" is no call proc(5) names"
        );
    }

    /// Thread 813 of process 812 laid under `root` as the kernel lays
    /// `/proc`, and its directory.
    fn laid(root: &Path) -> (Task, PathBuf) {
        let directory = root.join("812").join("task").join("813");
        std::fs::create_dir_all(&directory).expect("a thread's directory");
        let task = Task {
            root: root.to_owned(),
            process: 812,
            thread: 813,
        };
        (task, directory)
    }
}
