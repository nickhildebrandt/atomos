// SPDX-License-Identifier: Apache-2.0

//! A lock on a file (`flock(2)`, exclusive or shared) held for as long as a
//! value lives, and let go the moment it is dropped: by name, `LOCK_UN`, not
//! by the close of its descriptor.
//!
//! A close lets a lock go only with the last copy of its descriptor, and a
//! copy may outlive the holder's own: a program another thread starts
//! carries one until its exec (rust-lang/rust#114554), and a process that
//! reads `/proc/<pid>/fd` -- Microsoft Defender's agent among them -- holds
//! the file for the length of its call (measurement 0123). An unlock is the
//! open file's, whoever carries a copy of it, so the next to ask for the lock
//! finds it free at once. Every lock atomos takes on a file is taken and held
//! so (CONTRIBUTING.md §5d rule 42): the standard library's `File::lock` and
//! its kin are refused everywhere else (`disallowed-methods`). Here, in the
//! lowest crate every other may depend on (§5d rule 28) -- the CI's driver
//! among them, which takes the advisory snapshot's lock and links no
//! atomos-syscall (decision 0200) -- beside the process calls, though these
//! are the standard library's.
//!
//! A lock another holds is waited for by the kernel, never looked for again
//! after a pause (CONTRIBUTING.md §5d rule 44): [`Locked::exclusive`] for as
//! long as it takes, [`Locked::exclusive_by`] until a deadline -- a blocking
//! `flock(2)`, made here, that a timer of the waiting thread's own ends with
//! `EINTR` at the deadline, as `flock --timeout` of util-linux ends its own;
//! the standard library's `File::lock` promises no such end.

use std::fs::{File, OpenOptions, TryLockError};
use std::os::fd::AsFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::Errno;
use crate::raw::process::{thread_mask, timer_delete};

/// The file at `path` opened to read and write, to be locked, never through
/// a symbolic link: `O_NOFOLLOW`, so that a link put at `path` -- before
/// the open, or between a look at the path and the open -- is refused by
/// the open itself, and no file is made where it points. Made where `make`
/// and nothing is there; opened as it is where another made it first.
///
/// # Errors
///
/// `InvalidInput` where `path` is a symbolic link; what the kernel said
/// where it could not be opened otherwise.
pub fn opened(path: &Path, make: bool) -> Result<File, std::io::Error> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(make)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|error| {
            // `open(2)`: ELOOP where O_NOFOLLOW meets a link at the end.
            if error.raw_os_error() == Some(libc::ELOOP) {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("{} is a symbolic link, never followed", path.display()),
                )
            } else {
                error
            }
        })
}

/// The open file of a lock taken, let go the moment this is dropped (the
/// module's words).
#[derive(Debug)]
pub struct Locked(File);

/// Why a lock was not taken at once.
#[derive(Debug, thiserror::Error)]
pub enum Untaken {
    /// Another holds it, or a lock it does not share: `file` is handed back,
    /// to wait for it or to say so.
    #[error("the lock is held by another")]
    Held(File),
    /// The kernel refused it.
    #[error("the lock could not be taken")]
    Failed(#[source] std::io::Error),
}

#[expect(
    clippy::disallowed_methods,
    reason = "the guard that every lock on a file is taken and let go through (§5d rule 42)"
)]
impl Locked {
    /// `file` locked for this holder alone, waited for as long as another
    /// holds it.
    ///
    /// # Errors
    ///
    /// What the kernel said where it could not be locked.
    pub fn exclusive(file: File) -> Result<Self, std::io::Error> {
        file.lock().map(|()| Self(file))
    }

    /// `file` locked with every other that shares it, waited for as long as
    /// one holds it alone.
    ///
    /// # Errors
    ///
    /// What the kernel said where it could not be locked.
    pub fn shared(file: File) -> Result<Self, std::io::Error> {
        file.lock_shared().map(|()| Self(file))
    }

    /// `file` locked for this holder alone, waited for until `deadline`:
    /// the kernel's own wait, a blocking `flock(2)`, which takes a free
    /// lock at once and a held one the moment its holder lets it go --
    /// never a look again after a pause -- and which a timer of this
    /// thread's ends at the deadline, as the module says. A signal of another kind
    /// ends no wait early; a free lock is taken whatever the deadline.
    ///
    /// # Errors
    ///
    /// [`Untaken::Held`] with the file where another held it past
    /// `deadline`, [`Untaken::Failed`] where the kernel refused the lock or
    /// the timer.
    pub fn exclusive_by(file: File, deadline: Instant) -> Result<Self, Untaken> {
        let alarm = Alarm::at(deadline).map_err(|errno| Untaken::Failed(errno.into()))?;
        // Asked again where a signal of another kind ended the wait early.
        let taken = loop {
            match crate::raw::file::flock(file.as_fd(), libc::LOCK_EX) {
                Err(Errno::INTR) if Instant::now() < deadline => {}
                answered => break answered,
            }
        };
        drop(alarm);
        match taken {
            Ok(()) => Ok(Self(file)),
            Err(Errno::INTR) => Err(Untaken::Held(file)),
            Err(errno) => Err(Untaken::Failed(errno.into())),
        }
    }

    /// `file` locked for this holder alone, where nobody holds it now.
    ///
    /// # Errors
    ///
    /// [`Untaken::Held`] with the file where another holds it,
    /// [`Untaken::Failed`] where the kernel refused.
    pub fn try_exclusive(file: File) -> Result<Self, Untaken> {
        let tried = file.try_lock();
        Self::tried(file, tried)
    }

    /// `file` locked with every other that shares it, where nobody holds it
    /// alone now.
    ///
    /// # Errors
    ///
    /// [`Untaken::Held`] with the file where another holds it alone,
    /// [`Untaken::Failed`] where the kernel refused.
    pub fn try_shared(file: File) -> Result<Self, Untaken> {
        let tried = file.try_lock_shared();
        Self::tried(file, tried)
    }

    /// The open file, to read or write under the lock, or to hand on: a copy
    /// of its descriptor holds the lock too until this is dropped.
    #[must_use]
    pub fn file(&self) -> &File {
        &self.0
    }

    /// `file` held where `tried` took its lock.
    fn tried(file: File, tried: Result<(), TryLockError>) -> Result<Self, Untaken> {
        match tried {
            Ok(()) => Ok(Self(file)),
            Err(TryLockError::WouldBlock) => Err(Untaken::Held(file)),
            Err(TryLockError::Error(error)) => Err(Untaken::Failed(error)),
        }
    }
}

/// The signal that ends a wait for a lock at its deadline: `SIGALRM`, the
/// timer's signal by convention (util-linux's `flock --timeout` ends its
/// wait by it too). Caught, once the first bounded wait of the process
/// began, by a handler that does nothing and asks no call made again; sent
/// only by the timers below, each to its own thread.
const ALARM: i32 = libc::SIGALRM;

/// How often the timer of an [`Alarm`] expires again once its deadline has
/// passed: a wait the first expiry came just before -- between the look
/// at the clock and the kernel's wait -- is ended by the next, so that no
/// wait outlives its deadline by more than this.
const AGAIN: Duration = Duration::from_millis(1);

/// A timer of the calling thread's own, armed to send it [`ALARM`] at a
/// deadline and every [`AGAIN`] after, with that signal unblocked in this
/// thread for as long as it lives: whatever call of this thread's waits
/// then ends with `EINTR` at the deadline. Dropped, the timer is deleted
/// and the thread's mask set back as it was.
struct Alarm {
    /// The timer's ID.
    timer: libc::timer_t,
    /// The thread's mask before.
    mask: libc::sigset_t,
}

/// The handler of [`ALARM`], installed once for the process: one already
/// there is replaced, so that no process notes or ends by its own
/// `SIGALRM` -- none of atomos's does.
static INTERRUPTING: std::sync::OnceLock<Result<(), Errno>> = std::sync::OnceLock::new();

impl Alarm {
    /// The alarm of this thread for `deadline`.
    fn at(deadline: Instant) -> Result<Self, Errno> {
        (*INTERRUPTING.get_or_init(|| crate::raw::process::interrupt_on(ALARM)))?;
        let timer = crate::raw::process::thread_timer(libc::CLOCK_MONOTONIC, ALARM)?;
        // A mask that cannot be changed takes the timer with it.
        let mask =
            thread_mask(libc::SIG_UNBLOCK, ALARM).inspect_err(|_| _ = timer_delete(timer))?;
        let alarm = Self { timer, mask };
        // A deadline already past is armed a moment from now: a timer
        // armed with nought is disarmed.
        let after = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_nanos(1));
        crate::raw::process::timer_settime(alarm.timer, timespec(after), timespec(AGAIN))?;
        Ok(alarm)
    }
}

impl Drop for Alarm {
    fn drop(&mut self) {
        // The timer goes first, so that it sends nothing more; a signal it
        // sent before is delivered when the mask is set back, or stays
        // pending where it blocked it, and its handler does nothing.
        let _ = crate::raw::process::timer_delete(self.timer);
        let _ = crate::raw::process::set_thread_mask(&self.mask);
    }
}

/// `duration` as the C library's `timespec`.
fn timespec(duration: Duration) -> libc::timespec {
    libc::timespec {
        tv_sec: libc::time_t::try_from(duration.as_secs()).unwrap_or(libc::time_t::MAX),
        tv_nsec: libc::c_long::from(duration.subsec_nanos().cast_signed()),
    }
}

impl From<Untaken> for std::io::Error {
    /// The error a caller that cannot wait says: [`Untaken::Held`] as
    /// `EWOULDBLOCK`, as `flock(2)` with `LOCK_NB` says it, and what the
    /// kernel refused as it said it.
    fn from(untaken: Untaken) -> Self {
        match untaken {
            Untaken::Held(_) => std::io::ErrorKind::WouldBlock.into(),
            Untaken::Failed(error) => error,
        }
    }
}

impl Drop for Locked {
    #[expect(
        clippy::disallowed_methods,
        reason = "the guard that every lock on a file is let go through (§5d rule 42)"
    )]
    fn drop(&mut self) {
        // One that cannot be let go -- a descriptor gone -- is let go by its
        // close, which follows.
        let _ = self.0.unlock();
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{File, TryLockError};
    use std::time::{Duration, Instant};

    use super::{Locked, Untaken, opened};

    /// Fault injection, oracle `flock(2)`: a file opened as a path alone
    /// (`O_PATH`), which no lock is taken on, is refused `EBADF` at once,
    /// long before its deadline.
    #[test]
    fn a_file_no_lock_is_taken_on_is_refused_at_once() {
        use std::os::unix::fs::OpenOptionsExt as _;

        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("lock");
        File::create(&path).expect("made");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(&path)
            .expect("opened as a path");
        let bound = atomos_testkit::timeout::Timeout::Answer.duration();
        let Err(Untaken::Failed(error)) = Locked::exclusive_by(file, Instant::now() + bound) else {
            panic!("refused");
        };
        assert_eq!(error.raw_os_error(), Some(libc::EBADF));
    }

    /// Fault injection, oracle `pthread_sigmask(3)`: a way of changing a
    /// thread's mask that is none is refused `EINVAL`, as the C library
    /// answers it.
    #[test]
    fn a_mask_changed_no_known_way_is_refused() {
        assert_eq!(
            crate::raw::process::thread_mask(-1, libc::SIGALRM).err(),
            Some(crate::Errno::INVAL)
        );
    }

    /// A link at the path is refused by the open, whether it points at a
    /// file or at nothing, and nothing is made where it points; a file that
    /// is not there is made only when asked, and opened as it is after.
    #[test]
    fn a_file_is_opened_to_be_locked_and_never_through_a_link() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let target = directory.path().join("target");
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&target, &link).expect("linked");
        assert_eq!(
            opened(&link, true).map(drop).map_err(|error| error.kind()),
            Err(std::io::ErrorKind::InvalidInput)
        );
        let why = opened(&link, true).expect_err("a link").to_string();
        assert!(
            why.ends_with("link is a symbolic link, never followed"),
            "{why}"
        );
        assert!(!target.exists(), "nothing made where the link points");
        std::fs::write(&target, "").expect("written");
        assert_eq!(
            opened(&link, false).map(drop).map_err(|error| error.kind()),
            Err(std::io::ErrorKind::InvalidInput)
        );
        let missing = directory.path().join("missing");
        assert_eq!(
            opened(&missing, false)
                .map(drop)
                .map_err(|error| error.kind()),
            Err(std::io::ErrorKind::NotFound)
        );
        opened(&missing, true).expect("made");
        opened(&missing, false).expect("opened as it is");
        Locked::try_exclusive(opened(&missing, true).expect("opened")).expect("locked");
    }

    #[test]
    fn a_lock_is_let_go_the_moment_it_is_dropped_whatever_process_carries_its_descriptor() {
        // What a program started on another thread does until its exec, and
        // an agent reading /proc for its call, held still: a child with a
        // copy of the lock's descriptor -- `cat`'s standard output -- which
        // it closes only when its input ends.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("lock");
        let opened = || File::create(&path).expect("the lock's file");
        let held = Locked::exclusive(opened()).expect("free");
        let mut carrying = atomos_testkit::run::command("/bin/cat")
            .stdin(std::process::Stdio::piped())
            .stdout(held.file().try_clone().expect("a copy of its descriptor"))
            .spawn()
            .expect("cat runs");
        let Err(Untaken::Held(next)) = Locked::try_exclusive(opened()) else {
            panic!("held while it lives");
        };
        // Dropped, let go at once, the copy still open; and the copy's close
        // later takes nothing from the next holder.
        drop(held);
        let next = Locked::try_exclusive(next).expect("let go, a copy carried or not");
        drop(carrying.stdin.take());
        let ended =
            atomos_testkit::run::reaped(&mut carrying, atomos_testkit::timeout::Timeout::Answer)
                .expect("cat ends");
        assert!(ended.success(), "{ended}");
        assert!(
            matches!(Locked::try_shared(opened()), Err(Untaken::Held(_))),
            "still the next's"
        );
        drop(next);
        Locked::try_exclusive(opened()).expect("let go again");
    }

    /// Whether `SIGALRM` is blocked in the calling thread, as the kernel
    /// says it: `/proc/thread-self/status`'s `SigBlk`, the mask in
    /// hexadecimal, signal `n` its bit `n - 1`.
    fn alarm_blocked() -> bool {
        let status = std::fs::read_to_string("/proc/thread-self/status").expect("the status");
        let mask = status
            .lines()
            .find_map(|line| line.strip_prefix("SigBlk:"))
            .map(|mask| u64::from_str_radix(mask.trim(), 16).expect("a mask"))
            .expect("SigBlk said");
        mask & (1 << (libc::SIGALRM - 1)) != 0
    }

    /// Boundary values of the deadline, oracle `flock(2)`: a lock held past
    /// the deadline is said held at it, not before, the file handed back;
    /// a deadline already past is said at once; and the thread's mask is
    /// left as it was.
    #[test]
    fn a_lock_held_past_the_deadline_is_said_held_at_it() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("lock");
        let opened = || File::create(&path).expect("the lock's file");
        let held = Locked::exclusive(opened()).expect("free");
        let blocked = alarm_blocked();
        let short = Duration::from_millis(50);
        let began = Instant::now();
        let Err(Untaken::Held(again)) = Locked::exclusive_by(opened(), began + short) else {
            panic!("held past the deadline");
        };
        assert!(began.elapsed() >= short, "{:?}", began.elapsed());
        assert_eq!(alarm_blocked(), blocked, "the mask as it was");
        let Err(Untaken::Held(again)) = Locked::exclusive_by(again, Instant::now()) else {
            panic!("a deadline past, said at once");
        };
        drop(held);
        Locked::exclusive_by(again, Instant::now()).expect("free, taken at once");
    }

    /// The lock at `path` held by another process -- `flock(1)` running
    /// `cat`, which holds it until its input ends -- waited for by a thread
    /// of this one with `SIGALRM` blocked, until `bound`, and let go only
    /// once the kernel says that thread waits in `flock(2)`: what the
    /// waiter answered, the time from the letting go to the lock taken, and
    /// whether `SIGALRM` stayed blocked in the waiter.
    fn taken_from_another_process(
        path: &std::path::Path,
        bound: atomos_testkit::timeout::Timeout,
    ) -> (Result<(), String>, Duration, bool) {
        use std::io::{BufRead as _, Write as _};

        use atomos_testkit::blocked::{Call, blocked_in, this_thread};

        let mut holder = atomos_testkit::run::command("/usr/bin/flock")
            .arg("--exclusive")
            .arg(path)
            .arg("/usr/bin/cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("flock(1) runs");
        let mut input = holder.stdin.take().expect("its input");
        input.write_all(b"held\n").expect("written");
        let mut said = String::new();
        std::io::BufReader::new(holder.stdout.take().expect("its output"))
            .read_line(&mut said)
            .expect("read");
        assert_eq!(said, "held\n", "cat runs, so flock(1) holds the lock");
        let waiting_for = File::open(path).expect("the lock's file");
        let (named, name) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            crate::raw::process::thread_mask(libc::SIG_BLOCK, libc::SIGALRM)
                .expect("SIGALRM blocked");
            named.send(this_thread()).expect("the test listens");
            let taken = Locked::exclusive_by(waiting_for, Instant::now() + bound.duration());
            (
                taken.map(drop).map_err(|refused| format!("{refused:?}")),
                Instant::now(),
                alarm_blocked(),
            )
        });
        let thread = name.recv().expect("named");
        assert!(
            blocked_in(&thread, Call::Flock, bound),
            "the waiter waits in flock(2), not in a pause of its own"
        );
        let let_go = Instant::now();
        drop(input);
        let (taken, at, still_blocked) = waiter.join().expect("the waiter ended");
        assert!(
            atomos_testkit::run::reaped(&mut holder, atomos_testkit::timeout::Timeout::Answer)
                .expect("its status")
                .success()
        );
        (taken, at.saturating_duration_since(let_go), still_blocked)
    }

    /// State transition, oracle `flock(2)` and `proc_pid_syscall(5)`: a
    /// lock another process holds is taken by a waiter blocked in
    /// `flock(2)` the moment its holder lets it go -- woken by the kernel,
    /// long before its bound -- in a thread that had `SIGALRM` blocked,
    /// and that keeps it blocked after.
    #[test]
    fn a_lock_is_taken_the_moment_its_holder_lets_it_go() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("lock");
        File::create(&path).expect("the lock's file");
        let bound = atomos_testkit::timeout::Timeout::Answer;
        let (taken, took, still_blocked) = taken_from_another_process(&path, bound);
        assert_eq!(taken, Ok(()));
        assert!(
            took < bound.duration(),
            "woken by the letting go, not the bound"
        );
        assert!(still_blocked, "the mask set back as it was");
        Locked::try_exclusive(File::open(&path).expect("the lock's file"))
            .expect("let go by the waiter, which ended");
    }

    /// The time from a lock's letting go by another process to its taking
    /// by a waiter blocked in `flock(2)`, over 300 rounds, said as its
    /// quantiles.
    #[test]
    #[ignore = "a measurement: run it with --ignored when the latency of a lock waited for until a deadline is in question, 300 rounds; --nocapture shows its quantiles"]
    #[expect(
        clippy::disallowed_macros,
        reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
    )]
    fn the_time_from_a_lock_let_go_to_its_taking_over_300_rounds() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("lock");
        File::create(&path).expect("the lock's file");
        let bound = atomos_testkit::timeout::Timeout::Answer;
        let mut took: Vec<Duration> = (0..300)
            .map(|_| {
                let (taken, took, _) = taken_from_another_process(&path, bound);
                assert_eq!(taken, Ok(()));
                took
            })
            .collect();
        took.sort_unstable();
        let at = |share: usize| took[(took.len() - 1) * share / 100];
        eprintln!(
            "the lock taken after its letting go, 300 rounds: median {:?}, 90 % {:?}, 99 % {:?}, most {:?}",
            at(50),
            at(90),
            at(99),
            at(100)
        );
        assert!(at(100) < bound.duration());
    }

    #[test]
    fn shared_locks_are_held_together_and_keep_an_exclusive_one_out() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("lock");
        let opened = || File::create(&path).expect("the lock's file");
        let first = Locked::shared(opened()).expect("free");
        let second = Locked::try_shared(opened()).expect("shared");
        assert!(matches!(
            Locked::try_exclusive(opened()),
            Err(Untaken::Held(_))
        ));
        drop((first, second));
        let alone = Locked::exclusive(opened()).expect("free again");
        assert!(matches!(
            Locked::try_shared(opened()),
            Err(Untaken::Held(_))
        ));
        drop(alone);
    }

    #[test]
    fn a_lock_the_kernel_refuses_is_said() {
        // What the kernel answers where it refuses -- a descriptor that is
        // no file to lock -- handed through as it said it.
        let refused = Locked::tried(
            tempfile::tempfile().expect("a file"),
            Err(TryLockError::Error(std::io::Error::from_raw_os_error(9))),
        )
        .expect_err("refused");
        assert!(
            matches!(&refused, Untaken::Failed(error) if error.raw_os_error() == Some(9)),
            "{refused:?}"
        );
        assert_eq!(refused.to_string(), "the lock could not be taken");
        assert_eq!(std::io::Error::from(refused).raw_os_error(), Some(9));
        let held = std::io::Error::from(Untaken::Held(tempfile::tempfile().expect("a file")));
        assert_eq!(held.kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(
            Untaken::Held(tempfile::tempfile().expect("a file")).to_string(),
            "the lock is held by another"
        );
    }
}
