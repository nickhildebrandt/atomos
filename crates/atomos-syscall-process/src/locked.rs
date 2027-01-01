// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A lock on a file (`flock(2)`, exclusive or shared) held for as long as a
//! value lives, and let go the moment it is dropped: by name, `LOCK_UN`, not
//! by the close of its descriptor.
//!
//! A close lets a lock go only with the last copy of its descriptor, and a
//! copy may outlive the holder's own: a program another thread starts
//! carries one until its exec (Rust issue 114554
//! (<https://github.com/rust-lang/rust/issues/114554>)), and a process that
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
//! A lock another holds is waited for until a deadline
//! ([`Locked::exclusive_by`], [`Locked::shared_by`]) by the kernel's own
//! wait, `flock(2)` without `LOCK_NB`: the one event that comes however its
//! holder ends -- let go by name, its last descriptor closed, killed, in
//! another PID namespace. That wait has no deadline, so it is made in a
//! thread of its own, on a description of the file of its own (opened
//! again through `/proc/self/fd`, the open file and never its name), and
//! the caller waits for its answer on a channel until the deadline. Taken,
//! the lock moves to the caller. The deadline passed, the caller says so
//! and gives the wait up: the thread, once the lock is its, finds nobody to
//! hand it to and lets it go at once, so that a wait given up never keeps
//! the lock from the next to ask. Until then the given-up wait leaves one
//! thread blocked in the kernel, until the holder lets go or ends: the
//! callers with a deadline are commands that end soon after -- the command
//! line's locks of a project's keys, vault and publication store, and the
//! configuration journal's recovery, which the command line runs -- and
//! the test kit's copies of an executable; no daemon waits so.

use std::fs::{File, OpenOptions, TryLockError};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::mpsc;
use std::time::Instant;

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

atomos_error::error! {
    /// Why a lock was not taken at once.
    #[derive(Debug)]
    pub enum Untaken {
        /// Another holds it, or a lock it does not share: `file` is handed back,
        /// to wait for it or to say so.
        Held(File),
        /// The kernel refused it.
        Failed(#[source] std::io::Error),
    }
}

impl std::fmt::Display for Untaken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Held(..) => formatter.write_str("the lock is held by another"),
            Self::Failed(..) => formatter.write_str("the lock could not be taken"),
        }
    }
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

    /// `file` locked for this holder alone; where another holds it, waited
    /// for until `deadline` by the kernel's own wait in a thread of its own
    /// (the module's words).
    ///
    /// # Errors
    ///
    /// [`Unwaited::Held`] with the file where another holds it still at
    /// `deadline`, [`Unwaited::Unthreaded`] where no thread could be
    /// started to wait in, [`Unwaited::Failed`] where the kernel refused.
    pub fn exclusive_by(file: File, deadline: Instant) -> Result<Self, Unwaited> {
        Self::by(file, deadline, Kind::Exclusive, started)
    }

    /// `file` locked with every other that shares it; where one holds it
    /// alone, waited for until `deadline` as [`Locked::exclusive_by`] waits.
    ///
    /// # Errors
    ///
    /// As [`Locked::exclusive_by`].
    pub fn shared_by(file: File, deadline: Instant) -> Result<Self, Unwaited> {
        Self::by(file, deadline, Kind::Shared, started)
    }

    /// `file` locked as `kind` says by `deadline`, the wait's thread started
    /// by `start`: the standard library's, or what a test hands it. Tried
    /// first without waiting; a thread is started only for a lock held and a
    /// deadline still to come.
    fn by(
        file: File,
        deadline: Instant,
        kind: Kind,
        start: impl FnOnce(Work) -> Result<(), std::io::Error>,
    ) -> Result<Self, Unwaited> {
        let file = match kind.tried(file) {
            Ok(locked) => return Ok(locked),
            Err(Untaken::Failed(error)) => return Err(Unwaited::Failed(error)),
            Err(Untaken::Held(file)) if Instant::now() >= deadline => {
                return Err(Unwaited::Held(file));
            }
            Err(Untaken::Held(file)) => file,
        };
        match Waiter::begun(&file, kind, start)?.until(deadline) {
            Some(answered) => answered.map_err(Unwaited::Failed),
            None => Err(Unwaited::Held(file)),
        }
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

atomos_error::error! {
    /// Why a lock was not taken by its deadline ([`Locked::exclusive_by`],
    /// [`Locked::shared_by`]).
    #[derive(Debug)]
    pub enum Unwaited {
        /// Another held it until the deadline: `file` is handed back, to say
        /// so.
        Held(File),
        /// Another held it, and no thread could be started to wait for it in:
        /// what the system said of the thread.
        Unthreaded(#[source] std::io::Error),
        /// The kernel refused the lock, or the file's description of the wait's
        /// own.
        Failed(#[source] std::io::Error),
    }
}

impl std::fmt::Display for Unwaited {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Held(..) => formatter.write_str("the lock is held by another"),
            Self::Unthreaded(..) => formatter.write_str(
                "the lock is held by another, and no thread could be started to wait for it",
            ),
            Self::Failed(..) => formatter.write_str("the lock could not be taken"),
        }
    }
}

/// How a lock is held.
#[derive(Debug, Clone, Copy)]
enum Kind {
    /// By this holder alone.
    Exclusive,
    /// With every other that shares it.
    Shared,
}

impl Kind {
    /// `file` locked so where nobody keeps it from that now.
    fn tried(self, file: File) -> Result<Locked, Untaken> {
        match self {
            Self::Exclusive => Locked::try_exclusive(file),
            Self::Shared => Locked::try_shared(file),
        }
    }

    /// `file` locked so, waited for as long as it takes.
    fn waited(self, file: File) -> Result<Locked, std::io::Error> {
        match self {
            Self::Exclusive => Locked::exclusive(file),
            Self::Shared => Locked::shared(file),
        }
    }
}

/// The work a wait's thread does, handed to what starts the thread.
type Work = Box<dyn FnOnce() + Send>;

/// A wait for a lock in a thread of its own, its answer to come on a
/// channel (the module's words).
struct Waiter {
    /// The thread's answer: the lock taken, or the kernel's refusal.
    answer: mpsc::Receiver<Result<Locked, std::io::Error>>,
}

impl Waiter {
    /// The wait for `file` locked as `kind` says, begun in a thread `start`
    /// starts, on a description of the file of its own.
    fn begun(
        file: &File,
        kind: Kind,
        start: impl FnOnce(Work) -> Result<(), std::io::Error>,
    ) -> Result<Self, Unwaited> {
        let own = own_description(file).map_err(Unwaited::Failed)?;
        let (answering, answer) = mpsc::sync_channel(1);
        start(Box::new(move || {
            if let Err(mpsc::SendError(unwanted)) = answering.send(blocked(&own, kind)) {
                // The wait given up: let go the moment it is taken, never
                // kept from the next to ask.
                drop(unwanted);
            }
        }))
        .map_err(Unwaited::Unthreaded)?;
        Ok(Self { answer })
    }

    /// The thread's answer, where it comes by `deadline`; none where the
    /// deadline came first -- the wait then given up as this is dropped,
    /// the channel's end with it: its mark.
    fn until(self, deadline: Instant) -> Option<Result<Locked, std::io::Error>> {
        self.answer
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .ok()
    }
}

/// `own` locked as `kind` says, waited for in the kernel as long as it
/// takes -- through a copy of its descriptor, made again where a signal's
/// handler ended the wait (`EINTR`).
fn blocked(own: &File, kind: Kind) -> Result<Locked, std::io::Error> {
    loop {
        let answered = own.try_clone().and_then(|copy| kind.waited(copy));
        if !matches!(&answered, Err(error) if error.kind() == std::io::ErrorKind::Interrupted) {
            return answered;
        }
    }
}

/// The open file of `file` opened again, a description of its own -- the
/// same file, whatever its name names by now -- to read, never waiting on
/// a pipe or a device and never a terminal of the process's.
fn own_description(file: &File) -> Result<File, std::io::Error> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

/// The thread a wait for a lock blocks in, started by the standard
/// library.
fn started(work: Work) -> Result<(), std::io::Error> {
    std::thread::Builder::new()
        .name("lock-waiter".to_owned())
        .spawn(work)
        .map(drop)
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
    use std::sync::mpsc;
    use std::time::Instant;

    use atomos_testkit::timeout::Timeout;

    use super::{Kind, Locked, Untaken, Unwaited, Waiter, Work, opened};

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
        let ended = carrying.wait().expect("cat ends");
        assert!(ended.success(), "{ended}");
        assert!(
            matches!(Locked::try_shared(opened()), Err(Untaken::Held(_))),
            "still the next's"
        );
        drop(next);
        Locked::try_exclusive(opened()).expect("let go again");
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

    /// A lock's file of its own, in a directory of the test's own.
    struct Place {
        path: std::path::PathBuf,
        _directory: tempfile::TempDir,
    }

    impl Place {
        fn new() -> Self {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            Self {
                path: directory.path().join("lock"),
                _directory: directory,
            }
        }

        /// The lock's file, opened again: an open file of its own.
        fn opened(&self) -> File {
            opened(&self.path, true).expect("the lock's file")
        }
    }

    /// The deadline for a wait a test expects to end by its event: the
    /// kit's bound for an answer, so that a wait that ends only at its
    /// deadline fails the test.
    fn answered_by() -> Instant {
        Instant::now() + Timeout::Answer.duration()
    }

    /// A start of a wait's thread that says on `begun` that the thread
    /// began, before it waits: the moment its wait is under way.
    fn telling(begun: mpsc::Sender<()>) -> impl FnOnce(Work) -> Result<(), std::io::Error> {
        move |work: Work| {
            std::thread::Builder::new()
                .spawn(move || {
                    begun.send(()).expect("the test listens");
                    work();
                })
                .map(drop)
        }
    }

    /// Until a wait's thread said it began, within the kit's bound for an
    /// answer.
    fn under_way(begun: &mpsc::Receiver<()>) {
        begun
            .recv_timeout(Timeout::Answer.duration())
            .expect("the wait's thread began");
    }

    /// Boundary values of the deadline, oracle `flock(2)`: a free lock is
    /// taken, and one another holds at a deadline already passed is handed
    /// back at once with its file, no thread started for it, and taken by
    /// that file once let go.
    #[test]
    fn a_lock_held_at_its_deadline_is_handed_back_and_a_free_one_is_taken() {
        let place = Place::new();
        let unstarted = |_: Work| -> Result<(), std::io::Error> { panic!("no thread is started") };
        let held =
            Locked::by(place.opened(), Instant::now(), Kind::Exclusive, unstarted).expect("free");
        let Err(Unwaited::Held(file)) =
            Locked::by(place.opened(), Instant::now(), Kind::Exclusive, unstarted)
        else {
            panic!("held by the first");
        };
        assert_eq!(
            Unwaited::Held(place.opened()).to_string(),
            "the lock is held by another"
        );
        drop(held);
        Locked::exclusive_by(file, Instant::now()).expect("let go");
    }

    /// State transition across processes, oracle `flock(2)`: a holder
    /// killed -- no `LOCK_UN`, its lock let go by the kernel as it ends --
    /// ends the wait of one that waits for it at once, by the kernel's own
    /// wait. The holder is util-linux's flock, which takes the lock and then
    /// starts tee, which makes its mark and waits on its input, the lock's
    /// descriptor closed in it (`--close`), so that flock alone holds it.
    #[test]
    fn a_holder_killed_lets_its_waiter_take_the_lock_at_once() {
        let place = Place::new();
        let mark = place.path.with_file_name("holds");
        let mut holder = atomos_testkit::run::command("/usr/bin/flock")
            .arg("--close")
            .arg(&place.path)
            .arg("/usr/bin/tee")
            .arg(&mark)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("flock starts");
        assert!(
            atomos_testkit::watched::made(&mark, Timeout::Start.duration()),
            "flock took no lock within {:?}",
            Timeout::Start.duration()
        );
        let file = place.opened();
        let (begins, begun) = mpsc::channel();
        std::thread::scope(|scope| {
            let waiter =
                scope.spawn(|| Locked::by(file, answered_by(), Kind::Exclusive, telling(begins)));
            under_way(&begun);
            holder.kill().expect("flock killed");
            let ended = holder.wait().expect("flock reaped");
            assert!(!ended.success(), "{ended}");
            waiter
                .join()
                .expect("the waiter")
                .expect("taken once its holder was killed, before the deadline");
        });
        // tee, left without flock, ends with its input.
        drop(holder.stdin.take());
    }

    /// State transition across three holders, oracle `flock(2)`: two
    /// waiters wait for the holder; one takes the lock as it is let go, the
    /// other waits on until that one lets it go -- never both at once.
    #[test]
    fn two_waiters_take_the_lock_one_after_the_other() {
        let place = Place::new();
        let holder = Locked::try_exclusive(place.opened()).expect("free");
        let (taken, took) = mpsc::channel();
        let (begins, begun) = mpsc::channel();
        std::thread::scope(|scope| {
            for waiter in [0_u8, 1] {
                let (taken, begins, file) = (taken.clone(), begins.clone(), place.opened());
                scope.spawn(move || {
                    let locked = Locked::by(file, answered_by(), Kind::Exclusive, telling(begins))
                        .expect("taken");
                    taken.send((waiter, locked)).expect("the test listens");
                });
            }
            under_way(&begun);
            under_way(&begun);
            drop(holder);
            let (first, locked) = took
                .recv_timeout(Timeout::Answer.duration())
                .expect("one took it as it was let go");
            assert!(took.try_recv().is_err(), "the other holds nothing");
            drop(locked);
            let (second, locked) = took
                .recv_timeout(Timeout::Answer.duration())
                .expect("the other took it as that one let go");
            assert_eq!(second, 1 - first);
            drop(locked);
        });
    }

    /// State transition, oracle `flock(2)`: a wait given up at its deadline
    /// leaves its thread blocked in the kernel; once the holder lets go, that
    /// thread takes the lock, finds nobody to hand it to and lets it go at
    /// once, so the next to ask finds it free. Its breaker: the thread that
    /// keeps what it cannot hand over (`std::mem::forget` in place of the
    /// drop) turns this red.
    #[test]
    fn a_wait_given_up_never_keeps_the_lock_from_the_next() {
        let place = Place::new();
        let holder = Locked::try_exclusive(place.opened()).expect("free");
        let mut thread = None;
        let start = |work: Work| {
            thread = Some(std::thread::Builder::new().spawn(work)?);
            Ok(())
        };
        let waiter = Waiter::begun(&place.opened(), Kind::Exclusive, start).expect("begun");
        assert!(waiter.until(Instant::now()).is_none(), "given up");
        drop(holder);
        thread
            .expect("started")
            .join()
            .expect("the given-up wait's thread ends once it took the lock");
        Locked::try_exclusive(place.opened()).expect("free for the next");
    }

    /// Error guessing: a thread the system refuses to start (`EAGAIN`, its
    /// threads spent) is said as such, never as a lock held; a free lock
    /// needs none.
    #[test]
    fn a_thread_refused_is_no_held_lock_and_a_free_lock_needs_none() {
        let place = Place::new();
        let refused = |_: Work| -> Result<(), std::io::Error> {
            Err(std::io::Error::from_raw_os_error(libc::EAGAIN))
        };
        let held =
            Locked::by(place.opened(), answered_by(), Kind::Exclusive, refused).expect("free");
        let Err(unthreaded) = Locked::by(place.opened(), answered_by(), Kind::Exclusive, refused)
        else {
            panic!("held");
        };
        assert_eq!(
            unthreaded.to_string(),
            "the lock is held by another, and no thread could be started to wait for it"
        );
        let Unwaited::Unthreaded(error) = unthreaded else {
            panic!("{unthreaded:?}");
        };
        assert_eq!(error.raw_os_error(), Some(libc::EAGAIN));
        drop(held);
    }

    /// State transition, oracle `flock(2)`: a shared lock waits for one
    /// held alone and is taken as it is let go, beside another shared one;
    /// and an exclusive lock waits for the shared ones.
    #[test]
    fn a_shared_lock_waits_for_one_held_alone_and_is_held_with_others() {
        let place = Place::new();
        let alone = Locked::try_exclusive(place.opened()).expect("free");
        let (begins, begun) = mpsc::channel();
        let file = place.opened();
        let telling_shared = telling(begins.clone());
        let shared = std::thread::scope(|scope| {
            let waiter =
                scope.spawn(|| Locked::by(file, answered_by(), Kind::Shared, telling_shared));
            under_way(&begun);
            drop(alone);
            waiter.join().expect("the waiter").expect("taken shared")
        });
        let beside = Locked::shared_by(place.opened(), Instant::now()).expect("shared beside");
        let file = place.opened();
        std::thread::scope(|scope| {
            let waiter =
                scope.spawn(|| Locked::by(file, answered_by(), Kind::Exclusive, telling(begins)));
            under_way(&begun);
            drop((shared, beside));
            waiter.join().expect("the waiter").expect("taken alone");
        });
    }

    /// Error guessing, oracle open(2)'s `O_PATH`: a descriptor that only
    /// names its file cannot be locked (`EBADF`); the kernel's refusal is
    /// handed on as it said it, never as a lock held.
    #[test]
    fn a_lock_the_kernel_refuses_is_no_held_lock() {
        use std::os::unix::fs::OpenOptionsExt as _;
        let place = Place::new();
        drop(place.opened());
        let named = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(&place.path)
            .expect("named");
        let refused = Locked::exclusive_by(named, answered_by()).expect_err("no file to lock");
        assert_eq!(refused.to_string(), "the lock could not be taken");
        assert!(
            matches!(&refused, Unwaited::Failed(error) if error.raw_os_error() == Some(libc::EBADF)),
            "{refused:?}"
        );
    }
}
