// SPDX-License-Identifier: Apache-2.0

//! An executable file a test puts in place -- a stand-in on a `PATH`, a
//! script a program is told to run -- written by a process of its own, so
//! that starting it never fails as busy (ETXTBSY).
//!
//! The hazard (rust-lang/rust#114554): a file written through a descriptor
//! of the test process is open for writing for as long as that descriptor
//! is. A test on another thread that starts a program in that time forks,
//! and its child carries a copy of every descriptor until it executes its
//! program -- `O_CLOEXEC`, which the standard library sets on every file it
//! opens, closes them only then. The kernel refuses to execute a file that
//! any process holds open for writing, so a program started from the file
//! in that window fails with "Text file busy". The failure is the harness's,
//! not the code's: a claim's script that could not start its stand-in reads
//! as a claim that does not hold.
//!
//! Of the ways out, one closes the window and the others narrow it or do
//! not reach it:
//!
//! - **Written by a child process** (this module). The test process never
//!   opens the file, so no fork of it can carry a descriptor of it; the
//!   writer is a process of its own that holds the file alone, and it has
//!   ended -- the file closed -- before this returns. Race-free by
//!   construction, whatever the other threads do: the guarantee is the
//!   argument, not a test. A test can show the hazard only where it
//!   happens, and a test that found the busy file, or failed to, by timing
//!   would be the very kind of verdict this module exists to remove -- so
//!   the hazard is shown held still, deterministically, and a run against
//!   live forks is a measurement, run by hand. Held still means by a
//!   process that opened the file itself: one handed a descriptor of the
//!   test process shares it with every fork made while the test held it,
//!   and that test of this module failed so, busy past its holder's end, in
//!   five gate runs (measurement 0242). A test of this module forces that
//!   order, by a process holding the file as a fork not yet executed holds
//!   it.
//! - `O_CLOEXEC` and a lock against concurrent forks: the descriptor is
//!   already `O_CLOEXEC`, and the window is the one between a fork and its
//!   exec, which that flag does not close. A lock helps only where every
//!   fork in the process takes it, and `std::process::Command`, which every
//!   test and every library under test forks through, takes none.
//! - Written under a temporary name, closed and renamed: a rename gives the
//!   file a new name, not a new inode, and the kernel's count of writers is
//!   the inode's. A child that inherited the descriptor before the rename
//!   still holds the same file open for writing after it -- the test of this
//!   module shows it busy under its new name.
//!
//! The writer is `install(1)` from GNU coreutils, at the path Debian
//! installs it, reading the contents from its standard input: one process,
//! no shell to quote for, any bytes -- a script or a program -- and the mode
//! given in the same step. It unlinks an existing file first, so a file
//! written over is a new inode, and a program still running from the old one
//! neither blocks the write nor sees it. It is given `-T`, so that the path
//! is the file itself: a directory there is refused, where `install` would
//! otherwise write into it under the name `stdin` and succeed.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use atomos_syscall_process::locked::Locked;
use atomos_syscall_process::replacement::{Existing, Name, moved};

/// The writer: GNU coreutils' `install`, where Debian installs it, so that
/// no `PATH` decides which program writes.
const WRITER: &str = "/usr/bin/install";

/// Write `contents` to `path` as an executable file of mode `mode`, through
/// a process of its own, and return once that process has closed it --
/// waited for within [`Timeout::Answer`](crate::timeout::Timeout::Answer)
/// on the calling thread, no other made, so that a process that makes a
/// namespace of its own next may call it.
///
/// A file already at `path` is replaced by a new one.
///
/// # Panics
///
/// If `mode` gives no one the right to execute the file, if the writer
/// cannot be started, or if it could not write the file -- its message
/// says why.
pub fn write(path: impl AsRef<Path>, contents: impl AsRef<[u8]>, mode: u32) {
    let path = path.as_ref();
    assert!(
        mode & 0o111 != 0,
        "{} is to be executable, and mode {mode:o} lets no one execute it",
        path.display()
    );
    let mut writer = crate::run::command(WRITER)
        .arg("-T")
        .arg("-m")
        .arg(format!("{mode:o}"))
        .arg("/dev/stdin")
        .arg(path)
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("/usr/bin/install starts");
    // Every byte handed over, and the pipe closed so that the writer reads
    // its end; a writer that ended early -- a directory not there -- closes
    // the pipe first, and what it said is the reason, not the pipe.
    let handed = writer
        .take_input()
        .expect("the writer's standard input, piped")
        .write_all(contents.as_ref());
    // Waited for on this thread alone, and what it said read once it ended
    // -- a line or two, which its pipe holds: a write makes no thread, and a
    // process that makes a namespace of its own next, which `unshare(2)`
    // refuses to one of more than one thread, may write first.
    let status = crate::run::reaped(&mut writer, crate::timeout::Timeout::Answer)
        .expect("the writer is waited for");
    let mut said = String::new();
    let _ = writer
        .take_errors()
        .expect("the writer's standard error, piped")
        .read_to_string(&mut said);
    assert!(
        status.success() && handed.is_ok(),
        "{} was not written ({status}, handed over: {handed:?}): {}",
        path.display(),
        said.trim()
    );
}

/// What a process that uses the copy in a directory of [`alone`]'s holds
/// shared, for as long as it lives -- the copy made, or being made, first
/// -- and what a process that takes the directory away holds alone, which
/// it can only while nobody uses the copy.
const USING: &str = "using.lock";

/// What the process that makes the copy holds alone while it does: another
/// that finds the copy not there waits for it, and then finds it made.
/// Never held longer, so that nobody waits on a process that uses the copy.
const MAKING: &str = "making.lock";

/// A program copied alone into a directory of its own, and the lock that
/// keeps it there for as long as this is held.
#[derive(Debug)]
pub struct Alone {
    program: PathBuf,
    /// Held shared: no process takes the directory away while it is.
    _using: Locked,
}

impl Alone {
    /// The copy, which nothing writes over or takes away while this lives.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
    }
}

/// The program at `source`, copied alone into a directory of its own under
/// `under` -- where a program that looks beside itself for another finds
/// none -- and held there for as long as the returned [`Alone`] lives.
///
/// Every process of a run of the tests asks for it at once, each a test of
/// its own, and every program a test starts from the copy may start it
/// again by its path while the test runs. So the copy is never written
/// over: the directory is named by the program's content, the first 64
/// bits of its SHA-256, and the copy is made there once, by the first
/// process to hold the directory's lock alone, under a temporary name and
/// then renamed, written by a process of its own ([`write()`]); every other
/// waits for that lock and finds it made. Each process that uses it holds
/// another lock of the directory shared for as long as it lives, which no
/// process that makes or uses the copy waits for, and the copy is held to
/// the program byte for byte. A directory of
/// another content whose lock nobody holds -- the copy of an earlier build
/// that no test uses any more -- is taken away; one a process holds stays.
/// A copy renamed over one a test still starts from is what this replaces:
/// the program the test's process started reads as `(deleted)`, and a
/// process it starts again by that path finds nothing (the stage 3 run of
/// 02559723, 21 tests at once).
///
/// # Panics
///
/// If `source` cannot be read, the directory cannot be made or locked, or
/// what lies under the program's name there is not the program.
#[must_use]
pub fn alone(source: &Path, under: &Path) -> Alone {
    let bytes = std::fs::read(source).expect("the program to copy");
    let digest = atomos_cryptography::digest::sha256(&bytes);
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    let content = format!("{:016x}", u64::from_be_bytes(first));
    let directory = under.join(&content);
    let program = directory.join(source.file_name().expect("a program's file name"));
    std::fs::create_dir_all(under).expect("the directory of the copies");
    // Again where the directory was taken away between its lock opened and
    // held: the lock held is then of no file there.
    let using = std::iter::repeat_with(|| made(&directory, &program, (&content, &bytes)))
        .flatten()
        .next()
        .expect("held at last");
    assert!(
        std::fs::read(&program).expect("the copy") == bytes,
        "{} is not {}, whose content names its directory",
        program.display(),
        source.display()
    );
    taken_away_beside(under, &content);
    Alone {
        program,
        _using: using,
    }
}

/// The copy of `bytes` at `program` in `directory`, named by its
/// `content`, and the directory's lock of its users held shared: made
/// first where it is not there, by the one process that holds the lock of
/// its making -- unless another made it while this one waited for that.
/// None where the directory was taken away meanwhile.
fn made(directory: &Path, program: &Path, (content, bytes): (&str, &[u8])) -> Option<Locked> {
    // Made, or found there: a directory another process takes away a
    // moment later is the lock's to find, below. Not `create_dir_all`,
    // which takes mkdir's EEXIST for a failure where its own look at the
    // name after it finds the directory taken away by then.
    match std::fs::create_dir(directory) {
        Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
            panic!("the copy's directory: {}", atomos_error::said(&error))
        }
        _ => {}
    }
    let using = held(&directory.join(USING), Held::Shared, WAITED)?;
    if std::fs::symlink_metadata(program).is_err() {
        let making = held(&directory.join(MAKING), Held::Alone, WAITED)?;
        if std::fs::symlink_metadata(program).is_err() {
            // Named by the process too: an `install` a killed maker left
            // running writes a name nobody renames into place. Moved, not
            // replaced: another process wrote it (§5d rule 36), and nothing is
            // under the program's name to replace.
            let partial = directory.join(format!("{content}.{}.partial", std::process::id()));
            write(&partial, bytes, 0o755);
            moved(
                Name::path(&partial),
                Name::path(&program),
                Existing::Refused,
            )
            .expect("the copy, put in place");
        }
        drop(making);
    }
    Some(using)
}

/// How a directory's lock is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    /// By this process alone.
    Alone,
    /// With every other that holds it so.
    Shared,
}

/// How long a lock of a copy's directory is waited for: it is held alone
/// only while the copy is written or its directory taken away, a program
/// started and a directory removed (§5d rule 35).
const WAITED: std::time::Duration = crate::timeout::Timeout::Start.duration();

/// The lock at `path`, held as `how` asks once it can be, within `waited`:
/// none where its directory was taken away meanwhile, the lock then no file
/// there.
///
/// The lock is waited for by `flock(2)` itself, the kernel waking the
/// waiter as the holder lets go -- never looked at again after a pause
/// (§5d rule 44) -- on a thread of its own, so that the wait has its
/// bound: a waiter still blocked at the bound is left to its `flock`, and
/// lets go at once whatever it takes later, since nobody receives it.
///
/// # Panics
///
/// If it is not held within `waited`, or cannot be.
fn held(path: &Path, how: Held, waited: std::time::Duration) -> Option<Locked> {
    let lock = match std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
    {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        opened => opened.expect("the lock of a copy's directory"),
    };
    let (tell, heard) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tell.send(match how {
            Held::Alone => Locked::exclusive(lock),
            Held::Shared => Locked::shared(lock),
        });
    });
    let lock = crate::waited::received_by(&heard, waited)
        .unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the lock is held by another",
            ))
        })
        .unwrap_or_else(|error| {
            panic!(
                "{} not held {how:?} within {waited:?}: {}",
                path.display(),
                atomos_error::said(&error)
            )
        });
    is_at(lock.file(), path).then_some(lock)
}

/// Whether the open `lock` is still the file at `path`: one a process
/// that took its directory away unlinked is not, nor is one put in its
/// place since.
fn is_at(lock: &std::fs::File, path: &Path) -> bool {
    let open = lock.metadata().expect("an open lock's own file");
    std::fs::metadata(path)
        .is_ok_and(|there| (there.dev(), there.ino()) == (open.dev(), open.ino()))
}

/// Every directory under `under` but `kept` whose lock nobody holds, taken
/// away: a copy no process uses. One without a lock, or whose lock is held,
/// stays, and so does what is no directory.
fn taken_away_beside(under: &Path, kept: &str) {
    for entry in std::fs::read_dir(under).into_iter().flatten().flatten() {
        let path = entry.path();
        if entry.file_name() == kept || !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        if let Ok(lock) = std::fs::File::open(path.join(USING)) {
            taken_away(&path, lock, under);
        }
    }
}

/// The copy's directory at `path`, taken away under `under` where `lock`
/// -- its lock of users, opened -- is held alone at once and is still the
/// lock there: one a process beside this unlinked is held by nobody, and
/// the directory a process made since in its place stays.
///
/// Held alone, the directory is first renamed out of every process's way,
/// to a name no content has, and only then removed: a process that opened
/// the lock before waits, and then finds it no file there; one that asks
/// after finds no directory, and makes one of its own -- never a lock of
/// its own in the directory being removed, which no lock would keep.
fn taken_away(path: &Path, lock: std::fs::File, under: &Path) {
    /// How many directories this process took away, for a name of each.
    static TAKEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    if let Ok(lock) = Locked::try_exclusive(lock)
        && is_at(lock.file(), &path.join(USING))
    {
        // Ordering: Relaxed -- a sequence that only makes the removed names unique;
        // nothing else is published through it.
        let removed = under.join(format!(
            ".{}.{}.removed",
            std::process::id(),
            TAKEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        // Moved, then removed: a path that could not be moved leaves
        // nothing at the other name to remove.
        let _ = moved(Name::path(&path), Name::path(&removed), Existing::Refused);
        let _ = std::fs::remove_dir_all(&removed);
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::{ErrorKind, Read as _, Write as _};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::path::Path;
    use std::process::{ChildStdin, ExitStatus, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use atomos_syscall_process::replacement::{Existing, Name, moved};
    use atomos_syscall_process::supervision::Started;

    use super::{alone, write};
    use crate::timeout::Timeout;

    const SCRIPT: &[u8] = b"#!/bin/sh\nexit 0\n";

    fn directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-executable-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// The pattern this module replaces: the file written and made
    /// executable through descriptors of the test process.
    #[expect(
        clippy::disallowed_methods,
        reason = "the hazard of §5d rule 36 shown held still: the file made executable by the \
                test process, as no other test may"
    )]
    fn written_in_process(path: &Path) {
        std::fs::write(path, SCRIPT).expect("written");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("executable");
    }

    /// Whether the program at `path` could be started: it ran and ended
    /// well, or the error it could not be started with.
    fn started(path: &Path) -> Result<(), std::io::Error> {
        let status = crate::run::command(path).status()?;
        assert!(
            status.success(),
            "{} ran and failed: {status}",
            path.display()
        );
        Ok(())
    }

    /// Raises its flag when dropped: when the test it guards returns, and
    /// when it panics.
    struct Raised<'flag>(&'flag AtomicBool);

    impl Drop for Raised<'_> {
        fn drop(&mut self) {
            // Ordering: Relaxed -- the stop flag publishes no data; the scope's join
            // synchronises with the threads.
            self.0.store(true, Ordering::Relaxed);
        }
    }

    /// Threads that start programs while `test` runs, as the other tests of
    /// a test binary do, without pause. They stop however `test` ends: the
    /// scope waits for every thread before it passes a panic on, so a test
    /// that panicked and left them running would hang rather than fail.
    fn while_others_fork<T>(test: impl FnOnce() -> T) -> T {
        let stop = AtomicBool::new(false);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    // Ordering: Relaxed -- a stop flag that is only polled; on seeing it
                    // the thread ends and reads nothing the test wrote before setting it.
                    while !stop.load(Ordering::Relaxed) {
                        crate::run::command("/bin/true")
                            .status()
                            .expect("true runs");
                    }
                });
            }
            let _stopped = Raised(&stop);
            test()
        })
    }

    #[test]
    #[should_panic(expected = "the guarded test failed")]
    fn a_test_that_panics_among_forks_fails_rather_than_hangs() {
        // Were the threads left running, this would never end: the test
        // binary's timeout, not this message, would be the verdict.
        while_others_fork(|| panic!("the guarded test failed"));
    }

    /// That the program at `path` could not be started because a process
    /// holds it open for writing.
    fn refused_as_busy(path: &Path) {
        let refused = started(path).expect_err("busy while a process holds it open for writing");
        assert_eq!(
            refused.kind(),
            ErrorKind::ExecutableFileBusy,
            "{}: {}",
            path.display(),
            atomos_error::said(&refused)
        );
    }

    /// A process that holds a file open for writing, which it opened
    /// itself: `tee`, appending to the file what it is typed. The test
    /// process never opens the file, so no fork another test thread makes
    /// carries a descriptor of it, and once this has ended nothing holds it.
    struct Holder(Driven);

    impl Holder {
        /// Started on the file at `path`, and returned once it holds it:
        /// `tee` opens its files before it reads its input, so a line it
        /// says again was read with the file open -- or with the file not
        /// opened, which its descriptors tell.
        fn of(path: &Path) -> Self {
            let mut tee = Self(Driven::of(
                crate::run::command("/usr/bin/tee")
                    .arg("-a")
                    .arg(path)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .expect("tee runs"),
            ));
            echoed(&mut tee.0, Timeout::Answer.duration()).expect("tee says the line again");
            let file = std::fs::metadata(path).expect("the file");
            let descriptors = std::fs::read_dir(format!(
                "/proc/{}/fd",
                tee.0.started.id().expect("tee runs")
            ))
            .expect("tee's descriptors");
            assert!(
                descriptors
                    .flatten()
                    .any(|entry| is_of(&entry.path(), &file)),
                "tee holds {} open",
                path.display()
            );
            tee
        }

        /// Its input closed: it ends, and the file is closed with it.
        fn ended(mut self) {
            let ended = closed(&mut self.0, Timeout::Answer.duration()).expect("tee ends");
            assert!(ended.success(), "tee: {ended}");
        }
    }

    impl Drop for Holder {
        fn drop(&mut self) {
            let _ = closed(&mut self.0, Timeout::Answer.duration());
        }
    }

    /// A fork another test thread makes at this moment, held still before
    /// it executes its program. A fork's copy of a descriptor keeps the
    /// file open for writing until the fork executes; so does this, for
    /// each descriptor this process holds of the file at `path` for writing
    /// now, by opening it again through `/proc/self/fd` -- the same file,
    /// which the kernel refuses to execute while any descriptor of it may
    /// write -- and handing it to a waiting process, until this is dropped,
    /// as the fork's copies close at its execution.
    struct Fork(Vec<Driven>);

    impl Fork {
        fn now(path: &Path) -> Self {
            let file = std::fs::metadata(path).expect("the file");
            let descriptors =
                std::fs::read_dir("/proc/self/fd").expect("this process's descriptors");
            Self(
                descriptors
                    .map(|entry| entry.expect("a descriptor").path())
                    .filter(|descriptor| is_of(descriptor, &file) && writes(descriptor))
                    .map(|descriptor| {
                        Driven::of(
                            crate::run::command("/bin/cat")
                                .stdin(Stdio::piped())
                                .stdout(
                                    std::fs::OpenOptions::new()
                                        .append(true)
                                        .open(&descriptor)
                                        .expect("opened again"),
                                )
                                .spawn()
                                .expect("cat runs"),
                        )
                    })
                    .collect(),
            )
        }

        /// How many descriptors of the file it holds.
        fn holds(&self) -> usize {
            self.0.len()
        }
    }

    impl Drop for Fork {
        fn drop(&mut self) {
            for copy in &mut self.0 {
                let _ = closed(copy, Timeout::Answer.duration());
            }
        }
    }

    /// A program a test drives, its standard input and output, where they
    /// are pipes, taken from it to be written and read while it runs.
    struct Driven {
        /// The program.
        started: Started,
        /// Its standard input, until it is closed.
        input: Option<ChildStdin>,
        /// Its standard output.
        output: Option<File>,
    }

    impl Driven {
        /// `started`, its pipes taken.
        fn of(mut started: Started) -> Self {
            let input = started.take_input();
            let output = started.take_output();
            Self {
                started,
                input,
                output,
            }
        }
    }

    /// A line typed to `child`, which says what it is typed again, and its
    /// first byte read back within `bound` of the clock: the child is killed
    /// past it, which ends the read, and the error says so.
    fn echoed(child: &mut Driven, bound: Duration) -> std::io::Result<()> {
        child
            .input
            .as_mut()
            .ok_or_else(|| std::io::Error::other("no input piped"))?
            .write_all(b"\n")?;
        let process = child
            .started
            .pidfd()
            .ok_or_else(|| std::io::Error::other("no process"))?;
        let output = child
            .output
            .as_mut()
            .ok_or_else(|| std::io::Error::other("no output piped"))?;
        let mut said = [0_u8; 1];
        crate::run::watched_for(process, bound, || output.read_exact(&mut said))?.map_err(|error| {
            std::io::Error::other(format!(
                "nothing said back within {bound:?}: {}",
                atomos_error::said(&error)
            ))
        })
    }

    /// `child`'s input closed, and its end waited for within `bound` of its
    /// own time -- killed past it, which the error says -- and taken: its
    /// status. One whose end was taken already is not waited for again.
    fn closed(child: &mut Driven, bound: Duration) -> std::io::Result<ExitStatus> {
        drop(child.input.take());
        // The kit's one reaping, with a bound of any length: a status taken
        // already is given again at once, and one past its bound is killed,
        // reaped, and said with how its time went.
        crate::run::reaped_by(&mut child.started, Timeout::Answer, bound).map_err(|error| {
            if error.kind() == ErrorKind::TimedOut {
                std::io::Error::new(
                    ErrorKind::TimedOut,
                    format!(
                        "not ended within {bound:?}, and killed: {}",
                        atomos_error::said(&error)
                    ),
                )
            } else {
                error
            }
        })
    }

    /// Whether the open `descriptor`, a link of a process's `fd`
    /// directory, is of `file`.
    fn is_of(descriptor: &Path, file: &std::fs::Metadata) -> bool {
        std::fs::metadata(descriptor)
            .is_ok_and(|open| (open.dev(), open.ino()) == (file.dev(), file.ino()))
    }

    /// The bits of a descriptor's flags that say how it was opened, to read,
    /// to write or both (`O_ACCMODE`); none of them set is read-only.
    const ACCESS_MODE: u32 = 0o3;

    /// Whether the open `descriptor`, a link of `/proc/self/fd`, may write:
    /// opened write-only or read-write, as `/proc/self/fdinfo` says its
    /// flags, in octal.
    fn writes(descriptor: &Path) -> bool {
        let number = descriptor.file_name().expect("a descriptor's number");
        std::fs::read_to_string(Path::new("/proc/self/fdinfo").join(number)).is_ok_and(|info| {
            info.lines()
                .filter_map(|line| line.strip_prefix("flags:"))
                .any(|flags| {
                    u32::from_str_radix(flags.trim(), 8)
                        .is_ok_and(|opened| opened & ACCESS_MODE != 0)
                })
        })
    }

    #[test]
    fn a_file_another_process_holds_open_for_writing_cannot_be_started_under_any_name() {
        // The hazard held still, and nothing beside it: a process that holds
        // the file open for writing, opened by that process itself. This one
        // never opens it -- the kit writes it, `tee` holds it -- so no fork
        // another test thread makes carries anything of it, and once `tee`
        // has ended the file starts, however the others fork: by
        // construction, which the test below shows the other way round.
        let temporary = directory();
        let path = temporary.path().join("program");
        write(&path, SCRIPT, 0o755);
        let holder = Holder::of(&path);
        refused_as_busy(&path);
        // A rename moves the name, not the file: still busy.
        let renamed = temporary.path().join("renamed");
        moved(Name::path(&path), Name::path(&renamed), Existing::Refused).expect("renamed");
        refused_as_busy(&renamed);
        holder.ended();
        started(&renamed).expect("startable once nobody holds it");
    }

    /// A program that reads nothing and says nothing until it is killed.
    fn silent() -> Driven {
        Driven::of(
            crate::run::command("/bin/sleep")
                .arg("3600")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("sleep runs"),
        )
    }

    #[test]
    fn a_holder_that_says_nothing_back_is_killed_at_its_bound_and_said_so() {
        let mut quiet = silent();
        let refused = echoed(&mut quiet, Duration::ZERO).expect_err("nothing said back");
        let said = atomos_error::said(&refused);
        assert!(said.starts_with("nothing said back within 0ns: "), "{said}");
        // Killed, which ended it: its end is there to take at once.
        assert!(
            !crate::run::reaped(&mut quiet.started, Timeout::Answer)
                .expect("taken")
                .success()
        );
    }

    #[test]
    fn a_holder_that_does_not_end_once_its_input_is_closed_is_killed_and_said_so() {
        let mut lasting = silent();
        let overran = closed(&mut lasting, Duration::ZERO).expect_err("not ended");
        let said = atomos_error::said(&overran);
        assert_eq!(overran.kind(), ErrorKind::TimedOut, "{said}");
        assert!(
            said.starts_with("not ended within 0ns, and killed: "),
            "{said}"
        );
        // Taken already: asked again, its status, not a wait.
        assert!(
            !closed(&mut lasting, Duration::ZERO)
                .expect("taken")
                .success()
        );
    }

    #[test]
    fn a_fork_made_while_this_process_holds_the_file_open_keeps_it_busy_past_its_holder_s_end() {
        // Why a holder opens the file itself (§5d rule 36; measurement
        // 0242): a holder handed a descriptor of this process shares the
        // file with every fork another test thread made while this process
        // held that descriptor. One such fork, held still before it
        // executes, keeps the file busy after the holder has ended.
        let temporary = directory();
        let path = temporary.path().join("program");
        write(&path, SCRIPT, 0o755);
        let opened = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("opened");
        let fork = Fork::now(&path);
        assert_eq!(fork.holds(), 1, "the one descriptor this process holds");
        let mut holder = Driven::of(
            crate::run::command("/bin/cat")
                .stdin(Stdio::piped())
                .stdout(opened)
                .spawn()
                .expect("cat runs"),
        );
        let ended = closed(&mut holder, Timeout::Answer.duration()).expect("cat ends");
        assert!(ended.success(), "cat: {ended}");
        refused_as_busy(&path);
        drop(fork);
    }

    #[test]
    #[ignore = "a measurement: run it with --ignored when whether the busy file still happens on a host is in question"]
    fn a_file_written_in_process_while_others_fork_is_found_busy() {
        // Each round writes the file afresh and starts it at once, as the
        // tests did. Whether one of them finds it busy within the strictest
        // timeout is a matter of timing -- the CPUs, the load, an
        // instrumented build -- so this measures the hazard on the host it
        // runs on; no stage asserts it.
        let temporary = directory();
        let busy = while_others_fork(|| {
            let deadline = Instant::now() + Timeout::Answer.duration();
            let mut round = 0_u32;
            while Instant::now() < deadline {
                let path = temporary.path().join(format!("program-{round}"));
                written_in_process(&path);
                match started(&path) {
                    Err(error) if error.kind() == ErrorKind::ExecutableFileBusy => {
                        return Some(round);
                    }
                    other => other.expect("started, or busy"),
                }
                round += 1;
            }
            None
        });
        assert!(
            busy.is_some(),
            "never busy within {:?}: the hazard is not reproduced on this host",
            Timeout::Answer.duration()
        );
    }

    #[test]
    fn a_file_written_by_the_helper_starts_while_others_fork() {
        // The helper at work beside forking threads, as the tests use it.
        // That it is never found busy is not shown by these rounds -- the
        // in-process pattern passes as many, as often -- but follows from
        // the construction: this process never holds the file open.
        let temporary = directory();
        while_others_fork(|| {
            for round in 0..200 {
                let path = temporary.path().join(format!("program-{round}"));
                write(&path, SCRIPT, 0o755);
                started(&path).unwrap_or_else(|error| {
                    panic!("round {round}: {}", atomos_error::said(&error))
                });
            }
        });
    }

    #[test]
    fn the_file_has_the_contents_and_the_mode_and_replaces_what_was_there() {
        let temporary = directory();
        let path = temporary.path().join("program");
        std::fs::write(&path, b"what was there").expect("written");
        let before = std::fs::metadata(&path).expect("there");
        let program: Vec<u8> = (0..=255).collect();
        write(&path, &program, 0o4750);
        let after = std::fs::metadata(&path).expect("there");
        assert_eq!(std::fs::read(&path).expect("read"), program, "any bytes");
        assert_eq!(after.permissions().mode() & 0o7777, 0o4750);
        assert_ne!(
            std::os::unix::fs::MetadataExt::ino(&after),
            std::os::unix::fs::MetadataExt::ino(&before),
            "a new file, not the old one written over"
        );
    }

    /// The variable that has this test binary, started again for the test
    /// below alone, write programs into the directory it names and count
    /// its threads around each write.
    const COUNTED: &str = "ATOMOS_TESTKIT_EXECUTABLE_COUNTED";

    /// The threads of this process, as the kernel lists them now.
    fn threads() -> usize {
        std::fs::read_dir("/proc/self/task")
            .expect("this process's threads")
            .count()
    }

    /// Verifies: REQ-CI-645. Technique: state-transition. Oracle:
    /// observation, the kernel's list of this process's threads.
    ///
    /// A process that writes a program and then makes a namespace of its
    /// own -- the engine's sandbox, whose outermost part writes another
    /// program over its own file and then unshares -- is refused the
    /// namespace while it has a second thread (`unshare(2)`, `EINVAL`), and
    /// a thread that has ended may still be counted. So the write waits for
    /// its writer on this thread alone: the process has the threads after a
    /// write that it had before, round after round. A process of the test's
    /// own, started for this test alone, counts them; the test binary's
    /// other tests would make threads of their own meanwhile.
    #[test]
    fn a_write_leaves_the_process_with_the_threads_it_had() {
        if let Some(into) = std::env::var_os(COUNTED) {
            let before = threads();
            for round in 0..20 {
                write(
                    Path::new(&into).join(format!("program-{round}")),
                    SCRIPT,
                    0o755,
                );
                assert_eq!(threads(), before, "round {round}");
            }
            return;
        }
        let temporary = directory();
        let mut counting = crate::run::test_started(
            "executable::tests::a_write_leaves_the_process_with_the_threads_it_had",
            COUNTED,
            temporary.path(),
        )
        .expect("this test, started again");
        let ended = crate::run::reaped(&mut counting, Timeout::Start).expect("it ended");
        assert!(
            ended.success(),
            "a thread of a write outlived it, or a write failed: {ended} (set {COUNTED} to a \
           directory and run the test alone to see which round)"
        );
    }

    #[test]
    #[should_panic(expected = "mode 644 lets no one execute it")]
    fn a_mode_without_an_execute_bit_is_refused() {
        let temporary = directory();
        write(temporary.path().join("data"), SCRIPT, 0o644);
    }

    #[test]
    #[should_panic(expected = "install: cannot overwrite directory")]
    fn a_directory_at_the_path_is_refused_not_written_into() {
        let temporary = directory();
        let path = temporary.path().join("program");
        std::fs::create_dir(&path).expect("a directory");
        write(&path, SCRIPT, 0o755);
    }

    #[test]
    #[should_panic(expected = "install: cannot create regular file")]
    fn a_file_that_cannot_be_written_says_what_the_writer_said() {
        let temporary = directory();
        write(temporary.path().join("absent/program"), SCRIPT, 0o755);
    }

    /// A program in `directory`, named `name`, that prints `said`.
    fn program(directory: &Path, name: &str, said: &str) -> std::path::PathBuf {
        let path = directory.join(name);
        write(&path, format!("#!/bin/sh\necho {said}\n"), 0o755);
        path
    }

    /// What the program at `path` printed, started now.
    fn printed(path: &Path) -> String {
        let ran = crate::run::command(path).output().expect("started");
        assert!(ran.status.success(), "{}: {}", path.display(), ran.status);
        String::from_utf8_lossy(&ran.stdout).trim().to_owned()
    }

    #[test]
    fn a_copy_alone_is_made_once_and_started_while_others_ask_for_it_at_once() {
        // The stage 3 run of 02559723, as threads: every test asks for the
        // copy at the same moment and starts it again and again while the
        // others ask -- and a copy of another build, asked for meanwhile,
        // takes nothing away that one of them holds. Each holds the same
        // file, never written over, and every start of it runs.
        let temporary = directory();
        let sources = directory();
        let source = program(sources.path(), "atomos", "this build");
        let other = directory();
        let earlier = program(other.path(), "atomos", "another build");
        let under = temporary.path().join("alone");
        let held: Vec<super::Alone> = std::thread::scope(|scope| {
            let asking: Vec<_> = (0_u32..16)
                .map(|round| {
                    let (source, earlier, under) = (&source, &earlier, &under);
                    scope.spawn(move || {
                        if round.is_multiple_of(4) {
                            drop(alone(earlier, under));
                        }
                        let copy = alone(source, under);
                        for _ in 0..8 {
                            assert_eq!(printed(copy.program()), "this build");
                        }
                        copy
                    })
                })
                .collect();
            asking
                .into_iter()
                .map(|thread| thread.join().expect("asked"))
                .collect()
        });
        let first = std::fs::metadata(held[0].program()).expect("there");
        for copy in &held {
            assert_eq!(copy.program(), held[0].program());
            let there = std::fs::metadata(copy.program()).expect("there");
            assert_eq!(
                std::os::unix::fs::MetadataExt::ino(&there),
                std::os::unix::fs::MetadataExt::ino(&first),
                "one file, never written over"
            );
        }
        assert_eq!(held[0].program().file_name(), source.file_name());
        let beside: Vec<_> = std::fs::read_dir(held[0].program().parent().expect("its directory"))
            .expect("listed")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        assert_eq!(
            beside.len(),
            3,
            "the program and its locks alone: {beside:?}"
        );
        // Asked for again while held, it is the same, and not made again.
        let again = alone(&source, &under);
        assert_eq!(again.program(), held[0].program());
        assert_eq!(
            std::os::unix::fs::MetadataExt::ino(
                &std::fs::metadata(again.program()).expect("there")
            ),
            std::os::unix::fs::MetadataExt::ino(&first)
        );
        // A copy of another build asked for while it is held takes nothing
        // away; once nobody holds it, one does -- and never what is no
        // copy's directory, nor a directory without a lock.
        let kept = held[0]
            .program()
            .parent()
            .expect("its directory")
            .to_owned();
        drop(alone(&earlier, &under));
        assert!(kept.exists(), "a copy a process holds stays");
        std::fs::write(under.join("stray"), b"no directory").expect("written");
        std::fs::create_dir(under.join("unlocked")).expect("made");
        drop(held);
        drop(again);
        // A program another thread starts meanwhile is a fork that carries
        // the lock until it starts its program, as every descriptor of this
        // process: the copy is taken away by the first ask after that.
        let deadline = Instant::now() + Timeout::Answer.duration();
        loop {
            let theirs = alone(&earlier, &under);
            assert_eq!(printed(theirs.program()), "another build");
            if !kept.exists() || Instant::now() >= deadline {
                break;
            }
        }
        assert!(!kept.exists(), "a copy nobody holds is taken away");
        assert!(under.join("stray").exists() && under.join("unlocked").exists());
    }

    #[test]
    #[should_panic(expected = "the copy's directory: ")]
    fn a_copy_s_directory_that_cannot_be_made_is_said_with_its_cause() {
        let temporary = directory();
        let sources = directory();
        let source = program(sources.path(), "atomos", "this build");
        let under = temporary.path().join("alone");
        std::fs::create_dir(&under).expect("made");
        crate::mode::set(&under, 0o555).expect("made read-only");
        drop(alone(&source, &under));
    }

    #[test]
    fn two_builds_asked_for_in_turn_take_each_other_away_and_each_is_made_again() {
        // Each ask for one build takes the other's copy away once nobody
        // holds it, while another thread asks for that other build: its
        // directory is there when the asking thread makes it and gone a
        // moment later. `create_dir_all` failed there with `AlreadyExists`
        // (mkdir's EEXIST, then its own `is_dir` of a directory taken away
        // meanwhile; executable.rs:197 in flakes2's report, 2026-12-21).
        // Run under `strace -f`, whose stop at every system call widens that
        // moment, it failed 20 runs of 20 so, and passes 20 of 20 since
        // (measurement 0170).
        let temporary = directory();
        let sources = directory();
        let this = program(sources.path(), "atomos", "this build");
        let other = directory();
        let earlier = program(other.path(), "atomos", "another build");
        let under = temporary.path().join("alone");
        std::thread::scope(|scope| {
            for thread in 0_u32..4 {
                let (this, earlier, under) = (&this, &earlier, &under);
                scope.spawn(move || {
                    let (first, second, said) = if thread.is_multiple_of(2) {
                        (this, earlier, ["this build", "another build"])
                    } else {
                        (earlier, this, ["another build", "this build"])
                    };
                    for _ in 0..200 {
                        for (source, said) in [(first, said[0]), (second, said[1])] {
                            let copy = alone(source, under);
                            assert_eq!(
                                std::fs::read(copy.program()).expect("the copy"),
                                std::fs::read(source).expect("the program"),
                                "{said}"
                            );
                        }
                    }
                });
            }
        });
    }

    /// The variable that names the directory a process a test starts asks
    /// for a copy alone in: set, the test below is that process.
    const ASKER: &str = "ATOMOS_TESTKIT_ALONE_ASKER";

    /// The variable that tells such a process which of them it is.
    const ROUND: &str = "ATOMOS_TESTKIT_ALONE_ROUND";

    /// How many processes ask at once: the effect stage's 21 tests at once,
    /// and some.
    const PROCESSES: usize = 24;

    /// Once told to go -- its standard input ended, a pipe whose writing
    /// end the test closes for every process at once: the copy of
    /// `stage/source/atomos` asked for -- a copy of another build first, by
    /// one process in four -- and started again and again until every other
    /// process has asked for it too, the file it holds still the one under
    /// the copy's name each time; then its path, its file and how often it
    /// was started, written to a file of the process's own in `stage`.
    fn asked_in(stage: Option<std::path::PathBuf>) {
        let Some(stage) = stage else {
            return;
        };
        let round: usize = std::env::var(ROUND)
            .expect("which process")
            .parse()
            .expect("a number");
        let until = Instant::now() + Timeout::Start.duration();
        // Told to go by the pipe's end (`pipe(7)`: readable at its end, as
        // the last writer closes it), waited for in `poll(2)` -- no inotify
        // instance for each of the processes, which share a small limit.
        let input = std::io::stdin();
        let told = crate::polled::within(until, |left| {
            atomos_syscall::event::poll(
                &mut [atomos_syscall::event::PollFd::new(
                    &input,
                    atomos_syscall::event::PollFlags::IN,
                )],
                Some(left),
            )
        })
        .expect("the word to go waited for");
        assert_eq!(told, 1, "never told to go within {:?}", Timeout::Start);
        let under = stage.join("under");
        if round.is_multiple_of(4) {
            drop(alone(&stage.join("earlier/atomos"), &under));
        }
        let copy = alone(&stage.join("source/atomos"), &under);
        // The file as a process started from it holds it: one whose name
        // went to another reads as `(deleted)` in /proc/<pid>/exe, and a
        // start of it again by that name finds nothing.
        let started = std::fs::File::open(copy.program()).expect("the copy");
        let file = std::os::unix::fs::MetadataExt::ino(&started.metadata().expect("its file"));
        std::fs::write(stage.join(format!("asked.{round}")), b"").expect("written");
        let mut starts = 0_usize;
        loop {
            let held = started.metadata().expect("its file");
            assert!(
                std::os::unix::fs::MetadataExt::nlink(&held) == 1
                    && std::os::unix::fs::MetadataExt::ino(
                        &std::fs::metadata(copy.program()).expect("there")
                    ) == file,
                "the copy this process started from is no longer {}",
                copy.program().display()
            );
            assert_eq!(printed(copy.program()), "this build");
            starts += 1;
            let asked = std::fs::read_dir(&stage)
                .expect("listed")
                .filter(|entry| {
                    entry.as_ref().is_ok_and(|entry| {
                        entry.file_name().to_string_lossy().starts_with("asked.")
                    })
                })
                .count();
            if asked == PROCESSES && starts >= 4 {
                break;
            }
            assert!(Instant::now() < until, "{asked} of {PROCESSES} asked");
        }
        let there = std::fs::metadata(copy.program()).expect("there");
        std::fs::write(
            stage.join(format!("started.{round}")),
            format!(
                "{} {} {starts}",
                copy.program().display(),
                std::os::unix::fs::MetadataExt::ino(&there)
            ),
        )
        .expect("written");
    }

    #[test]
    fn the_asker_of_a_copy_alone_a_test_starts_runs_only_where_it_is_asked_to() {
        asked_in(std::env::var_os(ASKER).map(std::path::PathBuf::from));
    }

    #[test]
    fn processes_that_ask_for_a_copy_alone_at_once_all_start_the_one_copy() {
        // The effect stage's own shape: every test a process of its own,
        // all asking for the copy at the same moment, each starting it by
        // its path while the others ask -- where a copy renamed over the one
        // a process started made it `(deleted)`, and a start of it again
        // found nothing (the full run of 56891677: 53 such failures).
        let stage = directory();
        for (build, said) in [("source", "this build"), ("earlier", "another build")] {
            std::fs::create_dir(stage.path().join(build)).expect("made");
            program(&stage.path().join(build), "atomos", said);
        }
        // The word to go: one pipe, its reading end every asker's standard
        // input, its writing end this test's alone (closed on `exec`).
        let (waiting, go) = std::io::pipe().expect("a pipe");
        let askers: Vec<Started> = (0..PROCESSES)
            .map(|round| {
                crate::run::command(std::env::current_exe().expect("this test"))
                    .args([
                        "--exact",
                        "executable::tests::the_asker_of_a_copy_alone_a_test_starts_runs_only_where_it_is_asked_to",
                        "--test-threads=1",
                    ])
                    .env(ASKER, stage.path())
                    .env(ROUND, round.to_string())
                    .stdin(waiting.try_clone().expect("the pipe's reading end"))
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .expect("an asker")
            })
            .collect();
        drop(waiting);
        // Closed: every asker's input ends at once.
        drop(go);
        for asker in askers {
            let ended = crate::run::finished(asker, Timeout::Answer).expect("ended");
            assert!(
                ended.status.success(),
                "{}\n{}{}",
                ended.status,
                String::from_utf8_lossy(&ended.stdout),
                String::from_utf8_lossy(&ended.stderr)
            );
        }
        let started: Vec<String> = (0..PROCESSES)
            .map(|round| {
                std::fs::read_to_string(stage.path().join(format!("started.{round}")))
                    .expect("what the asker started")
            })
            .collect();
        let one: Vec<&str> = started[0].split(' ').collect();
        assert_eq!(one.len(), 3, "{}", started[0]);
        assert!(one[0].ends_with("/atomos"), "{}", one[0]);
        for each in &started {
            let theirs: Vec<&str> = each.split(' ').collect();
            assert_eq!(
                theirs[..2],
                one[..2],
                "one path and one file, never written over"
            );
            assert!(theirs[2].parse::<usize>().expect("a count") >= 4, "{each}");
        }
    }

    #[test]
    fn a_directory_taken_away_holds_no_lock() {
        let temporary = directory();
        let gone = temporary.path().join("taken away").join(super::USING);
        for how in [super::Held::Alone, super::Held::Shared] {
            assert!(super::held(&gone, how, super::WAITED).is_none(), "{how:?}");
        }
        let there = temporary.path().join(super::USING);
        assert!(super::held(&there, super::Held::Alone, super::WAITED).is_some());
    }

    #[test]
    fn a_lock_held_alone_elsewhere_is_waited_for_and_then_held() {
        let temporary = directory();
        let path = temporary.path().join(super::USING);
        let elsewhere = super::held(&path, super::Held::Alone, super::WAITED).expect("held");
        let waited = std::thread::scope(|scope| {
            let waiting = scope.spawn(|| super::held(&path, super::Held::Shared, super::WAITED));
            #[expect(
                clippy::disallowed_methods,
                reason = "a window whose end the case expects: the waiter must not finish while the lock is held, which load only lengthens"
            )]
            std::thread::sleep(std::time::Duration::from_millis(200));
            assert!(!waiting.is_finished(), "it waits while the lock is held");
            drop(elsewhere);
            waiting.join().expect("waited")
        });
        assert!(waited.is_some(), "held once released");
    }

    #[test]
    #[should_panic(expected = "not held Shared within 0ns: ")]
    fn a_lock_not_held_within_its_time_is_refused() {
        let temporary = directory();
        let path = temporary.path().join(super::USING);
        let _elsewhere = super::held(&path, super::Held::Alone, super::WAITED).expect("held");
        drop(super::held(
            &path,
            super::Held::Shared,
            std::time::Duration::ZERO,
        ));
    }

    #[test]
    fn a_directory_is_taken_away_only_by_the_lock_that_is_still_its_own() {
        let temporary = directory();
        let under = temporary.path();
        let copy = under.join("content");
        std::fs::create_dir(&copy).expect("made");
        std::fs::write(copy.join("atomos"), b"a copy").expect("written");
        // The lock a sweep opened before another sweep took the directory
        // away, and a process made it again: the lock is no file there, and
        // the new directory stays, whoever holds its own lock.
        let orphaned = std::fs::File::create(copy.join(super::USING)).expect("a lock");
        std::fs::remove_file(copy.join(super::USING)).expect("unlinked");
        std::fs::File::create(copy.join(super::USING)).expect("the new lock");
        super::taken_away(&copy, orphaned, under);
        assert!(copy.join("atomos").exists(), "a directory made since stays");
        // Its own lock, held alone at once: the directory is gone, and
        // nothing of it is left under another name.
        let own = std::fs::File::open(copy.join(super::USING)).expect("its lock");
        super::taken_away(&copy, own, under);
        assert!(!copy.exists(), "taken away");
        assert_eq!(
            std::fs::read_dir(under).expect("listed").count(),
            0,
            "nothing left beside"
        );
        // A lock somebody holds keeps its directory.
        std::fs::create_dir(&copy).expect("made again");
        let user = super::held(&copy.join(super::USING), super::Held::Shared, super::WAITED)
            .expect("held");
        let sweeping = std::fs::File::open(copy.join(super::USING)).expect("its lock");
        super::taken_away(&copy, sweeping, under);
        assert!(copy.exists(), "a directory in use stays");
        drop(user);
    }

    #[test]
    #[should_panic(expected = "whose content names its directory")]
    fn a_copy_that_is_not_the_program_is_refused() {
        let temporary = directory();
        let sources = directory();
        let source = program(sources.path(), "atomos", "this build");
        let under = temporary.path().join("alone");
        let copy = alone(&source, &under);
        let at = copy.program().to_owned();
        drop(copy);
        std::fs::remove_file(&at).expect("removed");
        write(&at, b"#!/bin/sh\necho somebody else's\n", 0o755);
        drop(alone(&source, &under));
    }

    #[test]
    #[should_panic(expected = "No such file or directory")]
    fn a_program_that_is_not_there_is_refused() {
        let temporary = directory();
        drop(alone(&temporary.path().join("absent"), temporary.path()));
    }
}
