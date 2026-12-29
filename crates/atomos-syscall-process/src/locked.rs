// SPDX-License-Identifier: Apache-2.0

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

use std::fs::{File, OpenOptions, TryLockError};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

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

    use super::{Locked, Untaken, opened};

    /// A link at the path is refused by the open, whether it points at a
    /// file or at nothing, and nothing is made where it points; a file that
    /// is not there is made only when asked, and opened as it is after.
    #[test]
    fn a_file_is_opened_to_be_locked_and_never_through_a_link() {
        let directory =
            crate::temporary::TemporaryDirectory::for_test(option_env!("CARGO_TARGET_TMPDIR"))
                .expect("a directory of the test's own");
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
        let directory =
            crate::temporary::TemporaryDirectory::for_test(option_env!("CARGO_TARGET_TMPDIR"))
                .expect("a directory of the test's own");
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
        let directory =
            crate::temporary::TemporaryDirectory::for_test(option_env!("CARGO_TARGET_TMPDIR"))
                .expect("a directory of the test's own");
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
            crate::temporary::unnamed_file().expect("a file"),
            Err(TryLockError::Error(std::io::Error::from_raw_os_error(9))),
        )
        .expect_err("refused");
        assert!(
            matches!(&refused, Untaken::Failed(error) if error.raw_os_error() == Some(9)),
            "{refused:?}"
        );
        assert_eq!(refused.to_string(), "the lock could not be taken");
        assert_eq!(std::io::Error::from(refused).raw_os_error(), Some(9));
        let held = std::io::Error::from(Untaken::Held(
            crate::temporary::unnamed_file().expect("a file"),
        ));
        assert_eq!(held.kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(
            Untaken::Held(crate::temporary::unnamed_file().expect("a file")).to_string(),
            "the lock is held by another"
        );
    }
}
