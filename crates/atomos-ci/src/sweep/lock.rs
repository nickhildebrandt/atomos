// SPDX-License-Identifier: Apache-2.0

//! The locks the sweep keeps away from builds and runs by: cargo's own on a
//! profile directory (`<profile>/.cargo-lock`), which cargo holds while it
//! builds, and the run lock (`target/.atomos-run-lock`), which every run of
//! the CI holds shared from its start to its end and a sweep takes alone.
//!
//! Each is `flock(2)`'s, taken without waiting through
//! `atomos_syscall_process::locked::Locked` and let go by name the moment
//! its holder is dropped, never by the close of its descriptor, as every
//! lock on a file is (CONTRIBUTING §5d rule 42).

use std::fs::File;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use atomos_syscall_process::locked::{self, Locked};

use super::units::status;

/// How a lock is held: by one holder alone, or by every holder that shares
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// One holder alone: a sweep.
    Exclusive,
    /// Every holder that shares it: the runs.
    Shared,
}

/// `file` locked as `kind` says, where nobody holds it so now: `None` where
/// another does.
///
/// # Errors
///
/// What the kernel said where it refused the lock: no holder to wait for.
pub fn tried(file: File, kind: Kind) -> Result<Option<Locked>, std::io::Error> {
    let taken = match kind {
        Kind::Exclusive => Locked::try_exclusive(file),
        Kind::Shared => Locked::try_shared(file),
    };
    // Another's hold is `EWOULDBLOCK`, as `flock(2)` says it.
    match taken.map_err(std::io::Error::from) {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
        other => other.map(Some),
    }
}

/// The file at `path` opened to be locked, where it is a regular file and
/// no link; made where `make` and nothing is there, and opened as it is
/// where another made it first -- two runs that start together on a fresh
/// `target/` both hold it. The open itself refuses a link at `path`
/// ([`locked::opened`], `O_NOFOLLOW`), so none is followed and nothing is
/// made where one points; what was opened is held to be a regular file, and
/// what the path still names once it is open: a file put in its place
/// meanwhile is refused.
///
/// # Errors
///
/// Where it is something else, or cannot be opened.
pub fn opened(path: &Path, make: bool) -> Result<File, std::io::Error> {
    let file = locked::opened(path, make)?;
    let open = file.metadata()?;
    status(path)
        .filter(|named| {
            open.file_type().is_file() && (named.dev(), named.ino()) == (open.dev(), open.ino())
        })
        .map(|_| file)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} is no regular file", path.display()),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::{Kind, opened, tried};

    /// Verifies: REQ-CI-36. Technique: state-transition. Oracle: specification.
    /// A lock held alone refuses every other holder; held
    /// shared, it admits besides and refuses one alone; dropped, it is free
    /// at once, though another descriptor of the same open file lives on.
    #[test]
    fn a_lock_admits_as_its_kind_says_and_is_free_once_dropped() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = directory.path().join("lock");
        let first = opened(&path, true).expect("made");
        let carried = first.try_clone().expect("a copy of its descriptor");
        let taken = |kind| tried(opened(&path, false).expect("opened"), kind).expect("asked");
        let alone = tried(first, Kind::Exclusive)
            .expect("asked")
            .expect("taken");
        assert!(taken(Kind::Shared).is_none());
        drop(alone);
        let shared = taken(Kind::Shared).expect("taken");
        let beside = taken(Kind::Shared);
        assert!(beside.is_some());
        assert!(taken(Kind::Exclusive).is_none());
        drop((shared, beside));
        assert!(taken(Kind::Exclusive).is_some());
        drop(carried);
    }

    /// Verifies: REQ-CI-36. Technique: partition. Oracle: specification.
    /// Only a regular file is locked: a link, a directory and a device are
    /// refused, the link by the open itself, which makes nothing where it
    /// points; a file that is not there is made only when asked, and opened
    /// where another made it first.
    #[test]
    fn only_a_regular_file_is_opened_to_be_locked() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(directory.path().join("lock"), &link).expect("linked");
        assert_eq!(
            opened(&link, true).map(drop).map_err(|error| error.kind()),
            Err(std::io::ErrorKind::InvalidInput)
        );
        assert!(opened(directory.path(), false).is_err());
        // Opened, and no regular file: refused once it is open.
        assert_eq!(
            opened(std::path::Path::new("/dev/null"), false)
                .map(drop)
                .map_err(|error| error.kind()),
            Err(std::io::ErrorKind::InvalidInput)
        );
        let missing = directory.path().join("missing");
        assert_eq!(
            opened(&missing, false)
                .map(drop)
                .map_err(|error| error.kind()),
            Err(std::io::ErrorKind::NotFound)
        );
        assert!(opened(&missing, true).is_ok());
        // Made by another first: opened as it is, by as many as ask.
        assert!(opened(&missing, true).is_ok());
        assert!(
            !directory.path().join("lock").exists(),
            "the link's target is not made"
        );
    }
}
