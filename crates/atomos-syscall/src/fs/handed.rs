// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A place a program's unit was handed -- bound into its mount namespace by
//! systemd before the program ran -- judged by the object mounted there,
//! not by the path it was bound from.
//!
//! systemd binds a unit's places as root and follows every link on the
//! path it binds from (systemd 257's `namespace.c`). Where that path runs
//! through directories of a person's -- her settings below her home, her
//! bus in her runtime directory --, she may lay a link on it at any time,
//! between any check of the path and the bind: the path proves nothing.
//! But once the unit's namespace is made its mounts no longer change, and
//! what the place holds then is what every later open of it reaches. So a
//! program judges the place before it reads it or connects to it: opened
//! without following a link, the object itself must be of the kind it
//! wants and its user's ([`handed`]). A link of hers to somebody else's
//! directory or socket fails that, whenever she laid it.
//!
//! What stays: the foreign object is still mounted in the unit's namespace,
//! which she cannot enter, and nothing of the program reads it; and a
//! directory or socket that is hers but lies below one she cannot enter
//! passes -- it is hers.

use std::path::Path;

use atomos_syscall_process::Errno;

use super::{FileType, Mode, OFlags, Stat, fstat, open};
use crate::process::Uid;

atomos_error::error! {
    /// Why a place handed to a unit is not one to use.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unfit {
        /// It could not be opened without following a link, or its status
        /// read.
        #[error("it could not be opened without following a link, or its status read")]
        Unopened(#[source] Errno),
        /// It is not of the kind wanted: a link, among others.
        #[error("it is a {found:?}, not a {wanted:?}")]
        Kind {
            /// What it is.
            found: FileType,
            /// What was wanted.
            wanted: FileType,
        },
        /// It is somebody else's.
        #[error("it is uid {owner}'s, not uid {wanted}'s")]
        Owner {
            /// Whose it is.
            owner: u32,
            /// Whose it was to be.
            wanted: u32,
        },
    }
}

/// Whether the place at `place` -- in the unit's namespace, as systemd
/// handed it -- is a `kind`, the object itself, not a link to one, and
/// `user`'s: the process's own, as its caller names it. A place with
/// nothing there -- no name there, or a name below what is no directory --
/// is no one's: nothing was bound (systemd's `-` leaves a place out where
/// it is not there), and the caller fares as without it.
///
/// # Errors
///
/// [`Unfit`]: where it could not be opened or its status read, or is
/// another kind or somebody else's.
pub fn handed(place: &Path, kind: FileType, user: Uid) -> Result<(), Unfit> {
    let status = match object(place) {
        Err(Errno::NOENT | Errno::NOTDIR) => return Ok(()),
        status => status.map_err(Unfit::Unopened)?,
    };
    let found = FileType::from_raw_mode(status.st_mode);
    if found != kind {
        return Err(Unfit::Kind {
            found,
            wanted: kind,
        });
    }
    if status.st_uid != user.as_raw() {
        return Err(Unfit::Owner {
            owner: status.st_uid,
            wanted: user.as_raw(),
        });
    }
    Ok(())
}

/// The status of the object at `place` itself, never one a link at its
/// name leads to: opened `O_PATH | O_NOFOLLOW` -- whatever its mode lets
/// the process do with it -- and read by `fstat(2)`. The one way a place is
/// judged by what is there: a handed place ([`handed`]) and a directory a
/// user keeps to themself ([`super::alone`]).
///
/// # Errors
///
/// What the kernel answered opening it or reading its status.
pub(super) fn object(place: &Path) -> Result<Stat, Errno> {
    let opened = open(place, OFlags::PATH | OFlags::NOFOLLOW, Mode::empty())?;
    fstat(&opened)
}

#[cfg(test)]
mod tests {
    use super::{FileType, Unfit, handed};
    use crate::process::{Uid, geteuid};

    /// Requirement: a handed place is used only where the object itself is
    /// of the kind wanted and its user's. Technique: equivalence classes --
    /// a directory and a socket of the process's own, a link to its own
    /// directory, another kind, another user, nothing there, a name the
    /// kernel cannot open. Oracle: the two pass, and so does nothing there,
    /// which nothing was bound at; the link is judged as the link, never
    /// what it names; a name not opened is refused with the kernel's
    /// error.
    #[test]
    fn a_place_is_used_only_as_the_object_of_its_kind_and_its_user_s() {
        let directory = atomos_testkit::shallow::directory("syscall-handed")
            .expect("a directory of the test's own");
        let own = geteuid();
        let place = directory.path().join("dconf");
        std::fs::create_dir(&place).expect("a directory");
        assert_eq!(handed(&place, FileType::Directory, own), Ok(()));
        let socket = directory.path().join("bus");
        let _listening =
            std::os::unix::net::UnixListener::bind(&socket).expect("a socket of its own");
        assert_eq!(handed(&socket, FileType::Socket, own), Ok(()));
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&place, &link).expect("a link");
        assert_eq!(
            handed(&link, FileType::Directory, own),
            Err(Unfit::Kind {
                found: FileType::Symlink,
                wanted: FileType::Directory
            })
        );
        assert_eq!(
            handed(&place, FileType::Socket, own),
            Err(Unfit::Kind {
                found: FileType::Directory,
                wanted: FileType::Socket
            })
        );
        let other = Uid::from_raw(own.as_raw().wrapping_add(1));
        assert_eq!(
            handed(&place, FileType::Directory, other),
            Err(Unfit::Owner {
                owner: own.as_raw(),
                wanted: other.as_raw()
            })
        );
        let absent = directory.path().join("absent");
        assert_eq!(handed(&absent, FileType::Directory, own), Ok(()));
        let file = directory.path().join("file");
        std::fs::write(&file, b"").expect("a file");
        assert_eq!(
            handed(&file.join("below"), FileType::Directory, own),
            Ok(())
        );
        let unnameable = directory.path().join("x".repeat(256));
        assert_eq!(
            handed(&unnameable, FileType::Directory, own),
            Err(Unfit::Unopened(atomos_syscall_process::Errno::NAMETOOLONG))
        );
    }
}
