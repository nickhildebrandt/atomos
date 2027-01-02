// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! A directory a user keeps to themself: made the user's alone, [`ALONE`],
//! where it is not there yet; where it is, read and never written
//! ([`alone`]).
//!
//! **Why nothing is written where it is.** A directory that is there is
//! the user's alone or it is not, and reading says which: its kind, its
//! owner and its mode, read through the directory itself opened without
//! following a link (`O_PATH | O_NOFOLLOW`, then `fstat(2)`). Setting its
//! mode again at every start whether it differs or not -- `chmod(2)` -- is
//! a write the file system may refuse: a full ZFS pool refuses it with
//! `ENOSPC`, a quota with `EDQUOT`, a read-only mount with `EROFS`; a
//! program that made such a write a condition of its start would not start
//! on a full home, though it needs nothing written to start. And where it
//! does differ, writing it back would repair, silently, what somebody did
//! to it ("detect and warn, never self-repair"): the mode found is said
//! instead, and the caller refuses with it.
//!
//! **What is judged.** The object at the name, not one a link leads to: a
//! link is no directory of the user's, whoever laid it. Its owner, the
//! user the caller names: a process cannot give a directory to itself
//! (chown(2) takes `CAP_CHOWN`). Its permission bits, `0700` exactly: the
//! owner reads, writes and enters it, and nobody else anything -- with
//! POSIX ACLs on the file system, the group's bits are the ACL's mask, so
//! no named entry grants anything either. The set-group-ID bit a directory
//! takes from the one above it (mkdir(2)) grants nobody anything and is not
//! read.

use std::path::Path;

use atomos_syscall_process::Errno;

use super::handed::object;
use super::{CWD, FileType, Mode, mkdirat};
use crate::process::Uid;

/// The permission bits of a directory a user keeps to themself: the
/// owner's alone, all of them.
pub const ALONE: u32 = 0o700;

/// How a directory came to be the user's alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Laid {
    /// It was not there, and was made: [`ALONE`], under the process's
    /// umask.
    Made,
    /// It was there already, and was read: nothing was written.
    Found,
}

atomos_error::error! {
    /// Why a directory is not one a user keeps to themself.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum NotAlone {
        /// It was not there, and it, or a directory above it, could not be
        /// made.
        #[error("it could not be made")]
        Unmade(#[source] Errno),
        /// It could not be opened without following a link, or its status
        /// read.
        #[error("it could not be opened without following a link, or its status read")]
        Unopened(#[source] Errno),
        /// It is no directory: a link, among others.
        #[error("it is a {found:?}, not a directory: what is in its place is to be moved away")]
        Kind {
            /// What it is.
            found: FileType,
        },
        /// It is somebody else's, which the user cannot change.
        #[error("it is uid {owner}'s, not uid {wanted}'s: an administrator gives it back")]
        Owner {
            /// Whose it is.
            owner: u32,
            /// Whose it was to be.
            wanted: u32,
        },
        /// Its mode lets somebody else in, or keeps its owner out: left as it
        /// is, never set again by the program that found it.
        #[error(
            "its mode is {found:04o}, not {ALONE:04o} (its owner's alone), and is left as it is: its \
             owner sets it back with `chmod 700`"
        )]
        Mode {
            /// Its permission bits.
            found: u32,
        },
    }
}

/// The directory `directory` made `user`'s alone, [`ALONE`] under the
/// process's umask, where it is not there -- the directories above it
/// made so too where they are not -- or, where it is, read: the
/// object at its name, not followed through a link, a directory, `user`'s,
/// and its mode [`ALONE`]. Nothing is written where it is there: whatever
/// differs is said, never set.
///
/// # Errors
///
/// [`NotAlone`]: what could not be made, opened or read -- the kernel's
/// word -- or what differs.
pub fn alone(directory: &Path, user: Uid) -> Result<Laid, NotAlone> {
    let laid = made(directory).map_err(NotAlone::Unmade)?;
    let status = object(directory).map_err(NotAlone::Unopened)?;
    let found = FileType::from_raw_mode(status.st_mode);
    if found != FileType::Directory {
        return Err(NotAlone::Kind { found });
    }
    if status.st_uid != user.as_raw() {
        return Err(NotAlone::Owner {
            owner: status.st_uid,
            wanted: user.as_raw(),
        });
    }
    let mode = status.st_mode & 0o777;
    if mode != ALONE {
        return Err(NotAlone::Mode { found: mode });
    }
    Ok(laid)
}

/// `directory` made, [`ALONE`], where nothing is at its name, and the
/// directories above it first where they are not there: [`Laid::Found`]
/// where something is.
fn made(directory: &Path) -> Result<Laid, Errno> {
    match once(directory) {
        Err(Errno::NOENT) => {
            // The directory above it is not there: made first, and this
            // one asked once more -- found, where another made it
            // meanwhile; still none above it, where what is above it is a
            // link that leads nowhere, which is said, never followed again.
            let above = directory
                .parent()
                .filter(|above| !above.as_os_str().is_empty())
                .ok_or(Errno::NOENT)?;
            made(above)?;
            once(directory)
        }
        laid => laid,
    }
}

/// `directory` made, [`ALONE`], where nothing is at its name, or
/// [`Laid::Found`] where something is, which the kernel says before it asks
/// the file system to write anything (`EEXIST` from the name's lookup).
fn once(directory: &Path) -> Result<Laid, Errno> {
    match mkdirat(CWD, directory, Mode::from_raw_mode(ALONE)) {
        Ok(()) => Ok(Laid::Made),
        Err(Errno::EXIST) => Ok(Laid::Found),
        Err(errno) => Err(errno),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use atomos_syscall_process::Errno;

    use super::{ALONE, FileType, Laid, NotAlone, alone};
    use crate::process::{Uid, geteuid};

    /// The permission bits of `place`.
    fn mode(place: &std::path::Path) -> u32 {
        std::fs::metadata(place)
            .expect("there")
            .permissions()
            .mode()
            & 0o777
    }

    /// Verifies: REQ-SECRETS-83, REQ-SECRETS-84, REQ-SECRETS-85. Technique:
    /// partition. Oracle: specification.
    ///
    /// The classes: not there, nor the directories above it; there and
    /// right; there with another mode, with the set-group-ID bit, of another
    /// user, as a link to a right one, as a file; below a file; below a link
    /// that leads nowhere; a name the kernel cannot make. Made `0700`, the
    /// ones above too; found as it is; each other refused with what
    /// differs, the mode left as it was found.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn a_directory_is_made_the_user_s_alone_or_found_so_and_never_set_again() {
        let directory = tempfile::tempdir().expect("a test's directory");
        let own = geteuid();
        let deeper = directory.path().join("made/deeper");
        assert_eq!(alone(&deeper, own), Ok(Laid::Made));
        assert_eq!(mode(&deeper), ALONE);
        assert_eq!(mode(&directory.path().join("made")), ALONE);
        assert_eq!(alone(&deeper, own), Ok(Laid::Found));

        let opened = directory.path().join("opened");
        std::fs::create_dir(&opened).expect("made");
        std::fs::set_permissions(&opened, std::fs::Permissions::from_mode(0o755))
            .expect("opened to others");
        assert_eq!(alone(&opened, own), Err(NotAlone::Mode { found: 0o755 }));
        assert_eq!(mode(&opened), 0o755, "set again");
        std::fs::set_permissions(&opened, std::fs::Permissions::from_mode(0o500))
            .expect("closed to its owner's writes");
        assert_eq!(alone(&opened, own), Err(NotAlone::Mode { found: 0o500 }));
        // The set-group-ID bit grants nobody anything.
        std::fs::set_permissions(&opened, std::fs::Permissions::from_mode(0o2700))
            .expect("its group's for what is made in it");
        let bits = std::fs::metadata(&opened)
            .expect("there")
            .permissions()
            .mode();
        assert_eq!(bits & 0o7777, 0o2700, "the set-group-ID bit not set");
        assert_eq!(alone(&opened, own), Ok(Laid::Found));

        let other = Uid::from_raw(own.as_raw().wrapping_add(1));
        assert_eq!(
            alone(&deeper, other),
            Err(NotAlone::Owner {
                owner: own.as_raw(),
                wanted: other.as_raw()
            })
        );
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&deeper, &link).expect("a link");
        assert_eq!(
            alone(&link, own),
            Err(NotAlone::Kind {
                found: FileType::Symlink
            })
        );
        let file = directory.path().join("file");
        std::fs::write(&file, b"").expect("a file");
        assert_eq!(
            alone(&file, own),
            Err(NotAlone::Kind {
                found: FileType::RegularFile
            })
        );
        assert_eq!(
            alone(&file.join("below"), own),
            Err(NotAlone::Unmade(Errno::NOTDIR))
        );
        // A link above it that leads nowhere is asked once, and said.
        let nowhere = directory.path().join("nowhere");
        std::os::unix::fs::symlink(directory.path().join("absent"), &nowhere).expect("a link");
        assert_eq!(
            alone(&nowhere.join("below"), own),
            Err(NotAlone::Unmade(Errno::NOENT))
        );
        assert_eq!(
            alone(&directory.path().join("x".repeat(256)), own),
            Err(NotAlone::Unmade(Errno::NAMETOOLONG))
        );
    }

    /// Verifies: REQ-SECRETS-84. Technique: partition. Oracle: specification.
    ///
    /// Each refusal of what differs says what was found, what was wanted
    /// and what gives it back (CONTRIBUTING §6).
    #[test]
    fn what_differs_is_said_with_what_gives_it_back() {
        assert_eq!(
            NotAlone::Mode { found: 0o755 }.to_string(),
            "its mode is 0755, not 0700 (its owner's alone), and is left as it is: its owner sets \
             it back with `chmod 700`"
        );
        assert_eq!(
            NotAlone::Owner {
                owner: 0,
                wanted: 1000
            }
            .to_string(),
            "it is uid 0's, not uid 1000's: an administrator gives it back"
        );
        assert_eq!(
            NotAlone::Kind {
                found: FileType::Symlink
            }
            .to_string(),
            "it is a Symlink, not a directory: what is in its place is to be moved away"
        );
    }
}
