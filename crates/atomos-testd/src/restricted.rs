// SPDX-License-Identifier: Apache-2.0

//! Files the daemon writes that hold what only root may read -- a key, a
//! provider's terms, a certificate's key -- and the directories that hold
//! them: each made with its mode from the moment it is there, by the system
//! calls themselves, never by a program started to change a mode afterwards
//! (CONTRIBUTING.md §3).

use std::fs::{DirBuilder, Permissions};
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::Path;

use atomos_syscall_process::replacement::{Attributes, Existing, replace};

/// The directory `directory`, made where it is not there yet, only root's
/// to enter or list (mode 0700): made with that mode by the `mkdir` call
/// itself, so that no moment passes in which another account could list
/// it; a directory that was there is given that mode afterwards. A parent
/// made on the way is made as any directory is: it holds more than this
/// one -- the clock's record beside the clock's keys, which the world's
/// time server reads as an account of its own -- and closing it would
/// close those too.
///
/// # Errors
///
/// The directory could not be made, or given its mode: its path and why.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the probe's own directory in /run, root's alone"
)]
pub(crate) fn directory(directory: &Path) -> Result<(), String> {
    let mut alone = DirBuilder::new();
    alone.mode(0o700);
    let made = match alone.create(directory) {
        Err(error) if error.kind() == ErrorKind::NotFound => directory
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| alone.create(directory)),
        made => made,
    };
    match made {
        Err(error) if error.kind() == ErrorKind::AlreadyExists && directory.is_dir() => Ok(()),
        made => made,
    }
    .map_err(unmade(directory))?;
    std::fs::set_permissions(directory, Permissions::from_mode(0o700)).map_err(unmade(directory))
}

/// `contents` written in the file `path`, only root's to read or write
/// (mode 0600) from the moment it is made: written whole into a file of
/// its own beside `path`, made with that mode, and put in place of
/// whatever `path` held only then (`replace`), so that no moment passes in
/// which another account could read it, or in which `path` holds part of
/// it.
///
/// # Errors
///
/// The file could not be made, written or put in place: its path and why.
pub(crate) fn file(path: &Path, contents: &[u8]) -> Result<(), String> {
    replace(
        path,
        Attributes::mode(0o600),
        Existing::Replaced,
        |mut file| file.write_all(contents),
    )
    .map_err(unmade(path))
}

/// Why `path` could not be made as it is to be: its path and the error,
/// said whole.
fn unmade(path: &Path) -> impl FnOnce(std::io::Error) -> String + '_ {
    move |error| format!("{}: {}", path.display(), atomos_error::said(&error))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::{directory, file};

    /// The permission bits of what is at `path`.
    fn mode_of(path: &std::path::Path) -> u32 {
        std::fs::metadata(path).expect("there").permissions().mode() & 0o777
    }

    /// Verifies: REQ-TEST-243. Technique: state-transition. Oracle:
    /// specification.
    ///
    /// What only root may read is root's from the moment it is written: a
    /// file made where nothing was has mode 0600 as soon as it is there,
    /// and a file that was there with a wider mode and longer contents is
    /// replaced by one of mode 0600 holding what was written last, whole
    /// (`file`).
    #[test]
    fn a_restricted_file_is_root_s_alone_and_holds_what_was_written_last() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let path = scratch.path().join("secret");
        file(&path, b"first, and longer\n").expect("written");
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(std::fs::read(&path).expect("read"), b"first, and longer\n");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test widens the file it just made"
        )]
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("widened");
        file(&path, b"second\n").expect("written over");
        assert_eq!(std::fs::read(&path).expect("read"), b"second\n");
        assert_eq!(mode_of(&path), 0o600);
    }

    /// Verifies: REQ-TEST-243. Technique: state-transition. Oracle:
    /// specification.
    ///
    /// The directory that holds what only root may read is root's to enter
    /// or list, whether it was there or not, and from its first moment
    /// (`directory`), which only the `mkdir` call itself gives it, as
    /// nothing narrows a new one afterwards; a parent made on the way is
    /// made as `create_dir_all` makes any directory, the mode of one made
    /// beside it so.
    #[test]
    fn a_restricted_directory_is_root_s_alone_whether_it_was_there_or_not() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let parent = scratch.path().join("made");
        let made = parent.join("deeper");
        directory(&made).expect("made");
        let beside = scratch.path().join("beside");
        std::fs::create_dir_all(&beside).expect("made as any directory is");
        assert_eq!(mode_of(&parent), mode_of(&beside));
        assert_eq!(mode_of(&made), 0o700);
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test widens the directory it just made"
        )]
        std::fs::set_permissions(&made, std::fs::Permissions::from_mode(0o755)).expect("widened");
        directory(&made).expect("made again");
        assert_eq!(mode_of(&made), 0o700);
    }

    /// Verifies: REQ-TEST-243. Technique: partition. Oracle: observation.
    ///
    /// What cannot be made is said with its path and why, the kernel's own
    /// refusal said whole after the path: a file where a directory is to
    /// be, and a directory that is not there for a file.
    #[test]
    fn what_cannot_be_made_restricted_is_said_with_its_path() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let in_the_way = scratch.path().join("a-file");
        std::fs::write(&in_the_way, "").expect("a file where a directory is to be");
        let under = in_the_way.join("keys");
        let refused = std::fs::create_dir_all(&under).expect_err("a file in the way");
        assert_eq!(
            directory(&under),
            Err(format!(
                "{}: {}",
                under.display(),
                atomos_error::said(&refused)
            ))
        );
        let nowhere = scratch.path().join("missing").join("secret");
        let refused = std::fs::File::create(&nowhere).expect_err("no directory to write in");
        assert_eq!(
            file(&nowhere, b"secret"),
            Err(format!(
                "{}: {}",
                nowhere.display(),
                atomos_error::said(&refused)
            ))
        );
    }
}
