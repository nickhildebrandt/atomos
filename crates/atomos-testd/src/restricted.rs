// SPDX-License-Identifier: Apache-2.0

//! Files the daemon writes that hold what only root may read -- a key, a
//! passphrase, a provider's secret, a certificate's key -- and the
//! directories that hold them: each made with its mode from the moment it
//! is there, by the system calls themselves, never by a program started to
//! change a mode afterwards (CONTRIBUTING §3).

use std::fs::{DirBuilder, OpenOptions, Permissions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

/// The directory `directory`, made where it is not there yet, only root's
/// to enter or list (mode 0700): made with that mode by the `mkdir` call
/// itself, as is each parent made on the way, so that no moment passes in
/// which another account could list it; a directory that was there is
/// given that mode afterwards.
///
/// # Errors
///
/// The directory could not be made, or given its mode: its path and why.
pub(crate) fn directory(directory: &Path) -> Result<(), String> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .map_err(unmade(directory))?;
    std::fs::set_permissions(directory, Permissions::from_mode(0o700)).map_err(unmade(directory))
}

/// `contents` written in the file `path`, only root's to read or write
/// (mode 0600) from the moment it is made: a file that was there is given
/// that mode as well before anything is written to it.
///
/// # Errors
///
/// The file could not be opened, given its mode or written: its path and
/// why.
pub(crate) fn file(path: &Path, contents: &[u8]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(unmade(path))?;
    file.set_permissions(Permissions::from_mode(0o600))
        .map_err(unmade(path))?;
    file.write_all(contents).map_err(unmade(path))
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

    /// Technique: state-transition -- a file made anew, then one made
    /// before with a wider mode and longer contents written over. Oracle:
    /// specification -- mode 0600 and the contents whole, read back
    /// through the kernel's own `stat`.
    ///
    /// What only root may read is root's from the moment it is written,
    /// and a file that was there loses its wider mode first.
    #[test]
    fn a_restricted_file_is_root_s_alone_and_holds_what_was_written_last() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let path = scratch.path().join("secret");
        file(&path, b"first, and longer\n").expect("written");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("widened");
        file(&path, b"second\n").expect("written over");
        assert_eq!(std::fs::read(&path).expect("read"), b"second\n");
        let mode = std::fs::metadata(&path)
            .expect("there")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// Technique: state-transition -- a directory made anew with a parent
    /// made on the way, then one made before with a wider mode. Oracle:
    /// specification -- mode 0700, on the parent made on the way as well:
    /// only the `mkdir` call itself gives a parent that mode, as nothing
    /// sets it afterwards, so the parent shows the directory was private
    /// from its first moment.
    ///
    /// The directory that holds what only root may read is root's to enter
    /// or list, whether it was there or not, and from its first moment.
    #[test]
    fn a_restricted_directory_is_root_s_alone_whether_it_was_there_or_not() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let parent = scratch.path().join("made");
        let made = parent.join("deeper");
        directory(&made).expect("made");
        let permissions_of = |path: &std::path::Path| {
            std::fs::metadata(path).expect("there").permissions().mode() & 0o777
        };
        assert_eq!(permissions_of(&parent), 0o700);
        assert_eq!(permissions_of(&made), 0o700);
        std::fs::set_permissions(&made, std::fs::Permissions::from_mode(0o755)).expect("widened");
        directory(&made).expect("made again");
        assert_eq!(permissions_of(&made), 0o700);
    }

    /// Technique: partition -- a file where a directory is to be, and a
    /// directory that is not there for a file. Oracle: observation -- the
    /// kernel's own refusal of the same call, said whole after the path
    /// (CONTRIBUTING §5d rule 39).
    ///
    /// What cannot be made is said with its path and why.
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
