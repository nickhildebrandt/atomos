// SPDX-License-Identifier: Apache-2.0

//! The locks that say which sandbox directories a build still holds (Q-077).
//!
//! Every sandbox holds a lock in its own directory for as long as it exists,
//! and the lock beside them all is held while a directory is claimed or
//! cleared. So a directory whose lock nobody holds is one a build left
//! behind, and one whose lock is held is never taken for that.

use std::path::Path;

use atomos_syscall_process::locked::Locked;

use super::{Error, LOCK};

/// Whether a build still holds a directory.
///
/// A directory with no lock file in it was never a live build's — the file is
/// made under the lock beside them all, together with the directory — so it
/// is not in use. One whose lock cannot be asked about is left alone: not
/// knowing is not a reason to delete somebody's tree.
pub(super) fn in_use(directory: &Path) -> bool {
    let file = match std::fs::File::open(directory.join(LOCK)) {
        Ok(file) => file,
        Err(error) => return error.kind() != std::io::ErrorKind::NotFound,
    };
    // Asked, and let go by name at once: a build that takes it back finds
    // it free, whatever copy a program started meanwhile carries.
    Locked::try_exclusive(file).is_err()
}

/// A file to lock, made if it is not there.
pub(super) fn lock_file(path: &Path, directory: &Path) -> Result<std::fs::File, Error> {
    std::fs::create_dir_all(directory)
        .and_then(|()| {
            std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(path)
        })
        .map_err(|source| Error::Io {
            path: path.display().to_string(),
            source,
        })
}

#[cfg(test)]
mod tests {
    /// A lock file whose directory cannot be made -- below a file -- is
    /// said with its path, as the file system refused it (technique: error
    /// guessing; oracle: the path and the kind of error).
    #[test]
    fn a_lock_file_that_cannot_be_made_is_said_with_its_path() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let file = temporary.path().join("file");
        std::fs::write(&file, b"").expect("written");
        let directory = file.join("below");
        let path = directory.join(super::LOCK);
        match super::lock_file(&path, &directory) {
            Err(super::Error::Io { path: said, source }) => {
                assert_eq!(said, path.display().to_string());
                assert_eq!(source.kind(), std::io::ErrorKind::NotADirectory);
            }
            other => panic!("{other:?}"),
        }
    }
}
