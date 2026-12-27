// SPDX-License-Identifier: Apache-2.0

//! A tree of directories a test makes read-only for a while, and the
//! directories under a root it is made of.
//!
//! A store that is to keep nothing -- a cache whose writes a test refuses
//! -- is made read-only in every directory its writer could keep in, not
//! in the folders a test happens to know of. A writer that finds one folder
//! still writable keeps what it writes there: the engine's facility test
//! made the recipe store's folder read-only after a first result was kept,
//! and the folder that result made for its key's first two characters
//! stayed writable, so a second key that fell into it -- one tree in 256,
//! as the keys change with the engine's code -- was kept (roadmap M0.505).
//! [`ReadOnly::every_directory_of`] takes every write permission away from
//! each directory under a root, the root among them; [`ReadOnly::of`] from
//! the directories a test names, where a folder must stay writable -- the
//! one a download arrives in before it is kept. Either gives each directory
//! its own mode back when it is dropped, so that the test's temporary
//! directory can be removed.

use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

/// Every directory under `root`, `root` itself first, each before what it
/// holds. A link to a directory is no directory of the tree, and is not
/// followed.
///
/// # Errors
///
/// What the system said where a directory cannot be read.
pub fn directories(root: &Path) -> Result<Vec<PathBuf>, io::Error> {
    let mut found = vec![root.to_owned()];
    let mut at = 0;
    while let Some(directory) = found.get(at).cloned() {
        at += 1;
        for entry in std::fs::read_dir(&directory)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                found.push(entry.path());
            }
        }
    }
    Ok(found)
}

/// Every directory under a root made read-only, for as long as this lives:
/// nothing can be made, renamed or removed in any of them. Dropped, each
/// directory has the mode it had again.
#[derive(Debug)]
#[must_use = "the tree is writable again as soon as this is dropped"]
pub struct ReadOnly {
    /// Each directory made read-only, and the mode it had.
    kept: Vec<(PathBuf, u32)>,
}

impl ReadOnly {
    /// Every directory under `root`, `root` among them ([`directories`]),
    /// with its write permissions taken away, its other permissions as
    /// they were.
    ///
    /// # Errors
    ///
    /// What the system said where a directory cannot be read or its mode
    /// not changed; those already changed have theirs back by then.
    pub fn every_directory_of(root: &Path) -> Result<Self, io::Error> {
        Self::of(directories(root)?)
    }

    /// Each of `directories` with its write permissions taken away, its
    /// other permissions as they were: a tree but for a folder its writer
    /// must have, which a test names by leaving it out.
    ///
    /// # Errors
    ///
    /// What the system said where a directory's mode cannot be read or
    /// changed; those already changed have theirs back by then.
    pub fn of(directories: impl IntoIterator<Item = PathBuf>) -> Result<Self, io::Error> {
        let mut read_only = Self { kept: Vec::new() };
        for directory in directories {
            let mode = std::fs::metadata(&directory)?.permissions().mode();
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: a test's own directories, their writes taken away"
            )]
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(mode & !0o222))?;
            read_only.kept.push((directory, mode));
        }
        Ok(read_only)
    }
}

impl Drop for ReadOnly {
    fn drop(&mut self) {
        for (directory, mode) in &self.kept {
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: a test's own directories given their modes back"
            )]
            let _ = std::fs::set_permissions(directory, std::fs::Permissions::from_mode(*mode));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use super::{ReadOnly, directories};

    /// The mode of `path`'s permissions.
    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path)
            .expect("its status")
            .permissions()
            .mode()
            & 0o7777
    }

    /// Verifies: M0.505. Technique: partition. Oracle: specification.
    #[test]
    fn every_directory_is_listed_first_its_root_and_no_file_or_link() {
        let directory = tempfile::TempDir::new().expect("a directory");
        let root = directory.path();
        std::fs::create_dir_all(root.join("a/b")).expect("made");
        std::fs::create_dir(root.join("c")).expect("made");
        std::fs::write(root.join("a/file"), b"").expect("written");
        std::os::unix::fs::symlink(root.join("a"), root.join("link")).expect("linked");
        let mut found = directories(root).expect("listed");
        assert_eq!(found.first().map(std::path::PathBuf::as_path), Some(root));
        assert!(
            found.iter().position(|at| at.ends_with("a"))
                < found.iter().position(|at| at.ends_with("a/b")),
            "{found:?}"
        );
        found.sort();
        assert_eq!(
            found,
            [
                root.to_owned(),
                root.join("a"),
                root.join("a/b"),
                root.join("c")
            ]
        );
        assert_eq!(
            directories(&root.join("gone"))
                .expect_err("nothing there")
                .kind(),
            std::io::ErrorKind::NotFound
        );
    }

    /// Verifies: M0.505. Technique: partition, fault-injection. Oracle: specification.
    #[test]
    fn a_tree_made_read_only_keeps_nothing_anywhere_and_has_its_modes_back() {
        let directory = tempfile::TempDir::new().expect("a directory");
        let root = directory.path().join("store");
        let shard = root.join("ab");
        std::fs::create_dir_all(&shard).expect("made");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test gives the tree it just made its modes"
        )]
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o750)).expect("set");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test gives the tree it just made its modes"
        )]
        std::fs::set_permissions(&shard, std::fs::Permissions::from_mode(0o700)).expect("set");
        let read_only = ReadOnly::every_directory_of(&root).expect("made read-only");
        assert_eq!((mode(&root), mode(&shard)), (0o550, 0o500));
        for at in [&root, &shard] {
            assert_eq!(
                std::fs::write(at.join("kept"), b"")
                    .expect_err("nothing kept")
                    .kind(),
                std::io::ErrorKind::PermissionDenied,
                "{}",
                at.display()
            );
        }
        drop(read_only);
        assert_eq!((mode(&root), mode(&shard)), (0o750, 0o700));
        std::fs::write(shard.join("kept"), b"").expect("kept again");
        let staging = root.join("staging");
        std::fs::create_dir(&staging).expect("made");
        let open = mode(&staging);
        let but_staging = ReadOnly::of([root.clone(), shard.clone()]).expect("made read-only");
        assert_eq!(
            (mode(&root), mode(&shard), mode(&staging)),
            (0o550, 0o500, open)
        );
        std::fs::write(staging.join("arriving"), b"").expect("written where it was left out");
        drop(but_staging);
        assert_eq!((mode(&root), mode(&shard)), (0o750, 0o700));
        assert_eq!(
            ReadOnly::of([root.clone(), root.join("gone")])
                .expect_err("nothing there")
                .kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(mode(&root), 0o750, "its mode back where the next failed");
        assert_eq!(
            ReadOnly::every_directory_of(&root.join("gone"))
                .expect_err("nothing there")
                .kind(),
            std::io::ErrorKind::NotFound
        );
    }
}
