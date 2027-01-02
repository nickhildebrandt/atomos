// SPDX-License-Identifier: Apache-2.0

//! A repository's files as the move reads and writes them: every path from
//! the root with its kind -- a file, an executable file or a symbolic link
//! -- and its bytes, a link's being its target. The transforms are
//! functions from one such tree to another; only [`Tree::read`] and
//! [`Tree::write`] touch a directory.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// What an entry of the tree is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A regular file.
    File,
    /// A regular file its owner may run.
    Executable,
    /// A symbolic link; its bytes are its target.
    Link,
}

/// One entry: its kind and its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// What it is.
    pub kind: Kind,
    /// What it holds.
    pub bytes: Vec<u8>,
}

impl Entry {
    /// A regular file of `bytes`.
    #[must_use]
    pub fn file(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            kind: Kind::File,
            bytes: bytes.into(),
        }
    }

    /// Its bytes as text, where they are UTF-8 and hold no NUL: what the
    /// rules of the move read and rewrite.
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        if self.kind == Kind::Link || self.bytes.contains(&0) {
            return None;
        }
        std::str::from_utf8(&self.bytes).ok()
    }
}

/// The paths under the root a tree never holds: Git's own, and what the
/// builds write (`.gitignore`), which no transform reads.
const UNREAD: [&str; 4] = [".git", "target", "fuzz/target", "fuzz/artifacts"];

atomos_error::error! {
    /// Why a tree could not be read or written.
    #[derive(Debug)]
    pub enum Error {
        /// A directory or file could not be read.
        #[error("{} could not be read", .0.display())]
        Read(PathBuf, #[source] std::io::Error),
        /// A directory or file could not be written.
        #[error("{} could not be written", .0.display())]
        Written(PathBuf, #[source] std::io::Error),
        /// A name that is not UTF-8, which no path of the repository is.
        #[error("{} has a name that is not UTF-8", .0.display())]
        Name(PathBuf),
    }
}

/// A repository's files, by their paths from the root.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tree {
    entries: BTreeMap<String, Entry>,
}

impl Tree {
    /// A tree of no files.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `path` put in the tree with `entry`, in place of what it held.
    pub fn insert(&mut self, path: impl Into<String>, entry: Entry) {
        self.entries.insert(path.into(), entry);
    }

    /// The entry at `path` taken out of the tree, where it holds one.
    pub fn remove(&mut self, path: &str) -> Option<Entry> {
        self.entries.remove(path)
    }

    /// The entry at `path`.
    #[must_use]
    pub fn get(&self, path: &str) -> Option<&Entry> {
        self.entries.get(path)
    }

    /// The text of the file at `path`, where it is one.
    #[must_use]
    pub fn text(&self, path: &str) -> Option<&str> {
        self.get(path).and_then(Entry::text)
    }

    /// Every entry, in the order of the paths.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Entry)> {
        self.entries
            .iter()
            .map(|(path, entry)| (path.as_str(), entry))
    }

    /// Every path, in order.
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    /// How many entries it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether it holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether `path` is a directory of the tree: one entry at least lies
    /// below it. The empty path is the root.
    #[must_use]
    pub fn is_directory(&self, path: &str) -> bool {
        if path.is_empty() {
            return !self.entries.is_empty();
        }
        let below = format!("{path}/");
        self.entries
            .range(below.clone()..)
            .next()
            .is_some_and(|(next, _)| next.starts_with(&below))
    }

    /// Whether `path` is an entry or a directory of the tree.
    #[must_use]
    pub fn exists(&self, path: &str) -> bool {
        self.entries.contains_key(path) || self.is_directory(path)
    }

    /// Every entry directly or deeper below the directory `path`, by its
    /// path from the root.
    pub fn below<'a>(&'a self, path: &str) -> impl Iterator<Item = (&'a str, &'a Entry)> {
        let below = format!("{path}/");
        self.entries
            .range(below.clone()..)
            .take_while(move |(next, _)| next.starts_with(&below))
            .map(|(path, entry)| (path.as_str(), entry))
    }

    /// The tree the repository's rules read (`atomos_conformance`): its
    /// files, and its links by their paths alone.
    #[must_use]
    pub fn conformance(&self) -> atomos_conformance::Tree {
        let mut tree = atomos_conformance::Tree::new();
        for (path, entry) in &self.entries {
            match entry.kind {
                Kind::Link => tree.insert_link(path.clone()),
                Kind::File | Kind::Executable => tree.insert(path.clone(), entry.bytes.clone()),
            }
        }
        tree
    }

    /// The files under `root`, a checkout of the repository: every file and
    /// link but Git's own and the builds' (`UNREAD`).
    ///
    /// # Errors
    ///
    /// A directory or file that could not be read, or a name that is not
    /// UTF-8.
    pub fn read(root: &Path) -> Result<Self, Error> {
        let mut tree = Self::new();
        let mut pending = vec![(root.to_owned(), String::new())];
        while let Some((directory, prefix)) = pending.pop() {
            let listed = listed(&directory).map_err(|error| Error::Read(directory, error))?;
            for (at, name, is_directory, is_link) in listed {
                let name = name.into_string().map_err(|_| Error::Name(at.clone()))?;
                let path = format!("{prefix}{name}");
                if UNREAD.contains(&path.as_str()) {
                } else if is_directory {
                    pending.push((at, format!("{path}/")));
                } else {
                    let entry = entry_at(&at, is_link).map_err(|error| Error::Read(at, error))?;
                    tree.insert(path, entry);
                }
            }
        }
        Ok(tree)
    }

    /// The directory `root`, which holds `before`, made to hold this tree:
    /// every entry `before` holds and this one does not removed, with the
    /// directories that leaves empty and this tree has no entry below, and
    /// then every entry new or changed written, a file `0644` or `0755` as
    /// its kind says -- so that a directory may give way to a file of its
    /// name, and a file to a directory.
    ///
    /// # Errors
    ///
    /// A file or directory that could not be removed or written.
    pub fn write(&self, root: &Path, before: &Self) -> Result<(), Error> {
        let mut emptied = std::collections::BTreeSet::new();
        for path in before.paths().filter(|path| self.get(path).is_none()) {
            let at = root.join(path);
            std::fs::remove_file(&at).map_err(|error| Error::Written(at, error))?;
            let mut parent = Path::new(path).parent();
            while let Some(directory) = parent.filter(|directory| !directory.as_os_str().is_empty())
            {
                emptied.insert(directory.to_owned());
                parent = directory.parent();
            }
        }
        // The deepest first, so that a directory is empty once its own
        // emptied directories are gone; one that still holds an entry stays.
        for directory in emptied.iter().rev() {
            let at = root.join(directory);
            if !self.is_directory(&directory.to_string_lossy()) && at.is_dir() {
                std::fs::remove_dir(&at).map_err(|error| Error::Written(at, error))?;
            }
        }
        for (path, entry) in self.iter() {
            if before.get(path) != Some(entry) {
                let at = root.join(path);
                let replaced = before.get(path).is_some();
                placed(&at, entry, replaced).map_err(|error| Error::Written(at, error))?;
            }
        }
        Ok(())
    }
}

/// The entries of `directory`: each one's path, name, and whether it is a
/// directory and whether a symbolic link.
fn listed(
    directory: &Path,
) -> Result<Vec<(PathBuf, std::ffi::OsString, bool, bool)>, std::io::Error> {
    let mut listed = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        listed.push((
            entry.path(),
            entry.file_name(),
            kind.is_dir(),
            kind.is_symlink(),
        ));
    }
    Ok(listed)
}

/// The entry at `at`: a link's target, or a file's bytes and whether its
/// owner may run it.
fn entry_at(at: &Path, link: bool) -> Result<Entry, std::io::Error> {
    use std::os::unix::ffi::OsStringExt as _;
    use std::os::unix::fs::PermissionsExt as _;
    if link {
        let bytes = std::fs::read_link(at)?.into_os_string().into_vec();
        return Ok(Entry {
            kind: Kind::Link,
            bytes,
        });
    }
    let runnable = std::fs::metadata(at)?.permissions().mode() & 0o100 != 0;
    let kind = if runnable {
        Kind::Executable
    } else {
        Kind::File
    };
    Ok(Entry {
        kind,
        bytes: std::fs::read(at)?,
    })
}

/// `entry` written at `at`, in place of the entry there where `replaced`,
/// its directories made first.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the file just written new, an old one removed first, gets its mode"
)]
fn placed(at: &Path, entry: &Entry, replaced: bool) -> Result<(), std::io::Error> {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::PermissionsExt as _;
    at.parent().map_or(Ok(()), std::fs::create_dir_all)?;
    if replaced {
        std::fs::remove_file(at)?;
    }
    if entry.kind == Kind::Link {
        return std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(&entry.bytes), at);
    }
    std::fs::write(at, &entry.bytes)?;
    let mode = if entry.kind == Kind::File {
        0o644
    } else {
        0o755
    };
    std::fs::set_permissions(at, std::fs::Permissions::from_mode(mode))
}

impl FromIterator<(String, Entry)> for Tree {
    fn from_iter<I: IntoIterator<Item = (String, Entry)>>(entries: I) -> Self {
        Self {
            entries: entries.into_iter().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Entry, Kind, Tree};

    fn tree(paths: &[&str]) -> Tree {
        paths
            .iter()
            .map(|path| ((*path).to_owned(), Entry::file(path.as_bytes())))
            .collect()
    }

    /// Verifies: REQ-CI-597. Technique: boundary. Oracle: specification.
    #[test]
    fn a_directory_is_a_path_an_entry_lies_below() {
        let tree = tree(&["a/b/c.rs", "a/bc.rs", "d.rs"]);
        assert!(tree.is_directory("a"));
        assert!(tree.is_directory("a/b"));
        assert!(!tree.is_directory("a/bc.rs"));
        assert!(!tree.is_directory("a/bc"));
        assert!(!tree.is_directory("d"));
        assert!(tree.is_directory(""));
        assert!(!Tree::new().is_directory(""));
        assert!(tree.exists("d.rs"));
        assert!(tree.exists("a/b"));
        assert!(!tree.exists("e"));
        let below: Vec<&str> = tree.below("a").map(|(path, _)| path).collect();
        assert_eq!(below, ["a/b/c.rs", "a/bc.rs"]);
        assert_eq!(tree.len(), 3);
        assert!(!tree.is_empty());
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification.
    #[test]
    fn text_is_utf8_without_a_nul_and_never_a_link() {
        assert_eq!(Entry::file("x").text(), Some("x"));
        assert_eq!(Entry::file(vec![0xff]).text(), None);
        assert_eq!(Entry::file(vec![b'a', 0]).text(), None);
        let link = Entry {
            kind: Kind::Link,
            bytes: b"x".to_vec(),
        };
        assert_eq!(link.text(), None);
    }

    /// Verifies: REQ-CI-597. Technique: scenario. Oracle: relation.
    #[test]
    fn a_tree_written_over_another_and_read_back_is_itself() {
        let scratch = tempfile::tempdir().unwrap();
        let mut before = tree(&["a/b/c.rs", "a/kept.rs", "gone/deep/x.rs"]);
        before.insert(
            "run.sh",
            Entry {
                kind: Kind::Executable,
                bytes: b"#!/bin/sh\n".to_vec(),
            },
        );
        Tree::new().write(scratch.path(), &Tree::new()).unwrap();
        before.write(scratch.path(), &Tree::new()).unwrap();
        assert_eq!(Tree::read(scratch.path()).unwrap(), before);
        let mut after = tree(&["a/kept.rs", "b/new.rs"]);
        after.insert("a/kept.rs", Entry::file("changed"));
        after.insert(
            "link",
            Entry {
                kind: Kind::Link,
                bytes: b"a/kept.rs".to_vec(),
            },
        );
        after.insert(
            "run.sh",
            Entry {
                kind: Kind::File,
                bytes: b"#!/bin/sh\n".to_vec(),
            },
        );
        after.write(scratch.path(), &before).unwrap();
        assert_eq!(Tree::read(scratch.path()).unwrap(), after);
        assert!(!scratch.path().join("gone").exists());
        assert!(!scratch.path().join("a/b").exists());
        assert_eq!(after.conformance().len(), 4);
        // A directory gives way to a file of its name, and back.
        let mut file = after.clone();
        file.remove("a/kept.rs");
        file.insert("a", Entry::file("a file now"));
        file.write(scratch.path(), &after).unwrap();
        assert_eq!(Tree::read(scratch.path()).unwrap(), file);
        after.write(scratch.path(), &file).unwrap();
        assert_eq!(Tree::read(scratch.path()).unwrap(), after);
        assert_eq!(file.remove("nothing"), None);
    }

    /// Verifies: REQ-CI-597. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_tree_is_refused_where_its_files_cannot_be_read_or_written() {
        use std::os::unix::ffi::OsStrExt as _;
        let scratch = tempfile::tempdir().unwrap();
        let file = scratch.path().join("file");
        std::fs::write(&file, "x").unwrap();
        // A root that is a file has no entries to list.
        assert!(matches!(Tree::read(&file), Err(super::Error::Read(..))));
        // A name that is not UTF-8.
        let odd = tempfile::tempdir().unwrap();
        std::fs::write(odd.path().join(std::ffi::OsStr::from_bytes(b"\xff")), "x").unwrap();
        assert!(matches!(Tree::read(odd.path()), Err(super::Error::Name(_))));
        // A file below a file cannot be made.
        let below = tree(&["file/x.rs"]);
        assert!(matches!(
            below.write(scratch.path(), &Tree::new()),
            Err(super::Error::Written(..))
        ));
        // A file the tree before holds and the directory does not.
        let missing = tree(&["missing.rs"]);
        assert!(matches!(
            Tree::new().write(scratch.path(), &missing),
            Err(super::Error::Written(..))
        ));
        // A directory emptied of the tree's files and holding another.
        let full = tree(&["full/x.rs"]);
        full.write(scratch.path(), &Tree::new()).unwrap();
        std::fs::write(scratch.path().join("full/other"), "x").unwrap();
        assert!(matches!(
            Tree::new().write(scratch.path(), &full),
            Err(super::Error::Written(..))
        ));
        assert!(super::Error::Name(file).to_string().contains("not UTF-8"));
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification.
    #[test]
    fn what_git_and_the_builds_own_is_never_read() {
        let scratch = tempfile::tempdir().unwrap();
        for unread in [".git/HEAD", "target/x", "fuzz/target/y", "fuzz/artifacts/z"] {
            let at = scratch.path().join(unread);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(at, "x").unwrap();
        }
        std::fs::write(scratch.path().join("fuzz/Cargo.toml"), "x").unwrap();
        let read = Tree::read(scratch.path()).unwrap();
        assert_eq!(read.paths().collect::<Vec<_>>(), ["fuzz/Cargo.toml"]);
    }
}
